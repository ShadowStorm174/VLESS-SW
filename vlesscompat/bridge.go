// Package vlesscompat exposes a local TCP endpoint for stock VLESS clients
// using the VLESS_RAW compatibility mode.
package vlesscompat

import (
	"context"
	"crypto/subtle"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"log"
	"net"
	"sync"

	"vless-sw/session"
	"vless-sw/sw/frame"
	"vless-sw/sw/mux"
)

// RawTunnel is the client-side subset needed to carry a complete VLESS request
// through an established SW tunnel.
type RawTunnel interface {
	session.Tunnel
	OpenRaw(frame.RawRequest) (*mux.Stream, error)
}

// Bridge accepts local VLESS-over-TCP connections and forwards them as
// VLESS_RAW streams over one already-established SW tunnel. The tunnel's SW
// authentication UUID must match the UUID in each VLESS request.
type Bridge struct {
	Tunnel RawTunnel
	// When configured, authenticate the local VLESS user separately from the SW session.
	Identity *Identity
}

type Identity struct {
	Local, Remote [16]byte
}

func (b *Bridge) Serve(ctx context.Context, listener net.Listener) error {
	if b == nil || b.Tunnel == nil || listener == nil {
		return errors.New("VLESS compatibility bridge requires a tunnel and listener")
	}
	go func() {
		<-ctx.Done()
		_ = listener.Close()
	}()
	for {
		conn, err := listener.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		go b.serveConn(conn)
	}
}

func (b *Bridge) serveConn(conn net.Conn) {
	defer conn.Close()
	request, err := frame.ReadRawRequest(conn)
	if err != nil {
		if _, ok := conn.(*tls.Conn); ok {
			log.Printf("local VLESS TLS/read: %v", err)
		}
		return
	}
	if identity := b.Identity; identity != nil {
		if subtle.ConstantTimeCompare(request.UUID[:], identity.Local[:]) != 1 {
			return
		}
		request.UUID = identity.Remote
	}
	stream, err := b.Tunnel.OpenRaw(request)
	if err != nil {
		return
	}
	defer stream.Close()
	if _, err := conn.Write(frame.VLESSResponseHeader); err != nil {
		return
	}
	if request.Address.Command == frame.CommandUDP {
		b.serveUDP(conn, stream, request.Address)
		return
	}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(stream, conn)
		_ = stream.CloseWrite()
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(conn, stream)
		if half, ok := conn.(interface{ CloseWrite() error }); ok {
			_ = half.CloseWrite()
		}
	}()
	wg.Wait()
}

// serveUDP maps the VLESS UDP-over-TCP packet framing to SW datagrams.
func (b *Bridge) serveUDP(conn net.Conn, stream *mux.Stream, destination frame.Address) {
	errCh := make(chan error, 2)
	go func() {
		for {
			var size [2]byte
			if _, err := io.ReadFull(conn, size[:]); err != nil {
				errCh <- err
				return
			}
			packet := make([]byte, int(binary.BigEndian.Uint16(size[:])))
			if _, err := io.ReadFull(conn, packet); err != nil {
				errCh <- err
				return
			}
			if err := stream.WriteDatagram(destination.Host, destination.Port, packet); err != nil {
				errCh <- err
				return
			}
		}
	}()
	go func() {
		for {
			_, packet, err := stream.ReadDatagram()
			if err != nil {
				errCh <- err
				return
			}
			if len(packet) > int(^uint16(0)) {
				errCh <- errors.New("VLESS UDP response exceeds 65535 bytes")
				return
			}
			var size [2]byte
			binary.BigEndian.PutUint16(size[:], uint16(len(packet)))
			if err := writeFull(conn, size[:]); err != nil {
				errCh <- err
				return
			}
			if err := writeFull(conn, packet); err != nil {
				errCh <- err
				return
			}
		}
	}()
	<-errCh
	_ = conn.Close()
	_ = stream.Close()
	<-errCh
}

func writeFull(w io.Writer, data []byte) error {
	for len(data) > 0 {
		n, err := w.Write(data)
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
		data = data[n:]
	}
	return nil
}
