// Package vlesscompat exposes a local TCP endpoint for stock VLESS clients
// using the VLESS_RAW compatibility mode.
package vlesscompat

import (
	"context"
	"errors"
	"io"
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
		return
	}
	stream, err := b.Tunnel.OpenRaw(request)
	if err != nil {
		return
	}
	defer stream.Close()
	if _, err := conn.Write(frame.VLESSResponseHeader); err != nil {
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
