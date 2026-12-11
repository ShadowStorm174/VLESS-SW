// Package socks5 provides a minimal no-authentication SOCKS5 CONNECT inbound.
package socks5

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"

	"vless-sw/sw/frame"
	"vless-sw/sw/mux"
)

// Opener opens a logical SW stream to a requested destination.
type Opener interface {
	Open(frame.Address) (*mux.Stream, error)
}

type Server struct {
	Tunnel Opener
}

func (s *Server) ListenAndServe(ctx context.Context, address string) error {
	listener, err := net.Listen("tcp", address)
	if err != nil {
		return err
	}
	return s.Serve(ctx, listener)
}

func (s *Server) Serve(ctx context.Context, listener net.Listener) error {
	if s.Tunnel == nil {
		return errors.New("nil SOCKS5 tunnel")
	}
	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = listener.Close()
		case <-done:
		}
	}()
	defer close(done)
	for {
		connection, err := listener.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		go s.handle(connection)
	}
}

func (s *Server) handle(connection net.Conn) {
	defer connection.Close()
	_ = connection.SetDeadline(time.Now().Add(15 * time.Second))
	command, address, err := negotiate(connection)
	if err != nil {
		return
	}
	if command == 3 {
		s.handleUDP(connection)
		return
	}
	stream, err := s.Tunnel.Open(address)
	if err != nil {
		_ = writeReply(connection, 1)
		return
	}
	defer stream.Close()
	if err := writeReply(connection, 0); err != nil {
		return
	}
	_ = connection.SetDeadline(time.Time{})
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(stream, connection)
		_ = stream.CloseWrite()
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(connection, stream)
		if tcp, ok := connection.(*net.TCPConn); ok {
			_ = tcp.CloseWrite()
		}
	}()
	wg.Wait()
}

func negotiate(connection net.Conn) (byte, frame.Address, error) {
	var address frame.Address
	var header [2]byte
	if _, err := io.ReadFull(connection, header[:]); err != nil {
		return 0, address, err
	}
	if header[0] != 5 || header[1] == 0 {
		return 0, address, errors.New("invalid SOCKS5 greeting")
	}
	methods := make([]byte, int(header[1]))
	if _, err := io.ReadFull(connection, methods); err != nil {
		return 0, address, err
	}
	accepted := false
	for _, method := range methods {
		if method == 0 {
			accepted = true
		}
	}
	if !accepted {
		_, _ = connection.Write([]byte{5, 0xff})
		return 0, address, errors.New("SOCKS5 no-authentication method unavailable")
	}
	if _, err := connection.Write([]byte{5, 0}); err != nil {
		return 0, address, err
	}
	var request [4]byte
	if _, err := io.ReadFull(connection, request[:]); err != nil {
		return 0, address, err
	}
	if request[0] != 5 || request[2] != 0 {
		return 0, address, errors.New("invalid SOCKS5 request")
	}
	if request[1] != 1 && request[1] != 3 {
		_ = writeReply(connection, 7)
		return 0, address, errors.New("unsupported SOCKS5 command")
	}
	switch request[3] {
	case 1:
		var raw [4]byte
		if _, err := io.ReadFull(connection, raw[:]); err != nil {
			return 0, address, err
		}
		address.Host = net.IP(raw[:]).String()
	case 3:
		var length [1]byte
		if _, err := io.ReadFull(connection, length[:]); err != nil {
			return 0, address, err
		}
		if length[0] == 0 {
			return 0, address, errors.New("empty SOCKS5 domain")
		}
		raw := make([]byte, int(length[0]))
		if _, err := io.ReadFull(connection, raw); err != nil {
			return 0, address, err
		}
		address.Host = string(raw)
	case 4:
		var raw [16]byte
		if _, err := io.ReadFull(connection, raw[:]); err != nil {
			return 0, address, err
		}
		address.Host = net.IP(raw[:]).String()
	default:
		return 0, address, fmt.Errorf("invalid SOCKS5 address type %d", request[3])
	}
	if _, err := io.ReadFull(connection, header[:]); err != nil {
		return 0, address, err
	}
	address.Port = binary.BigEndian.Uint16(header[:])
	address.Command = frame.CommandTCP
	if request[1] == 1 && address.Port == 0 {
		return 0, address, errors.New("SOCKS5 CONNECT port is zero")
	}
	return request[1], address, nil
}

func writeReply(writer io.Writer, status byte) error {
	_, err := writer.Write([]byte{5, status, 0, 1, 0, 0, 0, 0, 0, 0})
	return err
}

