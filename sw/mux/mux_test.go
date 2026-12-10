package mux

import (
	"bytes"
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"vless-sw/sw/frame"
	"vless-sw/sw/handshake"
)

const testUUID = "3b24f3d0-0e5a-4d1c-b36b-3ea2f2f849d4"

func connectedMux(t *testing.T) (*Mux, *Mux) {
	return connectedMuxLimit(t, 8)
}

func connectedMuxLimit(t *testing.T, maxStreams int) (*Mux, *Mux) {
	t.Helper()
	clientTransport, serverTransport := net.Pipe()
	client, err := handshake.NewClient(testUUID)
	if err != nil {
		t.Fatal(err)
	}
	store := handshake.NewMemoryStore()
	_, _ = store.AddUUID(testUUID)
	server := &handshake.Server{Store: store}
	type handshakeResult struct {
		session *handshake.Session
		err     error
	}
	serverResult := make(chan handshakeResult, 1)
	go func() {
		session, err := server.Handshake(serverTransport)
		serverResult <- handshakeResult{session, err}
	}()
	clientSession, err := client.Handshake(clientTransport)
	if err != nil {
		t.Fatal(err)
	}
	serverSide := <-serverResult
	if serverSide.err != nil {
		t.Fatal(serverSide.err)
	}
	clientFrames, _ := frame.NewConn(clientTransport, clientSession.Send, clientSession.Receive)
	serverFrames, _ := frame.NewConn(serverTransport, serverSide.session.Send, serverSide.session.Receive)
	clientMux, _ := New(clientFrames, true, maxStreams)
	serverMux, _ := New(serverFrames, false, maxStreams)
	go func() { _ = clientMux.Serve() }()
	go func() { _ = serverMux.Serve() }()
	t.Cleanup(func() {
		_ = clientMux.Close()
		_ = serverMux.Close()
	})
	return clientMux, serverMux
}

func TestMuxLargeEchoAndHalfClose(t *testing.T) {
	client, server := connectedMux(t)
	echoErr := make(chan error, 1)
	go func() {
		stream, err := server.Accept()
		if err != nil {
			echoErr <- err
			return
		}
		if stream.Address().Host != "example.com" || stream.Address().Port != 443 {
			echoErr <- io.ErrUnexpectedEOF
			return
		}
		data, err := io.ReadAll(stream)
		if err != nil {
			echoErr <- err
			return
		}
		upper := bytes.ToUpper(data)
		if _, err := stream.Write(upper); err != nil {
			echoErr <- err
			return
		}
		echoErr <- stream.CloseWrite()
	}()
	stream, err := client.Open(frame.Address{Command: frame.CommandTCP, Port: 443, Host: "example.com"})
	if err != nil {
		t.Fatal(err)
	}
	if stream.ID() != 1 {
		t.Fatalf("first client stream ID = %d, want 1", stream.ID())
	}
	message := bytes.Repeat([]byte("sw-echo-0123456789"), 6000)
	if _, err := stream.Write(message); err != nil {
		t.Fatal(err)
	}
	if err := stream.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	response, err := io.ReadAll(stream)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(response, bytes.ToUpper(message)) {
		t.Fatal("large echo response differs")
	}
	if err := <-echoErr; err != nil {
		t.Fatal(err)
	}
}

func TestMuxConcurrentEchoStreams(t *testing.T) {
	const streams = 64
	client, server := connectedMuxLimit(t, streams)
	serverErr := make(chan error, streams)
	go func() {
		var wg sync.WaitGroup
		for i := 0; i < streams; i++ {
			stream, err := server.Accept()
			if err != nil {
				serverErr <- err
				return
			}
			wg.Add(1)
			go func(s *Stream) {
				defer wg.Done()
				if _, err := io.Copy(s, s); err != nil {
					serverErr <- err
					return
				}
				serverErr <- s.CloseWrite()
			}(stream)
		}
		wg.Wait()
	}()

	var wg sync.WaitGroup
	for i := 0; i < streams; i++ {
		stream, err := client.Open(frame.Address{Command: frame.CommandTCP, Port: uint16(8000 + i), Host: "example.com"})
		if err != nil {
			t.Fatal(err)
		}
		wg.Add(1)
		go func(s *Stream, marker byte) {
			defer wg.Done()
			payload := bytes.Repeat([]byte{marker}, 64*1024)
			if _, err := s.Write(payload); err != nil {
				t.Error(err)
				return
			}
			if err := s.CloseWrite(); err != nil {
				t.Error(err)
				return
			}
			got, err := io.ReadAll(s)
			if err != nil {
				t.Error(err)
				return
			}
			if !bytes.Equal(got, payload) {
				t.Errorf("stream %d echo mismatch", marker)
			}
		}(stream, byte(i+1))
	}
	wg.Wait()
	for i := 0; i < streams; i++ {
		if err := <-serverErr; err != nil {
			t.Fatal(err)
		}
	}
}

func TestMuxStreamLimit(t *testing.T) {
	client, server := connectedMux(t)
	defer func() {
		_ = client.Close()
		_ = server.Close()
	}()
	for i := 0; i < 8; i++ {
		if _, err := client.Open(frame.Address{Command: frame.CommandTCP, Port: 80, Host: "192.0.2.1"}); err != nil {
			t.Fatal(err)
		}
	}
	_, err := client.Open(frame.Address{Command: frame.CommandTCP, Port: 80, Host: "192.0.2.1"})
	if err != ErrTooManyStreams {
		t.Fatalf("error = %v, want ErrTooManyStreams", err)
	}
}

func TestMuxCloseUnblocksAccept(t *testing.T) {
	client, _ := connectedMux(t)
	_ = client.Close()
	select {
	case <-client.Done():
	case <-time.After(time.Second):
		t.Fatal("Close did not unblock mux")
	}
	if _, err := client.Accept(); err != ErrClosed {
		t.Fatalf("Accept error = %v", err)
	}
}

func TestMuxClosingUDPStreamUnblocksReadDatagram(t *testing.T) {
	client, server := connectedMux(t)
	clientStream, err := client.Open(frame.Address{Command: frame.CommandUDP, Port: 53, Host: "example.com"})
	if err != nil {
		t.Fatal(err)
	}
	serverStream, err := server.Accept()
	if err != nil {
		t.Fatal(err)
	}
	readDone := make(chan error, 1)
	go func() {
		_, _, err := serverStream.ReadDatagram()
		readDone <- err
	}()
	if err := clientStream.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-readDone:
		if !errors.Is(err, io.EOF) {
			t.Fatalf("ReadDatagram error = %v, want EOF", err)
		}
	case <-time.After(time.Second):
		t.Fatal("closing a UDP stream did not unblock ReadDatagram")
	}
}
