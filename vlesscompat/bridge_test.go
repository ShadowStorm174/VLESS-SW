package vlesscompat

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"vless-sw/sw/frame"
	"vless-sw/sw/handshake"
	"vless-sw/sw/mux"
)

const bridgeTestUUID = "3b24f3d0-0e5a-4d1c-b36b-3ea2f2f849d4"

func bridgeMuxPair(t *testing.T) (*mux.Mux, *mux.Mux) {
	t.Helper()
	clientConn, serverConn := net.Pipe()
	clientHandshake, err := handshake.NewClient(bridgeTestUUID)
	if err != nil {
		t.Fatal(err)
	}
	store := handshake.NewMemoryStore()
	if _, err := store.AddUUID(bridgeTestUUID); err != nil {
		t.Fatal(err)
	}
	serverHandshake := &handshake.Server{Store: store}
	type result struct {
		session *handshake.Session
		err     error
	}
	resultCh := make(chan result, 1)
	go func() {
		s, err := serverHandshake.Handshake(serverConn)
		resultCh <- result{s, err}
	}()
	clientSession, err := clientHandshake.Handshake(clientConn)
	if err != nil {
		t.Fatal(err)
	}
	serverResult := <-resultCh
	if serverResult.err != nil {
		t.Fatal(serverResult.err)
	}
	clientFrames, err := frame.NewConn(clientConn, clientSession.Send, clientSession.Receive)
	if err != nil {
		t.Fatal(err)
	}
	serverFrames, err := frame.NewConn(serverConn, serverResult.session.Send, serverResult.session.Receive)
	if err != nil {
		t.Fatal(err)
	}
	client, err := mux.New(clientFrames, true, 8)
	if err != nil {
		t.Fatal(err)
	}
	server, err := mux.New(serverFrames, false, 8)
	if err != nil {
		t.Fatal(err)
	}
	server.AcceptRaw(func(uuid [16]byte) bool {
		want, _ := frame.UUIDFromString(bridgeTestUUID)
		return uuid == want
	})
	go func() { _ = client.Serve() }()
	go func() { _ = server.Serve() }()
	t.Cleanup(func() {
		_ = client.Close()
		_ = server.Close()
	})
	return client, server
}

func TestBridgeUDPUsesSWDatagrams(t *testing.T) {
	clientMux, serverMux := bridgeMuxPair(t)
	serverErr := make(chan error, 1)
	go func() {
		stream, err := serverMux.Accept()
		if err != nil {
			serverErr <- err
			return
		}
		address, packet, err := stream.ReadDatagram()
		if err == nil && (address.Host != "127.0.0.1" || address.Port != 5353 || string(packet) != "dns-query") {
			err = io.ErrUnexpectedEOF
		}
		if err == nil {
			err = stream.WriteDatagram(address.Host, address.Port, []byte("dns-reply"))
		}
		if err == nil {
			err = stream.CloseWrite()
		}
		serverErr <- err
	}()

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	bridgeErr := make(chan error, 1)
	go func() { bridgeErr <- (&Bridge{Tunnel: clientMux}).Serve(ctx, listener) }()
	conn, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))

	uuid, err := frame.UUIDFromString(bridgeTestUUID)
	if err != nil {
		t.Fatal(err)
	}
	request, err := (frame.RawRequest{
		UUID:    uuid,
		Address: frame.Address{Command: frame.CommandUDP, Host: "127.0.0.1", Port: 5353},
	}).MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	if err := writeFull(conn, request); err != nil {
		t.Fatal(err)
	}
	var responseHeader [2]byte
	if _, err := io.ReadFull(conn, responseHeader[:]); err != nil {
		t.Fatal(err)
	}
	if string(responseHeader[:]) != string(frame.VLESSResponseHeader) {
		t.Fatalf("VLESS response header = %v", responseHeader)
	}
	if err := writeVLESSPacket(conn, []byte("dns-query")); err != nil {
		t.Fatal(err)
	}
	response, err := readVLESSPacket(conn)
	if err != nil {
		t.Fatal(err)
	}
	if string(response) != "dns-reply" {
		t.Fatalf("UDP response = %q, want dns-reply", response)
	}
	if err := <-serverErr; err != nil {
		t.Fatal(err)
	}
	cancel()
	select {
	case err := <-bridgeErr:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("bridge did not stop after the listener context was canceled")
	}
}

func writeVLESSPacket(w io.Writer, packet []byte) error {
	if len(packet) > int(^uint16(0)) {
		return errors.New("test UDP packet is too large")
	}
	var size [2]byte
	binary.BigEndian.PutUint16(size[:], uint16(len(packet)))
	if err := writeFull(w, size[:]); err != nil {
		return err
	}
	return writeFull(w, packet)
}

func readVLESSPacket(r io.Reader) ([]byte, error) {
	var size [2]byte
	if _, err := io.ReadFull(r, size[:]); err != nil {
		return nil, err
	}
	packet := make([]byte, int(binary.BigEndian.Uint16(size[:])))
	_, err := io.ReadFull(r, packet)
	return packet, err
}
