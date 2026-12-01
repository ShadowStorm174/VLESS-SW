package handshake

import (
	"bytes"
	"errors"
	"io"
	"testing"
	"time"
)

const testUUID = "3b24f3d0-0e5a-4d1c-b36b-3ea2f2f849d4"

type duplex struct {
	io.Reader
	io.Writer
}

func pipePair() (io.ReadWriter, io.ReadWriter) {
	clientReader, serverWriter := io.Pipe()
	serverReader, clientWriter := io.Pipe()
	return duplex{Reader: serverReader, Writer: serverWriter}, duplex{Reader: clientReader, Writer: clientWriter}
}

func TestHandshakeAndRecordExchange(t *testing.T) {
	clientTransport, serverTransport := pipePair()
	client, err := NewClient(testUUID)
	if err != nil {
		t.Fatal(err)
	}
	store := NewMemoryStore()
	if _, err := store.AddUUID(testUUID); err != nil {
		t.Fatal(err)
	}
	now := func() time.Time { return time.Unix(1700000000, 0) }
	client.Now, client.Padding = now, bytes.Repeat([]byte{0xa5}, 31)
	server := &Server{Store: store, Now: now, Padding: bytes.Repeat([]byte{0x5a}, 17), NewTicket: func([8]byte) ([]byte, error) {
		return []byte("ticket"), nil
	}}
	type result struct {
		session *Session
		err     error
	}
	serverResult := make(chan result, 1)
	go func() {
		session, err := server.Handshake(serverTransport)
		serverResult <- result{session, err}
	}()
	clientSession, err := client.Handshake(clientTransport)
	if err != nil {
		t.Fatal(err)
	}
	serverSide := <-serverResult
	if serverSide.err != nil {
		t.Fatal(serverSide.err)
	}
	if clientSession.Keys != serverSide.session.Keys {
		t.Fatal("client and server traffic keys differ")
	}
	message := []byte("encrypted echo")
	record, err := clientSession.Send.Seal(message)
	if err != nil {
		t.Fatal(err)
	}
	opened, err := serverSide.session.Receive.Open(record)
	if err != nil || !bytes.Equal(opened, message) {
		t.Fatalf("client-to-server record failed: %v", err)
	}
	record, _ = serverSide.session.Send.Seal(message)
	opened, err = clientSession.Receive.Open(record)
	if err != nil || !bytes.Equal(opened, message) {
		t.Fatalf("server-to-client record failed: %v", err)
	}
}

func TestHandshakeRejectsBadAuth(t *testing.T) {
	clientTransport, serverTransport := pipePair()
	client, _ := NewClient(testUUID)
	store := NewMemoryStore()
	_, _ = store.AddUUID("0e14877f-9df4-4a4f-851d-f2db6b2ff24f")
	server := &Server{Store: store}
	serverErr := make(chan error, 1)
	go func() {
		_, err := server.Handshake(serverTransport)
		serverErr <- err
	}()
	clientErr := make(chan error, 1)
	go func() {
		_, err := client.Handshake(clientTransport)
		clientErr <- err
	}()
	var clientResult, serverResult error
	for i := 0; i < 2; i++ {
		select {
		case clientResult = <-clientErr:
		case serverResult = <-serverErr:
		case <-time.After(5 * time.Second):
			t.Fatalf("handshake timed out: client=%v server=%v", clientResult, serverResult)
		}
	}
	if !errors.Is(clientResult, ErrAuthentication) {
		t.Fatalf("client error = %v, want ErrAuthentication", clientResult)
	}
	var status *StatusError
	if !errors.As(serverResult, &status) || status.Status != StatusBadAuth {
		t.Fatalf("server error = %v, want bad_auth", serverResult)
	}
}

func TestHandshakeRejectsExpiredEpoch(t *testing.T) {
	clientTransport, serverTransport := pipePair()
	client, _ := NewClient(testUUID)
	client.Now = func() time.Time { return time.Unix(1700000000, 0) }
	store := NewMemoryStore()
	_, _ = store.AddUUID(testUUID)
	server := &Server{Store: store, Now: func() time.Time { return time.Unix(1700001000, 0) }}
	go func() { _, _ = server.Handshake(serverTransport) }()
	_, err := client.Handshake(clientTransport)
	var status *StatusError
	if !errors.As(err, &status) || status.Status != StatusExpired {
		t.Fatalf("error = %v, want expired_epoch", err)
	}
}
