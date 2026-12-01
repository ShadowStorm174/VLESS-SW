package handshake

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"errors"
	"testing"
	"time"

	swcrypto "vless-sw/sw/crypto"
)

func TestTicketLifecycleAndEpochRevocation(t *testing.T) {
	store := NewMemoryStore()
	index, err := store.AddUUID(testUUID)
	if err != nil {
		t.Fatal(err)
	}
	secret, _ := store.Secret(index)
	now := time.Unix(1_700_000_000, 0)
	manager := NewTicketManager(store)
	manager.Now = func() time.Time { return now }
	manager.SetEpoch(4)
	ticket, err := manager.Issue(index)
	if err != nil {
		t.Fatal(err)
	}
	if len(ticket) != 12+ticketBodySize+16 {
		t.Fatalf("ticket size = %d", len(ticket))
	}
	if err := manager.Verify(index, secret, ticket); err != nil {
		t.Fatal(err)
	}
	manager.SetEpoch(5)
	if err := manager.Verify(index, secret, ticket); err != nil {
		t.Fatalf("previous epoch must remain valid: %v", err)
	}
	manager.SetEpoch(6)
	if !errors.Is(manager.Verify(index, secret, ticket), ErrInvalidTicket) {
		t.Fatal("ticket older than current-1 was accepted")
	}
}

func TestTicketRejectsTamperingWrongUserAndExpiry(t *testing.T) {
	store := NewMemoryStore()
	index, _ := store.AddUUID(testUUID)
	otherIndex, _ := store.AddUUID("0e14877f-9df4-4a4f-851d-f2db6b2ff24f")
	secret, _ := store.Secret(index)
	otherSecret, _ := store.Secret(otherIndex)
	now := time.Unix(1_700_000_000, 0)
	manager := NewTicketManager(store)
	manager.Now = func() time.Time { return now }
	ticket, err := manager.Issue(index)
	if err != nil {
		t.Fatal(err)
	}
	tampered := append([]byte(nil), ticket...)
	tampered[len(tampered)-1] ^= 1
	if !errors.Is(manager.Verify(index, secret, tampered), ErrInvalidTicket) {
		t.Fatal("tampered ticket was accepted")
	}
	if !errors.Is(manager.Verify(otherIndex, otherSecret, ticket), ErrInvalidTicket) {
		t.Fatal("ticket was accepted for another user")
	}
	manager.Now = func() time.Time { return now.Add(DefaultTicketTTL) }
	if !errors.Is(manager.Verify(index, secret, ticket), ErrInvalidTicket) {
		t.Fatal("expired ticket was accepted")
	}
}

func TestHandshakeIssuesAndRotatesResumptionTicket(t *testing.T) {
	client, _ := NewClient(testUUID)
	store := NewMemoryStore()
	_, _ = store.AddUUID(testUUID)
	manager := NewTicketManager(store)
	run := func(resumed bool) {
		t.Helper()
		clientTransport, serverTransport := pipePair()
		server := &Server{Store: store, Tickets: manager, Replay: NewReplayCache()}
		result := make(chan *Session, 1)
		errResult := make(chan error, 1)
		go func() {
			session, err := server.Handshake(serverTransport)
			if err != nil {
				errResult <- err
				return
			}
			result <- session
		}()
		oldTicket := client.ticketSnapshot()
		clientSession, err := client.Handshake(clientTransport)
		if err != nil {
			t.Fatal(err)
		}
		select {
		case err := <-errResult:
			t.Fatal(err)
		case serverSession := <-result:
			if clientSession.Resumed != resumed || serverSession.Resumed != resumed {
				t.Fatalf("resumed client=%v server=%v, want %v", clientSession.Resumed, serverSession.Resumed, resumed)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("server handshake did not finish")
		}
		if len(clientSession.Ticket) == 0 || !bytes.Equal(clientSession.Ticket, client.ticketSnapshot()) {
			t.Fatal("rotated ticket was not stored by the client")
		}
		if resumed && bytes.Equal(oldTicket, clientSession.Ticket) {
			t.Fatal("resumption did not rotate the ticket")
		}
	}
	run(false)
	run(true)
}

func TestHandshakeReplayClosesWithoutServerHello(t *testing.T) {
	store := NewMemoryStore()
	index, _ := store.AddUUID(testUUID)
	secret, _ := store.Secret(index)
	private, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var nonce [16]byte
	copy(nonce[:], "fixed-test-nonce")
	hello := ClientHello{Version: Version, Suite: SuiteChaCha20, Index: index, Epoch: 1_700_000_000, Nonce: nonce}
	copy(hello.Ephemeral[:], private.PublicKey().Bytes())
	encoded, err := hello.MarshalBinary(swcrypto.AuthKey(secret))
	if err != nil {
		t.Fatal(err)
	}
	server := &Server{
		Store:  store,
		Replay: NewReplayCache(),
		Now:    func() time.Time { return time.Unix(1_700_000_000, 0) },
	}
	var first bytes.Buffer
	if _, err := server.Handshake(duplex{Reader: bytes.NewReader(encoded), Writer: &first}); err != nil {
		t.Fatal(err)
	}
	var second bytes.Buffer
	_, err = server.Handshake(duplex{Reader: bytes.NewReader(encoded), Writer: &second})
	if !errors.Is(err, ErrReplay) {
		t.Fatalf("replay error = %v", err)
	}
	if second.Len() != 0 {
		t.Fatalf("replay received %d response bytes", second.Len())
	}
}
