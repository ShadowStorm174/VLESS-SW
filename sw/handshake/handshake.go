package handshake

import (
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"

	"golang.org/x/crypto/hkdf"

	swcrypto "vless-sw/sw/crypto"
)

const DefaultClockSkew = 2 * time.Minute

type StatusError struct {
	Status byte
}

func (e *StatusError) Error() string {
	return fmt.Sprintf("SW handshake rejected with status %d", e.Status)
}

// Session holds record ciphers after a successful authenticated ECDH handshake.
type Session struct {
	Send    *swcrypto.RecordCipher
	Receive *swcrypto.RecordCipher
	Keys    swcrypto.TrafficKeys
	Index   [8]byte
	Ticket  []byte
	Resumed bool
}

func newSession(client bool, keys swcrypto.TrafficKeys) (*Session, error) {
	sendDirection, receiveDirection := keys.ServerToClient, keys.ClientToServer
	if client {
		sendDirection, receiveDirection = keys.ClientToServer, keys.ServerToClient
	}
	send, err := swcrypto.NewDirectionCipher(sendDirection)
	if err != nil {
		return nil, err
	}
	receive, err := swcrypto.NewDirectionCipher(receiveDirection)
	if err != nil {
		return nil, err
	}
	return &Session{Send: send, Receive: receive, Keys: keys}, nil
}

type Client struct {
	Secret  [swcrypto.SecretSize]byte
	Rand    io.Reader
	Now     func() time.Time
	Ticket  []byte
	Padding []byte

	ticketMu sync.RWMutex
}

func NewClient(uuid string) (*Client, error) {
	secret, err := swcrypto.SecretFromUUID(uuid)
	if err != nil {
		return nil, err
	}
	return &Client{Secret: secret}, nil
}

func (c *Client) ticketSnapshot() []byte {
	c.ticketMu.RLock()
	ticket := append([]byte(nil), c.Ticket...)
	c.ticketMu.RUnlock()
	return ticket
}

func (c *Client) storeTicket(ticket []byte) {
	c.ticketMu.Lock()
	c.Ticket = append(c.Ticket[:0], ticket...)
	c.ticketMu.Unlock()
}

func (c *Client) Handshake(rw io.ReadWriter) (*Session, error) {
	if rw == nil {
		return nil, errors.New("nil handshake transport")
	}
	random := c.Rand
	if random == nil {
		random = rand.Reader
	}
	now := c.Now
	if now == nil {
		now = time.Now
	}
	private, err := ecdh.X25519().GenerateKey(random)
	if err != nil {
		return nil, fmt.Errorf("generate client X25519 key: %w", err)
	}
	var nonce [16]byte
	if _, err := io.ReadFull(random, nonce[:]); err != nil {
		return nil, fmt.Errorf("generate client nonce: %w", err)
	}
	unix := now().Unix()
	if unix < 0 || unix > int64(^uint32(0)) {
		return nil, errors.New("current time does not fit SW v1 uint32 epoch")
	}
	hello := ClientHello{
		Version: Version,
		Suite:   SuiteChaCha20,
		Index:   swcrypto.ClientIndex(c.Secret),
		Epoch:   uint32(unix),
		Nonce:   nonce,
		Ticket:  c.ticketSnapshot(),
		Padding: append([]byte(nil), c.Padding...),
	}
	copy(hello.Ephemeral[:], private.PublicKey().Bytes())
	authKey := swcrypto.AuthKey(c.Secret)
	encodedHello, err := hello.MarshalBinary(authKey)
	if err != nil {
		return nil, err
	}
	if err := writeAll(rw, encodedHello); err != nil {
		return nil, fmt.Errorf("write SWClientHello: %w", err)
	}
	serverHello, err := readServerHello(rw)
	if err != nil {
		return nil, err
	}
	if !serverHello.VerifyTranscript(authKey, encodedHello) {
		return nil, ErrAuthentication
	}
	if serverHello.Status != StatusOK {
		if serverHello.Status == StatusBadAuth && len(hello.Ticket) > 0 {
			// A revoked or expired resumption ticket must not prevent a later full handshake.
			c.storeTicket(nil)
		}
		return nil, &StatusError{Status: serverHello.Status}
	}
	remote, err := ecdh.X25519().NewPublicKey(serverHello.Ephemeral[:])
	if err != nil {
		return nil, err
	}
	shared, err := private.ECDH(remote)
	if err != nil {
		return nil, fmt.Errorf("client X25519: %w", err)
	}
	keys, err := swcrypto.DeriveTrafficKeys(shared, c.Secret[:], hello.Ephemeral[:], serverHello.Ephemeral[:])
	clear(shared)
	if err != nil {
		return nil, err
	}
	session, err := newSession(true, keys)
	if err != nil {
		return nil, err
	}
	session.Index = hello.Index
	session.Ticket = append([]byte(nil), serverHello.Ticket...)
	session.Resumed = len(hello.Ticket) > 0
	c.storeTicket(serverHello.Ticket)
	return session, nil
}

type Server struct {
	Store     SecretStore
	Rand      io.Reader
	Now       func() time.Time
	ClockSkew time.Duration
	Padding   []byte
	NewTicket func(index [8]byte) ([]byte, error)
	Tickets   *TicketManager
	Replay    *ReplayCache
}

func (s *Server) Handshake(rw io.ReadWriter) (*Session, error) {
	if rw == nil {
		return nil, errors.New("nil handshake transport")
	}
	if s.Store == nil {
		return nil, errors.New("nil handshake secret store")
	}
	random := s.Rand
	if random == nil {
		random = rand.Reader
	}
	now := s.Now
	if now == nil {
		now = time.Now
	}
	clientHello, encodedHello, err := readClientHello(rw)
	if err != nil {
		return nil, err
	}
	private, err := ecdh.X25519().GenerateKey(random)
	if err != nil {
		return nil, fmt.Errorf("generate server X25519 key: %w", err)
	}
	var nonce [16]byte
	if _, err := io.ReadFull(random, nonce[:]); err != nil {
		return nil, fmt.Errorf("generate server nonce: %w", err)
	}

	// Perform ECDH for every parseable ClientHello, including bad_auth, so the
	// authentication branch does not omit the dominant cryptographic operation.
	remote, keyErr := ecdh.X25519().NewPublicKey(clientHello.Ephemeral[:])
	var shared []byte
	if keyErr == nil {
		shared, keyErr = private.ECDH(remote)
	}

	secret, known := s.Store.Secret(clientHello.Index)
	if !known {
		// The normative dummy secret keeps unknown-index HMAC work equivalent.
		dummy := hkdf.Extract(sha256.New, clientHello.Index[:], []byte("sw/v1 dummy"))
		copy(secret[:], dummy)
		clear(dummy)
	}
	authKey := swcrypto.AuthKey(secret)
	validAuth := clientHello.Verify(authKey)
	status := byte(StatusOK)
	if !known || !validAuth {
		status = StatusBadAuth
	} else {
		skew := s.ClockSkew
		if skew == 0 {
			skew = DefaultClockSkew
		}
		delta := now().Unix() - int64(clientHello.Epoch)
		if delta < 0 {
			delta = -delta
		}
		if skew >= 0 && delta > int64(skew/time.Second) {
			status = StatusExpired
		}
	}
	if status == StatusOK && len(clientHello.Ticket) > 0 {
		if s.Tickets == nil || s.Tickets.Verify(clientHello.Index, secret, clientHello.Ticket) != nil {
			status = StatusBadAuth
		}
	}
	if status == StatusOK && s.Replay != nil && !s.Replay.CheckAndAdd(clientHello.Index, clientHello.Nonce) {
		// A replay and a full per-client cache both close silently without SH.
		clear(shared)
		return nil, ErrReplay
	}
	serverHello := ServerHello{
		Status:  status,
		Nonce:   nonce,
		Padding: append([]byte(nil), s.Padding...),
	}
	copy(serverHello.Ephemeral[:], private.PublicKey().Bytes())
	if status == StatusOK {
		switch {
		case s.NewTicket != nil:
			serverHello.Ticket, err = s.NewTicket(clientHello.Index)
		case s.Tickets != nil:
			serverHello.Ticket, err = s.Tickets.IssueSecret(clientHello.Index, secret)
		}
		if err != nil {
			clear(shared)
			return nil, fmt.Errorf("issue resumption ticket: %w", err)
		}
	}
	encodedServerHello, err := serverHello.MarshalBinary(authKey, encodedHello)
	if err != nil {
		clear(shared)
		return nil, err
	}
	if err := writeAll(rw, encodedServerHello); err != nil {
		clear(shared)
		return nil, fmt.Errorf("write SWServerHello: %w", err)
	}
	if status != StatusOK {
		clear(shared)
		return nil, &StatusError{Status: status}
	}
	if keyErr != nil {
		return nil, fmt.Errorf("server X25519: %w", keyErr)
	}
	keys, err := swcrypto.DeriveTrafficKeys(shared, secret[:], clientHello.Ephemeral[:], serverHello.Ephemeral[:])
	clear(shared)
	if err != nil {
		return nil, err
	}
	session, err := newSession(false, keys)
	if err != nil {
		return nil, err
	}
	session.Index = clientHello.Index
	session.Ticket = append([]byte(nil), serverHello.Ticket...)
	session.Resumed = len(clientHello.Ticket) > 0
	return session, nil
}

func writeAll(w io.Writer, data []byte) error {
	for len(data) > 0 {
		n, err := w.Write(data)
		if err != nil {
			return err
		}
		if n <= 0 {
			return io.ErrShortWrite
		}
		data = data[n:]
	}
	return nil
}
