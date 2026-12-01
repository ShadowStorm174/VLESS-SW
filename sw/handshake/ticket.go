package handshake

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"io"
	"sync"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/hkdf"

	swcrypto "vless-sw/sw/crypto"
)

const (
	DefaultTicketTTL = 24 * time.Hour
	ticketBodySize   = 16 // server epoch (4), client index (8), expiry (4)
)

var ErrInvalidTicket = errors.New("invalid or expired SW resumption ticket")

// TicketManager issues and validates per-user, ECDH-compatible resumption tickets.
// Epoch invalidation accepts the current and immediately preceding server epoch.
type TicketManager struct {
	Store SecretStore
	Rand  io.Reader
	Now   func() time.Time
	TTL   time.Duration

	epochMu sync.RWMutex
	epoch   uint32
}

func NewTicketManager(store SecretStore) *TicketManager {
	return &TicketManager{Store: store}
}

func (m *TicketManager) SetEpoch(epoch uint32) {
	m.epochMu.Lock()
	m.epoch = epoch
	m.epochMu.Unlock()
}

func (m *TicketManager) Epoch() uint32 {
	m.epochMu.RLock()
	epoch := m.epoch
	m.epochMu.RUnlock()
	return epoch
}

func (m *TicketManager) Issue(index [8]byte) ([]byte, error) {
	if m.Store == nil {
		return nil, errors.New("nil ticket secret store")
	}
	secret, ok := m.Store.Secret(index)
	if !ok {
		return nil, ErrInvalidTicket
	}
	return m.IssueSecret(index, secret)
}

// IssueSecret issues a ticket after the caller has resolved index to its secret.
func (m *TicketManager) IssueSecret(index [8]byte, secret [swcrypto.SecretSize]byte) ([]byte, error) {
	now := m.now()
	unix := now.Unix()
	ttl := m.TTL
	if ttl == 0 {
		ttl = DefaultTicketTTL
	}
	if ttl < 0 || unix < 0 || unix > int64(^uint32(0)) || now.Add(ttl).Unix() > int64(^uint32(0)) {
		return nil, errors.New("ticket expiry does not fit SW v1 uint32 epoch")
	}
	body := make([]byte, ticketBodySize)
	binary.BigEndian.PutUint32(body[0:4], m.Epoch())
	copy(body[4:12], index[:])
	binary.BigEndian.PutUint32(body[12:16], uint32(now.Add(ttl).Unix()))
	return m.seal(secret, body)
}

// Verify validates a ticket using the already resolved per-user secret.
func (m *TicketManager) Verify(index [8]byte, secret [swcrypto.SecretSize]byte, ticket []byte) error {
	body, err := m.open(secret, ticket)
	if err != nil {
		return err
	}
	defer clear(body)
	if subtle.ConstantTimeCompare(body[4:12], index[:]) != 1 {
		return ErrInvalidTicket
	}
	epoch := binary.BigEndian.Uint32(body[0:4])
	current := m.Epoch()
	if current > 0 && epoch < current-1 {
		return ErrInvalidTicket
	}
	expiry := int64(binary.BigEndian.Uint32(body[12:16]))
	if m.now().Unix() >= expiry {
		return ErrInvalidTicket
	}
	return nil
}

func (m *TicketManager) seal(secret [swcrypto.SecretSize]byte, body []byte) ([]byte, error) {
	aead, err := chacha20poly1305.New(ticketKey(secret)[:])
	if err != nil {
		return nil, err
	}
	random := m.Rand
	if random == nil {
		random = rand.Reader
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := io.ReadFull(random, nonce); err != nil {
		return nil, err
	}
	ticket := make([]byte, 0, len(nonce)+len(body)+aead.Overhead())
	ticket = append(ticket, nonce...)
	ticket = aead.Seal(ticket, nonce, body, []byte("VLESS-SW/ticket/v1"))
	return ticket, nil
}

func (m *TicketManager) open(secret [swcrypto.SecretSize]byte, ticket []byte) ([]byte, error) {
	aead, err := chacha20poly1305.New(ticketKey(secret)[:])
	if err != nil {
		return nil, err
	}
	if len(ticket) != aead.NonceSize()+ticketBodySize+aead.Overhead() {
		return nil, ErrInvalidTicket
	}
	nonce, ciphertext := ticket[:aead.NonceSize()], ticket[aead.NonceSize():]
	body, err := aead.Open(nil, nonce, ciphertext, []byte("VLESS-SW/ticket/v1"))
	if err != nil {
		return nil, ErrInvalidTicket
	}
	return body, nil
}

func (m *TicketManager) now() time.Time {
	if m.Now != nil {
		return m.Now()
	}
	return time.Now()
}

func ticketKey(secret [swcrypto.SecretSize]byte) *[swcrypto.SecretSize]byte {
	key := new([swcrypto.SecretSize]byte)
	_, _ = hkdf.Expand(sha256.New, secret[:], []byte("sw/v1 ticket")).Read(key[:])
	return key
}
