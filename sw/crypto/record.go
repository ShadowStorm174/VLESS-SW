package crypto

import (
	"crypto/cipher"
	"encoding/binary"
	"errors"
	"fmt"
	"sync"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
)

const (
	MaxPlaintextSize  = 16 * 1024
	ExplicitNonceSize = 8
	RatchetRecords    = 1 << 20
	RatchetInterval   = 15 * time.Minute
)

var (
	ErrRecordTooLarge = errors.New("SW plaintext record exceeds 16384 bytes")
	ErrRecordTooShort = errors.New("SW encrypted record is too short")
)

// RecordCipher protects records in one direction. It is safe for concurrent use.
// The sender advances before the next record when either limit is reached. The
// receiver follows the authenticated key epoch carried by the next record,
// rather than its own wall clock, so clock skew cannot desynchronise the peers.
type RecordCipher struct {
	mu                     sync.Mutex
	key                    [KeySize]byte
	iv                     [IVSize]byte
	aead                   cipher.AEAD
	counter                uint64
	lastRatchet            time.Time
	now                    func() time.Time
	maxRecords             uint64
	maxAge                 time.Duration
	datagramKey            [KeySize]byte
	datagramAEAD           cipher.AEAD
	datagramEpoch          uint32
	datagramCount          uint32
	datagramLastRatchet    time.Time
	datagramPreviousKey    [KeySize]byte
	datagramPreviousAEAD   cipher.AEAD
	datagramHasPrevious    bool
	datagramCurrentWindow  datagramReplayWindow
	datagramPreviousWindow datagramReplayWindow
}

func NewRecordCipher(key, iv []byte) (*RecordCipher, error) {
	if len(key) != KeySize || len(iv) != IVSize {
		return nil, fmt.Errorf("record cipher requires %d-byte key and %d-byte IV", KeySize, IVSize)
	}
	aead, err := chacha20poly1305.New(key)
	if err != nil {
		return nil, err
	}
	c := &RecordCipher{
		aead:        aead,
		now:         time.Now,
		maxRecords:  RatchetRecords,
		maxAge:      RatchetInterval,
		lastRatchet: time.Now(),
	}
	copy(c.key[:], key)
	copy(c.datagramKey[:], key)
	copy(c.iv[:], iv)
	c.datagramAEAD = aead
	c.datagramLastRatchet = c.lastRatchet
	return c, nil
}

func NewDirectionCipher(direction DirectionKey) (*RecordCipher, error) {
	return NewRecordCipher(direction.Key[:], direction.IV[:])
}

// Seal prepends the explicit 64-bit counter and encrypts one plaintext record.
func (c *RecordCipher) Seal(plaintext []byte) ([]byte, error) {
	if len(plaintext) > MaxPlaintextSize {
		return nil, ErrRecordTooLarge
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.shouldRatchetLocked() {
		c.ratchetLocked()
	}
	nonce := c.nonceLocked()
	record := make([]byte, ExplicitNonceSize, ExplicitNonceSize+len(plaintext)+c.aead.Overhead())
	binary.BigEndian.PutUint64(record, c.counter)
	record = c.aead.Seal(record, nonce[:], plaintext, nil)
	c.counter++
	return record, nil
}

// Open verifies and decrypts one encrypted record.
func (c *RecordCipher) Open(record []byte) ([]byte, error) {
	if len(record) < ExplicitNonceSize+chacha20poly1305.Overhead {
		return nil, ErrRecordTooShort
	}
	if len(record) > ExplicitNonceSize+MaxPlaintextSize+chacha20poly1305.Overhead {
		return nil, ErrRecordTooLarge
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	explicit := binary.BigEndian.Uint64(record[:ExplicitNonceSize])
	if explicit != c.counter {
		if explicit != 0 {
			return nil, fmt.Errorf("record nonce mismatch: got %d, expected %d", explicit, c.counter)
		}
		return c.openNextEpochLocked(record)
	}
	nonce := c.nonceLocked()
	plaintext, err := c.aead.Open(nil, nonce[:], record[ExplicitNonceSize:], nil)
	if err != nil {
		// A sender may cross the time limit before this receiver does. For the
		// first record in an epoch, authenticate against exactly one next key.
		if explicit == 0 {
			return c.openNextEpochLocked(record)
		}
		return nil, errors.New("record authentication failed")
	}
	c.counter++
	return plaintext, nil
}

func (c *RecordCipher) nonceLocked() [chacha20poly1305.NonceSize]byte {
	var nonce [chacha20poly1305.NonceSize]byte
	copy(nonce[:4], c.iv[:4])
	binary.BigEndian.PutUint64(nonce[4:], c.counter)
	return nonce
}

func (c *RecordCipher) shouldRatchetLocked() bool {
	return c.counter >= c.maxRecords || c.now().Sub(c.lastRatchet) >= c.maxAge
}

func (c *RecordCipher) ratchetLocked() {
	next := expandKey(c.key[:], "sw/v1 rekey")
	clear(c.key[:])
	c.key = next
	aead, err := chacha20poly1305.New(c.key[:])
	if err != nil {
		panic(err) // A fixed-size valid key cannot fail.
	}
	c.aead = aead
	c.counter = 0
	c.lastRatchet = c.now()
}

func (c *RecordCipher) openNextEpochLocked(record []byte) ([]byte, error) {
	next := expandKey(c.key[:], "sw/v1 rekey")
	aead, err := chacha20poly1305.New(next[:])
	if err != nil {
		clear(next[:])
		return nil, err
	}
	nonce := c.nonceFor(0)
	plaintext, err := aead.Open(nil, nonce[:], record[ExplicitNonceSize:], nil)
	if err != nil {
		clear(next[:])
		return nil, errors.New("record authentication failed")
	}
	clear(c.key[:])
	c.key = next
	c.aead = aead
	c.counter = 1
	c.lastRatchet = c.now()
	return plaintext, nil
}
