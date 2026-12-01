package crypto

import (
	"crypto/cipher"
	"encoding/binary"
	"errors"
	"fmt"
	"golang.org/x/crypto/chacha20poly1305"
)

const DatagramReplayWindow = 64

var (
	ErrDatagramReplay         = errors.New("SW datagram nonce was replayed")
	ErrDatagramTooOld         = errors.New("SW datagram is outside the replay window")
	ErrDatagramEpochJump      = errors.New("SW datagram skipped a key epoch")
	ErrDatagramEpochExhausted = errors.New("SW datagram key epoch exhausted")
)

type datagramReplayWindow struct {
	started bool
	highest uint32
	bitmap  uint64
}

// SealDatagram encrypts an independent record. Its clear 32-bit epoch and
// sequence let a receiver follow authenticated key updates despite packet loss,
// reordering, and clock skew. The header remains eight bytes for SW v1.
func (c *RecordCipher) SealDatagram(plaintext []byte) ([]byte, error) {
	if len(plaintext) > MaxPlaintextSize {
		return nil, ErrRecordTooLarge
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.datagramCount >= uint32(c.maxRecords) || c.now().Sub(c.datagramLastRatchet) >= c.maxAge {
		if c.datagramEpoch == ^uint32(0) {
			return nil, ErrDatagramEpochExhausted
		}
		if err := c.ratchetDatagramLocked(); err != nil {
			return nil, err
		}
	}
	sequence := uint64(c.datagramEpoch)<<32 | uint64(c.datagramCount)
	nonce := c.nonceFor(sequence)
	record := make([]byte, ExplicitNonceSize, ExplicitNonceSize+len(plaintext)+c.datagramAEAD.Overhead())
	binary.BigEndian.PutUint32(record[:4], c.datagramEpoch)
	binary.BigEndian.PutUint32(record[4:8], c.datagramCount)
	record = c.datagramAEAD.Seal(record, nonce[:], plaintext, nil)
	c.datagramCount++
	return record, nil
}

// OpenDatagram authenticates a possibly reordered record using a 64-entry
// sliding replay window. Old and duplicate nonces are rejected before decrypting.
func (c *RecordCipher) OpenDatagram(record []byte) ([]byte, error) {
	if len(record) < ExplicitNonceSize+16 {
		return nil, ErrRecordTooShort
	}
	if len(record) > ExplicitNonceSize+MaxPlaintextSize+16 {
		return nil, ErrRecordTooLarge
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	epoch := binary.BigEndian.Uint32(record[:4])
	sequence := binary.BigEndian.Uint32(record[4:8])
	var aead cipher.AEAD
	var window *datagramReplayWindow
	var nextKey [KeySize]byte
	advanced := false
	switch {
	case epoch == c.datagramEpoch:
		aead, window = c.datagramAEAD, &c.datagramCurrentWindow
	case c.datagramEpoch < ^uint32(0) && epoch == c.datagramEpoch+1:
		nextKey = expandKey(c.datagramKey[:], "sw/v1 datagram rekey")
		var err error
		aead, err = chacha20poly1305.New(nextKey[:])
		if err != nil {
			clear(nextKey[:])
			return nil, fmt.Errorf("create datagram ratchet AEAD: %w", err)
		}
		window = &datagramReplayWindow{}
		advanced = true
	case c.datagramHasPrevious && c.datagramEpoch > 0 && epoch == c.datagramEpoch-1:
		aead, window = c.datagramPreviousAEAD, &c.datagramPreviousWindow
	case epoch > c.datagramEpoch && epoch-c.datagramEpoch > 1:
		return nil, ErrDatagramEpochJump
	default:
		return nil, ErrDatagramTooOld
	}
	if err := window.check(sequence); err != nil {
		return nil, err
	}
	combined := uint64(epoch)<<32 | uint64(sequence)
	nonce := c.nonceFor(combined)
	plaintext, err := aead.Open(nil, nonce[:], record[ExplicitNonceSize:], nil)
	if err != nil {
		clear(nextKey[:])
		return nil, errors.New("datagram authentication failed")
	}
	if advanced {
		if c.datagramEpoch == ^uint32(0) {
			clear(nextKey[:])
			return nil, ErrDatagramEpochExhausted
		}
		clear(c.datagramPreviousKey[:])
		c.datagramPreviousKey = c.datagramKey
		c.datagramPreviousAEAD = c.datagramAEAD
		c.datagramPreviousWindow = c.datagramCurrentWindow
		c.datagramHasPrevious = true
		clear(c.datagramKey[:])
		c.datagramKey = nextKey
		c.datagramAEAD = aead
		c.datagramEpoch = epoch
		c.datagramCount = 0
		c.datagramLastRatchet = c.now()
		c.datagramCurrentWindow = datagramReplayWindow{}
		window = &c.datagramCurrentWindow
	}
	window.accept(sequence)
	return plaintext, nil
}

func (c *RecordCipher) ratchetDatagramLocked() error {
	next := expandKey(c.datagramKey[:], "sw/v1 datagram rekey")
	aead, err := chacha20poly1305.New(next[:])
	if err != nil {
		clear(next[:])
		return fmt.Errorf("create datagram ratchet AEAD: %w", err)
	}
	if c.datagramAEAD != nil {
		clear(c.datagramPreviousKey[:])
		c.datagramPreviousKey = c.datagramKey
		c.datagramPreviousAEAD = c.datagramAEAD
		c.datagramPreviousWindow = c.datagramCurrentWindow
		c.datagramHasPrevious = true
	}
	clear(c.datagramKey[:])
	c.datagramKey = next
	c.datagramAEAD = aead
	c.datagramEpoch++
	c.datagramCount = 0
	c.datagramCurrentWindow = datagramReplayWindow{}
	c.datagramLastRatchet = c.now()
	return nil
}

func (c *RecordCipher) nonceFor(sequence uint64) [12]byte {
	var nonce [12]byte
	copy(nonce[:4], c.iv[:4])
	binary.BigEndian.PutUint64(nonce[4:], sequence)
	return nonce
}

func (w *datagramReplayWindow) check(sequence uint32) error {
	if !w.started || sequence > w.highest {
		return nil
	}
	distance := w.highest - sequence
	if distance >= DatagramReplayWindow {
		return ErrDatagramTooOld
	}
	if w.bitmap&(uint64(1)<<distance) != 0 {
		return ErrDatagramReplay
	}
	return nil
}

func (w *datagramReplayWindow) accept(sequence uint32) {
	if !w.started {
		w.started = true
		w.highest = sequence
		w.bitmap = 1
		return
	}
	if sequence > w.highest {
		shift := sequence - w.highest
		if shift >= DatagramReplayWindow {
			w.bitmap = 1
		} else {
			w.bitmap = w.bitmap<<shift | 1
		}
		w.highest = sequence
		return
	}
	w.bitmap |= uint64(1) << (w.highest - sequence)
}
