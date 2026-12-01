package frame

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"sync"

	swcrypto "vless-sw/sw/crypto"
)

const MaxEncryptedRecordSize = swcrypto.ExplicitNonceSize + MaxRecordSize + 16

func (c *Conn) MaxPlaintextSize() int { return MaxRecordSize }

// Conn carries length-prefixed encrypted records over a reliable byte stream.
// The outer uint32 length is required to delimit records in TLS and QUIC streams.
type Conn struct {
	rw      io.ReadWriter
	send    *swcrypto.RecordCipher
	receive *swcrypto.RecordCipher
	writeMu sync.Mutex
}

func NewConn(rw io.ReadWriter, send, receive *swcrypto.RecordCipher) (*Conn, error) {
	if rw == nil || send == nil || receive == nil {
		return nil, errors.New("frame connection requires transport and both record ciphers")
	}
	return &Conn{rw: rw, send: send, receive: receive}, nil
}

func (c *Conn) WriteFrame(f Frame) error {
	return c.WriteFrames([]Frame{f})
}

// WriteFrames seals records in nonce order and writes them as one byte batch.
// This avoids exposing a separate four-byte DATA frame for every record prefix.
func (c *Conn) WriteFrames(frames []Frame) error {
	if len(frames) == 0 {
		return nil
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	batch := make([]byte, 0, len(frames)*(MaxEncryptedRecordSize+4))
	for _, f := range frames {
		plaintext, err := f.MarshalBinary()
		if err != nil {
			return err
		}
		record, err := c.send.Seal(plaintext)
		if err != nil {
			return err
		}
		batch = binary.BigEndian.AppendUint32(batch, uint32(len(record)))
		batch = append(batch, record...)
	}
	return writeAll(c.rw, batch)
}

func (c *Conn) ReadFrame() (Frame, error) {
	var prefix [4]byte
	if _, err := io.ReadFull(c.rw, prefix[:]); err != nil {
		return Frame{}, err
	}
	length := binary.BigEndian.Uint32(prefix[:])
	if length < swcrypto.ExplicitNonceSize+16 || length > MaxEncryptedRecordSize {
		return Frame{}, fmt.Errorf("invalid encrypted SW record length %d", length)
	}
	record := make([]byte, int(length))
	if _, err := io.ReadFull(c.rw, record); err != nil {
		return Frame{}, err
	}
	plaintext, err := c.receive.Open(record)
	if err != nil {
		return Frame{}, err
	}
	return Parse(plaintext)
}

// Close closes the underlying transport when it implements io.Closer.
func (c *Conn) Close() error {
	if closer, ok := c.rw.(io.Closer); ok {
		return closer.Close()
	}
	return nil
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
