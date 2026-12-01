package frame

import (
	"context"
	"errors"
	"io"

	swcrypto "vless-sw/sw/crypto"
)

const MaxDatagramPlaintext = 1024

func (c *PacketConn) MaxPlaintextSize() int { return MaxDatagramPlaintext }

// DatagramTransport is implemented by QUIC connections supporting RFC 9221.
type DatagramTransport interface {
	SendDatagram([]byte) error
	ReceiveDatagram(context.Context) ([]byte, error)
}

// PacketConn carries independent encrypted SW records in datagrams.
type PacketConn struct {
	transport DatagramTransport
	ctx       context.Context
	send      *swcrypto.RecordCipher
	receive   *swcrypto.RecordCipher
}

func NewPacketConn(ctx context.Context, transport DatagramTransport, send, receive *swcrypto.RecordCipher) (*PacketConn, error) {
	if transport == nil || send == nil || receive == nil {
		return nil, errors.New("packet connection requires transport and both record ciphers")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	return &PacketConn{transport: transport, ctx: ctx, send: send, receive: receive}, nil
}

func (c *PacketConn) WriteFrame(f Frame) error {
	plaintext, err := f.MarshalBinary()
	if err != nil {
		return err
	}
	if len(plaintext) > MaxDatagramPlaintext {
		return errors.New("SW frame exceeds the single QUIC DATAGRAM limit")
	}
	record, err := c.send.SealDatagram(plaintext)
	if err != nil {
		return err
	}
	return c.transport.SendDatagram(record)
}

func (c *PacketConn) ReadFrame() (Frame, error) {
	for {
		record, err := c.transport.ReceiveDatagram(c.ctx)
		if err != nil {
			return Frame{}, err
		}
		plaintext, err := c.receive.OpenDatagram(record)
		if err != nil {
			continue // Duplicate, old or unauthenticated datagrams are ignored.
		}
		f, err := Parse(plaintext)
		if err != nil {
			continue
		}
		return f, nil
	}
}

func (c *PacketConn) Close() error {
	if closer, ok := c.transport.(io.Closer); ok {
		return closer.Close()
	}
	return nil
}
