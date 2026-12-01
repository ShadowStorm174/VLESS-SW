package handshake

import (
	"encoding/binary"
	"fmt"
	"io"
)

func readClientHello(r io.Reader) (ClientHello, []byte, error) {
	var hello ClientHello
	fixed := make([]byte, 64)
	if _, err := io.ReadFull(r, fixed); err != nil {
		return hello, nil, fmt.Errorf("read SWClientHello: %w", err)
	}
	ticketLen := int(binary.BigEndian.Uint16(fixed[62:64]))
	remainder := make([]byte, ticketLen+2)
	if _, err := io.ReadFull(r, remainder); err != nil {
		return hello, nil, fmt.Errorf("read SWClientHello ticket: %w", err)
	}
	padLen := int(binary.BigEndian.Uint16(remainder[ticketLen : ticketLen+2]))
	tail := make([]byte, padLen+AuthSize)
	if _, err := io.ReadFull(r, tail); err != nil {
		return hello, nil, fmt.Errorf("read SWClientHello padding: %w", err)
	}
	encoded := make([]byte, 0, len(fixed)+len(remainder)+len(tail))
	encoded = append(encoded, fixed...)
	encoded = append(encoded, remainder...)
	encoded = append(encoded, tail...)
	hello, err := DecodeClientHello(encoded)
	return hello, encoded, err
}

func readServerHello(r io.Reader) (ServerHello, error) {
	var hello ServerHello
	fixed := make([]byte, 51)
	if _, err := io.ReadFull(r, fixed); err != nil {
		return hello, fmt.Errorf("read SWServerHello: %w", err)
	}
	ticketLen := int(binary.BigEndian.Uint16(fixed[49:51]))
	remainder := make([]byte, ticketLen+2)
	if _, err := io.ReadFull(r, remainder); err != nil {
		return hello, fmt.Errorf("read SWServerHello ticket: %w", err)
	}
	padLen := int(binary.BigEndian.Uint16(remainder[ticketLen : ticketLen+2]))
	tail := make([]byte, padLen+AuthSize)
	if _, err := io.ReadFull(r, tail); err != nil {
		return hello, fmt.Errorf("read SWServerHello padding: %w", err)
	}
	encoded := make([]byte, 0, len(fixed)+len(remainder)+len(tail))
	encoded = append(encoded, fixed...)
	encoded = append(encoded, remainder...)
	encoded = append(encoded, tail...)
	return DecodeServerHello(encoded)
}
