// Package handshake implements the transport-independent SW-H v1 handshake.
package handshake

import (
	"crypto/hmac"
	"encoding/binary"
	"errors"
	"fmt"

	swcrypto "vless-sw/sw/crypto"
)

const (
	Version         = 0x01
	SuiteChaCha20   = 0x00
	StatusOK        = 0x00
	StatusBadAuth   = 0x01
	StatusExpired   = 0x02
	StatusLimited   = 0x03
	AuthSize        = 16
	MaxVariableSize = 65535
)

var ErrAuthentication = errors.New("SW handshake authentication failed")

// ClientHello is the first SW-H message. Auth covers every preceding field.
type ClientHello struct {
	Version   byte
	Suite     byte
	Index     [8]byte
	Epoch     uint32
	Ephemeral [32]byte
	Nonce     [16]byte
	Ticket    []byte
	Padding   []byte
	Auth      [AuthSize]byte
}

func (h *ClientHello) MarshalBinary(authKey [swcrypto.SecretSize]byte) ([]byte, error) {
	if h.Version != Version || h.Suite != SuiteChaCha20 {
		return nil, errors.New("unsupported SW version or suite")
	}
	if len(h.Ticket) > MaxVariableSize || len(h.Padding) > MaxVariableSize {
		return nil, errors.New("handshake ticket or padding is too large")
	}
	body := h.marshalBody()
	h.Auth = swcrypto.AuthMAC(authKey, body)
	return append(body, h.Auth[:]...), nil
}

func (h *ClientHello) marshalBody() []byte {
	body := make([]byte, 0, 68+len(h.Ticket)+len(h.Padding))
	body = append(body, h.Version, h.Suite)
	body = append(body, h.Index[:]...)
	body = binary.BigEndian.AppendUint32(body, h.Epoch)
	body = append(body, h.Ephemeral[:]...)
	body = append(body, h.Nonce[:]...)
	body = binary.BigEndian.AppendUint16(body, uint16(len(h.Ticket)))
	body = append(body, h.Ticket...)
	body = binary.BigEndian.AppendUint16(body, uint16(len(h.Padding)))
	body = append(body, h.Padding...)
	return body
}

func (h *ClientHello) Verify(authKey [swcrypto.SecretSize]byte) bool {
	expected := swcrypto.AuthMAC(authKey, h.marshalBody())
	return hmac.Equal(expected[:], h.Auth[:])
}

// ServerHello authenticates the server transcript. Verify covers CH || SH body.
type ServerHello struct {
	Status    byte
	Ephemeral [32]byte
	Nonce     [16]byte
	Ticket    []byte
	Padding   []byte
	Verify    [AuthSize]byte
}

func (h *ServerHello) MarshalBinary(authKey [swcrypto.SecretSize]byte, encodedClientHello []byte) ([]byte, error) {
	if len(h.Ticket) > MaxVariableSize || len(h.Padding) > MaxVariableSize {
		return nil, errors.New("handshake ticket or padding is too large")
	}
	body := h.marshalBody()
	h.Verify = swcrypto.AuthMAC(authKey, encodedClientHello, body)
	return append(body, h.Verify[:]...), nil
}

func (h *ServerHello) marshalBody() []byte {
	body := make([]byte, 0, 53+len(h.Ticket)+len(h.Padding))
	body = append(body, h.Status)
	body = append(body, h.Ephemeral[:]...)
	body = append(body, h.Nonce[:]...)
	body = binary.BigEndian.AppendUint16(body, uint16(len(h.Ticket)))
	body = append(body, h.Ticket...)
	body = binary.BigEndian.AppendUint16(body, uint16(len(h.Padding)))
	body = append(body, h.Padding...)
	return body
}

func (h *ServerHello) VerifyTranscript(authKey [swcrypto.SecretSize]byte, encodedClientHello []byte) bool {
	expected := swcrypto.AuthMAC(authKey, encodedClientHello, h.marshalBody())
	return hmac.Equal(expected[:], h.Verify[:])
}

func DecodeClientHello(data []byte) (ClientHello, error) {
	var h ClientHello
	if len(data) < 82 {
		return h, errors.New("SWClientHello is too short")
	}
	h.Version, h.Suite = data[0], data[1]
	if h.Version != Version || h.Suite != SuiteChaCha20 {
		return h, errors.New("unsupported SW version or suite")
	}
	copy(h.Index[:], data[2:10])
	h.Epoch = binary.BigEndian.Uint32(data[10:14])
	copy(h.Ephemeral[:], data[14:46])
	copy(h.Nonce[:], data[46:62])
	offset := 62
	ticketLen := int(binary.BigEndian.Uint16(data[offset : offset+2]))
	offset += 2
	if offset+ticketLen+2+AuthSize > len(data) {
		return h, errors.New("truncated SWClientHello ticket")
	}
	h.Ticket = append([]byte(nil), data[offset:offset+ticketLen]...)
	offset += ticketLen
	padLen := int(binary.BigEndian.Uint16(data[offset : offset+2]))
	offset += 2
	if offset+padLen+AuthSize != len(data) {
		return h, fmt.Errorf("invalid SWClientHello padding length or trailing data")
	}
	h.Padding = append([]byte(nil), data[offset:offset+padLen]...)
	offset += padLen
	copy(h.Auth[:], data[offset:])
	return h, nil
}

func DecodeServerHello(data []byte) (ServerHello, error) {
	var h ServerHello
	if len(data) < 69 {
		return h, errors.New("SWServerHello is too short")
	}
	h.Status = data[0]
	copy(h.Ephemeral[:], data[1:33])
	copy(h.Nonce[:], data[33:49])
	offset := 49
	ticketLen := int(binary.BigEndian.Uint16(data[offset : offset+2]))
	offset += 2
	if offset+ticketLen+2+AuthSize > len(data) {
		return h, errors.New("truncated SWServerHello ticket")
	}
	h.Ticket = append([]byte(nil), data[offset:offset+ticketLen]...)
	offset += ticketLen
	padLen := int(binary.BigEndian.Uint16(data[offset : offset+2]))
	offset += 2
	if offset+padLen+AuthSize != len(data) {
		return h, errors.New("invalid SWServerHello padding length or trailing data")
	}
	h.Padding = append([]byte(nil), data[offset:offset+padLen]...)
	offset += padLen
	copy(h.Verify[:], data[offset:])
	return h, nil
}
