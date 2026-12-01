package frame

import (
	"errors"
	"fmt"
	"io"

	swcrypto "vless-sw/sw/crypto"
)

// RawRequest is a complete VLESS request carried by VLESS_RAW.
type RawRequest struct {
	UUID    [16]byte
	Address Address
}

func (r RawRequest) MarshalBinary() ([]byte, error) {
	address, err := r.Address.MarshalBinary()
	if err != nil {
		return nil, err
	}
	out := make([]byte, 0, 18+len(address))
	out = append(out, 0)
	out = append(out, r.UUID[:]...)
	out = append(out, 0) // addons length
	out = append(out, address...)
	return out, nil
}

func ParseRawRequest(data []byte) (RawRequest, error) {
	var request RawRequest
	if len(data) < 18 || data[0] != 0 {
		return request, errors.New("invalid VLESS raw request header")
	}
	copy(request.UUID[:], data[1:17])
	if data[17] != 0 {
		return request, errors.New("VLESS addons are not supported in SW v1 compatibility mode")
	}
	address, err := ParseAddress(data[18:])
	if err != nil {
		return request, err
	}
	request.Address = address
	return request, nil
}

// ReadRawRequest reads exactly one VLESS request header from a plain VLESS
// byte stream, leaving any following payload unread.
func ReadRawRequest(r io.Reader) (RawRequest, error) {
	data := make([]byte, 22, 22+16)
	if _, err := io.ReadFull(r, data[:18]); err != nil {
		return RawRequest{}, err
	}
	if data[0] != 0 {
		return RawRequest{}, errors.New("invalid VLESS raw request header")
	}
	if data[17] != 0 {
		return RawRequest{}, errors.New("VLESS addons are not supported in SW v1 compatibility mode")
	}
	// Mux.Cool and XUDP requests (command 3) carry no address, so the command is
	// rejected before the address is read.
	if _, err := io.ReadFull(r, data[18:19]); err != nil {
		return RawRequest{}, err
	}
	if data[18] != CommandTCP && data[18] != CommandUDP {
		return RawRequest{}, fmt.Errorf("unsupported VLESS command %d", data[18])
	}
	if _, err := io.ReadFull(r, data[19:22]); err != nil {
		return RawRequest{}, err
	}
	length := 0
	switch data[21] {
	case AddressIPv4:
		length = 4
	case AddressIPv6:
		length = 16
	case AddressDomain:
		var size [1]byte
		if _, err := io.ReadFull(r, size[:]); err != nil {
			return RawRequest{}, err
		}
		data = append(data, size[0])
		length = int(size[0])
	default:
		return RawRequest{}, fmt.Errorf("unsupported VLESS address type %d", data[21])
	}
	offset := len(data)
	data = append(data, make([]byte, length)...)
	if _, err := io.ReadFull(r, data[offset:]); err != nil {
		return RawRequest{}, err
	}
	return ParseRawRequest(data)
}

func UUIDFromString(value string) ([16]byte, error) {
	return swcrypto.ParseUUID(value)
}

// VLESSResponseHeader is the successful VLESS response (version 0, no addons).
var VLESSResponseHeader = []byte{0, 0}
