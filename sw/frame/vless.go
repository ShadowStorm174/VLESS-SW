package frame

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
)

const (
	CommandTCP byte = 1
	CommandUDP byte = 2

	AddressIPv4   byte = 1
	AddressDomain byte = 2
	AddressIPv6   byte = 3
)

// Address is the VLESS-compatible OPEN destination.
type Address struct {
	Command byte
	Port    uint16
	Host    string
}

func (a Address) MarshalBinary() ([]byte, error) {
	if a.Command != CommandTCP && a.Command != CommandUDP {
		return nil, fmt.Errorf("unsupported VLESS command %d", a.Command)
	}
	if a.Port == 0 {
		return nil, errors.New("VLESS destination port must be non-zero")
	}
	out := []byte{a.Command, 0, 0}
	binary.BigEndian.PutUint16(out[1:3], a.Port)
	if ip := net.ParseIP(a.Host); ip != nil {
		if ipv4 := ip.To4(); ipv4 != nil {
			out = append(out, AddressIPv4)
			out = append(out, ipv4...)
			return out, nil
		}
		out = append(out, AddressIPv6)
		out = append(out, ip.To16()...)
		return out, nil
	}
	if len(a.Host) == 0 || len(a.Host) > 255 {
		return nil, errors.New("VLESS domain length must be between 1 and 255 bytes")
	}
	out = append(out, AddressDomain, byte(len(a.Host)))
	out = append(out, a.Host...)
	return out, nil
}

func ParseAddress(data []byte) (Address, error) {
	var a Address
	if len(data) < 4 {
		return a, errors.New("VLESS address is too short")
	}
	a.Command = data[0]
	if a.Command != CommandTCP && a.Command != CommandUDP {
		return a, fmt.Errorf("unsupported VLESS command %d", a.Command)
	}
	a.Port = binary.BigEndian.Uint16(data[1:3])
	if a.Port == 0 {
		return a, errors.New("VLESS destination port must be non-zero")
	}
	offset := 4
	switch data[3] {
	case AddressIPv4:
		if len(data) != 8 {
			return a, errors.New("invalid VLESS IPv4 address length")
		}
		a.Host = net.IP(data[offset : offset+4]).String()
	case AddressDomain:
		if len(data) < 6 {
			return a, errors.New("truncated VLESS domain address")
		}
		length := int(data[4])
		if length == 0 || len(data) != 5+length {
			return a, errors.New("invalid VLESS domain length")
		}
		a.Host = string(data[5:])
	case AddressIPv6:
		if len(data) != 20 {
			return a, errors.New("invalid VLESS IPv6 address length")
		}
		a.Host = net.IP(data[offset : offset+16]).String()
	default:
		return a, fmt.Errorf("unsupported VLESS address type %d", data[3])
	}
	return a, nil
}

// NetworkAddress returns host:port suitable for net.Dial.
func (a Address) NetworkAddress() string {
	return net.JoinHostPort(a.Host, fmt.Sprintf("%d", a.Port))
}

func EncodeUDPDatagram(host string, port uint16, data []byte) ([]byte, error) {
	address, err := (Address{Command: CommandUDP, Host: host, Port: port}).MarshalBinary()
	if err != nil {
		return nil, err
	}
	return append(address, data...), nil
}

func DecodeUDPDatagram(payload []byte) (Address, []byte, error) {
	if len(payload) < 8 {
		return Address{}, nil, errors.New("UDP association payload is too short")
	}
	addressLength := 0
	switch payload[3] {
	case AddressIPv4:
		addressLength = 8
	case AddressIPv6:
		addressLength = 20
	case AddressDomain:
		if len(payload) < 5 {
			return Address{}, nil, errors.New("truncated UDP domain association")
		}
		addressLength = 5 + int(payload[4])
	default:
		return Address{}, nil, errors.New("invalid UDP association address type")
	}
	if len(payload) < addressLength {
		return Address{}, nil, errors.New("truncated UDP association")
	}
	address, err := ParseAddress(payload[:addressLength])
	if err != nil || address.Command != CommandUDP {
		return Address{}, nil, errors.New("invalid UDP association address")
	}
	return address, append([]byte(nil), payload[addressLength:]...), nil
}
