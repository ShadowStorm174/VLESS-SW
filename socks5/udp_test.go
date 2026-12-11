package socks5

import (
	"bytes"
	"testing"

	"vless-sw/sw/frame"
)

func TestUDPDatagramRoundTrip(t *testing.T) {
	for _, host := range []string{"1.1.1.1", "2606:4700:4700::1111", "dns.example"} {
		address := frame.Address{Command: frame.CommandUDP, Host: host, Port: 53}
		payload := []byte{0, 1, 2, 0xff}
		packet, err := encodeUDP(address, payload)
		if err != nil {
			t.Fatal(err)
		}
		got, data, err := decodeUDP(packet)
		if err != nil {
			t.Fatal(err)
		}
		if got.Host != host || got.Port != 53 || !bytes.Equal(data, payload) {
			t.Fatalf("round trip %q: %#v %x", host, got, data)
		}
	}
}

func TestUDPRejectsFragmentsAndTruncation(t *testing.T) {
	for _, packet := range [][]byte{
		{0, 0, 1, 1, 127, 0, 0, 1, 0, 53},
		{0, 0, 0, 4, 1, 2},
		{0, 0, 0, 3, 5, 'a', 'b', 0, 53},
		{0, 0, 0, 1, 127, 0, 0, 1, 0, 0},
	} {
		if _, _, err := decodeUDP(packet); err == nil {
			t.Fatalf("accepted malformed datagram %x", packet)
		}
	}
}

