package frame

import (
	"bytes"
	"sync"
	"testing"

	swcrypto "vless-sw/sw/crypto"
)

func TestFrameRoundTripAndFragmentation(t *testing.T) {
	payload := make([]byte, 40000)
	for i := range payload {
		payload[i] = byte(i)
	}
	original := Frame{Type: DATA, StreamID: 42, Payload: payload}
	parts, err := Fragment(original)
	if err != nil {
		t.Fatal(err)
	}
	if len(parts) != 3 {
		t.Fatalf("got %d fragments, want 3", len(parts))
	}
	var reassembler Reassembler
	var result Frame
	for i, part := range parts {
		encoded, err := part.MarshalBinary()
		if err != nil {
			t.Fatal(err)
		}
		if len(encoded) > MaxRecordSize {
			t.Fatal("oversized encoded record")
		}
		parsed, err := Parse(encoded)
		if err != nil {
			t.Fatal(err)
		}
		assembled, complete, err := reassembler.Push(parsed)
		if err != nil {
			t.Fatal(err)
		}
		if complete != (i == len(parts)-1) {
			t.Fatalf("unexpected completion at fragment %d", i)
		}
		if complete {
			result = assembled
		}
	}
	if result.StreamID != original.StreamID || !bytes.Equal(result.Payload, payload) {
		t.Fatal("reassembled frame differs")
	}
}

func TestVLESSAddresses(t *testing.T) {
	for _, host := range []string{"192.0.2.10", "2001:db8::1", "example.com"} {
		address := Address{Command: CommandTCP, Port: 443, Host: host}
		encoded, err := address.MarshalBinary()
		if err != nil {
			t.Fatal(err)
		}
		decoded, err := ParseAddress(encoded)
		if err != nil {
			t.Fatal(err)
		}
		if decoded.Host != host || decoded.Port != address.Port || decoded.Command != address.Command {
			t.Fatalf("address changed: %#v", decoded)
		}
	}
}

func TestUDPDatagramAndRawRequest(t *testing.T) {
	payload, err := EncodeUDPDatagram("example.com", 53, []byte("query"))
	if err != nil {
		t.Fatal(err)
	}
	address, data, err := DecodeUDPDatagram(payload)
	if err != nil || address.Host != "example.com" || string(data) != "query" {
		t.Fatalf("UDP association failed: %#v %q %v", address, data, err)
	}
	uuid, _ := UUIDFromString("3b24f3d0-0e5a-4d1c-b36b-3ea2f2f849d4")
	raw := RawRequest{UUID: uuid, Address: Address{Command: CommandTCP, Port: 443, Host: "example.com"}}
	encoded, _ := raw.MarshalBinary()
	decoded, err := ParseRawRequest(encoded)
	if err != nil || decoded.UUID != uuid || decoded.Address.Host != raw.Address.Host {
		t.Fatalf("VLESS raw round trip failed: %v", err)
	}
}

func TestConnConcurrentWritesPreserveNonceOrder(t *testing.T) {
	key := bytes.Repeat([]byte{0x11}, swcrypto.KeySize)
	iv := bytes.Repeat([]byte{0x22}, swcrypto.IVSize)
	sender, _ := swcrypto.NewRecordCipher(key, iv)
	receiver, _ := swcrypto.NewRecordCipher(key, iv)
	var wire bytes.Buffer
	conn, err := NewConn(&wire, sender, receiver)
	if err != nil {
		t.Fatal(err)
	}
	const count = 64
	var wg sync.WaitGroup
	errs := make(chan error, count)
	for i := 0; i < count; i++ {
		wg.Add(1)
		go func(value byte) {
			defer wg.Done()
			if err := conn.WriteFrame(Frame{Type: DATA, StreamID: uint32(value + 1), Payload: []byte{value}}); err != nil {
				errs <- err
			}
		}(byte(i))
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	seen := make(map[uint32]bool, count)
	for i := 0; i < count; i++ {
		f, err := conn.ReadFrame()
		if err != nil {
			t.Fatalf("record %d arrived out of nonce order: %v", i, err)
		}
		seen[f.StreamID] = true
	}
	if len(seen) != count {
		t.Fatalf("received %d distinct records, want %d", len(seen), count)
	}
}
