package frame

import (
	"bytes"
	"context"
	"testing"

	swcrypto "vless-sw/sw/crypto"
)

type fakeDatagramTransport struct {
	incoming chan []byte
}

func (f *fakeDatagramTransport) SendDatagram(data []byte) error {
	f.incoming <- append([]byte(nil), data...)
	return nil
}

func (f *fakeDatagramTransport) ReceiveDatagram(ctx context.Context) ([]byte, error) {
	select {
	case data := <-f.incoming:
		return data, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func TestPacketConnSingleDatagramAndReplaySkip(t *testing.T) {
	transport := &fakeDatagramTransport{incoming: make(chan []byte, 4)}
	key := bytes.Repeat([]byte{0x31}, swcrypto.KeySize)
	iv := bytes.Repeat([]byte{0x32}, swcrypto.IVSize)
	sendCipher, _ := swcrypto.NewRecordCipher(key, iv)
	receiveCipher, _ := swcrypto.NewRecordCipher(key, iv)
	sender, _ := NewPacketConn(context.Background(), transport, sendCipher, receiveCipher)
	if err := sender.WriteFrame(Frame{Type: DATA, StreamID: 1, Payload: []byte("one")}); err != nil {
		t.Fatal(err)
	}
	first := <-transport.incoming
	if len(first) > MaxDatagramPlaintext+swcrypto.ExplicitNonceSize+16 {
		t.Fatal("record exceeds one datagram")
	}
	if err := sender.WriteFrame(Frame{Type: DATA, StreamID: 1, Payload: make([]byte, MaxDatagramPlaintext)}); err == nil {
		t.Fatal("oversized datagram frame was accepted")
	}
	transport.incoming <- first
	transport.incoming <- append([]byte(nil), first...) // Duplicate is ignored.
	if err := sender.WriteFrame(Frame{Type: DATA, StreamID: 2, Payload: []byte("two")}); err != nil {
		t.Fatal(err)
	}
	receiver, _ := NewPacketConn(context.Background(), transport, sendCipher, receiveCipher)
	if f, err := receiver.ReadFrame(); err != nil || f.StreamID != 1 {
		t.Fatalf("first frame: %#v %v", f, err)
	}
	if f, err := receiver.ReadFrame(); err != nil || f.StreamID != 2 {
		t.Fatalf("frame after duplicate: %#v %v", f, err)
	}
}
