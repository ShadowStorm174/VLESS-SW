package frame

import (
	"bytes"
	"sync"
	"testing"

	swcrypto "vless-sw/sw/crypto"
)

type countingWire struct {
	mu     sync.Mutex
	data   bytes.Buffer
	writes int
}

func (w *countingWire) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.writes++
	return w.data.Write(p)
}
func (w *countingWire) Read(p []byte) (int, error) { return w.data.Read(p) }

func TestWriteFramesUsesOneTransportWrite(t *testing.T) {
	key := bytes.Repeat([]byte{0x11}, swcrypto.KeySize)
	iv := bytes.Repeat([]byte{0x22}, swcrypto.IVSize)
	sender, _ := swcrypto.NewRecordCipher(key, iv)
	receiver, _ := swcrypto.NewRecordCipher(key, iv)
	wire := &countingWire{}
	conn, _ := NewConn(wire, sender, receiver)
	if err := conn.WriteFrames([]Frame{{Type: PING}, {Type: PADDING, Padding: []byte{1, 2}}}); err != nil {
		t.Fatal(err)
	}
	if wire.writes != 1 {
		t.Fatalf("transport writes = %d, want 1", wire.writes)
	}
	first, err := conn.ReadFrame()
	if err != nil || first.Type != PING {
		t.Fatalf("first frame = %#v, %v", first, err)
	}
	second, err := conn.ReadFrame()
	if err != nil || second.Type != PADDING || !bytes.Equal(second.Padding, []byte{1, 2}) {
		t.Fatalf("second frame = %#v, %v", second, err)
	}
}
