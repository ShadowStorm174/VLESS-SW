package shaping

import (
	"errors"
	"sync"
	"testing"

	"vless-sw/sw/frame"
)

func TestAdaptivePaddingSizeClasses(t *testing.T) {
	for i := 0; i < 100; i++ {
		f, err := (Padder{Mode: "adaptive"}).Pad(frame.Frame{Type: frame.DATA, StreamID: 1, Payload: []byte("test")})
		if err != nil {
			t.Fatal(err)
		}
		size := frame.HeaderSize + len(f.Payload) + len(f.Padding)
		if size != 1400 && size != 4096 && size != frame.MaxRecordSize {
			t.Fatalf("unexpected padded size %d", size)
		}
		if _, err := f.MarshalBinary(); err != nil {
			t.Fatal(err)
		}
	}
}

func TestPaddingOffAndDatagramLimit(t *testing.T) {
	original := frame.Frame{Type: frame.DATA, Payload: []byte("unchanged")}
	off, _ := (Padder{Mode: "off"}).Pad(original)
	if len(off.Padding) != 0 {
		t.Fatal("off mode added padding")
	}
	limited, err := (Padder{Mode: "constant", Max: frame.MaxDatagramPlaintext}).Pad(original)
	if err != nil {
		t.Fatal(err)
	}
	if size := frame.HeaderSize + len(limited.Payload) + len(limited.Padding); size != frame.MaxDatagramPlaintext {
		t.Fatalf("datagram padded size = %d", size)
	}
}

type recordingConn struct {
	mu     sync.Mutex
	writes chan frame.Frame
	closed bool
}

func (r *recordingConn) WriteFrame(f frame.Frame) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return errors.New("closed")
	}
	r.writes <- f
	return nil
}
func (r *recordingConn) ReadFrame() (frame.Frame, error) {
	return frame.Frame{}, errors.New("not used")
}
func (r *recordingConn) Close() error {
	r.mu.Lock()
	r.closed = true
	r.mu.Unlock()
	return nil
}
