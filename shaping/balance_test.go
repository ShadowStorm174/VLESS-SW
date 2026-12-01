package shaping

import (
	"testing"

	"vless-sw/sw/frame"
)

func TestDirectionBalanceCompensatesExactDeficit(t *testing.T) {
	next := &recordingConn{writes: make(chan frame.Frame, 8)}
	conn := &Conn{next: next, padder: Padder{Mode: "adaptive"}}
	conn.received.Store(33000)
	if err := conn.balanceDirections(); err != nil {
		t.Fatal(err)
	}
	if conn.sent.Load() != conn.received.Load() {
		t.Fatalf("sent=%d received=%d", conn.sent.Load(), conn.received.Load())
	}
	var padded uint64
	for len(next.writes) > 0 {
		f := <-next.writes
		if f.Type != frame.PADDING {
			t.Fatalf("balance record type = %v", f.Type)
		}
		padded += recordSize(f)
	}
	if padded != 33000 {
		t.Fatalf("padding total = %d, want 33000", padded)
	}
}

func TestDirectionBalanceDoesNotCompensateSurplus(t *testing.T) {
	next := &recordingConn{writes: make(chan frame.Frame, 1)}
	conn := &Conn{next: next}
	conn.sent.Store(1000)
	conn.received.Store(100)
	if err := conn.balanceDirections(); err != nil {
		t.Fatal(err)
	}
	if len(next.writes) != 0 {
		t.Fatal("padding was sent despite an outgoing surplus")
	}
}
