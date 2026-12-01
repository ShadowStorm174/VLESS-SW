package shaping

import (
	"testing"
	"time"

	"vless-sw/sw/frame"
)

func TestVideoCoverBurst(t *testing.T) {
	next := &recordingConn{writes: make(chan frame.Frame, 1024)}
	conn := &Conn{
		next:          next,
		padder:        Padder{Mode: "constant", Max: 128},
		cover:         "aggressive",
		heavyProfile:  "video",
		done:          make(chan struct{}),
		coverIdle:     time.Millisecond,
		coverTick:     time.Millisecond,
		videoBurstMin: 1000,
		videoBurstMax: 2000,
		videoPauseMin: time.Hour,
		videoPauseMax: time.Hour,
	}
	conn.last.Store(time.Now().Add(-time.Second).UnixNano())
	conn.wg.Add(1)
	go conn.coverLoop()
	total := 0
	for total < 1000 {
		select {
		case f := <-next.writes:
			if f.Type != frame.PADDING {
				t.Fatalf("video cover type = %v", f.Type)
			}
			total += frame.HeaderSize + len(f.Payload) + len(f.Padding)
		case <-time.After(time.Second):
			t.Fatal("video cover burst did not start")
		}
	}
	_ = conn.Close()
	if total < 1000 || total > 2000 {
		t.Fatalf("video burst = %d bytes, want 1000..2000", total)
	}
}
