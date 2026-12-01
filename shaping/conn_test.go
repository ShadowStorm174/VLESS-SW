package shaping

import (
	"testing"
	"time"

	"vless-sw/sw/frame"
)

func TestKeepaliveAndCoverRecords(t *testing.T) {
	for _, test := range []struct {
		name  string
		typ   frame.Type
		start func(*Conn)
	}{
		{"keepalive", frame.PING, func(c *Conn) { c.wg.Add(1); go c.keepaliveLoop() }},
		{"cover", frame.PADDING, func(c *Conn) { c.wg.Add(1); go c.coverLoop() }},
	} {
		t.Run(test.name, func(t *testing.T) {
			next := &recordingConn{writes: make(chan frame.Frame, 1)}
			conn := &Conn{
				next:         next,
				padder:       Padder{Mode: "adaptive"},
				cover:        "aggressive",
				done:         make(chan struct{}),
				keepaliveMin: time.Millisecond,
				keepaliveMax: time.Millisecond,
				coverIdle:    time.Millisecond,
				coverTick:    time.Millisecond,
			}
			conn.last.Store(time.Now().Add(-time.Second).UnixNano())
			test.start(conn)
			select {
			case f := <-next.writes:
				if f.Type != test.typ {
					t.Fatalf("record type = %v, want %v", f.Type, test.typ)
				}
			case <-time.After(time.Second):
				t.Fatal("timed out waiting for automatic record")
			}
			_ = conn.Close()
		})
	}
}

func TestRandomDurationBounds(t *testing.T) {
	for i := 0; i < 100; i++ {
		value, err := randomDuration(15*time.Second, 45*time.Second)
		if err != nil || value < 15*time.Second || value > 45*time.Second {
			t.Fatalf("duration %v outside bounds: %v", value, err)
		}
	}
}
