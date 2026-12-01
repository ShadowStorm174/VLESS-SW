package shaping

import (
	"testing"
	"time"
)

func TestBytePacerReservesSequentialSlots(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	pacer := newBytePacer(8000)
	pacer.Now = func() time.Time { return now }
	var delays []time.Duration
	pacer.after = func(delay time.Duration) <-chan time.Time {
		delays = append(delays, delay)
		channel := make(chan time.Time, 1)
		channel <- now.Add(delay)
		return channel
	}
	done := make(chan struct{})
	if err := pacer.wait(8000, done); err != nil {
		t.Fatal(err)
	}
	if err := pacer.wait(4000, done); err != nil {
		t.Fatal(err)
	}
	if len(delays) != 1 || delays[0] != time.Second {
		t.Fatalf("reservation delays = %v, want [1s]", delays)
	}
}
