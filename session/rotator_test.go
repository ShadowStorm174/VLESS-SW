package session

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"vless-sw/sw/frame"
	"vless-sw/sw/mux"
)

type fakeTunnel struct {
	closed  atomic.Bool
	onClose func()
}

func (f *fakeTunnel) Open(frame.Address) (*mux.Stream, error) {
	if f.closed.Load() {
		return nil, errors.New("closed")
	}
	return nil, nil
}

func (f *fakeTunnel) Close() error {
	if f.closed.CompareAndSwap(false, true) && f.onClose != nil {
		f.onClose()
	}
	return nil
}

func TestRotatorClosesBeforeReconnect(t *testing.T) {
	first := &fakeTunnel{}
	second := &fakeTunnel{}
	connected := make(chan struct{}, 1)
	connector := func(context.Context) (Tunnel, error) {
		if !first.closed.Load() {
			t.Error("new handshake started before the old tunnel closed")
		}
		connected <- struct{}{}
		return second, nil
	}
	rotator, err := NewRotator(context.Background(), first, connector, 5*time.Millisecond, 5*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-connected:
	case <-time.After(time.Second):
		t.Fatal("session did not rotate")
	}
	deadline := time.Now().Add(time.Second)
	for {
		_, err := rotator.Open(frame.Address{})
		if err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("rotated tunnel did not become available")
		}
		time.Sleep(time.Millisecond)
	}
	if err := rotator.Close(); err != nil {
		t.Fatal(err)
	}
	if !second.closed.Load() {
		t.Fatal("active replacement tunnel was not closed")
	}
}

func TestRandomDurationBounds(t *testing.T) {
	for i := 0; i < 100; i++ {
		value, err := randomDuration(2*time.Minute, 10*time.Minute)
		if err != nil || value < 2*time.Minute || value > 10*time.Minute {
			t.Fatalf("duration %v outside bounds: %v", value, err)
		}
	}
}
