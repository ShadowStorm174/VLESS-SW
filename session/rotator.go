// Package session manages the lifetime of an established SW client tunnel.
package session

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"sync"
	"time"

	"vless-sw/sw/frame"
	"vless-sw/sw/mux"
)

var ErrUnavailable = errors.New("SW tunnel is rotating or closed")

// Tunnel is the client-side interface consumed by the local SOCKS5 server.
type Tunnel interface {
	Open(frame.Address) (*mux.Stream, error)
	Close() error
}

type Connector func(context.Context) (Tunnel, error)

// Rotator closes the old tunnel and sequentially establishes a fresh one.
// Existing logical streams are intentionally terminated with their old tunnel.
type Rotator struct {
	ctx     context.Context
	cancel  context.CancelFunc
	connect Connector
	min     time.Duration
	max     time.Duration

	mu      sync.Mutex
	current Tunnel
	wg      sync.WaitGroup
}

func NewRotator(ctx context.Context, initial Tunnel, connect Connector, minimum, maximum time.Duration) (*Rotator, error) {
	if initial == nil || connect == nil {
		return nil, errors.New("initial tunnel and connector are required")
	}
	if minimum <= 0 || maximum < minimum {
		return nil, errors.New("invalid session rotation range")
	}
	rotationContext, cancel := context.WithCancel(ctx)
	r := &Rotator{ctx: rotationContext, cancel: cancel, connect: connect, min: minimum, max: maximum, current: initial}
	r.wg.Add(1)
	go r.loop()
	return r, nil
}

func (r *Rotator) Open(address frame.Address) (*mux.Stream, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.current == nil {
		return nil, ErrUnavailable
	}
	return r.current.Open(address)
}

// OpenRaw forwards VLESS_RAW requests when the active carrier supports them.
func (r *Rotator) OpenRaw(request frame.RawRequest) (*mux.Stream, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.current == nil {
		return nil, ErrUnavailable
	}
	current, ok := r.current.(interface {
		OpenRaw(frame.RawRequest) (*mux.Stream, error)
	})
	if !ok {
		return nil, errors.New("active SW tunnel does not support VLESS_RAW")
	}
	return current.OpenRaw(request)
}

func (r *Rotator) Close() error {
	r.cancel()
	r.mu.Lock()
	current := r.current
	r.current = nil
	var err error
	if current != nil {
		err = current.Close()
	}
	r.mu.Unlock()
	r.wg.Wait()
	return err
}

func (r *Rotator) loop() {
	defer r.wg.Done()
	for {
		delay, err := randomDuration(r.min, r.max)
		if err != nil {
			return
		}
		timer := time.NewTimer(delay)
		select {
		case <-timer.C:
			r.rotate()
		case <-r.ctx.Done():
			timer.Stop()
			return
		}
	}
}

func (r *Rotator) rotate() {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.ctx.Err() != nil {
		return
	}
	old := r.current
	r.current = nil
	if old != nil {
		_ = old.Close()
	}
	for r.ctx.Err() == nil {
		next, err := r.connect(r.ctx)
		if err == nil {
			r.current = next
			return
		}
		timer := time.NewTimer(time.Second)
		select {
		case <-timer.C:
		case <-r.ctx.Done():
			timer.Stop()
			return
		}
	}
}

func randomDuration(minimum, maximum time.Duration) (time.Duration, error) {
	if maximum == minimum {
		return minimum, nil
	}
	var data [8]byte
	if _, err := rand.Read(data[:]); err != nil {
		return 0, err
	}
	span := uint64(maximum-minimum) + 1
	return minimum + time.Duration(binary.BigEndian.Uint64(data[:])%span), nil
}
