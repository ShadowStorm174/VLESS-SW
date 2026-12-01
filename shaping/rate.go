package shaping

import (
	"errors"
	"sync"
	"time"

	"vless-sw/sw/frame"
)

// RateConn limits authenticated application bytes independently per direction.
// Padding is included because it consumes the same per-user network allowance.
type RateConn struct {
	next      FrameConn
	send      *bytePacer
	receive   *bytePacer
	done      chan struct{}
	closeOnce sync.Once
}

func WrapRate(next FrameConn, bitsPerSecond int64) (*RateConn, error) {
	if next == nil {
		return nil, errors.New("nil frame connection")
	}
	if bitsPerSecond <= 0 {
		return nil, errors.New("rate must be positive")
	}
	bytesPerSecond := float64(bitsPerSecond) / 8
	return &RateConn{
		next:    next,
		send:    newBytePacer(bytesPerSecond),
		receive: newBytePacer(bytesPerSecond),
		done:    make(chan struct{}),
	}, nil
}

func (c *RateConn) WriteFrame(f frame.Frame) error {
	if err := c.send.wait(frame.HeaderSize+len(f.Payload)+len(f.Padding), c.done); err != nil {
		return err
	}
	return c.next.WriteFrame(f)
}

func (c *RateConn) ReadFrame() (frame.Frame, error) {
	f, err := c.next.ReadFrame()
	if err != nil {
		return f, err
	}
	if err := c.receive.wait(frame.HeaderSize+len(f.Payload)+len(f.Padding), c.done); err != nil {
		return frame.Frame{}, err
	}
	return f, nil
}

func (c *RateConn) MaxPlaintextSize() int {
	if limited, ok := c.next.(interface{ MaxPlaintextSize() int }); ok {
		return limited.MaxPlaintextSize()
	}
	return 0
}

func (c *RateConn) Close() error {
	var err error
	c.closeOnce.Do(func() {
		close(c.done)
		err = c.next.Close()
	})
	return err
}

type bytePacer struct {
	mu    sync.Mutex
	rate  float64
	next  time.Time
	Now   func() time.Time
	after func(time.Duration) <-chan time.Time
}

func newBytePacer(bytesPerSecond float64) *bytePacer {
	return &bytePacer{rate: bytesPerSecond, after: time.After}
}

// wait reserves a transmission slot so concurrent writers cannot exceed the cap.
func (p *bytePacer) wait(bytes int, done <-chan struct{}) error {
	p.mu.Lock()
	now := time.Now()
	if p.Now != nil {
		now = p.Now()
	}
	start := p.next
	if start.Before(now) {
		start = now
	}
	p.next = start.Add(time.Duration(float64(bytes) / p.rate * float64(time.Second)))
	delay := start.Sub(now)
	after := p.after
	p.mu.Unlock()
	if delay <= 0 {
		select {
		case <-done:
			return errors.New("rate-limited connection closed")
		default:
			return nil
		}
	}
	select {
	case <-after(delay):
		return nil
	case <-done:
		return errors.New("rate-limited connection closed")
	}
}
