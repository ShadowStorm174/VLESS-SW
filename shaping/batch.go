package shaping

import (
	"errors"
	"sync"
	"time"

	"vless-sw/sw/frame"
)

var ErrBatchClosed = errors.New("batching connection closed")

type batchRequest struct {
	frame  frame.Frame
	result chan error
}

// BatchConn coalesces concurrent records for transports supporting WriteFrames.
type BatchConn struct {
	next      FrameConn
	requests  chan batchRequest
	closing   chan struct{}
	loopDone  chan struct{}
	maxWait   time.Duration
	maxBatch  int
	closeOnce sync.Once
}

func NewBatchConn(next FrameConn, maxWait time.Duration, maxBatch int) (*BatchConn, error) {
	if next == nil {
		return nil, errors.New("nil frame connection")
	}
	if maxWait <= 0 {
		maxWait = 2 * time.Millisecond
	}
	if maxBatch < 2 {
		maxBatch = 8
	}
	c := &BatchConn{
		next: next, requests: make(chan batchRequest), closing: make(chan struct{}),
		loopDone: make(chan struct{}), maxWait: maxWait, maxBatch: maxBatch,
	}
	go c.loop()
	return c, nil
}

func (c *BatchConn) WriteFrame(f frame.Frame) error {
	request := batchRequest{frame: f, result: make(chan error, 1)}
	select {
	case c.requests <- request:
	case <-c.closing:
		return ErrBatchClosed
	case <-c.loopDone:
		return ErrBatchClosed
	}
	select {
	case err := <-request.result:
		return err
	case <-c.loopDone:
		return ErrBatchClosed
	}
}

func (c *BatchConn) ReadFrame() (frame.Frame, error) { return c.next.ReadFrame() }

func (c *BatchConn) MaxPlaintextSize() int {
	if limited, ok := c.next.(interface{ MaxPlaintextSize() int }); ok {
		return limited.MaxPlaintextSize()
	}
	return 0
}

func (c *BatchConn) Close() error {
	var err error
	c.closeOnce.Do(func() {
		close(c.closing)
		err = c.next.Close()
		<-c.loopDone
	})
	return err
}

func (c *BatchConn) loop() {
	defer close(c.loopDone)
	var pending []batchRequest
	for {
		if len(pending) == 0 {
			select {
			case request := <-c.requests:
				pending = append(pending, request)
				continue
			case <-c.closing:
				return
			}
		}
		timer := time.NewTimer(c.maxWait)
		flush := false
		for !flush {
			select {
			case request := <-c.requests:
				pending = append(pending, request)
				flush = len(pending) >= c.maxBatch
			case <-timer.C:
				flush = true
			case <-c.closing:
				flush = true
			}
		}
		if !timer.Stop() {
			select {
			case <-timer.C:
			default:
			}
		}
		if err := c.flush(pending); err != nil {
			return
		}
		pending = nil
		select {
		case <-c.closing:
			return
		default:
		}
	}
}

func (c *BatchConn) flush(pending []batchRequest) error {
	frames := make([]frame.Frame, len(pending))
	for i := range pending {
		frames[i] = pending[i].frame
	}
	var err error
	if batch, ok := c.next.(interface{ WriteFrames([]frame.Frame) error }); ok {
		err = batch.WriteFrames(frames)
	} else {
		for _, f := range frames {
			if err = c.next.WriteFrame(f); err != nil {
				break
			}
		}
	}
	for _, request := range pending {
		request.result <- err
	}
	return err
}
