package shaping

import (
	"errors"
	"sync"
	"sync/atomic"
	"time"

	"vless-sw/config"
	"vless-sw/sw/frame"
)

// FrameConn is the transport-independent SW record interface.
type FrameConn interface {
	WriteFrame(frame.Frame) error
	ReadFrame() (frame.Frame, error)
	Close() error
}

// Conn shapes writes and emits keepalive/cover records in both directions.
type Conn struct {
	next         FrameConn
	padder       Padder
	cover        string
	heavyProfile string
	jitter       time.Duration
	last         atomic.Int64
	sent         atomic.Uint64
	received     atomic.Uint64
	done         chan struct{}
	closeOnce    sync.Once
	wg           sync.WaitGroup

	keepaliveMin  time.Duration
	keepaliveMax  time.Duration
	coverIdle     time.Duration
	coverTick     time.Duration
	videoBurstMin int64
	videoBurstMax int64
	videoPauseMin time.Duration
	videoPauseMax time.Duration
}

func Wrap(next FrameConn, cfg config.Shaping) (*Conn, error) {
	if next == nil {
		return nil, errors.New("nil frame connection")
	}
	if cfg.Padding == "" {
		cfg.Padding = "adaptive"
	}
	if cfg.Cover == "" {
		cfg.Cover = "lite"
	}
	if cfg.Padding != "adaptive" && cfg.Padding != "constant" && cfg.Padding != "off" {
		return nil, errors.New("invalid padding mode")
	}
	if cfg.Cover != "lite" && cfg.Cover != "aggressive" && cfg.Cover != "off" {
		return nil, errors.New("invalid cover mode")
	}
	if cfg.HeavyProfile != "" && cfg.HeavyProfile != "video" {
		return nil, errors.New("invalid heavy profile")
	}
	if _, ok := next.(interface{ WriteFrames([]frame.Frame) error }); ok {
		batched, err := NewBatchConn(next, 2*time.Millisecond, 8)
		if err != nil {
			return nil, err
		}
		next = batched
	}
	if cfg.RateCap != "" {
		rate, err := config.ParseBitRate(cfg.RateCap)
		if err != nil {
			return nil, err
		}
		limited, err := WrapRate(next, rate)
		if err != nil {
			return nil, err
		}
		next = limited
	}
	c := &Conn{
		next:          next,
		padder:        Padder{Mode: cfg.Padding},
		cover:         cfg.Cover,
		heavyProfile:  cfg.HeavyProfile,
		jitter:        20 * time.Millisecond,
		done:          make(chan struct{}),
		keepaliveMin:  15 * time.Second,
		keepaliveMax:  45 * time.Second,
		coverIdle:     60 * time.Second,
		coverTick:     5 * time.Second,
		videoBurstMin: 2 * 1024 * 1024,
		videoBurstMax: 10 * 1024 * 1024,
		videoPauseMin: 5 * time.Second,
		videoPauseMax: 20 * time.Second,
	}
	if limited, ok := next.(interface{ MaxPlaintextSize() int }); ok {
		c.padder.Max = limited.MaxPlaintextSize()
	}
	if cfg.Cover == "aggressive" {
		c.coverIdle = 2 * time.Second
		c.coverTick = time.Second
	}
	c.last.Store(time.Now().UnixNano())
	c.wg.Add(1)
	go c.keepaliveLoop()
	if cfg.Cover != "off" {
		c.wg.Add(1)
		go c.coverLoop()
	}
	return c, nil
}

func (c *Conn) WriteFrame(f frame.Frame) error {
	shaped, err := c.padder.Pad(f)
	if err != nil {
		return err
	}
	if f.Type == frame.DATA || f.Type == frame.UDP_DATAGRAM {
		if err := c.sleepRandom(c.jitter); err != nil {
			return err
		}
	}
	if err := c.next.WriteFrame(shaped); err != nil {
		return err
	}
	c.sent.Add(recordSize(shaped))
	c.last.Store(time.Now().UnixNano())
	return c.balanceDirections()
}

func (c *Conn) ReadFrame() (frame.Frame, error) {
	f, err := c.next.ReadFrame()
	if err != nil {
		return f, err
	}
	c.received.Add(recordSize(f))
	c.last.Store(time.Now().UnixNano())
	if err := c.balanceDirections(); err != nil {
		return frame.Frame{}, err
	}
	return f, nil
}

func (c *Conn) balanceDirections() error {
	for {
		sent, received := c.sent.Load(), c.received.Load()
		if received <= sent || received-sent <= frame.HeaderSize {
			return nil
		}
		target := received - sent
		maximum := uint64(frame.MaxRecordSize)
		if c.padder.Max > 0 && uint64(c.padder.Max) < maximum {
			maximum = uint64(c.padder.Max)
		}
		if target > maximum {
			target = maximum
		}
		padder := Padder{Mode: "constant", Max: int(target)}
		f, err := padder.Pad(frame.Frame{Type: frame.PADDING})
		if err != nil {
			return err
		}
		if err := c.next.WriteFrame(f); err != nil {
			return err
		}
		c.sent.Add(recordSize(f))
		c.last.Store(time.Now().UnixNano())
	}
}

func recordSize(f frame.Frame) uint64 {
	return uint64(frame.HeaderSize + len(f.Payload) + len(f.Padding))
}

func (c *Conn) Close() error {
	var err error
	c.closeOnce.Do(func() {
		close(c.done)
		err = c.next.Close()
		c.wg.Wait()
	})
	return err
}

func (c *Conn) keepaliveLoop() {
	defer c.wg.Done()
	for {
		delay, err := randomDuration(c.keepaliveMin, c.keepaliveMax)
		if err != nil {
			return
		}
		timer := time.NewTimer(delay)
		select {
		case <-timer.C:
			ping := frame.Frame{Type: frame.PING}
			if err := c.next.WriteFrame(ping); err != nil {
				return
			}
			c.sent.Add(recordSize(ping))
		case <-c.done:
			timer.Stop()
			return
		}
	}
}

func (c *Conn) coverLoop() {
	defer c.wg.Done()
	if c.heavyProfile == "video" {
		c.videoCoverLoop()
		return
	}
	ticker := time.NewTicker(c.coverTick)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			idle := time.Since(time.Unix(0, c.last.Load()))
			if idle < c.coverIdle {
				continue
			}
			if c.cover == "lite" {
				choice, err := randomByte()
				if err != nil || choice&1 == 0 {
					continue
				}
			}
			f, err := c.padder.Pad(frame.Frame{Type: frame.PADDING})
			if err != nil {
				return
			}
			if err := c.next.WriteFrame(f); err != nil {
				return
			}
			c.sent.Add(recordSize(f))
			c.last.Store(time.Now().UnixNano())
		case <-c.done:
			return
		}
	}
}

func (c *Conn) videoCoverLoop() {
	pause := c.coverIdle
	for {
		timer := time.NewTimer(pause)
		select {
		case <-timer.C:
		case <-c.done:
			timer.Stop()
			return
		}
		if time.Since(time.Unix(0, c.last.Load())) < c.coverIdle {
			pause = c.coverTick
			continue
		}
		burst, err := randomInt64(c.videoBurstMin, c.videoBurstMax)
		if err != nil {
			return
		}
		padder := c.padder
		padder.Mode = "constant"
		var sent int64
		for sent < burst {
			f, err := padder.Pad(frame.Frame{Type: frame.PADDING})
			if err != nil {
				return
			}
			if err := c.next.WriteFrame(f); err != nil {
				return
			}
			sent += int64(frame.HeaderSize + len(f.Payload) + len(f.Padding))
			c.sent.Add(recordSize(f))
			c.last.Store(time.Now().UnixNano())
			select {
			case <-c.done:
				return
			default:
			}
		}
		pause, err = randomDuration(c.videoPauseMin, c.videoPauseMax)
		if err != nil {
			return
		}
	}
}

func (c *Conn) sleepRandom(maximum time.Duration) error {
	if maximum <= 0 {
		return nil
	}
	value, err := randomUint64()
	if err != nil {
		return err
	}
	delay := time.Duration(value % uint64(maximum+1))
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-timer.C:
		return nil
	case <-c.done:
		return errors.New("shaping connection closed")
	}
}

func randomDuration(minimum, maximum time.Duration) (time.Duration, error) {
	if maximum <= minimum {
		return minimum, nil
	}
	value, err := randomUint64()
	if err != nil {
		return 0, err
	}
	span := uint64(maximum - minimum + 1)
	return minimum + time.Duration(value%span), nil
}

func randomInt64(minimum, maximum int64) (int64, error) {
	if maximum <= minimum {
		return minimum, nil
	}
	value, err := randomUint64()
	if err != nil {
		return 0, err
	}
	return minimum + int64(value%uint64(maximum-minimum+1)), nil
}
