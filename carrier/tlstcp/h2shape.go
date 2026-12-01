package tlstcp

import (
	"crypto/rand"
	"encoding/binary"
	"io"
	"time"
)

// H2Writer splits the ordered tunnel byte stream into browser-sized writes.
// HTTP/2 DATA boundaries remain semantically insignificant to the SW codec.
type H2Writer struct {
	writer io.Writer
	flush  func()
	slow   bool
	rand   io.Reader
	after  func(time.Duration)
}

func NewH2Writer(writer io.Writer, flush func(), slow bool) *H2Writer {
	if flush == nil {
		flush = func() {}
	}
	return &H2Writer{writer: writer, flush: flush, slow: slow, rand: rand.Reader, after: time.Sleep}
}

func (w *H2Writer) Write(p []byte) (int, error) {
	total := 0
	for len(p) > 0 {
		size, err := h2ChunkSize(w.rand, len(p))
		if err != nil {
			return total, err
		}
		if w.slow {
			delay, err := h2SlowDelay(w.rand)
			if err != nil {
				return total, err
			}
			if delay > 0 {
				w.after(delay)
			}
		}
		n, err := w.writer.Write(p[:size])
		total += n
		p = p[n:]
		if n > 0 {
			w.flush()
		}
		if err != nil {
			return total, err
		}
		if n == 0 {
			return total, io.ErrShortWrite
		}
	}
	return total, nil
}

func h2ChunkSize(random io.Reader, remaining int) (int, error) {
	var data [4]byte
	if _, err := io.ReadFull(random, data[:]); err != nil {
		return 0, err
	}
	choice := data[0]
	size := frameMax
	switch {
	case choice < 153: // 60%: 512..1400 bytes.
		size = 512 + int(binary.BigEndian.Uint16(data[2:4])%889)
	case choice < 230: // 30%: around 4 KiB.
		size = 4096
	}
	if size > remaining {
		size = remaining
	}
	return size, nil
}

const frameMax = 16384

func h2SlowDelay(random io.Reader) (time.Duration, error) {
	var data [2]byte
	if _, err := io.ReadFull(random, data[:]); err != nil {
		return 0, err
	}
	if data[0] >= 26 { // p_slow ~= 0.1.
		return 0, nil
	}
	return 5*time.Millisecond + time.Duration(data[1]%36)*time.Millisecond, nil
}
