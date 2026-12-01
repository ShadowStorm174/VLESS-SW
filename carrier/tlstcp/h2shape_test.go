package tlstcp

import (
	"bytes"
	"io"
	"testing"
	"time"
)

type h2RecordingWriter struct {
	chunks  [][]byte
	flushes int
}

func (w *h2RecordingWriter) Write(p []byte) (int, error) {
	w.chunks = append(w.chunks, append([]byte(nil), p...))
	return len(p), nil
}

func TestH2WriterFragmentsAndFlushes(t *testing.T) {
	output := &h2RecordingWriter{}
	writer := NewH2Writer(output, func() { output.flushes++ }, false)
	message := bytes.Repeat([]byte("h2-fragment-"), 2000)
	n, err := writer.Write(message)
	if err != nil || n != len(message) {
		t.Fatalf("Write = %d, %v", n, err)
	}
	if len(output.chunks) < 2 || output.flushes != len(output.chunks) {
		t.Fatalf("chunks=%d flushes=%d", len(output.chunks), output.flushes)
	}
	var joined []byte
	for _, chunk := range output.chunks {
		if len(chunk) == 0 || len(chunk) > frameMax {
			t.Fatalf("invalid DATA write size %d", len(chunk))
		}
		joined = append(joined, chunk...)
	}
	if !bytes.Equal(joined, message) {
		t.Fatal("fragmentation changed the byte stream")
	}
}

func TestH2WriterSlowDelay(t *testing.T) {
	output := &h2RecordingWriter{}
	writer := NewH2Writer(output, nil, true)
	writer.rand = bytes.NewReader(make([]byte, 16))
	var delays []time.Duration
	writer.after = func(delay time.Duration) { delays = append(delays, delay) }
	if _, err := writer.Write([]byte("sixteen-byte-msg")); err != nil {
		t.Fatal(err)
	}
	if len(delays) != 1 || delays[0] != 5*time.Millisecond {
		t.Fatalf("slow delays = %v", delays)
	}
}

func TestH2WriterPropagatesShortWrites(t *testing.T) {
	writer := NewH2Writer(io.Discard, nil, false)
	writer.rand = bytes.NewReader(make([]byte, 8))
	if n, err := writer.Write([]byte("payload")); err != nil || n != 7 {
		t.Fatalf("Write = %d, %v", n, err)
	}
}
