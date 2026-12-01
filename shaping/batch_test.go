package shaping

import (
	"errors"
	"sync"
	"testing"
	"time"

	"vless-sw/sw/frame"
)

type batchRecorder struct {
	batches chan []frame.Frame
}

func (r *batchRecorder) WriteFrame(f frame.Frame) error {
	return r.WriteFrames([]frame.Frame{f})
}
func (r *batchRecorder) WriteFrames(frames []frame.Frame) error {
	r.batches <- append([]frame.Frame(nil), frames...)
	return nil
}
func (r *batchRecorder) ReadFrame() (frame.Frame, error) { return frame.Frame{}, errors.New("unused") }
func (r *batchRecorder) Close() error                    { return nil }

func TestBatchConnCombinesConcurrentRecords(t *testing.T) {
	recorder := &batchRecorder{batches: make(chan []frame.Frame, 2)}
	conn, err := NewBatchConn(recorder, 50*time.Millisecond, 2)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	var wg sync.WaitGroup
	wg.Add(2)
	for i := 0; i < 2; i++ {
		go func(id uint32) {
			defer wg.Done()
			if err := conn.WriteFrame(frame.Frame{Type: frame.DATA, StreamID: id}); err != nil {
				t.Error(err)
			}
		}(uint32(i + 1))
	}
	select {
	case batch := <-recorder.batches:
		if len(batch) != 2 {
			t.Fatalf("batch size = %d, want 2", len(batch))
		}
	case <-time.After(time.Second):
		t.Fatal("records were not batched")
	}
	wg.Wait()
}

func TestBatchConnFlushesSingleRecordOnTimeout(t *testing.T) {
	recorder := &batchRecorder{batches: make(chan []frame.Frame, 1)}
	conn, _ := NewBatchConn(recorder, 5*time.Millisecond, 8)
	defer conn.Close()
	if err := conn.WriteFrame(frame.Frame{Type: frame.PING}); err != nil {
		t.Fatal(err)
	}
	select {
	case batch := <-recorder.batches:
		if len(batch) != 1 || batch[0].Type != frame.PING {
			t.Fatalf("unexpected batch %#v", batch)
		}
	default:
		t.Fatal("WriteFrame returned before its record was flushed")
	}
}
