package mux

import "sync"

// StreamQuota accounts for active streams across all tunnels of each user.
type StreamQuota struct {
	mu     sync.Mutex
	active map[[8]byte]int
}

func NewStreamQuota() *StreamQuota {
	return &StreamQuota{active: make(map[[8]byte]int)}
}

func (q *StreamQuota) Acquire(user [8]byte, maximum int) bool {
	if q == nil {
		return true
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.active[user] >= maximum {
		return false
	}
	q.active[user]++
	return true
}

func (q *StreamQuota) Release(user [8]byte) {
	if q == nil {
		return
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.active[user] <= 1 {
		delete(q.active, user)
		return
	}
	q.active[user]--
}

func (q *StreamQuota) Active(user [8]byte) int {
	if q == nil {
		return 0
	}
	q.mu.Lock()
	count := q.active[user]
	q.mu.Unlock()
	return count
}
