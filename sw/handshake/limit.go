package handshake

import (
	"sync"
	"time"
)

type ipBucket struct {
	tokens float64
	last   time.Time
}

// IPHandshakeLimiter is a per-IP token bucket with a one-second refill rate.
type IPHandshakeLimiter struct {
	mu      sync.Mutex
	rate    float64
	buckets map[string]*ipBucket
	lastGC  time.Time
	Now     func() time.Time
}

func NewIPHandshakeLimiter(perSecond int) *IPHandshakeLimiter {
	if perSecond < 1 {
		perSecond = 1
	}
	return &IPHandshakeLimiter{rate: float64(perSecond), buckets: make(map[string]*ipBucket)}
}

// Allow consumes one handshake token. Callers must silently close on false.
func (l *IPHandshakeLimiter) Allow(ip string) bool {
	if l == nil {
		return true
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	if l.Now != nil {
		now = l.Now()
	}
	if l.lastGC.IsZero() || now.Sub(l.lastGC) >= 5*time.Minute {
		for key, bucket := range l.buckets {
			if now.Sub(bucket.last) >= 10*time.Minute {
				delete(l.buckets, key)
			}
		}
		l.lastGC = now
	}
	bucket := l.buckets[ip]
	if bucket == nil {
		bucket = &ipBucket{tokens: l.rate, last: now}
		l.buckets[ip] = bucket
	}
	elapsed := now.Sub(bucket.last).Seconds()
	if elapsed > 0 {
		bucket.tokens += elapsed * l.rate
		if bucket.tokens > l.rate {
			bucket.tokens = l.rate
		}
		bucket.last = now
	}
	if bucket.tokens < 1 {
		return false
	}
	bucket.tokens--
	return true
}
