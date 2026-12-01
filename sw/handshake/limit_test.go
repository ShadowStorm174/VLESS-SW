package handshake

import (
	"testing"
	"time"
)

func TestIPHandshakeLimiterRefillsAndSeparatesAddresses(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	limiter := NewIPHandshakeLimiter(2)
	limiter.Now = func() time.Time { return now }
	if !limiter.Allow("192.0.2.1") || !limiter.Allow("192.0.2.1") {
		t.Fatal("initial burst rejected")
	}
	if limiter.Allow("192.0.2.1") {
		t.Fatal("rate overflow accepted")
	}
	if !limiter.Allow("192.0.2.2") {
		t.Fatal("another IP shares the first bucket")
	}
	now = now.Add(500 * time.Millisecond)
	if !limiter.Allow("192.0.2.1") {
		t.Fatal("token was not refilled")
	}
	if limiter.Allow("192.0.2.1") {
		t.Fatal("more than one token was refilled")
	}
}
