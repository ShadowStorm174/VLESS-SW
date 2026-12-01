package handshake

import (
	"testing"
	"time"
)

func TestReplayCacheDuplicateTTLAndGarbageCollection(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	cache := NewReplayCacheLimits(2, 8, 300*time.Second, time.Minute)
	cache.Now = func() time.Time { return now }
	var index [8]byte
	index[0] = 1
	var nonce [16]byte
	nonce[0] = 1
	if !cache.CheckAndAdd(index, nonce) {
		t.Fatal("fresh nonce rejected")
	}
	if cache.CheckAndAdd(index, nonce) {
		t.Fatal("replay accepted")
	}
	var stale [16]byte
	stale[0] = 9
	if !cache.CheckAndAdd(index, stale) {
		t.Fatal("second fresh nonce rejected")
	}
	now = now.Add(301 * time.Second)
	if !cache.CheckAndAdd(index, nonce) {
		t.Fatal("expired nonce was not accepted again")
	}
	now = now.Add(61 * time.Second)
	nonce[0] = 2
	if !cache.CheckAndAdd(index, nonce) || cache.Len() != 2 {
		t.Fatalf("garbage collection left %d entries, want 2 active entries", cache.Len())
	}
}

func TestReplayCachePerClientLimitDoesNotAffectOthers(t *testing.T) {
	cache := NewReplayCacheLimits(2, 8, time.Hour, time.Hour)
	var first, second [8]byte
	first[0], second[0] = 1, 2
	for value := byte(1); value <= 2; value++ {
		var nonce [16]byte
		nonce[0] = value
		if !cache.CheckAndAdd(first, nonce) {
			t.Fatal("fresh nonce rejected")
		}
	}
	var overflow [16]byte
	overflow[0] = 3
	if cache.CheckAndAdd(first, overflow) {
		t.Fatal("per-client overflow accepted")
	}
	if !cache.CheckAndAdd(second, overflow) {
		t.Fatal("one client's overflow blocked another client")
	}
}

func TestReplayCacheGlobalEviction(t *testing.T) {
	cache := NewReplayCacheLimits(4, 2, time.Hour, time.Hour)
	var index [8]byte
	for value := byte(1); value <= 3; value++ {
		var nonce [16]byte
		nonce[0] = value
		if !cache.CheckAndAdd(index, nonce) {
			t.Fatal("fresh nonce rejected")
		}
	}
	var oldest, newest [16]byte
	oldest[0], newest[0] = 1, 3
	if !cache.CheckAndAdd(index, oldest) {
		t.Fatal("evicted oldest nonce was not accepted as fresh")
	}
	if cache.CheckAndAdd(index, newest) {
		t.Fatal("newest nonce should remain in the global window")
	}
}
