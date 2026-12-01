package handshake

import (
	"container/list"
	"errors"
	"sync"
	"time"
)

const (
	DefaultReplayTTL         = 300 * time.Second
	DefaultReplayGCInterval  = 60 * time.Second
	DefaultReplayPerClient   = 256
	DefaultReplayGlobalLimit = 1_048_576
)

var ErrReplay = errors.New("SW handshake replay or replay-cache overflow")

type replayEntry struct {
	index  [8]byte
	nonce  [16]byte
	expiry time.Time
}

// ReplayCache stores fresh, authenticated client nonces. CheckAndAdd is atomic.
type ReplayCache struct {
	mu         sync.Mutex
	byClient   map[[8]byte]map[[16]byte]*list.Element
	oldest     *list.List
	ttl        time.Duration
	gcInterval time.Duration
	perClient  int
	globalMax  int
	lastGC     time.Time
	Now        func() time.Time
}

func NewReplayCache() *ReplayCache {
	return NewReplayCacheLimits(DefaultReplayPerClient, DefaultReplayGlobalLimit, DefaultReplayTTL, DefaultReplayGCInterval)
}

func NewReplayCacheLimits(perClient, globalMax int, ttl, gcInterval time.Duration) *ReplayCache {
	if perClient < 1 {
		perClient = DefaultReplayPerClient
	}
	if globalMax < 1 {
		globalMax = DefaultReplayGlobalLimit
	}
	if ttl <= 0 {
		ttl = DefaultReplayTTL
	}
	if gcInterval <= 0 {
		gcInterval = DefaultReplayGCInterval
	}
	return &ReplayCache{
		byClient:   make(map[[8]byte]map[[16]byte]*list.Element),
		oldest:     list.New(),
		ttl:        ttl,
		gcInterval: gcInterval,
		perClient:  perClient,
		globalMax:  globalMax,
	}
}

// CheckAndAdd returns false for a replay or when the per-client window is full.
// Unknown or unauthenticated handshakes must never be inserted into this cache.
func (c *ReplayCache) CheckAndAdd(index [8]byte, nonce [16]byte) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now()
	if c.Now != nil {
		now = c.Now()
	}
	if c.lastGC.IsZero() {
		c.lastGC = now
	} else if now.Sub(c.lastGC) >= c.gcInterval {
		c.gcLocked(now)
	}
	client := c.byClient[index]
	if existing := client[nonce]; existing != nil {
		entry := existing.Value.(*replayEntry)
		if entry.expiry.After(now) {
			return false
		}
		c.removeElement(client, existing)
	}
	if len(client) >= c.perClient {
		c.gcClientLocked(index, now)
		client = c.byClient[index]
		if len(client) >= c.perClient {
			return false
		}
	}
	for c.oldest.Len() >= c.globalMax {
		oldest := c.oldest.Front()
		entry := oldest.Value.(*replayEntry)
		c.removeElement(c.byClient[entry.index], oldest)
	}
	if client == nil {
		client = make(map[[16]byte]*list.Element)
		c.byClient[index] = client
	}
	entry := &replayEntry{index: index, nonce: nonce, expiry: now.Add(c.ttl)}
	client[nonce] = c.oldest.PushBack(entry)
	return true
}

func (c *ReplayCache) Len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.oldest.Len()
}

func (c *ReplayCache) LenFor(index [8]byte) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.byClient[index])
}

func (c *ReplayCache) gcLocked(now time.Time) {
	c.lastGC = now
	for element := c.oldest.Front(); element != nil; {
		next := element.Next()
		entry := element.Value.(*replayEntry)
		if !entry.expiry.After(now) {
			c.removeElement(c.byClient[entry.index], element)
		}
		element = next
	}
}

func (c *ReplayCache) gcClientLocked(index [8]byte, now time.Time) {
	client := c.byClient[index]
	for _, element := range client {
		if !element.Value.(*replayEntry).expiry.After(now) {
			c.removeElement(client, element)
		}
	}
}

func (c *ReplayCache) removeElement(client map[[16]byte]*list.Element, element *list.Element) {
	entry := element.Value.(*replayEntry)
	delete(client, entry.nonce)
	c.oldest.Remove(element)
	if len(client) == 0 {
		delete(c.byClient, entry.index)
	}
}
