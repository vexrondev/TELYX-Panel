package core

import (
	"crypto/sha256"
	"sync"
	"time"
)

const (
	replayCapacity = 16384
	replayLifetime = 2 * time.Minute
)

type replayEntry struct {
	fingerprint [32]byte
	expires     time.Time
}

type replayCache struct {
	mu      sync.Mutex
	entries map[[32]byte]time.Time
	order   []replayEntry
	next    int
}

func newReplayCache() *replayCache {
	return &replayCache{
		entries: make(map[[32]byte]time.Time, replayCapacity),
		order:   make([]replayEntry, replayCapacity),
	}
}

func (r *replayCache) repeated(header *[handshakeSize]byte) bool {
	// Ignore random header bytes outside the key/IV pair. They do not affect
	// the cipher streams and must not defeat repeated-handshake detection.
	fingerprint := sha256.Sum256(header[8:56])
	now := time.Now()
	r.mu.Lock()
	defer r.mu.Unlock()

	if r.entries[fingerprint].After(now) {
		return true
	}
	old := r.order[r.next]
	if current, ok := r.entries[old.fingerprint]; ok && current.Equal(old.expires) {
		delete(r.entries, old.fingerprint)
	}
	expires := now.Add(replayLifetime)
	r.entries[fingerprint] = expires
	r.order[r.next] = replayEntry{fingerprint: fingerprint, expires: expires}
	r.next = (r.next + 1) % len(r.order)
	return false
}
