//Copyright (c) 2026 Muhammed Ahmed

package store

import (
	"context"
	"errors"
	"sync"
	"time"
)

type entry struct {
	count   int
	resetAt time.Time
}

// sweepEvery is how often Allow removes expired keys. Without this, every
// distinct key would stay in memory forever.
const sweepEvery = time.Minute

// MemoryStore is an in-memory Store that is safe for concurrent use.
type MemoryStore struct {
	mu        sync.Mutex
	entries   map[string]entry
	now       func() time.Time
	lastSweep time.Time
}

// NewMemoryStore returns an empty MemoryStore.
func NewMemoryStore() *MemoryStore {
	return &MemoryStore{
		entries: make(map[string]entry),
		now:     time.Now,
	}
}

// Allow records one request for key and reports whether it is within limit.
// The window starts with the first request for the key and resets when it expires.
func (m *MemoryStore) Allow(_ context.Context, key string, limit int, window time.Duration) (Decision, error) {
	if limit <= 0 {
		return Decision{}, errors.New("limit must be greater than zero")
	}
	if window <= 0 {
		return Decision{}, errors.New("window must be greater than zero")
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	now := m.now()
	if now.Sub(m.lastSweep) >= sweepEvery {
		m.sweepLocked(now)
	}

	cur, ok := m.entries[key]
	if !ok || !now.Before(cur.resetAt) {
		cur = entry{count: 0, resetAt: now.Add(window)}
	}

	cur.count++
	m.entries[key] = cur

	remaining := limit - cur.count
	allowed := cur.count <= limit
	var retryAfter time.Duration
	if !allowed {
		remaining = 0
		retryAfter = max(0, cur.resetAt.Sub(now))
	}

	return Decision{
		Allowed:    allowed,
		Limit:      limit,
		Remaining:  remaining,
		ResetAt:    cur.resetAt,
		RetryAfter: retryAfter,
	}, nil
}

// sweepLocked removes expired entries. It expects m.mu to be held.
func (m *MemoryStore) sweepLocked(now time.Time) {
	for key, e := range m.entries {
		if !now.Before(e.resetAt) {
			delete(m.entries, key)
		}
	}
	m.lastSweep = now
}

// Reset removes the count for key.
func (m *MemoryStore) Reset(_ context.Context, key string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.entries, key)
	return nil
}

// Close releases the stored counts. The store can still be used afterwards.
func (m *MemoryStore) Close() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	clear(m.entries)
	return nil
}
