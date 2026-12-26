//Copyright (c) 2026 Muhammed Ahmed

package store

import (
	"context"
	"sync"
	"time"
)

type entry struct {
	count   int
	resetAt time.Time
}

// MemoryStore is an in-memory Store that is safe for concurrent use.
type MemoryStore struct {
	mu      sync.Mutex
	entries map[string]entry
	now     func() time.Time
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
	m.mu.Lock()
	defer m.mu.Unlock()

	now := m.now()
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
		retryAfter = cur.resetAt.Sub(now)
		if retryAfter < 0 {
			retryAfter = 0
		}
	}

	return Decision{
		Allowed:    allowed,
		Limit:      limit,
		Remaining:  remaining,
		ResetAt:    cur.resetAt,
		RetryAfter: retryAfter,
	}, nil
}

// Reset removes the count for key.
func (m *MemoryStore) Reset(_ context.Context, key string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.entries, key)
	return nil
}

// Close is a no-op for MemoryStore.
func (m *MemoryStore) Close() error { return nil }
