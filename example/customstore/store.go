// Package customstore shows how to implement store.Store on top of your own
// backend. The Store only needs an atomic increment with expiry, so the same
// code works with Redis (INCR + EXPIRE), DynamoDB, Memcached, and similar.
package customstore

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/senpai295/rateshield-golang/store"
)

// Counter is the minimal backend interface you implement.
type Counter interface {
	// Incr atomically increments the counter for key and returns the new value
	// and the time the window resets. When the key is created, the window
	// starts now and lasts for ttl.
	Incr(ctx context.Context, key string, ttl time.Duration) (count int64, resetAt time.Time, err error)

	// Delete removes the counter for key.
	Delete(ctx context.Context, key string) error

	// Close releases backend resources.
	Close() error
}

// Store adapts a Counter to the store.Store interface.
type Store struct {
	counter Counter
}

// Compile-time check that *Store implements store.Store.
var _ store.Store = (*Store)(nil)

// New returns a Store backed by the given Counter.
func New(counter Counter) *Store {
	return &Store{counter: counter}
}

// Allow records one request for key and reports whether it is within limit.
func (s *Store) Allow(ctx context.Context, key string, limit int, window time.Duration) (store.Decision, error) {
	if key == "" {
		return store.Decision{}, errors.New("key is required")
	}
	if limit <= 0 {
		return store.Decision{}, errors.New("limit must be greater than zero")
	}
	if window <= 0 {
		return store.Decision{}, errors.New("window must be greater than zero")
	}

	count, resetAt, err := s.counter.Incr(ctx, key, window)
	if err != nil {
		return store.Decision{}, fmt.Errorf("increment counter: %w", err)
	}

	allowed := count <= int64(limit)
	remaining := int(max(0, int64(limit)-count))

	var retryAfter time.Duration
	if !allowed {
		retryAfter = max(0, time.Until(resetAt))
	}

	return store.Decision{
		Allowed:    allowed,
		Limit:      limit,
		Remaining:  remaining,
		ResetAt:    resetAt,
		RetryAfter: retryAfter,
	}, nil
}

// Reset clears the counter for key, so the next request starts a new window.
func (s *Store) Reset(ctx context.Context, key string) error {
	if key == "" {
		return errors.New("key is required")
	}
	return s.counter.Delete(ctx, key)
}

// Close releases the underlying counter.
func (s *Store) Close() error {
	return s.counter.Close()
}
