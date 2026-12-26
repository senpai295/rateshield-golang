//Copyright (c) 2026 Muhammed Ahmed

package store

import (
	"context"
	"time"
)

// Decision is the result of a Store.Allow call.
type Decision struct {
	Allowed    bool
	Limit      int
	Remaining  int
	ResetAt    time.Time
	RetryAfter time.Duration
	Banned     bool
}

// Store counts requests per key. Implementations must be safe for concurrent use.
//
// Allow records one request for key and reports whether it is within limit
// for the given window. Reset clears the count for key. Close releases any
// resources the store holds.
type Store interface {
	Allow(ctx context.Context, key string, limit int, window time.Duration) (Decision, error)
	Reset(ctx context.Context, key string) error
	Close() error
}
