//Copyright (c) 2026 Muhammed Ahmed

package postgres

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/senpai295/rateshield-golang/store"
)

// Store is a fixed-window rate limit store backed by PostgreSQL.
type Store struct {
	pool *pgxpool.Pool
}

var _ store.Store = (*Store)(nil)

// New connects to PostgreSQL at databaseURL and verifies the connection with a
// ping. Apply schema.sql to the database before calling New.
func New(ctx context.Context, databaseURL string) (*Store, error) {
	if databaseURL == "" {
		return nil, errors.New("postgres database URL is required")
	}

	config, err := pgxpool.ParseConfig(databaseURL)
	if err != nil {
		return nil, fmt.Errorf("parse postgres config: %w", err)
	}

	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		return nil, fmt.Errorf("create postgres pool: %w", err)
	}

	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("connect to postgres: %w", err)
	}

	return &Store{
		pool: pool,
	}, nil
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

	const query = `
		INSERT INTO rate_limits (key, count, reset_at)
		VALUES ($1, 1, NOW() + $2::interval)
		ON CONFLICT (key) DO UPDATE
		SET
			count = CASE
				WHEN rate_limits.reset_at <= NOW() THEN 1
				ELSE rate_limits.count + 1
			END,
			reset_at = CASE
				WHEN rate_limits.reset_at <= NOW()
					THEN NOW() + $2::interval
				ELSE rate_limits.reset_at
			END,
			updated_at = NOW()
		RETURNING count, reset_at
	`

	var (
		count   int
		resetAt time.Time
	)

	err := s.pool.QueryRow(
		ctx,
		query,
		key,
		window.String(),
	).Scan(&count, &resetAt)

	if err != nil {
		return store.Decision{}, fmt.Errorf("execute rate limit query: %w", err)
	}

	allowed := count <= limit
	remaining := max(0, limit-count)
	var retryAfter time.Duration
	if !allowed {
		retryAfter = time.Until(resetAt)
		if retryAfter < 0 {
			retryAfter = 0
		}
	}

	return store.Decision{
		Allowed:    allowed,
		Limit:      limit,
		Remaining:  remaining,
		ResetAt:    resetAt,
		RetryAfter: retryAfter,
	}, nil
}

// Reset removes the rate limit row for key.
func (s *Store) Reset(ctx context.Context, key string) error {
	if key == "" {
		return errors.New("key is required")
	}

	_, err := s.pool.Exec(ctx,
		`DELETE FROM rate_limits WHERE key = $1`,
		key,
	)
	if err != nil {
		return fmt.Errorf("reset rate limit: %w", err)
	}

	return nil
}

// Close closes the connection pool.
func (s *Store) Close() error {
	if s.pool != nil {
		s.pool.Close()
	}

	return nil
}
