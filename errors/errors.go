//Copyright (c) 2026 Muhammed Ahmed

package errors

import "errors"

var (
	// ErrStoreUnavailable is returned when the backing store cannot be reached.
	ErrStoreUnavailable = errors.New("rate limiter store unavailable")
	// ErrKeyBanned is returned when a key is on the ban list.
	ErrKeyBanned        = errors.New("key is banned")
	// ErrInvalidConfig is returned when rate limiter options are invalid.
	ErrInvalidConfig    = errors.New("invalid rate limiter config")
)
