//Copyright (c) 2026 Muhammed Ahmed

package banlist

import (
	"sync"
	"time"
)

// BanList stores temporary and permanent bans keyed by string.
type BanList struct {
	mu   sync.RWMutex
	bans map[string]time.Time // zero time means permanent
}

// New creates and returns a new BanList with an initialized ban map.
func New() *BanList {
	return &BanList{bans: make(map[string]time.Time)}
}

// Ban adds or updates a ban for the given key.
//
// If ttl is zero, the ban is permanent.
// Otherwise, the ban expires after the specified duration.
func (b *BanList) Ban(key string, ttl time.Duration) {
	b.mu.Lock()
	defer b.mu.Unlock()

	if ttl <= 0 {
		b.bans[key] = time.Time{}
		return
	}

	b.bans[key] = time.Now().Add(ttl)
}

// Unban removes the ban associated with the given key.
func (b *BanList) Unban(key string) {
	b.mu.Lock()
	defer b.mu.Unlock()

	delete(b.bans, key)
}

// IsBanned reports whether the given key is currently banned.
//
// It returns the remaining ban duration as ttl.
// For permanent bans, ttl is zero.
// Expired bans are automatically removed.
func (b *BanList) IsBanned(key string) (isBanned bool, ttl time.Duration) {
	b.mu.RLock()
	exp, ok := b.bans[key]
	b.mu.RUnlock()

	if !ok {
		return false, 0
	}

	if exp.IsZero() {
		return true, 0
	}

	rem := time.Until(exp)
	if rem <= 0 {
		b.Unban(key)
		return false, 0
	}

	return true, rem
}
