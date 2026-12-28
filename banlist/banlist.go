//Copyright (c) 2026 Muhammed Ahmed

package banlist

import (
	"errors"
	"sync"
	"time"
)

// AutoBanOptions configures automatic banning after repeated violations.
type AutoBanOptions struct {
	// Threshold is the number of violations within Window that triggers a ban.
	Threshold int
	// Window is the period in which violations are counted.
	Window time.Duration
	// Duration is how long an automatic ban lasts.
	Duration time.Duration
}

// Ban describes an active ban.
type Ban struct {
	// Permanent is true for bans that never expire.
	Permanent bool
	// Remaining is the time left on a temporary ban. Zero for permanent bans.
	Remaining time.Duration
}

type tally struct {
	count     int
	resetTime time.Time
}

type banEntry struct {
	expiresAt time.Time
	permanent bool
}

func (e banEntry) activeAt(now time.Time) bool {
	return e.permanent || e.expiresAt.After(now)
}

// BanList tracks rate-limit violations and active bans in memory.
// It is safe for concurrent use. Its state is not shared between processes.
//
// Every method takes now, so tests can control time deterministically.
// Expired temporary bans are removed by Sweep. Permanent bans stay until Unban
// or Clear is called.
type BanList struct {
	mu         sync.Mutex
	autoBan    *AutoBanOptions
	violations map[string]tally
	bans       map[string]banEntry
}

// NewBanList creates a BanList. Pass nil autoBan to disable automatic banning.
func NewBanList(autoBan *AutoBanOptions) (*BanList, error) {
	var copied *AutoBanOptions
	if autoBan != nil {
		if autoBan.Threshold <= 0 {
			return nil, errors.New("autoBan.threshold must be greater than zero")
		}
		if autoBan.Window <= 0 {
			return nil, errors.New("autoBan.window must be greater than zero")
		}
		if autoBan.Duration <= 0 {
			return nil, errors.New("autoBan.duration must be greater than zero")
		}
		value := *autoBan
		copied = &value
	}
	return &BanList{
		autoBan:    copied,
		violations: make(map[string]tally),
		bans:       make(map[string]banEntry),
	}, nil
}

// RecordViolation records one over-limit request. It returns true only when
// this violation starts a new ban. It always returns false when automatic
// banning is disabled.
func (b *BanList) RecordViolation(key string, now time.Time) bool {
	b.mu.Lock()
	defer b.mu.Unlock()

	if b.autoBan == nil {
		return false
	}

	t, ok := b.violations[key]
	if !ok || !t.resetTime.After(now) {
		t = tally{resetTime: now.Add(b.autoBan.Window)}
	}
	t.count++

	if t.count < b.autoBan.Threshold {
		b.violations[key] = t
		return false
	}

	if e, banned := b.bans[key]; banned && e.activeAt(now) {
		return false
	}

	b.banLocked(key, b.autoBan.Duration, now)
	return true
}

// IsBanned reports whether key is banned at now.
func (b *BanList) IsBanned(key string, now time.Time) bool {
	b.mu.Lock()
	defer b.mu.Unlock()

	e, ok := b.bans[key]
	return ok && e.activeAt(now)
}

// Status returns the active ban for key at now, if there is one.
func (b *BanList) Status(key string, now time.Time) (Ban, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()

	e, ok := b.bans[key]
	if !ok || !e.activeAt(now) {
		return Ban{}, false
	}
	if e.permanent {
		return Ban{Permanent: true}, true
	}
	return Ban{Remaining: e.expiresAt.Sub(now)}, true
}

// Ban blocks key until now+duration and clears its violation count.
// A duration of zero or less bans the key permanently. An existing longer ban
// is kept, and an existing permanent ban is never shortened.
func (b *BanList) Ban(key string, duration time.Duration, now time.Time) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.banLocked(key, duration, now)
}

// banLocked expects b.mu to be held.
func (b *BanList) banLocked(key string, duration time.Duration, now time.Time) {
	delete(b.violations, key)

	requested := banEntry{
		expiresAt: now.Add(duration),
		permanent: duration <= 0,
	}
	if cur, ok := b.bans[key]; ok &&
		(cur.permanent || (!requested.permanent && cur.expiresAt.After(requested.expiresAt))) {
		return
	}
	b.bans[key] = requested
}

// Unban removes the ban entry for key and reports whether one existed. It does
// not check whether that ban had already expired.
func (b *BanList) Unban(key string) bool {
	b.mu.Lock()
	defer b.mu.Unlock()

	_, existed := b.bans[key]
	delete(b.bans, key)
	return existed
}

// Sweep removes expired temporary bans and closed violation windows. It returns
// the keys whose temporary bans expired, so the caller can log them.
func (b *BanList) Sweep(now time.Time) []string {
	b.mu.Lock()
	defer b.mu.Unlock()

	var expired []string
	for key, e := range b.bans {
		if !e.permanent && !e.expiresAt.After(now) {
			delete(b.bans, key)
			expired = append(expired, key)
		}
	}
	for key, t := range b.violations {
		if !t.resetTime.After(now) {
			delete(b.violations, key)
		}
	}
	return expired
}

// Clear removes every ban and violation count.
func (b *BanList) Clear() {
	b.mu.Lock()
	defer b.mu.Unlock()

	clear(b.bans)
	clear(b.violations)
}