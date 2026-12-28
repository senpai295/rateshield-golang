//Copyright (c) 2026 Muhammed Ahmed

package store

import (
	"context"
	"testing"
	"time"
)

func TestMemoryStore_SweepRemovesExpiredKeys(t *testing.T) {
	s := NewMemoryStore()
	now := time.Unix(1_700_000_000, 0)
	s.now = func() time.Time { return now }

	ctx := context.Background()
	for i := range 100 {
		key := string(rune('a'+i%26)) + string(rune('a'+i/26))
		if _, err := s.Allow(ctx, key, 5, time.Second); err != nil {
			t.Fatalf("Allow: %v", err)
		}
	}

	now = now.Add(2 * time.Minute)
	if _, err := s.Allow(ctx, "fresh", 5, time.Minute); err != nil {
		t.Fatalf("Allow: %v", err)
	}

	if got := len(s.entries); got != 1 {
		t.Fatalf("expected only the fresh key to remain, got %d entries", got)
	}
}

func TestMemoryStore_RejectsZeroWindow(t *testing.T) {
	if _, err := NewMemoryStore().Allow(context.Background(), "k", 1, 0); err == nil {
		t.Fatal("expected an error for a zero window")
	}
}
