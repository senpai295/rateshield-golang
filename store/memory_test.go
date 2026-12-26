//Copyright (c) 2026 Muhammed Ahmed

package store

import (
	"context"
	"testing"
	"time"
)

func TestMemoryStore_AllowAndReset(t *testing.T) {
	s := NewMemoryStore()
	now := time.Unix(1_700_000_000, 0)
	s.now = func() time.Time { return now }

	ctx := context.Background()
	for i := 1; i <= 2; i++ {
		dec, err := s.Allow(ctx, "ip:1.2.3.4", 2, time.Minute)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !dec.Allowed {
			t.Fatalf("request %d should be allowed", i)
		}
	}

	dec, err := s.Allow(ctx, "ip:1.2.3.4", 2, time.Minute)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if dec.Allowed {
		t.Fatalf("request 3 should be blocked")
	}

	now = now.Add(time.Minute)
	dec, err = s.Allow(ctx, "ip:1.2.3.4", 2, time.Minute)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !dec.Allowed {
		t.Fatalf("request after window should be allowed")
	}
}
