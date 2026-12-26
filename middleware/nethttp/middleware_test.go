//Copyright (c) 2026 Muhammed Ahmed

package nethttp

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/senpai295/rateshield-golang/banlist"
	"github.com/senpai295/rateshield-golang/store"
)

func TestMiddleware_RateLimitAndBan(t *testing.T) {
	mem := store.NewMemoryStore()
	bl := banlist.New()
	bl.Ban("9.9.9.9", time.Minute)

	mw := Middleware(Options{
		Limit:   1,
		Window:  time.Minute,
		Store:   mem,
		BanList: bl,
	})

	h := mw(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	// Banned client
	reqBan := httptest.NewRequest(http.MethodGet, "/", nil)
	reqBan.RemoteAddr = "9.9.9.9:1234"
	rrBan := httptest.NewRecorder()
	h.ServeHTTP(rrBan, reqBan)
	if rrBan.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for banned IP, got %d", rrBan.Code)
	}

	// Allowed first request
	req1 := httptest.NewRequest(http.MethodGet, "/", nil)
	req1.RemoteAddr = "1.2.3.4:1234"
	rr1 := httptest.NewRecorder()
	h.ServeHTTP(rr1, req1)
	if rr1.Code != http.StatusOK {
		t.Fatalf("expected 200 on first request, got %d", rr1.Code)
	}

	// Rate-limited second request
	req2 := httptest.NewRequest(http.MethodGet, "/", nil)
	req2.RemoteAddr = "1.2.3.4:1234"
	rr2 := httptest.NewRecorder()
	h.ServeHTTP(rr2, req2)
	if rr2.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 on second request, got %d", rr2.Code)
	}
}
