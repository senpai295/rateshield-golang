//Copyright (c) 2026 Muhammed Ahmed

package nethttp

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/senpai295/rateshield-golang/banlist"
	"github.com/senpai295/rateshield-golang/store"
)

func quietLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

// lockedBuffer is a bytes.Buffer that is safe for use from the sweep goroutine.
type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// failingStore fails every request, to exercise the store-error path.
type failingStore struct{}

func (failingStore) Allow(context.Context, string, int, time.Duration) (store.Decision, error) {
	return store.Decision{}, errors.New("backend down")
}

func (failingStore) Reset(context.Context, string) error { return nil }
func (failingStore) Close() error                        { return nil }

// countingStore records how many times Allow was reached.
type countingStore struct {
	*store.MemoryStore
	calls int
}

func (c *countingStore) Allow(ctx context.Context, key string, limit int, window time.Duration) (store.Decision, error) {
	c.calls++
	return c.MemoryStore.Allow(ctx, key, limit, window)
}

func okHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
}

func newMiddleware(t *testing.T, opts Options) *Middleware {
	t.Helper()
	if opts.Logger == nil {
		opts.Logger = quietLogger()
	}
	if opts.Store == nil {
		opts.Store = store.NewMemoryStore()
	}
	m, err := NewMiddleware(opts)
	if err != nil {
		t.Fatalf("NewMiddleware: %v", err)
	}
	t.Cleanup(m.Close)
	return m
}

func get(t *testing.T, h http.Handler, remoteAddr string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = remoteAddr
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	return rr
}

func mustBanList(t *testing.T, autoBan *banlist.AutoBanOptions) *banlist.BanList {
	t.Helper()
	bl, err := banlist.NewBanList(autoBan)
	if err != nil {
		t.Fatalf("NewBanList: %v", err)
	}
	return bl
}

func TestMiddleware_RateLimitAndBan(t *testing.T) {
	bl := mustBanList(t, nil)
	bl.Ban("9.9.9.9", time.Minute, time.Now())

	m := newMiddleware(t, Options{Limit: 1, Window: time.Minute, BanList: bl})
	h := m.Wrap(okHandler())

	if rr := get(t, h, "9.9.9.9:1234"); rr.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for banned IP, got %d", rr.Code)
	}
	if rr := get(t, h, "1.2.3.4:1234"); rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on first request, got %d", rr.Code)
	}
	if rr := get(t, h, "1.2.3.4:1234"); rr.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 on second request, got %d", rr.Code)
	}
}

func TestMiddleware_PermanentBan(t *testing.T) {
	bl := mustBanList(t, nil)
	bl.Ban("8.8.8.8", 0, time.Now())

	m := newMiddleware(t, Options{Limit: 10, Window: time.Minute, BanList: bl})
	rr := get(t, m.Wrap(okHandler()), "8.8.8.8:1")

	if rr.Code != http.StatusForbidden {
		t.Fatalf("expected 403, got %d", rr.Code)
	}
	if !strings.Contains(rr.Body.String(), "Client is permanently banned") {
		t.Fatalf("unexpected body: %s", rr.Body.String())
	}
	if rr.Header().Get("Retry-After") != "" {
		t.Fatal("permanent ban must not set Retry-After")
	}
}

func TestMiddleware_TemporaryBanRetryAfter(t *testing.T) {
	bl := mustBanList(t, nil)
	bl.Ban("7.7.7.7", 90*time.Second, time.Now())

	m := newMiddleware(t, Options{Limit: 10, Window: time.Minute, BanList: bl})
	rr := get(t, m.Wrap(okHandler()), "7.7.7.7:1")

	if rr.Code != http.StatusForbidden {
		t.Fatalf("expected 403, got %d", rr.Code)
	}
	if got := rr.Header().Get("Retry-After"); got != "90" {
		t.Fatalf("expected Retry-After 90, got %q", got)
	}
	if !strings.Contains(rr.Body.String(), "Client is banned for 90 seconds") {
		t.Fatalf("unexpected body: %s", rr.Body.String())
	}
}

func TestMiddleware_AutoBanSkipsStoreWhileBanned(t *testing.T) {
	cs := &countingStore{MemoryStore: store.NewMemoryStore()}
	m := newMiddleware(t, Options{
		Limit:  1,
		Window: time.Minute,
		Store:  cs,
		AutoBan: &banlist.AutoBanOptions{
			Threshold: 2,
			Window:    time.Minute,
			Duration:  time.Hour,
		},
	})
	h := m.Wrap(okHandler())

	want := []int{http.StatusOK, http.StatusTooManyRequests, http.StatusTooManyRequests, http.StatusForbidden}
	for i, code := range want {
		if rr := get(t, h, "5.5.5.5:1"); rr.Code != code {
			t.Fatalf("request %d: expected %d, got %d", i+1, code, rr.Code)
		}
	}
	if cs.calls != 3 {
		t.Fatalf("expected the store to see 3 requests, got %d", cs.calls)
	}
}

func TestMiddleware_KeyFuncSeparatesClients(t *testing.T) {
	m := newMiddleware(t, Options{
		Limit:  1,
		Window: time.Minute,
		KeyFunc: func(r *http.Request) string {
			return r.Header.Get("X-Key")
		},
	})
	h := m.Wrap(okHandler())

	for _, key := range []string{"a", "b"} {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.Header.Set("X-Key", key)
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("key %q: expected 200, got %d", key, rr.Code)
		}
	}
}

func TestMiddleware_EmptyKeyBecomesUnknown(t *testing.T) {
	m := newMiddleware(t, Options{
		Limit:   1,
		Window:  time.Minute,
		KeyFunc: func(*http.Request) string { return "" },
	})
	h := m.Wrap(okHandler())

	if rr := get(t, h, "1.1.1.1:1"); rr.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rr.Code)
	}
	if rr := get(t, h, "2.2.2.2:1"); rr.Code != http.StatusTooManyRequests {
		t.Fatalf("expected empty keys to share the unknown limit, got %d", rr.Code)
	}
}

func TestMiddleware_JSONBodyHasOnlyMessage(t *testing.T) {
	m := newMiddleware(t, Options{Limit: 1, Window: time.Minute})
	h := m.Wrap(okHandler())
	get(t, h, "3.3.3.3:1")

	rr := get(t, h, "3.3.3.3:1")
	if got := strings.TrimSpace(rr.Body.String()); got != `{"message":"Rate limit reached"}` {
		t.Fatalf("unexpected body: %s", got)
	}
	if ct := rr.Header().Get("Content-Type"); ct != "application/json; charset=utf-8" {
		t.Fatalf("unexpected Content-Type: %s", ct)
	}
}

func TestMiddleware_TextResponseTypeIsCaseInsensitive(t *testing.T) {
	m := newMiddleware(t, Options{
		Limit:               1,
		Window:              time.Minute,
		DefaultResponseType: "  TEXT ",
	})
	h := m.Wrap(okHandler())
	get(t, h, "4.4.4.4:1")

	rr := get(t, h, "4.4.4.4:1")
	if !strings.HasPrefix(rr.Header().Get("Content-Type"), "text/plain") {
		t.Fatalf("expected plain text, got %q", rr.Header().Get("Content-Type"))
	}
	if !strings.Contains(rr.Body.String(), "Rate limit reached") {
		t.Fatalf("unexpected body: %s", rr.Body.String())
	}
}

func TestMiddleware_StoreFailure(t *testing.T) {
	m := newMiddleware(t, Options{Limit: 1, Window: time.Minute, Store: failingStore{}})
	if rr := get(t, m.Wrap(okHandler()), "6.6.6.6:1"); rr.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 when the store fails, got %d", rr.Code)
	}

	open := newMiddleware(t, Options{Limit: 1, Window: time.Minute, Store: failingStore{}, FailOpen: true})
	if rr := get(t, open.Wrap(okHandler()), "6.6.6.6:1"); rr.Code != http.StatusOK {
		t.Fatalf("expected 200 with FailOpen, got %d", rr.Code)
	}
}

func TestMiddleware_HooksReplaceDefaultResponses(t *testing.T) {
	var sawSeconds float64 = -1
	bl := mustBanList(t, nil)
	bl.Ban("perm", 0, time.Now())

	m := newMiddleware(t, Options{
		Limit:   1,
		Window:  time.Minute,
		BanList: bl,
		KeyFunc: func(r *http.Request) string { return r.Header.Get("X-Key") },
		OnLimited: func(w http.ResponseWriter, _ *http.Request, _ store.Decision) {
			w.WriteHeader(http.StatusTeapot)
		},
		OnBan: func(w http.ResponseWriter, _ *http.Request, seconds float64) {
			sawSeconds = seconds
			w.WriteHeader(http.StatusGone)
		},
	})
	h := m.Wrap(okHandler())

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("X-Key", "perm")
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	if rr.Code != http.StatusGone || sawSeconds != 0 {
		t.Fatalf("expected OnBan with 0 seconds, got status %d seconds %v", rr.Code, sawSeconds)
	}

	req.Header.Set("X-Key", "limited")
	h.ServeHTTP(httptest.NewRecorder(), req)
	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	if rr.Code != http.StatusTeapot {
		t.Fatalf("expected OnLimited to run, got %d", rr.Code)
	}
}

func TestLogs_NeverContainRawKeys(t *testing.T) {
	var buf lockedBuffer
	m := newMiddleware(t, Options{
		Limit:   1,
		Window:  time.Minute,
		Logger:  slog.New(slog.NewTextHandler(&buf, nil)),
		KeyFunc: func(*http.Request) string { return "secret-api-key" },
		AutoBan: &banlist.AutoBanOptions{Threshold: 1, Window: time.Minute, Duration: time.Hour},
	})
	h := m.Wrap(okHandler())

	get(t, h, "1.2.3.4:1")
	get(t, h, "1.2.3.4:1")
	get(t, h, "1.2.3.4:1")

	logs := buf.String()
	if strings.Contains(logs, "secret-api-key") {
		t.Fatalf("raw client key leaked into logs:\n%s", logs)
	}
	if !strings.Contains(logs, "client.banned") {
		t.Fatalf("expected a client.banned event:\n%s", logs)
	}
}

func TestSweepLogsExpiredBans(t *testing.T) {
	var buf lockedBuffer
	bl := mustBanList(t, nil)
	bl.Ban("7.7.7.7", 20*time.Millisecond, time.Now())

	newMiddleware(t, Options{
		Limit:         1,
		Window:        time.Minute,
		BanList:       bl,
		Logger:        slog.New(slog.NewTextHandler(&buf, nil)),
		SweepInterval: 5 * time.Millisecond,
	})

	deadline := time.Now().Add(2 * time.Second)
	for !strings.Contains(buf.String(), "client.unbanned") && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}

	logs := buf.String()
	if !strings.Contains(logs, "client.unbanned") {
		t.Fatalf("expected an unban event:\n%s", logs)
	}
	if strings.Contains(logs, "7.7.7.7") {
		t.Fatalf("raw IP leaked into logs:\n%s", logs)
	}
}

func TestNewMiddleware_Validation(t *testing.T) {
	bl := mustBanList(t, nil)
	cases := map[string]Options{
		"zero window":      {Limit: 1, Window: 0, Store: store.NewMemoryStore()},
		"zero limit":       {Limit: 0, Window: time.Minute, Store: store.NewMemoryStore()},
		"nil store":        {Limit: 1, Window: time.Minute},
		"list and autoban": {Limit: 1, Window: time.Minute, Store: store.NewMemoryStore(), BanList: bl, AutoBan: &banlist.AutoBanOptions{Threshold: 1, Window: time.Minute, Duration: time.Hour}},
		"invalid autoban":  {Limit: 1, Window: time.Minute, Store: store.NewMemoryStore(), AutoBan: &banlist.AutoBanOptions{Threshold: 0, Window: time.Minute, Duration: time.Hour}},
	}
	for name, opts := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := NewMiddleware(opts); err == nil {
				t.Fatal("expected an error")
			}
		})
	}
}

func TestClose_IsIdempotent(t *testing.T) {
	m, err := NewMiddleware(Options{Limit: 1, Window: time.Minute, Store: store.NewMemoryStore()})
	if err != nil {
		t.Fatalf("NewMiddleware: %v", err)
	}
	m.Close()
	m.Close()
}
