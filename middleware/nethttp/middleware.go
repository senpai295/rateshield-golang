//Copyright (c) 2026 Muhammed Ahmed

package nethttp

import (
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/senpai295/rateshield-golang/banlist"
	"github.com/senpai295/rateshield-golang/headers"
	"github.com/senpai295/rateshield-golang/store"
)

// unknownKey is used when KeyFunc returns an empty string, so such requests
// are still limited instead of failing in the store.
const unknownKey = "unknown"

// ResponseMessage holds the text of the default responses.
type ResponseMessage struct {
	// OnBan is the temporary-ban message. It is formatted with %d, which
	// receives the remaining seconds, rounded up. Default:
	// "Client is banned for %d seconds".
	OnBan string
	// OnBanPermanent is the permanent-ban message. Default:
	// "Client is permanently banned".
	OnBanPermanent string
	// OnLimit is the rate-limit message. Default: "Rate limit reached".
	OnLimit string
}

// Options configures NewMiddleware.
type Options struct {
	// Limit is the maximum number of requests per client within Window.
	// It must be greater than zero.
	Limit int

	// Window is the length of the rate-limit window. It must be greater than zero.
	Window time.Duration

	// Store holds the request counts. It is required. The middleware does not
	// close it; the caller owns it.
	Store store.Store

	// BanList holds temporary and permanent bans. Banned keys are rejected before
	// the rate limit is checked, so banned requests do not use up the limit.
	// If nil, the middleware creates an empty list, which is reachable through
	// Middleware.BanList. Do not set AutoBan when you provide BanList; set it on
	// the list with banlist.NewBanList instead.
	BanList *banlist.BanList

	// AutoBan bans clients automatically after repeated violations. It is used
	// only when BanList is nil. Disabled when nil.
	AutoBan *banlist.AutoBanOptions

	// TrustProxy controls how the client IP is read when KeyFunc is nil. If true,
	// the middleware uses X-Forwarded-For or X-Real-IP. Enable it only behind a
	// proxy that overwrites these headers, because clients can set them otherwise.
	TrustProxy bool

	// KeyFunc returns the key that identifies a client for rate limiting and bans.
	// Bans must use the same key. If nil, the client IP is used, respecting
	// TrustProxy. An empty key is replaced with "unknown".
	KeyFunc func(*http.Request) string

	// FailOpen allows requests through when the Store returns an error. By default,
	// such requests receive 503 Service Unavailable.
	FailOpen bool

	// OnLimited replaces the default 429 response. Rate-limit headers are already
	// set when it runs. The handler must write the response.
	OnLimited func(http.ResponseWriter, *http.Request, store.Decision)

	// OnBan replaces the default 403 response for banned clients. It receives the
	// remaining ban time in seconds, rounded up, or 0 for permanent bans. The
	// handler must write the response.
	OnBan func(http.ResponseWriter, *http.Request, float64)

	// ResponseMessage sets the text of the default responses. Empty fields use
	// the built-in defaults.
	ResponseMessage ResponseMessage

	// DefaultResponseType sets the format of the default responses. "json" (the
	// default, also used when empty) returns {"message": "..."}. Any other value
	// returns plain text. The value is case-insensitive and ignores surrounding spaces.
	DefaultResponseType string

	// Logger receives request, ban and unban events. Client keys are logged as
	// fingerprints, never raw values. Defaults to slog.Default().
	Logger *slog.Logger

	// SweepInterval is how often expired temporary bans are removed. Defaults to one second.
	SweepInterval time.Duration
}

// Middleware enforces rate limits and client bans. Create it with NewMiddleware
// and call Close when it is no longer needed.
type Middleware struct {
	opts     Options
	bans     *banlist.BanList
	stopOnce sync.Once
	stopCh   chan struct{}
	doneCh   chan struct{}
}

// NewMiddleware validates opts and starts the background sweep.
func NewMiddleware(opts Options) (*Middleware, error) {
	if opts.Window <= 0 {
		return nil, errors.New("window must be greater than zero")
	}
	if opts.Limit <= 0 {
		return nil, errors.New("limit must be greater than zero")
	}
	if opts.Store == nil {
		return nil, errors.New("store is required")
	}
	if opts.BanList != nil && opts.AutoBan != nil {
		return nil, errors.New("set AutoBan on the BanList, not on Options, when BanList is provided")
	}

	bans := opts.BanList
	if bans == nil {
		var err error
		bans, err = banlist.NewBanList(opts.AutoBan)
		if err != nil {
			return nil, err
		}
	}

	if opts.KeyFunc == nil {
		trustProxy := opts.TrustProxy
		opts.KeyFunc = func(r *http.Request) string {
			return headers.ClientIP(r, trustProxy)
		}
	}
	opts.ResponseMessage = opts.ResponseMessage.withDefaults()
	if opts.Logger == nil {
		opts.Logger = slog.Default()
	}
	if opts.SweepInterval <= 0 {
		opts.SweepInterval = time.Second
	}
	opts.DefaultResponseType = normalizeResponseType(opts.DefaultResponseType)

	m := &Middleware{
		opts:   opts,
		bans:   bans,
		stopCh: make(chan struct{}),
		doneCh: make(chan struct{}),
	}
	go m.sweepLoop()
	return m, nil
}

// BanList returns the list the middleware checks. Use it for manual Ban, Unban
// and Status calls.
func (m *Middleware) BanList() *banlist.BanList {
	return m.bans
}

// Close stops the background sweep goroutine. It does not clear bans and does
// not close the Store, because the caller owns both. It is safe to call more
// than once.
func (m *Middleware) Close() {
	m.stopOnce.Do(func() { close(m.stopCh) })
	<-m.doneCh
}

// Wrap returns a handler that applies the ban check and rate limit to next.
//
// Banned clients receive 403 Forbidden. Clients over the limit receive
// 429 Too Many Requests with a Retry-After header. If the store fails, requests
// receive 503 Service Unavailable unless FailOpen is set.
func (m *Middleware) Wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		key := m.clientKey(r)
		now := time.Now()
		client := fingerprint(key)

		if ban, banned := m.bans.Status(key, now); banned {
			m.opts.Logger.Warn("request rejected: client is banned",
				"event", "request.banned",
				"client", client,
				"method", r.Method,
				"path", routePath(r),
			)
			m.writeBan(w, r, ban)
			return
		}

		dec, err := m.opts.Store.Allow(r.Context(), key, m.opts.Limit, m.opts.Window)
		if err != nil {
			m.opts.Logger.Error("rate limit store failed",
				"event", "request.error",
				"client", client,
				"err", err,
			)
			if m.opts.FailOpen {
				next.ServeHTTP(w, r)
				return
			}
			writeResponse(w, http.StatusServiceUnavailable, m.opts.DefaultResponseType, "Rate limiter unavailable")
			return
		}

		headers.Apply(w, dec)

		if dec.Allowed {
			next.ServeHTTP(w, r)
			return
		}

		m.opts.Logger.Warn("request rate limited",
			"event", "request.limited",
			"client", client,
			"method", r.Method,
			"path", routePath(r),
		)
		if m.bans.RecordViolation(key, now) {
			m.opts.Logger.Warn("client banned",
				"event", "client.banned",
				"client", client,
				"reason", "violations",
			)
		}

		if m.opts.OnLimited != nil {
			m.opts.OnLimited(w, r, dec)
			return
		}
		writeResponse(w, http.StatusTooManyRequests, m.opts.DefaultResponseType, m.opts.ResponseMessage.OnLimit)
	})
}

func (m *Middleware) clientKey(r *http.Request) string {
	if key := m.opts.KeyFunc(r); key != "" {
		return key
	}
	return unknownKey
}

func (m *Middleware) writeBan(w http.ResponseWriter, r *http.Request, ban banlist.Ban) {
	var seconds float64
	if !ban.Permanent {
		seconds = math.Ceil(ban.Remaining.Seconds())
	}

	if m.opts.OnBan != nil {
		m.opts.OnBan(w, r, seconds)
		return
	}

	if ban.Permanent {
		writeResponse(w, http.StatusForbidden, m.opts.DefaultResponseType, m.opts.ResponseMessage.OnBanPermanent)
		return
	}

	w.Header().Set("Retry-After", strconv.FormatInt(int64(seconds), 10))
	msg := fmt.Sprintf(m.opts.ResponseMessage.OnBan, int64(seconds))
	writeResponse(w, http.StatusForbidden, m.opts.DefaultResponseType, msg)
}
