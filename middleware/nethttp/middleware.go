//Copyright (c) 2026 Muhammed Ahmed

package nethttp

import (
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/senpai295/rateshield-golang/banlist"
	"github.com/senpai295/rateshield-golang/headers"
	"github.com/senpai295/rateshield-golang/store"
)

// ResponseMessage defines the messages returned to clients for different
// rate-limiting and banning situations.
type ResponseMessage struct {
	OnBan          string // Message returned when a client is temporarily banned. Default: "Client is banned for %s seconds".
	OnBanPermanent string // Message returned when a client is permanently banned. Default: "Client is permanently banned".
	OnLimit        string // Message returned when a client reaches the rate limit. Default: "Rate limit reached".
}

// Options defines the configuration options for the rate limiter middleware.
// Options configures Middleware.
type Options struct {
	// Limit is the maximum number of requests allowed per client within Window.
	// It must be greater than zero.
	Limit int

	// Window is the length of the rate limit window. The window starts with the
	// first request for a key and resets when it expires. It must be greater than zero.
	Window time.Duration

	// Store holds the request counts. It is required; Middleware panics on requests
	// if it is nil.
	Store store.Store

	// BanList holds temporary and permanent bans. Banned keys are rejected before
	// the rate limit is checked, so banned requests do not use up the limit. If nil,
	// bans are disabled.
	BanList *banlist.BanList

	// TrustProxy controls how the client IP is read when KeyFunc is nil. If true,
	// the middleware uses X-Forwarded-For or X-Real-IP. Enable it only behind a
	// proxy that overwrites these headers, because clients can set them otherwise.
	TrustProxy bool

	// KeyFunc returns the key that identifies the client for rate limiting and
	// bans. Use it to limit by API key, user ID, or other values. The BanList uses
	// the same key, so bans must use the key this function returns. If nil, the
	// client IP address is used, respecting TrustProxy.
	KeyFunc func(*http.Request) string

	// FailOpen allows requests through when the Store returns an error. By default,
	// such requests receive 503 Service Unavailable. Enabling it prioritizes
	// availability over enforcing the limit.
	FailOpen bool

	// OnLimited replaces the default 429 Too Many Requests response. It is called
	// after the rate limit headers are set, and receives the store Decision. The
	// handler must write the response.
	OnLimited func(http.ResponseWriter, *http.Request, store.Decision)

	// OnBan replaces the default 403 Forbidden response for banned clients. It
	// receives the remaining ban duration in seconds, rounded up. It receives 0 for
	// permanent bans. The handler must write the response.
	OnBan func(http.ResponseWriter, *http.Request, float64)

	// ResponseMessage sets the message text for the default responses. Empty fields
	// use the built-in defaults.
	ResponseMessage ResponseMessage

	// DefaultResponseType sets the format of the default responses. "json" (the
	// default, also used when this field is empty) returns {"message": "..."} with
	// Content-Type application/json. Any other value, such as "text", returns plain
	// text. The value is case-insensitive and ignores surrounding spaces.
	DefaultResponseType string
}

// Middleware creates HTTP middleware that enforces rate limits and client bans.
//
// It uses the configured KeyFunc to identify clients. If KeyFunc is nil,
// the client IP address is used, respecting the TrustProxy setting.
//
// Banned clients receive HTTP 403 Forbidden.
// Clients exceeding the rate limit receive HTTP 429 Too Many Requests.
//
// If the storage backend fails, requests are either allowed or rejected
// depending on the FailOpen setting.
func Middleware(opts Options) func(http.Handler) http.Handler {
	keyFunc := opts.KeyFunc
	if keyFunc == nil {
		keyFunc = func(r *http.Request) string {
			return headers.ClientIP(r, opts.TrustProxy)
		}
	}

	messages := opts.ResponseMessage.setDefaultResponseMessages()

	responseType := strings.ToLower(strings.TrimSpace(opts.DefaultResponseType))
	if responseType == "" {
		responseType = "json"
	}

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			key := keyFunc(r)

			// Check whether the client is banned.
			if opts.BanList != nil {
				if banned, retry := opts.BanList.IsBanned(key); banned {
					sec := 0.0

					if retry > 0 {
						sec = math.Ceil(retry.Seconds())
					}

					if opts.OnBan != nil {
						opts.OnBan(w, r, sec)
						return
					}

					if sec > 0 {
						w.Header().Set("Retry-After", strconv.Itoa(int(sec)))
						msg := fmt.Sprintf(messages.OnBan, sec)
						writeResponse(w, http.StatusForbidden, responseType, msg)
					} else {
						writeResponse(w, http.StatusForbidden, responseType, messages.OnBanPermanent)
					}
					return
				}
			}

			// Check the rate limit.
			dec, err := opts.Store.Allow(r.Context(), key, opts.Limit, opts.Window)
			if err != nil {
				if opts.FailOpen {
					next.ServeHTTP(w, r)
					return
				}

				writeResponse(w, http.StatusServiceUnavailable, responseType, "Rate limiter unavailable")
				return
			}

			// Apply rate limit headers.
			headers.Apply(w, dec)

			if !dec.Allowed {
				if opts.OnLimited != nil {
					opts.OnLimited(w, r, dec)
					return
				}

				writeResponse(w, http.StatusTooManyRequests, responseType, messages.OnLimit)
				return
			}

			next.ServeHTTP(w, r)
		})
	}
}

func writeResponse(w http.ResponseWriter, status int, responseType, message string) {
	switch responseType {
	case "json":
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(map[string]string{
			"message": message,
		})

	default:
		http.Error(w, message, status)
	}
}

func (msg ResponseMessage) setDefaultResponseMessages() ResponseMessage {
	if msg.OnBan == "" {
		msg.OnBan = "Client is banned for %s seconds"
	}

	if msg.OnBanPermanent == "" {
		msg.OnBanPermanent = "Client is permanently banned"
	}

	if msg.OnLimit == "" {
		msg.OnLimit = "Rate limit reached"
	}

	return msg
}
