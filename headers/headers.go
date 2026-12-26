//Copyright (c) 2026 Muhammed Ahmed

package headers

import (
	"net"
	"net/http"
	"strconv"
	"strings"

	"github.com/senpai295/rateshield-golang/store"
)

// ClientIP returns the client IP address for r. When trustProxy is true, it
// uses the first X-Forwarded-For entry, then X-Real-IP. Only enable trustProxy
// behind a proxy that overwrites these headers.
func ClientIP(r *http.Request, trustProxy bool) string {
	if trustProxy {
		if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
			parts := strings.Split(xff, ",")
			ip := strings.TrimSpace(parts[0])
			if ip != "" {
				return ip
			}
		}
		if xri := strings.TrimSpace(r.Header.Get("X-Real-IP")); xri != "" {
			return xri
		}
	}

	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// Apply sets X-RateLimit-Limit, X-RateLimit-Remaining, and X-RateLimit-Reset on
// w. When the request is denied, it also sets Retry-After to at least one second.
func Apply(w http.ResponseWriter, dec store.Decision) {
	w.Header().Set("X-RateLimit-Limit", strconv.Itoa(dec.Limit))
	w.Header().Set("X-RateLimit-Remaining", strconv.Itoa(dec.Remaining))
	w.Header().Set("X-RateLimit-Reset", strconv.FormatInt(dec.ResetAt.Unix(), 10))
	if !dec.Allowed {
		secs := int(dec.RetryAfter.Seconds())
		if secs < 1 {
			secs = 1
		}
		w.Header().Set("Retry-After", strconv.Itoa(secs))
	}
}
