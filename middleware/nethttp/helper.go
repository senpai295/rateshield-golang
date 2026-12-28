//Copyright (c) 2026 Muhammed Ahmed

package nethttp

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"strings"
	"time"
)

// sweepLoop removes expired temporary bans until Close is called.
func (m *Middleware) sweepLoop() {
	defer close(m.doneCh)

	ticker := time.NewTicker(m.opts.SweepInterval)
	defer ticker.Stop()

	for {
		select {
		case now := <-ticker.C:
			for _, key := range m.bans.Sweep(now) {
				m.opts.Logger.Info("client unbanned",
					"event", "client.unbanned",
					"client", fingerprint(key),
					"reason", "expired",
				)
			}
		case <-m.stopCh:
			return
		}
	}
}

// writeResponse writes a default response in the configured format.
func writeResponse(w http.ResponseWriter, status int, responseType, message string) {
	if responseType == "json" {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(map[string]any{"error": status != http.StatusOK, "message": message})
		return
	}
	http.Error(w, message, status)
}

func (msg ResponseMessage) withDefaults() ResponseMessage {
	if msg.OnBan == "" {
		msg.OnBan = "Client is banned for %d seconds"
	}
	if msg.OnBanPermanent == "" {
		msg.OnBanPermanent = "Client is permanently banned"
	}
	if msg.OnLimit == "" {
		msg.OnLimit = "Rate limit reached"
	}
	return msg
}

// normalizeResponseType lowercases and trims the response type, defaulting to "json".
func normalizeResponseType(value string) string {
	if t := strings.ToLower(strings.TrimSpace(value)); t != "" {
		return t
	}
	return "json"
}

// fingerprint returns a short, non-reversible label for a client key, so logs
// can be correlated without containing tokens or IP addresses.
func fingerprint(key string) string {
	sum := sha256.Sum256([]byte(key))
	return hex.EncodeToString(sum[:])[:12]
}

// routePath returns the request path without the query string, which can
// contain secrets.
func routePath(r *http.Request) string {
	if r.URL == nil {
		return ""
	}
	return r.URL.Path
}
