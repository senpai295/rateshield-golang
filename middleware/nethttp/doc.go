// Package nethttp provides net/http middleware that enforces rate limits and
// bans.
//
// Wrap any http.Handler with Middleware. Banned clients receive 403 Forbidden.
// Clients over the limit receive 429 Too Many Requests with a Retry-After
// header. If the store fails, requests are rejected with 503 Service Unavailable
// unless Options.FailOpen is set.
//
//	handler := nethttp.Middleware(nethttp.Options{
//		Limit:  100,
//		Window: time.Minute,
//		Store:  store.NewMemoryStore(),
//	})(mux)
package nethttp
