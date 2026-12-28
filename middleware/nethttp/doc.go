// Package nethttp provides net/http middleware that enforces rate limits and
// bans.
//
// Create a Middleware with NewMiddleware, wrap a handler with Wrap, and call
// Close when finished. Banned clients receive 403 Forbidden. Clients over the
// limit receive 429 Too Many Requests with a Retry-After header. If the store
// fails, requests receive 503 Service Unavailable unless Options.FailOpen is set.
//
//	bans, err := banlist.NewBanList(nil)
//	mw, err := nethttp.NewMiddleware(nethttp.Options{
//		Limit:   100,
//		Window:  time.Minute,
//		Store:   store.NewMemoryStore(),
//		BanList: bans,
//	})
//	if err != nil {
//		log.Fatal(err)
//	}
//	defer mw.Close()
//	handler := mw.Wrap(mux)
package nethttp
