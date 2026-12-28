//Copyright (c) 2026 Muhammed Ahmed

package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/senpai295/rateshield-golang/banlist"
	"github.com/senpai295/rateshield-golang/headers"
	"github.com/senpai295/rateshield-golang/logger"
	"github.com/senpai295/rateshield-golang/middleware/nethttp"
	"github.com/senpai295/rateshield-golang/store"
	"github.com/senpai295/rateshield-golang/store/mongodb"
	"github.com/senpai295/rateshield-golang/store/postgres"
)

func main() {
	log := logger.New(slog.LevelInfo)

	limiter, err := newStore(log)
	if err != nil {
		log.Error("initialize rate-limit store", "err", err)
		os.Exit(1)
	}
	defer limiter.Close()

	bans, err := banlist.NewBanList(nil)
	if err != nil {
		log.Error("create ban list", "err", err)
		os.Exit(1)
	}

	mw, err := nethttp.NewMiddleware(nethttp.Options{
		Limit:   10,
		Window:  time.Minute,
		Store:   limiter,
		BanList: bans,
		KeyFunc: apiKeyFunc,
		Logger:  log,
	})
	if err != nil {
		log.Error("create rate limiter", "err", err)
		os.Exit(1)
	}
	defer mw.Close()

	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{"status": "ok"})
	})

	addr := os.Getenv("ADDR")
	if addr == "" {
		addr = ":8080"
	}

	srv := &http.Server{
		Addr:              addr,
		Handler:           mw.Wrap(mux),
		ReadHeaderTimeout: 5 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	go func() {
		log.Info("server listening", "addr", addr)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Error("server error", "err", err)
			os.Exit(1)
		}
	}()

	<-ctx.Done()
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		log.Error("shutdown error", "err", err)
	}
}

// newStore selects the rate-limit backend using STORE_TYPE. Memory is the
// default; PostgreSQL and MongoDB require DATABASE_URL.
func newStore(log *slog.Logger) (store.Store, error) {
	switch os.Getenv("STORE_TYPE") {
	case "", "memory":
		log.Info("using in-memory rate-limit store")
		return store.NewMemoryStore(), nil

	case "postgres":
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		pgStore, err := postgres.New(ctx, os.Getenv("DATABASE_URL"))
		if err != nil {
			return nil, err
		}
		log.Info("using PostgreSQL rate-limit store")
		return pgStore, nil

	case "mongodb":
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		mgStore, err := mongodb.New(ctx, os.Getenv("DATABASE_URL"), os.Getenv("DATABASE_NAME"), "")
		if err != nil {
			return nil, err
		}
		log.Info("using MongoDB rate-limit store")
		return mgStore, nil

	default:
		return nil, errors.New("STORE_TYPE must be memory, postgres or mongodb")
	}
}

// validAPIKeyHashes holds SHA-256 hashes of issued API keys. The raw keys are
// never stored. In production, load these hashes from your database or secret store.
var validAPIKeyHashes = map[string]struct{}{
	hashKey("example-key-1"): {},
	hashKey("example-key-2"): {},
}

func hashKey(key string) string {
	sum := sha256.Sum256([]byte(key))
	return hex.EncodeToString(sum[:])
}

// apiKeyFunc is a nethttp.Options.KeyFunc. Requests with a valid X-Api-Key
// share one limit per key. Unknown or missing keys are counted against the
// client IP address, so random key values cannot escape the limit.
//
// Only keys that pass validation are used as limit keys. An unvalidated key
// would let a client rotate values to get a fresh allowance each time.
func apiKeyFunc(r *http.Request) string {
	if apiKey := r.Header.Get("X-Api-Key"); apiKey != "" {
		h := hashKey(apiKey)
		if _, ok := validAPIKeyHashes[h]; ok {
			return "api-key:" + h
		}
	}
	return headers.ClientIP(r, false)
}
