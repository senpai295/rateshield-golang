# rateshield-golang

Fixed-window rate limiting and client banning for Go HTTP servers.

- Works with any `net/http` handler.
- Pluggable counter storage: in-memory, PostgreSQL, MongoDB, or your own backend.
- Temporary and permanent bans, with optional automatic banning after repeated violations.
- Structured event logging through `log/slog`. Client keys are never logged in raw form.

Module path: `github.com/senpai295/rateshield-golang`

## Packages

| Package | Purpose |
|---|---|
| `middleware/nethttp` | `NewMiddleware`, which wraps any `http.Handler` |
| `banlist` | `BanList`: temporary and permanent bans, and automatic banning |
| `store` | `Store` interface, `Decision`, and the in-memory `NewMemoryStore` |
| `store/postgres` | PostgreSQL-backed `Store` |
| `store/mongodb` | MongoDB-backed `Store` |
| `headers` | Client IP extraction and `X-RateLimit-*` / `Retry-After` headers |
| `logger` | A text `slog` logger that writes to standard output |

## Installation

```bash
go get github.com/senpai295/rateshield-golang
```

Requires Go 1.25 or later, as declared in `go.mod`.

## Quick start

```go
package main

import (
	"log"
	"net/http"
	"time"

	"github.com/senpai295/rateshield-golang/banlist"
	"github.com/senpai295/rateshield-golang/middleware/nethttp"
	"github.com/senpai295/rateshield-golang/store"
)

func main() {
	bans, err := banlist.NewBanList(nil)
	if err != nil {
		log.Fatal(err)
	}

	mw, err := nethttp.NewMiddleware(nethttp.Options{
		Limit:   100,
		Window:  time.Minute,
		Store:   store.NewMemoryStore(),
		BanList: bans,
	})
	if err != nil {
		log.Fatal(err)
	}
	defer mw.Close()

	mux := http.NewServeMux()
	mux.HandleFunc("GET /", func(w http.ResponseWriter, _ *http.Request) {
		w.Write([]byte("ok"))
	})

	log.Fatal(http.ListenAndServe(":8080", mw.Wrap(mux)))
}
```

## How a request is handled

1. The `KeyFunc` derives a key for the client. An empty key is replaced with `"unknown"`.
2. If the key is banned, the request gets **403 Forbidden**. The store is not touched, so banned requests don't use up the limit.
3. The store records the request. If the store returns an error, the request gets **503 Service Unavailable**, unless `FailOpen` is set.
4. Rate-limit headers are set (see below). If the request is within the limit, the next handler runs.
5. If the request is over the limit, the violation is recorded with the ban list. The client gets **429 Too Many Requests**, unless `OnLimited` is set. A violation can start an automatic ban.

Rate-limit headers, set on every response that reaches the store:

| Header | Meaning |
|---|---|
| `X-RateLimit-Limit` | Requests allowed per window |
| `X-RateLimit-Remaining` | Requests left in the current window |
| `X-RateLimit-Reset` | Unix time when the window resets |
| `Retry-After` | Seconds to wait, set on denied requests (minimum 1) |

## Default response bodies

With the default `DefaultResponseType` (`"json"`):

```json
{"message": "Rate limit reached"}
```

Set `DefaultResponseType` to any other value, such as `"text"`, for plain text. The value is case-insensitive and ignores surrounding spaces.

| Situation | Status | Default message |
|---|---|---|
| Temporary ban | 403 | `Client is banned for %d seconds`, with `Retry-After` set |
| Permanent ban | 403 | `Client is permanently banned` |
| Over the limit | 429 | `Rate limit reached` |
| Store failure | 503 | `Rate limiter unavailable` |

Override the text with `ResponseMessage`. The `OnBan` format string receives an integer number of seconds.

## Options

| Field | Required | Description |
|---|---|---|
| `Limit` | yes | Requests per client per window. Must be greater than zero. |
| `Window` | yes | Window length. The window starts with a client's first request and resets when it expires. Must be greater than zero. |
| `Store` | yes | Counter storage. The middleware does **not** close it; the caller owns it. |
| `BanList` | no | Ban state. If nil, the middleware creates an empty list. |
| `AutoBan` | no | Automatic banning. Used only when `BanList` is nil. Do not set both. |
| `KeyFunc` | no | Derives the client key. Defaults to the client IP. |
| `TrustProxy` | no | Read the client IP from `X-Forwarded-For` or `X-Real-IP` when `KeyFunc` is nil. See Security. |
| `FailOpen` | no | Allow requests when the store fails, instead of returning 503. |
| `OnLimited` | no | Replaces the default 429 response. Headers are already set. |
| `OnBan` | no | Replaces the default 403 response. Receives seconds, or 0 for permanent bans. |
| `ResponseMessage` | no | Text for the default responses. |
| `DefaultResponseType` | no | `"json"` (default) or plain text. |
| `Logger` | no | `*slog.Logger` for events. Defaults to `slog.Default()`. |
| `SweepInterval` | no | How often expired temporary bans are removed. Defaults to one second. |

### Client keys

The default key is the client IP address. Use `KeyFunc` to limit by something else, such as an API key:

```go
KeyFunc: func(r *http.Request) string {
	return "api-key:" + r.Header.Get("X-Api-Key")
},
```

**Only use credentials that have already been validated.** The middleware trusts whatever key `KeyFunc` returns. If a client can send any key value, it can rotate keys to get a fresh allowance each time. Either validate the key first, as the example does, or fall back to the IP address for unknown keys. The example in `example/main.go` does this.

Bans must use the same key as `KeyFunc`. For the default generator, that is the IP address.

## Banning clients

### Automatic bans

```go
bans, err := banlist.NewBanList(&banlist.AutoBanOptions{
	Threshold: 5,           // violations...
	Window:    time.Minute, // ...within this window...
	Duration:  time.Hour,   // ...cause a ban for this long.
})
```

Pass `bans` as `Options.BanList`. A violation is one request over the limit. The request that starts a ban still gets 429. Later requests get 403 until the ban expires.

### Manual bans

Use the list returned by `Middleware.BanList()`, or the list you passed in:

```go
mw.BanList().Ban("203.0.113.9", time.Hour, time.Now()) // temporary
mw.BanList().Ban("203.0.113.9", 0, time.Now())         // permanent

mw.BanList().Unban("203.0.113.9")                       // lift the ban
b, banned := mw.BanList().Status("203.0.113.9", time.Now())
```

`Status` returns `Ban{Permanent, Remaining}`. A permanent ban has `Remaining` set to zero.

A longer existing ban is never shortened by a later `Ban` call, and an existing permanent ban is never replaced by a temporary one.

### Expiry

A background sweep removes expired temporary bans once per `SweepInterval`, and logs each one as `client.unbanned` with `reason: "expired"`. Enforcement doesn't depend on the sweep: an expired ban stops applying at its exact expiry time.

## Stores

### In-memory

```go
store.NewMemoryStore()
```

Counts are kept in process memory. Expired keys are removed about once a minute, so memory is bounded by the number of clients seen in the last window. Counts are not shared between processes.

### PostgreSQL

Apply `store/postgres/schema.sql` to your database, then:

```go
pgStore, err := postgres.New(ctx, os.Getenv("DATABASE_URL"))
if err != nil {
	return err
}
defer pgStore.Close()
```

The store upserts one row per key in a `rate_limits` table. Each increment is a single statement, so concurrent requests can't double-count.

### MongoDB

```go
mgStore, err := mongodb.New(ctx, mongoURL, "mydb", "") // "" uses the "rate_limits" collection
if err != nil {
	return err
}
defer mgStore.Close()
```

Each increment is a single `findOneAndUpdate` with a pipeline, which requires MongoDB 4.2 or later.

### Your own backend

Implement `store.Store`:

```go
type Store interface {
	Allow(ctx context.Context, key string, limit int, window time.Duration) (Decision, error)
	Reset(ctx context.Context, key string) error
	Close() error
}
```

`Allow` must count one request for `key` and report whether it is within `limit`. It must be safe for concurrent use, and it must be atomic: two concurrent calls must never both see the same count. `example/customstore` shows how to adapt a simple increment-with-expiry backend such as Redis.

## Logging

Pass a `*slog.Logger` as `Options.Logger`. Every event has an `event` attribute:

| Event | Level | When |
|---|---|---|
| `request.allowed` | debug | Request within the limit (not emitted by this package yet; see below) |
| `request.limited` | warn | Request over the limit |
| `request.banned` | warn | Request from a banned client |
| `client.banned` | warn | A client was banned by violations |
| `client.unbanned` | info | A temporary ban expired (`reason: "expired"`) |
| `request.error` | error | The store failed |

Each event carries a `client` attribute: a 12-character SHA-256 fingerprint of the key. The same client always gets the same fingerprint, so you can correlate events without writing tokens, API keys, or IP addresses to logs. Request events also include `method` and `path`, without the query string.

Manual `Ban` and `Unban` calls don't log anything themselves. Log them in your admin code if you need an audit trail.

## Security notes

- **`TrustProxy`.** When it is `true` and `KeyFunc` is nil, the client IP comes from the first `X-Forwarded-For` entry, then `X-Real-IP`. Clients can set these headers, so enable `TrustProxy` only behind a proxy that overwrites them.
- **Credentials.** Validate API keys and tokens before using them as keys. See Client keys above.
- **Bans are per process.** A ban applied on one instance is not seen by other instances. Shared bans across instances aren't supported yet.
- **Raw keys stay out of logs.** Logs only contain fingerprints. Error messages from your `Store` implementation are logged as-is, so avoid putting secrets in those.
- **Store failures.** By default, a failing store returns 503, so an outage can't silently disable limiting. `FailOpen` trades that protection for availability.

## Development

```bash
make test    # go test -race -v ./...
make vet     # go vet ./...
make run     # runs example/main.go
make clean
```

The example server reads these environment variables:

| Variable | Default | Meaning |
|---|---|---|
| `ADDR` | `:8080` | Listen address |
| `STORE_TYPE` | `memory` | `memory`, `postgres`, or `mongodb` |
| `DATABASE_URL` | | Required for `postgres` and `mongodb` |
| `DATABASE_NAME` | | Required for `mongodb` |

Try it with the example keys:

```bash
curl -i -H "X-Api-Key: example-key-1" http://localhost:8080/healthz
```

## Project layout

```text
banlist/            ban list, violations, automatic banning
headers/            client IP extraction and response headers
logger/             slog text logger
middleware/nethttp/ the HTTP middleware
store/              Store interface, Decision, in-memory store
store/postgres/     PostgreSQL store and schema
store/mongodb/      MongoDB store
example/            runnable server and a custom-store example
```

## Related projects

- **Node.js / Express:** [`rateshield`](https://github.com/senpai295/rateshield) is a fixed-window rate-limiting middleware for Express, written in TypeScript. It includes automatic and manual client bans, standard `RateLimit-*` headers, and structured logging. It's published on npm as [`@senpai295/rateshield`](https://www.npmjs.com/package/@senpai295/rateshield). It requires Node.js 18+ and Express 4.18+ or 5.

## License

See `LICENSE`.