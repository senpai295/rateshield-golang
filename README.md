# rateshield-golang

Rate limiting and ban lists for Go HTTP services. Includes `net/http` middleware, in-memory, PostgreSQL, and MongoDB stores, and a hook for your own backend.

Also available for Node.js: [`@senpai295/rateshield`](https://github.com/senpai295/rateshield) (`npm install @senpai295/rateshield`).

## Install

```bash
go get github.com/senpai295/rateshield-golang@latest
```

## Packages

| Import path | Use it for |
| --- | --- |
| `middleware/nethttp` | `Middleware`, which wraps any `http.Handler` |
| `store` | `Store` interface, `Decision`, and the in-memory `NewMemoryStore` |
| `store/postgres` | Persistent store backed by PostgreSQL |
| `store/mongodb` | Persistent store backed by MongoDB |
| `banlist` | Temporary and permanent bans |
| `headers` | `ClientIP` and the `X-RateLimit-*` / `Retry-After` header helpers |
| `errors` | Sentinel errors for use with `errors.Is` |
| `logger` | A `log/slog` text logger |

Full API reference: [pkg.go.dev/github.com/senpai295/rateshield-golang](https://pkg.go.dev/github.com/senpai295/rateshield-golang).

## Quick start

```go
package main

import (
    "net/http"
    "time"

    "github.com/senpai295/rateshield-golang/middleware/nethttp"
    "github.com/senpai295/rateshield-golang/store"
)

func main() {
    mux := http.NewServeMux()
    mux.HandleFunc("GET /hello", func(w http.ResponseWriter, _ *http.Request) {
        w.Write([]byte("hello"))
    })

    handler := nethttp.Middleware(nethttp.Options{
        Limit:  100,
        Window: time.Minute,
        Store:  store.NewMemoryStore(),
    })(mux)

    http.ListenAndServe(":8080", handler)
}
```

Requests that pass through the limiter get `X-RateLimit-Limit`, `X-RateLimit-Remaining`, and `X-RateLimit-Reset` (Unix time). Requests over the limit receive `429 Too Many Requests` with `Retry-After`.

## Choosing a store

The in-memory store is per process. Use PostgreSQL or MongoDB when several instances must share counts.

### PostgreSQL

Apply the schema once:

```bash
psql "$DATABASE_URL" -f store/postgres/schema.sql
```

```go
pgStore, err := postgres.New(ctx, os.Getenv("DATABASE_URL"))
if err != nil {
    log.Fatal(err)
}
defer pgStore.Close()

handler := nethttp.Middleware(nethttp.Options{
    Limit:  100,
    Window: time.Minute,
    Store:  pgStore,
})(mux)
```

Counts use an atomic `INSERT ... ON CONFLICT`, so concurrent requests from multiple instances are counted correctly. Expired rows are reset on the next request but not deleted. Schedule a cleanup:

```sql
DELETE FROM rate_limits WHERE reset_at < NOW();
```

### MongoDB

```go
mgStore, err := mongodb.New(ctx, os.Getenv("DATABASE_URL"), os.Getenv("DATABASE_NAME"), "")
if err != nil {
    log.Fatal(err)
}
defer mgStore.Close()
```

The store writes to a `rate_limits` collection, which MongoDB creates on the first request. It requires MongoDB 4.2 or later. Like PostgreSQL, it does not delete expired documents:

```javascript
db.rate_limits.deleteMany({ reset_at: { $lt: new Date() } })
```

### Custom store

Implement `store.Store`:

```go
type Store interface {
    Allow(ctx context.Context, key string, limit int, window time.Duration) (Decision, error)
    Reset(ctx context.Context, key string) error
    Close() error
}
```

Add a compile-time check so a missing method fails the build:

```go
var _ store.Store = (*Store)(nil)
```

If your backend supports an atomic increment with expiry (Redis `INCR` and `EXPIRE`, DynamoDB, Memcached), implement that and wrap it. See [`example/customstore/store.go`](example/customstore/store.go) for a complete example.

## Keys: KeyFunc

By default, the client IP is the key. `KeyFunc` changes it, for example to limit by API key:

```go
func apiKeyFunc(r *http.Request) string {
    if apiKey := r.Header.Get("X-Api-Key"); apiKey != "" {
        h := hashKey(apiKey) // SHA-256 hex of the key
        if _, ok := validAPIKeyHashes[h]; ok {
            return "api-key:" + h
        }
    }
    return headers.ClientIP(r, false)
}
```

Pass it as `KeyFunc: apiKeyFunc`. A complete version is in [`example/main.go`](example/main.go#L137).

Bans use the same key, so ban what `KeyFunc` returns.

## Bans

The middleware never bans clients on its own. Call `BanList` from your code:

```go
bl := banlist.New()
handler := nethttp.Middleware(nethttp.Options{
    Limit:   100,
    Window:  time.Minute,
    Store:   limiter,
    BanList: bl,
})(mux)

bl.Ban("203.0.113.7", 15*time.Minute) // temporary ban
bl.Ban("203.0.113.8", 0)              // permanent ban
bl.Unban("203.0.113.7")
```

Banned clients receive `403 Forbidden` and are not counted against the limit.

## Custom responses

`OnLimited` replaces the default 429 response. The middleware sets the rate-limit headers first, so the handler only writes the body:

```go
func onLimited(w http.ResponseWriter, _ *http.Request, dec store.Decision) {
    w.Header().Set("Content-Type", "application/json; charset=utf-8")
    w.WriteHeader(http.StatusTooManyRequests)
    _ = json.NewEncoder(w).Encode(map[string]any{
        "error":               true,
        "message":             "Too many requests, please try again later",
        "retry_after_seconds": int(dec.RetryAfter.Seconds()),
    })
}
```

Pass it as `OnLimited: onLimited`. `OnBan` works the same way for banned clients. For short messages without a custom handler, set `ResponseMessage` or `DefaultResponseType` (`"json"` or `"text"`).

## Behind a proxy

Set `TrustProxy: true` only when a reverse proxy overwrites `X-Forwarded-For` and `X-Real-IP`. Otherwise clients can set these headers and avoid the limit.

If the store fails, requests receive `503 Service Unavailable`. Set `FailOpen: true` to allow them through instead.

## Running the example server

`example/main.go` is a demo server with a 10-requests-per-minute limit. It reads these environment variables:

| Variable        | Default  | Description                                              |
| --------------- | -------- | -------------------------------------------------------- |
| `ADDR`          | `:8080`  | Listen address                                           |
| `STORE_TYPE`    | `memory` | `memory`, `postgres`, or `mongodb`                       |
| `DATABASE_URL`  | none     | Required for `postgres` and `mongodb`                    |
| `DATABASE_NAME` | none     | Required for `mongodb`                                   |

```bash
go run ./example
```

## Testing

```bash
go test -race ./...
```


### License

MIT. See the [LICENSE](https://github.com/senpai295/rateshield-golang/blob/main/LICENSE) file.
