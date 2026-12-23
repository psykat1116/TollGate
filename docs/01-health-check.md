# Stage 1: Answer health checks

**Commit:** `1e28542`, **File:** `app/main.go`

**Code today:** `internal/proxy/handler.go` (moved during the [restructure](../README.md#project-structure); names in this doc are as they were in the commit)

## The goal

Before anything else, the firewall must prove it is alive. Tools like load balancers ask `GET /health` and expect `200 OK`.

## The idea

We start a web server on port **8080**, the port clients will talk to. For now it only knows one page:

| Request                         | Answer                     |
| ------------------------------- | -------------------------- |
| `GET /health`                 | `200 OK`                 |
| any other method on `/health` | `405 Method Not Allowed` |
| any other path                  | `404 Not Found`          |

## What changed

We uncommented the starter code in `main()`:

```go
handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
    if r.URL.Path != "/health" { http.NotFound(w, r); return }
    if r.Method != http.MethodGet { w.WriteHeader(http.StatusMethodNotAllowed); return }
    w.WriteHeader(http.StatusOK)
})

http.ListenAndServe(":8080", handler)
```

## Why a plain `HandlerFunc` and not `http.ServeMux`?

`ServeMux` "helps" by redirecting paths like `//search` or `/a/../b`. A firewall must pass paths through exactly as the client sent them, so we use one function that sees every request.

## Try it

```
curl -i http://127.0.0.1:8080/health   # HTTP/1.1 200 OK
```
