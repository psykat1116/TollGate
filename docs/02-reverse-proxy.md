# Stage 2: Forward traffic to the app (reverse proxy)

**Commit:** `cec5a62`, **File:** `app/main.go`

**Code today:** `internal/proxy/proxy.go` (`New`, `forward`, `upstreamURL`, `copyResponseHeaders`) (moved during the [restructure](../README.md#project-structure); names in this doc are as they were in the commit)

## The goal

Make legitimate traffic work before adding any security. Every request (except `/health`) is passed to the origin app, and the app's answer is passed back.

```
Client -- GET /search?q=tea+cup --> Firewall --> Origin
Client <-- 200 + body ------------- Firewall <-- Origin
```

## The idea: be a perfect copy machine

A proxy must not change anything the app or the client cares about.

| Direction | Keep exactly                                                    | Adjust                                         |
| --------- | --------------------------------------------------------------- | ---------------------------------------------- |
| Request   | method, path, query, body bytes, headers like `Authorization` | `Host` must name the origin                  |
| Response  | status, body bytes, headers like `X-Request-Id`               | `Content-Length` must match the body we send |

## What changed

- **`--origin` flag** is parsed and stored in a `proxy` struct.
- **`upstreamURL()`** glues the origin address to the client's *raw* path and query. "Raw" matters: `q=tea+cup` must stay `tea+cup`, not be decoded and re-encoded.
- **`proxy.ServeHTTP()`** does three things:
  1. **Read** the whole client body (`io.ReadAll`) so we know its exact size.
  2. **Send** a copy of the request to the origin with Go's `http.Client`.
  3. **Copy** the origin's status, headers and body back to the client.

## Small details that matter

| Problem                                          | Fix                                                                                               |
| ------------------------------------------------ | ------------------------------------------------------------------------------------------------- |
| Go follows redirects automatically               | `CheckRedirect` returns `http.ErrUseLastResponse`, so a `302` is passed to the client as is |
| Go silently asks for gzip and unzips it          | `DisableCompression: true`, so bytes stay identical                                             |
| Go adds `User-Agent: Go-http-client`           | If the client sent none, we set it to `""`, which means "send nothing"                          |
| Go guesses a `Content-Type` or adds a `Date` | Setting the header to `nil` tells Go not to add it                                              |
| Tests have a 3-second deadline                   | Client timeout is 2.5 s                                                                           |

An origin **error** such as `400` or `500` is a normal answer and is passed through. Only "could not reach the origin at all" is a failure.

## Try it

```
curl -i 'http://127.0.0.1:8080/search?q=tea+cup'
# 200, X-Request-Id: course-origin, {"results":[{"item":"tea cup"}]}
```
