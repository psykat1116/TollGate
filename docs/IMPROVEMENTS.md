# What we can improve

The firewall works and is well tested, but it was built to pass a course's
tests, step by step. This page lists what would make it safer, sturdier and
easier to run for real. Each item says **what the problem is today**, **why
it matters**, and **how to fix it**, roughly in order of importance.

Effort: **S** = an hour or two, **M** = a day, **L** = several days.

## Summary

| # | Improvement | Area | Priority | Effort |
|---|-------------|------|----------|--------|
| 1 | Add server timeouts (slow-client protection) | Safety | High | S |
| 2 | Limit memory use by default | Safety | High | S |
| 3 | Reject unknown fields in the policy file | Safety | High | S |
| 4 | Graceful shutdown | Operations | High | S |
| 5 | Circuit breaker for the ML detector | Reliability | High | M |
| 6 | Structured logs and an audit trail | Operations | High | M |
| 7 | Metrics (blocks per rule, detector health) | Operations | Medium | M |
| 8 | Configurable timeouts and limits | Operations | Medium | S |
| 9 | Forwarding headers (`X-Forwarded-For`, `Via`) | Proxy | Medium | S |
| 10 | Allow rules / per-route exceptions | Detection | Medium | M |
| 11 | Per-rule actions (block one rule, log another) | Detection | Medium | M |
| 12 | Inspect more of the request | Detection | Medium | M |
| 13 | Lenient JSON decoding for responses | Detection | Low | S |
| 14 | Rate limiting | Detection | Medium | M |
| 15 | Fuzz tests and benchmarks | Testing | Medium | M |
| 16 | CI pipeline and linting | Tooling | Medium | S |
| 17 | Docker and docker-compose | Tooling | Low | S |
| 18 | Policy hot reload | Operations | Low | M |
| 19 | Wider HTTP support (HEAD, OPTIONS, TLS, WebSockets) | Proxy | Low | L |
| 20 | A real ML detector | Detection | Low | L |
| 21 | Refresh the step docs | Docs | Low | S |

---

## Safety: things an attacker could exploit today

### 1. Add server timeouts (slow-client protection)

**Today:** `cmd/tollgate/main.go` starts the server with
`http.ListenAndServe(...)`, which has **no timeouts**.

**Why it matters:** an attacker can open many connections and send a request
one byte every few seconds (a "Slowloris" attack). Each connection stays open
forever, and the server eventually runs out of resources. A firewall is
exactly the thing that should not fall over first.

**How:** use an `http.Server` with limits:

```go
srv := &http.Server{
    Addr:              *listenFlag,
    Handler:           proxy.NewHandler(p),
    ReadHeaderTimeout: 5 * time.Second,
    ReadTimeout:       15 * time.Second,
    WriteTimeout:      30 * time.Second,
    IdleTimeout:       60 * time.Second,
    MaxHeaderBytes:    64 << 10,
}
```

### 2. Limit memory use by default

**Today:** the request body is fully buffered, with no limit unless the policy
has `inspection.max_body_bytes`. The response body has no limit unless the
policy has `response.max_bytes`. See `inspect.ReadBody` and `response.Read`:
a limit of `0` means "read everything".

**Why it matters:** one 2 GB upload (or a huge origin response) is held
entirely in memory. A few at once can crash the firewall.

**How:**
- Use safe defaults when the policy says nothing, for example 1 MiB for
  requests and 10 MiB for responses, and let the policy raise them.
- Optionally cap how many requests are handled at once (a semaphore in
  `NewHandler`), so total memory is bounded too.

### 3. Reject unknown fields in the policy file

**Today:** `policy.Load` uses `json.Unmarshal`, which silently **ignores**
fields it doesn't know.

**Why it matters:** a typo turns a protection off without any warning. For
example, `"normalisation": true` (British spelling) or `"virtual_patch"`
(missing `es`) are simply ignored, and the firewall starts up looking healthy.

**How:**
- Decode with `json.NewDecoder(...)` and `dec.DisallowUnknownFields()`.
- Add checks after loading: unique rule IDs, nonempty terms, positive
  weights and thresholds, `ml_medium <= ml_high`, patch methods in upper case,
  route paths starting with `/`.
- Add a `tollgate --check-policy file.json` flag that validates a policy and exits.
  This is handy before a deploy.

---

## Reliability and operations

### 4. Graceful shutdown

**Today:** stopping the firewall (Ctrl+C, or `SIGTERM` from Docker or
Kubernetes) kills requests that are in the middle of being handled.

**How:** listen for `SIGINT`/`SIGTERM` with `signal.NotifyContext`, then call
`srv.Shutdown(ctx)` with a deadline, so in-flight requests can finish.

### 5. Circuit breaker for the ML detector

**Today:** when the detector is down or slow, **every** request still tries
it and waits up to 200 ms before falling back. During an outage, that adds
200 ms of delay to all traffic.

**How:** add a small circuit breaker in `internal/detector`. After, say, 5
failures in a row, stop calling the detector for 10 seconds and report
`X-WAF-Detector-Status: unavailable` immediately. Then let one trial request
through to see whether it has recovered. Limiting the number of detector calls
running at once also stops a traffic spike from overloading it.

### 6. Structured logs and an audit trail

**Today:** the firewall only prints a few free-text lines to stderr
("Upstream Error", "Detector unavailable"). Nothing records *which* request
was blocked or why.

**Why it matters:** when a user reports "my request was blocked", you need to
find that request and see the rule, scores and path that caused it.

**How:**
- Use Go's `log/slog` with JSON output.
- Write one line per request: time, method, path (without the query, to avoid
  logging secrets), status, decision rule, heuristic score, ML score, detector
  status, origin latency and total latency.
- Generate a request ID, log it, and send it to the origin and back to the
  client (for example `X-WAF-Request-Id`), so logs on both sides can be
  matched.
- Never log request bodies or `Authorization` headers.

### 7. Metrics

**How:** expose a `/metrics` endpoint (Prometheus format) on a **separate
port**, so the internet can't reach it. Useful counters:
- requests by decision (`allowed`, `blocked`, `logged`) and rule ID;
- detector calls, failures, timeouts and latency;
- origin errors and latency;
- response denials (`response_leak`, `response_too_large`).

This shows false positives too: a rule that suddenly blocks many legitimate
requests stands out on a graph.

### 8. Configurable timeouts and limits

**Today:** some values are fixed in code: the origin timeout (2.5 s, chosen
for the course's 3 s test deadline), the detector deadline (200 ms) and the
connection pool sizes.

**How:** move them into flags or a `"limits"` section of the policy, keeping
today's values as defaults.

### 18. Policy hot reload

**Today:** a policy change needs a restart.

**How:** on `SIGHUP` (or when the file changes), load and validate the new
policy. If it's valid, swap it in with an `atomic.Pointer[policy.Policy]`; if
not, keep the old one and log the error. Requests already in progress keep
the policy they started with.

---

## Proxy behaviour

### 9. Forwarding headers

**Today:** the origin can't see the real client's IP address, because every
request seems to come from the firewall.

**How:** add `X-Forwarded-For` (appending to any existing value, but only
trusting it from known proxies), `X-Forwarded-Proto`, and a `Via` header. Or
use the standard `Forwarded` header. This is also needed for rate limiting
(item 14).

### 19. Wider HTTP support

**Today:** only `GET`, `POST`, `PUT`, `PATCH` and `DELETE` are allowed; `HEAD`
and `OPTIONS` get `405`. There's no TLS, no WebSockets, and no streaming,
because everything is fully buffered.

**How:** in rough order of usefulness:
1. `HEAD` and `OPTIONS` (browsers send `OPTIONS` for CORS).
2. TLS termination (`ListenAndServeTLS`, or automatic certificates).
3. Streaming for large downloads that don't need response inspection.
4. WebSocket upgrades, inspecting only the handshake.

---

## Detection quality

### 10. Allow rules and per-route exceptions

**Today:** a denylist match always wins. A legitimate article that *quotes*
`union select` is blocked; the demo shows this as a known false positive.
Route thresholds can't help, by design.

**How:** add narrow, explicit exceptions to the policy, for example "rule
`sql-union` does not apply to the `body` of `POST /articles`". Keep them as
specific as possible (route + method + rule + which input), and log every
time one is used.

### 11. Per-rule actions

**Today:** `mode` is all-or-nothing: either every rule blocks or every rule
only logs.

**How:** let each rule (and the score thresholds) have its own `action`:
`block` or `log`. That allows the safe way to roll out a new rule: run it in
`log` mode first, check the logs for false positives (items 6 and 7), then
switch it to `block`.

### 12. Inspect more of the request

**Today, these are not inspected:**
- **Cookies** and headers not listed in `inspect_headers`.
- **Query parameter names**, and **JSON object keys** in requests.
- **Multipart** form uploads, which get `415`, so file-upload endpoints can't
  be protected at all.
- **Other encodings** some apps decode, such as HTML entities (`&lt;script`),
  `%u003c`-style escapes, or base64.

**How:** add these as opt-in policy settings, one at a time, each with tests.
Keep the core rule that **each input is decoded exactly once**: decoding
again and again until something matches would block harmless text.

### 13. Lenient JSON decoding for responses

**Today:** if an origin response is *not* valid JSON (for example it contains
`NaN`), only the raw text is searched. A secret hidden with a JSON escape
inside such a body passes. There's a test documenting this
(`NaN body with escaped leak` in `internal/response/response_test.go`).

**How:** for invalid JSON, scan the raw body for `"..."` string literals,
decode each one on its own, and search it too.

### 14. Rate limiting

**Today:** an attacker can try thousands of variations per second until one
slips through. Each attempt is checked on its own.

**How:** a per-client-IP token bucket (`golang.org/x/time/rate`), returning
`429` with `{"error":{"rule":"rate_limited"}}`. A stricter limit for clients
that recently triggered blocks makes probing much slower.

### 20. A real ML detector

**Today:** `cmd/mockdetector` uses a toy keyword list. It exists to make demos
and tests work, and it doesn't really detect anything.

**How:** train a small model (for example character n-grams with logistic
regression) on public attack and legitimate datasets. Serve it with the same
`POST /classify` contract, and measure false positives on legitimate traffic
before trusting it. The firewall side needs no changes.

---

## Testing and tooling

### 15. Fuzz tests and benchmarks

**Today:** there are table tests and end-to-end tests, but no fuzzing or
benchmarks.

**How:**
- Go has built-in fuzzing (`func FuzzXxx`). Good targets are
  `jsonx.StrictValues`, `inspect.QueryInputs`, `inspect.BodyInputs` and
  `detector.ParseScore`. The fuzzer feeds them millions of strange inputs
  looking for panics or inconsistencies; for example "if `StrictValues`
  accepts it, `json.Valid` must too".
- Benchmarks (`func BenchmarkXxx`) for `inspect.Inputs` and a full request
  through the proxy, to see the cost of normalization and regex matching per
  request.
- Run tests with `-race` to catch data races.

### 16. CI pipeline and linting

**How:** a GitHub Actions workflow that runs `gofmt` (fail if anything
changes), `go vet`, `go test -race ./...`, `staticcheck` or `golangci-lint`,
and `make demo` on every push and pull request. Add `make lint` for the same
check locally.

### 17. Docker and docker-compose

**How:** a small multi-stage `Dockerfile` (build with `golang:1.25`, run from
a `distroless` image), and a `docker-compose.yml` that starts the firewall,
mock origin and mock detector together. Then `docker compose up` works on any
machine without installing Go.

### 21. Refresh the step docs

**Today:** `docs/01`–`docs/11` describe the code as it was in each
commit (`app/*.go`, lowercase function names). A "Code today" line points to
the new location, but the function names inside the text are the old ones.

**How:** either keep them as a history of each step (and say so clearly at
the top), or add a short "In today's code" section to each doc with the
current package and function names.

---

## A suggested order

1. **Quick safety wins (one sitting):** 1 (timeouts), 2 (default limits),
   3 (strict policy), 4 (graceful shutdown).
2. **See what it's doing:** 6 (logs), 7 (metrics), 16 (CI).
3. **Fewer false positives, safer rollouts:** 11 (per-rule actions), then 10
   (exceptions).
4. **Stay up when things break:** 5 (circuit breaker), 8 (configurable
   limits), 14 (rate limiting).
5. **Wider coverage:** 12, 13, 19, and 15 to keep it all honest.

For each change, add a scenario to `internal/scenario` (it then runs in both
`make test` and `make demo`), and write a `docs/NN-*.md` explainer like the
earlier steps.
