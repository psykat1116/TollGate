# Stage 3: Clean up headers and return safe errors

**Commit:** `b5c4561`, **File:** `app/main.go`

**Code today:** `internal/proxy/headers.go`, `internal/proxy/errors.go` (moved during the [restructure](../README.md#project-structure); names in this doc are as they were in the commit)

## The goal

1. Do not let headers that belong to *one connection* leak into the other.
2. Do not let anyone fake the firewall's own `X-WAF-*` headers.
3. If the origin fails, answer with a clean, standard error, and never with half of the origin's response.

## Idea 1: there are two separate connections

```
Client ══ connection A ══ Firewall ══ connection B ══ Origin
```

Some headers only describe *one* connection. Examples are `Connection: close`, `Keep-Alive` and `Transfer-Encoding`. They are called **hop-by-hop**. If we copied a client's `Connection: close` to the origin, the client would be controlling *our* connection. So we remove them in **both directions**:

- The fixed list: `Connection, Keep-Alive, Proxy-Authenticate, Proxy-Authorization, TE, Trailer, Transfer-Encoding, Upgrade`.
- Any header *named inside* `Connection`. For example, `Connection: X-Temp` means "`X-Temp` is connection-only too", so it is removed as well.
- All comparisons ignore case (`connection` = `Connection`).

## Idea 2: only the firewall speaks `X-WAF-*`

Later the firewall reports decisions in headers like `X-WAF-Match`. An origin or client could send a fake `X-WAF-Match: xss-script`. So every header starting with `X-WAF-` is deleted in both directions, and the firewall adds its own afterwards.

**Function:** `sanitizeHeaders(h)` does all of the above.

## Idea 3: buffer first, then release

We read the **entire** origin body before sending *anything* to the client. If the read fails (the origin crashed, or the body is shorter than its `Content-Length`), we can still replace the answer with our own error:

```
HTTP 502
Content-Type: application/json
X-WAF-Match: origin_unavailable

{"error":{"rule":"origin_unavailable"}}
```

**Function:** `writeOriginUnavailable(w)`. It also clears any origin headers that were already copied, so nothing from the origin leaks.

`/health` still works even when the origin is down, because it never contacts the origin.
