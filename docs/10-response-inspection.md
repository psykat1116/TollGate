# Stage 10: Inspect responses for leaked secrets

**Commit:** `c01ad8e`, **File:** `app/response.go` (new), `app/body.go`, `app/main.go`

**Code today:** `internal/response/response.go` (moved during the [restructure](../README.md#project-structure); names in this doc are as they were in the commit)

## The problem

A perfectly clean request can still produce a dangerous **answer**:

```
GET /debug  →  500  {"debug":"INTERNAL_KEY_7F2A"}
```

Request rules can't catch this, because the secret only exists in the response.

## The idea: check the answer before anyone sees it

```json
"response": {
  "max_bytes": 65536,
  "deny_patterns": ["INTERNAL_KEY_[A-Z0-9]+"]
}
```

Because we already buffer the full response (stage 3), we can inspect it **before** sending a single byte, status line or header to the client.

## Checks, in order

| Check                                                              | Result                           |
| ------------------------------------------------------------------ | -------------------------------- |
| Body bigger than `max_bytes` (we read `max_bytes + 1` to know) | `502 response_too_large`       |
| Body cut short (shorter than its `Content-Length`)               | `502 origin_unavailable`       |
| A deny pattern matches                                             | `403 response_leak`            |
| None                                                               | the original response, unchanged |

A denial sends **nothing** from the origin: not the body, not the status, not even `X-Request-Id`. It is just our standard JSON error.

## Where we look for the secret

1. **The raw text** of the body, always.
2. If the body is **valid JSON**, also every decoded string: values *and *keys, at every depth, *including both values of a duplicated key*. That catches tricks like:

   ```json
   {"debug":"\u0049NTERNAL_KEY_7F2A","debug":"clean"}
   ```

   (`\u0049` is `I`.)

If the JSON is invalid (for example, it contains `NaN`), we just do the raw text check, and don't reject it for being bad JSON.

We **don't** join strings together, normalize Unicode, or base64-decode. So `{"a":"INTERNAL_","b":"KEY_1"}` passes.

## Log mode does not apply here

Response checks are **always enforced**, even in log mode. A leak replaces any earlier log-mode `X-WAF-Match`. The request-side diagnostics (scores, detector status) are still shown.

## Code

- `responsePolicy.readResponse(body)`: bounded read, then the order of checks above.
- `responsePolicy.leaks(body)`: raw check, then the JSON token walk.
- `writeRequestError` now also accepts diagnostics, so these errors keep the score headers.
