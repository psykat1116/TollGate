# Stage 4: Block or log requests matching attack rules

**Commit:** `dbc9cd0`, **File:** `app/main.go`

**Code today:** `internal/policy/policy.go`, `internal/decision/decision.go` (`MatchDenylist`) (moved during the [restructure](../README.md#project-structure); names in this doc are as they were in the commit)

## The goal

Stop obvious attacks such as `<script>alert(1)</script>` (cross-site scripting, XSS) before they reach the app. Also offer a "watch only" mode, because rules can also match innocent text.

## The policy file

Read once at startup from `--policy`:

```json
{
  "mode": "block",
  "denylist": [
    { "id": "sql-union",  "term": "union select" },
    { "id": "xss-script", "term": "<script" }
  ]
}
```

- **`mode`**: `block` (the default) or `log`.
- **`denylist`**: rules. Each one has an ID and a literal text `term`.

## How matching works

We look at two **inspection inputs**, separately:

1. the raw request target (path + query, exactly as sent), and
2. the body as text.

A rule matches if its `term` appears inside either input: a plain, case-sensitive substring search. Rules are tried **in policy order**, and the first match wins.

**Functions:** `loadPolicy()` reads the file; `policy.match()` does the search.

## What happens next

| Situation             | Client gets                                           | Does the app see the request? |
| --------------------- | ----------------------------------------------------- | ----------------------------- |
| Match, `block` mode | `403` + `{"error":{"rule":"xss-script"}}`         | **No**                  |
| Match, `log` mode   | the app's normal answer + `X-WAF-Match: xss-script` | Yes                           |
| No match              | the app's normal answer, no `X-WAF-Match`           | Yes                           |

## One error format for everything

`writeOriginUnavailable` became the general `writeError(w, status, rule)`. Every error the firewall makes now looks the same:

```json
{"error":{"rule":"<id>"}}
```

with `X-WAF-Match: <id>`. It never echoes the attack text back to the client.

## Try it

```
curl -i http://127.0.0.1:8080/preview -H 'Content-Type: text/plain' \
     --data-binary '<script>alert(1)</script>'
# block mode: 403 {"error":{"rule":"xss-script"}}
```
