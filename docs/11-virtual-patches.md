# Stage 11: Virtual patch for a known flaw

**Commit:** `dbd1434`, **File:** `app/patches.go` (new), `app/main.go`

**Code today:** `internal/patch/patch.go` (moved during the [restructure](../README.md#project-structure); names in this doc are as they were in the commit)

## The problem

The export endpoint trusts whatever fields the client asks for:

```
POST /api/export   {"fields":["name","password_hash"]}
```

The app happily returns the password hash. Neither our rules nor the ML model flag this, because it looks like a normal request. It is a **bug in the app**.

## The idea: a "virtual patch"

Until the developers fix the app, the firewall enforces the fix:

```json
"virtual_patches": [{
  "id": "export-fields",
  "method": "POST",
  "path": "/api/export",
  "argument": "fields",
  "allowed_values": ["customer_id", "name"]
}]
```

In words: "For `POST /api/export`, the body's `fields` must be a nonempty list, and every item must be `customer_id` or `name`."

### Why an allowlist and not "forbid `password_hash`" ?

If the app later adds another private field, such as `ssn`, a blocklist would miss it. An allowlist only lets through what we **know** is safe.

## Rules

- **Route:** the method and the decoded path must match exactly. The query string doesn't matter. `/api/%65xport` matches; `/api/export/extra` and `/API/export` don't.
- **Body:** must be one valid JSON object with no duplicate keys anywhere. We reuse the strict parser from stage 9.
- **Argument:** must be a nonempty array of allowed strings. Comparison is exact (`"Name"` ≠ `"name"`). Other keys in the body are ignored.
- **Reject, never repair:** we don't remove `password_hash` and forward the rest, because that would run a different request than the user sent.

| Body                                    | Result                       |
| --------------------------------------- | ---------------------------- |
| `{"fields":["customer_id","name"]}`   | allowed, forwarded unchanged |
| `{"fields":["name","password_hash"]}` | `403 export-fields`        |
| `{"fields":[]}`                       | `403`                      |
| `{"fields":"name"}`                   | `403` (not a list)         |
| `{"fields":["Name"]}`                 | `403` (wrong case)         |

## Where it sits in the pipeline

After all earlier request checks, and before forwarding. It is **always enforced**: in log mode, and when the detector is down. Score diagnostics are kept on the `403`.

If several patches match a request, all must pass, and the first failure supplies the rule ID.

## Code

- `virtualPatch.applies(r)`: does this patch cover this request?
- `virtualPatch.allows(body)`: does the body satisfy it?
- `policy.failingPatch(r, body)`: the first patch that fails, if any.

## Honest limitations

A virtual patch is a temporary bandage. It does **not** check who the user is or whether they own the records. The real fix still belongs in the app.
