# Stage 9: Parse JSON and form bodies

**Commit:** `3d1401e`, **File:** `app/body.go` (new), `app/inspect.go`, `app/main.go`

**Code today:** `internal/inspect/body.go`, `internal/jsonx/jsonx.go` (moved during the [restructure](../README.md#project-structure); names in this doc are as they were in the commit)

## The problem

JSON can hide text using escapes. This body contains `<script>`, but you can't see it:

```json
{"comment":"\u003c\u0073\u0063\u0072\u0069\u0070\u0074\u003e..."}
```

The app decodes the JSON and gets `<script>alert(1)</script>`. Our raw-text check missed it.

## The idea: read the body like the app does

With `"inspection": {"max_body_bytes": 4096}` in the policy, a nonempty body is parsed according to its `Content-Type`:

| Media type                            | What we inspect                                                                  |
| ------------------------------------- | -------------------------------------------------------------------------------- |
| `application/json`                  | every **string value**, at any depth (not keys, numbers, booleans or null) |
| `application/x-www-form-urlencoded` | every **value**, decoded once like a query                                 |
| `text/plain`                        | the text as is                                                                   |

`Application/JSON; charset=utf-8` counts as `application/json`, because case and parameters are ignored.

The app still gets the **original bytes**. Parsing is only for inspection.

## Size limit

We read at most `limit + 1` bytes. Getting the extra byte proves the body is too big, without reading all of it.

- Exactly 4096 bytes: OK.
- 4097 bytes: `413 body_too_large`.

It counts **bytes**, not characters: `éé` is 4 bytes.

## What we refuse

We reject anything we cannot fully understand, even in log mode:

| Problem                                                                                                              | Answer                                 |
| -------------------------------------------------------------------------------------------------------------------- | -------------------------------------- |
| Body too big                                                                                                         | `413 body_too_large` (checked first) |
| `Content-Encoding: gzip` or similar, unknown media type, or no media type                                          | `415 unsupported_body`               |
| Invalid UTF-8, broken JSON, extra data after the JSON, `NaN`, **duplicate keys**, bad `%` escape in a form | `400 invalid_request`                |

**Why are duplicate keys dangerous?** In `{"name":"a","name":"b"}`, the firewall might check `"a"` while the app uses `"b"`. If we can't be sure what the app sees, we refuse.

An **empty body** adds nothing and needs no media type.

## How the JSON check works in Go

`json.Unmarshal` into a map silently keeps only the last duplicate key, so we:

1. use `json.Valid(body)` to check that the whole thing is one valid JSON value,
2. walk through it token by token with `json.Decoder.Token()`, tracking the keys seen in **each** object to catch duplicates, and
3. require `io.EOF` at the end, so nothing extra follows.

**Functions:** `readBody`, `bodyInspectionInputs`, `jsonStringValues`, `walkJSON`, `formValues`. A small `requestError` type carries the status and rule for each refusal.
