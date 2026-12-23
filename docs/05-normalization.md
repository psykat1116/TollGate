# Stage 5: Decode and normalize before matching

**Commit:** `6c74991`, **File:** `app/inspect.go` (new), `app/main.go`

**Code today:** `internal/inspect/inputs.go` (moved during the [restructure](../README.md#project-structure); names in this doc are as they were in the commit)

## The problem

The app *decodes* input before using it, but the stage 4 rules looked at raw bytes. An attacker can hide `union select` like this:

```
/search?q=union+select+password+from+users
```

The raw text contains `union+select`, which does not match `union select`. The app, however, turns `+` into a space and sees `union select`.

## The idea: an "inspection view"

We make a **decoded copy** of the request just for checking it. We **never change** what we forward: the app still gets the original bytes.

With `"normalization": true` in the policy, the inspection inputs become:

| Source                                | Inspection input                                                |
| ------------------------------------- | --------------------------------------------------------------- |
| Path                                  | Percent-decoded once (`%3C` becomes `<`), `+` stays `+` |
| Query                                 | Each **value** decoded once, `+` becomes a space        |
| Headers listed in `inspect_headers` | Each occurrence, as is                                          |
| Body                                  | The text                                                        |

Then **every** input gets two more treatments:

- **NFKC normalization**: look-alike Unicode is folded, for example the full-width `＜ＳＣＲＩＰＴ` becomes `<SCRIPT`.
- **Case folding**: `<SCRIPT` becomes `<script`, and `Straße` becomes `strasse`.

## Important rules

- **Decode exactly once.** `%253C` decodes to `%3C`, not `<`. Decoding again could invent attacks in innocent text.
- **Inputs stay separate.** `?a=union&b=select` must *not* match `union select`, because they are two different values.
- **Query names are not inspected.** In `name=value`, only the value is. A bare parameter like `?union+select` is inspected whole.
- **Broken encodings are rejected.** `%ZZ` or invalid UTF-8 (`%FF`) means we cannot know what the app would see, so we answer `400 {"error":{"rule":"invalid_request"}}` before contacting the app.

## Main functions

- `inspectionInputs(r, body)`: builds the list of strings to check.
- `queryInspectionInputs(rawQuery)`: splits the query by hand. We don't use Go's `r.URL.Query()`, because it silently drops broken pairs.
- `decodeQueryComponent(s)`: decodes once and checks the UTF-8.

## Examples

| Request                      | Inspected as     | Result                    |
| ---------------------------- | ---------------- | ------------------------- |
| `q=%3Cscript%3E`           | `<script>`     | blocked                   |
| `q=%253Cscript%253E`       | `%3cscript%3e` | allowed (one decode only) |
| `X-Search: ＜ＳＣＲＩＰＴ` | `<script`      | blocked                   |
| `q=tea+cup`                | `tea cup`      | allowed                   |
