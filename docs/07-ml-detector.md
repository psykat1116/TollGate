# Stage 7: Ask a machine-learning detector

**Commit:** `d74f854`, **File:** `app/detector.go` (new), `app/main.go`

**Code today:** `internal/detector/detector.go` (moved during the [restructure](../README.md#project-structure); names in this doc are as they were in the commit)

## The problem

Rules only catch patterns we wrote down. This probe matches no rule:

```
/search?q=1' AND SLEEP(5)#
```

A trained model, however, recognizes it as suspicious (score **77** of 100).

## The idea

For every inspected request, send the inspection inputs to the detector service and get a score back. If the score is at or above the classifier threshold, block with rule `ml_score`.

```json
"classifier": { "threshold": 70 }
```

### The call

```
POST <detector>/classify
Content-Type: application/json

{"inputs": ["/search", "1' and sleep(5)#", ""]}
```

The reply must be exactly `{"score": 77}`, where `score` is a whole number from 0 to 100.

We send **only** the inspection inputs. The client's own headers, cookies or passwords are never sent to the detector.

## The detector can fail, so plan for it

Machine learning services can be slow, broken or offline. Rules:

| Rule                                                             | How we enforce it                                                                                                          |
| ---------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------- |
| 200 ms **total** deadline, even if bytes trickle in slowly | `http.Client.Timeout` + `context.WithTimeout`; Go's client timeout covers connecting, headers *and* body             |
| No retries, no redirects                                         | `CheckRedirect` returns `ErrUseLastResponse`; a `302` counts as a failure                                            |
| Anything odd means "unavailable"                                 | non-200 status, cut-off body, `true`, `92.5`, `"92"`, `101`, missing score: all rejected by `parseDetectorScore` |

**Fail-open:** if the detector is unavailable, we do **not** block the request just for that. We fall back to the denylist and heuristic rules. That keeps the site working during a detector outage.

## Decision order

1. Denylist match: that rule.
2. Heuristic score ≥ threshold: `heuristic_score`.
3. ML score ≥ classifier threshold: `ml_score`.
4. Otherwise: allow.

The detector is called even when a denylist rule already matched, so operators can compare the model with the rules.

## Diagnostics

| Outcome         | Headers                                               |
| --------------- | ----------------------------------------------------- |
| Score received  | `X-WAF-Detector-Status: ok`, `X-WAF-ML-Score: 77` |
| Detector failed | `X-WAF-Detector-Status: unavailable`                |

## Code changes

- New `diagnostics` struct that holds the heuristic score **and** the ML result for one request. `writeError` now takes it, so 403s and 502s carry the scores too.
- `newDetector(url)` builds the HTTP client; `detector.classify()` returns an `mlResult`.
