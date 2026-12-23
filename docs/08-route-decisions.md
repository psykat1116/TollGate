# Stage 8: Tune thresholds per route

**Commit:** `77207a5`, **File:** `app/decisions.go` (new), `app/main.go`

**Code today:** `internal/decision/decision.go` (moved during the [restructure](../README.md#project-structure); names in this doc are as they were in the commit)

## The problem

A **security article** naturally contains attack examples:

```
A security article explaining or 1=1 --
```

Heuristic score 5, ML score 69. Under the normal thresholds it gets blocked. That is a **false positive**: an innocent request blocked by mistake.

We want `/articles` to be more relaxed **without** weakening `/search`.

## The idea: thresholds per route

```json
"decisions": {
  "default": { "ml_high": 90, "ml_medium": 60, "heuristic_high": 5, "heuristic_medium": 3 },
  "routes": [
    { "path": "/articles", "ml_high": 95, "ml_medium": 80, "heuristic_high": 8, "heuristic_medium": 5 }
  ]
}
```

The first route whose `path` **exactly** equals the decoded path wins. Otherwise `default` is used.

- `/articl%65s` decodes to `/articles`: route applies.
- `/articles/extra` or `/Articles`: default applies.

## The decision table (all comparisons are "at least")

| Check, in order                                                     | Result                                                    |
| ------------------------------------------------------------------- | --------------------------------------------------------- |
| heuristic ≥ `heuristic_high`                                     | `heuristic_high` (strong rule evidence alone is enough) |
| ML ≥ `ml_high`                                                   | `ml_high` (strong model evidence alone is enough)       |
| ML ≥ `ml_medium` **and** heuristic ≥ `heuristic_medium` | `combined_scores` (two medium signals agree)            |
| none of these                                                       | allow                                                     |

A low ML score never cancels strong rule evidence, and the other way round.

## When does this table apply?

```
denylist match?            → that rule (always wins, on every route)
detector gave a score?     → route decision table (above)
detector unavailable?      → old fallback: heuristic threshold only
no "decisions" in policy?  → old behaviour from stages 6 and 7
```

## Examples

| Path          | Heuristic | ML | Result              |
| ------------- | --------- | -- | ------------------- |
| `/search`   | 3         | 70 | `combined_scores` |
| `/articles` | 3         | 70 | allow               |
| `/articles` | 0         | 95 | `ml_high`         |
| `/search`   | 5         | 10 | `heuristic_high`  |
| `/articles` | 5         | 10 | allow               |

## Code

- `decisions.forPath(path)`: picks the thresholds.
- `thresholds.decide(h, ml)`: runs the table.
- `policy.decide(path, inputs, diag)`: the full decision order. This moved
  out of `ServeHTTP`, so `main.go` became shorter.
