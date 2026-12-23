# Stage 6: Combine weak signals into a score

**Commit:** `5c55c5d`, **File:** `app/heuristics.go` (new), `app/main.go`

**Code today:** `internal/heuristics/heuristics.go` (moved during the [restructure](../README.md#project-structure); names in this doc are as they were in the commit)

## The problem

Some attack pieces look harmless alone:

- `or 1=1` makes a SQL condition always true.
- `--` starts a SQL comment.

Each one can appear in normal text, so blocking either one alone would hurt real users. **Together** they are suspicious.

## The idea: points, not yes/no

Each **signal** is a regular expression with a **weight**. Add up the weights of the signals found. If the total reaches the **threshold**, act.

```json
"heuristics": {
  "threshold": 5,
  "signals": [
    { "id": "sql-or",      "pattern": "or[ \\t\\n\\f\\r]+1[ \\t\\n\\f\\r]*=[ \\t\\n\\f\\r]*1", "weight": 3 },
    { "id": "sql-comment", "pattern": "--", "weight": 2 }
  ]
}
```

`or 1=1 --` scores 3 + 2 = **5**, which reaches the threshold, so it is blocked as `heuristic_score`.

## Counting rules

- Each signal counts **once**, even if it appears many times. `or 1=1 or 1=1` still scores 3. Repetition is not extra evidence.
- Signals can be found in **different inputs** and still add up (for example, `or 1=1` in the query and `--` in the body).
- One pattern cannot match **across** two inputs.

## Decision order

1. A denylist rule (stage 4) matches: that rule wins.
2. Otherwise, score ≥ threshold: `heuristic_score`.
3. Otherwise: allow.

## Diagnostics

Every inspected request's response carries:

```
X-WAF-Score: 5
X-WAF-Signals: sql-or,sql-comment
```

This shows how close normal traffic comes to the cutoff, which helps when tuning. `/health` and `400` validation errors do not get these headers.

## Main code

- `heuristics.compile()`: compiles the regexes once at startup.
- `heuristics.evaluate(inputs)`: returns a fresh `score` for each request, so nothing leaks from one request to the next.
- `score.setHeaders(h)`: writes the diagnostic headers.

**Why `[ \t\n\f\r]` instead of `\s`?** `\s` means slightly different characters in Go and in Python. An explicit list behaves the same everywhere.
