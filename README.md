# go-waf: a web application firewall in Go

A **web application firewall (WAF)** sits between users and a web application and decides, for every request, whether to pass it on, block it, or report it. It also checks the application's answers before they leave.

```text
Client ──► waf (:8080) ──► protected application (the "origin", :8081)
              │
              └──► ML attack detector (:8082)
```

Features: reverse proxy, header hygiene, literal attack rules (block or log mode), decoding and Unicode normalization, weighted anomaly scores, an ML detector with a hard deadline and fail-open fallback, per-route thresholds, JSON and form body parsing, response leak checks, and virtual patches.

The repository also ships everything needed to run and test it on its own: a deliberately vulnerable demo application, a mock ML detector, a command-line client, example policies, and unit plus end-to-end tests.

- [Quick start](#quick-start)
- [The programs](#the-programs)
- [Testing](#testing)
- [Project structure](#project-structure)
- [The journey of one request](#the-journey-of-one-request)
- [The policy file](#the-policy-file)
- [Step-by-step guide](#step-by-step-guide)

## Quick start

Requires Go 1.25 (and `make` and `curl` for the helpers).

```sh
make demo    # build, start origin + detector + firewall, run the scenario demo
make test    # run all unit and end-to-end tests
make help    # list every make target
```

`make demo` prints one row per scenario: what the firewall answered, its scores, and whether the request reached the application:

```text
RESULT  KIND    SCENARIO                    STATUS  X-WAF-MATCH       SCORE  ML  REACHED APP
PASS    legit   product search              200     -                 0      0   yes
PASS    attack  XSS hidden in JSON escapes  403     xss-script        0      60  no
PASS    attack  SQL or 1=1 --               403     heuristic_high    5      60  no
PASS    attack  debug key leak              403     response_leak     0      0   yes
PASS    broken  duplicate JSON key          400     invalid_request   -      -   no
...
20/20 scenarios behaved as expected
```

### Running the pieces by hand

Use three terminals (or `make run-origin`, `make run-detector`, `make run-waf`):

```sh
make build
bin/mockorigin                     # the demo application on :8081
bin/mockdetector                   # the mock ML detector on :8082
bin/waf --origin http://127.0.0.1:8081 --detector http://127.0.0.1:8082 --policy examples/policies/full.json
```

Then send requests with the client (or plain `curl`):

```sh
bin/wafclient send '/search?q=tea+cup'
bin/wafclient send -d '<script>alert(1)</script>' /preview
bin/wafclient send -type application/json -d '{"fields":["name","password_hash"]}' /api/export
bin/wafclient send -H 'X-Search: ＜ＳＣＲＩＰＴ＞' '/search?q=tea'
bin/wafclient demo -v
```

## The programs

| Command              | What it is                                          | Main flags                                                                  |
| -------------------- | --------------------------------------------------- | --------------------------------------------------------------------------- |
| `cmd/waf`          | the firewall                                        | `--listen :8080`, `--origin URL`, `--detector URL`, `--policy FILE` |
| `cmd/mockorigin`   | a deliberately vulnerable demo app with dummy data  | `--listen :8081`                                                          |
| `cmd/mockdetector` | a stand-in ML detector (toy keyword model)          | `--listen :8082`, `--score N`, `--fail`, `--delay 300ms`            |
| `cmd/wafclient`    | a client to send requests and run the scenario demo | `send ... <path>`, `demo [-v]`                                          |

**The demo application** (`internal/mock/origin`) has one flaw for each
defence:

| Route                | Flaw                                                                                        |
| -------------------- | ------------------------------------------------------------------------------------------- |
| `GET /search?q=`   | `union select`, or `or 1=1` with `--`, "leaks" a private row (simulated, no SQL runs) |
| `POST /preview`    | puts the comment into HTML without escaping it (XSS); accepts text, JSON or form            |
| `POST /articles`   | publishes the body; legitimate articles may quote attacks                                   |
| `GET /debug`       | HTTP 500 that leaks `INTERNAL_KEY_7F2A`                                                   |
| `POST /api/export` | returns any field the client asks for, including `password_hash`                          |
| `/echo`            | echoes exactly what reached the app (method, path, headers, body)                           |
| `GET /__stats`     | how many requests reached the app (used by `wafclient demo`)                              |

**The mock detector** answers `POST /classify {"inputs":[...]}` with `{"score":N}`. By default it adds up weights of suspicious fragments (`sleep(`, `<script`, `union select`, ...). Use `--score 95` to force a score, `--fail` to simulate an outage (HTTP 503), or `--delay 300ms` to exceed the firewall's 200 ms deadline. The firewall then falls back to its rules.

## Testing

```sh
make test           # go test ./...
make test-verbose   # list every test case
make cover          # coverage per package
make test-e2e       # test the built binaries (scripts/e2e.sh)
make test-all       # gofmt, vet, Go tests and binary tests (scripts/test.sh)
```

| Kind               | Where                             | What it checks                                                                                                                                            |
| ------------------ | --------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Unit tests         | `internal/<package>/*_test.go`  | each package on its own: decoding, JSON parsing, scoring, decisions, detector deadlines, response checks, patches, policy loading, header cleanup         |
| End-to-end tests   | `internal/proxy/proxy_test.go`  | the real firewall in-process between the mock app and mock detector: the full scenario list, request preservation, log mode, detector outage, origin down |
| Scenario catalogue | `internal/scenario/scenario.go` | the attacks and legitimate requests with expected outcomes, shared by the e2e tests and `wafclient demo`                                                |
| Binary tests       | `scripts/e2e.sh`                | the built programs over real ports: flags, every example policy, `wafclient`, log mode, detector outage and timeout, missing origin, invalid policy |

`scripts/e2e.sh` needs `curl` and uses ports 18080 to 18090; set `PORT_BASE` to move them.

To add a case to both the tests and the demo, add an entry to `scenario.All()` with its expected status, `X-WAF-Match` rule and whether it should reach the application.

## Project structure

```text
cmd/
  waf/                  the firewall: flags -> load policy -> proxy on :8080
  mockorigin/           runs the demo application
  mockdetector/         runs the mock ML detector
  wafclient/            CLI: send one request, or run the scenario demo
internal/
  proxy/                the firewall pipeline
    handler.go            /health, allowed methods, then the proxy
    proxy.go              ServeHTTP: inspect -> decide -> forward -> check response
    headers.go            remove hop-by-hop and X-WAF-* headers
    errors.go             {"error":{"rule":...}} responses + diagnostic headers
  policy/               loads and validates the policy JSON file
  inspect/              builds the "inspection view" of a request
    inputs.go             path/query/header decoding, NFKC + case folding
    body.go               body size limit, JSON / form / text parsing
  heuristics/           weighted regex signals -> anomaly score
  detector/             ML detector client (200 ms deadline, fail-open)
  decision/             denylist + score thresholds -> verdict
  response/             response size limit and secret-leak patterns
  patch/                virtual patches for known-flawed endpoints
  jsonx/                duplicate-key-aware JSON string extraction
  waferr/               the firewall's own error types (status + rule ID)
  mock/origin/          the demo application (library)
  mock/detector/        the mock detector (library)
  scenario/             shared attack / legitimate request catalogue
examples/policies/      full.json, full-log.json, minimal.json
scripts/
  demo.sh               one-command demo (used by make demo)
  e2e.sh                tests the built binaries (used by make test-e2e)
  test.sh               runs every check (used by make test-all)
docs/                   plain-language explainer for every step
```

How the firewall packages depend on each other (arrows mean "uses"):

```text
cmd/waf  ─► policy, proxy, detector
proxy    ─► policy, inspect, decision, detector, heuristics, patch, waferr
policy   ─► decision, detector, heuristics, inspect, patch, response
decision ─► heuristics, detector
inspect, response ─► jsonx, waferr
patch    ─► jsonx
```

The low-level packages (`jsonx`, `waferr`, `heuristics`, `detector`) depend on no other project package, so each one can be read and tested on its own. The `mock/` and `scenario` packages are only used by the extra commands and the tests, never by the firewall itself.

## The journey of one request

1. **`/health`?** Answer `200` right away, without contacting the app.
2. **Read the body**, with a size limit. Too big: `413 body_too_large`.
3. **Build inspection inputs** (decode, parse, normalize). Broken encoding: `400 invalid_request`; unsupported body: `415 unsupported_body`.
4. **Score**: heuristic signals, plus one call to the ML detector.
5. **Decide**: denylist rule, then score thresholds. In block mode a match gives `403`.
6. **Virtual patches**: a failure gives `403`, even in log mode.
7. **Forward** the original, unmodified request to the app.
8. **Check the response**, with a size limit. Broken: `502 origin_unavailable`; too big: `502 response_too_large`; contains a secret: `403 response_leak`.
9. **Relay** the response, plus `X-WAF-*` diagnostic headers.

Every error the firewall itself creates has the same shape, and never echoes attack content back:

```json
{"error":{"rule":"<why>"}}
```

with the matching header `X-WAF-Match: <why>`. Diagnostics such as `X-WAF-Score`, `X-WAF-Signals`, `X-WAF-Detector-Status` and `X-WAF-ML-Score` show how each decision was reached.

## The policy file

Every feature beyond plain proxying is switched on by a section of the policy. A missing section keeps the simpler behaviour. Without `--policy`, the firewall runs in block mode with no rules. See [examples/policies/full.json](examples/policies/full.json) for a complete example.

| Section                                | What it switches on                                       | Guide                                  |
| -------------------------------------- | --------------------------------------------------------- | -------------------------------------- |
| `mode`, `denylist`                 | literal attack rules; `log` reports instead of blocking | [04](docs/04-denylist-block-and-log.md) |
| `normalization`, `inspect_headers` | decode once, NFKC, case folding                           | [05](docs/05-normalization.md)          |
| `heuristics`                         | weighted signals and anomaly score                        | [06](docs/06-anomaly-scoring.md)        |
| `classifier`                         | ML detector threshold                                     | [07](docs/07-ml-detector.md)            |
| `decisions`                          | per-route score thresholds                                | [08](docs/08-route-decisions.md)        |
| `inspection`                         | body size limit and JSON/form parsing                     | [09](docs/09-body-parsing.md)           |
| `response`                           | response size limit and leak patterns                     | [10](docs/10-response-inspection.md)    |
| `virtual_patches`                    | allowlist for a known-flawed endpoint                     | [11](docs/11-virtual-patches.md)        |

## Step-by-step guide

The firewall was built in eleven steps, one commit each. It started as a solution to the [&#34;Build your own Firewall&#34; challenge](https://codecrafters.io/challenges/firewall) and was later made standalone. The `docs/` folder explains each step in plain language: the problem, the idea, what changed, and examples. Read them in order, because each step builds on the previous one.

| #  | Commit      | Topic                                       | Explainer                                                          |
| -- | ----------- | ------------------------------------------- | ------------------------------------------------------------------ |
| 1  | `1e28542` | Answer health checks                        | [01-health-check.md](docs/01-health-check.md)                       |
| 2  | `cec5a62` | Forward traffic to the app (reverse proxy)  | [02-reverse-proxy.md](docs/02-reverse-proxy.md)                     |
| 3  | `b5c4561` | Clean up headers and return safe errors     | [03-headers-and-safe-errors.md](docs/03-headers-and-safe-errors.md) |
| 4  | `dbc9cd0` | Block or log requests matching attack rules | [04-denylist-block-and-log.md](docs/04-denylist-block-and-log.md)   |
| 5  | `6c74991` | Decode and normalize before matching        | [05-normalization.md](docs/05-normalization.md)                     |
| 6  | `5c55c5d` | Combine weak signals into a score           | [06-anomaly-scoring.md](docs/06-anomaly-scoring.md)                 |
| 7  | `d74f854` | Ask a machine-learning detector             | [07-ml-detector.md](docs/07-ml-detector.md)                         |
| 8  | `77207a5` | Tune thresholds per route                   | [08-route-decisions.md](docs/08-route-decisions.md)                 |
| 9  | `3d1401e` | Parse JSON and form bodies                  | [09-body-parsing.md](docs/09-body-parsing.md)                       |
| 10 | `c01ad8e` | Inspect responses for leaked secrets        | [10-response-inspection.md](docs/10-response-inspection.md)         |
| 11 | `dbd1434` | Virtual patch for a known flaw              | [11-virtual-patches.md](docs/11-virtual-patches.md)                 |

Commit `ada0c39` is an empty re-submission and changes no code.

**What's next?** [docs/IMPROVEMENTS.md](docs/IMPROVEMENTS.md) lists what could be improved (safety, operations, detection quality, testing), with a suggested order.

Steps 1 to 11 were written as flat files in `app/`. They were later split into the packages above and the entry point moved to `cmd/waf`, without changing behaviour. Each step's doc names both the file at the time of its commit and where that code lives today. The `curl` examples in the docs use the course's `X-Request-Id: course-origin`; the bundled demo app sends `demo-origin`

All records and secrets in this repository are dummy data.
