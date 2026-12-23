#!/bin/sh
# End-to-end tests against the real binaries: starts the mock origin, mock
# detectors and one firewall per configuration, then checks answers with curl.
# The Go tests cover the same pipeline in-process; this script adds the
# command-line flags, the policy files and wafclient.
#
# Usage: scripts/e2e.sh
#        PORT_BASE=28080 scripts/e2e.sh   (default 18080; uses ports base..base+10)
set -eu

cd "$(dirname "$0")/.."
BASE=${PORT_BASE:-18080}
TMP=$(mktemp -d)
PIDS=""
PASSED=0
FAILED=0

cleanup() {
	status=$?
	trap - EXIT
	for pid in $PIDS; do kill "$pid" 2>/dev/null || true; done
	wait 2>/dev/null || true
	rm -rf "$TMP"
	exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

pass() { PASSED=$((PASSED + 1)); echo "PASS  $1"; }
fail() { FAILED=$((FAILED + 1)); echo "FAIL  $1: $2"; }

# start NAME PORT PATH COMMAND... : run a server and wait until PATH answers.
start() {
	name=$1 port=$2 path=$3
	shift 3
	"$@" --listen "127.0.0.1:$port" >"$TMP/$name.log" 2>&1 &
	pid=$!
	PIDS="$PIDS $pid"
	i=0
	# Any HTTP answer will do: the mock detector has no health route.
	until curl -s -o /dev/null --max-time 2 "http://127.0.0.1:$port$path"; do
		i=$((i + 1))
		if [ "$i" -gt 50 ]; then break; fi
		sleep 0.1
	done
	# If the port was taken, another program answered and ours has exited.
	sleep 0.1
	if [ "$i" -gt 50 ] || ! kill -0 "$pid" 2>/dev/null; then
		echo "$name did not start on port $port:" >&2
		cat "$TMP/$name.log" >&2
		exit 1
	fi
}

# header NAME : value of a header in the last response.
header() {
	tr -d '\r' <"$TMP/headers" | awk -F': ' -v n="$1" 'tolower($1) == tolower(n) { print $2 }'
}

# check NAME URL STATUS RULE [curl args...] : RULE "-" means no X-WAF-Match.
check() {
	name=$1 url=$2 want="$3 $4"
	shift 4
	status=$(curl -s --max-time 5 -o "$TMP/body" -D "$TMP/headers" -w '%{http_code}' "$@" "$url") || status=000
	rule=$(header X-WAF-Match)
	got="$status ${rule:--}"
	if [ "$got" = "$want" ]; then pass "$name"; else fail "$name" "got $got, want $want"; fi
}

# check_header NAME HEADER VALUE : checks the last response again.
check_header() {
	got=$(header "$2")
	if [ "$got" = "$3" ]; then pass "$1"; else fail "$1" "$2 is '$got', want '$3'"; fi
}

go build -o bin/ ./cmd/...

ORIGIN=http://127.0.0.1:$BASE
DETECTOR=http://127.0.0.1:$((BASE + 1))
FULL=examples/policies/full.json
XSS='<script>alert(1)</script>'

start origin "$BASE" /__stats bin/mockorigin
start detector $((BASE + 1)) / bin/mockdetector

echo "== full policy: scenario catalogue through wafclient"
PORT=$((BASE + 2)) WAF=http://127.0.0.1:$((BASE + 2))
start waf-full "$PORT" /health bin/tollgate --origin "$ORIGIN" --detector "$DETECTOR" --policy "$FULL"
if bin/wafclient demo -target "$WAF" -origin "$ORIGIN"; then
	pass "wafclient demo"
else
	fail "wafclient demo" "see the table above"
fi
check "HEAD is refused" "$WAF/search?q=tea" 405 method_not_allowed --head
if bin/wafclient send -target "$WAF" -d "$XSS" /preview | grep -qi '^x-waf-match: xss-script$'; then
	pass "wafclient send"
else
	fail "wafclient send" "no xss-script match in the output"
fi

echo "== log policy: reports, but still enforces patches and response checks"
PORT=$((BASE + 3)) WAF=http://127.0.0.1:$((BASE + 3))
start waf-log "$PORT" /health bin/tollgate --origin "$ORIGIN" --detector "$DETECTOR" --policy examples/policies/full-log.json
check "XSS is reported and forwarded" "$WAF/preview" 200 xss-script -H 'Content-Type: text/plain' -d "$XSS"
check "virtual patch still blocks" "$WAF/api/export" 403 export-fields \
	-H 'Content-Type: application/json' -d '{"fields":["password_hash"]}'
check "leaked key is still withheld" "$WAF/debug" 403 response_leak

echo "== minimal policy: denylist only, no detector"
PORT=$((BASE + 4)) WAF=http://127.0.0.1:$((BASE + 4))
start waf-minimal "$PORT" /health bin/tollgate --origin "$ORIGIN" --policy examples/policies/minimal.json
check "XSS is blocked" "$WAF/preview" 403 xss-script -H 'Content-Type: text/plain' -d "$XSS"
check "clean search passes" "$WAF/search?q=tea+cup" 200 -

echo "== no policy: plain reverse proxy"
PORT=$((BASE + 5)) WAF=http://127.0.0.1:$((BASE + 5))
start waf-none "$PORT" /health bin/tollgate --origin "$ORIGIN"
check "XSS passes without rules" "$WAF/preview" 200 - -H 'Content-Type: text/plain' -d "$XSS"

echo "== detector outage: falls back to the rules"
start detector-fail $((BASE + 6)) / bin/mockdetector --fail
PORT=$((BASE + 7)) WAF=http://127.0.0.1:$((BASE + 7))
start waf-outage "$PORT" /health bin/tollgate --origin "$ORIGIN" --detector "http://127.0.0.1:$((BASE + 6))" --policy "$FULL"
check "clean search passes" "$WAF/search?q=tea+cup" 200 -
check_header "outage is reported" X-WAF-Detector-Status unavailable
check "SQL injection is still blocked" "$WAF/search?q=or+1%3D1+--" 403 heuristic_score

echo "== slow detector: cut off at the deadline"
start detector-slow $((BASE + 8)) / bin/mockdetector --delay 1s
PORT=$((BASE + 9)) WAF=http://127.0.0.1:$((BASE + 9))
start waf-slow "$PORT" /health bin/tollgate --origin "$ORIGIN" --detector "http://127.0.0.1:$((BASE + 8))" --policy "$FULL"
check "answers before the detector does" "$WAF/search?q=tea" 200 - --max-time 0.9
check_header "timeout is reported" X-WAF-Detector-Status unavailable

echo "== origin missing"
PORT=$((BASE + 10)) WAF=http://127.0.0.1:$((BASE + 10))
start waf-no-origin "$PORT" /health bin/tollgate
check "health check still answers" "$WAF/health" 200 -
check "requests get a safe error" "$WAF/search?q=tea" 502 origin_unavailable

echo "== invalid policy"
echo '{"mode":' >"$TMP/broken.json"
# On success the firewall would keep running, so give it a time limit.
if timeout 3 bin/tollgate --listen 127.0.0.1:0 --policy "$TMP/broken.json" 2>"$TMP/invalid.log"; then
	code=0
else
	code=$?
fi
if [ "$code" -eq 1 ] && grep -q 'invalid --policy' "$TMP/invalid.log"; then
	pass "refuses to start"
else
	fail "refuses to start" "exit code $code"
fi

echo
echo "$PASSED passed, $FAILED failed"
[ "$FAILED" -eq 0 ]
