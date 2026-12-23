#!/bin/sh
# Starts the mock origin, the mock detector and the firewall, runs the
# client's scenario demo against them, then stops everything.
#
# Usage: scripts/demo.sh [policy.json]   (default: examples/policies/full.json)
set -eu

cd "$(dirname "$0")/.."
POLICY=${1:-examples/policies/full.json}
LOGS=$(mktemp -d)

go build -o bin/ ./cmd/...

bin/mockorigin   >"$LOGS/origin.log"   2>&1 & ORIGIN=$!
bin/mockdetector >"$LOGS/detector.log" 2>&1 & DETECTOR=$!
bin/tollgate --origin http://127.0.0.1:8081 --detector http://127.0.0.1:8082 --policy "$POLICY" \
	>"$LOGS/waf.log" 2>&1 & WAF=$!
trap 'kill $ORIGIN $DETECTOR $WAF 2>/dev/null; wait 2>/dev/null' EXIT

# Wait until the firewall answers its health check.
i=0
until curl -fs http://127.0.0.1:8080/health >/dev/null 2>&1; do
	i=$((i + 1))
	if [ "$i" -gt 50 ]; then
		echo "firewall did not start; logs:" >&2
		cat "$LOGS"/*.log >&2
		exit 1
	fi
	sleep 0.1
done

echo "Policy: $POLICY  (server logs: $LOGS)"
echo
bin/wafclient demo -v
