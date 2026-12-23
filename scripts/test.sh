#!/bin/sh
# Runs every check: formatting, go vet, the Go tests, then the end-to-end
# tests against the real binaries. Stops at the first failing step.
#
# Usage: scripts/test.sh
set -eu

cd "$(dirname "$0")/.."

echo "== gofmt"
unformatted=$(gofmt -l cmd internal)
if [ -n "$unformatted" ]; then
	echo "not formatted (run make fmt):" >&2
	echo "$unformatted" >&2
	exit 1
fi

echo "== go vet"
go vet ./...

echo "== go test"
go test ./...

echo "== end-to-end"
./scripts/e2e.sh

echo
echo "All checks passed"
