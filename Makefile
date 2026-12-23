POLICY ?= examples/policies/full.json

.PHONY: help build test test-verbose test-e2e test-all cover vet fmt demo run-origin run-detector run-tollgate clean

help: ## Show this help
	@grep -E '^[a-z0-9-]+:.*## ' $(MAKEFILE_LIST) | awk -F':.*## ' '{printf "  make %-14s %s\n", $$1, $$2}'

build: ## Build all binaries into bin/
	go build -o bin/ ./cmd/...

test: ## Run unit and end-to-end tests
	go test ./...

test-verbose: ## Run tests and list every case
	go test -v ./...

test-e2e: ## Test the built binaries with real servers and curl
	./scripts/e2e.sh

test-all: ## Run every check: gofmt, vet, Go tests, binary tests
	./scripts/test.sh

cover: ## Run tests with a coverage summary
	go test -cover ./...

vet: ## Run go vet
	go vet ./...

fmt: ## Format all Go code
	gofmt -w cmd internal

demo: build ## Start origin, detector and firewall, then run the client demo
	./scripts/demo.sh $(POLICY)

run-origin: build ## Run the mock application on :8081
	bin/mockorigin

run-detector: build ## Run the mock ML detector on :8082
	bin/mockdetector

run-tollgate: build ## Run the firewall on :8080 (POLICY=... to choose a policy)
	bin/tollgate --origin http://127.0.0.1:8081 --detector http://127.0.0.1:8082 --policy $(POLICY)

clean: ## Remove built binaries
	rm -rf bin
