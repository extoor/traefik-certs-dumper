# Static, dependency-free builds: pure Go (CGO_ENABLED=0), stripped, reproducible paths.
BIN     := traefik-certs-dumper
VERSION ?= $(shell cat VERSION)
COMMIT  ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo unknown)$(shell git diff --quiet HEAD -- . 2>/dev/null || echo +dirty)
DATE    ?= $(shell date -u +%Y-%m-%d)
LDFLAGS := -s -w -X main.version=$(VERSION) -X main.commit=$(COMMIT) -X main.date=$(DATE)
export CGO_ENABLED := 0

.PHONY: build test lint vuln check

build: ## -> bin/traefik-certs-dumper
	go build -trimpath -ldflags '$(LDFLAGS)' -o bin/$(BIN) .

test:
	go test -race ./...

lint:
	test -z "$$(gofmt -l .)" || { gofmt -l .; exit 1; }
	go vet ./...
	go run honnef.co/go/tools/cmd/staticcheck@v0.8.2 ./...

vuln:
	go run golang.org/x/vuln/cmd/govulncheck@v1.11.0 ./...

check: lint test vuln
