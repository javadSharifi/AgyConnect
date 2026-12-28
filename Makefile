BINARY_NAME := agyconnect
PKG := ./cmd/agyconnect
CONFIG_PKG := github.com/javadSharifi/AgyConnect/v2/internal/config

VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo "dev")
COMMIT ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo "none")
LDFLAGS := -s -w -X '$(CONFIG_PKG).Version=$(VERSION)' -X '$(CONFIG_PKG).Commit=$(COMMIT)'

.PHONY: help fmt vet test lint docs build build-all clean

help: ## Show available make targets
	@grep -E '^[a-zA-Z_-]+:.*?## ' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "}; {printf "  %-12s %s\n", $$1, $$2}'

fmt: ## Format Go source files with gofmt
	gofmt -w .

vet: ## Run go vet across all packages
	go vet ./...

test: ## Run Go tests with race detector (no cache) and UI JS tests
	go test -race -count=1 ./...
	node --test ui/*.test.cjs

lint: ## Run golangci-lint (requires golangci-lint installed)
	golangci-lint run

docs: ## Validate docs/ SEO checks and validator unit tests
	python3 -m unittest discover -s scripts -p 'test_*.py'
	python3 scripts/validate_seo.py docs --final

build: ## Build static binary for the current OS/arch into bin/
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o bin/$(BINARY_NAME) $(PKG)

build-all: ## Cross-compile 6 raw portable binaries into dist/ (no installers, checksums, or manifest)
	@mkdir -p dist
	CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -ldflags "$(LDFLAGS)" -o dist/$(BINARY_NAME)-windows-amd64.exe $(PKG)
	CGO_ENABLED=0 GOOS=windows GOARCH=arm64 go build -trimpath -ldflags "$(LDFLAGS)" -o dist/$(BINARY_NAME)-windows-arm64.exe $(PKG)
	CGO_ENABLED=0 GOOS=darwin  GOARCH=arm64 go build -trimpath -ldflags "$(LDFLAGS)" -o dist/$(BINARY_NAME)-darwin-arm64 $(PKG)
	CGO_ENABLED=0 GOOS=darwin  GOARCH=amd64 go build -trimpath -ldflags "$(LDFLAGS)" -o dist/$(BINARY_NAME)-darwin-amd64 $(PKG)
	CGO_ENABLED=0 GOOS=linux   GOARCH=amd64 go build -trimpath -ldflags "$(LDFLAGS)" -o dist/$(BINARY_NAME)-linux-amd64 $(PKG)
	CGO_ENABLED=0 GOOS=linux   GOARCH=arm64 go build -trimpath -ldflags "$(LDFLAGS)" -o dist/$(BINARY_NAME)-linux-arm64 $(PKG)

clean: ## Remove build artifacts and coverage outputs
	rm -rf bin dist coverage.* *.out *.test
