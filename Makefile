SHELL := /bin/bash
VERSION := $(shell tr -d '[:space:]' < VERSION)
COMMIT := $(shell git rev-parse --short HEAD 2>/dev/null || echo dev)
BUILD_DATE := $(shell date -u +"%Y-%m-%dT%H:%M:%SZ")
LDFLAGS := -s -w -X main.version=$(VERSION) -X main.commit=$(COMMIT) -X main.date=$(BUILD_DATE)

.PHONY: all build build-all fmt vet test test-race test-shuffle test-bench test-fuzz test-e2e docrefs-refresh docrefs-check clean

all: build

build:
	@mkdir -p bin
	go build -trimpath -ldflags "$(LDFLAGS)" -o bin/fleet ./cmd/fleet

build-all: build
	go build -trimpath -o bin/fleet-report ./cmd/fleet-report
	go build -trimpath -o bin/docrefs ./cmd/docrefs

fmt:
	gofmt -w cmd internal tests

vet:
	go vet ./...

test:
	go test -count=1 ./...

test-race:
	go test -race -count=1 ./...

test-shuffle:
	go test -shuffle=on -count=2 ./...

test-bench:
	go test -run '^$$' -bench '.' -benchmem -count=3 ./internal/...

test-fuzz:
	go test -run '^$$' -fuzz '^FuzzParseYAML$$' -fuzztime=5s ./internal/strictyaml
	go test -run '^$$' -fuzz '^FuzzProfileYAML$$' -fuzztime=5s ./internal/inventory
	go test -run '^$$' -fuzz '^FuzzParseEndpoint$$' -fuzztime=5s ./internal/inventory
	go test -run '^$$' -fuzz '^FuzzCommandPolicy$$' -fuzztime=5s ./internal/security
	go test -run '^$$' -fuzz '^FuzzCSVSource$$' -fuzztime=5s ./internal/infra/inventory
	go test -run '^$$' -fuzz '^FuzzAnsibleInventory$$' -fuzztime=5s ./internal/infra/discovery
	go test -run '^$$' -fuzz '^FuzzRenderVerificationSVG$$' -fuzztime=5s ./internal/reporting

docrefs-refresh:
	go run ./cmd/docrefs refresh ./...

docrefs-check:
	go run ./cmd/docrefs check ./...

test-e2e:
	bash tests/scripts/run-e2e.sh

clean:
	rm -rf bin dist coverage*.out tests/.e2e-runtime
