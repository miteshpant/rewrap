VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -buildid= -X github.com/miteshpant/rewrap.Version=$(VERSION)
DEMO := rewrap-demo

.PHONY: build fips test lint demo cover split

# rewrap has every command; rewrap-finder lists what to scan, rewrap-scanner
# is read-only, rewrap-remediator holds keys and makes changes, and
# rewrap-agentwatch finds AI agents (docs/binaries.md).
build:
	go build -trimpath -buildvcs=false -ldflags "$(LDFLAGS)" -o bin/rewrap ./cmd/rewrap
	go build -trimpath -buildvcs=false -tags rewrap_scanner -ldflags "$(LDFLAGS)" -o bin/rewrap-scanner ./cmd/rewrap
	go build -trimpath -buildvcs=false -tags rewrap_remediator -ldflags "$(LDFLAGS)" -o bin/rewrap-remediator ./cmd/rewrap
	go build -trimpath -buildvcs=false -tags rewrap_finder -ldflags "$(LDFLAGS)" -o bin/rewrap-finder ./cmd/rewrap
	go build -trimpath -buildvcs=false -tags rewrap_agentwatch -ldflags "$(LDFLAGS)" -o bin/rewrap-agentwatch ./cmd/rewrap
	go build -trimpath -buildvcs=false -ldflags "$(LDFLAGS)" -o bin/rewrap-server ./cmd/rewrap-server
	go build -trimpath -buildvcs=false -ldflags "$(LDFLAGS)" -o bin/rewrap-agent ./cmd/rewrap-agent

# The boundary between the binaries: their own tests, and no fix or key code
# in the scanner.
split:
	go vet -tags rewrap_scanner ./cmd/rewrap
	go vet -tags rewrap_remediator ./cmd/rewrap
	go test -tags rewrap_scanner ./cmd/rewrap
	go test -tags rewrap_remediator ./cmd/rewrap
	go vet -tags rewrap_finder ./cmd/rewrap
	go test -tags rewrap_finder ./cmd/rewrap
	go vet -tags rewrap_agentwatch ./cmd/rewrap
	go test -tags rewrap_agentwatch ./cmd/rewrap
	bash scripts/check-split.sh

# FIPS 140-3: all cryptography runs inside the Go Cryptographic Module
# (run with GODEBUG=fips140=on). See docs/fips.md for scope and limits.
fips:
	GOFIPS140=v1.0.0 go build -trimpath -ldflags "$(LDFLAGS)" -o bin/rewrap-fips ./cmd/rewrap

test:
	go test -race ./...

lint:
	@test -z "$$(gofmt -l .)" || (gofmt -l . && echo "run gofmt -w ." && exit 1)
	go vet ./...
	bash scripts/check-pins.sh

cover:
	go test -coverprofile=coverage.out ./... && go tool cover -func=coverage.out | tail -1

# Generates demo data in ./rewrap-demo (delete that folder to start over).
demo: build
	./bin/rewrap demo $(DEMO)
	./bin/rewrap scan $(DEMO)/data -o $(DEMO)/report.html
	./bin/rewrap migrate $(DEMO)/data --keyring $(DEMO)/keys/keyring.json --pgp-key $(DEMO)/keys/pgp-private.asc --yes
	./bin/rewrap scan $(DEMO)/data
