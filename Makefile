VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -buildid= -X github.com/miteshpant/rewrap.Version=$(VERSION)
DEMO := rewrap-demo

.PHONY: build fips test lint demo cover

build:
	go build -trimpath -buildvcs=false -ldflags "$(LDFLAGS)" -o bin/rewrap ./cmd/rewrap

# FIPS 140-3: all cryptography runs inside the Go Cryptographic Module
# (run with GODEBUG=fips140=on). See docs/fips.md for scope and limits.
fips:
	GOFIPS140=v1.0.0 go build -trimpath -ldflags "$(LDFLAGS)" -o bin/rewrap-fips ./cmd/rewrap

test:
	go test -race ./...

lint:
	@test -z "$$(gofmt -l .)" || (gofmt -l . && echo "run gofmt -w ." && exit 1)
	go vet ./...
	@cmp -s spec/RWP-v1.md docs/spec.md || (echo "docs/spec.md differs from spec/RWP-v1.md: cp spec/RWP-v1.md docs/spec.md" && exit 1)

cover:
	go test -coverprofile=coverage.out ./... && go tool cover -func=coverage.out | tail -1

# Generates demo data in ./rewrap-demo (delete that folder to start over).
demo: build
	./bin/rewrap demo $(DEMO)
	./bin/rewrap scan $(DEMO)/data -o $(DEMO)/report.html
	./bin/rewrap migrate $(DEMO)/data --keyring $(DEMO)/keys/keyring.json --pgp-key $(DEMO)/keys/pgp-private.asc --yes
	./bin/rewrap scan $(DEMO)/data
