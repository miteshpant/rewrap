VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X github.com/miteshpant/rewrap.Version=$(VERSION)
DEMO := rewrap-demo

.PHONY: build test lint demo cover

build:
	go build -trimpath -ldflags "$(LDFLAGS)" -o bin/rewrap ./cmd/rewrap

test:
	go test -race ./...

lint:
	@test -z "$$(gofmt -l .)" || (gofmt -l . && echo "run gofmt -w ." && exit 1)
	go vet ./...

cover:
	go test -coverprofile=coverage.out ./... && go tool cover -func=coverage.out | tail -1

# Generates demo data in ./rewrap-demo (delete that folder to start over).
demo: build
	./bin/rewrap demo $(DEMO)
	./bin/rewrap scan $(DEMO)/data -o $(DEMO)/report.html
	./bin/rewrap migrate $(DEMO)/data --keyring $(DEMO)/keys/keyring.json --pgp-key $(DEMO)/keys/pgp-private.asc --yes
	./bin/rewrap scan $(DEMO)/data
