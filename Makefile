# Developer and CI entry points. `make check` is what CI runs.
GO      ?= go
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X main.version=$(VERSION)
# Pin these in CI to the versions you have vetted.
STATICCHECK ?= honnef.co/go/tools/cmd/staticcheck@latest
GOVULNCHECK ?= golang.org/x/vuln/cmd/govulncheck@latest
ENGINE  ?= podman

.PHONY: all build test race vet fmt fmt-check fuzz lint vuln check certs smoke bench image up down clean

all: check build

build:
	$(GO) build -trimpath -ldflags "$(LDFLAGS)" -o bin/relayd ./cmd/apps/relayd
	$(GO) build -trimpath -o bin/echo ./cmd/apps/echo

test:
	$(GO) test ./...

race:
	$(GO) test -race -count=1 ./...

vet:
	$(GO) vet ./...

fmt:
	gofmt -w .

fmt-check:
	@out="$$(gofmt -l .)"; if [ -n "$$out" ]; then echo "gofmt needed:"; echo "$$out"; exit 1; fi

# Fuzz the wire decoder; a crash is saved under internal/protocol/testdata.
fuzz:
	$(GO) test -run '^$$' -fuzz FuzzDecodeRoundTrip -fuzztime 30s ./internal/protocol/

lint:
	$(GO) run $(STATICCHECK) ./...

vuln:
	$(GO) run $(GOVULNCHECK) ./...

check: fmt-check vet race

certs:
	./scripts/gen-certs.sh 7

# Host end-to-end test with real binaries and mTLS on both legs.
smoke:
	./scripts/smoke.sh 5s

bench: build
	@echo "start the echo server and relayd first (see README.md, Quick start), then:"
	./bin/echo -mode bench -relay-addr 127.0.0.1:9000 -conns 4 -streams 16 -size 512 -duration 10s \
		-tls-enabled -tls-ca certs/ca.crt -tls-cert certs/echo-client.crt -tls-key certs/echo-client.key -tls-server-name relayd

image:
	$(ENGINE) build --build-arg VERSION=$(VERSION) -t relayd:$(VERSION) .

up:
	$(ENGINE) compose up --build -d

down:
	$(ENGINE) compose down

clean:
	rm -rf bin
