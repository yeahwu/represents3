BINARY ?= represents3
DOCKER_IMAGE ?= represents3:latest
GO ?= go
CGO_CC := $(shell command -v "$$($(GO) env CC)" 2>/dev/null)

VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
COMMIT ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo none)
BUILD_TIME ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)
LDFLAGS := -s -w -X main.version=$(VERSION) -X main.commit=$(COMMIT) -X main.buildTime=$(BUILD_TIME)

.PHONY: tidy fmt vet test test-race build run clean docker-build docker-up docker-down service-install service-enable service-start service-status

tidy:
	$(GO) mod tidy

fmt:
	$(GO) fmt ./...

vet:
	$(GO) vet ./...

test: vet
ifneq ($(CGO_CC),)
	CGO_ENABLED=1 $(GO) test -race -v ./...
else
	CGO_ENABLED=0 $(GO) test -v ./...
endif

test-race: vet
	CGO_ENABLED=1 $(GO) test -race -v ./...

build:
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o $(BINARY) .

run:
	$(GO) run .

clean:
	rm -f $(BINARY)

docker-build:
	docker build --build-arg VERSION=$(VERSION) --build-arg COMMIT=$(COMMIT) --build-arg BUILD_TIME=$(BUILD_TIME) -t $(DOCKER_IMAGE) .

docker-up:
	VERSION=$(VERSION) COMMIT=$(COMMIT) BUILD_TIME=$(BUILD_TIME) docker compose up -d --build

docker-down:
	docker compose down

service-install:
	@getent group represents3 >/dev/null 2>&1 || grep -q '^represents3:' /etc/group 2>/dev/null || sudo groupadd --system represents3
	@if ! id -u represents3 >/dev/null 2>&1; then \
		SH_BIN=/usr/sbin/nologin; \
		[ -x "$$SH_BIN" ] || SH_BIN=/sbin/nologin; \
		[ -x "$$SH_BIN" ] || SH_BIN=/bin/false; \
		sudo useradd --system --gid represents3 --no-create-home --shell "$$SH_BIN" represents3; \
	fi
	sudo install -m 0755 $(BINARY) /usr/local/bin/$(BINARY)
	sudo install -d -m 0750 -o root -g represents3 /etc/represents3
	sudo install -d -m 0700 -o represents3 -g represents3 /var/lib/represents3 /var/lib/represents3/cert-cache
	@if [ ! -f /etc/represents3/env ]; then \
		sudo install -m 0640 -o root -g represents3 .env.example /etc/represents3/env; \
		echo "Created /etc/represents3/env from .env.example (please edit before starting)"; \
	else \
		echo "Keeping existing /etc/represents3/env"; \
	fi
	sudo install -m 0644 systemd/represents3.service /etc/systemd/system/represents3.service
	sudo systemctl daemon-reload

service-enable:
	sudo systemctl enable represents3

service-start:
	sudo systemctl restart represents3

service-status:
	sudo systemctl status represents3 --no-pager
