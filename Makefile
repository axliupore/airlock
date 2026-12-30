SHELL := /bin/bash
GO ?= go
BIN := bin/airlock-sandbox
INTEGRATION_PKGS := ./internal/native/cgroup ./internal/native/diskquota ./internal/native/initproto ./internal/native/seccomp ./internal/worker

.PHONY: build test test-integration test-control test-integration-docker template setup-vm dev-up down fmt vet clean clean-docker

build:
	mkdir -p bin
	$(GO) build -o $(BIN) ./cmd/airlock-sandbox
	$(GO) build -o bin/airlockd ./cmd/airlockd
	$(GO) build -o bin/airlock-worker ./cmd/airlock-worker
	$(GO) build -o bin/airlock ./cmd/airlock
	$(GO) build -o bin/airlock-mcp ./cmd/airlock-mcp
	$(GO) build -o bin/egress-proxy ./cmd/egress-proxy
	$(GO) build -o bin/airlock-agent ./examples/agent

test:
	$(GO) test -race ./...

# Requires root (namespaces, mount, cgroup v2, loop devices) on Linux.
# Worker E2E test (control plane + WS exec) runs when Postgres is reachable.
test-integration: build template
	AIRLOCK_TEST_BINARY=$(CURDIR)/$(BIN) $(GO) test -tags integration -count=1 -timeout 300s $(INTEGRATION_PKGS) ./redteam

# Control-plane DB tests (Postgres; skips if unreachable).
test-control:
	$(GO) test -tags integration -count=1 -timeout 300s ./internal/control/...

# Offline template build with Docker (runtime itself does not use Docker).
template: templates/python/build/manifest.json

templates/python/build/manifest.json: templates/python/Dockerfile templates/python/build.sh templates/python/manifest.json templates/python/seccomp/profile.yaml
	./templates/python/build.sh

setup-vm:
	./scripts/setup-vm.sh

dev-up:
	./scripts/dev-up.sh

down:
	./scripts/dev-up.sh --down

# Convenience for macOS/Windows: runs the integration suite in a privileged
# Linux container (see deploy/test/Dockerfile).
test-integration-docker:
	./scripts/test-docker.sh

fmt:
	gofmt -w cmd internal pkg benchmarks examples redteam tools

vet:
	$(GO) vet ./...
	GOOS=linux $(GO) vet -tags integration ./...

# Remove generated binaries, template build output and demo artifacts. Test
# state dirs, cgroups, loop devices and auto-created test databases are cleaned
# up by the test helpers/scripts themselves.
clean:
	rm -rf bin templates/*/build scripts/demo/out .dev
	find . -type f -name '*.test' -delete
	rm -f coverage.out

# Remove project-specific Docker images/volumes created by test/template/dev scripts.
clean-docker:
	-@docker rmi airlock-test:local airlock-python-template:local airlock:local >/dev/null 2>&1 || true
	-@docker volume rm airlock-gomod-cache airlock-pgdata airlock-worker-state airlock-blobs >/dev/null 2>&1 || true
