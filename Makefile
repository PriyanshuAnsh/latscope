ARCH ?= $(shell go env GOARCH)
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
PLATFORMS ?=
IMG ?= latscope:$(VERSION)
COMPOSE := docker compose -f deploy/compose/docker-compose.yml
DEV_IMG := latscope-dev
# Pinned-clang generator image, shared with CI's generate-check.
GEN_IMG := latscope-gen
HOST_UID := $(shell id -u)
HOST_GID := $(shell id -g)
# Named volumes cache Go modules/builds across dev-container runs.
RUN_DEV := docker run --rm --privileged --pid=host \
	-v /sys/kernel/debug:/sys/kernel/debug \
	-v /sys/fs/cgroup:/sys/fs/cgroup \
	-v latscope-gomod:/go/pkg/mod \
	-v latscope-gocache:/root/.cache/go-build \
	-v $(CURDIR):/src -w /src
# Files written into the bind mount by the (root) container are handed back
# to the host user so Linux hosts don't end up with root-owned sources.
FIX_OWNER := chown -R $(HOST_UID):$(HOST_GID) internal/bpf

.PHONY: build test devimg genimg generate itest shell vmlinux image demo demo-down smoke bench

build:
	CGO_ENABLED=0 GOOS=linux GOARCH=$(ARCH) go build -ldflags "-X main.version=$(VERSION)" -o bin/latscope ./cmd/latscope

test:
	go test ./...

devimg:
	docker build -t $(DEV_IMG) -f deploy/Dockerfile.dev deploy

genimg:
	docker build -t $(GEN_IMG) -f deploy/Dockerfile.gen deploy

# Runs bpf2go with the pinned clang of deploy/Dockerfile.gen (the image CI
# uses), so output is byte-identical to CI's. Generated *_bpfel.{go,o} are
# committed so plain `go build` works without clang.
generate: genimg
	docker run --rm -v latscope-gomod:/go/pkg/mod -v latscope-gocache:/root/.cache/go-build \
		-v $(CURDIR):/src -w /src $(GEN_IMG) \
		sh -c 'git config --global --add safe.directory /src && go generate ./internal/bpf/... && $(FIX_OWNER)'

# -p 1: TCP tests put netem on lo, which affects every package's loopback
# traffic in the container network namespace; run packages serially.
itest:
	$(RUN_DEV) $(DEV_IMG) go test -tags integration -count=1 -p 1 ./...

shell:
	$(RUN_DEV) -it $(DEV_IMG) bash

# Regenerates the CO-RE vmlinux.h from the running (container host) kernel BTF.
vmlinux:
	mkdir -p internal/bpf/c
	$(RUN_DEV) --user $(HOST_UID):$(HOST_GID) $(DEV_IMG) sh -c 'bpftool btf dump file /sys/kernel/btf/vmlinux format c > internal/bpf/c/vmlinux.h'

# Release image. Host arch by default; PLATFORMS=linux/amd64,linux/arm64 uses
# buildx (needs a docker-container builder: `docker buildx create --use`;
# multi-platform results can't be loaded locally, so they are not --load'ed).
image:
ifeq ($(PLATFORMS),)
	docker build -f deploy/Dockerfile --build-arg VERSION=$(VERSION) -t $(IMG) .
else
	docker buildx build -f deploy/Dockerfile --build-arg VERSION=$(VERSION) --platform $(PLATFORMS) -t $(IMG) .
endif

demo:
	$(COMPOSE) up -d --build
	@echo "Grafana: http://localhost:3000  Prometheus: http://localhost:9091  metrics: http://localhost:9090/metrics"

demo-down:
	$(COMPOSE) down -v

smoke:
	deploy/compose/smoke.sh

# Overhead benchmark. Report on stdout (`make bench > docs/benchmarks.md`),
# progress on stderr.
bench:
	@$(RUN_DEV) $(DEV_IMG) sh -c 'mkdir -p /tmp/bench && go build -o /tmp/bench/latscope ./cmd/latscope && go build -o /tmp/bench/getppid ./bench/getppid && bench/run.sh'
