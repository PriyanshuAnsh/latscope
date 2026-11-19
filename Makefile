ARCH ?= $(shell go env GOARCH)
VERSION ?= dev
DEV_IMG := latscope-dev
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

.PHONY: build test devimg generate itest shell vmlinux

build:
	CGO_ENABLED=0 GOOS=linux GOARCH=$(ARCH) go build -ldflags "-X main.version=$(VERSION)" -o bin/latscope ./cmd/latscope

test:
	go test ./...

devimg:
	docker build -t $(DEV_IMG) -f deploy/Dockerfile.dev deploy

# Runs bpf2go (clang) inside the dev container; generated *_bpfel.{go,o}
# are committed so plain `go build` works without clang.
generate:
	$(RUN_DEV) $(DEV_IMG) sh -c 'go generate ./... && $(FIX_OWNER)'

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
