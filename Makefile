ARCH ?= $(shell go env GOARCH)
VERSION ?= dev
DEV_IMG := latscope-dev
RUN_DEV := docker run --rm --privileged --pid=host \
	-v /sys/kernel/debug:/sys/kernel/debug \
	-v /sys/fs/cgroup:/sys/fs/cgroup \
	-v $(PWD):/src -w /src

.PHONY: build test devimg generate itest shell vmlinux

build:
	CGO_ENABLED=0 GOOS=linux GOARCH=$(ARCH) go build -ldflags "-X main.version=$(VERSION)" -o bin/latscope ./cmd/latscope

test:
	go test ./...

devimg:
	docker build -t $(DEV_IMG) -f deploy/Dockerfile.dev deploy

generate:
	$(RUN_DEV) $(DEV_IMG) go generate ./...

itest:
	$(RUN_DEV) $(DEV_IMG) go test -tags integration -count=1 ./...

shell:
	$(RUN_DEV) -it $(DEV_IMG) bash

vmlinux:
	mkdir -p internal/bpf/c
	$(RUN_DEV) $(DEV_IMG) sh -c 'bpftool btf dump file /sys/kernel/btf/vmlinux format c > internal/bpf/c/vmlinux.h'
