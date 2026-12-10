SHELL := /bin/bash
ARCH ?= $(shell uname -m | sed 's/x86_64/x86/; s/aarch64/arm64/')
CLANG ?= clang
BPFTOOL ?= bpftool
IMAGE_TAG ?= v1.2.0

.PHONY: all proto vmlinux bpf build test bench docker clean

all: proto bpf build test

proto:
	protoc --go_out=. --go_opt=paths=source_relative --go-grpc_out=. --go-grpc_opt=paths=source_relative proto/telemetry.proto

vmlinux:
	@if [ ! -r /sys/kernel/btf/vmlinux ]; then \
		echo "ERROR: /sys/kernel/btf/vmlinux not found (Linux kernel with CONFIG_DEBUG_INFO_BTF=y required)"; \
		exit 1; \
	fi
	$(BPFTOOL) btf dump file /sys/kernel/btf/vmlinux format c > bpf/vmlinux.h

bpf: bpf/vmlinux.h
	$(CLANG) -O2 -g -Wall -Werror -Wno-missing-declarations -target bpf -D__TARGET_ARCH_$(ARCH) -I./bpf -c bpf/kintegrity.bpf.c -o bpf/kintegrity.bpf.o

verify-bpf: bpf
	sudo $(BPFTOOL) prog loadall bpf/kintegrity.bpf.o /sys/fs/bpf/kintegrity_verify
	sudo $(BPFTOOL) prog list | grep -E "trace_module_load|trace_module_free|trace_sys_enter_bpf|audit_kernel_load_data|collect_kernel_snapshot" || true
	sudo rm -rf /sys/fs/bpf/kintegrity_verify

build:
	CGO_ENABLED=0 go build -trimpath -o bin/kintegrity-agent ./cmd/agent
	CGO_ENABLED=0 go build -trimpath -o bin/kintegrity-verifier ./cmd/verifier

test:
	go test -v -race ./...

bench:
	go test -run=^$$ -bench=. -benchmem ./internal/fingerprint ./internal/verifier

docker: vmlinux
	docker build -f Dockerfile.agent -t ghcr.io/melancholiakh/kintegrity-agent:$(IMAGE_TAG) .
	docker build -f Dockerfile.verifier -t ghcr.io/melancholiakh/kintegrity-verifier:$(IMAGE_TAG) .

clean:
	rm -rf bin bpf/kintegrity.bpf.o bpf/vmlinux.h
