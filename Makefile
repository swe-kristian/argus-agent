GO ?= go
CLANG ?= clang
ARCH ?= $(shell uname -m | sed 's/x86_64/x86/;s/aarch64/arm64/')
MULTIARCH_INCLUDE := /usr/include/$(shell uname -m)-linux-gnu
BPF_OBJ := bpf/argus_bpfel.o
BIN := bin/argus

.PHONY: all build test race vet fmt lint bench bpf demo clean

all: build

build:
	$(GO) build ./...
	$(GO) build -o $(BIN) ./cmd/argus

test:
	$(GO) test ./... -race -count=1

race:
	$(GO) test ./... -race -count=1

vet:
	$(GO) vet ./...

fmt:
	$(GO) fmt ./...

lint: vet
	@out=$$(gofmt -l .); if [ -n "$$out" ]; then echo "gofmt needed:"; echo "$$out"; exit 1; fi

bench:
	$(GO) test ./bench/... -bench=. -benchtime=1x -run=^$$ -count=1

bpf: $(BPF_OBJ)

$(BPF_OBJ): bpf/argus.bpf.c bpf/argus.h bpf/bpf_helpers.h bpf/vmlinux.h
	@command -v $(CLANG) >/dev/null 2>&1 || { echo "clang not found: cannot compile BPF object (see docs/EBPF.md)"; exit 1; }
		$(CLANG) -target bpf -D__TARGET_ARCH_$(ARCH) -O2 -g -Wall -Werror \
			-fno-stack-protector -fno-jump-tables -I bpf -I $(MULTIARCH_INCLUDE) -c bpf/argus.bpf.c -o $@
	@if command -v llvm-strip >/dev/null 2>&1; then llvm-strip -g $@; fi

demo:
	./scripts/demo.sh

clean:
	rm -rf bin $(BPF_OBJ)
