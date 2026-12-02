# Contributing

## Build and test

    make build      # go build ./... and bin/argus
    make test       # go test ./... -race -count=1
    make lint       # go vet plus gofmt check
    make bpf        # compile bpf/argus_bpfel.o when clang is installed
    make bench      # benchmarks, not run in CI
    make demo       # simulator demo writing to demo-out/

Go 1.23.4 is required. The module path is
`github.com/swe-kristian/argus-agent`. Run `go mod tidy` after changing
dependencies and commit the updated go.sum.

The BPF object is a build artifact and is not committed. `make bpf` needs
clang with BTF support and writes `bpf/argus_bpfel.o`. On hosts without clang,
the Go build and all tests still pass; `TestBPFObjectCompiles` skips with a
message.

## Commit style

Use an imperative subject line under 72 characters, for example
`Add connect latency to the flow table`. Keep the body wrapped at 72 columns
and explain why the change is needed. Do not add emoji.

## Pull request checklist

- [ ] `make lint` and `make test` pass locally.
- [ ] New behavior has a test named after the story it proves.
- [ ] Documentation in docs/ is updated when behavior changes.
- [ ] Benchmark claims in the PR description include the command and machine.
- [ ] Source files carry the copyright and SPDX header.
- [ ] No commented-out code, no placeholder markers, no banned words.

## Code conventions

Comments explain kernel constraints, concurrency hazards, protocol rules, or
non-obvious workarounds. They do not restate the next line. Functions stay
under about 60 lines where practical. Errors are wrapped with context at the
boundary; library code returns errors instead of panicking. Context
cancellation must stop every goroutine, and `go test -race` must stay clean.

## Adding a BPF program

1. Add the program to `bpf/argus.bpf.c` with a `SEC(...)` section and CO-RE
   reads for kernel fields.
2. Extend `struct event` in `bpf/argus.h` and the matching Go struct in
   `internal/event/event.go`; keep the 80 byte layout.
3. Add the attachment in `internal/ebpf/loader.go` and the program name to
   `internal/ebpf/check.go`.
4. Cover decoding with a golden test and aggregation with a table test.
5. Document the attachment in docs/EBPF.md.
