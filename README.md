# argus-agent

argus-agent is an eBPF observability agent for Linux. It traces file opens,
executes, process exits, TCP connects, and block I/O with CO-RE BPF programs,
aggregates the stream in Go, and renders per-process tables, a flow table,
flame graphs, and anomaly alerts. When the host cannot run eBPF, the same CLI
runs against a deterministic /proc-backed simulator and labels every output as
synthetic.

## Status

Version 1.0.0, released 2026-12-01.

- Go 1.23.4, cilium/ebpf v0.18.0 for loading only, original C BPF programs.
- The BPF object compiles with clang 19.1.7 for the BPF target; the tracepoint,
  kprobe, maps, and license sections are present. It was not loaded because
  the sandbox has no CAP_BPF. `make bpf` rebuilds it. See docs/EBPF.md.
- The real kernel path could not be exercised here: the sandbox runs as UID
  1001 with BTF present but no CAP_BPF. `argus check` reports the exact gap.
- The simulator path, aggregation, analysis, and CLI are covered by tests and
  were run end to end. Simulator output is always labelled.

## Why it exists

Hosts expose activity through /proc and tracepoints, but the data is scattered
across tools. argus-agent answers three questions in one place: which processes
are doing work, which connections they open and how slow those connects are,
and whether current rates deviate from their recent baseline. It ships a
simulator so the same questions can be explored on a laptop or in CI without
privileges.

## Quick start

Build and run the simulator path, which works everywhere:

    make build
    bin/argus check
    bin/argus top --source sim --duration 3s --top 5
    bin/argus flows --source sim --duration 3s
    bin/argus anomalies --source sim --duration 20s --interval 1s
    bin/argus flame --duration 2s --out flame.svg
    make demo

On a kernel 5.8+ host with BTF and root or CAP_BPF:

    make bpf
    sudo bin/argus top --source ebpf --duration 10s
    sudo bin/argus watch --source ebpf
    sudo bin/argus flows --source ebpf --duration 10s

Run the tests and benchmarks:

    make test
    make bench

## How it works

The C programs in `bpf/argus.bpf.c` attach to five tracepoints and two
kprobes. Each event is written to a BPF ring buffer in a fixed 80 byte record.
A per-CPU array counts events and ring buffer drops; a hash map keeps the last
known command name per PID. The Go loader in `internal/ebpf` loads the object
with cilium/ebpf, attaches the programs, and decodes the ring buffer.

`internal/collector` folds events into per-process counters, a sliding rate
window, a flow table keyed by PID, destination, and port, and a top-N ranking.
`internal/anomaly` scores syscall rate, connect rate, and disk bytes with an
EWMA mean and variance and a z-score threshold with cooldown. `internal/flame`
parses collapsed stacks from a runtime sampling profiler and renders SVG
without external tools.

`internal/sim` reads /proc for process names, TCP connections, and disk stats,
then generates a deterministic synthetic stream from a seed. Every output
carries a simulator label so it cannot be mistaken for kernel data.

## Measured results

Numbers below come from this sandbox: 2 vCPUs of an Intel Xeon, 4 GB RAM,
Debian 13, kernel 5.10.134, Go 1.23.4. Raw output and commands are in
docs/BENCHMARKS.md.

| Benchmark | Result |
| --- | --- |
| Collector.Observe, one event | 85.27 ns/op, 16 B/op, 1 alloc |
| Collector.Rates, full window | 29.73 ns/op, 0 allocs |
| Simulator.Next, one synthetic event | 77.54 ns/op, 12.9M events/s |
| Flame graph render, 1000 leaves | 185.6 us/op, 496 KB/op |
| Flow table, 10k flows | 501 B/flow |

The kernel overhead harness exists in `bench/bench_test.go` and skips with the
reason when eBPF is unavailable. No kernel-level numbers are claimed.

## Limitations

- The BPF object compiles with clang 19.1.7; its sections are verified. It
  was not loaded because the sandbox has no CAP_BPF.
- No kernel path was run: UID 1001 and no CAP_BPF. `argus check` prints the
  exact reasons.
- The flame graph uses Go runtime stack sampling. The eBPF stack trace map is
  documented but not wired into the renderer.
- Latency covers TCP connect only, measured between the kprobe and its return.
- The simulator produces plausible shapes, not a model of any real host.

## Project layout

    cmd/argus          CLI: top, watch, flows, flame, anomalies, replay, check
    bpf/               CO-RE C programs, minimal BTF types, helpers
    internal/agent     source wiring, lifecycle, replay
    internal/ebpf      loader, attachment, ring buffer, readiness report
    internal/collector aggregation, rate window, top-N, flow table
    internal/anomaly   EWMA and z-score detector with cooldown
    internal/flame     collapsed stacks, sampling profiler, SVG renderer
    internal/render    tables, watch screen, JSON
    internal/sim       /proc snapshot and deterministic event generator
    internal/config    JSON configuration and validation
    bench/             throughput, latency, memory, and kernel overhead harness
    examples/simulate  library usage example
    docs/              product brief, architecture, stories, QA, benchmarks, ADRs
    scripts/demo.sh    end-to-end simulator demo

## Contributing

See CONTRIBUTING.md. Every source file carries the copyright header and
SPDX identifier. Run `make lint test` before sending a change.

## License

GPL-2.0-or-later. See LICENSE and NOTICE. Third-party components are listed in
THIRD_PARTY.md.
