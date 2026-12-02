# Product brief

## Problem statement

Operators need to know which processes are generating file, network, and disk
activity, how slow their TCP connects are, and whether the current rate is
abnormal. Existing answers require several tools (pidstat, ss, iostat,
perf-event) and do not share a common time window, so correlating a connect
spike with a process and a disk burst is manual work.

## Target users

- Site reliability engineers triaging a noisy host in a terminal session.
- Platform engineers building a lightweight observability sidecar or agent.
- Developers reproducing a performance problem on a laptop without privileges.

## Jobs to be done

1. When a host feels slow, I want a ranked list of processes by openat,
   execve, connect, and block I/O activity so that I can pick a suspect.
2. When a service is timing out, I want its connect destinations and latency
   distribution so that I can tell a network problem from an application one.
3. When a rate changes, I want an alert with the baseline it deviated from so
   that I can decide whether to page someone.
4. When I cannot run eBPF, I want the same commands to work on synthetic data
   so that I can learn the tool and test automation.

## Functional scope

- eBPF tracepoints and kprobes for openat, execve, execve exit, process exit,
  tcp_v4_connect and return, and block_rq_issue.
- Ring buffer transport with per-CPU counters and a process name hash map.
- Go aggregation: per-process counters, sliding rate window, top-N, flow table.
- Simulator from /proc with deterministic seeding and explicit labelling.
- Flame graphs from runtime stack sampling, rendered to SVG.
- EWMA and z-score anomaly detection with cooldown.
- CLI: top, watch, flows, flame, anomalies, replay, check.

## Non-goals

- Packet capture or payload inspection.
- Distributed tracing across hosts.
- Long-term storage or a query language.
- Windows, macOS, or non-Linux kernels.
- Rewriting an existing agent; this is a single-host observer.

## Success metrics

| Metric | Target | Evidence |
| --- | --- | --- |
| Aggregation cost per event | under 200 ns | BenchmarkCollectorObserve in docs/BENCHMARKS.md |
| Simulator throughput | over 1M events/s | BenchmarkSimulatorGenerate |
| Flow memory | under 1 KiB per flow | BenchmarkFlowMemory10k |
| Test suite | `go test -race ./...` clean | docs/QA-REPORT.md |
| Simulator determinism | identical events for identical seed and snapshot | TestGenerateIsDeterministic |
| eBPF readiness reporting | names every missing requirement | `argus check` |

## Assumptions

- The kernel is 5.8 or newer with BTF exposed at /sys/kernel/btf/vmlinux for
  the real path.
- The operator can run the agent as root or with CAP_BPF.
- /proc is mounted and readable in the simulator path.
- The CLI runs in a terminal that understands ANSI escapes; plain output works
  when it does not.

## Risks

- Kernel struct layouts change; CO-RE relocation handles this, but a field
  rename breaks the load and the error must name the program.
- Ring buffer overflow under heavy load; drops are counted per CPU and
  reported in every header.
- Simulator data could be mistaken for kernel data; every renderer labels it.
- BTF may be absent on vendor kernels; `argus check` reports it and the agent
  falls back to the simulator.

## Release criteria

- `go build ./...`, `go vet ./...`, and `go test ./... -race` pass from a
  clean checkout.
- Every story in docs/STORIES.md has a passing test.
- The simulator demo runs end to end and produces top, flows, flame, and
  anomaly output.
- The BPF object compiles with clang on a release host, or the limitation is
  documented with the exact command.
- No kernel-level claim is made without a command that was actually run.
