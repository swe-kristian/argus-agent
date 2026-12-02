# Decisions

## ADR-1: eBPF instead of ptrace or audit

Status: accepted.

### Context

The agent must attribute file opens, execve, process exits, TCP connects, and
block I/O to a PID with low overhead. The candidates were ptrace, the audit
subsystem, tracepoints and kprobes through eBPF, and sampling /proc.

### Decision

Use CO-RE eBPF tracepoints and kprobes. Tracepoints give a stable context
layout for syscall entry and exit, sched_process_exit, and block_rq_issue.
Kprobes on tcp_v4_connect and its return give the socket pointer and the return
code needed for latency.

### Alternatives rejected

- ptrace stops the tracee on every syscall event, which changes timing and
  cannot see block I/O or other processes' connects.
- audit needs a rule set and a userspace daemon, and its records arrive late
  and without a convenient connect latency.
- polling /proc gives counters, not events, and misses short-lived processes.

### Consequences

The real path needs kernel 5.8+, BTF, and CAP_BPF. The loader reports missing
requirements instead of failing silently. The simulator covers environments
without those privileges, at the cost of maintaining two sources behind one
interface.

## ADR-2: ring buffer instead of perf buffer

Status: accepted.

### Context

Events must cross from kernel to userspace with bounded loss accounting.

### Decision

Use BPF_MAP_TYPE_RINGBUF with a 256 KiB default. Reserve a record, fill it, and
submit. A per-CPU array counts each event type and increments a drop slot when
`bpf_ringbuf_reserve` returns null.

### Alternatives rejected

- perf buffer: per-CPU buffers need one reader per CPU and ordered merging, and
  loss accounting is per buffer.
- a hash map polled by userspace: loses event order and needs a full scan.

### Consequences

One reader drains all CPUs in order. Drops are counted per CPU and summed by
the loader once per second. Under sustained overload the ring buffer drops
instead of slowing the kernel, and the header shows the loss.

## ADR-3: simulator boundary and labelling

Status: accepted.

### Context

Tests and demos must run in CI and on laptops without privileges. Synthetic
data must never be mistaken for kernel measurements.

### Decision

The simulator is a separate source behind the same `Source` interface. It reads
/proc for process names, connections, and disks, generates deterministic events
from a seed, and reports `Simulator() == true`. Every renderer prints
`[SIMULATOR: synthetic events]` and JSON carries `"simulator": true`. The
`auto` source tries eBPF once and falls back with the reason printed to stderr.

### Alternatives rejected

- a fixed recorded dataset: cannot exercise anomaly detection on different
  hosts and hides parser bugs.
- running the simulator only in tests: operators could not demo the tool.

### Consequences

Every command works anywhere. Output is honest about its origin. The simulator
is not a model of any real host, and the docs say so.

## ADR-4: flame graph source

Status: accepted.

### Context

Flame graphs need collapsed stacks. The choices were an eBPF stack trace map, a
perf-event sampler, or sampling the Go runtime.

### Decision

Use a Go sampling profiler that calls `runtime.Stack` for all goroutines at a
configurable interval and converts each goroutine into a collapsed stack rooted
at `all`. Render SVG directly without external tools.

### Alternatives rejected

- eBPF stack traces: needs a stack trace map and a separate reader, and cannot
  run in the sandbox. Documented as future work.
- perf record plus FlameGraph scripts: external dependencies and not available
  offline.

### Consequences

The flame graph works everywhere and reflects the agent's own execution. It
does not show kernel or other processes' stacks. The eBPF path remains an
extension point.

## ADR-5: anomaly model

Status: accepted.

### Context

Alert on syscall rate, connect rate, and disk bytes without a training dataset
and without alerting on every fluctuation.

### Decision

Track an EWMA mean and variance per metric. Score each sample against the
history before it, with a 1% variance floor so a flat series still flags the
first spike. Require `min_samples` observations, a z-score above the threshold,
and an elapsed cooldown before emitting an alert. Severity is warning above the
threshold and critical above twice the threshold.

### Alternatives rejected

- a fixed absolute threshold: ignores each host's baseline.
- a seasonal model: needs history the agent does not keep.
- alerting on the raw rate change: noisy during normal bursts.

### Consequences

The detector adapts per host and stays quiet during warm-up. Cooldown prevents
alert storms. The model is univariate, so correlated metrics can produce two
alerts for one incident.

## ADR-6: license

Status: accepted.

### Context

The portfolio assigns GPL-2.0-or-later to argus-agent. cilium/ebpf is
Apache-2.0 and is used for loading only.

### Decision

License the project GPL-2.0-or-later. Keep cilium/ebpf as a build-time
dependency for loading and ring buffer reading, and keep the BPF programs
original.

### Alternatives rejected

- Apache-2.0: conflicts with the assigned license.
- vendoring libbpf C code: adds licensing complexity and was not needed.

### Consequences

Distributors must provide source under the GPL. The Apache-2.0 dependency is
compatible when distributed alongside the GPL binary with its license text, as
recorded in THIRD_PARTY.md.
