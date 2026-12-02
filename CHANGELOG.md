# Changelog

All notable changes to this project are documented in this file. The format is
based on Keep a Changelog 1.1, and the project adheres to Semantic Versioning.

## [1.0.0] - 2026-12-01

### Added

- CO-RE eBPF programs for sys_enter_openat, sys_enter_execve,
  sys_exit_execve, sched_process_exit, tcp_v4_connect and its return, and
  block_rq_issue, with a ring buffer, per-CPU counters, a process name hash
  map, and a connect start hash map.
- Go loader and ring buffer decoder built on cilium/ebpf, with attachment
  checks, drop accounting, and an `argus check` readiness report.
- Aggregation of per-process counters, sliding rate windows, top-N ranking, and
  a flow table with TTL and eviction.
- Deterministic /proc-backed simulator with a built-in fallback snapshot, so
  every command runs without privileges and labels synthetic output.
- Flame graphs from Go runtime stack sampling, rendered to SVG without
  external tools.
- EWMA and z-score anomaly detection on syscall rate, connect rate, and disk
  bytes, with warm-up, cooldown, and severity levels.
- CLI commands `top`, `watch`, `flows`, `flame`, `anomalies`, `replay`, and
  `check`, with JSON output and a JSON configuration file.
- Event capture and replay in the ring buffer wire format.
- Benchmarks for collector throughput, rate computation, simulator throughput,
  flame graph rendering, memory per flow, and a kernel overhead harness that
  skips when eBPF is unavailable.
- Documentation: product brief, architecture, stories, QA report, benchmarks,
  six ADRs, operations, API reference, eBPF, simulator, and analysis guides.

### Known limitations

- The BPF object was not compiled in the release sandbox because clang was not
  installed. `make bpf` compiles it on a suitable host.
- The kernel path was not exercised: the sandbox runs as UID 1001 without
  CAP_BPF. All runtime evidence in the QA report comes from the simulator.
- Flame graphs use Go runtime sampling; eBPF stack traces are not wired into
  the renderer.
