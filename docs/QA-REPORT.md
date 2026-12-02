# QA report

Sign-off date: 2026-12-01.

## Test matrix

| Layer | Scope | Command | Result |
| --- | --- | --- | --- |
| Unit | event wire format and golden encoding | `go test ./internal/event -run TestMarshalGolden -v` | pass |
| Unit | aggregation, windows, top-N, flows | `go test ./internal/collector -v` | pass |
| Property | random stream invariants | `go test ./internal/collector -run TestAggregationProperties -v` | pass |
| Unit | EWMA, z-score, warm-up, cooldown | `go test ./internal/anomaly -v` | pass |
| Unit | collapsed stacks, SVG XML, profiler | `go test ./internal/flame -v` | pass |
| Unit | simulator determinism and coverage | `go test ./internal/sim -v` | pass |
| Unit | config load, overrides, round trip | `go test ./internal/config -v` | pass |
| Unit | loader readiness and kernel version | `go test ./internal/ebpf -v` | pass |
| Unit | tables, banner labelling, JSON | `go test ./internal/render -v` | pass |
| Unit | CLI flag parsing and snapshot JSON | `go test ./cmd/argus -v` | pass |
| Integration | agent end to end on the simulator | `go test ./internal/agent -v` | pass |
| Integration | save, load, and replay | `go test ./internal/agent -run Replay -v` | pass |
| Race | all packages | `go test ./... -race -count=1` | pass |
| Static | vet and formatting | `go vet ./...`, `gofmt -l .` | pass |
| Build | all packages and binary | `go build ./...`, `go build -o bin/argus ./cmd/argus` | pass |
| BPF | object compilation | `make bpf` with clang 19.1.7 | pass; sections verified |

## Commands and exit codes

| Command | Exit code |
| --- | --- |
| `go build ./...` | 0 |
| `go vet ./...` | 0 |
| `gofmt -l .` | 0, no output |
| `go test ./... -race -count=1` | 0 |
| `go test ./bench/... -bench=. -run='^$'` | 0 |
| `bin/argus top --source sim --duration 2s --top 5` | 0 |
| `bin/argus top --source auto --duration 2s` | 0, simulator fallback |
| `bin/argus flows --source sim --duration 2s` | 0 |
| `bin/argus flame --duration 1s --out /tmp/flame.svg` | 0 |
| `bin/argus anomalies --source sim --duration 20s` | 0 |
| `bin/argus check` | 0 |
| `make bpf` | 0, object compiled; load not attempted (no CAP_BPF) |

## Test count

`go test ./... -v -count=1` reports 99 `=== RUN` entries across the repository.
The BPF compilation test skips with a message rather than failing.

## Coverage

Command: `go test ./... -cover -count=1`.

| Package | Coverage |
| --- | --- |
| internal/agent | 77.5% |
| internal/anomaly | 86.8% |
| internal/collector | 91.4% |
| internal/config | 76.8% |
| internal/ebpf | 30.1% |
| internal/event | 90.7% |
| internal/flame | 89.2% |
| internal/render | 94.4% |
| internal/sim | 87.3% |

The ebpf package is low because loading, attaching, and ring buffer reading
need a privileged kernel. `Check`, `Inspect`, `Load` on a missing object, and
`KernelAtLeast` are covered. The CLI package covers flag parsing and snapshot
serialization; command execution is exercised by the agent and render tests.

## Defects found and fixed

1. Typed-nil source: a failed eBPF attach assigned a nil `*EBPFSource` to the
   `Source` interface, so the nil check did not trigger and `Close` panicked.
   Fixed by keeping the concrete pointer until the error check and by making
   `Session.Close` idempotent. Found by `TestAgentAutoFallsBackToSimulator`.
2. EWMA scoring used the post-update mean and variance, which absorbed the
   spike and produced z=1.5 for a 10x jump. Fixed by scoring against the
   history before the sample with a 1% variance floor. Found by
   `TestSpikeAlerts`.
3. The simulator never emitted execve_exit, so one required event type had no
   coverage. Fixed by adding the type to the roll table. Found by
   `TestGenerateCoversAllEventTypes`.
4. JSON configuration rejected duration strings such as `"5s"`. Fixed with a
   custom unmarshaller that accepts strings or integer nanoseconds. Found by
   `TestLoadOverrides`.
5. Process-level connect latency was never accumulated even though flow latency
   was. Fixed in `observeConnect`. Found while running the CLI demo.

## Remaining limitations

- The BPF object compiles with clang 19.1.7 and its sections are verified.
  It was not loaded on a kernel because the sandbox has no CAP_BPF.
- No kernel path was executed: UID 1001 and no CAP_BPF. Runtime evidence
  comes from the simulator.
- Flame graphs sample Go runtime stacks. The eBPF stack trace map is not wired
  into the renderer.
- Kernel overhead numbers, including cycles per event, were not measured. The
  harness and the gap are documented in docs/BENCHMARKS.md.
- External comparison against pidstat, ss, or iostat is pending; those tools
  are not installed in the sandbox.

## Sign-off

Tested and signed off on 2026-12-01 by Kristian Raymund A. Espedido. The
repository builds, vets, formats, and passes `go test -race ./...` from a
clean checkout with Go 1.23.4.
