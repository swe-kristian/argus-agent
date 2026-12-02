# Simulator

## Purpose

The simulator produces a deterministic synthetic event stream from a /proc
snapshot. It exists so every CLI command and test runs on a laptop, in CI, or
on a host without CAP_BPF, while the real path stays behind the same `Source`
interface. It is not a model of any real host.

## How it works

`ReadSnapshot` reads:

- `/proc/[pid]/comm` and `/proc/[pid]/stat` for PID, PPID, state, and threads.
- `/proc/net/tcp` for local and remote addresses, ports, and connection state.
- `/proc/diskstats` for read and write byte totals per device.

If all three reads fail or return nothing, `BuiltinSnapshot` supplies a fixed
set of eight processes, five connections, and two disks. The snapshot records
its `Origin` as `proc` or `builtin`.

`New(cfg, snap)` seeds a `math/rand.Rand`. `Next` draws:

- a process, weighted toward the first sixteen PIDs;
- an event type from a fixed roll table: openat 50%, connect 12%, connect
  return 6%, block I/O 18%, execve 6%, execve exit 5%, exit 3%;
- a destination from the snapshot connections, or a random address when the
  snapshot has none;
- a latency between 80 and 4080 microseconds;
- an exponential inter-arrival time at the configured rate.

`Run` wakes on the configured tick, draws a Poisson count for the tick, and
sends that many events. A periodic 20x burst every 15 seconds gives the anomaly
detector something to find. The burst is derived from elapsed time, so long
runs still show it.

## Determinism

`Generate(n)` depends only on the seed and the snapshot. Two simulators with
the same inputs produce identical events, including timestamps and sequence
numbers. `Run` uses wall clock, so its event count varies with scheduling; the
content of each event still follows the seeded sequence.

`TestGenerateIsDeterministic` asserts exact equality over 500 events.
`TestDifferentSeedsDiffer` asserts that seeds diverge.

## Labelling

Simulator output cannot be mistaken for kernel data:

- `argus top`, `watch`, and `flows` print a banner with
  `[SIMULATOR: synthetic events]`.
- JSON carries `"source": "simulator"` and `"simulator": true`.
- The CLI prints `source=simulator, synthetic events generated from /proc (not
  kernel measurements)` to stderr before the first snapshot.
- The examples print the same warning.

## Configuration

| Field | Default | Meaning |
| --- | --- | --- |
| `seed` | 1 | deterministic seed |
| `rate` | 400 | events per second before bursts |
| `burst_rate` | 20 | multiplier during a burst |
| `burst_size` | 4 | burst length in seconds |
| `tick` | 20ms | scheduling granularity |
| `disk_bytes` | 4096 | base block size |
| `max_events` | 0 | stop after this many events, 0 means unlimited |

## Limits

- The snapshot is taken once at start. Processes that appear later are not
  reflected.
- Connections are not attributed to PIDs from /proc; they are assigned by the
  generator.
- Latency and sizes are drawn from fixed ranges, not from measured
  distributions.
- The burst pattern is synthetic and periodic, which is intentional for testing
  anomaly detection.

## Use it in code

```go
cfg := sim.DefaultConfig()
cfg.Seed = 42
s := sim.New(cfg, sim.ReadSnapshot())
events := s.Generate(1000)
agg := collector.New(collector.Options{Window: time.Minute, Bucket: time.Second})
now := time.Now()
for _, ev := range events {
    agg.Observe(ev, now)
}
fmt.Println(agg.Top(10))
```

See examples/simulate/main.go for a runnable version.
