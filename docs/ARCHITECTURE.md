# Architecture

## System context

argus-agent is a single-host observer. It reads kernel activity through BPF
programs or reads /proc through the simulator, aggregates events in memory,
and writes tables, JSON, SVG, or alerts to the terminal and files.

    +---------------------+        +----------------------+
    | Linux kernel 5.8+   |        | /proc                |
    | BTF, tracepoints,   |        | processes, TCP, disks|
    | kprobes, ring buffer|        +----------+-----------+
    +----------+----------+                   |
               | BPF ring buffer              | snapshot
               v                              v
    +---------------------+        +----------------------+
    | internal/ebpf       |        | internal/sim         |
    | load, attach, decode|        | deterministic events |
    +----------+----------+        +----------+-----------+
               | event.Event                 |
               +-------------+----------------+
                             |
                             v
                  +---------------------+
                  | internal/collector  |
                  | procs, rates, flows |
                  +-----+----------+----+
                        |          |
              +---------+          +-----------+
              v                                v
    +---------------------+          +---------------------+
    | internal/anomaly    |          | internal/flame      |
    | EWMA, z-score        |          | stacks, SVG         |
    +----------+----------+          +----------+----------+
               |                                |
               +----------------+---------------+
                                |
                                v
                    +---------------------+
                    | cmd/argus, render   |
                    | top, watch, flows,  |
                    | flame, anomalies    |
                    +---------------------+

## Components

### BPF programs (bpf/)

Seven programs cover the required hooks. Tracepoints read the tracepoint
context; kprobes read the socket pointer from the first argument. Every
program reserves one 80 byte record in the ring buffer, fills it, and submits
it. A per-CPU array counts each event type and ring buffer drops. A hash map
records the last command name per PID, and another stores the connect start
time and destination for the kretprobe.

### Loader (internal/ebpf)

`Load` parses the ELF object and verifies that every program and map exists.
`Attach` creates the collection, attaches five tracepoints and two kprobes,
and opens the ring buffer reader. `Run` decodes records into `event.Event` and
forwards them on a channel. A poller sums the per-CPU drop counter once per
second. `Close` is idempotent and detaches links in reverse order.

### Collector (internal/collector)

`Aggregator` owns a process map, a flow map, and a `Window`. The window is a
ring of one-second buckets covering the configured window; buckets are keyed by
wall clock so out-of-order events land in the right slot. `Top` sorts by total
events then PID. `Prune` removes flows idle longer than the TTL, and the flow
table evicts the oldest flow when it reaches `max_flows`.

### Anomaly detector (internal/anomaly)

Each metric has an EWMA mean and variance. A sample is scored against the
history before it, with a 1% variance floor so a flat series still flags a
first spike. Alerts require a minimum sample count, a z-score above the
threshold, and an elapsed cooldown since the last alert for that metric.

### Flame graph (internal/flame)

`Profiler` calls `runtime.Stack` with all goroutines at a fixed interval,
converts each goroutine into a collapsed stack rooted at `all`, and sends the
lines on a channel. `ParseCollapsed` merges them into a tree, and `RenderSVG`
lays out proportional widths per depth with escaped labels and hover titles.

### Simulator (internal/sim)

`ReadSnapshot` reads process names from /proc, connections from
/proc/net/tcp, and disk byte counters from /proc/diskstats. When all three are
unavailable it returns a built-in snapshot. `Simulator.Next` draws process,
type, destination, latency, and inter-arrival time from a seeded generator, so
the same seed and snapshot produce the same event sequence.

### CLI (cmd/argus)

`parseFlags` loads a JSON config, applies flag overrides, and validates the
result. `runTable` runs the agent for the duration and prints one snapshot or
refreshes on each interval in watch mode. `runFlame` samples stacks and writes
SVG. `runAnomalies` prints alerts as they occur. `runReplay` reads a saved
event file and aggregates it offline. `runCheck` prints kernel and object
readiness.

## Data flow

1. A source writes `event.Event` values into a buffered channel.
2. `agent.Run` reads the channel, filters disabled types, and calls
   `Aggregator.Observe` with the current wall clock.
3. On every interval the agent prunes flows, computes rates, feeds the
   detector, and calls the tick callback with a `Snapshot`.
4. The renderer writes the snapshot as a table, JSON, or watch frame.
5. On duration or cancellation the agent cancels the source context and waits
   for the source goroutine with a two second bound.

## Concurrency model

One goroutine per source, one aggregator owned by the run loop, one detector
updated only by the run loop. The ring buffer reader blocks in `Read`; the
context cancellation closes the reader. `Session.Close` waits for the drain
loop to exit. The profiler uses one ticker goroutine and stops on context
cancellation. The flow map is not locked because only the run loop touches it.

## Failure model

- Ring buffer reserve failure increments a per-CPU drop counter; the header
  reports drops.
- A decode error with an unknown type is skipped; malformed records stop the
  run and surface the error.
- A missing BPF object or missing privileges make `source=auto` fall back to
  the simulator and `source=ebpf` fail with `ErrUnavailable`.
- Source shutdown is bounded at two seconds to avoid a goroutine leak.

## Security boundaries

The BPF programs read kernel memory only through `bpf_probe_read_kernel` with
BTF-derived offsets and bounded sizes. They never write kernel memory. The Go
loader does not accept arbitrary object paths from the network; the operator
chooses the path. The simulator reads only /proc and writes nothing outside
the requested output path.

## Performance model

Aggregation is O(1) per event with one allocation for a new process or flow.
Rate computation is O(buckets) per interval, at most 60 buckets. Flow eviction
is O(flows) and only runs when the table is full. Flame graph layout is O(nodes)
and SVG rendering allocates one string builder.

## Trade-offs rejected

- perf buffer instead of ring buffer: per-CPU readers complicate ordering and
  loss accounting.
- ptrace or audit: higher overhead and no block I/O visibility.
- external flame graph tools: adds a dependency and breaks offline use.
- a fixed simulator dataset: cannot exercise anomaly detection across hosts.
- a full vmlinux.h: unnecessary for the seven fields read; the trimmed header
  keeps the object readable.

## ADR index

- ADR-1 eBPF over ptrace and audit.
- ADR-2 ring buffer over perf buffer.
- ADR-3 simulator boundary and labelling.
- ADR-4 flame graph source: Go sampling profiler.
- ADR-5 anomaly model: EWMA with z-score and cooldown.
- ADR-6 license: GPL-2.0-or-later.

See docs/DECISIONS.md for context, decision, and consequences.
