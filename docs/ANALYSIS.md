# Analysis

## Flame graphs

`argus flame` samples all goroutine stacks with `runtime.Stack` at
`--interval` (default 10ms), converts each goroutine into a collapsed stack
rooted at `all`, and writes an SVG flame graph.

The input format is the collapsed stack format used by flame graph tools:

    all;main;serve;handle 12
    all;main;serve;write 5
    all;main;idle 2

The last token on each line is the sample count. Lines without a count are
rejected. Comments starting with `#` and empty lines are ignored.

The renderer lays out each depth as a row, gives every frame a width
proportional to its sample count, labels frames wider than 40 pixels, and
escapes XML special characters. Each rectangle carries a `<title>` with the
frame name, sample count, and percentage, so hovering in a browser shows the
value. Colors vary by depth and percentage.

The SVG is well-formed XML. `TestSVGIsValidXML` parses it with `encoding/xml`,
and `TestSVGEscapesNames` checks escaping of `<` and `&`.

To generate one:

    bin/argus flame --duration 5s --interval 5ms --out flame.svg

`--duration` controls the sampling window. `--interval` controls the sampling
period. A shorter interval produces more samples and a larger SVG.

The flame graph shows Go runtime stacks. It does not show kernel stacks or
other processes. The eBPF stack trace map is documented in docs/EBPF.md but is
not wired into the renderer; that is listed as a known limitation.

## Anomaly detection

Three metrics are scored: syscalls per second (openat plus execve), connects
per second, and disk bytes per second. Each metric has an independent series.

For a new value `v` with history mean `m` and variance `s2`:

1. Update the EWMA: `m' = (1 - a) * m + a * v`, `s2' = (1 - a) * (s2 + a * (v - m)^2)`.
2. Score against the old history: `z = (v - m) / sd`, where `sd` is
   `sqrt(s2)` with a floor of 1% of `|m|`.
3. Emit an alert when `samples >= min_samples`, `|z| >= threshold`, and the
   cooldown since the last alert for that metric has elapsed.

Scoring against the pre-update history matters: if the score used the updated
mean, a large spike would pull the mean toward itself and the z-score would
shrink. The variance floor prevents division by zero on a flat series while
still flagging the first deviation.

Severity is `warning` when `|z|` is at or above the threshold and `critical`
when it is at or above twice the threshold. Cooldown is per metric, so a disk
alert does not suppress a connect alert.

Defaults: alpha 0.2, threshold 3, cooldown 30s, min_samples 5. Tune them in the
config file:

    {"anomaly": {"alpha": 0.3, "threshold": 2.5, "cooldown": "10s", "min_samples": 10}}

Lower alpha reacts faster and alerts more. A lower threshold alerts on smaller
deviations. A longer cooldown reduces repeat alerts during one incident.

The simulator bursts every 15 seconds at 20x the base rate, which reliably
crosses the default threshold after warm-up:

    bin/argus anomalies --source sim --duration 20s --interval 1s

## Replay

Save events in the wire format and analyse them later:

    # capture is not exposed as a command; use the Go API
    # agent.SaveEvents(w, events)
    bin/argus replay --file events.bin --top 10

Replay aggregates every event and prints the same tables. It does not re-run
the anomaly detector per tick; it scores each event against the running rate,
so alerts reflect the replayed stream rather than wall clock time.

## Reading the output

- `OPENAT` counts file opens, including failed opens.
- `EXECVE` counts execve entries; `EXECVE_EXIT` counts returns.
- `CONN` counts connect attempts; `CONNERR` counts non-zero returns.
- `DISKIO` counts block requests; `DISKBYTES` sums request bytes.
- `LATMS` is the mean connect latency in milliseconds.
- The `dropped` field counts ring buffer reserve failures. A non-zero value
  means the window is incomplete.
