# Stories

Status is Done only when the named test passes in this repository.

## Epic E1: kernel collection

### Story 1.1: trace file opens

Status: Partially verified. The wire format is covered by tests; the kernel
program compiles only where clang exists and `TestBPFObjectCompiles` skips in
this sandbox.

As an operator, I want every openat call attributed to a PID and command name
so that I can find the process touching a path.

- Given the eBPF object is loaded, when a process calls openat, then a record
  with type openat, PID, TID, and comm reaches the ring buffer.
- Test: `TestMarshalGolden`, `TestDecode` (wire format), `TestBPFObjectCompiles`
  (program present when clang exists).

### Story 1.2: trace execve and exit

Status: Partially verified, same gap as story 1.1.

As an operator, I want execve, its return code, and process exit attributed to
a PID so that I can see short-lived processes.

- Given a process calls execve, when the syscall enters and exits, then two
  records are emitted with the filename basename in comm and the return code.
- Test: `TestNamesCoverEveryType`, `TestUnmarshalRoundTrip`.

### Story 1.3: measure connect latency

Status: Partially verified. Aggregation and latency accounting are covered;
the kprobe pair was not attached in this sandbox.

As an operator, I want the destination IP, port, and latency of each TCP
connect so that I can separate network delay from application delay.

- Given tcp_v4_connect is probed, when the return probe fires, then a record
  carries the destination, port, return code, and latency in microseconds.
- Test: `TestConnectRetRecordsFailureOnce`.

### Story 1.4: account for lost events

Status: Partially verified. Userspace accounting is covered; the kernel drop
path was not exercised.

As an operator, I want to know when the ring buffer dropped events so that I
do not trust an incomplete window.

- Given the kernel cannot reserve a record, when drops accumulate, then the
  per-CPU counter rises and the header reports it.
- Test: `TestDropsAccounting`.

## Epic E2: aggregation

### Story 2.1: rank processes

Status: Done.

As an operator, I want the top N processes by event count so that I can pick a
suspect quickly.

- Given events for several PIDs, when I call Top(3), then the three highest
  counts come first and ties break by ascending PID.
- Test: `TestTopNOrdering`, `TestTopNTieBreakByPID`.

### Story 2.2: compute rates over a sliding window

Status: Done.

As an operator, I want per-second rates over the last ten seconds so that a
burst is visible without manual counting.

- Given five openat events across five seconds, when I read the rate, then it
  is 1.0 per second and drops to zero after the window expires.
- Test: `TestWindowRateAndExpiry`, `TestWindowReset`.

### Story 2.3: keep a flow table

Status: Done.

As an operator, I want connects grouped by PID, destination, and port so that I
can see which service is slow.

- Given a connect and its return, when both arrive, then one flow exists with
  one attempt, one failure, and the measured latency.
- Test: `TestConnectRetRecordsFailureOnce`, `TestPruneExpiredFlows`.

### Story 2.4: bound memory

Status: Done.

As an operator, I want the flow table capped so that a port scan cannot grow
the agent without limit.

- Given the table is full, when a new flow arrives, then the oldest flow is
  evicted and the table stays at max_flows.
- Test: `TestFlowTableEvictsOldest`, `TestAggregationProperties`.

## Epic E3: simulator

### Story 3.1: run without privileges

Status: Done.

As a developer, I want the same commands to run on a laptop so that I can
learn the tool and test automation.

- Given /proc is readable, when I select source sim, then events are generated
  and every output carries the simulator label.
- Test: `TestReadSnapshot`, `TestBannerLabelsSimulator`.

### Story 3.2: deterministic streams

Status: Done.

As a developer, I want the same seed to produce the same events so that a test
can assert on exact output.

- Given the same snapshot and seed, when two simulators generate events, then
  every event is identical.
- Test: `TestGenerateIsDeterministic`, `TestDifferentSeedsDiffer`.

### Story 3.3: cover every event type

Status: Done.

As a developer, I want the simulator to emit all seven event types so that the
aggregator and renderer are exercised.

- Given 2000 generated events, when I count types, then every type appears at
  least once and each event has a PID and command name.
- Test: `TestGenerateCoversAllEventTypes`.

## Epic E4: analysis

### Story 4.1: render a flame graph

Status: Done.

As an operator, I want an SVG flame graph from sampled stacks so that I can see
where the agent spends time.

- Given collapsed stacks, when I render, then the output is well-formed XML
  with a title, sample count, and escaped frame names.
- Test: `TestParseCollapsed`, `TestSVGIsValidXML`, `TestSVGEscapesNames`.

### Story 4.2: sample real stacks

Status: Done.

As an operator, I want stacks from a running process so that the flame graph
reflects actual execution.

- Given the profiler runs for a few milliseconds, when I collect lines, then
  at least five collapsed stacks arrive and the sample counter is non-zero.
- Test: `TestProfilerSamplesRealStacks`, `TestCaptureFlame`.

### Story 4.3: detect rate anomalies

Status: Done.

As an operator, I want alerts when syscall, connect, or disk rates deviate
from their baseline so that I can investigate a change.

- Given a steady series, when a spike arrives after warm-up, then an alert is
  emitted with the metric, value, mean, and z-score.
- Test: `TestSpikeAlerts`, `TestDetectorEmitsThreeMetrics`.

### Story 4.4: avoid alert storms

Status: Done.

As an operator, I want a cooldown between alerts so that one incident does not
page repeatedly.

- Given an alert fired, when another spike arrives inside the cooldown, then
  no new alert is emitted, and one after the cooldown is emitted.
- Test: `TestCooldownSuppressesRepeat`.

### Story 4.5: do not alert during warm-up

Status: Done.

As an operator, I want the detector to stay quiet until it has a baseline so
that startup noise is not an incident.

- Given fewer than min_samples observations, when a spike arrives, then no
  alert is emitted.
- Test: `TestWarmupSuppressesAlerts`.

## Epic E5: operations

### Story 5.1: report readiness

Status: Done.

As an operator, I want to know why eBPF cannot run so that I can fix the host
or choose the simulator.

- Given a host missing privileges or an object, when I run `argus check`, then
  each missing requirement is named.
- Test: `TestInspect`, `TestInspectMissingObject`.

### Story 5.2: replay a capture

Status: Done.

As an operator, I want to analyse a saved event file so that I can investigate
an incident after it happened.

- Given events saved in wire format, when I replay them, then the aggregator
  produces the same totals and the command reports the event count.
- Test: `TestSaveLoadEvents`, `TestReplayStreamsAllEvents`.

### Story 5.3: shut down cleanly

Status: Done.

As an operator, I want Ctrl-C to stop every goroutine so that the agent does
not leak or hang.

- Given a run in progress, when the context is cancelled, then Run returns
  within two seconds with a nil error.
- Test: `TestAgentRunStopsOnContextCancel`, `TestRunStopsOnCancel`.

### Story 5.4: configuration

Status: Done.

As an operator, I want a JSON config file with flag overrides so that a
deployment can set windows and thresholds once.

- Given a config file with duration strings, when I load it, then every value
  is applied and defaults are kept for absent fields.
- Test: `TestLoadOverrides`, `TestConfigJSONRoundTrip`, `TestPartialJSONKeepsDefaults`.
