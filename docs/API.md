# API reference

## Go packages

Module: `github.com/swe-kristian/argus-agent`.

### internal/event

```go
const Size = 80
const TypeOpenat, TypeExecve, TypeExecveExit, TypeProcessExit uint8 = 1, 2, 3, 4
const TypeConnect, TypeConnectRet, TypeBlockIO uint8 = 5, 6, 7
const TypeCount uint8 = 7
const IndexDrops uint32 = 7

type Event struct {
    TS, Seq        uint64
    PID, TID       uint32
    Daddr, Dport   uint32
    Sector, Bytes  uint64
    LatencyUS, Ret uint32
    Type, Op       uint8
    Pad            [6]byte
    Comm           [16]byte
}

func (e Event) CommString() string
func (e Event) DestIP() string
func (e Event) WriteTo(w io.Writer) (int64, error)
func (e Event) Marshal(dst []byte)
func (e *Event) Unmarshal(src []byte) error
func Decode(r io.Reader) (Event, error)
```

`Daddr` stores the address octets in the low bytes of the little-endian value,
matching the kernel's network-order layout. `DestIP` returns the dotted quad.

### internal/collector

```go
type Options struct {
    Window, Bucket time.Duration
    TopN, MaxFlows int
    FlowTTL        time.Duration
}

func New(opts Options) *Aggregator
func (a *Aggregator) Observe(ev event.Event, now time.Time)
func (a *Aggregator) Rates(now time.Time) Rates
func (a *Aggregator) Top(n int) []ProcStat
func (a *Aggregator) Procs() []ProcStat
func (a *Aggregator) Flows() []Flow
func (a *Aggregator) Prune(now time.Time) int
func (a *Aggregator) Total() uint64
func (a *Aggregator) AddDrops(n uint64)
func (a *Aggregator) Drops() uint64
```

`Observe` is not safe for concurrent use. The run loop owns the aggregator.

### internal/anomaly

```go
type Config struct {
    Alpha, Threshold float64
    Cooldown         time.Duration
    MinSample, MaxAlerts int
}

func New(cfg Config) *Detector
func (d *Detector) Observe(r collector.Rates, now time.Time) []Alert
func (d *Detector) Alerts() []Alert
func (d *Detector) Top(n int) []Alert
func (d *Detector) Reset()

type Alert struct {
    Metric   string
    Value    float64
    Mean     float64
    ZScore   float64
    Severity string
    At       time.Time
    Message  string
}
```

### internal/flame

```go
func NewNode(name string) *Node
func (n *Node) AddStack(line string) error
func (n *Node) Total() int64
func ParseCollapsed(r io.Reader) (*Node, error)
func RenderSVG(root *Node, opts Options) ([]byte, error)
func NewProfiler(interval time.Duration) *Profiler
func (p *Profiler) Run(ctx context.Context, out chan<- string) error
func CollapsedFromRuntime(buf []byte) []string
```

A collapsed line is `frame;frame;frame count`. Empty lines and `#` comments are
ignored. A line without a count returns an error.

### internal/sim

```go
type Config struct {
    Seed             int64
    Rate, BurstRate float64
    BurstSize        float64
    Tick             time.Duration
    DiskBytes        uint64
    MaxEvents        int
}

func DefaultConfig() Config
func ReadSnapshot() Snapshot
func BuiltinSnapshot() Snapshot
func New(cfg Config, snap Snapshot) *Simulator
func (s *Simulator) Next() event.Event
func (s *Simulator) Generate(n int) []event.Event
func (s *Simulator) Run(ctx context.Context, out chan<- event.Event) error
```

### internal/ebpf

```go
var ErrUnavailable = errors.New("ebpf: unavailable")
const MinKernel = "5.8"

func Check() Availability
func Inspect(objectPath string) Requirements
func Load(path string) (*ebpf.CollectionSpec, error)
func Attach(path string, opts Options) (*Session, error)
func (s *Session) Run(ctx context.Context, out chan<- event.Event) error
func (s *Session) Drops() uint64
func (s *Session) Close() error
func KernelVersion() string
func KernelAtLeast(release, min string) bool
```

### internal/agent

```go
type Source interface {
    Run(ctx context.Context, out chan<- event.Event) error
    Name() string
    Simulator() bool
    Drops() uint64
    Close() error
}

func New(cfg config.Config) (*Agent, error)
func (a *Agent) Run(ctx context.Context, duration time.Duration, onTick func(Snapshot)) error
func (a *Agent) Source() Source
func (a *Agent) Close() error
func CaptureFlame(ctx context.Context, opts FlameOptions) (*flame.Node, int64, error)
func WriteFlame(ctx context.Context, opts FlameOptions, w io.Writer) (int64, error)
func SaveEvents(w io.Writer, events []event.Event) (int, error)
func LoadEvents(r io.Reader) ([]event.Event, error)
func Replay(ctx context.Context, r io.Reader, out chan<- event.Event, opts ReplayOptions) error
```

## Wire format

Little endian, 80 bytes, matching `struct event` in bpf/argus.h.

| Offset | Size | Field |
| --- | --- | --- |
| 0 | 8 | ts, nanoseconds since boot |
| 8 | 8 | seq, monotonic sequence |
| 16 | 4 | pid |
| 20 | 4 | tid |
| 24 | 4 | daddr, network-order octets |
| 28 | 4 | dport, host order |
| 32 | 8 | sector |
| 40 | 8 | bytes |
| 48 | 4 | latency_us |
| 52 | 4 | ret |
| 56 | 1 | type |
| 57 | 1 | op |
| 58 | 6 | padding |
| 64 | 16 | comm, NUL padded |

## CLI

| Command | Flags | Output |
| --- | --- | --- |
| `top` | `--duration --top --json --source --config` | one snapshot table |
| `watch` | `--duration 0` | refreshed table with rate bars |
| `flows` | `--duration --json` | flow table |
| `flame` | `--out --duration --interval` | SVG file |
| `anomalies` | `--duration --json` | alerts as they occur |
| `replay` | `--file --json` | aggregation of a saved capture |
| `check` | `--json` | kernel and object readiness |

Exit code 0 on success, 1 on an operational error, 2 on usage errors.
