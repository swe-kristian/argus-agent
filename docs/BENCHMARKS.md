# Benchmarks

## Method

All numbers below were produced in this sandbox on 2026-12-01 with the
commands shown. Each benchmark reports ns/op, B/op, allocs/op, or a custom
metric. Micro benchmarks ran for 2 seconds with `-count=1`; the memory harness
is single-shot by design. No number is synthesized.

## Environment

| Fact | Value |
| --- | --- |
| CPU | Intel(R) Xeon(R) Processor, 2 vCPUs |
| RAM | 4159 MB total, 3583 MB available |
| Kernel | 5.10.134-013.15.kangaroo.al8.x86_64 |
| OS | Debian GNU/Linux 13 (trixie) |
| Go | go1.23.4 linux/amd64 |
| BTF | present at /sys/kernel/btf/vmlinux |
| User | UID 1001, no CAP_BPF |
| clang | 19.1.7 |
| cilium/ebpf | v0.18.0 |

## Collector throughput

Command:

    go test ./bench/... -bench='Collector|Simulator|FlameRender' \
      -benchtime=2s -run='^$' -count=1

Raw output:

    goos: linux
    goarch: amd64
    pkg: github.com/swe-kristian/argus-agent/bench
    cpu: Intel(R) Xeon(R) Processor
    BenchmarkCollectorObserve-2    	28537408	        85.27 ns/op	      16 B/op	       1 allocs/op
    BenchmarkCollectorRates-2      	80759985	        29.73 ns/op	       0 B/op	       0 allocs/op
    BenchmarkSimulatorGenerate-2   	31005199	        77.54 ns/op	  12896838 events/s	       0 B/op	       0 allocs/op
    BenchmarkFlameRender-2         	   13086	    185595 ns/op	  495619 B/op	    1026 allocs/op
    PASS
    ok  	github.com/swe-kristian/argus-agent/bench	11.736s

Interpretation: folding one event into the process, window, and flow tables
costs 85 ns and one allocation. Computing rates over a ten second window is
30 ns and allocation free. The simulator produces 12.9 million events per
second, so it is not the bottleneck in a demo run. Rendering a 1000-leaf flame
graph costs 186 us and about 496 KB, dominated by string building.

## Memory per 10k flows

Command:

    go test ./bench/... -bench='FlowMemory10k' -benchtime=1x -run='^$' -count=1

Raw output:

    BenchmarkFlowMemory10k-2       	       1	   7122894 ns/op	       501.2 B/flow	     10000 events

Interpretation: 10000 distinct flows allocate about 5.0 MB in total, or 501
bytes per flow including the map entry, key, and comm string. The measurement
uses `runtime.MemStats.TotalAlloc` around a single fill, so it includes the
map growth and excludes later garbage collection.

## Kernel overhead harness

Command:

    go test ./bench/... -bench='KernelOverhead' -benchtime=1x -run='^$' -count=1 -v

Raw output:

    BenchmarkKernelOverhead
        bench_test.go:100: eBPF unavailable: [not running as root and CAP_BPF cannot be verified]; see docs/BENCHMARKS.md for the gap statement
    --- SKIP: BenchmarkKernelOverhead
    PASS
    ok  	github.com/swe-kristian/argus-agent/bench	0.012s

Gap statement: the harness is implemented in `bench/bench_test.go`. It checks
`ebpf.Check`, attaches the object, opens a file and dials a TCP port in a loop
for three seconds, and reports events per second and drops. It did not run
because the sandbox has UID 1001 without CAP_BPF and the BPF object could not
be compiled without clang. Cycle counts per event are not reported at all:
reading hardware counters needs perf_event_open with sufficient privileges,
which this sandbox also lacks. The harness reports CPU time, event rate, and
drops on a suitable host; the cycle metric is left as a documented gap.

## Reproduction

    export PATH=/home/z/my-project/toolchains/go/bin:$PATH
    export GOPATH=/home/z/my-project/work/gopath
    export GOCACHE=/home/z/my-project/work/gocache
    go test ./bench/... -bench=. -benchtime=2s -run='^$' -count=1

On a host with root, BTF, and clang:

    make bpf
    sudo go test ./bench/... -bench=KernelOverhead -benchtime=1x -run='^$' -v

Expect the skip line to disappear and events/s plus drops to be reported.
