// Copyright (c) 2026 Kristian Raymund A. Espedido
// SPDX-License-Identifier: GPL-2.0-or-later

package bench

import (
	"context"
	"fmt"
	"net"
	"os"
	"runtime"
	"testing"
	"time"

	"github.com/swe-kristian/argus-agent/internal/collector"
	"github.com/swe-kristian/argus-agent/internal/config"
	"github.com/swe-kristian/argus-agent/internal/ebpf"
	"github.com/swe-kristian/argus-agent/internal/event"
	"github.com/swe-kristian/argus-agent/internal/flame"
	"github.com/swe-kristian/argus-agent/internal/sim"
)

// BenchmarkCollectorObserve measures the cost of folding one event into the
// aggregation tables.
func BenchmarkCollectorObserve(b *testing.B) {
	a := collector.New(collector.Options{Window: 10 * time.Second, Bucket: time.Second, MaxFlows: 10000})
	s := sim.New(sim.DefaultConfig(), sim.BuiltinSnapshot())
	evs := s.Generate(10000)
	now := time.Now()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		a.Observe(evs[i%len(evs)], now)
	}
}

// BenchmarkCollectorRates measures rate computation over a full window.
func BenchmarkCollectorRates(b *testing.B) {
	a := collector.New(collector.Options{Window: 10 * time.Second, Bucket: time.Second})
	now := time.Now()
	for i := 0; i < 1000; i++ {
		a.Observe(event.Event{Type: event.TypeOpenat, PID: 1, Bytes: 512}, now)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		a.Rates(now)
	}
}

// BenchmarkSimulatorGenerate measures synthetic event throughput.
func BenchmarkSimulatorGenerate(b *testing.B) {
	s := sim.New(sim.DefaultConfig(), sim.BuiltinSnapshot())
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		s.Next()
	}
	b.ReportMetric(float64(b.N)/b.Elapsed().Seconds(), "events/s")
}

// BenchmarkFlameRender measures SVG rendering of a 1000-leaf tree.
func BenchmarkFlameRender(b *testing.B) {
	root := flame.NewNode("all")
	for i := 0; i < 1000; i++ {
		_ = root.AddStack(fmt.Sprintf("main;work;leaf%d 1", i%50))
	}
	opts := flame.DefaultOptions("bench")
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := flame.RenderSVG(root, opts); err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkFlowMemory10k reports bytes allocated per flow when the flow table
// holds 10k entries. It is a single-shot harness, so b.N is deliberately fixed.
func BenchmarkFlowMemory10k(b *testing.B) {
	a := collector.New(collector.Options{Window: time.Second, Bucket: time.Second, MaxFlows: 20000})
	now := time.Now()
	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	for i := 0; i < 10000; i++ {
		e := event.Event{Type: event.TypeConnect, PID: uint32(i + 1), Dport: uint32(1024 + i%60000)}
		copy(e.Comm[:], "benchflow")
		e.Daddr = uint32(i + 1)
		a.Observe(e, now)
	}
	runtime.ReadMemStats(&after)
	perFlow := float64(after.TotalAlloc-before.TotalAlloc) / 10000
	b.ReportMetric(perFlow, "B/flow")
	b.ReportMetric(float64(a.Total()), "events")
}

// BenchmarkKernelOverhead is the real-hardware harness. It skips with the
// reason when the eBPF path cannot attach in this environment.
func BenchmarkKernelOverhead(b *testing.B) {
	av := ebpf.Check()
	if !av.OK {
		b.Skipf("eBPF unavailable: %v; see docs/BENCHMARKS.md for the gap statement", av.Reasons)
	}
	sess, err := ebpf.Attach("bpf/argus_bpfel.o", ebpf.Options{Ringbuf: config.Default().RingbufBytes})
	if err != nil {
		b.Skipf("eBPF attach failed: %v", err)
	}
	defer sess.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	events := make(chan event.Event, 8192)
	done := make(chan error, 1)
	go func() { done <- sess.Run(ctx, events) }()
	// Generate filesystem and network load so the programs fire.
	deadline := time.After(3 * time.Second)
	count := 0
	buf := make([]byte, 4096)
load:
	for {
		select {
		case <-events:
			count++
		case <-deadline:
			break load
		default:
		}
		if f, err := os.Open("/etc/hosts"); err == nil {
			_, _ = f.Read(buf)
			_ = f.Close()
		}
		if conn, err := net.DialTimeout("tcp", "127.0.0.1:9", 2*time.Millisecond); err == nil {
			_ = conn.Close()
		}
	}
	cancel()
	if err := <-done; err != nil {
		b.Fatalf("session: %v", err)
	}
	if count == 0 {
		b.Fatal("no events captured; the load generator did not trigger the programs")
	}
	b.ReportMetric(float64(count)/3, "events/s")
	b.ReportMetric(float64(sess.Drops()), "drops")
}
