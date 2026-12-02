// Copyright (c) 2026 Kristian Raymund A. Espedido
// SPDX-License-Identifier: GPL-2.0-or-later

package agent

import (
	"context"
	"testing"
	"time"

	"github.com/swe-kristian/argus-agent/internal/config"
	"github.com/swe-kristian/argus-agent/internal/event"
)

func testConfig() config.Config {
	cfg := config.Default()
	cfg.Source = config.SourceSim
	cfg.Interval = 50 * time.Millisecond
	cfg.Window = 2 * time.Second
	cfg.Bucket = 100 * time.Millisecond
	cfg.Duration = 500 * time.Millisecond
	cfg.MaxFlows = 100
	cfg.Anomaly.MinSample = 2
	cfg.Anomaly.Cooldown = 0
	cfg.Anomaly.Threshold = 2
	return cfg
}

func TestAgentEndToEndWithSimulator(t *testing.T) {
	cfg := testConfig()
	a, err := New(cfg)
	if err != nil {
		t.Fatalf("new: %v", err)
	}
	defer a.Close()
	if !a.Source().Simulator() {
		t.Fatal("sim source not selected")
	}
	var snapshots []Snapshot
	start := time.Now()
	if err := a.Run(context.Background(), 400*time.Millisecond, func(s Snapshot) { snapshots = append(snapshots, s) }); err != nil {
		t.Fatalf("run: %v", err)
	}
	if elapsed := time.Since(start); elapsed > 3*time.Second {
		t.Fatalf("run took %s", elapsed)
	}
	if len(snapshots) == 0 {
		t.Fatal("no snapshots produced")
	}
	last := snapshots[len(snapshots)-1]
	if last.Header.Events == 0 {
		t.Fatal("no events collected")
	}
	if !last.Header.Simulate {
		t.Fatal("snapshot not labelled as simulator")
	}
	if last.Header.Source != "simulator" {
		t.Fatalf("source = %q", last.Header.Source)
	}
	if last.Header.Procs == 0 {
		t.Fatal("no processes aggregated")
	}
}

func TestAgentHonoursDisabledTypes(t *testing.T) {
	cfg := testConfig()
	cfg.DisabledEventTypes = []uint8{event.TypeOpenat}
	a, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	var last Snapshot
	if err := a.Run(context.Background(), 300*time.Millisecond, func(s Snapshot) { last = s }); err != nil {
		t.Fatal(err)
	}
	for _, p := range last.Procs {
		if p.Openat != 0 {
			t.Fatalf("openat event passed the filter: %+v", p)
		}
	}
}

func TestAgentRunStopsOnContextCancel(t *testing.T) {
	a, err := New(testConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	ctx, cancel := context.WithCancel(context.Background())
	var seen int
	done := make(chan error, 1)
	go func() {
		done <- a.Run(ctx, time.Hour, func(Snapshot) {
			seen++
			if seen == 1 {
				cancel()
			}
		})
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("run returned %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Run did not stop on cancellation")
	}
}

func TestAgentRejectsInvalidConfig(t *testing.T) {
	cfg := config.Default()
	cfg.Source = "bogus"
	if _, err := New(cfg); err == nil {
		t.Fatal("expected error for invalid config")
	}
}

func TestAgentAutoFallsBackToSimulator(t *testing.T) {
	cfg := testConfig()
	cfg.Source = config.SourceAuto
	a, err := New(cfg)
	if err != nil {
		t.Fatalf("new: %v", err)
	}
	defer func() { _ = a.Close() }()
	if !a.Source().Simulator() {
		t.Skip("eBPF path is available on this host; fallback not exercised")
	}
}

func TestCaptureFlame(t *testing.T) {
	root, samples, err := CaptureFlame(context.Background(), FlameOptions{
		Duration: 150 * time.Millisecond,
		Interval: 5 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("capture: %v", err)
	}
	if samples == 0 {
		t.Fatal("no sampling rounds")
	}
	if root.Total() == 0 {
		t.Fatal("empty flame graph")
	}
	if len(root.Children) == 0 {
		t.Fatal("no frames under the root")
	}
}
