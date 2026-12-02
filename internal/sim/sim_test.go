// Copyright (c) 2026 Kristian Raymund A. Espedido
// SPDX-License-Identifier: GPL-2.0-or-later

package sim

import (
	"bytes"
	"context"
	"testing"
	"time"

	"github.com/swe-kristian/argus-agent/internal/event"
)

func TestGenerateIsDeterministic(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Seed = 42
	snap := BuiltinSnapshot()
	a := New(cfg, snap)
	b := New(cfg, snap)
	ea := a.Generate(500)
	eb := b.Generate(500)
	if len(ea) != len(eb) {
		t.Fatalf("lengths differ: %d vs %d", len(ea), len(eb))
	}
	for i := range ea {
		if ea[i] != eb[i] {
			t.Fatalf("event %d differs:\n%+v\n%+v", i, ea[i], eb[i])
		}
	}
}

func TestDifferentSeedsDiffer(t *testing.T) {
	cfgA := DefaultConfig()
	cfgA.Seed = 1
	cfgB := DefaultConfig()
	cfgB.Seed = 2
	a := New(cfgA, BuiltinSnapshot()).Generate(100)
	b := New(cfgB, BuiltinSnapshot()).Generate(100)
	same := 0
	for i := range a {
		if a[i] == b[i] {
			same++
		}
	}
	if same == len(a) {
		t.Fatal("different seeds produced identical streams")
	}
}

func TestGenerateCoversAllEventTypes(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Seed = 7
	evs := New(cfg, BuiltinSnapshot()).Generate(2000)
	seen := map[uint8]int{}
	for _, e := range evs {
		seen[e.Type]++
		if e.PID == 0 {
			t.Fatal("event without pid")
		}
		if e.CommString() == "" {
			t.Fatal("event without comm")
		}
		if e.Type == event.TypeBlockIO && e.Bytes == 0 {
			t.Fatal("block event without bytes")
		}
		if e.Type == event.TypeConnect && e.Dport == 0 {
			t.Fatal("connect event without port")
		}
	}
	for typ := uint8(1); typ <= event.TypeCount; typ++ {
		if seen[typ] == 0 {
			t.Fatalf("no events of type %d", typ)
		}
	}
}

func TestGenerateAdvancesTime(t *testing.T) {
	s := New(DefaultConfig(), BuiltinSnapshot())
	evs := s.Generate(100)
	for i := 1; i < len(evs); i++ {
		if evs[i].TS < evs[i-1].TS {
			t.Fatalf("timestamps not monotonic at %d", i)
		}
	}
}

func TestBuiltinSnapshot(t *testing.T) {
	snap := BuiltinSnapshot()
	if snap.Origin != "builtin" {
		t.Fatalf("origin = %q", snap.Origin)
	}
	if len(snap.Procs) == 0 || len(snap.Conns) == 0 || len(snap.Disks) == 0 {
		t.Fatalf("incomplete snapshot: %+v", snap)
	}
	for _, c := range snap.Conns {
		if c.Dport == 0 || c.RemoteAddr == "" {
			t.Fatalf("bad conn %+v", c)
		}
	}
}

func TestReadSnapshot(t *testing.T) {
	snap := ReadSnapshot()
	if snap.Origin != "proc" && snap.Origin != "builtin" {
		t.Fatalf("origin = %q", snap.Origin)
	}
	if len(snap.Procs) == 0 {
		t.Fatal("no processes in snapshot")
	}
	for _, p := range snap.Procs {
		if p.PID <= 0 || p.Comm == "" {
			t.Fatalf("bad proc %+v", p)
		}
	}
}

func TestRunStopsOnCancel(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Rate = 1000
	s := New(cfg, BuiltinSnapshot())
	ctx, cancel := context.WithCancel(context.Background())
	out := make(chan event.Event, 16)
	done := make(chan error, 1)
	go func() { done <- s.Run(ctx, out) }()
	deadline := time.After(2 * time.Second)
	got := 0
	for got == 0 {
		select {
		case <-out:
			got++
		case <-deadline:
			t.Fatal("no events produced")
		}
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Run returned %v after cancel", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Run did not stop after cancel")
	}
}

func TestRunStopsAtMaxEvents(t *testing.T) {
	cfg := DefaultConfig()
	cfg.MaxEvents = 50
	s := New(cfg, BuiltinSnapshot())
	out := make(chan event.Event, 4096)
	if err := s.Run(context.Background(), out); err != nil {
		t.Fatalf("Run: %v", err)
	}
	if s.count < 50 {
		t.Fatalf("count = %d, want >= 50", s.count)
	}
}

func TestPoisson(t *testing.T) {
	cfg := DefaultConfig()
	s := New(cfg, BuiltinSnapshot())
	for _, lambda := range []float64{0, 0.5, 5, 40} {
		total := 0
		for i := 0; i < 1000; i++ {
			n := poisson(s.rng, lambda)
			if n < 0 {
				t.Fatalf("negative poisson for %v", lambda)
			}
			total += n
		}
		if lambda == 0 && total != 0 {
			t.Fatalf("lambda 0 produced %d", total)
		}
		if lambda > 0 {
			mean := float64(total) / 1000
			if mean < lambda*0.5 || mean > lambda*1.5 {
				t.Fatalf("poisson mean %v for lambda %v", mean, lambda)
			}
		}
	}
}

func TestEventMarshalRoundTripFromSimulator(t *testing.T) {
	s := New(DefaultConfig(), BuiltinSnapshot())
	evs := s.Generate(10)
	for _, e := range evs {
		var buf bytes.Buffer
		if _, err := e.WriteTo(&buf); err != nil {
			t.Fatal(err)
		}
		got, err := event.Decode(&buf)
		if err != nil {
			t.Fatalf("decode: %v", err)
		}
		if got != e {
			t.Fatalf("round trip mismatch: %+v vs %+v", got, e)
		}
	}
}

func TestParseHexIPv4(t *testing.T) {
	// 0100007F is how /proc/net/tcp prints 127.0.0.1.
	v := parseHexIPv4("0100007F")
	if got := formatIPv4(v); got != "127.0.0.1" {
		t.Fatalf("formatIPv4 = %q, want 127.0.0.1", got)
	}
	if parseHexIPv4("nothex") != 0 {
		t.Fatal("invalid hex accepted")
	}
}
