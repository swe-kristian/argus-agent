// Copyright (c) 2026 Kristian Raymund A. Espedido
// SPDX-License-Identifier: GPL-2.0-or-later

package collector

import (
	"math/rand"
	"testing"
	"time"

	"github.com/swe-kristian/argus-agent/internal/event"
)

// TestAggregationProperties feeds a pseudo-random stream through the
// aggregator and checks structural invariants that must hold for any input.
func TestAggregationProperties(t *testing.T) {
	rng := rand.New(rand.NewSource(7))
	a := New(Options{Window: 5 * time.Second, Bucket: time.Second, TopN: 5, MaxFlows: 200000, FlowTTL: time.Minute})
	start := time.Unix(1000, 0)
	var openat, execs, connects, fails, blocks, disk uint64
	for i := 0; i < 5000; i++ {
		pid := uint32(1 + rng.Intn(20))
		now := start.Add(time.Duration(rng.Intn(30)) * time.Second)
		e := event.Event{PID: pid, TID: pid, Bytes: uint64(rng.Intn(8) * 4096), Ret: 0}
		copy(e.Comm[:], "p")
		switch rng.Intn(6) {
		case 0, 1:
			e.Type = event.TypeOpenat
			openat++
		case 2:
			e.Type = event.TypeExecve
			execs++
		case 3:
			e.Type = event.TypeConnect
			e.Dport = uint32(1 + rng.Intn(1000))
			e.Daddr = uint32(rng.Intn(255))
			connects++
		case 4:
			e.Type = event.TypeConnectRet
			e.Dport = uint32(1 + rng.Intn(1000))
			e.Daddr = uint32(rng.Intn(255))
			if rng.Intn(2) == 0 {
				e.Ret = 1
				fails++
			}
		default:
			e.Type = event.TypeBlockIO
			blocks++
			disk += e.Bytes
		}
		a.Observe(e, now)
	}

	if a.Total() != 5000 {
		t.Fatalf("total = %d, want 5000", a.Total())
	}
	var sumOpenat, sumExec, sumConn, sumFails, sumBlocks, sumDisk uint64
	procs := a.Procs()
	for _, p := range procs {
		sumOpenat += p.Openat
		sumExec += p.Execve
		sumConn += p.Connects
		sumFails += p.ConnectFails
		sumBlocks += p.BlockIO
		sumDisk += p.DiskBytes
	}
	if sumOpenat != openat || sumExec != execs || sumConn != connects {
		t.Fatalf("process counters mismatch: openat %d/%d exec %d/%d conn %d/%d",
			sumOpenat, openat, sumExec, execs, sumConn, connects)
	}
	if sumFails != fails || sumBlocks != blocks || sumDisk != disk {
		t.Fatalf("counter mismatch: fails %d/%d blocks %d/%d disk %d/%d",
			sumFails, fails, sumBlocks, blocks, sumDisk, disk)
	}

	top := a.Top(5)
	if len(top) > 5 {
		t.Fatalf("top returned %d rows", len(top))
	}
	for i := 1; i < len(top); i++ {
		if top[i-1].Total() < top[i].Total() {
			t.Fatalf("top not ordered at %d: %d < %d", i, top[i-1].Total(), top[i].Total())
		}
	}

	var flowAttempts, flowFailures uint64
	for _, f := range a.Flows() {
		flowAttempts += f.Connects
		flowFailures += f.Failures
	}
	if flowAttempts != connects {
		t.Fatalf("flow attempts %d, want %d", flowAttempts, connects)
	}
	if flowFailures != fails {
		t.Fatalf("flow failures %d, want %d", flowFailures, fails)
	}
	if len(a.Flows()) > 200000 {
		t.Fatalf("flow table exceeded max: %d", len(a.Flows()))
	}

	sum := a.window.Sum(start.Add(29 * time.Second))
	if sum.Openat > openat || sum.Connect > connects {
		t.Fatalf("window sum exceeds totals: %+v", sum)
	}
	if got := a.Rates(start.Add(time.Hour)); got.Syscalls != 0 || got.Connect != 0 || got.DiskBytes != 0 {
		t.Fatalf("rates should expire: %+v", got)
	}
}
