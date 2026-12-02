// Copyright (c) 2026 Kristian Raymund A. Espedido
// SPDX-License-Identifier: GPL-2.0-or-later

package collector

import (
	"testing"
	"time"

	"github.com/swe-kristian/argus-agent/internal/event"
)

func mkEvent(typ uint8, pid uint32, comm string, bytes uint64, now time.Time) event.Event {
	e := event.Event{Type: typ, PID: pid, TID: pid, Bytes: bytes, TS: uint64(now.UnixNano())}
	copy(e.Comm[:], comm)
	return e
}

func TestObserveAggregatesPerProcess(t *testing.T) {
	a := New(Options{Window: 10 * time.Second, Bucket: time.Second, TopN: 10, MaxFlows: 100, FlowTTL: time.Minute})
	now := time.Unix(100, 0)
	a.Observe(mkEvent(event.TypeOpenat, 1, "bash", 0, now), now)
	a.Observe(mkEvent(event.TypeOpenat, 1, "bash", 0, now), now)
	a.Observe(mkEvent(event.TypeExecve, 2, "node", 0, now), now)
	a.Observe(mkEvent(event.TypeBlockIO, 3, "postgres", 8192, now), now)
	procs := a.Procs()
	if len(procs) != 3 {
		t.Fatalf("procs = %d, want 3", len(procs))
	}
	if procs[0].Openat != 2 || procs[0].Comm != "bash" {
		t.Fatalf("pid 1 stat %+v", procs[0])
	}
	if procs[2].DiskBytes != 8192 || procs[2].BlockIO != 1 {
		t.Fatalf("pid 3 stat %+v", procs[2])
	}
	if a.Total() != 4 {
		t.Fatalf("total = %d", a.Total())
	}
}

func TestConnectRetRecordsFailureOnce(t *testing.T) {
	a := New(Options{Window: time.Second, Bucket: time.Second, MaxFlows: 10})
	now := time.Unix(100, 0)
	conn := mkEvent(event.TypeConnect, 7, "curl", 0, now)
	conn.Daddr = 0x0100007f
	conn.Dport = 443
	ret := mkEvent(event.TypeConnectRet, 7, "curl", 0, now)
	ret.Daddr, ret.Dport, ret.Ret, ret.LatencyUS = 0x0100007f, 443, 111, 2500
	a.Observe(conn, now)
	a.Observe(ret, now)
	flows := a.Flows()
	if len(flows) != 1 {
		t.Fatalf("flows = %d, want 1", len(flows))
	}
	f := flows[0]
	if f.Connects != 1 || f.Failures != 1 {
		t.Fatalf("flow counts %+v", f)
	}
	if f.LatencyMS() != 2.5 {
		t.Fatalf("latency = %v ms", f.LatencyMS())
	}
	if p := a.Procs()[0]; p.Connects != 1 || p.ConnectFails != 1 {
		t.Fatalf("process counters %+v", p)
	}
}

func TestTopNOrdering(t *testing.T) {
	a := New(Options{Window: time.Second, Bucket: time.Second, TopN: 2})
	now := time.Unix(100, 0)
	for i := 0; i < 5; i++ {
		pid := uint32(10 + i)
		for j := 0; j <= i; j++ {
			a.Observe(mkEvent(event.TypeOpenat, pid, "p", 0, now), now)
		}
	}
	top := a.Top(2)
	if len(top) != 2 {
		t.Fatalf("top length = %d", len(top))
	}
	if top[0].PID != 14 || top[1].PID != 13 {
		t.Fatalf("top order = %d,%d want 14,13", top[0].PID, top[1].PID)
	}
	if got := a.Top(0); len(got) != 5 {
		t.Fatalf("Top(0) returned %d rows", len(got))
	}
}

func TestTopNTieBreakByPID(t *testing.T) {
	a := New(Options{Window: time.Second, Bucket: time.Second})
	now := time.Unix(100, 0)
	a.Observe(mkEvent(event.TypeOpenat, 20, "b", 0, now), now)
	a.Observe(mkEvent(event.TypeOpenat, 10, "a", 0, now), now)
	top := a.Top(5)
	if top[0].PID != 10 {
		t.Fatalf("tie break picked pid %d, want 10", top[0].PID)
	}
}

func TestWindowRateAndExpiry(t *testing.T) {
	a := New(Options{Window: 5 * time.Second, Bucket: time.Second})
	start := time.Unix(100, 0)
	for i := 0; i < 5; i++ {
		now := start.Add(time.Duration(i) * time.Second)
		a.Observe(mkEvent(event.TypeOpenat, 1, "a", 0, now), now)
		a.Observe(mkEvent(event.TypeBlockIO, 1, "a", 1000, now), now)
	}
	rates := a.Rates(start.Add(4 * time.Second))
	if rates.Openat != 1 {
		t.Fatalf("openat rate = %v, want 1/s", rates.Openat)
	}
	if rates.DiskBytes != 1000 {
		t.Fatalf("disk rate = %v, want 1000/s", rates.DiskBytes)
	}
	// Ten seconds later every bucket has expired.
	if got := a.Rates(start.Add(14 * time.Second)); got.Openat != 0 {
		t.Fatalf("expired window rate = %v, want 0", got.Openat)
	}
}

func TestWindowReset(t *testing.T) {
	w := NewWindow(4*time.Second, time.Second)
	now := time.Unix(100, 0)
	w.Add(Counts{Openat: 10}, now)
	if got := w.Sum(now).Openat; got != 10 {
		t.Fatalf("sum = %d", got)
	}
	w.Reset()
	if got := w.Sum(now).Openat; got != 0 {
		t.Fatalf("sum after reset = %d", got)
	}
}

func TestPruneExpiredFlows(t *testing.T) {
	a := New(Options{Window: time.Second, Bucket: time.Second, FlowTTL: time.Second})
	now := time.Unix(100, 0)
	ev := mkEvent(event.TypeConnect, 1, "a", 0, now)
	ev.Daddr, ev.Dport = 1, 2
	a.Observe(ev, now)
	if len(a.Flows()) != 1 {
		t.Fatal("expected one flow")
	}
	if n := a.Prune(now.Add(2 * time.Second)); n != 1 {
		t.Fatalf("pruned %d, want 1", n)
	}
	if len(a.Flows()) != 0 {
		t.Fatal("flow not removed")
	}
}

func TestFlowTableEvictsOldest(t *testing.T) {
	a := New(Options{Window: time.Second, Bucket: time.Second, MaxFlows: 2})
	now := time.Unix(100, 0)
	for i := 0; i < 3; i++ {
		at := now.Add(time.Duration(i) * time.Second)
		ev := mkEvent(event.TypeConnect, 1, "a", 0, at)
		ev.Daddr, ev.Dport = 1, uint32(i+1)
		a.Observe(ev, at)
	}
	flows := a.Flows()
	if len(flows) != 2 {
		t.Fatalf("flows = %d, want 2", len(flows))
	}
	for _, f := range flows {
		if f.Dport == 1 {
			t.Fatal("oldest flow was not evicted")
		}
	}
}

func TestDropsAccounting(t *testing.T) {
	a := New(Options{Window: time.Second, Bucket: time.Second})
	a.AddDrops(5)
	a.AddDrops(2)
	if a.Drops() != 7 {
		t.Fatalf("drops = %d, want 7", a.Drops())
	}
}
