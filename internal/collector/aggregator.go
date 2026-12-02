// Copyright (c) 2026 Kristian Raymund A. Espedido
// SPDX-License-Identifier: GPL-2.0-or-later

// Package collector aggregates raw events into per-process statistics, rate
// windows, a flow table, and top-N rankings.
package collector

import (
	"sort"
	"time"

	"github.com/swe-kristian/argus-agent/internal/event"
)

// Counts is the delta recorded in one rate bucket.
type Counts struct {
	Openat    uint64
	Execve    uint64
	Connect   uint64
	DiskBytes uint64
}

// Add accumulates other into c.
func (c *Counts) Add(other Counts) {
	c.Openat += other.Openat
	c.Execve += other.Execve
	c.Connect += other.Connect
	c.DiskBytes += other.DiskBytes
}

// Rates is the per-second throughput over the configured window.
type Rates struct {
	Openat    float64
	Execve    float64
	Connect   float64
	Syscalls  float64
	DiskBytes float64
}

// ProcStat is the aggregated view of one process.
type ProcStat struct {
	PID              uint32
	Comm             string
	Openat           uint64
	Execve           uint64
	ExecveExit       uint64
	Exits            uint64
	Connects         uint64
	ConnectFails     uint64
	BlockIO          uint64
	DiskBytes        uint64
	ConnectLatencyUS uint64
	MaxLatencyUS     uint32
	FirstSeen        time.Time
	LastSeen         time.Time
}

// Total returns the number of events attributed to the process.
func (p ProcStat) Total() uint64 {
	return p.Openat + p.Execve + p.ExecveExit + p.Exits + p.Connects + p.ConnectFails + p.BlockIO
}

// Flow is one (pid, destination, port) conversation.
type Flow struct {
	PID            uint32
	Comm           string
	Daddr          uint32
	Dest           string
	Dport          uint32
	Connects       uint64
	Failures       uint64
	TotalLatencyUS uint64
	MaxLatencyUS   uint32
	LastLatencyUS  uint32
	FirstSeen      time.Time
	LastSeen       time.Time
}

// LatencyMS returns the mean connect latency in milliseconds.
func (f Flow) LatencyMS() float64 {
	if f.Connects == 0 {
		return 0
	}
	return float64(f.TotalLatencyUS) / float64(f.Connects) / 1000
}

type flowKey struct {
	pid   uint32
	daddr uint32
	dport uint32
}

type proc struct {
	stat     ProcStat
	comm     string
	lastSeen time.Time
}

// Options configures aggregation windows and table limits.
type Options struct {
	Window   time.Duration
	Bucket   time.Duration
	TopN     int
	MaxFlows int
	FlowTTL  time.Duration
}

// Aggregator is not safe for concurrent use. The collector owns it and feeds
// events from a single goroutine.
type Aggregator struct {
	opts   Options
	procs  map[uint32]*proc
	flows  map[flowKey]*Flow
	window *Window
	total  uint64
	drops  uint64
}

// New creates an aggregator with sane defaults for unset options.
func New(opts Options) *Aggregator {
	if opts.Window <= 0 {
		opts.Window = 10 * time.Second
	}
	if opts.Bucket <= 0 {
		opts.Bucket = time.Second
	}
	if opts.Bucket > opts.Window {
		opts.Bucket = opts.Window
	}
	if opts.TopN <= 0 {
		opts.TopN = 10
	}
	if opts.MaxFlows <= 0 {
		opts.MaxFlows = 4096
	}
	if opts.FlowTTL <= 0 {
		opts.FlowTTL = 2 * time.Minute
	}
	return &Aggregator{
		opts:   opts,
		procs:  make(map[uint32]*proc),
		flows:  make(map[flowKey]*Flow),
		window: NewWindow(opts.Window, opts.Bucket),
	}
}

// Observe folds one event into the tables. now is the event wall clock time.
func (a *Aggregator) Observe(ev event.Event, now time.Time) {
	if now.IsZero() {
		return
	}
	a.total++
	p := a.proc(ev.PID, ev.CommString(), now)
	var delta Counts
	switch ev.Type {
	case event.TypeOpenat:
		p.stat.Openat++
		delta.Openat = 1
	case event.TypeExecve:
		p.stat.Execve++
		p.comm = ev.CommString()
		delta.Execve = 1
	case event.TypeExecveExit:
		p.stat.ExecveExit++
	case event.TypeProcessExit:
		p.stat.Exits++
	case event.TypeConnect:
		p.stat.Connects++
		delta.Connect = 1
		a.observeConnect(p, ev, now, true, false)
	case event.TypeConnectRet:
		a.observeConnect(p, ev, now, false, ev.Ret != 0)
		if ev.Ret != 0 {
			p.stat.ConnectFails++
		}
	case event.TypeBlockIO:
		p.stat.BlockIO++
		p.stat.DiskBytes += ev.Bytes
		delta.DiskBytes = ev.Bytes
	}
	p.lastSeen = now
	p.stat.LastSeen = now
	if delta != (Counts{}) {
		a.window.Add(delta, now)
	}
}

func (a *Aggregator) observeConnect(p *proc, ev event.Event, now time.Time, attempt, failed bool) {
	key := flowKey{pid: ev.PID, daddr: ev.Daddr, dport: ev.Dport}
	f, ok := a.flows[key]
	if !ok {
		if len(a.flows) >= a.opts.MaxFlows {
			a.evictOldestFlow()
		}
		f = &Flow{
			PID:       ev.PID,
			Comm:      p.comm,
			Daddr:     ev.Daddr,
			Dest:      ev.DestIP(),
			Dport:     ev.Dport,
			FirstSeen: now,
		}
		a.flows[key] = f
	}
	if attempt {
		f.Connects++
	}
	if failed {
		f.Failures++
	}
	p.stat.ConnectLatencyUS += uint64(ev.LatencyUS)
	if ev.LatencyUS > p.stat.MaxLatencyUS {
		p.stat.MaxLatencyUS = ev.LatencyUS
	}
	f.Comm = p.comm
	f.LastSeen = now
	f.LastLatencyUS = ev.LatencyUS
	f.TotalLatencyUS += uint64(ev.LatencyUS)
	if ev.LatencyUS > f.MaxLatencyUS {
		f.MaxLatencyUS = ev.LatencyUS
	}
}

func (a *Aggregator) evictOldestFlow() {
	var oldestKey flowKey
	var oldest time.Time
	first := true
	for k, f := range a.flows {
		if first || f.LastSeen.Before(oldest) {
			oldestKey, oldest, first = k, f.LastSeen, false
		}
	}
	delete(a.flows, oldestKey)
}

func (a *Aggregator) proc(pid uint32, comm string, now time.Time) *proc {
	p, ok := a.procs[pid]
	if !ok {
		p = &proc{stat: ProcStat{PID: pid, FirstSeen: now}}
		a.procs[pid] = p
	}
	if comm != "" {
		p.comm = comm
		p.stat.Comm = comm
	}
	return p
}

// Rates returns the current per-second rates over the sliding window.
func (a *Aggregator) Rates(now time.Time) Rates {
	sum := a.window.Sum(now)
	seconds := a.opts.Window.Seconds()
	if seconds <= 0 {
		return Rates{}
	}
	r := Rates{
		Openat:    float64(sum.Openat) / seconds,
		Execve:    float64(sum.Execve) / seconds,
		Connect:   float64(sum.Connect) / seconds,
		DiskBytes: float64(sum.DiskBytes) / seconds,
	}
	r.Syscalls = r.Openat + r.Execve
	return r
}

// Top returns at most n processes ordered by total event count, then PID.
func (a *Aggregator) Top(n int) []ProcStat {
	all := a.Procs()
	sort.Slice(all, func(i, j int) bool {
		if all[i].Total() != all[j].Total() {
			return all[i].Total() > all[j].Total()
		}
		return all[i].PID < all[j].PID
	})
	if n > 0 && n < len(all) {
		all = all[:n]
	}
	return all
}

// Procs returns all process statistics ordered by PID.
func (a *Aggregator) Procs() []ProcStat {
	out := make([]ProcStat, 0, len(a.procs))
	for _, p := range a.procs {
		p.stat.Comm = p.comm
		out = append(out, p.stat)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].PID < out[j].PID })
	return out
}

// Flows returns the flow table ordered by connect count, then PID and port.
func (a *Aggregator) Flows() []Flow {
	out := make([]Flow, 0, len(a.flows))
	for _, f := range a.flows {
		out = append(out, *f)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Connects != out[j].Connects {
			return out[i].Connects > out[j].Connects
		}
		if out[i].PID != out[j].PID {
			return out[i].PID < out[j].PID
		}
		return out[i].Dport < out[j].Dport
	})
	return out
}

// Prune removes flows idle for longer than the configured TTL and returns the
// number removed.
func (a *Aggregator) Prune(now time.Time) int {
	removed := 0
	for k, f := range a.flows {
		if now.Sub(f.LastSeen) > a.opts.FlowTTL {
			delete(a.flows, k)
			removed++
		}
	}
	return removed
}

// Total returns the number of events observed since start.
func (a *Aggregator) Total() uint64 { return a.total }

// AddDrops records ring buffer drops reported by the kernel.
func (a *Aggregator) AddDrops(n uint64) { a.drops += n }

// Drops returns the number of dropped events accounted so far.
func (a *Aggregator) Drops() uint64 { return a.drops }

// Reset clears the window so a new measurement interval starts at zero.
func (a *Aggregator) Reset() { a.window.Reset() }
