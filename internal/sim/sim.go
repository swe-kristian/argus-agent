// Copyright (c) 2026 Kristian Raymund A. Espedido
// SPDX-License-Identifier: GPL-2.0-or-later

// Package sim generates synthetic events from a /proc snapshot. It stands in
// for the eBPF path on hosts without CAP_BPF or a BTF-enabled kernel, and is
// always labelled as simulator output by the CLI.
package sim

import (
	"bufio"
	"context"
	"encoding/binary"
	"fmt"
	"math"
	"math/rand"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/swe-kristian/argus-agent/internal/event"
)

// Proc is one entry of the /proc snapshot.
type Proc struct {
	PID     int
	PPID    int
	Comm    string
	State   string
	Threads int
}

// Conn is one established TCP connection from /proc/net/tcp.
type Conn struct {
	LocalAddr  string
	RemoteAddr string
	Daddr      uint32
	Dport      uint32
	State      string
}

// Disk is one block device from /proc/diskstats.
type Disk struct {
	Name       string
	ReadBytes  uint64
	WriteBytes uint64
}

// Snapshot is the /proc view used to seed synthetic events.
type Snapshot struct {
	Procs    []Proc
	Conns    []Conn
	Disks    []Disk
	Hostname string
	Origin   string
}

// Config controls the synthetic workload shape.
type Config struct {
	Seed      int64
	Rate      float64
	BurstRate float64
	BurstSize float64
	Tick      time.Duration
	DiskBytes uint64
	MaxEvents int
}

// DefaultConfig returns a workload that produces visible openat, connect, and
// disk traffic at roughly 400 events per second.
func DefaultConfig() Config {
	return Config{
		Seed:      1,
		Rate:      400,
		BurstRate: 20,
		BurstSize: 4,
		Tick:      20 * time.Millisecond,
		DiskBytes: 4096,
		MaxEvents: 0,
	}
}

// Simulator turns a snapshot and a seed into a repeatable event stream.
type Simulator struct {
	cfg   Config
	snap  Snapshot
	rng   *rand.Rand
	seq   uint64
	ts    time.Time
	count int
}

// New builds a simulator over a snapshot.
func New(cfg Config, snap Snapshot) *Simulator {
	if cfg.Rate <= 0 {
		cfg.Rate = 400
	}
	if cfg.Tick <= 0 {
		cfg.Tick = 20 * time.Millisecond
	}
	if cfg.BurstSize <= 0 {
		cfg.BurstSize = 4
	}
	if cfg.DiskBytes == 0 {
		cfg.DiskBytes = 4096
	}
	return &Simulator{cfg: cfg, snap: snap, rng: rand.New(rand.NewSource(cfg.Seed)), ts: time.Unix(0, 0)}
}

// Snapshot returns the /proc view backing the simulator.
func (s *Simulator) Snapshot() Snapshot { return s.snap }

// Next produces one synthetic event. The sequence depends only on the seed and
// the snapshot, which is what makes the simulator testable.
func (s *Simulator) Next() event.Event {
	s.count++
	ev := event.Event{Seq: s.seq, TS: uint64(s.ts.UnixNano())}
	s.seq++
	ev.PID, ev.Comm = s.pickProc()
	switch roll := s.rng.Float64(); {
	case roll < 0.50:
		ev.Type = event.TypeOpenat
	case roll < 0.62:
		ev.Type = event.TypeConnect
		s.fillConnect(&ev, true)
	case roll < 0.68:
		ev.Type = event.TypeConnectRet
		s.fillConnect(&ev, false)
	case roll < 0.86:
		ev.Type = event.TypeBlockIO
		ev.Sector = uint64(s.rng.Intn(1 << 28))
		ev.Bytes = s.cfg.DiskBytes * uint64(1+s.rng.Intn(8))
		ev.Op = uint8(s.rng.Intn(2))
	case roll < 0.92:
		ev.Type = event.TypeExecve
	case roll < 0.97:
		ev.Type = event.TypeExecveExit
		ev.Ret = 0
	default:
		ev.Type = event.TypeProcessExit
	}
	s.ts = s.nextArrival()
	return ev
}

// Generate returns the next n events without advancing wall clock time.
func (s *Simulator) Generate(n int) []event.Event {
	out := make([]event.Event, 0, n)
	for i := 0; i < n; i++ {
		out = append(out, s.Next())
	}
	return out
}

func (s *Simulator) pickProc() (uint32, [16]byte) {
	var comm [16]byte
	if len(s.snap.Procs) == 0 {
		copy(comm[:], "sim")
		return 1, comm
	}
	// Low PIDs get more traffic, which mirrors what a real host looks like.
	max := len(s.snap.Procs)
	if max > 16 {
		max = 16
	}
	idx := s.rng.Intn(max)
	p := s.snap.Procs[idx]
	copy(comm[:], p.Comm)
	if len(p.Comm) > 15 {
		comm[15] = 0
	}
	return uint32(p.PID), comm
}

func (s *Simulator) fillConnect(ev *event.Event, success bool) {
	if len(s.snap.Conns) > 0 {
		c := s.snap.Conns[s.rng.Intn(len(s.snap.Conns))]
		ev.Daddr = c.Daddr
		ev.Dport = c.Dport
	} else {
		oct := func() byte { return byte(10 + s.rng.Intn(200)) }
		ev.Daddr = binary.LittleEndian.Uint32([]byte{oct(), oct(), oct(), oct()})
		ev.Dport = uint32(1 + s.rng.Intn(65535))
	}
	ev.LatencyUS = uint32(80 + s.rng.Intn(4000))
	if !success {
		ev.Ret = 115 // EHOSTUNREACH in the common failure case
	}
}

// nextArrival draws an exponential inter-arrival time and applies a periodic
// burst so the anomaly detector has something to find.
func (s *Simulator) nextArrival() time.Time {
	rate := s.cfg.Rate
	if s.cfg.BurstRate > 0 {
		period := 15 * time.Second
		// Offset the schedule so the first burst lands after a short warm-up.
		phase := (s.ts.Sub(time.Unix(0, 0)) + 9*time.Second) % period
		if phase < time.Duration(s.cfg.BurstSize*float64(time.Second)) {
			rate *= s.cfg.BurstRate
		}
	}
	u := s.rng.Float64()
	if u < 1e-9 {
		u = 1e-9
	}
	dt := -math.Log(u) / rate
	return s.ts.Add(time.Duration(dt * float64(time.Second)))
}

// Run streams events until ctx is cancelled or MaxEvents is reached. A
// cancelled context is a clean shutdown and returns nil.
func (s *Simulator) Run(ctx context.Context, out chan<- event.Event) error {
	tick := s.cfg.Tick
	if tick <= 0 {
		tick = 20 * time.Millisecond
	}
	boot := time.Now().Add(-10 * time.Millisecond)
	var pending []event.Event
	for {
		select {
		case <-ctx.Done():
			return nil
		default:
		}
		now := time.Now()
		evs := s.tick(boot, now, tick)
		pending = append(pending, evs...)
		for len(pending) > 0 {
			select {
			case out <- pending[0]:
				pending = pending[1:]
			case <-ctx.Done():
				return nil
			}
		}
		sleep := tick - time.Since(now)
		if sleep > 0 {
			select {
			case <-ctx.Done():
				return nil
			case <-time.After(sleep):
			}
		}
		if s.cfg.MaxEvents > 0 && s.count >= s.cfg.MaxEvents {
			return nil
		}
	}
}

func (s *Simulator) tick(boot, now time.Time, tick time.Duration) []event.Event {
	elapsed := now.Sub(boot)
	lambda := s.cfg.Rate * tick.Seconds()
	if s.cfg.BurstRate > 0 {
		period := 15 * time.Second
		if (elapsed+9*time.Second)%period < time.Duration(s.cfg.BurstSize*float64(time.Second)) {
			lambda *= s.cfg.BurstRate
		}
	}
	n := poisson(s.rng, lambda)
	out := make([]event.Event, 0, n)
	for i := 0; i < n; i++ {
		ev := s.Next()
		ev.TS = uint64(now.UnixNano())
		out = append(out, ev)
	}
	return out
}

func poisson(r *rand.Rand, lambda float64) int {
	if lambda <= 0 {
		return 0
	}
	if lambda > 30 {
		return int(lambda + math.Sqrt(lambda)*r.NormFloat64())
	}
	l := math.Exp(-lambda)
	k := 0
	p := 1.0
	for p > l {
		p *= r.Float64()
		k++
	}
	return k - 1
}

// ReadSnapshot reads processes, TCP connections, and disks from /proc. When
// /proc is unavailable or unreadable it falls back to a built-in snapshot and
// sets Origin accordingly.
func ReadSnapshot() Snapshot {
	snap := Snapshot{Origin: "proc"}
	snap.Hostname, _ = os.Hostname()
	snap.Procs = readProcs()
	snap.Conns = readConns()
	snap.Disks = readDisks()
	if len(snap.Procs) == 0 && len(snap.Conns) == 0 && len(snap.Disks) == 0 {
		return BuiltinSnapshot()
	}
	return snap
}

// BuiltinSnapshot returns a fixed synthetic snapshot used when /proc is empty.
func BuiltinSnapshot() Snapshot {
	snap := Snapshot{Origin: "builtin", Hostname: "argus-sim"}
	for i := 1; i <= 8; i++ {
		snap.Procs = append(snap.Procs, Proc{PID: i, PPID: 0, Comm: fmt.Sprintf("proc%d", i), State: "S", Threads: 1})
	}
	snap.Procs[0].Comm = "systemd"
	snap.Procs[1].Comm = "sshd"
	snap.Procs[2].Comm = "node"
	snap.Procs[3].Comm = "postgres"
	snap.Procs[4].Comm = "nginx"
	snap.Procs[5].Comm = "redis-server"
	snap.Procs[6].Comm = "containerd"
	snap.Procs[7].Comm = "bash"
	for _, dport := range []uint32{443, 443, 5432, 6379, 8080} {
		snap.Conns = append(snap.Conns, Conn{
			RemoteAddr: fmt.Sprintf("10.0.0.%d:%d", 2+dport%200, dport),
			Daddr:      binary.LittleEndian.Uint32([]byte{10, 0, 0, byte(2 + dport%200)}),
			Dport:      dport,
			State:      "01",
		})
	}
	snap.Disks = []Disk{{Name: "sda", ReadBytes: 1 << 20, WriteBytes: 2 << 20}, {Name: "nvme0n1", ReadBytes: 4 << 20, WriteBytes: 8 << 20}}
	return snap
}

func readProcs() []Proc {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil
	}
	var out []Proc
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid <= 0 {
			continue
		}
		p := Proc{PID: pid}
		if b, err := os.ReadFile(fmt.Sprintf("/proc/%d/comm", pid)); err == nil {
			p.Comm = strings.TrimSpace(string(b))
		}
		if b, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid)); err == nil {
			fields := strings.Fields(string(b))
			if len(fields) > 20 {
				p.PPID, _ = strconv.Atoi(fields[3])
				p.State = fields[2]
				p.Threads, _ = strconv.Atoi(fields[19])
			}
		}
		if p.Comm == "" {
			continue
		}
		out = append(out, p)
	}
	return out
}

func readConns() []Conn {
	f, err := os.Open("/proc/net/tcp")
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []Conn
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	first := true
	for sc.Scan() {
		if first {
			first = false
			continue
		}
		fields := strings.Fields(sc.Text())
		if len(fields) < 4 {
			continue
		}
		lip, lport := parseHexAddr(fields[1])
		rip, rport := parseHexAddr(fields[2])
		out = append(out, Conn{
			LocalAddr:  formatIPv4(lip) + ":" + strconv.FormatUint(uint64(lport), 10),
			RemoteAddr: formatIPv4(rip) + ":" + strconv.FormatUint(uint64(rport), 10),
			Daddr:      rip,
			Dport:      rport,
			State:      fields[3],
		})
	}
	return out
}

func readDisks() []Disk {
	f, err := os.Open("/proc/diskstats")
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []Disk
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 11 {
			continue
		}
		sectorsRead, _ := strconv.ParseUint(fields[5], 10, 64)
		sectorsWrite, _ := strconv.ParseUint(fields[9], 10, 64)
		out = append(out, Disk{
			Name:       fields[2],
			ReadBytes:  sectorsRead * 512,
			WriteBytes: sectorsWrite * 512,
		})
	}
	return out
}

func parseHexAddr(s string) (uint32, uint32) {
	parts := strings.Split(s, ":")
	if len(parts) != 2 {
		return 0, 0
	}
	ip := parseHexIPv4(parts[0])
	port, _ := strconv.ParseUint(parts[1], 16, 32)
	return ip, uint32(port)
}

func parseHexIPv4(hex string) uint32 {
	if len(hex) != 8 {
		return 0
	}
	v, err := strconv.ParseUint(hex, 16, 32)
	if err != nil {
		return 0
	}
	// /proc/net/tcp prints the address as a little-endian word on x86, so the
	// parsed value already matches the kernel's network-order byte layout.
	return uint32(v)
}

func formatIPv4(v uint32) string {
	return fmt.Sprintf("%d.%d.%d.%d", byte(v), byte(v>>8), byte(v>>16), byte(v>>24))
}
