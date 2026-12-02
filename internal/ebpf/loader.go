// Copyright (c) 2026 Kristian Raymund A. Espedido
// SPDX-License-Identifier: GPL-2.0-or-later

// Package ebpf loads the compiled BPF object, attaches the kernel programs,
// and drains the event ring buffer into a channel.
package ebpf

import (
	"context"
	"errors"
	"fmt"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"

	"github.com/swe-kristian/argus-agent/internal/event"
)

// ErrUnavailable reports that the eBPF path cannot run on this host.
var ErrUnavailable = errors.New("ebpf: unavailable")

// Options configures loading and attachment.
type Options struct {
	ObjectPath string
	Ringbuf    int
}

// Session owns a loaded collection, its links, and the ring buffer reader.
type Session struct {
	objs   *ebpf.Collection
	links  []link.Link
	reader *ringbuf.Reader
	cancel context.CancelFunc
	done   chan struct{}
	mu     sync.Mutex
	drops  uint64
	closed bool
}

// Availability describes whether the eBPF path can be used.
type Availability struct {
	OK      bool
	Reasons []string
}

// Check reports whether the host can load the eBPF programs. It never loads
// anything.
func Check() Availability {
	var reasons []string
	if _, err := os.Stat("/sys/kernel/btf/vmlinux"); err != nil {
		reasons = append(reasons, "kernel BTF not exposed at /sys/kernel/btf/vmlinux")
	}
	if os.Geteuid() != 0 {
		reasons = append(reasons, "not running as root and CAP_BPF cannot be verified")
	}
	if runtime.GOARCH != "amd64" && runtime.GOARCH != "arm64" {
		reasons = append(reasons, "unsupported architecture "+runtime.GOARCH)
	}
	return Availability{OK: len(reasons) == 0, Reasons: reasons}
}

// Load reads and verifies the BPF object at path.
func Load(path string) (*ebpf.CollectionSpec, error) {
	if _, err := os.Stat(path); err != nil {
		return nil, fmt.Errorf("%w: object %s: %v", ErrUnavailable, path, err)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("ebpf: open %s: %w", path, err)
	}
	defer f.Close()
	spec, err := ebpf.LoadCollectionSpecFromReader(f)
	if err != nil {
		return nil, fmt.Errorf("ebpf: parse %s: %w", path, err)
	}
	for _, name := range []string{"sys_enter_openat", "sys_enter_execve", "sys_exit_execve", "sched_process_exit", "tcp_v4_connect", "tcp_v4_connect_ret", "block_rq_issue"} {
		if spec.Programs[name] == nil {
			return nil, fmt.Errorf("ebpf: object %s lacks program %s", path, name)
		}
	}
	for _, name := range []string{"events", "counts", "proc_names", "connect_start"} {
		if spec.Maps[name] == nil {
			return nil, fmt.Errorf("ebpf: object %s lacks map %s", path, name)
		}
	}
	return spec, nil
}

// Attach loads the object, attaches every program, and starts the ring buffer
// reader. The caller must Close the session.
func Attach(path string, opts Options) (*Session, error) {
	if !Check().OK {
		return nil, fmt.Errorf("%w: %s", ErrUnavailable, strings.Join(Check().Reasons, "; "))
	}
	spec, err := Load(path)
	if err != nil {
		return nil, err
	}
	if opts.Ringbuf > 0 {
		if m := spec.Maps["events"]; m != nil {
			m.MaxEntries = uint32(opts.Ringbuf)
		}
	}
	objs, err := ebpf.NewCollectionWithOptions(spec, ebpf.CollectionOptions{})
	if err != nil {
		return nil, fmt.Errorf("ebpf: load %s: %w", path, err)
	}
	s := &Session{objs: objs, done: make(chan struct{})}
	attach := func(name, group, event string) error {
		prog := objs.Programs[name]
		if prog == nil {
			return fmt.Errorf("ebpf: program %s missing after load", name)
		}
		l, err := link.Tracepoint(group, event, prog, nil)
		if err != nil {
			return fmt.Errorf("ebpf: attach %s: %w", name, err)
		}
		s.links = append(s.links, l)
		return nil
	}
	kprobe := func(symbol, progName string, ret bool) error {
		prog := objs.Programs[progName]
		if prog == nil {
			return fmt.Errorf("ebpf: program %s missing after load", progName)
		}
		var (
			l   link.Link
			err error
		)
		if ret {
			l, err = link.Kretprobe(symbol, prog, nil)
		} else {
			l, err = link.Kprobe(symbol, prog, nil)
		}
		if err != nil {
			return fmt.Errorf("ebpf: attach %s: %w", symbol, err)
		}
		s.links = append(s.links, l)
		return nil
	}
	for _, t := range []struct{ prog, group, event string }{
		{"sys_enter_openat", "syscalls", "sys_enter_openat"},
		{"sys_enter_execve", "syscalls", "sys_enter_execve"},
		{"sys_exit_execve", "syscalls", "sys_exit_execve"},
		{"sched_process_exit", "sched", "sched_process_exit"},
		{"block_rq_issue", "block", "block_rq_issue"},
	} {
		if err := attach(t.prog, t.group, t.event); err != nil {
			s.Close()
			return nil, err
		}
	}
	if err := kprobe("tcp_v4_connect", "tcp_v4_connect", false); err != nil {
		s.Close()
		return nil, err
	}
	if err := kprobe("tcp_v4_connect", "tcp_v4_connect_ret", true); err != nil {
		s.Close()
		return nil, err
	}
	reader, err := ringbuf.NewReader(objs.Maps["events"])
	if err != nil {
		s.Close()
		return nil, fmt.Errorf("ebpf: ringbuf reader: %w", err)
	}
	s.reader = reader
	return s, nil
}

// Run drains the ring buffer into out until ctx is cancelled. Lost events are
// accounted from the kernel-side drop counter in the per-CPU counts map.
func (s *Session) Run(ctx context.Context, out chan<- event.Event) error {
	ctx, s.cancel = context.WithCancel(ctx)
	defer close(s.done)
	go s.pollDrops(ctx)
	for {
		rec, err := s.reader.Read()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return fmt.Errorf("ebpf: read ringbuf: %w", err)
		}
		var ev event.Event
		if err := ev.Unmarshal(rec.RawSample); err != nil {
			if errors.Is(err, event.ErrInvalidType) {
				continue
			}
			return err
		}
		select {
		case out <- ev:
		case <-ctx.Done():
			return nil
		}
	}
}

func (s *Session) pollDrops(ctx context.Context) {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		var total uint64
		var perCPU []uint64
		if err := s.objs.Maps["counts"].Lookup(uint32(event.IndexDrops), &perCPU); err == nil {
			for _, v := range perCPU {
				total += v
			}
		}
		s.mu.Lock()
		s.drops = total
		s.mu.Unlock()
	}
}

// Drops returns the number of events the kernel failed to reserve.
func (s *Session) Drops() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.drops
}

// Close detaches links and frees the collection. It is idempotent.
func (s *Session) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	s.mu.Unlock()
	if s.cancel != nil {
		s.cancel()
	}
	if s.reader != nil {
		s.reader.Close()
	}
	select {
	case <-s.done:
	case <-time.After(time.Second):
	}
	var firstErr error
	for _, l := range s.links {
		if err := l.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if s.objs != nil {
		s.objs.Close()
	}
	return firstErr
}

// KernelVersion reads /proc/sys/kernel/osrelease.
func KernelVersion() string {
	b, err := os.ReadFile("/proc/sys/kernel/osrelease")
	if err != nil {
		return "unknown"
	}
	return strings.TrimSpace(string(b))
}

// MinKernel is the lowest kernel release the CO-RE object supports.
const MinKernel = "5.8"

// KernelAtLeast compares dotted release strings up to the patch component.
func KernelAtLeast(release, min string) bool {
	parse := func(s string) [3]int {
		var out [3]int
		for i, part := range strings.SplitN(strings.TrimSuffix(s, "+"), ".", 3) {
			if i > 2 {
				break
			}
			out[i], _ = strconv.Atoi(part)
		}
		return out
	}
	a, b := parse(release), parse(min)
	for i := range a {
		if a[i] != b[i] {
			return a[i] > b[i]
		}
	}
	return true
}
