// Copyright (c) 2026 Kristian Raymund A. Espedido
// SPDX-License-Identifier: GPL-2.0-or-later

package flame

import (
	"context"
	"runtime"
	"strings"
	"sync/atomic"
	"time"
)

// Profiler samples goroutine stacks from the Go runtime and emits collapsed
// stack lines. It is the portable alternative to eBPF stack traces.
type Profiler struct {
	Interval time.Duration
	samples  atomic.Int64
}

// NewProfiler creates a profiler that samples every interval.
func NewProfiler(interval time.Duration) *Profiler {
	if interval <= 0 {
		interval = 10 * time.Millisecond
	}
	return &Profiler{Interval: interval}
}

// Samples returns the number of sampling rounds completed.
func (p *Profiler) Samples() int64 { return p.samples.Load() }

// Run samples until ctx is cancelled, sending collapsed stacks to out. A
// cancelled context is a clean shutdown and returns nil.
func (p *Profiler) Run(ctx context.Context, out chan<- string) error {
	ticker := time.NewTicker(p.Interval)
	defer ticker.Stop()
	buf := make([]byte, 1<<20)
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
		}
		n := runtime.Stack(buf, true)
		p.samples.Add(1)
		for _, line := range CollapsedFromRuntime(buf[:n]) {
			select {
			case out <- line:
			case <-ctx.Done():
				return nil
			}
		}
	}
}

// CollapsedFromRuntime converts the output of runtime.Stack(all=true) into
// collapsed stack lines rooted at "all". Frames are emitted root first.
func CollapsedFromRuntime(buf []byte) []string {
	var out []string
	var frames []string
	flush := func() {
		if len(frames) == 0 {
			return
		}
		parts := make([]string, 0, len(frames)+1)
		parts = append(parts, "all")
		for i := len(frames) - 1; i >= 0; i-- {
			parts = append(parts, frames[i])
		}
		out = append(out, strings.Join(parts, ";")+" 1")
	}
	for _, raw := range strings.Split(string(buf), "\n") {
		switch {
		case strings.HasPrefix(raw, "goroutine "):
			flush()
			frames = nil
		case strings.HasPrefix(raw, "\t"):
			// File and line follow a function frame and carry no function name.
		default:
			line := strings.TrimSpace(raw)
			if line == "" || !strings.Contains(line, "(") {
				continue
			}
			name := line[:strings.Index(line, "(")]
			frames = append(frames, name)
		}
	}
	flush()
	return out
}
