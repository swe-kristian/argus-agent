// Copyright (c) 2026 Kristian Raymund A. Espedido
// SPDX-License-Identifier: GPL-2.0-or-later

// Package agent wires an event source to the aggregator and the anomaly
// detector, and owns the process lifecycle.
package agent

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/swe-kristian/argus-agent/internal/anomaly"
	"github.com/swe-kristian/argus-agent/internal/collector"
	"github.com/swe-kristian/argus-agent/internal/config"
	"github.com/swe-kristian/argus-agent/internal/ebpf"
	"github.com/swe-kristian/argus-agent/internal/event"
	"github.com/swe-kristian/argus-agent/internal/flame"
	"github.com/swe-kristian/argus-agent/internal/render"
	"github.com/swe-kristian/argus-agent/internal/sim"
)

// Source produces events until its context is cancelled.
type Source interface {
	Run(ctx context.Context, out chan<- event.Event) error
	Name() string
	Simulator() bool
	Drops() uint64
	Close() error
}

// SimSource wraps the /proc-backed simulator.
type SimSource struct {
	sim  *sim.Simulator
	drop uint64
}

// NewSimSource builds a simulator source from a snapshot.
func NewSimSource(cfg sim.Config, snap sim.Snapshot) *SimSource {
	return &SimSource{sim: sim.New(cfg, snap)}
}

// Run streams synthetic events.
func (s *SimSource) Run(ctx context.Context, out chan<- event.Event) error {
	return s.sim.Run(ctx, out)
}

// Name identifies the source in output.
func (s *SimSource) Name() string { return "simulator" }

// Simulator reports that events are synthetic.
func (s *SimSource) Simulator() bool { return true }

// Drops is always zero for the simulator.
func (s *SimSource) Drops() uint64 { return s.drop }

// Close releases the source.
func (s *SimSource) Close() error { return nil }

// EBPFSource wraps a loaded kernel session.
type EBPFSource struct {
	session *ebpf.Session
}

// NewEBPFSource loads and attaches the BPF object.
func NewEBPFSource(path string, ringbufBytes int) (*EBPFSource, error) {
	sess, err := ebpf.Attach(path, ebpf.Options{Ringbuf: ringbufBytes})
	if err != nil {
		return nil, err
	}
	return &EBPFSource{session: sess}, nil
}

// Run drains the ring buffer.
func (s *EBPFSource) Run(ctx context.Context, out chan<- event.Event) error {
	return s.session.Run(ctx, out)
}

// Name identifies the source in output.
func (s *EBPFSource) Name() string { return "ebpf" }

// Simulator reports that events are real kernel events.
func (s *EBPFSource) Simulator() bool { return false }

// Drops returns the kernel-side drop count.
func (s *EBPFSource) Drops() uint64 { return s.session.Drops() }

// Close detaches the programs.
func (s *EBPFSource) Close() error { return s.session.Close() }

// Snapshot is a point-in-time view handed to renderers.
type Snapshot struct {
	Header render.Header
	Rates  collector.Rates
	Procs  []collector.ProcStat
	Flows  []collector.Flow
	Alerts []anomaly.Alert
}

// Agent owns the source, aggregator, and detector for one run.
type Agent struct {
	cfg   config.Config
	src   Source
	agg   *collector.Aggregator
	det   *anomaly.Detector
	start time.Time
	boot  time.Time
}

// New builds an agent. Source auto falls back to the simulator when the eBPF
// path cannot load, and the fallback is reported in the returned struct.
func New(cfg config.Config) (*Agent, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	var src Source
	if cfg.Source == config.SourceEBPF || cfg.Source == config.SourceAuto {
		ebpfSrc, err := NewEBPFSource(cfg.ObjectPath, cfg.RingbufBytes)
		switch {
		case err == nil:
			src = ebpfSrc
		case cfg.Source == config.SourceEBPF:
			return nil, err
		}
	}
	if src == nil {
		snap := sim.ReadSnapshot()
		src = NewSimSource(simConfig(cfg), snap)
	}
	agg := collector.New(collector.Options{
		Window:   cfg.Window,
		Bucket:   cfg.Bucket,
		TopN:     cfg.TopN,
		MaxFlows: cfg.MaxFlows,
		FlowTTL:  cfg.FlowTTL,
	})
	det := anomaly.New(anomaly.Config{
		Alpha:     cfg.Anomaly.Alpha,
		Threshold: cfg.Anomaly.Threshold,
		Cooldown:  cfg.Anomaly.Cooldown,
		MinSample: cfg.Anomaly.MinSample,
	})
	now := time.Now()
	return &Agent{cfg: cfg, src: src, agg: agg, det: det, start: now, boot: now}, nil
}

func simConfig(cfg config.Config) sim.Config {
	sc := sim.DefaultConfig()
	sc.Seed = cfg.Seed
	sc.Rate = 400
	return sc
}

// Source exposes the active source for labelling.
func (a *Agent) Source() Source { return a.src }

// Start returns the run start time.
func (a *Agent) Start() time.Time { return a.start }

// Run consumes events until duration elapses or ctx is cancelled. onTick, when
// not nil, receives a snapshot on every interval.
func (a *Agent) Run(ctx context.Context, duration time.Duration, onTick func(Snapshot)) error {
	if duration <= 0 {
		duration = 24 * time.Hour
	}
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	events := make(chan event.Event, 4096)
	errCh := make(chan error, 1)
	go func() { errCh <- a.src.Run(runCtx, events) }()

	ticker := time.NewTicker(a.cfg.Interval)
	defer ticker.Stop()
	deadline := time.After(duration)
	var lastDrops uint64
	for {
		select {
		case <-ctx.Done():
			return a.shutdown(runCtx, cancel, errCh, nil)
		case <-deadline:
			return a.shutdown(runCtx, cancel, errCh, nil)
		case ev, ok := <-events:
			if !ok {
				return a.shutdown(runCtx, cancel, errCh, nil)
			}
			if a.cfg.Disabled(ev.Type) {
				continue
			}
			a.agg.Observe(ev, time.Now())
		case <-ticker.C:
			now := time.Now()
			drops := a.src.Drops()
			if drops > lastDrops {
				a.agg.AddDrops(drops - lastDrops)
				lastDrops = drops
			}
			a.agg.Prune(now)
			rates := a.agg.Rates(now)
			alerts := a.det.Observe(rates, now)
			if onTick != nil {
				onTick(a.snapshot(rates, alerts, now))
			}
		}
	}
}

func (a *Agent) shutdown(ctx context.Context, cancel context.CancelFunc, errCh chan error, cause error) error {
	cancel()
	var srcErr error
	select {
	case srcErr = <-errCh:
	case <-time.After(2 * time.Second):
		srcErr = errors.New("agent: source did not stop within 2s")
	}
	if cause != nil {
		return cause
	}
	if srcErr != nil && !errors.Is(srcErr, context.Canceled) {
		return srcErr
	}
	return nil
}

func (a *Agent) snapshot(rates collector.Rates, alerts []anomaly.Alert, now time.Time) Snapshot {
	h := render.Header{
		Source:   a.src.Name(),
		Window:   a.cfg.Window,
		Elapsed:  now.Sub(a.start),
		Events:   a.agg.Total(),
		Drops:    a.agg.Drops(),
		Procs:    len(a.agg.Procs()),
		Flows:    len(a.agg.Flows()),
		Simulate: a.src.Simulator(),
	}
	return Snapshot{
		Header: h,
		Rates:  rates,
		Procs:  a.agg.Top(a.cfg.TopN),
		Flows:  a.agg.Flows(),
		Alerts: alerts,
	}
}

// Close releases the source.
func (a *Agent) Close() error { return a.src.Close() }

// FlameOptions configures a flame graph capture.
type FlameOptions struct {
	Duration time.Duration
	Interval time.Duration
	Title    string
	Width    int
}

// CaptureFlame samples runtime stacks for the duration and returns the root
// node of the resulting flame graph.
func CaptureFlame(ctx context.Context, opts FlameOptions) (*flame.Node, int64, error) {
	if opts.Duration <= 0 {
		opts.Duration = 5 * time.Second
	}
	sampleCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	lines := make(chan string, 1024)
	p := flame.NewProfiler(opts.Interval)
	errCh := make(chan error, 1)
	go func() { errCh <- p.Run(sampleCtx, lines) }()
	root := flame.NewNode("all")
	timer := time.NewTimer(opts.Duration)
	defer timer.Stop()
collect:
	for {
		select {
		case <-ctx.Done():
			break collect
		case <-timer.C:
			break collect
		case line := <-lines:
			if err := root.AddStack(line); err != nil {
				cancel()
				<-errCh
				return nil, 0, fmt.Errorf("flame: add stack: %w", err)
			}
		}
	}
	cancel()
	if err := <-errCh; err != nil && !errors.Is(err, context.Canceled) {
		return nil, 0, err
	}
	// Drain anything buffered before the profiler stopped.
	for {
		select {
		case line := <-lines:
			_ = root.AddStack(line)
			continue
		default:
		}
		break
	}
	return root, p.Samples(), nil
}

// WriteFlame captures samples and renders them as SVG to w.
func WriteFlame(ctx context.Context, opts FlameOptions, w interface{ Write([]byte) (int, error) }) (int64, error) {
	root, samples, err := CaptureFlame(ctx, opts)
	if err != nil {
		return samples, err
	}
	svg, err := flame.RenderSVG(root, flame.Options{
		Title:     opts.Title,
		Width:     opts.Width,
		RowHeight: 18,
		FontSize:  12,
		PadTop:    50,
	})
	if err != nil {
		return samples, err
	}
	if _, err := w.Write(svg); err != nil {
		return samples, fmt.Errorf("flame: write svg: %w", err)
	}
	return samples, nil
}
