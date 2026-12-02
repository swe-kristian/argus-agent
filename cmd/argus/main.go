// Copyright (c) 2026 Kristian Raymund A. Espedido
// SPDX-License-Identifier: GPL-2.0-or-later

// Command argus is the eBPF observability agent CLI.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/swe-kristian/argus-agent/internal/agent"
	"github.com/swe-kristian/argus-agent/internal/anomaly"
	"github.com/swe-kristian/argus-agent/internal/collector"
	"github.com/swe-kristian/argus-agent/internal/config"
	"github.com/swe-kristian/argus-agent/internal/ebpf"
	"github.com/swe-kristian/argus-agent/internal/event"
	"github.com/swe-kristian/argus-agent/internal/render"
)

const version = "1.0.0"

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "top":
		err = runTable(os.Args[2:], false)
	case "watch":
		err = runTable(os.Args[2:], true)
	case "flows":
		err = runFlows(os.Args[2:])
	case "flame":
		err = runFlame(os.Args[2:])
	case "anomalies":
		err = runAnomalies(os.Args[2:])
	case "replay":
		err = runReplay(os.Args[2:])
	case "check":
		err = runCheck(os.Args[2:])
	case "version", "--version":
		fmt.Printf("argus-agent %s\n", version)
	case "help", "-h", "--help":
		usage()
	default:
		fmt.Fprintf(os.Stderr, "argus: unknown command %q\n\n", os.Args[1])
		usage()
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "argus:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprint(os.Stderr, `argus-agent: eBPF observability agent with a /proc simulator fallback

Usage:
  argus top        [--duration 10s] [--json]      one snapshot after the duration
  argus watch      [--duration 0]                 refresh until interrupted
  argus flows      [--duration 10s]               connection flow table
  argus flame      --out flame.svg [--duration 5s]
  argus anomalies  [--duration 30s] [--json]      EWMA and z-score alerts
  argus replay     --file events.bin              analyse a saved event stream
  argus check      [--json]                       report kernel and BPF object readiness
  argus version

Common flags:
  --source auto|sim|ebpf  --config FILE  --seed N  --interval 1s
  --top N  --window 10s  --bucket 1s  --json
`)
}

type opts struct {
	cfg      config.Config
	duration time.Duration
	out      string
	file     string
	json     bool
}

func parseFlags(name string, args []string, needOut bool) (*opts, error) {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	cfgPath := fs.String("config", "", "JSON configuration file")
	source := fs.String("source", "", "auto, sim, or ebpf")
	seed := fs.Int64("seed", 0, "simulator seed (0 keeps config value)")
	interval := fs.Duration("interval", 0, "render interval")
	top := fs.Int("top", 0, "top N processes")
	duration := fs.Duration("duration", 0, "capture duration (0 means until interrupted)")
	window := fs.Duration("window", 0, "rate window")
	bucket := fs.Duration("bucket", 0, "rate bucket")
	js := fs.Bool("json", false, "emit JSON")
	file := fs.String("file", "", "input event file (replay)")
	var out *string
	if needOut {
		out = fs.String("out", "", "output file (flame)")
	}
	if err := fs.Parse(args); err != nil {
		return nil, err
	}
	cfg, err := config.Load(*cfgPath)
	if err != nil {
		return nil, err
	}
	if *source != "" {
		cfg.Source = *source
	}
	if *seed != 0 {
		cfg.Seed = *seed
	}
	if *interval > 0 {
		cfg.Interval = *interval
	}
	if *top > 0 {
		cfg.TopN = *top
	}
	if *window > 0 {
		cfg.Window = *window
	}
	if *bucket > 0 {
		cfg.Bucket = *bucket
	}
	cfg.JSON = *js
	if *duration > 0 {
		cfg.Duration = *duration
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	o := &opts{cfg: cfg, duration: *duration, json: *js, file: *file}
	if out != nil {
		o.out = *out
	}
	return o, nil
}

func runContext() (context.Context, context.CancelFunc) {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	return ctx, cancel
}

func runTable(args []string, watch bool) error {
	o, err := parseFlags("watch", args, false)
	if err != nil {
		return err
	}
	ctx, cancel := runContext()
	defer cancel()
	a, err := agent.New(o.cfg)
	if err != nil {
		return err
	}
	defer a.Close()
	if !o.cfg.JSON {
		printSource(os.Stderr, a)
	}
	if watch {
		return a.Run(ctx, o.duration, func(s agent.Snapshot) {
			if o.json {
				return
			}
			fmt.Print("\x1b[2J\x1b[H")
			if err := render.TopTable(os.Stdout, s.Procs, s.Rates, s.Header); err != nil {
				fmt.Fprintln(os.Stderr, "argus: render:", err)
			}
		})
	}
	dur := o.duration
	if dur <= 0 {
		dur = o.cfg.Duration
	}
	var last agent.Snapshot
	if err := a.Run(ctx, dur, func(s agent.Snapshot) { last = s }); err != nil {
		return err
	}
	if last.Header.Source == "" {
		return fmt.Errorf("no samples collected in %s", dur)
	}
	if o.json {
		return render.WriteJSON(os.Stdout, snapshotJSON(last))
	}
	return render.TopTable(os.Stdout, last.Procs, last.Rates, last.Header)
}

func runFlows(args []string) error {
	o, err := parseFlags("flows", args, false)
	if err != nil {
		return err
	}
	ctx, cancel := runContext()
	defer cancel()
	a, err := agent.New(o.cfg)
	if err != nil {
		return err
	}
	defer a.Close()
	if !o.cfg.JSON {
		printSource(os.Stderr, a)
	}
	var last agent.Snapshot
	dur := o.duration
	if dur <= 0 {
		dur = o.cfg.Duration
	}
	if err := a.Run(ctx, dur, func(s agent.Snapshot) { last = s }); err != nil {
		return err
	}
	if o.json {
		return render.WriteJSON(os.Stdout, snapshotJSON(last))
	}
	return render.FlowTable(os.Stdout, last.Flows, last.Header)
}

func runFlame(args []string) error {
	o, err := parseFlags("flame", args, true)
	if err != nil {
		return err
	}
	if o.out == "" {
		o.out = o.cfg.FlameOut
	}
	ctx, cancel := runContext()
	defer cancel()
	f, err := os.Create(o.out)
	if err != nil {
		return fmt.Errorf("create %s: %w", o.out, err)
	}
	defer f.Close()
	fmt.Fprintf(os.Stderr, "argus: sampling stacks for %s into %s\n", o.cfg.Duration, o.out)
	samples, err := agent.WriteFlame(ctx, agent.FlameOptions{
		Duration: o.cfg.Duration,
		Interval: o.cfg.FlameInterval,
		Title:    "argus-agent runtime flame graph",
		Width:    1200,
	}, f)
	if err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "argus: wrote %s from %d sampling rounds\n", o.out, samples)
	return nil
}

func runAnomalies(args []string) error {
	o, err := parseFlags("anomalies", args, false)
	if err != nil {
		return err
	}
	ctx, cancel := runContext()
	defer cancel()
	a, err := agent.New(o.cfg)
	if err != nil {
		return err
	}
	defer a.Close()
	if !o.cfg.JSON {
		printSource(os.Stderr, a)
		fmt.Fprintf(os.Stderr, "argus: detecting for %s (threshold %.1f sigma, cooldown %s)\n",
			o.duration, o.cfg.Anomaly.Threshold, o.cfg.Anomaly.Cooldown)
	}
	enc := json.NewEncoder(os.Stdout)
	return a.Run(ctx, o.duration, func(s agent.Snapshot) {
		for _, al := range s.Alerts {
			if o.json {
				_ = enc.Encode(al)
				continue
			}
			fmt.Printf("%s %-8s %-24s value=%.1f mean=%.1f z=%.2f\n",
				al.At.Format(time.RFC3339), al.Severity, al.Metric, al.Value, al.Mean, al.ZScore)
		}
	})
}

func runCheck(args []string) error {
	o, err := parseFlags("check", args, false)
	if err != nil {
		return err
	}
	req := ebpf.Inspect(o.cfg.ObjectPath)
	if o.json {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(req)
	}
	fmt.Print(req.String())
	return nil
}

func runReplay(args []string) error {
	o, err := parseFlags("replay", args, false)
	if err != nil {
		return err
	}
	if o.file == "" {
		return errors.New("replay: --file is required")
	}
	f, err := os.Open(o.file)
	if err != nil {
		return fmt.Errorf("open %s: %w", o.file, err)
	}
	defer f.Close()
	ctx, cancel := runContext()
	defer cancel()
	agg := collector.New(collector.Options{
		Window:   o.cfg.Window,
		Bucket:   o.cfg.Bucket,
		TopN:     o.cfg.TopN,
		MaxFlows: o.cfg.MaxFlows,
		FlowTTL:  o.cfg.FlowTTL,
	})
	det := anomaly.New(anomaly.Config{
		Alpha:     o.cfg.Anomaly.Alpha,
		Threshold: o.cfg.Anomaly.Threshold,
		Cooldown:  o.cfg.Anomaly.Cooldown,
		MinSample: o.cfg.Anomaly.MinSample,
	})
	stream := make(chan event.Event, 1024)
	errCh := make(chan error, 1)
	go func() {
		defer close(stream)
		errCh <- agent.Replay(ctx, f, stream, agent.ReplayOptions{Rate: 0})
	}()
	start := time.Now()
	var lastRates collector.Rates
	var alerts []anomaly.Alert
	for ev := range stream {
		agg.Observe(ev, start)
		lastRates = agg.Rates(start)
		alerts = append(alerts, det.Observe(lastRates, start)...)
	}
	if err := <-errCh; err != nil {
		return err
	}
	if agg.Total() == 0 {
		return fmt.Errorf("no events in %s", o.file)
	}
	h := render.Header{
		Source:   "replay",
		Window:   o.cfg.Window,
		Elapsed:  time.Since(start),
		Events:   agg.Total(),
		Procs:    len(agg.Procs()),
		Flows:    len(agg.Flows()),
		Simulate: false,
	}
	if o.json {
		return render.WriteJSON(os.Stdout, render.JSONRates{
			Source:  h.Source,
			Window:  h.Window.String(),
			Elapsed: h.Elapsed.Round(time.Millisecond).String(),
			Events:  h.Events,
			Rates:   lastRates,
			Procs:   agg.Top(o.cfg.TopN),
			Flows:   agg.Flows(),
		})
	}
	if err := render.TopTable(os.Stdout, agg.Top(o.cfg.TopN), lastRates, h); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "argus: replayed %d events from %s, %d alerts\n", agg.Total(), o.file, len(alerts))
	return nil
}

func snapshotJSON(s agent.Snapshot) render.JSONRates {
	return render.JSONRates{
		Source:    s.Header.Source,
		Simulator: s.Header.Simulate,
		Window:    s.Header.Window.String(),
		Elapsed:   s.Header.Elapsed.Round(time.Millisecond).String(),
		Events:    s.Header.Events,
		Drops:     s.Header.Drops,
		Rates:     s.Rates,
		Procs:     s.Procs,
		Flows:     s.Flows,
	}
}

func printSource(w *os.File, a *agent.Agent) {
	src := a.Source()
	if src.Simulator() {
		fmt.Fprintln(w, "argus: source=simulator, synthetic events generated from /proc (not kernel measurements)")
		return
	}
	fmt.Fprintln(w, "argus: source=ebpf, live kernel events")
}
