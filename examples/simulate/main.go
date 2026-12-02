// Copyright (c) 2026 Kristian Raymund A. Espedido
// SPDX-License-Identifier: GPL-2.0-or-later

// Command simulate generates a deterministic synthetic event stream without
// touching the kernel, aggregates it, and prints the top processes. It shows
// how to use the simulator as a library.
package main

import (
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/swe-kristian/argus-agent/internal/collector"
	"github.com/swe-kristian/argus-agent/internal/event"
	"github.com/swe-kristian/argus-agent/internal/render"
	"github.com/swe-kristian/argus-agent/internal/sim"
)

func main() {
	seed := flag.Int64("seed", 1, "deterministic seed")
	count := flag.Int("n", 200, "number of events")
	flag.Parse()

	cfg := sim.DefaultConfig()
	cfg.Seed = *seed
	s := sim.New(cfg, sim.ReadSnapshot())
	agg := collector.New(collector.Options{Window: time.Minute, Bucket: time.Second, TopN: 10})
	start := time.Now()
	events := s.Generate(*count)
	for _, ev := range events {
		agg.Observe(ev, start)
	}
	fmt.Fprintln(os.Stderr, "source: simulator (synthetic events, not kernel measurements)")
	if err := render.TopTable(os.Stdout, agg.Top(10), agg.Rates(start), render.Header{
		Source:   "simulator",
		Window:   time.Minute,
		Elapsed:  time.Since(start),
		Events:   agg.Total(),
		Procs:    len(agg.Procs()),
		Flows:    len(agg.Flows()),
		Simulate: true,
	}); err != nil {
		fmt.Fprintln(os.Stderr, "render:", err)
		os.Exit(1)
	}
	blockIO := 0
	for _, ev := range events {
		if ev.Type == event.TypeBlockIO {
			blockIO++
		}
	}
	fmt.Fprintf(os.Stderr, "block I/O events: %d\n", blockIO)
}
