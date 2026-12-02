// Copyright (c) 2026 Kristian Raymund A. Espedido
// SPDX-License-Identifier: GPL-2.0-or-later

// Command save writes a synthetic event capture in the ring buffer wire
// format, which `argus replay --file` can analyse offline.
package main

import (
	"flag"
	"fmt"
	"os"

	"github.com/swe-kristian/argus-agent/internal/agent"
	"github.com/swe-kristian/argus-agent/internal/sim"
)

func main() {
	out := flag.String("out", "events.bin", "output file")
	seed := flag.Int64("seed", 1, "deterministic seed")
	count := flag.Int("n", 5000, "number of events")
	flag.Parse()

	f, err := os.Create(*out)
	if err != nil {
		fmt.Fprintln(os.Stderr, "create:", err)
		os.Exit(1)
	}
	defer f.Close()
	cfg := sim.DefaultConfig()
	cfg.Seed = *seed
	s := sim.New(cfg, sim.ReadSnapshot())
	n, err := agent.SaveEvents(f, s.Generate(*count))
	if err != nil {
		fmt.Fprintln(os.Stderr, "save:", err)
		os.Exit(1)
	}
	fmt.Fprintf(os.Stderr, "wrote %d synthetic events to %s (simulator, not kernel data)\n", n, *out)
}
