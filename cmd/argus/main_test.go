// Copyright (c) 2026 Kristian Raymund A. Espedido
// SPDX-License-Identifier: GPL-2.0-or-later

package main

import (
	"bytes"
	"encoding/json"
	"testing"
	"time"

	"github.com/swe-kristian/argus-agent/internal/agent"
	"github.com/swe-kristian/argus-agent/internal/collector"
	"github.com/swe-kristian/argus-agent/internal/config"
	"github.com/swe-kristian/argus-agent/internal/render"
)

func TestParseFlagsDefaults(t *testing.T) {
	o, err := parseFlags("top", nil, false)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if o.cfg.Source != config.SourceAuto {
		t.Fatalf("source = %q", o.cfg.Source)
	}
	if o.duration != 0 || o.json {
		t.Fatalf("unexpected defaults: %+v", o)
	}
	if o.cfg.Interval != time.Second {
		t.Fatalf("interval = %s", o.cfg.Interval)
	}
}

func TestParseFlagsOverrides(t *testing.T) {
	args := []string{"--source", "sim", "--duration", "3s", "--top", "5", "--interval", "250ms", "--json", "--seed", "9"}
	o, err := parseFlags("top", args, false)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if o.cfg.Source != config.SourceSim || o.duration != 3*time.Second {
		t.Fatalf("source/duration not applied: %+v", o.cfg)
	}
	if o.cfg.TopN != 5 || o.cfg.Interval != 250*time.Millisecond || o.cfg.Seed != 9 {
		t.Fatalf("overrides not applied: %+v", o.cfg)
	}
	if !o.json {
		t.Fatal("json flag not applied")
	}
}

func TestParseFlagsRejectsUnknownSource(t *testing.T) {
	if _, err := parseFlags("top", []string{"--source", "nonsense"}, false); err == nil {
		t.Fatal("expected validation error")
	}
}

func TestParseFlagsRejectsBadDuration(t *testing.T) {
	if _, err := parseFlags("top", []string{"--duration", "abc"}, false); err == nil {
		t.Fatal("expected parse error")
	}
}

func TestParseFlagsFlameOut(t *testing.T) {
	o, err := parseFlags("flame", []string{"--out", "custom.svg"}, true)
	if err != nil {
		t.Fatal(err)
	}
	if o.out != "custom.svg" {
		t.Fatalf("out = %q", o.out)
	}
}

func TestSnapshotJSON(t *testing.T) {
	s := agent.Snapshot{
		Header: render.Header{Source: "simulator", Simulate: true, Window: 10 * time.Second, Elapsed: time.Second, Events: 5, Drops: 1},
		Rates:  collector.Rates{Syscalls: 2, Connect: 1, DiskBytes: 10},
		Procs:  []collector.ProcStat{{PID: 1, Comm: "init"}},
		Flows:  []collector.Flow{{PID: 1, Dest: "10.0.0.1", Dport: 443}},
	}
	var buf bytes.Buffer
	if err := render.WriteJSON(&buf, snapshotJSON(s)); err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	if err := json.Unmarshal(buf.Bytes(), &got); err != nil {
		t.Fatalf("invalid json: %v", err)
	}
	if got["simulator"] != true || got["events"] != float64(5) {
		t.Fatalf("snapshot json = %v", got)
	}
}
