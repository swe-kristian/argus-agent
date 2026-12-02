// Copyright (c) 2026 Kristian Raymund A. Espedido
// SPDX-License-Identifier: GPL-2.0-or-later

package render

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/swe-kristian/argus-agent/internal/collector"
)

func TestBannerLabelsSimulator(t *testing.T) {
	h := Header{Source: "simulator", Window: 10 * time.Second, Elapsed: 2 * time.Second, Events: 10, Simulate: true}
	b := Banner(h)
	if !strings.Contains(b, "SIMULATOR") || !strings.Contains(b, "synthetic events") {
		t.Fatalf("simulator banner missing label: %s", b)
	}
	h.Simulate = false
	b = Banner(h)
	if strings.Contains(b, "SIMULATOR") {
		t.Fatalf("kernel source wrongly labelled: %s", b)
	}
}

func TestTopTable(t *testing.T) {
	stats := []collector.ProcStat{
		{PID: 1, Comm: "systemd", Openat: 10, Connects: 2, DiskBytes: 4096},
		{PID: 2, Comm: "node", Openat: 3, Connects: 7, ConnectFails: 1, ConnectLatencyUS: 2000},
	}
	var buf bytes.Buffer
	err := TopTable(&buf, stats, collector.Rates{Syscalls: 12.5, Connect: 3.2, DiskBytes: 1024},
		Header{Source: "ebpf", Window: 10 * time.Second, Events: 22})
	if err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	for _, want := range []string{"PID", "COMM", "OPENAT", "systemd", "node", "12.5"} {
		if !strings.Contains(out, want) {
			t.Fatalf("table missing %q:\n%s", want, out)
		}
	}
}

func TestFlowTable(t *testing.T) {
	flows := []collector.Flow{{PID: 9, Comm: "curl", Dest: "1.2.3.4", Dport: 443, Connects: 3, Failures: 1, TotalLatencyUS: 9000, MaxLatencyUS: 5000, LastLatencyUS: 2000}}
	var buf bytes.Buffer
	if err := FlowTable(&buf, flows, Header{Source: "ebpf"}); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	for _, want := range []string{"1.2.3.4", "443", "3.00"} {
		if !strings.Contains(out, want) {
			t.Fatalf("flow table missing %q:\n%s", want, out)
		}
	}
}

func TestWriteJSON(t *testing.T) {
	var buf bytes.Buffer
	err := WriteJSON(&buf, JSONRates{
		Source:    "simulator",
		Simulator: true,
		Window:    "10s",
		Elapsed:   "1s",
		Events:    42,
		Rates:     collector.Rates{Syscalls: 10},
		Procs:     []collector.ProcStat{{PID: 1, Comm: "init"}},
		Flows:     []collector.Flow{{PID: 1, Dest: "10.0.0.1", Dport: 443}},
	})
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	dec := json.NewDecoder(&buf)
	if err := dec.Decode(&got); err != nil {
		t.Fatalf("invalid json: %v", err)
	}
	if got["simulator"] != true {
		t.Fatalf("simulator flag missing: %v", got)
	}
	if _, ok := got["processes"].([]any); !ok {
		t.Fatalf("processes missing: %v", got)
	}
}
