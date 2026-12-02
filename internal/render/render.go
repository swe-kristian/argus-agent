// Copyright (c) 2026 Kristian Raymund A. Espedido
// SPDX-License-Identifier: GPL-2.0-or-later

// Package render formats tables, flow listings, and watch screens. Output for
// the simulator is always labelled so it cannot be mistaken for kernel data.
package render

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/swe-kristian/argus-agent/internal/collector"
)

// Header identifies the data source and the measurement window.
type Header struct {
	Source   string
	Label    string
	Window   time.Duration
	Elapsed  time.Duration
	Events   uint64
	Drops    uint64
	Procs    int
	Flows    int
	Simulate bool
}

// Banner renders the source line. Simulator output is marked explicitly.
func Banner(h Header) string {
	src := h.Source
	if h.Simulate {
		src += " [SIMULATOR: synthetic events]"
	}
	return fmt.Sprintf("argus agent | source: %s | window: %s | elapsed: %s | events: %d | dropped: %d | processes: %d | flows: %d",
		src, h.Window, h.Elapsed.Round(time.Second), h.Events, h.Drops, h.Procs, h.Flows)
}

// TopTable renders per-process statistics ordered by event count.
func TopTable(w io.Writer, stats []collector.ProcStat, rates collector.Rates, h Header) error {
	var b strings.Builder
	b.WriteString(Banner(h) + "\n")
	b.WriteString(fmt.Sprintf("rates: syscalls/s %.1f | connects/s %.1f | disk bytes/s %.1f\n", rates.Syscalls, rates.Connect, rates.DiskBytes))
	b.WriteString(fmt.Sprintf("%-8s %-16s %8s %8s %8s %8s %10s %10s %9s\n",
		"PID", "COMM", "OPENAT", "EXECVE", "CONN", "CONNERR", "DISKIO", "DISKBYTES", "LATMS"))
	for _, p := range stats {
		lat := 0.0
		if p.Connects > 0 {
			lat = float64(p.ConnectLatencyUS) / float64(p.Connects) / 1000
		}
		b.WriteString(fmt.Sprintf("%-8d %-16s %8d %8d %8d %8d %10d %10d %9.2f\n",
			p.PID, truncate(p.Comm, 16), p.Openat, p.Execve, p.Connects, p.ConnectFails, p.BlockIO, p.DiskBytes, lat))
	}
	_, err := io.WriteString(w, b.String())
	return err
}

// FlowTable renders the connection flow table.
func FlowTable(w io.Writer, flows []collector.Flow, h Header) error {
	var b strings.Builder
	b.WriteString(Banner(h) + "\n")
	b.WriteString(fmt.Sprintf("%-8s %-16s %-16s %6s %8s %8s %9s %9s %9s\n",
		"PID", "COMM", "DEST", "PORT", "CONNECTS", "FAILS", "LATMS", "MAXMS", "LASTMS"))
	for _, f := range flows {
		b.WriteString(fmt.Sprintf("%-8d %-16s %-16s %6d %8d %8d %9.2f %9.2f %9.2f\n",
			f.PID, truncate(f.Comm, 16), f.Dest, f.Dport, f.Connects, f.Failures,
			f.LatencyMS(), float64(f.MaxLatencyUS)/1000, float64(f.LastLatencyUS)/1000))
	}
	_, err := io.WriteString(w, b.String())
	return err
}

// JSONRates is the machine-readable snapshot written by --json.
type JSONRates struct {
	Source    string                   `json:"source"`
	Simulator bool                     `json:"simulator"`
	Window    string                   `json:"window"`
	Elapsed   string                   `json:"elapsed"`
	Events    uint64                   `json:"events"`
	Drops     uint64                   `json:"drops"`
	Rates     collector.Rates          `json:"rates"`
	Procs     []collector.ProcStat     `json:"processes"`
	Flows     []collector.Flow         `json:"flows"`
	Anomalies []map[string]interface{} `json:"anomalies,omitempty"`
}

// WriteJSON renders a snapshot as indented JSON.
func WriteJSON(w io.Writer, s JSONRates) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(s)
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n-1] + "~"
}
