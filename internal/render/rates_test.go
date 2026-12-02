// Copyright (c) 2026 Kristian Raymund A. Espedido
// SPDX-License-Identifier: GPL-2.0-or-later

package render

import (
	"strings"
	"testing"

	"github.com/swe-kristian/argus-agent/internal/collector"
)

func TestRateLine(t *testing.T) {
	line := RateLine(collector.Rates{Syscalls: 100, Connect: 50, DiskBytes: 1000}, 1000, false)
	for _, want := range []string{"syscalls/s", "connects/s", "disk B/s", "100.0", "|"} {
		if !strings.Contains(line, want) {
			t.Fatalf("rate line missing %q:\n%s", want, line)
		}
	}
	if strings.Contains(line, "\x1b[") {
		t.Fatal("plain output contains ANSI escapes")
	}
	colored := RateLine(collector.Rates{Syscalls: 100}, 100, true)
	if !strings.Contains(colored, "\x1b[1m") {
		t.Fatal("color output missing bold escape")
	}
}

func TestRateLineClampsBar(t *testing.T) {
	line := RateLine(collector.Rates{Syscalls: 10000}, 1, false)
	if got := strings.Count(line, "#"); got > 40 {
		t.Fatalf("bar has %d cells, want at most 40", got)
	}
}

func TestDelta(t *testing.T) {
	if got := Delta(0, 0, false); got != "new" {
		t.Fatalf("delta for zero baseline = %q", got)
	}
	if got := Delta(150, 100, false); got != "+50.0%" {
		t.Fatalf("delta = %q", got)
	}
	if got := Delta(50, 100, false); got != "-50.0%" {
		t.Fatalf("negative delta = %q", got)
	}
	if got := Delta(200, 100, true); !strings.Contains(got, "\x1b[31m") {
		t.Fatalf("spike delta not red: %q", got)
	}
	if got := Delta(105, 100, true); !strings.Contains(got, "\x1b[32m") {
		t.Fatalf("small delta not green: %q", got)
	}
}
