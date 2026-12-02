// Copyright (c) 2026 Kristian Raymund A. Espedido
// SPDX-License-Identifier: GPL-2.0-or-later

package render

import (
	"fmt"
	"strings"

	"github.com/swe-kristian/argus-agent/internal/collector"
)

// ANSI escape sequences used by the watch screen. They are disabled when the
// output is not a terminal.
const (
	ansiReset  = "\x1b[0m"
	ansiBold   = "\x1b[1m"
	ansiRed    = "\x1b[31m"
	ansiGreen  = "\x1b[32m"
	ansiYellow = "\x1b[33m"
)

// Color enables ANSI output. It is set by the CLI after checking stdout.
type Color bool

// RateLine renders one rate line with a 40 cell bar per metric.
func RateLine(rates collector.Rates, max float64, color Color) string {
	if max <= 0 {
		max = 1
	}
	var b strings.Builder
	for _, m := range []struct {
		name  string
		value float64
	}{
		{"syscalls/s", rates.Syscalls},
		{"connects/s", rates.Connect},
		{"disk B/s", rates.DiskBytes},
	} {
		cells := int(40 * m.value / max)
		if cells > 40 {
			cells = 40
		}
		bar := strings.Repeat("#", cells) + strings.Repeat(" ", 40-cells)
		if color {
			fmt.Fprintf(&b, "%s%-12s%s |%s| %10.1f\n", ansiBold, m.name, ansiReset, bar, m.value)
		} else {
			fmt.Fprintf(&b, "%-12s |%s| %10.1f\n", m.name, bar, m.value)
		}
	}
	return b.String()
}

// Delta renders a signed percentage change between two rate samples.
func Delta(cur, prev float64, color Color) string {
	if prev == 0 {
		return "new"
	}
	pct := (cur - prev) / prev * 100
	sign := "+"
	if pct < 0 {
		sign = ""
	}
	if !color {
		return fmt.Sprintf("%s%.1f%%", sign, pct)
	}
	paint := ansiGreen
	if pct > 25 {
		paint = ansiRed
	} else if pct > 10 {
		paint = ansiYellow
	}
	return fmt.Sprintf("%s%s%.1f%%%s", paint, sign, pct, ansiReset)
}
