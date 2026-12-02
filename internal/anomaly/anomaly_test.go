// Copyright (c) 2026 Kristian Raymund A. Espedido
// SPDX-License-Identifier: GPL-2.0-or-later

package anomaly

import (
	"math"
	"testing"
	"time"

	"github.com/swe-kristian/argus-agent/internal/collector"
)

func steadyConfig() Config {
	return Config{Alpha: 0.3, Threshold: 3, Cooldown: 30 * time.Second, MinSample: 5, MaxAlerts: 10}
}

func TestConstantSeriesDoesNotAlert(t *testing.T) {
	s := NewSeries(0.3)
	cfg := steadyConfig()
	now := time.Unix(100, 0)
	for i := 0; i < 50; i++ {
		z, alert := s.Observe(100, now.Add(time.Duration(i)*time.Second), cfg)
		if alert {
			t.Fatalf("unexpected alert at i=%d z=%v", i, z)
		}
		if math.IsNaN(z) || math.IsInf(z, 0) {
			t.Fatalf("invalid z at i=%d: %v", i, z)
		}
	}
	if s.Mean() <= 90 || s.Mean() >= 110 {
		t.Fatalf("mean drifted to %v", s.Mean())
	}
}

func TestSpikeAlerts(t *testing.T) {
	s := NewSeries(0.3)
	cfg := steadyConfig()
	now := time.Unix(100, 0)
	for i := 0; i < 20; i++ {
		s.Observe(100, now.Add(time.Duration(i)*time.Second), cfg)
	}
	z, alert := s.Observe(1000, now.Add(20*time.Second), cfg)
	if !alert {
		t.Fatalf("spike not detected, z=%v mean=%v", z, s.Mean())
	}
	if math.Abs(z) < 3 {
		t.Fatalf("z = %v, want >= 3", z)
	}
}

func TestWarmupSuppressesAlerts(t *testing.T) {
	s := NewSeries(0.3)
	cfg := steadyConfig()
	cfg.MinSample = 10
	now := time.Unix(100, 0)
	_, alert := s.Observe(1000, now, cfg)
	if alert {
		t.Fatal("alerted on first sample")
	}
	for i := 1; i < 10; i++ {
		if _, alert := s.Observe(float64(1000+i*500), now.Add(time.Duration(i)*time.Second), cfg); alert {
			t.Fatalf("alerted during warmup at %d", i)
		}
	}
}

func TestCooldownSuppressesRepeat(t *testing.T) {
	s := NewSeries(0.3)
	cfg := steadyConfig()
	cfg.Cooldown = time.Minute
	now := time.Unix(100, 0)
	for i := 0; i < 20; i++ {
		s.Observe(100, now.Add(time.Duration(i)*time.Second), cfg)
	}
	at := now.Add(20 * time.Second)
	if _, alert := s.Observe(1000, at, cfg); !alert {
		t.Fatal("first alert missing")
	}
	if _, alert := s.Observe(1000, at.Add(time.Second), cfg); alert {
		t.Fatal("second alert inside cooldown")
	}
	if _, alert := s.Observe(5000, at.Add(2*time.Minute), cfg); !alert {
		t.Fatal("alert missing after cooldown")
	}
}

func TestDetectorEmitsThreeMetrics(t *testing.T) {
	d := New(Config{Alpha: 0.5, Threshold: 1.5, Cooldown: 0, MinSample: 10, MaxAlerts: 10})
	now := time.Unix(100, 0)
	for i := 0; i < 10; i++ {
		d.Observe(collector.Rates{Syscalls: 100, Connect: 50, DiskBytes: 1000}, now.Add(time.Duration(i)*time.Second))
	}
	alerts := d.Observe(collector.Rates{Syscalls: 5000, Connect: 2000, DiskBytes: 50000}, now.Add(10*time.Second))
	if len(alerts) != 3 {
		t.Fatalf("alerts = %d, want 3: %+v", len(alerts), alerts)
	}
	for _, a := range alerts {
		if a.Severity != SeverityCritical && a.Severity != SeverityWarning {
			t.Fatalf("bad severity %q", a.Severity)
		}
		if a.Message == "" {
			t.Fatal("empty message")
		}
	}
	if len(d.Alerts()) != 3 {
		t.Fatalf("retained %d alerts", len(d.Alerts()))
	}
	top := d.Top(2)
	if len(top) != 2 || math.Abs(top[0].ZScore) < math.Abs(top[1].ZScore) {
		t.Fatalf("Top ordering wrong: %+v", top)
	}
	d.Reset()
	if len(d.Alerts()) != 0 {
		t.Fatal("Reset did not clear alerts")
	}
}

func TestSeverityCriticalOnExtremeSpike(t *testing.T) {
	s := NewSeries(0.2)
	cfg := Config{Alpha: 0.2, Threshold: 2, Cooldown: 0, MinSample: 5}
	now := time.Unix(100, 0)
	for i := 0; i < 10; i++ {
		s.Observe(10, now.Add(time.Duration(i)*time.Second), cfg)
	}
	z, alert := s.Observe(100000, now.Add(10*time.Second), cfg)
	if !alert || math.Abs(z) < 4 {
		t.Fatalf("expected extreme z, got %v alert=%v", z, alert)
	}
}

func TestConfigValidate(t *testing.T) {
	if err := DefaultConfig().Validate(); err != nil {
		t.Fatalf("default invalid: %v", err)
	}
	bad := Config{Alpha: 0, Threshold: 1}
	if err := bad.Validate(); err == nil {
		t.Fatal("expected error")
	}
}
