// Copyright (c) 2026 Kristian Raymund A. Espedido
// SPDX-License-Identifier: GPL-2.0-or-later

package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestDefaultIsValid(t *testing.T) {
	if err := Default().Validate(); err != nil {
		t.Fatalf("default config invalid: %v", err)
	}
}

func TestLoadOverrides(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	data := `{
	  "source": "sim",
	  "window": "5s",
	  "bucket": "1s",
	  "top_n": 3,
	  "seed": 99,
	  "anomaly": {"alpha": 0.5, "threshold": 2.5, "cooldown": "10s", "min_samples": 2}
	}`
	if err := os.WriteFile(path, []byte(data), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if cfg.Source != SourceSim || cfg.TopN != 3 || cfg.Seed != 99 {
		t.Fatalf("unexpected config %+v", cfg)
	}
	if cfg.Window != 5*time.Second || cfg.Anomaly.Threshold != 2.5 {
		t.Fatalf("durations or anomaly not applied: %+v", cfg)
	}
}

func TestLoadMissingFile(t *testing.T) {
	if _, err := Load(filepath.Join(t.TempDir(), "missing.json")); err == nil {
		t.Fatal("expected error for missing file")
	}
}

func TestValidateRejectsBadValues(t *testing.T) {
	cases := map[string]func(Config) Config{
		"source":    func(c Config) Config { c.Source = "nope"; return c },
		"interval":  func(c Config) Config { c.Interval = 0; return c },
		"window":    func(c Config) Config { c.Window = 500 * time.Millisecond; return c },
		"top_n":     func(c Config) Config { c.TopN = 0; return c },
		"flows":     func(c Config) Config { c.MaxFlows = -1; return c },
		"ttl":       func(c Config) Config { c.FlowTTL = 0; return c },
		"ringbuf":   func(c Config) Config { c.RingbufBytes = 3000; return c },
		"flame":     func(c Config) Config { c.FlameInterval = 0; return c },
		"duration":  func(c Config) Config { c.Duration = -time.Second; return c },
		"alpha":     func(c Config) Config { c.Anomaly.Alpha = 2; return c },
		"threshold": func(c Config) Config { c.Anomaly.Threshold = 0; return c },
		"cooldown":  func(c Config) Config { c.Anomaly.Cooldown = -time.Second; return c },
		"minsample": func(c Config) Config { c.Anomaly.MinSample = 0; return c },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			if err := mutate(Default()).Validate(); err == nil {
				t.Fatalf("expected validation error for %s", name)
			}
		})
	}
}

func TestDisabled(t *testing.T) {
	cfg := Default()
	cfg.DisabledEventTypes = []uint8{4}
	if !cfg.Disabled(4) {
		t.Fatal("type 4 should be disabled")
	}
	if cfg.Disabled(5) {
		t.Fatal("type 5 should be enabled")
	}
}

func TestConfigJSONRoundTrip(t *testing.T) {
	in := Default()
	in.Source = SourceSim
	in.Window = 7 * time.Second
	in.Bucket = time.Second
	in.Anomaly.Threshold = 4.5
	data, err := json.Marshal(in)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var out Config
	if err := json.Unmarshal(data, &out); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if out.Source != in.Source || out.Window != in.Window || out.Anomaly.Threshold != in.Anomaly.Threshold {
		t.Fatalf("round trip mismatch:\n in=%+v\nout=%+v", in, out)
	}
}

func TestPartialJSONKeepsDefaults(t *testing.T) {
	var cfg Config
	if err := json.Unmarshal([]byte(`{"top_n": 3}`), &cfg); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	def := Default()
	if cfg.TopN != 3 {
		t.Fatalf("top_n = %d", cfg.TopN)
	}
	if cfg.Window != def.Window || cfg.Anomaly.Alpha != def.Anomaly.Alpha {
		t.Fatalf("defaults lost: %+v", cfg)
	}
}

func TestDurationFieldAcceptsNanoseconds(t *testing.T) {
	var cfg Config
	if err := json.Unmarshal([]byte(`{"window": 5000000000}`), &cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.Window != 5*time.Second {
		t.Fatalf("window = %s", cfg.Window)
	}
}
