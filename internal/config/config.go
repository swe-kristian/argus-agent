// Copyright (c) 2026 Kristian Raymund A. Espedido
// SPDX-License-Identifier: GPL-2.0-or-later

// Package config holds the agent configuration and its validation rules.
package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"time"
)

// Sources selectable on the command line.
const (
	SourceAuto = "auto"
	SourceSim  = "sim"
	SourceEBPF = "ebpf"
)

// Config controls source selection, aggregation, rendering, and analysis.
type Config struct {
	Source             string        `json:"source"`
	ObjectPath         string        `json:"object_path"`
	Interval           time.Duration `json:"interval"`
	Window             time.Duration `json:"window"`
	Bucket             time.Duration `json:"bucket"`
	TopN               int           `json:"top_n"`
	MaxFlows           int           `json:"max_flows"`
	FlowTTL            time.Duration `json:"flow_ttl"`
	RingbufBytes       int           `json:"ringbuf_bytes"`
	Duration           time.Duration `json:"duration"`
	Seed               int64         `json:"seed"`
	JSON               bool          `json:"json"`
	Verbose            bool          `json:"verbose"`
	FlameInterval      time.Duration `json:"flame_interval"`
	FlameOut           string        `json:"flame_out"`
	Anomaly            Anomaly       `json:"anomaly"`
	DisabledEventTypes []uint8       `json:"disabled_event_types"`
}

// Anomaly configures the EWMA and z-score detector.
type Anomaly struct {
	Alpha     float64       `json:"alpha"`
	Threshold float64       `json:"threshold"`
	Cooldown  time.Duration `json:"cooldown"`
	MinSample int           `json:"min_samples"`
}

// Default returns the configuration used when no file is supplied.
func Default() Config {
	return Config{
		Source:        SourceAuto,
		ObjectPath:    "bpf/argus_bpfel.o",
		Interval:      time.Second,
		Window:        10 * time.Second,
		Bucket:        time.Second,
		TopN:          10,
		MaxFlows:      4096,
		FlowTTL:       2 * time.Minute,
		RingbufBytes:  256 * 1024,
		Duration:      10 * time.Second,
		Seed:          1,
		FlameInterval: 10 * time.Millisecond,
		FlameOut:      "flame.svg",
		Anomaly:       Anomaly{Alpha: 0.2, Threshold: 3, Cooldown: 30 * time.Second, MinSample: 5},
	}
}

// Validate reports the first invalid field.
func (c Config) Validate() error {
	switch c.Source {
	case SourceAuto, SourceSim, SourceEBPF:
	default:
		return fmt.Errorf("config: unknown source %q", c.Source)
	}
	if c.Interval <= 0 {
		return errors.New("config: interval must be positive")
	}
	if c.Bucket <= 0 || c.Window < c.Bucket {
		return errors.New("config: window must be >= bucket and both positive")
	}
	if c.Window%c.Bucket != 0 {
		return errors.New("config: window must be a multiple of bucket")
	}
	if c.TopN <= 0 || c.MaxFlows <= 0 {
		return errors.New("config: top_n and max_flows must be positive")
	}
	if c.FlowTTL <= 0 {
		return errors.New("config: flow_ttl must be positive")
	}
	if c.RingbufBytes < 4096 || c.RingbufBytes&(c.RingbufBytes-1) != 0 {
		return errors.New("config: ringbuf_bytes must be a power of two >= 4096")
	}
	if c.FlameInterval <= 0 {
		return errors.New("config: flame_interval must be positive")
	}
	if c.Duration <= 0 {
		return errors.New("config: duration must be positive")
	}
	return c.Anomaly.Validate()
}

// Validate reports the first invalid anomaly field.
func (a Anomaly) Validate() error {
	if a.Alpha <= 0 || a.Alpha > 1 {
		return errors.New("config: anomaly alpha must be in (0,1]")
	}
	if a.Threshold <= 0 {
		return errors.New("config: anomaly threshold must be positive")
	}
	if a.Cooldown < 0 {
		return errors.New("config: anomaly cooldown must not be negative")
	}
	if a.MinSample < 1 {
		return errors.New("config: anomaly min_samples must be >= 1")
	}
	return nil
}

// UnmarshalJSON accepts durations either as strings ("5s") or as integer
// nanoseconds, so hand-written config files stay readable.
func (c *Config) UnmarshalJSON(data []byte) error {
	var raw struct {
		Source             string          `json:"source"`
		ObjectPath         string          `json:"object_path"`
		Interval           json.RawMessage `json:"interval"`
		Window             json.RawMessage `json:"window"`
		Bucket             json.RawMessage `json:"bucket"`
		TopN               *int            `json:"top_n"`
		MaxFlows           *int            `json:"max_flows"`
		FlowTTL            json.RawMessage `json:"flow_ttl"`
		RingbufBytes       *int            `json:"ringbuf_bytes"`
		Duration           json.RawMessage `json:"duration"`
		Seed               *int64          `json:"seed"`
		JSON               *bool           `json:"json"`
		Verbose            *bool           `json:"verbose"`
		FlameInterval      json.RawMessage `json:"flame_interval"`
		FlameOut           *string         `json:"flame_out"`
		Anomaly            json.RawMessage `json:"anomaly"`
		DisabledEventTypes []uint8         `json:"disabled_event_types"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	def := Default()
	*c = def
	if raw.Source != "" {
		c.Source = raw.Source
	}
	if raw.ObjectPath != "" {
		c.ObjectPath = raw.ObjectPath
	}
	var err error
	if c.Interval, err = durationField(raw.Interval, def.Interval); err != nil {
		return fmt.Errorf("config: interval: %w", err)
	}
	if c.Window, err = durationField(raw.Window, def.Window); err != nil {
		return fmt.Errorf("config: window: %w", err)
	}
	if c.Bucket, err = durationField(raw.Bucket, def.Bucket); err != nil {
		return fmt.Errorf("config: bucket: %w", err)
	}
	if c.FlowTTL, err = durationField(raw.FlowTTL, def.FlowTTL); err != nil {
		return fmt.Errorf("config: flow_ttl: %w", err)
	}
	if c.Duration, err = durationField(raw.Duration, def.Duration); err != nil {
		return fmt.Errorf("config: duration: %w", err)
	}
	if c.FlameInterval, err = durationField(raw.FlameInterval, def.FlameInterval); err != nil {
		return fmt.Errorf("config: flame_interval: %w", err)
	}
	if raw.TopN != nil {
		c.TopN = *raw.TopN
	}
	if raw.MaxFlows != nil {
		c.MaxFlows = *raw.MaxFlows
	}
	if raw.RingbufBytes != nil {
		c.RingbufBytes = *raw.RingbufBytes
	}
	if raw.Seed != nil {
		c.Seed = *raw.Seed
	}
	if raw.JSON != nil {
		c.JSON = *raw.JSON
	}
	if raw.Verbose != nil {
		c.Verbose = *raw.Verbose
	}
	if raw.FlameOut != nil {
		c.FlameOut = *raw.FlameOut
	}
	if raw.DisabledEventTypes != nil {
		c.DisabledEventTypes = raw.DisabledEventTypes
	}
	if len(raw.Anomaly) > 0 {
		if err := json.Unmarshal(raw.Anomaly, &c.Anomaly); err != nil {
			return fmt.Errorf("config: anomaly: %w", err)
		}
	}
	return nil
}

// UnmarshalJSON accepts the cooldown as a string or integer nanoseconds.
func (a *Anomaly) UnmarshalJSON(data []byte) error {
	var raw struct {
		Alpha     *float64        `json:"alpha"`
		Threshold *float64        `json:"threshold"`
		Cooldown  json.RawMessage `json:"cooldown"`
		MinSample *int            `json:"min_samples"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	def := Default().Anomaly
	*a = def
	if raw.Alpha != nil {
		a.Alpha = *raw.Alpha
	}
	if raw.Threshold != nil {
		a.Threshold = *raw.Threshold
	}
	if raw.MinSample != nil {
		a.MinSample = *raw.MinSample
	}
	var err error
	if a.Cooldown, err = durationField(raw.Cooldown, def.Cooldown); err != nil {
		return fmt.Errorf("anomaly: cooldown: %w", err)
	}
	return nil
}

func durationField(raw json.RawMessage, def time.Duration) (time.Duration, error) {
	if len(raw) == 0 || string(raw) == "null" {
		return def, nil
	}
	if raw[0] == '"' {
		var s string
		if err := json.Unmarshal(raw, &s); err != nil {
			return 0, err
		}
		return time.ParseDuration(s)
	}
	var n int64
	if err := json.Unmarshal(raw, &n); err != nil {
		return 0, err
	}
	return time.Duration(n), nil
}

// Load reads a JSON configuration file and applies it over Default. Flags set
// after Load override the file.
func Load(path string) (Config, error) {
	cfg := Default()
	if path == "" {
		return cfg, nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return cfg, fmt.Errorf("config: read %s: %w", path, err)
	}
	if err := json.Unmarshal(data, &cfg); err != nil {
		return cfg, fmt.Errorf("config: parse %s: %w", path, err)
	}
	if err := cfg.Validate(); err != nil {
		return cfg, err
	}
	return cfg, nil
}

// Disabled reports whether an event type is filtered out.
func (c Config) Disabled(t uint8) bool {
	for _, d := range c.DisabledEventTypes {
		if d == t {
			return true
		}
	}
	return false
}
