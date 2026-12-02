// Copyright (c) 2026 Kristian Raymund A. Espedido
// SPDX-License-Identifier: GPL-2.0-or-later

// Package anomaly detects rate spikes with an exponentially weighted moving
// average and a z-score, and suppresses repeated alerts with a cooldown.
package anomaly

import (
	"fmt"
	"math"
	"sort"
	"time"

	"github.com/swe-kristian/argus-agent/internal/collector"
)

// Severity levels emitted by the detector.
const (
	SeverityWarning  = "warning"
	SeverityCritical = "critical"
)

// Config controls the detector.
type Config struct {
	Alpha     float64
	Threshold float64
	Cooldown  time.Duration
	MinSample int
	MaxAlerts int
}

// DefaultConfig returns the shipped detector settings.
func DefaultConfig() Config {
	return Config{Alpha: 0.2, Threshold: 3, Cooldown: 30 * time.Second, MinSample: 5, MaxAlerts: 100}
}

// Validate reports an invalid setting.
func (c Config) Validate() error {
	if c.Alpha <= 0 || c.Alpha > 1 {
		return fmt.Errorf("anomaly: alpha %v out of (0,1]", c.Alpha)
	}
	if c.Threshold <= 0 {
		return fmt.Errorf("anomaly: threshold %v must be positive", c.Threshold)
	}
	if c.Cooldown < 0 {
		return fmt.Errorf("anomaly: cooldown %v must not be negative", c.Cooldown)
	}
	if c.MinSample < 1 {
		return fmt.Errorf("anomaly: min_sample %d must be >= 1", c.MinSample)
	}
	return nil
}

// Series tracks one metric with an EWMA mean and variance.
type Series struct {
	alpha     float64
	mean      float64
	variance  float64
	samples   int
	lastAlert time.Time
}

// NewSeries creates a series with the given smoothing factor.
func NewSeries(alpha float64) *Series {
	if alpha <= 0 || alpha > 1 {
		alpha = 0.2
	}
	return &Series{alpha: alpha}
}

// Observe folds a sample in and returns its z-score and whether it is an
// anomaly under the supplied threshold, warm-up, and cooldown.
func (s *Series) Observe(v float64, now time.Time, cfg Config) (float64, bool) {
	s.samples++
	prevMean, prevVar := s.mean, s.variance
	if s.samples == 1 {
		s.mean = v
		s.variance = 0
		return 0, false
	}
	s.mean = (1-s.alpha)*prevMean + s.alpha*v
	s.variance = (1 - s.alpha) * (prevVar + s.alpha*(v-prevMean)*(v-prevMean))
	// Score against the history before this sample. A 1% variance floor keeps
	// a flat series from dividing by zero while still flagging the first spike.
	sd := math.Sqrt(prevVar)
	if floor := 0.01 * math.Abs(prevMean); sd < floor {
		sd = floor
	}
	if sd < 1e-9 {
		sd = 1e-9
	}
	z := (v - prevMean) / sd
	if s.samples < cfg.MinSample {
		return z, false
	}
	if math.Abs(z) < cfg.Threshold {
		return z, false
	}
	if !s.lastAlert.IsZero() && now.Sub(s.lastAlert) < cfg.Cooldown {
		return z, false
	}
	s.lastAlert = now
	return z, true
}

// Mean returns the current EWMA mean.
func (s *Series) Mean() float64 { return s.mean }

// Samples returns the number of observations.
func (s *Series) Samples() int { return s.samples }

// Alert is one threshold crossing.
type Alert struct {
	Metric   string    `json:"metric"`
	Value    float64   `json:"value"`
	Mean     float64   `json:"mean"`
	ZScore   float64   `json:"z_score"`
	Severity string    `json:"severity"`
	At       time.Time `json:"at"`
	Message  string    `json:"message"`
}

// Detector watches the three rates produced by the collector.
type Detector struct {
	cfg     Config
	syscall *Series
	connect *Series
	disk    *Series
	alerts  []Alert
}

// New creates a detector with independent series per metric.
func New(cfg Config) *Detector {
	if cfg.MaxAlerts <= 0 {
		cfg.MaxAlerts = 100
	}
	return &Detector{
		cfg:     cfg,
		syscall: NewSeries(cfg.Alpha),
		connect: NewSeries(cfg.Alpha),
		disk:    NewSeries(cfg.Alpha),
	}
}

// Observe consumes one rate sample and returns the alerts it produced.
func (d *Detector) Observe(r collector.Rates, now time.Time) []Alert {
	var produced []Alert
	produced = append(produced, d.observe("syscalls_per_second", r.Syscalls, d.syscall, now)...)
	produced = append(produced, d.observe("connects_per_second", r.Connect, d.connect, now)...)
	produced = append(produced, d.observe("disk_bytes_per_second", r.DiskBytes, d.disk, now)...)
	d.alerts = append(d.alerts, produced...)
	if len(d.alerts) > d.cfg.MaxAlerts {
		d.alerts = d.alerts[len(d.alerts)-d.cfg.MaxAlerts:]
	}
	return produced
}

func (d *Detector) observe(name string, v float64, s *Series, now time.Time) []Alert {
	z, anomalous := s.Observe(v, now, d.cfg)
	if !anomalous {
		return nil
	}
	severity := SeverityWarning
	if math.Abs(z) >= 2*d.cfg.Threshold {
		severity = SeverityCritical
	}
	return []Alert{{
		Metric:   name,
		Value:    v,
		Mean:     s.Mean(),
		ZScore:   z,
		Severity: severity,
		At:       now,
		Message:  fmt.Sprintf("%s %.1f is %.1f sigma from mean %.1f", name, v, z, s.Mean()),
	}}
}

// Alerts returns retained alerts oldest first.
func (d *Detector) Alerts() []Alert {
	out := make([]Alert, len(d.alerts))
	copy(out, d.alerts)
	return out
}

// Top returns the n most severe alerts.
func (d *Detector) Top(n int) []Alert {
	out := d.Alerts()
	sort.SliceStable(out, func(i, j int) bool {
		return math.Abs(out[i].ZScore) > math.Abs(out[j].ZScore)
	})
	if n > 0 && n < len(out) {
		out = out[:n]
	}
	return out
}

// Reset clears series history and alerts.
func (d *Detector) Reset() {
	d.syscall = NewSeries(d.cfg.Alpha)
	d.connect = NewSeries(d.cfg.Alpha)
	d.disk = NewSeries(d.cfg.Alpha)
	d.alerts = nil
}
