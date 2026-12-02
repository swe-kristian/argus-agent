// Copyright (c) 2026 Kristian Raymund A. Espedido
// SPDX-License-Identifier: GPL-2.0-or-later

package collector

import "time"

// Window is a fixed-size ring of counts buckets covering Window duration.
// Buckets are keyed by wall clock so late or out-of-order events land in the
// correct slot as long as they fall inside the window.
type Window struct {
	bucket  time.Duration
	buckets []Counts
	stamps  []time.Time
	last    time.Time
}

// NewWindow builds a window of window/bucket slots.
func NewWindow(window, bucket time.Duration) *Window {
	if bucket <= 0 {
		bucket = time.Second
	}
	if window < bucket {
		window = bucket
	}
	n := int(window / bucket)
	if n < 1 {
		n = 1
	}
	return &Window{
		bucket:  bucket,
		buckets: make([]Counts, n),
		stamps:  make([]time.Time, n),
	}
}

// BucketSize returns the bucket duration.
func (w *Window) BucketSize() time.Duration { return w.bucket }

// Buckets returns the number of slots.
func (w *Window) Buckets() int { return len(w.buckets) }

// Add records a delta at time now.
func (w *Window) Add(c Counts, now time.Time) {
	idx := w.rotate(now)
	w.buckets[idx].Add(c)
	w.stamps[idx] = now
}

func (w *Window) rotate(now time.Time) int {
	n := int64(len(w.buckets))
	slot := now.UnixNano() / int64(w.bucket)
	if w.last.IsZero() || now.Before(w.last) {
		w.last = now
		return int(slot % n)
	}
	cur := w.last.UnixNano() / int64(w.bucket)
	diff := slot - cur
	if diff <= 0 {
		return int(slot % n)
	}
	for i := int64(1); i <= diff && i < n; i++ {
		idx := int((cur + i) % n)
		w.buckets[idx] = Counts{}
		w.stamps[idx] = time.Time{}
	}
	w.last = now
	return int(slot % n)
}

// Sum adds every bucket whose timestamp falls inside the window ending at now.
func (w *Window) Sum(now time.Time) Counts {
	var total Counts
	cutoff := now.Add(-time.Duration(len(w.buckets)) * w.bucket)
	for i := range w.buckets {
		if !w.stamps[i].IsZero() && w.stamps[i].After(cutoff) {
			total.Add(w.buckets[i])
		}
	}
	return total
}

// Reset zeroes every bucket.
func (w *Window) Reset() {
	for i := range w.buckets {
		w.buckets[i] = Counts{}
		w.stamps[i] = time.Time{}
	}
	w.last = time.Time{}
}
