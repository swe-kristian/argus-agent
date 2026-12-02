// Copyright (c) 2026 Kristian Raymund A. Espedido
// SPDX-License-Identifier: GPL-2.0-or-later

package agent

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/swe-kristian/argus-agent/internal/event"
)

// SaveEvents writes events in the ring buffer wire format.
func SaveEvents(w io.Writer, events []event.Event) (int, error) {
	bw := bufio.NewWriter(w)
	var buf [event.Size]byte
	for i := range events {
		events[i].Marshal(buf[:])
		if _, err := bw.Write(buf[:]); err != nil {
			return i, fmt.Errorf("agent: save event %d: %w", i, err)
		}
	}
	if err := bw.Flush(); err != nil {
		return len(events), fmt.Errorf("agent: flush events: %w", err)
	}
	return len(events), nil
}

// LoadEvents reads every event from r until EOF.
func LoadEvents(r io.Reader) ([]event.Event, error) {
	var out []event.Event
	br := bufio.NewReader(r)
	for {
		e, err := event.Decode(br)
		if errors.Is(err, io.EOF) {
			return out, nil
		}
		if err != nil {
			return out, fmt.Errorf("agent: decode event %d: %w", len(out), err)
		}
		out = append(out, e)
	}
}

// ReplayOptions controls offline playback speed and timestamps.
type ReplayOptions struct {
	// Rate is the delay between events. Zero replays as fast as the consumer
	// accepts them.
	Rate time.Duration
	// Start is the wall clock anchor for the first event.
	Start time.Time
}

// Replay streams saved events into out. It returns nil when the input is
// exhausted or ctx is cancelled.
func Replay(ctx context.Context, r io.Reader, out chan<- event.Event, opts ReplayOptions) error {
	events, err := LoadEvents(r)
	if err != nil {
		return err
	}
	start := opts.Start
	if start.IsZero() {
		start = time.Now()
	}
	for i := range events {
		ev := events[i]
		if ev.TS == 0 {
			ev.TS = uint64(i)
		}
		if opts.Rate > 0 && i > 0 {
			select {
			case <-ctx.Done():
				return nil
			case <-time.After(opts.Rate):
			}
		}
		select {
		case out <- ev:
		case <-ctx.Done():
			return nil
		}
	}
	return nil
}
