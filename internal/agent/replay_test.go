// Copyright (c) 2026 Kristian Raymund A. Espedido
// SPDX-License-Identifier: GPL-2.0-or-later

package agent

import (
	"bytes"
	"context"
	"testing"
	"time"

	"github.com/swe-kristian/argus-agent/internal/event"
)

func sampleEvents() []event.Event {
	var out []event.Event
	for i := 0; i < 5; i++ {
		e := event.Event{Type: event.TypeOpenat, PID: uint32(i + 1), TS: uint64(i), Bytes: 512}
		copy(e.Comm[:], "proc")
		out = append(out, e)
	}
	return out
}

func TestSaveLoadEvents(t *testing.T) {
	var buf bytes.Buffer
	evs := sampleEvents()
	n, err := SaveEvents(&buf, evs)
	if err != nil {
		t.Fatalf("save: %v", err)
	}
	if n != len(evs) {
		t.Fatalf("saved %d, want %d", n, len(evs))
	}
	if buf.Len() != len(evs)*event.Size {
		t.Fatalf("wrote %d bytes, want %d", buf.Len(), len(evs)*event.Size)
	}
	loaded, err := LoadEvents(bytes.NewReader(buf.Bytes()))
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if len(loaded) != len(evs) {
		t.Fatalf("loaded %d, want %d", len(loaded), len(evs))
	}
	for i := range evs {
		if loaded[i] != evs[i] {
			t.Fatalf("event %d mismatch", i)
		}
	}
}

func TestLoadEventsRejectsGarbage(t *testing.T) {
	if _, err := LoadEvents(bytes.NewReader([]byte("not an event"))); err == nil {
		t.Fatal("expected decode error")
	}
}

func TestReplayStreamsAllEvents(t *testing.T) {
	var buf bytes.Buffer
	if _, err := SaveEvents(&buf, sampleEvents()); err != nil {
		t.Fatal(err)
	}
	out := make(chan event.Event, 16)
	if err := Replay(context.Background(), bytes.NewReader(buf.Bytes()), out, ReplayOptions{}); err != nil {
		t.Fatalf("replay: %v", err)
	}
	close(out)
	count := 0
	for range out {
		count++
	}
	if count != 5 {
		t.Fatalf("replayed %d, want 5", count)
	}
}

func TestReplayRateAndCancel(t *testing.T) {
	var buf bytes.Buffer
	if _, err := SaveEvents(&buf, sampleEvents()); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	out := make(chan event.Event)
	done := make(chan error, 1)
	go func() {
		done <- Replay(ctx, bytes.NewReader(buf.Bytes()), out, ReplayOptions{Rate: time.Hour})
	}()
	first := <-out
	if first.PID == 0 {
		t.Fatal("no first event")
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("replay returned %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("replay did not stop")
	}
}

func TestReplayBadInput(t *testing.T) {
	out := make(chan event.Event, 1)
	if err := Replay(context.Background(), bytes.NewReader([]byte{1, 2}), out, ReplayOptions{}); err == nil {
		t.Fatal("expected error for truncated input")
	}
}
