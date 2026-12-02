// Copyright (c) 2026 Kristian Raymund A. Espedido
// SPDX-License-Identifier: GPL-2.0-or-later

package event

import (
	"bytes"
	"errors"
	"testing"
)

func goldenEvent() Event {
	e := Event{
		TS:        1234567890,
		Seq:       7,
		PID:       4242,
		TID:       4243,
		Daddr:     0x0100007f,
		Dport:     443,
		Sector:    2048,
		Bytes:     4096,
		LatencyUS: 1500,
		Ret:       0,
		Type:      TypeConnectRet,
		Op:        1,
	}
	copy(e.Comm[:], "curl")
	return e
}

func TestMarshalGolden(t *testing.T) {
	e := goldenEvent()
	var buf bytes.Buffer
	n, err := e.WriteTo(&buf)
	if err != nil {
		t.Fatalf("write: %v", err)
	}
	if n != Size {
		t.Fatalf("wrote %d bytes, want %d", n, Size)
	}
	var raw [Size]byte
	e.Marshal(raw[:])
	if !bytes.Equal(buf.Bytes(), raw[:]) {
		t.Fatalf("WriteTo and Marshal disagree")
	}
	// Offset anchors for the wire format shared with bpf/argus.bpf.c.
	if got := raw[56]; got != TypeConnectRet {
		t.Fatalf("type at offset 56 = %d", got)
	}
	if got := raw[57]; got != 1 {
		t.Fatalf("op at offset 57 = %d", got)
	}
	if got := string(raw[64:68]); got != "curl" {
		t.Fatalf("comm at offset 64 = %q", got)
	}
}

func TestUnmarshalRoundTrip(t *testing.T) {
	in := goldenEvent()
	var raw [Size]byte
	in.Marshal(raw[:])
	var out Event
	if err := out.Unmarshal(raw[:]); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if out != in {
		t.Fatalf("round trip mismatch:\n in=%+v\nout=%+v", in, out)
	}
	if out.CommString() != "curl" {
		t.Fatalf("comm = %q", out.CommString())
	}
	if out.DestIP() != "127.0.0.1" {
		t.Fatalf("dest ip = %q", out.DestIP())
	}
}

func TestUnmarshalRejectsInvalidType(t *testing.T) {
	var raw [Size]byte
	raw[56] = 200
	var e Event
	err := e.Unmarshal(raw[:])
	if !errors.Is(err, ErrInvalidType) {
		t.Fatalf("err = %v, want ErrInvalidType", err)
	}
}

func TestUnmarshalRejectsShortRecord(t *testing.T) {
	var e Event
	if err := e.Unmarshal(make([]byte, 10)); err == nil {
		t.Fatal("expected error for short record")
	}
}

func TestDecode(t *testing.T) {
	var buf bytes.Buffer
	if _, err := goldenEvent().WriteTo(&buf); err != nil {
		t.Fatal(err)
	}
	got, err := Decode(&buf)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if got.PID != 4242 || got.Dport != 443 {
		t.Fatalf("decoded %+v", got)
	}
}

func TestNamesCoverEveryType(t *testing.T) {
	for typ := uint8(1); typ <= TypeCount; typ++ {
		if Names[typ] == "" {
			t.Fatalf("type %d has no name", typ)
		}
	}
}

func TestEventString(t *testing.T) {
	s := goldenEvent().String()
	if want := "connect_ret pid=4242"; !bytes.Contains([]byte(s), []byte(want)) {
		t.Fatalf("String() = %q, want prefix %q", s, want)
	}
}
