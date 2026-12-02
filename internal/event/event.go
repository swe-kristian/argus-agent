// Copyright (c) 2026 Kristian Raymund A. Espedido
// SPDX-License-Identifier: GPL-2.0-or-later

// Package event defines the wire format shared by the eBPF programs, the
// userspace simulator, and the collector. The layout must stay byte compatible
// with struct event in bpf/argus.bpf.c.
package event

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"
)

// Size is the fixed size of the ring buffer record payload in bytes.
const Size = 80

// Event types emitted by the kernel programs.
const (
	TypeOpenat uint8 = iota + 1
	TypeExecve
	TypeExecveExit
	TypeProcessExit
	TypeConnect
	TypeConnectRet
	TypeBlockIO
	typeSentinel
)

// TypeCount is the number of event types; per-CPU count arrays use it as size.
const TypeCount = uint8(typeSentinel - 1)

// IndexDrops is the per-CPU array slot incremented when a ring buffer reserve fails.
const IndexDrops = uint32(typeSentinel - 1)

// Names maps an event type to a stable label used by the CLI and JSON output.
var Names = map[uint8]string{
	TypeOpenat:      "openat",
	TypeExecve:      "execve",
	TypeExecveExit:  "execve_exit",
	TypeProcessExit: "exit",
	TypeConnect:     "connect",
	TypeConnectRet:  "connect_ret",
	TypeBlockIO:     "block_io",
}

// ErrInvalidType is returned when decoding an unknown event type.
var ErrInvalidType = errors.New("event: invalid type")

// Event is the ring buffer record. Fields are ordered so that the Go struct
// layout matches the packed C struct without alignment holes.
type Event struct {
	TS        uint64
	Seq       uint64
	PID       uint32
	TID       uint32
	Daddr     uint32
	Dport     uint32
	Sector    uint64
	Bytes     uint64
	LatencyUS uint32
	Ret       uint32
	Type      uint8
	Op        uint8
	Pad       [6]byte
	Comm      [16]byte
}

// CommString returns the command name with trailing NULs removed.
func (e Event) CommString() string {
	return strings.TrimRight(string(e.Comm[:]), "\x00")
}

// DestIP returns the destination address in dotted quad form. The kernel
// stores it in network byte order.
func (e Event) DestIP() string {
	b := [4]byte{byte(e.Daddr), byte(e.Daddr >> 8), byte(e.Daddr >> 16), byte(e.Daddr >> 24)}
	return net.IP(b[:]).String()
}

// Time converts the monotonic timestamp into a wall clock value using the
// collector's boot time anchor.
func (e Event) Time(boot time.Time) time.Time {
	return boot.Add(time.Duration(e.TS))
}

func (e Event) String() string {
	name := Names[e.Type]
	if name == "" {
		name = fmt.Sprintf("type-%d", e.Type)
	}
	return fmt.Sprintf("%s pid=%d comm=%s daddr=%s dport=%d bytes=%d",
		name, e.PID, e.CommString(), e.DestIP(), e.Dport, e.Bytes)
}

// WriteTo appends the wire encoding of the event to w.
func (e Event) WriteTo(w io.Writer) (int64, error) {
	var buf [Size]byte
	e.Marshal(buf[:])
	n, err := w.Write(buf[:])
	return int64(n), err
}

// Marshal fills dst with the little-endian wire encoding. dst must be Size bytes.
func (e Event) Marshal(dst []byte) {
	if len(dst) < Size {
		return
	}
	binary.LittleEndian.PutUint64(dst[0:], e.TS)
	binary.LittleEndian.PutUint64(dst[8:], e.Seq)
	binary.LittleEndian.PutUint32(dst[16:], e.PID)
	binary.LittleEndian.PutUint32(dst[20:], e.TID)
	binary.LittleEndian.PutUint32(dst[24:], e.Daddr)
	binary.LittleEndian.PutUint32(dst[28:], e.Dport)
	binary.LittleEndian.PutUint64(dst[32:], e.Sector)
	binary.LittleEndian.PutUint64(dst[40:], e.Bytes)
	binary.LittleEndian.PutUint32(dst[48:], e.LatencyUS)
	binary.LittleEndian.PutUint32(dst[52:], e.Ret)
	dst[56] = e.Type
	dst[57] = e.Op
	copy(dst[58:64], e.Pad[:])
	copy(dst[64:80], e.Comm[:])
}

// Unmarshal parses the wire encoding from src.
func (e *Event) Unmarshal(src []byte) error {
	if len(src) < Size {
		return fmt.Errorf("event: short record: got %d want %d", len(src), Size)
	}
	e.TS = binary.LittleEndian.Uint64(src[0:])
	e.Seq = binary.LittleEndian.Uint64(src[8:])
	e.PID = binary.LittleEndian.Uint32(src[16:])
	e.TID = binary.LittleEndian.Uint32(src[20:])
	e.Daddr = binary.LittleEndian.Uint32(src[24:])
	e.Dport = binary.LittleEndian.Uint32(src[28:])
	e.Sector = binary.LittleEndian.Uint64(src[32:])
	e.Bytes = binary.LittleEndian.Uint64(src[40:])
	e.LatencyUS = binary.LittleEndian.Uint32(src[48:])
	e.Ret = binary.LittleEndian.Uint32(src[52:])
	e.Type = src[56]
	e.Op = src[57]
	copy(e.Pad[:], src[58:64])
	copy(e.Comm[:], src[64:80])
	if e.Type == 0 || e.Type >= typeSentinel {
		return fmt.Errorf("%w: %d", ErrInvalidType, e.Type)
	}
	return nil
}

// Decode reads one record from r.
func Decode(r io.Reader) (Event, error) {
	var buf [Size]byte
	if _, err := io.ReadFull(r, buf[:]); err != nil {
		return Event{}, err
	}
	var e Event
	if err := e.Unmarshal(buf[:]); err != nil {
		return Event{}, err
	}
	return e, nil
}
