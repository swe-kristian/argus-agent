// Copyright (c) 2026 Kristian Raymund A. Espedido
// SPDX-License-Identifier: GPL-2.0-or-later

package ebpf

import (
	"strings"
	"testing"
)

func TestInspect(t *testing.T) {
	r := Inspect("bpf/argus_bpfel.o")
	if r.Kernel == "" || r.Arch == "" {
		t.Fatalf("incomplete report: %+v", r)
	}
	if r.MinKernel != MinKernel {
		t.Fatalf("min kernel = %q", r.MinKernel)
	}
	if len(r.Programs) != 7 {
		t.Fatalf("programs = %v", r.Programs)
	}
	if r.ObjectPresent && r.Ready {
		t.Log("eBPF path reports ready on this host")
	}
	text := r.String()
	for _, want := range []string{"kernel:", "BTF:", "architecture:"} {
		if !strings.Contains(text, want) {
			t.Fatalf("report missing %q:\n%s", want, text)
		}
	}
	if !r.Ready && !strings.Contains(text, "unavailable") {
		t.Fatalf("report does not explain the gap:\n%s", text)
	}
}

func TestInspectMissingObject(t *testing.T) {
	r := Inspect("/nonexistent/object.o")
	if r.ObjectPresent {
		t.Fatal("missing object reported present")
	}
	if r.Ready {
		t.Fatal("ready without an object")
	}
	found := false
	for _, reason := range r.Reasons {
		if strings.Contains(reason, "BPF object missing") {
			found = true
		}
	}
	if !found {
		t.Fatalf("missing object reason absent: %v", r.Reasons)
	}
}
