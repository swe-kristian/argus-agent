// Copyright (c) 2026 Kristian Raymund A. Espedido
// SPDX-License-Identifier: GPL-2.0-or-later

package ebpf

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestCheckReportsReasons(t *testing.T) {
	av := Check()
	if !av.OK && len(av.Reasons) == 0 {
		t.Fatal("unavailable host must carry reasons")
	}
	for _, r := range av.Reasons {
		if r == "" {
			t.Fatal("empty reason")
		}
	}
}

func TestKernelAtLeast(t *testing.T) {
	cases := []struct {
		release, min string
		want         bool
	}{
		{"5.10.134-013.15.x86_64", MinKernel, true},
		{"4.19.0", MinKernel, false},
		{"5.8.0", MinKernel, true},
		{"6.1.0", MinKernel, true},
		{"5.15.0+", MinKernel, true},
	}
	for _, c := range cases {
		if got := KernelAtLeast(c.release, c.min); got != c.want {
			t.Fatalf("KernelAtLeast(%q,%q) = %v, want %v", c.release, c.min, got, c.want)
		}
	}
}

func TestLoadMissingObject(t *testing.T) {
	_, err := Load(filepath.Join(t.TempDir(), "missing.o"))
	if !errors.Is(err, ErrUnavailable) {
		t.Fatalf("err = %v, want ErrUnavailable", err)
	}
}

func TestKernelVersion(t *testing.T) {
	if KernelVersion() == "" {
		t.Fatal("empty kernel version")
	}
}

// TestBPFObjectCompiles builds the BPF object when clang is installed. The
// sandbox used for the v1.0.0 release has no clang, so the test skips with a
// clear message instead of failing.
func TestBPFObjectCompiles(t *testing.T) {
	if _, err := exec.LookPath("clang"); err != nil {
		t.Skip("clang not found in PATH: BPF object compilation test skipped (see docs/EBPF.md)")
	}
	root := filepath.Join("..", "..")
	cmd := exec.Command("make", "bpf")
	cmd.Dir = root
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("make bpf failed: %v\n%s", err, out)
	}
	if _, err := os.Stat(filepath.Join(root, "bpf", "argus_bpfel.o")); err != nil {
		t.Fatalf("object not produced: %v", err)
	}
}
