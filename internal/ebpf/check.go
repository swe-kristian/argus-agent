// Copyright (c) 2026 Kristian Raymund A. Espedido
// SPDX-License-Identifier: GPL-2.0-or-later

package ebpf

import (
	"os"
	"runtime"
	"strings"
)

// Requirements is the host capability report rendered by `argus check`.
type Requirements struct {
	Kernel        string   `json:"kernel"`
	MinKernel     string   `json:"min_kernel"`
	KernelOK      bool     `json:"kernel_ok"`
	BTF           bool     `json:"btf"`
	Root          bool     `json:"root"`
	Arch          string   `json:"arch"`
	ObjectPath    string   `json:"object_path"`
	ObjectPresent bool     `json:"object_present"`
	Programs      []string `json:"programs"`
	Ready         bool     `json:"ready"`
	Reasons       []string `json:"reasons"`
}

// Program names the loader expects to find in the object.
var ProgramNames = []string{
	"sys_enter_openat", "sys_enter_execve", "sys_exit_execve",
	"sched_process_exit", "tcp_v4_connect", "tcp_v4_connect_ret", "block_rq_issue",
}

// Inspect reports whether the eBPF path can load on this host. It never
// attaches anything.
func Inspect(objectPath string) Requirements {
	if objectPath == "" {
		objectPath = "bpf/argus_bpfel.o"
	}
	r := Requirements{
		Kernel:     KernelVersion(),
		MinKernel:  MinKernel,
		KernelOK:   KernelAtLeast(KernelVersion(), MinKernel),
		Arch:       runtime.GOARCH,
		ObjectPath: objectPath,
		Programs:   ProgramNames,
	}
	_, btfErr := os.Stat("/sys/kernel/btf/vmlinux")
	r.BTF = btfErr == nil
	r.Root = os.Geteuid() == 0
	_, objErr := os.Stat(objectPath)
	r.ObjectPresent = objErr == nil
	av := Check()
	r.Reasons = av.Reasons
	if !r.KernelOK {
		r.Reasons = append(r.Reasons, "kernel "+r.Kernel+" is older than "+MinKernel)
	}
	if !r.ObjectPresent {
		r.Reasons = append(r.Reasons, "BPF object missing at "+objectPath+"; run make bpf with clang installed")
	}
	r.Ready = len(r.Reasons) == 0
	return r
}

// String renders a human-readable report.
func (r Requirements) String() string {
	var b strings.Builder
	status := func(ok bool) string {
		if ok {
			return "ok"
		}
		return "missing"
	}
	b.WriteString("argus eBPF requirements\n")
	b.WriteString("  kernel:          " + r.Kernel + " (minimum " + r.MinKernel + ") " + status(r.KernelOK) + "\n")
	b.WriteString("  BTF:             " + status(r.BTF) + "\n")
	b.WriteString("  root or CAP_BPF: " + status(r.Root) + "\n")
	b.WriteString("  architecture:    " + r.Arch + "\n")
	b.WriteString("  BPF object:      " + r.ObjectPath + " " + status(r.ObjectPresent) + "\n")
	if r.Ready {
		b.WriteString("status: ready to attach\n")
		return b.String()
	}
	b.WriteString("status: eBPF path unavailable; the simulator will be used\n")
	for _, reason := range r.Reasons {
		b.WriteString("  - " + reason + "\n")
	}
	return b.String()
}
