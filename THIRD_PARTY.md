# Third-party components

| Component | Version | License | Purpose | URL |
| --- | --- | --- | --- | --- |
| Go standard library | Go 1.23.4 | BSD-3-Clause | Runtime, JSON, XML, net, time, testing | https://go.dev |
| github.com/cilium/ebpf | v0.18.0 | Apache-2.0 | Load BPF ELF objects, attach tracepoints and kprobes, read ring buffers | https://github.com/cilium/ebpf |
| golang.org/x/sys | v0.30.0 | BSD-3-Clause | Syscall wrappers used by cilium/ebpf | https://golang.org/x/sys |

cilium/ebpf is the only direct dependency and is used for loading only. The BPF
programs are original and do not derive from Cilium, Pixie, or libbpf source.

Apache-2.0 and BSD-3-Clause are compatible with GPL-2.0-or-later for this
distribution: the components are separate programs linked at build time, their
licenses permit redistribution alongside GPL code, and the corresponding source
is available from the module proxy recorded in go.sum.

Development tools used in this repository but not distributed:

| Tool | Version | License | Purpose |
| --- | --- | --- | --- |
| clang | 12 or newer | Apache-2.0 with LLVM exceptions | Compile bpf/argus.bpf.c to a BPF object |
| llvm-strip | matching clang | Apache-2.0 with LLVM exceptions | Strip DWARF from the BPF object |
