# eBPF programs

## Kernel requirements

- Linux 5.8 or newer.
- BTF exposed at `/sys/kernel/btf/vmlinux` (CONFIG_DEBUG_INFO_BTF).
- CONFIG_BPF, CONFIG_BPF_SYSCALL, CONFIG_BPF_JIT.
- Root or CAP_BPF, plus CAP_PERFMON for kprobes.
- x86-64 or arm64. The pt_regs definition in bpf/vmlinux.h is x86-64; arm64
  needs its own context layout before the kprobes work there.

Run `argus check` to see which requirements the current host meets.

## Programs

| Program | Attachment | What it reads | Event type |
| --- | --- | --- | --- |
| `sys_enter_openat` | tracepoint syscalls/sys_enter_openat | PID, TID, comm, flags | openat |
| `sys_enter_execve` | tracepoint syscalls/sys_enter_execve | filename basename via `bpf_probe_read_user_str` | execve |
| `sys_exit_execve` | tracepoint syscalls/sys_exit_execve | return code | execve_exit |
| `sched_process_exit` | tracepoint sched/sched_process_exit | PID, comm | exit |
| `tcp_v4_connect` | kprobe tcp_v4_connect | `sk->__sk_common.skc_daddr`, `skc_dport` | connect |
| `tcp_v4_connect_ret` | kretprobe tcp_v4_connect | return code, elapsed time | connect_ret |
| `block_rq_issue` | tracepoint block/block_rq_issue | sector, bytes, nr_sector, rwbs | block_io |

Every program calls `reserve`, which reserves an 80 byte record, zeroes it,
stamps `bpf_ktime_get_ns`, fills PID, TID, and comm, and increments the per-CPU
counter. If the reserve fails it increments the drop slot and returns without
submitting.

## CO-RE relocation

Field accesses go through the `CORE_READ`, `CORE_READ_IDX`, and
`CORE_READ_ARRAY` macros in bpf/bpf_helpers.h. Each macro wraps the member
access in `__builtin_preserve_field_info`, so clang emits a BTF field
relocation. The loader rewrites the offset against the running kernel's BTF.
The actual load uses `bpf_probe_read_kernel`, which keeps the verifier happy on
kernels that predate direct pointer access.

The header bpf/vmlinux.h is a trimmed subset, not a generated full vmlinux.h.
It declares the structs the programs touch. That is sufficient because
relocations resolve by struct and field name.

## Maps

| Map | Type | Key | Value | Entries |
| --- | --- | --- | --- | --- |
| `events` | BPF_MAP_TYPE_RINGBUF | n/a | 80 byte records | 256 KiB default |
| `counts` | BPF_MAP_TYPE_PERCPU_ARRAY | u32 index | u64 | 8 (7 types + drops) |
| `proc_names` | BPF_MAP_TYPE_HASH | u32 pid | char[16] | 8192 |
| `connect_start` | BPF_MAP_TYPE_HASH | u64 pid_tgid | struct connect_info | 4096 |

`struct connect_info` holds the start timestamp, destination address, and port.
The kretprobe looks it up, computes latency, emits the event, and deletes the
entry. Entries whose kretprobe never fires are overwritten by the next connect
from the same task, which bounds the map without a separate sweeper.

`counts` indexes 0..6 by event type minus one and index 7 for drops. The loader
reads the drop slot as a per-CPU slice and sums it once per second.

## Ring buffer record

The layout is fixed at 80 bytes and matches internal/event/event.go. See
docs/API.md for the offset table.

## Loading and attaching

`internal/ebpf.Load` parses the ELF object and verifies that all seven programs
and four maps exist. `Attach` loads the collection with cilium/ebpf, attaches
the five tracepoints and two kprobes, then opens the ring buffer reader. The
object is not embedded in the binary: it is loaded from `object_path` so a
deployment can rebuild the object without rebuilding the agent.

## Build

    make bpf

The Makefile runs clang with `-target bpf -O2 -g -Wall -Werror`, strips DWARF
with llvm-strip when available, and writes bpf/argus_bpfel.o. On a host without
clang the build fails with a clear message. The Go build and all tests still
pass; `TestBPFObjectCompiles` skips.

## Verification gap

The release sandbox has no clang and runs as UID 1001, so the object was not
compiled and the programs were not attached. The C code follows the kernel
tracepoint and BTF layouts, but it has not been verified by the verifier in
this environment. On a suitable host, run:

    make bpf
    sudo bin/argus check
    sudo bin/argus top --source ebpf --duration 10s

If the verifier rejects a program, the error names the program and the
instruction. The most likely causes are a renamed kernel field (CO-RE
relocation failure) or a kprobe blocked by kernel lockdown.
