/* Copyright (c) 2026 Kristian Raymund A. Espedido
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
/*
 * argus eBPF programs. Tracepoints cover openat, execve, process exit, and
 * block I/O; kprobes on tcp_v4_connect and its return capture destination and
 * connect latency. Every event is written to a ring buffer; per-CPU counters
 * track event volume and ring buffer drops.
 */
#include "vmlinux.h"
#include "argus.h"
#include "bpf_helpers.h"

struct {
        __uint(type, BPF_MAP_TYPE_RINGBUF);
        __uint(max_entries, 256 * 1024);
        __uint(pinning, LIBBPF_PIN_BY_NAME);
} events SEC(".maps");

struct {
        __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
        __uint(max_entries, EVENT_TYPE_COUNT + 1);
        __type(key, __u32);
        __type(value, __u64);
} counts SEC(".maps");

struct {
        __uint(type, BPF_MAP_TYPE_HASH);
        __uint(max_entries, 8192);
        __type(key, __u32);
        __type(value, struct comm_value);
} proc_names SEC(".maps");

struct {
        __uint(type, BPF_MAP_TYPE_HASH);
        __uint(max_entries, 4096);
        __type(key, __u64);
        __type(value, struct connect_info);
} connect_start SEC(".maps");

static __always_inline void count_add(__u32 idx)
{
        __u64 *c = bpf_map_lookup_elem(&counts, &idx);

        if (c)
                __sync_fetch_and_add(c, 1);
}

static __always_inline struct event *reserve(__u8 type)
{
        struct event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);

        if (!e) {
                count_add(INDEX_DROPS);
                return 0;
        }
        __builtin_memset(e, 0, sizeof(*e));
        e->ts = bpf_ktime_get_ns();
        e->type = type;
        e->pid = (__u32)(bpf_get_current_pid_tgid() >> 32);
        e->tid = (__u32)bpf_get_current_pid_tgid();
        bpf_get_current_comm(&e->comm, sizeof(e->comm));
        count_add(type - 1);
        return e;
}

static __always_inline void submit(struct event *e)
{
        bpf_ringbuf_submit(e, 0);
}

static __always_inline void record_comm(__u32 pid, const char *comm)
{
        struct comm_value v;

        __builtin_memset(&v, 0, sizeof(v));
        __builtin_memcpy(v.comm, comm, COMM_LEN);
        bpf_map_update_elem(&proc_names, &pid, &v, BPF_ANY);
}

SEC("tracepoint/syscalls/sys_enter_openat")
int sys_enter_openat(struct trace_event_raw_sys_enter *ctx)
{
        struct event *e = reserve(EVENT_OPENAT);

        if (!e)
                return 0;
        e->ret = (__u32)ctx->args[2];
        e->bytes = 0;
        submit(e);
        return 0;
}

SEC("tracepoint/syscalls/sys_enter_execve")
int sys_enter_execve(struct trace_event_raw_sys_enter *ctx)
{
        struct event *e = reserve(EVENT_EXECVE);
        char fname[64];

        if (!e)
                return 0;
        __builtin_memset(fname, 0, sizeof(fname));
        if (bpf_probe_read_user_str(fname, sizeof(fname), (const void *)ctx->args[0]) > 0) {
                int base = 0;

                for (int i = 0; i < sizeof(fname) && fname[i]; i++) {
                        if (fname[i] == '/')
                                base = i + 1;
                }
                __builtin_memset(e->comm, 0, sizeof(e->comm));
                __builtin_memcpy(e->comm, fname + base, COMM_LEN - 1);
        }
        record_comm(e->pid, e->comm);
        submit(e);
        return 0;
}

SEC("tracepoint/syscalls/sys_exit_execve")
int sys_exit_execve(struct trace_event_raw_sys_exit *ctx)
{
        struct event *e = reserve(EVENT_EXECVE_EXIT);

        if (!e)
                return 0;
        e->ret = (__u32)ctx->ret;
        submit(e);
        return 0;
}

SEC("tracepoint/sched/sched_process_exit")
int sched_process_exit(struct trace_event_raw_sched_process_exit *ctx)
{
        struct event *e = reserve(EVENT_PROCESS_EXIT);

        if (!e)
                return 0;
        e->pid = (__u32)ctx->pid;
        __builtin_memcpy(e->comm, ctx->comm, sizeof(e->comm));
        record_comm(e->pid, e->comm);
        submit(e);
        return 0;
}

SEC("kprobe/tcp_v4_connect")
int tcp_v4_connect(struct pt_regs *ctx)
{
        struct sock *sk = (struct sock *)PT_REGS_PARM1(ctx);
        struct connect_info info = {0};
        __u64 pid_tgid = bpf_get_current_pid_tgid();
        struct event *e;

        info.start_ns = bpf_ktime_get_ns();
        info.daddr = CORE_READ(sk, __sk_common.skc_daddr);
        info.dport = bpf_ntohs(CORE_READ(sk, __sk_common.skc_dport));
        bpf_map_update_elem(&connect_start, &pid_tgid, &info, BPF_ANY);

        e = reserve(EVENT_CONNECT);
        if (!e)
                return 0;
        e->daddr = info.daddr;
        e->dport = info.dport;
        submit(e);
        return 0;
}

SEC("kretprobe/tcp_v4_connect")
int tcp_v4_connect_ret(struct pt_regs *ctx)
{
        __u64 pid_tgid = bpf_get_current_pid_tgid();
        struct connect_info *info = bpf_map_lookup_elem(&connect_start, &pid_tgid);
        struct event *e;
        __u64 latency;

        if (!info)
                return 0;
        latency = bpf_ktime_get_ns() - info->start_ns;
        e = reserve(EVENT_CONNECT_RET);
        if (!e) {
                bpf_map_delete_elem(&connect_start, &pid_tgid);
                return 0;
        }
        e->daddr = info->daddr;
        e->dport = info->dport;
        e->latency_us = (__u32)(latency / 1000);
        e->ret = (__u32)PT_REGS_RC(ctx);
        bpf_map_delete_elem(&connect_start, &pid_tgid);
        submit(e);
        return 0;
}

SEC("tracepoint/block/block_rq_issue")
int block_rq_issue(struct trace_event_raw_block_rq_issue *ctx)
{
        struct event *e = reserve(EVENT_BLOCK_IO);
        __u32 nr_sector;

        if (!e)
                return 0;
        e->sector = CORE_READ(ctx, sector);
        e->bytes = CORE_READ(ctx, bytes);
        if (!e->bytes) {
                nr_sector = CORE_READ(ctx, nr_sector);
                e->bytes = (__u64)nr_sector * 512;
        }
        e->op = (CORE_READ_IDX(ctx, rwbs, 0) == 'W') ? 1 : 0;
        submit(e);
        return 0;
}

LICENSE("GPL");
