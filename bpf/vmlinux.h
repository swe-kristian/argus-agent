/* Copyright (c) 2026 Kristian Raymund A. Espedido
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
/*
 * Trimmed BTF-compatible type definitions for the argus eBPF programs.
 * This is not a generated full vmlinux.h. It declares only the structs the
 * programs touch, which is enough for BTF-based CO-RE field relocations
 * because the loader resolves fields by struct and field name against the
 * running kernel's BTF.
 */
#ifndef __ARGUS_VMLINUX_H__
#define __ARGUS_VMLINUX_H__

#include <linux/types.h>

typedef int pid_t;
typedef unsigned int dev_t;
typedef unsigned long sector_t;

struct task_struct {
	pid_t pid;
	pid_t tgid;
	char comm[16];
	struct files_struct *files;
};

struct fdtable {
	struct file **fd;
};

struct files_struct {
	struct fdtable *fdt;
};

struct file {
	struct inode *f_inode;
	struct socket *private_data;
};

struct socket {
	struct sock *sk;
};

struct sock_common {
	__u32 skc_daddr;
	__u16 skc_dport;
};

struct sock {
	struct sock_common __sk_common;
	struct socket *sk_socket;
};

struct trace_entry {
	unsigned short type;
	unsigned char flags;
	unsigned char preempt_count;
	int pid;
};

struct trace_event_raw_sys_enter {
	struct trace_entry ent;
	long id;
	unsigned long args[6];
};

struct trace_event_raw_sys_exit {
	struct trace_entry ent;
	long ret;
};

struct trace_event_raw_sched_process_exit {
	struct trace_entry ent;
	char comm[16];
	pid_t pid;
	int prio;
};

struct trace_event_raw_block_rq_issue {
	struct trace_entry ent;
	dev_t dev;
	sector_t sector;
	unsigned int nr_sector;
	unsigned int bytes;
	char rwbs[8];
	char comm[16];
};

/* x86-64 pt_regs, the context type passed to kprobes on this architecture. */
struct pt_regs {
	unsigned long r15;
	unsigned long r14;
	unsigned long r13;
	unsigned long r12;
	unsigned long rbp;
	unsigned long rbx;
	unsigned long r11;
	unsigned long r10;
	unsigned long r9;
	unsigned long r8;
	unsigned long rax;
	unsigned long rcx;
	unsigned long rdx;
	unsigned long rsi;
	unsigned long rdi;
	unsigned long orig_rax;
	unsigned long rip;
	unsigned long cs;
	unsigned long eflags;
	unsigned long rsp;
	unsigned long ss;
};

#endif /* __ARGUS_VMLINUX_H__ */
