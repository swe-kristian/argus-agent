/* Copyright (c) 2026 Kristian Raymund A. Espedido
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#ifndef __ARGUS_H__
#define __ARGUS_H__

#include <linux/types.h>

/* Must stay byte compatible with internal/event/event.go. */
#define EVENT_SIZE 80
#define COMM_LEN 16

enum event_type {
	EVENT_OPENAT = 1,
	EVENT_EXECVE,
	EVENT_EXECVE_EXIT,
	EVENT_PROCESS_EXIT,
	EVENT_CONNECT,
	EVENT_CONNECT_RET,
	EVENT_BLOCK_IO,
	EVENT_TYPE_COUNT,
};

/* Index of the drop counter inside the per-CPU counts array. */
#define INDEX_DROPS EVENT_TYPE_COUNT

struct event {
	__u64 ts;
	__u64 seq;
	__u32 pid;
	__u32 tid;
	__u32 daddr;
	__u32 dport;
	__u64 sector;
	__u64 bytes;
	__u32 latency_us;
	__u32 ret;
	__u8 type;
	__u8 op;
	__u8 pad[6];
	char comm[COMM_LEN];
} __attribute__((packed));

struct comm_value {
	char comm[COMM_LEN];
};

struct connect_info {
	__u64 start_ns;
	__u32 daddr;
	__u32 dport;
};

#endif /* __ARGUS_H__ */
