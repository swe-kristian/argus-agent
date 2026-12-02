/* Copyright (c) 2026 Kristian Raymund A. Espedido
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
/*
 * Minimal BPF helper declarations and map macros. The full libbpf header set
 * is not required to build this object; only the helpers listed here are used.
 */
#ifndef __ARGUS_BPF_HELPERS_H__
#define __ARGUS_BPF_HELPERS_H__

#include <linux/bpf.h>
#include <linux/types.h>

#define SEC(name) __attribute__((section(name), used))
#define LICENSE(x) char _license[] SEC("license") = x

#define __uint(name, val) int (*name)[val]
#define __type(name, val) val (*name)[]
#ifndef __always_inline
#define __always_inline __attribute__((always_inline))
#endif

#ifndef LIBBPF_PIN_BY_NAME
#define LIBBPF_PIN_BY_NAME 2
#endif

static void *(*bpf_map_lookup_elem)(void *map, const void *key) = (void *)BPF_FUNC_map_lookup_elem;
static long (*bpf_map_update_elem)(void *map, const void *key, const void *value, __u64 flags) = (void *)BPF_FUNC_map_update_elem;
static long (*bpf_map_delete_elem)(void *map, const void *key) = (void *)BPF_FUNC_map_delete_elem;
static long (*bpf_probe_read_kernel)(void *dst, __u32 size, const void *unsafe_ptr) = (void *)BPF_FUNC_probe_read_kernel;
static long (*bpf_probe_read_user_str)(void *dst, __u32 size, const void *unsafe_ptr) = (void *)BPF_FUNC_probe_read_user_str;
static __u64 (*bpf_ktime_get_ns)(void) = (void *)BPF_FUNC_ktime_get_ns;
static __u64 (*bpf_get_current_pid_tgid)(void) = (void *)BPF_FUNC_get_current_pid_tgid;
static long (*bpf_get_current_comm)(void *buf, __u32 size) = (void *)BPF_FUNC_get_current_comm;
static void *(*bpf_ringbuf_reserve)(void *ringbuf, __u64 size, __u64 flags) = (void *)BPF_FUNC_ringbuf_reserve;
static void (*bpf_ringbuf_submit)(void *data, __u64 flags) = (void *)BPF_FUNC_ringbuf_submit;

#if __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
#define bpf_ntohs(x) __builtin_bswap16(x)
#else
#define bpf_ntohs(x) (x)
#endif

/*
 * CO-RE field read. Wrapping the member access in __builtin_preserve_field_info
 * makes clang emit a BTF field relocation, so libbpf or cilium/ebpf can rewrite
 * the offset for the running kernel. The actual load goes through
 * bpf_probe_read_kernel to keep the verifier happy on older kernels.
 */
#define CORE_READ(src, field) ({                                                        \
        __typeof__((src)->field) __v;                                                   \
        bpf_probe_read_kernel(&__v, sizeof(__v), (void *)(src) +                        \
                              __builtin_offsetof(__typeof__(*(src)), field));   \
        __v;                                                                            \
})

/* Same as CORE_READ but for an array element such as rwbs[0]. */
#define CORE_READ_IDX(src, field, idx) ({                                               \
        __typeof__((src)->field[idx]) __v;                                              \
        bpf_probe_read_kernel(&__v, sizeof(__v), (void *)(src) +                        \
                              __builtin_offsetof(__typeof__(*(src)), field) +           \
                              sizeof(__v) * (idx));                                     \
        __v;                                                                            \
})

/* Copies a whole array field such as comm[16] into dst. */
#define CORE_READ_ARRAY(dst, src, field) ({                                             \
        bpf_probe_read_kernel(dst, sizeof((src)->field), (void *)(src) +                \
                              __builtin_offsetof(__typeof__(*(src)), field));   \
})

#define PT_REGS_PARM1(x) ((x)->rdi)
#define PT_REGS_RC(x) ((x)->rax)

#endif /* __ARGUS_BPF_HELPERS_H__ */
