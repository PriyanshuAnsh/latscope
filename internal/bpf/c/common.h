/* SPDX-License-Identifier: GPL-2.0 */
/* Shared definitions for all latscope eBPF programs. */
#ifndef LATSCOPE_COMMON_H
#define LATSCOPE_COMMON_H

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

#define TASK_COMM_LEN 16
#define MAX_SYSCALL_ID 512
#define HIST_SLOTS 64
#define LS_EEXIST 17

/* Layout must match model.Hist (Go): read raw from per-CPU maps. 528 bytes,
 * larger than the 512-byte BPF stack: never build one on the stack. */
struct hist {
	__u64 buckets[HIST_SLOTS];
	__u64 count;
	__u64 sum_ns;
};

/* Zero/empty fields mean "any". */
struct filter {
	__u32 tgid;
	__u32 comm_len;
	char comm[TASK_COMM_LEN];
	__u64 cgroup_id;
	__u32 allowlist_on;
};

/* Indexes into the dropped map; Go maps them to map names. */
enum drop_idx {
	DROP_START,
	DROP_HIST,
	DROP_COMM,
	DROP_OWNER,
	DROP_CONNECT,
	DROP_RTT,
	DROP_TCPHIST,
	DROP_MAX = 8,
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct filter);
} filter_cfg SEC(".maps");

/* allow[id] != 0 => syscall id is traced (when filter.allowlist_on). */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, MAX_SYSCALL_ID);
	__type(key, __u32);
	__type(value, __u8);
} allow SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, DROP_MAX);
	__type(key, __u32);
	__type(value, __u64);
} dropped SEC(".maps");

/* Source for creating new hist entries without touching the stack. */
static const struct hist zero_hist = {};

static __always_inline void count_drop(__u32 idx)
{
	__u64 *v = bpf_map_lookup_elem(&dropped, &idx);
	if (v)
		__sync_fetch_and_add(v, 1);
}

/* True if the current task matches the tgid / cgroup / comm-prefix filter. */
static __always_inline bool task_passes(void)
{
	__u32 k = 0;
	struct filter *f = bpf_map_lookup_elem(&filter_cfg, &k);
	if (!f)
		return false;
	if (f->tgid && (__u32)(bpf_get_current_pid_tgid() >> 32) != f->tgid)
		return false;
	if (f->cgroup_id && bpf_get_current_cgroup_id() != f->cgroup_id)
		return false;
	if (f->comm_len) {
		char comm[TASK_COMM_LEN];
		bpf_get_current_comm(comm, sizeof(comm));
#pragma unroll
		for (int i = 0; i < TASK_COMM_LEN; i++) {
			if (i >= f->comm_len)
				break;
			if (comm[i] != f->comm[i])
				return false;
		}
	}
	return true;
}

/* floor(log2(ns)) in [0, 63]; 0 and 1 map to slot 0. */
static __always_inline __u32 log2_slot(__u64 v)
{
	__u32 r, shift;

	r = (v > 0xFFFFFFFFULL) << 5;
	v >>= r;
	shift = (v > 0xFFFF) << 4;
	v >>= shift;
	r |= shift;
	shift = (v > 0xFF) << 3;
	v >>= shift;
	r |= shift;
	shift = (v > 0xF) << 2;
	v >>= shift;
	r |= shift;
	shift = (v > 0x3) << 1;
	v >>= shift;
	r |= shift;
	r |= (__u32)(v >> 1);
	return r;
}

/* Adds one observation of delta ns to map[key], creating the entry from
 * zero_hist if needed. Failed inserts are counted under drop_idx. */
static __always_inline void hist_record(void *map, void *key, __u64 delta, __u32 drop_idx)
{
	struct hist *h = bpf_map_lookup_elem(map, key);
	if (!h) {
		long err = bpf_map_update_elem(map, key, &zero_hist, BPF_NOEXIST);
		if (err && err != -LS_EEXIST) {
			count_drop(drop_idx);
			return;
		}
		h = bpf_map_lookup_elem(map, key);
		if (!h)
			return;
	}
	/* Per-CPU value: plain increments, no atomics needed. */
	h->buckets[log2_slot(delta) & (HIST_SLOTS - 1)]++;
	h->count++;
	h->sum_ns += delta;
}

#endif /* LATSCOPE_COMMON_H */
