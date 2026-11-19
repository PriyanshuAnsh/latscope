/* SPDX-License-Identifier: GPL-2.0 */
/* Per-process syscall latency: raw_syscalls enter/exit -> log2 histograms.
 * Included from latscope.bpf.c; relies on common.h. */

struct start_val {
	__u64 ts;
	__u32 id;
};

struct sys_key {
	__u32 tgid;
	__u32 id;
};

/* tid -> in-flight syscall. LRU: entries orphaned by exit()/kills evict. */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 10240); /* overridden from Go */
	__type(key, __u32);
	__type(value, struct start_val);
} start SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_HASH);
	__uint(max_entries, 10240); /* overridden from Go */
	__type(key, struct sys_key);
	__type(value, struct hist);
} sys_hist SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 10240); /* overridden from Go */
	__type(key, __u32);
	__type(value, char[TASK_COMM_LEN]);
} comms SEC(".maps");

static __always_inline bool syscall_allowed(long id)
{
	__u32 k = 0;
	struct filter *f = bpf_map_lookup_elem(&filter_cfg, &k);
	if (!f)
		return false;
	if (!f->allowlist_on)
		return true;
	if (id >= MAX_SYSCALL_ID)
		return false;
	__u32 idx = (__u32)id;
	__u8 *on = bpf_map_lookup_elem(&allow, &idx);
	return on && *on;
}

SEC("tp/raw_syscalls/sys_enter")
int handle_sys_enter(struct trace_event_raw_sys_enter *ctx)
{
	long id = ctx->id;
	if (id < 0)
		return 0;
	if (!syscall_allowed(id) || !task_passes())
		return 0;

	__u32 tid = (__u32)bpf_get_current_pid_tgid();
	struct start_val v = { .ts = bpf_ktime_get_ns(), .id = (__u32)id };
	if (bpf_map_update_elem(&start, &tid, &v, BPF_ANY))
		count_drop(DROP_START);
	return 0;
}

/* Records the current comm for tgid if missing or changed (exec). */
static __always_inline void update_comm(__u32 tgid)
{
	char comm[TASK_COMM_LEN] = {};
	bpf_get_current_comm(comm, sizeof(comm));
	__u64 *old = bpf_map_lookup_elem(&comms, &tgid);
	if (old) {
		__u64 *cur = (__u64 *)comm;
		if (old[0] == cur[0] && old[1] == cur[1])
			return;
	}
	if (bpf_map_update_elem(&comms, &tgid, comm, BPF_ANY))
		count_drop(DROP_COMM);
}

SEC("tp/raw_syscalls/sys_exit")
int handle_sys_exit(struct trace_event_raw_sys_exit *ctx)
{
	__u64 pid_tgid = bpf_get_current_pid_tgid();
	__u32 tid = (__u32)pid_tgid;
	struct start_val *s = bpf_map_lookup_elem(&start, &tid);
	if (!s)
		return 0;

	__u64 now = bpf_ktime_get_ns();
	__u64 delta = now > s->ts ? now - s->ts : 0;
	struct sys_key key = { .tgid = (__u32)(pid_tgid >> 32), .id = s->id };
	bpf_map_delete_elem(&start, &tid);

	hist_record(&sys_hist, &key, delta, DROP_HIST);
	update_comm(key.tgid);
	return 0;
}

SEC("tp/sched/sched_process_exit")
int handle_sched_exit(void *ctx)
{
	__u32 tid = (__u32)bpf_get_current_pid_tgid();
	bpf_map_delete_elem(&start, &tid);
	return 0;
}
