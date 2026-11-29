/* SPDX-License-Identifier: GPL-2.0 */
/* Per-process TCP signals: connect latency/failures, retransmits, sampled
 * smoothed RTT. Included from latscope.bpf.c after syscalls.bpf.c (reuses its
 * comms map and update_comm()).
 *
 * Attribution: most TCP events run in softirq, where `current` is whatever
 * task was interrupted. Sockets are therefore attributed only through the
 * owner map, which is written in process context (connect() via the
 * SYN_SENT transition, accept() via fexit/inet_csk_accept) and only for
 * tasks passing the filter. */

#define IPPROTO_TCP_NUM 6
#define RTT_SAMPLE_NS (100ULL * 1000 * 1000)

struct owner {
	__u32 tgid;
	char comm[TASK_COMM_LEN];
};

/* struct sock * -> owning process. */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 10240); /* overridden from Go */
	__type(key, __u64);
	__type(value, struct owner);
} owner SEC(".maps");

/* struct sock * -> SYN_SENT timestamp (ns). */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 10240); /* overridden from Go */
	__type(key, __u64);
	__type(value, __u64);
} connect_start SEC(".maps");

/* struct sock * -> last RTT sample timestamp (ns). */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 10240); /* overridden from Go */
	__type(key, __u64);
	__type(value, __u64);
} rtt_last SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_HASH);
	__uint(max_entries, 10240); /* overridden from Go */
	__type(key, __u32);
	__type(value, struct hist);
} tcp_connect_hist SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_HASH);
	__uint(max_entries, 10240); /* overridden from Go */
	__type(key, __u32);
	__type(value, struct hist);
} tcp_rtt_hist SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_HASH);
	__uint(max_entries, 10240); /* overridden from Go */
	__type(key, __u32);
	__type(value, __u64);
} tcp_retrans SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_HASH);
	__uint(max_entries, 10240); /* overridden from Go */
	__type(key, __u32);
	__type(value, __u64);
} tcp_connect_fail SEC(".maps");

/* True if no pid/comm/cgroup filter is set: only then are events on
 * sockets without an owner counted (under tgid 0). */
static __always_inline bool filter_empty(void)
{
	__u32 k = 0;
	struct filter *f = bpf_map_lookup_elem(&filter_cfg, &k);
	return f && !f->tgid && !f->comm_len && !f->cgroup_id;
}

/* Per-CPU counter increment, creating the entry if needed. */
static __always_inline void counter_inc(void *map, __u32 *key)
{
	__u64 *v = bpf_map_lookup_elem(map, key);
	if (v) {
		(*v)++;
		return;
	}
	__u64 one = 1;
	long err = bpf_map_update_elem(map, key, &one, BPF_NOEXIST);
	if (err == -LS_EEXIST) {
		v = bpf_map_lookup_elem(map, key);
		if (v)
			(*v)++;
	} else if (err) {
		count_drop(DROP_TCPHIST);
	}
}

/* Process context only: records the current task as owner of sk (and its
 * comm in the shared comms map, so TCP-only tgids get a comm too).
 * Caller has checked task_passes(). Returns false if the insert failed. */
static __always_inline bool register_owner(__u64 sk)
{
	struct owner o = {};
	o.tgid = (__u32)(bpf_get_current_pid_tgid() >> 32);
	bpf_get_current_comm(o.comm, sizeof(o.comm));
	if (bpf_map_update_elem(&owner, &sk, &o, BPF_ANY)) {
		count_drop(DROP_OWNER);
		return false;
	}
	/* Segments that arrived before accept() returned may have been sampled
	 * unattributed; let the next one be sampled for the owner right away. */
	bpf_map_delete_elem(&rtt_last, &sk);
	update_comm(o.tgid);
	return true;
}

static __always_inline void forget_sock(__u64 sk)
{
	bpf_map_delete_elem(&owner, &sk);
	bpf_map_delete_elem(&connect_start, &sk);
	bpf_map_delete_elem(&rtt_last, &sk);
}

SEC("tp/sock/inet_sock_set_state")
int handle_inet_sock_set_state(struct trace_event_raw_inet_sock_set_state *ctx)
{
	if (ctx->protocol != IPPROTO_TCP_NUM)
		return 0;
	__u64 sk = (__u64)ctx->skaddr;
	int oldstate = ctx->oldstate, newstate = ctx->newstate;

	if (newstate == TCP_SYN_SENT) {
		/* Runs inside connect(): current is the connecting task. */
		if (!task_passes() || !register_owner(sk))
			return 0;
		__u64 ts = bpf_ktime_get_ns();
		if (bpf_map_update_elem(&connect_start, &sk, &ts, BPF_ANY))
			count_drop(DROP_CONNECT);
		return 0;
	}

	if (oldstate == TCP_SYN_SENT) {
		struct owner *o = bpf_map_lookup_elem(&owner, &sk);
		if (o) {
			__u32 tgid = o->tgid;
			if (newstate == TCP_ESTABLISHED) {
				__u64 *ts = bpf_map_lookup_elem(&connect_start, &sk);
				if (ts) {
					__u64 now = bpf_ktime_get_ns();
					__u64 delta = now > *ts ? now - *ts : 0;
					hist_record(&tcp_connect_hist, &tgid, delta, DROP_TCPHIST);
				}
			} else if (newstate == TCP_CLOSE) {
				counter_inc(&tcp_connect_fail, &tgid);
			}
		}
		bpf_map_delete_elem(&connect_start, &sk);
	}

	if (newstate == TCP_CLOSE)
		forget_sock(sk);
	return 0;
}

/* Server side. Reads the return value with bpf_get_func_ret() instead of a
 * typed BPF_PROG argument list: inet_csk_accept() changed signature in 6.10
 * ((sk, arg) vs (sk, flags, err, kern)), and the return value's ctx slot
 * moves with the argument count. Needs kernel >= 5.17 (helper); on older
 * kernels the program fails to load and Go disables accept attribution. */
SEC("fexit/inet_csk_accept")
int handle_inet_csk_accept(__u64 *ctx)
{
	__u64 newsk = 0;
	if (bpf_get_func_ret(ctx, &newsk) || !newsk)
		return 0;
	/* Peer may have reset it already: its TCP_CLOSE cleanup has run, so an
	 * owner entry would only linger until LRU eviction. */
	struct sock *sk = (struct sock *)newsk;
	if (BPF_CORE_READ(sk, __sk_common.skc_state) == TCP_CLOSE)
		return 0;
	if (task_passes())
		register_owner(newsk);
	return 0;
}

/* Newer kernels (after v6.12) made tcp_retransmit_skb a standalone
 * TRACE_EVENT with an extra err field and removed the tcp_event_sk_skb event
 * class, so trace_event_raw_tcp_event_sk_skb no longer exists in their BTF.
 * This flavor (the ___new suffix is ignored by CO-RE) matches the new
 * trace_event_raw_tcp_retransmit_skb; only skaddr is read. */
struct trace_event_raw_tcp_retransmit_skb___new {
	const void *skaddr;
} __attribute__((preserve_access_index));

SEC("tp/tcp/tcp_retransmit_skb")
int handle_tcp_retransmit_skb(void *ctx)
{
	__u64 sk;
	/* BPF_CORE_READ, not a direct ctx load: clang merges the two branches
	 * into one ctx+off pointer, and the verifier rejects loads through a
	 * modified ctx pointer. */
	if (bpf_core_type_exists(struct trace_event_raw_tcp_event_sk_skb))
		sk = (__u64)BPF_CORE_READ((struct trace_event_raw_tcp_event_sk_skb *)ctx, skaddr);
	else
		sk = (__u64)BPF_CORE_READ((struct trace_event_raw_tcp_retransmit_skb___new *)ctx, skaddr);
	__u32 tgid = 0;
	struct owner *o = bpf_map_lookup_elem(&owner, &sk);
	if (o)
		tgid = o->tgid;
	else if (!filter_empty())
		return 0;
	counter_inc(&tcp_retrans, &tgid);
	return 0;
}

SEC("fentry/tcp_rcv_established")
int BPF_PROG(handle_tcp_rcv_established, struct sock *sk)
{
	__u64 key = (__u64)sk;
	__u32 tgid = 0;
	struct owner *o = bpf_map_lookup_elem(&owner, &key);
	if (o)
		tgid = o->tgid;
	else if (!filter_empty())
		return 0;

	/* At most one sample per socket per RTT_SAMPLE_NS. */
	__u64 now = bpf_ktime_get_ns();
	__u64 *last = bpf_map_lookup_elem(&rtt_last, &key);
	if (last && now - *last < RTT_SAMPLE_NS)
		return 0;
	if (bpf_map_update_elem(&rtt_last, &key, &now, BPF_ANY)) {
		count_drop(DROP_RTT);
		return 0;
	}

	struct tcp_sock *tp = (struct tcp_sock *)sk;
	__u32 srtt_us = BPF_CORE_READ(tp, srtt_us) >> 3;
	if (!srtt_us)
		return 0; /* no RTT measurement yet */
	hist_record(&tcp_rtt_hist, &tgid, (__u64)srtt_us * 1000, DROP_TCPHIST);
	return 0;
}
