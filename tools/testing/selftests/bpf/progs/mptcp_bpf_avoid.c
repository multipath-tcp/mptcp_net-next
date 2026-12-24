// SPDX-License-Identifier: GPL-2.0
/* Copyright (c) 2026, MPTCP. */

#include "mptcp_bpf.h"
#include <bpf/bpf_tracing.h>

extern bool mptcp_subflow_active(struct mptcp_subflow_context *subflow) __ksym;
extern void mptcp_subflow_set_avoid(struct mptcp_subflow_context *subflow,
				    u32 avoid) __ksym;

char _license[] SEC("license") = "GPL";

struct mptcp_avoid_storage {
	bool avoid_marked;
};

struct {
	__uint(type, BPF_MAP_TYPE_SK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, struct mptcp_avoid_storage);
} mptcp_avoid_map SEC(".maps");

SEC("struct_ops")
void BPF_PROG(mptcp_sched_avoid_init, struct mptcp_sock *msk)
{
	bpf_sk_storage_get(&mptcp_avoid_map, msk, 0,
			   BPF_LOCAL_STORAGE_GET_F_CREATE);
}

SEC("struct_ops")
void BPF_PROG(mptcp_sched_avoid_release, struct mptcp_sock *msk)
{
	bpf_sk_storage_delete(&mptcp_avoid_map, msk);
}

SEC("struct_ops")
int BPF_PROG(bpf_avoid_get_send, struct mptcp_sock *msk)
{
	struct mptcp_subflow_context *subflow;
	struct mptcp_avoid_storage *ptr;
	bool scheduled = false;

	ptr = bpf_sk_storage_get(&mptcp_avoid_map, msk, 0,
				 BPF_LOCAL_STORAGE_GET_F_CREATE);
	if (!ptr)
		return -1;

	bpf_for_each(mptcp_subflow, subflow, (struct sock *)msk) {
		/*
		 * ADDR_2 is the peer's additional endpoint (ID 1).
		 * Avoid it independently of iterator ordering.
		 */
		if (subflow->remote_id == 1 && !ptr->avoid_marked) {
			mptcp_subflow_set_avoid(subflow, 42);
			ptr->avoid_marked = true;
		}

		if (mptcp_subflow_active(subflow)) {
			mptcp_subflow_set_scheduled(subflow, true);
			scheduled = true;
		}
	}

	return scheduled ? 0 : -1;
}

SEC(".struct_ops.link")
struct mptcp_sched_ops avoid = {
	.init		= (void *)mptcp_sched_avoid_init,
	.release	= (void *)mptcp_sched_avoid_release,
	.get_send	= (void *)bpf_avoid_get_send,
	.name		= "bpf_avoid",
};
