// SPDX-License-Identifier: GPL-2.0
/* Copyright (c) 2026, MPTCP. */

#include "mptcp_bpf.h"
#include <bpf/bpf_tracing.h>

extern bool mptcp_subflow_active(struct mptcp_subflow_context *subflow) __ksym;
extern void mptcp_subflow_set_avoid(struct mptcp_subflow_context *subflow,
				    bool avoid) __ksym;

char _license[] SEC("license") = "GPL";

SEC("struct_ops")
int BPF_PROG(bpf_avoid_get_send, struct mptcp_sock *msk)
{
	struct mptcp_subflow_context *subflow;
	bool scheduled = false;

	bpf_for_each(mptcp_subflow, subflow, (struct sock *)msk) {
		/*
		 * ADDR_2 is the peer's additional endpoint (ID 1).
		 * Avoid it independently of iterator ordering.
		 */
		if (subflow->remote_id == 1)
			mptcp_subflow_set_avoid(subflow, true);

		if (mptcp_subflow_active(subflow) && !subflow->avoid) {
			mptcp_subflow_set_scheduled(subflow, true);
			scheduled = true;
		}
	}

	return scheduled ? 0 : -1;
}

SEC(".struct_ops.link")
struct mptcp_sched_ops avoid = {
	.get_send	= (void *)bpf_avoid_get_send,
	.name		= "bpf_avoid",
};
