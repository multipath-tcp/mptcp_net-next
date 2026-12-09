#!/bin/bash
# SPDX-License-Identifier: GPL-2.0

. "$(dirname "${0}")/mptcp_lib.sh"

mptcp_lib_check_mptcp

if ! mptcp_lib_kallsyms_has "mptcp_sendmsg_zerocopy_iter$"; then
	mptcp_lib_pr_skip "MPTCP MSG_ZEROCOPY support is not available"
	exit ${KSFT_SKIP}
fi

if "$(dirname "${0}")/msg_zerocopy" -4 -t 1 check &&
   ! "$(dirname "${0}")/msg_zerocopy" -4 -t 1 -z check; then
	mptcp_lib_fail_if_expected_feature "SO_ZEROCOPY on MPTCP sockets"
	mptcp_lib_pr_skip "SO_ZEROCOPY on MPTCP is not available"
	exit ${KSFT_SKIP}
fi

passed=0
failed=0

for fam in 4 6; do
	rc=0
	"$(dirname "${0}")/../msg_zerocopy.sh" "${fam}" mptcp -t 1 || rc=$?
	case "${rc}" in
	0)
		passed=1
		;;
	4)
		;;
	*)
		failed=1
		;;
	esac
done

if [[ "${failed}" == "1" ]]; then
	exit ${KSFT_FAIL}
fi
if [[ "${passed}" == "0" ]]; then
	exit ${KSFT_SKIP}
fi
exit ${KSFT_PASS}
