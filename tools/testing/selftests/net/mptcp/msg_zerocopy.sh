#!/bin/bash
# SPDX-License-Identifier: GPL-2.0

. "$(dirname "${0}")/mptcp_lib.sh"

mptcp_lib_check_mptcp
mptcp_lib_check_tools ip

cd "$(dirname "${0}")" || exit ${KSFT_FAIL}

ret=${KSFT_SKIP}

for fam in 4 6; do
	for proto in tcp mptcp; do
		rc=0
		../msg_zerocopy.sh "${fam}" "${proto}" -t 1 || rc=$?
		case "${rc}" in
		"${KSFT_PASS}")
			mptcp_lib_result_code "${KSFT_PASS}" "msg_zerocopy ${proto} IPv${fam}"
			[[ "${ret}" == "${KSFT_FAIL}" ]] || ret=${KSFT_PASS}
			;;
		"${KSFT_SKIP}")
			mptcp_lib_fail_if_expected_feature "MPTCP MSG_ZEROCOPY IPv${fam}"
			mptcp_lib_result_code "${KSFT_SKIP}" "msg_zerocopy ${proto} IPv${fam}"
			;;
		*)
			mptcp_lib_result_code "${KSFT_FAIL}" "msg_zerocopy ${proto} IPv${fam}"
			ret=${KSFT_FAIL}
			;;
		esac
	done
done

mptcp_lib_result_print_all_tap
exit ${ret}
