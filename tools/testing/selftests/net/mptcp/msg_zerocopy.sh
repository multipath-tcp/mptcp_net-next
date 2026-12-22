#!/bin/bash
# SPDX-License-Identifier: GPL-2.0

. "$(dirname "${0}")/mptcp_lib.sh"

mptcp_lib_check_mptcp
mptcp_lib_check_tools ip

if mptcp_lib_expect_all_features; then
	export MSG_ZEROCOPY_REQUIRE_SG_OFF=1
fi

cd "$(dirname "${0}")" || exit ${KSFT_FAIL}

ret=${KSFT_SKIP}

for fam in 4 6; do
	for proto in tcp mptcp; do
		msg="msg_zerocopy ${proto} IPv${fam}"
		rc=0
		../msg_zerocopy.sh "${fam}" "${proto}" -t 1 || rc=$?
		case "${rc}" in
		"${KSFT_PASS}")
			mptcp_lib_result_code "${KSFT_PASS}" "${msg}"
			[[ "${ret}" == "${KSFT_FAIL}" ]] || ret=${KSFT_PASS}
			;;
		"${KSFT_SKIP}")
			mptcp_lib_fail_if_expected_feature "${msg}"
			mptcp_lib_result_code "${KSFT_SKIP}" "${msg}"
			;;
		*)
			mptcp_lib_result_code "${KSFT_FAIL}" "${msg}"
			ret=${KSFT_FAIL}
			;;
		esac
	done
done

mptcp_lib_result_print_all_tap
exit ${ret}
