// SPDX-License-Identifier: (GPL-2.0-only OR BSD-3-Clause)
/*
 * J1939 socket option and metadata selftests.
 *
 * On top of the basic transport, cover the user-visible J1939 socket options
 * and addressing: the SO_J1939_FILTER PGN whitelist, the SO_J1939_SEND_PRIO
 * send priority seen in the CAN id (via a CAN_RAW peer, including the kernel's
 * default), unconnected sendto(2), a wrong-family bind rejection,
 * SO_J1939_ERRQUEUE TX-completion notifications, and set/getsockopt
 * round-trips of SO_J1939_SEND_PRIO, SO_J1939_PROMISC and SO_J1939_ERRQUEUE.
 *
 * Run by test_j1939_opts.sh, see j1939_tests.h.
 */
#include <errno.h>

#include "j1939_tests.h"

/* arbitrary addresses */
#define SA_TX			0x80
#define SA_RX			0x90
static_assert(SA_TX != SA_RX && SA_TX <= J1939_MAX_UNICAST_ADDR &&
	      SA_RX <= J1939_MAX_UNICAST_ADDR,
	      "SA_TX and SA_RX must be two different unicast addresses");

/* two different destination-specific PGNs, otherwise arbitrary */
#define PGN_A			0x0ab00
#define PGN_B			0x0cd00
static_assert(J1939_IS_PDU1(PGN_A) && J1939_IS_PDU1(PGN_B) && PGN_A != PGN_B,
	      "PGN_A and PGN_B must be two different PDU1 PGNs");
static_assert((PGN_A & UINT8_MAX) == 0 && (PGN_B & UINT8_MAX) == 0,
	      "the kernel rejects a PDU1 PGN whose PS byte is not 0");
static_assert(PGN_A <= J1939_PGN_MAX && PGN_B <= J1939_PGN_MAX,
	      "PGN_A and PGN_B must be valid PGNs");

/*
 * SO_J1939_SEND_PRIO values below this one need CAP_NET_ADMIN
 * (j1939_sk_setsockopt()).
 */
#define PRIO_MIN_UNPRIV		2

/* a valid priority that needs no privilege and differs from the default */
#define PRIO_SET		3
static_assert(PRIO_SET >= PRIO_MIN_UNPRIV && PRIO_SET <= J1939_ID_PRIO_MASK &&
	      PRIO_SET != J1939_PRIO_DEFAULT,
	      "PRIO_SET must be a valid, unprivileged, non-default priority");

/*
 * An arbitrary size that needs TP, so that the ACK ends a multi-frame
 * session.
 */
#define ERRQUEUE_MSG_SIZE	128
static_assert(ERRQUEUE_MSG_SIZE > J1939_SF_MAX_SIZE,
	      "ERRQUEUE_MSG_SIZE must need TP");
static_assert(ERRQUEUE_MSG_SIZE <= J1939_TP_MAX_SIZE,
	      "ERRQUEUE_MSG_SIZE must fit TP");

/*
 * Read the next CAN frame from a raw socket and return its J1939 priority, or
 * -1 on timeout or if it is not a J1939 data frame.
 */
static int raw_prio(int raw, int timeout_ms)
{
	struct can_frame frame;

	if (!recv_frame_ok(raw, &frame, timeout_ms) ||
	    !j1939_is_data_frame(frame.can_id))
		return -1;
	return j1939_id_prio(frame.can_id);
}

/*
 * Set an int J1939 sockopt, read it back, and return the value read, or -1 if
 * a call fails. errno is 0 if both calls succeed.
 */
static int sockopt_roundtrip(int s, int optname, int val)
{
	socklen_t len;
	bool set_ok;
	int got;

	errno = 0;
	set_ok = !setsockopt(s, SOL_CAN_J1939, optname, &val,
			     sizeof(val));
	if (!set_ok)
		return -1;
	len = sizeof(got);
	if (getsockopt(s, SOL_CAN_J1939, optname, &got, &len) < 0)
		return -1;
	return got;
}

FIXTURE(j1939_opts)
{
	int ifindex;
	int tx;
	int rx;
	int raw;
};

FIXTURE_SETUP(j1939_opts)
{
	self->tx = -1;
	self->rx = -1;
	self->raw = -1;

	J1939_SETUP_IFINDEX(self);

	J1939_SETUP_RAW(self, J1939_RAW_RCVBUF_DEFAULT);
}

FIXTURE_TEARDOWN(j1939_opts)
{
	if (self->tx >= 0)
		close(self->tx);
	if (self->rx >= 0)
		close(self->rx);
	if (self->raw >= 0)
		close(self->raw);
}

/* SO_J1939_FILTER whitelists PGN_A; PGN_A is received, PGN_B is dropped. */
TEST_F(j1939_opts, filter_pgn)
{
	struct j1939_filter filt = {
		.pgn = PGN_A,
		.pgn_mask = J1939_PGN_MAX,
	};
	struct sockaddr_can src = {};
	uint8_t tx_buf[CAN_MAX_DLEN];

	fill_pattern(tx_buf, sizeof(tx_buf));

	self->rx = j1939_open(self->ifindex, SA_RX, J1939_NO_PGN);
	ASSERT_GE(self->rx, 0);
	ASSERT_EQ(setsockopt(self->rx, SOL_CAN_J1939, SO_J1939_FILTER,
			     &filt, sizeof(filt)), 0)
		TH_LOG("SO_J1939_FILTER failed: %d", errno);

	self->tx = j1939_open(self->ifindex, SA_TX, J1939_NO_PGN);
	ASSERT_GE(self->tx, 0);

	/* PGN_A must pass the filter */
	ASSERT_TRUE(j1939_sendto_ok(self->tx, tx_buf, sizeof(tx_buf),
				    self->ifindex, J1939_NO_NAME, SA_RX, PGN_A))
		TH_LOG("sendto PGN_A failed: %d", errno);
	EXPECT_TRUE(recv_verify_ok(self->rx, tx_buf, sizeof(tx_buf),
				   J1939_RECV_TIMEOUT_MS))
		TH_LOG("PGN_A was not received despite matching filter");

	/*
	 * The filter must drop PGN_B. Send PGN_B, then PGN_A, and read PGN_A.
	 * A leaked PGN_B shows up before PGN_A, or during the recv_none_ok()
	 * wait after it.
	 */
	ASSERT_TRUE(j1939_sendto_ok(self->tx, tx_buf, sizeof(tx_buf),
				    self->ifindex, J1939_NO_NAME, SA_RX, PGN_B))
		TH_LOG("sendto PGN_B failed: %d", errno);
	ASSERT_TRUE(j1939_sendto_ok(self->tx, tx_buf, sizeof(tx_buf),
				    self->ifindex, J1939_NO_NAME, SA_RX, PGN_A))
		TH_LOG("sendto PGN_A failed: %d", errno);
	ASSERT_TRUE(recvfrom_verify_ok(self->rx, tx_buf, sizeof(tx_buf),
				       J1939_RECV_TIMEOUT_MS, &src))
		TH_LOG("PGN_A after PGN_B was not received");
	EXPECT_EQ(src.can_addr.j1939.pgn, filt.pgn)
		TH_LOG("PGN_B was received before PGN_A");
	EXPECT_TRUE(recv_none_ok(self->rx))
		TH_LOG("rx got another frame or an error after PGN_A");
}

/* Without SO_J1939_SEND_PRIO the kernel's default priority is used. */
TEST_F(j1939_opts, send_prio_default)
{
	uint8_t buf[CAN_MAX_DLEN] = {};

	self->tx = j1939_open(self->ifindex, SA_TX, J1939_NO_PGN);
	ASSERT_GE(self->tx, 0);

	ASSERT_TRUE(j1939_sendto_ok(self->tx, buf, sizeof(buf), self->ifindex,
				    J1939_NO_NAME, SA_RX, PGN_A));

	EXPECT_EQ(raw_prio(self->raw, J1939_RECV_TIMEOUT_MS),
		  J1939_PRIO_DEFAULT);
}

/* SO_J1939_SEND_PRIO changes the priority carried in the CAN id. */
TEST_F(j1939_opts, send_prio_set)
{
	uint8_t buf[CAN_MAX_DLEN] = {};
	int prio = PRIO_SET;

	self->tx = j1939_open(self->ifindex, SA_TX, J1939_NO_PGN);
	ASSERT_GE(self->tx, 0);
	ASSERT_EQ(setsockopt(self->tx, SOL_CAN_J1939, SO_J1939_SEND_PRIO,
			     &prio, sizeof(prio)), 0)
		TH_LOG("SO_J1939_SEND_PRIO failed: %d", errno);

	ASSERT_TRUE(j1939_sendto_ok(self->tx, buf, sizeof(buf), self->ifindex,
				    J1939_NO_NAME, SA_RX, PGN_A));

	EXPECT_EQ(raw_prio(self->raw, J1939_RECV_TIMEOUT_MS), PRIO_SET);
}

/* An unconnected socket can address a peer via sendto(2). */
TEST_F(j1939_opts, sendto_unconnected)
{
	uint8_t tx_buf[CAN_MAX_DLEN];

	fill_pattern(tx_buf, sizeof(tx_buf));

	self->rx = j1939_open(self->ifindex, SA_RX, PGN_A);
	ASSERT_GE(self->rx, 0);
	self->tx = j1939_open(self->ifindex, SA_TX, J1939_NO_PGN);
	ASSERT_GE(self->tx, 0);

	ASSERT_TRUE(j1939_sendto_ok(self->tx, tx_buf, sizeof(tx_buf),
				    self->ifindex, J1939_NO_NAME, SA_RX,
				    PGN_A));

	EXPECT_TRUE(recv_verify_ok(self->rx, tx_buf, sizeof(tx_buf),
				   J1939_RECV_TIMEOUT_MS));
}

/* A bind(2) with a wrong address family is rejected. */
TEST_F(j1939_opts, bind_wrong_family)
{
	struct sockaddr_can addr = {
		.can_family = AF_INET,
		.can_ifindex = self->ifindex,
	};
	int s;

	s = socket(PF_CAN, SOCK_DGRAM, CAN_J1939);
	ASSERT_GE(s, 0);
	EXPECT_LT(bind(s, (struct sockaddr *)&addr, sizeof(addr)), 0)
		TH_LOG("bind with AF_INET unexpectedly succeeded");
	EXPECT_EQ(errno, EINVAL);
	close(s);
}

/* SO_J1939_ERRQUEUE delivers TX completion notifications for a TP send. */
TEST_F(j1939_opts, errqueue_tx_completion)
{
	uint8_t tx_buf[ERRQUEUE_MSG_SIZE];

	fill_pattern(tx_buf, sizeof(tx_buf));

	self->tx = j1939_open(self->ifindex, SA_TX, J1939_NO_PGN);
	ASSERT_GE(self->tx, 0);

	ASSERT_TRUE(errqueue_enable_ack_ok(self->tx))
		TH_LOG("enabling the error queue failed: %d", errno);

	/* A receiver lets the TP session complete and be acknowledged. */
	self->rx = j1939_open(self->ifindex, SA_RX, PGN_A);
	ASSERT_GE(self->rx, 0);

	ASSERT_TRUE(j1939_sendto_ok(self->tx, tx_buf, sizeof(tx_buf),
				    self->ifindex, J1939_NO_NAME, SA_RX,
				    PGN_A));

	ASSERT_TRUE(recv_verify_ok(self->rx, tx_buf, sizeof(tx_buf),
				   J1939_RECV_TIMEOUT_MS));

	EXPECT_TRUE(errqueue_read_ack_ok(self->tx))
		TH_LOG("no SCM_TSTAMP_ACK TX completion on the error queue");
}

/* getsockopt(2) reads back SO_J1939_SEND_PRIO. */
TEST_F(j1939_opts, getsockopt_send_prio)
{
	self->tx = j1939_open(self->ifindex, SA_TX, J1939_NO_PGN);
	ASSERT_GE(self->tx, 0);
	EXPECT_EQ(sockopt_roundtrip(self->tx, SO_J1939_SEND_PRIO, PRIO_SET),
		  PRIO_SET)
		TH_LOG("SO_J1939_SEND_PRIO round-trip failed: %d", errno);
}

/* getsockopt(2) reads back the SO_J1939_PROMISC flag, set and cleared. */
TEST_F(j1939_opts, getsockopt_promisc)
{
	self->tx = j1939_open(self->ifindex, SA_TX, J1939_NO_PGN);
	ASSERT_GE(self->tx, 0);
	EXPECT_EQ(sockopt_roundtrip(self->tx, SO_J1939_PROMISC, 1), 1)
		TH_LOG("SO_J1939_PROMISC set round-trip failed: %d", errno);
	EXPECT_EQ(sockopt_roundtrip(self->tx, SO_J1939_PROMISC, 0), 0)
		TH_LOG("SO_J1939_PROMISC clear round-trip failed: %d", errno);
}

/* getsockopt(2) reads back the SO_J1939_ERRQUEUE flag, set and cleared. */
TEST_F(j1939_opts, getsockopt_errqueue)
{
	self->tx = j1939_open(self->ifindex, SA_TX, J1939_NO_PGN);
	ASSERT_GE(self->tx, 0);
	EXPECT_EQ(sockopt_roundtrip(self->tx, SO_J1939_ERRQUEUE, 1), 1)
		TH_LOG("SO_J1939_ERRQUEUE set round-trip failed: %d", errno);
	EXPECT_EQ(sockopt_roundtrip(self->tx, SO_J1939_ERRQUEUE, 0), 0)
		TH_LOG("SO_J1939_ERRQUEUE clear round-trip failed: %d", errno);
}

int main(int argc, char **argv)
{
	return j1939_test_main(argc, argv, J1939_NEEDS_RAW);
}
