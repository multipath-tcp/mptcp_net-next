// SPDX-License-Identifier: GPL-2.0
/*
 * Test SOF_TIMESTAMPING_BIND_CLOCKID: the software timestamps of a socket
 * bound to a clock ID are in that clock, CLOCK_REALTIME or CLOCK_AUXn.
 *
 * An AUX clock is enabled for the test and set AUX_OFFSET_SEC ahead of
 * CLOCK_REALTIME, so a timestamp taken from the wrong clock is far off.
 * Every timestamp is bracketed by reads of the clock it has to be in.
 *
 * The CLK_LEGACY variants run the same checks on sockets that are not bound.
 * They need neither the feature nor root (unshare -Urn works) and control the
 * test itself. The other variants are skipped if the kernel lacks the
 * feature, and those using an AUX clock if none can be enabled (needs root
 * and CONFIG_POSIX_AUX_CLOCKS). A test killed by a signal leaves its AUX
 * clock enabled: echo 0 > /sys/kernel/time/aux_clocks/N/aux_clock_enable
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <sched.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include <net/if.h>
#include <netinet/in.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/un.h>

#include <linux/errqueue.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <linux/net_tstamp.h>
#include <linux/netlink.h>
#include <linux/sockios.h>

#include "kselftest_harness.h"

#ifndef IPPROTO_MPTCP
#define IPPROTO_MPTCP	262
#endif
#ifndef CLOCK_AUX
#define CLOCK_AUX	16
#endif
#ifndef MAX_AUX_CLOCKS
#define MAX_AUX_CLOCKS	8
#endif

#define NSEC_PER_SEC	1000000000LL
#define AUX_OFFSET_SEC	86400LL			/* AUX offset vs CLOCK_REALTIME */
#define TS_SLACK_NS	(5 * 1000 * 1000LL)	/* bracket tolerance */
#define WAIT_MS		2000
#define MAGIC		"bind-clockid-test"

#define SOF_RX	(SOF_TIMESTAMPING_RX_SOFTWARE | SOF_TIMESTAMPING_SOFTWARE)
#define SOF_TX	(SOF_TIMESTAMPING_TX_SOFTWARE | SOF_TIMESTAMPING_SOFTWARE)

enum clock_mode {
	CLK_LEGACY,	/* not bound: CLOCK_REALTIME stamped by netstamp, the control case */
	CLK_REALTIME,	/* bound to CLOCK_REALTIME */
	CLK_AUX,	/* bound to an AUX clock set ahead of CLOCK_REALTIME */
};

enum proto {
	P_UDP,
	P_TCP,
	P_MPTCP,
};

struct clk_ctx {
	enum clock_mode mode;
	clockid_t clkid;	/* the clock the timestamps must be in */
	int aux_idx;		/* enabled AUX clock, -1 if none */
};

struct conn {
	int lst;	/* TCP listener */
	int cli;	/* sending side */
	int srv;	/* receiving side: bound UDP socket or accepted TCP socket */
};

struct conn_cfg {
	const struct clk_ctx *srv_clk;	/* timestamping of the receiving side */
	unsigned int srv_flags;		/* 0: none */
	bool srv_on_listener;		/* TCP: set before listen() so accept() inherits it */
	bool srv_tsns;			/* SO_TIMESTAMPNS on the receiving side too */
	const struct clk_ctx *cli_clk;	/* timestamping of the sending side */
	unsigned int cli_flags;
};

struct rx {
	ssize_t len;
	bool magic;	/* payload carries MAGIC */
	bool has_ts;	/* SCM_TIMESTAMPING with a software timestamp */
	int64_t ts;
	bool has_tsns;	/* SCM_TIMESTAMPNS */
	int64_t tsns;
	int ee_info;	/* tstamp type of the extended error, -1 if none */
};

static int64_t ts_ns(const struct __kernel_timespec *ts)
{
	return (int64_t)ts->tv_sec * NSEC_PER_SEC + ts->tv_nsec;
}

static int64_t clk_now(struct __test_metadata *_metadata, clockid_t clk)
{
	struct timespec ts;

	ASSERT_EQ(clock_gettime(clk, &ts), 0) {
		TH_LOG("clock_gettime(%d): %s", clk, strerror(errno));
	}

	return (int64_t)ts.tv_sec * NSEC_PER_SEC + ts.tv_nsec;
}

#define AUX_SYSFS "/sys/kernel/time/aux_clocks/%d/aux_clock_enable"

static int aux_state(int idx)	/* 1 enabled, 0 disabled, -errno */
{
	char path[96], c;
	int fd, n;

	snprintf(path, sizeof(path), AUX_SYSFS, idx);
	fd = open(path, O_RDONLY);
	if (fd < 0)
		return -errno;
	n = read(fd, &c, 1);
	close(fd);

	return n == 1 ? c == '1' : -EIO;
}

static int aux_set_enabled(int idx, bool enable)
{
	char path[96];
	int fd, n, err;

	snprintf(path, sizeof(path), AUX_SYSFS, idx);
	fd = open(path, O_WRONLY);
	if (fd < 0)
		return -errno;
	n = write(fd, enable ? "1" : "0", 1);
	err = errno;
	close(fd);

	return n == 1 ? 0 : -err;
}

static int aux_settime(int idx)
{
	struct timespec ts;

	clock_gettime(CLOCK_REALTIME, &ts);
	ts.tv_sec += AUX_OFFSET_SEC;

	return clock_settime(CLOCK_AUX + idx, &ts) ? -errno : 0;
}

/* The first AUX clock that is not in use, -errno if there is none or no AUX support. */
static int aux_find_free(void)
{
	int i, ret;

	for (i = 0; i < MAX_AUX_CLOCKS; i++) {
		ret = aux_state(i);
		if (ret < 0)
			return ret;
		if (!ret)
			return i;
	}

	return -EBUSY;
}

static int aux_acquire(int *idx)
{
	int i, ret;

	i = aux_find_free();
	if (i < 0)
		return i;

	ret = aux_set_enabled(i, true);
	if (ret)
		return ret;

	ret = aux_settime(i);
	if (ret) {
		aux_set_enabled(i, false);
		return ret;
	}
	*idx = i;

	return 0;
}

/*
 * 0 if sockets can be bound to a clock, else -errno of trying: -EINVAL if the
 * kernel does not know the flag, -EOPNOTSUPP if it has no counter to stamp from.
 */
static int bind_probe(void)
{
	struct so_timestamping_clockid so = {
		.flags = SOF_RX | SOF_TIMESTAMPING_BIND_CLOCKID,
		.bind_clockid = CLOCK_REALTIME,
	};
	int fd, ret = 0;

	fd = socket(AF_INET, SOCK_DGRAM, 0);
	if (fd < 0)
		return -errno;
	if (setsockopt(fd, SOL_SOCKET, SO_TIMESTAMPING_NEW, &so, sizeof(so)))
		ret = -errno;
	close(fd);

	return ret;
}

/* 0, or the -errno of bind_probe() or of enabling the AUX clock */
static int clk_acquire(struct clk_ctx *c, enum clock_mode mode)
{
	int ret;

	c->mode = mode;
	c->clkid = CLOCK_REALTIME;
	c->aux_idx = -1;

	if (mode == CLK_LEGACY)
		return 0;
	ret = bind_probe();
	if (ret)
		return ret;
	if (mode == CLK_REALTIME)
		return 0;

	ret = aux_acquire(&c->aux_idx);
	if (ret)
		return ret;
	c->clkid = CLOCK_AUX + c->aux_idx;

	return 0;
}

static void clk_release(struct clk_ctx *c)
{
	if (c->aux_idx >= 0)
		aux_set_enabled(c->aux_idx, false);
	c->aux_idx = -1;
}

static const char *clk_skip_reason(int err)
{
	static char buf[128];

	if (err == -EINVAL)
		return "kernel lacks SOF_TIMESTAMPING_BIND_CLOCKID";
	if (err == -EOPNOTSUPP)
		return "the clocksource has no counter to take the timestamps from";
	snprintf(buf, sizeof(buf), "no usable clock: %s", strerror(-err));

	return buf;
}

static int netns_lo_up(void)
{
	struct ifreq ifr = { .ifr_name = "lo" };
	int fd, ret = 0;

	if (unshare(CLONE_NEWNET))
		return -errno;

	fd = socket(AF_INET, SOCK_DGRAM, 0);
	if (fd < 0)
		return -errno;
	if (ioctl(fd, SIOCGIFFLAGS, &ifr)) {
		ret = -errno;
	} else {
		ifr.ifr_flags |= IFF_UP;
		if (ioctl(fd, SIOCSIFFLAGS, &ifr))
			ret = -errno;
	}
	close(fd);

	return ret;
}

/* IPv6 loopback is not ready right after the device came up. */
static int wait_ipv6_lo(void)
{
	struct sockaddr_in6 sin6 = { .sin6_family = AF_INET6, .sin6_addr = IN6ADDR_LOOPBACK_INIT };
	int i, fd, ret = 0;

	for (i = 0; i < 100; i++) {
		fd = socket(AF_INET6, SOCK_DGRAM, 0);
		if (fd < 0)
			return -errno;
		if (!bind(fd, (struct sockaddr *)&sin6, sizeof(sin6))) {
			close(fd);
			return 0;
		}
		ret = -errno;
		close(fd);
		usleep(10000);
	}

	return ret;
}

static int set_bound(int fd, unsigned int flags, clockid_t clkid)
{
	struct so_timestamping_clockid so = {
		.flags = flags | SOF_TIMESTAMPING_BIND_CLOCKID,
		.bind_clockid = clkid,
	};

	return setsockopt(fd, SOL_SOCKET, SO_TIMESTAMPING_NEW, &so, sizeof(so)) ? -errno : 0;
}

static int set_unbound(int fd, unsigned int flags)
{
	return setsockopt(fd, SOL_SOCKET, SO_TIMESTAMPING_NEW, &flags, sizeof(flags)) ? -errno : 0;
}

/* Set @flags on @fd, bound to c->clkid unless the control case (not bound) is tested. */
static int apply_ts(int fd, const struct clk_ctx *c, unsigned int flags)
{
	int ret;

	if (c->mode == CLK_LEGACY)
		ret = set_unbound(fd, flags);
	else
		ret = set_bound(fd, flags, c->clkid);

	/* netstamp enables its static key from a work item */
	if (!ret && c->mode == CLK_LEGACY && (flags & SOF_TIMESTAMPING_RX_SOFTWARE))
		usleep(100000);

	return ret;
}

/* SO_TIMESTAMPNS asks for receive timestamps, in the bound clock if @fd is bound. */
static int set_tsns(int fd, const struct clk_ctx *c)
{
	int one = 1;

	if (setsockopt(fd, SOL_SOCKET, SO_TIMESTAMPNS_NEW, &one, sizeof(one)))
		return -errno;
	if (c && c->mode == CLK_LEGACY)
		usleep(100000);

	return 0;
}

static socklen_t lo_addr(int family, struct sockaddr_storage *ss, unsigned short port)
{
	struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *)ss;
	struct sockaddr_in *sin = (struct sockaddr_in *)ss;

	memset(ss, 0, sizeof(*ss));

	if (family == AF_INET) {
		sin->sin_family = AF_INET;
		sin->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
		sin->sin_port = htons(port);
		return sizeof(*sin);
	}

	sin6->sin6_family = AF_INET6;
	sin6->sin6_addr = in6addr_loopback;
	sin6->sin6_port = htons(port);
	return sizeof(*sin6);
}

static int sock_open(int family, int proto)
{
	switch (proto) {
	case P_UDP:
		return socket(family, SOCK_DGRAM, 0);
	case P_TCP:
		return socket(family, SOCK_STREAM, 0);
	default:
		return socket(family, SOCK_STREAM, IPPROTO_MPTCP);
	}
}

static void conn_init(struct conn *c)
{
	c->lst = -1;
	c->cli = -1;
	c->srv = -1;
}

static void conn_close(struct conn *c)
{
	if (c->lst >= 0)
		close(c->lst);
	if (c->cli >= 0)
		close(c->cli);
	if (c->srv >= 0)
		close(c->srv);
	conn_init(c);
}

static void conn_open(struct __test_metadata *_metadata, struct conn *c,
		      int family, int proto, const struct conn_cfg *cfg)
{
	struct sockaddr_storage addr;
	struct pollfd pfd;
	socklen_t alen;
	int fd, ret;

	conn_init(c);

	alen = lo_addr(family, &addr, 0);
	fd = sock_open(family, proto);
	ASSERT_GE(fd, 0) {
		TH_LOG("socket: %s", strerror(errno));
	}
	ASSERT_EQ(bind(fd, (struct sockaddr *)&addr, alen), 0);
	alen = sizeof(addr);
	ASSERT_EQ(getsockname(fd, (struct sockaddr *)&addr, &alen), 0);

	if (proto == P_UDP)
		c->srv = fd;
	else
		c->lst = fd;

	if (cfg->srv_flags && (proto == P_UDP || cfg->srv_on_listener)) {
		ret = apply_ts(fd, cfg->srv_clk, cfg->srv_flags);
		ASSERT_EQ(ret, 0) {
			TH_LOG("SO_TIMESTAMPING on the receiver: %s", strerror(-ret));
		}
		if (cfg->srv_tsns) {
			ret = set_tsns(fd, cfg->srv_clk);
			ASSERT_EQ(ret, 0) {
				TH_LOG("SO_TIMESTAMPNS on the receiver: %s", strerror(-ret));
			}
		}
	}
	if (proto != P_UDP)
		ASSERT_EQ(listen(c->lst, 16), 0);

	c->cli = sock_open(family, proto);
	ASSERT_GE(c->cli, 0);
	ASSERT_EQ(connect(c->cli, (struct sockaddr *)&addr, alen), 0) {
		TH_LOG("connect: %s", strerror(errno));
	}

	if (proto != P_UDP) {
		pfd.fd = c->lst;
		pfd.events = POLLIN;
		ASSERT_EQ(poll(&pfd, 1, WAIT_MS), 1);
		c->srv = accept(c->lst, NULL, NULL);
		ASSERT_GE(c->srv, 0);

		if (cfg->srv_flags && !cfg->srv_on_listener) {
			ret = apply_ts(c->srv, cfg->srv_clk, cfg->srv_flags);
			ASSERT_EQ(ret, 0) {
				TH_LOG("SO_TIMESTAMPING after accept: %s", strerror(-ret));
			}
			if (cfg->srv_tsns)
				ASSERT_EQ(set_tsns(c->srv, cfg->srv_clk), 0);
		}
	}

	if (cfg->cli_flags) {
		ret = apply_ts(c->cli, cfg->cli_clk, cfg->cli_flags);
		ASSERT_EQ(ret, 0) {
			TH_LOG("SO_TIMESTAMPING on the sender: %s", strerror(-ret));
		}
	}
}

static void send_msg(struct __test_metadata *_metadata, int fd, int seq)
{
	char buf[64];
	int len;

	len = snprintf(buf, sizeof(buf), "%s-%d", MAGIC, seq);
	ASSERT_EQ(send(fd, buf, len, 0), len) {
		TH_LOG("send: %s", strerror(errno));
	}
}

/*
 * Receive one message, or from the error queue, and parse its cmsgs.
 * 0, or -ETIMEDOUT if nothing arrived within @wait_ms.
 */
static int recv_msg(struct __test_metadata *_metadata, int fd, int flags,
		    int wait_ms, struct rx *r)
{
	char buf[512], ctrl[512];
	struct iovec iov = { .iov_base = buf, .iov_len = sizeof(buf) };
	struct msghdr msg = {
		.msg_iov = &iov,
		.msg_iovlen = 1,
		.msg_control = ctrl,
		.msg_controllen = sizeof(ctrl),
	};
	struct pollfd pfd = { .fd = fd, .events = POLLIN };
	struct cmsghdr *cm;
	ssize_t n;

	memset(r, 0, sizeof(*r));
	r->ee_info = -1;

	if (poll(&pfd, 1, wait_ms) != 1)
		return -ETIMEDOUT;
	if (((flags & MSG_ERRQUEUE) && !(pfd.revents & POLLERR)) ||
	    (!(flags & MSG_ERRQUEUE) && !(pfd.revents & POLLIN)))
		return -ETIMEDOUT;

	n = recvmsg(fd, &msg, flags | MSG_DONTWAIT);
	ASSERT_GE(n, 0) {
		TH_LOG("recvmsg: %s", strerror(errno));
	}
	r->len = n;
	r->magic = !!memmem(buf, n, MAGIC, strlen(MAGIC));

	for (cm = CMSG_FIRSTHDR(&msg); cm; cm = CMSG_NXTHDR(&msg, cm)) {
		if (cm->cmsg_level == SOL_SOCKET && cm->cmsg_type == SO_TIMESTAMPING_NEW) {
			const struct scm_timestamping64 *tss = (void *)CMSG_DATA(cm);

			if (tss->ts[0].tv_sec || tss->ts[0].tv_nsec) {
				r->has_ts = true;
				r->ts = ts_ns(&tss->ts[0]);
			}
		} else if (cm->cmsg_level == SOL_SOCKET && cm->cmsg_type == SO_TIMESTAMPNS_NEW) {
			r->has_tsns = true;
			r->tsns = ts_ns((const struct __kernel_timespec *)CMSG_DATA(cm));
		} else if ((cm->cmsg_level == SOL_IP && cm->cmsg_type == IP_RECVERR) ||
			   (cm->cmsg_level == SOL_IPV6 && cm->cmsg_type == IPV6_RECVERR)) {
			const struct sock_extended_err *ee = (void *)CMSG_DATA(cm);

			if (ee->ee_origin == SO_EE_ORIGIN_TIMESTAMPING)
				r->ee_info = ee->ee_info;
		}
	}

	return 0;
}

/* @ts, taken from the clock of @c, has to lie between the reads @before and @after of it. */
static void check_ts(struct __test_metadata *_metadata, const struct clk_ctx *c,
		     int64_t ts, int64_t before, int64_t after)
{
	EXPECT_GE(ts, before - TS_SLACK_NS) {
		TH_LOG("timestamp %lld ns before the packet was sent, clock %d",
		       (long long)(before - ts), c->clkid);
	}
	EXPECT_LE(ts, after + TS_SLACK_NS) {
		TH_LOG("timestamp %lld ns after the packet was received, clock %d",
		       (long long)(ts - after), c->clkid);
	}
}

/* Send one message and expect its software timestamp in the clock of @c. */
static void xfer_check(struct __test_metadata *_metadata, const struct clk_ctx *c,
		       struct conn *cn, int seq)
{
	int64_t before, after;
	struct rx r;

	before = clk_now(_metadata, c->clkid);
	send_msg(_metadata, cn->cli, seq);
	ASSERT_EQ(recv_msg(_metadata, cn->srv, 0, WAIT_MS, &r), 0) {
		TH_LOG("no message received");
	}
	after = clk_now(_metadata, c->clkid);

	ASSERT_TRUE(r.has_ts) {
		TH_LOG("message without a software timestamp");
	}
	check_ts(_metadata, c, r.ts, before, after);
}

static int kmsg_open(void)
{
	int fd = open("/dev/kmsg", O_RDONLY | O_NONBLOCK);

	if (fd >= 0)
		lseek(fd, 0, SEEK_END);

	return fd;
}

/* The test fails if the kernel logged a warning or an oops since kmsg_open(). */
static void kmsg_check(struct __test_metadata *_metadata, int fd)
{
	char rec[2048];
	ssize_t n;

	if (fd < 0)
		return;

	for (;;) {
		n = read(fd, rec, sizeof(rec) - 1);
		if (n < 0 && errno == EPIPE)
			continue;
		if (n < 0)
			break;
		rec[n] = 0;
		EXPECT_FALSE(strstr(rec, "WARNING:") || strstr(rec, "BUG:") ||
			     strstr(rec, "UBSAN:")) {
			TH_LOG("kernel log: %s", rec);
		}
	}
	close(fd);
}

/* ------------------------------------------------------------------ */
/* Option handling: no traffic */

FIXTURE(api)
{
	struct clk_ctx aux;
};

FIXTURE_SETUP(api)
{
	int ret;

	self->aux.aux_idx = -1;

	ret = netns_lo_up();
	if (ret)
		SKIP(return, "no network namespace: %s", strerror(-ret));
	ret = bind_probe();
	if (ret)
		SKIP(return, "%s", clk_skip_reason(ret));
}

FIXTURE_TEARDOWN(api)
{
	clk_release(&self->aux);
}

static void api_get(struct __test_metadata *_metadata, int fd, int *flags, int *clkid,
		    socklen_t buflen, socklen_t *retlen)
{
	struct so_timestamping_clockid so;
	socklen_t len = buflen;

	memset(&so, 0xff, sizeof(so));
	ASSERT_EQ(getsockopt(fd, SOL_SOCKET, SO_TIMESTAMPING_NEW, &so, &len), 0);
	*retlen = len;
	*flags = so.flags;
	*clkid = so.bind_clockid;
}

TEST_F(api, roundtrip)
{
	const unsigned int flags = SOF_RX | SOF_TIMESTAMPING_BIND_CLOCKID;
	int fd, flags_got, clkid_got;
	socklen_t len;

	fd = socket(AF_INET, SOCK_DGRAM, 0);
	ASSERT_GE(fd, 0);

	ASSERT_EQ(set_bound(fd, SOF_RX, CLOCK_REALTIME), 0);

	api_get(_metadata, fd, &flags_got, &clkid_got,
		sizeof(struct so_timestamping_clockid), &len);
	EXPECT_EQ(len, sizeof(struct so_timestamping_clockid));
	EXPECT_EQ(flags_got, flags);
	EXPECT_EQ(clkid_got, CLOCK_REALTIME);

	/* a shorter buffer gets the shorter structure, which has no clock ID */
	api_get(_metadata, fd, &flags_got, &clkid_got, sizeof(struct so_timestamping), &len);
	EXPECT_EQ(len, sizeof(struct so_timestamping));
	EXPECT_EQ(flags_got, flags);
	api_get(_metadata, fd, &flags_got, &clkid_got, sizeof(int), &len);
	EXPECT_EQ(len, sizeof(int));
	EXPECT_EQ(flags_got, flags);

	/* not bound any more: the clock ID is not returned */
	ASSERT_EQ(set_unbound(fd, SOF_RX), 0);
	api_get(_metadata, fd, &flags_got, &clkid_got,
		sizeof(struct so_timestamping_clockid), &len);
	EXPECT_EQ(len, sizeof(struct so_timestamping));
	EXPECT_EQ(flags_got, SOF_RX);

	close(fd);
}

TEST_F(api, roundtrip_aux)
{
	int fd, flags_got, clkid_got, ret;
	socklen_t len;

	ret = clk_acquire(&self->aux, CLK_AUX);
	if (ret)
		SKIP(return, "%s", clk_skip_reason(ret));

	fd = socket(AF_INET6, SOCK_STREAM, 0);
	if (fd < 0)
		SKIP(return, "no IPv6");
	ASSERT_EQ(set_bound(fd, SOF_TX, self->aux.clkid), 0);
	api_get(_metadata, fd, &flags_got, &clkid_got,
		sizeof(struct so_timestamping_clockid), &len);
	EXPECT_EQ(len, sizeof(struct so_timestamping_clockid));
	EXPECT_EQ(clkid_got, self->aux.clkid);

	close(fd);
}

TEST_F(api, invalid_clockid)
{
	const clockid_t bad[] = {
		CLOCK_MONOTONIC, CLOCK_BOOTTIME, CLOCK_TAI, CLOCK_MONOTONIC_RAW,
		CLOCK_AUX - 1, CLOCK_AUX + MAX_AUX_CLOCKS, 100, -1,
	};
	int fd, i, flags, clkid;
	socklen_t len;

	fd = socket(AF_INET, SOCK_DGRAM, 0);
	ASSERT_GE(fd, 0);

	for (i = 0; i < ARRAY_SIZE(bad); i++) {
		EXPECT_EQ(set_bound(fd, SOF_RX, bad[i]), -EINVAL) {
			TH_LOG("clock %d accepted", bad[i]);
		}
	}

	/* the failed calls changed nothing */
	api_get(_metadata, fd, &flags, &clkid, sizeof(struct so_timestamping_clockid), &len);
	EXPECT_EQ(flags, 0);

	close(fd);
}

TEST_F(api, needs_sw_flag)
{
	int fd;

	fd = socket(AF_INET, SOCK_DGRAM, 0);
	ASSERT_GE(fd, 0);

	EXPECT_EQ(set_bound(fd, SOF_TIMESTAMPING_SOFTWARE, CLOCK_REALTIME), -EINVAL);
	EXPECT_EQ(set_bound(fd, SOF_TIMESTAMPING_RAW_HARDWARE, CLOCK_REALTIME), -EINVAL);
	EXPECT_EQ(set_bound(fd, SOF_TIMESTAMPING_TX_HARDWARE | SOF_TIMESTAMPING_RAW_HARDWARE,
			    CLOCK_REALTIME), -EINVAL);
	EXPECT_EQ(set_bound(fd, SOF_TX, CLOCK_REALTIME), 0);
	EXPECT_EQ(set_bound(fd, SOF_RX, CLOCK_REALTIME), 0);
	EXPECT_EQ(set_bound(fd, 0, CLOCK_REALTIME), -EINVAL);

	close(fd);
}

TEST_F(api, short_optlen)
{
	struct so_timestamping_clockid so = {
		.flags = SOF_RX | SOF_TIMESTAMPING_BIND_CLOCKID,
		.bind_clockid = CLOCK_REALTIME,
	};
	int fd;

	fd = socket(AF_INET, SOCK_DGRAM, 0);
	ASSERT_GE(fd, 0);

	/* only the full structure carries a clock ID */
	EXPECT_EQ(setsockopt(fd, SOL_SOCKET, SO_TIMESTAMPING_NEW, &so, 3), -1);
	EXPECT_EQ(errno, EINVAL);
	EXPECT_EQ(setsockopt(fd, SOL_SOCKET, SO_TIMESTAMPING_NEW, &so, sizeof(int)), -1);
	EXPECT_EQ(errno, EINVAL);
	EXPECT_EQ(setsockopt(fd, SOL_SOCKET, SO_TIMESTAMPING_NEW, &so,
			     sizeof(struct so_timestamping)), -1);
	EXPECT_EQ(errno, EINVAL);
	EXPECT_EQ(setsockopt(fd, SOL_SOCKET, SO_TIMESTAMPING_NEW, &so, sizeof(so) + 4), -1);
	EXPECT_EQ(errno, EINVAL);
	EXPECT_EQ(setsockopt(fd, SOL_SOCKET, SO_TIMESTAMPING_NEW, &so, sizeof(so)), 0);

	close(fd);
}

TEST_F(api, unsupported_sockets)
{
	int fd[3], i;

	fd[0] = socket(AF_UNIX, SOCK_STREAM, 0);
	fd[1] = socket(AF_UNIX, SOCK_DGRAM, 0);
	fd[2] = socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE);

	for (i = 0; i < 3; i++) {
		ASSERT_GE(fd[i], 0);
		EXPECT_EQ(set_bound(fd[i], SOF_RX, CLOCK_REALTIME), -EOPNOTSUPP) {
			TH_LOG("socket %d", i);
		}
		/* the same sockets still take plain flags */
		EXPECT_EQ(set_unbound(fd[i], SOF_RX), 0);
		close(fd[i]);
	}
}

TEST_F(api, aux_not_valid)
{
	int fd, idx, ret;

	idx = aux_find_free();
	if (idx < 0)
		SKIP(return, "%s", clk_skip_reason(idx));

	fd = socket(AF_INET, SOCK_DGRAM, 0);
	ASSERT_GE(fd, 0);

	/* the clock was never enabled: it has no time to convert to */
	EXPECT_EQ(set_bound(fd, SOF_RX, CLOCK_AUX + idx), -ENODEV);

	/* transmit timestamps alone convert nothing, SO_TIMESTAMPNS asks to */
	EXPECT_EQ(set_bound(fd, SOF_TX, CLOCK_AUX + idx), 0);
	EXPECT_EQ(set_tsns(fd, NULL), -ENODEV);
	close(fd);
	fd = socket(AF_INET, SOCK_DGRAM, 0);
	ASSERT_GE(fd, 0);
	ret = clk_acquire(&self->aux, CLK_AUX);
	if (ret)
		SKIP(return, "%s", clk_skip_reason(ret));
	EXPECT_EQ(set_bound(fd, SOF_RX, self->aux.clkid), 0);
	close(fd);

	/* nor does a disabled one */
	ASSERT_EQ(aux_set_enabled(self->aux.aux_idx, false), 0);
	fd = socket(AF_INET, SOCK_DGRAM, 0);
	ASSERT_GE(fd, 0);
	EXPECT_EQ(set_bound(fd, SOF_RX, self->aux.clkid), -ENODEV);
	close(fd);
}

TEST_F(api, switch_clock)
{
	int fd, flags, clkid, ret;
	socklen_t len;

	fd = socket(AF_INET, SOCK_DGRAM, 0);
	ASSERT_GE(fd, 0);

	ret = clk_acquire(&self->aux, CLK_AUX);
	if (ret)
		self->aux.clkid = CLOCK_REALTIME;	/* REALTIME and unbound only */

	ASSERT_EQ(set_bound(fd, SOF_RX, CLOCK_REALTIME), 0);
	ASSERT_EQ(set_bound(fd, SOF_RX, self->aux.clkid), 0);
	api_get(_metadata, fd, &flags, &clkid, sizeof(struct so_timestamping_clockid), &len);
	EXPECT_EQ(clkid, self->aux.clkid);
	ASSERT_EQ(set_unbound(fd, SOF_RX), 0);
	ASSERT_EQ(set_bound(fd, SOF_RX, self->aux.clkid), 0);
	ASSERT_EQ(set_bound(fd, SOF_TX, CLOCK_REALTIME), 0);	/* TX only: nothing to convert */
	ASSERT_EQ(set_bound(fd, SOF_RX | SOF_TX, CLOCK_REALTIME), 0);
	ASSERT_EQ(set_unbound(fd, 0), 0);
	api_get(_metadata, fd, &flags, &clkid, sizeof(struct so_timestamping_clockid), &len);
	EXPECT_EQ(flags, 0);

	close(fd);
}

/* Every user of a clock registers and releases it: create and drop many. */
TEST_F(api, lifecycle)
{
	int kmsg, fd[64], i, j, n, ret;

	kmsg = kmsg_open();

	ret = clk_acquire(&self->aux, CLK_AUX);
	if (ret)
		self->aux.clkid = CLOCK_REALTIME;

	for (j = 0; j < 20; j++) {
		for (i = 0; i < ARRAY_SIZE(fd); i++) {
			int type = i & 2 ? SOCK_STREAM : SOCK_DGRAM;
			clockid_t cid = i & 4 ? CLOCK_REALTIME : self->aux.clkid;

			fd[i] = socket(i & 1 ? AF_INET6 : AF_INET, type, 0);
			if (fd[i] < 0)	/* no IPv6 */
				fd[i] = socket(AF_INET, type, 0);
			ASSERT_GE(fd[i], 0);
			ASSERT_EQ(set_bound(fd[i], SOF_RX, cid), 0);
		}
		/* switch, unbind and rebind some, then close all */
		for (i = 0; i < ARRAY_SIZE(fd); i += 3) {
			ASSERT_EQ(set_bound(fd[i], SOF_RX | SOF_TX, CLOCK_REALTIME), 0);
			ASSERT_EQ(set_unbound(fd[i], SOF_TX), 0);
			ASSERT_EQ(set_bound(fd[i], SOF_RX, self->aux.clkid), 0);
		}
		for (i = 0; i < ARRAY_SIZE(fd); i++)
			close(fd[i]);
	}

	fd[0] = socket(AF_INET, SOCK_DGRAM, 0);
	ASSERT_GE(fd[0], 0);
	for (n = 0; n < 1000; n++) {
		ASSERT_EQ(set_bound(fd[0], SOF_RX, CLOCK_REALTIME), 0);
		ASSERT_EQ(set_unbound(fd[0], 0), 0);
	}
	close(fd[0]);

	/* SO_TIMESTAMPNS registers the clock as well, and stays on across rebinds */
	for (n = 0; n < 200; n++) {
		fd[0] = socket(AF_INET, SOCK_DGRAM, 0);
		ASSERT_GE(fd[0], 0);
		ASSERT_EQ(set_bound(fd[0], SOF_TX, self->aux.clkid), 0);
		ASSERT_EQ(set_tsns(fd[0], NULL), 0);
		ASSERT_EQ(set_bound(fd[0], SOF_TX, CLOCK_REALTIME), 0);
		ASSERT_EQ(set_unbound(fd[0], 0), 0);
		if (n & 1)
			ASSERT_EQ(set_bound(fd[0], SOF_TX, self->aux.clkid), 0);
		close(fd[0]);
	}

	kmsg_check(_metadata, kmsg);
}

/* Accepted sockets inherit the clock and drop it when they close, in any order. */
TEST_F(api, tcp_clone_churn)
{
	struct conn c[16];
	int kmsg, ret, i, j, flags, clkid;
	struct conn_cfg cfg;
	socklen_t len;

	kmsg = kmsg_open();

	ret = clk_acquire(&self->aux, CLK_AUX);
	if (ret)
		self->aux.clkid = CLOCK_REALTIME;
	cfg = (struct conn_cfg){
		.srv_clk = &self->aux,
		.srv_flags = SOF_RX,
		.srv_on_listener = true,
	};
	self->aux.mode = CLK_AUX;	/* bound, whichever clock it is */

	for (j = 0; j < 8; j++) {
		for (i = 0; i < ARRAY_SIZE(c); i++) {
			conn_open(_metadata, &c[i], AF_INET, P_TCP, &cfg);
			api_get(_metadata, c[i].srv, &flags, &clkid,
				sizeof(struct so_timestamping_clockid), &len);
			EXPECT_EQ(len, sizeof(struct so_timestamping_clockid));
			EXPECT_EQ(flags, SOF_RX | SOF_TIMESTAMPING_BIND_CLOCKID);
			EXPECT_EQ(clkid, self->aux.clkid);
			if (i & 2) {	/* the listener goes first */
				close(c[i].lst);
				c[i].lst = -1;
			}
		}
		for (i = 0; i < ARRAY_SIZE(c); i += 2)
			conn_close(&c[i]);
		for (i = 1; i < ARRAY_SIZE(c); i += 2)
			conn_close(&c[i]);
	}

	kmsg_check(_metadata, kmsg);
}

/* ------------------------------------------------------------------ */
/* Receive timestamps of TCP, UDP and MPTCP sockets */

FIXTURE(rx)
{
	struct clk_ctx clk;
	struct conn c;
};

FIXTURE_VARIANT(rx)
{
	int family;
	int proto;
	enum clock_mode mode;
};

/* family, proto, mode */
FIXTURE_VARIANT_ADD(rx, udp4_legacy) { AF_INET, P_UDP, CLK_LEGACY, };
FIXTURE_VARIANT_ADD(rx, udp4_realtime) { AF_INET, P_UDP, CLK_REALTIME, };
FIXTURE_VARIANT_ADD(rx, udp4_aux) { AF_INET, P_UDP, CLK_AUX, };
FIXTURE_VARIANT_ADD(rx, udp6_legacy) { AF_INET6, P_UDP, CLK_LEGACY, };
FIXTURE_VARIANT_ADD(rx, udp6_realtime) { AF_INET6, P_UDP, CLK_REALTIME, };
FIXTURE_VARIANT_ADD(rx, udp6_aux) { AF_INET6, P_UDP, CLK_AUX, };
FIXTURE_VARIANT_ADD(rx, tcp4_legacy) { AF_INET, P_TCP, CLK_LEGACY, };
FIXTURE_VARIANT_ADD(rx, tcp4_realtime) { AF_INET, P_TCP, CLK_REALTIME, };
FIXTURE_VARIANT_ADD(rx, tcp4_aux) { AF_INET, P_TCP, CLK_AUX, };
FIXTURE_VARIANT_ADD(rx, tcp6_legacy) { AF_INET6, P_TCP, CLK_LEGACY, };
FIXTURE_VARIANT_ADD(rx, tcp6_realtime) { AF_INET6, P_TCP, CLK_REALTIME, };
FIXTURE_VARIANT_ADD(rx, tcp6_aux) { AF_INET6, P_TCP, CLK_AUX, };
FIXTURE_VARIANT_ADD(rx, mptcp4_legacy) { AF_INET, P_MPTCP, CLK_LEGACY, };
FIXTURE_VARIANT_ADD(rx, mptcp4_realtime) { AF_INET, P_MPTCP, CLK_REALTIME, };
FIXTURE_VARIANT_ADD(rx, mptcp4_aux) { AF_INET, P_MPTCP, CLK_AUX, };
FIXTURE_VARIANT_ADD(rx, mptcp6_legacy) { AF_INET6, P_MPTCP, CLK_LEGACY, };
FIXTURE_VARIANT_ADD(rx, mptcp6_realtime) { AF_INET6, P_MPTCP, CLK_REALTIME, };
FIXTURE_VARIANT_ADD(rx, mptcp6_aux) { AF_INET6, P_MPTCP, CLK_AUX, };

FIXTURE_SETUP(rx)
{
	int ret, fd;

	conn_init(&self->c);
	self->clk.aux_idx = -1;

	ret = netns_lo_up();
	if (ret)
		SKIP(return, "no network namespace: %s", strerror(-ret));
	if (variant->family == AF_INET6) {
		ret = wait_ipv6_lo();
		if (ret)
			SKIP(return, "no IPv6 loopback: %s", strerror(-ret));
	}
	fd = sock_open(variant->family, variant->proto);
	if (fd < 0)
		SKIP(return, "socket: %s", strerror(errno));
	close(fd);

	ret = clk_acquire(&self->clk, variant->mode);
	if (ret)
		SKIP(return, "%s", clk_skip_reason(ret));
}

FIXTURE_TEARDOWN(rx)
{
	conn_close(&self->c);
	clk_release(&self->clk);
}

TEST_F(rx, timestamp)
{
	struct conn_cfg cfg = {
		.srv_clk = &self->clk,
		.srv_flags = SOF_RX,
		.srv_on_listener = true,	/* TCP: the accepted socket inherits it */
	};
	int i;

	conn_open(_metadata, &self->c, variant->family, variant->proto, &cfg);
	for (i = 0; i < 5; i++)
		xfer_check(_metadata, &self->clk, &self->c, i);
}

TEST_F(rx, timestamp_after_accept)
{
	struct conn_cfg cfg = {
		.srv_clk = &self->clk,
		.srv_flags = SOF_RX,
	};
	int i;

	if (variant->proto == P_UDP)
		SKIP(return, "not applicable: UDP has no accept()");

	conn_open(_metadata, &self->c, variant->family, variant->proto, &cfg);
	for (i = 0; i < 5; i++)
		xfer_check(_metadata, &self->clk, &self->c, i);
}

/* A socket bound to a clock must not change what the others get. */
TEST_F(rx, other_socket_unaffected)
{
	struct clk_ctx legacy = { .mode = CLK_LEGACY, .clkid = CLOCK_REALTIME, .aux_idx = -1 };
	struct conn_cfg bound = {
		.srv_clk = &self->clk,
		.srv_flags = SOF_RX,
		.srv_on_listener = true,
	};
	struct conn_cfg plain = {
		.srv_clk = &legacy,
		.srv_flags = SOF_RX,
		.srv_on_listener = true,
	};
	struct conn other;
	int i;

	conn_open(_metadata, &self->c, variant->family, variant->proto, &bound);
	conn_open(_metadata, &other, variant->family, variant->proto, &plain);

	for (i = 0; i < 3; i++) {
		xfer_check(_metadata, &self->clk, &self->c, i);
		xfer_check(_metadata, &legacy, &other, i);
	}
	conn_close(&other);
}

/* A bound socket asking for transmit timestamps only gets no receive timestamp. */
TEST_F(rx, tx_flags_only)
{
	struct conn_cfg cfg = {
		.srv_clk = &self->clk,
		.srv_flags = SOF_TX,
		.srv_on_listener = true,
	};
	struct rx r;

	if (variant->mode == CLK_LEGACY)
		SKIP(return, "not applicable: unbound sockets get others' receive timestamps");

	conn_open(_metadata, &self->c, variant->family, variant->proto, &cfg);
	send_msg(_metadata, self->c.cli, 1);
	ASSERT_EQ(recv_msg(_metadata, self->c.srv, 0, WAIT_MS, &r), 0);
	EXPECT_FALSE(r.has_ts) {
		TH_LOG("receive timestamp %lld without SOF_TIMESTAMPING_RX_SOFTWARE",
		       (long long)r.ts);
	}
}

/* No clock to convert to: no timestamp, not one from another clock. */
TEST_F(rx, clock_invalid)
{
	struct conn_cfg cfg = {
		.srv_clk = &self->clk,
		.srv_flags = SOF_RX,
		.srv_on_listener = true,
	};
	struct rx r;

	if (variant->mode != CLK_AUX)
		SKIP(return, "not applicable: only an AUX clock can be disabled");

	conn_open(_metadata, &self->c, variant->family, variant->proto, &cfg);
	xfer_check(_metadata, &self->clk, &self->c, 0);

	ASSERT_EQ(aux_set_enabled(self->clk.aux_idx, false), 0);
	send_msg(_metadata, self->c.cli, 1);
	ASSERT_EQ(recv_msg(_metadata, self->c.srv, 0, WAIT_MS, &r), 0);
	EXPECT_FALSE(r.has_ts) {
		TH_LOG("timestamp %lld from a disabled clock", (long long)r.ts);
	}

	/* and it comes back with the clock */
	ASSERT_EQ(aux_set_enabled(self->clk.aux_idx, true), 0);
	ASSERT_EQ(aux_settime(self->clk.aux_idx), 0);
	usleep(300000);
	xfer_check(_metadata, &self->clk, &self->c, 2);
}

/* SO_TIMESTAMPNS on a socket bound for transmit timestamps asks for receive timestamps too. */
TEST_F(rx, legacy_option)
{
	struct conn_cfg cfg = {
		.srv_clk = &self->clk,
		.srv_flags = SOF_TX,
		.srv_on_listener = true,
		.srv_tsns = true,
	};
	int64_t before, after;
	struct rx r;
	int i;

	conn_open(_metadata, &self->c, variant->family, variant->proto, &cfg);
	for (i = 0; i < 3; i++) {
		before = clk_now(_metadata, self->clk.clkid);
		send_msg(_metadata, self->c.cli, i);
		ASSERT_EQ(recv_msg(_metadata, self->c.srv, 0, WAIT_MS, &r), 0);
		after = clk_now(_metadata, self->clk.clkid);

		ASSERT_TRUE(r.has_tsns) {
			TH_LOG("no SCM_TIMESTAMPNS");
		}
		check_ts(_metadata, &self->clk, r.tsns, before, after);
		ASSERT_TRUE(r.has_ts) {
			TH_LOG("no software timestamp in SCM_TIMESTAMPING");
		}
		EXPECT_EQ(r.ts, r.tsns);
	}
}

/* A datagram queued before SO_TIMESTAMPNS was set gets the time it is read, in the bound clock. */
TEST_F(rx, legacy_fill_in)
{
	struct conn_cfg cfg = {
		.srv_clk = &self->clk,
		.srv_flags = SOF_TX,
	};
	struct pollfd pfd = { .events = POLLIN };
	int64_t before, after;
	struct rx r;

	if (variant->proto != P_UDP)
		SKIP(return, "not applicable: TCP does not fill in timestamps");

	conn_open(_metadata, &self->c, variant->family, variant->proto, &cfg);
	before = clk_now(_metadata, self->clk.clkid);
	send_msg(_metadata, self->c.cli, 0);
	pfd.fd = self->c.srv;
	ASSERT_EQ(poll(&pfd, 1, WAIT_MS), 1);

	ASSERT_EQ(set_tsns(self->c.srv, NULL), 0);
	ASSERT_EQ(recv_msg(_metadata, self->c.srv, 0, WAIT_MS, &r), 0);
	after = clk_now(_metadata, self->clk.clkid);
	ASSERT_TRUE(r.has_tsns) {
		TH_LOG("no SCM_TIMESTAMPNS");
	}
	check_ts(_metadata, &self->clk, r.tsns, before, after);
}

/* SIOCGSTAMPNS asks for receive timestamps too and fills in a missing one in the bound clock. */
TEST_F(rx, siocgstamp)
{
	struct conn_cfg cfg = {
		.srv_clk = &self->clk,
		.srv_flags = SOF_TIMESTAMPING_TX_SOFTWARE,
	};
	int64_t before, after;
	struct timespec ts;
	struct rx r;
	int i;

	if (variant->proto != P_UDP)
		SKIP(return, "not applicable: TCP does not record the last timestamp");

	conn_open(_metadata, &self->c, variant->family, variant->proto, &cfg);

	/* the first datagram arrives before the ioctl asked for a timestamp */
	for (i = 0; i < 3; i++) {
		before = clk_now(_metadata, self->clk.clkid);
		send_msg(_metadata, self->c.cli, i);
		ASSERT_EQ(recv_msg(_metadata, self->c.srv, 0, WAIT_MS, &r), 0);
		ASSERT_EQ(ioctl(self->c.srv, SIOCGSTAMPNS, &ts), 0) {
			TH_LOG("SIOCGSTAMPNS: %s", strerror(errno));
		}
		after = clk_now(_metadata, self->clk.clkid);
		check_ts(_metadata, &self->clk, (int64_t)ts.tv_sec * NSEC_PER_SEC + ts.tv_nsec,
			 before, after);
		if (!i && variant->mode == CLK_LEGACY)
			usleep(100000);
	}
}

/* ------------------------------------------------------------------ */
/* Transmit timestamps of TCP and UDP sockets */

FIXTURE(tx)
{
	struct clk_ctx clk;
	struct conn c;
};

FIXTURE_VARIANT(tx)
{
	int family;
	int proto;
	enum clock_mode mode;
	bool tsonly;
};

/* family, proto, mode, tsonly */
FIXTURE_VARIANT_ADD(tx, udp4_legacy) { AF_INET, P_UDP, CLK_LEGACY, false, };
FIXTURE_VARIANT_ADD(tx, udp4_realtime) { AF_INET, P_UDP, CLK_REALTIME, false, };
FIXTURE_VARIANT_ADD(tx, udp4_aux) { AF_INET, P_UDP, CLK_AUX, false, };
FIXTURE_VARIANT_ADD(tx, udp4_aux_tsonly) { AF_INET, P_UDP, CLK_AUX, true, };
FIXTURE_VARIANT_ADD(tx, udp6_legacy) { AF_INET6, P_UDP, CLK_LEGACY, false, };
FIXTURE_VARIANT_ADD(tx, udp6_realtime) { AF_INET6, P_UDP, CLK_REALTIME, false, };
FIXTURE_VARIANT_ADD(tx, udp6_aux) { AF_INET6, P_UDP, CLK_AUX, false, };
FIXTURE_VARIANT_ADD(tx, udp6_aux_tsonly) { AF_INET6, P_UDP, CLK_AUX, true, };
FIXTURE_VARIANT_ADD(tx, tcp4_legacy) { AF_INET, P_TCP, CLK_LEGACY, false, };
FIXTURE_VARIANT_ADD(tx, tcp4_realtime) { AF_INET, P_TCP, CLK_REALTIME, false, };
FIXTURE_VARIANT_ADD(tx, tcp4_aux) { AF_INET, P_TCP, CLK_AUX, false, };
FIXTURE_VARIANT_ADD(tx, tcp4_aux_tsonly) { AF_INET, P_TCP, CLK_AUX, true, };
FIXTURE_VARIANT_ADD(tx, tcp6_legacy) { AF_INET6, P_TCP, CLK_LEGACY, false, };
FIXTURE_VARIANT_ADD(tx, tcp6_realtime) { AF_INET6, P_TCP, CLK_REALTIME, false, };
FIXTURE_VARIANT_ADD(tx, tcp6_aux) { AF_INET6, P_TCP, CLK_AUX, false, };
FIXTURE_VARIANT_ADD(tx, tcp6_aux_tsonly) { AF_INET6, P_TCP, CLK_AUX, true, };

FIXTURE_SETUP(tx)
{
	int ret;

	conn_init(&self->c);
	self->clk.aux_idx = -1;

	ret = netns_lo_up();
	if (ret)
		SKIP(return, "no network namespace: %s", strerror(-ret));
	if (variant->family == AF_INET6) {
		ret = wait_ipv6_lo();
		if (ret)
			SKIP(return, "no IPv6 loopback: %s", strerror(-ret));
	}

	ret = clk_acquire(&self->clk, variant->mode);
	if (ret)
		SKIP(return, "%s", clk_skip_reason(ret));
}

FIXTURE_TEARDOWN(tx)
{
	conn_close(&self->c);
	clk_release(&self->clk);
}

static unsigned int tx_flags(int proto, bool tsonly, unsigned int types)
{
	unsigned int flags = SOF_TX | SOF_TIMESTAMPING_OPT_ID;

	if (types & (1 << SCM_TSTAMP_SCHED))
		flags |= SOF_TIMESTAMPING_TX_SCHED;
	if (types & (1 << SCM_TSTAMP_ACK))
		flags |= SOF_TIMESTAMPING_TX_ACK;
	if (proto == P_TCP)
		flags |= SOF_TIMESTAMPING_OPT_ID_TCP;
	if (tsonly)
		flags |= SOF_TIMESTAMPING_OPT_TSONLY;

	return flags;
}

/* Read the error queue until a timestamp of each type in @types arrived. */
static void tx_expect(struct __test_metadata *_metadata, const struct clk_ctx *c, int fd,
		      unsigned int types, int64_t before, int wait_ms)
{
	unsigned int seen = 0;
	int64_t after, snd_ts = 0, sched_ts = 0;
	struct rx r;

	while (seen != types) {
		ASSERT_EQ(recv_msg(_metadata, fd, MSG_ERRQUEUE, wait_ms, &r), 0) {
			TH_LOG("timestamp types %#x of %#x", seen, types);
		}
		after = clk_now(_metadata, c->clkid);
		ASSERT_TRUE(r.has_ts) {
			TH_LOG("error queue message without a software timestamp");
		}
		ASSERT_GE(r.ee_info, 0);
		ASSERT_LE(r.ee_info, SCM_TSTAMP_COMPLETION);
		EXPECT_FALSE(seen & (1 << r.ee_info)) {
			TH_LOG("timestamp type %d twice", r.ee_info);
		}
		EXPECT_TRUE(types & (1 << r.ee_info)) {
			TH_LOG("unexpected timestamp type %d", r.ee_info);
		}
		seen |= 1 << r.ee_info;
		check_ts(_metadata, c, r.ts, before, after);

		if (r.ee_info == SCM_TSTAMP_SND)
			snd_ts = r.ts;
		else if (r.ee_info == SCM_TSTAMP_SCHED)
			sched_ts = r.ts;
	}
	if (snd_ts && sched_ts) {
		EXPECT_LE(sched_ts, snd_ts + TS_SLACK_NS) {
			TH_LOG("scheduler timestamp after the driver timestamp");
		}
	}
}

TEST_F(tx, timestamp)
{
	const unsigned int types = (1 << SCM_TSTAMP_SCHED) | (1 << SCM_TSTAMP_SND);
	struct conn_cfg cfg = {
		.cli_clk = &self->clk,
		.cli_flags = tx_flags(variant->proto, variant->tsonly, types),
	};
	int64_t before;
	struct rx r;
	int i;

	conn_open(_metadata, &self->c, variant->family, variant->proto, &cfg);
	for (i = 0; i < 3; i++) {
		before = clk_now(_metadata, self->clk.clkid);
		send_msg(_metadata, self->c.cli, i);
		tx_expect(_metadata, &self->clk, self->c.cli, types, before, WAIT_MS);
		/* drain the receiver */
		ASSERT_EQ(recv_msg(_metadata, self->c.srv, 0, WAIT_MS, &r), 0);
	}
	/* nothing else was queued */
	EXPECT_EQ(recv_msg(_metadata, self->c.cli, MSG_ERRQUEUE, 50, &r), -ETIMEDOUT);
}

TEST_F(tx, tcp_ack)
{
	const unsigned int types = (1 << SCM_TSTAMP_SCHED) | (1 << SCM_TSTAMP_SND) |
				   (1 << SCM_TSTAMP_ACK);
	struct conn_cfg cfg = {
		.cli_clk = &self->clk,
		.cli_flags = tx_flags(variant->proto, variant->tsonly, types),
	};
	int64_t before;
	struct rx r;

	if (variant->proto != P_TCP)
		SKIP(return, "not applicable: ACK timestamps are TCP only");

	conn_open(_metadata, &self->c, variant->family, variant->proto, &cfg);
	before = clk_now(_metadata, self->clk.clkid);
	send_msg(_metadata, self->c.cli, 0);
	ASSERT_EQ(recv_msg(_metadata, self->c.srv, 0, WAIT_MS, &r), 0);
	tx_expect(_metadata, &self->clk, self->c.cli, types, before, 3 * WAIT_MS);
}

/* No clock to read: no timestamp, not one from another clock. */
TEST_F(tx, clock_invalid)
{
	const unsigned int types = (1 << SCM_TSTAMP_SCHED) | (1 << SCM_TSTAMP_SND);
	struct conn_cfg cfg = {
		.cli_clk = &self->clk,
		.cli_flags = tx_flags(variant->proto, variant->tsonly, types),
	};
	struct rx r;
	int64_t before;

	if (variant->mode != CLK_AUX)
		SKIP(return, "not applicable: only an AUX clock can be disabled");

	conn_open(_metadata, &self->c, variant->family, variant->proto, &cfg);

	ASSERT_EQ(aux_set_enabled(self->clk.aux_idx, false), 0);
	send_msg(_metadata, self->c.cli, 0);
	ASSERT_EQ(recv_msg(_metadata, self->c.srv, 0, WAIT_MS, &r), 0);
	ASSERT_EQ(recv_msg(_metadata, self->c.cli, MSG_ERRQUEUE, 200, &r), -ETIMEDOUT) {
		TH_LOG("timestamp %lld from a disabled clock", (long long)r.ts);
	}

	/* and they come back with the clock */
	ASSERT_EQ(aux_set_enabled(self->clk.aux_idx, true), 0);
	ASSERT_EQ(aux_settime(self->clk.aux_idx), 0);
	before = clk_now(_metadata, self->clk.clkid);
	send_msg(_metadata, self->c.cli, 1);
	tx_expect(_metadata, &self->clk, self->c.cli, types, before, WAIT_MS);
}

/* ------------------------------------------------------------------ */
/* PF_PACKET sockets and rings */

FIXTURE(packet)
{
	struct clk_ctx clk;
	int sink;		/* UDP socket the traffic is sent to */
	int snd;		/* UDP sender */
	unsigned short port;
	int ifindex;
};

FIXTURE_VARIANT(packet)
{
	enum clock_mode mode;
};

FIXTURE_VARIANT_ADD(packet, legacy) { .mode = CLK_LEGACY, };
FIXTURE_VARIANT_ADD(packet, realtime) { .mode = CLK_REALTIME, };
FIXTURE_VARIANT_ADD(packet, aux) { .mode = CLK_AUX, };

FIXTURE_SETUP(packet)
{
	struct sockaddr_storage addr;
	socklen_t alen;
	int ret, fd;

	self->sink = -1;
	self->snd = -1;
	self->clk.aux_idx = -1;

	ret = netns_lo_up();
	if (ret)
		SKIP(return, "no network namespace: %s", strerror(-ret));
	self->ifindex = if_nametoindex("lo");

	self->sink = socket(AF_INET, SOCK_DGRAM, 0);
	ASSERT_GE(self->sink, 0);
	alen = lo_addr(AF_INET, &addr, 0);
	ASSERT_EQ(bind(self->sink, (struct sockaddr *)&addr, alen), 0);
	alen = sizeof(addr);
	ASSERT_EQ(getsockname(self->sink, (struct sockaddr *)&addr, &alen), 0);
	self->port = ntohs(((struct sockaddr_in *)&addr)->sin_port);

	self->snd = socket(AF_INET, SOCK_DGRAM, 0);
	ASSERT_GE(self->snd, 0);
	ASSERT_EQ(connect(self->snd, (struct sockaddr *)&addr, alen), 0);

	/* AF_PACKET needs CAP_NET_RAW */
	fd = socket(AF_PACKET, SOCK_DGRAM, htons(ETH_P_ALL));
	if (fd < 0)
		SKIP(return, "AF_PACKET: %s", strerror(errno));
	close(fd);

	ret = clk_acquire(&self->clk, variant->mode);
	if (ret)
		SKIP(return, "%s", clk_skip_reason(ret));
}

FIXTURE_TEARDOWN(packet)
{
	if (self->sink >= 0)
		close(self->sink);
	if (self->snd >= 0)
		close(self->snd);
	clk_release(&self->clk);
}

static int packet_open(struct __test_metadata *_metadata, int ifindex, int type, int proto)
{
	struct sockaddr_ll sll = {
		.sll_family = AF_PACKET,
		.sll_protocol = htons(proto),
		.sll_ifindex = ifindex,
	};
	int fd;

	fd = socket(AF_PACKET, type, htons(proto));
	ASSERT_GE(fd, 0) {
		TH_LOG("socket(AF_PACKET): %s", strerror(errno));
	}
	ASSERT_EQ(bind(fd, (struct sockaddr *)&sll, sizeof(sll)), 0) {
		TH_LOG("bind: %s", strerror(errno));
	}

	return fd;
}

/* Frames of one datagram: the copy sent and the copy received on lo. */
#define COPIES	2

static void packet_recv_check(struct __test_metadata *_metadata, const struct clk_ctx *c,
			      int fd, int64_t before)
{
	int got = 0, tries;
	int64_t after;
	struct rx r;

	for (tries = 0; tries < 16 && got < COPIES; tries++) {
		ASSERT_EQ(recv_msg(_metadata, fd, 0, WAIT_MS, &r), 0) {
			TH_LOG("%d of %d frames", got, COPIES);
		}
		after = clk_now(_metadata, c->clkid);
		if (!r.magic)
			continue;
		ASSERT_TRUE(r.has_ts) {
			TH_LOG("frame without a software timestamp");
		}
		check_ts(_metadata, c, r.ts, before, after);
		got++;
	}
	ASSERT_EQ(got, COPIES);
}

TEST_F(packet, recvmsg_dgram)
{
	int64_t before;
	int fd, ret;

	fd = packet_open(_metadata, self->ifindex, SOCK_DGRAM, ETH_P_ALL);
	ret = apply_ts(fd, &self->clk, SOF_RX);
	ASSERT_EQ(ret, 0) {
		TH_LOG("SO_TIMESTAMPING: %s", strerror(-ret));
	}

	before = clk_now(_metadata, self->clk.clkid);
	send_msg(_metadata, self->snd, 0);
	packet_recv_check(_metadata, &self->clk, fd, before);
	close(fd);
}

/* the obsolete SOCK_PACKET has a receive hook of its own */
TEST_F(packet, recvmsg_spkt)
{
	struct sockaddr sa = { .sa_family = AF_PACKET };
	int64_t before;
	int fd, ret;

	fd = socket(AF_PACKET, SOCK_PACKET, htons(ETH_P_ALL));
	if (fd < 0)
		SKIP(return, "SOCK_PACKET: %s", strerror(errno));
	strcpy(sa.sa_data, "lo");
	ASSERT_EQ(bind(fd, &sa, sizeof(sa)), 0) {
		TH_LOG("bind: %s", strerror(errno));
	}
	ret = apply_ts(fd, &self->clk, SOF_RX);
	ASSERT_EQ(ret, 0) {
		TH_LOG("SO_TIMESTAMPING: %s", strerror(-ret));
	}

	before = clk_now(_metadata, self->clk.clkid);
	send_msg(_metadata, self->snd, 0);
	packet_recv_check(_metadata, &self->clk, fd, before);
	close(fd);
}

/* a bound socket asking for transmit timestamps only gets no receive timestamp */
TEST_F(packet, recvmsg_tx_flags_only)
{
	struct rx r;
	int fd, ret, tries;

	if (variant->mode == CLK_LEGACY)
		SKIP(return, "not applicable: unbound sockets get others' receive timestamps");

	fd = packet_open(_metadata, self->ifindex, SOCK_DGRAM, ETH_P_ALL);
	ret = apply_ts(fd, &self->clk, SOF_TX);
	ASSERT_EQ(ret, 0);

	send_msg(_metadata, self->snd, 0);
	for (tries = 0; tries < 2; tries++) {
		ASSERT_EQ(recv_msg(_metadata, fd, 0, WAIT_MS, &r), 0);
		EXPECT_FALSE(r.has_ts) {
			TH_LOG("receive timestamp %lld without SOF_TIMESTAMPING_RX_SOFTWARE",
			       (long long)r.ts);
		}
	}
	close(fd);
}

struct ring {
	uint8_t *map;
	unsigned int block_size, block_nr, frame_size, frame_nr;
};

static void ring_open(struct __test_metadata *_metadata, int fd, int optname,
		      int version, struct ring *r)
{
	struct tpacket_req3 req = {};
	long page = sysconf(_SC_PAGESIZE);

	r->block_size = 8 * page;
	r->block_nr = 4;
	r->frame_size = 2048;
	r->frame_nr = r->block_size / r->frame_size * r->block_nr;

	req.tp_block_size = r->block_size;
	req.tp_block_nr = r->block_nr;
	req.tp_frame_size = r->frame_size;
	req.tp_frame_nr = r->frame_nr;
	req.tp_retire_blk_tov = 20;

	ASSERT_EQ(setsockopt(fd, SOL_PACKET, PACKET_VERSION, &version, sizeof(version)), 0) {
		TH_LOG("PACKET_VERSION: %s", strerror(errno));
	}
	ASSERT_EQ(setsockopt(fd, SOL_PACKET, optname, &req,
			     version == TPACKET_V3 ? sizeof(req) : sizeof(struct tpacket_req)), 0) {
		TH_LOG("ring: %s", strerror(errno));
	}
	r->map = mmap(NULL, (size_t)r->block_size * r->block_nr, PROT_READ | PROT_WRITE,
		      MAP_SHARED, fd, 0);
	ASSERT_NE(r->map, MAP_FAILED);
}

static bool frame_has_magic(const void *data, size_t len)
{
	return !!memmem(data, len, MAGIC, strlen(MAGIC));
}

static uint32_t status_load(const uint32_t *p)
{
	return __atomic_load_n(p, __ATOMIC_ACQUIRE);
}

static void status_store(uint32_t *p, uint32_t v)
{
	__atomic_store_n(p, v, __ATOMIC_RELEASE);
}

/* Both copies of a datagram land in a TPACKET_V2 ring with timestamps in the clock of @c. */
static void ring_v2_check(struct __test_metadata *_metadata, const struct clk_ctx *c,
			  int ifindex, int snd, unsigned int flags, bool sw_status)
{
	struct ring r;
	int64_t before, after;
	int fd, ret, got = 0, tries, i;

	fd = packet_open(_metadata, ifindex, SOCK_RAW, ETH_P_ALL);
	ret = apply_ts(fd, c, flags);
	ASSERT_EQ(ret, 0) {
		TH_LOG("SO_TIMESTAMPING: %s", strerror(-ret));
	}
	ring_open(_metadata, fd, PACKET_RX_RING, TPACKET_V2, &r);

	before = clk_now(_metadata, c->clkid);
	send_msg(_metadata, snd, 0);

	for (tries = 0; tries < 2000 && got < COPIES; tries++) {
		for (i = 0; i < r.frame_nr; i++) {
			struct tpacket2_hdr *h = (void *)(r.map +
				(size_t)(i / (r.block_size / r.frame_size)) * r.block_size +
				(size_t)(i % (r.block_size / r.frame_size)) * r.frame_size);
			int64_t ts;

			if (!(status_load(&h->tp_status) & TP_STATUS_USER))
				continue;
			after = clk_now(_metadata, c->clkid);

			if (frame_has_magic((uint8_t *)h + h->tp_mac, h->tp_snaplen)) {
				ts = (int64_t)h->tp_sec * NSEC_PER_SEC + h->tp_nsec;
				if (sw_status)
					EXPECT_TRUE(h->tp_status & TP_STATUS_TS_SOFTWARE);
				check_ts(_metadata, c, ts, before, after);
				got++;
			}
			status_store(&h->tp_status, TP_STATUS_KERNEL);
		}
		usleep(1000);
	}
	ASSERT_EQ(got, COPIES);
	close(fd);
}

TEST_F(packet, rx_ring_v2)
{
	ring_v2_check(_metadata, &self->clk, self->ifindex, self->snd, SOF_RX,
		      variant->mode != CLK_LEGACY);
}

/* Without receive timestamps, the ring of a bound socket falls back to the bound clock. */
TEST_F(packet, rx_ring_tx_flags_only)
{
	ring_v2_check(_metadata, &self->clk, self->ifindex, self->snd, SOF_TX, false);
}

TEST_F(packet, rx_ring_v3)
{
	int64_t ring_created, after, first_pkt_ts = 0, last_pkt_ts = 0;
	int fd, ret, got = 0, tries, i, n;
	struct ring r;

	fd = packet_open(_metadata, self->ifindex, SOCK_RAW, ETH_P_ALL);
	/* the block timestamps use the clock bound when the block is opened */
	ret = apply_ts(fd, &self->clk, SOF_RX);
	ASSERT_EQ(ret, 0) {
		TH_LOG("SO_TIMESTAMPING: %s", strerror(-ret));
	}
	ring_created = clk_now(_metadata, self->clk.clkid);
	ring_open(_metadata, fd, PACKET_RX_RING, TPACKET_V3, &r);

	send_msg(_metadata, self->snd, 0);

	for (tries = 0; tries < 2000 && !got; tries++) {
		for (i = 0; i < r.block_nr; i++) {
			struct tpacket_block_desc *bd = (void *)(r.map + (size_t)i * r.block_size);
			struct tpacket3_hdr *p;
			int64_t ts, bd_first, bd_last;

			if (!(status_load(&bd->hdr.bh1.block_status) & TP_STATUS_USER))
				continue;
			after = clk_now(_metadata, self->clk.clkid);
			bd_first = (int64_t)bd->hdr.bh1.ts_first_pkt.ts_sec * NSEC_PER_SEC +
				   bd->hdr.bh1.ts_first_pkt.ts_nsec;
			bd_last = (int64_t)bd->hdr.bh1.ts_last_pkt.ts_sec * NSEC_PER_SEC +
				  bd->hdr.bh1.ts_last_pkt.ts_nsec;

			p = (void *)((uint8_t *)bd + bd->hdr.bh1.offset_to_first_pkt);
			for (n = 0; n < bd->hdr.bh1.num_pkts; n++) {
				if (frame_has_magic((uint8_t *)p + p->tp_mac, p->tp_snaplen)) {
					ts = (int64_t)p->tp_sec * NSEC_PER_SEC + p->tp_nsec;
					if (variant->mode != CLK_LEGACY)
						EXPECT_TRUE(p->tp_status & TP_STATUS_TS_SOFTWARE);
					check_ts(_metadata, &self->clk, ts, ring_created, after);
					if (!got++)
						first_pkt_ts = ts;
					last_pkt_ts = ts;
				}
				p = (void *)((uint8_t *)p + p->tp_next_offset);
			}

			if (got) {
				/* opened with the ring, before the first packet */
				check_ts(_metadata, &self->clk, bd_first, ring_created, after);
				EXPECT_LE(bd_first, first_pkt_ts + TS_SLACK_NS);
				check_ts(_metadata, &self->clk, bd_last, ring_created, after);
				EXPECT_GE(bd_last, last_pkt_ts - TS_SLACK_NS);
			}
			status_store(&bd->hdr.bh1.block_status, TP_STATUS_KERNEL);
		}
		usleep(1000);
	}
	ASSERT_GE(got, 1);
	close(fd);
}

/*
 * An Ethernet frame of the local experimental ethertype: nothing in the stack
 * handles it, so it needs no address or route.
 */
static size_t build_frame(uint8_t *buf)
{
	struct ethhdr *eth = (struct ethhdr *)buf;
	size_t plen = strlen(MAGIC);

	memset(eth, 0, sizeof(*eth));
	eth->h_proto = htons(ETH_P_802_EX1);
	memcpy(eth + 1, MAGIC, plen);

	return sizeof(*eth) + plen;
}

/*
 * The driver timestamp of a transmitted frame completes it: a bound socket
 * gets it in the frame, in the clock it is bound to.
 */
TEST_F(packet, tx_ring_v2)
{
	struct sockaddr_ll sll = { .sll_family = AF_PACKET };
	int64_t before, after, ts;
	struct tpacket2_hdr *h;
	uint8_t frame[64];
	struct ring ring;
	int fd, ret, tries, one = SOF_TIMESTAMPING_SOFTWARE;
	size_t len;

	fd = socket(AF_PACKET, SOCK_RAW, 0);
	ASSERT_GE(fd, 0) {
		TH_LOG("socket(AF_PACKET): %s", strerror(errno));
	}
	sll.sll_ifindex = self->ifindex;
	ASSERT_EQ(bind(fd, (struct sockaddr *)&sll, sizeof(sll)), 0);
	ASSERT_EQ(setsockopt(fd, SOL_PACKET, PACKET_TIMESTAMP, &one, sizeof(one)), 0);
	ret = apply_ts(fd, &self->clk, SOF_TX);
	ASSERT_EQ(ret, 0) {
		TH_LOG("SO_TIMESTAMPING: %s", strerror(-ret));
	}
	ring_open(_metadata, fd, PACKET_TX_RING, TPACKET_V2, &ring);

	len = build_frame(frame);
	h = (struct tpacket2_hdr *)ring.map;
	memcpy((uint8_t *)h + TPACKET2_HDRLEN - sizeof(struct sockaddr_ll), frame, len);
	h->tp_len = len;

	before = clk_now(_metadata, self->clk.clkid);
	status_store(&h->tp_status, TP_STATUS_SEND_REQUEST);
	ASSERT_GT(sendto(fd, NULL, 0, 0, NULL, 0), 0) {
		TH_LOG("sendto: %s", strerror(errno));
	}
	for (tries = 0; tries < 2000; tries++) {
		if (!(status_load(&h->tp_status) & (TP_STATUS_SEND_REQUEST | TP_STATUS_SENDING)))
			break;
		usleep(1000);
	}
	after = clk_now(_metadata, self->clk.clkid);
	ASSERT_LT(tries, 2000) {
		TH_LOG("frame not sent, status %#x", status_load(&h->tp_status));
	}

	if (variant->mode == CLK_LEGACY)
		return;

	EXPECT_TRUE(h->tp_status & TP_STATUS_TS_SOFTWARE) {
		TH_LOG("frame status %#x", h->tp_status);
	}
	ts = (int64_t)h->tp_sec * NSEC_PER_SEC + h->tp_nsec;
	check_ts(_metadata, &self->clk, ts, before, after);
}

TEST_HARNESS_MAIN
