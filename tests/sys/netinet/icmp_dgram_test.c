/*
 * Copyright (c) 2026 Ayeed Shaikh <Ayeed.AI10@race.reva.edu.in>
 *
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE AUTHOR AND CONTRIBUTORS ``AS IS'' AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED.  IN NO EVENT SHALL THE AUTHOR OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
 * OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
 * OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * SUCH DAMAGE.
 */

#include <sys/param.h>
#include <sys/socket.h>
#include <sys/sysctl.h>
#include <sys/wait.h>

#include <netinet/in.h>
#include <netinet/in_systm.h>
#include <netinet/ip.h>
#include <netinet/ip_icmp.h>
#include <netinet/icmp6.h>

#include <atf-c.h>
#include <errno.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

/* A user and a group that no other process of the test system has. */
#define	TEST_UID	61238
#define	TEST_GID	61238
#define	RANGE_SYSCTL	"net.inet.icmp.ping_group_range"

static void
set_range(const char *range)
{
	ATF_REQUIRE_MSG(sysctlbyname(RANGE_SYSCTL, NULL, NULL, range,
	    strlen(range) + 1) == 0, "%s: %s", RANGE_SYSCTL, strerror(errno));
}

/*
 * Become the test user in a child, with the test group as the effective group
 * and, for "ngroups" 1, as the supplementary group.  The parent waits for
 * exit 0.
 */
static pid_t
as_user(int ngroups)
{
	gid_t gid = TEST_GID;
	pid_t pid;

	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0 && (setgroups(ngroups, &gid) != 0 ||
	    setgid(TEST_GID) != 0 || setuid(TEST_UID) != 0))
		_exit(100);
	return (pid);
}

static void
wait_child(pid_t pid)
{
	int status;

	ATF_REQUIRE(waitpid(pid, &status, 0) == pid);
	ATF_REQUIRE_MSG(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "child status %#x", status);
}

static int
echo4(int s, uint16_t *idp)
{
	struct sockaddr_in sin;
	struct icmp icp, *rp;
	struct pollfd pfd;
	char buf[128] __aligned(_Alignof(struct icmp));
	ssize_t n;

	memset(&icp, 0, sizeof(icp));
	icp.icmp_type = ICMP_ECHO;
	icp.icmp_seq = htons(7);
	memset(&sin, 0, sizeof(sin));
	sin.sin_len = sizeof(sin);
	sin.sin_family = AF_INET;
	sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	if (sendto(s, &icp, ICMP_MINLEN, 0, (struct sockaddr *)&sin,
	    sizeof(sin)) != ICMP_MINLEN)
		return (1);
	pfd.fd = s;
	pfd.events = POLLIN;
	if (poll(&pfd, 1, 3000) != 1)
		return (2);
	n = recv(s, buf, sizeof(buf), 0);
	/* No IP header: the reply starts with the ICMP header. */
	rp = (struct icmp *)buf;
	if (n < ICMP_MINLEN || rp->icmp_type != ICMP_ECHOREPLY ||
	    rp->icmp_seq != htons(7))
		return (3);
	*idp = rp->icmp_id;
	return (0);
}

ATF_TC_WITH_CLEANUP(echo_as_user);
ATF_TC_HEAD(echo_as_user, tc)
{
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "is.exclusive", "true");
}
ATF_TC_BODY(echo_as_user, tc)
{
	pid_t pid;

	set_range("61238 61238");
	pid = as_user(1);
	if (pid == 0) {
		struct sockaddr_in sin;
		socklen_t len;
		uint16_t id;
		int s;

		s = socket(AF_INET, SOCK_DGRAM, IPPROTO_ICMP);
		if (s < 0)
			_exit(1);
		if (echo4(s, &id) != 0)
			_exit(2);
		/* The identifier is the port of the socket. */
		len = sizeof(sin);
		if (getsockname(s, (struct sockaddr *)&sin, &len) != 0)
			_exit(3);
		_exit(id != 0 && sin.sin_port == id ? 0 : 4);
	}
	wait_child(pid);
}
ATF_TC_CLEANUP(echo_as_user, tc)
{
	set_range("1 0");
}

ATF_TC_WITH_CLEANUP(range_egid);
ATF_TC_HEAD(range_egid, tc)
{
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "is.exclusive", "true");
}
ATF_TC_BODY(range_egid, tc)
{
	pid_t pid;

	/* The effective group alone is in the range. */
	set_range("61238 61238");
	pid = as_user(0);
	if (pid == 0)
		_exit(socket(AF_INET, SOCK_DGRAM, IPPROTO_ICMP) >= 0 ? 0 : 1);
	wait_child(pid);
}
ATF_TC_CLEANUP(range_egid, tc)
{
	set_range("1 0");
}

ATF_TC_WITH_CLEANUP(outside_range);
ATF_TC_HEAD(outside_range, tc)
{
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "is.exclusive", "true");
}
ATF_TC_BODY(outside_range, tc)
{
	pid_t pid;

	set_range("1 0");
	pid = as_user(1);
	if (pid == 0)
		_exit(socket(AF_INET, SOCK_DGRAM, IPPROTO_ICMP) == -1 &&
		    errno == EACCES ? 0 : 1);
	wait_child(pid);
	/* The privilege of a raw socket is enough. */
	ATF_REQUIRE(socket(AF_INET, SOCK_DGRAM, IPPROTO_ICMP) >= 0);
}
ATF_TC_CLEANUP(outside_range, tc)
{
	set_range("1 0");
}

ATF_TC(rules);
ATF_TC_HEAD(rules, tc)
{
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(rules, tc)
{
	struct sockaddr_in sin;
	struct icmp icp;
	uint16_t id;
	int on, s, t;

	s = socket(AF_INET, SOCK_DGRAM, IPPROTO_ICMP);
	ATF_REQUIRE(s >= 0);
	on = 1;
	ATF_CHECK_ERRNO(EINVAL, setsockopt(s, IPPROTO_IP, IP_HDRINCL, &on,
	    sizeof(on)) == -1);

	/* Only an echo request. */
	memset(&icp, 0, sizeof(icp));
	icp.icmp_type = ICMP_TSTAMP;
	memset(&sin, 0, sizeof(sin));
	sin.sin_len = sizeof(sin);
	sin.sin_family = AF_INET;
	sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	ATF_CHECK_ERRNO(EINVAL, sendto(s, &icp, ICMP_MINLEN, 0,
	    (struct sockaddr *)&sin, sizeof(sin)) == -1);
	ATF_CHECK_ERRNO(EINVAL, sendto(s, &icp, 4, 0,
	    (struct sockaddr *)&sin, sizeof(sin)) == -1);

	/* A broadcast needs SO_BROADCAST. */
	icp.icmp_type = ICMP_ECHO;
	sin.sin_addr.s_addr = htonl(INADDR_BROADCAST);
	ATF_CHECK(sendto(s, &icp, ICMP_MINLEN, 0, (struct sockaddr *)&sin,
	    sizeof(sin)) == -1);
	ATF_CHECK_MSG(errno == EACCES || errno == EHOSTUNREACH, "%s",
	    strerror(errno));
	close(s);
	s = socket(AF_INET, SOCK_DGRAM, IPPROTO_ICMP);
	ATF_REQUIRE(s >= 0);
	sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

	/* bind(2) gives the identifier, and a second socket cannot have it. */
	sin.sin_port = htons(4321);
	ATF_REQUIRE(bind(s, (struct sockaddr *)&sin, sizeof(sin)) == 0);
	ATF_REQUIRE(echo4(s, &id) == 0);
	ATF_CHECK_EQ(id, htons(4321));
	t = socket(AF_INET, SOCK_DGRAM, IPPROTO_ICMP);
	ATF_REQUIRE(t >= 0);
	ATF_CHECK_ERRNO(EADDRINUSE, bind(t, (struct sockaddr *)&sin,
	    sizeof(sin)) == -1);
}

ATF_TC(echo6);
ATF_TC_HEAD(echo6, tc)
{
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(echo6, tc)
{
	struct sockaddr_in6 sin6;
	struct icmp6_hdr icmp6, *rp;
	struct pollfd pfd;
	char buf[128];
	ssize_t n;
	int s;

	s = socket(AF_INET6, SOCK_DGRAM, IPPROTO_ICMPV6);
	ATF_REQUIRE(s >= 0);
	memset(&icmp6, 0, sizeof(icmp6));
	icmp6.icmp6_type = ICMP6_ECHO_REQUEST;
	icmp6.icmp6_seq = htons(9);
	memset(&sin6, 0, sizeof(sin6));
	sin6.sin6_len = sizeof(sin6);
	sin6.sin6_family = AF_INET6;
	sin6.sin6_addr = in6addr_loopback;
	ATF_REQUIRE(sendto(s, &icmp6, sizeof(icmp6), 0,
	    (struct sockaddr *)&sin6, sizeof(sin6)) == sizeof(icmp6));
	pfd.fd = s;
	pfd.events = POLLIN;
	ATF_REQUIRE(poll(&pfd, 1, 3000) == 1);
	n = recv(s, buf, sizeof(buf), 0);
	rp = (struct icmp6_hdr *)buf;
	ATF_REQUIRE(n >= (ssize_t)sizeof(*rp));
	ATF_CHECK_EQ(rp->icmp6_type, ICMP6_ECHO_REPLY);
	ATF_CHECK_EQ(rp->icmp6_seq, htons(9));
	ATF_CHECK(rp->icmp6_id != 0);
}

ATF_TP_ADD_TCS(tp)
{
	ATF_TP_ADD_TC(tp, echo_as_user);
	ATF_TP_ADD_TC(tp, range_egid);
	ATF_TP_ADD_TC(tp, outside_range);
	ATF_TP_ADD_TC(tp, rules);
	ATF_TP_ADD_TC(tp, echo6);
	return (atf_no_error());
}
