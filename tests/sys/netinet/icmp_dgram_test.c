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
#include <sys/jail.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/sysctl.h>
#include <sys/uio.h>
#include <sys/wait.h>

#include <netinet/in.h>
#include <netinet/in_systm.h>
#include <netinet/ip.h>
#include <netinet/ip_icmp.h>
#include <netinet/icmp6.h>
#include <arpa/inet.h>

#include <atf-c.h>
#include <errno.h>
#include <poll.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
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
	socklen_t len;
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

	/* The failed call leaves the address as it was. */
	len = sizeof(sin);
	ATF_REQUIRE(getsockname(t, (struct sockaddr *)&sin, &len) == 0);
	ATF_CHECK_EQ(sin.sin_addr.s_addr, htonl(INADDR_ANY));

	/* A close frees the identifier. */
	close(s);
	sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	sin.sin_port = htons(4321);
	ATF_CHECK(bind(t, (struct sockaddr *)&sin, sizeof(sin)) == 0);
}

/* Bind 1000 sockets to free identifiers and return the time in ns. */
static int64_t
bind_time(void)
{
	struct sockaddr_in sin;
	struct timespec end, start;
	int i, s;

	memset(&sin, 0, sizeof(sin));
	sin.sin_len = sizeof(sin);
	sin.sin_family = AF_INET;
	ATF_REQUIRE(clock_gettime(CLOCK_MONOTONIC, &start) == 0);
	for (i = 0; i < 1000; i++) {
		s = socket(AF_INET, SOCK_DGRAM, IPPROTO_ICMP);
		ATF_REQUIRE_MSG(s >= 0, "socket: %s", strerror(errno));
		ATF_REQUIRE(bind(s, (struct sockaddr *)&sin,
		    sizeof(sin)) == 0);
	}
	ATF_REQUIRE(clock_gettime(CLOCK_MONOTONIC, &end) == 0);
	return ((end.tv_sec - start.tv_sec) * 1000000000LL +
	    end.tv_nsec - start.tv_nsec);
}

ATF_TC(identifiers);
ATF_TC_HEAD(identifiers, tc)
{
	atf_tc_set_md_var(tc, "descr", "Each of many sockets gets an "
	    "identifier in the same time");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "is.exclusive", "true");
}
ATF_TC_BODY(identifiers, tc)
{
	struct rlimit rl;
	int64_t first, last, t;
	int i;

	ATF_REQUIRE(getrlimit(RLIMIT_NOFILE, &rl) == 0);
	rl.rlim_cur = rl.rlim_max;
	ATF_REQUIRE(setrlimit(RLIMIT_NOFILE, &rl) == 0);
	/* The kernel can lower the limit without an error. */
	ATF_REQUIRE(getrlimit(RLIMIT_NOFILE, &rl) == 0);
	if (rl.rlim_cur < 13000)
		atf_tc_skip("the test needs 13000 descriptors");
	/* The best of three does not depend on other work of the system. */
	first = last = INT64_MAX;
	for (i = 0; i < 3; i++) {
		t = bind_time();
		first = MIN(first, t);
	}
	for (i = 0; i < 6; i++)
		(void)bind_time();
	for (i = 0; i < 3; i++) {
		t = bind_time();
		last = MIN(last, t);
	}
	ATF_CHECK_MSG(last < 5 * first, "first %jd ns, last %jd ns",
	    (intmax_t)first, (intmax_t)last);
}

/* Send an echo request with the identifier "id" to an IPv6 address. */
static bool
send6(int s, const struct in6_addr *addr, uint16_t id)
{
	struct sockaddr_in6 sin6;
	struct icmp6_hdr icmp6;

	memset(&icmp6, 0, sizeof(icmp6));
	icmp6.icmp6_type = ICMP6_ECHO_REQUEST;
	icmp6.icmp6_id = id;
	icmp6.icmp6_seq = htons(9);
	memset(&sin6, 0, sizeof(sin6));
	sin6.sin6_len = sizeof(sin6);
	sin6.sin6_family = AF_INET6;
	sin6.sin6_addr = *addr;
	return (sendto(s, &icmp6, sizeof(icmp6), 0, (struct sockaddr *)&sin6,
	    sizeof(sin6)) == sizeof(icmp6));
}

ATF_TC(echo6);
ATF_TC_HEAD(echo6, tc)
{
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(echo6, tc)
{
	struct icmp6_hdr *rp;
	struct pollfd pfd;
	char buf[128];
	ssize_t n;
	int s;

	s = socket(AF_INET6, SOCK_DGRAM, IPPROTO_ICMPV6);
	ATF_REQUIRE(s >= 0);
	ATF_REQUIRE(send6(s, &in6addr_loopback, 0));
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

ATF_TC(rules6);
ATF_TC_HEAD(rules6, tc)
{
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(rules6, tc)
{
	struct sockaddr_in6 sin6;
	socklen_t len;
	int s, t;

	s = socket(AF_INET6, SOCK_DGRAM, IPPROTO_ICMPV6);
	ATF_REQUIRE(s >= 0);
	t = socket(AF_INET6, SOCK_DGRAM, IPPROTO_ICMPV6);
	ATF_REQUIRE(t >= 0);
	memset(&sin6, 0, sizeof(sin6));
	sin6.sin6_len = sizeof(sin6);
	sin6.sin6_family = AF_INET6;
	sin6.sin6_port = htons(4322);
	sin6.sin6_addr = in6addr_loopback;
	ATF_REQUIRE(bind(s, (struct sockaddr *)&sin6, sizeof(sin6)) == 0);
	ATF_CHECK_ERRNO(EADDRINUSE, bind(t, (struct sockaddr *)&sin6,
	    sizeof(sin6)) == -1);

	/* The failed call leaves the address as it was. */
	len = sizeof(sin6);
	ATF_REQUIRE(getsockname(t, (struct sockaddr *)&sin6, &len) == 0);
	ATF_CHECK(IN6_IS_ADDR_UNSPECIFIED(&sin6.sin6_addr));
}

ATF_TC(jail6);
ATF_TC_HEAD(jail6, tc)
{
	atf_tc_set_md_var(tc, "descr", "A socket in a jail gets the replies "
	    "to the addresses of the jail");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(jail6, tc)
{
	struct in6_addr addr;
	struct iovec iov[] = {
		{ __DECONST(char *, "path"), sizeof("path") },
		{ __DECONST(char *, "/"), sizeof("/") },
		{ __DECONST(char *, "allow.raw_sockets"),
		    sizeof("allow.raw_sockets") },
		{ NULL, 0 },
		{ __DECONST(char *, "ip6.addr"), sizeof("ip6.addr") },
		{ &addr, sizeof(addr) },
	};
	struct icmp6_hdr *rp;
	struct pollfd pfd;
	char buf[128];
	pid_t pid;
	uint16_t id;
	int fds[2];

	ATF_REQUIRE(inet_pton(AF_INET6, "2001:db8::1", &addr) == 1);
	ATF_REQUIRE(pipe(fds) == 0);
	pfd.events = POLLIN;
	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		struct sockaddr_in6 sin6;
		socklen_t len;

		if (jail_set(iov, nitems(iov), JAIL_CREATE | JAIL_ATTACH) < 0)
			_exit(1);
		pfd.fd = socket(AF_INET6, SOCK_DGRAM, IPPROTO_ICMPV6);
		if (pfd.fd < 0)
			_exit(2);
		/* A send gives the identifier, also if it fails. */
		(void)send6(pfd.fd, &addr, 0);
		len = sizeof(sin6);
		if (getsockname(pfd.fd, (struct sockaddr *)&sin6, &len) != 0 ||
		    sin6.sin6_port == 0)
			_exit(3);
		if (write(fds[1], &sin6.sin6_port, sizeof(id)) != sizeof(id))
			_exit(4);
		_exit(poll(&pfd, 1, 2000) == 0 ? 0 : 5);
	}
	close(fds[1]);
	if (read(fds[0], &id, sizeof(id)) != sizeof(id)) {
		wait_child(pid);
		atf_tc_fail("no identifier");
	}

	pfd.fd = socket(AF_INET6, SOCK_RAW, IPPROTO_ICMPV6);
	ATF_REQUIRE(pfd.fd >= 0);
	ATF_REQUIRE(send6(pfd.fd, &in6addr_loopback, id));
	rp = (struct icmp6_hdr *)buf;
	do {
		ATF_REQUIRE(poll(&pfd, 1, 1000) == 1);
		ATF_REQUIRE(recv(pfd.fd, buf, sizeof(buf), 0) >=
		    (ssize_t)sizeof(*rp));
	} while (rp->icmp6_type != ICMP6_ECHO_REPLY || rp->icmp6_id != id);
	wait_child(pid);
}

ATF_TP_ADD_TCS(tp)
{
	ATF_TP_ADD_TC(tp, echo_as_user);
	ATF_TP_ADD_TC(tp, range_egid);
	ATF_TP_ADD_TC(tp, outside_range);
	ATF_TP_ADD_TC(tp, rules);
	ATF_TP_ADD_TC(tp, identifiers);
	ATF_TP_ADD_TC(tp, echo6);
	ATF_TP_ADD_TC(tp, rules6);
	ATF_TP_ADD_TC(tp, jail6);
	return (atf_no_error());
}
