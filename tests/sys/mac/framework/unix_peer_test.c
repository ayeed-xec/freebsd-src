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

/*
 * Count the calls of the unix(4) peer hooks with mac_test(4).  The counters
 * are global and other unix(4) traffic also moves them, so each test makes
 * N operations and checks a bound that the other traffic cannot reach.
 */

#include <sys/param.h>
#include <sys/socket.h>
#include <sys/sysctl.h>
#include <sys/un.h>

#include <atf-c.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#define	N	1000

static u_int
counter(const char *name)
{
	char oid[128];
	size_t len;
	u_int v;

	snprintf(oid, sizeof(oid), "security.mac.test.counter.%s", name);
	len = sizeof(v);
	ATF_REQUIRE_MSG(sysctlbyname(oid, &v, &len, NULL, 0) == 0, "%s: %s",
	    oid, strerror(errno));
	return (v);
}

static int
bound_socket(int type, struct sockaddr_un *sun)
{
	int s;

	memset(sun, 0, sizeof(*sun));
	sun->sun_len = sizeof(*sun);
	sun->sun_family = AF_LOCAL;
	strlcpy(sun->sun_path, "sock", sizeof(sun->sun_path));
	ATF_REQUIRE((s = socket(PF_LOCAL, type, 0)) >= 0);
	ATF_REQUIRE(bind(s, (struct sockaddr *)sun, sizeof(*sun)) == 0);
	return (s);
}

ATF_TC_WITHOUT_HEAD(socketpair_peer);
ATF_TC_BODY(socketpair_peer, tc)
{
	static const int types[] = { SOCK_STREAM, SOCK_SEQPACKET, SOCK_DGRAM };
	size_t t;
	u_int before, d;
	int i, sv[2];

	for (t = 0; t < nitems(types); t++) {
		before = counter("socketpeer_set_from_socket");
		for (i = 0; i < N; i++) {
			ATF_REQUIRE(socketpair(PF_LOCAL, types[t], 0, sv) == 0);
			close(sv[0]);
			close(sv[1]);
		}
		d = counter("socketpeer_set_from_socket") - before;
		ATF_CHECK_MSG(d >= 2 * N,
		    "type %d: socketpeer_set_from_socket rose by %u", types[t],
		    d);
	}
}

ATF_TC_WITHOUT_HEAD(stream_connectto);
ATF_TC_BODY(stream_connectto, tc)
{
	struct sockaddr_un sun;
	u_int before, d;
	int a, i, l, s;

	l = bound_socket(SOCK_STREAM, &sun);
	ATF_REQUIRE(listen(l, 1) == 0);
	before = counter("socket_check_connectto");
	for (i = 0; i < N; i++) {
		ATF_REQUIRE((s = socket(PF_LOCAL, SOCK_STREAM, 0)) >= 0);
		ATF_REQUIRE(connect(s, (struct sockaddr *)&sun,
		    sizeof(sun)) == 0);
		ATF_REQUIRE((a = accept(l, NULL, NULL)) >= 0);
		close(a);
		close(s);
	}
	d = counter("socket_check_connectto") - before;
	ATF_CHECK_MSG(d >= N, "socket_check_connectto rose by %u", d);
	close(l);
}

ATF_TC_WITHOUT_HEAD(dgram_connectto);
ATF_TC_BODY(dgram_connectto, tc)
{
	struct sockaddr_un sun;
	u_int before, d;
	int i, r, s;

	r = bound_socket(SOCK_DGRAM, &sun);
	before = counter("socket_check_connectto");
	for (i = 0; i < N; i++) {
		ATF_REQUIRE((s = socket(PF_LOCAL, SOCK_DGRAM, 0)) >= 0);
		ATF_REQUIRE(connect(s, (struct sockaddr *)&sun,
		    sizeof(sun)) == 0);
		close(s);
	}
	d = counter("socket_check_connectto") - before;
	ATF_CHECK_MSG(d >= N, "socket_check_connectto rose by %u", d);
	close(r);
}

ATF_TC_WITHOUT_HEAD(dgram_send);
ATF_TC_BODY(dgram_send, tc)
{
	struct sockaddr_un sun;
	u_int before, d;
	int i, r, s;
	char c;

	r = bound_socket(SOCK_DGRAM, &sun);
	ATF_REQUIRE((s = socket(PF_LOCAL, SOCK_DGRAM, 0)) >= 0);
	ATF_REQUIRE(connect(s, (struct sockaddr *)&sun, sizeof(sun)) == 0);
	c = 'x';
	before = counter("socket_check_sendto");
	for (i = 0; i < N; i++) {
		ATF_REQUIRE(send(s, &c, 1, 0) == 1);
		ATF_REQUIRE(recv(r, &c, 1, 0) == 1);
	}
	d = counter("socket_check_sendto") - before;
	ATF_CHECK_MSG(d >= N, "socket_check_sendto rose by %u", d);
	close(s);
	close(r);
}

/* A send with an address makes one sendto check and no connectto check. */
ATF_TC_WITHOUT_HEAD(dgram_sendto_addr);
ATF_TC_BODY(dgram_sendto_addr, tc)
{
	struct sockaddr_un sun;
	u_int cbefore, d, sbefore;
	int i, r, s;
	char c;

	r = bound_socket(SOCK_DGRAM, &sun);
	ATF_REQUIRE((s = socket(PF_LOCAL, SOCK_DGRAM, 0)) >= 0);
	c = 'x';
	cbefore = counter("socket_check_connectto");
	sbefore = counter("socket_check_sendto");
	for (i = 0; i < N; i++) {
		ATF_REQUIRE(sendto(s, &c, 1, 0, (struct sockaddr *)&sun,
		    sizeof(sun)) == 1);
		ATF_REQUIRE(recv(r, &c, 1, 0) == 1);
	}
	d = counter("socket_check_sendto") - sbefore;
	ATF_CHECK_MSG(d >= N, "socket_check_sendto rose by %u", d);
	d = counter("socket_check_connectto") - cbefore;
	ATF_CHECK_MSG(d < N, "socket_check_connectto rose by %u", d);
	close(s);
	close(r);
}

/* A connect to a socket that does not listen fails before the check. */
ATF_TC_WITHOUT_HEAD(stream_connect_refused);
ATF_TC_BODY(stream_connect_refused, tc)
{
	struct sockaddr_un sun;
	u_int before, d;
	int b, i, s;

	b = bound_socket(SOCK_STREAM, &sun);
	before = counter("socket_check_connectto");
	for (i = 0; i < N; i++) {
		ATF_REQUIRE((s = socket(PF_LOCAL, SOCK_STREAM, 0)) >= 0);
		ATF_REQUIRE_ERRNO(ECONNREFUSED, connect(s,
		    (struct sockaddr *)&sun, sizeof(sun)) == -1);
		close(s);
	}
	d = counter("socket_check_connectto") - before;
	ATF_CHECK_MSG(d < N, "socket_check_connectto rose by %u", d);
	close(b);
}

ATF_TP_ADD_TCS(tp)
{

	ATF_TP_ADD_TC(tp, socketpair_peer);
	ATF_TP_ADD_TC(tp, stream_connectto);
	ATF_TP_ADD_TC(tp, dgram_connectto);
	ATF_TP_ADD_TC(tp, dgram_send);
	ATF_TP_ADD_TC(tp, dgram_sendto_addr);
	ATF_TP_ADD_TC(tp, stream_connect_refused);

	return (atf_no_error());
}
