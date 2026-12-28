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
 * The helper of so_bindtodevice_test.  An interface name of "-" means no
 * SO_BINDTODEVICE.
 *
 *	so_bindtodevice options IFNAME
 *		the set, get and error rules of the option
 *	so_bindtodevice recv IFNAME PORT COUNT TIMEOUT [lb | lb6]
 *		print the source of each UDP datagram, at most COUNT; "lb"
 *		uses SO_REUSEPORT_LB, "lb6" also IPv6
 *	so_bindtodevice send IFNAME ADDR PORT [broadcast | dontroute | ones]
 *		send one UDP datagram
 *	so_bindtodevice send6 IFNAME ADDR PORT [SIZE]
 *		send one UDP datagram over IPv6
 *	so_bindtodevice unbind6 IFNAME ADDR PORT
 *		send on IFNAME, remove the binding and send 20 datagrams
 *	so_bindtodevice connect IFNAME ADDR PORT
 *		connect a UDP socket
 *	so_bindtodevice bulk IFNAME ADDR PORT [pause | recv]
 *		send 64 KB on a TCP connection and wait for the peer to close
 *		it; "pause" waits for a line on the standard input first;
 *		"recv" gets 64 KB from the peer
 *	so_bindtodevice reuse IFNAME ADDR
 *		make the interface again and check that the binding is gone
 *	so_bindtodevice ping IFNAME ADDR
 *		send one ICMP echo request on a raw socket
 *	so_bindtodevice listen IFNAME PORT TIMEOUT
 *		print the source of each TCP connection until TIMEOUT
 */

#include <sys/param.h>
#include <sys/socket.h>
#include <sys/time.h>

#include <net/if.h>
#include <netinet/in.h>
#include <netinet/in_systm.h>
#include <netinet/ip.h>
#include <netinet/ip_icmp.h>
#include <arpa/inet.h>

#include <err.h>
#include <errno.h>
#include <netdb.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/* The Internet checksum of an even number of bytes. */
static uint16_t
cksum(const void *p, size_t len)
{
	const uint16_t *w = p;
	uint32_t sum;

	for (sum = 0; len > 1; len -= 2)
		sum += *w++;
	sum = (sum >> 16) + (sum & 0xffff);
	sum += sum >> 16;
	return (~sum & 0xffff);
}

static void
bind_dev(int s, const char *ifname)
{
	if (strcmp(ifname, "-") == 0)
		return;
	if (setsockopt(s, SOL_SOCKET, SO_BINDTODEVICE, ifname,
	    strlen(ifname)) != 0)
		err(1, "SO_BINDTODEVICE %s", ifname);
}

static void
sin_init(struct sockaddr_in *sin, const char *addr, int port)
{
	memset(sin, 0, sizeof(*sin));
	sin->sin_len = sizeof(*sin);
	sin->sin_family = AF_INET;
	sin->sin_port = htons(port);
	if (addr == NULL)
		sin->sin_addr.s_addr = htonl(INADDR_ANY);
	else if (inet_pton(AF_INET, addr, &sin->sin_addr) != 1)
		errx(1, "bad address %s", addr);
}

static void
check_errno(int ret, int want, const char *what)
{
	if (ret != -1 || errno != want)
		errx(1, "%s: %d, errno %d, want errno %d", what, ret, errno,
		    want);
}

static int
do_options(const char *ifname)
{
	char buf[IFNAMSIZ + 8], longname[IFNAMSIZ + 1];
	socklen_t len;
	uint32_t cookie;
	int s, u;

	s = socket(AF_INET, SOCK_DGRAM, 0);
	if (s < 0)
		err(1, "socket");
	len = sizeof(buf);
	if (getsockopt(s, SOL_SOCKET, SO_BINDTODEVICE, buf, &len) != 0 ||
	    len != 1 || buf[0] != '\0')
		errx(1, "get of an unbound socket");
	bind_dev(s, ifname);
	len = sizeof(buf);
	if (getsockopt(s, SOL_SOCKET, SO_BINDTODEVICE, buf, &len) != 0 ||
	    strcmp(buf, ifname) != 0 || len != strlen(ifname) + 1)
		errx(1, "get after the set: \"%s\"", buf);
	len = 1;
	check_errno(getsockopt(s, SOL_SOCKET, SO_BINDTODEVICE, buf, &len),
	    EINVAL, "short get");
	if (setsockopt(s, SOL_SOCKET, SO_BINDTODEVICE, "", 0) != 0)
		err(1, "remove");
	len = sizeof(buf);
	if (getsockopt(s, SOL_SOCKET, SO_BINDTODEVICE, buf, &len) != 0 ||
	    buf[0] != '\0')
		errx(1, "get after the remove");
	check_errno(setsockopt(s, SOL_SOCKET, SO_BINDTODEVICE, "nosuch0", 7),
	    ENODEV, "unknown name");
	memset(longname, 'a', sizeof(longname));
	check_errno(setsockopt(s, SOL_SOCKET, SO_BINDTODEVICE, longname,
	    sizeof(longname)), EINVAL, "long name");
	/* SO_USER_COOKIE, the SO_MARK of bionic-freebsd, reads back. */
	cookie = 0x5a5a;
	if (setsockopt(s, SOL_SOCKET, SO_USER_COOKIE, &cookie,
	    sizeof(cookie)) != 0)
		err(1, "SO_USER_COOKIE set");
	cookie = 0;
	len = sizeof(cookie);
	if (getsockopt(s, SOL_SOCKET, SO_USER_COOKIE, &cookie, &len) != 0 ||
	    cookie != 0x5a5a)
		errx(1, "SO_USER_COOKIE get: %#x", cookie);
	u = socket(PF_LOCAL, SOCK_DGRAM, 0);
	if (u < 0)
		err(1, "socket");
	check_errno(setsockopt(u, SOL_SOCKET, SO_BINDTODEVICE, ifname,
	    strlen(ifname)), ENOPROTOOPT, "PF_LOCAL");
	return (0);
}

static int
do_recv(const char *ifname, int port, int count, int timeout, int family,
    int opt)
{
	struct sockaddr_storage ss;
	struct pollfd pfd;
	socklen_t len;
	char buf[64], host[NI_MAXHOST];
	int on, s;

	s = socket(family, SOCK_DGRAM, 0);
	if (s < 0)
		err(1, "socket");
	on = 1;
	if (setsockopt(s, SOL_SOCKET, opt, &on, sizeof(on)) != 0)
		err(1, "option %#x", opt);
	bind_dev(s, ifname);
	/* The port has the same place in both address structures. */
	memset(&ss, 0, sizeof(ss));
	ss.ss_len = family == AF_INET6 ? sizeof(struct sockaddr_in6) :
	    sizeof(struct sockaddr_in);
	ss.ss_family = family;
	((struct sockaddr_in *)&ss)->sin_port = htons(port);
	if (bind(s, (struct sockaddr *)&ss, ss.ss_len) != 0)
		err(1, "bind");
	printf("ready\n");
	fflush(stdout);
	pfd.fd = s;
	pfd.events = POLLIN;
	while (count-- > 0 && poll(&pfd, 1, timeout * 1000) == 1) {
		len = sizeof(ss);
		if (recvfrom(s, buf, sizeof(buf), 0, (struct sockaddr *)&ss,
		    &len) < 0)
			err(1, "recvfrom");
		if (getnameinfo((struct sockaddr *)&ss, len, host,
		    sizeof(host), NULL, 0, NI_NUMERICHOST) != 0)
			errx(1, "getnameinfo");
		printf("from %s\n", host);
		fflush(stdout);
	}
	return (0);
}

static int
do_send(const char *ifname, const char *addr, int port, int opt)
{
	struct sockaddr_in sin;
	int on, s;

	s = socket(AF_INET, SOCK_DGRAM, 0);
	if (s < 0)
		err(1, "socket");
	on = 1;
	if (opt == -IP_ONESBCAST) {
		if (setsockopt(s, IPPROTO_IP, IP_ONESBCAST, &on,
		    sizeof(on)) != 0)
			err(1, "IP_ONESBCAST");
		opt = SO_BROADCAST;
	}
	if (opt != 0 &&
	    setsockopt(s, SOL_SOCKET, opt, &on, sizeof(on)) != 0)
		err(1, "option %#x", opt);
	bind_dev(s, ifname);
	sin_init(&sin, addr, port);
	if (sendto(s, "x", 1, 0, (struct sockaddr *)&sin, sizeof(sin)) != 1)
		err(1, "sendto");
	return (0);
}

static int
do_send6(const char *ifname, const char *addr, int port, int size)
{
	static char buf[2048];
	struct sockaddr_in6 sin6;
	int s;

	s = socket(AF_INET6, SOCK_DGRAM, 0);
	if (s < 0)
		err(1, "socket");
	bind_dev(s, ifname);
	memset(&sin6, 0, sizeof(sin6));
	sin6.sin6_len = sizeof(sin6);
	sin6.sin6_family = AF_INET6;
	sin6.sin6_port = htons(port);
	if (inet_pton(AF_INET6, addr, &sin6.sin6_addr) != 1)
		errx(1, "bad address %s", addr);
	if (size < 0 || size > (int)sizeof(buf))
		errx(1, "bad size %d", size);
	if (sendto(s, buf, size, 0, (struct sockaddr *)&sin6,
	    sizeof(sin6)) != size)
		err(1, "sendto");
	return (0);
}

static int
do_unbind6(const char *ifname, const char *addr, int port)
{
	struct sockaddr_in6 sin6;
	int i, s;

	s = socket(AF_INET6, SOCK_DGRAM, 0);
	if (s < 0)
		err(1, "socket");
	memset(&sin6, 0, sizeof(sin6));
	sin6.sin6_len = sizeof(sin6);
	sin6.sin6_family = AF_INET6;
	sin6.sin6_port = htons(port);
	if (inet_pton(AF_INET6, addr, &sin6.sin6_addr) != 1)
		errx(1, "bad address %s", addr);
	if (connect(s, (struct sockaddr *)&sin6, sizeof(sin6)) != 0)
		err(1, "connect");
	bind_dev(s, ifname);
	/* The address resolution must end before the second datagram. */
	for (i = 0; i < 2; i++) {
		if (send(s, "x", 1, 0) != 1)
			err(1, "send");
		usleep(300000);
	}
	if (setsockopt(s, SOL_SOCKET, SO_BINDTODEVICE, "", 0) != 0)
		err(1, "remove");
	for (i = 0; i < 20; i++) {
		if (send(s, "y", 1, 0) != 1)
			err(1, "send");
	}
	return (0);
}

static int
do_connect(const char *ifname, const char *addr, int port)
{
	struct sockaddr_in sin;
	int s;

	s = socket(AF_INET, SOCK_DGRAM, 0);
	if (s < 0)
		err(1, "socket");
	bind_dev(s, ifname);
	sin_init(&sin, addr, port);
	if (connect(s, (struct sockaddr *)&sin, sizeof(sin)) != 0)
		err(1, "connect");
	return (0);
}

static int
do_bulk(const char *ifname, const char *addr, const char *port,
    const char *mode)
{
	static char buf[65536];
	struct addrinfo hints, *ai;
	struct timeval tv;
	ssize_t n;
	size_t done;
	int error, s;

	memset(&hints, 0, sizeof(hints));
	hints.ai_flags = AI_NUMERICHOST | AI_NUMERICSERV;
	hints.ai_socktype = SOCK_STREAM;
	error = getaddrinfo(addr, port, &hints, &ai);
	if (error != 0)
		errx(1, "%s: %s", addr, gai_strerror(error));
	s = socket(ai->ai_family, SOCK_STREAM, 0);
	if (s < 0)
		err(1, "socket");
	bind_dev(s, ifname);
	tv.tv_sec = 10;
	tv.tv_usec = 0;
	if (setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv)) != 0 ||
	    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)) != 0)
		err(1, "timeout");
	if (connect(s, ai->ai_addr, ai->ai_addrlen) != 0)
		err(1, "connect");
	freeaddrinfo(ai);
	if (strcmp(mode, "recv") == 0) {
		for (done = 0; (n = recv(s, buf, sizeof(buf), 0)) > 0;
		    done += n)
			;
		if (n < 0)
			err(1, "recv after %zu bytes", done);
		if (done != sizeof(buf))
			errx(1, "got %zu bytes", done);
		return (0);
	}
	if (strcmp(mode, "pause") == 0) {
		printf("ready\n");
		fflush(stdout);
		(void)getchar();
	}
	for (done = 0; done < sizeof(buf); done += n) {
		n = send(s, buf + done, sizeof(buf) - done, 0);
		if (n < 0)
			err(1, "send");
	}
	if (shutdown(s, SHUT_WR) != 0)
		err(1, "shutdown");
	if (recv(s, buf, 1, 0) != 0)
		errx(1, "the peer did not get the data");
	return (0);
}

static int
do_reuse(const char *ifname, const char *addr)
{
	struct sockaddr_in sin;
	char buf[128];
	socklen_t len;
	u_int idx;
	int s;

	s = socket(AF_INET, SOCK_DGRAM, 0);
	if (s < 0)
		err(1, "socket");
	bind_dev(s, ifname);
	idx = if_nametoindex(ifname);
	snprintf(buf, sizeof(buf), "ifconfig %s destroy && "
	    "ifconfig %s create inet 192.0.2.1/32 up", ifname, ifname);
	if (system(buf) != 0)
		errx(1, "cannot make %s again", ifname);
	if (if_nametoindex(ifname) != idx)
		warnx("the index of %s changed", ifname);
	sin_init(&sin, addr, 5555);
	check_errno(sendto(s, "x", 1, 0, (struct sockaddr *)&sin,
	    sizeof(sin)), ENXIO, "send");
	len = sizeof(buf);
	if (getsockopt(s, SOL_SOCKET, SO_BINDTODEVICE, buf, &len) != 0 ||
	    buf[0] != '\0')
		errx(1, "the socket is bound to the new interface");
	return (0);
}

static int
do_ping(const char *ifname, const char *addr)
{
	struct sockaddr_in sin;
	struct icmp icp;
	int s;

	s = socket(AF_INET, SOCK_RAW, IPPROTO_ICMP);
	if (s < 0)
		err(1, "socket");
	bind_dev(s, ifname);
	memset(&icp, 0, sizeof(icp));
	icp.icmp_type = ICMP_ECHO;
	icp.icmp_id = htons(getpid() & 0xffff);
	icp.icmp_cksum = cksum(&icp, ICMP_MINLEN);
	sin_init(&sin, addr, 0);
	if (sendto(s, &icp, ICMP_MINLEN, 0, (struct sockaddr *)&sin,
	    sizeof(sin)) != ICMP_MINLEN)
		err(1, "sendto");
	return (0);
}

static int
do_listen(const char *ifname, int port, int timeout)
{
	char buf[IFNAMSIZ];
	struct sockaddr_in sin;
	struct pollfd pfd;
	socklen_t len;
	int c, s;

	s = socket(AF_INET, SOCK_STREAM, 0);
	if (s < 0)
		err(1, "socket");
	bind_dev(s, ifname);
	sin_init(&sin, NULL, port);
	if (bind(s, (struct sockaddr *)&sin, sizeof(sin)) != 0 ||
	    listen(s, 8) != 0)
		err(1, "bind");
	printf("ready\n");
	fflush(stdout);
	pfd.fd = s;
	pfd.events = POLLIN;
	while (poll(&pfd, 1, timeout * 1000) == 1) {
		len = sizeof(sin);
		c = accept(s, (struct sockaddr *)&sin, &len);
		if (c < 0)
			err(1, "accept");
		len = sizeof(buf);
		if (getsockopt(c, SOL_SOCKET, SO_BINDTODEVICE, buf,
		    &len) != 0 || strcmp(buf, ifname) != 0)
			errx(1, "the accepted socket is not bound to %s",
			    ifname);
		printf("from %s\n", inet_ntoa(sin.sin_addr));
		fflush(stdout);
		close(c);
	}
	return (0);
}

int
main(int argc, char **argv)
{
	if (argc == 3 && strcmp(argv[1], "options") == 0)
		return (do_options(argv[2]));
	if ((argc == 6 || argc == 7) && strcmp(argv[1], "recv") == 0)
		return (do_recv(argv[2], atoi(argv[3]), atoi(argv[4]),
		    atoi(argv[5]), argc == 7 && strcmp(argv[6], "lb6") == 0 ?
		    AF_INET6 : AF_INET, argc == 6 ? SO_REUSEPORT :
		    SO_REUSEPORT_LB));
	if ((argc == 5 || argc == 6) && strcmp(argv[1], "send") == 0)
		return (do_send(argv[2], argv[3], atoi(argv[4]),
		    argc == 5 ? 0 : strcmp(argv[5], "broadcast") == 0 ?
		    SO_BROADCAST : strcmp(argv[5], "dontroute") == 0 ?
		    SO_DONTROUTE : -IP_ONESBCAST));
	if ((argc == 5 || argc == 6) && strcmp(argv[1], "send6") == 0)
		return (do_send6(argv[2], argv[3], atoi(argv[4]),
		    argc == 5 ? 1 : atoi(argv[5])));
	if (argc == 5 && strcmp(argv[1], "unbind6") == 0)
		return (do_unbind6(argv[2], argv[3], atoi(argv[4])));
	if (argc == 5 && strcmp(argv[1], "connect") == 0)
		return (do_connect(argv[2], argv[3], atoi(argv[4])));
	if ((argc == 5 || argc == 6) && strcmp(argv[1], "bulk") == 0)
		return (do_bulk(argv[2], argv[3], argv[4],
		    argc == 6 ? argv[5] : ""));
	if (argc == 4 && strcmp(argv[1], "reuse") == 0)
		return (do_reuse(argv[2], argv[3]));
	if (argc == 4 && strcmp(argv[1], "ping") == 0)
		return (do_ping(argv[2], argv[3]));
	if (argc == 5 && strcmp(argv[1], "listen") == 0)
		return (do_listen(argv[2], atoi(argv[3]), atoi(argv[4])));
	errx(1,
	    "usage: so_bindtodevice "
	    "options|recv|send|send6|unbind6|connect|bulk|reuse|ping|listen ...");
}
