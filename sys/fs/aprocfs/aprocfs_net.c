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
 * The network files of aprocfs: net/dev, net/if_inet6, net/route and the
 * socket lists net/tcp, udp and raw of IPv4 and IPv6, and the address
 * file of an asysfs interface.  Each shows the vnet of the reader's jail.
 */

#include "opt_inet.h"
#include "opt_inet6.h"
#include "opt_route.h"

#include <sys/param.h>
#include <sys/systm.h>
#include <sys/jail.h>
#include <sys/lock.h>
#include <sys/malloc.h>
#include <sys/proc.h>
#include <sys/sbuf.h>
#include <sys/socket.h>
#include <sys/socketvar.h>
#include <sys/sysctl.h>

#include <net/if.h>
#include <net/if_dl.h>
#include <net/if_types.h>
#include <net/if_var.h>
#include <net/route.h>
#include <net/route/nhop.h>
#include <net/route/route_ctl.h>
#include <net/vnet.h>

#include <netinet/in.h>
#include <netinet/in_pcb.h>
#include <netinet/tcp_fsm.h>
#include <netinet/tcp_var.h>
#ifdef INET6
#include <netinet6/in6_var.h>
#include <netinet6/scope6_var.h>
#endif

#include <fs/aprocfs/aprocfs.h>

/* The longest link level address that an address file shows. */
#define	APROCFS_LLADDRMAX	32

/* An interface and its counters, for net/dev. */
struct aprocfs_ifstat {
	uint64_t	is_c[IFCOUNTERS];
	char		is_name[IFNAMSIZ];
};

/* An IPv6 address of an interface, for net/if_inet6. */
struct aprocfs_in6 {
	struct in6_addr	i6_addr;
	char		i6_name[IFNAMSIZ];
	u_int		i6_index;
	int		i6_flags;
	int		i6_plen;
	int		i6_scope;
};

/* An IPv4 route, for net/route. */
struct aprocfs_rt {
	in_addr_t	rt_dst;
	in_addr_t	rt_gw;
	in_addr_t	rt_mask;
	char		rt_name[IFNAMSIZ];
	int		rt_flags;
};

/* A link level address. */
struct aprocfs_lladdr {
	u_int		al_len;
	uint8_t		al_addr[APROCFS_LLADDRMAX];
};

/* What the walk of the interfaces or the routes fills. */
struct aprocfs_netctx {
	void		*nc_buf;
	struct ucred	*nc_cred;
	int		 nc_max;
	int		 nc_n;
};

static int	aprocfs_do_inet(struct thread *td, enum aprocfs_type type,
		    struct sbuf *sb);
static int	aprocfs_do_netaddr(struct thread *td,
		    const struct aprocfs_key *key, struct sbuf *sb);
static void	aprocfs_do_netdev(struct thread *td, struct sbuf *sb);
static int	aprocfs_if_count(if_t ifp, void *arg);
static int	aprocfs_if_stat(if_t ifp, void *arg);
static void	aprocfs_inaddr(struct sbuf *sb, int family, const void *addr,
		    u_int port);
static u_int	aprocfs_lladdr_cb(void *arg, struct sockaddr_dl *sdl,
		    u_int count);
#ifdef INET
static void	aprocfs_do_route(struct thread *td, struct sbuf *sb);
static int	aprocfs_rt_count(struct rtentry *rt, void *arg);
static int	aprocfs_rt_fill(struct rtentry *rt, void *arg);
#endif
#ifdef INET6
static void	aprocfs_do_ifinet6(struct thread *td, struct sbuf *sb);
static u_int	aprocfs_in6_count(void *arg, struct ifaddr *ifa, u_int count);
static u_int	aprocfs_in6_fill(void *arg, struct ifaddr *ifa, u_int count);
static int	aprocfs_in6_if(if_t ifp, void *arg);
static int	aprocfs_in6_ifcount(if_t ifp, void *arg);
#endif

/* The Linux numbers of the TCP states. */
static const int aprocfs_tcpstate[TCP_NSTATES] = {
	[TCPS_CLOSED] =		7,
	[TCPS_LISTEN] =		10,
	[TCPS_SYN_SENT] =	2,
	[TCPS_SYN_RECEIVED] =	3,
	[TCPS_ESTABLISHED] =	1,
	[TCPS_CLOSE_WAIT] =	8,
	[TCPS_FIN_WAIT_1] =	4,
	[TCPS_CLOSING] =	11,
	[TCPS_LAST_ACK] =	9,
	[TCPS_FIN_WAIT_2] =	5,
	[TCPS_TIME_WAIT] =	6,
};

int
aprocfs_netfill(struct thread *td, const struct aprocfs_key *key,
    struct sbuf *sb)
{
	int error;

	switch (key->ak_type) {
	case APROCFS_NETDEVSTAT:
		aprocfs_do_netdev(td, sb);
		return (0);
	case APROCFS_IFINET6:
#ifdef INET6
		aprocfs_do_ifinet6(td, sb);
#endif
		return (0);
	case APROCFS_ROUTE:
#ifdef INET
		aprocfs_do_route(td, sb);
#endif
		return (0);
	case APROCFS_TCP:
	case APROCFS_TCP6:
	case APROCFS_UDP:
	case APROCFS_UDP6:
	case APROCFS_RAW:
	case APROCFS_RAW6:
		/* kernel_sysctl(9) does not set the vnet for the handler. */
		CURVNET_SET(TD_TO_VNET(td));
		error = aprocfs_do_inet(td, key->ak_type, sb);
		CURVNET_RESTORE();
		return (error);
	case ASYSFS_NETADDR:
		return (aprocfs_do_netaddr(td, key, sb));
	default:
		return (EINVAL);
	}
}

/*
 * An address and a port as Linux shows them: each 32-bit word of the
 * address as the processor loads it, and the port in host order.
 */
static void
aprocfs_inaddr(struct sbuf *sb, int family, const void *addr, u_int port)
{
	uint32_t a[4];

	if (family == AF_INET) {
		memcpy(a, addr, sizeof(a[0]));
		sbuf_printf(sb, "%08X:%04X", a[0], port);
	} else {
		memcpy(a, addr, sizeof(a));
		sbuf_printf(sb, "%08X%08X%08X%08X:%04X", a[0], a[1], a[2],
		    a[3], port);
	}
}

/*
 * tcp, udp and raw of IPv4 and IPv6: one line for each socket of the
 * pcblist sysctl, which runs with the reader's credential, so a jailed
 * reader sees only its own sockets.  The inode is the file number of the
 * socket, as fd/<n> shows it.  A raw socket shows its protocol as the
 * local port, as on Linux.
 */
static int
aprocfs_do_inet(struct thread *td, enum aprocfs_type type, struct sbuf *sb)
{
	struct in6_addr f6, l6;
	struct xinpgen *xig;
	struct xinpcb *xi;
	struct xtcpcb *xt;
	const char *name;
	char *buf, *end, *p;
	const void *faddr, *laddr;
	size_t len, reclen;
	int error, fam, family, n, st;
	bool tcp, udp;

	family = type == APROCFS_TCP6 || type == APROCFS_UDP6 ||
	    type == APROCFS_RAW6 ? AF_INET6 : AF_INET;
	tcp = type == APROCFS_TCP || type == APROCFS_TCP6;
	udp = type == APROCFS_UDP || type == APROCFS_UDP6;
	name = tcp ? "net.inet.tcp.pcblist" : udp ? "net.inet.udp.pcblist" :
	    "net.inet.raw.pcblist";
	/* The headers of Linux; udp has one more space before "sl". */
	if (family == AF_INET)
		sbuf_printf(sb, "%s  sl  local_address rem_address   st "
		    "tx_queue rx_queue tr tm->when retrnsmt   uid  timeout "
		    "inode%s\n", udp ? " " : "",
		    tcp ? "" : " ref pointer drops");
	else
		sbuf_printf(sb, "  sl  local_address%25sremote_address%24sst "
		    "tx_queue rx_queue tr tm->when retrnsmt   uid  timeout "
		    "inode%s\n", "", "", tcp ? "" : " ref pointer drops");

	/* kernel_sysctl() gives the length back in retval only. */
	for (;;) {
		error = kernel_sysctlbyname(td, __DECONST(char *, name), NULL,
		    NULL, NULL, 0, &len, 0);
		if (error != 0)
			return (error);
		len += len / 8 + sizeof(*xt);
		buf = malloc(len, M_APROCFS, M_WAITOK);
		error = kernel_sysctlbyname(td, __DECONST(char *, name), buf,
		    &len, NULL, 0, &len, 0);
		if (error != ENOMEM)
			break;
		free(buf, M_APROCFS);
	}
	xig = (struct xinpgen *)buf;
	if (error == 0 &&
	    (len < sizeof(*xig) || xig->xig_len != sizeof(*xig)))
		error = EINVAL;
	if (error != 0) {
		free(buf, M_APROCFS);
		return (error);
	}

	/* The records end with a second xinpgen. */
	end = buf + len;
	reclen = tcp ? sizeof(*xt) : sizeof(*xi);
	n = 0;
	for (p = buf + xig->xig_len; p + reclen <= end &&
	    *(ksize_t *)p == reclen; p += reclen) {
		xt = (struct xtcpcb *)p;
		xi = tcp ? &xt->xt_inp : (struct xinpcb *)p;
		/* A syncache entry has no socket, only the IP version. */
		fam = xi->xi_socket.xso_family;
		if (fam == 0)
			fam = xi->inp_vflag & INP_IPV6 ? AF_INET6 : AF_INET;
		if (fam != family)
			continue;
		/* The raw list also has the ICMP datagram sockets. */
		if (!tcp && !udp && xi->xi_socket.so_type != SOCK_RAW)
			continue;
		if (family == AF_INET) {
			laddr = &xi->inp_inc.inc_laddr;
			faddr = &xi->inp_inc.inc_faddr;
		} else if ((xi->inp_vflag & INP_IPV6) == 0) {
			/*
			 * An IPv6 socket with an IPv4 peer keeps IPv4
			 * addresses; Linux shows them mapped.
			 */
			memset(&l6, 0, sizeof(l6));
			l6.s6_addr16[5] = 0xffff;
			f6 = l6;
			l6.s6_addr32[3] = xi->inp_inc.inc_laddr.s_addr;
			f6.s6_addr32[3] = xi->inp_inc.inc_faddr.s_addr;
			laddr = &l6;
			faddr = &f6;
		} else {
			laddr = &xi->inp_inc.inc6_laddr;
			faddr = &xi->inp_inc.inc6_faddr;
		}
		if (tcp)
			st = (u_int)xt->t_state < TCP_NSTATES ?
			    aprocfs_tcpstate[xt->t_state] : 0;
		else if (udp && xi->inp_inc.inc_fport != 0)
			st = 1;
		else
			st = 7;
		sbuf_printf(sb, udp ? "%5d: " : "%4d: ", n++);
		aprocfs_inaddr(sb, family, laddr, tcp || udp ?
		    ntohs(xi->inp_inc.inc_lport) : xi->inp_ip_p);
		sbuf_putc(sb, ' ');
		aprocfs_inaddr(sb, family, faddr, ntohs(xi->inp_inc.inc_fport));
		sbuf_printf(sb, " %02X %08X:%08X 00:00000000 00000000 %5u %8d "
		    "%ju ", st, xi->xi_socket.so_snd.sb_cc,
		    xi->xi_socket.so_rcv.sb_cc, xi->xi_socket.so_uid, 0,
		    (uintmax_t)xi->xi_socket.so_gencnt);
		sbuf_cat(sb, tcp ? "1 0000000000000000 100 0 0 10 0\n" :
		    "2 0000000000000000 0\n");
	}
	free(buf, M_APROCFS);
	return (0);
}

static int
aprocfs_if_count(if_t ifp __unused, void *arg)
{

	((struct aprocfs_netctx *)arg)->nc_n++;
	return (0);
}

static int
aprocfs_if_stat(if_t ifp, void *arg)
{
	struct aprocfs_netctx *nc;
	struct aprocfs_ifstat *is;
	int i;

	nc = arg;
	if (nc->nc_n == nc->nc_max)
		return (ENOSPC);
	is = (struct aprocfs_ifstat *)nc->nc_buf + nc->nc_n++;
	strlcpy(is->is_name, if_name(ifp), sizeof(is->is_name));
	for (i = 0; i < IFCOUNTERS; i++)
		is->is_c[i] = if_getcounter(ifp, i);
	return (0);
}

/*
 * dev: the counters of each interface.  The walk runs in the network
 * epoch, where nothing may sleep, so it copies the counters into a buffer
 * made before it.
 */
static void
aprocfs_do_netdev(struct thread *td, struct sbuf *sb)
{
	struct epoch_tracker et;
	struct aprocfs_netctx nc;
	struct aprocfs_ifstat *is;
	int i;

	memset(&nc, 0, sizeof(nc));
	CURVNET_SET(TD_TO_VNET(td));
	NET_EPOCH_ENTER(et);
	if_foreach(aprocfs_if_count, &nc);
	NET_EPOCH_EXIT(et);
	nc.nc_max = nc.nc_n;
	nc.nc_n = 0;
	nc.nc_buf = malloc(sizeof(*is) * MAX(nc.nc_max, 1), M_APROCFS,
	    M_WAITOK);
	NET_EPOCH_ENTER(et);
	if_foreach(aprocfs_if_stat, &nc);
	NET_EPOCH_EXIT(et);
	CURVNET_RESTORE();
	sbuf_printf(sb, "Inter-|   Receive%48s|  Transmit\n face |bytes    "
	    "packets errs drop fifo frame compressed multicast|bytes    "
	    "packets errs drop fifo colls carrier compressed\n", "");
	for (i = 0; i < nc.nc_n; i++) {
		is = (struct aprocfs_ifstat *)nc.nc_buf + i;
		sbuf_printf(sb, "%6s:%8ju %7ju %4ju %4ju    0     0          0 "
		    "%9ju %8ju %7ju %4ju %4ju    0 %5ju       0          0\n",
		    is->is_name, (uintmax_t)is->is_c[IFCOUNTER_IBYTES],
		    (uintmax_t)is->is_c[IFCOUNTER_IPACKETS],
		    (uintmax_t)is->is_c[IFCOUNTER_IERRORS],
		    (uintmax_t)is->is_c[IFCOUNTER_IQDROPS],
		    (uintmax_t)is->is_c[IFCOUNTER_IMCASTS],
		    (uintmax_t)is->is_c[IFCOUNTER_OBYTES],
		    (uintmax_t)is->is_c[IFCOUNTER_OPACKETS],
		    (uintmax_t)is->is_c[IFCOUNTER_OERRORS],
		    (uintmax_t)is->is_c[IFCOUNTER_OQDROPS],
		    (uintmax_t)is->is_c[IFCOUNTER_COLLISIONS]);
	}
	free(nc.nc_buf, M_APROCFS);
}

#ifdef INET6
static u_int
aprocfs_in6_count(void *arg, struct ifaddr *ifa __unused, u_int count __unused)
{

	((struct aprocfs_netctx *)arg)->nc_n++;
	return (1);
}

static int
aprocfs_in6_ifcount(if_t ifp, void *arg)
{

	(void)if_foreach_addr_type(ifp, AF_INET6, aprocfs_in6_count, arg);
	return (0);
}

/*
 * The scope values are those of toybox ifconfig; Linux marks an address
 * that was not made by autoconfiguration permanent (0x80).
 */
static u_int
aprocfs_in6_fill(void *arg, struct ifaddr *ifa, u_int count __unused)
{
	struct aprocfs_netctx *nc;
	struct in6_ifaddr *ia;
	struct aprocfs_in6 *a;

	nc = arg;
	if (nc->nc_n == nc->nc_max ||
	    prison_if(nc->nc_cred, ifa->ifa_addr) != 0)
		return (0);
	ia = (struct in6_ifaddr *)ifa;
	a = (struct aprocfs_in6 *)nc->nc_buf + nc->nc_n++;
	a->i6_addr = ia->ia_addr.sin6_addr;
	(void)in6_clearscope(&a->i6_addr);
	a->i6_plen = in6_mask2len(&ia->ia_prefixmask.sin6_addr, NULL);
	if (IN6_IS_ADDR_LOOPBACK(&a->i6_addr))
		a->i6_scope = 0x10;
	else if (IN6_IS_ADDR_LINKLOCAL(&a->i6_addr))
		a->i6_scope = 0x20;
	else if (IN6_IS_ADDR_SITELOCAL(&a->i6_addr))
		a->i6_scope = 0x40;
	else
		a->i6_scope = 0;
	a->i6_flags = (ia->ia6_flags & (IN6_IFF_AUTOCONF |
	    IN6_IFF_TEMPORARY)) == 0 ? 0x80 : 0;
	a->i6_index = if_getindex(ifa->ifa_ifp);
	strlcpy(a->i6_name, if_name(ifa->ifa_ifp), sizeof(a->i6_name));
	return (1);
}

static int
aprocfs_in6_if(if_t ifp, void *arg)
{

	(void)if_foreach_addr_type(ifp, AF_INET6, aprocfs_in6_fill, arg);
	return (0);
}

/* if_inet6: one line for each IPv6 address, copied out of the epoch. */
static void
aprocfs_do_ifinet6(struct thread *td, struct sbuf *sb)
{
	struct epoch_tracker et;
	struct aprocfs_netctx nc;
	struct aprocfs_in6 *a;
	int i, j;

	memset(&nc, 0, sizeof(nc));
	nc.nc_cred = td->td_ucred;
	CURVNET_SET(TD_TO_VNET(td));
	NET_EPOCH_ENTER(et);
	if_foreach(aprocfs_in6_ifcount, &nc);
	NET_EPOCH_EXIT(et);
	nc.nc_max = nc.nc_n;
	nc.nc_n = 0;
	nc.nc_buf = malloc(sizeof(*a) * MAX(nc.nc_max, 1), M_APROCFS,
	    M_WAITOK);
	NET_EPOCH_ENTER(et);
	if_foreach(aprocfs_in6_if, &nc);
	NET_EPOCH_EXIT(et);
	CURVNET_RESTORE();
	for (i = 0; i < nc.nc_n; i++) {
		a = (struct aprocfs_in6 *)nc.nc_buf + i;
		for (j = 0; j < 16; j++)
			sbuf_printf(sb, "%02x", a->i6_addr.s6_addr[j]);
		sbuf_printf(sb, " %02x %02x %02x %02x %8s\n", a->i6_index,
		    a->i6_plen, a->i6_scope, a->i6_flags, a->i6_name);
	}
	free(nc.nc_buf, M_APROCFS);
}
#endif

#ifdef INET
static int
aprocfs_rt_count(struct rtentry *rt __unused, void *arg)
{

	((struct aprocfs_netctx *)arg)->nc_n++;
	return (0);
}

static int
aprocfs_rt_fill(struct rtentry *rt, void *arg)
{
	struct aprocfs_netctx *nc;
	struct nhop_object *nh;
	struct aprocfs_rt *r;
	struct in_addr dst;
	uint32_t scopeid;
	int plen;

	nc = arg;
	if (nc->nc_n == nc->nc_max || !rt_is_exportable(rt, nc->nc_cred))
		return (0);
	r = (struct aprocfs_rt *)nc->nc_buf + nc->nc_n++;
	rt_get_inet_prefix_plen(rt, &dst, &plen, &scopeid);
	nh = rt_get_raw_nhop(rt);
#ifdef ROUTE_MPATH
	/* As Linux, a route with more than one hop shows its first. */
	if (NH_IS_NHGRP(nh)) {
		uint32_t num;

		nh = nhgrp_get_nhops((struct nhgrp_object *)nh, &num)[0].nh;
	}
#endif
	r->rt_dst = dst.s_addr;
	r->rt_mask = plen == 0 ? 0 : htonl(~0U << (32 - plen));
	r->rt_gw = (nh->nh_flags & NHF_GATEWAY) != 0 ?
	    nh->gw4_sa.sin_addr.s_addr : 0;
	r->rt_flags = RTF_UP | ((nh->nh_flags & NHF_GATEWAY) != 0 ?
	    RTF_GATEWAY : 0) | (plen == 32 ? RTF_HOST : 0);
	strlcpy(r->rt_name, if_name(nh->nh_ifp), sizeof(r->rt_name));
	return (0);
}

/*
 * route: the IPv4 routes of the reader's FIB.  The walk holds the lock of
 * the table, so it copies the routes into a buffer made before it.  The
 * three flags have the Linux values.
 */
static void
aprocfs_do_route(struct thread *td, struct sbuf *sb)
{
	struct aprocfs_netctx nc;
	struct aprocfs_rt *r;
	u_int fib;
	int i;

	fib = td->td_proc->p_fibnum;
	memset(&nc, 0, sizeof(nc));
	nc.nc_cred = td->td_ucred;
	CURVNET_SET(TD_TO_VNET(td));
	rib_walk(fib, AF_INET, false, aprocfs_rt_count, &nc);
	nc.nc_max = nc.nc_n;
	nc.nc_n = 0;
	nc.nc_buf = malloc(sizeof(*r) * MAX(nc.nc_max, 1), M_APROCFS,
	    M_WAITOK);
	rib_walk(fib, AF_INET, false, aprocfs_rt_fill, &nc);
	CURVNET_RESTORE();
	sbuf_cat(sb, "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\t"
	    "Metric\tMask\t\tMTU\tWindow\tIRTT\n");
	for (i = 0; i < nc.nc_n; i++) {
		r = (struct aprocfs_rt *)nc.nc_buf + i;
		sbuf_printf(sb, "%s\t%08X\t%08X\t%04X\t0\t0\t0\t%08X\t0\t0\t"
		    "0\n", r->rt_name, r->rt_dst, r->rt_gw, r->rt_flags,
		    r->rt_mask);
	}
	free(nc.nc_buf, M_APROCFS);
}
#endif

/* Copy the first link level address.  if_addr is not safe in a detach. */
static u_int
aprocfs_lladdr_cb(void *arg, struct sockaddr_dl *sdl, u_int count)
{
	struct aprocfs_lladdr *al;

	if (count != 0)
		return (0);
	al = arg;
	al->al_len = MIN(sdl->sdl_alen, sizeof(al->al_addr));
	memcpy(al->al_addr, LLADDR(sdl), al->al_len);
	return (1);
}

/*
 * address: the link level address in the form of Linux.  The loopback
 * interface has none on FreeBSD; Linux gives it six zero bytes.
 */
static int
aprocfs_do_netaddr(struct thread *td, const struct aprocfs_key *key,
    struct sbuf *sb)
{
	struct epoch_tracker et;
	struct aprocfs_lladdr al;
	u_int i;
	if_t ifp;

	memset(&al, 0, sizeof(al));
	CURVNET_SET(TD_TO_VNET(td));
	NET_EPOCH_ENTER(et);
	ifp = ifnet_byindex(key->ak_id);
	if (ifp != NULL) {
		(void)if_foreach_lladdr(ifp, aprocfs_lladdr_cb, &al);
		if (al.al_len == 0 && if_gettype(ifp) == IFT_LOOP)
			al.al_len = 6;
	}
	NET_EPOCH_EXIT(et);
	CURVNET_RESTORE();
	if (ifp == NULL)
		return (ENOENT);
	for (i = 0; i < al.al_len; i++)
		sbuf_printf(sb, i == 0 ? "%02x" : ":%02x", al.al_addr[i]);
	sbuf_putc(sb, '\n');
	return (0);
}
