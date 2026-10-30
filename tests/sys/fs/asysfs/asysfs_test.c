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
 * Tests of asysfs(4).  The CPU lists are parsed as bionic's
 * sysconf(_SC_NPROCESSORS_ONLN) test parses them, and class/net is read as
 * bionic's ifaddrs.getifaddrs_interfaces test reads it.
 */

#include <sys/param.h>
#include <sys/ioctl.h>
#include <sys/jail.h>
#include <sys/linker.h>
#include <sys/module.h>
#include <sys/mount.h>
#include <sys/socket.h>
#include <sys/sockio.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/uio.h>
#include <sys/wait.h>

#include <net/if.h>
#include <net/if_dl.h>
#include <net/if_types.h>

#include <atf-c.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <jail.h>
#include <mntopts.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define	MNT	"mnt"
#define	CPU	MNT "/devices/system/cpu"
#define	NET	MNT "/class/net"
/* The most interfaces that a test compares. */
#define	MAXIF	64

struct iflist {
	char	names[MAXIF][IFNAMSIZ];
	int	count;
};

static void
mount_asysfs(void)
{
	struct iovec *iov;
	char errmsg[256];
	int error, iovlen;

	ATF_REQUIRE_EQ(0, mkdir(MNT, 0755));
	iov = NULL;
	iovlen = 0;
	build_iovec(&iov, &iovlen, __DECONST(char *, "fstype"),
	    __DECONST(char *, "asysfs"), (size_t)-1);
	build_iovec(&iov, &iovlen, __DECONST(char *, "fspath"),
	    __DECONST(char *, MNT), (size_t)-1);
	build_iovec(&iov, &iovlen, __DECONST(char *, "errmsg"), errmsg,
	    sizeof(errmsg));
	errmsg[0] = '\0';
	error = nmount(iov, iovlen, 0);
	ATF_REQUIRE_MSG(error == 0, "nmount: %s",
	    errmsg[0] != '\0' ? errmsg : strerror(errno));
	free_iovec(&iov, &iovlen);
}

static void
read_node(const char *path, char *buf, size_t size)
{
	ssize_t n;
	int fd;

	fd = open(path, O_RDONLY);
	ATF_REQUIRE_MSG(fd >= 0, "open %s: %s", path, strerror(errno));
	n = read(fd, buf, size - 1);
	ATF_REQUIRE(n > 0);
	buf[n] = '\0';
	close(fd);
}

/* Count the CPUs of a list such as "0-3,6". */
static int
count_cpus(const char *list)
{
	const char *p;
	char *end;
	long first, last;
	int count;

	count = 0;
	for (p = list; *p != '\0' && *p != '\n';) {
		first = strtol(p, &end, 10);
		ATF_REQUIRE(end != p);
		last = first;
		if (*end == '-') {
			p = end + 1;
			last = strtol(p, &end, 10);
			ATF_REQUIRE(end != p && last >= first);
		}
		count += last - first + 1;
		p = end;
		if (*p == ',')
			p++;
	}
	ATF_REQUIRE_EQ('\n', *p);
	return (count);
}

static int
name_cmp(const void *a, const void *b)
{

	return (strcmp(a, b));
}

static bool
iflist_add(struct iflist *l, const char *name)
{

	if (l->count == MAXIF || strlen(name) >= IFNAMSIZ)
		return (false);
	strlcpy(l->names[l->count++], name, IFNAMSIZ);
	return (true);
}

/* The AF_LINK names of getifaddrs(3), sorted. */
static bool
iflist_getifaddrs(struct iflist *l)
{
	struct ifaddrs *ifa, *ifap;
	bool ok;

	l->count = 0;
	if (getifaddrs(&ifap) != 0)
		return (false);
	ok = true;
	for (ifa = ifap; ifa != NULL && ok; ifa = ifa->ifa_next) {
		if (ifa->ifa_addr != NULL &&
		    ifa->ifa_addr->sa_family == AF_LINK)
			ok = iflist_add(l, ifa->ifa_name);
	}
	freeifaddrs(ifap);
	qsort(l->names, l->count, IFNAMSIZ, name_cmp);
	return (ok);
}

/*
 * The links of class/net, sorted.  Each link must lead to the directory of
 * its interface.
 */
static bool
iflist_classnet(const char *net, struct iflist *l)
{
	char buf[PATH_MAX], path[PATH_MAX], want[PATH_MAX];
	struct dirent *de;
	struct stat sb;
	ssize_t n;
	DIR *d;
	bool ok;

	l->count = 0;
	d = opendir(net);
	if (d == NULL)
		return (false);
	ok = true;
	while (ok && (de = readdir(d)) != NULL) {
		if (de->d_type != DT_LNK)
			continue;
		snprintf(path, sizeof(path), "%s/%s", net, de->d_name);
		snprintf(want, sizeof(want), "../../devices/virtual/net/%s",
		    de->d_name);
		n = readlink(path, buf, sizeof(buf) - 1);
		ok = n > 0;
		if (ok) {
			buf[n] = '\0';
			ok = strcmp(buf, want) == 0 && stat(path, &sb) == 0 &&
			    S_ISDIR(sb.st_mode) &&
			    iflist_add(l, de->d_name);
		}
	}
	closedir(d);
	qsort(l->names, l->count, IFNAMSIZ, name_cmp);
	return (ok);
}

static bool
iflist_equal(const struct iflist *a, const struct iflist *b)
{
	int i;

	if (a->count != b->count)
		return (false);
	for (i = 0; i < a->count; i++) {
		if (strcmp(a->names[i], b->names[i]) != 0)
			return (false);
	}
	return (true);
}

static bool
iflist_has(const struct iflist *l, const char *name)
{
	int i;

	for (i = 0; i < l->count; i++) {
		if (strcmp(l->names[i], name) == 0)
			return (true);
	}
	return (false);
}

#define	ASYSFS_TC(name, description)					\
	ATF_TC_WITH_CLEANUP(name);					\
	ATF_TC_HEAD(name, tc)						\
	{								\
		atf_tc_set_md_var(tc, "descr", description);		\
		atf_tc_set_md_var(tc, "require.user", "root");		\
		atf_tc_set_md_var(tc, "require.kmods", "asysfs");	\
		atf_tc_set_md_var(tc, "timeout", "30");			\
	}								\
	ATF_TC_CLEANUP(name, tc)					\
	{								\
		(void)unmount(MNT, MNT_FORCE);				\
	}

ASYSFS_TC(cpu_online, "online lists hw.ncpu CPUs");
ASYSFS_TC(cpu_present, "present is the same as online");
ASYSFS_TC(cpu_possible, "possible is 0 to kern.smp.maxid");
ASYSFS_TC(readonly, "The nodes cannot be written");
ASYSFS_TC(fsync, "fsync(2) and fdatasync(2) give 0, as on Linux sysfs");
ASYSFS_TC(blksize, "Each node has st_blksize of a page, as Linux sysfs");
ASYSFS_TC(class_net, "class/net has a link for each interface");
ASYSFS_TC(class_net_address, "address has the link address of an interface");
ASYSFS_TC(unload_busy, "The module does not unload while mounted");

ATF_TC_BODY(cpu_online, tc)
{
	char buf[256];
	size_t len;
	int ncpu;

	mount_asysfs();
	read_node(CPU "/online", buf, sizeof(buf));
	len = sizeof(ncpu);
	ATF_REQUIRE_EQ(0, sysctlbyname("hw.ncpu", &ncpu, &len, NULL, 0));
	ATF_CHECK_EQ(ncpu, count_cpus(buf));
}

ATF_TC_BODY(cpu_present, tc)
{
	char online[256], present[256];

	mount_asysfs();
	read_node(CPU "/online", online, sizeof(online));
	read_node(CPU "/present", present, sizeof(present));
	ATF_CHECK_STREQ(online, present);
}

ATF_TC_BODY(cpu_possible, tc)
{
	char buf[256], want[64];
	size_t len;
	int maxid;

	mount_asysfs();
	read_node(CPU "/possible", buf, sizeof(buf));
	len = sizeof(maxid);
	ATF_REQUIRE_EQ(0, sysctlbyname("kern.smp.maxid", &maxid, &len, NULL,
	    0));
	snprintf(want, sizeof(want), "0-%d\n", maxid);
	ATF_CHECK_STREQ(want, buf);
}

ATF_TC_BODY(readonly, tc)
{

	mount_asysfs();
	ATF_CHECK_ERRNO(EACCES, open(CPU "/online", O_WRONLY) == -1);
	ATF_CHECK(unlink(CPU "/online") == -1);
	ATF_CHECK(mkdir(NET "/new", 0755) == -1);
}

ATF_TC_BODY(fsync, tc)
{
	int fd;

	mount_asysfs();
	fd = open(CPU "/online", O_RDONLY);
	ATF_REQUIRE(fd >= 0);
	ATF_CHECK_EQ(0, fsync(fd));
	ATF_CHECK_EQ(0, fdatasync(fd));
	close(fd);
}

ATF_TC_BODY(blksize, tc)
{
	static const char *const paths[] = {
		MNT, NET, NET "/lo0", CPU "/online"
	};
	struct stat sb;
	size_t i;

	mount_asysfs();
	for (i = 0; i < nitems(paths); i++) {
		ATF_REQUIRE_MSG(lstat(paths[i], &sb) == 0, "lstat %s: %s",
		    paths[i], strerror(errno));
		ATF_CHECK_EQ_MSG(getpagesize(), sb.st_blksize, "%s: %d",
		    paths[i], (int)sb.st_blksize);
	}
}

ATF_TC_BODY(class_net, tc)
{
	struct iflist links, want;

	mount_asysfs();
	ATF_REQUIRE(iflist_getifaddrs(&want));
	ATF_REQUIRE(iflist_classnet(NET, &links));
	ATF_CHECK(iflist_has(&links, "lo0"));
	ATF_CHECK_MSG(iflist_equal(&want, &links),
	    "%d interfaces, %d links", want.count, links.count);
}

ATF_TC_BODY(class_net_address, tc)
{
	char buf[128], path[128], want[128];
	struct ifaddrs *ifa, *ifap;
	struct sockaddr_dl *sdl;
	int i, n;

	mount_asysfs();
	ATF_REQUIRE_EQ(0, getifaddrs(&ifap));
	for (ifa = ifap; ifa != NULL; ifa = ifa->ifa_next) {
		if (ifa->ifa_addr == NULL ||
		    ifa->ifa_addr->sa_family != AF_LINK)
			continue;
		sdl = (struct sockaddr_dl *)ifa->ifa_addr;
		/* Linux gives the loopback interface six zero bytes. */
		if (sdl->sdl_alen == 0 && sdl->sdl_type == IFT_LOOP)
			strlcpy(want, "00:00:00:00:00:00", sizeof(want));
		else
			want[0] = '\0';
		for (i = 0, n = 0; i < sdl->sdl_alen; i++)
			n += snprintf(want + n, sizeof(want) - n,
			    i == 0 ? "%02x" : ":%02x", (u_char)LLADDR(sdl)[i]);
		strlcat(want, "\n", sizeof(want));
		snprintf(path, sizeof(path), NET "/%s/address", ifa->ifa_name);
		read_node(path, buf, sizeof(buf));
		ATF_CHECK_STREQ_MSG(want, buf, "%s", ifa->ifa_name);
	}
	freeifaddrs(ifap);
}

ATF_TC_BODY(unload_busy, tc)
{
	int id;

	mount_asysfs();
	id = kldfind("aprocfs.ko");
	if (id < 0)
		atf_tc_skip("asysfs is not in a loaded module");
	ATF_CHECK_ERRNO(EBUSY, kldunload(id) == -1);
	/* aprocfs is in the same file and stays too. */
	ATF_CHECK(modfind("aprocfs") != -1);
}

/*
 * A vnet jail sees its own interfaces only: lo0 and the end of an epair
 * that moves into it.  The epair name goes to a file for the cleanup.
 */
#define	VNET_JAIL	"asysfs_test_vnet"

ATF_TC_WITH_CLEANUP(class_net_vnet);
ATF_TC_HEAD(class_net_vnet, tc)
{
	atf_tc_set_md_var(tc, "descr", "A vnet jail sees only its interfaces");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "require.kmods", "asysfs if_epair");
	atf_tc_set_md_var(tc, "timeout", "30");
}

ATF_TC_BODY(class_net_vnet, tc)
{
	char a[IFNAMSIZ], b[IFNAMSIZ], net[PATH_MAX];
	struct iflist host, jailed, want;
	struct ifreq ifr;
	pid_t child;
	int fd, jid, s, status;

	mount_asysfs();
	ATF_REQUIRE(getcwd(net, sizeof(net)) != NULL);
	ATF_REQUIRE(strlcat(net, "/" NET, sizeof(net)) < sizeof(net));
	s = socket(AF_LOCAL, SOCK_DGRAM, 0);
	ATF_REQUIRE(s >= 0);
	memset(&ifr, 0, sizeof(ifr));
	strlcpy(ifr.ifr_name, "epair", sizeof(ifr.ifr_name));
	ATF_REQUIRE_MSG(ioctl(s, SIOCIFCREATE2, &ifr) == 0,
	    "SIOCIFCREATE2: %s", strerror(errno));
	strlcpy(a, ifr.ifr_name, sizeof(a));
	fd = open("epair", O_WRONLY | O_CREAT | O_TRUNC, 0644);
	ATF_REQUIRE(fd >= 0);
	ATF_REQUIRE_EQ((ssize_t)strlen(a), write(fd, a, strlen(a)));
	close(fd);
	strlcpy(b, a, sizeof(b));
	b[strlen(b) - 1] = 'b';

	jid = jail_setv(JAIL_CREATE, "name", VNET_JAIL, "path", "/",
	    "vnet", "new", "persist", "true", NULL);
	ATF_REQUIRE_MSG(jid > 0, "jail_setv: %s", jail_errmsg);
	strlcpy(ifr.ifr_name, b, sizeof(ifr.ifr_name));
	ifr.ifr_jid = jid;
	ATF_REQUIRE_MSG(ioctl(s, SIOCSIFVNET, &ifr) == 0, "SIOCSIFVNET: %s",
	    strerror(errno));

	ATF_REQUIRE(iflist_classnet(NET, &host));
	ATF_CHECK(iflist_has(&host, a));
	ATF_CHECK(!iflist_has(&host, b));

	child = fork();
	ATF_REQUIRE(child >= 0);
	if (child == 0) {
		if (jail_attach(jid) != 0)
			_exit(10);
		if (!iflist_getifaddrs(&want) || !iflist_classnet(net, &jailed))
			_exit(11);
		if (!iflist_equal(&want, &jailed))
			_exit(12);
		if (jailed.count != 2 || !iflist_has(&jailed, "lo0") ||
		    !iflist_has(&jailed, b))
			_exit(13);
		_exit(0);
	}
	ATF_REQUIRE_EQ(child, waitpid(child, &status, 0));
	ATF_CHECK_MSG(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "child status %#x", status);

	(void)jail_remove(jid);
	strlcpy(ifr.ifr_name, a, sizeof(ifr.ifr_name));
	ATF_CHECK_MSG(ioctl(s, SIOCIFDESTROY, &ifr) == 0, "SIOCIFDESTROY: %s",
	    strerror(errno));
	(void)unlink("epair");
	close(s);
	ATF_REQUIRE(iflist_classnet(NET, &host));
	ATF_CHECK(!iflist_has(&host, a));
}

ATF_TC_CLEANUP(class_net_vnet, tc)
{
	struct ifreq ifr;
	ssize_t n;
	int fd, jid, s;

	jid = jail_getid(VNET_JAIL);
	if (jid > 0)
		(void)jail_remove(jid);
	fd = open("epair", O_RDONLY);
	if (fd >= 0) {
		memset(&ifr, 0, sizeof(ifr));
		n = read(fd, ifr.ifr_name, sizeof(ifr.ifr_name) - 1);
		close(fd);
		s = socket(AF_LOCAL, SOCK_DGRAM, 0);
		if (n > 0 && s >= 0)
			(void)ioctl(s, SIOCIFDESTROY, &ifr);
		if (s >= 0)
			close(s);
	}
	(void)unmount(MNT, MNT_FORCE);
}

ATF_TP_ADD_TCS(tp)
{

	ATF_TP_ADD_TC(tp, cpu_online);
	ATF_TP_ADD_TC(tp, cpu_present);
	ATF_TP_ADD_TC(tp, cpu_possible);
	ATF_TP_ADD_TC(tp, readonly);
	ATF_TP_ADD_TC(tp, fsync);
	ATF_TP_ADD_TC(tp, blksize);
	ATF_TP_ADD_TC(tp, class_net);
	ATF_TP_ADD_TC(tp, class_net_address);
	ATF_TP_ADD_TC(tp, class_net_vnet);
	ATF_TP_ADD_TC(tp, unload_busy);
	return (atf_no_error());
}
