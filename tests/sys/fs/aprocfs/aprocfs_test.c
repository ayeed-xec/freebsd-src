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
 * Tests of aprocfs(5).  Each node is parsed with the rules of the Android
 * code that reads it: libprocinfo for stat, status and maps.
 */

#include <sys/param.h>
#include <sys/capsicum.h>
#include <sys/jail.h>
#include <sys/linker.h>
#include <sys/mman.h>
#include <sys/module.h>
#include <sys/mount.h>
#include <sys/resource.h>
#include <sys/sched.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/thr.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <sys/user.h>
#include <sys/utsname.h>
#include <sys/wait.h>

#include <net/if.h>
#include <netinet/in.h>

#include <atf-c.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <jail.h>
#include <limits.h>
#include <memstat.h>
#include <mntopts.h>
#include <pthread.h>
#include <pthread_np.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "../../kern/extra_syscalls.h"

#define	MNT	"mnt"
#define	TMPMNT	"tmp dir"	/* a space, for the escape of mounts */

static void
mount_fs(const char *fstype, const char *path)
{
	struct iovec *iov;
	char errmsg[256];
	int error, iovlen;

	ATF_REQUIRE_EQ(0, mkdir(path, 0755));
	iov = NULL;
	iovlen = 0;
	build_iovec(&iov, &iovlen, __DECONST(char *, "fstype"),
	    __DECONST(char *, fstype), (size_t)-1);
	build_iovec(&iov, &iovlen, __DECONST(char *, "fspath"),
	    __DECONST(char *, path), (size_t)-1);
	build_iovec(&iov, &iovlen, __DECONST(char *, "errmsg"), errmsg,
	    sizeof(errmsg));
	errmsg[0] = '\0';
	error = nmount(iov, iovlen, 0);
	ATF_REQUIRE_MSG(error == 0, "nmount %s: %s", fstype,
	    errmsg[0] != '\0' ? errmsg : strerror(errno));
	free_iovec(&iov, &iovlen);
}

static void
mount_aprocfs(void)
{

	mount_fs("aprocfs", MNT);
}

/* Read a whole node; return its length.  The buffer ends with a NUL. */
static ssize_t
read_node(const char *path, char *buf, size_t size)
{
	ssize_t len, n;
	int fd;

	fd = open(path, O_RDONLY);
	ATF_REQUIRE_MSG(fd >= 0, "open %s: %s", path, strerror(errno));
	len = 0;
	while ((n = read(fd, buf + len, size - 1 - len)) > 0)
		len += n;
	ATF_REQUIRE_MSG(n == 0, "read %s: %s", path, strerror(errno));
	ATF_REQUIRE((size_t)len < size - 1);
	buf[len] = '\0';
	close(fd);
	return (len);
}

static long
self_tid(void)
{
	long tid;

	ATF_REQUIRE_EQ(0, thr_self(&tid));
	return (tid);
}

static bool
dir_has(const char *path, const char *name)
{
	struct dirent *de;
	DIR *d;
	bool found;

	d = opendir(path);
	ATF_REQUIRE_MSG(d != NULL, "opendir %s: %s", path, strerror(errno));
	found = false;
	while ((de = readdir(d)) != NULL) {
		if (strcmp(de->d_name, name) == 0)
			found = true;
	}
	closedir(d);
	return (found);
}

/* The fields of stat after the comm, as libprocinfo splits them. */
static int
stat_fields(const char *stat, char fields[][32], int max)
{
	const char *p;
	size_t len;
	int n;

	p = strrchr(stat, ')');
	ATF_REQUIRE(p != NULL && p[1] == ' ');
	p += 2;
	for (n = 0; n < max && *p != '\0' && *p != '\n'; n++) {
		len = strcspn(p, " \n");
		ATF_REQUIRE(len < 32);
		memcpy(fields[n], p, len);
		fields[n][len] = '\0';
		p += len;
		if (*p == ' ')
			p++;
	}
	return (n);
}

/* The value of a status line, as libprocinfo finds it. */
static bool
status_field(const char *status, const char *header, char *val, size_t size)
{
	const char *line, *tab, *nl;
	size_t len;

	for (line = status; *line != '\0'; line = nl + 1) {
		nl = strchr(line, '\n');
		ATF_REQUIRE(nl != NULL);
		tab = strchr(line, '\t');
		if (tab == NULL || tab > nl)
			continue;
		if ((size_t)(tab - line) == strlen(header) &&
		    strncmp(line, header, tab - line) == 0) {
			len = nl - tab - 1;
			ATF_REQUIRE(len < size);
			memcpy(val, tab + 1, len);
			val[len] = '\0';
			return (true);
		}
	}
	return (false);
}

/* One maps line, with the checks of libprocinfo ParseMapsFileLine(). */
struct mapline {
	unsigned long	start;
	unsigned long	end;
	char		perms[5];
	unsigned long	pgoff;
	unsigned long	inode;
	const char	*name;
};

static void
parse_mapline(char *line, struct mapline *ml)
{
	char *p, *end;

	p = line;
	ml->start = strtoul(p, &end, 16);
	ATF_REQUIRE(end != p && *end == '-');
	p = end + 1;
	ml->end = strtoul(p, &end, 16);
	ATF_REQUIRE(end != p && *end == ' ');
	p = end + 1;
	ATF_REQUIRE(strchr("r-", p[0]) != NULL);
	ATF_REQUIRE(strchr("w-", p[1]) != NULL);
	ATF_REQUIRE(strchr("x-", p[2]) != NULL);
	ATF_REQUIRE(strchr("ps", p[3]) != NULL && p[4] == ' ');
	memcpy(ml->perms, p, 4);
	ml->perms[4] = '\0';
	p += 5;
	ml->pgoff = strtoul(p, &end, 16);
	ATF_REQUIRE(end != p && *end == ' ');
	p = end + 1;
	strtoul(p, &end, 16);
	ATF_REQUIRE(end != p && *end == ':');
	p = end + 1;
	strtoul(p, &end, 16);
	ATF_REQUIRE(end != p && *end == ' ');
	p = end + 1;
	ml->inode = strtoul(p, &end, 10);
	ATF_REQUIRE(end != p && (*end == '\0' || *end == ' '));
	p = end;
	while (*p == ' ')
		p++;
	ml->name = p;
}

static void
proc_path(char *buf, size_t size, pid_t pid, const char *node)
{

	snprintf(buf, size, MNT "/%d/%s", (int)pid, node);
}

#define	APROCFS_TC(name, description)					\
	ATF_TC_WITH_CLEANUP(name);					\
	ATF_TC_HEAD(name, tc)						\
	{								\
		atf_tc_set_md_var(tc, "descr", description);		\
		atf_tc_set_md_var(tc, "require.user", "root");		\
		atf_tc_set_md_var(tc, "require.kmods", "aprocfs");	\
		atf_tc_set_md_var(tc, "timeout", "60");			\
	}								\
	ATF_TC_CLEANUP(name, tc)					\
	{								\
		(void)unmount(MNT, MNT_FORCE);				\
		(void)unmount(TMPMNT, MNT_FORCE);			\
	}

APROCFS_TC(root, "The root lists self, sys, version and the processes");
ATF_TC_BODY(root, tc)
{
	char name[32];
	struct stat sb;

	mount_aprocfs();
	ATF_CHECK(dir_has(MNT, "self"));
	ATF_CHECK(dir_has(MNT, "sys"));
	ATF_CHECK(dir_has(MNT, "version"));
	snprintf(name, sizeof(name), "%d", getpid());
	ATF_CHECK(dir_has(MNT, name));
	/* A thread id resolves but is not listed, as on Linux. */
	snprintf(name, sizeof(name), "%ld", self_tid());
	ATF_CHECK(!dir_has(MNT, name));
	snprintf(name, sizeof(name), MNT "/%ld", self_tid());
	ATF_REQUIRE_EQ(0, stat(name, &sb));
	ATF_CHECK(S_ISDIR(sb.st_mode));
	ATF_CHECK_ERRNO(ENOENT, stat(MNT "/0", &sb) == -1);
	ATF_CHECK_ERRNO(ENOENT, stat(MNT "/01", &sb) == -1);
}

APROCFS_TC(self, "self is a link to the pid of the reader");
ATF_TC_BODY(self, tc)
{
	char buf[32], want[32];
	ssize_t len;

	mount_aprocfs();
	len = readlink(MNT "/self", buf, sizeof(buf));
	ATF_REQUIRE(len > 0);
	buf[len] = '\0';
	snprintf(want, sizeof(want), "%d", getpid());
	ATF_CHECK_STREQ(want, buf);
}

APROCFS_TC(version, "version has the FreeBSD uname values");
ATF_TC_BODY(version, tc)
{
	char buf[1024], release[64], want[128];
	size_t len;

	mount_aprocfs();
	read_node(MNT "/version", buf, sizeof(buf));
	len = sizeof(release);
	ATF_REQUIRE_EQ(0, sysctlbyname("kern.osrelease", release, &len, NULL,
	    0));
	snprintf(want, sizeof(want), "FreeBSD version %s (", release);
	ATF_CHECK_MSG(strncmp(buf, want, strlen(want)) == 0, "%s", buf);
	len = strlen(buf);
	ATF_CHECK(len > 2 && strcmp(buf + len - 2, ")\n") == 0);
}

APROCFS_TC(pid_max, "pid_max is one above the largest thread id");
ATF_TC_BODY(pid_max, tc)
{
	char buf[64];
	size_t len;
	long pidmax;
	int maxthread;

	mount_aprocfs();
	read_node(MNT "/sys/kernel/pid_max", buf, sizeof(buf));
	ATF_REQUIRE_EQ(1, sscanf(buf, "%ld", &pidmax));
	len = sizeof(maxthread);
	ATF_REQUIRE_EQ(0, sysctlbyname("kern.maxthread", &maxthread, &len,
	    NULL, 0));
	ATF_CHECK_EQ(100000 + maxthread, pidmax);
	ATF_CHECK(pidmax > self_tid());
	ATF_CHECK(pidmax > getpid());
}

APROCFS_TC(uptime, "uptime has the uptime and the idle time in seconds");
ATF_TC_BODY(uptime, tc)
{
	char buf[128];
	struct timespec ts;
	unsigned long idle, idlecs, up, upcs;
	int ncpu;
	size_t len;

	mount_aprocfs();
	read_node(MNT "/uptime", buf, sizeof(buf));
	ATF_REQUIRE_EQ(0, clock_gettime(CLOCK_UPTIME, &ts));
	ATF_REQUIRE_MSG(sscanf(buf, "%lu.%2lu %lu.%2lu\n", &up, &upcs, &idle,
	    &idlecs) == 4, "%s", buf);
	ATF_CHECK(up <= (unsigned long)ts.tv_sec + 1 &&
	    up + 2 >= (unsigned long)ts.tv_sec);
	len = sizeof(ncpu);
	ATF_REQUIRE_EQ(0, sysctlbyname("hw.ncpu", &ncpu, &len, NULL, 0));
	ATF_CHECK(idle <= up * ncpu + ncpu);
}

APROCFS_TC(sysstat, "stat has the cpu lines and the counters of Linux");
ATF_TC_BODY(sysstat, tc)
{
	char *buf, want[32];
	struct timeval bt;
	unsigned long long v[10];
	long blocked, running, btime;
	size_t len;
	int i, ncpu;

	mount_aprocfs();
	buf = malloc(65536);
	ATF_REQUIRE(buf != NULL);
	read_node(MNT "/stat", buf, 65536);
	ATF_CHECK_MSG(sscanf(buf, "cpu  %llu %llu %llu %llu %llu %llu %llu "
	    "%llu %llu %llu\n", &v[0], &v[1], &v[2], &v[3], &v[4], &v[5],
	    &v[6], &v[7], &v[8], &v[9]) == 10, "%.80s", buf);
	len = sizeof(ncpu);
	ATF_REQUIRE_EQ(0, sysctlbyname("hw.ncpu", &ncpu, &len, NULL, 0));
	for (i = 0; i < ncpu; i++) {
		snprintf(want, sizeof(want), "\ncpu%d ", i);
		ATF_CHECK_MSG(strstr(buf, want) != NULL, "no line %s", want);
	}
	len = sizeof(bt);
	ATF_REQUIRE_EQ(0, sysctlbyname("kern.boottime", &bt, &len, NULL, 0));
	ATF_REQUIRE(strstr(buf, "\nbtime ") != NULL);
	ATF_CHECK_EQ(1, sscanf(strstr(buf, "\nbtime "), "\nbtime %ld",
	    &btime));
	ATF_CHECK_EQ((long)bt.tv_sec, btime);
	ATF_CHECK(strstr(buf, "\nintr ") != NULL);
	ATF_CHECK(strstr(buf, "\nctxt ") != NULL);
	ATF_CHECK(strstr(buf, "\nprocesses ") != NULL);
	ATF_REQUIRE(strstr(buf, "\nprocs_running ") != NULL);
	ATF_CHECK_EQ(1, sscanf(strstr(buf, "\nprocs_running "),
	    "\nprocs_running %ld", &running));
	ATF_CHECK(running >= 1);
	ATF_REQUIRE(strstr(buf, "\nprocs_blocked ") != NULL);
	ATF_CHECK_EQ(1, sscanf(strstr(buf, "\nprocs_blocked "),
	    "\nprocs_blocked %ld", &blocked));
	free(buf);
}

APROCFS_TC(meminfo, "meminfo has the Linux keys in the Linux order");
ATF_TC_BODY(meminfo, tc)
{
	static const char *const keys[] = {
		"MemTotal:", "MemFree:", "MemAvailable:", "Buffers:",
		"Cached:", "SwapCached:", "Active:", "Inactive:",
		"SwapTotal:", "SwapFree:", "Shmem:"
	};
	char buf[4096], key[32], *line;
	unsigned long long kb;
	u_int pages;
	size_t i, len;

	mount_aprocfs();
	read_node(MNT "/meminfo", buf, sizeof(buf));
	line = buf;
	for (i = 0; i < nitems(keys); i++) {
		ATF_REQUIRE_MSG(sscanf(line, "%31s %llu kB\n", key, &kb) == 2,
		    "%.40s", line);
		ATF_CHECK_STREQ(keys[i], key);
		/* The key and the value fill 24 columns, as on Linux. */
		ATF_CHECK_EQ(' ', line[24]);
		if (i == 0) {
			len = sizeof(pages);
			ATF_REQUIRE_EQ(0, sysctlbyname(
			    "vm.stats.vm.v_page_count", &pages, &len, NULL, 0));
			ATF_CHECK_EQ((unsigned long long)pages *
			    (getpagesize() / 1024), kb);
		}
		line = strchr(line, '\n');
		ATF_REQUIRE(line != NULL);
		line++;
	}
}

APROCFS_TC(vmstat, "vmstat has the paging counters that vmstat(8) reads");
ATF_TC_BODY(vmstat, tc)
{
	char buf[4096];

	mount_aprocfs();
	read_node(MNT "/vmstat", buf, sizeof(buf));
	ATF_CHECK(strstr(buf, "\npgpgin ") != NULL);
	ATF_CHECK(strstr(buf, "\npgpgout ") != NULL);
	ATF_CHECK(strstr(buf, "\npswpin ") != NULL);
	ATF_CHECK(strstr(buf, "\npswpout ") != NULL);
	ATF_CHECK(strncmp(buf, "nr_free_pages ", 14) == 0);
}

APROCFS_TC(filesystems, "filesystems marks a type without a device nodev");
ATF_TC_BODY(filesystems, tc)
{
	char buf[4096];

	mount_aprocfs();
	read_node(MNT "/filesystems", buf, sizeof(buf));
	ATF_CHECK_MSG(strstr(buf, "\tufs\n") != NULL &&
	    strstr(buf, "nodev\tufs\n") == NULL, "%s", buf);
	ATF_CHECK(strstr(buf, "nodev\ttmpfs\n") != NULL);
	ATF_CHECK(strstr(buf, "nodev\taprocfs\n") != NULL);
	ATF_CHECK(strstr(buf, "nodev\tnullfs\n") != NULL);
}

APROCFS_TC(modules, "modules lists the loaded files but not the kernel");
ATF_TC_BODY(modules, tc)
{
	char buf[16384], addr[32], name[64], state[16], users[256];
	char *line;
	size_t size;
	int refs;
	bool found;

	mount_aprocfs();
	read_node(MNT "/modules", buf, sizeof(buf));
	found = false;
	for (line = buf; *line != '\0'; line = strchr(line, '\n') + 1) {
		ATF_REQUIRE_MSG(sscanf(line, "%63s %zu %d %255s %15s %31s",
		    name, &size, &refs, users, state, addr) == 6, "%.60s",
		    line);
		ATF_CHECK(strcmp(name, "kernel") != 0);
		ATF_CHECK_STREQ("Live", state);
		ATF_CHECK_STREQ("0x0000000000000000", addr);
		if (strcmp(name, "aprocfs") == 0)
			found = true;
		ATF_REQUIRE(strchr(line, '\n') != NULL);
	}
	ATF_CHECK(found);
}

APROCFS_TC(partitions, "partitions lists the disks of the reader's /dev");
ATF_TC_BODY(partitions, tc)
{
	char buf[16384], name[64], path[80], *line;
	struct stat sb;
	unsigned long long blocks;
	u_int maj, min;

	mount_aprocfs();
	read_node(MNT "/partitions", buf, sizeof(buf));
	ATF_REQUIRE(strncmp(buf, "major minor  #blocks  name\n\n", 28) == 0);
	for (line = buf + 28; *line != '\0'; line = strchr(line, '\n') + 1) {
		ATF_REQUIRE_MSG(sscanf(line, " %u %u %llu %63s", &maj, &min,
		    &blocks, name) == 4, "%.60s", line);
		snprintf(path, sizeof(path), "/dev/%s", name);
		ATF_REQUIRE_MSG(stat(path, &sb) == 0, "%s", path);
		ATF_CHECK(S_ISCHR(sb.st_mode));
		ATF_CHECK_EQ(major(sb.st_rdev), (int)maj);
		ATF_CHECK_EQ(minor(sb.st_rdev), (int)min);
		ATF_REQUIRE(strchr(line, '\n') != NULL);
	}
}

APROCFS_TC(cwd, "cwd is a link to the working directory");
ATF_TC_BODY(cwd, tc)
{
	char buf[PATH_MAX], c, path[64], want[PATH_MAX];
	ssize_t len;
	pid_t child;
	int done[2], ready[2], status;

	mount_aprocfs();
	ATF_REQUIRE(getcwd(want, sizeof(want)) != NULL);
	len = readlink(MNT "/self/cwd", buf, sizeof(buf) - 1);
	ATF_REQUIRE(len > 0);
	buf[len] = '\0';
	ATF_CHECK_STREQ(want, buf);

	/* Another process: the directory that it changed to. */
	ATF_REQUIRE_EQ(0, pipe(ready));
	ATF_REQUIRE_EQ(0, pipe(done));
	child = fork();
	ATF_REQUIRE(child >= 0);
	if (child == 0) {
		if (chdir("/tmp") != 0 || write(ready[1], "r", 1) != 1)
			_exit(1);
		(void)read(done[0], &c, 1);
		_exit(0);
	}
	ATF_REQUIRE_EQ(1, read(ready[0], &c, 1));
	proc_path(path, sizeof(path), child, "cwd");
	len = readlink(path, buf, sizeof(buf) - 1);
	ATF_REQUIRE(len > 0);
	buf[len] = '\0';
	ATF_CHECK_STREQ("/tmp", buf);
	ATF_REQUIRE_EQ(1, write(done[1], "d", 1));
	ATF_REQUIRE_EQ(child, waitpid(child, &status, 0));
}

APROCFS_TC(fdinfo, "fdinfo has the offset, flags, mount and inode");
ATF_TC_BODY(fdinfo, tc)
{
	char buf[256], name[16], path[64];
	struct stat sb, sb2;
	long long pos;
	unsigned long long ino;
	unsigned int flags;
	int fd, mntid;

	mount_aprocfs();
	fd = open("data", O_RDWR | O_CREAT | O_APPEND, 0600);
	ATF_REQUIRE(fd >= 0);
	ATF_REQUIRE_EQ(5, write(fd, "hello", 5));
	ATF_REQUIRE_EQ(0, fstat(fd, &sb));
	snprintf(path, sizeof(path), MNT "/self/fdinfo/%d", fd);
	read_node(path, buf, sizeof(buf));
	ATF_REQUIRE_MSG(sscanf(buf, "pos:\t%lld\nflags:\t%o\nmnt_id:\t%d\n"
	    "ino:\t%llu\n", &pos, &flags, &mntid, &ino) == 4, "%s", buf);
	ATF_CHECK_EQ(5, pos);
	ATF_CHECK_EQ(O_RDWR, (int)(flags & O_ACCMODE));
	ATF_CHECK((flags & O_APPEND) != 0);
	ATF_CHECK_EQ((unsigned long long)sb.st_ino, ino);
	ATF_REQUIRE_EQ(0, lstat(path, &sb2));
	ATF_CHECK(S_ISREG(sb2.st_mode));
	snprintf(name, sizeof(name), "%d", fd);
	ATF_CHECK(dir_has(MNT "/self/fdinfo", name));
	close(fd);
	ATF_CHECK_ERRNO(ENOENT, open(path, O_RDONLY) == -1);
}

/* A version 4 UUID in the 8-4-4-4-12 form and a newline. */
static bool
is_uuid(const char *s)
{
	int i;

	for (i = 0; i < 36; i++) {
		if (i == 8 || i == 13 || i == 18 || i == 23) {
			if (s[i] != '-')
				return (false);
		} else if (strchr("0123456789abcdef", s[i]) == NULL ||
		    s[i] == '\0')
			return (false);
	}
	return (s[14] == '4' && strchr("89ab", s[19]) != NULL &&
	    strcmp(s + 36, "\n") == 0);
}

APROCFS_TC(syskernel, "sys/kernel has the names that uname(3) gives");
ATF_TC_BODY(syskernel, tc)
{
	char buf[1024], host[MAXHOSTNAMELEN], want[1024], id1[64], id2[64];
	struct utsname un;
	size_t len;
	int maxthread;

	mount_aprocfs();
	ATF_REQUIRE_EQ(0, uname(&un));
	ATF_REQUIRE_EQ(0, gethostname(host, sizeof(host)));
	read_node(MNT "/sys/kernel/hostname", buf, sizeof(buf));
	snprintf(want, sizeof(want), "%s\n", host);
	ATF_CHECK_STREQ(want, buf);
	read_node(MNT "/sys/kernel/osrelease", buf, sizeof(buf));
	snprintf(want, sizeof(want), "%s\n", un.release);
	ATF_CHECK_STREQ(want, buf);
	read_node(MNT "/sys/kernel/ostype", buf, sizeof(buf));
	ATF_CHECK_STREQ("FreeBSD\n", buf);
	read_node(MNT "/sys/kernel/version", buf, sizeof(buf));
	snprintf(want, sizeof(want), "%s\n", un.version);
	ATF_CHECK_STREQ(want, buf);
	read_node(MNT "/sys/kernel/domainname", buf, sizeof(buf));
	ATF_CHECK(strcmp(buf, "\n") != 0 && strchr(buf, '\n') ==
	    buf + strlen(buf) - 1);
	read_node(MNT "/sys/kernel/threads-max", buf, sizeof(buf));
	len = sizeof(maxthread);
	ATF_REQUIRE_EQ(0, sysctlbyname("kern.maxthread", &maxthread, &len,
	    NULL, 0));
	ATF_CHECK_EQ(maxthread, atoi(buf));
	/* The boot id stays; each read of uuid gives a new one. */
	read_node(MNT "/sys/kernel/random/boot_id", id1, sizeof(id1));
	read_node(MNT "/sys/kernel/random/boot_id", id2, sizeof(id2));
	ATF_CHECK_MSG(is_uuid(id1), "%s", id1);
	ATF_CHECK_STREQ(id1, id2);
	read_node(MNT "/sys/kernel/random/uuid", id1, sizeof(id1));
	read_node(MNT "/sys/kernel/random/uuid", id2, sizeof(id2));
	ATF_CHECK_MSG(is_uuid(id1), "%s", id1);
	ATF_CHECK(strcmp(id1, id2) != 0);
	read_node(MNT "/sys/kernel/random/entropy_avail", buf, sizeof(buf));
	ATF_CHECK_STREQ("256\n", buf);
	read_node(MNT "/sys/kernel/random/poolsize", buf, sizeof(buf));
	ATF_CHECK_STREQ("256\n", buf);
}

APROCFS_TC(stat, "stat has 52 fields in the Linux order");
ATF_TC_BODY(stat, tc)
{
	char buf[2048], comm[32], fields[60][32];
	const char *p;
	int n, nice;

	mount_aprocfs();
	read_node(MNT "/self/stat", buf, sizeof(buf));
	ATF_CHECK_EQ(getpid(), atoi(buf));
	p = strchr(buf, '(');
	ATF_REQUIRE(p != NULL);
	strlcpy(comm, getprogname(), 16);
	ATF_CHECK_MSG(strncmp(p + 1, comm, strlen(comm)) == 0 &&
	    p[1 + strlen(comm)] == ')', "%s", buf);
	n = stat_fields(buf, fields, 60);
	/* pid and comm are fields 1 and 2; fields[0] is field 3. */
	ATF_REQUIRE_EQ(50, n);
	ATF_CHECK_STREQ("R", fields[0]);
	ATF_CHECK_EQ(getppid(), atoi(fields[1]));
	ATF_CHECK_EQ(getpgrp(), atoi(fields[2]));
	ATF_CHECK_EQ(getsid(0), atoi(fields[3]));
	errno = 0;
	nice = getpriority(PRIO_PROCESS, 0);
	ATF_REQUIRE_EQ(0, errno);
	ATF_CHECK_EQ(20 + nice, atoi(fields[15]));
	ATF_CHECK_EQ(nice, atoi(fields[16]));
	ATF_CHECK_EQ(1, atoi(fields[17]));
	ATF_CHECK_EQ(SCHED_OTHER, atoi(fields[38]));
}

static int thread_pipe[2];
static volatile long thread_tid;

static void *
sleeper(void *arg __unused)
{
	char c;

	thread_tid = self_tid();
	(void)read(thread_pipe[0], &c, 1);
	return (NULL);
}

APROCFS_TC(task, "task lists the threads and each has its own stat");
ATF_TC_BODY(task, tc)
{
	char buf[2048], fields[60][32], name[32], path[64];
	pthread_t th;
	int i;

	mount_aprocfs();
	ATF_REQUIRE_EQ(0, pipe(thread_pipe));
	ATF_REQUIRE_EQ(0, pthread_create(&th, NULL, sleeper, NULL));
	for (i = 0; i < 1000 && thread_tid == 0; i++)
		usleep(1000);
	ATF_REQUIRE(thread_tid != 0);
	usleep(100000);

	snprintf(name, sizeof(name), "%ld", self_tid());
	ATF_CHECK(dir_has(MNT "/self/task", name));
	snprintf(name, sizeof(name), "%ld", thread_tid);
	ATF_CHECK(dir_has(MNT "/self/task", name));

	snprintf(path, sizeof(path), MNT "/self/task/%ld/stat", thread_tid);
	read_node(path, buf, sizeof(buf));
	ATF_CHECK_EQ(thread_tid, atol(buf));
	ATF_REQUIRE_EQ(50, stat_fields(buf, fields, 60));
	ATF_CHECK_STREQ("S", fields[0]);
	ATF_CHECK_EQ(2, atoi(fields[17]));

	snprintf(path, sizeof(path), MNT "/%ld/stat", thread_tid);
	read_node(path, buf, sizeof(buf));
	ATF_CHECK_EQ(thread_tid, atol(buf));

	ATF_REQUIRE_EQ(1, write(thread_pipe[1], "x", 1));
	ATF_REQUIRE_EQ(0, pthread_join(th, NULL));
}

/*
 * Count the entries of a directory that are numbers, with reads of bufsize
 * bytes.
 */
static int
count_ids(const char *path, size_t bufsize)
{
	struct dirent *de;
	char *buf;
	off_t base;
	ssize_t n, pos;
	int count, fd;

	buf = malloc(bufsize);
	ATF_REQUIRE(buf != NULL);
	fd = open(path, O_RDONLY | O_DIRECTORY);
	ATF_REQUIRE_MSG(fd >= 0, "open %s: %s", path, strerror(errno));
	count = 0;
	while ((n = getdirentries(fd, buf, bufsize, &base)) > 0) {
		for (pos = 0; pos < n; pos += de->d_reclen) {
			de = (struct dirent *)(void *)(buf + pos);
			ATF_REQUIRE(de->d_reclen > 0);
			if (de->d_name[0] >= '0' && de->d_name[0] <= '9')
				count++;
		}
	}
	ATF_REQUIRE_MSG(n == 0, "getdirentries %s with %zu bytes: %s", path,
	    bufsize, strerror(errno));
	close(fd);
	free(buf);
	return (count);
}

/* One entry, a few, the size that readdir(3) uses, and more than one page. */
static const size_t dirbufs[] = { 64, 200, 512, 4096, 65536 };

#define	BIGDIR	300

APROCFS_TC(large_dirs, "a directory with some hundreds of entries is listed");
ATF_TC_BODY(large_dirs, tc)
{
	pthread_t th[BIGDIR];
	pid_t pids[BIGDIR];
	char c;
	u_int i, j;
	int fds, p[2];

	mount_aprocfs();
	ATF_REQUIRE_EQ(0, pipe(thread_pipe));
	ATF_REQUIRE_EQ(0, pipe(p));
	fds = count_ids(MNT "/self/fd", 512);
	for (i = 0; i < BIGDIR; i++)
		ATF_REQUIRE(dup(p[0]) >= 0);
	for (i = 0; i < BIGDIR; i++) {
		pids[i] = fork();
		ATF_REQUIRE(pids[i] >= 0);
		if (pids[i] == 0) {
			close(p[1]);
			(void)read(p[0], &c, 1);
			_exit(0);
		}
	}
	for (i = 0; i < BIGDIR; i++)
		ATF_REQUIRE_EQ(0, pthread_create(&th[i], NULL, sleeper, NULL));

	for (i = 0; i < nitems(dirbufs); i++) {
		ATF_CHECK_EQ(fds + BIGDIR, count_ids(MNT "/self/fd",
		    dirbufs[i]));
		ATF_CHECK_EQ(1 + BIGDIR, count_ids(MNT "/self/task",
		    dirbufs[i]));
		ATF_CHECK(count_ids(MNT, dirbufs[i]) > BIGDIR);
	}

	ATF_REQUIRE_EQ(0, close(p[1]));
	ATF_REQUIRE_EQ(0, close(thread_pipe[1]));
	for (j = 0; j < BIGDIR; j++) {
		ATF_REQUIRE_EQ(pids[j], waitpid(pids[j], NULL, 0));
		ATF_REQUIRE_EQ(0, pthread_join(th[j], NULL));
	}
}

APROCFS_TC(status, "status has the fields that libprocinfo reads");
ATF_TC_BODY(status, tc)
{
	char buf[4096], val[128], want[64];
	sigset_t set;

	mount_aprocfs();
	sigemptyset(&set);
	sigaddset(&set, SIGUSR1);
	ATF_REQUIRE_EQ(0, sigprocmask(SIG_BLOCK, &set, NULL));
	read_node(MNT "/self/status", buf, sizeof(buf));

	ATF_REQUIRE(status_field(buf, "Name:", val, sizeof(val)));
	ATF_REQUIRE(status_field(buf, "Tgid:", val, sizeof(val)));
	ATF_CHECK_EQ(getpid(), atoi(val));
	ATF_REQUIRE(status_field(buf, "Pid:", val, sizeof(val)));
	ATF_CHECK_EQ(getpid(), atoi(val));
	ATF_REQUIRE(status_field(buf, "PPid:", val, sizeof(val)));
	ATF_CHECK_EQ(getppid(), atoi(val));
	ATF_REQUIRE(status_field(buf, "TracerPid:", val, sizeof(val)));
	ATF_CHECK_EQ(0, atoi(val));
	ATF_REQUIRE(status_field(buf, "Uid:", val, sizeof(val)));
	snprintf(want, sizeof(want), "%u\t%u\t%u\t%u", getuid(), geteuid(),
	    geteuid(), geteuid());
	ATF_CHECK_STREQ(want, val);
	ATF_REQUIRE(status_field(buf, "Gid:", val, sizeof(val)));
	ATF_CHECK_EQ(getgid(), (gid_t)atoi(val));
	ATF_REQUIRE(status_field(buf, "Threads:", val, sizeof(val)));
	ATF_CHECK_EQ(1, atoi(val));
	ATF_REQUIRE(status_field(buf, "State:", val, sizeof(val)));
	ATF_CHECK_STREQ("R (running)", val);
	/* 128 signals as 32 hex digits; SIGUSR1 is bit SIGUSR1 - 1. */
	ATF_REQUIRE(status_field(buf, "SigBlk:", val, sizeof(val)));
	ATF_REQUIRE_EQ(32, strlen(val));
	ATF_CHECK((strtoul(val + 24, NULL, 16) & (1UL << (SIGUSR1 - 1))) != 0);
	ATF_REQUIRE(status_field(buf, "NoNewPrivs:", val, sizeof(val)));
	ATF_CHECK_STREQ("0", val);
	ATF_REQUIRE(status_field(buf, "Cpus_allowed_list:", val,
	    sizeof(val)));
	ATF_CHECK(val[0] >= '0' && val[0] <= '9');
}

APROCFS_TC(maps, "maps lines parse as libprocinfo parses them");
ATF_TC_BODY(maps, tc)
{
	static char buf[1024 * 1024];
	struct mapline ml;
	struct stat sb;
	char *line, *next, *path, *privmap, *shmap;
	bool found_priv, found_shared, found_stack, found_text;
	int fd, local;

	mount_aprocfs();
	fd = open("mapped", O_RDWR | O_CREAT, 0644);
	ATF_REQUIRE(fd >= 0);
	ATF_REQUIRE_EQ(0, ftruncate(fd, getpagesize()));
	ATF_REQUIRE_EQ(0, fstat(fd, &sb));
	shmap = mmap(NULL, getpagesize(), PROT_READ | PROT_WRITE, MAP_SHARED,
	    fd, 0);
	ATF_REQUIRE(shmap != MAP_FAILED);
	privmap = mmap(NULL, getpagesize(), PROT_READ | PROT_WRITE,
	    MAP_PRIVATE, fd, 0);
	ATF_REQUIRE(privmap != MAP_FAILED);
	path = realpath("mapped", NULL);
	ATF_REQUIRE(path != NULL);

	read_node(MNT "/self/maps", buf, sizeof(buf));
	found_priv = found_shared = found_stack = found_text = false;
	for (line = buf; *line != '\0'; line = next) {
		next = strchr(line, '\n');
		ATF_REQUIRE(next != NULL);
		*next++ = '\0';
		parse_mapline(line, &ml);
		ATF_CHECK(ml.start < ml.end);
		if (ml.start == (unsigned long)shmap) {
			found_shared = true;
			ATF_CHECK_STREQ("rw-s", ml.perms);
			ATF_CHECK_STREQ(path, ml.name);
			ATF_CHECK_EQ(sb.st_ino, ml.inode);
		}
		if (ml.start == (unsigned long)privmap) {
			found_priv = true;
			ATF_CHECK_STREQ("rw-p", ml.perms);
			ATF_CHECK_STREQ(path, ml.name);
		}
		if ((unsigned long)&local >= ml.start &&
		    (unsigned long)&local < ml.end) {
			found_stack = true;
			ATF_CHECK_STREQ("[stack]", ml.name);
		}
		if ((unsigned long)mount_aprocfs >= ml.start &&
		    (unsigned long)mount_aprocfs < ml.end) {
			found_text = true;
			ATF_CHECK_EQ('x', ml.perms[2]);
			ATF_CHECK(ml.inode != 0 && ml.name[0] == '/');
		}
	}
	ATF_CHECK(found_shared);
	ATF_CHECK(found_priv);
	ATF_CHECK(found_stack);
	ATF_CHECK(found_text);
	free(path);
}

/* The bytes that sbuf(9) allocated since boot. */
static uint64_t
sbuf_allocated(void)
{
	struct memory_type_list *mtl;
	struct memory_type *mt;
	uint64_t bytes;

	mtl = memstat_mtl_alloc();
	ATF_REQUIRE(mtl != NULL);
	ATF_REQUIRE_EQ(0, memstat_sysctl_malloc(mtl, 0));
	mt = memstat_mtl_find(mtl, ALLOCATOR_MALLOC, "sbuf");
	ATF_REQUIRE(mt != NULL);
	bytes = memstat_get_memalloced(mt);
	memstat_mtl_free(mtl);
	return (bytes);
}

APROCFS_TC(maps_large, "a read of a large maps file uses little memory");
ATF_TC_BODY(maps_large, tc)
{
	static char big[4 * 1024 * 1024], part[100];
	char *base;
	uint64_t before, used;
	size_t pgsz;
	ssize_t len, n;
	int fd, i;

	mount_aprocfs();
	pgsz = getpagesize();
	base = mmap(NULL, 20000 * pgsz, PROT_READ, MAP_ANON | MAP_PRIVATE, -1,
	    0);
	ATF_REQUIRE(base != MAP_FAILED);
	for (i = 0; i < 20000; i += 2)
		ATF_REQUIRE_EQ(0, mprotect(base + i * pgsz, pgsz, PROT_NONE));
	/* A memory allocation can change the map, so do it before the reads. */
	before = sbuf_allocated();
	fd = open(MNT "/self/maps", O_RDONLY);
	ATF_REQUIRE(fd >= 0);
	len = read(fd, big, sizeof(big));
	ATF_REQUIRE_MSG(len > 20000 * 40, "read returned %zd", len);
	ATF_REQUIRE((size_t)len < sizeof(big));
	ATF_CHECK_EQ('\n', big[len - 1]);

	/* A part in the middle, over the end, and after the end. */
	ATF_CHECK_EQ(sizeof(part), pread(fd, part, sizeof(part), 500001));
	ATF_CHECK_EQ(0, memcmp(part, big + 500001, sizeof(part)));
	n = pread(fd, part, sizeof(part), len - 10);
	ATF_CHECK_EQ(10, n);
	ATF_CHECK_EQ(0, memcmp(part, big + len - 10, 10));
	ATF_CHECK_EQ(0, pread(fd, part, sizeof(part), (off_t)1 << 40));
	ATF_CHECK_EQ(0, pread(fd, part, sizeof(part),
	    OFF_MAX - (off_t)sizeof(part)));
	used = sbuf_allocated() - before;
	/* Other programs use sbuf(9) too. */
	ATF_CHECK_MSG(used < 16 * 1024 * 1024, "the reads allocated %ju bytes",
	    (uintmax_t)used);
	close(fd);
}

/* Make 8 map entries below the address end; return the lowest address. */
static char *
map_below(char *end)
{
	char *base;
	size_t pgsz;
	int i;

	pgsz = getpagesize();
	ATF_REQUIRE((uintptr_t)end > 16 * pgsz);
	base = end - 16 * pgsz;
	for (i = 0; i < 16; i += 2)
		ATF_REQUIRE(mmap(base + i * pgsz, pgsz, PROT_READ, MAP_ANON |
		    MAP_PRIVATE | MAP_FIXED | MAP_EXCL, -1, 0) != MAP_FAILED);
	return (base);
}

APROCFS_TC(maps_parts, "a map change between two reads gives no line again");
ATF_TC_BODY(maps_parts, tc)
{
	static char buf[1024 * 1024];
	struct iovec iov[2];
	struct mapline ml;
	unsigned long last;
	char *line, *low, *next;
	size_t len;
	ssize_t n;
	int fd;

	mount_aprocfs();
	read_node(MNT "/self/maps", buf, sizeof(buf));
	low = (char *)strtoul(buf, NULL, 16);
	fd = open(MNT "/self/maps", O_RDONLY);
	ATF_REQUIRE(fd >= 0);
	/* A read from the start is new, also after one that failed. */
	ATF_REQUIRE_ERRNO(EFAULT, read(fd, NULL, 100) == -1);
	low = map_below(low);
	ATF_REQUIRE_EQ(100, read(fd, buf, 100));
	ATF_CHECK_EQ((unsigned long)low, strtoul(buf, NULL, 16));
	/* Stop in a line, also with an error, then put new lines before it. */
	iov[0].iov_base = buf + 100;
	iov[0].iov_len = 100;
	iov[1].iov_base = NULL;
	iov[1].iov_len = 100;
	ATF_REQUIRE_ERRNO(EFAULT, readv(fd, iov, 2) == -1);
	len = lseek(fd, 0, SEEK_CUR);
	ATF_REQUIRE_EQ(200, len);
	low = map_below(low);
	for (; (n = read(fd, buf + len, 100)) > 0; len += n)
		ATF_REQUIRE(len + 200 < sizeof(buf));
	ATF_REQUIRE_EQ(0, n);
	buf[len] = '\0';
	last = 0;
	for (line = buf; *line != '\0'; line = next) {
		next = strchr(line, '\n');
		ATF_REQUIRE(next != NULL);
		*next++ = '\0';
		parse_mapline(line, &ml);
		ATF_CHECK_MSG(ml.start >= last, "%s starts below %lx", line,
		    last);
		last = ml.end;
	}
	/* The stack and the shared page are at the end. */
	ATF_CHECK_MSG(last > (unsigned long)&ml, "the last end is %lx", last);

	/* New lines before the end of the file are not after it. */
	low = map_below(low);
	ATF_CHECK_EQ(0, read(fd, buf, sizeof(buf)));
	/* A read from the start gives them. */
	ATF_REQUIRE_EQ(0, lseek(fd, 0, SEEK_SET));
	ATF_REQUIRE_EQ(100, read(fd, buf, 100));
	ATF_CHECK_EQ((unsigned long)low, strtoul(buf, NULL, 16));
	close(fd);
}

APROCFS_TC(maps_name, "maps shows a name of mname(2) as [anon:name]");
ATF_TC_BODY(maps_name, tc)
{
	char buf[65536], *line, *next;
	struct mapline ml;
	size_t pg;
	char *p;
	bool found;

	mount_aprocfs();
	pg = getpagesize();
	p = mmap(NULL, 2 * pg, PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE,
	    -1, 0);
	ATF_REQUIRE(p != MAP_FAILED);
	ATF_REQUIRE_EQ(0, mname(p, pg, "scudo:primary"));
	read_node(MNT "/self/maps", buf, sizeof(buf));
	found = false;
	for (line = buf; *line != '\0'; line = next) {
		next = strchr(line, '\n');
		ATF_REQUIRE(next != NULL);
		*next++ = '\0';
		parse_mapline(line, &ml);
		if (ml.start == (unsigned long)p) {
			ATF_CHECK_EQ((unsigned long)(p + pg), ml.end);
			ATF_CHECK_STREQ("[anon:scudo:primary]", ml.name);
			found = true;
		} else if (ml.start == (unsigned long)(p + pg))
			ATF_CHECK_STREQ("", ml.name);
	}
	ATF_CHECK_MSG(found, "no maps line starts at %p", (void *)p);
}

APROCFS_TC(cmdline, "cmdline is the kern.proc.args value");
ATF_TC_BODY(cmdline, tc)
{
	char buf[8192], want[8192];
	int mib[4];
	size_t len;
	ssize_t n;

	mount_aprocfs();
	n = read_node(MNT "/self/cmdline", buf, sizeof(buf));
	mib[0] = CTL_KERN;
	mib[1] = KERN_PROC;
	mib[2] = KERN_PROC_ARGS;
	mib[3] = getpid();
	len = sizeof(want);
	ATF_REQUIRE_EQ(0, sysctl(mib, 4, want, &len, NULL, 0));
	ATF_REQUIRE_EQ((ssize_t)len, n);
	ATF_CHECK(memcmp(buf, want, len) == 0);
	ATF_CHECK_EQ('\0', buf[n - 1]);
}

APROCFS_TC(comm, "comm is the thread name, else the process name");
ATF_TC_BODY(comm, tc)
{
	char buf[64], path[64];

	mount_aprocfs();
	pthread_set_name_np(pthread_self(), "k22main");
	read_node(MNT "/self/comm", buf, sizeof(buf));
	ATF_CHECK_STREQ("k22main\n", buf);
	snprintf(path, sizeof(path), MNT "/self/task/%ld/comm", self_tid());
	read_node(path, buf, sizeof(buf));
	ATF_CHECK_STREQ("k22main\n", buf);
	/* Linux names have at most 15 bytes. */
	pthread_set_name_np(pthread_self(), "a-name-of-19-bytes");
	read_node(MNT "/self/comm", buf, sizeof(buf));
	ATF_CHECK_STREQ("a-name-of-19-by\n", buf);
}

APROCFS_TC(exe, "exe is the kern.proc.pathname value");
ATF_TC_BODY(exe, tc)
{
	char buf[PATH_MAX], want[PATH_MAX];
	int mib[4];
	size_t len;
	ssize_t n;

	mount_aprocfs();
	n = readlink(MNT "/self/exe", buf, sizeof(buf) - 1);
	ATF_REQUIRE(n > 0);
	buf[n] = '\0';
	mib[0] = CTL_KERN;
	mib[1] = KERN_PROC;
	mib[2] = KERN_PROC_PATHNAME;
	mib[3] = -1;
	len = sizeof(want);
	ATF_REQUIRE_EQ(0, sysctl(mib, 4, want, &len, NULL, 0));
	ATF_CHECK_STREQ(want, buf);
}

APROCFS_TC(fd, "fd has a link for each descriptor");
ATF_TC_BODY(fd, tc)
{
	char buf[PATH_MAX], name[32], path[64], *real, *want;
	struct stat sb;
	ssize_t n;
	int dfd, fd, p[2];

	mount_aprocfs();
	fd = open("file1", O_RDWR | O_CREAT, 0644);
	ATF_REQUIRE(fd >= 0);
	want = realpath("file1", NULL);
	ATF_REQUIRE(want != NULL);
	snprintf(name, sizeof(name), "%d", fd);
	ATF_CHECK(dir_has(MNT "/self/fd", name));

	/* A file with a path: a link that lookup follows (register X4). */
	snprintf(path, sizeof(path), MNT "/self/fd/%d", fd);
	n = readlink(path, buf, sizeof(buf) - 1);
	ATF_REQUIRE(n > 0);
	buf[n] = '\0';
	ATF_CHECK_STREQ(want, buf);
	ATF_REQUIRE_EQ(0, lstat(path, &sb));
	ATF_CHECK(S_ISLNK(sb.st_mode));
	real = realpath(path, NULL);
	ATF_REQUIRE(real != NULL);
	ATF_CHECK_STREQ(want, real);
	free(real);

	/* A removed file has no path. */
	ATF_REQUIRE_EQ(0, unlink("file1"));
	n = readlink(path, buf, sizeof(buf) - 1);
	ATF_REQUIRE(n > 0);
	buf[n] = '\0';
	ATF_CHECK_MSG(n > 10 && strcmp(buf + n - 10, " (deleted)") == 0,
	    "%s", buf);

	/*
	 * A pipe: the entry is a link for lstat(2), as ls(1) shows it, and
	 * open(2) of the entry gives a duplicate.
	 */
	ATF_REQUIRE_EQ(0, pipe(p));
	snprintf(path, sizeof(path), MNT "/self/fd/%d", p[1]);
	ATF_REQUIRE_EQ(0, lstat(path, &sb));
	ATF_CHECK(S_ISLNK(sb.st_mode));
	n = readlink(path, buf, sizeof(buf) - 1);
	ATF_REQUIRE(n > 0);
	buf[n] = '\0';
	ATF_CHECK_MSG(strncmp(buf, "pipe:[", 6) == 0, "%s", buf);
	dfd = open(path, O_WRONLY);
	ATF_REQUIRE_MSG(dfd >= 0, "open %s: %s", path, strerror(errno));
	ATF_REQUIRE_EQ(1, write(dfd, "z", 1));
	ATF_REQUIRE_EQ(1, read(p[0], buf, 1));
	ATF_CHECK_EQ('z', buf[0]);
	free(want);
}

APROCFS_TC(tmpfile_path, "An unnamed file has its creation directory");
ATF_TC_BODY(tmpfile_path, tc)
{
	char buf[PATH_MAX], cwd[PATH_MAX], path[64], want[PATH_MAX];
	struct stat sb;
	ssize_t n;
	int fd, other;

	mount_aprocfs();
	ATF_REQUIRE(getcwd(cwd, sizeof(cwd)) != NULL);
	fd = open(".", O_TMPFILE | O_RDWR, 0600);
	ATF_REQUIRE_MSG(fd >= 0, "open: %s", strerror(errno));
	ATF_REQUIRE_EQ(0, fstat(fd, &sb));
	ATF_REQUIRE(snprintf(want, sizeof(want), "%s/#%ju (deleted)",
	    cwd, (uintmax_t)sb.st_ino) < (int)sizeof(want));
	snprintf(path, sizeof(path), MNT "/self/fd/%d", fd);
	n = readlink(path, buf, sizeof(buf) - 1);
	ATF_REQUIRE(n > 0);
	buf[n] = '\0';
	ATF_CHECK_STREQ(want, buf);
	/* The lookup reaches the file: a new open file, with its own offset. */
	other = open(path, O_RDWR);
	ATF_REQUIRE_MSG(other >= 0, "open: %s", strerror(errno));
	ATF_REQUIRE_EQ(5, write(fd, "hello", 5));
	ATF_REQUIRE_EQ(0, lseek(other, 0, SEEK_CUR));
	ATF_REQUIRE_EQ(5, read(other, buf, 5));
	ATF_CHECK_EQ(0, memcmp(buf, "hello", 5));
	ATF_REQUIRE_EQ(0, close(other));
	ATF_REQUIRE_EQ(0, close(fd));
}

APROCFS_TC(tmpfile_suffix, "A long tmpfile path keeps the complete suffix");
ATF_TC_BODY(tmpfile_suffix, tc)
{
	char buf[PATH_MAX], cwd[PATH_MAX], name[241], path[64], want[64];
	struct kinfo_file kif;
	struct stat sb;
	size_t len, part;
	ssize_t n;
	int dirfd, fd;

	mount_aprocfs();
	dirfd = open(MNT, O_RDONLY | O_DIRECTORY);
	ATF_REQUIRE(dirfd >= 0);
	ATF_REQUIRE(getcwd(cwd, sizeof(cwd)) != NULL);
	len = strlen(cwd);
	ATF_REQUIRE(len < 1017);
	while (len < 1018) {
		part = MIN(sizeof(name) - 1, 1018 - len - 1);
		if (len + part + 1 == 1017)
			part--;
		memset(name, 'x', part);
		name[part] = '\0';
		ATF_REQUIRE_EQ(0, mkdir(name, 0700));
		ATF_REQUIRE_EQ(0, chdir(name));
		len += part + 1;
	}
	ATF_REQUIRE(getcwd(cwd, sizeof(cwd)) != NULL);
	ATF_REQUIRE_EQ(1018, strlen(cwd));
	fd = open(".", O_TMPFILE | O_RDWR, 0600);
	ATF_REQUIRE_MSG(fd >= 0, "open: %s", strerror(errno));
	memset(&kif, 0, sizeof(kif));
	kif.kf_structsize = sizeof(kif);
	ATF_REQUIRE_EQ(0, fcntl(fd, F_KINFO, &kif));
	ATF_CHECK_STREQ("", kif.kf_path);
	ATF_REQUIRE_EQ(0, fstat(fd, &sb));
	snprintf(want, sizeof(want), "/#%ju (deleted)",
	    (uintmax_t)sb.st_ino);
	snprintf(path, sizeof(path), "self/fd/%d", fd);
	n = readlinkat(dirfd, path, buf, sizeof(buf) - 1);
	ATF_REQUIRE(n > 0);
	buf[n] = '\0';
	ATF_CHECK_STREQ(want, buf);
	ATF_REQUIRE_EQ(0, close(fd));
	ATF_REQUIRE_EQ(0, close(dirfd));
}

/*
 * The steps of bionic's fcntl.open_O_TMPFILE_mode and of tombstoned, in dir,
 * through the fd entries of the caller.  Returns 0, or the number of the
 * step that failed.
 */
static int
follow_steps(const char *dir)
{
	char buf[4], name[PATH_MAX], path[64];
	struct statfs fs;
	struct stat sb, sb2;
	int error, fd, fd2;

	fd = open(dir, O_TMPFILE | O_RDWR, 0600);
	if (fd < 0)
		return (1);
	if (fstat(fd, &sb) != 0 || (sb.st_mode & ALLPERMS) != 0600)
		return (2);
	if (write(fd, "abc", 3) != 3)
		return (3);
	snprintf(path, sizeof(path), MNT "/self/fd/%d", fd);

	/* lstat(2) gets the entry, a link; stat(2) follows it to the file. */
	if (lstat(path, &sb2) != 0 || !S_ISLNK(sb2.st_mode))
		return (4);
	if (stat(path, &sb2) != 0 || sb2.st_dev != sb.st_dev ||
	    sb2.st_ino != sb.st_ino)
		return (5);

	/* tombstoned makes its file readable for all in this way. */
	if (fchmodat(AT_FDCWD, path, 0644, 0) != 0)
		return (6);
	if (fstat(fd, &sb2) != 0 || (sb2.st_mode & ALLPERMS) != 0644)
		return (7);

	/* open(2) makes a new open file, with its own offset. */
	fd2 = open(path, O_RDONLY);
	if (fd2 < 0)
		return (8);
	if (lseek(fd2, 0, SEEK_CUR) != 0 || read(fd2, buf, 3) != 3 ||
	    memcmp(buf, "abc", 3) != 0)
		return (9);
	close(fd2);

	snprintf(name, sizeof(name), "%s/named", dir);
	if (linkat(AT_FDCWD, path, AT_FDCWD, name, AT_SYMLINK_FOLLOW) != 0)
		return (10);
	if (stat(name, &sb2) != 0 || sb2.st_ino != sb.st_ino ||
	    sb2.st_nlink != 1)
		return (11);
	close(fd);

	/* An O_EXCL tmpfile and a removed file cannot get a name. */
	fd = open(dir, O_TMPFILE | O_RDWR | O_EXCL, 0600);
	if (fd < 0)
		return (12);
	snprintf(path, sizeof(path), MNT "/self/fd/%d", fd);
	snprintf(name, sizeof(name), "%s/excl", dir);
	if (linkat(AT_FDCWD, path, AT_FDCWD, name, AT_SYMLINK_FOLLOW) != -1 ||
	    errno != ENOENT)
		return (13);
	close(fd);
	snprintf(name, sizeof(name), "%s/gone", dir);
	fd = open(name, O_RDWR | O_CREAT | O_EXCL, 0600);
	if (fd < 0 || unlink(name) != 0)
		return (14);
	snprintf(path, sizeof(path), MNT "/self/fd/%d", fd);
	/*
	 * A removed file keeps the rule of its file system, as with
	 * AT_EMPTY_PATH: UFS refuses a new name, tmpfs gives one.
	 */
	if (fstatfs(fd, &fs) != 0)
		return (15);
	error = linkat(AT_FDCWD, path, AT_FDCWD, name, AT_SYMLINK_FOLLOW);
	if (strcmp(fs.f_fstypename, "tmpfs") == 0 ? error != 0 :
	    error != -1 || errno != ENOENT)
		return (15);
	close(fd);
	return (0);
}

/*
 * ln(1) gives a tmpfile a name as an unprivileged user, through its own
 * descriptor 3, as tombstoned does.  exec(2) clears P_SUGID, so ln owns its
 * fd entries.  The paths are relative: the work directory is searchable.
 */
static void
follow_ln(const char *dir)
{
	char name[PATH_MAX], udir[PATH_MAX];
	struct stat sb, sb2;
	pid_t child;
	int fd, status;

	snprintf(udir, sizeof(udir), "%s/u", dir);
	snprintf(name, sizeof(name), "%s/named", udir);
	ATF_REQUIRE_EQ(0, mkdir(udir, 0755));
	ATF_REQUIRE_EQ(0, chown(udir, 65534, 65534));
	fd = open(udir, O_TMPFILE | O_RDWR, 0600);
	ATF_REQUIRE_MSG(fd >= 0, "open: %s", strerror(errno));
	ATF_REQUIRE_EQ(0, fchown(fd, 65534, 65534));
	ATF_REQUIRE_EQ(0, fstat(fd, &sb));
	child = fork();
	ATF_REQUIRE(child >= 0);
	if (child == 0) {
		if (dup2(fd, 3) != 3 || setgid(65534) != 0 ||
		    setuid(65534) != 0)
			_exit(10);
		execl("/bin/ln", "ln", "-L", MNT "/self/fd/3", name,
		    (char *)NULL);
		_exit(11);
	}
	ATF_REQUIRE_EQ(child, waitpid(child, &status, 0));
	ATF_CHECK_MSG(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "ln status %#x", status);
	ATF_REQUIRE_EQ(0, stat(name, &sb2));
	ATF_CHECK_EQ(sb.st_ino, sb2.st_ino);
	ATF_CHECK_EQ(1, sb2.st_nlink);
	close(fd);
}

APROCFS_TC(fd_follow, "A following lookup of fd/<n> reaches a tmpfile");
ATF_TC_BODY(fd_follow, tc)
{

	mount_aprocfs();
	ATF_CHECK_EQ(0, follow_steps("."));
	follow_ln(".");
}

APROCFS_TC(fd_follow_tmpfs, "A following lookup of fd/<n> on tmpfs");
ATF_TC_BODY(fd_follow_tmpfs, tc)
{

	mount_aprocfs();
	mount_fs("tmpfs", TMPMNT);
	ATF_CHECK_EQ(0, follow_steps(TMPMNT));
	follow_ln(TMPMNT);
}

APROCFS_TC(fd_follow_limited, "fd/<n> with limited rights is not followed");
ATF_TC_BODY(fd_follow_limited, tc)
{
	cap_rights_t rights;
	char path[64];
	int fd;

	mount_aprocfs();
	fd = open(".", O_TMPFILE | O_RDWR, 0600);
	ATF_REQUIRE_MSG(fd >= 0, "open: %s", strerror(errno));
	cap_rights_init(&rights, CAP_READ, CAP_WRITE, CAP_FSTAT);
	if (cap_rights_limit(fd, &rights) != 0) {
		if (errno == ENOSYS)
			atf_tc_skip("the kernel has no Capsicum");
		atf_tc_fail("cap_rights_limit: %s", strerror(errno));
	}
	snprintf(path, sizeof(path), MNT "/self/fd/%d", fd);
	ATF_CHECK_ERRNO(EXDEV, linkat(AT_FDCWD, path, AT_FDCWD, "named",
	    AT_SYMLINK_FOLLOW) == -1);
	close(fd);
}

APROCFS_TC(fd_follow_other, "fd/<n> of another process is not followed");
ATF_TC_BODY(fd_follow_other, tc)
{
	char path[64];
	pid_t child, parent;
	int fd, status;

	mount_aprocfs();
	fd = open(".", O_TMPFILE | O_RDWR, 0600);
	ATF_REQUIRE_MSG(fd >= 0, "open: %s", strerror(errno));
	parent = getpid();
	child = fork();
	ATF_REQUIRE(child >= 0);
	if (child == 0) {
		snprintf(path, sizeof(path), MNT "/%d/fd/%d", (int)parent, fd);
		if (open(path, O_RDONLY) != -1 || errno != EOPNOTSUPP)
			_exit(10);
		if (linkat(AT_FDCWD, path, AT_FDCWD, "named",
		    AT_SYMLINK_FOLLOW) != -1 || errno != EXDEV)
			_exit(11);
		_exit(0);
	}
	ATF_REQUIRE_EQ(child, waitpid(child, &status, 0));
	ATF_CHECK_MSG(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "child status %#x", status);
	close(fd);
}

APROCFS_TC(blksize, "Each node has st_blksize 1024, as Linux procfs");
ATF_TC_BODY(blksize, tc)
{
	static const char *const paths[] = {
		MNT, MNT "/version", MNT "/self", MNT "/self/fd",
		MNT "/self/fd/0", MNT "/self/stat"
	};
	struct stat sb;
	size_t i;

	mount_aprocfs();
	for (i = 0; i < nitems(paths); i++) {
		ATF_REQUIRE_MSG(lstat(paths[i], &sb) == 0, "lstat %s: %s",
		    paths[i], strerror(errno));
		ATF_CHECK_EQ_MSG(1024, sb.st_blksize, "%s: %d", paths[i],
		    (int)sb.st_blksize);
	}
}

/* One net/unix line, with the fields that toybox netstat reads. */
struct unixline {
	unsigned long	refs;
	unsigned long	flags;
	unsigned long	type;
	unsigned long	st;
	unsigned long	inode;
	char		path[PATH_MAX];
};

/* Find the net/unix line of a socket. */
static bool
unix_line(const char *text, int fd, struct unixline *ul)
{
	const char *line, *nl;
	struct stat sb;
	int n;

	ATF_REQUIRE_EQ(0, fstat(fd, &sb));
	line = strchr(text, '\n');
	ATF_REQUIRE(line != NULL);
	for (line++; *line != '\0'; line = nl + 1) {
		nl = strchr(line, '\n');
		ATF_REQUIRE(nl != NULL);
		/* Spaces only before the path: a line may have none. */
		ul->path[0] = '\0';
		n = sscanf(line, "%*s %lX %*X %lX %lX %lX %lu%*[ ]%1023[^\n]",
		    &ul->refs, &ul->flags, &ul->type, &ul->st, &ul->inode,
		    ul->path);
		ATF_REQUIRE_MSG(n >= 5, "%.*s", (int)(nl - line), line);
		if (ul->inode == sb.st_ino)
			return (true);
	}
	return (false);
}

static void
unix_bind(int s, const char *path, bool conn)
{
	struct sockaddr_un sun;

	memset(&sun, 0, sizeof(sun));
	sun.sun_family = AF_UNIX;
	strlcpy(sun.sun_path, path, sizeof(sun.sun_path));
	sun.sun_len = SUN_LEN(&sun);
	if (conn)
		ATF_REQUIRE_EQ(0, connect(s, (struct sockaddr *)&sun,
		    sun.sun_len));
	else
		ATF_REQUIRE_EQ(0, bind(s, (struct sockaddr *)&sun,
		    sun.sun_len));
}

#define	UNIXBUF	(1024 * 1024)

APROCFS_TC(net_unix, "net/unix shows the UNIX sockets as Linux does");
ATF_TC_BODY(net_unix, tc)
{
	char cwd[PATH_MAX], link[64], net[PATH_MAX + 16], path[64], *buf;
	struct unixline ul;
	struct stat sb;
	ssize_t n;
	pid_t child;
	int dc, ds, jid, ls, sp[2], status;

	mount_aprocfs();
	buf = malloc(UNIXBUF);
	ATF_REQUIRE(buf != NULL);
	ls = socket(PF_LOCAL, SOCK_STREAM, 0);
	ATF_REQUIRE(ls >= 0);
	unix_bind(ls, "listen.sock", false);
	ATF_REQUIRE_EQ(0, listen(ls, 5));
	ds = socket(PF_LOCAL, SOCK_DGRAM, 0);
	ATF_REQUIRE(ds >= 0);
	unix_bind(ds, "dgram.sock", false);
	dc = socket(PF_LOCAL, SOCK_DGRAM, 0);
	ATF_REQUIRE(dc >= 0);
	unix_bind(dc, "dgram.sock", true);
	ATF_REQUIRE_EQ(0, socketpair(PF_LOCAL, SOCK_STREAM, 0, sp));
	read_node(MNT "/net/unix", buf, UNIXBUF);
	ATF_CHECK(strncmp(buf,
	    "Num       RefCount Protocol Flags    Type St Inode Path\n",
	    56) == 0);

	ATF_REQUIRE(unix_line(buf, ls, &ul));
	ATF_CHECK_EQ(2, ul.refs);
	ATF_CHECK_EQ(0x10000, ul.flags);
	ATF_CHECK_EQ(SOCK_STREAM, ul.type);
	ATF_CHECK_EQ(1, ul.st);
	ATF_CHECK_STREQ("listen.sock", ul.path);

	ATF_REQUIRE(unix_line(buf, ds, &ul));
	ATF_CHECK_EQ(3, ul.refs);
	ATF_CHECK_EQ(0, ul.flags);
	ATF_CHECK_EQ(SOCK_DGRAM, ul.type);
	ATF_CHECK_EQ(3, ul.st);
	ATF_CHECK_STREQ("dgram.sock", ul.path);

	/* liblog finds its client of logdw by these fields. */
	ATF_REQUIRE(unix_line(buf, dc, &ul));
	ATF_CHECK_EQ(2, ul.refs);
	ATF_CHECK_EQ(SOCK_DGRAM, ul.type);
	ATF_CHECK_EQ(3, ul.st);
	ATF_CHECK_STREQ("", ul.path);

	ATF_REQUIRE(unix_line(buf, sp[0], &ul));
	ATF_CHECK_EQ(3, ul.refs);
	ATF_CHECK_EQ(SOCK_STREAM, ul.type);
	ATF_CHECK_EQ(3, ul.st);

	/* The inode is the one of socket:[<inode>] in fd/<n>. */
	ATF_REQUIRE_EQ(0, fstat(dc, &sb));
	snprintf(path, sizeof(path), MNT "/self/fd/%d", dc);
	n = readlink(path, link, sizeof(link) - 1);
	ATF_REQUIRE(n > 0);
	link[n] = '\0';
	snprintf(path, sizeof(path), "socket:[%ju]", (uintmax_t)sb.st_ino);
	ATF_CHECK_STREQ(path, link);

	/* A jailed reader does not see the sockets of the host. */
	ATF_REQUIRE(getcwd(cwd, sizeof(cwd)) != NULL);
	snprintf(net, sizeof(net), "%s/" MNT "/net/unix", cwd);
	jid = jail_setv(JAIL_CREATE, "path", "/", "persist", "true", NULL);
	ATF_REQUIRE_MSG(jid > 0, "jail_setv: %s", jail_errmsg);
	child = fork();
	ATF_REQUIRE(child >= 0);
	if (child == 0) {
		if (jail_attach(jid) != 0)
			_exit(10);
		read_node(net, buf, UNIXBUF);
		_exit(unix_line(buf, ls, &ul) ? 11 : 0);
	}
	ATF_REQUIRE_EQ(child, waitpid(child, &status, 0));
	(void)jail_remove(jid);
	ATF_CHECK_MSG(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "child status %#x", status);
	free(buf);
}

APROCFS_TC(net_dev, "net/dev has the Linux headers and the counters");
ATF_TC_BODY(net_dev, tc)
{
	char *buf, *line;
	unsigned long long v[16];
	int i;

	mount_aprocfs();
	buf = malloc(UNIXBUF);
	ATF_REQUIRE(buf != NULL);
	read_node(MNT "/net/dev", buf, UNIXBUF);
	ATF_CHECK(strncmp(buf, "Inter-|   Receive", 17) == 0);
	line = strstr(buf, "\n face |bytes    packets errs drop fifo frame "
	    "compressed multicast|bytes    packets errs drop fifo colls "
	    "carrier compressed\n");
	ATF_REQUIRE(line != NULL);
	line = strstr(buf, "   lo0:");
	ATF_REQUIRE_MSG(line != NULL, "%s", buf);
	i = sscanf(line + 7, "%llu %llu %llu %llu %llu %llu %llu %llu %llu "
	    "%llu %llu %llu %llu %llu %llu %llu", &v[0], &v[1], &v[2], &v[3],
	    &v[4], &v[5], &v[6], &v[7], &v[8], &v[9], &v[10], &v[11], &v[12],
	    &v[13], &v[14], &v[15]);
	ATF_CHECK_EQ(16, i);
	free(buf);
}

/*
 * Find the line of net/<file> whose inode column is the file number of
 * socket s; return the fields up to the inode.
 */
static bool
inet_line(const char *file, int s, char *laddr, char *raddr, u_int *st,
    u_int *uid)
{
	char *buf, path[64], *line;
	struct stat sb;
	unsigned long ino;
	bool found;

	ATF_REQUIRE_EQ(0, fstat(s, &sb));
	ATF_REQUIRE(sb.st_ino != 0);
	buf = malloc(UNIXBUF);
	ATF_REQUIRE(buf != NULL);
	snprintf(path, sizeof(path), MNT "/net/%s", file);
	read_node(path, buf, UNIXBUF);
	found = false;
	line = strchr(buf, '\n');
	ATF_REQUIRE(line != NULL);
	for (line++; *line != '\0'; line = strchr(line, '\n') + 1) {
		ATF_REQUIRE_MSG(sscanf(line,
		    " %*d: %63s %63s %x %*s %*s %*s %u %*d %lu", laddr, raddr,
		    st, uid, &ino) == 5, "%.80s", line);
		if (ino == sb.st_ino) {
			found = true;
			break;
		}
		ATF_REQUIRE(strchr(line, '\n') != NULL);
	}
	free(buf);
	return (found);
}

APROCFS_TC(net_tcp, "net/tcp and tcp6 show the sockets as Linux does");
ATF_TC_BODY(net_tcp, tc)
{
	char laddr[64], link[64], path[64], raddr[64], want[64];
	struct sockaddr_in6 sin6;
	struct sockaddr_in sin;
	struct stat sb;
	socklen_t len;
	ssize_t n;
	u_int st, uid;
	int c6, off, s, s6;

	mount_aprocfs();
	s = socket(AF_INET, SOCK_STREAM, 0);
	ATF_REQUIRE(s >= 0);
	memset(&sin, 0, sizeof(sin));
	sin.sin_len = sizeof(sin);
	sin.sin_family = AF_INET;
	sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	ATF_REQUIRE_EQ(0, bind(s, (struct sockaddr *)&sin, sizeof(sin)));
	ATF_REQUIRE_EQ(0, listen(s, 5));
	len = sizeof(sin);
	ATF_REQUIRE_EQ(0, getsockname(s, (struct sockaddr *)&sin, &len));
	ATF_REQUIRE(inet_line("tcp", s, laddr, raddr, &st, &uid));
	snprintf(want, sizeof(want), "0100007F:%04X", ntohs(sin.sin_port));
	ATF_CHECK_STREQ(want, laddr);
	ATF_CHECK_STREQ("00000000:0000", raddr);
	ATF_CHECK_EQ(0x0a, st);
	ATF_CHECK_EQ(geteuid(), uid);
	/* fd/<n> shows the same number. */
	ATF_REQUIRE_EQ(0, fstat(s, &sb));
	snprintf(path, sizeof(path), MNT "/self/fd/%d", s);
	n = readlink(path, link, sizeof(link) - 1);
	ATF_REQUIRE(n > 0);
	link[n] = '\0';
	snprintf(want, sizeof(want), "socket:[%ju]", (uintmax_t)sb.st_ino);
	ATF_CHECK_STREQ(want, link);

	s6 = socket(AF_INET6, SOCK_STREAM, 0);
	ATF_REQUIRE(s6 >= 0);
	memset(&sin6, 0, sizeof(sin6));
	sin6.sin6_len = sizeof(sin6);
	sin6.sin6_family = AF_INET6;
	sin6.sin6_addr = in6addr_loopback;
	ATF_REQUIRE_EQ(0, bind(s6, (struct sockaddr *)&sin6, sizeof(sin6)));
	ATF_REQUIRE_EQ(0, listen(s6, 5));
	len = sizeof(sin6);
	ATF_REQUIRE_EQ(0, getsockname(s6, (struct sockaddr *)&sin6, &len));
	ATF_CHECK(!inet_line("tcp", s6, laddr, raddr, &st, &uid));
	ATF_REQUIRE(inet_line("tcp6", s6, laddr, raddr, &st, &uid));
	snprintf(want, sizeof(want),
	    "00000000000000000000000001000000:%04X", ntohs(sin6.sin6_port));
	ATF_CHECK_STREQ(want, laddr);
	ATF_CHECK_EQ(0x0a, st);

	/* An IPv6 socket with an IPv4 peer shows mapped addresses. */
	c6 = socket(AF_INET6, SOCK_STREAM, 0);
	ATF_REQUIRE(c6 >= 0);
	off = 0;
	ATF_REQUIRE_EQ(0, setsockopt(c6, IPPROTO_IPV6, IPV6_V6ONLY, &off,
	    sizeof(off)));
	memset(&sin6, 0, sizeof(sin6));
	sin6.sin6_len = sizeof(sin6);
	sin6.sin6_family = AF_INET6;
	sin6.sin6_port = sin.sin_port;
	sin6.sin6_addr.s6_addr[10] = 0xff;
	sin6.sin6_addr.s6_addr[11] = 0xff;
	memcpy(&sin6.sin6_addr.s6_addr[12], &sin.sin_addr, 4);
	ATF_REQUIRE_EQ(0, connect(c6, (struct sockaddr *)&sin6,
	    sizeof(sin6)));
	ATF_REQUIRE(inet_line("tcp6", c6, laddr, raddr, &st, &uid));
	ATF_CHECK_MSG(strncmp(laddr, "0000000000000000FFFF00000100007F:",
	    33) == 0, "%s", laddr);
	snprintf(want, sizeof(want), "0000000000000000FFFF00000100007F:%04X",
	    ntohs(sin.sin_port));
	ATF_CHECK_STREQ(want, raddr);
	ATF_CHECK_EQ(0x01, st);
	close(c6);
	close(s6);
	close(s);
}

APROCFS_TC(net_udp, "net/udp shows a bound socket and a connected one");
ATF_TC_BODY(net_udp, tc)
{
	char laddr[64], raddr[64], want[64];
	struct sockaddr_in sin;
	socklen_t len;
	u_int st, uid;
	int s;

	mount_aprocfs();
	s = socket(AF_INET, SOCK_DGRAM, 0);
	ATF_REQUIRE(s >= 0);
	memset(&sin, 0, sizeof(sin));
	sin.sin_len = sizeof(sin);
	sin.sin_family = AF_INET;
	sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	ATF_REQUIRE_EQ(0, bind(s, (struct sockaddr *)&sin, sizeof(sin)));
	len = sizeof(sin);
	ATF_REQUIRE_EQ(0, getsockname(s, (struct sockaddr *)&sin, &len));
	ATF_REQUIRE(inet_line("udp", s, laddr, raddr, &st, &uid));
	snprintf(want, sizeof(want), "0100007F:%04X", ntohs(sin.sin_port));
	ATF_CHECK_STREQ(want, laddr);
	ATF_CHECK_EQ(7, st);
	/* Connected to itself. */
	ATF_REQUIRE_EQ(0, connect(s, (struct sockaddr *)&sin, sizeof(sin)));
	ATF_REQUIRE(inet_line("udp", s, laddr, raddr, &st, &uid));
	ATF_CHECK_STREQ(want, raddr);
	ATF_CHECK_EQ(1, st);
	close(s);
}

APROCFS_TC(net_raw, "net/raw shows raw sockets, not ICMP datagram sockets");
ATF_TC_BODY(net_raw, tc)
{
	char laddr[64], raddr[64];
	u_int st, uid;
	int d, r;

	mount_aprocfs();
	r = socket(AF_INET, SOCK_RAW, IPPROTO_ICMP);
	ATF_REQUIRE(r >= 0);
	ATF_REQUIRE(inet_line("raw", r, laddr, raddr, &st, &uid));
	ATF_CHECK_STREQ("00000000:0001", laddr);
	ATF_CHECK_EQ(0x07, st);
	d = socket(AF_INET, SOCK_DGRAM, IPPROTO_ICMP);
	ATF_REQUIRE_MSG(d >= 0, "%s", strerror(errno));
	ATF_CHECK(!inet_line("raw", d, laddr, raddr, &st, &uid));
	close(d);
	close(r);
}

APROCFS_TC(net_route, "net/route has the IPv4 routes of the FIB");
ATF_TC_BODY(net_route, tc)
{
	char buf[16384];

	mount_aprocfs();
	read_node(MNT "/net/route", buf, sizeof(buf));
	ATF_CHECK(strncmp(buf, "Iface\tDestination\tGateway \tFlags\tRefCnt\t"
	    "Use\tMetric\tMask\t\tMTU\tWindow\tIRTT\n", 59) == 0);
	/* The host route of the loopback address: up and host. */
	ATF_CHECK_MSG(strstr(buf, "\nlo0\t0100007F\t00000000\t0005\t") != NULL,
	    "%s", buf);
}

APROCFS_TC(if_inet6, "net/if_inet6 lists the IPv6 addresses");
ATF_TC_BODY(if_inet6, tc)
{
	char buf[16384], want[96];

	mount_aprocfs();
	read_node(MNT "/net/if_inet6", buf, sizeof(buf));
	snprintf(want, sizeof(want), "00000000000000000000000000000001 %02x "
	    "80 10 80      lo0\n", if_nametoindex("lo0"));
	ATF_CHECK_MSG(strstr(buf, want) != NULL, "%s", buf);
}

APROCFS_TC(mounts, "mounts lists the mounts as proc_mounts(5) does");
ATF_TC_BODY(mounts, tc)
{
	char buf[65536], cwd[PATH_MAX], link[64], want[PATH_MAX + 64];
	pid_t child;
	ssize_t n;
	int jid, status;

	mount_aprocfs();
	mount_fs("tmpfs", TMPMNT);
	n = readlink(MNT "/mounts", link, sizeof(link) - 1);
	ATF_REQUIRE(n > 0);
	link[n] = '\0';
	ATF_CHECK_STREQ("self/mounts", link);
	ATF_REQUIRE(getcwd(cwd, sizeof(cwd)) != NULL);
	read_node(MNT "/mounts", buf, sizeof(buf));
	snprintf(want, sizeof(want), "aprocfs %s/" MNT " aprocfs rw 0 0\n",
	    cwd);
	ATF_CHECK_MSG(strstr(buf, want) != NULL, "no line %s", want);
	snprintf(want, sizeof(want), "tmpfs %s/tmp\\040dir tmpfs rw 0 0\n",
	    cwd);
	ATF_CHECK_MSG(strstr(buf, want) != NULL, "no line %s", want);

	/*
	 * With enforce_statfs 1, a jailed process sees the mounts below its
	 * root, with jail paths; with the default 2 it sees its root only.
	 */
	jid = jail_setv(JAIL_CREATE, "path", cwd, "enforce_statfs", "1",
	    "persist", "true", NULL);
	ATF_REQUIRE_MSG(jid > 0, "jail_setv: %s", jail_errmsg);
	child = fork();
	ATF_REQUIRE(child >= 0);
	if (child == 0) {
		if (jail_attach(jid) != 0)
			_exit(10);
		read_node("/" MNT "/self/mounts", buf, sizeof(buf));
		if (strstr(buf, "aprocfs /" MNT " aprocfs rw 0 0\n") == NULL)
			_exit(11);
		if (strstr(buf, "tmpfs /tmp\\040dir tmpfs rw 0 0\n") == NULL)
			_exit(12);
		if (strstr(buf, cwd) != NULL)
			_exit(13);
		_exit(0);
	}
	ATF_REQUIRE_EQ(child, waitpid(child, &status, 0));
	(void)jail_remove(jid);
	ATF_CHECK_MSG(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "child status %#x", status);
}

APROCFS_TC(mount_source, "mounts shows the source of the mount");
ATF_TC_BODY(mount_source, tc)
{
	char buf[65536], cwd[PATH_MAX], want[PATH_MAX + 64];
	struct iovec *iov;
	int iovlen;

	ATF_REQUIRE_EQ(0, mkdir(MNT, 0755));
	iov = NULL;
	iovlen = 0;
	build_iovec(&iov, &iovlen, __DECONST(char *, "fstype"),
	    __DECONST(char *, "aprocfs"), (size_t)-1);
	build_iovec(&iov, &iovlen, __DECONST(char *, "fspath"),
	    __DECONST(char *, MNT), (size_t)-1);
	build_iovec(&iov, &iovlen, __DECONST(char *, "from"),
	    __DECONST(char *, "proc"), (size_t)-1);
	ATF_REQUIRE_EQ_MSG(0, nmount(iov, iovlen, 0), "nmount: %s",
	    strerror(errno));
	free_iovec(&iov, &iovlen);
	ATF_REQUIRE(getcwd(cwd, sizeof(cwd)) != NULL);
	read_node(MNT "/self/mounts", buf, sizeof(buf));
	snprintf(want, sizeof(want), "proc %s/" MNT " aprocfs rw 0 0\n", cwd);
	ATF_CHECK_MSG(strstr(buf, want) != NULL, "no line %s", want);
}

APROCFS_TC(fsync, "fsync(2) and fdatasync(2) give EINVAL");
ATF_TC_BODY(fsync, tc)
{
	int fd;

	mount_aprocfs();
	fd = open(MNT "/version", O_RDONLY);
	ATF_REQUIRE(fd >= 0);
	ATF_CHECK_ERRNO(EINVAL, fsync(fd) == -1);
	ATF_CHECK_ERRNO(EINVAL, fdatasync(fd) == -1);
	close(fd);
}

APROCFS_TC(readonly, "The nodes cannot be written, removed or made");
ATF_TC_BODY(readonly, tc)
{

	mount_aprocfs();
	ATF_CHECK_ERRNO(EACCES, open(MNT "/version", O_WRONLY) == -1);
	ATF_CHECK(unlink(MNT "/version") == -1);
	ATF_CHECK(mkdir(MNT "/new", 0755) == -1);
	ATF_CHECK(open(MNT "/new", O_WRONLY | O_CREAT, 0644) == -1);
}

APROCFS_TC(fd_follow_jail,
    "fd/<n> of a file that the host opened is not followed in a jail");
ATF_TC_BODY(fd_follow_jail, tc)
{
	char cwd[PATH_MAX], new[PATH_MAX + 32], path[PATH_MAX + 32];
	pid_t child;
	int fd, jfd, jid, status;

	mount_aprocfs();
	ATF_REQUIRE(getcwd(cwd, sizeof(cwd)) != NULL);
	fd = open(cwd, O_TMPFILE | O_RDWR, 0600);
	ATF_REQUIRE_MSG(fd >= 0, "open: %s", strerror(errno));
	jid = jail_setv(JAIL_CREATE, "path", "/", "persist", "true", NULL);
	ATF_REQUIRE_MSG(jid > 0, "jail_setv: %s", jail_errmsg);
	child = fork();
	ATF_REQUIRE(child >= 0);
	if (child == 0) {
		if (jail_attach(jid) != 0)
			_exit(10);
		snprintf(new, sizeof(new), "%s/named", cwd);
		snprintf(path, sizeof(path), "%s/" MNT "/self/fd/%d", cwd, fd);
		if (linkat(AT_FDCWD, path, AT_FDCWD, new,
		    AT_SYMLINK_FOLLOW) != -1 || errno != EXDEV)
			_exit(11);
		jfd = open(cwd, O_TMPFILE | O_RDWR, 0600);
		if (jfd == -1)
			_exit(12);
		snprintf(path, sizeof(path), "%s/" MNT "/self/fd/%d", cwd,
		    jfd);
		if (linkat(AT_FDCWD, path, AT_FDCWD, new,
		    AT_SYMLINK_FOLLOW) != 0)
			_exit(13);
		_exit(0);
	}
	ATF_REQUIRE_EQ(child, waitpid(child, &status, 0));
	(void)jail_remove(jid);
	ATF_CHECK_MSG(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "child status %#x", status);
	close(fd);
}

APROCFS_TC(jail, "A jailed reader sees only the processes of its jail");
ATF_TC_BODY(jail, tc)
{
	char cwd[PATH_MAX], mnt[PATH_MAX + 8], path[PATH_MAX + 32];
	struct stat sb;
	pid_t child, parent;
	int jid, status;

	mount_aprocfs();
	ATF_REQUIRE(getcwd(cwd, sizeof(cwd)) != NULL);
	snprintf(mnt, sizeof(mnt), "%s/" MNT, cwd);
	jid = jail_setv(JAIL_CREATE, "path", "/", "persist", "true", NULL);
	ATF_REQUIRE_MSG(jid > 0, "jail_setv: %s", jail_errmsg);
	parent = getpid();
	child = fork();
	ATF_REQUIRE(child >= 0);
	if (child == 0) {
		if (jail_attach(jid) != 0)
			_exit(10);
		snprintf(path, sizeof(path), "%s/%d", mnt, parent);
		if (stat(path, &sb) == 0 || errno != ENOENT)
			_exit(11);
		snprintf(path, sizeof(path), "%d", parent);
		if (dir_has(mnt, path))
			_exit(12);
		snprintf(path, sizeof(path), "%s/%d/stat", mnt, getpid());
		if (stat(path, &sb) != 0)
			_exit(13);
		_exit(0);
	}
	ATF_REQUIRE_EQ(child, waitpid(child, &status, 0));
	(void)jail_remove(jid);
	ATF_CHECK_MSG(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "child status %#x", status);
}

APROCFS_TC(candebug, "maps and fd need p_candebug(), stat needs p_cansee()");
ATF_TC_BODY(candebug, tc)
{
	char path[64];
	struct stat sb;
	size_t len;
	pid_t child, parent;
	int see, status;

	len = sizeof(see);
	ATF_REQUIRE_EQ(0, sysctlbyname("security.bsd.see_other_uids", &see,
	    &len, NULL, 0));
	if (see == 0)
		atf_tc_skip("security.bsd.see_other_uids is 0");
	mount_aprocfs();
	parent = getpid();
	child = fork();
	ATF_REQUIRE(child >= 0);
	if (child == 0) {
		if (setgid(65534) != 0 || setuid(65534) != 0)
			_exit(10);
		proc_path(path, sizeof(path), parent, "maps");
		if (open(path, O_RDONLY) != -1 || errno != EACCES)
			_exit(11);
		proc_path(path, sizeof(path), parent, "fd");
		if (opendir(path) != NULL)
			_exit(12);
		proc_path(path, sizeof(path), parent, "stat");
		if (stat(path, &sb) != 0 || open(path, O_RDONLY) < 0)
			_exit(13);
		_exit(0);
	}
	ATF_REQUIRE_EQ(child, waitpid(child, &status, 0));
	ATF_CHECK_MSG(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "child status %#x", status);
}

APROCFS_TC(zombie, "A zombie shows state Z and its exit status");
ATF_TC_BODY(zombie, tc)
{
	char buf[2048], fields[60][32], path[64];
	pid_t child;
	int i, status;

	mount_aprocfs();
	child = fork();
	ATF_REQUIRE(child >= 0);
	if (child == 0)
		_exit(7);
	proc_path(path, sizeof(path), child, "stat");
	for (i = 0; i < 1000; i++) {
		read_node(path, buf, sizeof(buf));
		ATF_REQUIRE_EQ(50, stat_fields(buf, fields, 60));
		if (strcmp(fields[0], "Z") == 0)
			break;
		usleep(1000);
	}
	ATF_CHECK_STREQ("Z", fields[0]);
	ATF_CHECK_EQ(7 << 8, atoi(fields[49]));
	proc_path(path, sizeof(path), child, "cmdline");
	ATF_CHECK_EQ(0, read_node(path, buf, sizeof(buf)));
	proc_path(path, sizeof(path), child, "exe");
	ATF_CHECK_ERRNO(ENOENT, readlink(path, buf, sizeof(buf)) == -1);
	/* An exiting process has no descriptors; the kernel holds none. */
	proc_path(path, sizeof(path), child, "fd");
	ATF_CHECK(!dir_has(path, "0"));
	proc_path(path, sizeof(path), child, "fd/0");
	ATF_CHECK_ERRNO(ENOENT, readlink(path, buf, sizeof(buf)) == -1);
	ATF_REQUIRE_EQ(child, waitpid(child, &status, 0));
	ATF_CHECK_ERRNO(ENOENT, open(path, O_RDONLY) == -1);
}

APROCFS_TC(unload_busy, "The module does not unload while mounted");
ATF_TC_BODY(unload_busy, tc)
{
	int id;

	mount_aprocfs();
	id = kldfind("aprocfs.ko");
	if (id < 0)
		atf_tc_skip("aprocfs is not a loaded module");
	ATF_CHECK_ERRNO(EBUSY, kldunload(id) == -1);
	/* asysfs is in the same file and stays too. */
	ATF_CHECK(modfind("asysfs") != -1);
}

/* The bits of pagemap and kpageflags that the tests check. */
#define	PM_PRESENT	(1ULL << 63)
#define	PM_SWAP		(1ULL << 62)
#define	PM_FILE		(1ULL << 61)
#define	PM_PFN(pme)	((pme) & ((1ULL << 55) - 1))
#define	KPF_UPTODATE	(1ULL << 3)
#define	KPF_DIRTY	(1ULL << 4)
#define	KPF_MMAP	(1ULL << 11)
#define	KPF_ANON	(1ULL << 12)
#define	KPF_SWAPBACKED	(1ULL << 14)
#define	KPF_NOPAGE	(1ULL << 20)

/* nmount(2) with an optional flag option; returns 0 or the errno. */
static int
mount_flag(const char *fstype, const char *path, const char *flag)
{
	struct iovec *iov;
	int error, iovlen;

	iov = NULL;
	iovlen = 0;
	build_iovec(&iov, &iovlen, __DECONST(char *, "fstype"),
	    __DECONST(char *, fstype), (size_t)-1);
	build_iovec(&iov, &iovlen, __DECONST(char *, "fspath"),
	    __DECONST(char *, path), (size_t)-1);
	if (flag != NULL)
		build_iovec(&iov, &iovlen, __DECONST(char *, flag), NULL,
		    (size_t)-1);
	error = nmount(iov, iovlen, 0) == 0 ? 0 : errno;
	free_iovec(&iov, &iovlen);
	return (error);
}

static void
mount_pagemap(void)
{

	ATF_REQUIRE_EQ(0, mkdir(MNT, 0755));
	ATF_REQUIRE_EQ(0, mount_flag("aprocfs", MNT, "pagemap"));
}

/* Entry idx of a binary node. */
static uint64_t
node_entry(const char *path, uint64_t idx)
{
	uint64_t val;
	int fd;

	fd = open(path, O_RDONLY);
	ATF_REQUIRE_MSG(fd >= 0, "open %s: %s", path, strerror(errno));
	ATF_REQUIRE_MSG(pread(fd, &val, sizeof(val), (off_t)(idx *
	    sizeof(val))) == (ssize_t)sizeof(val), "pread %s: %s", path,
	    strerror(errno));
	close(fd);
	return (val);
}

/* The pagemap entry of an address of process pid. */
static uint64_t
pagemap_entry(pid_t pid, const volatile void *addr)
{
	char path[64];

	proc_path(path, sizeof(path), pid, "pagemap");
	return (node_entry(path, (uintptr_t)addr / getpagesize()));
}

/* The lowest start and the highest end of the vm.phys_segs segments. */
static void
phys_bounds(uint64_t *startp, uint64_t *endp)
{
	uint64_t val;
	size_t len;
	char *buf, *p;

	ATF_REQUIRE_EQ(0, sysctlbyname("vm.phys_segs", NULL, &len, NULL, 0));
	buf = malloc(len);
	ATF_REQUIRE(buf != NULL);
	ATF_REQUIRE_EQ(0, sysctlbyname("vm.phys_segs", buf, &len, NULL, 0));
	*startp = UINT64_MAX;
	*endp = 0;
	for (p = buf; (p = strchr(p, '\n')) != NULL;) {
		p++;
		if (strncmp(p, "start:", 6) == 0) {
			val = strtoull(p + 6, NULL, 16);
			if (val < *startp)
				*startp = val;
		} else if (strncmp(p, "end:", 4) == 0) {
			val = strtoull(p + 4, NULL, 16);
			if (val > *endp)
				*endp = val;
		}
	}
	free(buf);
	ATF_REQUIRE(*startp < *endp);
}

static volatile char *
touched_page(int flags, int fd)
{
	volatile char *p;

	p = mmap(NULL, getpagesize(), PROT_READ | PROT_WRITE, flags, fd, 0);
	ATF_REQUIRE(p != MAP_FAILED);
	/* Written and read: the page is both modified and referenced. */
	p[0] = 1;
	ATF_REQUIRE_EQ(1, p[0]);
	return (p);
}

APROCFS_TC(pagemap_anon,
    "A written private anonymous page has a frame with one mapping");
ATF_TC_BODY(pagemap_anon, tc)
{
	volatile char *p;
	uint64_t flags, pfn, pme;

	mount_pagemap();
	p = touched_page(MAP_ANON | MAP_PRIVATE, -1);
	pme = pagemap_entry(getpid(), p);
	ATF_CHECK((pme & PM_PRESENT) != 0);
	ATF_CHECK((pme & PM_FILE) == 0);
	pfn = PM_PFN(pme);
	ATF_REQUIRE(pfn != 0);
	flags = node_entry(MNT "/kpageflags", pfn);
	ATF_CHECK((flags & KPF_ANON) != 0);
	ATF_CHECK((flags & KPF_DIRTY) != 0);
	ATF_CHECK((flags & KPF_NOPAGE) == 0);
	ATF_CHECK_EQ(1, node_entry(MNT "/kpagecount", pfn));
}

APROCFS_TC(pagemap_shared,
    "A shared anonymous page has bit 61 and one frame in two processes");
ATF_TC_BODY(pagemap_shared, tc)
{
	volatile char *p;
	uint64_t cpme, pme;
	pid_t child;
	int status, tochild[2], toparent[2];
	char c;

	mount_pagemap();
	p = touched_page(MAP_ANON | MAP_SHARED, -1);
	ATF_REQUIRE_EQ(0, pipe(tochild));
	ATF_REQUIRE_EQ(0, pipe(toparent));
	child = fork();
	ATF_REQUIRE(child >= 0);
	if (child == 0) {
		c = p[0];
		(void)write(toparent[1], &c, 1);
		(void)read(tochild[0], &c, 1);
		_exit(0);
	}
	ATF_REQUIRE_EQ(1, read(toparent[0], &c, 1));
	pme = pagemap_entry(getpid(), p);
	cpme = pagemap_entry(child, p);
	ATF_CHECK((pme & (PM_PRESENT | PM_FILE)) == (PM_PRESENT | PM_FILE));
	ATF_CHECK((cpme & (PM_PRESENT | PM_FILE)) == (PM_PRESENT | PM_FILE));
	ATF_CHECK(PM_PFN(pme) != 0);
	ATF_CHECK_EQ(PM_PFN(pme), PM_PFN(cpme));
	ATF_CHECK_EQ(2, node_entry(MNT "/kpagecount", PM_PFN(pme)));
	ATF_REQUIRE_EQ(1, write(tochild[1], &c, 1));
	ATF_REQUIRE_EQ(child, waitpid(child, &status, 0));
	ATF_CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
}

APROCFS_TC(pagemap_file,
    "A file page that two processes map counts 2, then 1 after an unmap");
ATF_TC_BODY(pagemap_file, tc)
{
	volatile char *p;
	uint64_t pfn, pme;
	pid_t child;
	int fd, status, tochild[2], toparent[2];
	char c;

	mount_pagemap();
	fd = open("mapped", O_RDWR | O_CREAT, 0644);
	ATF_REQUIRE(fd >= 0);
	ATF_REQUIRE_EQ(0, ftruncate(fd, getpagesize()));
	p = touched_page(MAP_SHARED, fd);
	ATF_REQUIRE_EQ(0, pipe(tochild));
	ATF_REQUIRE_EQ(0, pipe(toparent));
	child = fork();
	ATF_REQUIRE(child >= 0);
	if (child == 0) {
		c = p[0];
		(void)write(toparent[1], &c, 1);
		(void)read(tochild[0], &c, 1);
		(void)munmap(__DEVOLATILE(void *, p), getpagesize());
		(void)write(toparent[1], &c, 1);
		(void)read(tochild[0], &c, 1);
		_exit(0);
	}
	ATF_REQUIRE_EQ(1, read(toparent[0], &c, 1));
	pme = pagemap_entry(getpid(), p);
	ATF_CHECK((pme & (PM_PRESENT | PM_FILE)) == (PM_PRESENT | PM_FILE));
	pfn = PM_PFN(pme);
	ATF_REQUIRE(pfn != 0);
	ATF_CHECK_EQ(2, node_entry(MNT "/kpagecount", pfn));
	ATF_REQUIRE_EQ(1, write(tochild[1], &c, 1));
	ATF_REQUIRE_EQ(1, read(toparent[0], &c, 1));
	ATF_CHECK_EQ(1, node_entry(MNT "/kpagecount", pfn));
	ATF_REQUIRE_EQ(1, write(tochild[1], &c, 1));
	ATF_REQUIRE_EQ(child, waitpid(child, &status, 0));
	ATF_CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
	close(fd);
}

APROCFS_TC(pagemap_none,
    "An untouched page, a guard and an unmapped address give 0");
ATF_TC_BODY(pagemap_none, tc)
{
	char *g, *p;
	size_t pg;

	mount_pagemap();
	pg = getpagesize();
	p = mmap(NULL, 2 * pg, PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE,
	    -1, 0);
	ATF_REQUIRE(p != MAP_FAILED);
	/* The entry has an object now, without the second page. */
	*(volatile char *)p = 1;
	ATF_CHECK_EQ(0, pagemap_entry(getpid(), p + pg));
	g = mmap(NULL, pg, PROT_NONE, MAP_GUARD, -1, 0);
	ATF_REQUIRE(g != MAP_FAILED);
	ATF_CHECK_EQ(0, pagemap_entry(getpid(), g));
	ATF_CHECK_EQ(0, pagemap_entry(getpid(), NULL));
}

APROCFS_TC(pagemap_read,
    "pagemap gives a part of an entry, 16 KB at once and 0 at the end");
ATF_TC_BODY(pagemap_read, tc)
{
	struct kinfo_vm_layout kvm;
	volatile char *p;
	uint64_t pme;
	off_t end, off;
	size_t len;
	char *big, part[8];
	int fd, mib[4];

	mount_pagemap();
	p = touched_page(MAP_ANON | MAP_PRIVATE, -1);
	fd = open(MNT "/self/pagemap", O_RDONLY);
	ATF_REQUIRE(fd >= 0);
	off = (off_t)((uintptr_t)p / getpagesize() * sizeof(pme));
	ATF_REQUIRE_EQ(8, pread(fd, &pme, sizeof(pme), off));
	ATF_CHECK((pme & PM_PRESENT) != 0);
	/* An offset in an entry gives the rest of that entry. */
	ATF_REQUIRE_EQ(5, pread(fd, part, 5, off + 3));
	ATF_CHECK(memcmp(part, (char *)&pme + 3, 5) == 0);
	/* 16 KB from the middle of an entry spans five chunks in full. */
	big = malloc(16384);
	ATF_REQUIRE(big != NULL);
	ATF_REQUIRE_EQ(16384, pread(fd, big, 16384, off + 3));
	ATF_CHECK(memcmp(big, (char *)&pme + 3, 5) == 0);
	free(big);

	mib[0] = CTL_KERN;
	mib[1] = KERN_PROC;
	mib[2] = KERN_PROC_VM_LAYOUT;
	mib[3] = getpid();
	len = sizeof(kvm);
	ATF_REQUIRE_EQ(0, sysctl(mib, nitems(mib), &kvm, &len, NULL, 0));
	end = (off_t)(kvm.kvm_max_user_addr / getpagesize() * sizeof(pme));
	ATF_CHECK_EQ(8, pread(fd, part, 8, end - 8));
	ATF_CHECK_EQ(4, pread(fd, part, 8, end - 4));
	ATF_CHECK_EQ(0, pread(fd, part, 8, end));
	ATF_CHECK_EQ(0, pread(fd, part, 8, OFF_MAX - 4));
	close(fd);
}

APROCFS_TC(kpageflags,
    "kpageflags of frame 0, of a frame in a hole and of a dirty page");
ATF_TC_BODY(kpageflags, tc)
{
	volatile char *p;
	uint64_t end, pfn, start, want;
	size_t pg;

	mount_pagemap();
	pg = getpagesize();
	want = KPF_UPTODATE | KPF_DIRTY | KPF_MMAP | KPF_ANON | KPF_SWAPBACKED;
	/* libmeminfo's PageAcct.PageFlags test reads frame 0. */
	(void)node_entry(MNT "/kpageflags", 0);
	phys_bounds(&start, &end);
	if (start >= pg) {
		/* Frame 0 is below the first memory segment. */
		ATF_CHECK_EQ(KPF_NOPAGE, node_entry(MNT "/kpageflags", 0));
		ATF_CHECK_EQ(0, node_entry(MNT "/kpagecount", 0));
	}
	p = touched_page(MAP_ANON | MAP_PRIVATE, -1);
	pfn = PM_PFN(pagemap_entry(getpid(), p));
	ATF_REQUIRE(pfn >= start / pg && pfn < end / pg);
	ATF_CHECK_EQ(want, node_entry(MNT "/kpageflags", pfn) & (want |
	    KPF_NOPAGE));
}

ATF_TC_WITH_CLEANUP(kpage_all);
ATF_TC_HEAD(kpage_all, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "kpagecount and kpageflags read in full to the end");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "require.kmods", "aprocfs");
	/* Two entries for each page of memory, with WITNESS. */
	atf_tc_set_md_var(tc, "timeout", "300");
}
ATF_TC_CLEANUP(kpage_all, tc)
{
	(void)unmount(MNT, MNT_FORCE);
}
ATF_TC_BODY(kpage_all, tc)
{
	static const char *nodes[] = {
		MNT "/kpagecount",
		MNT "/kpageflags",
	};
	uint64_t end, start, total;
	ssize_t n;
	size_t i;
	char *buf;
	int fd;

	mount_pagemap();
	phys_bounds(&start, &end);
	buf = malloc(1024 * 1024);
	ATF_REQUIRE(buf != NULL);
	for (i = 0; i < nitems(nodes); i++) {
		fd = open(nodes[i], O_RDONLY);
		ATF_REQUIRE_MSG(fd >= 0, "open %s: %s", nodes[i],
		    strerror(errno));
		total = 0;
		while ((n = read(fd, buf, 1024 * 1024)) > 0)
			total += n;
		ATF_CHECK_MSG(n == 0, "read %s: %s", nodes[i], strerror(errno));
		ATF_CHECK_EQ(end / getpagesize() * 8, total);
		close(fd);
	}
	free(buf);
}

ATF_TC_WITH_CLEANUP(pagemap_pressure);
ATF_TC_HEAD(pagemap_pressure, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Under memory pressure each written page is present or in swap");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "require.kmods", "aprocfs");
	/* It fills memory and part of swap, so nothing else may run. */
	atf_tc_set_md_var(tc, "is.exclusive", "true");
	atf_tc_set_md_var(tc, "timeout", "900");
}
ATF_TC_CLEANUP(pagemap_pressure, tc)
{
	(void)unmount(MNT, MNT_FORCE);
}
ATF_TC_BODY(pagemap_pressure, tc)
{
	char path[64];
	uint64_t count, pme, swap;
	uint64_t *pm;
	u_long physmem;
	size_t both, checked, first, i, len, none, npages, pg, swapped, zero;
	char *p;
	int cfd, fd;

	len = sizeof(swap);
	ATF_REQUIRE_EQ(0, sysctlbyname("vm.swap_total", &swap, &len, NULL,
	    0));
	if (swap < (1UL << 30))
		atf_tc_skip("less than 1 GB of swap");
	len = sizeof(physmem);
	ATF_REQUIRE_EQ(0, sysctlbyname("hw.physmem", &physmem, &len, NULL,
	    0));
	pg = getpagesize();
	npages = (physmem + MIN(1536UL << 20, swap / 2)) / pg;
	mount_pagemap();
	p = mmap(NULL, npages * pg, PROT_READ | PROT_WRITE,
	    MAP_ANON | MAP_PRIVATE, -1, 0);
	ATF_REQUIRE(p != MAP_FAILED);
	pm = malloc(npages * sizeof(*pm));
	ATF_REQUIRE(pm != NULL);

	/*
	 * Write each page, then the second half again, so that the first
	 * half goes to swap.  Under the pressure the pmap also drops the
	 * translations of pages that stay in memory.
	 */
	for (i = 0; i < npages; i++)
		p[i * pg] = 1;
	for (i = npages / 2; i < npages; i++)
		p[i * pg] = 2;
	proc_path(path, sizeof(path), getpid(), "pagemap");
	fd = open(path, O_RDONLY);
	ATF_REQUIRE_MSG(fd >= 0, "open %s: %s", path, strerror(errno));
	ATF_REQUIRE_EQ((ssize_t)(npages * sizeof(*pm)), pread(fd, pm,
	    npages * sizeof(*pm), (off_t)((uintptr_t)p / pg * sizeof(*pm))));
	both = none = swapped = 0;
	for (i = 0; i < npages; i++) {
		if ((pm[i] & (PM_PRESENT | PM_SWAP)) ==
		    (PM_PRESENT | PM_SWAP))
			both++;
		else if ((pm[i] & PM_SWAP) != 0)
			swapped++;
		else if ((pm[i] & PM_PRESENT) == 0)
			none++;
	}
	ATF_CHECK_EQ(0, both);
	ATF_CHECK_MSG(swapped > 0, "no page in swap of %zu", npages);
	ATF_CHECK_MSG(none == 0, "%zu of %zu written pages have no bit",
	    none, npages);

	/*
	 * Unmap the first quarter, so that the pressure stops.  A present
	 * page in the rest is mapped once, by this process, even if the
	 * pmap dropped its translation.
	 */
	first = npages / 4;
	ATF_REQUIRE_EQ(0, munmap(p, first * pg));
	cfd = open(MNT "/kpagecount", O_RDONLY);
	ATF_REQUIRE_MSG(cfd >= 0, "open kpagecount: %s", strerror(errno));
	checked = zero = 0;
	for (i = first; i < npages; i += 64) {
		ATF_REQUIRE_EQ((ssize_t)sizeof(pme), pread(fd, &pme,
		    sizeof(pme), (off_t)(((uintptr_t)p / pg + i) *
		    sizeof(pme))));
		if ((pme & PM_PRESENT) == 0)
			continue;
		ATF_REQUIRE(PM_PFN(pme) != 0);
		ATF_REQUIRE_EQ((ssize_t)sizeof(count), pread(cfd, &count,
		    sizeof(count), (off_t)(PM_PFN(pme) * sizeof(count))));
		checked++;
		if (count == 0)
			zero++;
	}
	ATF_CHECK(checked > 0);
	ATF_CHECK_MSG(zero == 0, "%zu of %zu present pages have a count of 0",
	    zero, checked);
	close(cfd);
	close(fd);
	free(pm);
	ATF_REQUIRE_EQ(0, munmap(p + first * pg, (npages - first) * pg));
}

/*
 * A forked process that runs a step function: step 0 at the start, then
 * one step for each byte from the parent.  It answers each step with a
 * byte and exits when the parent closes its pipe.
 */
struct helper {
	pid_t	pid;
	int	tohelper;
	int	toparent;
};

static void
helper_start(struct helper *h, void (*step)(void *, int), void *arg)
{
	int n, tohelper[2], toparent[2];
	char b;

	ATF_REQUIRE_EQ(0, pipe(tohelper));
	ATF_REQUIRE_EQ(0, pipe(toparent));
	h->pid = fork();
	ATF_REQUIRE(h->pid >= 0);
	if (h->pid == 0) {
		close(tohelper[1]);
		close(toparent[0]);
		b = 0;
		for (n = 0;; n++) {
			if (step != NULL)
				step(arg, n);
			if (write(toparent[1], &b, 1) != 1)
				_exit(1);
			if (read(tohelper[0], &b, 1) != 1)
				_exit(0);
		}
	}
	close(tohelper[0]);
	close(toparent[1]);
	/* A later helper must not keep the pipe of this one open. */
	ATF_REQUIRE_EQ(0, fcntl(tohelper[1], F_SETFD, FD_CLOFORK));
	h->tohelper = tohelper[1];
	h->toparent = toparent[0];
	ATF_REQUIRE_EQ(1, read(h->toparent, &b, 1));
}

static void
helper_step(struct helper *h)
{
	char b;

	b = 0;
	ATF_REQUIRE_EQ(1, write(h->tohelper, &b, 1));
	ATF_REQUIRE_EQ(1, read(h->toparent, &b, 1));
}

static void
helper_stop(struct helper *h)
{
	int status;

	close(h->tohelper);
	ATF_REQUIRE_EQ(h->pid, waitpid(h->pid, &status, 0));
	close(h->toparent);
	ATF_CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
}

/* Step 1 writes the first byte of the page at arg. */
static void
write_step(void *arg, int n)
{

	if (n == 1)
		*(volatile char *)arg = 2;
}

static uint64_t
kpagecount(uint64_t pfn)
{

	return (node_entry(MNT "/kpagecount", pfn));
}

APROCFS_TC(mappings_cow,
    "A forked private page counts each process that sees it");
ATF_TC_BODY(mappings_cow, tc)
{
	struct helper h1, h2;
	volatile char *p;
	uint64_t cpme, pme0, pme1;
	size_t pg;

	mount_pagemap();
	pg = getpagesize();
	p = mmap(NULL, 2 * pg, PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE,
	    -1, 0);
	ATF_REQUIRE(p != MAP_FAILED);
	p[0] = 1;
	p[pg] = 1;
	helper_start(&h1, write_step, __DEVOLATILE(char *, p));
	helper_start(&h2, NULL, NULL);
	pme0 = pagemap_entry(getpid(), p);
	pme1 = pagemap_entry(getpid(), p + pg);
	ATF_REQUIRE(PM_PFN(pme0) != 0 && PM_PFN(pme1) != 0);
	/* The second helper did not touch the page, and it sees it. */
	cpme = pagemap_entry(h2.pid, p);
	ATF_CHECK((cpme & PM_PRESENT) != 0);
	ATF_CHECK_EQ(PM_PFN(pme0), PM_PFN(cpme));
	ATF_CHECK_EQ(3, kpagecount(PM_PFN(pme0)));
	ATF_CHECK_EQ(3, kpagecount(PM_PFN(pme1)));

	/* The first helper writes page 0 and gets a copy in a shadow. */
	helper_step(&h1);
	cpme = pagemap_entry(h1.pid, p);
	ATF_REQUIRE((cpme & PM_PRESENT) != 0);
	ATF_CHECK(PM_PFN(cpme) != PM_PFN(pme0));
	ATF_CHECK_EQ(1, kpagecount(PM_PFN(cpme)));
	ATF_CHECK_EQ(2, kpagecount(PM_PFN(pme0)));
	ATF_CHECK_EQ(3, kpagecount(PM_PFN(pme1)));
	helper_stop(&h1);
	ATF_CHECK_EQ(2, kpagecount(PM_PFN(pme1)));
	helper_stop(&h2);
	ATF_CHECK_EQ(1, kpagecount(PM_PFN(pme1)));
}

APROCFS_TC(mappings_file_cow,
    "A file page counts shared and private mappings until a private copy");
ATF_TC_BODY(mappings_file_cow, tc)
{
	struct helper h;
	volatile char *p, *s;
	uint64_t cpme, pme0, pme1;
	size_t pg;
	int fd;

	mount_pagemap();
	pg = getpagesize();
	fd = open("mapped", O_RDWR | O_CREAT, 0644);
	ATF_REQUIRE(fd >= 0);
	ATF_REQUIRE_EQ(0, ftruncate(fd, 2 * pg));
	s = mmap(NULL, 2 * pg, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	ATF_REQUIRE(s != MAP_FAILED);
	p = mmap(NULL, 2 * pg, PROT_READ | PROT_WRITE, MAP_PRIVATE, fd, 0);
	ATF_REQUIRE(p != MAP_FAILED);
	s[0] = 1;
	s[pg] = 1;
	helper_start(&h, write_step, __DEVOLATILE(char *, p));
	pme0 = pagemap_entry(getpid(), s);
	pme1 = pagemap_entry(getpid(), s + pg);
	ATF_REQUIRE(PM_PFN(pme0) != 0 && PM_PFN(pme1) != 0);
	/* The private mappings see the file pages until they write. */
	(void)p[0];
	ATF_CHECK_EQ(PM_PFN(pme0), PM_PFN(pagemap_entry(getpid(), p)));
	ATF_CHECK_EQ(4, kpagecount(PM_PFN(pme0)));
	ATF_CHECK_EQ(4, kpagecount(PM_PFN(pme1)));

	/* The helper writes page 0 of its private mapping. */
	helper_step(&h);
	cpme = pagemap_entry(h.pid, p);
	ATF_REQUIRE((cpme & PM_PRESENT) != 0);
	ATF_CHECK(PM_PFN(cpme) != PM_PFN(pme0));
	ATF_CHECK_EQ(1, kpagecount(PM_PFN(cpme)));
	ATF_CHECK_EQ(3, kpagecount(PM_PFN(pme0)));
	ATF_CHECK_EQ(4, kpagecount(PM_PFN(pme1)));
	helper_stop(&h);
	ATF_CHECK_EQ(2, kpagecount(PM_PFN(pme0)));
	ATF_CHECK_EQ(2, kpagecount(PM_PFN(pme1)));
	close(fd);
}

APROCFS_TC(mappings_clip,
    "A split and a merge of a mapping do not change the count of a page");
ATF_TC_BODY(mappings_clip, tc)
{
	struct helper h;
	volatile char *p;
	uint64_t pfn[3];
	size_t i, pg;

	mount_pagemap();
	pg = getpagesize();
	p = mmap(NULL, 3 * pg, PROT_READ | PROT_WRITE, MAP_ANON | MAP_SHARED,
	    -1, 0);
	ATF_REQUIRE(p != MAP_FAILED);
	for (i = 0; i < 3; i++)
		p[i * pg] = 1;
	helper_start(&h, NULL, NULL);
	for (i = 0; i < 3; i++) {
		pfn[i] = PM_PFN(pagemap_entry(getpid(), p + i * pg));
		ATF_REQUIRE(pfn[i] != 0);
		ATF_CHECK_EQ(2, kpagecount(pfn[i]));
	}
	ATF_REQUIRE_EQ(0, mprotect(__DEVOLATILE(char *, p) + pg, pg,
	    PROT_READ));
	for (i = 0; i < 3; i++)
		ATF_CHECK_EQ(2, kpagecount(pfn[i]));
	ATF_REQUIRE_EQ(0, mprotect(__DEVOLATILE(char *, p) + pg, pg,
	    PROT_READ | PROT_WRITE));
	for (i = 0; i < 3; i++)
		ATF_CHECK_EQ(2, kpagecount(pfn[i]));
	helper_stop(&h);
	for (i = 0; i < 3; i++)
		ATF_CHECK_EQ(1, kpagecount(pfn[i]));
}

APROCFS_TC(mappings_untouched,
    "A resident file page is present only after the process maps it");
ATF_TC_BODY(mappings_untouched, tc)
{
	volatile char *p;
	uint64_t pme;
	size_t i, pg;
	char *buf;
	int fd;

	mount_pagemap();
	pg = getpagesize();
	buf = malloc(pg);
	ATF_REQUIRE(buf != NULL);
	memset(buf, 'x', pg);
	fd = open("written", O_RDWR | O_CREAT, 0644);
	ATF_REQUIRE(fd >= 0);
	for (i = 0; i < 4; i++)
		ATF_REQUIRE_EQ((ssize_t)pg, write(fd, buf, pg));
	/* With PROT_NONE, mmap(2) does not enter the resident pages. */
	p = mmap(NULL, 4 * pg, PROT_NONE, MAP_SHARED, fd, 0);
	ATF_REQUIRE(p != MAP_FAILED);
	ATF_REQUIRE_EQ(0, mprotect(__DEVOLATILE(char *, p), 4 * pg,
	    PROT_READ));
	for (i = 0; i < 4; i++)
		ATF_CHECK_EQ(0, pagemap_entry(getpid(), p + i * pg));
	for (i = 0; i < 4; i++) {
		(void)p[i * pg];
		pme = pagemap_entry(getpid(), p + i * pg);
		ATF_CHECK((pme & (PM_PRESENT | PM_FILE)) ==
		    (PM_PRESENT | PM_FILE));
		ATF_CHECK(PM_PFN(pme) != 0);
		if (PM_PFN(pme) != 0)
			ATF_CHECK_EQ(1, kpagecount(PM_PFN(pme)));
	}
	ATF_REQUIRE_EQ(0, munmap(__DEVOLATILE(char *, p), 4 * pg));
	close(fd);
	free(buf);
}

/* The region that the helper of mappings_pressure unmaps at step 1. */
struct region {
	char	*addr;
	size_t	len;
};

static void
unmap_step(void *arg, int n)
{
	struct region *r;

	r = arg;
	if (n == 1 && munmap(r->addr, r->len) != 0)
		_exit(1);
}

ATF_TC_WITH_CLEANUP(mappings_pressure);
ATF_TC_HEAD(mappings_pressure, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Under memory pressure a resident shared page is present and "
	    "keeps its count");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "require.kmods", "aprocfs");
	/* It fills memory and part of swap, so nothing else may run. */
	atf_tc_set_md_var(tc, "is.exclusive", "true");
	atf_tc_set_md_var(tc, "timeout", "900");
}
ATF_TC_CLEANUP(mappings_pressure, tc)
{
	FILE *f;
	int old;

	/* The body saves vm.mincore_mapped here before it changes it. */
	f = fopen("mincore_mapped", "r");
	if (f != NULL) {
		if (fscanf(f, "%d", &old) == 1)
			(void)sysctlbyname("vm.mincore_mapped", NULL, NULL,
			    &old, sizeof(old));
		fclose(f);
	}
	(void)unmount(MNT, MNT_FORCE);
}
ATF_TC_BODY(mappings_pressure, tc)
{
	struct helper h;
	struct region r;
	char path[64];
	uint64_t pme, swap;
	uint64_t *cnt, *pm;
	u_long physmem;
	size_t both, i, len, nfile, none, npages, pg, swapped, wrong;
	char *f, *s, *vec1, *vec2;
	FILE *save;
	int fd, mapped, old, pfd;

	len = sizeof(swap);
	ATF_REQUIRE_EQ(0, sysctlbyname("vm.swap_total", &swap, &len, NULL,
	    0));
	if (swap < (1UL << 30))
		atf_tc_skip("less than 1 GB of swap");
	len = sizeof(physmem);
	ATF_REQUIRE_EQ(0, sysctlbyname("hw.physmem", &physmem, &len, NULL,
	    0));
	pg = getpagesize();
	npages = (physmem + MIN(1536UL << 20, swap / 2)) / pg;
	nfile = (64UL << 20) / pg;
	mount_pagemap();

	/* A file that both processes map, with each page written. */
	fd = open("mapped", O_RDWR | O_CREAT, 0644);
	ATF_REQUIRE(fd >= 0);
	ATF_REQUIRE_EQ(0, ftruncate(fd, nfile * pg));
	f = mmap(NULL, nfile * pg, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	ATF_REQUIRE(f != MAP_FAILED);
	for (i = 0; i < nfile; i++)
		f[i * pg] = 1;
	s = mmap(NULL, npages * pg, PROT_READ | PROT_WRITE,
	    MAP_ANON | MAP_SHARED, -1, 0);
	ATF_REQUIRE(s != MAP_FAILED);
	r.addr = s;
	r.len = npages / 4 * pg;
	helper_start(&h, unmap_step, &r);

	/*
	 * Write each shared page, then the second half again, so that the
	 * first half goes to swap.  The pmap drops translations of pages
	 * that stay in memory, of the file too.
	 */
	for (i = 0; i < npages; i++)
		s[i * pg] = 1;
	for (i = npages / 2; i < npages; i++)
		s[i * pg] = 2;
	pm = malloc(npages * sizeof(*pm));
	ATF_REQUIRE(pm != NULL);
	proc_path(path, sizeof(path), getpid(), "pagemap");
	pfd = open(path, O_RDONLY);
	ATF_REQUIRE_MSG(pfd >= 0, "open %s: %s", path, strerror(errno));
	ATF_REQUIRE_EQ((ssize_t)(npages * sizeof(*pm)), pread(pfd, pm,
	    npages * sizeof(*pm), (off_t)((uintptr_t)s / pg * sizeof(*pm))));
	both = none = swapped = 0;
	for (i = 0; i < npages; i++) {
		if ((pm[i] & (PM_PRESENT | PM_SWAP)) ==
		    (PM_PRESENT | PM_SWAP))
			both++;
		else if ((pm[i] & PM_SWAP) != 0)
			swapped++;
		else if ((pm[i] & PM_PRESENT) == 0)
			none++;
	}
	ATF_CHECK_EQ(0, both);
	ATF_CHECK_MSG(swapped > 0, "no page in swap of %zu", npages);
	ATF_CHECK_MSG(none == 0, "%zu of %zu written pages have no bit",
	    none, npages);

	/*
	 * Both processes unmap the first quarter, and nothing writes any
	 * more.  A present page of the rest has the two mappings of the
	 * two processes.  The page daemon can still free a page between
	 * the two reads; the page is then in swap.
	 */
	ATF_REQUIRE_EQ(0, munmap(r.addr, r.len));
	helper_step(&h);
	wrong = 0;
	for (i = npages / 4; i < npages; i += 64) {
		ATF_REQUIRE_EQ((ssize_t)sizeof(*pm), pread(pfd, &pm[i],
		    sizeof(*pm), (off_t)(((uintptr_t)s / pg + i) *
		    sizeof(*pm))));
		if ((pm[i] & PM_PRESENT) == 0)
			continue;
		ATF_REQUIRE(PM_PFN(pm[i]) != 0);
		if (kpagecount(PM_PFN(pm[i])) == 2)
			continue;
		ATF_REQUIRE_EQ((ssize_t)sizeof(pme), pread(pfd, &pme,
		    sizeof(pme), (off_t)(((uintptr_t)s / pg + i) *
		    sizeof(pme))));
		if ((pme & (PM_PRESENT | PM_SWAP)) != PM_SWAP)
			wrong++;
	}
	ATF_CHECK_MSG(wrong == 0, "%zu present shared pages do not count 2",
	    wrong);

	/*
	 * With vm.mincore_mapped set to 0, mincore(2) reports the resident
	 * pages of the file.  A present page that is resident before and
	 * after the reads of pagemap and kpagecount has the two mappings.
	 */
	len = sizeof(old);
	ATF_REQUIRE_EQ(0, sysctlbyname("vm.mincore_mapped", &old, &len, NULL,
	    0));
	save = fopen("mincore_mapped", "w");
	ATF_REQUIRE(save != NULL);
	fprintf(save, "%d\n", old);
	fclose(save);
	mapped = 0;
	ATF_REQUIRE_EQ(0, sysctlbyname("vm.mincore_mapped", NULL, NULL,
	    &mapped, sizeof(mapped)));
	cnt = calloc(nfile, sizeof(*cnt));
	vec1 = malloc(nfile);
	vec2 = malloc(nfile);
	ATF_REQUIRE(cnt != NULL && vec1 != NULL && vec2 != NULL);
	ATF_REQUIRE_EQ(0, mincore(f, nfile * pg, vec1));
	ATF_REQUIRE_EQ((ssize_t)(nfile * sizeof(*pm)), pread(pfd, pm,
	    nfile * sizeof(*pm), (off_t)((uintptr_t)f / pg * sizeof(*pm))));
	for (i = 0; i < nfile; i++) {
		if ((pm[i] & PM_PRESENT) != 0)
			cnt[i] = kpagecount(PM_PFN(pm[i]));
	}
	ATF_REQUIRE_EQ(0, mincore(f, nfile * pg, vec2));
	ATF_REQUIRE_EQ(0, sysctlbyname("vm.mincore_mapped", NULL, NULL,
	    &old, sizeof(old)));
	wrong = 0;
	for (i = 0; i < nfile; i++) {
		if ((vec1[i] & vec2[i] & MINCORE_INCORE) != 0 &&
		    (pm[i] & PM_PRESENT) != 0 && cnt[i] != 2)
			wrong++;
	}
	ATF_CHECK_MSG(wrong == 0, "%zu present file pages do not count 2",
	    wrong);
	helper_stop(&h);
	close(pfd);
	free(cnt);
	free(vec1);
	free(vec2);
	free(pm);
	ATF_REQUIRE_EQ(0, munmap(s + r.len, npages * pg - r.len));
	ATF_REQUIRE_EQ(0, munmap(f, nfile * pg));
	close(fd);
}

APROCFS_TC(pagemap_candebug, "pagemap needs p_candebug()");
ATF_TC_BODY(pagemap_candebug, tc)
{
	char path[64];
	size_t len;
	pid_t child, parent;
	int see, status;

	len = sizeof(see);
	ATF_REQUIRE_EQ(0, sysctlbyname("security.bsd.see_other_uids", &see,
	    &len, NULL, 0));
	if (see == 0)
		atf_tc_skip("security.bsd.see_other_uids is 0");
	mount_pagemap();
	parent = getpid();
	child = fork();
	ATF_REQUIRE(child >= 0);
	if (child == 0) {
		if (setgid(65534) != 0 || setuid(65534) != 0)
			_exit(10);
		proc_path(path, sizeof(path), parent, "pagemap");
		if (open(path, O_RDONLY) != -1 || errno != EACCES)
			_exit(11);
		_exit(0);
	}
	ATF_REQUIRE_EQ(child, waitpid(child, &status, 0));
	ATF_CHECK_MSG(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "child status %#x", status);
}

APROCFS_TC(pagemap_nooption,
    "Without the pagemap option: no frame numbers and no kpage files");
ATF_TC_BODY(pagemap_nooption, tc)
{
	struct stat sb;
	volatile char *p;
	uint64_t pme;

	mount_aprocfs();
	ATF_CHECK(dir_has(MNT, "kpagecount"));
	ATF_CHECK(dir_has(MNT, "kpageflags"));
	ATF_CHECK(dir_has(MNT "/self", "pagemap"));
	ATF_REQUIRE_EQ(0, stat(MNT "/kpagecount", &sb));
	ATF_CHECK_EQ(S_IFREG | 0400, sb.st_mode);
	ATF_CHECK_EQ(0, sb.st_uid);
	p = touched_page(MAP_ANON | MAP_PRIVATE, -1);
	pme = pagemap_entry(getpid(), p);
	ATF_CHECK((pme & PM_PRESENT) != 0);
	ATF_CHECK_EQ(0, PM_PFN(pme));
	ATF_CHECK_ERRNO(EACCES, open(MNT "/kpagecount", O_RDONLY) == -1);
	ATF_CHECK_ERRNO(EACCES, open(MNT "/kpageflags", O_RDONLY) == -1);
}

APROCFS_TC(pagemap_uid,
    "A reader with another uid gets no frame numbers and no kpage files");
ATF_TC_BODY(pagemap_uid, tc)
{
	volatile char *p;
	uint64_t pme;
	pid_t child;
	int fd, status;

	mount_pagemap();
	p = touched_page(MAP_ANON | MAP_PRIVATE, -1);
	child = fork();
	ATF_REQUIRE(child >= 0);
	if (child == 0) {
		if (setgid(65534) != 0 || setuid(65534) != 0)
			_exit(10);
		p[0] = 2;
		fd = open(MNT "/self/pagemap", O_RDONLY);
		if (fd < 0)
			_exit(11);
		if (pread(fd, &pme, sizeof(pme), (off_t)((uintptr_t)p /
		    getpagesize() * sizeof(pme))) != (ssize_t)sizeof(pme))
			_exit(12);
		if ((pme & PM_PRESENT) == 0)
			_exit(13);
		if (PM_PFN(pme) != 0)
			_exit(14);
		if (open(MNT "/kpagecount", O_RDONLY) != -1 || errno != EACCES)
			_exit(15);
		_exit(0);
	}
	ATF_REQUIRE_EQ(child, waitpid(child, &status, 0));
	ATF_CHECK_MSG(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "child status %#x", status);
}

APROCFS_TC(pagemap_jail,
    "A jail cannot mount with pagemap, and asysfs does not take it");
ATF_TC_BODY(pagemap_jail, tc)
{
	char cwd[PATH_MAX], mnt[PATH_MAX + 8];
	pid_t child;
	int jid, status;

	ATF_REQUIRE_EQ(0, mkdir(MNT, 0755));
	ATF_CHECK_EQ(EINVAL, mount_flag("asysfs", MNT, "pagemap"));
	ATF_REQUIRE_EQ(0, mkdir(TMPMNT, 0755));
	/* jail_attach(2) moves the child to the jail root. */
	ATF_REQUIRE(getcwd(cwd, sizeof(cwd)) != NULL);
	snprintf(mnt, sizeof(mnt), "%s/" TMPMNT, cwd);
	jid = jail_setv(JAIL_CREATE, "path", "/", "persist", "true",
	    "allow.mount", "true", "allow.mount.aprocfs", "true",
	    "enforce_statfs", "1", NULL);
	ATF_REQUIRE_MSG(jid > 0, "jail_setv: %s", jail_errmsg);
	child = fork();
	ATF_REQUIRE(child >= 0);
	if (child == 0) {
		if (jail_attach(jid) != 0)
			_exit(10);
		if (mount_flag("aprocfs", mnt, "pagemap") != EPERM)
			_exit(11);
		/* The jail can mount aprocfs: the option is the cause. */
		if (mount_flag("aprocfs", mnt, NULL) != 0)
			_exit(12);
		if (unmount(mnt, 0) != 0)
			_exit(13);
		_exit(0);
	}
	ATF_REQUIRE_EQ(child, waitpid(child, &status, 0));
	(void)jail_remove(jid);
	ATF_CHECK_MSG(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "child status %#x", status);
}

APROCFS_TC(pagemap_maps, "maps does not change with pagemap and its reads");
ATF_TC_BODY(pagemap_maps, tc)
{
	static char before[65536], after[65536];
	uint64_t pme;
	char *line, *next;
	int fd;

	mount_pagemap();
	mount_fs("aprocfs", TMPMNT);
	read_node(TMPMNT "/self/maps", before, sizeof(before));
	read_node(MNT "/self/maps", after, sizeof(after));
	ATF_CHECK_STREQ(before, after);
	fd = open(MNT "/self/pagemap", O_RDONLY);
	ATF_REQUIRE(fd >= 0);
	for (line = before; *line != '\0'; line = next + 1) {
		next = strchr(line, '\n');
		ATF_REQUIRE(next != NULL);
		ATF_REQUIRE_EQ(8, pread(fd, &pme, sizeof(pme),
		    (off_t)(strtoul(line, NULL, 16) / getpagesize() *
		    sizeof(pme))));
	}
	close(fd);
	read_node(TMPMNT "/self/maps", after, sizeof(after));
	ATF_CHECK_STREQ(before, after);
}

ATF_TP_ADD_TCS(tp)
{
	ATF_TP_ADD_TC(tp, tmpfile_path);
	ATF_TP_ADD_TC(tp, tmpfile_suffix);

	ATF_TP_ADD_TC(tp, root);
	ATF_TP_ADD_TC(tp, self);
	ATF_TP_ADD_TC(tp, version);
	ATF_TP_ADD_TC(tp, pid_max);
	ATF_TP_ADD_TC(tp, uptime);
	ATF_TP_ADD_TC(tp, sysstat);
	ATF_TP_ADD_TC(tp, meminfo);
	ATF_TP_ADD_TC(tp, vmstat);
	ATF_TP_ADD_TC(tp, filesystems);
	ATF_TP_ADD_TC(tp, modules);
	ATF_TP_ADD_TC(tp, partitions);
	ATF_TP_ADD_TC(tp, syskernel);
	ATF_TP_ADD_TC(tp, cwd);
	ATF_TP_ADD_TC(tp, fdinfo);
	ATF_TP_ADD_TC(tp, stat);
	ATF_TP_ADD_TC(tp, task);
	ATF_TP_ADD_TC(tp, large_dirs);
	ATF_TP_ADD_TC(tp, status);
	ATF_TP_ADD_TC(tp, maps);
	ATF_TP_ADD_TC(tp, maps_large);
	ATF_TP_ADD_TC(tp, maps_name);
	ATF_TP_ADD_TC(tp, maps_parts);
	ATF_TP_ADD_TC(tp, cmdline);
	ATF_TP_ADD_TC(tp, comm);
	ATF_TP_ADD_TC(tp, exe);
	ATF_TP_ADD_TC(tp, fd);
	ATF_TP_ADD_TC(tp, fd_follow);
	ATF_TP_ADD_TC(tp, fd_follow_tmpfs);
	ATF_TP_ADD_TC(tp, fd_follow_limited);
	ATF_TP_ADD_TC(tp, fd_follow_other);
	ATF_TP_ADD_TC(tp, fd_follow_jail);
	ATF_TP_ADD_TC(tp, blksize);
	ATF_TP_ADD_TC(tp, net_unix);
	ATF_TP_ADD_TC(tp, net_dev);
	ATF_TP_ADD_TC(tp, net_tcp);
	ATF_TP_ADD_TC(tp, net_udp);
	ATF_TP_ADD_TC(tp, net_raw);
	ATF_TP_ADD_TC(tp, net_route);
	ATF_TP_ADD_TC(tp, if_inet6);
	ATF_TP_ADD_TC(tp, mounts);
	ATF_TP_ADD_TC(tp, mount_source);
	ATF_TP_ADD_TC(tp, fsync);
	ATF_TP_ADD_TC(tp, readonly);
	ATF_TP_ADD_TC(tp, jail);
	ATF_TP_ADD_TC(tp, candebug);
	ATF_TP_ADD_TC(tp, zombie);
	ATF_TP_ADD_TC(tp, unload_busy);
	ATF_TP_ADD_TC(tp, pagemap_anon);
	ATF_TP_ADD_TC(tp, pagemap_shared);
	ATF_TP_ADD_TC(tp, pagemap_file);
	ATF_TP_ADD_TC(tp, pagemap_none);
	ATF_TP_ADD_TC(tp, pagemap_read);
	ATF_TP_ADD_TC(tp, kpageflags);
	ATF_TP_ADD_TC(tp, kpage_all);
	ATF_TP_ADD_TC(tp, pagemap_pressure);
	ATF_TP_ADD_TC(tp, mappings_cow);
	ATF_TP_ADD_TC(tp, mappings_file_cow);
	ATF_TP_ADD_TC(tp, mappings_clip);
	ATF_TP_ADD_TC(tp, mappings_untouched);
	ATF_TP_ADD_TC(tp, mappings_pressure);
	ATF_TP_ADD_TC(tp, pagemap_candebug);
	ATF_TP_ADD_TC(tp, pagemap_nooption);
	ATF_TP_ADD_TC(tp, pagemap_uid);
	ATF_TP_ADD_TC(tp, pagemap_jail);
	ATF_TP_ADD_TC(tp, pagemap_maps);
	return (atf_no_error());
}
