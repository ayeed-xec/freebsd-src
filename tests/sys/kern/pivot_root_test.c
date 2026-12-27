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
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/uio.h>
#include <sys/wait.h>

#include <atf-c.h>
#include <errno.h>
#include <fcntl.h>
#include <jail.h>
#include <limits.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static void
make_file(const char *path)
{
	int fd;

	fd = open(path, O_WRONLY | O_CREAT, 0644);
	ATF_REQUIRE_MSG(fd >= 0, "open %s: %s", path, strerror(errno));
	ATF_REQUIRE(close(fd) == 0);
}

static void
mount_tmpfs(const char *path)
{
	struct iovec iov[4];

	ATF_REQUIRE(mkdir(path, 0755) == 0);
	iov[0].iov_base = __DECONST(char *, "fstype");
	iov[0].iov_len = sizeof("fstype");
	iov[1].iov_base = __DECONST(char *, "tmpfs");
	iov[1].iov_len = sizeof("tmpfs");
	iov[2].iov_base = __DECONST(char *, "fspath");
	iov[2].iov_len = sizeof("fspath");
	iov[3].iov_base = __DECONST(char *, path);
	iov[3].iov_len = strlen(path) + 1;
	ATF_REQUIRE_MSG(nmount(iov, nitems(iov), 0) == 0, "nmount %s: %s",
	    path, strerror(errno));
}

/*
 * The old jail root "root" holds "oldmark", "file", "plain" and "sub";
 * "root/new" and "root/other" are tmpfs mounts.
 */
static void
prepare(void)
{
	ATF_REQUIRE(mkdir("root", 0755) == 0);
	ATF_REQUIRE(mkdir("root/plain", 0755) == 0);
	ATF_REQUIRE(mkdir("root/sub", 0755) == 0);
	make_file("root/oldmark");
	make_file("root/file");
	make_file("root/sub/subfile");
	mount_tmpfs("root/new");
	mount_tmpfs("root/other");
	ATF_REQUIRE(mkdir("root/other/d", 0755) == 0);
	ATF_REQUIRE(mkdir("root/new/old", 0755) == 0);
	make_file("root/new/newmark");
}

static int
make_jail(const char *name, bool mount)
{
	int jid;

	jid = jail_setv(JAIL_CREATE,
	    "name", name,
	    "path", "root",
	    "persist", NULL,
	    "allow.mount", mount ? "true" : "false",
	    "allow.mount.nullfs", mount ? "true" : "false",
	    "enforce_statfs", "1",
	    NULL);
	ATF_REQUIRE_MSG(jid >= 0, "jail_setv: %s", jail_errmsg);
	return (jid);
}

static void
cleanup(const char *name)
{
	int jid;

	(void)unmount("root/new/old", MNT_FORCE);
	(void)unmount("root/new", MNT_FORCE);
	(void)unmount("root/other", MNT_FORCE);
	jid = jail_getid(name);
	if (jid >= 0)
		(void)jail_remove(jid);
}

static pid_t
start_in_jail(int jid, const char *dir)
{
	pid_t pid;

	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		if (jail_attach(jid) != 0 || chdir(dir) != 0)
			_exit(100);
	}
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

static bool
same_file(const char *a, const char *b)
{
	struct stat sa, sb;

	return (stat(a, &sa) == 0 && stat(b, &sb) == 0 &&
	    sa.st_dev == sb.st_dev && sa.st_ino == sb.st_ino);
}

ATF_TC_WITH_CLEANUP(basic);
ATF_TC_HEAD(basic, tc)
{
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "require.kmods", "nullfs tmpfs");
}
ATF_TC_BODY(basic, tc)
{
	char jpath[MAXPATHLEN], want[PATH_MAX];
	struct statfs sf;
	pid_t pid;
	int jid;

	prepare();
	jid = make_jail("pivot_root_basic", true);
	pid = start_in_jail(jid, "/");
	if (pid == 0) {
		if (pivot_root("/new", "/new/old") != 0)
			_exit(1);
		if (access("/newmark", F_OK) != 0)
			_exit(2);
		if (access("/old/oldmark", F_OK) != 0)
			_exit(3);
		if (statfs("/", &sf) != 0 ||
		    strcmp(sf.f_fstypename, "tmpfs") != 0 ||
		    strcmp(sf.f_mntonname, "/") != 0)
			_exit(4);
		/* The working directory was the old root. */
		if (!same_file(".", "/"))
			_exit(5);
		if (unmount("/old", 0) != 0)
			_exit(6);
		if (access("/old/oldmark", F_OK) == 0)
			_exit(7);
		_exit(0);
	}
	wait_child(pid);

	/* The host keeps the old root, and the jail has the new path. */
	ATF_CHECK(access("root/oldmark", F_OK) == 0);
	ATF_REQUIRE(realpath("root/new", want) != NULL);
	jpath[0] = '\0';
	ATF_REQUIRE(jail_getv(0, "name", "pivot_root_basic", "path", jpath,
	    NULL) >= 0);
	ATF_CHECK_STREQ(jpath, want);
}
ATF_TC_CLEANUP(basic, tc)
{
	cleanup("pivot_root_basic");
}

ATF_TC_WITH_CLEANUP(other_processes);
ATF_TC_HEAD(other_processes, tc)
{
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "require.kmods", "nullfs tmpfs");
}
ATF_TC_BODY(other_processes, tc)
{
	pid_t inroot, insub, pid;
	int go[2], jid, ready[2];
	char c;

	prepare();
	jid = make_jail("pivot_root_other", true);
	ATF_REQUIRE(pipe(go) == 0);
	ATF_REQUIRE(pipe(ready) == 0);

	inroot = start_in_jail(jid, "/");
	if (inroot == 0) {
		if (write(ready[1], "r", 1) != 1 || read(go[0], &c, 1) != 1)
			_exit(1);
		_exit(same_file(".", "/") && access("newmark", F_OK) == 0 ?
		    0 : 2);
	}
	insub = start_in_jail(jid, "/sub");
	if (insub == 0) {
		if (write(ready[1], "r", 1) != 1 || read(go[0], &c, 1) != 1)
			_exit(1);
		_exit(access("subfile", F_OK) == 0 ? 0 : 2);
	}

	/* The pivot takes the path /sub away. */
	ATF_REQUIRE(read(ready[0], &c, 1) == 1);
	ATF_REQUIRE(read(ready[0], &c, 1) == 1);
	pid = start_in_jail(jid, "/");
	if (pid == 0)
		_exit(pivot_root("/new", "/new/old") == 0 ? 0 : 1);
	wait_child(pid);
	ATF_REQUIRE(write(go[1], "xx", 2) == 2);
	wait_child(inroot);
	wait_child(insub);
}
ATF_TC_CLEANUP(other_processes, tc)
{
	cleanup("pivot_root_other");
}

ATF_TC_WITH_CLEANUP(errors);
ATF_TC_HEAD(errors, tc)
{
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "require.kmods", "nullfs tmpfs");
}
ATF_TC_BODY(errors, tc)
{
	pid_t pid;
	int jid;

	prepare();
	ATF_CHECK_ERRNO(EINVAL, pivot_root("/", "/") == -1);

	jid = make_jail("pivot_root_errors", true);
	pid = start_in_jail(jid, "/");
	if (pid == 0) {
		if (pivot_root("/plain", "/plain") != -1 || errno != EBUSY)
			_exit(1);
		if (pivot_root("/other/d", "/other/d") != -1 ||
		    errno != EINVAL)
			_exit(11);
		if (pivot_root("/", "/new/old") != -1 || errno != EBUSY)
			_exit(2);
		if (pivot_root("/new", "/plain") != -1 || errno != EBUSY)
			_exit(3);
		if (pivot_root("/new", "/other") != -1 || errno != EINVAL)
			_exit(4);
		if (pivot_root("/new", "/new") != -1 || errno != EINVAL)
			_exit(5);
		if (pivot_root("/file", "/new/old") != -1 || errno != ENOTDIR)
			_exit(6);
		if (pivot_root("/nothing", "/new/old") != -1 ||
		    errno != ENOENT)
			_exit(7);
		/* Nothing changed. */
		if (access("/oldmark", F_OK) != 0)
			_exit(8);
		if (chroot("/sub") != 0)
			_exit(9);
		if (pivot_root("/", "/") != -1 || errno != EINVAL)
			_exit(10);
		_exit(0);
	}
	wait_child(pid);
}
ATF_TC_CLEANUP(errors, tc)
{
	cleanup("pivot_root_errors");
}

ATF_TC_WITH_CLEANUP(no_mount);
ATF_TC_HEAD(no_mount, tc)
{
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "require.kmods", "nullfs tmpfs");
}
ATF_TC_BODY(no_mount, tc)
{
	pid_t pid;
	int jid;

	prepare();
	jid = make_jail("pivot_root_nomount", false);
	pid = start_in_jail(jid, "/");
	if (pid == 0)
		_exit(pivot_root("/new", "/new/old") == -1 && errno == EPERM ?
		    0 : 1);
	wait_child(pid);
}
ATF_TC_CLEANUP(no_mount, tc)
{
	cleanup("pivot_root_nomount");
}

/* Make mac_test refuse each new root for the process; 0 stops this. */
static int
deny_chroot(pid_t pid)
{
	int val;

	val = pid;
	return (sysctlbyname("security.mac.test.chroot_deny_pid", NULL, NULL,
	    &val, sizeof(val)));
}

ATF_TC_WITH_CLEANUP(mac_pivot);
ATF_TC_HEAD(mac_pivot, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "A MAC policy that refuses chroot(2) refuses pivot_root(2) too");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "require.kmods", "mac_test nullfs tmpfs");
	/* The variable of mac_test holds one process. */
	atf_tc_set_md_var(tc, "is.exclusive", "true");
}
ATF_TC_BODY(mac_pivot, tc)
{
	pid_t pid;
	int jid, status;

	prepare();
	jid = make_jail("pivot_root_mac", true);
	pid = start_in_jail(jid, "/");
	if (pid == 0) {
		raise(SIGSTOP);
		if (chroot("/new") != -1 || errno != EACCES)
			_exit(1);
		if (pivot_root("/new", "/new/old") != -1 || errno != EACCES)
			_exit(2);
		/* Nothing changed. */
		if (access("/oldmark", F_OK) != 0 ||
		    access("/new/old/oldmark", F_OK) == 0)
			_exit(3);
		raise(SIGSTOP);
		if (pivot_root("/new", "/new/old") != 0)
			_exit(4);
		if (access("/newmark", F_OK) != 0 ||
		    access("/old/oldmark", F_OK) != 0)
			_exit(5);
		_exit(0);
	}
	ATF_REQUIRE(waitpid(pid, &status, WUNTRACED) == pid);
	ATF_REQUIRE_MSG(WIFSTOPPED(status), "child status %#x", status);
	ATF_REQUIRE(deny_chroot(pid) == 0);
	ATF_REQUIRE(kill(pid, SIGCONT) == 0);
	ATF_REQUIRE(waitpid(pid, &status, WUNTRACED) == pid);
	ATF_REQUIRE_MSG(WIFSTOPPED(status), "child status %#x", status);
	ATF_REQUIRE(deny_chroot(0) == 0);
	ATF_REQUIRE(kill(pid, SIGCONT) == 0);
	wait_child(pid);
}
ATF_TC_CLEANUP(mac_pivot, tc)
{
	(void)deny_chroot(0);
	cleanup("pivot_root_mac");
}

ATF_TC_WITH_CLEANUP(mac_attach);
ATF_TC_HEAD(mac_attach, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "A MAC policy that refuses chroot(2) refuses jail_attach(2) too");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "require.kmods", "mac_test nullfs tmpfs");
	/* The variable of mac_test holds one process. */
	atf_tc_set_md_var(tc, "is.exclusive", "true");
}
ATF_TC_BODY(mac_attach, tc)
{
	pid_t pid;
	int jid;

	prepare();
	jid = make_jail("pivot_root_mac", true);
	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		if (deny_chroot(getpid()) != 0)
			_exit(1);
		if (jail_attach(jid) != -1 || errno != EACCES)
			_exit(2);
		/* The process is still on the host. */
		if (access("root/oldmark", F_OK) != 0 || deny_chroot(0) != 0)
			_exit(3);
		if (jail_attach(jid) != 0)
			_exit(4);
		_exit(access("/oldmark", F_OK) == 0 ? 0 : 5);
	}
	wait_child(pid);
}
ATF_TC_CLEANUP(mac_attach, tc)
{
	(void)deny_chroot(0);
	cleanup("pivot_root_mac");
}

/*
 * Start NRACE processes that enter the jail while another process calls
 * pivot_root(2) after a random delay: by jail_attach(2), or by fork(2) in a
 * loop from a process of the jail.  After the call each of them must have the
 * new root.
 */
#define	NRACE	8
#define	NFORK	64

static void
check_root(int fd)
{
	char c;

	/* The test closes the other end after the call. */
	(void)read(fd, &c, 1);
	_exit(access("/newmark", F_OK) == 0 ? 0 : 3);
}

/* Fork children until the new root is there, and check all of them. */
static void
fork_children(int fd)
{
	int error, i, n, status;
	pid_t pid;

	error = 0;
	for (n = 0; n < NFORK; n++) {
		pid = fork();
		if (pid == 0)
			check_root(fd);
		if (pid < 0)
			_exit(4);
		if (access("/newmark", F_OK) == 0)
			break;
	}
	for (i = 0; i < MIN(n + 1, NFORK); i++) {
		if (wait(&status) < 0)
			_exit(5);
		if (status != 0)
			error = 3;
	}
	_exit(error);
}

static void
race(const char *name, bool forks)
{
	pid_t pid, pids[NRACE];
	int done[2], go[2], i, jid, round;
	char c;

	ATF_REQUIRE(mkdir("root", 0755) == 0);
	for (round = 0; round < 200; round++) {
		mount_tmpfs("root/new");
		ATF_REQUIRE(mkdir("root/new/old", 0755) == 0);
		make_file("root/new/newmark");
		jid = make_jail(name, true);
		ATF_REQUIRE(pipe(go) == 0);
		ATF_REQUIRE(pipe(done) == 0);

		pid = start_in_jail(jid, "/");
		if (pid == 0) {
			close(go[1]);
			(void)read(go[0], &c, 1);
			/* A sleep is too coarse to meet an attach. */
			for (i = arc4random_uniform(400); i > 0; i--)
				(void)getppid();
			_exit(pivot_root("/new", "/new/old") == 0 ? 0 : 1);
		}
		for (i = 0; i < NRACE; i++) {
			pids[i] = forks ? start_in_jail(jid, "/") : fork();
			ATF_REQUIRE(pids[i] >= 0);
			if (pids[i] != 0)
				continue;
			close(go[1]);
			close(done[1]);
			(void)read(go[0], &c, 1);
			if (forks)
				fork_children(done[0]);
			if (jail_attach(jid) != 0)
				_exit(2);
			check_root(done[0]);
		}
		close(go[0]);
		close(go[1]);
		wait_child(pid);
		if (!forks)
			usleep(20000);
		close(done[0]);
		close(done[1]);
		for (i = 0; i < NRACE; i++)
			wait_child(pids[i]);

		ATF_REQUIRE(jail_remove(jid) == 0);
		ATF_REQUIRE(unmount("root/new/old", MNT_FORCE) == 0);
		ATF_REQUIRE(unmount("root/new", MNT_FORCE) == 0);
		ATF_REQUIRE(rmdir("root/new") == 0);
	}
}

ATF_TC_WITH_CLEANUP(attach_race);
ATF_TC_HEAD(attach_race, tc)
{
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "require.kmods", "nullfs tmpfs");
}
ATF_TC_BODY(attach_race, tc)
{
	race("pivot_root_attach", false);
}
ATF_TC_CLEANUP(attach_race, tc)
{
	cleanup("pivot_root_attach");
}

ATF_TC_WITH_CLEANUP(fork_race);
ATF_TC_HEAD(fork_race, tc)
{
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "require.kmods", "nullfs tmpfs");
}
ATF_TC_BODY(fork_race, tc)
{
	race("pivot_root_fork", true);
}
ATF_TC_CLEANUP(fork_race, tc)
{
	cleanup("pivot_root_fork");
}

ATF_TP_ADD_TCS(tp)
{
	ATF_TP_ADD_TC(tp, basic);
	ATF_TP_ADD_TC(tp, other_processes);
	ATF_TP_ADD_TC(tp, errors);
	ATF_TP_ADD_TC(tp, no_mount);
	ATF_TP_ADD_TC(tp, mac_pivot);
	ATF_TP_ADD_TC(tp, mac_attach);
	ATF_TP_ADD_TC(tp, attach_race);
	ATF_TP_ADD_TC(tp, fork_race);
	return (atf_no_error());
}
