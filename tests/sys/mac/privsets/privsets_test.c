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
#include <sys/mac.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/procctl.h>
#include <sys/ptrace.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/ucred.h>
#include <sys/uio.h>
#include <sys/wait.h>

#include <security/mac_privsets/mac_privsets.h>

#include <netinet/in.h>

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

#define	CAP_DAC_OVERRIDE	1
#define	CAP_DAC_READ_SEARCH	2
#define	CAP_NET_BIND_SERVICE	10
#define	CAP_NET_RAW		13
#define	CAP_SETGID		6
#define	CAP_SETUID		7
#define	CAP_SYS_ADMIN		21
#define	CAP_MAC_ADMIN		33

/* A user id that no other process of the test system has. */
#define	TEST_UID	61236

static int
ps_call(int call, struct privsets_args *pa)
{
	return (mac_syscall(MAC_PRIVSETS_NAME, call, pa));
}

static void
ps_get(struct privsets *ps)
{
	struct privsets_args pa;

	memset(&pa, 0, sizeof(pa));
	ATF_REQUIRE(ps_call(PRIVSETS_GET, &pa) == 0);
	*ps = pa.pa_sets;
}

static int
ps_set(uint64_t eff, uint64_t perm, uint64_t inh)
{
	struct privsets_args pa;

	memset(&pa, 0, sizeof(pa));
	pa.pa_sets.ps_effective = eff;
	pa.pa_sets.ps_permitted = perm;
	pa.pa_sets.ps_inheritable = inh;
	return (ps_call(PRIVSETS_SET, &pa));
}

static int
ps_securebits(uint32_t bits)
{
	struct privsets_args pa;

	memset(&pa, 0, sizeof(pa));
	pa.pa_sets.ps_securebits = bits;
	return (ps_call(PRIVSETS_SECUREBITS, &pa));
}

static void
wait_child(pid_t pid)
{
	int status;

	ATF_REQUIRE(pid > 0);
	ATF_REQUIRE(waitpid(pid, &status, 0) == pid);
	ATF_REQUIRE_MSG(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "child status %#x", status);
}

/* The path of this program, to run a test case again after an exec. */
static void
self_path(char *path, size_t size)
{
	int mib[4];

	mib[0] = CTL_KERN;
	mib[1] = KERN_PROC;
	mib[2] = KERN_PROC_PATHNAME;
	mib[3] = -1;
	ATF_REQUIRE(sysctl(mib, nitems(mib), path, &size, NULL, 0) == 0);
}

static bool
can_bind_low(void)
{
	struct sockaddr_in sin;
	int s;
	bool ok;

	s = socket(AF_INET, SOCK_STREAM, 0);
	if (s < 0)
		return (false);
	memset(&sin, 0, sizeof(sin));
	sin.sin_len = sizeof(sin);
	sin.sin_family = AF_INET;
	sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	sin.sin_port = htons(81);
	ok = bind(s, (struct sockaddr *)&sin, sizeof(sin)) == 0;
	close(s);
	return (ok);
}

static bool
can_raw(void)
{
	int s;

	s = socket(AF_INET, SOCK_RAW, IPPROTO_ICMP);
	if (s < 0)
		return (false);
	close(s);
	return (true);
}

ATF_TC(root_and_user);
ATF_TC_HEAD(root_and_user, tc)
{
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "require.kmods", "mac_privsets");
}
ATF_TC_BODY(root_and_user, tc)
{
	struct privsets ps;
	pid_t pid;

	ps_get(&ps);
	ATF_CHECK_EQ(ps.ps_effective, PRIVSETS_CAP_ALL);
	ATF_CHECK_EQ(ps.ps_permitted, PRIVSETS_CAP_ALL);
	ATF_CHECK_EQ(ps.ps_bounding, PRIVSETS_CAP_ALL);
	ATF_CHECK_EQ(ps.ps_ambient, 0);

	pid = fork();
	if (pid == 0) {
		if (setuid(TEST_UID) != 0)
			_exit(1);
		ps_get(&ps);
		_exit(ps.ps_effective == 0 && ps.ps_permitted == 0 ? 0 : 2);
	}
	wait_child(pid);
}

ATF_TC(drop_effective);
ATF_TC_HEAD(drop_effective, tc)
{
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "require.kmods", "mac_privsets");
}
ATF_TC_BODY(drop_effective, tc)
{
	void *p;
	pid_t pid;

	pid = fork();
	if (pid == 0) {
		uint64_t all = PRIVSETS_CAP_ALL;
		uint64_t eff = all & ~PRIVSETS_CAP_BIT(CAP_SYS_ADMIN);

		p = mmap(NULL, PAGE_SIZE, PROT_READ | PROT_WRITE,
		    MAP_ANON | MAP_PRIVATE, -1, 0);
		if (p == MAP_FAILED)
			_exit(1);
		if (ps_set(eff, all, 0) != 0)
			_exit(2);
		/* MADV_PROTECT needs CAP_SYS_ADMIN. */
		if (madvise(p, PAGE_SIZE, MADV_PROTECT) != -1 ||
		    errno != EPERM)
			_exit(3);
		/* The permitted set still has it: raise it again. */
		if (ps_set(all, all, 0) != 0)
			_exit(4);
		if (madvise(p, PAGE_SIZE, MADV_PROTECT) != 0)
			_exit(5);
		_exit(0);
	}
	wait_child(pid);
}

ATF_TC(set_rules);
ATF_TC_HEAD(set_rules, tc)
{
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "require.kmods", "mac_privsets");
}
ATF_TC_BODY(set_rules, tc)
{
	struct privsets_args pa;
	pid_t pid;

	pid = fork();
	if (pid == 0) {
		uint64_t raw = PRIVSETS_CAP_BIT(CAP_NET_RAW);

		/* Effective must be in permitted. */
		if (ps_set(raw | PRIVSETS_CAP_BIT(CAP_SYS_ADMIN), raw, 0) !=
		    -1 || errno != EPERM)
			_exit(1);
		if (ps_set(raw, raw, 0) != 0)
			_exit(2);
		/* Permitted only gets smaller. */
		if (ps_set(raw, raw | PRIVSETS_CAP_BIT(CAP_SETUID), 0) !=
		    -1 || errno != EPERM)
			_exit(3);
		/* Inheritable without CAP_SETPCAP: in permitted. */
		if (ps_set(raw, raw, PRIVSETS_CAP_BIT(CAP_SETUID)) != -1 ||
		    errno != EPERM)
			_exit(4);
		if (ps_set(raw, raw, raw) != 0)
			_exit(5);
		/* A mount needs CAP_SYS_ADMIN. */
		if (unmount("/nonexistent", 0) != -1 || errno != EPERM)
			_exit(6);
		if (!can_raw())
			_exit(7);
		/* Bad values. */
		if (ps_set(1ULL << 63, 0, 0) != -1 || errno != EINVAL)
			_exit(8);
		memset(&pa, 0, sizeof(pa));
		pa.pa_sets.ps_spare = 1;
		if (ps_call(PRIVSETS_GET, &pa) != -1 || errno != EINVAL)
			_exit(9);
		if (ps_call(99, &pa) != -1 || errno != EINVAL)
			_exit(10);
		_exit(0);
	}
	wait_child(pid);
}

ATF_TC(bounding);
ATF_TC_HEAD(bounding, tc)
{
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "require.kmods", "mac_privsets");
}
ATF_TC_BODY(bounding, tc)
{
	char path[PATH_MAX];
	struct privsets_args pa;
	struct privsets ps;
	pid_t pid;

	/* The exec'd image checks the raw socket. */
	if (getenv("PRIVSETS_TEST_CHILD") != NULL)
		_exit(can_raw() ? 1 : 0);
	self_path(path, sizeof(path));
	pid = fork();
	if (pid == 0) {
		memset(&pa, 0, sizeof(pa));
		pa.pa_cap = CAP_NET_RAW;
		if (ps_call(PRIVSETS_BOUND_DROP, &pa) != 0)
			_exit(1);
		ps_get(&ps);
		if ((ps.ps_bounding & PRIVSETS_CAP_BIT(CAP_NET_RAW)) != 0)
			_exit(2);
		pa.pa_cap = PRIVSETS_CAP_LAST + 1;
		if (ps_call(PRIVSETS_BOUND_DROP, &pa) != -1 || errno != EINVAL)
			_exit(3);
		/* An exec as root does not get the dropped capability. */
		setenv("PRIVSETS_TEST_CHILD", "1", 1);
		execl(path, path, "bounding", (char *)NULL);
		_exit(4);
	}
	wait_child(pid);
}

ATF_TC(keep_caps);
ATF_TC_HEAD(keep_caps, tc)
{
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "require.kmods", "mac_privsets");
}
ATF_TC_BODY(keep_caps, tc)
{
	struct privsets ps;
	pid_t pid;

	pid = fork();
	if (pid == 0) {
		uint64_t raw = PRIVSETS_CAP_BIT(CAP_NET_RAW);

		if (ps_securebits(PRIVSETS_SECBIT_KEEP_CAPS) != 0)
			_exit(1);
		/* CAP_SETUID stays effective until the uid change. */
		if (setresuid(TEST_UID, TEST_UID, TEST_UID) != 0)
			_exit(2);
		ps_get(&ps);
		if (ps.ps_permitted != PRIVSETS_CAP_ALL ||
		    ps.ps_effective != 0)
			_exit(3);
		if (can_raw())
			_exit(4);
		if (ps_set(raw, raw, 0) != 0)
			_exit(5);
		/* uid 61236 opens a raw socket with CAP_NET_RAW. */
		if (!can_raw())
			_exit(6);
		_exit(0);
	}
	wait_child(pid);

	/* Without SECBIT_KEEP_CAPS the uid change clears the sets. */
	pid = fork();
	if (pid == 0) {
		if (setresuid(TEST_UID, TEST_UID, TEST_UID) != 0)
			_exit(1);
		ps_get(&ps);
		_exit(ps.ps_permitted == 0 && !can_raw() ? 0 : 2);
	}
	wait_child(pid);
}

/* Become the test user with the permitted and effective capabilities "caps". */
static int
user_with_caps(uint64_t caps)
{
	if (ps_securebits(PRIVSETS_SECBIT_KEEP_CAPS) != 0 ||
	    setresuid(TEST_UID, TEST_UID, TEST_UID) != 0 ||
	    ps_set(caps, caps, 0) != 0 || ps_securebits(0) != 0)
		return (-1);
	return (0);
}

ATF_TC(uid_round_trip);
ATF_TC_HEAD(uid_round_trip, tc)
{
	atf_tc_set_md_var(tc, "descr", "A change from uid 0 clears the sets "
	    "that a user had before");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "require.kmods", "mac_privsets");
}
ATF_TC_BODY(uid_round_trip, tc)
{
	struct privsets ps;
	pid_t pid;

	pid = fork();
	if (pid == 0) {
		if (user_with_caps(PRIVSETS_CAP_BIT(CAP_NET_RAW) |
		    PRIVSETS_CAP_BIT(CAP_SETUID)) != 0)
			_exit(1);
		if (setresuid(0, 0, 0) != 0)
			_exit(2);
		if (setresuid(TEST_UID, TEST_UID, TEST_UID) != 0)
			_exit(3);
		ps_get(&ps);
		if (ps.ps_permitted != 0 || ps.ps_effective != 0)
			_exit(4);
		_exit(can_raw() ? 5 : 0);
	}
	wait_child(pid);
}

ATF_TC(suser_disabled);
ATF_TC_HEAD(suser_disabled, tc)
{
	atf_tc_set_md_var(tc, "descr", "The sets give nothing in a jail "
	    "without the superuser policy");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "require.kmods", "mac_privsets");
}
ATF_TC_BODY(suser_disabled, tc)
{
	pid_t pid;
	int jid, status;

	jid = jail_setv(JAIL_CREATE, "path", "/", "persist", NULL,
	    "allow.nosuser", NULL, "ip4", "inherit", NULL);
	ATF_REQUIRE_MSG(jid > 0, "jail_setv: %s", jail_errmsg);
	pid = fork();
	if (pid == 0) {
		if (user_with_caps(PRIVSETS_CAP_BIT(CAP_NET_BIND_SERVICE) |
		    PRIVSETS_CAP_BIT(CAP_SYS_ADMIN)) != 0 || !can_bind_low())
			_exit(1);
		if (jail_attach(jid) != 0)
			_exit(2);
		_exit(can_bind_low() ? 3 : 0);
	}
	status = -1;
	(void)waitpid(pid, &status, 0);
	ATF_CHECK(jail_remove(jid) == 0);
	ATF_CHECK_MSG(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "child status %#x", status);
}

ATF_TC(setcred_groups);
ATF_TC_HEAD(setcred_groups, tc)
{
	atf_tc_set_md_var(tc, "descr", "setcred(2) needs CAP_SETGID for the "
	    "groups");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "require.kmods", "mac_privsets");
}
ATF_TC_BODY(setcred_groups, tc)
{
	struct setcred wc = SETCRED_INITIALIZER;
	pid_t pid;

	wc.sc_gid = TEST_UID;
	wc.sc_svuid = TEST_UID;
	pid = fork();
	if (pid == 0) {
		if (user_with_caps(PRIVSETS_CAP_BIT(CAP_SETUID)) != 0)
			_exit(1);
		if (setcred(SETCREDF_SVUID, &wc, sizeof(wc)) != 0)
			_exit(2);
		if (setcred(SETCREDF_GID, &wc, sizeof(wc)) == 0 ||
		    errno != EPERM)
			_exit(3);
		_exit(0);
	}
	wait_child(pid);

	pid = fork();
	if (pid == 0) {
		if (user_with_caps(PRIVSETS_CAP_BIT(CAP_SETUID) |
		    PRIVSETS_CAP_BIT(CAP_SETGID)) != 0)
			_exit(1);
		_exit(setcred(SETCREDF_GID, &wc, sizeof(wc)) == 0 ? 0 : 2);
	}
	wait_child(pid);
}

ATF_TC(login_class);
ATF_TC_HEAD(login_class, tc)
{
	atf_tc_set_md_var(tc, "descr", "uid 0 without CAP_SYS_ADMIN cannot "
	    "change its login class");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "require.kmods", "mac_privsets");
}
ATF_TC_BODY(login_class, tc)
{
	pid_t pid;

	pid = fork();
	if (pid == 0) {
		if (setloginclass("daemon") != 0)
			_exit(1);
		if (ps_set(0, PRIVSETS_CAP_ALL, 0) != 0)
			_exit(2);
		_exit(setloginclass("daemon") == -1 && errno == EPERM ? 0 : 3);
	}
	wait_child(pid);
}

ATF_TC(sebsd_mode);
ATF_TC_HEAD(sebsd_mode, tc)
{
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "require.kmods", "mac_privsets mac_sebsd");
}
ATF_TC_BODY(sebsd_mode, tc)
{
	uint64_t caps;
	pid_t pid;
	int jid;

	jid = jail_setv(JAIL_CREATE, "path", "/", "persist", "true",
	    "mac.sebsd", "1", NULL);
	ATF_REQUIRE_MSG(jid > 0, "%s", jail_errmsg);
	ATF_REQUIRE(jail_remove(jid) == 0);

	pid = fork();
	if (pid == 0) {
		caps = PRIVSETS_CAP_ALL & ~PRIVSETS_CAP_BIT(CAP_MAC_ADMIN);
		if (ps_set(caps, caps, 0) != 0)
			_exit(1);
		jid = jail_setv(JAIL_CREATE, "path", "/", "persist", "true",
		    "mac.sebsd", "1", NULL);
		if (jid > 0) {
			jail_remove(jid);
			_exit(2);
		}
		_exit(errno == EPERM ? 0 : 3);
	}
	wait_child(pid);
}

ATF_TC(ambient_exec);
ATF_TC_HEAD(ambient_exec, tc)
{
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "require.kmods", "mac_privsets");
}
ATF_TC_BODY(ambient_exec, tc)
{
	char path[PATH_MAX];
	struct privsets_args pa;
	pid_t pid;

	/* The exec'd image checks the bind and reports by exit status. */
	if (getenv("PRIVSETS_TEST_CHILD") != NULL)
		_exit(can_bind_low() ? 0 : 1);

	self_path(path, sizeof(path));

	pid = fork();
	if (pid == 0) {
		uint64_t nbs = PRIVSETS_CAP_BIT(CAP_NET_BIND_SERVICE);

		/* CAP_SETUID stays effective until the uid change. */
		if (ps_securebits(PRIVSETS_SECBIT_KEEP_CAPS) != 0 ||
		    ps_set(PRIVSETS_CAP_ALL, PRIVSETS_CAP_ALL, nbs) != 0)
			_exit(10);
		memset(&pa, 0, sizeof(pa));
		pa.pa_sets.ps_ambient = nbs;
		if (ps_call(PRIVSETS_AMBIENT, &pa) != 0)
			_exit(11);
		if (setresuid(TEST_UID, TEST_UID, TEST_UID) != 0)
			_exit(12);
		/* The uid change cleared the ambient set: raise it again. */
		if (ps_set(nbs, nbs, nbs) != 0 ||
		    ps_call(PRIVSETS_AMBIENT, &pa) != 0)
			_exit(13);
		setenv("PRIVSETS_TEST_CHILD", "1", 1);
		execl(path, path, "ambient_exec", (char *)NULL);
		_exit(14);
	}
	wait_child(pid);
}

/* Mount a nosuid file system on "mnt" with a copy of this program. */
static void
nosuid_copy(const char *path, char *copy, size_t size)
{
	ATF_REQUIRE(mkdir("mnt", 0755) == 0);
	ATF_REQUIRE(system("mount -t tmpfs -o nosuid,mode=755 tmpfs mnt") == 0);
	snprintf(copy, size, "cp %s mnt/prog", path);
	ATF_REQUIRE(system(copy) == 0);
	snprintf(copy, size, "mnt/prog");
}

/* An exec drops the sets also where the kernel ignores the set-id bits. */
ATF_TC_WITH_CLEANUP(exec_drop);
ATF_TC_HEAD(exec_drop, tc)
{
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "require.kmods", "mac_privsets tmpfs");
}
ATF_TC_BODY(exec_drop, tc)
{
	char copy[PATH_MAX + 32], path[PATH_MAX];
	struct privsets ps;
	uint64_t raw;
	pid_t pid;
	int arg, i;

	if (getenv("PRIVSETS_TEST_CHILD") != NULL) {
		ps_get(&ps);
		_exit(ps.ps_permitted == 0 && ps.ps_effective == 0 &&
		    ps.ps_securebits == 0 && !can_raw() ? 0 : 1);
	}

	raw = PRIVSETS_CAP_BIT(CAP_NET_RAW);
	self_path(path, sizeof(path));
	nosuid_copy(path, copy, sizeof(copy));
	for (i = 0; i < 2; i++) {
		pid = fork();
		if (pid == 0) {
			if (ps_securebits(PRIVSETS_SECBIT_KEEP_CAPS) != 0 ||
			    setresuid(TEST_UID, TEST_UID, TEST_UID) != 0 ||
			    ps_set(raw, raw, 0) != 0 || !can_raw())
				_exit(10);
			arg = PROC_NO_NEW_PRIVS_ENABLE;
			if (i == 0 && procctl(P_PID, getpid(),
			    PROC_NO_NEW_PRIVS_CTL, &arg) != 0)
				_exit(11);
			setenv("PRIVSETS_TEST_CHILD", "1", 1);
			execl(i == 0 ? path : copy, path, "exec_drop",
			    (char *)NULL);
			_exit(12);
		}
		wait_child(pid);
	}
}
ATF_TC_CLEANUP(exec_drop, tc)
{
	system("umount mnt");
}

/* An exec that ignores the set-id bits and keeps the sets is not set-id. */
ATF_TC_WITH_CLEANUP(setid_ignored);
ATF_TC_HEAD(setid_ignored, tc)
{
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "require.kmods", "mac_privsets tmpfs");
}
ATF_TC_BODY(setid_ignored, tc)
{
	char copy[PATH_MAX + 32], path[PATH_MAX];
	const char *stage;
	pid_t pid;
	int i, status;

	/* The first exec can change the sets; the second one does not. */
	if ((stage = getenv("PRIVSETS_TEST_CHILD")) != NULL) {
		if (strcmp(stage, "done") == 0)
			_exit(issetugid() != 0 ? 1 :
			    geteuid() == TEST_UID ? 0 : 2);
		if (strcmp(stage, "setuid") == 0 &&
		    ptrace(PT_TRACE_ME, 0, NULL, 0) != 0)
			_exit(3);
		setenv("PRIVSETS_TEST_CHILD", "done", 1);
		execl(stage, stage, "setid_ignored", (char *)NULL);
		_exit(4);
	}

	self_path(path, sizeof(path));
	nosuid_copy(path, copy, sizeof(copy));
	ATF_REQUIRE(system("cp mnt/prog setuid") == 0);
	ATF_REQUIRE(chmod(copy, 04755) == 0 && chmod("setuid", 04755) == 0);
	ATF_REQUIRE(chmod(".", 0755) == 0);
	for (i = 0; i < 2; i++) {
		pid = fork();
		if (pid == 0) {
			if (setresuid(TEST_UID, TEST_UID, TEST_UID) != 0)
				_exit(10);
			setenv("PRIVSETS_TEST_CHILD", i == 0 ? copy : "setuid",
			    1);
			execl(path, path, "setid_ignored", (char *)NULL);
			_exit(11);
		}
		if (i == 1) {
			/* The traced exec stops with SIGTRAP. */
			ATF_REQUIRE(waitpid(pid, &status, 0) == pid);
			ATF_REQUIRE_MSG(WIFSTOPPED(status), "child status %#x",
			    status);
			ATF_REQUIRE(ptrace(PT_CONTINUE, pid, (caddr_t)1,
			    0) == 0);
		}
		wait_child(pid);
	}
}
ATF_TC_CLEANUP(setid_ignored, tc)
{
	system("umount mnt");
}

/*
 * Start this program as TEST_UID, with "caps" as its ambient set, and wait
 * until it runs with a credential that no longer changes at an exec.
 */
static pid_t
debug_target(const char *path, uint64_t caps)
{
	struct privsets_args pa;
	pid_t pid;
	int fds[2];
	char c;

	ATF_REQUIRE(pipe(fds) == 0);
	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		memset(&pa, 0, sizeof(pa));
		pa.pa_sets.ps_ambient = caps;
		if (dup2(fds[1], STDOUT_FILENO) < 0 ||
		    ps_securebits(PRIVSETS_SECBIT_KEEP_CAPS) != 0 ||
		    setresuid(TEST_UID, TEST_UID, TEST_UID) != 0 ||
		    ps_set(caps, caps, caps) != 0 ||
		    ps_call(PRIVSETS_AMBIENT, &pa) != 0)
			_exit(1);
		close(fds[0]);
		close(fds[1]);
		setenv("PRIVSETS_TEST_CHILD", "1", 1);
		execl(path, path, "debug", (char *)NULL);
		_exit(2);
	}
	close(fds[1]);
	ATF_REQUIRE(read(fds[0], &c, 1) == 1);
	close(fds[0]);
	return (pid);
}

static int
debug_attach(pid_t target)
{
	pid_t pid;
	int status;

	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		if (setresuid(TEST_UID, TEST_UID, TEST_UID) != 0)
			_exit(255);
		if (ptrace(PT_ATTACH, target, NULL, 0) != 0)
			_exit(errno);
		waitpid(target, &status, 0);
		ptrace(PT_DETACH, target, (caddr_t)1, 0);
		_exit(0);
	}
	ATF_REQUIRE(waitpid(pid, &status, 0) == pid);
	ATF_REQUIRE(WIFEXITED(status));
	return (WEXITSTATUS(status));
}

/* A process cannot get capabilities from one that it debugs. */
ATF_TC(debug);
ATF_TC_HEAD(debug, tc)
{
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "require.kmods", "mac_privsets");
}
ATF_TC_BODY(debug, tc)
{
	char path[PATH_MAX];
	const char *stage;
	pid_t pid;

	/* The second exec does not change the sets, so it clears P_SUGID. */
	self_path(path, sizeof(path));
	if ((stage = getenv("PRIVSETS_TEST_CHILD")) != NULL) {
		if (strcmp(stage, "1") == 0) {
			setenv("PRIVSETS_TEST_CHILD", "2", 1);
			execl(path, path, "debug", (char *)NULL);
			_exit(3);
		}
		if (issetugid() != 0 || write(STDOUT_FILENO, "r", 1) != 1)
			_exit(4);
		for (;;)
			pause();
	}

	pid = debug_target(path, 0);
	ATF_CHECK_EQ(0, debug_attach(pid));
	kill(pid, SIGKILL);
	waitpid(pid, NULL, 0);

	pid = debug_target(path, PRIVSETS_CAP_BIT(CAP_NET_RAW));
	ATF_CHECK_EQ(EPERM, debug_attach(pid));
	kill(pid, SIGKILL);
	waitpid(pid, NULL, 0);
}

/* CAP_DAC_OVERRIDE and CAP_DAC_READ_SEARCH both permit a search and a read. */
ATF_TC(dac);
ATF_TC_HEAD(dac, tc)
{
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "require.kmods", "mac_privsets");
}
ATF_TC_BODY(dac, tc)
{
	static const struct {
		uint64_t	caps;
		bool		read;
		bool		write;
	} t[] = {
		{ 0, false, false },
		{ PRIVSETS_CAP_BIT(CAP_DAC_OVERRIDE), true, true },
		{ PRIVSETS_CAP_BIT(CAP_DAC_READ_SEARCH), true, false },
	};
	pid_t pid;
	size_t i;

	ATF_REQUIRE(mkdir("dir", 0700) == 0);
	atf_utils_create_file("dir/file", "x");
	ATF_REQUIRE(chmod("dir/file", 0600) == 0);
	for (i = 0; i < nitems(t); i++) {
		pid = fork();
		if (pid == 0) {
			if (ps_securebits(PRIVSETS_SECBIT_KEEP_CAPS) != 0 ||
			    setresuid(TEST_UID, TEST_UID, TEST_UID) != 0 ||
			    ps_set(t[i].caps, t[i].caps, 0) != 0)
				_exit(1);
			if ((open("dir/file", O_RDONLY) >= 0) != t[i].read)
				_exit(2);
			if ((open("dir/file", O_WRONLY) >= 0) != t[i].write)
				_exit(3);
			_exit(0);
		}
		wait_child(pid);
	}
}

ATF_TC(securebits_lock);
ATF_TC_HEAD(securebits_lock, tc)
{
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "require.kmods", "mac_privsets");
}
ATF_TC_BODY(securebits_lock, tc)
{
	pid_t pid;

	pid = fork();
	if (pid == 0) {
		if (ps_securebits(PRIVSETS_SECBIT_NOROOT |
		    PRIVSETS_SECBIT_NOROOT_LOCKED) != 0)
			_exit(1);
		if (ps_securebits(PRIVSETS_SECBIT_NOROOT_LOCKED) != -1 ||
		    errno != EPERM)
			_exit(2);
		if (ps_securebits(PRIVSETS_SECBIT_NOROOT) != -1 ||
		    errno != EPERM)
			_exit(3);
		if (ps_securebits(0x100) != -1 || errno != EINVAL)
			_exit(4);
		_exit(0);
	}
	wait_child(pid);
}

/* D2: a root process that does not use the calls keeps its privileges. */
ATF_TC(no_change);
ATF_TC_HEAD(no_change, tc)
{
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "require.kmods", "mac_privsets");
}
ATF_TC_BODY(no_change, tc)
{
	ATF_CHECK(can_raw());
	ATF_CHECK(can_bind_low());
}

ATF_TP_ADD_TCS(tp)
{
	ATF_TP_ADD_TC(tp, root_and_user);
	ATF_TP_ADD_TC(tp, drop_effective);
	ATF_TP_ADD_TC(tp, set_rules);
	ATF_TP_ADD_TC(tp, bounding);
	ATF_TP_ADD_TC(tp, keep_caps);
	ATF_TP_ADD_TC(tp, uid_round_trip);
	ATF_TP_ADD_TC(tp, suser_disabled);
	ATF_TP_ADD_TC(tp, setcred_groups);
	ATF_TP_ADD_TC(tp, login_class);
	ATF_TP_ADD_TC(tp, sebsd_mode);
	ATF_TP_ADD_TC(tp, ambient_exec);
	ATF_TP_ADD_TC(tp, exec_drop);
	ATF_TP_ADD_TC(tp, setid_ignored);
	ATF_TP_ADD_TC(tp, debug);
	ATF_TP_ADD_TC(tp, dac);
	ATF_TP_ADD_TC(tp, securebits_lock);
	ATF_TP_ADD_TC(tp, no_change);
	return (atf_no_error());
}
