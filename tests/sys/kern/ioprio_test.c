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
#include <sys/capsicum.h>
#include <sys/ioprio.h>
#include <sys/resource.h>
#include <sys/sysctl.h>
#include <sys/thr.h>
#include <sys/wait.h>

#include <atf-c.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "extra_syscalls.h"

/* A user id that no other process of the test system has. */
#define	TEST_UID	61234
#define	EXEC_ENV	"IOPRIO_TEST_EXEC"

#define	V(c, l)		IOPRIO_PRIO_VALUE(IOPRIO_CLASS_##c, (l))

/*
 * The execve(2) case runs this program again with EXEC_ENV set to the
 * value that the new image must have.
 */
static void __attribute__((constructor))
exec_check(void)
{
	const char *want;

	want = getenv(EXEC_ENV);
	if (want == NULL)
		return;
	_exit(ioprio_get(IOPRIO_WHO_PROCESS, 0) == atoi(want) ? 0 : 1);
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

static void *
thread_get(void *arg)
{
	*(int *)arg = ioprio_get(IOPRIO_WHO_PROCESS, 0);
	return (NULL);
}

struct waiter {
	long	tid;
	int	go[2];
	int	ready[2];
};

static void *
thread_wait(void *arg)
{
	struct waiter *w;
	char c;

	w = arg;
	(void)thr_self(&w->tid);
	(void)write(w->ready[1], "x", 1);
	(void)read(w->go[0], &c, 1);
	return (NULL);
}

ATF_TC_WITHOUT_HEAD(default_value);
ATF_TC_BODY(default_value, tc)
{
	pid_t pid;

	pid = fork();
	if (pid == 0) {
		if (ioprio_get(IOPRIO_WHO_PROCESS, 0) != V(NONE, 4))
			_exit(1);
		if (setpriority(PRIO_PROCESS, 0, 19) != 0)
			_exit(2);
		if (ioprio_get(IOPRIO_WHO_PROCESS, 0) != V(NONE, 7))
			_exit(3);
		_exit(0);
	}
	wait_child(pid);
}

ATF_TC_WITHOUT_HEAD(set_get);
ATF_TC_BODY(set_get, tc)
{
	ATF_REQUIRE(ioprio_set(IOPRIO_WHO_PROCESS, 0, V(BE, 0)) == 0);
	ATF_CHECK_EQ(ioprio_get(IOPRIO_WHO_PROCESS, 0), V(BE, 0));
	ATF_REQUIRE(ioprio_set(IOPRIO_WHO_PROCESS, 0, V(BE, 7)) == 0);
	ATF_CHECK_EQ(ioprio_get(IOPRIO_WHO_PROCESS, 0), V(BE, 7));
	ATF_REQUIRE(ioprio_set(IOPRIO_WHO_PROCESS, 0, V(IDLE, 0)) == 0);
	ATF_CHECK_EQ(ioprio_get(IOPRIO_WHO_PROCESS, 0), V(IDLE, 0));
	ATF_REQUIRE(ioprio_set(IOPRIO_WHO_PROCESS, 0, V(NONE, 5)) == 0);
	ATF_CHECK_EQ(ioprio_get(IOPRIO_WHO_PROCESS, 0), V(NONE, 4));
}

ATF_TC(realtime);
ATF_TC_HEAD(realtime, tc)
{
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(realtime, tc)
{
	ATF_REQUIRE(ioprio_set(IOPRIO_WHO_PROCESS, 0, V(RT, 3)) == 0);
	ATF_CHECK_EQ(ioprio_get(IOPRIO_WHO_PROCESS, 0), V(RT, 3));
}

ATF_TC_WITHOUT_HEAD(thread_ids);
ATF_TC_BODY(thread_ids, tc)
{
	struct waiter w;
	pthread_t th;
	long tid;
	int i;
	char c;

	ATF_REQUIRE(pipe(w.go) == 0 && pipe(w.ready) == 0);
	ATF_REQUIRE(pthread_create(&th, NULL, thread_wait, &w) == 0);
	ATF_REQUIRE(read(w.ready[0], &c, 1) == 1);
	tid = w.tid;
	ATF_REQUIRE(ioprio_set(IOPRIO_WHO_PROCESS, tid, V(IDLE, 2)) == 0);
	ATF_CHECK_EQ(ioprio_get(IOPRIO_WHO_PROCESS, tid), V(IDLE, 2));
	/* The process id names the first thread, not the other one. */
	ATF_CHECK_EQ(ioprio_get(IOPRIO_WHO_PROCESS, getpid()), V(NONE, 4));
	ATF_REQUIRE(ioprio_set(IOPRIO_WHO_PROCESS, getpid(), V(BE, 1)) == 0);
	ATF_CHECK_EQ(ioprio_get(IOPRIO_WHO_PROCESS, 0), V(BE, 1));
	ATF_CHECK_EQ(ioprio_get(IOPRIO_WHO_PROCESS, tid), V(IDLE, 2));
	ATF_REQUIRE(write(w.go[1], "x", 1) == 1);
	ATF_REQUIRE(pthread_join(th, NULL) == 0);
	/* The join can return just before the kernel removes the thread id. */
	for (i = 0; i < 500 && ioprio_get(IOPRIO_WHO_PROCESS, tid) != -1; i++)
		usleep(10000);
	ATF_CHECK_ERRNO(ESRCH, ioprio_get(IOPRIO_WHO_PROCESS, tid) == -1);
}

ATF_TC_WITHOUT_HEAD(inherit);
ATF_TC_BODY(inherit, tc)
{
	char *argv[2], path[PATH_MAX], val[16];
	pthread_t th;
	size_t len;
	pid_t pid;
	int got, mib[4];

	ATF_REQUIRE(ioprio_set(IOPRIO_WHO_PROCESS, 0, V(BE, 6)) == 0);

	got = -1;
	ATF_REQUIRE(pthread_create(&th, NULL, thread_get, &got) == 0);
	ATF_REQUIRE(pthread_join(th, NULL) == 0);
	ATF_CHECK_EQ(got, V(BE, 6));

	pid = fork();
	if (pid == 0)
		_exit(ioprio_get(IOPRIO_WHO_PROCESS, 0) == V(BE, 6) ? 0 : 1);
	wait_child(pid);

	mib[0] = CTL_KERN;
	mib[1] = KERN_PROC;
	mib[2] = KERN_PROC_PATHNAME;
	mib[3] = -1;
	len = sizeof(path);
	ATF_REQUIRE(sysctl(mib, nitems(mib), path, &len, NULL, 0) == 0);
	snprintf(val, sizeof(val), "%d", V(BE, 6));
	pid = fork();
	if (pid == 0) {
		setenv(EXEC_ENV, val, 1);
		argv[0] = path;
		argv[1] = NULL;
		execv(path, argv);
		_exit(3);
	}
	wait_child(pid);
}

ATF_TC(group_and_user);
ATF_TC_HEAD(group_and_user, tc)
{
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(group_and_user, tc)
{
	pid_t pid;

	pid = fork();
	if (pid == 0) {
		pid_t gc;
		int p[2], q[2];
		char c;

		if (setpgid(0, 0) != 0 || setuid(TEST_UID) != 0 ||
		    pipe(p) != 0 || pipe(q) != 0)
			_exit(1);
		gc = fork();
		if (gc == 0) {
			/* Report the value after each set of the parent. */
			if (read(p[0], &c, 1) != 1)
				_exit(1);
			c = ioprio_get(IOPRIO_WHO_PROCESS, 0) == V(IDLE, 1);
			if (write(q[1], &c, 1) != 1)
				_exit(1);
			if (read(p[0], &c, 1) != 1)
				_exit(1);
			c = ioprio_get(IOPRIO_WHO_PROCESS, 0) == V(BE, 2);
			if (write(q[1], &c, 1) != 1)
				_exit(1);
			_exit(0);
		}
		if (ioprio_set(IOPRIO_WHO_PGRP, 0, V(IDLE, 1)) != 0)
			_exit(2);
		if (write(p[1], "x", 1) != 1 || read(q[0], &c, 1) != 1 ||
		    c != 1)
			_exit(3);
		if (ioprio_set(IOPRIO_WHO_USER, 0, V(BE, 2)) != 0)
			_exit(4);
		if (write(p[1], "x", 1) != 1 || read(q[0], &c, 1) != 1 ||
		    c != 1)
			_exit(5);
		if (ioprio_set(IOPRIO_WHO_PROCESS, 0, V(BE, 0)) != 0)
			_exit(6);
		/* The highest of the group: best effort level 0. */
		if (ioprio_get(IOPRIO_WHO_PGRP, 0) != V(BE, 0) ||
		    ioprio_get(IOPRIO_WHO_USER, TEST_UID) != V(BE, 0))
			_exit(7);
		if (waitpid(gc, NULL, 0) != gc)
			_exit(8);
		_exit(0);
	}
	wait_child(pid);
}

ATF_TC(privileges);
ATF_TC_HEAD(privileges, tc)
{
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(privileges, tc)
{
	pid_t pid;

	pid = fork();
	if (pid == 0) {
		if (setuid(TEST_UID) != 0)
			_exit(1);
		if (ioprio_set(IOPRIO_WHO_PROCESS, 0, V(RT, 0)) != -1 ||
		    errno != EPERM)
			_exit(2);
		if (ioprio_set(IOPRIO_WHO_PROCESS, 0, V(BE, 0)) != 0 ||
		    ioprio_set(IOPRIO_WHO_PROCESS, 0, V(IDLE, 7)) != 0)
			_exit(3);
		if (ioprio_set(IOPRIO_WHO_PROCESS, 1, V(IDLE, 7)) != -1 ||
		    errno != EPERM)
			_exit(4);
		_exit(0);
	}
	wait_child(pid);
}

ATF_TC_WITHOUT_HEAD(errors);
ATF_TC_BODY(errors, tc)
{
	pid_t pid;

	ATF_CHECK_ERRNO(EINVAL, ioprio_get(7, 0) == -1);
	ATF_CHECK_ERRNO(EINVAL, ioprio_set(7, 0, V(BE, 0)) == -1);
	ATF_CHECK_ERRNO(EINVAL, ioprio_set(IOPRIO_WHO_PROCESS, 0,
	    IOPRIO_PRIO_VALUE(4, 0)) == -1);
	ATF_CHECK_ERRNO(EINVAL, ioprio_set(IOPRIO_WHO_PROCESS, 0,
	    V(BE, 8)) == -1);
	ATF_CHECK_ERRNO(EINVAL, ioprio_set(IOPRIO_WHO_PROCESS, 0, -1) == -1);
	pid = fork();
	if (pid == 0)
		_exit(0);
	wait_child(pid);
	ATF_CHECK_ERRNO(ESRCH, ioprio_get(IOPRIO_WHO_PROCESS, pid) == -1);
	ATF_CHECK_ERRNO(ESRCH, ioprio_set(IOPRIO_WHO_PROCESS, pid,
	    V(BE, 0)) == -1);
}

ATF_TC_WITHOUT_HEAD(capability_mode);
ATF_TC_BODY(capability_mode, tc)
{
	pid_t pid;

	pid = fork();
	if (pid == 0) {
		if (cap_enter() != 0)
			_exit(1);
		if (ioprio_set(IOPRIO_WHO_PROCESS, 0, V(BE, 3)) != 0 ||
		    ioprio_get(IOPRIO_WHO_PROCESS, 0) != V(BE, 3))
			_exit(2);
		if (ioprio_get(IOPRIO_WHO_PGRP, 0) != -1 || errno != ECAPMODE)
			_exit(3);
		if (ioprio_get(IOPRIO_WHO_PROCESS, 1) != -1 ||
		    errno != ECAPMODE)
			_exit(4);
		_exit(0);
	}
	wait_child(pid);
}

static int
read_tag(int fd)
{
	char buf[DEV_BSIZE];
	size_t len;
	int last;

	ATF_REQUIRE(pread(fd, buf, sizeof(buf), 0) == sizeof(buf));
	len = sizeof(last);
	ATF_REQUIRE(sysctlbyname("debug.ioprio_test_last", &last, &len, NULL,
	    0) == 0);
	return (last);
}

ATF_TC(bio_tag);
ATF_TC_HEAD(bio_tag, tc)
{
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "require.kmods", "ioprio_bio_test");
	atf_tc_set_md_var(tc, "is.exclusive", "true");
}
ATF_TC_BODY(bio_tag, tc)
{
	int fd;

	fd = open("/dev/ioprio_test", O_RDONLY);
	ATF_REQUIRE(fd >= 0);
	ATF_REQUIRE(ioprio_set(IOPRIO_WHO_PROCESS, 0, V(IDLE, 0)) == 0);
	ATF_CHECK_EQ(read_tag(fd), V(IDLE, 0));
	ATF_REQUIRE(ioprio_set(IOPRIO_WHO_PROCESS, 0, V(RT, 2)) == 0);
	ATF_CHECK_EQ(read_tag(fd), V(RT, 2));
	ATF_REQUIRE(ioprio_set(IOPRIO_WHO_PROCESS, 0, V(NONE, 0)) == 0);
	ATF_CHECK_EQ(read_tag(fd), V(BE, 4));
}

/*
 * Other reads that never stop must not hold back an idle read for ever.  The
 * class has an effect only with the dynamic CAM I/O scheduler.
 */
ATF_TC(idle_wait);
ATF_TC_HEAD(idle_wait, tc)
{
	atf_tc_set_md_var(tc, "is.exclusive", "true");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "require.config", "disks");
	atf_tc_set_md_var(tc, "timeout", "60");
}
ATF_TC_BODY(idle_wait, tc)
{
	struct timespec end, start;
	pid_t pids[16];
	char *disk, *disks;
	void *buf;
	size_t len;
	u_int i;
	int fd;
	bool dynamic;

	/* Without the dynamic I/O scheduler there is no idle class. */
	len = sizeof(dynamic);
	if (sysctlbyname("kern.cam.iosched.dynamic", &dynamic, &len, NULL,
	    0) != 0 || !dynamic)
		atf_tc_skip("kern.cam.iosched.dynamic is not on");
	disks = strdup(atf_tc_get_config_var(tc, "disks"));
	ATF_REQUIRE(disks != NULL);
	disk = strtok(disks, " ");
	ATF_REQUIRE(disk != NULL);
	fd = open(disk, O_RDONLY);
	ATF_REQUIRE_MSG(fd >= 0, "open %s: %s", disk, strerror(errno));
	ATF_REQUIRE_EQ(0, posix_memalign(&buf, 4096, 131072));
	for (i = 0; i < nitems(pids); i++) {
		pids[i] = fork();
		ATF_REQUIRE(pids[i] >= 0);
		if (pids[i] == 0) {
			while (pread(fd, buf, 131072, i * 131072) == 131072)
				;
			_exit(1);
		}
	}
	sleep(1);
	ATF_REQUIRE_EQ(0, ioprio_set(IOPRIO_WHO_PROCESS, 0,
	    IOPRIO_PRIO_VALUE(IOPRIO_CLASS_IDLE, 0)));
	ATF_REQUIRE_EQ(0, clock_gettime(CLOCK_MONOTONIC, &start));
	/* The timeout of the test ends a read that waits for ever. */
	ATF_REQUIRE_EQ(4096, pread(fd, buf, 4096, 0));
	ATF_REQUIRE_EQ(0, clock_gettime(CLOCK_MONOTONIC, &end));
	for (i = 0; i < nitems(pids); i++) {
		ATF_CHECK_EQ(0, kill(pids[i], SIGKILL));
		ATF_CHECK_EQ(pids[i], waitpid(pids[i], NULL, 0));
	}
	ATF_CHECK_MSG(end.tv_sec - start.tv_sec <= 10,
	    "the idle read took %jd seconds",
	    (intmax_t)(end.tv_sec - start.tv_sec));
	free(disks);
}

ATF_TP_ADD_TCS(tp)
{
	ATF_TP_ADD_TC(tp, default_value);
	ATF_TP_ADD_TC(tp, set_get);
	ATF_TP_ADD_TC(tp, realtime);
	ATF_TP_ADD_TC(tp, thread_ids);
	ATF_TP_ADD_TC(tp, inherit);
	ATF_TP_ADD_TC(tp, group_and_user);
	ATF_TP_ADD_TC(tp, privileges);
	ATF_TP_ADD_TC(tp, errors);
	ATF_TP_ADD_TC(tp, capability_mode);
	ATF_TP_ADD_TC(tp, bio_tag);
	ATF_TP_ADD_TC(tp, idle_wait);
	return (atf_no_error());
}
