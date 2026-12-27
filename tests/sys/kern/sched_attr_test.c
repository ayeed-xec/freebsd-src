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
#include <sys/resource.h>
#include <sys/wait.h>

#include <atf-c.h>
#include <errno.h>
#include <sched.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>

#include "extra_syscalls.h"

/* A user id that no other process of the test system has. */
#define	TEST_UID	61235

static void
wait_child(pid_t pid)
{
	int status;

	ATF_REQUIRE(pid > 0);
	ATF_REQUIRE(waitpid(pid, &status, 0) == pid);
	ATF_REQUIRE_MSG(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "child status %#x", status);
}

static void
other_attr(struct sched_attr *a, int nice)
{
	memset(a, 0, sizeof(*a));
	a->size = sizeof(*a);
	a->sched_policy = SCHED_OTHER;
	a->sched_nice = nice;
}

ATF_TC_WITHOUT_HEAD(get_new_thread);
ATF_TC_BODY(get_new_thread, tc)
{
	struct sched_attr a;

	memset(&a, 0xff, sizeof(a));
	ATF_REQUIRE(sched_getattr(0, &a, sizeof(a), 0) == 0);
	ATF_CHECK_EQ(a.size, sizeof(a));
	ATF_CHECK_EQ(a.sched_policy, (uint32_t)SCHED_OTHER);
	ATF_CHECK_EQ(a.sched_flags, 0);
	ATF_CHECK_EQ(a.sched_priority, 0);
	ATF_CHECK_EQ(a.sched_util_min, 0);
	ATF_CHECK_EQ(a.sched_util_max, (uint32_t)SCHED_UTIL_MAX);
	ATF_CHECK_EQ(a.sched_nice, getpriority(PRIO_THREAD, 0));

	/* A size of SCHED_ATTR_SIZE_VER0 copies that many bytes. */
	memset(&a, 0xff, sizeof(a));
	ATF_REQUIRE(sched_getattr(0, &a, SCHED_ATTR_SIZE_VER0, 0) == 0);
	ATF_CHECK_EQ(a.size, (uint32_t)SCHED_ATTR_SIZE_VER0);
	ATF_CHECK_EQ(a.sched_util_min, UINT32_MAX);
	ATF_CHECK_ERRNO(EINVAL, sched_getattr(0, &a, 40, 0) == -1);
	ATF_CHECK_ERRNO(EINVAL, sched_getattr(0, &a, sizeof(a), 1) == -1);
}

ATF_TC_WITHOUT_HEAD(set_nice);
ATF_TC_BODY(set_nice, tc)
{
	struct sched_attr a;
	pid_t pid;

	pid = fork();
	if (pid == 0) {
		other_attr(&a, 5);
		if (sched_setattr(0, &a, 0) != 0)
			_exit(1);
		if (sched_getattr(0, &a, sizeof(a), 0) != 0 ||
		    a.sched_nice != 5)
			_exit(2);
		errno = 0;
		if (getpriority(PRIO_THREAD, 0) != 5 || errno != 0)
			_exit(3);
		other_attr(&a, 7);
		a.sched_priority = 1;
		if (sched_setattr(0, &a, 0) != -1 || errno != EINVAL)
			_exit(4);
		_exit(0);
	}
	wait_child(pid);
}

ATF_TC(unprivileged);
ATF_TC_HEAD(unprivileged, tc)
{
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(unprivileged, tc)
{
	struct sched_attr a;
	pid_t pid;

	pid = fork();
	if (pid == 0) {
		if (setuid(TEST_UID) != 0)
			_exit(1);
		other_attr(&a, 10);
		if (sched_setattr(0, &a, 0) != 0)
			_exit(2);
		other_attr(&a, 5);
		if (sched_setattr(0, &a, 0) != -1 || errno != EPERM)
			_exit(3);
		memset(&a, 0, sizeof(a));
		a.sched_policy = SCHED_FIFO;
		a.sched_priority = 1;
		if (sched_setattr(0, &a, 0) != -1 || errno != EPERM)
			_exit(4);
		/* The pair of K49: SCHED_OTHER and the reset flag. */
		other_attr(&a, 12);
		a.sched_flags = SCHED_FLAG_RESET_ON_FORK;
		if (sched_setattr(0, &a, 0) != 0)
			_exit(5);
		/* Only the privilege clears the flag. */
		other_attr(&a, 12);
		if (sched_setattr(0, &a, 0) != -1 || errno != EPERM)
			_exit(6);
		_exit(0);
	}
	wait_child(pid);
}

ATF_TC(realtime);
ATF_TC_HEAD(realtime, tc)
{
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(realtime, tc)
{
	struct sched_attr a;
	struct sched_param p;
	pid_t pid;
	int max;

	pid = fork();
	if (pid == 0) {
		max = sched_get_priority_max(SCHED_RR);
		memset(&a, 0, sizeof(a));
		a.sched_policy = SCHED_RR;
		a.sched_priority = max;
		if (sched_setattr(0, &a, 0) != 0)
			_exit(1);
		if (sched_getscheduler(0) != SCHED_RR ||
		    sched_getparam(0, &p) != 0 || p.sched_priority != max)
			_exit(2);
		if (sched_getattr(0, &a, sizeof(a), 0) != 0 ||
		    a.sched_policy != SCHED_RR ||
		    a.sched_priority != (uint32_t)max)
			_exit(3);
		a.sched_policy = SCHED_FIFO;
		a.sched_priority = max + 1;
		if (sched_setattr(0, &a, 0) != -1 || errno != EINVAL)
			_exit(4);
		/* Keep the policy, change the priority. */
		memset(&a, 0, sizeof(a));
		a.sched_flags = SCHED_FLAG_KEEP_POLICY;
		a.sched_priority = max - 1;
		if (sched_setattr(0, &a, 0) != 0 ||
		    sched_getscheduler(0) != SCHED_RR ||
		    sched_getparam(0, &p) != 0 || p.sched_priority != max - 1)
			_exit(5);
		/* Keep both, set the reset flag. */
		memset(&a, 0, sizeof(a));
		a.sched_flags = SCHED_FLAG_KEEP_POLICY |
		    SCHED_FLAG_KEEP_PARAMS | SCHED_FLAG_RESET_ON_FORK;
		if (sched_setattr(0, &a, 0) != 0 ||
		    sched_getscheduler(0) !=
		    (SCHED_RR | SCHED_RESET_ON_FORK) ||
		    sched_getparam(0, &p) != 0 || p.sched_priority != max - 1)
			_exit(6);
		/* A child does not inherit the realtime policy. */
		pid = fork();
		if (pid == 0)
			_exit(sched_getscheduler(0) == SCHED_OTHER ? 0 : 1);
		if (pid < 0 || waitpid(pid, &max, 0) != pid ||
		    !WIFEXITED(max) || WEXITSTATUS(max) != 0)
			_exit(7);
		_exit(0);
	}
	wait_child(pid);
}

ATF_TC_WITHOUT_HEAD(clamp);
ATF_TC_BODY(clamp, tc)
{
	struct sched_attr a, b;

	ATF_REQUIRE(sched_getattr(0, &b, sizeof(b), 0) == 0);
	other_attr(&a, b.sched_nice + 1);
	a.sched_flags = SCHED_FLAG_UTIL_CLAMP_MIN;
	a.sched_util_min = 512;
	ATF_CHECK_ERRNO(EOPNOTSUPP, sched_setattr(0, &a, 0) == -1);
	a.sched_flags = SCHED_FLAG_UTIL_CLAMP_MAX;
	ATF_CHECK_ERRNO(EOPNOTSUPP, sched_setattr(0, &a, 0) == -1);
	ATF_REQUIRE(sched_getattr(0, &a, sizeof(a), 0) == 0);
	ATF_CHECK_EQ(a.sched_nice, b.sched_nice);
}

ATF_TC_WITHOUT_HEAD(size_rules);
ATF_TC_BODY(size_rules, tc)
{
	struct {
		struct sched_attr	a;
		char			pad[8];
	} big;
	pid_t pid;

	pid = fork();
	if (pid == 0) {
		other_attr(&big.a, 1);
		big.a.size = 0;
		if (sched_setattr(0, &big.a, 0) != 0)
			_exit(1);
		other_attr(&big.a, 1);
		big.a.size = 40;
		if (sched_setattr(0, &big.a, 0) != -1 || errno != E2BIG ||
		    big.a.size != sizeof(big.a))
			_exit(2);
		other_attr(&big.a, 2);
		memset(big.pad, 0, sizeof(big.pad));
		big.a.size = sizeof(big);
		if (sched_setattr(0, &big.a, 0) != 0)
			_exit(3);
		other_attr(&big.a, 3);
		big.pad[3] = 1;
		big.a.size = sizeof(big);
		if (sched_setattr(0, &big.a, 0) != -1 || errno != E2BIG ||
		    big.a.size != sizeof(big.a))
			_exit(4);
		_exit(0);
	}
	wait_child(pid);
}

ATF_TC_WITHOUT_HEAD(errors);
ATF_TC_BODY(errors, tc)
{
	struct sched_attr a;
	pid_t pid;

	other_attr(&a, 0);
	ATF_CHECK_ERRNO(EINVAL, sched_setattr(0, &a, 1) == -1);
	ATF_CHECK_ERRNO(EINVAL, sched_setattr(0, NULL, 0) == -1);
	a.sched_flags = SCHED_FLAG_RECLAIM;
	ATF_CHECK_ERRNO(EINVAL, sched_setattr(0, &a, 0) == -1);
	a.sched_flags = 0x80;
	ATF_CHECK_ERRNO(EINVAL, sched_setattr(0, &a, 0) == -1);
	other_attr(&a, 0);
	a.sched_policy = 6;
	ATF_CHECK_ERRNO(EINVAL, sched_setattr(0, &a, 0) == -1);

	pid = fork();
	if (pid == 0)
		_exit(0);
	wait_child(pid);
	other_attr(&a, 0);
	ATF_CHECK_ERRNO(ESRCH, sched_setattr(pid, &a, 0) == -1);
	ATF_CHECK_ERRNO(ESRCH, sched_getattr(pid, &a, sizeof(a), 0) == -1);
}

ATF_TC_WITHOUT_HEAD(process_id);
ATF_TC_BODY(process_id, tc)
{
	struct sched_attr a;
	pid_t pid;

	pid = fork();
	if (pid == 0) {
		other_attr(&a, 4);
		if (sched_setattr(getpid(), &a, 0) != 0)
			_exit(1);
		errno = 0;
		if (getpriority(PRIO_THREAD, 0) != 4 || errno != 0)
			_exit(2);
		_exit(0);
	}
	wait_child(pid);
}

ATF_TP_ADD_TCS(tp)
{
	ATF_TP_ADD_TC(tp, get_new_thread);
	ATF_TP_ADD_TC(tp, set_nice);
	ATF_TP_ADD_TC(tp, unprivileged);
	ATF_TP_ADD_TC(tp, realtime);
	ATF_TP_ADD_TC(tp, clamp);
	ATF_TP_ADD_TC(tp, size_rules);
	ATF_TP_ADD_TC(tp, errors);
	ATF_TP_ADD_TC(tp, process_id);
	return (atf_no_error());
}
