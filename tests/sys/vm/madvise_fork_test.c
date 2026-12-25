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
#include <sys/mman.h>
#include <sys/wait.h>

#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <atf-c.h>

/* What the child sees in the first byte of each page. */
#define	SEE_ZERO	0
#define	SEE_DATA	1
#define	SEE_NONE	2

static size_t pgsz;

static char *
map_anon(int flags, size_t npages)
{
	char *p;

	pgsz = getpagesize();
	p = mmap(NULL, npages * pgsz, PROT_READ | PROT_WRITE,
	    MAP_ANON | flags, -1, 0);
	ATF_REQUIRE(p != MAP_FAILED);
	memset(p, 0xa5, npages * pgsz);
	return (p);
}

static char *
map_file(const char *name, int flags)
{
	char *p;
	int fd;

	pgsz = getpagesize();
	fd = open(name, O_RDWR | O_CREAT | O_TRUNC, 0600);
	ATF_REQUIRE(fd >= 0);
	ATF_REQUIRE(ftruncate(fd, pgsz) == 0);
	p = mmap(NULL, pgsz, PROT_READ | PROT_WRITE, flags, fd, 0);
	ATF_REQUIRE(p != MAP_FAILED);
	ATF_REQUIRE(close(fd) == 0);
	memset(p, 0xa5, pgsz);
	return (p);
}

/*
 * Fork, and check in the child that page "i" holds "want".  A child that
 * sees data writes 0x5a to the page before it exits, so that the parent
 * can tell a shared page from a private one.
 */
static void
child_sees(char *p, size_t i, int want)
{
	pid_t pid;
	int got, status;

	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		if (mincore(p + i * pgsz, pgsz, &(char){0}) != 0)
			got = SEE_NONE;
		else if (p[i * pgsz] == 0)
			got = SEE_ZERO;
		else if ((u_char)p[i * pgsz] == 0xa5) {
			got = SEE_DATA;
			p[i * pgsz] = 0x5a;
		} else
			got = -1;
		_exit(got == want ? 0 : 1);
	}
	ATF_REQUIRE(waitpid(pid, &status, 0) == pid);
	ATF_REQUIRE_MSG(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "child did not see %d in page %zu", want, i);
}

static bool
parent_sees_child_write(char *p, size_t i)
{
	bool shared;

	shared = (u_char)p[i * pgsz] == 0x5a;
	p[i * pgsz] = 0xa5;
	return (shared);
}

ATF_TC_WITHOUT_HEAD(wipe_private);
ATF_TC_BODY(wipe_private, tc)
{
	char *p;

	p = map_anon(MAP_PRIVATE, 2);
	ATF_REQUIRE(madvise(p, pgsz, MADV_WIPEONFORK) == 0);
	child_sees(p, 0, SEE_ZERO);
	child_sees(p, 1, SEE_DATA);
	ATF_CHECK_EQ(0xa5, (u_char)p[0]);
	ATF_CHECK(!parent_sees_child_write(p, 1));
}

ATF_TC_WITHOUT_HEAD(wipe_after_fork);
ATF_TC_BODY(wipe_after_fork, tc)
{
	char *p;

	/* A fork makes the private entry copy-on-write. */
	p = map_anon(MAP_PRIVATE, 1);
	child_sees(p, 0, SEE_DATA);
	ATF_REQUIRE(madvise(p, pgsz, MADV_WIPEONFORK) == 0);
	child_sees(p, 0, SEE_ZERO);
}

ATF_TC_WITHOUT_HEAD(wipe_shared);
ATF_TC_BODY(wipe_shared, tc)
{
	char *p;

	p = map_anon(MAP_SHARED, 1);
	ATF_CHECK_ERRNO(EINVAL, madvise(p, pgsz, MADV_WIPEONFORK) == -1);
	child_sees(p, 0, SEE_DATA);
	ATF_CHECK(parent_sees_child_write(p, 0));
}

ATF_TC_WITHOUT_HEAD(wipe_file);
ATF_TC_BODY(wipe_file, tc)
{
	char *p, *q;

	p = map_file("shared", MAP_SHARED);
	ATF_CHECK_ERRNO(EINVAL, madvise(p, pgsz, MADV_WIPEONFORK) == -1);
	q = map_file("private", MAP_PRIVATE);
	ATF_CHECK_ERRNO(EINVAL, madvise(q, pgsz, MADV_WIPEONFORK) == -1);
	child_sees(q, 0, SEE_DATA);
}

ATF_TC_WITHOUT_HEAD(wipe_mixed);
ATF_TC_BODY(wipe_mixed, tc)
{
	char *p, *q;

	/* A private page and a shared page next to it. */
	p = map_anon(MAP_PRIVATE, 2);
	q = mmap(p + pgsz, pgsz, PROT_READ | PROT_WRITE,
	    MAP_ANON | MAP_SHARED | MAP_FIXED, -1, 0);
	ATF_REQUIRE(q == p + pgsz);
	memset(q, 0xa5, pgsz);
	ATF_CHECK_ERRNO(EINVAL, madvise(p, 2 * pgsz, MADV_WIPEONFORK) == -1);
	/* Nothing changed. */
	child_sees(p, 0, SEE_DATA);
	child_sees(p, 1, SEE_DATA);
	ATF_CHECK(parent_sees_child_write(p, 1));
}

ATF_TC_WITHOUT_HEAD(keep);
ATF_TC_BODY(keep, tc)
{
	char *p;

	p = map_anon(MAP_PRIVATE, 2);
	ATF_REQUIRE(madvise(p, 2 * pgsz, MADV_WIPEONFORK) == 0);
	ATF_REQUIRE(madvise(p, pgsz, MADV_KEEPONFORK) == 0);
	child_sees(p, 0, SEE_DATA);
	child_sees(p, 1, SEE_ZERO);
	ATF_CHECK(!parent_sees_child_write(p, 0));
	/* A part without MADV_WIPEONFORK does not change. */
	ATF_REQUIRE(minherit(p, pgsz, INHERIT_NONE) == 0);
	ATF_REQUIRE(madvise(p, pgsz, MADV_KEEPONFORK) == 0);
	child_sees(p, 0, SEE_NONE);
}

ATF_TC_WITHOUT_HEAD(dofork_shared);
ATF_TC_BODY(dofork_shared, tc)
{
	char *p;

	p = map_anon(MAP_SHARED, 1);
	ATF_REQUIRE(madvise(p, pgsz, MADV_DOFORK) == 0);
	child_sees(p, 0, SEE_DATA);
	ATF_CHECK(parent_sees_child_write(p, 0));
	ATF_REQUIRE(minherit(p, pgsz, INHERIT_NONE) == 0);
	child_sees(p, 0, SEE_NONE);
	ATF_REQUIRE(madvise(p, pgsz, MADV_DOFORK) == 0);
	child_sees(p, 0, SEE_DATA);
	ATF_CHECK(parent_sees_child_write(p, 0));
}

ATF_TC_WITHOUT_HEAD(dofork_file);
ATF_TC_BODY(dofork_file, tc)
{
	char *p;

	p = map_file("shared", MAP_SHARED);
	ATF_REQUIRE(minherit(p, pgsz, INHERIT_NONE) == 0);
	ATF_REQUIRE(madvise(p, pgsz, MADV_DOFORK) == 0);
	child_sees(p, 0, SEE_DATA);
	ATF_CHECK(parent_sees_child_write(p, 0));
}

ATF_TC_WITHOUT_HEAD(dofork_private);
ATF_TC_BODY(dofork_private, tc)
{
	char *p;

	p = map_anon(MAP_PRIVATE, 1);
	ATF_REQUIRE(minherit(p, pgsz, INHERIT_NONE) == 0);
	ATF_REQUIRE(madvise(p, pgsz, MADV_DOFORK) == 0);
	child_sees(p, 0, SEE_DATA);
	ATF_CHECK(!parent_sees_child_write(p, 0));
	ATF_REQUIRE(madvise(p, pgsz, MADV_WIPEONFORK) == 0);
	ATF_REQUIRE(madvise(p, pgsz, MADV_DOFORK) == 0);
	child_sees(p, 0, SEE_DATA);
}

ATF_TC_WITHOUT_HEAD(minherit_unchanged);
ATF_TC_BODY(minherit_unchanged, tc)
{
	char *p;

	/* minherit(2) still takes a shared mapping. */
	p = map_anon(MAP_SHARED, 1);
	ATF_REQUIRE(minherit(p, pgsz, INHERIT_ZERO) == 0);
	child_sees(p, 0, SEE_ZERO);
	ATF_REQUIRE(minherit(p, pgsz, INHERIT_COPY) == 0);
	child_sees(p, 0, SEE_DATA);
	ATF_CHECK(!parent_sees_child_write(p, 0));
	/* After that fork the mapping is private. */
	ATF_REQUIRE(madvise(p, pgsz, MADV_WIPEONFORK) == 0);
	child_sees(p, 0, SEE_ZERO);
}

ATF_TC_WITHOUT_HEAD(einval);
ATF_TC_BODY(einval, tc)
{
	char *p;

	p = map_anon(MAP_PRIVATE, 1);
	ATF_CHECK_ERRNO(EINVAL, madvise(p, pgsz, 14) == -1);
	ATF_CHECK_ERRNO(EINVAL, madvise(p, pgsz, -1) == -1);
}

ATF_TP_ADD_TCS(tp)
{
	ATF_TP_ADD_TC(tp, wipe_private);
	ATF_TP_ADD_TC(tp, wipe_after_fork);
	ATF_TP_ADD_TC(tp, wipe_shared);
	ATF_TP_ADD_TC(tp, wipe_file);
	ATF_TP_ADD_TC(tp, wipe_mixed);
	ATF_TP_ADD_TC(tp, keep);
	ATF_TP_ADD_TC(tp, dofork_shared);
	ATF_TP_ADD_TC(tp, dofork_file);
	ATF_TP_ADD_TC(tp, dofork_private);
	ATF_TP_ADD_TC(tp, minherit_unchanged);
	ATF_TP_ADD_TC(tp, einval);

	return (atf_no_error());
}
