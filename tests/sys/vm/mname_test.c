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
 * Tests of mname(2).  Each error of the manual page has a case.  The other
 * cases name a part of a mapping, a range over two protections, adjacent
 * pages, and check the name after mprotect(2), mremap(2), fork(2) and a
 * new mapping next to a named one.
 */

#include <sys/param.h>
#include <sys/mman.h>
#include <sys/user.h>
#include <sys/wait.h>

#include <errno.h>
#include <fcntl.h>
#include <libutil.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <atf-c.h>

#include "../kern/extra_syscalls.h"

/*
 * Find the kern.proc.vmmap entry that holds addr.  Returns false when no
 * entry holds it.  The kve_path of the entry is "" when it has no name.
 */
static bool
entry_at(pid_t pid, const char *addr, struct kinfo_vmentry *kvep)
{
	struct kinfo_vmentry *kve;
	int cnt, i;
	bool found;

	kve = kinfo_getvmmap(pid, &cnt);
	ATF_REQUIRE(kve != NULL);
	found = false;
	for (i = 0; i < cnt; i++) {
		if (kve[i].kve_start <= (uintptr_t)addr &&
		    (uintptr_t)addr < kve[i].kve_end) {
			*kvep = kve[i];
			if ((kvep->kve_flags & KVME_FLAG_NAMED) == 0)
				kvep->kve_path[0] = '\0';
			found = true;
			break;
		}
	}
	free(kve);
	return (found);
}

static const char *
name_at(const char *addr)
{
	static struct kinfo_vmentry kve;

	ATF_REQUIRE(entry_at(getpid(), addr, &kve));
	return (kve.kve_path);
}

static char *
map_anon(size_t len)
{
	char *p;

	p = mmap(NULL, len, PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE,
	    -1, 0);
	ATF_REQUIRE(p != MAP_FAILED);
	return (p);
}

ATF_TC_WITHOUT_HEAD(middle);
ATF_TC_BODY(middle, tc)
{
	struct kinfo_vmentry kve;
	size_t pg;
	char *p;

	pg = getpagesize();
	p = map_anon(3 * pg);
	ATF_REQUIRE_EQ(0, mname(p + pg, pg, "probe"));
	ATF_CHECK_STREQ("", name_at(p));
	ATF_CHECK_STREQ("probe", name_at(p + pg));
	ATF_CHECK_STREQ("", name_at(p + 2 * pg));
	ATF_REQUIRE(entry_at(getpid(), p + pg, &kve));
	ATF_CHECK_EQ((uintptr_t)(p + pg), kve.kve_start);
	ATF_CHECK_EQ((uintptr_t)(p + 2 * pg), kve.kve_end);
	/* The length is rounded up to a page. */
	ATF_REQUIRE_EQ(0, mname(p, 1, "first"));
	ATF_CHECK_STREQ("first", name_at(p));
	ATF_CHECK_STREQ("probe", name_at(p + pg));
}

/* A range over two protections (bionic's sys_prctl.cve_2015_6640). */
ATF_TC_WITHOUT_HEAD(protections);
ATF_TC_BODY(protections, tc)
{
	struct kinfo_vmentry a, b;
	size_t pg;
	char *p;

	pg = getpagesize();
	p = map_anon(3 * pg);
	ATF_REQUIRE_EQ(0, mprotect(p, pg, PROT_NONE));
	ATF_REQUIRE_EQ(0, mname(p, 3 * pg, "anonymous map space"));
	ATF_REQUIRE(entry_at(getpid(), p, &a));
	ATF_REQUIRE(entry_at(getpid(), p + pg, &b));
	ATF_CHECK_STREQ("anonymous map space", a.kve_path);
	ATF_CHECK_STREQ("anonymous map space", b.kve_path);
	ATF_CHECK_EQ(a.kve_end, b.kve_start);
	ATF_CHECK_EQ((uintptr_t)(p + 3 * pg), b.kve_end);
}

/* Entries with the same name merge; a new mapping stays unnamed. */
ATF_TC_WITHOUT_HEAD(merge);
ATF_TC_BODY(merge, tc)
{
	struct kinfo_vmentry kve;
	size_t pg;
	char *p, *q;

	pg = getpagesize();
	p = map_anon(4 * pg);
	ATF_REQUIRE_EQ(0, mname(p, pg, "same"));
	ATF_REQUIRE_EQ(0, mname(p + pg, pg, "same"));
	ATF_REQUIRE(entry_at(getpid(), p, &kve));
	ATF_CHECK_EQ((uintptr_t)(p + 2 * pg), kve.kve_end);
	ATF_REQUIRE_EQ(0, munmap(p + 2 * pg, 2 * pg));
	q = mmap(p + 2 * pg, pg, PROT_READ | PROT_WRITE,
	    MAP_ANON | MAP_PRIVATE | MAP_FIXED, -1, 0);
	ATF_REQUIRE(q == p + 2 * pg);
	ATF_CHECK_STREQ("same", name_at(p + pg));
	ATF_CHECK_STREQ("", name_at(q));
}

ATF_TC_WITHOUT_HEAD(remove);
ATF_TC_BODY(remove, tc)
{
	size_t pg;
	char *p;

	pg = getpagesize();
	p = map_anon(2 * pg);
	ATF_REQUIRE_EQ(0, mname(p, 2 * pg, "gone"));
	ATF_REQUIRE_EQ(0, mname(p, pg, NULL));
	ATF_CHECK_STREQ("", name_at(p));
	ATF_CHECK_STREQ("gone", name_at(p + pg));
	ATF_REQUIRE_EQ(0, mname(p + pg, pg, ""));
	ATF_CHECK_STREQ("", name_at(p + pg));
	ATF_CHECK_EQ(0, mname(p, 0, "empty range"));
}

/* mprotect(2) splits an entry; both parts keep the name. */
ATF_TC_WITHOUT_HEAD(split);
ATF_TC_BODY(split, tc)
{
	size_t pg;
	char *p;

	pg = getpagesize();
	p = map_anon(3 * pg);
	ATF_REQUIRE_EQ(0, mname(p, 3 * pg, "split"));
	ATF_REQUIRE_EQ(0, mprotect(p + pg, pg, PROT_READ));
	ATF_CHECK_STREQ("split", name_at(p));
	ATF_CHECK_STREQ("split", name_at(p + pg));
	ATF_CHECK_STREQ("split", name_at(p + 2 * pg));
}

/* mremap(2) keeps the name, also on the pages it adds. */
ATF_TC_WITHOUT_HEAD(mremap_grow);
ATF_TC_BODY(mremap_grow, tc)
{
	size_t pg;
	char *p, *q;

	pg = getpagesize();
	p = map_anon(2 * pg);
	ATF_REQUIRE_EQ(0, mname(p, 2 * pg, "grow"));
	q = mremap(p, 2 * pg, 4 * pg, MREMAP_MAYMOVE);
	ATF_REQUIRE(q != MAP_FAILED);
	ATF_CHECK_STREQ("grow", name_at(q));
	ATF_CHECK_STREQ("grow", name_at(q + 3 * pg));
}

ATF_TC_WITHOUT_HEAD(fork);
ATF_TC_BODY(fork, tc)
{
	struct kinfo_vmentry kve;
	size_t pg;
	pid_t child;
	int status;
	char *p;

	pg = getpagesize();
	p = map_anon(pg);
	ATF_REQUIRE_EQ(0, mname(p, pg, "inherited"));
	child = fork();
	ATF_REQUIRE(child >= 0);
	if (child == 0) {
		if (!entry_at(getpid(), p, &kve) ||
		    strcmp(kve.kve_path, "inherited") != 0)
			_exit(1);
		_exit(0);
	}
	ATF_REQUIRE_EQ(child, waitpid(child, &status, 0));
	ATF_CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
	/* The parent's name is still there after the child exits. */
	ATF_CHECK_STREQ("inherited", name_at(p));
}

ATF_TC_WITHOUT_HEAD(names);
ATF_TC_BODY(names, tc)
{
	char name[81];
	size_t pg;
	char *p;

	pg = getpagesize();
	p = map_anon(pg);
	memset(name, 'x', sizeof(name) - 1);
	name[79] = '\0';
	ATF_CHECK_EQ(0, mname(p, pg, name));
	ATF_CHECK_STREQ(name, name_at(p));
	name[79] = 'x';
	name[80] = '\0';
	ATF_CHECK_ERRNO(EINVAL, mname(p, pg, name) == -1);
	ATF_CHECK_ERRNO(EINVAL, mname(p, pg, "a[b") == -1);
	ATF_CHECK_ERRNO(EINVAL, mname(p, pg, "a]b") == -1);
	ATF_CHECK_ERRNO(EINVAL, mname(p, pg, "a\\b") == -1);
	ATF_CHECK_ERRNO(EINVAL, mname(p, pg, "a$b") == -1);
	ATF_CHECK_ERRNO(EINVAL, mname(p, pg, "a`b") == -1);
	ATF_CHECK_ERRNO(EINVAL, mname(p, pg, "a\tb") == -1);
	ATF_CHECK_ERRNO(EINVAL, mname(p, pg, "a\177b") == -1);
	ATF_CHECK_EQ(0, mname(p, pg, "scudo:primary"));
	ATF_CHECK_STREQ("scudo:primary", name_at(p));
	ATF_CHECK_ERRNO(EFAULT, mname(p, pg, (const char *)1) == -1);
}

ATF_TC_WITHOUT_HEAD(ranges);
ATF_TC_BODY(ranges, tc)
{
	size_t pg;
	char *p, *g;
	int fd;

	pg = getpagesize();
	p = map_anon(3 * pg);
	ATF_CHECK_ERRNO(EINVAL, mname(p + 1, pg, "x") == -1);
	ATF_CHECK_ERRNO(EINVAL, mname(p, SIZE_MAX, "x") == -1);
	/* A hole in the range. */
	ATF_REQUIRE_EQ(0, munmap(p + pg, pg));
	ATF_CHECK_ERRNO(ENOMEM, mname(p, 3 * pg, "x") == -1);
	ATF_CHECK_STREQ("", name_at(p));
	/* A guard. */
	g = mmap(NULL, pg, PROT_NONE, MAP_GUARD, -1, 0);
	ATF_REQUIRE(g != MAP_FAILED);
	ATF_CHECK_ERRNO(ENOMEM, mname(g, pg, "x") == -1);
	/* A file. */
	fd = open("file", O_RDWR | O_CREAT, 0600);
	ATF_REQUIRE(fd >= 0);
	ATF_REQUIRE_EQ(0, ftruncate(fd, pg));
	g = mmap(NULL, pg, PROT_READ | PROT_WRITE, MAP_PRIVATE, fd, 0);
	ATF_REQUIRE(g != MAP_FAILED);
	g[0] = 1;
	ATF_CHECK_ERRNO(EINVAL, mname(g, pg, "x") == -1);
	/* POSIX shared memory. */
	fd = shm_open(SHM_ANON, O_RDWR, 0600);
	ATF_REQUIRE(fd >= 0);
	ATF_REQUIRE_EQ(0, ftruncate(fd, pg));
	g = mmap(NULL, pg, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	ATF_REQUIRE(g != MAP_FAILED);
	ATF_CHECK_ERRNO(EINVAL, mname(g, pg, "x") == -1);
}

ATF_TP_ADD_TCS(tp)
{

	ATF_TP_ADD_TC(tp, middle);
	ATF_TP_ADD_TC(tp, protections);
	ATF_TP_ADD_TC(tp, merge);
	ATF_TP_ADD_TC(tp, remove);
	ATF_TP_ADD_TC(tp, split);
	ATF_TP_ADD_TC(tp, mremap_grow);
	ATF_TP_ADD_TC(tp, fork);
	ATF_TP_ADD_TC(tp, names);
	ATF_TP_ADD_TC(tp, ranges);
	return (atf_no_error());
}
