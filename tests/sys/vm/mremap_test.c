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
 * Tests of mremap(2).  Each error of the manual page has a case.  The other
 * cases shrink, grow, move and map again private and shared anonymous
 * memory, files, POSIX shared memory, large pages and wired memory, and
 * check the write counts, the resource limits and the map after fork(2).
 */

#include <sys/param.h>
#include <sys/capsicum.h>
#include <sys/ipc.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/shm.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/syscall.h>
#include <sys/user.h>
#include <sys/wait.h>

#include <errno.h>
#include <fcntl.h>
#include <libutil.h>
#include <pthread.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include <atf-c.h>

#include "../kern/extra_syscalls.h"

/* A user that no other process of the test system has. */
#define	TEST_UID	61239
#define	MAYMOVE		MREMAP_MAYMOVE
#define	FIXED		(MREMAP_MAYMOVE | MREMAP_FIXED)
#define	DONTUNMAP	(MREMAP_MAYMOVE | MREMAP_DONTUNMAP)

static size_t
pagesize(void)
{
	return ((size_t)getpagesize());
}

static char *
map_anon(size_t len, int prot, int flags)
{
	void *p;

	p = mmap(NULL, len, prot, MAP_ANON | flags, -1, 0);
	ATF_REQUIRE_MSG(p != MAP_FAILED, "mmap: %s", strerror(errno));
	return (p);
}

/* Map "len" bytes of private memory with "room" free bytes after them. */
static char *
map_with_room(size_t len, size_t room)
{
	char *p;

	p = map_anon(len + room, PROT_READ | PROT_WRITE, MAP_PRIVATE);
	ATF_REQUIRE(munmap(p + len, room) == 0);
	return (p);
}

/* Fill each page of [p, p + len) with its own byte, from "seed" up. */
static void
fill(char *p, size_t len, int seed)
{
	size_t off;

	for (off = 0; off < len; off += pagesize())
		memset(p + off, (seed + (int)(off / pagesize())) & 0xff,
		    pagesize());
}

static bool
check(const char *p, size_t len, int seed)
{
	size_t off;
	char c;

	for (off = 0; off < len; off += pagesize()) {
		c = (char)((seed + (int)(off / pagesize())) & 0xff);
		if (p[off] != c || p[off + pagesize() - 1] != c)
			return (false);
	}
	return (true);
}

static bool
zero(const char *p, size_t len)
{
	size_t i;

	for (i = 0; i < len; i++) {
		if (p[i] != 0)
			return (false);
	}
	return (true);
}

/* Return true if no page of [p, p + len) is mapped. */
static bool
unmapped(const char *p, size_t len)
{
	size_t off;
	char vec;

	for (off = 0; off < len; off += pagesize()) {
		if (mincore(p + off, pagesize(), &vec) == 0 || errno != ENOMEM)
			return (false);
	}
	return (true);
}

/*
 * Return the number of map entries in [p, p + len), and a copy of the
 * first one in "*first".
 */
static int
entries(const char *p, size_t len, struct kinfo_vmentry *first)
{
	struct kinfo_vmentry *kve;
	uint64_t end, start;
	int cnt, i, n;

	kve = kinfo_getvmmap(getpid(), &cnt);
	ATF_REQUIRE(kve != NULL);
	start = (uintptr_t)p;
	end = start + len;
	n = 0;
	for (i = 0; i < cnt; i++) {
		if (kve[i].kve_end <= start || kve[i].kve_start >= end)
			continue;
		if (n++ == 0 && first != NULL)
			*first = kve[i];
	}
	free(kve);
	return (n);
}

/* Write to "p" in a child and return the signal that killed it, or 0. */
static int
touch_signal(volatile char *p)
{
	struct rlimit rl = { 0, 0 };
	pid_t pid;
	int status;

	pid = fork();
	ATF_REQUIRE(pid != -1);
	if (pid == 0) {
		(void)setrlimit(RLIMIT_CORE, &rl);
		*p = 1;
		_exit(0);
	}
	ATF_REQUIRE(waitpid(pid, &status, 0) == pid);
	return (WIFSIGNALED(status) ? WTERMSIG(status) : 0);
}

/* Make a file of "len" bytes that each hold "c". */
static int
make_file(const char *path, size_t len, char c)
{
	char *buf;
	int fd;

	fd = open(path, O_RDWR | O_CREAT | O_TRUNC, 0600);
	ATF_REQUIRE_MSG(fd != -1, "open %s: %s", path, strerror(errno));
	buf = malloc(len);
	ATF_REQUIRE(buf != NULL);
	memset(buf, c, len);
	ATF_REQUIRE(write(fd, buf, len) == (ssize_t)len);
	free(buf);
	return (fd);
}

static char
file_byte(int fd, off_t off)
{
	char c;

	ATF_REQUIRE(pread(fd, &c, 1, off) == 1);
	return (c);
}

ATF_TC_WITHOUT_HEAD(einval);
ATF_TC_BODY(einval, tc)
{
	char *p, *q;
	size_t pg;
	int fd;

	pg = pagesize();
	p = map_anon(2 * pg, PROT_READ | PROT_WRITE, MAP_PRIVATE);
	q = map_anon(pg, PROT_READ | PROT_WRITE, MAP_PRIVATE);
	fill(p, 2 * pg, 1);

	/* Flags. */
	ATF_CHECK_ERRNO(EINVAL, mremap(p, pg, pg, 0x8) == MAP_FAILED);
	ATF_CHECK_ERRNO(EINVAL,
	    mremap(p, pg, pg, MREMAP_FIXED, q) == MAP_FAILED);
	ATF_CHECK_ERRNO(EINVAL,
	    mremap(p, pg, pg, MREMAP_DONTUNMAP) == MAP_FAILED);

	/* The old address and the new size. */
	ATF_CHECK_ERRNO(EINVAL, mremap(p + 1, pg, pg, 0) == MAP_FAILED);
	ATF_CHECK_ERRNO(EINVAL, mremap(p, pg, 0, MAYMOVE) == MAP_FAILED);

	/* The new address: not aligned, outside the map, over the old range. */
	ATF_CHECK_ERRNO(EINVAL, mremap(p, pg, pg, FIXED, q + 1) == MAP_FAILED);
	ATF_CHECK_ERRNO(EINVAL, mremap(p, pg, pg, FIXED,
	    (void *)-(uintptr_t)(2 * pg)) == MAP_FAILED);
	ATF_CHECK_ERRNO(EINVAL,
	    mremap(p, 2 * pg, pg, FIXED, p + pg) == MAP_FAILED);
	ATF_CHECK_ERRNO(EINVAL, mremap(p + pg, pg, 2 * pg, FIXED, p) ==
	    MAP_FAILED);

	/* MREMAP_DONTUNMAP changes no size. */
	ATF_CHECK_ERRNO(EINVAL,
	    mremap(p, pg, 2 * pg, DONTUNMAP) == MAP_FAILED);

	/* An old size of 0 needs MREMAP_MAYMOVE and a shared mapping. */
	ATF_CHECK_ERRNO(EINVAL, mremap(p, 0, pg, 0) == MAP_FAILED);
	ATF_CHECK_ERRNO(EINVAL, mremap(p, 0, pg, MAYMOVE) == MAP_FAILED);

	/* MREMAP_DONTUNMAP of a private file mapping. */
	fd = make_file("file", 2 * pg, 'a');
	q = mmap(NULL, 2 * pg, PROT_READ | PROT_WRITE, MAP_PRIVATE, fd, 0);
	ATF_REQUIRE(q != MAP_FAILED);
	ATF_CHECK_ERRNO(EINVAL,
	    mremap(q, 2 * pg, 2 * pg, DONTUNMAP) == MAP_FAILED);
	ATF_CHECK(q[0] == 'a');

	/* Nothing changed. */
	ATF_CHECK(check(p, 2 * pg, 1));
	ATF_CHECK_EQ(1, entries(p, 2 * pg, NULL));
	ATF_REQUIRE(close(fd) == 0);
}

ATF_TC_WITHOUT_HEAD(einval_entries);
ATF_TC_BODY(einval_entries, tc)
{
	char *p, *text;
	size_t pg;
	int id;

	pg = pagesize();

	/* A guard. */
	p = mmap(NULL, 2 * pg, PROT_NONE, MAP_GUARD, -1, 0);
	ATF_REQUIRE(p != MAP_FAILED);
	ATF_CHECK_ERRNO(EINVAL, mremap(p, pg, 4 * pg, MAYMOVE) == MAP_FAILED);

	/* A stack, with its gap at the bottom. */
	p = mmap(NULL, 8 * pg, PROT_READ | PROT_WRITE, MAP_STACK, -1, 0);
	ATF_REQUIRE(p != MAP_FAILED);
	ATF_CHECK_ERRNO(EINVAL,
	    mremap(p + 7 * pg, pg, 2 * pg, MAYMOVE) == MAP_FAILED);
	ATF_CHECK_ERRNO(EINVAL, mremap(p, pg, 2 * pg, MAYMOVE) == MAP_FAILED);

	/* Executable memory, and the text of this program. */
	p = map_anon(pg, PROT_READ | PROT_EXEC, MAP_PRIVATE);
	ATF_CHECK_ERRNO(EINVAL, mremap(p, pg, 2 * pg, MAYMOVE) == MAP_FAILED);
	text = (char *)trunc_page((uintptr_t)&pagesize);
	ATF_CHECK_ERRNO(EINVAL, mremap(text, pg, pg, 0) == MAP_FAILED);

	/* SysV shared memory: shmdt(2) finds the segment by its address. */
	id = shmget(IPC_PRIVATE, pg, IPC_CREAT | 0600);
	ATF_REQUIRE(id != -1);
	p = shmat(id, NULL, 0);
	ATF_REQUIRE(p != (void *)-1);
	ATF_CHECK_ERRNO(EINVAL, mremap(p, pg, pg, 0) == MAP_FAILED);
	ATF_CHECK_ERRNO(EINVAL, mremap(p, 0, pg, MAYMOVE) == MAP_FAILED);
	ATF_CHECK(shmdt(p) == 0);
	ATF_CHECK(shmctl(id, IPC_RMID, NULL) == 0);
}

ATF_TC_WITHOUT_HEAD(efault);
ATF_TC_BODY(efault, tc)
{
	char *p;
	size_t pg;

	pg = pagesize();
	p = map_anon(4 * pg, PROT_READ | PROT_WRITE, MAP_PRIVATE);

	/* Not mapped, a hole, and an old size that overflows. */
	ATF_REQUIRE(munmap(p + 2 * pg, pg) == 0);
	ATF_CHECK_ERRNO(EFAULT, mremap(p + 2 * pg, pg, pg, 0) == MAP_FAILED);
	ATF_CHECK_ERRNO(EFAULT,
	    mremap(p, 4 * pg, 4 * pg, MAYMOVE) == MAP_FAILED);
	ATF_CHECK_ERRNO(EFAULT, mremap(p, SIZE_MAX, pg, 0) == MAP_FAILED);

	/* Entries of different kinds. */
	ATF_REQUIRE(mprotect(p + pg, pg, PROT_READ) == 0);
	ATF_CHECK_ERRNO(EFAULT,
	    mremap(p, 2 * pg, 3 * pg, MAYMOVE) == MAP_FAILED);
}

ATF_TC_WITHOUT_HEAD(enomem);
ATF_TC_BODY(enomem, tc)
{
	char *p;
	size_t pg;

	pg = pagesize();
	p = map_anon(2 * pg, PROT_READ | PROT_WRITE, MAP_PRIVATE);
	fill(p, 2 * pg, 2);

	/* No room to grow, and a new size that overflows. */
	ATF_CHECK_ERRNO(ENOMEM, mremap(p, pg, 2 * pg, 0) == MAP_FAILED);
	ATF_CHECK_ERRNO(ENOMEM,
	    mremap(p, pg, SIZE_MAX, MAYMOVE) == MAP_FAILED);
	ATF_CHECK_ERRNO(ENOMEM,
	    mremap(p, pg, SIZE_MAX - 2 * pg, MAYMOVE) == MAP_FAILED);
	ATF_CHECK(check(p, 2 * pg, 2));
	ATF_CHECK_EQ(1, entries(p, 2 * pg, NULL));
}

ATF_TC_WITHOUT_HEAD(same_size);
ATF_TC_BODY(same_size, tc)
{
	char *p;
	size_t pg;

	pg = pagesize();
	p = map_anon(2 * pg, PROT_READ | PROT_WRITE, MAP_PRIVATE);
	fill(p, 2 * pg, 3);
	ATF_CHECK(mremap(p, 2 * pg, 2 * pg, 0) == p);
	ATF_CHECK(mremap(p, 2 * pg, 2 * pg, MAYMOVE) == p);
	ATF_CHECK(mremap(p, pg + 1, 2 * pg - 1, 0) == p);
	ATF_CHECK(check(p, 2 * pg, 3));
}

ATF_TC_WITHOUT_HEAD(shrink);
ATF_TC_BODY(shrink, tc)
{
	char *p;
	size_t pg;

	pg = pagesize();
	p = map_anon(4 * pg, PROT_READ | PROT_WRITE, MAP_PRIVATE);
	fill(p, 4 * pg, 4);
	ATF_REQUIRE(mremap(p, 4 * pg, pg, 0) == p);
	ATF_CHECK(check(p, pg, 4));
	ATF_CHECK(unmapped(p + pg, 3 * pg));
}

ATF_TC_WITHOUT_HEAD(grow_in_place);
ATF_TC_BODY(grow_in_place, tc)
{
	char *p;
	size_t pg;

	pg = pagesize();
	p = map_with_room(pg, 3 * pg);
	fill(p, pg, 5);
	ATF_REQUIRE(mremap(p, pg, 4 * pg, 0) == p);
	ATF_CHECK(check(p, pg, 5));
	ATF_CHECK(zero(p + pg, 3 * pg));
	fill(p, 4 * pg, 6);
	ATF_CHECK(check(p, 4 * pg, 6));

	/* The object grew: one entry. */
	ATF_CHECK_EQ(1, entries(p, 4 * pg, NULL));
}

ATF_TC_WITHOUT_HEAD(grow_move);
ATF_TC_BODY(grow_move, tc)
{
	char *p, *q;
	size_t pg;

	pg = pagesize();
	p = map_anon(2 * pg, PROT_READ | PROT_WRITE, MAP_PRIVATE);
	fill(p, 2 * pg, 7);
	q = mremap(p, pg, 3 * pg, MAYMOVE);
	ATF_REQUIRE_MSG(q != MAP_FAILED, "mremap: %s", strerror(errno));
	ATF_CHECK(q != p);
	ATF_CHECK(check(q, pg, 7));
	ATF_CHECK(zero(q + pg, 2 * pg));
	fill(q, 3 * pg, 9);
	ATF_CHECK(check(q, 3 * pg, 9));
	ATF_CHECK(unmapped(p, pg));
	ATF_CHECK(check(p + pg, pg, 8));
}

ATF_TC_WITHOUT_HEAD(move_protection);
ATF_TC_BODY(move_protection, tc)
{
	struct kinfo_vmentry kve;
	char *p, *q;
	size_t pg;

	pg = pagesize();
	p = mmap(NULL, 2 * pg, PROT_READ | PROT_WRITE |
	    PROT_MAX(PROT_READ | PROT_WRITE), MAP_ANON | MAP_PRIVATE, -1, 0);
	ATF_REQUIRE(p != MAP_FAILED);
	fill(p, 2 * pg, 10);
	ATF_REQUIRE(mprotect(p, 2 * pg, PROT_READ) == 0);
	q = map_anon(2 * pg, PROT_NONE, MAP_PRIVATE);
	ATF_REQUIRE(mremap(p, 2 * pg, 2 * pg, FIXED, q) == q);
	ATF_CHECK(check(q, 2 * pg, 10));
	ATF_CHECK(unmapped(p, 2 * pg));
	ATF_REQUIRE_EQ(1, entries(q, 2 * pg, &kve));
	ATF_CHECK_EQ(KVME_PROT_READ | KVME_MAX_PROT_READ | KVME_MAX_PROT_WRITE,
	    kve.kve_protection);

	/* The maximum protection moved too. */
	ATF_CHECK_ERRNO(EACCES, mprotect(q, 2 * pg, PROT_EXEC) == -1);
	ATF_CHECK(mprotect(q, 2 * pg, PROT_READ | PROT_WRITE) == 0);
	q[0] = 1;
}

ATF_TC_WITHOUT_HEAD(fixed);
ATF_TC_BODY(fixed, tc)
{
	char *p, *q;
	size_t pg;

	pg = pagesize();
	q = map_anon(4 * pg, PROT_READ | PROT_WRITE, MAP_PRIVATE);
	fill(q, 4 * pg, 20);

	/* Replace the middle of a mapping. */
	p = map_anon(2 * pg, PROT_READ | PROT_WRITE, MAP_PRIVATE);
	fill(p, 2 * pg, 30);
	ATF_REQUIRE(mremap(p, 2 * pg, 2 * pg, FIXED, q + pg) == q + pg);
	ATF_CHECK(check(q, pg, 20));
	ATF_CHECK(check(q + pg, 2 * pg, 30));
	ATF_CHECK(check(q + 3 * pg, pg, 23));
	ATF_CHECK(unmapped(p, 2 * pg));

	/* Grow. */
	p = map_anon(pg, PROT_READ | PROT_WRITE, MAP_PRIVATE);
	fill(p, pg, 40);
	ATF_REQUIRE(mremap(p, pg, 3 * pg, FIXED, q) == q);
	ATF_CHECK(check(q, pg, 40));
	ATF_CHECK(zero(q + pg, 2 * pg));
	ATF_CHECK(check(q + 3 * pg, pg, 23));
	ATF_CHECK(unmapped(p, pg));

	/* Shrink. */
	p = map_anon(3 * pg, PROT_READ | PROT_WRITE, MAP_PRIVATE);
	fill(p, 3 * pg, 50);
	ATF_REQUIRE(mremap(p, 3 * pg, pg, FIXED, q + 3 * pg) == q + 3 * pg);
	ATF_CHECK(check(q + 3 * pg, pg, 50));
	ATF_CHECK(unmapped(p, 3 * pg));

	/* Next to the old range, below and above it. */
	p = map_with_room(2 * pg, 2 * pg);
	fill(p, 2 * pg, 60);
	ATF_REQUIRE(mremap(p, 2 * pg, 2 * pg, FIXED, p + 2 * pg) == p + 2 * pg);
	ATF_CHECK(check(p + 2 * pg, 2 * pg, 60));
	ATF_CHECK(unmapped(p, 2 * pg));
	ATF_REQUIRE(mremap(p + 2 * pg, pg, 2 * pg, FIXED, p) == p);
	ATF_CHECK(check(p, pg, 60));
	ATF_CHECK(zero(p + pg, pg));
	ATF_CHECK(check(p + 3 * pg, pg, 61));

	/*
	 * An untouched entry has no object yet, so the new tail below it
	 * merges with it before the move.
	 */
	p = map_anon(3 * pg, PROT_READ | PROT_WRITE, MAP_PRIVATE);
	ATF_REQUIRE(munmap(p, 3 * pg) == 0);
	ATF_REQUIRE(mmap(p + 2 * pg, pg, PROT_READ | PROT_WRITE, MAP_ANON |
	    MAP_PRIVATE | MAP_FIXED | MAP_EXCL, -1, 0) == p + 2 * pg);
	ATF_REQUIRE(mremap(p + 2 * pg, pg, 2 * pg, FIXED, p) == p);
	ATF_CHECK(zero(p, 2 * pg));
	ATF_CHECK(unmapped(p + 2 * pg, pg));
	fill(p, 2 * pg, 65);
	ATF_CHECK(check(p, 2 * pg, 65));
}

ATF_TC_WITHOUT_HEAD(dontunmap_private);
ATF_TC_BODY(dontunmap_private, tc)
{
	struct kinfo_vmentry kve, kve_old;
	char *p, *q;
	size_t pg;

	pg = pagesize();
	p = map_anon(2 * pg, PROT_READ | PROT_WRITE, MAP_PRIVATE);
	fill(p, 2 * pg, 70);
	ATF_REQUIRE_EQ(1, entries(p, 2 * pg, &kve_old));
	q = mremap(p, 2 * pg, 2 * pg, DONTUNMAP);
	ATF_REQUIRE_MSG(q != MAP_FAILED, "mremap: %s", strerror(errno));
	ATF_CHECK(q != p);
	ATF_CHECK(check(q, 2 * pg, 70));
	ATF_CHECK(zero(p, 2 * pg));
	ATF_REQUIRE_EQ(1, entries(p, 2 * pg, &kve));
	ATF_CHECK_EQ(kve_old.kve_protection, kve.kve_protection);
	fill(p, 2 * pg, 80);
	ATF_CHECK(check(q, 2 * pg, 70));

	/* To a fixed address. */
	p = map_anon(pg, PROT_READ | PROT_WRITE, MAP_PRIVATE);
	fill(p, pg, 90);
	ATF_REQUIRE(mremap(p, pg, pg, DONTUNMAP | MREMAP_FIXED, q) == q);
	ATF_CHECK(check(q, pg, 90));
	ATF_CHECK(check(q + pg, pg, 71));
	ATF_CHECK(zero(p, pg));
}

ATF_TC_WITHOUT_HEAD(dontunmap_shared);
ATF_TC_BODY(dontunmap_shared, tc)
{
	char *p, *q;
	size_t pg;

	pg = pagesize();
	p = map_anon(2 * pg, PROT_READ | PROT_WRITE, MAP_SHARED);
	fill(p, 2 * pg, 100);
	q = mremap(p, 2 * pg, 2 * pg, DONTUNMAP);
	ATF_REQUIRE_MSG(q != MAP_FAILED, "mremap: %s", strerror(errno));
	ATF_CHECK(check(q, 2 * pg, 100));
	ATF_CHECK(check(p, 2 * pg, 100));
	q[0] = 7;
	ATF_CHECK(p[0] == 7);
	ATF_REQUIRE(munmap(q, 2 * pg) == 0);
	ATF_CHECK(p[0] == 7);
}

/* The mapping that stays can join the one that moved. */
ATF_TC_WITHOUT_HEAD(dontunmap_joined);
ATF_TC_BODY(dontunmap_joined, tc)
{
	char *p, *q;
	size_t i, pg;

	pg = pagesize();
	p = map_anon(2 * pg, PROT_READ | PROT_WRITE, MAP_SHARED);
	fill(p, 2 * pg, 60);
	q = map_anon(5 * pg, PROT_READ | PROT_WRITE, MAP_PRIVATE);
	fill(q, 5 * pg, 70);

	/* The second page of the object, and then the first one. */
	ATF_REQUIRE(mremap(p + pg, 0, pg, FIXED, q + 2 * pg) == q + 2 * pg);
	ATF_REQUIRE(mremap(p, 0, pg, FIXED, q + 3 * pg) == q + 3 * pg);
	ATF_REQUIRE(mremap(q + 2 * pg, 2 * pg, 2 * pg,
	    DONTUNMAP | MREMAP_FIXED, q) == q);
	for (i = 0; i < 5; i++)
		ATF_REQUIRE_EQ_MSG(0, touch_signal(q + i * pg), "page %zu", i);
	fill(p, 2 * pg, 60);
	ATF_CHECK(check(q, pg, 61));
	ATF_CHECK(check(q + pg, pg, 60));
	ATF_CHECK(check(q + 2 * pg, pg, 61));
	ATF_CHECK(check(q + 3 * pg, pg, 60));
	ATF_CHECK(check(q + 4 * pg, pg, 74));
}

ATF_TC_WITHOUT_HEAD(copy_shared_anon);
ATF_TC_BODY(copy_shared_anon, tc)
{
	char *p, *q;
	size_t pg;

	pg = pagesize();
	p = map_anon(2 * pg, PROT_READ | PROT_WRITE, MAP_SHARED);
	fill(p, 2 * pg, 110);
	q = mremap(p, 0, 2 * pg, MAYMOVE);
	ATF_REQUIRE_MSG(q != MAP_FAILED, "mremap: %s", strerror(errno));
	ATF_CHECK(check(q, 2 * pg, 110));
	q[0] = 3;
	ATF_CHECK(p[0] == 3);
	ATF_REQUIRE(munmap(p, 2 * pg) == 0);
	ATF_CHECK(q[0] == 3);
	ATF_CHECK(check(q + pg, pg, 111));

	/* Shared memory that no fault has touched yet. */
	p = map_anon(pg, PROT_READ | PROT_WRITE, MAP_SHARED);
	q = mremap(p, 0, pg, MAYMOVE);
	ATF_REQUIRE(q != MAP_FAILED);
	q[0] = 5;
	ATF_CHECK(p[0] == 5);

	/* Over the rest of the old mapping: its pages stay in the object. */
	p = map_anon(4 * pg, PROT_READ | PROT_WRITE, MAP_SHARED);
	fill(p, 4 * pg, 115);
	ATF_REQUIRE(mremap(p, 0, 4 * pg, FIXED, p + pg) == p + pg);
	ATF_CHECK(check(p, pg, 115));
	ATF_CHECK(check(p + pg, 4 * pg, 115));
}

/*
 * Map "gap" pages past the end of an object of one page, and new memory
 * behind them.  With "copy", processes also make private copies.
 */
static void
map_behind(size_t gap, bool copy)
{
	char *p, *q;
	size_t end, i, pg;
	pid_t pid;
	int status;

	if (setuid(TEST_UID) != 0)
		_exit(1);
	pg = pagesize();
	end = (1 + gap) * pg;
	p = mmap(NULL, pg, PROT_READ | PROT_WRITE, MAP_ANON | MAP_SHARED, -1,
	    0);
	if (p == MAP_FAILED)
		_exit(2);
	p[0] = 1;
	q = mremap(p, 0, end + pg, MAYMOVE);
	if (q == MAP_FAILED || munmap(p, pg) != 0)
		_exit(3);
	pid = -1;
	if (copy) {
		if (minherit(q, end, INHERIT_COPY) != 0 || (pid = fork()) == -1)
			_exit(4);
		q[0] = pid == 0 ? 2 : 3;
	}
	if (mmap(q + end, pg, PROT_READ | PROT_WRITE,
	    MAP_ANON | MAP_SHARED | MAP_FIXED, -1, 0) != q + end)
		_exit(5);
	q[end] = 4;
	if (pid == 0)
		_exit(q[0] == 2 ? 0 : 6);
	if (pid != -1 && (waitpid(pid, &status, 0) != pid || status != 0))
		_exit(7);
	if (q[0] != (copy ? 3 : 1))
		_exit(8);
	for (i = 1; !copy && i <= gap; i++)
		if (touch_signal(q + i * pg) != SIGBUS)
			_exit(9);
	_exit(0);
}

ATF_TC(copy_past_end);
ATF_TC_HEAD(copy_past_end, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "A copy past the end of the memory keeps the swap charge");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(copy_past_end, tc)
{
	static const size_t gaps[] = { 2, 5 };
	rlim_t after, before;
	pid_t meter, pid;
	int i, status, sv[2];
	char c;

	/*
	 * A process that forks changes its own swap charge, so another
	 * process reads the charge of the user, before and after.
	 */
	ATF_REQUIRE(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
	meter = fork();
	ATF_REQUIRE(meter >= 0);
	if (meter == 0) {
		(void)close(sv[0]);
		if (setuid(TEST_UID) != 0 || read(sv[1], &c, 1) != 1 ||
		    getrlimitusage(RLIMIT_SWAP, 0, &before) != 0 ||
		    write(sv[1], &c, 1) != 1 || read(sv[1], &c, 1) != 1 ||
		    getrlimitusage(RLIMIT_SWAP, 0, &after) != 0)
			_exit(1);
		_exit(before == after ? 0 : 2);
	}
	ATF_REQUIRE(close(sv[1]) == 0);
	ATF_REQUIRE(write(sv[0], "", 1) == 1);
	ATF_REQUIRE(read(sv[0], &c, 1) == 1);
	for (i = 0; i < 80; i++) {
		pid = fork();
		ATF_REQUIRE(pid >= 0);
		if (pid == 0)
			map_behind(gaps[i % 2], i % 4 >= 2);
		ATF_REQUIRE(waitpid(pid, &status, 0) == pid);
		if (status != 0)
			break;
	}
	ATF_CHECK_MSG(status == 0, "process %d: status %#x", i, status);
	ATF_REQUIRE(write(sv[0], "", 1) == 1);
	ATF_REQUIRE(waitpid(meter, &status, 0) == meter);
	ATF_CHECK_MSG(status == 0, "swap charge: status %#x", status);
}

/*
 * A child has shared memory, and the parent maps other memory behind it
 * later.  The copy of the child has the shared memory only.
 */
static void
copy_neighbor_flags(int flags)
{
	char *p, *q, *r;
	size_t pg;
	pid_t pid;
	int status, sv[2];
	char c;

	pg = pagesize();
	p = map_with_room(pg, pg);
	ATF_REQUIRE(mmap(p, pg, PROT_READ | PROT_WRITE,
	    MAP_ANON | MAP_FIXED | flags, -1, 0) == p);
	ATF_REQUIRE(minherit(p, pg, INHERIT_SHARE) == 0);
	p[0] = 1;
	ATF_REQUIRE(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		(void)close(sv[0]);
		if (read(sv[1], &c, 1) != 1)
			_exit(1);
		q = mremap(p, 0, 2 * pg, MAYMOVE);
		if (q == MAP_FAILED || q[0] != 1)
			_exit(2);
		_exit(touch_signal(q + pg) == SIGBUS ? 0 : 3);
	}
	r = mmap(p + pg, pg, PROT_READ | PROT_WRITE,
	    MAP_ANON | MAP_FIXED | flags, -1, 0);
	ATF_REQUIRE(r == p + pg);
	r[0] = 7;
	ATF_REQUIRE(write(sv[0], "", 1) == 1);
	ATF_REQUIRE(waitpid(pid, &status, 0) == pid);
	ATF_CHECK_MSG(status == 0, "flags %#x: child status %#x", flags,
	    status);
	ATF_CHECK_MSG(r[0] == 7, "flags %#x: the child wrote %d", flags, r[0]);
	ATF_REQUIRE(close(sv[0]) == 0);
	ATF_REQUIRE(close(sv[1]) == 0);
}

ATF_TC_WITHOUT_HEAD(copy_neighbor);
ATF_TC_BODY(copy_neighbor, tc)
{

	copy_neighbor_flags(MAP_SHARED);
	copy_neighbor_flags(MAP_PRIVATE);
}

ATF_TC_WITHOUT_HEAD(copy_private_neighbor);
ATF_TC_BODY(copy_private_neighbor, tc)
{
	char *p, *q;
	size_t pg;
	pid_t pid;
	int status;

	pg = pagesize();
	p = map_anon(2 * pg, PROT_READ | PROT_WRITE, MAP_PRIVATE);
	fill(p, 2 * pg, 50);
	ATF_REQUIRE(minherit(p, pg, INHERIT_SHARE) == 0);
	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		if (minherit(p, 2 * pg, INHERIT_SHARE) != 0)
			_exit(1);
		q = mremap(p, 0, 2 * pg, MAYMOVE);
		if (q == MAP_FAILED || q[0] != 50)
			_exit(2);
		_exit(touch_signal(q + pg) == SIGBUS ? 0 : 3);
	}
	ATF_REQUIRE(waitpid(pid, &status, 0) == pid);
	ATF_CHECK_MSG(status == 0, "child status %#x", status);
	ATF_CHECK(check(p, 2 * pg, 50));
}

/* Check a copy: "valid" pages from "seed" on, and SIGBUS for the others. */
static void
check_copy(char *q, size_t valid, size_t pages, int seed)
{
	size_t i, pg;

	pg = pagesize();
	ATF_REQUIRE_MSG(q != MAP_FAILED, "mremap: %s", strerror(errno));
	ATF_CHECK(check(q, valid * pg, seed));
	for (i = 0; i < pages; i++)
		ATF_CHECK_EQ_MSG(i < valid ? 0 : SIGBUS,
		    touch_signal(q + i * pg), "page %zu", i);
	ATF_REQUIRE(munmap(q, pages * pg) == 0);
}

ATF_TC_WITHOUT_HEAD(copy_parts);
ATF_TC_BODY(copy_parts, tc)
{
	char *p, *q;
	size_t pg;
	pid_t pid;

	pg = pagesize();

	/* From the third page, and over a range that is in use. */
	p = map_anon(4 * pg, PROT_READ | PROT_WRITE, MAP_SHARED);
	fill(p, 4 * pg, 30);
	check_copy(mremap(p + 2 * pg, 0, 4 * pg, MAYMOVE), 2, 4, 32);
	fill(p, 4 * pg, 30);
	q = map_anon(6 * pg, PROT_READ | PROT_WRITE, MAP_PRIVATE);
	ATF_CHECK(mremap(p + pg, 0, 6 * pg, FIXED, q) == q);
	check_copy(q, 3, 6, 31);

	/* Without the first page, and then without the third one. */
	fill(p, 4 * pg, 30);
	ATF_REQUIRE(munmap(p, pg) == 0);
	check_copy(mremap(p + pg, 0, 4 * pg, MAYMOVE), 3, 4, 31);
	fill(p + pg, 3 * pg, 31);
	ATF_REQUIRE(munmap(p + 2 * pg, pg) == 0);
	check_copy(mremap(p + pg, 0, 3 * pg, MAYMOVE), 1, 3, 31);
	ATF_CHECK(check(p + 3 * pg, pg, 33));

	/* Two parts with other advice, and two with other protections. */
	p = map_anon(4 * pg, PROT_READ | PROT_WRITE, MAP_SHARED);
	fill(p, 4 * pg, 40);
	ATF_REQUIRE(madvise(p + 2 * pg, 2 * pg, MADV_NOCORE) == 0);
	check_copy(mremap(p, 0, 5 * pg, MAYMOVE), 4, 5, 40);
	fill(p, 4 * pg, 40);
	ATF_REQUIRE(mprotect(p + 3 * pg, pg, PROT_READ) == 0);
	check_copy(mremap(p, 0, 4 * pg, MAYMOVE), 3, 4, 40);

	/* Memory that a fork made copy-on-write is not shared. */
	p = map_anon(pg, PROT_READ | PROT_WRITE, MAP_PRIVATE);
	p[0] = 1;
	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0)
		_exit(0);
	p[0] = 2;
	ATF_REQUIRE(waitpid(pid, NULL, 0) == pid);
	ATF_REQUIRE(minherit(p, pg, INHERIT_SHARE) == 0);
	ATF_CHECK_ERRNO(EINVAL, mremap(p, 0, 2 * pg, MAYMOVE) == MAP_FAILED);
}

ATF_TC_WITHOUT_HEAD(copy_empty);
ATF_TC_BODY(copy_empty, tc)
{
	struct rlimit rl;
	char *p, *q;
	size_t pg;
	pid_t pid;
	int status;

	pg = pagesize();
	p = map_anon(pg, PROT_READ | PROT_WRITE, MAP_SHARED);
	p[0] = 1;
	q = mremap(p, 0, 4 * pg, MAYMOVE);
	ATF_REQUIRE_MSG(q != MAP_FAILED, "mremap: %s", strerror(errno));

	/* The pages without memory stay so after mprotect(2) and fork(2). */
	ATF_REQUIRE(mprotect(q, 4 * pg, PROT_READ) == 0);
	ATF_REQUIRE(mprotect(q, 4 * pg, PROT_READ | PROT_WRITE) == 0);
	ATF_CHECK_EQ(SIGBUS, touch_signal(q + pg));
	ATF_REQUIRE(minherit(q, 4 * pg, INHERIT_COPY) == 0);
	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0)
		_exit(q[0] == 1 && *(volatile char *)(q + pg) == 0 ? 0 : 1);
	ATF_REQUIRE(waitpid(pid, &status, 0) == pid);
	ATF_CHECK(WIFSIGNALED(status) && WTERMSIG(status) == SIGBUS);

	/* They cannot be locked, and a core dump does not fail. */
	q = mremap(p, 0, 4 * pg, MAYMOVE);
	ATF_REQUIRE(q != MAP_FAILED);
	ATF_CHECK_ERRNO(ENOMEM, mlock(q + pg, 3 * pg) != 0);
	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0)
		abort();
	ATF_REQUIRE(waitpid(pid, &status, 0) == pid);
	ATF_CHECK(WIFSIGNALED(status) && WTERMSIG(status) == SIGABRT);

	/* They count for the limit of the address space. */
	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		rl.rlim_cur = rl.rlim_max = 1024 * pg;
		if (setrlimit(RLIMIT_VMEM, &rl) != 0)
			_exit(1);
		_exit(mremap(p, 0, 1025 * pg, MAYMOVE) == MAP_FAILED &&
		    errno == ENOMEM ? 0 : 2);
	}
	ATF_REQUIRE(waitpid(pid, &status, 0) == pid);
	ATF_CHECK_EQ(0, status);
}

ATF_TC_WITHOUT_HEAD(copy_shm);
ATF_TC_BODY(copy_shm, tc)
{
	char *p, *q, *r;
	size_t pg;
	int fd;

	pg = pagesize();
	fd = shm_open(SHM_ANON, O_RDWR, 0600);
	ATF_REQUIRE(fd != -1);
	ATF_REQUIRE(ftruncate(fd, 3 * pg) == 0);
	p = mmap(NULL, 3 * pg, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	ATF_REQUIRE(p != MAP_FAILED);
	fill(p, 3 * pg, 120);

	/* A second mapping from the second page of the object. */
	q = mremap(p + pg, 0, 2 * pg, MAYMOVE);
	ATF_REQUIRE_MSG(q != MAP_FAILED, "mremap: %s", strerror(errno));
	ATF_CHECK(check(q, 2 * pg, 121));
	ATF_REQUIRE(munmap(p, 3 * pg) == 0);
	q[0] = 9;
	ATF_CHECK(check(q + pg, pg, 122));

	/* Past the end of the object a fault gives SIGBUS. */
	r = mremap(q, 0, 4 * pg, MAYMOVE);
	ATF_REQUIRE(r != MAP_FAILED);
	ATF_CHECK(r[0] == 9);
	ATF_CHECK_EQ(0, touch_signal(r + pg));
	ATF_CHECK_EQ(SIGBUS, touch_signal(r + 2 * pg));
	ATF_REQUIRE(close(fd) == 0);
}

ATF_TC_WITHOUT_HEAD(file_shared);
ATF_TC_BODY(file_shared, tc)
{
	char *p, *q;
	size_t pg;
	int fd;

	pg = pagesize();
	fd = make_file("file", pg, 'a');
	p = mmap(NULL, pg, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	ATF_REQUIRE(p != MAP_FAILED);
	q = mremap(p, pg, 2 * pg, MAYMOVE);
	ATF_REQUIRE_MSG(q != MAP_FAILED, "mremap: %s", strerror(errno));
	ATF_CHECK(q[0] == 'a');
	q[0] = 'b';
	ATF_CHECK(file_byte(fd, 0) == 'b');

	/* The new tail maps the file past its end, then the new end. */
	ATF_CHECK_EQ(SIGBUS, touch_signal(q + pg));
	ATF_REQUIRE(ftruncate(fd, 2 * pg) == 0);
	q[pg] = 'c';
	ATF_CHECK(file_byte(fd, pg) == 'c');
	ATF_REQUIRE(close(fd) == 0);
}

ATF_TC_WITHOUT_HEAD(file_private);
ATF_TC_BODY(file_private, tc)
{
	char *p, *q, *r;
	size_t pg;
	int fd;

	pg = pagesize();
	fd = make_file("file", 3 * pg, 'a');

	/* A move keeps the private copy, and the file does not change. */
	p = mmap(NULL, 2 * pg, PROT_READ | PROT_WRITE, MAP_PRIVATE, fd, 0);
	ATF_REQUIRE(p != MAP_FAILED);
	p[0] = 'b';
	q = map_anon(2 * pg, PROT_NONE, MAP_PRIVATE);
	ATF_REQUIRE(mremap(p, 2 * pg, 2 * pg, FIXED, q) == q);
	ATF_CHECK(q[0] == 'b');
	ATF_CHECK(q[pg] == 'a');
	q[pg] = 'c';
	ATF_CHECK(file_byte(fd, 0) == 'a');
	ATF_CHECK(file_byte(fd, pg) == 'a');

	/* The tail of a written private file mapping is not supported. */
	ATF_CHECK_ERRNO(EINVAL,
	    mremap(q, 2 * pg, 3 * pg, MAYMOVE) == MAP_FAILED);

	/* An unwritten one grows with the next page of the file. */
	r = mmap(NULL, pg, PROT_READ | PROT_WRITE, MAP_PRIVATE, fd, 0);
	ATF_REQUIRE(r != MAP_FAILED);
	r = mremap(r, pg, 3 * pg, MAYMOVE);
	ATF_REQUIRE_MSG(r != MAP_FAILED, "mremap: %s", strerror(errno));
	ATF_CHECK(r[2 * pg] == 'a');
	r[2 * pg] = 'd';
	ATF_CHECK(file_byte(fd, 2 * pg) == 'a');
	ATF_REQUIRE(close(fd) == 0);
}

/* Run "path" in a child and return the errno of execve(2), or 0. */
static int
exec_errno(const char *path)
{
	char *const argv[] = { __DECONST(char *, path), NULL };
	char *const envp[] = { NULL };
	pid_t pid;
	int status;

	pid = fork();
	ATF_REQUIRE(pid != -1);
	if (pid == 0) {
		execve(path, argv, envp);
		_exit(errno);
	}
	ATF_REQUIRE(waitpid(pid, &status, 0) == pid);
	ATF_REQUIRE(WIFEXITED(status));
	return (WEXITSTATUS(status));
}

ATF_TC_WITHOUT_HEAD(writecount_text);
ATF_TC_BODY(writecount_text, tc)
{
	struct stat st;
	char *buf, *p, *q, path[PATH_MAX];
	size_t len;
	int fd, src;

	/* A copy of true(1) that a shared writable mapping maps. */
	ATF_REQUIRE(getcwd(path, sizeof(path) - 8) != NULL);
	strlcat(path, "/true", sizeof(path));
	src = open("/usr/bin/true", O_RDONLY);
	ATF_REQUIRE(src != -1);
	ATF_REQUIRE(fstat(src, &st) == 0);
	len = st.st_size;
	buf = malloc(len);
	ATF_REQUIRE(buf != NULL);
	ATF_REQUIRE(read(src, buf, len) == (ssize_t)len);
	fd = open(path, O_RDWR | O_CREAT | O_TRUNC, 0755);
	ATF_REQUIRE(fd != -1);
	ATF_REQUIRE(write(fd, buf, len) == (ssize_t)len);
	p = mmap(NULL, len, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	ATF_REQUIRE(p != MAP_FAILED);
	ATF_REQUIRE(close(fd) == 0);
	ATF_REQUIRE(close(src) == 0);
	len = round_page(len);
	ATF_CHECK_EQ(ETXTBSY, exec_errno(path));

	/* A move, a second mapping and a shrink keep the write count. */
	q = mremap(p, len, len, MAYMOVE | MREMAP_DONTUNMAP);
	ATF_REQUIRE_MSG(q != MAP_FAILED, "mremap: %s", strerror(errno));
	ATF_REQUIRE(munmap(p, len) == 0);
	ATF_CHECK_EQ(ETXTBSY, exec_errno(path));
	p = mremap(q, 0, len, MAYMOVE);
	ATF_REQUIRE(p != MAP_FAILED);
	ATF_REQUIRE(munmap(q, len) == 0);
	ATF_CHECK_EQ(ETXTBSY, exec_errno(path));
	if (len > pagesize()) {
		ATF_REQUIRE(mremap(p, len, pagesize(), 0) == p);
		len = pagesize();
	}
	ATF_CHECK_EQ(ETXTBSY, exec_errno(path));
	ATF_REQUIRE(munmap(p, len) == 0);
	ATF_CHECK_EQ(0, exec_errno(path));
	free(buf);
}

ATF_TC_WITHOUT_HEAD(writecount_seal);
ATF_TC_BODY(writecount_seal, tc)
{
	char *p, *q;
	size_t pg;
	int fd;

	pg = pagesize();
	fd = memfd_create("mremap", MFD_ALLOW_SEALING);
	ATF_REQUIRE(fd != -1);
	ATF_REQUIRE(ftruncate(fd, 2 * pg) == 0);

	/* A second mapping and a grown tail count as writable mappings. */
	p = mmap(NULL, 2 * pg, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	ATF_REQUIRE(p != MAP_FAILED);
	q = mremap(p, 0, 2 * pg, MAYMOVE);
	ATF_REQUIRE(q != MAP_FAILED);
	ATF_REQUIRE(munmap(p, 2 * pg) == 0);
	ATF_CHECK_ERRNO(EBUSY, fcntl(fd, F_ADD_SEALS, F_SEAL_WRITE) == -1);
	p = mremap(q, 2 * pg, 3 * pg, MAYMOVE);
	ATF_REQUIRE(p != MAP_FAILED);
	ATF_CHECK_ERRNO(EBUSY, fcntl(fd, F_ADD_SEALS, F_SEAL_WRITE) == -1);
	ATF_REQUIRE(munmap(p, 3 * pg) == 0);
	ATF_CHECK(fcntl(fd, F_ADD_SEALS, F_SEAL_WRITE) == 0);
	ATF_REQUIRE(close(fd) == 0);
}

ATF_TC(wired);
ATF_TC_HEAD(wired, tc)
{
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(wired, tc)
{
	struct kinfo_vmentry kve;
	struct rlimit rl;
	char *extra, *p, *q, *r;
	size_t pg;

	pg = pagesize();
	rl.rlim_cur = rl.rlim_max = 4 * pg;
	ATF_REQUIRE(setrlimit(RLIMIT_MEMLOCK, &rl) == 0);
	extra = map_anon(3 * pg, PROT_READ | PROT_WRITE, MAP_PRIVATE);
	p = map_anon(4 * pg, PROT_READ | PROT_WRITE, MAP_PRIVATE);
	fill(p, 4 * pg, 130);
	ATF_REQUIRE_MSG(mlock(p, 4 * pg) == 0, "mlock: %s", strerror(errno));
	ATF_CHECK_ERRNO(ENOMEM, mlock(extra, pg) == -1);

	/*
	 * The moved pages stay wired, and they count against
	 * RLIMIT_MEMLOCK as before the move.
	 */
	q = map_anon(4 * pg, PROT_NONE, MAP_PRIVATE);
	ATF_REQUIRE(mremap(p, 4 * pg, 4 * pg, FIXED, q) == q);
	ATF_CHECK(check(q, 4 * pg, 130));
	ATF_REQUIRE_EQ(1, entries(q, 4 * pg, &kve));
	ATF_CHECK((kve.kve_flags & KVME_FLAG_USER_WIRED) != 0);
	ATF_CHECK_ERRNO(ENOMEM, mlock(extra, pg) == -1);

	/* Growth past RLIMIT_MEMLOCK, then within it. */
	ATF_CHECK_ERRNO(EAGAIN,
	    mremap(q, 4 * pg, 5 * pg, MAYMOVE) == MAP_FAILED);
	rl.rlim_cur = rl.rlim_max = 8 * pg;
	ATF_REQUIRE(setrlimit(RLIMIT_MEMLOCK, &rl) == 0);
	r = mremap(q, 4 * pg, 6 * pg, MAYMOVE);
	ATF_REQUIRE_MSG(r != MAP_FAILED, "mremap: %s", strerror(errno));
	ATF_CHECK(check(r, 4 * pg, 130));
	ATF_CHECK(entries(r + 4 * pg, 2 * pg, &kve) >= 1 &&
	    (kve.kve_flags & KVME_FLAG_USER_WIRED) != 0);
	ATF_CHECK(mlock(extra, 2 * pg) == 0);
	ATF_CHECK_ERRNO(ENOMEM, mlock(extra + 2 * pg, pg) == -1);

	/* A shrink unwires the tail. */
	ATF_REQUIRE(mremap(r, 6 * pg, 3 * pg, 0) == r);
	ATF_CHECK(mlock(extra + 2 * pg, pg) == 0);
	ATF_CHECK(munlock(r, 3 * pg) == 0);
	ATF_CHECK(munlock(extra, 3 * pg) == 0);
}

ATF_TC_WITHOUT_HEAD(rlimit_vmem);
ATF_TC_BODY(rlimit_vmem, tc)
{
	struct kinfo_proc *kp;
	struct rlimit rl;
	char *p, *q, *s;
	size_t pg;

	pg = pagesize();
	p = map_anon(pg, PROT_READ | PROT_WRITE, MAP_PRIVATE);
	s = map_anon(pg, PROT_READ | PROT_WRITE, MAP_SHARED);
	fill(p, pg, 140);
	kp = kinfo_getproc(getpid());
	ATF_REQUIRE(kp != NULL);
	ATF_REQUIRE(getrlimit(RLIMIT_VMEM, &rl) == 0);
	rl.rlim_cur = kp->ki_size + 8 * pg;
	free(kp);
	ATF_REQUIRE(setrlimit(RLIMIT_VMEM, &rl) == 0);
	ATF_CHECK_ERRNO(ENOMEM,
	    mremap(p, pg, 64 * pg, MAYMOVE) == MAP_FAILED);
	ATF_CHECK_ERRNO(ENOMEM, mremap(s, 0, 64 * pg, MAYMOVE) == MAP_FAILED);
	q = mremap(p, pg, 2 * pg, MAYMOVE);
	ATF_REQUIRE_MSG(q != MAP_FAILED, "mremap: %s", strerror(errno));
	ATF_CHECK(check(q, pg, 140));
}

ATF_TC_WITHOUT_HEAD(fork_grow);
ATF_TC_BODY(fork_grow, tc)
{
	char *p;
	size_t pg;
	pid_t pid;
	int status;

	pg = pagesize();
	p = map_with_room(pg, 3 * pg);
	fill(p, pg, 150);
	pid = fork();
	ATF_REQUIRE(pid != -1);
	if (pid == 0) {
		/*
		 * The inherited entry is copy-on-write; the first growth
		 * adds a second entry, and the second growth spans both.
		 */
		if (mremap(p, pg, 2 * pg, 0) != p)
			_exit(1);
		fill(p + pg, pg, 151);
		if (mremap(p, 2 * pg, 4 * pg, 0) != p)
			_exit(2);
		if (!check(p, 2 * pg, 150) || !zero(p + 2 * pg, 2 * pg))
			_exit(3);
		fill(p, 4 * pg, 160);
		if (mremap(p, 4 * pg, pg, 0) != p || !check(p, pg, 160))
			_exit(4);
		_exit(0);
	}
	ATF_REQUIRE(waitpid(pid, &status, 0) == pid);
	ATF_CHECK(WIFEXITED(status));
	ATF_CHECK_EQ(0, WEXITSTATUS(status));
	ATF_CHECK(check(p, pg, 150));
	ATF_CHECK(unmapped(p + pg, 3 * pg));
}

static size_t
superpage_size(void)
{
	size_t ps[MAXPAGESIZES];
	int n;

	n = getpagesizes(ps, MAXPAGESIZES);
	return (n > 1 ? ps[1] : 0);
}

ATF_TC_WITHOUT_HEAD(largepage);
ATF_TC_BODY(largepage, tc)
{
	char *p, *q, *r;
	size_t lp;
	int fd;

	lp = superpage_size();
	if (lp == 0)
		atf_tc_skip("no large pages");
	fd = shm_create_largepage(SHM_ANON, O_RDWR, 1,
	    SHM_LARGEPAGE_ALLOC_DEFAULT, 0600);
	ATF_REQUIRE_MSG(fd != -1, "shm_create_largepage: %s",
	    strerror(errno));
	if (ftruncate(fd, 2 * lp) != 0)
		atf_tc_skip("ftruncate: %s", strerror(errno));
	p = mmap(NULL, lp, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	ATF_REQUIRE(p != MAP_FAILED);
	p[0] = 1;
	p[lp - 1] = 2;

	/* Sizes and addresses are multiples of the large page. */
	ATF_CHECK_ERRNO(EINVAL,
	    mremap(p, lp, lp + pagesize(), MAYMOVE) == MAP_FAILED);
	ATF_CHECK_ERRNO(EINVAL, mremap(p, lp / 2, lp, MAYMOVE) == MAP_FAILED);
	q = mremap(p, lp, 2 * lp, MAYMOVE);
	ATF_REQUIRE_MSG(q != MAP_FAILED, "mremap: %s", strerror(errno));
	ATF_CHECK(((uintptr_t)q & (lp - 1)) == 0);
	ATF_CHECK(q[0] == 1 && q[lp - 1] == 2);
	q[lp] = 3;
	r = mremap(q, 0, 2 * lp, MAYMOVE);
	ATF_REQUIRE_MSG(r != MAP_FAILED, "mremap: %s", strerror(errno));
	ATF_CHECK(((uintptr_t)r & (lp - 1)) == 0);
	ATF_CHECK(r[0] == 1 && r[lp] == 3);
	ATF_CHECK(mremap(q, 2 * lp, lp, 0) == q);
	ATF_REQUIRE(close(fd) == 0);
}

ATF_TC_WITHOUT_HEAD(superpage);
ATF_TC_BODY(superpage, tc)
{
	char *p, *q;
	size_t sp;

	sp = superpage_size();
	if (sp == 0)
		atf_tc_skip("no superpages");
	p = mmap(NULL, 2 * sp, PROT_READ | PROT_WRITE,
	    MAP_ANON | MAP_PRIVATE | MAP_ALIGNED_SUPER, -1, 0);
	ATF_REQUIRE(p != MAP_FAILED);
	fill(p, 2 * sp, 170);

	/* Block growth in place, so that the mapping moves. */
	ATF_REQUIRE(mmap(p + 2 * sp, pagesize(), PROT_NONE,
	    MAP_GUARD | MAP_FIXED | MAP_EXCL, -1, 0) != MAP_FAILED);
	q = mremap(p, 2 * sp, 4 * sp, MAYMOVE);
	ATF_REQUIRE_MSG(q != MAP_FAILED, "mremap: %s", strerror(errno));
	ATF_CHECK(q != p);

	/* The pages keep their superpage alignment. */
	ATF_CHECK(((uintptr_t)q & (sp - 1)) == 0);
	ATF_CHECK(check(q, 2 * sp, 170));
	fill(q, 4 * sp, 180);
	ATF_CHECK(check(q, 4 * sp, 180));
}

ATF_TC_WITHOUT_HEAD(capability_mode);
ATF_TC_BODY(capability_mode, tc)
{
	char *p, *q;
	size_t pg;
	pid_t pid;
	int status;

	pg = pagesize();
	p = map_anon(pg, PROT_READ | PROT_WRITE, MAP_PRIVATE);
	fill(p, pg, 190);
	pid = fork();
	ATF_REQUIRE(pid != -1);
	if (pid == 0) {
		if (cap_enter() != 0)
			_exit(1);
		q = mremap(p, pg, 4 * pg, MAYMOVE);
		_exit(q != MAP_FAILED && check(q, pg, 190) ? 0 : 2);
	}
	ATF_REQUIRE(waitpid(pid, &status, 0) == pid);
	ATF_CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
}

ATF_TC_WITHOUT_HEAD(fifth_argument);
ATF_TC_BODY(fifth_argument, tc)
{
	char *p, *q;
	size_t pg;

	/* Without MREMAP_FIXED, the kernel ignores the fifth argument. */
	pg = pagesize();
	p = map_anon(pg, PROT_READ | PROT_WRITE, MAP_PRIVATE);
	fill(p, pg, 200);
	q = (char *)(uintptr_t)__syscall(SYS_mremap, p, pg, pg, MAYMOVE,
	    (uintptr_t)0xdeadbeef1);
	ATF_CHECK(q == p);
	q = (char *)(uintptr_t)__syscall(SYS_mremap, p, pg, 64 * pg, MAYMOVE,
	    (uintptr_t)0xdeadbeef1);
	ATF_REQUIRE(q != MAP_FAILED);
	ATF_CHECK(check(q, pg, 200));
}

#define	STRESS_THREADS	4
#define	STRESS_SECONDS	5

static volatile bool stress_done;

static void *
stress_worker(void *arg)
{
	char *p, *q;
	size_t len, newlen, pg;
	unsigned int seed;
	int id, n;

	id = (int)(uintptr_t)arg;
	seed = id;
	pg = pagesize();
	len = pg;
	p = map_anon(len, PROT_READ | PROT_WRITE, MAP_PRIVATE);
	fill(p, len, id);
	for (n = 0; !stress_done; n++) {
		newlen = (1 + rand_r(&seed) % 16) * pg;
		switch (rand_r(&seed) % 4) {
		case 0:
			q = mremap(p, len, newlen, MAYMOVE);
			break;
		case 1:
			q = mremap(p, len, len, DONTUNMAP);
			if (q != MAP_FAILED && munmap(p, len) != 0)
				return ((void *)1);
			newlen = len;
			break;
		case 2:
			q = mremap(p, len, newlen, 0);
			if (q == MAP_FAILED && errno == ENOMEM) {
				q = p;
				newlen = len;
			}
			break;
		default:
			q = mremap(p, len, MIN(len, newlen), 0);
			newlen = MIN(len, newlen);
			break;
		}
		if (q == MAP_FAILED)
			return ((void *)2);
		if (!check(q, MIN(len, newlen), id + n))
			return ((void *)3);
		p = q;
		len = newlen;
		fill(p, len, id + n + 1);
	}
	return (NULL);
}

/* Change other mappings of the process while the workers run. */
static void *
stress_churn(void *arg __unused)
{
	char *p;
	size_t pg;

	pg = pagesize();
	while (!stress_done) {
		p = map_anon(8 * pg, PROT_READ | PROT_WRITE, MAP_PRIVATE);
		fill(p, 8 * pg, 1);
		(void)mprotect(p + pg, pg, PROT_READ);
		(void)madvise(p, 8 * pg, MADV_FREE);
		(void)munmap(p, 8 * pg);
	}
	return (NULL);
}

ATF_TC_WITHOUT_HEAD(threads);
ATF_TC_BODY(threads, tc)
{
	pthread_t churn, workers[STRESS_THREADS];
	void *res;
	size_t len;
	int check_all, check_old, i;
	bool restore;

	/* With root, check the whole map after each change. */
	check_all = 2;
	len = sizeof(check_old);
	restore = geteuid() == 0 && sysctlbyname("debug.vmmap_check",
	    &check_old, &len, &check_all, sizeof(check_all)) == 0;
	stress_done = false;
	for (i = 0; i < STRESS_THREADS; i++)
		ATF_REQUIRE(pthread_create(&workers[i], NULL, stress_worker,
		    (void *)(uintptr_t)(i * 37)) == 0);
	ATF_REQUIRE(pthread_create(&churn, NULL, stress_churn, NULL) == 0);
	sleep(STRESS_SECONDS);
	stress_done = true;
	ATF_REQUIRE(pthread_join(churn, NULL) == 0);
	for (i = 0; i < STRESS_THREADS; i++) {
		ATF_REQUIRE(pthread_join(workers[i], &res) == 0);
		ATF_CHECK_MSG(res == NULL, "worker %d failed: %p", i, res);
	}
	if (restore)
		(void)sysctlbyname("debug.vmmap_check", NULL, NULL, &check_old,
		    sizeof(check_old));
}

/*
 * Each step moves all pages but the first away.  The object that stays
 * behind keeps its swap charge, so the charge grows with each step.
 */
ATF_TC_WITH_CLEANUP(swap_limit);
ATF_TC_HEAD(swap_limit, tc)
{
	atf_tc_set_md_var(tc, "descr", "The move of a part obeys RLIMIT_SWAP");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "require.config", "allow_sysctl_side_effects");
	atf_tc_set_md_var(tc, "is.exclusive", "true");
}
ATF_TC_BODY(swap_limit, tc)
{
	struct rlimit rl;
	char *p, *q;
	FILE *fp;
	size_t i, len, n;
	pid_t pid;
	int new, old, status;

	n = 1024;
	len = sizeof(old);
	ATF_REQUIRE(sysctlbyname("vm.overcommit", &old, &len, NULL, 0) == 0);
	fp = fopen("overcommit", "w");
	ATF_REQUIRE(fp != NULL);
	ATF_REQUIRE(fprintf(fp, "%d\n", old) > 0);
	ATF_REQUIRE(fclose(fp) == 0);
	/* Obey RLIMIT_SWAP. */
	new = old | 2;
	ATF_REQUIRE(sysctlbyname("vm.overcommit", NULL, NULL, &new,
	    sizeof(new)) == 0);
	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		/* The kernel compares the limit with a number of pages. */
		rl.rlim_cur = rl.rlim_max = 8 * n;
		if (setrlimit(RLIMIT_SWAP, &rl) != 0 || setuid(TEST_UID) != 0)
			_exit(1);
		p = mmap(NULL, n * pagesize(), PROT_READ | PROT_WRITE,
		    MAP_ANON | MAP_PRIVATE, -1, 0);
		if (p == MAP_FAILED)
			_exit(2);
		for (i = 0; i < 100; i++) {
			n--;
			q = mmap(NULL, n * pagesize(), PROT_NONE, MAP_GUARD,
			    -1, 0);
			if (q == MAP_FAILED)
				_exit(3);
			if (mremap(p + pagesize(), n * pagesize(),
			    n * pagesize(), FIXED, q) == MAP_FAILED)
				_exit(errno == ENOMEM ? 0 : 4);
			p = q;
		}
		_exit(5);
	}
	ATF_REQUIRE(waitpid(pid, &status, 0) == pid);
	ATF_CHECK_MSG(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "child status %#x", status);
}
ATF_TC_CLEANUP(swap_limit, tc)
{
	FILE *fp;
	int old;

	fp = fopen("overcommit", "r");
	if (fp != NULL && fscanf(fp, "%d", &old) == 1)
		(void)sysctlbyname("vm.overcommit", NULL, NULL, &old,
		    sizeof(old));
}

ATF_TP_ADD_TCS(tp)
{
	ATF_TP_ADD_TC(tp, einval);
	ATF_TP_ADD_TC(tp, einval_entries);
	ATF_TP_ADD_TC(tp, efault);
	ATF_TP_ADD_TC(tp, enomem);
	ATF_TP_ADD_TC(tp, same_size);
	ATF_TP_ADD_TC(tp, shrink);
	ATF_TP_ADD_TC(tp, grow_in_place);
	ATF_TP_ADD_TC(tp, grow_move);
	ATF_TP_ADD_TC(tp, move_protection);
	ATF_TP_ADD_TC(tp, fixed);
	ATF_TP_ADD_TC(tp, dontunmap_private);
	ATF_TP_ADD_TC(tp, dontunmap_shared);
	ATF_TP_ADD_TC(tp, dontunmap_joined);
	ATF_TP_ADD_TC(tp, copy_shared_anon);
	ATF_TP_ADD_TC(tp, copy_neighbor);
	ATF_TP_ADD_TC(tp, copy_private_neighbor);
	ATF_TP_ADD_TC(tp, copy_past_end);
	ATF_TP_ADD_TC(tp, copy_parts);
	ATF_TP_ADD_TC(tp, copy_empty);
	ATF_TP_ADD_TC(tp, copy_shm);
	ATF_TP_ADD_TC(tp, file_shared);
	ATF_TP_ADD_TC(tp, file_private);
	ATF_TP_ADD_TC(tp, writecount_text);
	ATF_TP_ADD_TC(tp, writecount_seal);
	ATF_TP_ADD_TC(tp, wired);
	ATF_TP_ADD_TC(tp, rlimit_vmem);
	ATF_TP_ADD_TC(tp, swap_limit);
	ATF_TP_ADD_TC(tp, fork_grow);
	ATF_TP_ADD_TC(tp, largepage);
	ATF_TP_ADD_TC(tp, superpage);
	ATF_TP_ADD_TC(tp, capability_mode);
	ATF_TP_ADD_TC(tp, fifth_argument);
	ATF_TP_ADD_TC(tp, threads);
	return (atf_no_error());
}
