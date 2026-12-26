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
 * Count the calls of the mprotect(2) and O_APPEND checks with mac_test(4).
 * The counters are global, so each test makes N operations and checks bounds
 * that the traffic of other processes cannot reach.
 */

#include <sys/param.h>
#include <sys/mman.h>
#include <sys/sysctl.h>
#include <sys/wait.h>

#include <atf-c.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#define	N	1000

static u_int
counter(const char *name)
{
	char oid[128];
	size_t len;
	u_int v;

	snprintf(oid, sizeof(oid), "security.mac.test.counter.%s", name);
	len = sizeof(v);
	ATF_REQUIRE_MSG(sysctlbyname(oid, &v, &len, NULL, 0) == 0, "%s: %s",
	    oid, strerror(errno));
	return (v);
}

/*
 * Change the protection N times from low to high.  Only the steps that add
 * write or execute access count.
 */
static u_int
toggle(const char *name, void *p, size_t len, int low, int high)
{
	u_int before;
	int i;

	ATF_REQUIRE(mprotect(p, len, low) == 0);
	before = counter(name);
	for (i = 0; i < N; i++) {
		ATF_REQUIRE(mprotect(p, len, high) == 0);
		ATF_REQUIRE(mprotect(p, len, low) == 0);
	}
	return (counter(name) - before);
}

static int
open_file(size_t len)
{
	int fd;

	ATF_REQUIRE((fd = open("f", O_RDWR | O_CREAT, 0600)) >= 0);
	ATF_REQUIRE(ftruncate(fd, len) == 0);
	return (fd);
}

static void
check_once(u_int d)
{

	ATF_CHECK_MSG(d >= N && d < 2 * N, "the counter rose by %u", d);
}

static void
check_none(u_int d)
{

	ATF_CHECK_MSG(d < N, "the counter rose by %u", d);
}

ATF_TC_WITHOUT_HEAD(file);
ATF_TC_BODY(file, tc)
{
	static const char name[] = "vnode_check_mprotect";
	size_t len;
	void *p;
	int fd;

	len = getpagesize();
	fd = open_file(len);
	p = mmap(NULL, len, PROT_READ, MAP_SHARED, fd, 0);
	ATF_REQUIRE(p != MAP_FAILED);
	close(fd);
	check_once(toggle(name, p, len, PROT_READ, PROT_READ | PROT_WRITE));
	check_once(toggle(name, p, len, PROT_NONE, PROT_READ | PROT_EXEC));
	check_none(toggle(name, p, len, PROT_NONE, PROT_READ));
	check_none(toggle(name, p, len, PROT_READ | PROT_WRITE,
	    PROT_READ | PROT_WRITE));
}

/* The label of the object lives as long as a mapping. */
ATF_TC_WITHOUT_HEAD(shm);
ATF_TC_BODY(shm, tc)
{
	static const char name[] = "posixshm_check_mprotect";
	size_t len;
	void *p;
	int fd;

	len = getpagesize();
	ATF_REQUIRE((fd = shm_open(SHM_ANON, O_RDWR, 0600)) >= 0);
	ATF_REQUIRE(ftruncate(fd, len) == 0);
	p = mmap(NULL, len, PROT_READ, MAP_SHARED, fd, 0);
	ATF_REQUIRE(p != MAP_FAILED);
	close(fd);
	check_once(toggle(name, p, len, PROT_READ, PROT_READ | PROT_WRITE));
	check_once(toggle(name, p, len, PROT_READ, PROT_READ | PROT_EXEC));
	check_none(toggle(name, p, len, PROT_NONE, PROT_READ));
	ATF_REQUIRE(munmap(p, len) == 0);
}

ATF_TC_WITHOUT_HEAD(anon);
ATF_TC_BODY(anon, tc)
{
	static const char name[] = "proc_check_exec_anon";
	size_t len;
	u_int before;
	void *p;
	int i;

	len = getpagesize();
	p = mmap(NULL, len, PROT_READ | PROT_WRITE, MAP_ANON, -1, 0);
	ATF_REQUIRE(p != MAP_FAILED);
	memset(p, 1, len);
	check_once(toggle(name, p, len, PROT_READ | PROT_WRITE,
	    PROT_READ | PROT_EXEC));
	check_none(toggle(name, p, len, PROT_READ, PROT_READ | PROT_WRITE));

	before = counter(name);
	for (i = 0; i < N; i++) {
		p = mmap(NULL, len, PROT_READ | PROT_EXEC, MAP_ANON, -1, 0);
		ATF_REQUIRE(p != MAP_FAILED);
		ATF_REQUIRE(munmap(p, len) == 0);
	}
	check_once(counter(name) - before);

	/* The part of a stack that is not in use yet has its own access. */
	len = 64 * getpagesize();
	p = mmap(NULL, len, PROT_READ | PROT_WRITE, MAP_STACK, -1, 0);
	ATF_REQUIRE(p != MAP_FAILED);
	check_once(toggle(name, p, len, PROT_READ | PROT_WRITE,
	    PROT_READ | PROT_WRITE | PROT_EXEC));
	check_none(toggle(name, p, len, PROT_READ | PROT_EXEC,
	    PROT_READ | PROT_EXEC));
}

ATF_TC_WITHOUT_HEAD(setfl);
ATF_TC_BODY(setfl, tc)
{
	static const char name[] = "vnode_check_write";
	u_int before;
	int fd, i;

	fd = open_file(0);
	before = counter(name);
	for (i = 0; i < N; i++) {
		ATF_REQUIRE(fcntl(fd, F_SETFL, O_APPEND) == 0);
		ATF_REQUIRE(fcntl(fd, F_SETFL, O_APPEND | O_NONBLOCK) == 0);
		ATF_REQUIRE(fcntl(fd, F_SETFL, 0) == 0);
	}
	check_once(counter(name) - before);
	ATF_CHECK((fcntl(fd, F_GETFL) & O_APPEND) == 0);
}

/*
 * One thread changes the protection of a range with three kinds of memory
 * while others map, unmap and touch pages in the same address space.
 */
#define	NPAGE	16

static char *area;
static size_t pgsz;
static int race_fd;

static void *
map_loop(void *arg __unused)
{
	void *p;

	for (;;) {
		p = mmap(NULL, pgsz, PROT_READ | PROT_WRITE, MAP_ANON, -1, 0);
		if (p == MAP_FAILED)
			_exit(1);
		*(char *)p = 1;
		if (munmap(p, pgsz) != 0)
			_exit(2);
	}
}

static void *
replace_loop(void *arg __unused)
{

	for (;;) {
		if (mmap(area + pgsz, pgsz, PROT_READ, MAP_PRIVATE | MAP_FIXED,
		    race_fd, 0) == MAP_FAILED)
			_exit(3);
		if (mmap(area + 3 * pgsz, pgsz, PROT_READ, MAP_ANON | MAP_FIXED,
		    -1, 0) == MAP_FAILED)
			_exit(4);
	}
}

static void *
protect_loop(void *arg)
{

	for (;;) {
		if (mprotect(area, NPAGE * pgsz, PROT_READ | PROT_WRITE) != 0)
			_exit(5);
		if (mprotect(area, NPAGE * pgsz, PROT_READ | PROT_EXEC) != 0)
			_exit(6);
		++*(volatile u_int *)arg;
	}
}

ATF_TC(race);
ATF_TC_HEAD(race, tc)
{

	atf_tc_set_md_var(tc, "timeout", "60");
}
ATF_TC_BODY(race, tc)
{
	pthread_t td;
	volatile u_int *count;
	pid_t pid;
	int i, status;

	pgsz = getpagesize();
	race_fd = open_file(NPAGE * pgsz);
	count = mmap(NULL, pgsz, PROT_READ | PROT_WRITE, MAP_ANON | MAP_SHARED,
	    -1, 0);
	ATF_REQUIRE(count != MAP_FAILED);
	area = mmap(NULL, NPAGE * pgsz, PROT_READ, MAP_ANON, -1, 0);
	ATF_REQUIRE(area != MAP_FAILED);
	for (i = 0; i < NPAGE; i += 2)
		ATF_REQUIRE(mmap(area + i * pgsz, pgsz, PROT_READ,
		    (i % 4 == 0 ? MAP_SHARED : MAP_PRIVATE) | MAP_FIXED,
		    race_fd, i * pgsz) != MAP_FAILED);

	ATF_REQUIRE((pid = fork()) >= 0);
	if (pid == 0) {
		if (pthread_create(&td, NULL, map_loop, NULL) != 0 ||
		    pthread_create(&td, NULL, map_loop, NULL) != 0 ||
		    pthread_create(&td, NULL, replace_loop, NULL) != 0)
			_exit(7);
		protect_loop(__DEVOLATILE(void *, count));
	}
	sleep(10);
	ATF_REQUIRE(kill(pid, SIGKILL) == 0);
	ATF_REQUIRE(waitpid(pid, &status, 0) == pid);
	ATF_CHECK_MSG(WIFSIGNALED(status), "child status %#x", status);
	ATF_CHECK_MSG(*count > 0, "no change of the protection ended");
	printf("%u rounds\n", *count);
}

ATF_TP_ADD_TCS(tp)
{

	ATF_TP_ADD_TC(tp, file);
	ATF_TP_ADD_TC(tp, shm);
	ATF_TP_ADD_TC(tp, anon);
	ATF_TP_ADD_TC(tp, setfl);
	ATF_TP_ADD_TC(tp, race);
	return (atf_no_error());
}
