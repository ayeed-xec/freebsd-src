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
 * The wait and wake operations of _umtx_op(2) on memory that the process
 * can only read.  A writer maps one page of a file or of a shm object
 * read-write; a reader maps the same page from a descriptor that is open
 * read-only.
 */

#include <sys/param.h>
#include <sys/mman.h>
#include <sys/sysctl.h>
#include <sys/umtx.h>
#include <sys/user.h>
#include <sys/wait.h>

#include <atf-c.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#define	WAIT_TIMEOUT_NS	(50 * 1000 * 1000)

/* Compare two error numbers; on a difference, show both. */
#define	REQUIRE_ERROR(got, want)					\
	ATF_REQUIRE_EQ_MSG((got), (want), "error %d (%s), not %d",	\
	    (got), strerror(got), (want))

struct views {
	volatile u_int	*rw;
	volatile u_int	*ro;
};

static void	check_wait_wake(volatile u_int *, volatile u_int *);
static void	map_fds(struct views *, int, int);
static void	map_file(struct views *);
static void	map_shm(struct views *);
static int	umtx_error(volatile void *, int, u_long);
static int	wait_timed(volatile void *, int, u_long, long);
static void	wait_for_sleep(pid_t);

static void
map_fds(struct views *v, int rwfd, int rofd)
{
	long page;
	void *p;

	page = sysconf(_SC_PAGESIZE);
	ATF_REQUIRE_EQ(ftruncate(rwfd, page), 0);
	p = mmap(NULL, page, PROT_READ | PROT_WRITE, MAP_SHARED, rwfd, 0);
	ATF_REQUIRE(p != MAP_FAILED);
	v->rw = p;
	p = mmap(NULL, page, PROT_READ, MAP_SHARED, rofd, 0);
	ATF_REQUIRE(p != MAP_FAILED);
	v->ro = p;
	ATF_REQUIRE_EQ(close(rofd), 0);
	ATF_REQUIRE_EQ(close(rwfd), 0);
}

static void
map_file(struct views *v)
{
	int rofd, rwfd;

	rwfd = open("page", O_RDWR | O_CREAT | O_EXCL, 0600);
	ATF_REQUIRE_MSG(rwfd >= 0, "open: %s", strerror(errno));
	rofd = open("page", O_RDONLY);
	ATF_REQUIRE_MSG(rofd >= 0, "open: %s", strerror(errno));
	map_fds(v, rwfd, rofd);
}

static void
map_shm(struct views *v)
{
	char name[64];
	int rofd, rwfd;

	snprintf(name, sizeof(name), "/umtx_ro_wait_test.%d", (int)getpid());
	rwfd = shm_open(name, O_RDWR | O_CREAT | O_EXCL, 0600);
	ATF_REQUIRE_MSG(rwfd >= 0, "shm_open: %s", strerror(errno));
	rofd = shm_open(name, O_RDONLY, 0);
	ATF_REQUIRE_MSG(rofd >= 0, "shm_open: %s", strerror(errno));
	ATF_REQUIRE_EQ(shm_unlink(name), 0);
	map_fds(v, rwfd, rofd);
}

/* Return 0 or the error of a request with no timeout. */
static int
umtx_error(volatile void *addr, int op, u_long val)
{
	if (_umtx_op(__DEVOLATILE(void *, addr), op, val, NULL, NULL) == 0)
		return (0);
	return (errno);
}

/* Return 0 or the error of a wait with a relative timeout. */
static int
wait_timed(volatile void *addr, int op, u_long val, long ns)
{
	struct _umtx_time ut;

	memset(&ut, 0, sizeof(ut));
	ut._timeout.tv_sec = ns / 1000000000;
	ut._timeout.tv_nsec = ns % 1000000000;
	ut._clockid = CLOCK_MONOTONIC;
	if (_umtx_op(__DEVOLATILE(void *, addr), op, val,
	    (void *)(uintptr_t)sizeof(ut), &ut) == 0)
		return (0);
	return (errno);
}

/* Wait until process pid sleeps in _umtx_op(2), or has exited. */
static void
wait_for_sleep(pid_t pid)
{
	struct kinfo_proc kp;
	size_t len;
	int i, mib[4];

	mib[0] = CTL_KERN;
	mib[1] = KERN_PROC;
	mib[2] = KERN_PROC_PID;
	mib[3] = pid;
	for (i = 0; i < 1000; i++) {
		len = sizeof(kp);
		ATF_REQUIRE_EQ(sysctl(mib, nitems(mib), &kp, &len, NULL, 0),
		    0);
		if (kp.ki_stat == SZOMB ||
		    (kp.ki_stat == SSLEEP && strcmp(kp.ki_wmesg, "uwait") == 0))
			return;
		usleep(10000);
	}
	atf_tc_fail("the child did not sleep in _umtx_op(2)");
}

/*
 * A child waits on wait_addr for a change of the word from 0.  The parent
 * waits until the child sleeps, then changes the word and wakes through
 * wake_addr.  The child exits with the error of its wait, or with 255 if
 * it sees another value.
 */
static void
check_wait_wake(volatile u_int *wait_addr, volatile u_int *wake_addr)
{
	pid_t pid;
	int code, error, status;

	*wake_addr = 0;
	pid = fork();
	ATF_REQUIRE_MSG(pid >= 0, "fork: %s", strerror(errno));
	if (pid == 0) {
		error = wait_timed(wait_addr, UMTX_OP_WAIT_UINT, 0,
		    10L * 1000000000);
		if (error != 0)
			_exit(error);
		_exit(*wait_addr == 1 ? 0 : 255);
	}
	wait_for_sleep(pid);
	*wake_addr = 1;
	error = umtx_error(wake_addr, UMTX_OP_WAKE, INT_MAX);
	REQUIRE_ERROR(error, 0);
	ATF_REQUIRE_EQ(waitpid(pid, &status, 0), pid);
	ATF_REQUIRE(WIFEXITED(status));
	code = WEXITSTATUS(status);
	ATF_REQUIRE_MSG(code != 255, "the child saw another value");
	REQUIRE_ERROR(code, 0);
}

ATF_TC_WITHOUT_HEAD(ro_wait_wake);
ATF_TC_BODY(ro_wait_wake, tc)
{
	struct views v;

	map_file(&v);
	check_wait_wake(v.ro, v.rw);
}

ATF_TC_WITHOUT_HEAD(ro_wait_timeout);
ATF_TC_BODY(ro_wait_timeout, tc)
{
	struct views v;
	int error;

	map_file(&v);
	error = wait_timed(v.ro, UMTX_OP_WAIT_UINT, 0, WAIT_TIMEOUT_NS);
	REQUIRE_ERROR(error, ETIMEDOUT);
}

ATF_TC_WITHOUT_HEAD(ro_wait_changed);
ATF_TC_BODY(ro_wait_changed, tc)
{
	struct views v;
	int error;

	map_file(&v);
	*v.rw = 7;
	error = umtx_error(v.ro, UMTX_OP_WAIT_UINT, 0);
	REQUIRE_ERROR(error, 0);
}

ATF_TC_WITHOUT_HEAD(ro_wait_long);
ATF_TC_BODY(ro_wait_long, tc)
{
	struct views v;
	int error;

	map_file(&v);
	error = wait_timed(v.ro, UMTX_OP_WAIT, 0, WAIT_TIMEOUT_NS);
	REQUIRE_ERROR(error, ETIMEDOUT);
}

ATF_TC_WITHOUT_HEAD(ro_wake);
ATF_TC_BODY(ro_wake, tc)
{
	struct views v;
	int error;

	map_file(&v);
	error = umtx_error(v.ro, UMTX_OP_WAKE, INT_MAX);
	REQUIRE_ERROR(error, 0);
}

ATF_TC_WITHOUT_HEAD(ro_shm);
ATF_TC_BODY(ro_shm, tc)
{
	struct views v;

	map_shm(&v);
	check_wait_wake(v.ro, v.rw);
}

ATF_TC_WITHOUT_HEAD(ro_private);
ATF_TC_BODY(ro_private, tc)
{
	struct views v;
	void *p;
	int error, fd;

	map_file(&v);
	fd = open("page", O_RDONLY);
	ATF_REQUIRE(fd >= 0);
	p = mmap(NULL, sysconf(_SC_PAGESIZE), PROT_READ, MAP_PRIVATE, fd, 0);
	ATF_REQUIRE(p != MAP_FAILED);
	error = wait_timed(p, UMTX_OP_WAIT_UINT, 0, WAIT_TIMEOUT_NS);
	REQUIRE_ERROR(error, ETIMEDOUT);
}

/*
 * The other operations keep the write lookup.  The mutex and semaphore
 * waits also write the word, so their EFAULT could come from that write.
 * A semaphore wake with no waiter and a lookup of a shared memory key only
 * read after the key lookup, so they show the key lookup itself.
 */
ATF_TC_WITHOUT_HEAD(ro_mutex_efault);
ATF_TC_BODY(ro_mutex_efault, tc)
{
	struct views v;
	struct umutex *m;
	struct _usem2 *sem;
	int error;

	map_file(&v);
	m = __DEVOLATILE(struct umutex *, v.rw);
	m->m_owner = 0x1234;
	m->m_flags = USYNC_PROCESS_SHARED;
	error = wait_timed(v.ro, UMTX_OP_MUTEX_WAIT, 0, WAIT_TIMEOUT_NS);
	REQUIRE_ERROR(error, EFAULT);
	sem = __DEVOLATILE(struct _usem2 *, v.rw);
	sem->_count = 0;
	sem->_flags = USYNC_PROCESS_SHARED;
	error = wait_timed(v.ro, UMTX_OP_SEM2_WAIT, 0, WAIT_TIMEOUT_NS);
	REQUIRE_ERROR(error, EFAULT);
	error = umtx_error(v.ro, UMTX_OP_SEM2_WAKE, 0);
	REQUIRE_ERROR(error, EFAULT);
	error = _umtx_op(NULL, UMTX_OP_SHM, UMTX_SHM_LOOKUP,
	    __DEVOLATILE(void *, v.ro), NULL) == -1 ? errno : 0;
	REQUIRE_ERROR(error, EFAULT);
}

/*
 * A private mapping that minherit(2) made shared still needs its copy, so
 * a shared key of it would change at the first write.
 */
ATF_TC_WITHOUT_HEAD(ro_needs_copy_efault);
ATF_TC_BODY(ro_needs_copy_efault, tc)
{
	struct views v;
	long page;
	void *p;
	int error, fd;

	map_file(&v);
	page = sysconf(_SC_PAGESIZE);
	fd = open("page", O_RDONLY);
	ATF_REQUIRE(fd >= 0);
	p = mmap(NULL, page, PROT_READ, MAP_PRIVATE, fd, 0);
	ATF_REQUIRE(p != MAP_FAILED);
	ATF_REQUIRE_EQ(minherit(p, page, INHERIT_SHARE), 0);
	error = wait_timed(p, UMTX_OP_WAIT_UINT, 0, WAIT_TIMEOUT_NS);
	REQUIRE_ERROR(error, EFAULT);
}

ATF_TC_WITHOUT_HEAD(none_efault);
ATF_TC_BODY(none_efault, tc)
{
	long page;
	void *p;
	int error;

	page = sysconf(_SC_PAGESIZE);
	p = mmap(NULL, page, PROT_NONE, MAP_ANON | MAP_SHARED, -1, 0);
	ATF_REQUIRE(p != MAP_FAILED);
	error = wait_timed(p, UMTX_OP_WAIT_UINT, 0, WAIT_TIMEOUT_NS);
	REQUIRE_ERROR(error, EFAULT);
	ATF_REQUIRE_EQ(munmap(p, page), 0);
	error = wait_timed(p, UMTX_OP_WAIT_UINT, 0, WAIT_TIMEOUT_NS);
	REQUIRE_ERROR(error, EFAULT);
}

/* Read-write mappings on both sides work as before. */
ATF_TC_WITHOUT_HEAD(rw_wait_wake);
ATF_TC_BODY(rw_wait_wake, tc)
{
	struct views v;

	map_file(&v);
	check_wait_wake(v.rw, v.rw);
}

ATF_TP_ADD_TCS(tp)
{
	ATF_TP_ADD_TC(tp, ro_wait_wake);
	ATF_TP_ADD_TC(tp, ro_wait_timeout);
	ATF_TP_ADD_TC(tp, ro_wait_changed);
	ATF_TP_ADD_TC(tp, ro_wait_long);
	ATF_TP_ADD_TC(tp, ro_wake);
	ATF_TP_ADD_TC(tp, ro_shm);
	ATF_TP_ADD_TC(tp, ro_private);
	ATF_TP_ADD_TC(tp, ro_mutex_efault);
	ATF_TP_ADD_TC(tp, ro_needs_copy_efault);
	ATF_TP_ADD_TC(tp, none_efault);
	ATF_TP_ADD_TC(tp, rw_wait_wake);

	return (atf_no_error());
}
