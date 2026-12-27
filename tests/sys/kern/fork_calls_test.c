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
 * Tests of the Linux parity system calls from a hostile user, with many
 * objects and under load.  The tests of the behavior of each call are in the
 * test program of that call.
 *
 * The load tests run for "seconds" (default 10) each.  The fuzz test prints
 * its seed.  A panic can lose that line, so choose the variable "seed" and
 * record it on another machine first.
 */

#include <sys/param.h>
#include <sys/capsicum.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/extattr.h>
#include <sys/ioprio.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <sys/thr.h>
#include <sys/wait.h>

#include <atf-c.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <pthread_np.h>
#include <sched.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

/* A user id that no other process of the test system has. */
#define	TEST_UID	61236

#define	NFDS		10000
#define	NTHREADS	500
#define	NLOAD		4
#define	FUZZ_CHILDREN	50
#define	FUZZ_CALLS	2000
#define	FUZZ_SECONDS	5

/* In a child: exit with 1 if the call does not fail with e. */
#define	CHILD_ERRNO(e, expr) do {					\
	errno = 0;							\
	if ((expr) != -1 || errno != (e)) {				\
		fprintf(stderr, "line %d: %s: errno %d, not %s\n",	\
		    __LINE__, #expr, errno, #e);			\
		_exit(1);						\
	}								\
} while (0)

static atomic_bool stop;
static pthread_barrier_t barrier;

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
drop_user(void)
{
	if (setgroups(0, NULL) != 0 || setgid(TEST_UID) != 0 ||
	    setuid(TEST_UID) != 0)
		_exit(2);
}

static void
run_load(const atf_tc_t *tc, void *(*fn)(void *))
{
	pthread_t threads[NLOAD];
	void *res;
	uintptr_t i;

	atomic_store(&stop, false);
	for (i = 0; i < NLOAD; i++)
		ATF_REQUIRE_EQ(0, pthread_create(&threads[i], NULL, fn,
		    (void *)i));
	sleep(atf_tc_get_config_var_as_long_wd(tc, "seconds", 10));
	atomic_store(&stop, true);
	for (i = 0; i < NLOAD; i++) {
		ATF_REQUIRE_EQ(0, pthread_join(threads[i], &res));
		ATF_CHECK_MSG(res == NULL, "thread %ju: %s", (uintmax_t)i,
		    (char *)res);
	}
}

/* A user must not change the threads of another user. */
ATF_TC(other_user);
ATF_TC_HEAD(other_user, tc)
{
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(other_user, tc)
{
	struct sched_attr attr;
	siginfo_t si;
	pid_t parent, pid;
	long tid;

	parent = getpid();
	ATF_REQUIRE(thr_self(&tid) == 0);
	ATF_REQUIRE(sched_getattr(0, &attr, sizeof(attr), 0) == 0);
	pid = fork();
	if (pid == 0) {
		drop_user();
		memset(&si, 0, sizeof(si));
		si.si_code = SI_QUEUE;
		si.si_pid = getpid();
		si.si_uid = TEST_UID;
		CHILD_ERRNO(EPERM, sched_setattr(tid, &attr, 0));
		CHILD_ERRNO(EPERM, ioprio_set(IOPRIO_WHO_PROCESS, tid,
		    IOPRIO_PRIO_VALUE(IOPRIO_CLASS_BE, 7)));
		CHILD_ERRNO(EPERM, thr_sigqueueinfo(parent, tid, SIGKILL,
		    &si));
		_exit(0);
	}
	wait_child(pid);
}

/* A process in capability mode must not reach other processes or paths. */
ATF_TC_WITHOUT_HEAD(capability_mode);
ATF_TC_BODY(capability_mode, tc)
{
	struct sched_attr attr;
	char buf[16];
	pid_t pid;
	long tid;

	if (feature_present("security_capability_mode") == 0)
		atf_tc_skip("needs capability mode");
	ATF_REQUIRE(thr_self(&tid) == 0);
	ATF_REQUIRE(sched_getattr(0, &attr, sizeof(attr), 0) == 0);
	pid = fork();
	if (pid == 0) {
		if (cap_enter() != 0)
			_exit(2);
		CHILD_ERRNO(ECAPMODE, sched_setattr(tid, &attr, 0));
		CHILD_ERRNO(ECAPMODE, sched_getattr(tid, &attr, sizeof(attr),
		    0));
		CHILD_ERRNO(ECAPMODE, pivot_root("/", "/"));
		CHILD_ERRNO(ECAPMODE, extattr_get_at(AT_FDCWD, "/etc/passwd",
		    0, EXTATTR_NAMESPACE_USER, "x", buf, sizeof(buf)));
		_exit(0);
	}
	wait_child(pid);
}

/* One epoll descriptor reports each of many descriptors one time. */
ATF_TC_WITHOUT_HEAD(epoll_many_fds);
ATF_TC_BODY(epoll_many_fds, tc)
{
	static struct epoll_event evs[1000];
	static int fds[NFDS];
	static char seen[NFDS];
	struct epoll_event ev;
	struct rlimit rl;
	int ep, i, n, total;

	ATF_REQUIRE(getrlimit(RLIMIT_NOFILE, &rl) == 0);
	rl.rlim_cur = rl.rlim_max;
	ATF_REQUIRE(setrlimit(RLIMIT_NOFILE, &rl) == 0);
	/* The kernel lowers the limit to kern.maxfilesperproc. */
	ATF_REQUIRE(getrlimit(RLIMIT_NOFILE, &rl) == 0);
	if (rl.rlim_cur < NFDS + 64)
		atf_tc_skip("needs %d descriptors", NFDS + 64);

	ATF_REQUIRE((ep = epoll_create1(EPOLL_CLOEXEC)) >= 0);
	for (i = 0; i < NFDS; i++) {
		ATF_REQUIRE((fds[i] = eventfd(1, EFD_CLOEXEC)) >= 0);
		ev.events = EPOLLIN | EPOLLONESHOT;
		ev.data.u32 = i;
		ATF_REQUIRE(epoll_ctl(ep, EPOLL_CTL_ADD, fds[i], &ev) == 0);
	}
	for (total = 0; total < NFDS; total += n) {
		n = epoll_wait(ep, evs, nitems(evs), 0);
		ATF_REQUIRE_MSG(n > 0, "%d events after %d", n, total);
		for (i = 0; i < n; i++) {
			ATF_REQUIRE(evs[i].data.u32 < NFDS);
			ATF_REQUIRE_EQ(0, seen[evs[i].data.u32]);
			seen[evs[i].data.u32] = 1;
		}
	}
	ATF_CHECK_EQ(0, epoll_wait(ep, evs, nitems(evs), 0));
	for (i = 0; i < NFDS; i++)
		ATF_REQUIRE(close(fds[i]) == 0);
	ATF_CHECK_EQ(0, epoll_wait(ep, evs, nitems(evs), 0));
	ATF_REQUIRE(close(ep) == 0);
}

static long tids[NTHREADS];

static void *
named_thread(void *arg)
{
	char name[MAXCOMLEN + 1];
	uintptr_t i;

	i = (uintptr_t)arg;
	snprintf(name, sizeof(name), "many-%ju", (uintmax_t)i);
	pthread_set_name_np(pthread_self(), name);
	(void)thr_self(&tids[i]);
	pthread_barrier_wait(&barrier);
	pthread_barrier_wait(&barrier);
	return (NULL);
}

/* The calls that take a thread id find each of many threads. */
ATF_TC_WITHOUT_HEAD(many_threads);
ATF_TC_BODY(many_threads, tc)
{
	char name[MAXCOMLEN + 1], want[MAXCOMLEN + 1];
	pthread_t threads[NTHREADS];
	struct sched_attr attr;
	uintptr_t i;

	ATF_REQUIRE_EQ(0, pthread_barrier_init(&barrier, NULL, NTHREADS + 1));
	for (i = 0; i < NTHREADS; i++)
		ATF_REQUIRE_EQ(0, pthread_create(&threads[i], NULL,
		    named_thread, (void *)i));
	pthread_barrier_wait(&barrier);
	for (i = 0; i < NTHREADS; i++) {
		snprintf(want, sizeof(want), "many-%ju", (uintmax_t)i);
		ATF_REQUIRE(thr_get_name(tids[i], name, sizeof(name)) == 0);
		ATF_CHECK_STREQ(want, name);
		ATF_CHECK(sched_getattr(tids[i], &attr, sizeof(attr), 0) == 0);
		ATF_CHECK(ioprio_get(IOPRIO_WHO_PROCESS, tids[i]) != -1);
	}
	pthread_barrier_wait(&barrier);
	for (i = 0; i < NTHREADS; i++)
		ATF_REQUIRE_EQ(0, pthread_join(threads[i], NULL));
}

/* Each thread changes the size of its own mapping and checks the data. */
static void *
mremap_thread(void *arg)
{
	size_t i, len, newlen, pgsz;
	uint8_t *p;
	u_int seed;

	seed = (uintptr_t)arg + 1;
	pgsz = getpagesize();
	len = pgsz;
	p = mmap(NULL, len, PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE,
	    -1, 0);
	if (p == MAP_FAILED)
		return ("mmap");
	p[0] = 1;
	while (!atomic_load(&stop)) {
		newlen = (rand_r(&seed) % 256 + 1) * pgsz;
		p = mremap(p, len, newlen, MREMAP_MAYMOVE);
		if (p == MAP_FAILED)
			return ("mremap");
		for (i = 0; i < MIN(len, newlen) / pgsz; i++)
			if (p[i * pgsz] != (uint8_t)(i + 1))
				return ("the data changed");
		for (; i < newlen / pgsz; i++) {
			if (p[i * pgsz] != 0)
				return ("a new page is not zero");
			p[i * pgsz] = i + 1;
		}
		len = newlen;
	}
	return (munmap(p, len) == 0 ? NULL : "munmap");
}

ATF_TC(mremap_load);
ATF_TC_HEAD(mremap_load, tc)
{
	atf_tc_set_md_var(tc, "timeout", "3600");
}
ATF_TC_BODY(mremap_load, tc)
{
	run_load(tc, mremap_thread);
}

static int load_ep;

/* Half of the threads change the set while the others wait on it. */
static void *
epoll_thread(void *arg)
{
	struct epoll_event ev, evs[16];
	int fd;

	while (!atomic_load(&stop)) {
		if ((uintptr_t)arg % 2 == 0) {
			if (epoll_wait(load_ep, evs, nitems(evs), 1) < 0)
				return ("epoll_wait");
			continue;
		}
		fd = eventfd(1, EFD_CLOEXEC);
		if (fd < 0)
			return ("eventfd");
		ev.events = EPOLLIN | EPOLLET;
		ev.data.fd = fd;
		if (epoll_ctl(load_ep, EPOLL_CTL_ADD, fd, &ev) != 0)
			return ("EPOLL_CTL_ADD");
		ev.events = EPOLLIN | EPOLLOUT;
		if (epoll_ctl(load_ep, EPOLL_CTL_MOD, fd, &ev) != 0)
			return ("EPOLL_CTL_MOD");
		if (fd % 2 == 0 &&
		    epoll_ctl(load_ep, EPOLL_CTL_DEL, fd, NULL) != 0)
			return ("EPOLL_CTL_DEL");
		close(fd);
	}
	return (NULL);
}

ATF_TC(epoll_load);
ATF_TC_HEAD(epoll_load, tc)
{
	atf_tc_set_md_var(tc, "timeout", "3600");
}
ATF_TC_BODY(epoll_load, tc)
{
	struct epoll_event ev;

	ATF_REQUIRE((load_ep = epoll_create1(EPOLL_CLOEXEC)) >= 0);
	run_load(tc, epoll_thread);
	ATF_CHECK_EQ(0, epoll_wait(load_ep, &ev, 1, 0));
	ATF_REQUIRE(close(load_ep) == 0);
}

static uintptr_t
fuzz_arg(void *page, int fd, long tid)
{
	switch (random() % 11) {
	case 0:
		return (0);
	case 1:
		return (-1);
	case 2:
		return ((uintptr_t)page);
	case 3:
		/* The end of the page: a structure continues past it. */
		return ((uintptr_t)page + getpagesize() - 4);
	case 4:
		/* An address of the kernel. */
		return (-(uintptr_t)getpagesize());
	case 5:
		return (fd);
	case 6:
		return (1UL << random() % 64);
	case 7:
		return ((u_long)random() << 32 | random());
	case 8:
		return (tid);
	default:
		return (random() % 64);
	}
}

static void
fuzz_child(u_int seed)
{
	static const int calls[] = {
		SYS_syncfs, SYS_thr_sigqueueinfo, SYS_thr_get_name,
		SYS_mname, SYS_mremap, SYS_epoll_ctl, SYS_epoll_pwait2,
		SYS_extattr_get_at, SYS_extattr_set_at, SYS_extattr_list_at,
		SYS_ioprio_get, SYS_ioprio_set, SYS_sched_setattr,
		SYS_sched_getattr, SYS_pivot_root
	};
	struct rlimit rl = { 0, 0 };
	uint32_t *page;
	uintptr_t a[8];
	long tid;
	int call, ep, i;
	u_int n;

	(void)setrlimit(RLIMIT_CORE, &rl);
	/* The child signals itself. */
	for (i = 1; i < NSIG; i++)
		(void)signal(i, SIG_IGN);
	if (thr_self(&tid) != 0)
		_exit(2);
	srandom(seed);
	page = mmap(NULL, 2 * getpagesize(), PROT_READ | PROT_WRITE,
	    MAP_ANON | MAP_PRIVATE, -1, 0);
	ep = epoll_create1(0);
	if (page == MAP_FAILED || ep < 0 || munmap((char *)page +
	    getpagesize(), getpagesize()) != 0)
		_exit(2);
	for (i = 0; i < FUZZ_CALLS; i++) {
		for (n = 0; n < 32; n++)
			page[n] = random() % 3 == 0 ? random() : random() % 64;
		for (n = 0; n < nitems(a); n++)
			a[n] = fuzz_arg(page, ep, tid);
		call = calls[random() % nitems(calls)];
		/* Do not signal another process or group. */
		if (call == SYS_thr_sigqueueinfo)
			a[0] = getpid();
		/* syscall(2) passes at most seven arguments on arm64. */
		if (call == SYS_extattr_set_at)
			(void)extattr_set_at(a[0], (char *)a[1], a[2], a[3],
			    (char *)a[4], (void *)a[5], a[6], a[7]);
		else
			(void)syscall(call, a[0], a[1], a[2], a[3], a[4],
			    a[5], a[6]);
	}
	_exit(0);
}

/*
 * Wait for a fuzz child.  A random epoll wait can block with all signals
 * masked, and a random signal can stop the child, so kill it after a while.
 */
static int
fuzz_wait(pid_t pid)
{
	pid_t p;
	int i, status;

	for (i = 0; i < FUZZ_SECONDS * 100; i++) {
		p = waitpid(pid, &status, WNOHANG);
		ATF_REQUIRE(p != -1);
		if (p == pid)
			return (status);
		usleep(10000);
	}
	ATF_REQUIRE(kill(pid, SIGKILL) == 0);
	ATF_REQUIRE(waitpid(pid, &status, 0) == pid);
	return (status);
}

/*
 * Random arguments must not panic the kernel, and the calls must still work
 * afterwards.  Run it on a kernel with INVARIANTS and WITNESS.
 */
ATF_TC(fuzz);
ATF_TC_HEAD(fuzz, tc)
{
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "timeout", "600");
}
ATF_TC_BODY(fuzz, tc)
{
	char name[MAXCOMLEN + 1];
	pid_t pid;
	long tid;
	u_int i, seed;
	int done, status;

	seed = atf_tc_get_config_var_as_long_wd(tc, "seed", arc4random() >> 1);
	printf("seed %u\n", seed);
	done = 0;
	for (i = 0; i < FUZZ_CHILDREN; i++) {
		ATF_REQUIRE((pid = fork()) >= 0);
		if (pid == 0) {
			drop_user();
			fuzz_child(seed + i);
		}
		status = fuzz_wait(pid);
		if (WIFEXITED(status) && WEXITSTATUS(status) == 0) {
			done++;
			continue;
		}
		/*
		 * The child can signal itself, and mremap(2) can take away
		 * its code or stack.
		 */
		ATF_REQUIRE_MSG(WIFSIGNALED(status), "child status %#x",
		    status);
	}
	printf("%d of %d children made all calls\n", done, FUZZ_CHILDREN);
	ATF_CHECK(done > 0);
	ATF_REQUIRE(thr_self(&tid) == 0);
	ATF_CHECK(thr_get_name(tid, name, sizeof(name)) == 0);
}

ATF_TP_ADD_TCS(tp)
{
	ATF_TP_ADD_TC(tp, other_user);
	ATF_TP_ADD_TC(tp, capability_mode);
	ATF_TP_ADD_TC(tp, epoll_many_fds);
	ATF_TP_ADD_TC(tp, many_threads);
	ATF_TP_ADD_TC(tp, mremap_load);
	ATF_TP_ADD_TC(tp, epoll_load);
	ATF_TP_ADD_TC(tp, fuzz);
	return (atf_no_error());
}
