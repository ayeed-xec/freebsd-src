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
 * Freestanding helper for android_svc_test.  It does not use libc: a
 * marked binary must issue native calls through svc #1, so every native
 * call goes through native_syscall() (android_svc_helper.S).
 */

#include <sys/types.h>
#include <sys/extra_syscall.h>
#include <sys/signal.h>
#include <sys/fcntl.h>
#include <sys/time.h>
#include <sys/thr.h>
#include <sys/syscall.h>
#include <stdint.h>
#include <time.h>

/* Android arm64 numbers, as used by the kernel table. */
#define	ANDROID_SYS_openat	56
#define	ANDROID_SYS_close	57
#define	ANDROID_SYS_read	63
#define	ANDROID_SYS_write	64
#define	ANDROID_SYS_futex	98
#define	ANDROID_SYS_getpid	172
#define	ANDROID_SYS_gettid	178

#define	ANDROID_FUTEX_WAIT		0
#define	ANDROID_FUTEX_WAKE		1
#define	ANDROID_FUTEX_PRIVATE_FLAG	128

/* Linux arm64 open flags for Android openat. */
#define	ANDROID_O_RDONLY	000000000
#define	ANDROID_O_WRONLY	000000001
#define	ANDROID_O_RDWR		000000002
#define	ANDROID_O_CREAT		000000100
#define	ANDROID_O_EXCL		000000200
#define	ANDROID_O_TRUNC		000001000
#define	ANDROID_O_APPEND	000002000
#define	ANDROID_O_NONBLOCK	000004000
#define	ANDROID_O_DIRECTORY	000040000
#define	ANDROID_O_NOFOLLOW	000100000
#define	ANDROID_O_DIRECT	000200000
#define	ANDROID_O_LARGEFILE	000400000
#define	ANDROID_O_CLOEXEC	002000000

/* Linux errno values returned negated in x0. */
#define	A_ENOENT	2
#define	A_EINTR		4
#define	A_EBADF		9
#define	A_EAGAIN	11
#define	A_EFAULT	14
#define	A_EEXIST	17
#define	A_ENOTDIR	20
#define	A_EINVAL	22
#define	A_ENOSYS	38
#define	A_ELOOP		40
#define	A_ETIMEDOUT	110

#define	CLOCK_MONOTONIC_NATIVE	4

struct sres {
	long v;
	long c;
};

#include "android_svc_helper.h"

static int failures;

static inline void
store_rel(volatile long *p, long v)
{

	__asm__ __volatile__("stlr %0, [%1]" : : "r"(v), "r"(p) : "memory");
}

static inline long
load_acq(volatile long *p)
{
	long v;

	__asm__ __volatile__("ldar %0, [%1]" : "=r"(v) : "r"(p) : "memory");
	return (v);
}

/* Functions clang may synthesise calls to. */
#pragma clang optimize off
void *
memset(void *d, int c, size_t n)
{
	volatile unsigned char *p = d;

	while (n-- > 0)
		*p++ = (unsigned char)c;
	return (d);
}

void *
memcpy(void *d, const void *s, size_t n)
{
	volatile unsigned char *dp = d;
	const unsigned char *sp = s;

	while (n-- > 0)
		*dp++ = *sp++;
	return (d);
}

int
memcmp(const void *a, const void *b, size_t n)
{
	const unsigned char *ap = a, *bp = b;

	for (; n > 0; n--, ap++, bp++)
		if (*ap != *bp)
			return ((int)*ap - (int)*bp);
	return (0);
}

size_t
strlen(const char *s)
{
	size_t n = 0;

	while (s[n] != '\0')
		n++;
	return (n);
}
#pragma clang optimize on

static int
str_eq(const char *a, const char *b)
{
	while (*a != '\0' && *a == *b) {
		a++;
		b++;
	}
	return (*a == *b);
}

static char *
stpcpy_(char *d, const char *s)
{
	while (*s != '\0')
		*d++ = *s++;
	*d = '\0';
	return (d);
}

static char *
putdec_(char *d, long v)
{
	char tmp[24];
	int i = 0;
	unsigned long u;

	if (v < 0) {
		*d++ = '-';
		u = (unsigned long)(-(v + 1)) + 1;
	} else
		u = (unsigned long)v;
	do {
		tmp[i++] = '0' + (u % 10);
		u /= 10;
	} while (u != 0);
	while (i > 0)
		*d++ = tmp[--i];
	*d = '\0';
	return (d);
}

static void
emit(const char *s)
{
	long c, r;
	size_t n = strlen(s);

	while (n > 0) {
		r = native_syscall(SYS_write, 1, (long)s, n, 0, 0, 0, &c);
		if (c != 0 || r <= 0)
			return;
		s += r;
		n -= r;
	}
}

static void
print_dec(long v)
{
	char b[32];

	putdec_(b, v);
	emit(b);
}

static void
fail3(const char *what, struct sres r, long want)
{
	failures++;
	emit("CHECK_FAIL ");
	emit(what);
	emit(" got=");
	print_dec(r.v);
	emit(" carry=");
	print_dec(r.c);
	emit(" want=");
	print_dec(want);
	emit("\n");
}

static void
fail1(const char *what, long got, long want)
{
	failures++;
	emit("CHECK_FAIL ");
	emit(what);
	emit(" got=");
	print_dec(got);
	emit(" want=");
	print_dec(want);
	emit("\n");
}

static void
check_android(const char *what, struct sres r, long want)
{
	if (r.c != 0 || r.v != want)
		fail3(what, r, want);
}

static void
check_native_ok(const char *what, struct sres r)
{
	if (r.c != 0 || r.v < 0)
		fail3(what, r, 0);
}

static struct sres
n6(long num, long a0, long a1, long a2, long a3, long a4, long a5)
{
	struct sres r;

	r.v = native_syscall(num, a0, a1, a2, a3, a4, a5, &r.c);
	return (r);
}

static struct sres
a6(long num, long a0, long a1, long a2, long a3, long a4, long a5)
{
	struct sres r;

	r.v = android_syscall(num, a0, a1, a2, a3, a4, a5, &r.c);
	return (r);
}

static struct sres
npid(void)
{
	return (n6(SYS_getpid, 0, 0, 0, 0, 0, 0));
}

static struct sres
nppid(void)
{
	return (n6(SYS_getppid, 0, 0, 0, 0, 0, 0));
}

static struct sres
nthr_self(void)
{
	struct sres r;
	long tid;

	tid = -1;
	r = n6(SYS_thr_self, (long)&tid, 0, 0, 0, 0, 0);
	if (r.c == 0)
		r.v = tid;
	return (r);
}

static void
n_exit(long code)
{
	long c;

	native_syscall(SYS_exit, code, 0, 0, 0, 0, 0, &c);
	for (;;)
		;
}

static void
thr_exit_now(void)
{
	long c;

	native_syscall(SYS_thr_exit, 0, 0, 0, 0, 0, 0, &c);
	for (;;)
		;
}

static void
n_sleep_ms(long ms)
{
	struct timespec ts;
	long c;

	ts.tv_sec = ms / 1000;
	ts.tv_nsec = (ms % 1000) * 1000000;
	native_syscall(SYS_nanosleep, (long)&ts, 0, 0, 0, 0, 0, &c);
}

static long
now_ns(void)
{
	struct timespec ts;
	long c, r;

	r = native_syscall(SYS_clock_gettime, CLOCK_MONOTONIC_NATIVE,
	    (long)&ts, 0, 0, 0, 0, &c);
	if (c != 0 || r != 0)
		return (-1);
	return (ts.tv_sec * 1000000000L + ts.tv_nsec);
}

static long
n_fork(void)
{
	struct sres r;

	r = n6(SYS_fork, 0, 0, 0, 0, 0, 0);
	if (r.c != 0)
		return (-1);
	return (r.v);
}

static long
n_wait4(long pid, long *status)
{
	struct sres r;

	r = n6(SYS_wait4, pid, (long)status, 0, 0, 0, 0);
	if (r.c != 0)
		return (-1);
	return (r.v);
}

static long
n_pipe2(int fds[2])
{
	struct sres r;

	r = n6(SYS_pipe2, (long)fds, 0, 0, 0, 0, 0);
	if (r.c != 0)
		return (-r.v);
	return (r.v);
}

static long
n_kill(long pid, int sig)
{
	struct sres r;

	r = n6(SYS_kill, pid, sig, 0, 0, 0, 0);
	if (r.c != 0)
		return (-r.v);
	return (r.v);
}

static long
n_unlink(const char *path)
{
	struct sres r;

	r = n6(SYS_unlink, (long)path, 0, 0, 0, 0, 0);
	if (r.c != 0)
		return (-r.v);
	return (r.v);
}

static long
n_fcntl(int fd, int cmd, long arg)
{
	struct sres r;

	r = n6(SYS_fcntl, fd, cmd, arg, 0, 0, 0);
	if (r.c != 0)
		return (-r.v);
	return (r.v);
}

static int
n_sigaction(int sig, struct sigaction *sa)
{
	struct sres r;

	r = n6(SYS_sigaction, sig, (long)sa, 0, 0, 0, 0);
	if (r.c != 0)
		return ((int)r.v);
	return (0);
}

static volatile long sig_count;

static void
sig_handler(int sig)
{
	(void)sig;
	sig_count++;
}

/* Execute svc #1 in a child; it must die of SIGILL in an unmarked process. */
static void
check_svc1_sigill(void)
{
	long pid, status, w;

	pid = n_fork();
	if (pid == 0) {
		svc_imm1();
		n_exit(99);
	}
	if (pid < 0) {
		fail1("fork_for_svc1", pid, 0);
		return;
	}
	status = 0;
	w = n_wait4(pid, &status);
	if (w != pid) {
		fail1("wait_for_svc1", w, pid);
		return;
	}
	if ((status & 0x7f) != SIGILL)
		fail1("unmarked_svc1_status", status & 0x7f, SIGILL);
}

static void
check_signal_self(int flags)
{
	struct sigaction sa;
	long pid, r;

	memset(&sa, 0, sizeof(sa));
	sa.sa_handler = sig_handler;
	sa.sa_flags = flags;
	sig_count = 0;
	r = n_sigaction(SIGUSR1, &sa);
	if (r != 0) {
		fail1("sigaction", r, 0);
		return;
	}
	pid = npid().v;
	(void)n_kill(pid, SIGUSR1);
	n_sleep_ms(20);
	if (sig_count != 1)
		fail1("signal_handler_count", sig_count, 1);
}

static void
plain_checks(void)
{
	struct sres r;
	int fds[2];
	char buf[4];

	r = npid();
	check_native_ok("plain_getpid", r);
	r = nppid();
	check_native_ok("plain_getppid", r);
	r = nthr_self();
	check_native_ok("plain_thr_self", r);

	if (n_pipe2(fds) != 0) {
		fail1("plain_pipe2", -1, 0);
		return;
	}
	r = n6(SYS_write, fds[1], (long)"abc", 3, 0, 0, 0);
	check_native_ok("plain_write", r);
	r = n6(SYS_read, fds[0], (long)buf, 3, 0, 0, 0);
	if (r.c != 0 || r.v != 3 || buf[0] != 'a' || buf[2] != 'c')
		fail3("plain_read", r, 3);
	(void)n6(SYS_close, fds[0], 0, 0, 0, 0, 0);
	(void)n6(SYS_close, fds[1], 0, 0, 0, 0, 0);

	check_signal_self(0);
	check_svc1_sigill();
}

static void
mode_routing(void)
{
	struct sres p1, p2, pp, t1, t2;

	p1 = npid();
	check_native_ok("marked_native_getpid", p1);
	p2 = a6(ANDROID_SYS_getpid, 0, 0x1234, 0, 0, 0, 0);
	check_android("android_getpid", p2, p1.v);
	pp = nppid();
	check_native_ok("marked_native_getppid", pp);
	t1 = nthr_self();
	check_native_ok("marked_native_thr_self", t1);
	t2 = a6(ANDROID_SYS_gettid, 0, 0, 0, 0, 0, 0);
	check_android("android_gettid", t2, t1.v);
	check_native_ok("marked_native_ioprio_get",
	    n6(SYS_ioprio_get, 1, 0, 0, 0, 0, 0));

	check_android("android_native_number_20",
	    a6(20, 0, 0, 0, 0, 0, 0), -A_ENOSYS);
	check_android("android_native_number_1000",
	    a6(SYS_syncfs, -1, 0, 0, 0, 0, 0), -A_ENOSYS);
	check_android("android_unknown_9999",
	    a6(9999, 0, 0, 0, 0, 0, 0), -A_ENOSYS);
	check_android("android_number_0",
	    a6(0, 0, 0, 0, 0, 0, 0), -A_ENOSYS);
	check_android("android_number_1",
	    a6(1, 0, 0, 0, 0, 0, 0), -A_ENOSYS);
}

/* Open and close a path; return the native file status flags. */
static int
check_openat(const char *what, const char *path, long flags)
{
	struct sres r;
	int status;

	r = a6(ANDROID_SYS_openat, -100, (long)path, flags, 0, 0, 0);
	if (r.c != 0 || r.v < 0) {
		fail3(what, r, 0);
		return (0);
	}
	status = (int)n_fcntl((int)r.v, F_GETFL, 0);
	check_android(what, a6(ANDROID_SYS_close, r.v, 0, 0, 0, 0, 0), 0);
	return (status);
}

static void
mode_syscalls(void)
{
	char path[64], link[72], *q;
	struct sres r;
	int fds[2], fd, fd2, fds2[2];
	char buf[16];
	int status;

	if (n_pipe2(fds) != 0) {
		fail1("pipe2", -1, 0);
		return;
	}
	r = a6(ANDROID_SYS_write, fds[1], (long)"hello", 5, 0, 0, 0);
	check_android("android_write_pipe", r, 5);
	r = a6(ANDROID_SYS_read, fds[0], (long)buf, 5, 0, 0, 0);
	check_android("android_read_pipe", r, 5);
	if (memcmp(buf, "hello", 5) != 0)
		fail1("android_read_pipe_data", buf[0], 'h');

	/* FreeBSD pipe ends are read-write, so reading fds[1] would block. */
	check_android("android_read_bad_fd",
	    a6(ANDROID_SYS_read, 999, (long)buf, 1, 0, 0, 0), -A_EBADF);
	if (n6(SYS_write, fds[1], (long)"z", 1, 0, 0, 0).c != 0)
		fail1("refill_pipe", -1, 0);
	check_android("android_read_null_buf",
	    a6(ANDROID_SYS_read, fds[0], 0, 1, 0, 0, 0), -A_EFAULT);
	check_android("android_write_null_buf",
	    a6(ANDROID_SYS_write, fds[1], 0, 1, 0, 0, 0), -A_EFAULT);
	check_android("android_read_huge_count",
	    a6(ANDROID_SYS_read, fds[0], (long)buf, -1, 0, 0, 0), -A_EINVAL);
	check_android("android_write_zero",
	    a6(ANDROID_SYS_write, fds[1], (long)buf, 0, 0, 0, 0), 0);

	r = a6(ANDROID_SYS_close, fds[0], 0, 0, 0, 0, 0);
	check_android("android_close", r, 0);
	check_android("android_close_twice",
	    a6(ANDROID_SYS_close, fds[0], 0, 0, 0, 0, 0), -A_EBADF);
	check_android("android_read_closed",
	    a6(ANDROID_SYS_read, fds[0], (long)buf, 1, 0, 0, 0), -A_EBADF);
	(void)n6(SYS_close, fds[1], 0, 0, 0, 0, 0);

	/* Non-blocking pipe made with native pipe2 then read via Android. */
	r = n6(SYS_pipe2, (long)fds2, O_NONBLOCK, 0, 0, 0, 0);
	if (r.c != 0) {
		fail3("pipe2_nb", r, 0);
		return;
	}
	check_android("android_read_nonblock_eagain",
	    a6(ANDROID_SYS_read, fds2[0], (long)buf, 1, 0, 0, 0), -A_EAGAIN);
	(void)n6(SYS_close, fds2[0], 0, 0, 0, 0, 0);
	(void)n6(SYS_close, fds2[1], 0, 0, 0, 0, 0);

	/* openat/close with flag conversion. */
	q = stpcpy_(path, "/tmp/a1svc-");
	q = putdec_(q, npid().v);
	stpcpy_(q, ".dat");
	(void)n_unlink(path);

	r = a6(ANDROID_SYS_openat, -100, (long)path,
	    ANDROID_O_CREAT | ANDROID_O_RDWR | ANDROID_O_TRUNC, 0644, 0, 0);
	if (r.c != 0 || r.v < 0) {
		fail3("android_openat_create", r, 0);
		return;
	}
	fd = (int)r.v;
	r = a6(ANDROID_SYS_write, fd, (long)"abc", 3, 0, 0, 0);
	check_android("android_write_file", r, 3);
	check_android("android_close_file",
	    a6(ANDROID_SYS_close, fd, 0, 0, 0, 0, 0), 0);

	r = a6(ANDROID_SYS_openat, -100, (long)path, ANDROID_O_RDONLY, 0, 0, 0);
	if (r.c != 0 || r.v < 0) {
		fail3("android_openat_read", r, 0);
		return;
	}
	fd = (int)r.v;
	r = a6(ANDROID_SYS_read, fd, (long)buf, 3, 0, 0, 0);
	check_android("android_read_file", r, 3);
	if (buf[0] != 'a' || buf[1] != 'b' || buf[2] != 'c')
		fail1("android_read_file_data", buf[0], 'a');
	(void)a6(ANDROID_SYS_close, fd, 0, 0, 0, 0, 0);

	r = a6(ANDROID_SYS_openat, -100, (long)path,
	    ANDROID_O_WRONLY | ANDROID_O_APPEND, 0, 0, 0);
	if (r.c != 0 || r.v < 0) {
		fail3("android_openat_append", r, 0);
		return;
	}
	fd = (int)r.v;
	check_android("android_write_append",
	    a6(ANDROID_SYS_write, fd, (long)"def", 3, 0, 0, 0), 3);
	(void)a6(ANDROID_SYS_close, fd, 0, 0, 0, 0, 0);
	r = a6(ANDROID_SYS_openat, -100, (long)path, ANDROID_O_RDONLY, 0, 0, 0);
	fd = (int)r.v;
	memset(buf, 0, sizeof(buf));
	r = a6(ANDROID_SYS_read, fd, (long)buf, 6, 0, 0, 0);
	check_android("android_read_append", r, 6);
	if (memcmp(buf, "abcdef", 6) != 0)
		fail1("android_append_data", buf[3], 'd');
	(void)a6(ANDROID_SYS_close, fd, 0, 0, 0, 0, 0);

	r = a6(ANDROID_SYS_openat, -100, (long)path,
	    ANDROID_O_WRONLY | ANDROID_O_TRUNC, 0, 0, 0);
	fd = (int)r.v;
	check_android("android_write_trunc",
	    a6(ANDROID_SYS_write, fd, (long)"x", 1, 0, 0, 0), 1);
	(void)a6(ANDROID_SYS_close, fd, 0, 0, 0, 0, 0);
	r = a6(ANDROID_SYS_openat, -100, (long)path, ANDROID_O_RDONLY, 0, 0, 0);
	fd = (int)r.v;
	r = a6(ANDROID_SYS_read, fd, (long)buf, 4, 0, 0, 0);
	check_android("android_read_trunc", r, 1);
	(void)a6(ANDROID_SYS_close, fd, 0, 0, 0, 0, 0);

	check_android("android_openat_excl",
	    a6(ANDROID_SYS_openat, -100, (long)path,
	    ANDROID_O_CREAT | ANDROID_O_EXCL | ANDROID_O_RDWR, 0644, 0, 0),
	    -A_EEXIST);
	check_android("android_openat_enoent",
	    a6(ANDROID_SYS_openat, -100, (long)"/tmp/a1svc-missing-file",
	    ANDROID_O_RDONLY, 0, 0, 0), -A_ENOENT);
	check_android("android_openat_null_path",
	    a6(ANDROID_SYS_openat, -100, 0, ANDROID_O_RDONLY, 0, 0, 0),
	    -A_EFAULT);
	check_android("android_openat_bad_dirfd",
	    a6(ANDROID_SYS_openat, 12345, (long)"a1svc-rel", ANDROID_O_RDONLY,
	    0, 0, 0), -A_EBADF);
	check_android("android_openat_directory_on_file",
	    a6(ANDROID_SYS_openat, -100, (long)path,
	    ANDROID_O_RDONLY | ANDROID_O_DIRECTORY, 0, 0, 0), -A_ENOTDIR);
	check_openat("android_openat_directory", "/tmp", ANDROID_O_DIRECTORY);

	stpcpy_(stpcpy_(link, path), ".lnk");
	(void)n_unlink(link);
	check_native_ok("symlink",
	    n6(SYS_symlink, (long)path, (long)link, 0, 0, 0, 0));
	check_android("android_openat_nofollow",
	    a6(ANDROID_SYS_openat, -100, (long)link,
	    ANDROID_O_RDONLY | ANDROID_O_NOFOLLOW, 0, 0, 0), -A_ELOOP);
	check_openat("android_openat_largefile", link, ANDROID_O_LARGEFILE);
	status = check_openat("android_openat_direct", path, ANDROID_O_DIRECT);
	if ((status & O_DIRECT) == 0)
		fail1("android_openat_direct_flag", status, O_DIRECT);
	(void)n_unlink(link);

	r = a6(ANDROID_SYS_openat, -100, (long)path,
	    ANDROID_O_RDONLY | ANDROID_O_CLOEXEC, 0, 0, 0);
	if (r.c != 0 || r.v < 0) {
		fail3("android_openat_cloexec", r, 0);
		return;
	}
	fd2 = (int)r.v;
	status = (int)n_fcntl(fd2, F_GETFD, 0);
	if ((status & FD_CLOEXEC) == 0)
		fail1("android_openat_cloexec_flag", status, FD_CLOEXEC);
	(void)a6(ANDROID_SYS_close, fd2, 0, 0, 0, 0, 0);

	(void)n_unlink(path);
}

static volatile uint32_t fut_word;
static volatile long fut_done;
static volatile long fut_errors;

static void
futex_waiter(void *arg)
{
	long op = (long)arg;
	struct sres r;

	r = a6(ANDROID_SYS_futex, (long)&fut_word, op, 0, 0, 0, 0);
	if (r.c != 0 || r.v != 0)
		fut_errors++;
	store_rel(&fut_done, 1);
	thr_exit_now();
}

static char fut_stacka[65536] __attribute__((aligned(16)));
static char fut_stackb[65536] __attribute__((aligned(16)));

static long
spawn_thread(void (*fn)(void *), void *arg, char *stack, size_t size)
{
	struct thr_param tp;

	memset(&tp, 0, sizeof(tp));
	tp.start_func = fn;
	tp.arg = arg;
	tp.stack_base = stack;
	tp.stack_size = size;
	return (n6(SYS_thr_new, (long)&tp, sizeof(tp), 0, 0, 0, 0).c);
}

static void
wait_flag(volatile long *flag, long ms)
{
	long i;

	for (i = 0; i < ms; i++) {
		if (load_acq(flag) != 0)
			return;
		n_sleep_ms(1);
	}
}

static void
mode_futex(void)
{
	struct sres r;
	struct timespec ts;
	long t0, t1;

	fut_word = 0;
	fut_errors = 0;
	fut_done = 0;

	check_android("futex_wait_mismatch",
	    a6(ANDROID_SYS_futex, (long)&fut_word, ANDROID_FUTEX_WAIT, 1, 0,
	    0, 0),
	    -A_EAGAIN);
	check_android("futex_wake_no_waiters",
	    a6(ANDROID_SYS_futex, (long)&fut_word, ANDROID_FUTEX_WAKE, 1, 0,
	    0, 0),
	    0);
	check_android("futex_wake_zero",
	    a6(ANDROID_SYS_futex, (long)&fut_word, ANDROID_FUTEX_WAKE, 0, 0,
	    0, 0),
	    0);
	check_android("futex_wake_negative",
	    a6(ANDROID_SYS_futex, (long)&fut_word, ANDROID_FUTEX_WAKE, -1, 0,
	    0, 0),
	    -A_EINVAL);
	check_android("futex_unaligned",
	    a6(ANDROID_SYS_futex, (long)&fut_word + 1, ANDROID_FUTEX_WAKE, 1,
	    0, 0, 0),
	    -A_EINVAL);
	check_android("futex_bad_op",
	    a6(ANDROID_SYS_futex, (long)&fut_word, 99, 0, 0, 0, 0), -A_ENOSYS);
	check_android("futex_bad_timeout_ptr",
	    a6(ANDROID_SYS_futex, (long)&fut_word,
	    ANDROID_FUTEX_WAIT | ANDROID_FUTEX_PRIVATE_FLAG, 0, 0x1, 0, 0),
	    -A_EFAULT);

	ts.tv_sec = 0;
	ts.tv_nsec = 20 * 1000000;
	t0 = now_ns();
	check_android("futex_wait_timeout",
	    a6(ANDROID_SYS_futex, (long)&fut_word,
	    ANDROID_FUTEX_WAIT | ANDROID_FUTEX_PRIVATE_FLAG, 0, (long)&ts,
	    0, 0), -A_ETIMEDOUT);
	t1 = now_ns();
	if (t0 < 0 || t1 - t0 < ts.tv_nsec)
		fail1("futex_timeout_clock", t1, t0);

	ts.tv_sec = 0;
	ts.tv_nsec = -1;
	check_android("futex_bad_timespec",
	    a6(ANDROID_SYS_futex, (long)&fut_word,
	    ANDROID_FUTEX_WAIT | ANDROID_FUTEX_PRIVATE_FLAG, 0, (long)&ts,
	    0, 0), -A_EINVAL);

	/* Private wait and wake. */
	fut_word = 0;
	fut_done = 0;
	fut_errors = 0;
	if (spawn_thread(futex_waiter,
	    (void *)(long)(ANDROID_FUTEX_WAIT | ANDROID_FUTEX_PRIVATE_FLAG),
	    fut_stacka, sizeof(fut_stacka)) != 0) {
		fail1("futex_spawn_private", 1, 0);
		return;
	}
	n_sleep_ms(100);
	r = a6(ANDROID_SYS_futex, (long)&fut_word,
	    ANDROID_FUTEX_WAKE | ANDROID_FUTEX_PRIVATE_FLAG, 0, 0, 0, 0);
	check_android("futex_wake_zero_waiter", r, 0);
	if (fut_done != 0)
		fail1("futex_zero_woke_waiter", fut_done, 0);
	r = a6(ANDROID_SYS_futex, (long)&fut_word,
	    ANDROID_FUTEX_WAKE | ANDROID_FUTEX_PRIVATE_FLAG, 1, 0, 0, 0);
	check_android("futex_wake_private", r, 1);
	wait_flag(&fut_done, 2000);
	if (fut_done == 0)
		fail1("futex_private_not_woken", fut_done, 1);
	if (fut_errors != 0)
		fail1("futex_private_waiter_errors", fut_errors, 0);

	/* Shared wait and wake. */
	fut_word = 0;
	fut_done = 0;
	fut_errors = 0;
	if (spawn_thread(futex_waiter,
	    (void *)(long)ANDROID_FUTEX_WAIT, fut_stackb,
	    sizeof(fut_stackb)) != 0) {
		fail1("futex_spawn_shared", 1, 0);
		return;
	}
	n_sleep_ms(100);
	r = a6(ANDROID_SYS_futex, (long)&fut_word, ANDROID_FUTEX_WAKE, 1, 0,
	    0, 0);
	check_android("futex_wake_shared", r, 1);
	wait_flag(&fut_done, 2000);
	if (fut_done == 0)
		fail1("futex_shared_not_woken", fut_done, 1);
	if (fut_errors != 0)
		fail1("futex_shared_waiter_errors", fut_errors, 0);
}

static volatile long sig_ready;
static volatile long sig_target_tid;
static char sig_stack[5][65536] __attribute__((aligned(16)));

static void
kill_after_ms(void *arg)
{
	long ms = (long)arg;

	store_rel(&sig_ready, 1);
	n_sleep_ms(ms);
	(void)n6(SYS_thr_kill, sig_target_tid, SIGUSR1, 0, 0, 0, 0);
	thr_exit_now();
}

/* Send the signal, then complete the read or the futex wait. */
static void
kill_then_complete(void *arg)
{
	long fd = (long)arg;

	store_rel(&sig_ready, 1);
	n_sleep_ms(100);
	(void)n6(SYS_thr_kill, sig_target_tid, SIGUSR1, 0, 0, 0, 0);
	n_sleep_ms(100);
	if (fd >= 0)
		(void)n6(SYS_write, fd, (long)"r", 1, 0, 0, 0);
	else
		(void)a6(ANDROID_SYS_futex, (long)&fut_word,
		    ANDROID_FUTEX_WAKE, 1, 0, 0, 0);
	thr_exit_now();
}

static void
check_interrupt(const char *what, int flags, void (*fn)(void *), long arg,
    char *stack, const long call[5], long want)
{
	struct sigaction sa;

	memset(&sa, 0, sizeof(sa));
	sa.sa_handler = sig_handler;
	sa.sa_flags = flags;
	sig_ready = 0;
	sig_count = 0;
	if (n_sigaction(SIGUSR1, &sa) != 0 ||
	    spawn_thread(fn, (void *)arg, stack, sizeof(sig_stack[0])) != 0) {
		fail1(what, 1, 0);
		return;
	}
	wait_flag(&sig_ready, 2000);
	check_android(what,
	    a6(call[0], call[1], call[2], call[3], call[4], 0, 0), want);
	if (sig_count != 1)
		fail1(what, sig_count, 1);
}

static void
mode_signal(void)
{
	struct timespec ts;
	long futex_call[5], read_call[5];
	int fds[2];
	char ch;

	if (n_pipe2(fds) != 0) {
		fail1("signal_pipe2", -1, 0);
		return;
	}
	sig_target_tid = nthr_self().v;
	read_call[0] = ANDROID_SYS_read;
	read_call[1] = fds[0];
	read_call[2] = (long)&ch;
	read_call[3] = 1;
	read_call[4] = 0;
	fut_word = 0;
	futex_call[0] = ANDROID_SYS_futex;
	futex_call[1] = (long)&fut_word;
	futex_call[2] = ANDROID_FUTEX_WAIT;
	futex_call[3] = 0;
	futex_call[4] = 0;

	check_interrupt("read_interrupted", 0, kill_after_ms, 100,
	    sig_stack[0], read_call, -A_EINTR);
	ch = 0;
	check_interrupt("read_restarted", SA_RESTART, kill_then_complete,
	    fds[1], sig_stack[1], read_call, 1);
	if (ch != 'r')
		fail1("read_restarted_data", ch, 'r');
	check_interrupt("futex_interrupted", 0, kill_after_ms, 100,
	    sig_stack[2], futex_call, -A_EINTR);
	check_interrupt("futex_restarted", SA_RESTART, kill_then_complete, -1,
	    sig_stack[3], futex_call, 0);
	/* The end time of this timeout does not fit in a timespec. */
	ts.tv_sec = INT64_MAX;
	ts.tv_nsec = 0;
	futex_call[4] = (long)&ts;
	check_interrupt("futex_timed_interrupted", SA_RESTART, kill_after_ms,
	    100, sig_stack[4], futex_call, -A_EINTR);

	(void)a6(ANDROID_SYS_close, fds[0], 0, 0, 0, 0, 0);
	(void)n6(SYS_close, fds[1], 0, 0, 0, 0, 0);
}

static char mix_stack[2][262144] __attribute__((aligned(16)));
static int mix_pipes[2][2];
static volatile long mix_done[2];
static volatile long mix_errors[2];
static volatile long mix_iters[2];

static void
mixed_worker(void *arg)
{
	long idx = (long)arg;
	long end, now, iters = 0, errors = 0;
	uint32_t out, in;
	struct sres r;
	struct sres p, pp, ts;
	uint32_t v;

	end = now_ns() + 60L * 1000000000L;
	p = npid();
	pp = nppid();
	ts = nthr_self();
	if (p.c != 0 || pp.c != 0 || ts.c != 0) {
		store_rel(&mix_errors[idx], 1);
		store_rel(&mix_done[idx], 1);
		thr_exit_now();
	}
	while ((now = now_ns()) >= 0 && now < end) {
		r = a6(ANDROID_SYS_getpid, 0, 0, 0, 0, 0, 0);
		if (r.c != 0 || r.v != p.v)
			errors++;
		r = a6(ANDROID_SYS_gettid, 0, 0, 0, 0, 0, 0);
		if (r.c != 0 || r.v != ts.v)
			errors++;
		if (npid().v != p.v || nppid().v != pp.v ||
		    nthr_self().v != ts.v)
			errors++;
		v = (uint32_t)(iters ^ ((uint32_t)idx << 24) ^
		    (uint32_t)p.v);
		out = v;
		r = a6(ANDROID_SYS_write, mix_pipes[idx][1], (long)&out, 4, 0,
		    0, 0);
		if (r.c != 0 || r.v != 4)
			errors++;
		in = 0;
		r = a6(ANDROID_SYS_read, mix_pipes[idx][0], (long)&in, 4, 0,
		    0, 0);
		if (r.c != 0 || r.v != 4 || in != v)
			errors++;
		r = n6(SYS_write, mix_pipes[idx][1], (long)&out, 4, 0, 0, 0);
		if (r.c != 0 || r.v != 4)
			errors++;
		in = 0;
		r = n6(SYS_read, mix_pipes[idx][0], (long)&in, 4, 0, 0, 0);
		if (r.c != 0 || r.v != 4 || in != v)
			errors++;
		if ((iters & 127) == 0) {
			r = a6(ANDROID_SYS_futex, (long)&v,
			    ANDROID_FUTEX_WAIT | ANDROID_FUTEX_PRIVATE_FLAG,
			    0xdeadbeef, 0, 0, 0);
			if (r.c != 0 || r.v != -A_EAGAIN)
				errors++;
		}
		iters++;
		if (errors != 0)
			break;
	}
	store_rel(&mix_iters[idx], iters);
	store_rel(&mix_errors[idx], errors);
	store_rel(&mix_done[idx], 1);
	thr_exit_now();
}

static void
mode_mixed(void)
{
	long i;

	for (i = 0; i < 2; i++) {
		if (n_pipe2(mix_pipes[i]) != 0) {
			fail1("mixed_pipe2", i, 0);
			return;
		}
		mix_done[i] = 0;
		mix_errors[i] = 0;
		mix_iters[i] = 0;
		if (spawn_thread(mixed_worker, (void *)i, mix_stack[i],
		    sizeof(mix_stack[i])) != 0) {
			fail1("mixed_spawn", i, 0);
			return;
		}
	}
	for (i = 0; i < 2; i++)
		wait_flag(&mix_done[i], 120000);
	for (i = 0; i < 2; i++) {
		if (mix_done[i] == 0)
			fail1("mixed_thread_not_done", i, 1);
		if (mix_errors[i] != 0)
			fail1("mixed_thread_errors", mix_errors[i], 0);
		if (mix_iters[i] <= 0)
			fail1("mixed_thread_iters", mix_iters[i], 1);
	}
	emit("MIXED_ITERS ");
	print_dec(mix_iters[0]);
	emit(" ");
	print_dec(mix_iters[1]);
	emit("\n");
}

static long
bench_one(int which, long n)
{
	long i, t0, t1, c, r;

	t0 = now_ns();
	switch (which) {
	case 0:
		for (i = 0; i < n; i++)
			r = native_syscall(SYS_getpid, 0, 0, 0, 0, 0, 0, &c);
		break;
	case 1:
		for (i = 0; i < n; i++)
			r = android_syscall(ANDROID_SYS_getpid, 0, 0, 0, 0, 0,
			    0, &c);
		break;
	default:
		for (i = 0; i < n; i++)
			r = native_syscall(SYS_getppid, 0, 0, 0, 0, 0, 0, &c);
		break;
	}
	t1 = now_ns();
	(void)r;
	(void)c;
	return (t1 - t0);
}

static void
mode_bench_marked(void)
{
	const long n = 20000;
	long i, d;

	for (i = 0; i < 100; i++) {
		(void)bench_one(0, 1);
		(void)bench_one(1, 1);
		(void)bench_one(2, 1);
	}
	d = bench_one(0, n);
	emit("BENCH native_getpid_ns ");
	print_dec(d);
	emit(" ");
	print_dec(n);
	emit("\n");
	d = bench_one(1, n);
	emit("BENCH android_getpid_ns ");
	print_dec(d);
	emit(" ");
	print_dec(n);
	emit("\n");
	d = bench_one(2, n);
	emit("BENCH marked_getppid_ns ");
	print_dec(d);
	emit(" ");
	print_dec(n);
	emit("\n");
}

static void
mode_bench_plain(void)
{
	const long n = 20000;
	long i, d;

	for (i = 0; i < 100; i++)
		(void)bench_one(2, 1);
	d = bench_one(2, n);
	emit("BENCH plain_getppid_ns ");
	print_dec(d);
	emit(" ");
	print_dec(n);
	emit("\n");
}

static void
mode_exec(char *plain_path)
{
	char *argv[3];
	char *envp[1];
	struct sres r;
	long pid;

	pid = npid().v;
	emit("EXECPID ");
	print_dec(pid);
	emit("\n");
	argv[0] = plain_path;
	argv[1] = "plain_after_exec";
	argv[2] = 0;
	envp[0] = 0;
	r = n6(SYS_execve, (long)plain_path, (long)argv, (long)envp, 0, 0, 0);
	fail3("execve_plain", r, 0);
}

static void
helper_main(long argc, char **argv)
{
	const char *mode = argc > 1 ? argv[1] : "";

	if (str_eq(mode, "routing"))
		mode_routing();
	else if (str_eq(mode, "syscalls"))
		mode_syscalls();
	else if (str_eq(mode, "futex"))
		mode_futex();
	else if (str_eq(mode, "signal"))
		mode_signal();
	else if (str_eq(mode, "bad_close"))
		(void)a6(ANDROID_SYS_close, 999, 0, 0, 0, 0, 0);
	else if (str_eq(mode, "mixed"))
		mode_mixed();
	else if (str_eq(mode, "exec"))
		mode_exec(argc > 2 ? argv[2] : "");
	else if (str_eq(mode, "plain")) {
		plain_checks();
	} else if (str_eq(mode, "plain_after_exec")) {
		emit("PLAINPID ");
		print_dec(npid().v);
		emit("\n");
		plain_checks();
	} else if (str_eq(mode, "bench_marked"))
		mode_bench_marked();
	else if (str_eq(mode, "bench_plain"))
		mode_bench_plain();
	else {
		emit("UNKNOWN_MODE ");
		emit(mode);
		emit("\n");
		failures++;
	}

	if (failures == 0) {
		emit("RESULT_OK ");
		emit(mode);
		emit("\n");
		n_exit(0);
	}
	emit("RESULT_FAIL ");
	print_dec(failures);
	emit(" ");
	emit(mode);
	emit("\n");
	n_exit(1);
}

void
c_start(unsigned long *sp)
{
	long argc = (long)sp[0];
	char **argv = (char **)&sp[1];

	helper_main(argc, argv);
	n_exit(1);
}

__asm__(
".text\n"
".globl _start\n"
".type _start,%function\n"
"_start:\n"
"	bl	c_start\n"
"	brk	#0\n"
);
