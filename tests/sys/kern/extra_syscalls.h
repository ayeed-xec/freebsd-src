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

#ifndef _TESTS_EXTRA_SYSCALLS_H_
#define	_TESTS_EXTRA_SYSCALLS_H_

#include <sys/param.h>
#include <sys/epoll.h>
#include <sys/extra_syscall.h>
#include <sys/ioprio.h>
#include <sys/specialfd.h>
#include <sys/syscall.h>

#include <errno.h>
#include <signal.h>
#include <time.h>
#include <unistd.h>

/*
 * libsys has no functions for the system calls of <sys/extra_syscall.h>.
 * These stubs are the ones of libsys: syscall(2) passes at most seven
 * arguments on arm64, and rfork_ids(2) cannot return through a C function.
 */
static long __used
extra_syscall_error(int error)
{

	errno = error;
	return (-1);
}

#if defined(__aarch64__)
#define	EXTRA_SYSCALL(name)						\
__asm__(								\
	".text\n"							\
	".p2align 4\n"							\
	".type " #name ", %function\n"					\
	#name ":\n"							\
	"	hint	#34\n"						\
	"	mov	x8, #" __XSTRING(SYS_##name) "\n"		\
	"	svc	#0\n"						\
	"	b.cs	1f\n"						\
	"	ret\n"							\
	"1:	b	extra_syscall_error\n"				\
	".size " #name ", . - " #name "\n")
#elif defined(__amd64__)
#define	EXTRA_SYSCALL(name)						\
__asm__(								\
	".text\n"							\
	".p2align 4\n"							\
	".type " #name ", @function\n"					\
	#name ":\n"							\
	"	movq	%rcx, %r10\n"					\
	"	movl	$" __XSTRING(SYS_##name) ", %eax\n"		\
	"	syscall\n"						\
	"	jb	1f\n"						\
	"	ret\n"							\
	"1:	movq	%rax, %rdi\n"					\
	"	jmp	extra_syscall_error\n"				\
	".size " #name ", . - " #name "\n")
#else
#error "The extra system calls are only on arm64 and amd64"
#endif

int	syncfs(int);
int	thr_sigqueueinfo(pid_t, long, int, const siginfo_t *);
int	thr_get_name(long, char *, size_t);
void	*mremap(void *, size_t, size_t, int, ...);
pid_t	rfork_ids(int, struct rfork_ids *) __returns_twice;
int	mname(void *, size_t, const char *);
int	epoll_ctl(int, int, int, struct epoll_event *);
int	epoll_pwait2(int, struct epoll_event *, int, const struct timespec *,
	    const sigset_t *);
ssize_t	extattr_get_at(int, const char *, int, int, const char *, void *,
	    size_t);
ssize_t	extattr_set_at(int, const char *, int, int, const char *,
	    const void *, size_t, int);
ssize_t	extattr_list_at(int, const char *, int, void *, size_t);
int	ioprio_get(int, int);
int	ioprio_set(int, int, int);
int	sched_setattr(pid_t, struct sched_attr *, u_int);
int	sched_getattr(pid_t, struct sched_attr *, u_int, u_int);

EXTRA_SYSCALL(syncfs);
EXTRA_SYSCALL(thr_sigqueueinfo);
EXTRA_SYSCALL(thr_get_name);
EXTRA_SYSCALL(mremap);
EXTRA_SYSCALL(rfork_ids);
EXTRA_SYSCALL(mname);
EXTRA_SYSCALL(epoll_ctl);
EXTRA_SYSCALL(epoll_pwait2);
EXTRA_SYSCALL(extattr_get_at);
EXTRA_SYSCALL(extattr_set_at);
EXTRA_SYSCALL(extattr_list_at);
EXTRA_SYSCALL(ioprio_get);
EXTRA_SYSCALL(ioprio_set);
EXTRA_SYSCALL(sched_setattr);
EXTRA_SYSCALL(sched_getattr);

static int __unused
epoll_create1(int flags)
{
	struct specialfd_epoll args;

	args.flags = flags;
	return (syscall(SYS___specialfd, SPECIALFD_EPOLL, &args,
	    sizeof(args)));
}

static int __unused
epoll_create(int size)
{

	/* The size is only checked, as on Linux. */
	if (size <= 0) {
		errno = EINVAL;
		return (-1);
	}
	return (epoll_create1(0));
}

static int __unused
epoll_pwait(int epfd, struct epoll_event *events, int maxevents, int timeout,
    const sigset_t *sigmask)
{
	struct timespec ts, *tsp;

	/* Any negative timeout waits without a limit. */
	if (timeout >= 0) {
		ts.tv_sec = timeout / 1000;
		ts.tv_nsec = (timeout % 1000) * 1000000;
		tsp = &ts;
	} else
		tsp = NULL;
	return (epoll_pwait2(epfd, events, maxevents, tsp, sigmask));
}

static int __unused
epoll_wait(int epfd, struct epoll_event *events, int maxevents, int timeout)
{

	return (epoll_pwait(epfd, events, maxevents, timeout, NULL));
}

#endif /* !_TESTS_EXTRA_SYSCALLS_H_ */
