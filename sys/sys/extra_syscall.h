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

#ifndef _SYS_EXTRA_SYSCALL_H_
#define	_SYS_EXTRA_SYSCALL_H_

#include <sys/types.h>

/*
 * System calls that are not in syscalls.master.  Their numbers start far
 * above SYS_MAXSYSCALL, so that a call that is added there cannot take one.
 * Do not change or reuse a number.
 */
#define	SYS_EXTRA_FIRST		1000

#define	SYS_syncfs		1000
#define	SYS_thr_sigqueueinfo	1001
#define	SYS_thr_get_name	1002
#define	SYS_mremap		1003
#define	SYS_rfork_ids		1004
#define	SYS_mname		1005
#define	SYS_epoll_ctl		1006
#define	SYS_epoll_pwait2	1007
#define	SYS_extattr_get_at	1008
#define	SYS_extattr_set_at	1009
#define	SYS_extattr_list_at	1010
#define	SYS_ioprio_get		1011
#define	SYS_ioprio_set		1012
#define	SYS_sched_setattr	1013
#define	SYS_sched_getattr	1014

/* Flags of mremap(2). */
#define	MREMAP_MAYMOVE		0x00000001
#define	MREMAP_FIXED		0x00000002
#define	MREMAP_DONTUNMAP	0x00000004

/* Options of extattr_set_at(2). */
#define	EXTATTR_CREATE		0x0001	/* fail if the attribute exists */
#define	EXTATTR_REPLACE		0x0002	/* fail if it does not exist */

struct rfork_ids {
	__pid_t		ri_pid;
	__lwpid_t	ri_tid;
};

/*
 * The policy, the flags, the nice value and the priority of a thread in one
 * structure, for sched_setattr(2) and sched_getattr(2).  The layout is the
 * layout of the Linux structure.
 */
struct sched_attr {
	__uint32_t	size;		/* size of the structure */
	__uint32_t	sched_policy;	/* SCHED_OTHER, SCHED_FIFO, SCHED_RR */
	__uint64_t	sched_flags;	/* SCHED_FLAG_* */
	__int32_t	sched_nice;	/* nice value, SCHED_OTHER */
	__uint32_t	sched_priority;	/* SCHED_FIFO, SCHED_RR */
	__uint64_t	sched_runtime;	/* not used */
	__uint64_t	sched_deadline;	/* not used */
	__uint64_t	sched_period;	/* not used */
	__uint32_t	sched_util_min;	/* 0: no utilization clamp */
	__uint32_t	sched_util_max;	/* 1024: no utilization clamp */
};

#define	SCHED_ATTR_SIZE_VER0		48
#define	SCHED_ATTR_SIZE_VER1		56

#define	SCHED_FLAG_RESET_ON_FORK	0x01
#define	SCHED_FLAG_RECLAIM		0x02
#define	SCHED_FLAG_DL_OVERRUN		0x04
#define	SCHED_FLAG_KEEP_POLICY		0x08
#define	SCHED_FLAG_KEEP_PARAMS		0x10
#define	SCHED_FLAG_UTIL_CLAMP_MIN	0x20
#define	SCHED_FLAG_UTIL_CLAMP_MAX	0x40

#define	SCHED_UTIL_MAX			1024

#ifdef _KERNEL
#include <sys/_sigset.h>

struct __siginfo;
struct epoll_event;
struct sysent;
struct thread;
struct timespec;

/* Each argument has the size of a register. */
#define	EXTRA_ARG(type)	_Alignas(syscallarg_t) type

struct syncfs_args {
	EXTRA_ARG(int) fd;
};
struct thr_sigqueueinfo_args {
	EXTRA_ARG(pid_t) pid;
	EXTRA_ARG(long) id;
	EXTRA_ARG(int) sig;
	EXTRA_ARG(const struct __siginfo *) info;
};
struct thr_get_name_args {
	EXTRA_ARG(long) id;
	EXTRA_ARG(char *) name;
	EXTRA_ARG(size_t) len;
};
struct mremap_args {
	EXTRA_ARG(void *) old_address;
	EXTRA_ARG(size_t) old_size;
	EXTRA_ARG(size_t) new_size;
	EXTRA_ARG(int) flags;
	EXTRA_ARG(void *) new_address;
};
struct rfork_ids_args {
	EXTRA_ARG(int) flags;
	EXTRA_ARG(struct rfork_ids *) ids;
};
struct mname_args {
	EXTRA_ARG(void *) addr;
	EXTRA_ARG(size_t) len;
	EXTRA_ARG(const char *) name;
};
struct epoll_ctl_args {
	EXTRA_ARG(int) epfd;
	EXTRA_ARG(int) op;
	EXTRA_ARG(int) fd;
	EXTRA_ARG(struct epoll_event *) event;
};
struct epoll_pwait2_args {
	EXTRA_ARG(int) epfd;
	EXTRA_ARG(struct epoll_event *) events;
	EXTRA_ARG(int) maxevents;
	EXTRA_ARG(const struct timespec *) timeout;
	EXTRA_ARG(const __sigset_t *) sigmask;
};
struct extattr_get_at_args {
	EXTRA_ARG(int) fd;
	EXTRA_ARG(const char *) path;
	EXTRA_ARG(int) flag;
	EXTRA_ARG(int) attrnamespace;
	EXTRA_ARG(const char *) attrname;
	EXTRA_ARG(void *) data;
	EXTRA_ARG(size_t) nbytes;
};
struct extattr_set_at_args {
	EXTRA_ARG(int) fd;
	EXTRA_ARG(const char *) path;
	EXTRA_ARG(int) flag;
	EXTRA_ARG(int) attrnamespace;
	EXTRA_ARG(const char *) attrname;
	EXTRA_ARG(const void *) data;
	EXTRA_ARG(size_t) nbytes;
	EXTRA_ARG(int) options;
};
struct extattr_list_at_args {
	EXTRA_ARG(int) fd;
	EXTRA_ARG(const char *) path;
	EXTRA_ARG(int) flag;
	EXTRA_ARG(void *) data;
	EXTRA_ARG(size_t) nbytes;
};
struct ioprio_get_args {
	EXTRA_ARG(int) which;
	EXTRA_ARG(int) who;
};
struct ioprio_set_args {
	EXTRA_ARG(int) which;
	EXTRA_ARG(int) who;
	EXTRA_ARG(int) ioprio;
};
struct sched_setattr_args {
	EXTRA_ARG(pid_t) pid;
	EXTRA_ARG(struct sched_attr *) attr;
	EXTRA_ARG(u_int) flags;
};
struct sched_getattr_args {
	EXTRA_ARG(pid_t) pid;
	EXTRA_ARG(struct sched_attr *) attr;
	EXTRA_ARG(u_int) size;
	EXTRA_ARG(u_int) flags;
};

#undef EXTRA_ARG

int	sys_syncfs(struct thread *, struct syncfs_args *);
int	sys_thr_sigqueueinfo(struct thread *, struct thr_sigqueueinfo_args *);
int	sys_thr_get_name(struct thread *, struct thr_get_name_args *);
int	sys_mremap(struct thread *, struct mremap_args *);
int	sys_rfork_ids(struct thread *, struct rfork_ids_args *);
int	sys_mname(struct thread *, struct mname_args *);
int	sys_epoll_ctl(struct thread *, struct epoll_ctl_args *);
int	sys_epoll_pwait2(struct thread *, struct epoll_pwait2_args *);
int	sys_extattr_get_at(struct thread *, struct extattr_get_at_args *);
int	sys_extattr_set_at(struct thread *, struct extattr_set_at_args *);
int	sys_extattr_list_at(struct thread *, struct extattr_list_at_args *);
int	sys_ioprio_get(struct thread *, struct ioprio_get_args *);
int	sys_ioprio_set(struct thread *, struct ioprio_set_args *);
int	sys_sched_setattr(struct thread *, struct sched_setattr_args *);
int	sys_sched_getattr(struct thread *, struct sched_getattr_args *);

struct sysent *extra_sysent_lookup(u_int code);
#endif /* _KERNEL */

#endif /* !_SYS_EXTRA_SYSCALL_H_ */
