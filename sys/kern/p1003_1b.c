/*-
 * SPDX-License-Identifier: BSD-4-Clause
 *
 * Copyright (c) 1996, 1997, 1998
 *	HD Associates, Inc.  All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 * 3. All advertising materials mentioning features or use of this software
 *    must display the following acknowledgement:
 *	This product includes software developed by HD Associates, Inc
 * 4. Neither the name of the author nor the names of any co-contributors
 *    may be used to endorse or promote products derived from this software
 *    without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY HD ASSOCIATES AND CONTRIBUTORS ``AS IS'' AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED.  IN NO EVENT SHALL HD ASSOCIATES OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
 * OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
 * OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * SUCH DAMAGE.
 */

/* p1003_1b: Real Time common code.
 */

#include <sys/cdefs.h>
#include "opt_posix.h"

#include <sys/param.h>
#include <sys/systm.h>
#include <sys/capsicum.h>
#include <sys/extra_syscall.h>
#include <sys/kernel.h>
#include <sys/lock.h>
#include <sys/module.h>
#include <sys/mutex.h>
#include <sys/priv.h>
#include <sys/proc.h>
#include <sys/posix4.h>
#include <sys/resource.h>
#include <sys/sched.h>
#include <sys/syscallsubr.h>
#include <sys/sysctl.h>
#include <sys/syslog.h>
#include <sys/sysproto.h>

#include <security/audit/audit.h>

MALLOC_DEFINE(M_P31B, "p1003.1b", "Posix 1003.1B");

/* The system calls return ENOSYS if an entry is called that is not run-time
 * supported.  I am also logging since some programs start to use this when
 * they shouldn't.  That will be removed if annoying.
 */
int
syscall_not_present(struct thread *td, const char *s, struct nosys_args *uap)
{
	log(LOG_ERR, "cmd %s pid %d tried to use non-present %s\n",
			td->td_name, td->td_proc->p_pid, s);

	/* a " return nosys(p, uap); " here causes a core dump.
	 */

	return ENOSYS;
}

#if !defined(_KPOSIX_PRIORITY_SCHEDULING)

/* Not configured but loadable via a module:
 */

static int
sched_attach(void)
{
	return 0;
}

SYSCALL_NOT_PRESENT_GEN(sched_setparam)
SYSCALL_NOT_PRESENT_GEN(sched_getparam)
SYSCALL_NOT_PRESENT_GEN(sched_setscheduler)
SYSCALL_NOT_PRESENT_GEN(sched_getscheduler)
SYSCALL_NOT_PRESENT_GEN(sched_yield)
SYSCALL_NOT_PRESENT_GEN(sched_get_priority_max)
SYSCALL_NOT_PRESENT_GEN(sched_get_priority_min)
SYSCALL_NOT_PRESENT_GEN(sched_rr_get_interval)
SYSCALL_NOT_PRESENT_GEN(sched_setattr)
SYSCALL_NOT_PRESENT_GEN(sched_getattr)
#else

/* Configured in kernel version:
 */
static struct ksched *ksched;

static int
sched_attach(void)
{
	int ret = ksched_attach(&ksched);

	if (ret == 0)
		p31b_setcfg(CTL_P1003_1B_PRIORITY_SCHEDULING, 200112L);

	return ret;
}

/*
 * The id argument of these system calls is 0 for the calling thread, a
 * thread id for that thread of any process, or a process id for the first
 * thread of that process.  See tdfind_tidpid().
 */
int
sys_sched_setparam(struct thread *td, struct sched_setparam_args *uap)
{
	struct thread *targettd;
	int e;
	struct sched_param sched_param;

	e = copyin(uap->param, &sched_param, sizeof(sched_param));
	if (e)
		return (e);

	targettd = tdfind_tidpid(uap->pid);
	if (targettd == NULL)
		return (ESRCH);

	e = kern_sched_setparam(td, targettd, &sched_param);
	PROC_UNLOCK(targettd->td_proc);
	return (e);
}

int
kern_sched_setparam(struct thread *td, struct thread *targettd,
    struct sched_param *param)
{
	struct proc *targetp;
	int error;

	targetp = targettd->td_proc;
	PROC_LOCK_ASSERT(targetp, MA_OWNED);

	error = p_cansched(td, targetp);
	if (error == 0)
		error = ksched_setparam(ksched, targettd,
		    (const struct sched_param *)param);
	return (error);
}

int
sys_sched_getparam(struct thread *td, struct sched_getparam_args *uap)
{
	int e;
	struct sched_param sched_param;
	struct thread *targettd;

	targettd = tdfind_tidpid(uap->pid);
	if (targettd == NULL)
		return (ESRCH);

	e = kern_sched_getparam(td, targettd, &sched_param);
	PROC_UNLOCK(targettd->td_proc);
	if (e == 0)
		e = copyout(&sched_param, uap->param, sizeof(sched_param));
	return (e);
}

int
kern_sched_getparam(struct thread *td, struct thread *targettd,
    struct sched_param *param)
{
	struct proc *targetp;
	int error;

	targetp = targettd->td_proc;
	PROC_LOCK_ASSERT(targetp, MA_OWNED);

	error = p_cansee(td, targetp);
	if (error == 0)
		error = ksched_getparam(ksched, targettd, param);
	return (error);
}

int
sys_sched_setscheduler(struct thread *td, struct sched_setscheduler_args *uap)
{
	int e;
	struct sched_param sched_param;
	struct thread *targettd;

	e = copyin(uap->param, &sched_param, sizeof(sched_param));
	if (e)
		return (e);

	targettd = tdfind_tidpid(uap->pid);
	if (targettd == NULL)
		return (ESRCH);

	e = kern_sched_setscheduler(td, targettd, uap->policy,
	    &sched_param);
	PROC_UNLOCK(targettd->td_proc);
	return (e);
}

int
kern_sched_setscheduler(struct thread *td, struct thread *targettd,
    int policy, struct sched_param *param)
{
	struct proc *targetp;
	int error;

	targetp = targettd->td_proc;
	PROC_LOCK_ASSERT(targetp, MA_OWNED);

	/*
	 * Only privileged users are allowed to set a scheduler policy.
	 * SCHED_OTHER with SCHED_RESET_ON_FORK is the exception: it can
	 * only lower the scheduling of the thread and of its children,
	 * so the usual p_cansched() check is enough.
	 */
	if (policy != (SCHED_OTHER | SCHED_RESET_ON_FORK)) {
		error = priv_check(td, PRIV_SCHED_SETPOLICY);
		if (error)
			return (error);
	}

	error = p_cansched(td, targetp);
	if (error == 0)
		error = ksched_setscheduler(ksched, targettd,
		    policy & ~SCHED_RESET_ON_FORK,
		    (const struct sched_param *)param);
	if (error != 0)
		return (error);

	/*
	 * Fork and thread creation hold the process lock while the
	 * scheduler copies the policy, so no new thread sees the new
	 * policy with the old flag.
	 */
	thread_lock(targettd);
	if ((policy & SCHED_RESET_ON_FORK) != 0)
		targettd->td_flags |= TDF_RESETFORK;
	else
		targettd->td_flags &= ~TDF_RESETFORK;
	thread_unlock(targettd);
	return (0);
}

int
sys_sched_getscheduler(struct thread *td, struct sched_getscheduler_args *uap)
{
	int e, policy;
	struct thread *targettd;

	targettd = tdfind_tidpid(uap->pid);
	if (targettd == NULL)
		return (ESRCH);

	e = kern_sched_getscheduler(td, targettd, &policy);
	/* TDF_RESETFORK changes only with the process lock held. */
	if (e == 0 && (targettd->td_flags & TDF_RESETFORK) != 0)
		policy |= SCHED_RESET_ON_FORK;
	PROC_UNLOCK(targettd->td_proc);
	if (e == 0)
		td->td_retval[0] = policy;

	return (e);
}

int
kern_sched_getscheduler(struct thread *td, struct thread *targettd,
    int *policy)
{
	struct proc *targetp;
	int error;

	targetp = targettd->td_proc;
	PROC_LOCK_ASSERT(targetp, MA_OWNED);

	error = p_cansee(td, targetp);
	if (error == 0)
		error = ksched_getscheduler(ksched, targettd, policy);
	return (error);
}

int
sys_sched_yield(struct thread *td, struct sched_yield_args *uap)
{

	sched_relinquish(td);
	return (0);
}

int
sys_sched_get_priority_max(struct thread *td,
    struct sched_get_priority_max_args *uap)
{
	int error, prio;

	error = ksched_get_priority_max(ksched, uap->policy, &prio);
	td->td_retval[0] = prio;
	return (error);
}

int
sys_sched_get_priority_min(struct thread *td,
    struct sched_get_priority_min_args *uap)
{
	int error, prio;

	error = ksched_get_priority_min(ksched, uap->policy, &prio);
	td->td_retval[0] = prio;
	return (error);
}

int
sys_sched_rr_get_interval(struct thread *td,
    struct sched_rr_get_interval_args *uap)
{
	struct timespec timespec;
	int error;

	error = kern_sched_rr_get_interval(td, uap->pid, &timespec);
	if (error == 0)
		error = copyout(&timespec, uap->interval, sizeof(timespec));
	return (error);
}

int
kern_sched_rr_get_interval(struct thread *td, pid_t pid,
    struct timespec *ts)
{
	int e;
	struct thread *targettd;

	targettd = tdfind_tidpid(pid);
	if (targettd == NULL)
		return (ESRCH);

	e = kern_sched_rr_get_interval_td(td, targettd, ts);
	PROC_UNLOCK(targettd->td_proc);
	return (e);
}

int
kern_sched_rr_get_interval_td(struct thread *td, struct thread *targettd,
    struct timespec *ts)
{
	struct proc *p;
	int error;

	p = targettd->td_proc;
	PROC_LOCK_ASSERT(p, MA_OWNED);

	error = p_cansee(td, p);
	if (error == 0)
		error = ksched_rr_get_interval(ksched, targettd, ts);
	return (error);
}

#define	SCHED_FLAG_KNOWN						\
	(SCHED_FLAG_RESET_ON_FORK | SCHED_FLAG_KEEP_POLICY |		\
	SCHED_FLAG_KEEP_PARAMS)
#define	SCHED_FLAG_UTIL_CLAMP						\
	(SCHED_FLAG_UTIL_CLAMP_MIN | SCHED_FLAG_UTIL_CLAMP_MAX)

/*
 * Copy in a sched_attr structure with the size rules of the Linux call:
 * a size of 0 is SCHED_ATTR_SIZE_VER0, and the bytes after the known
 * structure must be 0.
 */
static int
sched_attr_copyin(struct sched_attr *uattr, struct sched_attr *attr)
{
	uint32_t size;
	u_char c;
	int error;

	error = copyin(&uattr->size, &size, sizeof(size));
	if (error != 0)
		return (error);
	if (size == 0)
		size = SCHED_ATTR_SIZE_VER0;
	if (size < SCHED_ATTR_SIZE_VER0 || size > PAGE_SIZE)
		goto big;
	for (; size > sizeof(*attr); size--) {
		error = copyin((char *)uattr + size - 1, &c, 1);
		if (error != 0)
			return (error);
		if (c != 0)
			goto big;
	}
	memset(attr, 0, sizeof(*attr));
	return (copyin(uattr, attr, size));
big:
	size = sizeof(*attr);
	error = copyout(&size, &uattr->size, sizeof(size));
	return (error != 0 ? error : E2BIG);
}

static int
sched_setattr_td(struct thread *td, struct thread *targettd,
    const struct sched_attr *attr)
{
	struct sched_param param;
	struct proc *targetp;
	int cur, error, max, min, nice, policy;
	bool keep, reset;

	targetp = targettd->td_proc;
	PROC_LOCK_ASSERT(targetp, MA_OWNED);

	/* FreeBSD has no consumer of a utilization clamp. */
	if ((attr->sched_flags & SCHED_FLAG_UTIL_CLAMP) != 0)
		return (EOPNOTSUPP);
	if ((attr->sched_flags & ~SCHED_FLAG_KNOWN) != 0)
		return (EINVAL);
	reset = (attr->sched_flags & SCHED_FLAG_RESET_ON_FORK) != 0;

	error = p_cansched(td, targetp);
	if (error == 0)
		error = ksched_getscheduler(ksched, targettd, &cur);
	if (error != 0)
		return (error);
	keep = (attr->sched_flags & SCHED_FLAG_KEEP_PARAMS) != 0;
	if ((attr->sched_flags & SCHED_FLAG_KEEP_POLICY) != 0)
		policy = cur;
	else
		policy = attr->sched_policy;

	nice = targettd->td_nice;
	if (policy == SCHED_OTHER) {
		if (!keep) {
			if (attr->sched_priority != 0)
				return (EINVAL);
			nice = imax(PRIO_MIN, imin(PRIO_MAX, attr->sched_nice));
		}
		/* The base of the timeshare class, as rtprio(2) gives it. */
		param.sched_priority = PRI_MAX_TIMESHARE - PRI_MIN_TIMESHARE;
	} else if (keep && policy == cur) {
		error = ksched_getparam(ksched, targettd, &param);
		if (error != 0)
			return (error);
	} else if (!keep && (policy == SCHED_FIFO || policy == SCHED_RR)) {
		error = ksched_get_priority_min(ksched, policy, &min);
		if (error == 0)
			error = ksched_get_priority_max(ksched, policy, &max);
		if (error != 0)
			return (error);
		if (attr->sched_priority < (uint32_t)min ||
		    attr->sched_priority > (uint32_t)max)
			return (EINVAL);
		param.sched_priority = attr->sched_priority;
	} else
		return (EINVAL);

	/*
	 * As sched_setscheduler(2): a realtime policy needs the privilege,
	 * and so do a move to SCHED_OTHER from another policy and a clear of
	 * the reset flag, unless the call sets the reset flag.
	 */
	if (policy != SCHED_OTHER || (!reset &&
	    ((targettd->td_flags & TDF_RESETFORK) != 0 ||
	    targettd->td_pri_class != PRI_TIMESHARE))) {
		error = priv_check(td, PRIV_SCHED_SETPOLICY);
		if (error != 0)
			return (error);
	}
	if (nice < targettd->td_nice &&
	    priv_check(td, PRIV_SCHED_SETPRIORITY) != 0)
		return (EPERM);

	error = ksched_setscheduler(ksched, targettd, policy, &param);
	if (error != 0)
		return (error);
	thread_lock(targettd);
	if (nice != targettd->td_nice)
		sched_nice_thread(targettd, nice);
	if (reset)
		targettd->td_flags |= TDF_RESETFORK;
	else
		targettd->td_flags &= ~TDF_RESETFORK;
	thread_unlock(targettd);
	return (0);
}

static int
sched_getattr_td(struct thread *td, struct thread *targettd,
    struct sched_attr *attr)
{
	struct sched_param param;
	struct proc *targetp;
	int error, policy;

	targetp = targettd->td_proc;
	PROC_LOCK_ASSERT(targetp, MA_OWNED);

	error = p_cansee(td, targetp);
	if (error == 0)
		error = ksched_getscheduler(ksched, targettd, &policy);
	if (error == 0)
		error = ksched_getparam(ksched, targettd, &param);
	if (error != 0)
		return (error);
	memset(attr, 0, sizeof(*attr));
	attr->size = sizeof(*attr);
	attr->sched_policy = policy;
	if ((targettd->td_flags & TDF_RESETFORK) != 0)
		attr->sched_flags = SCHED_FLAG_RESET_ON_FORK;
	attr->sched_nice = targettd->td_nice;
	if (policy != SCHED_OTHER)
		attr->sched_priority = param.sched_priority;
	attr->sched_util_max = SCHED_UTIL_MAX;
	return (0);
}

int
sys_sched_setattr(struct thread *td, struct sched_setattr_args *uap)
{
	struct sched_attr attr;
	struct thread *targettd;
	int error;

	if (uap->flags != 0 || uap->attr == NULL)
		return (EINVAL);
	error = sched_attr_copyin(uap->attr, &attr);
	if (error != 0)
		return (error);
	if (IN_CAPABILITY_MODE(td) && uap->pid != 0 &&
	    uap->pid != td->td_tid)
		return (ECAPMODE);

	targettd = tdfind_tidpid(uap->pid);
	if (targettd == NULL)
		return (ESRCH);
	AUDIT_ARG_PROCESS(targettd->td_proc);
	error = sched_setattr_td(td, targettd, &attr);
	PROC_UNLOCK(targettd->td_proc);
	return (error);
}

int
sys_sched_getattr(struct thread *td, struct sched_getattr_args *uap)
{
	struct sched_attr attr;
	struct thread *targettd;
	int error;

	if (uap->flags != 0 || uap->attr == NULL ||
	    uap->size < SCHED_ATTR_SIZE_VER0 || uap->size > PAGE_SIZE)
		return (EINVAL);
	if (IN_CAPABILITY_MODE(td) && uap->pid != 0 &&
	    uap->pid != td->td_tid)
		return (ECAPMODE);

	targettd = tdfind_tidpid(uap->pid);
	if (targettd == NULL)
		return (ESRCH);
	error = sched_getattr_td(td, targettd, &attr);
	PROC_UNLOCK(targettd->td_proc);
	if (error != 0)
		return (error);
	attr.size = MIN(uap->size, sizeof(attr));
	return (copyout(&attr, uap->attr, attr.size));
}
#endif

static void
p31binit(void *notused)
{
	(void) sched_attach();
	p31b_setcfg(CTL_P1003_1B_PAGESIZE, PAGE_SIZE);
}

SYSINIT(p31b, SI_SUB_P1003_1B, SI_ORDER_FIRST, p31binit, NULL);
