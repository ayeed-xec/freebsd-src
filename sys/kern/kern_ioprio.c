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
 * The I/O priority of a thread: a class and a level, kept in td_ioprio.
 * GEOM tags each request with it (g_io_request()), and cam_iosched(9)
 * orders the requests by the class.
 */

#include <sys/param.h>
#include <sys/systm.h>
#include <sys/capsicum.h>
#include <sys/extra_syscall.h>
#include <sys/ioprio.h>
#include <sys/lock.h>
#include <sys/mutex.h>
#include <sys/priv.h>
#include <sys/proc.h>
#include <sys/sx.h>
#include <sys/sysproto.h>
#include <sys/ucred.h>

#include <security/audit/audit.h>

/* A rank larger than the rank of each value. */
#define	IOPRIO_RANK_NONE	(4 * IOPRIO_NR_LEVELS)

/*
 * A thread without a class gets best effort, at the level that its nice
 * value gives.
 */
u_short
ioprio_effective(struct thread *td)
{
	int level;

	if (IOPRIO_PRIO_CLASS(td->td_ioprio) != IOPRIO_CLASS_NONE)
		return (td->td_ioprio);
	level = (td->td_nice + 20) / 5;
	if (level >= IOPRIO_NR_LEVELS)
		level = IOPRIO_NR_LEVELS - 1;
	return (IOPRIO_PRIO_VALUE(IOPRIO_CLASS_BE, level));
}

/*
 * The value that ioprio_get(2) gives: without a class, the level that the
 * nice value gives.
 */
static int
ioprio_report(struct thread *td)
{
	if (IOPRIO_PRIO_CLASS(td->td_ioprio) != IOPRIO_CLASS_NONE)
		return (td->td_ioprio);
	return (IOPRIO_PRIO_VALUE(IOPRIO_CLASS_NONE,
	    IOPRIO_PRIO_DATA(ioprio_effective(td))));
}

/* A lower rank is a higher priority. */
static int
ioprio_rank(u_short ioprio)
{
	return (IOPRIO_PRIO_CLASS(ioprio) * IOPRIO_NR_LEVELS +
	    IOPRIO_PRIO_DATA(ioprio));
}

/*
 * Keep in "*bestp" the value of the thread of "p" with the highest
 * priority.  "td1" is one thread of "p", or NULL for each thread.
 */
static void
ioprio_get_proc(struct proc *p, struct thread *td1, int *rankp, int *bestp)
{
	struct thread *td2;
	int rank;

	PROC_LOCK_ASSERT(p, MA_OWNED);
	FOREACH_THREAD_IN_PROC(p, td2) {
		if (td1 != NULL && td2 != td1)
			continue;
		rank = ioprio_rank(ioprio_effective(td2));
		if (rank < *rankp) {
			*rankp = rank;
			*bestp = ioprio_report(td2);
		}
	}
}

static int
ioprio_set_proc(struct thread *td, struct proc *p, struct thread *td1,
    u_short ioprio)
{
	struct thread *td2;
	int error;

	PROC_LOCK_ASSERT(p, MA_OWNED);
	error = p_cansched(td, p);
	if (error != 0)
		return (error);
	if (td1 != NULL)
		td1->td_ioprio = ioprio;
	else
		FOREACH_THREAD_IN_PROC(p, td2)
			td2->td_ioprio = ioprio;
	return (0);
}

/*
 * Run the get (set false) or the set of "ioprio" on each target, as
 * kern_getpriority() and kern_setpriority() do.
 */
static int
ioprio_targets(struct thread *td, int which, int who, bool set,
    u_short ioprio, int *bestp)
{
	struct pgrp *pg;
	struct proc *p;
	struct thread *td1;
	int error, found, rank;

	if (IN_CAPABILITY_MODE(td) && (which != IOPRIO_WHO_PROCESS ||
	    (who != 0 && who != td->td_tid)))
		return (ECAPMODE);
	error = 0;
	found = 0;
	rank = IOPRIO_RANK_NONE;
	switch (which) {
	case IOPRIO_WHO_PROCESS:
		if (who == 0) {
			td1 = td;
			p = td->td_proc;
			PROC_LOCK(p);
		} else {
			td1 = tdfind_tidpid(who);
			if (td1 == NULL)
				break;
			p = td1->td_proc;
		}
		error = p_cansee(td, p);
		if (error == 0) {
			if (set)
				error = ioprio_set_proc(td, p, td1, ioprio);
			else
				ioprio_get_proc(p, td1, &rank, bestp);
		}
		PROC_UNLOCK(p);
		found++;
		break;

	case IOPRIO_WHO_PGRP:
		sx_slock(&proctree_lock);
		if (who == 0) {
			pg = td->td_proc->p_pgrp;
			PGRP_LOCK(pg);
		} else {
			pg = pgfind(who);
			if (pg == NULL) {
				sx_sunlock(&proctree_lock);
				break;
			}
		}
		sx_sunlock(&proctree_lock);
		LIST_FOREACH(p, &pg->pg_members, p_pglist) {
			PROC_LOCK(p);
			if (p->p_state == PRS_NORMAL &&
			    p_cansee(td, p) == 0) {
				if (set)
					error = ioprio_set_proc(td, p, NULL,
					    ioprio);
				else
					ioprio_get_proc(p, NULL, &rank, bestp);
				found++;
			}
			PROC_UNLOCK(p);
		}
		PGRP_UNLOCK(pg);
		break;

	case IOPRIO_WHO_USER:
		if (who == 0)
			who = td->td_ucred->cr_ruid;
		sx_slock(&allproc_lock);
		FOREACH_PROC_IN_SYSTEM(p) {
			PROC_LOCK(p);
			if (p->p_state == PRS_NORMAL &&
			    p->p_ucred->cr_ruid == who &&
			    p_cansee(td, p) == 0) {
				if (set)
					error = ioprio_set_proc(td, p, NULL,
					    ioprio);
				else
					ioprio_get_proc(p, NULL, &rank, bestp);
				found++;
			}
			PROC_UNLOCK(p);
		}
		sx_sunlock(&allproc_lock);
		break;

	default:
		return (EINVAL);
	}
	if (found == 0 && error == 0)
		error = ESRCH;
	return (error);
}

static int
ioprio_get(struct thread *td, int which, int who, int *ioprio)
{
	return (ioprio_targets(td, which, who, false, 0, ioprio));
}

static int
ioprio_set(struct thread *td, int which, int who, int ioprio)
{
	int class, error;

	AUDIT_ARG_CMD(which);
	AUDIT_ARG_UID(who);
	AUDIT_ARG_VALUE(ioprio);
	class = IOPRIO_PRIO_CLASS(ioprio);
	if (ioprio < 0 || class > IOPRIO_CLASS_IDLE ||
	    (class != IOPRIO_CLASS_NONE &&
	    IOPRIO_PRIO_DATA(ioprio) >= IOPRIO_NR_LEVELS))
		return (EINVAL);
	if (class == IOPRIO_CLASS_NONE)
		ioprio = 0;
	if (class == IOPRIO_CLASS_RT) {
		error = priv_check(td, PRIV_SCHED_RTPRIO);
		if (error != 0)
			return (error);
	}
	return (ioprio_targets(td, which, who, true, ioprio, NULL));
}

#ifndef _SYS_SYSPROTO_H_
struct ioprio_get_args {
	int	which;
	int	who;
};
#endif
int
sys_ioprio_get(struct thread *td, struct ioprio_get_args *uap)
{
	int error, ioprio;

	error = ioprio_get(td, uap->which, uap->who, &ioprio);
	if (error == 0)
		td->td_retval[0] = ioprio;
	return (error);
}

#ifndef _SYS_SYSPROTO_H_
struct ioprio_set_args {
	int	which;
	int	who;
	int	ioprio;
};
#endif
int
sys_ioprio_set(struct thread *td, struct ioprio_set_args *uap)
{
	return (ioprio_set(td, uap->which, uap->who, uap->ioprio));
}
