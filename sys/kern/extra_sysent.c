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

#include <sys/param.h>
#include <sys/systm.h>
#include <sys/extra_syscall.h>
#include <sys/syscall.h>
#include <sys/sysent.h>

#include <bsm/audit_kevents.h>

_Static_assert(SYS_MAXSYSCALL <= SYS_EXTRA_FIRST,
    "syscalls.master uses the numbers of the extra system calls");

#define	EXTRA_SYSENT(name, event)					\
	[SYS_##name - SYS_EXTRA_FIRST] = {				\
		.sy_narg = sizeof(struct name##_args) /			\
		    sizeof(syscallarg_t),				\
		.sy_call = (sy_call_t *)sys_##name,			\
		.sy_auevent = (event),					\
		.sy_flags = SYF_CAPENABLED,				\
		.sy_thrcnt = SY_THR_STATIC,				\
	}

static struct sysent extra_sysent[] = {
	EXTRA_SYSENT(syncfs, AUE_FSYNC),
	EXTRA_SYSENT(thr_sigqueueinfo, AUE_THR_KILL2),
	EXTRA_SYSENT(thr_get_name, AUE_NULL),
	EXTRA_SYSENT(mremap, AUE_NULL),
	EXTRA_SYSENT(rfork_ids, AUE_RFORK),
	EXTRA_SYSENT(mname, AUE_NULL),
	EXTRA_SYSENT(epoll_ctl, AUE_KEVENT),
	EXTRA_SYSENT(epoll_pwait2, AUE_KEVENT),
	EXTRA_SYSENT(extattr_get_at, AUE_EXTATTR_GET_FILE),
	EXTRA_SYSENT(extattr_set_at, AUE_EXTATTR_SET_FILE),
	EXTRA_SYSENT(extattr_list_at, AUE_EXTATTR_LIST_FILE),
	EXTRA_SYSENT(ioprio_get, AUE_NULL),
	EXTRA_SYSENT(ioprio_set, AUE_SETPRIORITY),
	EXTRA_SYSENT(sched_setattr, AUE_SCHED_SETSCHEDULER),
	EXTRA_SYSENT(sched_getattr, AUE_NULL),
};

struct sysent *
extra_sysent_lookup(u_int code)
{

	if (code < SYS_EXTRA_FIRST ||
	    code - SYS_EXTRA_FIRST >= nitems(extra_sysent))
		return (&nosys_sysent);
	return (&extra_sysent[code - SYS_EXTRA_FIRST]);
}
