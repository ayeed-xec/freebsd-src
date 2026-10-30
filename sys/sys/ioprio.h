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

#ifndef _SYS_IOPRIO_H_
#define	_SYS_IOPRIO_H_

/* The targets of ioprio_get(2) and ioprio_set(2). */
#define	IOPRIO_WHO_PROCESS	1	/* a thread or process */
#define	IOPRIO_WHO_PGRP		2	/* a process group */
#define	IOPRIO_WHO_USER		3	/* a real user id */

/* The classes. */
#define	IOPRIO_CLASS_NONE	0	/* follows the nice value */
#define	IOPRIO_CLASS_RT		1	/* realtime */
#define	IOPRIO_CLASS_BE		2	/* best effort */
#define	IOPRIO_CLASS_IDLE	3	/* idle */

#define	IOPRIO_CLASS_SHIFT	13
#define	IOPRIO_PRIO_MASK	((1 << IOPRIO_CLASS_SHIFT) - 1)
#define	IOPRIO_NR_LEVELS	8	/* levels 0 (highest) to 7 */

#define	IOPRIO_PRIO_VALUE(class, data)					\
	(((class) << IOPRIO_CLASS_SHIFT) | (data))
#define	IOPRIO_PRIO_CLASS(ioprio)	((ioprio) >> IOPRIO_CLASS_SHIFT)
#define	IOPRIO_PRIO_DATA(ioprio)	((ioprio) & IOPRIO_PRIO_MASK)

#ifdef _KERNEL
struct thread;

u_short	ioprio_effective(struct thread *td);
#else
#include <sys/cdefs.h>

__BEGIN_DECLS
int	ioprio_get(int _which, int _who);
int	ioprio_set(int _which, int _who, int _ioprio);
__END_DECLS
#endif

#endif /* !_SYS_IOPRIO_H_ */
