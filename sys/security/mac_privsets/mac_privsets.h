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

#ifndef _SECURITY_MAC_PRIVSETS_MAC_PRIVSETS_H_
#define	_SECURITY_MAC_PRIVSETS_MAC_PRIVSETS_H_

#include <sys/types.h>

/*
 * The interface of the mac_privsets(4) policy, through mac_syscall(2) with
 * the policy name MAC_PRIVSETS_NAME.  A set has one bit for each Linux
 * capability number, 0 to PRIVSETS_CAP_LAST.
 */
#define	MAC_PRIVSETS_NAME	"mac_privsets"

#define	PRIVSETS_CAP_LAST	40
#define	PRIVSETS_CAP_ALL	((1ULL << (PRIVSETS_CAP_LAST + 1)) - 1)
#define	PRIVSETS_CAP_BIT(cap)	(1ULL << (cap))

/* The calls. */
#define	PRIVSETS_GET		1	/* capget(2) */
#define	PRIVSETS_SET		2	/* capset(2) */
#define	PRIVSETS_BOUND_DROP	3	/* PR_CAPBSET_DROP */
#define	PRIVSETS_AMBIENT	4	/* PR_CAP_AMBIENT */
#define	PRIVSETS_SECUREBITS	5	/* PR_SET_SECUREBITS, PR_SET_KEEPCAPS */

/* The securebits word, with the Linux values. */
#define	PRIVSETS_SECBIT_NOROOT			0x01
#define	PRIVSETS_SECBIT_NOROOT_LOCKED		0x02
#define	PRIVSETS_SECBIT_NO_SETUID_FIXUP		0x04
#define	PRIVSETS_SECBIT_NO_SETUID_FIXUP_LOCKED	0x08
#define	PRIVSETS_SECBIT_KEEP_CAPS		0x10
#define	PRIVSETS_SECBIT_KEEP_CAPS_LOCKED	0x20
#define	PRIVSETS_SECBIT_NO_CAP_AMBIENT_RAISE	0x40
#define	PRIVSETS_SECBIT_NO_CAP_AMBIENT_RAISE_LOCKED 0x80
#define	PRIVSETS_SECBIT_ALL			0xff

struct privsets {
	uint64_t	ps_effective;
	uint64_t	ps_permitted;
	uint64_t	ps_inheritable;
	uint64_t	ps_bounding;
	uint64_t	ps_ambient;
	uint32_t	ps_securebits;
	uint32_t	ps_spare;	/* 0 */
};

struct privsets_args {
	pid_t		pa_pid;		/* PRIVSETS_GET: 0 or a process id */
	int		pa_cap;		/* PRIVSETS_BOUND_DROP */
	struct privsets	pa_sets;
};

#endif /* !_SECURITY_MAC_PRIVSETS_MAC_PRIVSETS_H_ */
