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

#include <machine/asm.h>

/*
 * long native_syscall(long num, long a0, long a1, long a2, long a3,
 *     long a4, long a5, long *carry)
 *
 * Native FreeBSD call: svc #1 in a marked binary, svc #0 otherwise.
 */
ENTRY(native_syscall)
	mov	x8, x0
	mov	x0, x1
	mov	x1, x2
	mov	x2, x3
	mov	x3, x4
	mov	x4, x5
	mov	x5, x6
#ifdef	ANDROID_SVC_NATIVE_1
	svc	#1
#else
	svc	#0
#endif
	cset	x9, cs
	str	x9, [x7]
	ret
END(native_syscall)

/*
 * long android_syscall(long num, long a0, long a1, long a2, long a3,
 *     long a4, long a5, long *carry)
 *
 * Direct Android table call through svc #0.  Bit 0 of *carry is the carry flag,
 * which is clear before the call.  Bit 1 is set if the call changed x1.
 */
ENTRY(android_syscall)
	mov	x8, x0
	mov	x0, x1
	mov	x1, x2
	mov	x2, x3
	mov	x3, x4
	mov	x4, x5
	mov	x5, x6
	mov	x10, x1
	cmn	xzr, xzr
	svc	#0
	cset	x9, cs
	cmp	x1, x10
	cset	x11, ne
	orr	x9, x9, x11, lsl #1
	str	x9, [x7]
	ret
END(android_syscall)

/*
 * Execute svc #1 with no setup.  Used to check that an unmarked
 * process still receives SIGILL.
 */
ENTRY(svc_imm1)
	svc	#1
	ret
END(svc_imm1)
