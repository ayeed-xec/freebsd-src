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

#ifndef _SECURITY_MAC_SEBSD_MAC_SEBSD_H_
#define	_SECURITY_MAC_SEBSD_MAC_SEBSD_H_

#include <sys/types.h>
#include <sys/ioccom.h>

/*
 * User interface of mac_sebsd(4).  Pointers and sizes are 64-bit fields,
 * so 32-bit and 64-bit processes share one layout.
 */

#define	SEBSD_POLICY_NAME	"sebsd"
#define	SEBSD_DEVICE		"/dev/sebsd"
#define	SEBSD_CONTEXT_MAX	4096	/* bytes of a context with its NUL */

/* Commands of mac_syscall("sebsd", call, arg). */
#define	SEBSD_GETATTR		1
#define	SEBSD_SETATTR		2
#define	SEBSD_ACCESS		3
#define	SEBSD_CREATE		4
#define	SEBSD_CONTEXT		5
#define	SEBSD_INITIAL		6
#define	SEBSD_CLASS		7

/* Thread attributes of SEBSD_GETATTR and SEBSD_SETATTR. */
#define	SEBSD_ATTR_EXEC		1
#define	SEBSD_ATTR_FSCREATE	2
#define	SEBSD_ATTR_SOCKCREATE	3
#define	SEBSD_ATTR_PREV		4

/*
 * A string or a buffer.  As input, sb_len is the length of the string
 * without a NUL.  As output, sb_len is the size of the buffer; the kernel
 * sets it to the length of the result with its NUL, also when it returns
 * ERANGE.
 */
struct sebsd_buf {
	uint64_t	sb_ptr;
	uint64_t	sb_len;
};

struct sebsd_attr_args {
	uint32_t	sa_attr;
	uint32_t	sa_pad;
	struct sebsd_buf sa_context;
};

struct sebsd_access_args {
	struct sebsd_buf sa_scontext;
	struct sebsd_buf sa_tcontext;
	uint32_t	sa_class;
	uint32_t	sa_requested;
	uint32_t	sa_allowed;
	uint32_t	sa_decided;
	uint32_t	sa_auditallow;
	uint32_t	sa_auditdeny;
	uint32_t	sa_seqno;
	uint32_t	sa_flags;
};

#define	SEBSD_AVD_PERMISSIVE	0x0001

struct sebsd_create_args {
	struct sebsd_buf sc_scontext;
	struct sebsd_buf sc_tcontext;
	struct sebsd_buf sc_name;
	struct sebsd_buf sc_result;
	uint32_t	sc_class;
	uint32_t	sc_pad;
};

struct sebsd_context_args {
	struct sebsd_buf sc_context;
	struct sebsd_buf sc_result;
};

struct sebsd_initial_args {
	struct sebsd_buf si_name;
	struct sebsd_buf si_result;
};

/*
 * SEBSD_CLASS gives the class index and, in sc_perms, 32 NUL-ended
 * permission names in permission ID order.  An unused ID has an empty
 * name.
 */
struct sebsd_class_args {
	struct sebsd_buf sc_name;
	struct sebsd_buf sc_perms;
	uint32_t	sc_index;
	uint32_t	sc_pad;
};

struct sebsd_load {
	uint64_t	sl_data;
	uint64_t	sl_len;
};

#define	SEBSDIOC_LOAD		_IOW('S', 1, struct sebsd_load)

/*
 * The status page of /dev/sebsd, with the layout of the SELinux status
 * page.  The kernel makes ss_sequence odd while it changes the page.
 */
struct sebsd_status {
	uint32_t	ss_version;
	uint32_t	ss_sequence;
	uint32_t	ss_enforcing;
	uint32_t	ss_policyload;
	uint32_t	ss_deny_unknown;
} __packed;

#define	SEBSD_STATUS_VERSION	1

#define	SEBSD_NL_FAMILY		"sebsd"
#define	SEBSD_NL_GROUP		"avc"
#define	SEBSD_NLCMD_AVC		1
#define	SEBSD_NLA_TEXT		1
#define	SEBSD_NLA_MAX		1

#endif /* !_SECURITY_MAC_SEBSD_MAC_SEBSD_H_ */
