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
#include <sys/capsicum.h>
#include <sys/wait.h>

#include <atf-c.h>
#include <errno.h>
#include <signal.h>
#include <unistd.h>

#include "extra_syscalls.h"

ATF_TC(unknown_number);
ATF_TC_HEAD(unknown_number, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Numbers around the extra system calls give ENOSYS");
}
ATF_TC_BODY(unknown_number, tc)
{
	const int codes[] = { SYS_MAXSYSCALL, SYS_EXTRA_FIRST - 1,
	    SYS_sched_getattr + 1, SYS_syncfs + 0x10000, -1 };
	u_int i;

	/* An unknown call also sends SIGSYS. */
	ATF_REQUIRE(signal(SIGSYS, SIG_IGN) != SIG_ERR);
	for (i = 0; i < nitems(codes); i++) {
		ATF_CHECK_ERRNO(ENOSYS, syscall(codes[i], -1) == -1);
		ATF_CHECK_ERRNO(ENOSYS, __syscall(codes[i], -1) == -1);
	}
}

ATF_TC(indirect);
ATF_TC_HEAD(indirect, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "syscall(2) and __syscall(2) reach the extra system calls");
}
ATF_TC_BODY(indirect, tc)
{

	ATF_CHECK_ERRNO(EBADF, syncfs(-1) == -1);
	ATF_CHECK_ERRNO(EBADF, syscall(SYS_syncfs, -1) == -1);
	ATF_CHECK_ERRNO(EBADF, __syscall(SYS_syncfs, -1) == -1);
}

ATF_TC(capability_mode);
ATF_TC_HEAD(capability_mode, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "The extra system calls work in capability mode");
}
ATF_TC_BODY(capability_mode, tc)
{
	pid_t pid;
	int status;

	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		if (cap_enter() != 0)
			_exit(1);
		_exit(syncfs(-1) == -1 && errno == EBADF ? 0 : 2);
	}
	ATF_REQUIRE_EQ(pid, waitpid(pid, &status, 0));
	ATF_REQUIRE(WIFEXITED(status));
	ATF_CHECK_EQ(0, WEXITSTATUS(status));
}

ATF_TP_ADD_TCS(tp)
{
	ATF_TP_ADD_TC(tp, unknown_number);
	ATF_TP_ADD_TC(tp, indirect);
	ATF_TP_ADD_TC(tp, capability_mode);

	return (atf_no_error());
}
