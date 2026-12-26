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
#include <sys/sysctl.h>
#include <sys/wait.h>

#include <atf-c.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#define	N	1000

static u_int
counter(const char *name)
{
	char oid[128];
	size_t len;
	u_int v;

	snprintf(oid, sizeof(oid), "security.mac.test.counter.%s", name);
	len = sizeof(v);
	ATF_REQUIRE_MSG(sysctlbyname(oid, &v, &len, NULL, 0) == 0, "%s: %s",
	    oid, strerror(errno));
	return (v);
}

/*
 * mac_test(4) implements both will_transition hooks.  The framework calls
 * only the hook with flags, and other execs on the system do not move the
 * counter of the old hook either.
 */
ATF_TC_WITHOUT_HEAD(will_transition_flags);
ATF_TC_BODY(will_transition_flags, tc)
{
	u_int d, fbefore, obefore;
	pid_t pid;
	int i, status;

	obefore = counter("vnode_execve_will_transition");
	fbefore = counter("vnode_execve_will_transition_flags");
	for (i = 0; i < N; i++) {
		ATF_REQUIRE((pid = fork()) >= 0);
		if (pid == 0) {
			execl("/usr/bin/true", "true", (char *)NULL);
			_exit(127);
		}
		ATF_REQUIRE(waitpid(pid, &status, 0) == pid);
		ATF_REQUIRE(WIFEXITED(status) && WEXITSTATUS(status) == 0);
	}
	d = counter("vnode_execve_will_transition_flags") - fbefore;
	ATF_CHECK_MSG(d >= N, "vnode_execve_will_transition_flags rose by %u",
	    d);
	ATF_CHECK_EQ(obefore, counter("vnode_execve_will_transition"));
}

ATF_TP_ADD_TCS(tp)
{

	ATF_TP_ADD_TC(tp, will_transition_flags);

	return (atf_no_error());
}
