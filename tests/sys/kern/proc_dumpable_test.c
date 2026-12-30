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
 * PROC_DUMPABLE_CTL and PROC_DUMPABLE_STATUS of procctl(2).  A child
 * reports its result with its exit status, so that only the parent uses
 * the ATF macros.
 */

#include <sys/param.h>
#include <sys/procctl.h>
#include <sys/ptrace.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/user.h>
#include <sys/wait.h>

#include <atf-c.h>
#include <errno.h>
#include <limits.h>
#include <signal.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define	NOBODY		65534
#define	CORE_NAME	"proc_dumpable_test.core"

static int	attach_after_setuid(bool);
static int	become_nobody(void);
static void	check_exit(pid_t, int);
static int	ctl(pid_t, int);
static pid_t	paused_child(int);
static int	self_status(void);
static int	status_of(pid_t);
static int	traced_disable(bool);
static void	wait_for_exec(pid_t, const char *);

/* The dumpable status of a process; the ATF macros make it fatal. */
static int
status_of(pid_t pid)
{
	int status;

	ATF_REQUIRE_MSG(procctl(P_PID, pid, PROC_DUMPABLE_STATUS, &status) ==
	    0, "PROC_DUMPABLE_STATUS: %s", strerror(errno));
	return (status);
}

/* The status of the calling process, or -1, for use in a child. */
static int
self_status(void)
{
	int status;

	if (procctl(P_PID, 0, PROC_DUMPABLE_STATUS, &status) != 0)
		return (-1);
	return (status);
}

/* Return 0 or the error of PROC_DUMPABLE_CTL. */
static int
ctl(pid_t pid, int state)
{
	if (procctl(P_PID, pid, PROC_DUMPABLE_CTL, &state) == 0)
		return (0);
	return (errno);
}

static int
become_nobody(void)
{
	gid_t gid;

	gid = NOBODY;
	if (setgroups(1, &gid) != 0 || setgid(gid) != 0 || setuid(NOBODY) != 0)
		return (-1);
	return (0);
}

static void
check_exit(pid_t pid, int code)
{
	int status;

	ATF_REQUIRE_EQ(waitpid(pid, &status, 0), pid);
	ATF_REQUIRE_MSG(WIFEXITED(status), "status %#x", status);
	ATF_REQUIRE_EQ_MSG(WEXITSTATUS(status), code, "child exit status %d",
	    WEXITSTATUS(status));
}

/*
 * A child that first sets its dumpable state (0 leaves it), then waits in
 * pause(2).  The parent returns when the child is ready.
 */
static pid_t
paused_child(int state)
{
	pid_t pid;
	int fd[2];
	char c;

	ATF_REQUIRE_EQ(pipe(fd), 0);
	pid = fork();
	ATF_REQUIRE_MSG(pid >= 0, "fork: %s", strerror(errno));
	if (pid == 0) {
		if (state != 0 && ctl(0, state) != 0)
			_exit(1);
		if (write(fd[1], "r", 1) != 1)
			_exit(2);
		for (;;)
			pause();
	}
	ATF_REQUIRE_EQ(close(fd[1]), 0);
	ATF_REQUIRE_EQ(read(fd[0], &c, 1), 1);
	ATF_REQUIRE_EQ(close(fd[0]), 0);
	return (pid);
}

/* Wait until process pid runs the program called comm. */
static void
wait_for_exec(pid_t pid, const char *comm)
{
	struct kinfo_proc kp;
	size_t len;
	int i, mib[4];

	mib[0] = CTL_KERN;
	mib[1] = KERN_PROC;
	mib[2] = KERN_PROC_PID;
	mib[3] = pid;
	for (i = 0; i < 1000; i++) {
		len = sizeof(kp);
		ATF_REQUIRE_EQ(sysctl(mib, nitems(mib), &kp, &len, NULL, 0),
		    0);
		if (strcmp(kp.ki_comm, comm) == 0)
			return;
		usleep(10000);
	}
	atf_tc_fail("the child did not execute %s", comm);
}

/*
 * A target child changes its uid and, if enable is true, makes itself
 * dumpable.  A debugger child with the same uid attaches to it.  Return
 * the exit status of the debugger: 0 if the attach and the detach worked,
 * 10 for EPERM.
 */
static int
attach_after_setuid(bool enable)
{
	pid_t dbg, target;
	int code, fd[2], status;
	char c;

	ATF_REQUIRE_EQ(pipe(fd), 0);
	target = fork();
	ATF_REQUIRE(target >= 0);
	if (target == 0) {
		if (become_nobody() != 0)
			_exit(1);
		if (enable && ctl(0, PROC_DUMPABLE_ENABLE) != 0)
			_exit(2);
		if (self_status() != (enable ? PROC_DUMPABLE_ENABLE :
		    PROC_DUMPABLE_DISABLE))
			_exit(3);
		if (write(fd[1], "r", 1) != 1)
			_exit(4);
		for (;;)
			pause();
	}
	ATF_REQUIRE_EQ(close(fd[1]), 0);
	ATF_REQUIRE_EQ(read(fd[0], &c, 1), 1);

	dbg = fork();
	ATF_REQUIRE(dbg >= 0);
	if (dbg == 0) {
		if (become_nobody() != 0)
			_exit(1);
		if (ptrace(PT_ATTACH, target, NULL, 0) != 0)
			_exit(errno == EPERM ? 10 : 11);
		if (waitpid(target, &status, 0) != target ||
		    !WIFSTOPPED(status))
			_exit(12);
		if (ptrace(PT_DETACH, target, (caddr_t)1, 0) != 0)
			_exit(13);
		_exit(0);
	}
	ATF_REQUIRE_EQ(waitpid(dbg, &status, 0), dbg);
	ATF_REQUIRE(WIFEXITED(status));
	code = WEXITSTATUS(status);
	ATF_REQUIRE_EQ(kill(target, SIGKILL), 0);
	ATF_REQUIRE_EQ(waitpid(target, &status, 0), target);
	return (code);
}

ATF_TC_WITHOUT_HEAD(status_default);
ATF_TC_BODY(status_default, tc)
{
	ATF_REQUIRE_EQ(status_of(0), PROC_DUMPABLE_ENABLE);
	ATF_REQUIRE_EQ(status_of(getpid()), PROC_DUMPABLE_ENABLE);
}

ATF_TC_WITHOUT_HEAD(ctl_disable_enable);
ATF_TC_BODY(ctl_disable_enable, tc)
{
	ATF_REQUIRE_EQ(ctl(0, PROC_DUMPABLE_DISABLE), 0);
	ATF_REQUIRE_EQ(status_of(0), PROC_DUMPABLE_DISABLE);
	ATF_REQUIRE_EQ(ctl(0, PROC_DUMPABLE_ENABLE), 0);
	ATF_REQUIRE_EQ(status_of(0), PROC_DUMPABLE_ENABLE);
	ATF_REQUIRE_EQ(ctl(getpid(), PROC_DUMPABLE_DISABLE), 0);
	ATF_REQUIRE_EQ(status_of(getpid()), PROC_DUMPABLE_DISABLE);
}

ATF_TC_WITHOUT_HEAD(ctl_einval);
ATF_TC_BODY(ctl_einval, tc)
{
	int state;

	ATF_REQUIRE_EQ(ctl(0, 0), EINVAL);
	ATF_REQUIRE_EQ(ctl(0, 3), EINVAL);
	ATF_REQUIRE_EQ(ctl(0, -1), EINVAL);
	state = PROC_DUMPABLE_DISABLE;
	ATF_REQUIRE_ERRNO(EINVAL,
	    procctl(P_PGID, 0, PROC_DUMPABLE_CTL, &state) == -1);
	ATF_REQUIRE_ERRNO(EINVAL,
	    procctl(P_PGID, 0, PROC_DUMPABLE_STATUS, &state) == -1);
	ATF_REQUIRE_EQ(status_of(0), PROC_DUMPABLE_ENABLE);
}

ATF_TC_WITHOUT_HEAD(ctl_other_eperm);
ATF_TC_BODY(ctl_other_eperm, tc)
{
	pid_t pid;
	int status;

	pid = paused_child(0);
	ATF_REQUIRE_EQ(ctl(pid, PROC_DUMPABLE_ENABLE), EPERM);
	ATF_REQUIRE_EQ(ctl(pid, PROC_DUMPABLE_DISABLE), EPERM);
	ATF_REQUIRE_EQ(status_of(pid), PROC_DUMPABLE_ENABLE);
	ATF_REQUIRE_EQ(kill(pid, SIGKILL), 0);
	ATF_REQUIRE_EQ(waitpid(pid, &status, 0), pid);
}

ATF_TC_WITHOUT_HEAD(ctl_esrch);
ATF_TC_BODY(ctl_esrch, tc)
{
	int state;

	ATF_REQUIRE_EQ(ctl(INT_MAX, PROC_DUMPABLE_ENABLE), ESRCH);
	ATF_REQUIRE_ERRNO(ESRCH,
	    procctl(P_PID, INT_MAX, PROC_DUMPABLE_STATUS, &state) == -1);
}

ATF_TC_WITHOUT_HEAD(status_other);
ATF_TC_BODY(status_other, tc)
{
	pid_t pid;
	int status;

	pid = paused_child(PROC_DUMPABLE_DISABLE);
	ATF_REQUIRE_EQ(status_of(pid), PROC_DUMPABLE_DISABLE);
	ATF_REQUIRE_EQ(status_of(0), PROC_DUMPABLE_ENABLE);
	ATF_REQUIRE_EQ(kill(pid, SIGKILL), 0);
	ATF_REQUIRE_EQ(waitpid(pid, &status, 0), pid);
}

/* A change of the uid makes the process not dumpable; issetugid(2) stays. */
ATF_TC(setuid_resets);
ATF_TC_HEAD(setuid_resets, tc)
{
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(setuid_resets, tc)
{
	pid_t pid;

	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		if (become_nobody() != 0)
			_exit(1);
		if (self_status() != PROC_DUMPABLE_DISABLE)
			_exit(2);
		if (ctl(0, PROC_DUMPABLE_ENABLE) != 0 ||
		    self_status() != PROC_DUMPABLE_ENABLE)
			_exit(3);
		if (issetugid() != 1)
			_exit(4);
		_exit(0);
	}
	check_exit(pid, 0);
}

ATF_TC(setuid_enable_attach);
ATF_TC_HEAD(setuid_enable_attach, tc)
{
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(setuid_enable_attach, tc)
{
	ATF_REQUIRE_EQ(attach_after_setuid(false), 10);
	ATF_REQUIRE_EQ(attach_after_setuid(true), 0);
}

ATF_TC(setuid_again_resets);
ATF_TC_HEAD(setuid_again_resets, tc)
{
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(setuid_again_resets, tc)
{
	pid_t pid;

	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		if (seteuid(NOBODY) != 0)
			_exit(1);
		if (ctl(0, PROC_DUMPABLE_ENABLE) != 0 ||
		    self_status() != PROC_DUMPABLE_ENABLE)
			_exit(2);
		if (seteuid(0) != 0)
			_exit(3);
		if (self_status() != PROC_DUMPABLE_DISABLE)
			_exit(4);
		_exit(0);
	}
	check_exit(pid, 0);
}

ATF_TC_WITHOUT_HEAD(exec_resets);
ATF_TC_BODY(exec_resets, tc)
{
	pid_t pid;
	int status;

	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		if (ctl(0, PROC_DUMPABLE_DISABLE) != 0)
			_exit(1);
		execl("/bin/sleep", "sleep", "30", NULL);
		_exit(2);
	}
	wait_for_exec(pid, "sleep");
	ATF_REQUIRE_EQ(status_of(pid), PROC_DUMPABLE_ENABLE);
	ATF_REQUIRE_EQ(kill(pid, SIGKILL), 0);
	ATF_REQUIRE_EQ(waitpid(pid, &status, 0), pid);
}

/* An exec also ends an enable; P_SUGID stays, so the status is disable. */
ATF_TC(exec_resets_allow);
ATF_TC_HEAD(exec_resets_allow, tc)
{
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(exec_resets_allow, tc)
{
	pid_t pid;
	int status;

	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		if (seteuid(NOBODY) != 0 || ctl(0, PROC_DUMPABLE_ENABLE) != 0)
			_exit(1);
		execl("/bin/sleep", "sleep", "30", NULL);
		_exit(2);
	}
	wait_for_exec(pid, "sleep");
	ATF_REQUIRE_EQ(status_of(pid), PROC_DUMPABLE_DISABLE);
	ATF_REQUIRE_EQ(kill(pid, SIGKILL), 0);
	ATF_REQUIRE_EQ(waitpid(pid, &status, 0), pid);
}

ATF_TC_WITHOUT_HEAD(fork_inherits);
ATF_TC_BODY(fork_inherits, tc)
{
	pid_t pid;

	ATF_REQUIRE_EQ(ctl(0, PROC_DUMPABLE_DISABLE), 0);
	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0)
		_exit(self_status() == PROC_DUMPABLE_DISABLE ? 0 : 1);
	check_exit(pid, 0);
}

ATF_TC(fork_inherits_allow);
ATF_TC_HEAD(fork_inherits_allow, tc)
{
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(fork_inherits_allow, tc)
{
	pid_t pid, pid2;
	int status;

	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		if (become_nobody() != 0 || ctl(0, PROC_DUMPABLE_ENABLE) != 0)
			_exit(1);
		pid2 = fork();
		if (pid2 == -1)
			_exit(2);
		if (pid2 == 0)
			_exit(self_status() == PROC_DUMPABLE_ENABLE ? 0 : 1);
		if (waitpid(pid2, &status, 0) != pid2 || !WIFEXITED(status))
			_exit(3);
		_exit(WEXITSTATUS(status) == 0 ? 0 : 4);
	}
	check_exit(pid, 0);
}

ATF_TC(disable_attach_eperm);
ATF_TC_HEAD(disable_attach_eperm, tc)
{
	atf_tc_set_md_var(tc, "require.user", "unprivileged");
}
ATF_TC_BODY(disable_attach_eperm, tc)
{
	pid_t pid;
	int status;

	pid = paused_child(PROC_DUMPABLE_DISABLE);
	ATF_REQUIRE_ERRNO(EPERM, ptrace(PT_ATTACH, pid, NULL, 0) == -1);
	ATF_REQUIRE_EQ(kill(pid, SIGKILL), 0);
	ATF_REQUIRE_EQ(waitpid(pid, &status, 0), pid);

	pid = paused_child(0);
	ATF_REQUIRE_EQ(ptrace(PT_ATTACH, pid, NULL, 0), 0);
	ATF_REQUIRE_EQ(waitpid(pid, &status, 0), pid);
	ATF_REQUIRE(WIFSTOPPED(status));
	ATF_REQUIRE_EQ(ptrace(PT_DETACH, pid, (caddr_t)1, 0), 0);
	ATF_REQUIRE_EQ(kill(pid, SIGKILL), 0);
	ATF_REQUIRE_EQ(waitpid(pid, &status, 0), pid);
}

/*
 * A debugger child traces a target child.  The target makes itself not
 * dumpable and stops, then makes itself dumpable and stops again.  The
 * debugger keeps its access: a request, the continue and the detach work.
 * The target then makes itself not dumpable again, and a new attach of a
 * debugger without privilege gives EPERM.  With setuid, both first change
 * their uid to nobody, and the target, now with P_SUGID, allows debugging
 * again before the attach.  The target exits with 0 when its own calls gave
 * the right results.  Return the exit status of the debugger: 0, or the
 * number of the step that failed.
 */
static int
traced_disable(bool setuid)
{
	struct ptrace_lwpinfo pl;
	ssize_t n;
	pid_t dbg, target;
	int code, go[2], ready[2], status;
	char c;

	ATF_REQUIRE_EQ(pipe(go), 0);
	ATF_REQUIRE_EQ(pipe(ready), 0);
	target = fork();
	ATF_REQUIRE(target >= 0);
	if (target == 0) {
		(void)close(go[1]);
		(void)close(ready[0]);
		if (setuid && (become_nobody() != 0 ||
		    ctl(0, PROC_DUMPABLE_ENABLE) != 0))
			_exit(1);
		if (write(ready[1], "r", 1) != 1)
			_exit(2);
		/* The attach of the debugger can interrupt the read. */
		while ((n = read(go[0], &c, 1)) == -1 && errno == EINTR)
			;
		if (n != 1)
			_exit(2);
		if (ctl(0, PROC_DUMPABLE_DISABLE) != 0 ||
		    self_status() != PROC_DUMPABLE_DISABLE)
			_exit(3);
		raise(SIGSTOP);
		if (ctl(0, PROC_DUMPABLE_ENABLE) != 0 ||
		    self_status() != PROC_DUMPABLE_ENABLE)
			_exit(4);
		raise(SIGSTOP);
		if (ctl(0, PROC_DUMPABLE_DISABLE) != 0 ||
		    write(ready[1], "d", 1) != 1 || read(go[0], &c, 1) != 1)
			_exit(5);
		_exit(0);
	}
	dbg = fork();
	ATF_REQUIRE(dbg >= 0);
	if (dbg == 0) {
		(void)close(go[0]);
		(void)close(ready[1]);
		if (setuid && become_nobody() != 0)
			_exit(1);
		if (read(ready[0], &c, 1) != 1)
			_exit(2);
		if (ptrace(PT_ATTACH, target, NULL, 0) != 0)
			_exit(3);
		if (waitpid(target, &status, 0) != target ||
		    !WIFSTOPPED(status))
			_exit(4);
		if (ptrace(PT_CONTINUE, target, (caddr_t)1, 0) != 0 ||
		    write(go[1], "g", 1) != 1)
			_exit(5);
		if (waitpid(target, &status, 0) != target ||
		    !WIFSTOPPED(status) || WSTOPSIG(status) != SIGSTOP)
			_exit(6);
		if (ptrace(PT_LWPINFO, target, (caddr_t)&pl, sizeof(pl)) != 0 ||
		    ptrace(PT_CONTINUE, target, (caddr_t)1, 0) != 0)
			_exit(7);
		if (waitpid(target, &status, 0) != target ||
		    !WIFSTOPPED(status) || WSTOPSIG(status) != SIGSTOP)
			_exit(8);
		if (ptrace(PT_DETACH, target, (caddr_t)1, 0) != 0)
			_exit(9);
		if (read(ready[0], &c, 1) != 1)
			_exit(10);
		if (geteuid() != 0) {
			if (ptrace(PT_ATTACH, target, NULL, 0) != -1 ||
			    errno != EPERM)
				_exit(11);
		}
		if (write(go[1], "g", 1) != 1)
			_exit(12);
		_exit(0);
	}
	ATF_REQUIRE_EQ(close(go[0]), 0);
	ATF_REQUIRE_EQ(close(go[1]), 0);
	ATF_REQUIRE_EQ(close(ready[0]), 0);
	ATF_REQUIRE_EQ(close(ready[1]), 0);
	ATF_REQUIRE_EQ(waitpid(dbg, &status, 0), dbg);
	ATF_REQUIRE(WIFEXITED(status));
	code = WEXITSTATUS(status);
	if (code != 0)
		(void)kill(target, SIGKILL);
	ATF_REQUIRE_EQ(waitpid(target, &status, 0), target);
	if (code == 0) {
		ATF_REQUIRE_MSG(WIFEXITED(status), "status %#x", status);
		ATF_REQUIRE_EQ_MSG(WEXITSTATUS(status), 0,
		    "target exit status %d", WEXITSTATUS(status));
	}
	return (code);
}

/*
 * A traced process changes its state, and its debugger keeps working:
 * PROC_TRACE_CTL gives EBUSY in that case.
 */
ATF_TC_WITHOUT_HEAD(traced_ctl);
ATF_TC_BODY(traced_ctl, tc)
{
	int code;

	code = traced_disable(false);
	ATF_REQUIRE_EQ_MSG(code, 0, "debugger failed at step %d", code);
}

/* The same for a target with P_SUGID that allowed debugging again. */
ATF_TC(traced_setuid_ctl);
ATF_TC_HEAD(traced_setuid_ctl, tc)
{
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(traced_setuid_ctl, tc)
{
	int code;

	code = traced_disable(true);
	ATF_REQUIRE_EQ_MSG(code, 0, "debugger failed at step %d", code);
}

ATF_TC_WITHOUT_HEAD(coredump_disable);
ATF_TC_BODY(coredump_disable, tc)
{
	struct rlimit rl;
	char corefile[MAXPATHLEN];
	size_t len;
	pid_t pid;
	int on, status;

	len = sizeof(on);
	ATF_REQUIRE_EQ(sysctlbyname("kern.coredump", &on, &len, NULL, 0), 0);
	len = sizeof(corefile);
	ATF_REQUIRE_EQ(sysctlbyname("kern.corefile", corefile, &len, NULL, 0),
	    0);
	if (on == 0 || strcmp(corefile, "%N.core") != 0)
		atf_tc_skip("core dumps are off or not named %%N.core");

	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		rl.rlim_cur = rl.rlim_max = RLIM_INFINITY;
		if (setrlimit(RLIMIT_CORE, &rl) != 0 ||
		    ctl(0, PROC_DUMPABLE_DISABLE) != 0)
			_exit(1);
		abort();
	}
	ATF_REQUIRE_EQ(waitpid(pid, &status, 0), pid);
	ATF_REQUIRE(WIFSIGNALED(status));
	ATF_REQUIRE(!WCOREDUMP(status));
	ATF_REQUIRE_ERRNO(ENOENT, access(CORE_NAME, F_OK) == -1);
}

ATF_TC(coredump_setuid_enable);
ATF_TC_HEAD(coredump_setuid_enable, tc)
{
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(coredump_setuid_enable, tc)
{
	struct rlimit rl;
	char corefile[MAXPATHLEN];
	size_t len;
	pid_t pid;
	int enable, on, status, sugid;

	len = sizeof(on);
	ATF_REQUIRE_EQ(sysctlbyname("kern.coredump", &on, &len, NULL, 0), 0);
	len = sizeof(sugid);
	ATF_REQUIRE_EQ(sysctlbyname("kern.sugid_coredump", &sugid, &len,
	    NULL, 0), 0);
	len = sizeof(corefile);
	ATF_REQUIRE_EQ(sysctlbyname("kern.corefile", corefile, &len, NULL, 0),
	    0);
	if (on == 0 || sugid != 0 || strcmp(corefile, "%N.core") != 0)
		atf_tc_skip("needs kern.coredump 1, kern.sugid_coredump 0 "
		    "and kern.corefile %%N.core");
	/* The child writes its core with the uid nobody. */
	ATF_REQUIRE_EQ(chmod(".", 01777), 0);

	for (enable = 0; enable <= 1; enable++) {
		(void)unlink(CORE_NAME);
		pid = fork();
		ATF_REQUIRE(pid >= 0);
		if (pid == 0) {
			rl.rlim_cur = rl.rlim_max = RLIM_INFINITY;
			if (setrlimit(RLIMIT_CORE, &rl) != 0 ||
			    seteuid(NOBODY) != 0)
				_exit(1);
			if (enable && ctl(0, PROC_DUMPABLE_ENABLE) != 0)
				_exit(2);
			abort();
		}
		ATF_REQUIRE_EQ(waitpid(pid, &status, 0), pid);
		ATF_REQUIRE(WIFSIGNALED(status));
		ATF_REQUIRE_EQ_MSG(WCOREDUMP(status) != 0, enable != 0,
		    "enable %d: core dump %d", enable, WCOREDUMP(status));
		ATF_REQUIRE_EQ(access(CORE_NAME, F_OK) == 0, enable != 0);
	}
}

/* PROC_TRACE_CTL and PROC_TRACE_STATUS do not change. */
ATF_TC_WITHOUT_HEAD(trace_ctl_unchanged);
ATF_TC_BODY(trace_ctl_unchanged, tc)
{
	pid_t pid;
	int state, status;

	ATF_REQUIRE_EQ(procctl(P_PID, 0, PROC_TRACE_STATUS, &status), 0);
	ATF_REQUIRE_EQ(status, 0);
	ATF_REQUIRE_EQ(ctl(0, PROC_DUMPABLE_DISABLE), 0);
	ATF_REQUIRE_EQ(procctl(P_PID, 0, PROC_TRACE_STATUS, &status), 0);
	ATF_REQUIRE_EQ(status, 0);
	ATF_REQUIRE_EQ(ctl(0, PROC_DUMPABLE_ENABLE), 0);

	pid = paused_child(0);
	ATF_REQUIRE_EQ(ptrace(PT_ATTACH, pid, NULL, 0), 0);
	ATF_REQUIRE_EQ(waitpid(pid, &status, 0), pid);
	ATF_REQUIRE(WIFSTOPPED(status));
	state = PROC_TRACE_CTL_DISABLE;
	ATF_REQUIRE_ERRNO(EBUSY,
	    procctl(P_PID, pid, PROC_TRACE_CTL, &state) == -1);
	ATF_REQUIRE_EQ(procctl(P_PID, pid, PROC_TRACE_STATUS, &status), 0);
	ATF_REQUIRE_EQ(status, getpid());
	ATF_REQUIRE_EQ(ptrace(PT_DETACH, pid, (caddr_t)1, 0), 0);
	ATF_REQUIRE_EQ(kill(pid, SIGKILL), 0);
	ATF_REQUIRE_EQ(waitpid(pid, &status, 0), pid);
}

ATF_TC_WITHOUT_HEAD(notrace_status);
ATF_TC_BODY(notrace_status, tc)
{
	int state;

	state = PROC_TRACE_CTL_DISABLE;
	ATF_REQUIRE_EQ(procctl(P_PID, 0, PROC_TRACE_CTL, &state), 0);
	ATF_REQUIRE_EQ(status_of(0), PROC_DUMPABLE_DISABLE);
	ATF_REQUIRE_EQ(ctl(0, PROC_DUMPABLE_ENABLE), 0);
	ATF_REQUIRE_EQ(status_of(0), PROC_DUMPABLE_DISABLE);
	state = PROC_TRACE_CTL_ENABLE;
	ATF_REQUIRE_EQ(procctl(P_PID, 0, PROC_TRACE_CTL, &state), 0);
	ATF_REQUIRE_EQ(status_of(0), PROC_DUMPABLE_ENABLE);
}

ATF_TP_ADD_TCS(tp)
{
	ATF_TP_ADD_TC(tp, status_default);
	ATF_TP_ADD_TC(tp, ctl_disable_enable);
	ATF_TP_ADD_TC(tp, ctl_einval);
	ATF_TP_ADD_TC(tp, ctl_other_eperm);
	ATF_TP_ADD_TC(tp, ctl_esrch);
	ATF_TP_ADD_TC(tp, status_other);
	ATF_TP_ADD_TC(tp, setuid_resets);
	ATF_TP_ADD_TC(tp, setuid_enable_attach);
	ATF_TP_ADD_TC(tp, setuid_again_resets);
	ATF_TP_ADD_TC(tp, exec_resets);
	ATF_TP_ADD_TC(tp, exec_resets_allow);
	ATF_TP_ADD_TC(tp, fork_inherits);
	ATF_TP_ADD_TC(tp, fork_inherits_allow);
	ATF_TP_ADD_TC(tp, disable_attach_eperm);
	ATF_TP_ADD_TC(tp, traced_ctl);
	ATF_TP_ADD_TC(tp, traced_setuid_ctl);
	ATF_TP_ADD_TC(tp, coredump_disable);
	ATF_TP_ADD_TC(tp, coredump_setuid_enable);
	ATF_TP_ADD_TC(tp, trace_ctl_unchanged);
	ATF_TP_ADD_TC(tp, notrace_status);

	return (atf_no_error());
}
