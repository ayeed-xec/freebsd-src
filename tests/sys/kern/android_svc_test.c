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
#include <sys/ioctl.h>
#include <sys/ptrace.h>
#include <sys/wait.h>

#include <bsm/audit.h>
#include <bsm/audit_kevents.h>
#include <security/audit/audit_ioctl.h>

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <atf-c.h>

static const char *
helper_dir(const atf_tc_t *tc)
{
	const char *dir;

	dir = atf_tc_get_config_var(tc, "srcdir");
	if (dir == NULL || *dir == '\0')
		dir = getenv("ANDROID_SVC_HELPER_DIR");
	if (dir == NULL || *dir == '\0')
		dir = ".";
	return (dir);
}

static void
helper_path(const atf_tc_t *tc, char *buf, size_t sz, const char *name)
{
	snprintf(buf, sz, "%s/%s", helper_dir(tc), name);
}

/*
 * Run a helper, capturing stdout.  Returns 0 when it exited with status 0.
 */
static int
run_helper(const atf_tc_t *tc, const char *helper, const char *mode,
    const char *extra, char *out, size_t outsz)
{
	char path[PATH_MAX];
	int fds[2], status;
	pid_t pid;
	ssize_t n;
	size_t used = 0;

	helper_path(tc, path, sizeof(path), helper);
	if (out != NULL && outsz > 0)
		out[0] = '\0';
	if (pipe(fds) != 0)
		atf_tc_fail("pipe: %s", strerror(errno));
	pid = fork();
	if (pid < 0)
		atf_tc_fail("fork: %s", strerror(errno));
	if (pid == 0) {
		close(fds[0]);
		if (dup2(fds[1], STDOUT_FILENO) < 0)
			_exit(126);
		close(fds[1]);
		if (extra != NULL)
			execl(path, path, mode, extra, (char *)NULL);
		else
			execl(path, path, mode, (char *)NULL);
		_exit(127);
	}
	close(fds[1]);
	if (out != NULL && outsz > 0) {
		while ((n = read(fds[0], out + used, outsz - 1 - used)) > 0) {
			used += (size_t)n;
			if (used >= outsz - 1)
				break;
		}
		out[used] = '\0';
	} else {
		char discard[256];

		while (read(fds[0], discard, sizeof(discard)) > 0)
			;
	}
	close(fds[0]);
	if (waitpid(pid, &status, 0) != pid)
		atf_tc_fail("waitpid: %s", strerror(errno));
	if (!WIFEXITED(status))
		return (-1);
	return (WEXITSTATUS(status));
}

static void
expect_helper_ok(const atf_tc_t *tc, const char *helper, const char *mode)
{
	char out[16384];
	int rc;

	rc = run_helper(tc, helper, mode, NULL, out, sizeof(out));
	ATF_CHECK_MSG(rc == 0,
	    "%s %s exited with %d, output:\n%s", helper, mode, rc, out);
	ATF_CHECK_MSG(strstr(out, "RESULT_OK ") != NULL,
	    "%s %s output:\n%s", helper, mode, out);
}

ATF_TC_WITHOUT_HEAD(routing);
ATF_TC_BODY(routing, tc)
{
	expect_helper_ok(tc, "android_svc_helper_marked", "routing");
}

ATF_TC_WITHOUT_HEAD(syscalls);
ATF_TC_BODY(syscalls, tc)
{
	expect_helper_ok(tc, "android_svc_helper_marked", "syscalls");
}

ATF_TC_WITHOUT_HEAD(futex);
ATF_TC_BODY(futex, tc)
{
	expect_helper_ok(tc, "android_svc_helper_marked", "futex");
}

ATF_TC_WITHOUT_HEAD(signal);
ATF_TC_BODY(signal, tc)
{
	expect_helper_ok(tc, "android_svc_helper_marked", "signal");
}

/* The kernel must record the native error of a failed Android call. */
ATF_TC_WITHOUT_HEAD(native_error);
ATF_TC_BODY(native_error, tc)
{
	char path[PATH_MAX];
	struct ptrace_lwpinfo pl;
	struct ptrace_sc_ret psr;
	pid_t pid;
	int status;
	bool found;

	helper_path(tc, path, sizeof(path), "android_svc_helper_marked");
	ATF_REQUIRE((pid = fork()) != -1);
	if (pid == 0) {
		if (ptrace(PT_TRACE_ME, 0, NULL, 0) == 0)
			execl(path, path, "bad_close", (char *)NULL);
		_exit(127);
	}
	found = false;
	for (;;) {
		ATF_REQUIRE_EQ(pid, waitpid(pid, &status, 0));
		if (!WIFSTOPPED(status))
			break;
		ATF_REQUIRE_EQ(0, ptrace(PT_LWPINFO, pid, (caddr_t)&pl,
		    sizeof(pl)));
		if ((pl.pl_flags & PL_FLAG_SCX) != 0 &&
		    pl.pl_syscall_code == 57) {
			ATF_REQUIRE_EQ(0, ptrace(PT_GET_SC_RET, pid,
			    (caddr_t)&psr, sizeof(psr)));
			ATF_CHECK_EQ_MSG(EBADF, psr.sr_error,
			    "sr_error is %d", psr.sr_error);
			found = true;
		}
		ATF_REQUIRE_EQ(0, ptrace(PT_TO_SCX, pid, (caddr_t)1, 0));
	}
	ATF_CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
	ATF_CHECK(found);
}

/* The audit record must have the event of the Android call. */
ATF_TC(audit_event);
ATF_TC_HEAD(audit_event, tc)
{
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "require.files", "/dev/auditpipe");
	atf_tc_set_md_var(tc, "is.exclusive", "true");
}
ATF_TC_BODY(audit_event, tc)
{
	/* A header token: the type, the size, the version and the event. */
	unsigned char rec[MAX_AUDIT_RECORD_SIZE];
	au_evclass_map_t map;
	au_mask_t mask;
	struct pollfd pfd;
	u_int event;
	int cond, fd, mode;

	ATF_REQUIRE_MSG(auditon(A_GETCOND, &cond, sizeof(cond)) == 0,
	    "auditon: %s", strerror(errno));
	if (cond != AUC_AUDITING)
		atf_tc_skip("auditd(8) is not running");
	/* The class "cl" of audit_class(5), as auditd(8) sets it. */
	map.ec_number = AUE_CLOSE;
	map.ec_class = 0x40;
	ATF_REQUIRE_MSG(auditon(A_SETCLASS, &map, sizeof(map)) == 0,
	    "auditon: %s", strerror(errno));
	ATF_REQUIRE((fd = open("/dev/auditpipe", O_RDONLY)) != -1);
	mode = AUDITPIPE_PRESELECT_MODE_LOCAL;
	ATF_REQUIRE(ioctl(fd, AUDITPIPE_SET_PRESELECT_MODE, &mode) == 0);
	mask.am_success = 0;
	mask.am_failure = map.ec_class;
	ATF_REQUIRE(ioctl(fd, AUDITPIPE_SET_PRESELECT_FLAGS, &mask) == 0);
	ATF_REQUIRE(ioctl(fd, AUDITPIPE_SET_PRESELECT_NAFLAGS, &mask) == 0);

	expect_helper_ok(tc, "android_svc_helper_marked", "bad_close");
	pfd.fd = fd;
	pfd.events = POLLIN;
	do {
		ATF_REQUIRE_MSG(poll(&pfd, 1, 5000) == 1, "no audit record");
		ATF_REQUIRE(read(fd, rec, sizeof(rec)) >= 8);
		event = rec[6] << 8 | rec[7];
	} while (event != AUE_CLOSE);
}

ATF_TC_WITHOUT_HEAD(mixed);
ATF_TC_BODY(mixed, tc)
{
	char out[16384];
	int rc;

	rc = run_helper(tc, "android_svc_helper_marked", "mixed", NULL,
	    out, sizeof(out));
	ATF_CHECK_MSG(rc == 0, "mixed exited with %d, output:\n%s",
	    rc, out);
	ATF_CHECK_MSG(strstr(out, "RESULT_OK mixed") != NULL,
	    "mixed output:\n%s", out);
	ATF_CHECK_MSG(strstr(out, "MIXED_ITERS ") != NULL,
	    "mixed output:\n%s", out);
}

ATF_TC_WITHOUT_HEAD(exec_flag);
ATF_TC_BODY(exec_flag, tc)
{
	char out[16384], plainpath[PATH_MAX];
	char *p, *q;
	long pid1, pid2;
	int rc;

	helper_path(tc, plainpath, sizeof(plainpath),
	    "android_svc_helper_plain");
	rc = run_helper(tc, "android_svc_helper_marked", "exec",
	    plainpath, out, sizeof(out));
	ATF_CHECK_MSG(rc == 0, "exec helper exited with %d, output:\n%s",
	    rc, out);
	ATF_CHECK_MSG(strstr(out, "RESULT_OK plain_after_exec") != NULL,
	    "exec output:\n%s", out);
	p = strstr(out, "EXECPID ");
	q = strstr(out, "PLAINPID ");
	ATF_REQUIRE_MSG(p != NULL && q != NULL,
	    "missing pid lines, output:\n%s", out);
	ATF_REQUIRE_MSG(sscanf(p, "EXECPID %ld", &pid1) == 1,
	    "bad EXECPID line, output:\n%s", out);
	ATF_REQUIRE_MSG(sscanf(q, "PLAINPID %ld", &pid2) == 1,
	    "bad PLAINPID line, output:\n%s", out);
	ATF_CHECK_MSG(pid1 == pid2 && pid1 > 0,
	    "pid changed across exec: %ld -> %ld", pid1, pid2);
}

ATF_TC_WITHOUT_HEAD(plain);
ATF_TC_BODY(plain, tc)
{
	expect_helper_ok(tc, "android_svc_helper_plain", "plain");
}

static int
cmp_double(const void *a, const void *b)
{
	double da = *(const double *)a, db = *(const double *)b;

	if (da < db)
		return (-1);
	if (da > db)
		return (1);
	return (0);
}

static long
parse_bench(const char *out, const char *key, long *count)
{
	const char *p;
	long elapsed, n;

	p = strstr(out, key);
	if (p == NULL)
		return (-1);
	if (sscanf(p + strlen(key), "%ld %ld", &elapsed, &n) != 2 || n <= 0)
		return (-1);
	if (count != NULL)
		*count = n;
	return (elapsed);
}

static double
per_call_median(const long elapsed[5], const long count[5])
{
	double v[5];
	int i;

	for (i = 0; i < 5; i++)
		v[i] = (double)elapsed[i] / (double)count[i];
	qsort(v, 5, sizeof(v[0]), cmp_double);
	return (v[2]);
}

ATF_TC_WITHOUT_HEAD(bench);
ATF_TC_BODY(bench, tc)
{
	char out[16384];
	long n_el[5], a_el[5], mg_el[5], pg_el[5];
	long n_cnt[5], a_cnt[5], mg_cnt[5], pg_cnt[5];
	long i;
	int r;
	double n_med, a_med, mg_med, pg_med;

	for (i = 0; i < 5; i++) {
		r = run_helper(tc, "android_svc_helper_marked",
		    "bench_marked", NULL, out, sizeof(out));
		ATF_CHECK_MSG(r == 0, "bench_marked run %ld failed: %d\n%s",
		    i, r, out);
		n_el[i] = parse_bench(out, "BENCH native_getpid_ns",
		    &n_cnt[i]);
		ATF_CHECK_MSG(n_el[i] > 0, "native_getpid_ns: %s", out);
		a_el[i] = parse_bench(out, "BENCH android_getpid_ns",
		    &a_cnt[i]);
		ATF_CHECK_MSG(a_el[i] > 0, "android_getpid_ns: %s", out);
		mg_el[i] = parse_bench(out, "BENCH marked_getppid_ns",
		    &mg_cnt[i]);
		ATF_CHECK_MSG(mg_el[i] > 0, "marked_getppid_ns: %s", out);
	}
	for (i = 0; i < 5; i++) {
		r = run_helper(tc, "android_svc_helper_plain",
		    "bench_plain", NULL, out, sizeof(out));
		ATF_CHECK_MSG(r == 0, "bench_plain run %ld failed: %d\n%s",
		    i, r, out);
		pg_el[i] = parse_bench(out, "BENCH plain_getppid_ns",
		    &pg_cnt[i]);
		ATF_CHECK_MSG(pg_el[i] > 0, "plain_getppid_ns: %s", out);
	}
	n_med = per_call_median(n_el, n_cnt);
	a_med = per_call_median(a_el, a_cnt);
	mg_med = per_call_median(mg_el, mg_cnt);
	pg_med = per_call_median(pg_el, pg_cnt);

	printf("marked native_getpid %.3f ns/call\n", n_med);
	printf("marked android_getpid %.3f ns/call\n", a_med);
	printf("marked native_getppid %.3f ns/call\n", mg_med);
	printf("plain native_getppid %.3f ns/call\n", pg_med);
	ATF_CHECK(n_med > 0);
	ATF_CHECK(a_med > 0);
	ATF_CHECK(mg_med > 0);
	ATF_CHECK(pg_med > 0);
}

ATF_TP_ADD_TCS(tp)
{
	ATF_TP_ADD_TC(tp, routing);
	ATF_TP_ADD_TC(tp, syscalls);
	ATF_TP_ADD_TC(tp, futex);
	ATF_TP_ADD_TC(tp, signal);
	ATF_TP_ADD_TC(tp, native_error);
	ATF_TP_ADD_TC(tp, audit_event);
	ATF_TP_ADD_TC(tp, mixed);
	ATF_TP_ADD_TC(tp, exec_flag);
	ATF_TP_ADD_TC(tp, plain);
	ATF_TP_ADD_TC(tp, bench);

	return (atf_no_error());
}
