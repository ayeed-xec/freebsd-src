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
#include <sys/jail.h>
#include <sys/rtcio.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/wait.h>

#include <errno.h>
#include <fcntl.h>
#include <jail.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include <atf-c.h>

/* The allowed distance between the clock and the system time, in seconds. */
#define	RTC_MARGIN	30

#define	UNPRIV_UID	65534

static int
rtc_open(const char *path)
{
	int fd;

	fd = open(path, O_RDONLY);
	if (fd < 0 && errno == ENOENT)
		atf_tc_skip("%s does not exist", path);
	ATF_REQUIRE_MSG(fd >= 0, "open %s: %s", path, strerror(errno));
	return (fd);
}

static int
sysctl_int(const char *name)
{
	size_t len;
	int val;

	len = sizeof(val);
	ATF_REQUIRE_MSG(sysctlbyname(name, &val, &len, NULL, 0) == 0,
	    "sysctl %s: %s", name, strerror(errno));
	return (val);
}

static void
require_rtc_set(void)
{
	if (sysctl_int("machdep.disable_rtc_set") != 0)
		atf_tc_skip("machdep.disable_rtc_set is set");
}

/*
 * The clock keeps local time when machdep.wall_cmos_clock is set, and the
 * kernel then adds machdep.adjkerntz to the clock to get UTC.
 */
static time_t
rtc_expected(void)
{
	time_t now;

	now = time(NULL);
	if (sysctl_int("machdep.wall_cmos_clock") != 0)
		now -= sysctl_int("machdep.adjkerntz");
	return (now);
}

static time_t
rtc_read(int fd, struct rtc_time *rt)
{
	struct tm tm;

	ATF_REQUIRE_MSG(ioctl(fd, RTCIOCRDTIME, rt) == 0,
	    "RTCIOCRDTIME: %s", strerror(errno));
	memset(&tm, 0, sizeof(tm));
	tm.tm_sec = rt->tm_sec;
	tm.tm_min = rt->tm_min;
	tm.tm_hour = rt->tm_hour;
	tm.tm_mday = rt->tm_mday;
	tm.tm_mon = rt->tm_mon;
	tm.tm_year = rt->tm_year;
	return (timegm(&tm));
}

static void
check_near(time_t t, time_t expected, time_t margin)
{
	ATF_REQUIRE_MSG(t >= expected - margin && t <= expected + margin,
	    "clock %jd, expected %jd (margin %jd)", (intmax_t)t,
	    (intmax_t)expected, (intmax_t)margin);
}

static void
wait_child(pid_t pid)
{
	int status;

	ATF_REQUIRE(pid >= 0);
	ATF_REQUIRE_EQ(pid, waitpid(pid, &status, 0));
	ATF_REQUIRE(WIFEXITED(status));
	ATF_REQUIRE_MSG(WEXITSTATUS(status) == 0, "child exit status %d",
	    WEXITSTATUS(status));
}

ATF_TC(rtc_read_time);
ATF_TC_HEAD(rtc_read_time, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "RTCIOCRDTIME gives the time that the clock keeps");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(rtc_read_time, tc)
{
	struct rtc_time rt;
	struct tm tm;
	time_t t;
	int fd;

	fd = rtc_open("/dev/rtc");
	t = rtc_read(fd, &rt);
	check_near(t, rtc_expected(), RTC_MARGIN);
	ATF_REQUIRE(gmtime_r(&t, &tm) != NULL);
	ATF_REQUIRE_EQ(tm.tm_wday, rt.tm_wday);
	ATF_REQUIRE_EQ(tm.tm_yday, rt.tm_yday);
	ATF_REQUIRE_EQ(0, rt.tm_isdst);
	ATF_REQUIRE_EQ(0, close(fd));
}

ATF_TC(rtc_alias);
ATF_TC_HEAD(rtc_alias, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "/dev/rtc is the first clock, /dev/rtc0");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(rtc_alias, tc)
{
	struct rtc_time rt;
	struct stat sb0, sb;
	time_t t, t0;
	int fd, fd0;

	fd = rtc_open("/dev/rtc");
	fd0 = rtc_open("/dev/rtc0");
	ATF_REQUIRE_EQ(0, fstat(fd, &sb));
	ATF_REQUIRE_EQ(0, fstat(fd0, &sb0));
	ATF_REQUIRE(S_ISCHR(sb.st_mode));
	ATF_REQUIRE_EQ(sb0.st_rdev, sb.st_rdev);
	ATF_REQUIRE_EQ(0600, sb0.st_mode & ALLPERMS);
	ATF_REQUIRE_EQ(0, sb0.st_uid);
	ATF_REQUIRE_EQ(0, sb0.st_gid);
	t = rtc_read(fd, &rt);
	t0 = rtc_read(fd0, &rt);
	check_near(t0, t, 2);
	ATF_REQUIRE_EQ(0, close(fd));
	ATF_REQUIRE_EQ(0, close(fd0));
}

static void
rtc_set(int fd, time_t t, struct rtc_time *rt)
{
	struct tm tm;

	ATF_REQUIRE(gmtime_r(&t, &tm) != NULL);
	rt->tm_sec = tm.tm_sec;
	rt->tm_min = tm.tm_min;
	rt->tm_hour = tm.tm_hour;
	rt->tm_mday = tm.tm_mday;
	rt->tm_mon = tm.tm_mon;
	rt->tm_year = tm.tm_year;
	ATF_REQUIRE_MSG(ioctl(fd, RTCIOCSETTIME, rt) == 0,
	    "RTCIOCSETTIME: %s", strerror(errno));
}

/* Write the system time back to the clocks, as settimeofday(2) does. */
static void
rtc_restore(void)
{
	int val;

	val = 2;
	(void)sysctlbyname("debug.clock_do_io", NULL, NULL, &val, sizeof(val));
}

ATF_TC_WITH_CLEANUP(rtc_set_time);
ATF_TC_HEAD(rtc_set_time, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "RTCIOCSETTIME sets the clock and not the system time");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(rtc_set_time, tc)
{
	struct rtc_time rt;
	time_t after, before, t;
	int fd;

	require_rtc_set();
	fd = rtc_open("/dev/rtc");

	/* Move the clock one hour ahead. */
	t = rtc_read(fd, &rt);
	before = time(NULL);
	rtc_set(fd, t + 3600, &rt);
	after = time(NULL);
	check_near(after, before, 2);
	check_near(rtc_read(fd, &rt), t + 3600, 2);

	/*
	 * Set it back.  The members that the clock does not keep are
	 * ignored.
	 */
	rt.tm_wday = 9;
	rt.tm_yday = 400;
	rt.tm_isdst = 1;
	rtc_set(fd, t + (time(NULL) - before), &rt);
	check_near(rtc_read(fd, &rt), t + (time(NULL) - before), 2);
	ATF_REQUIRE_EQ(0, close(fd));
}
ATF_TC_CLEANUP(rtc_set_time, tc)
{
	if (access("/dev/rtc", F_OK) == 0)
		rtc_restore();
}

ATF_TC(rtc_set_eperm);
ATF_TC_HEAD(rtc_set_eperm, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "The set ioctls need privilege, a read does not");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(rtc_set_eperm, tc)
{
	struct rtc_wkalrm alm;
	struct rtc_time rt;
	pid_t pid;
	int fd;

	fd = rtc_open("/dev/rtc");
	(void)rtc_read(fd, &rt);
	memset(&alm, 0, sizeof(alm));
	alm.time = rt;
	pid = fork();
	if (pid == 0) {
		if (setuid(UNPRIV_UID) != 0)
			_exit(2);
		if (ioctl(fd, RTCIOCRDTIME, &rt) != 0)
			_exit(3);
		if (ioctl(fd, RTCIOCSETTIME, &rt) == 0 || errno != EPERM)
			_exit(4);
		if (ioctl(fd, RTCIOCWKALMSET, &alm) == 0 || errno != EPERM)
			_exit(5);
		_exit(0);
	}
	wait_child(pid);
	ATF_REQUIRE_EQ(0, close(fd));
}

ATF_TC_WITH_CLEANUP(rtc_set_einval);
ATF_TC_HEAD(rtc_set_einval, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "RTCIOCSETTIME rejects a time that is not valid");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(rtc_set_einval, tc)
{
#define	BAD(m, v)	{ offsetof(struct rtc_time, m), (v) }
	static const struct {
		size_t	off;
		int	value;
	} bad[] = {
		BAD(tm_sec, -1), BAD(tm_sec, 60), BAD(tm_min, -1),
		BAD(tm_min, 60), BAD(tm_hour, -1), BAD(tm_hour, 24),
		BAD(tm_mday, 0), BAD(tm_mday, 32), BAD(tm_mon, -1),
		BAD(tm_mon, 12), BAD(tm_year, 69), BAD(tm_year, 8100),
	};
#undef BAD
	struct rtc_time good, rt;
	int fd;
	u_int i;

	require_rtc_set();
	fd = rtc_open("/dev/rtc");
	memset(&good, 0, sizeof(good));
	good.tm_mday = 15;
	good.tm_mon = 5;
	good.tm_year = 126;
	for (i = 0; i < nitems(bad); i++) {
		rt = good;
		memcpy((char *)&rt + bad[i].off, &bad[i].value, sizeof(int));
		ATF_REQUIRE_ERRNO(EINVAL, ioctl(fd, RTCIOCSETTIME, &rt) == -1);
	}

	/* 30 February. */
	rt = good;
	rt.tm_mon = 1;
	rt.tm_mday = 30;
	ATF_REQUIRE_ERRNO(EINVAL, ioctl(fd, RTCIOCSETTIME, &rt) == -1);
	ATF_REQUIRE_EQ(0, close(fd));
}
ATF_TC_CLEANUP(rtc_set_einval, tc)
{
	if (access("/dev/rtc", F_OK) == 0)
		rtc_restore();
}

ATF_TC(rtc_alarm);
ATF_TC_HEAD(rtc_alarm, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "RTCIOCWKALMRD gives the alarm or EOPNOTSUPP");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(rtc_alarm, tc)
{
	struct rtc_wkalrm alm, alm2;
	int fd;

	fd = rtc_open("/dev/rtc");
	memset(&alm, 0xff, sizeof(alm));
	if (ioctl(fd, RTCIOCWKALMRD, &alm) != 0) {
		ATF_REQUIRE_MSG(errno == EOPNOTSUPP,
		    "RTCIOCWKALMRD: %s", strerror(errno));
		memset(&alm, 0, sizeof(alm));
		ATF_REQUIRE_ERRNO(EOPNOTSUPP,
		    ioctl(fd, RTCIOCWKALMSET, &alm) == -1);
		ATF_REQUIRE_EQ(0, close(fd));
		return;
	}
	ATF_REQUIRE(alm.enabled == 0 || alm.enabled == 1);
	ATF_REQUIRE(alm.pending == 0 || alm.pending == 1);
	if (alm.enabled != 0) {
		ATF_REQUIRE_EQ(0, close(fd));
		atf_tc_skip("an alarm is set; the test does not change it");
	}

	/* Disable the disabled alarm again: no change. */
	ATF_REQUIRE_MSG(ioctl(fd, RTCIOCWKALMSET, &alm) == 0,
	    "RTCIOCWKALMSET: %s", strerror(errno));
	ATF_REQUIRE_EQ(0, ioctl(fd, RTCIOCWKALMRD, &alm2));
	ATF_REQUIRE_EQ(0, alm2.enabled);
	ATF_REQUIRE_EQ(0, close(fd));
}

ATF_TC(rtc_jail);
ATF_TC_HEAD(rtc_jail, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "In a jail the clock can be read but not set");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(rtc_jail, tc)
{
	struct rtc_wkalrm alm;
	struct rtc_time rt;
	pid_t pid;
	int fd;

	fd = rtc_open("/dev/rtc");
	(void)rtc_read(fd, &rt);
	memset(&alm, 0, sizeof(alm));
	alm.time = rt;
	pid = fork();
	if (pid == 0) {
		if (jail_setv(JAIL_CREATE | JAIL_ATTACH, "path", "/",
		    NULL) < 0)
			_exit(2);
		if (ioctl(fd, RTCIOCRDTIME, &rt) != 0)
			_exit(3);
		if (ioctl(fd, RTCIOCSETTIME, &rt) == 0 || errno != EPERM)
			_exit(4);
		if (ioctl(fd, RTCIOCWKALMSET, &alm) == 0 || errno != EPERM)
			_exit(5);
		_exit(0);
	}
	wait_child(pid);
	ATF_REQUIRE_EQ(0, close(fd));
}

ATF_TC(rtc_set_securelevel);
ATF_TC_HEAD(rtc_set_securelevel, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "RTCIOCSETTIME gives EPERM at securelevel 2");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(rtc_set_securelevel, tc)
{
	struct rtc_time rt;
	pid_t pid;
	int fd;

	require_rtc_set();
	fd = rtc_open("/dev/rtc");
	(void)rtc_read(fd, &rt);
	pid = fork();
	if (pid == 0) {
		if (jail_setv(JAIL_CREATE | JAIL_ATTACH, "path", "/",
		    "allow.settime", "true", "securelevel", "1", NULL) < 0)
			_exit(2);
		if (ioctl(fd, RTCIOCSETTIME, &rt) != 0)
			_exit(3);
		_exit(0);
	}
	wait_child(pid);
	pid = fork();
	if (pid == 0) {
		if (jail_setv(JAIL_CREATE | JAIL_ATTACH, "path", "/",
		    "allow.settime", "true", "securelevel", "2", NULL) < 0)
			_exit(2);
		if (ioctl(fd, RTCIOCSETTIME, &rt) == 0 || errno != EPERM)
			_exit(4);
		_exit(0);
	}
	wait_child(pid);
	ATF_REQUIRE_EQ(0, close(fd));
}

ATF_TC(rtc_bad_ioctl);
ATF_TC_HEAD(rtc_bad_ioctl, tc)
{
	atf_tc_set_md_var(tc, "descr", "An unknown ioctl gives ENOTTY");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(rtc_bad_ioctl, tc)
{
	int fd, val;

	fd = rtc_open("/dev/rtc");
	ATF_REQUIRE_ERRNO(ENOTTY, ioctl(fd, _IOR('R', 99, int), &val) == -1);
	ATF_REQUIRE_EQ(0, close(fd));
}

ATF_TC(resettodr_unchanged);
ATF_TC_HEAD(resettodr_unchanged, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "The kernel still writes the system time to the clock");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(resettodr_unchanged, tc)
{
	struct rtc_time rt;
	int fd, val;

	require_rtc_set();
	fd = rtc_open("/dev/rtc");

	/* A read of all clocks (inittodr's path) still works. */
	val = 1;
	ATF_REQUIRE_EQ(0, sysctlbyname("debug.clock_do_io", NULL, NULL, &val,
	    sizeof(val)));

	/* resettodr() writes the clocks from a task; give it time. */
	val = 2;
	ATF_REQUIRE_EQ(0, sysctlbyname("debug.clock_do_io", NULL, NULL, &val,
	    sizeof(val)));
	sleep(2);
	check_near(rtc_read(fd, &rt), rtc_expected(), 2);
	ATF_REQUIRE_EQ(0, close(fd));
}

ATF_TP_ADD_TCS(tp)
{
	ATF_TP_ADD_TC(tp, rtc_read_time);
	ATF_TP_ADD_TC(tp, rtc_alias);
	ATF_TP_ADD_TC(tp, rtc_set_time);
	ATF_TP_ADD_TC(tp, rtc_set_eperm);
	ATF_TP_ADD_TC(tp, rtc_set_einval);
	ATF_TP_ADD_TC(tp, rtc_alarm);
	ATF_TP_ADD_TC(tp, rtc_jail);
	ATF_TP_ADD_TC(tp, rtc_set_securelevel);
	ATF_TP_ADD_TC(tp, rtc_bad_ioctl);
	ATF_TP_ADD_TC(tp, resettodr_unchanged);

	return (atf_no_error());
}
