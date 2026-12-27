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
#include <sys/event.h>
#include <sys/jail.h>
#include <sys/sysctl.h>
#include <sys/wait.h>

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <jail.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include <atf-c.h>

#define	MSGBUF_PATH	"/dev/msgbuf"
#define	READ_SIZE	8192
#define	WAIT_MS		5000

static int
msgbuf_open(int flags)
{
	int fd;

	fd = open(MSGBUF_PATH, O_RDONLY | flags);
	if (fd < 0 && errno == ENOENT)
		atf_tc_skip("%s is not present", MSGBUF_PATH);
	ATF_REQUIRE_MSG(fd >= 0, "open %s: %s", MSGBUF_PATH, strerror(errno));
	return (fd);
}

/* Check that each line of a read has a priority prefix and a newline. */
static void
check_lines(const char *buf, ssize_t len)
{
	const char *line, *end, *p;

	ATF_REQUIRE(len > 0);
	ATF_REQUIRE_MSG(buf[len - 1] == '\n', "a read ends inside a line");
	for (line = buf; line < buf + len; line = end + 1) {
		end = memchr(line, '\n', buf + len - line);
		ATF_REQUIRE(end != NULL);
		p = line;
		ATF_REQUIRE_MSG(*p == '<', "line without a priority: %.*s",
		    (int)(end - line), line);
		for (p++; p < end && isdigit((unsigned char)*p); p++)
			;
		ATF_REQUIRE_MSG(p > line + 1 && p < end && *p == '>',
		    "bad priority: %.*s", (int)(end - line), line);
	}
}

/* Read all lines that are ready, and stop at EAGAIN. */
static void
drain(int fd)
{
	char buf[READ_SIZE];
	ssize_t n;
	int flags, i;

	flags = fcntl(fd, F_GETFL);
	ATF_REQUIRE(flags >= 0);
	ATF_REQUIRE(fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0);
	for (i = 0; i < 100000; i++) {
		n = read(fd, buf, sizeof(buf));
		if (n < 0)
			break;
		check_lines(buf, n);
	}
	ATF_REQUIRE_ERRNO(EAGAIN, n < 0);
	ATF_REQUIRE(fcntl(fd, F_SETFL, flags) == 0);
}

/*
 * Put a line in the message buffer: the console driver copies data that
 * a process writes to /dev/console into the buffer.
 */
static void
kernel_line(char *marker, size_t size, const char *name)
{
	size_t len;
	int fd, on;

	len = sizeof(on);
	ATF_REQUIRE(sysctlbyname("kern.log_console_output", &on, &len,
	    NULL, 0) == 0);
	if (on == 0)
		atf_tc_skip("kern.log_console_output is 0");
	snprintf(marker, size, "msgbuf_dev_test %s %d", name, (int)getpid());
	fd = open("/dev/console", O_WRONLY | O_NOCTTY);
	ATF_REQUIRE_MSG(fd >= 0, "open /dev/console: %s", strerror(errno));
	ATF_REQUIRE(dprintf(fd, "%s\n", marker) > 0);
	ATF_REQUIRE(close(fd) == 0);
}

/* Read until a line that has the marker comes, with a time limit. */
static void
wait_marker(int fd, const char *marker)
{
	char buf[READ_SIZE + 1];
	struct pollfd pfd;
	ssize_t n;

	for (;;) {
		pfd.fd = fd;
		pfd.events = POLLIN;
		pfd.revents = 0;
		ATF_REQUIRE_MSG(poll(&pfd, 1, WAIT_MS) == 1,
		    "no line in %d ms", WAIT_MS);
		ATF_REQUIRE((pfd.revents & POLLIN) != 0);
		n = read(fd, buf, READ_SIZE);
		ATF_REQUIRE_MSG(n > 0, "read: %s", strerror(errno));
		check_lines(buf, n);
		buf[n] = '\0';
		if (strstr(buf, marker) != NULL)
			return;
	}
}

static void
save_int(const char *file, int value)
{
	FILE *fp;

	fp = fopen(file, "w");
	ATF_REQUIRE(fp != NULL);
	ATF_REQUIRE(fprintf(fp, "%d\n", value) > 0);
	ATF_REQUIRE(fclose(fp) == 0);
}

static void
restore_sysctl(const char *file, const char *name)
{
	FILE *fp;
	int value;

	fp = fopen(file, "r");
	if (fp == NULL)
		return;
	if (fscanf(fp, "%d", &value) == 1)
		ATF_CHECK(sysctlbyname(name, NULL, NULL, &value,
		    sizeof(value)) == 0);
	fclose(fp);
}

static int
child_status(pid_t pid)
{
	int status;

	ATF_REQUIRE(pid > 0);
	ATF_REQUIRE(waitpid(pid, &status, 0) == pid);
	ATF_REQUIRE(WIFEXITED(status));
	return (WEXITSTATUS(status));
}

ATF_TC_WITHOUT_HEAD(line_format);
ATF_TC_BODY(line_format, tc)
{
	char buf[READ_SIZE];
	ssize_t n;
	int fd, reads;

	fd = msgbuf_open(O_NONBLOCK);
	for (reads = 0; (n = read(fd, buf, sizeof(buf))) > 0; reads++)
		check_lines(buf, n);
	ATF_REQUIRE_ERRNO(EAGAIN, n < 0);
	if (reads == 0)
		atf_tc_skip("the message buffer is empty");
	ATF_REQUIRE(close(fd) == 0);
}

ATF_TC_WITHOUT_HEAD(short_read);
ATF_TC_BODY(short_read, tc)
{
	char buf[3];
	int fd;

	fd = msgbuf_open(O_NONBLOCK);
	ATF_REQUIRE_ERRNO(EINVAL, read(fd, buf, sizeof(buf)) == -1);
	ATF_REQUIRE_EQ(0, read(fd, buf, 0));
	ATF_REQUIRE(close(fd) == 0);
}

ATF_TC(write_open);
ATF_TC_HEAD(write_open, tc)
{
	atf_tc_set_md_var(tc, "descr", "An open for writing gives EPERM");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(write_open, tc)
{
	if (access(MSGBUF_PATH, F_OK) != 0)
		atf_tc_skip("%s is not present", MSGBUF_PATH);
	ATF_REQUIRE_ERRNO(EPERM, open(MSGBUF_PATH, O_WRONLY) == -1);
	ATF_REQUIRE_ERRNO(EPERM, open(MSGBUF_PATH, O_RDWR) == -1);
}

ATF_TC_WITHOUT_HEAD(nonblock);
ATF_TC_BODY(nonblock, tc)
{
	char buf[READ_SIZE];
	int fd;

	/* drain() sets O_NONBLOCK with fcntl(2). */
	fd = msgbuf_open(0);
	drain(fd);
	ATF_REQUIRE(fcntl(fd, F_SETFL, O_NONBLOCK) == 0);
	ATF_REQUIRE_ERRNO(EAGAIN, read(fd, buf, sizeof(buf)) == -1);
	ATF_REQUIRE(close(fd) == 0);
}

ATF_TC_WITHOUT_HEAD(ready_at_open);
ATF_TC_BODY(ready_at_open, tc)
{
	struct kevent ev;
	struct timespec zero = { 0, 0 };
	struct pollfd pfd;
	int fd, kq;

	fd = msgbuf_open(O_NONBLOCK);
	pfd.fd = fd;
	pfd.events = POLLIN;
	pfd.revents = 0;
	if (poll(&pfd, 1, 0) == 0)
		atf_tc_skip("the message buffer has no complete line");
	ATF_REQUIRE((pfd.revents & POLLIN) != 0);

	kq = kqueue();
	ATF_REQUIRE(kq >= 0);
	EV_SET(&ev, fd, EVFILT_READ, EV_ADD, 0, 0, NULL);
	ATF_REQUIRE(kevent(kq, &ev, 1, NULL, 0, NULL) == 0);
	ATF_REQUIRE_EQ(1, kevent(kq, NULL, 0, &ev, 1, &zero));
	ATF_REQUIRE(ev.data > 0);

	/* With all lines read, the file is not readable. */
	drain(fd);
	ATF_REQUIRE_EQ(0, poll(&pfd, 1, 0));
	ATF_REQUIRE(close(kq) == 0);
	ATF_REQUIRE(close(fd) == 0);
}

ATF_TC(two_readers);
ATF_TC_HEAD(two_readers, tc)
{
	atf_tc_set_md_var(tc, "descr", "Two readers get the same new line");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(two_readers, tc)
{
	char marker[128];
	int fd1, fd2;

	fd1 = msgbuf_open(0);
	fd2 = msgbuf_open(0);
	drain(fd1);
	drain(fd2);
	kernel_line(marker, sizeof(marker), "two_readers");
	wait_marker(fd1, marker);
	wait_marker(fd2, marker);
	ATF_REQUIRE(close(fd1) == 0);
	ATF_REQUIRE(close(fd2) == 0);
}

ATF_TC(block_wakeup);
ATF_TC_HEAD(block_wakeup, tc)
{
	atf_tc_set_md_var(tc, "descr", "A blocked read wakes on a new line");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "timeout", "30");
}
ATF_TC_BODY(block_wakeup, tc)
{
	char buf[READ_SIZE + 1], marker[128];
	ssize_t n;
	pid_t pid;
	int fd;

	fd = msgbuf_open(0);
	drain(fd);
	/* Make the marker in the parent; the child writes the same one. */
	snprintf(marker, sizeof(marker), "msgbuf_dev_test %s %d",
	    "block_wakeup", (int)getpid());
	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		int cfd;

		usleep(500000);
		cfd = open("/dev/console", O_WRONLY | O_NOCTTY);
		if (cfd < 0 || dprintf(cfd, "%s\n", marker) <= 0)
			_exit(1);
		_exit(0);
	}
	for (;;) {
		n = read(fd, buf, READ_SIZE);
		ATF_REQUIRE_MSG(n > 0, "read: %s", strerror(errno));
		check_lines(buf, n);
		buf[n] = '\0';
		if (strstr(buf, marker) != NULL)
			break;
	}
	ATF_REQUIRE_EQ(0, child_status(pid));
	ATF_REQUIRE(close(fd) == 0);
}

ATF_TC(kqueue_wakeup);
ATF_TC_HEAD(kqueue_wakeup, tc)
{
	atf_tc_set_md_var(tc, "descr", "EVFILT_READ fires on a new line");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(kqueue_wakeup, tc)
{
	struct kevent ev;
	struct timespec limit = { WAIT_MS / 1000, 0 };
	char marker[128];
	int fd, kq;

	fd = msgbuf_open(0);
	drain(fd);
	kq = kqueue();
	ATF_REQUIRE(kq >= 0);
	EV_SET(&ev, fd, EVFILT_READ, EV_ADD | EV_CLEAR, 0, 0, NULL);
	ATF_REQUIRE(kevent(kq, &ev, 1, NULL, 0, NULL) == 0);
	kernel_line(marker, sizeof(marker), "kqueue_wakeup");
	ATF_REQUIRE_EQ(1, kevent(kq, NULL, 0, &ev, 1, &limit));
	ATF_REQUIRE_EQ((uintptr_t)fd, ev.ident);
	ATF_REQUIRE(ev.data > 0);
	wait_marker(fd, marker);
	ATF_REQUIRE(close(kq) == 0);
	ATF_REQUIRE(close(fd) == 0);
}

ATF_TC_WITH_CLEANUP(unprivileged);
ATF_TC_HEAD(unprivileged, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "security.bsd.unprivileged_read_msgbuf controls the open");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "require.config", "allow_sysctl_side_effects");
}
ATF_TC_BODY(unprivileged, tc)
{
	size_t len;
	pid_t pid;
	int fd, old, value;

	if (access(MSGBUF_PATH, F_OK) != 0)
		atf_tc_skip("%s is not present", MSGBUF_PATH);
	len = sizeof(old);
	ATF_REQUIRE(sysctlbyname("security.bsd.unprivileged_read_msgbuf",
	    &old, &len, NULL, 0) == 0);
	save_int("unprivileged_read_msgbuf", old);
	for (value = 0; value <= 1; value++) {
		ATF_REQUIRE(sysctlbyname(
		    "security.bsd.unprivileged_read_msgbuf", NULL, NULL,
		    &value, sizeof(value)) == 0);
		pid = fork();
		ATF_REQUIRE(pid >= 0);
		if (pid == 0) {
			if (setgid(65534) != 0 || setuid(65534) != 0)
				_exit(1);
			fd = open(MSGBUF_PATH, O_RDONLY);
			if (value == 0)
				_exit(fd < 0 && errno == EPERM ? 0 : 2);
			_exit(fd >= 0 ? 0 : 3);
		}
		ATF_REQUIRE_EQ(0, child_status(pid));
	}
	/* The superuser can open the device with the sysctl at 0. */
	value = 0;
	ATF_REQUIRE(sysctlbyname("security.bsd.unprivileged_read_msgbuf",
	    NULL, NULL, &value, sizeof(value)) == 0);
	fd = msgbuf_open(0);
	ATF_REQUIRE(close(fd) == 0);
}
ATF_TC_CLEANUP(unprivileged, tc)
{
	restore_sysctl("unprivileged_read_msgbuf",
	    "security.bsd.unprivileged_read_msgbuf");
}

static int
jail_open(bool allow)
{
	pid_t pid;
	int fd, jid;

	if (access(MSGBUF_PATH, F_OK) != 0)
		atf_tc_skip("%s is not present", MSGBUF_PATH);
	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		jid = jail_setv(JAIL_CREATE | JAIL_ATTACH, "path", "/",
		    "allow.read_msgbuf", allow ? "true" : "false", NULL);
		if (jid < 0)
			_exit(1);
		fd = open(MSGBUF_PATH, O_RDONLY);
		if (fd >= 0)
			_exit(0);
		_exit(errno == EPERM ? 2 : 3);
	}
	return (child_status(pid));
}

ATF_TC(jail_denied);
ATF_TC_HEAD(jail_denied, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "A jail without allow.read_msgbuf cannot open the device");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(jail_denied, tc)
{
	ATF_REQUIRE_EQ(2, jail_open(false));
}

ATF_TC(jail_allowed);
ATF_TC_HEAD(jail_allowed, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "A jail with allow.read_msgbuf can open the device");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(jail_allowed, tc)
{
	ATF_REQUIRE_EQ(0, jail_open(true));
}

ATF_TC_WITHOUT_HEAD(loglevel_default);
ATF_TC_BODY(loglevel_default, tc)
{
	size_t len;
	int level;

	len = sizeof(level);
	ATF_REQUIRE(sysctlbyname("kern.console_loglevel", &level, &len,
	    NULL, 0) == 0);
	ATF_REQUIRE_EQ(8, level);
}

ATF_TC_WITH_CLEANUP(loglevel_range);
ATF_TC_HEAD(loglevel_range, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "kern.console_loglevel takes the values 1 to 8");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "require.config", "allow_sysctl_side_effects");
}
ATF_TC_BODY(loglevel_range, tc)
{
	static const int bad[] = { -1, 0, 9, 100 };
	size_t len;
	int i, level, old;

	len = sizeof(old);
	ATF_REQUIRE(sysctlbyname("kern.console_loglevel", &old, &len,
	    NULL, 0) == 0);
	save_int("console_loglevel", old);
	for (i = 0; i < (int)nitems(bad); i++) {
		ATF_REQUIRE_ERRNO(EINVAL, sysctlbyname("kern.console_loglevel",
		    NULL, NULL, &bad[i], sizeof(bad[i])) == -1);
	}
	for (i = 1; i <= 8; i++) {
		ATF_REQUIRE(sysctlbyname("kern.console_loglevel", NULL, NULL,
		    &i, sizeof(i)) == 0);
		len = sizeof(level);
		ATF_REQUIRE(sysctlbyname("kern.console_loglevel", &level,
		    &len, NULL, 0) == 0);
		ATF_REQUIRE_EQ(i, level);
	}
	ATF_REQUIRE(sysctlbyname("kern.console_loglevel", NULL, NULL,
	    &old, sizeof(old)) == 0);
}
ATF_TC_CLEANUP(loglevel_range, tc)
{
	restore_sysctl("console_loglevel", "kern.console_loglevel");
}

ATF_TC_WITH_CLEANUP(loglevel_buffer);
ATF_TC_HEAD(loglevel_buffer, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "The message buffer gets each line at the lowest console level");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "require.config", "allow_sysctl_side_effects");
}
ATF_TC_BODY(loglevel_buffer, tc)
{
	char marker[128];
	size_t len;
	int fd, level, old;

	len = sizeof(old);
	ATF_REQUIRE(sysctlbyname("kern.console_loglevel", &old, &len,
	    NULL, 0) == 0);
	save_int("console_loglevel", old);
	fd = msgbuf_open(0);
	drain(fd);
	level = 1;
	ATF_REQUIRE(sysctlbyname("kern.console_loglevel", NULL, NULL,
	    &level, sizeof(level)) == 0);
	kernel_line(marker, sizeof(marker), "loglevel_buffer");
	wait_marker(fd, marker);
	ATF_REQUIRE(sysctlbyname("kern.console_loglevel", NULL, NULL,
	    &old, sizeof(old)) == 0);
	ATF_REQUIRE(close(fd) == 0);
}
ATF_TC_CLEANUP(loglevel_buffer, tc)
{
	restore_sysctl("console_loglevel", "kern.console_loglevel");
}

ATF_TC(klog_single);
ATF_TC_HEAD(klog_single, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "/dev/klog still takes one reader while /dev/msgbuf is open");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(klog_single, tc)
{
	int fd, klog;

	fd = msgbuf_open(0);
	klog = open("/dev/klog", O_RDONLY | O_NONBLOCK);
	if (klog < 0) {
		/* syslogd(8) holds it. */
		ATF_REQUIRE_EQ_MSG(EBUSY, errno, "open /dev/klog: %s",
		    strerror(errno));
	} else {
		ATF_REQUIRE_ERRNO(EBUSY,
		    open("/dev/klog", O_RDONLY | O_NONBLOCK) == -1);
		ATF_REQUIRE(close(klog) == 0);
	}
	ATF_REQUIRE(close(fd) == 0);
}

/* Return the time of "count" calls of poll(2) that find no line. */
static int64_t
poll_time(int fd, int count)
{
	struct timespec start, stop;
	struct pollfd pfd;
	int i;

	pfd.fd = fd;
	pfd.events = POLLIN;
	ATF_REQUIRE(clock_gettime(CLOCK_MONOTONIC, &start) == 0);
	for (i = 0; i < count; i++)
		ATF_REQUIRE(poll(&pfd, 1, 0) >= 0);
	ATF_REQUIRE(clock_gettime(CLOCK_MONOTONIC, &stop) == 0);
	return ((stop.tv_sec - start.tv_sec) * 1000000000LL +
	    stop.tv_nsec - start.tv_nsec);
}

ATF_TC(clear_old_reader);
ATF_TC_HEAD(clear_old_reader, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "a reader from before a clear does not search the buffer again");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "require.config", "allow_sysctl_side_effects");
}
ATF_TC_BODY(clear_old_reader, tc)
{
	char buf[8], marker[64];
	struct pollfd pfd;
	int64_t newtime, oldtime;
	int newfd, oldfd, on;

	oldfd = msgbuf_open(0);
	kernel_line(marker, sizeof(marker), "clear");
	wait_marker(oldfd, marker);
	drain(oldfd);

	/* Leave the old reader in the middle of a line. */
	kernel_line(marker, sizeof(marker), "partial");
	pfd.fd = oldfd;
	pfd.events = POLLIN;
	ATF_REQUIRE(poll(&pfd, 1, WAIT_MS) == 1);
	ATF_REQUIRE(read(oldfd, buf, sizeof(buf)) > 0);

	on = 1;
	ATF_REQUIRE(sysctlbyname("kern.msgbuf_clear", NULL, NULL, &on,
	    sizeof(on)) == 0);
	newfd = msgbuf_open(0);
	(void)poll_time(oldfd, 1);
	newtime = poll_time(newfd, 1000);
	oldtime = poll_time(oldfd, 1000);
	ATF_CHECK_MSG(oldtime < newtime * 10,
	    "old reader: %jd ns, new reader: %jd ns", (intmax_t)oldtime,
	    (intmax_t)newtime);

	/* The reader still gets the lines that come after the clear. */
	kernel_line(marker, sizeof(marker), "cleared");
	wait_marker(oldfd, marker);
	ATF_REQUIRE(close(newfd) == 0);
	ATF_REQUIRE(close(oldfd) == 0);
}

ATF_TP_ADD_TCS(tp)
{
	ATF_TP_ADD_TC(tp, line_format);
	ATF_TP_ADD_TC(tp, short_read);
	ATF_TP_ADD_TC(tp, write_open);
	ATF_TP_ADD_TC(tp, nonblock);
	ATF_TP_ADD_TC(tp, ready_at_open);
	ATF_TP_ADD_TC(tp, two_readers);
	ATF_TP_ADD_TC(tp, block_wakeup);
	ATF_TP_ADD_TC(tp, kqueue_wakeup);
	ATF_TP_ADD_TC(tp, unprivileged);
	ATF_TP_ADD_TC(tp, jail_denied);
	ATF_TP_ADD_TC(tp, jail_allowed);
	ATF_TP_ADD_TC(tp, loglevel_default);
	ATF_TP_ADD_TC(tp, loglevel_range);
	ATF_TP_ADD_TC(tp, loglevel_buffer);
	ATF_TP_ADD_TC(tp, klog_single);
	ATF_TP_ADD_TC(tp, clear_old_reader);
	return (0);
}
