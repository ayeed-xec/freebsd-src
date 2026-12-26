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
#include <sys/rfkill.h>
#include <sys/socket.h>
#include <sys/sysctl.h>
#include <sys/wait.h>

#include <net/if.h>

#include <atf-c.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/* <dev/wtap/if_wtapioctl.h>, which is not installed. */
#define	WTAPIOCTLCRT	_IOW('W', 1, int)
#define	WTAPIOCTLDEL	_IOW('W', 2, int)

/* A wtap id and a vap name that the other tests of the system do not use. */
#define	WTAP_ID		7
#define	WTAP_NAME	"wtap7"
#define	VAP_NAME	"wlan77"

/* A user id that no other process of the test system has. */
#define	TEST_UID	61237

static void
wtap_ctl(unsigned long cmd)
{
	int fd, id;

	fd = open("/dev/wtapctl", O_RDONLY);
	ATF_REQUIRE_MSG(fd >= 0, "open /dev/wtapctl: %s", strerror(errno));
	id = WTAP_ID;
	if (ioctl(fd, cmd, &id) != 0 && cmd == WTAPIOCTLCRT)
		atf_tc_fail("WTAPIOCTLCRT: %s", strerror(errno));
	close(fd);
}

static void
vap_create(void)
{
	ATF_REQUIRE(system("ifconfig " VAP_NAME " create wlandev " WTAP_NAME
	    " wlanmode adhoc ssid rfkilltest up > /dev/null") == 0);
}

static void
cleanup(void)
{
	(void)system("ifconfig " VAP_NAME " destroy > /dev/null 2>&1");
	wtap_ctl(WTAPIOCTLDEL);
}

static bool
vap_running(void)
{
	struct ifreq ifr;
	int s;
	bool running;

	s = socket(AF_INET, SOCK_DGRAM, 0);
	ATF_REQUIRE(s >= 0);
	memset(&ifr, 0, sizeof(ifr));
	strlcpy(ifr.ifr_name, VAP_NAME, sizeof(ifr.ifr_name));
	ATF_REQUIRE(ioctl(s, SIOCGIFFLAGS, &ifr) == 0);
	running = (ifr.ifr_flags & IFF_DRV_RUNNING) != 0;
	close(s);
	return (running);
}

/* Read events until one of "op" for a WLAN switch; give its index. */
static void
read_event(int fd, int op, struct rfkill_event *ev)
{
	for (;;) {
		ATF_REQUIRE(read(fd, ev, sizeof(*ev)) == sizeof(*ev));
		if (ev->op == op && ev->type == RFKILL_TYPE_WLAN)
			return;
	}
}

static void
write_event(int fd, uint32_t idx, int type, int op, int soft)
{
	struct rfkill_event ev;

	memset(&ev, 0, sizeof(ev));
	ev.idx = idx;
	ev.type = type;
	ev.op = op;
	ev.soft = soft;
	ATF_REQUIRE(write(fd, &ev, sizeof(ev)) == sizeof(ev));
}

/* Drain the events of the switches that exist at the open. */
static int
open_rfkill(void)
{
	struct rfkill_event ev;
	int fd;

	fd = open("/dev/rfkill", O_RDWR | O_NONBLOCK);
	ATF_REQUIRE_MSG(fd >= 0, "open /dev/rfkill: %s", strerror(errno));
	while (read(fd, &ev, sizeof(ev)) == sizeof(ev))
		;
	ATF_REQUIRE(errno == EAGAIN);
	return (fd);
}

ATF_TC_WITH_CLEANUP(add_del);
ATF_TC_HEAD(add_del, tc)
{
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(add_del, tc)
{
	struct rfkill_event ev;
	uint32_t idx;
	int fd;

	fd = open_rfkill();
	wtap_ctl(WTAPIOCTLCRT);
	read_event(fd, RFKILL_OP_ADD, &ev);
	ATF_CHECK_EQ(ev.soft, 0);
	ATF_CHECK_EQ(ev.hard, 0);
	idx = ev.idx;
	wtap_ctl(WTAPIOCTLDEL);
	read_event(fd, RFKILL_OP_DEL, &ev);
	ATF_CHECK_EQ(ev.idx, idx);
}
ATF_TC_CLEANUP(add_del, tc)
{
	cleanup();
}

ATF_TC_WITH_CLEANUP(name);
ATF_TC_HEAD(name, tc)
{
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(name, tc)
{
	struct rfkill_event ev;
	struct rfkill_name rn;
	int fd;

	fd = open_rfkill();
	wtap_ctl(WTAPIOCTLCRT);
	read_event(fd, RFKILL_OP_ADD, &ev);
	memset(&rn, 0, sizeof(rn));
	rn.rn_idx = ev.idx;
	ATF_REQUIRE(ioctl(fd, RFKILLIOCGNAME, &rn) == 0);
	ATF_CHECK_STREQ(rn.rn_name, WTAP_NAME);
	rn.rn_idx = ev.idx + 1000;
	ATF_CHECK_ERRNO(EINVAL, ioctl(fd, RFKILLIOCGNAME, &rn) == -1);
}
ATF_TC_CLEANUP(name, tc)
{
	cleanup();
}

ATF_TC_WITH_CLEANUP(soft_block);
ATF_TC_HEAD(soft_block, tc)
{
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(soft_block, tc)
{
	struct rfkill_event ev;
	int fd;

	fd = open_rfkill();
	wtap_ctl(WTAPIOCTLCRT);
	read_event(fd, RFKILL_OP_ADD, &ev);
	vap_create();
	ATF_REQUIRE(vap_running());

	write_event(fd, ev.idx, RFKILL_TYPE_WLAN, RFKILL_OP_CHANGE, 1);
	read_event(fd, RFKILL_OP_CHANGE, &ev);
	ATF_CHECK_EQ(ev.soft, 1);
	ATF_CHECK(!vap_running());

	write_event(fd, ev.idx, RFKILL_TYPE_WLAN, RFKILL_OP_CHANGE, 0);
	read_event(fd, RFKILL_OP_CHANGE, &ev);
	ATF_CHECK_EQ(ev.soft, 0);
	ATF_CHECK(vap_running());

	/* A vap that goes down while it is blocked stays down. */
	write_event(fd, ev.idx, RFKILL_TYPE_WLAN, RFKILL_OP_CHANGE, 1);
	read_event(fd, RFKILL_OP_CHANGE, &ev);
	ATF_REQUIRE(system("ifconfig " VAP_NAME " down") == 0);
	write_event(fd, ev.idx, RFKILL_TYPE_WLAN, RFKILL_OP_CHANGE, 0);
	read_event(fd, RFKILL_OP_CHANGE, &ev);
	ATF_CHECK(!vap_running());
}
ATF_TC_CLEANUP(soft_block, tc)
{
	cleanup();
}

ATF_TC_WITH_CLEANUP(change_all);
ATF_TC_HEAD(change_all, tc)
{
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(change_all, tc)
{
	struct rfkill_event ev;
	int fd;

	fd = open_rfkill();
	wtap_ctl(WTAPIOCTLCRT);
	read_event(fd, RFKILL_OP_ADD, &ev);
	vap_create();

	write_event(fd, 0, RFKILL_TYPE_WLAN, RFKILL_OP_CHANGE_ALL, 1);
	read_event(fd, RFKILL_OP_CHANGE, &ev);
	ATF_CHECK_EQ(ev.soft, 1);
	ATF_CHECK(!vap_running());
	write_event(fd, 0, RFKILL_TYPE_ALL, RFKILL_OP_CHANGE_ALL, 0);
	read_event(fd, RFKILL_OP_CHANGE, &ev);
	ATF_CHECK_EQ(ev.soft, 0);
	ATF_CHECK(vap_running());
}
ATF_TC_CLEANUP(change_all, tc)
{
	cleanup();
}

ATF_TC_WITH_CLEANUP(hard_block);
ATF_TC_HEAD(hard_block, tc)
{
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(hard_block, tc)
{
	struct rfkill_event ev;
	int fd, on, off;

	on = 1;
	off = 0;
	fd = open_rfkill();
	wtap_ctl(WTAPIOCTLCRT);
	read_event(fd, RFKILL_OP_ADD, &ev);
	vap_create();

	ATF_REQUIRE(sysctlbyname("dev.wtap." WTAP_NAME ".rfkill_hard", NULL,
	    NULL, &on, sizeof(on)) == 0);
	read_event(fd, RFKILL_OP_CHANGE, &ev);
	ATF_CHECK_EQ(ev.hard, 1);
	ATF_CHECK(!vap_running());

	/* A soft unblock does not start the vap while hard is set. */
	write_event(fd, ev.idx, RFKILL_TYPE_WLAN, RFKILL_OP_CHANGE, 0);
	ATF_CHECK(!vap_running());

	ATF_REQUIRE(sysctlbyname("dev.wtap." WTAP_NAME ".rfkill_hard", NULL,
	    NULL, &off, sizeof(off)) == 0);
	read_event(fd, RFKILL_OP_CHANGE, &ev);
	ATF_CHECK_EQ(ev.hard, 0);
	ATF_CHECK(vap_running());
}
ATF_TC_CLEANUP(hard_block, tc)
{
	cleanup();
}

ATF_TC_WITH_CLEANUP(privilege);
ATF_TC_HEAD(privilege, tc)
{
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(privilege, tc)
{
	struct rfkill_event ev;
	pid_t pid;
	int fd, status;

	fd = open_rfkill();
	wtap_ctl(WTAPIOCTLCRT);
	read_event(fd, RFKILL_OP_ADD, &ev);

	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		struct rfkill_event cev;
		int cfd;

		if (setuid(TEST_UID) != 0)
			_exit(1);
		cfd = open("/dev/rfkill", O_RDONLY | O_NONBLOCK);
		if (cfd < 0)
			_exit(2);
		/* A read needs no privilege. */
		if (read(cfd, &cev, sizeof(cev)) != sizeof(cev))
			_exit(3);
		memset(&cev, 0, sizeof(cev));
		cev.idx = ev.idx;
		cev.op = RFKILL_OP_CHANGE;
		cev.soft = 1;
		/* The write of the root descriptor checks the writer. */
		if (write(fd, &cev, sizeof(cev)) != -1 || errno != EPERM)
			_exit(4);
		_exit(0);
	}
	ATF_REQUIRE(waitpid(pid, &status, 0) == pid);
	ATF_CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
}
ATF_TC_CLEANUP(privilege, tc)
{
	cleanup();
}

ATF_TC_WITH_CLEANUP(errors);
ATF_TC_HEAD(errors, tc)
{
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(errors, tc)
{
	struct rfkill_event ev;
	char small[4];
	int fd;

	fd = open_rfkill();
	wtap_ctl(WTAPIOCTLCRT);
	ATF_CHECK_ERRNO(EINVAL, read(fd, small, sizeof(small)) == -1);
	memset(small, 0, sizeof(small));
	ATF_CHECK_ERRNO(EINVAL, write(fd, small, sizeof(small)) == -1);
	memset(&ev, 0, sizeof(ev));
	ev.idx = UINT32_MAX;
	ev.op = RFKILL_OP_CHANGE;
	ATF_CHECK_ERRNO(EINVAL, write(fd, &ev, sizeof(ev)) == -1);
	ev.op = RFKILL_OP_ADD;
	ATF_CHECK_ERRNO(EINVAL, write(fd, &ev, sizeof(ev)) == -1);
	ev.op = RFKILL_OP_CHANGE_ALL;
	ev.type = RFKILL_TYPE_MAX + 1;
	ATF_CHECK_ERRNO(EINVAL, write(fd, &ev, sizeof(ev)) == -1);
}
ATF_TC_CLEANUP(errors, tc)
{
	cleanup();
}

ATF_TP_ADD_TCS(tp)
{
	ATF_TP_ADD_TC(tp, add_del);
	ATF_TP_ADD_TC(tp, name);
	ATF_TP_ADD_TC(tp, soft_block);
	ATF_TP_ADD_TC(tp, change_all);
	ATF_TP_ADD_TC(tp, hard_block);
	ATF_TP_ADD_TC(tp, privilege);
	ATF_TP_ADD_TC(tp, errors);
	return (atf_no_error());
}
