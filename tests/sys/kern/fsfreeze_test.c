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
#include <sys/filio.h>
#include <sys/ioctl.h>
#include <sys/jail.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <sys/wait.h>

#include <ufs/ufs/dinode.h>
#include <ufs/ffs/fs.h>

#include <errno.h>
#include <fcntl.h>
#include <jail.h>
#include <poll.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <atf-c.h>

#define	MD_UNIT_FILE	"md.unit"
#define	MNT		"mnt"

static void
mount_fs(const char *fstype, const char *from, const char *fspath)
{
	struct iovec iov[6];
	char path[PATH_MAX];
	int n;

	ATF_REQUIRE(realpath(fspath, path) != NULL);
	n = 0;
	iov[n].iov_base = __DECONST(char *, "fstype");
	iov[n++].iov_len = sizeof("fstype");
	iov[n].iov_base = __DECONST(char *, fstype);
	iov[n++].iov_len = strlen(fstype) + 1;
	iov[n].iov_base = __DECONST(char *, "fspath");
	iov[n++].iov_len = sizeof("fspath");
	iov[n].iov_base = path;
	iov[n++].iov_len = strlen(path) + 1;
	if (from != NULL) {
		iov[n].iov_base = __DECONST(char *, "from");
		iov[n++].iov_len = sizeof("from");
		iov[n].iov_base = __DECONST(char *, from);
		iov[n++].iov_len = strlen(from) + 1;
	}
	ATF_REQUIRE_EQ_MSG(0, nmount(iov, n, 0), "nmount %s: %s", fstype,
	    strerror(errno));
}

/*
 * Make a UFS file system on a swap-backed md(4) device and mount it on
 * MNT.  The unit name goes to a file, so that the cleanup can detach it.
 */
static void
setup_ufs(void)
{
	char cmd[128], unit[32], dev[48];
	FILE *fp;
	size_t len;

	if (access("/dev/mdctl", F_OK) != 0)
		atf_tc_skip("md(4) is not available");
	fp = popen("mdconfig -a -t swap -s 32m", "r");
	ATF_REQUIRE(fp != NULL);
	if (fgets(unit, sizeof(unit), fp) == NULL)
		unit[0] = '\0';
	ATF_REQUIRE_EQ(0, pclose(fp));
	len = strcspn(unit, "\n");
	unit[len] = '\0';
	ATF_REQUIRE_MSG(len > 2 && strncmp(unit, "md", 2) == 0,
	    "mdconfig printed \"%s\"", unit);
	fp = fopen(MD_UNIT_FILE, "w");
	ATF_REQUIRE(fp != NULL);
	fprintf(fp, "%s\n", unit);
	ATF_REQUIRE_EQ(0, fclose(fp));

	snprintf(dev, sizeof(dev), "/dev/%s", unit);
	snprintf(cmd, sizeof(cmd), "newfs %s >/dev/null", dev);
	ATF_REQUIRE_EQ_MSG(0, system(cmd), "%s failed", cmd);
	ATF_REQUIRE_EQ(0, mkdir(MNT, 0755));
	mount_fs("ufs", dev, MNT);
}

static void
cleanup_ufs(void)
{
	char cmd[128], unit[32];
	FILE *fp;
	int fd;

	fd = open(MNT, O_RDONLY | O_DIRECTORY);
	if (fd >= 0) {
		(void)ioctl(fd, FIOTHAW);
		(void)close(fd);
	}
	(void)unmount(MNT, MNT_FORCE);
	fp = fopen(MD_UNIT_FILE, "r");
	if (fp == NULL)
		return;
	if (fgets(unit, sizeof(unit), fp) != NULL) {
		unit[strcspn(unit, "\n")] = '\0';
		snprintf(cmd, sizeof(cmd), "mdconfig -d -u %s", unit);
		(void)system(cmd);
	}
	(void)fclose(fp);
}

static int
open_mnt(void)
{
	int fd;

	fd = open(MNT, O_RDONLY | O_DIRECTORY);
	ATF_REQUIRE_MSG(fd >= 0, "open %s: %s", MNT, strerror(errno));
	return (fd);
}

/* Run one request in a new process on a new descriptor of MNT. */
static int
request_in_child(u_long com)
{
	pid_t pid;
	int fd, status;

	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		fd = open(MNT, O_RDONLY | O_DIRECTORY);
		if (fd < 0)
			_exit(1);
		if (ioctl(fd, com) != 0)
			_exit(2);
		_exit(0);
	}
	ATF_REQUIRE_EQ(pid, waitpid(pid, &status, 0));
	ATF_REQUIRE(WIFEXITED(status));
	return (WEXITSTATUS(status));
}

static bool
readable_within(int fd, int ms)
{
	struct pollfd pfd;

	pfd.fd = fd;
	pfd.events = POLLIN;
	pfd.revents = 0;
	return (poll(&pfd, 1, ms) == 1);
}

ATF_TC_WITH_CLEANUP(freeze_blocks_writer);
ATF_TC_HEAD(freeze_blocks_writer, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "A freeze outlives its process and blocks a writer until the thaw");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(freeze_blocks_writer, tc)
{
	char buf[4];
	pid_t writer;
	int fd, pfd[2], status;

	setup_ufs();
	fd = open(MNT "/file", O_RDWR | O_CREAT | O_TRUNC, 0644);
	ATF_REQUIRE(fd >= 0);
	ATF_REQUIRE_EQ(0, pipe(pfd));

	/* The freezer closes its descriptor and exits. */
	ATF_REQUIRE_EQ_MSG(0, request_in_child(FIOFREEZE), "FIOFREEZE failed");

	writer = fork();
	ATF_REQUIRE(writer >= 0);
	if (writer == 0) {
		(void)close(pfd[0]);
		if (write(fd, "data", 4) != 4)
			_exit(1);
		if (write(pfd[1], "w", 1) != 1)
			_exit(2);
		_exit(0);
	}
	(void)close(pfd[1]);
	ATF_CHECK_MSG(!readable_within(pfd[0], 1000),
	    "the write finished on a frozen file system");

	ATF_REQUIRE_EQ_MSG(0, request_in_child(FIOTHAW), "FIOTHAW failed");
	ATF_REQUIRE_MSG(readable_within(pfd[0], 10000),
	    "the write did not finish after the thaw");
	ATF_REQUIRE_EQ(writer, waitpid(writer, &status, 0));
	ATF_REQUIRE(WIFEXITED(status) && WEXITSTATUS(status) == 0);
	ATF_REQUIRE_EQ(4, pread(fd, buf, sizeof(buf), 0));
	ATF_CHECK(memcmp(buf, "data", 4) == 0);
	ATF_REQUIRE_EQ(0, close(fd));
}
ATF_TC_CLEANUP(freeze_blocks_writer, tc)
{
	cleanup_ufs();
}

ATF_TC_WITH_CLEANUP(close_does_not_wait);
ATF_TC_HEAD(close_does_not_wait, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "A close on a frozen file system does not wait for the thaw");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(close_does_not_wait, tc)
{
	char c;
	pid_t pid;
	int fd, pfd[2], status;

	setup_ufs();
	fd = open(MNT "/file", O_RDWR | O_CREAT, 0644);
	ATF_REQUIRE(fd >= 0);
	ATF_REQUIRE_EQ(0, close(fd));
	ATF_REQUIRE_EQ(0, pipe(pfd));
	ATF_REQUIRE_EQ_MSG(0, request_in_child(FIOFREEZE), "FIOFREEZE failed");

	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		(void)close(pfd[0]);
		fd = open(MNT "/file", O_RDONLY);
		if (fd < 0 || read(fd, &c, 1) != 0 || close(fd) != 0)
			_exit(1);
		fd = open(MNT "/file", O_WRONLY);
		if (fd < 0 || close(fd) != 0)
			_exit(2);
		if (write(pfd[1], "c", 1) != 1)
			_exit(3);
		_exit(0);
	}
	(void)close(pfd[1]);
	ATF_CHECK_MSG(readable_within(pfd[0], 10000),
	    "a close waited for the thaw");
	ATF_REQUIRE_EQ_MSG(0, request_in_child(FIOTHAW), "FIOTHAW failed");
	ATF_REQUIRE_EQ(pid, waitpid(pid, &status, 0));
	ATF_CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
}
ATF_TC_CLEANUP(close_does_not_wait, tc)
{
	cleanup_ufs();
}

ATF_TC_WITH_CLEANUP(freeze_ebusy);
ATF_TC_HEAD(freeze_ebusy, tc)
{
	atf_tc_set_md_var(tc, "descr", "A second freeze gives EBUSY");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(freeze_ebusy, tc)
{
	int dfd, fd;

	setup_ufs();
	fd = open(MNT "/file", O_RDWR | O_CREAT, 0644);
	ATF_REQUIRE(fd >= 0);
	dfd = open_mnt();
	ATF_REQUIRE_EQ_MSG(0, ioctl(fd, FIOFREEZE), "FIOFREEZE on a file: %s",
	    strerror(errno));
	ATF_CHECK_ERRNO(EBUSY, ioctl(fd, FIOFREEZE) == -1);
	ATF_CHECK_ERRNO(EBUSY, ioctl(dfd, FIOFREEZE) == -1);
	ATF_REQUIRE_EQ_MSG(0, ioctl(dfd, FIOTHAW), "FIOTHAW: %s",
	    strerror(errno));
	ATF_REQUIRE_EQ(0, close(dfd));
	ATF_REQUIRE_EQ(0, close(fd));
}
ATF_TC_CLEANUP(freeze_ebusy, tc)
{
	cleanup_ufs();
}

ATF_TC_WITH_CLEANUP(thaw_einval);
ATF_TC_HEAD(thaw_einval, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "A thaw of a file system that is not frozen gives EINVAL");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(thaw_einval, tc)
{
	int fd;

	setup_ufs();
	fd = open_mnt();
	ATF_CHECK_ERRNO(EINVAL, ioctl(fd, FIOTHAW) == -1);
	ATF_REQUIRE_EQ(0, ioctl(fd, FIOFREEZE));
	ATF_REQUIRE_EQ(0, ioctl(fd, FIOTHAW));
	ATF_CHECK_ERRNO(EINVAL, ioctl(fd, FIOTHAW) == -1);
	ATF_REQUIRE_EQ(0, close(fd));
}
ATF_TC_CLEANUP(thaw_einval, tc)
{
	cleanup_ufs();
}

ATF_TC(unprivileged_eperm);
ATF_TC_HEAD(unprivileged_eperm, tc)
{
	atf_tc_set_md_var(tc, "descr", "A user without privilege gets EPERM");
	atf_tc_set_md_var(tc, "require.user", "unprivileged");
}
ATF_TC_BODY(unprivileged_eperm, tc)
{
	int fd;

	fd = open(".", O_RDONLY | O_DIRECTORY);
	ATF_REQUIRE(fd >= 0);
	ATF_CHECK_ERRNO(EPERM, ioctl(fd, FIOFREEZE) == -1);
	ATF_CHECK_ERRNO(EPERM, ioctl(fd, FIOTHAW) == -1);
	ATF_REQUIRE_EQ(0, close(fd));
}

ATF_TC(jail_eperm);
ATF_TC_HEAD(jail_eperm, tc)
{
	atf_tc_set_md_var(tc, "descr", "Root in a jail gets EPERM");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(jail_eperm, tc)
{
	pid_t pid;
	int fd, status;

	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		if (jail_setv(JAIL_CREATE | JAIL_ATTACH, "path", "/", NULL) < 0)
			_exit(1);
		fd = open(".", O_RDONLY | O_DIRECTORY);
		if (fd < 0)
			_exit(2);
		if (ioctl(fd, FIOFREEZE) != -1 || errno != EPERM)
			_exit(3);
		if (ioctl(fd, FIOTHAW) != -1 || errno != EPERM)
			_exit(4);
		_exit(0);
	}
	ATF_REQUIRE_EQ(pid, waitpid(pid, &status, 0));
	ATF_REQUIRE(WIFEXITED(status));
	ATF_REQUIRE_MSG(WEXITSTATUS(status) == 0, "child exit status %d",
	    WEXITSTATUS(status));
}

ATF_TC_WITH_CLEANUP(no_suspend_eopnotsupp);
ATF_TC_HEAD(no_suspend_eopnotsupp, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "A file system that cannot suspend its writes gives EOPNOTSUPP");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(no_suspend_eopnotsupp, tc)
{
	int fd;

	ATF_REQUIRE_EQ(0, mkdir("dev", 0755));
	mount_fs("devfs", NULL, "dev");
	fd = open("dev", O_RDONLY | O_DIRECTORY);
	ATF_REQUIRE(fd >= 0);
	ATF_CHECK_ERRNO(EOPNOTSUPP, ioctl(fd, FIOFREEZE) == -1);
	ATF_CHECK_ERRNO(EINVAL, ioctl(fd, FIOTHAW) == -1);
	ATF_REQUIRE_EQ(0, close(fd));
	ATF_CHECK_EQ_MSG(0, unmount("dev", 0), "unmount: %s", strerror(errno));
}
ATF_TC_CLEANUP(no_suspend_eopnotsupp, tc)
{
	(void)unmount("dev", MNT_FORCE);
}

ATF_TC_WITH_CLEANUP(unmount_ebusy);
ATF_TC_HEAD(unmount_ebusy, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "unmount(2) of a frozen file system gives EBUSY");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(unmount_ebusy, tc)
{
	setup_ufs();
	ATF_REQUIRE_EQ(0, request_in_child(FIOFREEZE));
	ATF_CHECK_ERRNO(EBUSY, unmount(MNT, 0) == -1);
	ATF_REQUIRE_EQ(0, request_in_child(FIOTHAW));
	ATF_CHECK_EQ_MSG(0, unmount(MNT, 0), "unmount: %s", strerror(errno));
}
ATF_TC_CLEANUP(unmount_ebusy, tc)
{
	cleanup_ufs();
}

ATF_TC_WITH_CLEANUP(force_unmount_thaws);
ATF_TC_HEAD(force_unmount_thaws, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "A forced unmount thaws a frozen file system and unmounts it");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(force_unmount_thaws, tc)
{
	setup_ufs();
	ATF_REQUIRE_EQ(0, request_in_child(FIOFREEZE));
	ATF_CHECK_EQ_MSG(0, unmount(MNT, MNT_FORCE), "unmount: %s",
	    strerror(errno));
}
ATF_TC_CLEANUP(force_unmount_thaws, tc)
{
	cleanup_ufs();
}

ATF_TC_WITH_CLEANUP(ufssuspend_unchanged);
ATF_TC_HEAD(ufssuspend_unchanged, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "/dev/ufssuspend still works and excludes a freeze");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(ufssuspend_unchanged, tc)
{
	struct statfs sf;
	int fd, sfd;

	setup_ufs();
	sfd = open("/dev/ufssuspend", O_RDWR);
	if (sfd < 0)
		atf_tc_skip("/dev/ufssuspend: %s", strerror(errno));
	ATF_REQUIRE_EQ(0, statfs(MNT, &sf));
	fd = open_mnt();

	ATF_REQUIRE_EQ(0, ioctl(fd, FIOFREEZE));
	ATF_CHECK_ERRNO(EBUSY, ioctl(sfd, UFSSUSPEND, &sf.f_fsid) == -1);
	ATF_REQUIRE_EQ(0, ioctl(fd, FIOTHAW));

	ATF_REQUIRE_EQ_MSG(0, ioctl(sfd, UFSSUSPEND, &sf.f_fsid),
	    "UFSSUSPEND: %s", strerror(errno));
	ATF_CHECK_ERRNO(EBUSY, ioctl(fd, FIOFREEZE) == -1);
	ATF_REQUIRE_EQ(0, ioctl(sfd, UFSRESUME));

	ATF_REQUIRE_EQ(0, ioctl(fd, FIOFREEZE));
	ATF_REQUIRE_EQ(0, ioctl(fd, FIOTHAW));
	ATF_REQUIRE_EQ(0, close(sfd));
	ATF_REQUIRE_EQ(0, close(fd));
}
ATF_TC_CLEANUP(ufssuspend_unchanged, tc)
{
	cleanup_ufs();
}

ATF_TC_WITHOUT_HEAD(other_ioctls_unchanged);
ATF_TC_BODY(other_ioctls_unchanged, tc)
{
	int fd, n, sv[2];

	fd = open("file", O_RDWR | O_CREAT | O_TRUNC, 0644);
	ATF_REQUIRE(fd >= 0);
	ATF_REQUIRE_EQ(4, write(fd, "data", 4));
	ATF_REQUIRE_EQ(1, lseek(fd, 1, SEEK_SET));
	ATF_REQUIRE_EQ(0, ioctl(fd, FIONREAD, &n));
	ATF_CHECK_EQ(3, n);
	ATF_REQUIRE_EQ(0, close(fd));

	/* The requests apply only to regular files and directories. */
	ATF_REQUIRE_EQ(0, pipe(sv));
	ATF_CHECK_ERRNO(ENOTTY, ioctl(sv[0], FIOFREEZE) == -1);
	ATF_CHECK_ERRNO(ENOTTY, ioctl(sv[0], FIOTHAW) == -1);
	ATF_REQUIRE_EQ(0, close(sv[0]));
	ATF_REQUIRE_EQ(0, close(sv[1]));
}

ATF_TP_ADD_TCS(tp)
{
	ATF_TP_ADD_TC(tp, freeze_blocks_writer);
	ATF_TP_ADD_TC(tp, close_does_not_wait);
	ATF_TP_ADD_TC(tp, freeze_ebusy);
	ATF_TP_ADD_TC(tp, thaw_einval);
	ATF_TP_ADD_TC(tp, unprivileged_eperm);
	ATF_TP_ADD_TC(tp, jail_eperm);
	ATF_TP_ADD_TC(tp, no_suspend_eopnotsupp);
	ATF_TP_ADD_TC(tp, unmount_ebusy);
	ATF_TP_ADD_TC(tp, force_unmount_thaws);
	ATF_TP_ADD_TC(tp, ufssuspend_unchanged);
	ATF_TP_ADD_TC(tp, other_ioctls_unchanged);

	return (atf_no_error());
}
