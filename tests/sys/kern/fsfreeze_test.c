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
#include <sys/mman.h>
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
#define	NULLMNT		"null"

/* A child of check_no_wait() writes here after the freeze. */
static char *map_addr;
static size_t map_len;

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
	(void)unmount(NULLMNT, MNT_FORCE);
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

/*
 * Run a function in a child while the file system is frozen, and check
 * that the child exits before the thaw.
 */
static void
check_no_wait(void (*func)(void))
{
	pid_t pid, wpid;
	int cpfd[2], i, pfd[2], status;
	char c;

	ATF_REQUIRE_EQ(0, pipe(pfd));
	ATF_REQUIRE_EQ(0, pipe(cpfd));
	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		(void)close(pfd[0]);
		(void)close(cpfd[1]);
		func();
		if (write(pfd[1], "r", 1) != 1)
			_exit(1);
		/* The parent freezes the file system now. */
		if (read(cpfd[0], &c, 1) != 1)
			_exit(2);
		if (map_addr != NULL)
			memset(map_addr, 'm', map_len);
		_exit(0);
	}
	(void)close(pfd[1]);
	(void)close(cpfd[0]);
	ATF_REQUIRE_EQ_MSG(1, read(pfd[0], &c, 1), "the setup failed");
	ATF_REQUIRE_EQ_MSG(0, request_in_child(FIOFREEZE), "FIOFREEZE failed");
	ATF_REQUIRE_EQ(1, write(cpfd[1], "c", 1));

	for (i = 0; i < 100; i++) {
		wpid = waitpid(pid, &status, WNOHANG);
		if (wpid != 0)
			break;
		usleep(100000);
	}
	ATF_CHECK_EQ_MSG(pid, wpid, "the exit waited for the thaw");
	ATF_REQUIRE_EQ_MSG(0, request_in_child(FIOTHAW), "FIOTHAW failed");
	if (wpid == 0)
		ATF_REQUIRE_EQ(pid, waitpid(pid, &status, 0));
	ATF_CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
	ATF_REQUIRE_EQ(0, close(pfd[0]));
	ATF_REQUIRE_EQ(0, close(cpfd[1]));
}

static void
open_unlinked(void)
{

	if (open(MNT "/unlinked", O_RDWR | O_CREAT | O_EXCL, 0644) < 0 ||
	    unlink(MNT "/unlinked") != 0)
		_exit(3);
}

ATF_TC_WITH_CLEANUP(close_unlinked);
ATF_TC_HEAD(close_unlinked, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "The last close of an unlinked file frees it after the thaw");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(close_unlinked, tc)
{
	struct statfs after, before;
	int i;

	setup_ufs();
	ATF_REQUIRE_EQ(0, statfs(MNT, &before));
	check_no_wait(open_unlinked);
	for (i = 0; i < 100; i++) {
		sync();
		ATF_REQUIRE_EQ(0, statfs(MNT, &after));
		if (after.f_ffree == before.f_ffree)
			break;
		usleep(100000);
	}
	ATF_CHECK_EQ(before.f_ffree, after.f_ffree);
	ATF_CHECK_EQ_MSG(0, unmount(MNT, 0), "unmount: %s", strerror(errno));
}
ATF_TC_CLEANUP(close_unlinked, tc)
{
	cleanup_ufs();
}

#define	MAP_LEN		(8 * 1024 * 1024)

static const char *map_path;
static bool map_keep;

static void
dirty_map(void)
{
	char *p;
	int fd;

	fd = open(map_path, O_RDWR | O_CREAT | O_TRUNC, 0644);
	if (fd < 0 || ftruncate(fd, map_len) != 0)
		_exit(3);
	p = mmap(NULL, map_len, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	if (p == MAP_FAILED)
		_exit(4);
	memset(p, 'm', map_len);
	if (map_keep)
		map_addr = p;
	else if (munmap(p, map_len) != 0)
		_exit(5);
}

static void
check_map_file(void)
{
	char buf[4096];
	size_t len;
	ssize_t n;
	int fd;

	fd = open(MNT "/map", O_RDONLY);
	ATF_REQUIRE(fd >= 0);
	for (len = 0; (n = read(fd, buf, sizeof(buf))) > 0; len += n)
		ATF_REQUIRE_MSG(buf[0] == 'm' && buf[n - 1] == 'm',
		    "wrong data at %zu", len);
	ATF_CHECK_EQ(map_len, len);
	ATF_REQUIRE_EQ(0, close(fd));
}

ATF_TC_WITH_CLEANUP(close_dirty_map);
ATF_TC_HEAD(close_dirty_map, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Mapped files with dirty pages do not block an exit");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(close_dirty_map, tc)
{
	int i;

	setup_ufs();
	ATF_REQUIRE_EQ(0, mkdir(NULLMNT, 0755));
	mount_fs("nullfs", MNT, NULLMNT);
	for (i = 0; i < 8; i++) {
		map_path = (i & 4) != 0 ? NULLMNT "/map" : MNT "/map";
		map_len = (i & 1) != 0 ? MAP_LEN : (size_t)getpagesize();
		map_keep = (i & 2) != 0;
		check_no_wait(dirty_map);
		check_map_file();
	}
	ATF_CHECK_EQ(0, unmount(NULLMNT, 0));
}
ATF_TC_CLEANUP(close_dirty_map, tc)
{
	cleanup_ufs();
}

ATF_TC_WITH_CLEANUP(freeze_writes_maps);
ATF_TC_HEAD(freeze_writes_maps, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "A freeze writes the dirty pages of mapped files to the disk");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(freeze_writes_maps, tc)
{
	struct statfs sf;
	char *buf, *p;
	ssize_t n;
	int dfd, fd;
	bool found;

	setup_ufs();
	fd = open(MNT "/map", O_RDWR | O_CREAT, 0644);
	ATF_REQUIRE(fd >= 0);
	ATF_REQUIRE_EQ(0, ftruncate(fd, getpagesize()));
	p = mmap(NULL, getpagesize(), PROT_READ | PROT_WRITE, MAP_SHARED, fd,
	    0);
	ATF_REQUIRE(p != MAP_FAILED);
	/* The block must be on the disk before the page is dirty again. */
	p[0] = 'x';
	ATF_REQUIRE_EQ(0, fsync(fd));
	strlcpy(p, "written by the freeze", getpagesize());
	ATF_REQUIRE_EQ(0, ioctl(fd, FIOFREEZE));

	ATF_REQUIRE_EQ(0, statfs(MNT, &sf));
	dfd = open(sf.f_mntfromname, O_RDONLY);
	ATF_REQUIRE(dfd >= 0);
	buf = malloc(sf.f_bsize);
	ATF_REQUIRE(buf != NULL);
	/* A page starts at a fragment, so look at each one. */
	found = false;
	while (!found && (n = read(dfd, buf, sf.f_bsize)) > 0)
		found = memcmp(buf, "written by the freeze", 21) == 0;
	ATF_REQUIRE_EQ(0, ioctl(fd, FIOTHAW));
	ATF_CHECK_MSG(found, "the data is not on the disk");
	free(buf);
	ATF_REQUIRE_EQ(0, close(dfd));
	ATF_REQUIRE_EQ(0, munmap(p, getpagesize()));
	ATF_REQUIRE_EQ(0, close(fd));
}
ATF_TC_CLEANUP(freeze_writes_maps, tc)
{
	cleanup_ufs();
}

ATF_TC_WITH_CLEANUP(stacked_thaw);
ATF_TC_HEAD(stacked_thaw, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "A freeze that waits for a frozen lower file system does not "
	    "stop the thaw of that one");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(stacked_thaw, tc)
{
	pid_t freezer, thawer;
	int fd, i, status;

	setup_ufs();
	ATF_REQUIRE_EQ(0, system("truncate -s 16m " MNT "/disk"));
	ATF_REQUIRE_EQ(0, system("mdconfig -a -t vnode -f " MNT "/disk > "
	    "upper.unit"));
	ATF_REQUIRE_EQ(0, system("newfs /dev/$(cat upper.unit) >/dev/null"));
	ATF_REQUIRE_EQ(0, mkdir("upper", 0755));
	ATF_REQUIRE_EQ(0, system("mount /dev/$(cat upper.unit) upper"));
	ATF_REQUIRE_EQ(0, system("sync; echo data > upper/file"));
	ATF_REQUIRE_EQ(0, request_in_child(FIOFREEZE));

	freezer = fork();
	ATF_REQUIRE(freezer >= 0);
	if (freezer == 0) {
		fd = open("upper", O_RDONLY | O_DIRECTORY);
		if (fd < 0 || ioctl(fd, FIOFREEZE) != 0 ||
		    ioctl(fd, FIOTHAW) != 0)
			_exit(1);
		_exit(0);
	}
	sleep(1);
	thawer = fork();
	ATF_REQUIRE(thawer >= 0);
	if (thawer == 0) {
		fd = open(MNT, O_RDONLY | O_DIRECTORY);
		_exit(fd < 0 || ioctl(fd, FIOTHAW) != 0);
	}
	for (i = 0; i < 100; i++) {
		if (waitpid(thawer, &status, WNOHANG) == thawer)
			break;
		usleep(100000);
	}
	ATF_REQUIRE_MSG(i < 100, "the thaw waits for the other freeze");
	ATF_CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
	ATF_REQUIRE_EQ(freezer, waitpid(freezer, &status, 0));
	ATF_CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
}
ATF_TC_CLEANUP(stacked_thaw, tc)
{
	int fd;

	/* The unmount writes to the lower file system. */
	fd = open(MNT, O_RDONLY | O_DIRECTORY);
	if (fd >= 0) {
		(void)ioctl(fd, FIOTHAW);
		(void)close(fd);
	}
	(void)system("umount -f upper; mdconfig -d -u $(cat upper.unit)");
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
	ATF_TP_ADD_TC(tp, close_unlinked);
	ATF_TP_ADD_TC(tp, close_dirty_map);
	ATF_TP_ADD_TC(tp, freeze_writes_maps);
	ATF_TP_ADD_TC(tp, stacked_thaw);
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
