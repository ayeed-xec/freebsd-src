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
#include <sys/mount.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>

#include <errno.h>
#include <fcntl.h>
#include <mntopts.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <atf-c.h>

#define	TMPFS_DIR	"mnt"

static void
check_node(const char *path, mode_t type, mode_t perm)
{
	struct stat sb;

	ATF_REQUIRE_MSG(lstat(path, &sb) == 0, "lstat %s: %s", path,
	    strerror(errno));
	ATF_REQUIRE_EQ_MSG(type, sb.st_mode & S_IFMT, "type %o",
	    sb.st_mode & S_IFMT);
	ATF_REQUIRE_EQ_MSG(perm, sb.st_mode & ALLPERMS, "mode %o",
	    sb.st_mode & ALLPERMS);
	ATF_REQUIRE_EQ(geteuid(), sb.st_uid);
	if (type == S_IFREG)
		ATF_REQUIRE_EQ(0, sb.st_size);
}

static void
check_connect_refused(const char *path, int type)
{
	struct sockaddr_un sun;
	int s;

	memset(&sun, 0, sizeof(sun));
	sun.sun_family = AF_UNIX;
	sun.sun_len = sizeof(sun);
	strlcpy(sun.sun_path, path, sizeof(sun.sun_path));
	s = socket(PF_UNIX, type, 0);
	ATF_REQUIRE(s >= 0);
	ATF_REQUIRE_ERRNO(ECONNREFUSED,
	    connect(s, (struct sockaddr *)&sun, sizeof(sun)) == -1);
	ATF_REQUIRE_EQ(0, close(s));
}

static void
make_reg_sock(const char *dir)
{
	char path[PATH_MAX];
	int dfd;

	dfd = open(dir, O_DIRECTORY | O_SEARCH);
	ATF_REQUIRE(dfd >= 0);
	/* dev is ignored for these types. */
	ATF_REQUIRE_EQ(0, mknodat(dfd, "reg", S_IFREG | 0644, makedev(1, 2)));
	ATF_REQUIRE_EQ(0, mknodat(dfd, "sock", S_IFSOCK | 0644,
	    makedev(1, 2)));
	ATF_REQUIRE_EQ(0, close(dfd));

	snprintf(path, sizeof(path), "%s/reg", dir);
	check_node(path, S_IFREG, 0644);
	snprintf(path, sizeof(path), "%s/sock", dir);
	check_node(path, S_IFSOCK, 0644);
	check_connect_refused(path, SOCK_STREAM);
}

ATF_TC(reg);
ATF_TC_HEAD(reg, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "S_IFREG makes an empty regular file without privilege");
	atf_tc_set_md_var(tc, "require.user", "unprivileged");
}
ATF_TC_BODY(reg, tc)
{
	int dfd, fd;

	umask(022);
	ATF_REQUIRE_EQ(0, mknod("reg", S_IFREG | 0666, 0));
	check_node("reg", S_IFREG, 0644);

	/* The new file can be opened and written. */
	fd = open("reg", O_WRONLY);
	ATF_REQUIRE(fd >= 0);
	ATF_REQUIRE_EQ(1, write(fd, "x", 1));
	ATF_REQUIRE_EQ(0, close(fd));

	ATF_REQUIRE_EQ(0, mkdir("d", 0755));
	dfd = open("d", O_DIRECTORY | O_SEARCH);
	ATF_REQUIRE(dfd >= 0);
	ATF_REQUIRE_EQ(0, mknodat(dfd, "reg", S_IFREG | 0600, 0));
	ATF_REQUIRE_EQ(0, close(dfd));
	check_node("d/reg", S_IFREG, 0600);
}

ATF_TC(type_zero);
ATF_TC_HEAD(type_zero, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "A mode without a file type makes a regular file");
	atf_tc_set_md_var(tc, "require.user", "unprivileged");
}
ATF_TC_BODY(type_zero, tc)
{
	umask(022);
	ATF_REQUIRE_EQ(0, mknod("reg", 0640, 0));
	check_node("reg", S_IFREG, 0640);
}

ATF_TC(reg_umask);
ATF_TC_HEAD(reg_umask, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "The umask applies to S_IFREG and S_IFSOCK, the sticky bit is "
	    "dropped");
	atf_tc_set_md_var(tc, "require.user", "unprivileged");
}
ATF_TC_BODY(reg_umask, tc)
{
	umask(027);
	ATF_REQUIRE_EQ(0, mknod("reg", S_IFREG | 0777, 0));
	check_node("reg", S_IFREG, 0750);
	ATF_REQUIRE_EQ(0, mknod("sock", S_IFSOCK | 0777, 0));
	check_node("sock", S_IFSOCK, 0750);

	umask(0);
	ATF_REQUIRE_EQ(0, mknod("sticky", S_IFREG | S_ISTXT | 0644, 0));
	check_node("sticky", S_IFREG, 0644);
	ATF_REQUIRE_EQ(0, mknod("stickysock", S_IFSOCK | S_ISTXT | 0644, 0));
	check_node("stickysock", S_IFSOCK, 0644);
}

ATF_TC(eexist);
ATF_TC_HEAD(eexist, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "S_IFREG and S_IFSOCK give EEXIST for an existing name");
	atf_tc_set_md_var(tc, "require.user", "unprivileged");
}
ATF_TC_BODY(eexist, tc)
{
	struct stat sb;
	int fd;

	fd = open("file", O_WRONLY | O_CREAT | O_EXCL, 0644);
	ATF_REQUIRE(fd >= 0);
	ATF_REQUIRE_EQ(1, write(fd, "x", 1));
	ATF_REQUIRE_EQ(0, close(fd));
	ATF_REQUIRE_EQ(0, symlink("nonexistent", "dangling"));
	ATF_REQUIRE_EQ(0, mkdir("dir", 0755));

	ATF_REQUIRE_ERRNO(EEXIST, mknod("file", S_IFREG | 0644, 0) == -1);
	ATF_REQUIRE_ERRNO(EEXIST, mknod("file", S_IFSOCK | 0644, 0) == -1);
	ATF_REQUIRE_ERRNO(EEXIST, mknod("dangling", S_IFREG | 0644, 0) == -1);
	ATF_REQUIRE_ERRNO(EEXIST, mknod("dangling", S_IFSOCK | 0644, 0) == -1);
	ATF_REQUIRE_ERRNO(EEXIST, mknod("dir", S_IFREG | 0644, 0) == -1);
	ATF_REQUIRE_ERRNO(ENOENT, lstat("nonexistent", &sb) == -1);

	/* The existing file is not truncated. */
	ATF_REQUIRE_EQ(0, stat("file", &sb));
	ATF_REQUIRE_EQ(1, sb.st_size);
}

ATF_TC(sock);
ATF_TC_HEAD(sock, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "S_IFSOCK makes a socket node that refuses connections");
	atf_tc_set_md_var(tc, "require.user", "unprivileged");
}
ATF_TC_BODY(sock, tc)
{
	struct sockaddr_un sun;
	int s;

	umask(022);
	ATF_REQUIRE_EQ(0, mknod("sock", S_IFSOCK | 0666, 0));
	check_node("sock", S_IFSOCK, 0644);
	check_connect_refused("sock", SOCK_STREAM);
	check_connect_refused("sock", SOCK_DGRAM);
	check_connect_refused("sock", SOCK_SEQPACKET);

	/* As for a node that bind(2) left, the name is in use. */
	memset(&sun, 0, sizeof(sun));
	sun.sun_family = AF_UNIX;
	sun.sun_len = sizeof(sun);
	strlcpy(sun.sun_path, "sock", sizeof(sun.sun_path));
	s = socket(PF_UNIX, SOCK_STREAM, 0);
	ATF_REQUIRE(s >= 0);
	ATF_REQUIRE_ERRNO(EADDRINUSE,
	    bind(s, (struct sockaddr *)&sun, sizeof(sun)) == -1);

	/* After unlink(2), bind(2) and connect(2) work as usual. */
	ATF_REQUIRE_EQ(0, unlink("sock"));
	ATF_REQUIRE_EQ(0, bind(s, (struct sockaddr *)&sun, sizeof(sun)));
	ATF_REQUIRE_EQ(0, close(s));
}

ATF_TC(fifo);
ATF_TC_HEAD(fifo, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "S_IFIFO keeps its behavior: dev 0 makes a fifo, other dev values "
	    "give EINVAL");
	atf_tc_set_md_var(tc, "require.user", "unprivileged");
}
ATF_TC_BODY(fifo, tc)
{
	umask(022);
	ATF_REQUIRE_EQ(0, mknod("fifo", S_IFIFO | 0666, 0));
	check_node("fifo", S_IFIFO, 0644);
	ATF_REQUIRE_ERRNO(EEXIST, mknod("fifo", S_IFIFO | 0666, 0) == -1);
	ATF_REQUIRE_ERRNO(EINVAL,
	    mknod("fifo2", S_IFIFO | 0666, makedev(1, 2)) == -1);
}

ATF_TC_WITHOUT_HEAD(einval);
ATF_TC_BODY(einval, tc)
{
	struct stat sb;

	ATF_REQUIRE_ERRNO(EINVAL, mknod("n", S_IFDIR | 0755, 0) == -1);
	ATF_REQUIRE_ERRNO(EINVAL, mknod("n", S_IFLNK | 0755, 0) == -1);
	ATF_REQUIRE_ERRNO(EINVAL, mknod("n", S_IFMT | 0755, 0) == -1);
	ATF_REQUIRE_ERRNO(ENOENT, lstat("n", &sb) == -1);
}

ATF_TC(dev_unpriv);
ATF_TC_HEAD(dev_unpriv, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Device nodes and whiteouts still need privilege");
	atf_tc_set_md_var(tc, "require.user", "unprivileged");
}
ATF_TC_BODY(dev_unpriv, tc)
{
	struct stat sb;

	ATF_REQUIRE_ERRNO(EPERM,
	    mknod("chr", S_IFCHR | 0600, makedev(1, 2)) == -1);
	ATF_REQUIRE_ERRNO(EPERM,
	    mknod("blk", S_IFBLK | 0600, makedev(1, 2)) == -1);
	ATF_REQUIRE_ERRNO(EPERM, mknod("wht", S_IFWHT, 0) == -1);
	ATF_REQUIRE_ERRNO(ENOENT, lstat("chr", &sb) == -1);
}

ATF_TC(dev_root);
ATF_TC_HEAD(dev_root, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "root makes a character device node as before");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(dev_root, tc)
{
	struct stat sb;

	umask(022);
	ATF_REQUIRE_EQ(0, mknod("chr", S_IFCHR | 0666, makedev(1, 2)));
	check_node("chr", S_IFCHR, 0644);
	ATF_REQUIRE_EQ(0, lstat("chr", &sb));
	ATF_REQUIRE_EQ(makedev(1, 2), sb.st_rdev);
	ATF_REQUIRE_ERRNO(EEXIST,
	    mknod("chr", S_IFCHR | 0666, makedev(1, 2)) == -1);
	ATF_REQUIRE_ERRNO(EINVAL, mknod("chr2", S_IFCHR | 0666, NODEV) == -1);
}

ATF_TC(root);
ATF_TC_HEAD(root, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "root makes regular files and socket nodes with a dev argument");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(root, tc)
{
	umask(022);
	make_reg_sock(".");
}

ATF_TC_WITH_CLEANUP(tmpfs);
ATF_TC_HEAD(tmpfs, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "S_IFREG and S_IFSOCK work on tmpfs(4)");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(tmpfs, tc)
{
	struct iovec *iov;
	char errmsg[256];
	int error, iovlen;

	ATF_REQUIRE_EQ(0, mkdir(TMPFS_DIR, 0755));
	iov = NULL;
	iovlen = 0;
	build_iovec(&iov, &iovlen, "fstype", "tmpfs", (size_t)-1);
	build_iovec(&iov, &iovlen, "fspath", TMPFS_DIR, (size_t)-1);
	build_iovec(&iov, &iovlen, "errmsg", errmsg, sizeof(errmsg));
	errmsg[0] = '\0';
	error = nmount(iov, iovlen, 0) == 0 ? 0 : errno;
	free_iovec(&iov, &iovlen);
	if (error != 0)
		atf_tc_skip("cannot mount tmpfs: %s",
		    errmsg[0] != '\0' ? errmsg : strerror(error));

	umask(022);
	make_reg_sock(TMPFS_DIR);
	ATF_REQUIRE_EQ(0, mknod(TMPFS_DIR "/type0", 0600, 0));
	check_node(TMPFS_DIR "/type0", S_IFREG, 0600);
	ATF_REQUIRE_ERRNO(EEXIST,
	    mknod(TMPFS_DIR "/reg", S_IFREG | 0644, 0) == -1);
}
ATF_TC_CLEANUP(tmpfs, tc)
{
	(void)unmount(TMPFS_DIR, MNT_FORCE);
}

ATF_TP_ADD_TCS(tp)
{
	ATF_TP_ADD_TC(tp, reg);
	ATF_TP_ADD_TC(tp, type_zero);
	ATF_TP_ADD_TC(tp, reg_umask);
	ATF_TP_ADD_TC(tp, eexist);
	ATF_TP_ADD_TC(tp, sock);
	ATF_TP_ADD_TC(tp, fifo);
	ATF_TP_ADD_TC(tp, einval);
	ATF_TP_ADD_TC(tp, dev_unpriv);
	ATF_TP_ADD_TC(tp, dev_root);
	ATF_TP_ADD_TC(tp, root);
	ATF_TP_ADD_TC(tp, tmpfs);

	return (0);
}
