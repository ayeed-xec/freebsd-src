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
 * MAC labels on a tmpfs mounted with "multilabel".  Each node that is not
 * a device keeps its label in an extended attribute.  The tests use
 * mac_mls(4), which loads only at boot, and skip without it.
 */

#include <sys/param.h>
#include <sys/extattr.h>
#include <sys/mac.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/wait.h>

#include <atf-c.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define	MNT	"mnt"

static void
require_mls(void)
{
	size_t len;
	int v;

	len = sizeof(v);
	if (sysctlbyname("security.mac.mls.enabled", &v, &len, NULL, 0) != 0 ||
	    v != 1)
		atf_tc_skip("mac_mls(4) is not enabled");
}

static void
mount_tmpfs(const char *opts)
{
	char cmd[128];

	ATF_REQUIRE_EQ(0, mkdir(MNT, 0755));
	snprintf(cmd, sizeof(cmd), "mount -t tmpfs -o %s tmpfs " MNT, opts);
	ATF_REQUIRE_EQ_MSG(0, system(cmd), "%s", cmd);
}

/* The mls label of a path (not followed) or a descriptor, or "" on error. */
static const char *
label_of(const char *path, int fd)
{
	static char buf[64];
	mac_t label;
	char *text;
	int error;

	buf[0] = '\0';
	if (mac_prepare(&label, "mls") != 0)
		return (buf);
	error = path != NULL ? mac_get_link(path, label) :
	    mac_get_fd(fd, label);
	if (error == 0 && mac_to_text(label, &text) == 0) {
		strlcpy(buf, text, sizeof(buf));
		free(text);
	}
	mac_free(label);
	return (buf);
}

static int
set_label(const char *path, const char *text)
{
	mac_t label;
	int error;

	if (mac_from_text(&label, text) != 0)
		return (errno);
	error = mac_set_link(path, label) == 0 ? 0 : errno;
	mac_free(label);
	return (error);
}

static void
reclaim_vnode(const char *path)
{
	ATF_REQUIRE_MSG(sysctlbyname("debug.try_reclaim_vnode", NULL, NULL,
	    path, strlen(path)) == 0, "reclaim %s: %s", path, strerror(errno));
}

/* Run fn in a child with the mls label text; give its exit status. */
static int
run_as(const char *text, int (*fn)(void))
{
	mac_t label;
	pid_t pid;
	int status;

	pid = fork();
	ATF_REQUIRE(pid != -1);
	if (pid == 0) {
		if (mac_from_text(&label, text) != 0 ||
		    mac_set_proc(label) != 0)
			_exit(100);
		_exit(fn());
	}
	ATF_REQUIRE_EQ(pid, waitpid(pid, &status, 0));
	ATF_REQUIRE(WIFEXITED(status));
	return (WEXITSTATUS(status));
}

static int
make_file(void)
{
	int fd;

	if ((fd = open(MNT "/f", O_WRONLY | O_CREAT, 0644)) < 0)
		return (1);
	return (close(fd) == 0 ? 0 : 2);
}

/*
 * As the subject mls/5, make each type of node that keeps a label.  Only
 * the child can see the unnamed file of O_TMPFILE, so it checks that one.
 */
static int
make_nodes(void)
{
	int fd;

	if (make_file() != 0)
		return (1);
	if (mkdir(MNT "/d", 0755) != 0)
		return (2);
	if (symlink("f", MNT "/l") != 0)
		return (3);
	if (mkfifo(MNT "/p", 0644) != 0)
		return (4);
	if ((fd = open(MNT, O_RDWR | O_TMPFILE, 0600)) < 0)
		return (5);
	return (strcmp(label_of(NULL, fd), "mls/5") == 0 ? 0 : 6);
}

static int
make_device(void)
{
	return (mknod(MNT "/c", S_IFCHR | 0600, 0) == 0 ? 0 : 1);
}

ATF_TC_WITH_CLEANUP(mount_flag);
ATF_TC_HEAD(mount_flag, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "A multilabel mount has MNT_MULTILABEL and a label for each file");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(mount_flag, tc)
{
	struct statfs sfs;

	require_mls();
	mount_tmpfs("multilabel");
	ATF_REQUIRE_EQ(0, statfs(MNT, &sfs));
	ATF_REQUIRE((sfs.f_flags & MNT_MULTILABEL) != 0);
	ATF_REQUIRE_EQ(0, make_file());
	ATF_REQUIRE_EQ(0, set_label(MNT "/f", "mls/5"));
	ATF_REQUIRE_STREQ("mls/5", label_of(MNT "/f", -1));
}
ATF_TC_CLEANUP(mount_flag, tc)
{
	(void)unmount(MNT, MNT_FORCE);
}

ATF_TC_WITH_CLEANUP(update);
ATF_TC_HEAD(update, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "An update to read-only and back keeps the mount multilabel, and "
	    "a read-only mount refuses a relabel");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(update, tc)
{
	struct statfs sfs;

	require_mls();
	mount_tmpfs("multilabel");
	ATF_REQUIRE_EQ(0, system("mount -u -o ro \"$(pwd)/" MNT "\""));
	ATF_REQUIRE_EQ(0, statfs(MNT, &sfs));
	ATF_REQUIRE((sfs.f_flags & (MNT_RDONLY | MNT_MULTILABEL)) ==
	    (MNT_RDONLY | MNT_MULTILABEL));
	ATF_REQUIRE_EQ(EROFS, set_label(MNT, "mls/5"));
	ATF_REQUIRE_EQ(0, system("mount -u -o rw \"$(pwd)/" MNT "\""));
	ATF_REQUIRE_EQ(0, statfs(MNT, &sfs));
	ATF_REQUIRE((sfs.f_flags & (MNT_RDONLY | MNT_MULTILABEL)) ==
	    MNT_MULTILABEL);
}
ATF_TC_CLEANUP(update, tc)
{
	(void)unmount(MNT, MNT_FORCE);
}

ATF_TC_WITH_CLEANUP(reclaim);
ATF_TC_HEAD(reclaim, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "A label stays after the vnode is reclaimed");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(reclaim, tc)
{
	require_mls();
	mount_tmpfs("multilabel");
	ATF_REQUIRE_EQ(0, make_file());
	ATF_REQUIRE_EQ(0, set_label(MNT "/f", "mls/5"));
	reclaim_vnode(MNT "/f");
	ATF_REQUIRE_STREQ("mls/5", label_of(MNT "/f", -1));
}
ATF_TC_CLEANUP(reclaim, tc)
{
	(void)unmount(MNT, MNT_FORCE);
}

ATF_TC_WITH_CLEANUP(create);
ATF_TC_HEAD(create, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "A new node gets the label of the subject, also from O_TMPFILE");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(create, tc)
{
	require_mls();
	mount_tmpfs("multilabel");
	/* The subject mls/5 can create only in a directory it dominates. */
	ATF_REQUIRE_EQ(0, set_label(MNT, "mls/equal"));
	ATF_REQUIRE_INTEQ(0, run_as("mls/5", make_nodes));
	ATF_CHECK_STREQ("mls/5", label_of(MNT "/f", -1));
	ATF_CHECK_STREQ("mls/5", label_of(MNT "/d", -1));
	ATF_CHECK_STREQ("mls/5", label_of(MNT "/l", -1));
	ATF_CHECK_STREQ("mls/5", label_of(MNT "/p", -1));
}
ATF_TC_CLEANUP(create, tc)
{
	(void)unmount(MNT, MNT_FORCE);
}

ATF_TC_WITH_CLEANUP(fifo);
ATF_TC_HEAD(fifo, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "A FIFO keeps a label that setfmac changes");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(fifo, tc)
{
	require_mls();
	mount_tmpfs("multilabel");
	ATF_REQUIRE_EQ(0, mkfifo(MNT "/p", 0644));
	ATF_REQUIRE_EQ(0, set_label(MNT "/p", "mls/5"));
	ATF_REQUIRE_STREQ("mls/5", label_of(MNT "/p", -1));
	reclaim_vnode(MNT "/p");
	ATF_REQUIRE_STREQ("mls/5", label_of(MNT "/p", -1));
}
ATF_TC_CLEANUP(fifo, tc)
{
	(void)unmount(MNT, MNT_FORCE);
}

ATF_TC_WITH_CLEANUP(device);
ATF_TC_HEAD(device, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "A device node has the mount label, which setfmac cannot change");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(device, tc)
{
	char mntlabel[64];

	require_mls();
	mount_tmpfs("multilabel");
	/* With no attribute yet, the root directory has the mount label. */
	strlcpy(mntlabel, label_of(MNT, -1), sizeof(mntlabel));
	ATF_REQUIRE(mntlabel[0] != '\0');
	ATF_REQUIRE_EQ(0, set_label(MNT, "mls/equal"));
	ATF_REQUIRE_INTEQ(0, run_as("mls/5", make_device));
	ATF_REQUIRE_STREQ(mntlabel, label_of(MNT "/c", -1));
	ATF_REQUIRE_EQ(EOPNOTSUPP, set_label(MNT "/c", "mls/5"));
}
ATF_TC_CLEANUP(device, tc)
{
	(void)unmount(MNT, MNT_FORCE);
}

ATF_TC_WITH_CLEANUP(create_error);
ATF_TC_HEAD(create_error, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "A create fails, and leaves nothing, when the label write fails");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(create_error, tc)
{
	struct statfs before, after;
	struct stat st;
	nlink_t nlink;

	require_mls();
	/* Each label write fails for lack of attribute memory. */
	mount_tmpfs("multilabel,easize=1");
	ATF_REQUIRE_EQ(0, stat(MNT, &st));
	nlink = st.st_nlink;
	ATF_REQUIRE_EQ(0, statfs(MNT, &before));

	ATF_REQUIRE_ERRNO(ENOSPC, open(MNT "/f", O_WRONLY | O_CREAT, 0644) < 0);
	ATF_REQUIRE_ERRNO(ENOENT, lstat(MNT "/f", &st) != 0);
	ATF_REQUIRE_ERRNO(ENOSPC, open(MNT, O_RDWR | O_TMPFILE, 0600) < 0);
	ATF_REQUIRE_ERRNO(ENOSPC, mkdir(MNT "/d", 0755) != 0);
	ATF_REQUIRE_ERRNO(ENOENT, lstat(MNT "/d", &st) != 0);

	ATF_REQUIRE_EQ(0, stat(MNT, &st));
	ATF_REQUIRE_EQ(nlink, st.st_nlink);
	/* Each node that was made is freed again. */
	ATF_REQUIRE_EQ(0, statfs(MNT, &after));
	ATF_REQUIRE_EQ(before.f_ffree, after.f_ffree);
}
ATF_TC_CLEANUP(create_error, tc)
{
	(void)unmount(MNT, MNT_FORCE);
}

ATF_TC_WITH_CLEANUP(singlelabel);
ATF_TC_HEAD(singlelabel, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Without multilabel each file has the mount label");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(singlelabel, tc)
{
	char mntlabel[64];

	require_mls();
	mount_tmpfs("rw");
	strlcpy(mntlabel, label_of(MNT, -1), sizeof(mntlabel));
	ATF_REQUIRE(mntlabel[0] != '\0');
	/* A subject with a different label makes the file. */
	ATF_REQUIRE_INTEQ(0, run_as("mls/equal", make_file));
	ATF_REQUIRE_STREQ(mntlabel, label_of(MNT "/f", -1));
	ATF_REQUIRE_EQ(EOPNOTSUPP, set_label(MNT "/f", "mls/5"));
}
ATF_TC_CLEANUP(singlelabel, tc)
{
	(void)unmount(MNT, MNT_FORCE);
}

ATF_TC_WITH_CLEANUP(bad_label);
ATF_TC_HEAD(bad_label, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "A lookup fails, and leaves no vnode, when the label is not valid");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(bad_label, tc)
{
	struct stat st;

	require_mls();
	mount_tmpfs("multilabel");
	ATF_REQUIRE_EQ(0, make_file());
	/* mac_mls(4) refuses a label attribute of the wrong size. */
	ATF_REQUIRE_EQ(1, extattr_set_file(MNT "/f", EXTATTR_NAMESPACE_SYSTEM,
	    "mac_mls", "x", 1));
	reclaim_vnode(MNT "/f");
	ATF_REQUIRE_ERRNO(EPERM, lstat(MNT "/f", &st) != 0);
	ATF_REQUIRE_ERRNO(EPERM, lstat(MNT "/f", &st) != 0);
	ATF_REQUIRE_EQ(0, unmount(MNT, 0));
}
ATF_TC_CLEANUP(bad_label, tc)
{
	(void)unmount(MNT, MNT_FORCE);
}

ATF_TP_ADD_TCS(tp)
{
	ATF_TP_ADD_TC(tp, mount_flag);
	ATF_TP_ADD_TC(tp, update);
	ATF_TP_ADD_TC(tp, reclaim);
	ATF_TP_ADD_TC(tp, create);
	ATF_TP_ADD_TC(tp, fifo);
	ATF_TP_ADD_TC(tp, device);
	ATF_TP_ADD_TC(tp, create_error);
	ATF_TP_ADD_TC(tp, singlelabel);
	ATF_TP_ADD_TC(tp, bad_label);

	return (atf_no_error());
}
