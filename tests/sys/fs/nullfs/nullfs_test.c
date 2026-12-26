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
 * Many processes resolve one path through a nullfs mount at the same time.
 * Each lookup takes a reference on nullfs vnodes that are often idle, with
 * no use and no hold count.  An INVARIANTS kernel on a weakly ordered CPU
 * used to panic in vget_finish_ref() under this load.
 */

#include <sys/param.h>
#include <sys/mac.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/uio.h>
#include <sys/wait.h>

#include <atf-c.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <mntopts.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define	REALPATH_CALLS	100000
#define	REALPATH_FILE	"upper/link/d3/file"
#define	REALPATH_MAXPROC	16

static void __dead2
realpath_loop(const char *expect)
{
	char got[PATH_MAX];
	long i;

	for (i = 0; i < REALPATH_CALLS; i++) {
		if (realpath(REALPATH_FILE, got) == NULL ||
		    strcmp(expect, got) != 0)
			_exit(1);
	}
	_exit(0);
}

static void
mount_nullfs(const char *target, const char *fspath)
{
	struct iovec *iov;
	char errmsg[256];
	int error, iovlen;

	iov = NULL;
	iovlen = 0;
	build_iovec(&iov, &iovlen, "fstype", __DECONST(char *, "nullfs"),
	    (size_t)-1);
	build_iovec(&iov, &iovlen, "fspath", __DECONST(char *, fspath),
	    (size_t)-1);
	build_iovec(&iov, &iovlen, "target", __DECONST(char *, target),
	    (size_t)-1);
	build_iovec(&iov, &iovlen, "errmsg", errmsg, sizeof(errmsg));
	errmsg[0] = '\0';
	error = nmount(iov, iovlen, 0);
	if (error != 0 && errno == ENODEV)
		atf_tc_skip("nullfs is not available");
	ATF_REQUIRE_MSG(error == 0, "nmount: %s",
	    errmsg[0] != '\0' ? errmsg : strerror(errno));
	free_iovec(&iov, &iovlen);
}

ATF_TC_WITH_CLEANUP(parallel_realpath);
ATF_TC_HEAD(parallel_realpath, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "realpath(3) of one nullfs path from many processes at once");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "timeout", "300");
}
ATF_TC_BODY(parallel_realpath, tc)
{
	char expect[PATH_MAX], got[PATH_MAX];
	struct statfs sfs;
	pid_t pid;
	long ncpu;
	int fd, nproc, p, status;

	ATF_REQUIRE_EQ(0, mkdir("lower", 0755));
	ATF_REQUIRE_EQ(0, mkdir("lower/d1", 0755));
	ATF_REQUIRE_EQ(0, mkdir("lower/d1/d2", 0755));
	ATF_REQUIRE_EQ(0, mkdir("lower/d1/d2/d3", 0755));
	fd = open("lower/d1/d2/d3/file", O_WRONLY | O_CREAT, 0644);
	ATF_REQUIRE(fd >= 0);
	ATF_REQUIRE_EQ(0, close(fd));
	ATF_REQUIRE_EQ(0, symlink("d1/d2", "lower/link"));
	ATF_REQUIRE_EQ(0, mkdir("upper", 0755));
	mount_nullfs("lower", "upper");
	ATF_REQUIRE_EQ(0, statfs("upper", &sfs));
	ATF_REQUIRE_STREQ("nullfs", sfs.f_fstypename);

	/* The symbolic link makes each lookup visit a VLNK vnode too. */
	ATF_REQUIRE(realpath("upper", expect) != NULL);
	ATF_REQUIRE(strlcat(expect, "/d1/d2/d3/file", sizeof(expect)) <
	    sizeof(expect));
	ATF_REQUIRE(realpath(REALPATH_FILE, got) != NULL);
	ATF_REQUIRE_STREQ(expect, got);

	ncpu = sysconf(_SC_NPROCESSORS_ONLN);
	nproc = MIN(MAX(ncpu, 2), REALPATH_MAXPROC);
	for (p = 0; p < nproc; p++) {
		pid = fork();
		ATF_REQUIRE(pid != -1);
		if (pid == 0)
			realpath_loop(expect);
	}
	for (p = 0; p < nproc; p++) {
		pid = wait(&status);
		ATF_REQUIRE(pid != -1);
		ATF_CHECK_MSG(WIFEXITED(status) && WEXITSTATUS(status) == 0,
		    "process %d: status %#x", pid, status);
	}
	ATF_REQUIRE_EQ(0, unmount("upper", 0));
}
ATF_TC_CLEANUP(parallel_realpath, tc)
{
	(void)unmount("upper", MNT_FORCE);
}

/*
 * Over a multilabel file system, a nullfs vnode uses the MAC label of the
 * lower vnode, so a relabel through each path shows in each view at once.
 * The tests use mac_mls(4), which loads only at boot, and skip without it.
 */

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

/* The mls label of a path or a descriptor, or "" on error. */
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
	error = path != NULL ? mac_get_file(path, label) :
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
	error = mac_set_file(path, label) == 0 ? 0 : errno;
	mac_free(label);
	return (error);
}

/*
 * Mount a tmpfs at "lower" with a file "f", labeled mls/5 if the mount is
 * multilabel, and a nullfs view of it at "upper".
 */
static void
mac_setup(bool multilabel)
{
	int fd;

	require_mls();
	ATF_REQUIRE_EQ(0, mkdir("lower", 0755));
	ATF_REQUIRE_EQ(0, system(multilabel ?
	    "mount -t tmpfs -o multilabel tmpfs lower" :
	    "mount -t tmpfs tmpfs lower"));
	fd = open("lower/f", O_WRONLY | O_CREAT, 0644);
	ATF_REQUIRE(fd >= 0);
	ATF_REQUIRE_EQ(0, close(fd));
	if (multilabel)
		ATF_REQUIRE_EQ(0, set_label("lower/f", "mls/5"));
	ATF_REQUIRE_EQ(0, mkdir("upper", 0755));
	mount_nullfs("lower", "upper");
}

static void
mac_cleanup(void)
{
	(void)unmount("top", MNT_FORCE);
	(void)unmount("upper2", MNT_FORCE);
	(void)unmount("upper", MNT_FORCE);
	(void)unmount("lower", MNT_FORCE);
}

ATF_TC_WITH_CLEANUP(mac_multilabel);
ATF_TC_HEAD(mac_multilabel, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "nullfs over a multilabel file system shows the lower labels");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(mac_multilabel, tc)
{
	struct statfs sfs;

	mac_setup(true);
	ATF_REQUIRE_EQ(0, statfs("upper", &sfs));
	ATF_REQUIRE((sfs.f_flags & MNT_MULTILABEL) != 0);
	ATF_REQUIRE_STREQ("mls/5", label_of("upper/f", -1));
}
ATF_TC_CLEANUP(mac_multilabel, tc)
{
	mac_cleanup();
}

ATF_TC_WITH_CLEANUP(mac_relabel);
ATF_TC_HEAD(mac_relabel, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "A relabel through nullfs changes the lower label");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(mac_relabel, tc)
{
	mac_setup(true);
	ATF_REQUIRE_EQ(0, set_label("upper/f", "mls/3"));
	ATF_REQUIRE_STREQ("mls/3", label_of("lower/f", -1));
	ATF_REQUIRE_STREQ("mls/3", label_of("upper/f", -1));

	/* A read-only view of a writable file system refuses it. */
	ATF_REQUIRE_EQ(0, mkdir("upper2", 0755));
	ATF_REQUIRE_EQ(0, system("mount -t nullfs -o ro \"$(pwd)/lower\" "
	    "\"$(pwd)/upper2\""));
	ATF_REQUIRE_EQ(EROFS, set_label("upper2/f", "mls/5"));
	ATF_REQUIRE_STREQ("mls/3", label_of("lower/f", -1));
}
ATF_TC_CLEANUP(mac_relabel, tc)
{
	mac_cleanup();
}

ATF_TC_WITH_CLEANUP(mac_singlelabel);
ATF_TC_HEAD(mac_singlelabel, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "nullfs over a single-label file system stays single-label");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(mac_singlelabel, tc)
{
	struct statfs sfs;

	mac_setup(false);
	ATF_REQUIRE_EQ(0, statfs("upper", &sfs));
	ATF_REQUIRE((sfs.f_flags & MNT_MULTILABEL) == 0);
	ATF_REQUIRE_EQ(EOPNOTSUPP, set_label("upper/f", "mls/3"));
}
ATF_TC_CLEANUP(mac_singlelabel, tc)
{
	mac_cleanup();
}

/*
 * In the tests below an open descriptor keeps the nullfs vnode, so the
 * relabel happens while the vnode exists.  An open for write is allowed
 * on a file that dominates the subject.
 */

ATF_TC_WITH_CLEANUP(mac_relabel_lower);
ATF_TC_HEAD(mac_relabel_lower, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "A relabel through the lower path shows through nullfs at once");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(mac_relabel_lower, tc)
{
	int fd;

	mac_setup(true);
	fd = open("upper/f", O_WRONLY);
	ATF_REQUIRE(fd >= 0);
	ATF_REQUIRE_STREQ("mls/5", label_of(NULL, fd));
	ATF_REQUIRE_EQ(0, set_label("lower/f", "mls/3"));
	ATF_REQUIRE_STREQ("mls/3", label_of(NULL, fd));
	ATF_REQUIRE_STREQ("mls/3", label_of("upper/f", -1));
	ATF_REQUIRE_EQ(0, close(fd));
}
ATF_TC_CLEANUP(mac_relabel_lower, tc)
{
	mac_cleanup();
}

ATF_TC_WITH_CLEANUP(mac_relabel_view);
ATF_TC_HEAD(mac_relabel_view, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "A relabel through a second nullfs view shows in the first");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(mac_relabel_view, tc)
{
	int fd;

	mac_setup(true);
	ATF_REQUIRE_EQ(0, mkdir("upper2", 0755));
	mount_nullfs("lower", "upper2");
	fd = open("upper/f", O_WRONLY);
	ATF_REQUIRE(fd >= 0);
	ATF_REQUIRE_EQ(0, set_label("upper2/f", "mls/3"));
	ATF_REQUIRE_STREQ("mls/3", label_of(NULL, fd));
	ATF_REQUIRE_STREQ("mls/3", label_of("upper/f", -1));
	ATF_REQUIRE_STREQ("mls/3", label_of("lower/f", -1));
	ATF_REQUIRE_EQ(0, close(fd));
}
ATF_TC_CLEANUP(mac_relabel_view, tc)
{
	mac_cleanup();
}

ATF_TC_WITH_CLEANUP(mac_stacked);
ATF_TC_HEAD(mac_stacked, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "nullfs over nullfs shows each relabel of the lowest file");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(mac_stacked, tc)
{
	struct statfs sfs;
	int fd;

	mac_setup(true);
	ATF_REQUIRE_EQ(0, mkdir("top", 0755));
	mount_nullfs("upper", "top");
	ATF_REQUIRE_EQ(0, statfs("top", &sfs));
	ATF_REQUIRE((sfs.f_flags & MNT_MULTILABEL) != 0);
	fd = open("top/f", O_WRONLY);
	ATF_REQUIRE(fd >= 0);
	ATF_REQUIRE_EQ(0, set_label("lower/f", "mls/3"));
	ATF_REQUIRE_STREQ("mls/3", label_of(NULL, fd));
	ATF_REQUIRE_STREQ("mls/3", label_of("top/f", -1));
	ATF_REQUIRE_EQ(0, set_label("top/f", "mls/4"));
	ATF_REQUIRE_STREQ("mls/4", label_of("lower/f", -1));
	ATF_REQUIRE_STREQ("mls/4", label_of("upper/f", -1));
	ATF_REQUIRE_EQ(0, close(fd));
}
ATF_TC_CLEANUP(mac_stacked, tc)
{
	mac_cleanup();
}

ATF_TC_WITH_CLEANUP(mac_stacked_unmount);
ATF_TC_HEAD(mac_stacked_unmount, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "A forced unmount below an open nullfs file leaves valid labels");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "is.exclusive", "true");
}
ATF_TC_BODY(mac_stacked_unmount, tc)
{
	size_t len;
	bool old;
	int error, fd;

	mac_setup(true);
	ATF_REQUIRE_EQ(0, mkdir("top", 0755));
	mount_nullfs("upper", "top");
	fd = open("top/f", O_WRONLY);
	ATF_REQUIRE(fd >= 0);

	/*
	 * A forced unmount of "upper" fails with EBUSY while "top" is
	 * stacked on it, unless recursive forced unmounts are on.  Then the
	 * kernel unmounts "top" first, which reclaims the open vnode.
	 */
	len = sizeof(old);
	ATF_REQUIRE_EQ(0, sysctlbyname("vfs.recursive_forced_unmount", &old,
	    &len, &(bool){ true }, sizeof(bool)));
	error = unmount("upper", MNT_FORCE) == 0 ? 0 : errno;
	ATF_REQUIRE_EQ(0, sysctlbyname("vfs.recursive_forced_unmount", NULL,
	    NULL, &old, sizeof(old)));
	ATF_REQUIRE_MSG(error == 0, "unmount: %s", strerror(error));

	/*
	 * Each MAC check on the descriptor still reads the label of the
	 * reclaimed vnode, so it must be the last valid label of the file.
	 */
	ATF_CHECK_STREQ("mls/5", label_of(NULL, fd));
	ATF_REQUIRE_EQ(0, close(fd));
	ATF_REQUIRE_STREQ("mls/5", label_of("lower/f", -1));
	ATF_REQUIRE_EQ(0, unmount("lower", 0));
}
ATF_TC_CLEANUP(mac_stacked_unmount, tc)
{
	mac_cleanup();
}

ATF_TP_ADD_TCS(tp)
{
	ATF_TP_ADD_TC(tp, parallel_realpath);
	ATF_TP_ADD_TC(tp, mac_multilabel);
	ATF_TP_ADD_TC(tp, mac_relabel);
	ATF_TP_ADD_TC(tp, mac_singlelabel);
	ATF_TP_ADD_TC(tp, mac_relabel_lower);
	ATF_TP_ADD_TC(tp, mac_relabel_view);
	ATF_TP_ADD_TC(tp, mac_stacked);
	ATF_TP_ADD_TC(tp, mac_stacked_unmount);

	return (atf_no_error());
}
