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
#include <sys/extattr.h>
#include <sys/wait.h>

#include <atf-c.h>
#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <unistd.h>

#include "extra_syscalls.h"

#define	FILE_NAME	"f"
#define	VALUE		"0123456789"

static void
make_file(void)
{
	int fd;

	fd = open(FILE_NAME, O_RDWR | O_CREAT, 0644);
	ATF_REQUIRE(fd >= 0);
	ATF_REQUIRE(close(fd) == 0);
	if (extattr_set_at(AT_FDCWD, FILE_NAME, 0, EXTATTR_NAMESPACE_USER,
	    "foo", VALUE, sizeof(VALUE), 0) == -1 && errno == EOPNOTSUPP)
		atf_tc_skip("the file system has no extended attributes");
}

static bool
list_has(const char *list, ssize_t len, const char *name)
{
	ssize_t i;

	for (i = 0; i < len; i += strlen(list + i) + 1)
		if (strcmp(list + i, name) == 0)
			return (true);
	return (false);
}

ATF_TC_WITHOUT_HEAD(get_size_rules);
ATF_TC_BODY(get_size_rules, tc)
{
	char buf[64];

	make_file();
	ATF_CHECK_EQ(extattr_get_at(AT_FDCWD, FILE_NAME, 0,
	    EXTATTR_NAMESPACE_USER, "foo", NULL, 0), (ssize_t)sizeof(VALUE));
	ATF_CHECK_EQ(extattr_get_at(AT_FDCWD, FILE_NAME, 0,
	    EXTATTR_NAMESPACE_USER, "foo", buf, sizeof(buf)),
	    (ssize_t)sizeof(VALUE));
	ATF_CHECK_STREQ(buf, VALUE);
	memset(buf, 'x', sizeof(buf));
	ATF_CHECK_ERRNO(ERANGE, extattr_get_at(AT_FDCWD, FILE_NAME, 0,
	    EXTATTR_NAMESPACE_USER, "foo", buf, 4) == -1);
	ATF_CHECK_EQ(buf[0], 'x');
	ATF_CHECK_ERRNO(ENOATTR, extattr_get_at(AT_FDCWD, FILE_NAME, 0,
	    EXTATTR_NAMESPACE_USER, "bar", buf, sizeof(buf)) == -1);
	ATF_CHECK_ERRNO(EFAULT, extattr_get_at(AT_FDCWD, FILE_NAME, 0,
	    EXTATTR_NAMESPACE_USER, "foo", NULL, sizeof(buf)) == -1);
}

ATF_TC_WITHOUT_HEAD(get_fd_forms);
ATF_TC_BODY(get_fd_forms, tc)
{
	char buf[64];
	int dfd, fd, pfd;

	make_file();
	fd = open(FILE_NAME, O_RDONLY);
	ATF_REQUIRE(fd >= 0);
	pfd = open(FILE_NAME, O_PATH);
	ATF_REQUIRE(pfd >= 0);
	dfd = open(".", O_DIRECTORY);
	ATF_REQUIRE(dfd >= 0);
	ATF_CHECK_EQ(extattr_get_at(fd, "", AT_EMPTY_PATH,
	    EXTATTR_NAMESPACE_USER, "foo", buf, sizeof(buf)),
	    (ssize_t)sizeof(VALUE));
	ATF_CHECK_EQ(extattr_get_at(pfd, "", AT_EMPTY_PATH,
	    EXTATTR_NAMESPACE_USER, "foo", buf, sizeof(buf)),
	    (ssize_t)sizeof(VALUE));
	ATF_CHECK_ERRNO(ERANGE, extattr_get_at(pfd, "", AT_EMPTY_PATH,
	    EXTATTR_NAMESPACE_USER, "foo", buf, 2) == -1);
	ATF_CHECK_EQ(extattr_get_at(dfd, FILE_NAME, 0,
	    EXTATTR_NAMESPACE_USER, "foo", buf, sizeof(buf)),
	    (ssize_t)sizeof(VALUE));
	ATF_CHECK_ERRNO(ENOENT, extattr_get_at(fd, "", 0,
	    EXTATTR_NAMESPACE_USER, "foo", buf, sizeof(buf)) == -1);
}

ATF_TC_WITHOUT_HEAD(get_nofollow);
ATF_TC_BODY(get_nofollow, tc)
{
	char buf[64];

	make_file();
	ATF_REQUIRE(symlink(FILE_NAME, "l") == 0);
	ATF_CHECK_EQ(extattr_get_at(AT_FDCWD, "l", 0,
	    EXTATTR_NAMESPACE_USER, "foo", buf, sizeof(buf)),
	    (ssize_t)sizeof(VALUE));
	ATF_CHECK_ERRNO(ENOATTR, extattr_get_at(AT_FDCWD, "l",
	    AT_SYMLINK_NOFOLLOW, EXTATTR_NAMESPACE_USER, "foo", buf,
	    sizeof(buf)) == -1);
}

ATF_TC_WITHOUT_HEAD(set_options);
ATF_TC_BODY(set_options, tc)
{
	char buf[64];

	make_file();
	ATF_CHECK_ERRNO(EEXIST, extattr_set_at(AT_FDCWD, FILE_NAME, 0,
	    EXTATTR_NAMESPACE_USER, "foo", "a", 1, EXTATTR_CREATE) == -1);
	ATF_CHECK_EQ(extattr_set_at(AT_FDCWD, FILE_NAME, 0,
	    EXTATTR_NAMESPACE_USER, "foo", "ab", 2, EXTATTR_REPLACE), 2);
	ATF_CHECK_ERRNO(ENOATTR, extattr_set_at(AT_FDCWD, FILE_NAME, 0,
	    EXTATTR_NAMESPACE_USER, "bar", "a", 1, EXTATTR_REPLACE) == -1);
	ATF_CHECK_EQ(extattr_set_at(AT_FDCWD, FILE_NAME, 0,
	    EXTATTR_NAMESPACE_USER, "bar", "abc", 3, EXTATTR_CREATE), 3);
	ATF_CHECK_EQ(extattr_get_at(AT_FDCWD, FILE_NAME, 0,
	    EXTATTR_NAMESPACE_USER, "bar", buf, sizeof(buf)), 3);
	ATF_CHECK_ERRNO(EINVAL, extattr_set_at(AT_FDCWD, FILE_NAME, 0,
	    EXTATTR_NAMESPACE_USER, "foo", "a", 1,
	    EXTATTR_CREATE | EXTATTR_REPLACE) == -1);
	ATF_CHECK_ERRNO(EINVAL, extattr_set_at(AT_FDCWD, FILE_NAME, 0,
	    EXTATTR_NAMESPACE_USER, "foo", "a", 1, 0x4) == -1);
}

ATF_TC_WITHOUT_HEAD(list_format);
ATF_TC_BODY(list_format, tc)
{
	char list[256];
	ssize_t len;
	int fd;

	make_file();
	ATF_REQUIRE(extattr_set_at(AT_FDCWD, FILE_NAME, 0,
	    EXTATTR_NAMESPACE_USER, "bar", "1", 1, 0) == 1);
	len = extattr_list_at(AT_FDCWD, FILE_NAME, 0, NULL, 0);
	ATF_CHECK_EQ(len, (ssize_t)(sizeof("user.foo") + sizeof("user.bar")));
	memset(list, 0, sizeof(list));
	ATF_CHECK_EQ(extattr_list_at(AT_FDCWD, FILE_NAME, 0, list,
	    sizeof(list)), len);
	ATF_CHECK(list_has(list, len, "user.foo"));
	ATF_CHECK(list_has(list, len, "user.bar"));
	ATF_CHECK_ERRNO(ERANGE, extattr_list_at(AT_FDCWD, FILE_NAME, 0, list,
	    len - 1) == -1);
	fd = open(FILE_NAME, O_PATH);
	ATF_REQUIRE(fd >= 0);
	ATF_CHECK_EQ(extattr_list_at(fd, "", AT_EMPTY_PATH, list,
	    sizeof(list)), len);
	fd = open("g", O_RDWR | O_CREAT, 0644);
	ATF_REQUIRE(fd >= 0);
	ATF_CHECK_EQ(extattr_list_at(fd, "", AT_EMPTY_PATH, list,
	    sizeof(list)), 0);
}

ATF_TC(list_system);
ATF_TC_HEAD(list_system, tc)
{
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(list_system, tc)
{
	char list[256];
	ssize_t len;
	pid_t pid;
	int status;

	make_file();
	if (extattr_set_at(AT_FDCWD, FILE_NAME, 0, EXTATTR_NAMESPACE_SYSTEM,
	    "security.x", "1", 1, 0) == -1 && errno == EOPNOTSUPP)
		atf_tc_skip("no system name space on this file system");
	len = extattr_list_at(AT_FDCWD, FILE_NAME, 0, list, sizeof(list));
	ATF_REQUIRE(len > 0);
	ATF_CHECK(list_has(list, len, "user.foo"));
	ATF_CHECK(list_has(list, len, "system.security.x"));

	/* A user without the privilege gets the user names only. */
	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		if (setuid(65534) != 0)
			_exit(2);
		len = extattr_list_at(AT_FDCWD, FILE_NAME, 0, list,
		    sizeof(list));
		if (len != (ssize_t)sizeof("user.foo") ||
		    strcmp(list, "user.foo") != 0)
			_exit(1);
		_exit(0);
	}
	ATF_REQUIRE(waitpid(pid, &status, 0) == pid);
	ATF_CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
}

ATF_TC_WITHOUT_HEAD(errors);
ATF_TC_BODY(errors, tc)
{
	char buf[64];
	int p[2];

	make_file();
	ATF_CHECK_ERRNO(EINVAL, extattr_get_at(AT_FDCWD, FILE_NAME,
	    AT_REMOVEDIR, EXTATTR_NAMESPACE_USER, "foo", buf,
	    sizeof(buf)) == -1);
	ATF_CHECK_ERRNO(EINVAL, extattr_list_at(AT_FDCWD, FILE_NAME,
	    AT_REMOVEDIR, buf, sizeof(buf)) == -1);
	ATF_CHECK_ERRNO(EBADF, extattr_get_at(-1, "", AT_EMPTY_PATH,
	    EXTATTR_NAMESPACE_USER, "foo", buf, sizeof(buf)) == -1);
	ATF_CHECK_ERRNO(EBADF, extattr_list_at(-1, "", AT_EMPTY_PATH,
	    buf, sizeof(buf)) == -1);
	ATF_REQUIRE(pipe(p) == 0);
	ATF_CHECK_ERRNO(EINVAL, extattr_get_at(p[0], "", AT_EMPTY_PATH,
	    EXTATTR_NAMESPACE_USER, "foo", buf, sizeof(buf)) == -1);
	ATF_CHECK_ERRNO(EINVAL, extattr_list_at(p[0], "", AT_EMPTY_PATH,
	    buf, sizeof(buf)) == -1);
}

/* The old calls keep the read(2) rule for a short buffer. */
ATF_TC_WITHOUT_HEAD(old_short_read);
ATF_TC_BODY(old_short_read, tc)
{
	char buf[4];

	make_file();
	ATF_CHECK_EQ(extattr_get_file(FILE_NAME, EXTATTR_NAMESPACE_USER,
	    "foo", buf, sizeof(buf)), (ssize_t)sizeof(buf));
	ATF_CHECK_EQ(memcmp(buf, VALUE, sizeof(buf)), 0);
}

ATF_TP_ADD_TCS(tp)
{
	ATF_TP_ADD_TC(tp, get_size_rules);
	ATF_TP_ADD_TC(tp, get_fd_forms);
	ATF_TP_ADD_TC(tp, get_nofollow);
	ATF_TP_ADD_TC(tp, set_options);
	ATF_TP_ADD_TC(tp, list_format);
	ATF_TP_ADD_TC(tp, list_system);
	ATF_TP_ADD_TC(tp, errors);
	ATF_TP_ADD_TC(tp, old_short_read);
	return (atf_no_error());
}
