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
#include <sys/mount.h>
#include <sys/stat.h>

#include <atf-c.h>
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define	MNT		"mnt"
#define	EA_FILES	1000

ATF_TC_WITH_CLEANUP(easize_reuse);
ATF_TC_HEAD(easize_reuse, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "A removed file gives back the memory of its extended attributes");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(easize_reuse, tc)
{
	char value[100];
	int fd, i;

	ATF_REQUIRE_EQ(0, mkdir(MNT, 0755));
	ATF_REQUIRE_EQ(0, system("mount -t tmpfs -o easize=65536 tmpfs " MNT));
	memset(value, 'x', sizeof(value));

	/*
	 * Each attribute takes about 160 bytes of the limit, so the mount
	 * runs out after about 400 files if a removal keeps its share.
	 */
	for (i = 0; i < EA_FILES; i++) {
		fd = open(MNT "/f", O_WRONLY | O_CREAT | O_EXCL, 0644);
		ATF_REQUIRE_MSG(fd >= 0, "file %d: open: %s", i,
		    strerror(errno));
		ATF_REQUIRE_EQ(0, close(fd));
		ATF_REQUIRE_MSG(extattr_set_file(MNT "/f",
		    EXTATTR_NAMESPACE_USER, "test", value, sizeof(value)) ==
		    (ssize_t)sizeof(value), "file %d: extattr_set_file: %s", i,
		    strerror(errno));
		ATF_REQUIRE_EQ(0, unlink(MNT "/f"));
	}
	ATF_REQUIRE_EQ(0, unmount(MNT, 0));
}
ATF_TC_CLEANUP(easize_reuse, tc)
{
	(void)unmount(MNT, MNT_FORCE);
}

ATF_TP_ADD_TCS(tp)
{
	ATF_TP_ADD_TC(tp, easize_reuse);

	return (atf_no_error());
}
