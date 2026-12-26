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
 * mac_lomac(4) demotes a process that executes a file of a lower level, with
 * the label transition of the exec.  mac_lomac(4) loads at boot only, so the
 * test skips when it is not there.
 */

#include <sys/param.h>
#include <sys/mac.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/wait.h>

#include <atf-c.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define	HELPER	"exec_lomac_helper"

static void
require_one(const char *name)
{
	size_t len;
	int v;

	len = sizeof(v);
	if (sysctlbyname(name, &v, &len, NULL, 0) != 0 || v != 1)
		atf_tc_skip("%s is not 1", name);
}

static void
set_label(const char *text)
{
	mac_t label;

	ATF_REQUIRE(mac_from_text(&label, text) == 0);
	ATF_REQUIRE_MSG(mac_set_proc(label) == 0, "mac_set_proc(%s): %s",
	    text, strerror(errno));
	mac_free(label);
}

/*
 * Copy the helper to dir and run it there.  The helper exits with
 * issetugid(), or with 2 when its label is not label.
 */
static int
run_helper(const atf_tc_t *tc, const char *dir, const char *label)
{
	char path[PATH_MAX], src[PATH_MAX];
	pid_t pid;
	int status;

	snprintf(src, sizeof(src), "%s/%s", atf_tc_get_config_var(tc,
	    "srcdir"), HELPER);
	snprintf(path, sizeof(path), "%s/%s", dir, HELPER);
	atf_utils_copy_file(src, path);
	ATF_REQUIRE((pid = fork()) >= 0);
	if (pid == 0) {
		execl(path, HELPER, label, (char *)NULL);
		_exit(127);
	}
	ATF_REQUIRE(waitpid(pid, &status, 0) == pid);
	ATF_REQUIRE(WIFEXITED(status));
	return (WEXITSTATUS(status));
}

ATF_TC_WITH_CLEANUP(nosuid);
ATF_TC_HEAD(nosuid, tc)
{

	atf_tc_set_md_var(tc, "descr",
	    "An exec of a lower file transitions, but not on a nosuid mount");
}
ATF_TC_BODY(nosuid, tc)
{

	require_one("security.mac.lomac.enabled");
	require_one("security.mac.lomac.revocation_enabled");
	ATF_REQUIRE(mkdir("plain", 0755) == 0);
	ATF_REQUIRE(mkdir("nosuid", 0755) == 0);

	/* A tmpfs mount and its files get the level of the mounter. */
	set_label("lomac/low(low-high)");
	ATF_REQUIRE(system("mount -t tmpfs tmpfs plain") == 0);
	ATF_REQUIRE(system("mount -t tmpfs -o nosuid tmpfs nosuid") == 0);
	set_label("lomac/high(low-high)");

	ATF_CHECK_EQ(1, run_helper(tc, "plain", "lomac/low(low-low)"));
	ATF_CHECK_EQ(0, run_helper(tc, "nosuid", "lomac/high(low-high)"));
}
ATF_TC_CLEANUP(nosuid, tc)
{

	(void)unmount("plain", MNT_FORCE);
	(void)unmount("nosuid", MNT_FORCE);
}

ATF_TP_ADD_TCS(tp)
{

	ATF_TP_ADD_TC(tp, nosuid);

	return (atf_no_error());
}
