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
 * Tests of mac_sebsd(4) with the hooks test policy of Fuchsia Starnix
 * (hooks_tests_policy, BSD-3-Clause, see LICENSE).  The module must load
 * at boot.  Each test loads the policy, makes a jail with mac.sebsd and
 * runs the subject part in a child attached to it.
 */

#include <sys/param.h>
#include <sys/capsicum.h>
#include <sys/extattr.h>
#include <sys/ioctl.h>
#include <sys/jail.h>
#include <sys/linker.h>
#include <sys/mac.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/procctl.h>
#include <sys/ptrace.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/time.h>
#include <sys/ucred.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <sys/wait.h>

#include <netlink/netlink.h>
#include <netlink/netlink_generic.h>
#include <netlink/netlink_snl.h>
#include <netlink/netlink_snl_generic.h>
#include <security/mac_privsets/mac_privsets.h>
#include <security/mac_sebsd/mac_sebsd.h>

#include <atf-c.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <jail.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define	POLICY	"hooks_tests_policy"
#define	MNT	"mnt"
#define	MNT2	"mnt2"
#define	CTX(t)	"u:object_r:" t ":s0"
#define	DOMAIN(t)	"u:r:" t ":s0"

static void
require_module(void)
{
	size_t len;
	int v;

	len = sizeof(v);
	if (sysctlbyname("security.mac.sebsd.loaded", &v, &len, NULL, 0) != 0)
		atf_tc_skip("mac_sebsd(4) is not loaded");
}

static void *
read_file(const char *path, size_t *lenp)
{
	struct stat st;
	void *buf;
	int fd;

	ATF_REQUIRE_MSG((fd = open(path, O_RDONLY)) >= 0, "%s", path);
	ATF_REQUIRE(fstat(fd, &st) == 0);
	ATF_REQUIRE((buf = malloc(st.st_size)) != NULL);
	ATF_REQUIRE(read(fd, buf, st.st_size) == st.st_size);
	close(fd);
	*lenp = st.st_size;
	return (buf);
}

static int
load(const void *data, size_t len)
{
	struct sebsd_load sl;
	int error, fd;

	ATF_REQUIRE((fd = open(SEBSD_DEVICE, O_RDONLY)) >= 0);
	sl.sl_data = (uintptr_t)data;
	sl.sl_len = len;
	error = ioctl(fd, SEBSDIOC_LOAD, &sl) == 0 ? 0 : errno;
	close(fd);
	return (error);
}

static void
load_policy(const atf_tc_t *tc)
{
	char path[PATH_MAX];
	size_t len;
	void *buf;

	snprintf(path, sizeof(path), "%s/%s",
	    atf_tc_get_config_var(tc, "srcdir"), POLICY);
	buf = read_file(path, &len);
	ATF_REQUIRE_EQ(0, load(buf, len));
	free(buf);
}

/*
 * Load the policy with other bits in its config word, with a map of
 * permissive types, and with another fs_use rule for tmpfs.  The words
 * follow the magic, the signature and the version; the two empty bit maps
 * are the capabilities and the permissive types.
 */
static void
load_changed(const atf_tc_t *tc, uint32_t config, uint64_t permissive,
    bool fs_use_trans)
{
	/* The rule: fs_use_xattr (1), the length of the name, the name. */
	static const char rule[] = "\1\0\0\0\5\0\0\0tmpfs";
	char path[PATH_MAX];
	uint32_t *w;
	size_t len, off;
	char *buf, *new, *p;

	snprintf(path, sizeof(path), "%s/%s",
	    atf_tc_get_config_var(tc, "srcdir"), POLICY);
	buf = read_file(path, &len);
	w = (uint32_t *)(void *)buf;
	w[5] |= config;
	ATF_REQUIRE(w[8] == 64 && w[10] == 0 && w[11] == 64 && w[13] == 0);
	if (fs_use_trans) {
		ATF_REQUIRE((p = memmem(buf, len, rule,
		    sizeof(rule) - 1)) != NULL);
		*p = 2;
	}
	if (permissive != 0) {
		w[12] = 64;
		w[13] = 1;
		off = 14 * sizeof(*w);
		ATF_REQUIRE((new = calloc(1, len + 12)) != NULL);
		memcpy(new, buf, off);
		memcpy(new + off + 4, &permissive, sizeof(permissive));
		memcpy(new + off + 12, buf + off, len - off);
		free(buf);
		buf = new;
		len += 12;
	}
	ATF_REQUIRE_EQ(0, load(buf, len));
	free(buf);
}

static void
set_enforce(int v)
{

	ATF_REQUIRE(sysctlbyname("security.mac.sebsd.enforce", NULL, NULL,
	    &v, sizeof(v)) == 0);
}

static int
make_jail(const char *mode)
{
	int jid;

	jid = jail_setv(JAIL_CREATE, "name", "sebsd_test", "path", "/",
	    "persist", "true", "children.max", "4", "mac.sebsd", mode, NULL);
	ATF_REQUIRE_MSG(jid > 0, "jail_setv: %s", jail_errmsg);
	return (jid);
}

static int
setcon(const char *ctx)
{
	char text[SEBSD_CONTEXT_MAX + 8];
	mac_t label;
	int error;

	snprintf(text, sizeof(text), "sebsd/%s", ctx);
	if (mac_from_text(&label, text) != 0)
		return (errno);
	error = mac_set_proc(label) == 0 ? 0 : errno;
	mac_free(label);
	return (error);
}

/*
 * Start a child attached to the jail and stop it.  The jail root is "/",
 * so the child goes back to the work directory first.  In permissive mode
 * it then enters the domain ctx (if not NULL) and runs setup (if not
 * NULL).  After the parent continues it, it runs fn and exits with its
 * value.  The policy does not let a child search that unlabeled
 * directory, so the parent turns on enforcing mode only while the child
 * is stopped.
 */
static pid_t
start_child(int jid, const char *ctx, int (*setup)(void *),
    int (*fn)(void *), void *arg)
{
	char cwd[PATH_MAX];
	pid_t pid;
	int status;

	ATF_REQUIRE(getcwd(cwd, sizeof(cwd)) != NULL);
	ATF_REQUIRE((pid = fork()) >= 0);
	if (pid == 0) {
		if (jail_attach(jid) != 0 || chdir(cwd) != 0)
			_exit(100);
		if (ctx != NULL && setcon(ctx) != 0)
			_exit(101);
		if (setup != NULL && setup(arg) != 0)
			_exit(102);
		raise(SIGSTOP);
		_exit(fn(arg));
	}
	ATF_REQUIRE(waitpid(pid, &status, WUNTRACED) == pid);
	ATF_REQUIRE_MSG(WIFSTOPPED(status), "child status %#x", status);
	return (pid);
}

/* Continue a child of start_child() and give its exit value. */
static int
finish_child(pid_t pid)
{
	int status;

	ATF_REQUIRE(kill(pid, SIGCONT) == 0);
	ATF_REQUIRE(waitpid(pid, &status, 0) == pid);
	ATF_REQUIRE_MSG(WIFEXITED(status), "child status %#x", status);
	return (WEXITSTATUS(status));
}

static int
in_domain(int jid, const char *ctx, bool enforce, int (*setup)(void *),
    int (*fn)(void *), void *arg)
{
	pid_t pid;
	int v;

	pid = start_child(jid, ctx, setup, fn, arg);
	if (enforce)
		set_enforce(1);
	v = finish_child(pid);
	if (enforce)
		set_enforce(0);
	return (v);
}

static int
in_jail(int jid, bool enforce, int (*fn)(void *), void *arg)
{

	return (in_domain(jid, NULL, enforce, NULL, fn, arg));
}

/* The label text of a path, a descriptor or the process, or "" on error. */
static const char *
label_of(const char *path, int fd)
{
	static char buf[SEBSD_CONTEXT_MAX + 8];
	mac_t label;
	char *text;
	int error;

	buf[0] = '\0';
	if (mac_prepare(&label, "sebsd") != 0)
		return (buf);
	if (path != NULL)
		error = mac_get_file(path, label);
	else if (fd >= 0)
		error = mac_get_fd(fd, label);
	else
		error = mac_get_proc(label);
	if (error == 0 && mac_to_text(label, &text) == 0) {
		strlcpy(buf, text, sizeof(buf));
		free(text);
	}
	mac_free(label);
	return (buf);
}

static int
set_label(const char *path, const char *ctx)
{
	char text[SEBSD_CONTEXT_MAX + 8];
	mac_t label;
	int error;

	snprintf(text, sizeof(text), "sebsd/%s", ctx);
	if (mac_from_text(&label, text) != 0)
		return (errno);
	error = mac_set_file(path, label) == 0 ? 0 : errno;
	mac_free(label);
	return (error);
}

static int
set_attr(uint32_t attr, const char *ctx)
{
	struct sebsd_attr_args a;

	memset(&a, 0, sizeof(a));
	a.sa_attr = attr;
	a.sa_context.sb_ptr = (uintptr_t)ctx;
	a.sa_context.sb_len = strlen(ctx);
	return (mac_syscall(SEBSD_POLICY_NAME, SEBSD_SETATTR, &a) == 0 ? 0 :
	    errno);
}

static int
get_attr(uint32_t attr, char *buf, size_t size)
{
	struct sebsd_attr_args a;

	memset(&a, 0, sizeof(a));
	a.sa_attr = attr;
	a.sa_context.sb_ptr = (uintptr_t)buf;
	a.sa_context.sb_len = size;
	if (mac_syscall(SEBSD_POLICY_NAME, SEBSD_GETATTR, &a) != 0)
		return (errno);
	if (a.sa_context.sb_len == 0)
		buf[0] = '\0';
	return (0);
}

static void
mount_tmpfs(const char *opts)
{
	char cmd[256];

	ATF_REQUIRE(mkdir(MNT, 0755) == 0 || errno == EEXIST);
	snprintf(cmd, sizeof(cmd), "mount -t tmpfs -o %s tmpfs %s", opts, MNT);
	ATF_REQUIRE_EQ_MSG(0, system(cmd), "%s", cmd);
}

static void
cleanup_mounts(void)
{

	(void)system("umount -f " MNT2 " 2>/dev/null");
	(void)system("umount -f " MNT " 2>/dev/null");
	(void)system("jail -r sebsd_test 2>/dev/null");
	(void)sysctlbyname("security.mac.sebsd.enforce", NULL, NULL,
	    &(int){ 0 }, sizeof(int));
}

struct avc_attrs {
	char	*text;
};

#define	_OUT(f)	offsetof(struct avc_attrs, f)
static const struct snl_attr_parser avc_nla[] = {
	{ .type = SEBSD_NLA_TEXT, .off = _OUT(text),
	    .cb = snl_attr_get_string },
};
#undef _OUT
SNL_DECLARE_GENL_PARSER(avc_parser, avc_nla);

/*
 * Join the netlink(4) group of the audit records.  The kernel log drops
 * records over its rate limit; the group does not.
 */
static bool
avc_join(struct snl_state *ss, uint16_t *familyp)
{
	struct timeval tv = { .tv_sec = 2 };
	uint32_t group;

	return (snl_init(ss, NETLINK_GENERIC) &&
	    (group = snl_get_genl_mcast_group(ss, SEBSD_NL_FAMILY,
	    SEBSD_NL_GROUP, familyp)) != 0 &&
	    setsockopt(ss->fd, SOL_NETLINK, NETLINK_ADD_MEMBERSHIP, &group,
	    sizeof(group)) == 0 &&
	    setsockopt(ss->fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)) == 0);
}

/* True if a record of the group has each of the strings. */
static bool
avc_has(struct snl_state *ss, uint16_t family, const char *a, const char *b)
{
	struct avc_attrs attrs;
	struct nlmsghdr *hdr;

	while ((hdr = snl_read_message(ss)) != NULL) {
		memset(&attrs, 0, sizeof(attrs));
		if (hdr->nlmsg_type == family &&
		    snl_parse_nlmsg(ss, hdr, &avc_parser, &attrs) &&
		    attrs.text != NULL && strstr(attrs.text, a) != NULL &&
		    strstr(attrs.text, b) != NULL)
			return (true);
	}
	return (false);
}

#define	NREC	512

/* Read the records of the group until a read times out. */
static int
avc_read(struct snl_state *ss, uint16_t family, char **recs)
{
	struct avc_attrs attrs;
	struct nlmsghdr *hdr;
	int n;

	n = 0;
	while (n < NREC && (hdr = snl_read_message(ss)) != NULL) {
		memset(&attrs, 0, sizeof(attrs));
		if (hdr->nlmsg_type == family &&
		    snl_parse_nlmsg(ss, hdr, &avc_parser, &attrs) &&
		    attrs.text != NULL)
			ATF_REQUIRE((recs[n++] = strdup(attrs.text)) != NULL);
	}
	return (n);
}

/* The number of the records that have a and b. */
static int
rec_count(char **recs, int n, const char *a, const char *b)
{
	int c, i;

	for (c = i = 0; i < n; i++)
		if (strstr(recs[i], a) != NULL && strstr(recs[i], b) != NULL)
			c++;
	return (c);
}

/*
 * The tests of the AOSP domains load AOSP's compiled policy of the Starnix
 * commit of hooks_tests_policy.  Its path is the configuration variable
 * aosp_policy, for example:
 *	kyua test -v test_suites.FreeBSD.aosp_policy=/path/aosp_sepolicy
 */
static void
load_aosp(const atf_tc_t *tc)
{
	const char *path;
	size_t len;
	void *buf;

	require_module();
	path = atf_tc_get_config_var_wd(tc, "aosp_policy", "");
	if (path[0] == '\0')
		atf_tc_skip("the variable aosp_policy is not set");
	buf = read_file(path, &len);
	ATF_REQUIRE_EQ(0, load(buf, len));
	free(buf);
}

/* Shared with the children of a test: they wait until it is not 0. */
static volatile int *go;

static void
go_init(void)
{

	go = mmap(NULL, getpagesize(), PROT_READ | PROT_WRITE,
	    MAP_SHARED | MAP_ANON, -1, 0);
	ATF_REQUIRE(go != MAP_FAILED);
	*go = 0;
}

static void
go_wait(void)
{

	while (*go == 0)
		usleep(1000);
}

ATF_TC_WITHOUT_HEAD(device);
ATF_TC_BODY(device, tc)
{
	struct sebsd_status *st;
	uint32_t loads;
	char junk[64];
	void *big;
	int fd;

	require_module();
	ATF_REQUIRE_ERRNO(EPERM, open(SEBSD_DEVICE, O_RDWR) < 0);
	load_policy(tc);
	ATF_REQUIRE((fd = open(SEBSD_DEVICE, O_RDONLY)) >= 0);
	st = mmap(NULL, getpagesize(), PROT_READ, MAP_SHARED, fd, 0);
	ATF_REQUIRE(st != MAP_FAILED);
	ATF_REQUIRE_EQ(SEBSD_STATUS_VERSION, st->ss_version);
	ATF_REQUIRE_EQ(0, st->ss_sequence & 1);
	ATF_REQUIRE_ERRNO(EACCES, mprotect(st, getpagesize(),
	    PROT_READ | PROT_WRITE) != 0);
	ATF_REQUIRE(mmap(NULL, getpagesize(), PROT_READ | PROT_WRITE,
	    MAP_SHARED, fd, 0) == MAP_FAILED);
	loads = st->ss_policyload;

	/* A refused policy keeps the old one and the load count. */
	memset(junk, 0x5a, sizeof(junk));
	ATF_REQUIRE_EQ(EINVAL, load(junk, sizeof(junk)));
	ATF_REQUIRE_EQ(loads, st->ss_policyload);
	big = calloc(1, 1 << 24);
	ATF_REQUIRE(big != NULL);
	ATF_REQUIRE_EQ(EFBIG, load(big, 1 << 24));
	free(big);
	load_policy(tc);
	ATF_REQUIRE_EQ(loads + 1, st->ss_policyload);

	set_enforce(1);
	ATF_REQUIRE_EQ(1, st->ss_enforcing);
	set_enforce(0);
	ATF_REQUIRE_EQ(0, st->ss_enforcing);
	munmap(st, getpagesize());
	close(fd);
}

ATF_TC_WITHOUT_HEAD(query);
ATF_TC_BODY(query, tc)
{
	char name[SEBSD_CONTEXT_MAX - 1], out[SEBSD_CONTEXT_MAX];
	char perms[32 * 256];
	struct sebsd_context_args c;
	struct sebsd_initial_args i;
	struct sebsd_class_args k;
	struct sebsd_access_args a;
	const char *p;
	int bit;

	require_module();
	load_policy(tc);

	memset(&c, 0, sizeof(c));
	c.sc_context.sb_ptr = (uintptr_t)CTX("test_valid_t");
	c.sc_context.sb_len = strlen(CTX("test_valid_t"));
	c.sc_result.sb_ptr = (uintptr_t)out;
	c.sc_result.sb_len = sizeof(out);
	ATF_REQUIRE(mac_syscall("sebsd", SEBSD_CONTEXT, &c) == 0);
	ATF_REQUIRE_STREQ(CTX("test_valid_t"), out);
	ATF_REQUIRE_EQ(strlen(out) + 1, c.sc_result.sb_len);

	c.sc_result.sb_len = 4;
	ATF_REQUIRE_ERRNO(ERANGE, mac_syscall("sebsd", SEBSD_CONTEXT, &c) != 0);
	ATF_REQUIRE_EQ(strlen(CTX("test_valid_t")) + 1, c.sc_result.sb_len);

	c.sc_context.sb_ptr = (uintptr_t)CTX("no_such_t");
	c.sc_context.sb_len = strlen(CTX("no_such_t"));
	c.sc_result.sb_len = sizeof(out);
	ATF_REQUIRE_ERRNO(EINVAL, mac_syscall("sebsd", SEBSD_CONTEXT, &c) != 0);

	memset(&i, 0, sizeof(i));
	i.si_name.sb_ptr = (uintptr_t)"unlabeled";
	i.si_name.sb_len = strlen("unlabeled");
	i.si_result.sb_ptr = (uintptr_t)out;
	i.si_result.sb_len = sizeof(out);
	ATF_REQUIRE(mac_syscall("sebsd", SEBSD_INITIAL, &i) == 0);
	ATF_REQUIRE_STREQ(CTX("unlabeled_t"), out);

	memset(&k, 0, sizeof(k));
	k.sc_name.sb_ptr = (uintptr_t)"process";
	k.sc_name.sb_len = strlen("process");
	k.sc_perms.sb_ptr = (uintptr_t)perms;
	k.sc_perms.sb_len = sizeof(perms);
	ATF_REQUIRE(mac_syscall("sebsd", SEBSD_CLASS, &k) == 0);
	ATF_REQUIRE(k.sc_index != 0);
	for (p = perms, bit = 0; bit < 32; p += strlen(p) + 1, bit++)
		if (strcmp(p, "dyntransition") == 0)
			break;
	ATF_REQUIRE(bit < 32);

	/* A name with a NUL byte or with no byte matches no class. */
	memset(name, 0, sizeof(name));
	strlcpy(name, "process", sizeof(name));
	k.sc_name.sb_ptr = (uintptr_t)name;
	k.sc_name.sb_len = sizeof(name);
	ATF_REQUIRE_ERRNO(EINVAL, mac_syscall("sebsd", SEBSD_CLASS, &k) != 0);
	k.sc_name.sb_len = strlen(name) + 1;
	ATF_REQUIRE_ERRNO(EINVAL, mac_syscall("sebsd", SEBSD_CLASS, &k) != 0);
	k.sc_name.sb_len = 0;
	ATF_REQUIRE_ERRNO(EINVAL, mac_syscall("sebsd", SEBSD_CLASS, &k) != 0);
	k.sc_name.sb_len = strlen(name);
	ATF_REQUIRE(mac_syscall("sebsd", SEBSD_CLASS, &k) == 0);

	memset(&a, 0, sizeof(a));
	a.sa_scontext.sb_ptr = (uintptr_t)CTX("kernel_t");
	a.sa_scontext.sb_len = strlen(CTX("kernel_t"));
	a.sa_tcontext.sb_ptr = (uintptr_t)CTX("test_valid_t");
	a.sa_tcontext.sb_len = strlen(CTX("test_valid_t"));
	a.sa_class = k.sc_index;
	ATF_REQUIRE(mac_syscall("sebsd", SEBSD_ACCESS, &a) == 0);
	ATF_REQUIRE((a.sa_allowed & (1U << bit)) != 0);
	a.sa_tcontext.sb_ptr = (uintptr_t)CTX("test_kill_target_t");
	a.sa_tcontext.sb_len = strlen(CTX("test_kill_target_t"));
	ATF_REQUIRE(mac_syscall("sebsd", SEBSD_ACCESS, &a) == 0);
	ATF_REQUIRE((a.sa_allowed & (1U << bit)) == 0);
}

static int
scope_child(void *arg __unused)
{
	char jidstr[16], mode[16];
	size_t len;
	int jid, v;

	len = sizeof(v);
	if (sysctlbyname("security.mac.sebsd.enabled", &v, &len, NULL, 0) !=
	    0 || v != 1)
		return (1);
	/* A child jail cannot leave the scope. */
	jid = jail_setv(JAIL_CREATE, "path", "/", "persist", "true",
	    "mac.sebsd", "0", NULL);
	if (jid >= 0 || errno != EPERM)
		return (2);
	jid = jail_setv(JAIL_CREATE, "path", "/", "persist", "true", NULL);
	if (jid < 0)
		return (3);
	snprintf(jidstr, sizeof(jidstr), "%d", jid);
	if (jail_getv(0, "jid", jidstr, "mac.sebsd", mode, NULL) < 0 ||
	    strcmp(mode, "1") != 0)
		return (4);
	jail_remove(jid);
	return (0);
}

ATF_TC_WITH_CLEANUP(scope);
ATF_TC_HEAD(scope, tc)
{

	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(scope, tc)
{
	size_t len;
	int jid, v;

	require_module();
	load_policy(tc);
	len = sizeof(v);
	ATF_REQUIRE(sysctlbyname("security.mac.sebsd.enabled", &v, &len,
	    NULL, 0) == 0);
	ATF_REQUIRE_EQ(0, v);
	jid = make_jail("1");
	ATF_REQUIRE_INTEQ(0, in_jail(jid, false, scope_child, NULL));
	jail_remove(jid);
}
ATF_TC_CLEANUP(scope, tc)
{

	cleanup_mounts();
}

static int
scope_set_child(void *arg __unused)
{

	/* Root in a jail outside the scope cannot set the parameter. */
	if (jail_setv(JAIL_CREATE, "path", "/", "persist", "true",
	    "mac.sebsd", "2", NULL) >= 0 || errno != EPERM)
		return (1);
	if (jail_setv(JAIL_CREATE, "path", "/", "persist", "true",
	    "mac.sebsd", "0", NULL) >= 0 || errno != EPERM)
		return (2);
	return (0);
}

/* Only the host sets mac.sebsd, and a jail with children keeps it. */
ATF_TC_WITH_CLEANUP(scope_set);
ATF_TC_HEAD(scope_set, tc)
{

	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(scope_set, tc)
{
	char mode[16];
	int cjid, jid;

	require_module();
	load_policy(tc);
	jid = make_jail("0");
	ATF_REQUIRE_INTEQ(0, in_jail(jid, false, scope_set_child, NULL));
	cjid = jail_setv(JAIL_CREATE, "name", "sebsd_test.c", "path", "/",
	    "persist", "true", NULL);
	ATF_REQUIRE_MSG(cjid > 0, "jail_setv: %s", jail_errmsg);
	ATF_REQUIRE_ERRNO(EPERM, jail_setv(JAIL_UPDATE, "name", "sebsd_test",
	    "mac.sebsd", "1", NULL) < 0);
	ATF_REQUIRE(jail_remove(cjid) == 0);
	ATF_REQUIRE_EQ(jid, jail_setv(JAIL_UPDATE, "name", "sebsd_test",
	    "mac.sebsd", "1", NULL));
	ATF_REQUIRE_EQ(jid, jail_getv(0, "name", "sebsd_test", "mac.sebsd",
	    mode, NULL));
	ATF_REQUIRE_STREQ("1", mode);
	jail_remove(jid);
}
ATF_TC_CLEANUP(scope_set, tc)
{

	cleanup_mounts();
}

static int
enabled_child(void *arg __unused)
{
	size_t len;
	int v;

	len = sizeof(v);
	if (sysctlbyname("security.mac.sebsd.enabled", &v, &len, NULL, 0) !=
	    0)
		return (1);
	return (v == 1 ? 0 : 2);
}

/* The removal of one jail keeps the other jails in the scope. */
ATF_TC_WITH_CLEANUP(scope_remove);
ATF_TC_HEAD(scope_remove, tc)
{

	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(scope_remove, tc)
{
	int jid, rjid;

	require_module();
	load_policy(tc);
	rjid = jail_setv(JAIL_CREATE, "name", "sebsd_test_r", "path", "/",
	    "persist", "true", "mac.sebsd", "1", NULL);
	ATF_REQUIRE_MSG(rjid > 0, "jail_setv: %s", jail_errmsg);
	jid = make_jail("1");
	ATF_REQUIRE(jail_remove(rjid) == 0);
	ATF_REQUIRE_INTEQ(0, in_jail(jid, false, enabled_child, NULL));
	rjid = jail_setv(JAIL_CREATE, "name", "sebsd_test_r", "path", "/",
	    "persist", "true", "mac.sebsd", "1", NULL);
	ATF_REQUIRE_MSG(rjid > 0, "jail_setv: %s", jail_errmsg);
	ATF_REQUIRE_INTEQ(0, in_jail(jid, false, enabled_child, NULL));
	jail_remove(rjid);
	jail_remove(jid);
}
ATF_TC_CLEANUP(scope_remove, tc)
{

	(void)system("jail -r sebsd_test_r 2>/dev/null");
	cleanup_mounts();
}

static int
setcon_child(void *arg __unused)
{

	if (strcmp(label_of(NULL, -1), "sebsd/" CTX("kernel_t")) != 0)
		return (1);
	if (setcon(CTX("test_valid_t")) != 0)
		return (2);
	if (strcmp(label_of(NULL, -1), "sebsd/" CTX("test_valid_t")) != 0)
		return (3);
	if (setcon(CTX("test_kill_target_t")) != EACCES)
		return (4);
	if (setcon(CTX("test_different_valid_t")) != 0)
		return (5);
	return (0);
}

static int
nonroot_child(void *arg __unused)
{

	if (setuid(65534) != 0)
		return (1);
	if (setcon(CTX("test_valid_t")) != EPERM)
		return (2);
	if (set_label("/", CTX("test_valid_t")) != EPERM)
		return (3);
	return (0);
}

ATF_TC_WITH_CLEANUP(setcon);
ATF_TC_HEAD(setcon, tc)
{

	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(setcon, tc)
{
	pid_t pid;
	int jid, status;

	require_module();
	load_policy(tc);
	jid = make_jail("1");
	ATF_REQUIRE_INTEQ(0, in_jail(jid, true, setcon_child, NULL));
	jail_remove(jid);

	/* A host user who is not root cannot forge a label. */
	ATF_REQUIRE((pid = fork()) >= 0);
	if (pid == 0)
		_exit(nonroot_child(NULL));
	ATF_REQUIRE(waitpid(pid, &status, 0) == pid);
	ATF_REQUIRE(WIFEXITED(status));
	ATF_REQUIRE_INTEQ(0, WEXITSTATUS(status));
}
ATF_TC_CLEANUP(setcon, tc)
{

	cleanup_mounts();
}

/*
 * Contexts that no other test uses and that the policy lets neither
 * kernel_t nor test_valid_t enter, label or create.  A SID lives as long
 * as the system, and each pass of sid_refused gives one of them a SID.
 */
static const char *const nosid_type[] = {
	"exec_no_trans_source_t", "fork_no_t", "fork_yes_t", "pipefs_t",
	"security_t", "sockfs_t", "test_getpgid_no_t", "test_getpgid_target_t",
	"test_getsched_no_t", "test_getsched_target_t", "test_getsid_no_t",
	"test_getsid_target_t", "test_kill_target_t", "test_ptrace_traced_t",
	"test_setpgid_no_t", "test_setpgid_target_t", "test_setsched_no_t",
	"test_setsched_target_t", "test_siginh_no_t", "tmpfs_file_t",
};

static u_int
sid_count(void)
{
	size_t len;
	u_int n;

	len = sizeof(n);
	ATF_REQUIRE(sysctlbyname("security.mac.sebsd.sids", &n, &len, NULL,
	    0) == 0);
	return (n);
}

static int
nosid_setcon(void *arg)
{

	return (setcon(arg));
}

static int
nosid_relabel(void *arg)
{

	return (set_label(MNT "/f", arg));
}

static int
nosid_exec(void *arg)
{

	return (set_attr(SEBSD_ATTR_EXEC, arg));
}

static int
nosid_fscreate(void *arg)
{

	return (set_attr(SEBSD_ATTR_FSCREATE, arg));
}

/*
 * Run fn on the context ctx in a child in the domain dom, in enforcing
 * mode if enforce.  Give the error of fn and the growth of the SID count.
 */
static int
nosid_run(int jid, const char *dom, bool enforce, int (*fn)(void *),
    char *ctx, u_int *grownp)
{
	pid_t pid;
	u_int n;
	int v;

	pid = start_child(jid, dom, NULL, fn, ctx);
	n = sid_count();
	if (enforce)
		set_enforce(1);
	v = finish_child(pid);
	if (enforce)
		set_enforce(0);
	*grownp = sid_count() - n;
	return (v);
}

/*
 * A new context that a subject may not use gets no SID: a refused
 * relabel or attribute leaves the SID count as it was.  The same setcon
 * in permissive mode then makes one SID, which shows that the context
 * had none during the refused requests.
 */
ATF_TC_WITH_CLEANUP(sid_refused);
ATF_TC_HEAD(sid_refused, tc)
{

	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(sid_refused, tc)
{
	static const struct {
		const char	*dom;
		int		(*fn)(void *);
	} op[] = {
		{ CTX("test_valid_t"), nosid_setcon },
		{ NULL, nosid_relabel },
		{ NULL, nosid_exec },
		{ NULL, nosid_fscreate },
	};
	char ctx[128];
	u_int grown, i, j;
	int fd, jid;

	require_module();
	load_policy(tc);
	mount_tmpfs("multilabel");
	ATF_REQUIRE((fd = open(MNT "/f", O_RDWR | O_CREAT, 0644)) >= 0);
	close(fd);
	jid = make_jail("1");
	for (i = 0; i < 2 * nitems(nosid_type); i++) {
		snprintf(ctx, sizeof(ctx), "u:object_r:%s:%s",
		    nosid_type[i / 2], i % 2 == 0 ? "s0:c0" : "s0-s0:c0");
		for (j = 0; j < nitems(op); j++) {
			ATF_REQUIRE_INTEQ_MSG(EACCES, nosid_run(jid, op[j].dom,
			    true, op[j].fn, ctx, &grown), "%s, request %u", ctx,
			    j);
			ATF_REQUIRE_INTEQ_MSG(0, grown, "%s, request %u", ctx,
			    j);
		}
		ATF_REQUIRE_INTEQ(0, nosid_run(jid, CTX("test_valid_t"), false,
		    nosid_setcon, ctx, &grown));
		if (grown == 1)
			break;
		ATF_REQUIRE_INTEQ_MSG(0, grown, "%s", ctx);
	}
	jail_remove(jid);
	if (i == 2 * nitems(nosid_type))
		atf_tc_skip("each context of the test has a SID; reboot");
}
ATF_TC_CLEANUP(sid_refused, tc)
{

	cleanup_mounts();
}

static int
attr_fork_child(void *arg __unused)
{
	char out[SEBSD_CONTEXT_MAX];
	pid_t pid;
	int i, status;

	if (set_attr(SEBSD_ATTR_FSCREATE, CTX("test_valid_t")) != 0)
		return (1);
	/*
	 * Each child reads the copy and a previous context, and its exec
	 * gets thread data.
	 */
	for (i = 0; i < 8; i++) {
		if ((pid = fork()) < 0)
			return (2);
		if (pid == 0) {
			if (get_attr(SEBSD_ATTR_FSCREATE, out,
			    sizeof(out)) != 0 ||
			    strcmp(out, CTX("test_valid_t")) != 0)
				_exit(3);
			if (get_attr(SEBSD_ATTR_PREV, out, sizeof(out)) != 0 ||
			    strcmp(out, CTX("kernel_t")) != 0)
				_exit(6);
			execl("/usr/bin/true", "true", (char *)NULL);
			_exit(4);
		}
		if (waitpid(pid, &status, 0) != pid || !WIFEXITED(status))
			return (5);
		if (WEXITSTATUS(status) != 0)
			return (WEXITSTATUS(status));
	}
	return (0);
}

/* A forked child keeps the create attributes of the thread that forks. */
ATF_TC_WITH_CLEANUP(attr_fork);
ATF_TC_HEAD(attr_fork, tc)
{

	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(attr_fork, tc)
{
	int jid;

	require_module();
	load_policy(tc);
	jid = make_jail("1");
	ATF_REQUIRE_INTEQ(0, in_jail(jid, false, attr_fork_child, NULL));
	jail_remove(jid);
}
ATF_TC_CLEANUP(attr_fork, tc)
{

	cleanup_mounts();
}

/* Signals: the target and the sender get their domains in permissive mode. */
ATF_TC_WITH_CLEANUP(signal);
ATF_TC_HEAD(signal, tc)
{

	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(signal, tc)
{
	int jid, ready[2], start[2], status;
	pid_t sender, target;
	char c;

	require_module();
	load_policy(tc);
	jid = make_jail("1");
	ATF_REQUIRE(pipe(ready) == 0 && pipe(start) == 0);
	ATF_REQUIRE((target = fork()) >= 0);
	if (target == 0) {
		signal(SIGUSR1, SIG_IGN);
		if (jail_attach(jid) != 0 ||
		    setcon(CTX("test_kill_target_t")) != 0)
			_exit(1);
		(void)write(ready[1], "t", 1);
		for (;;)
			pause();
	}
	ATF_REQUIRE((sender = fork()) >= 0);
	if (sender == 0) {
		if (jail_attach(jid) != 0 ||
		    setcon(CTX("test_kill_signal_t")) != 0)
			_exit(1);
		(void)write(ready[1], "s", 1);
		if (read(start[0], &c, 1) != 1)
			_exit(2);
		if (kill(target, SIGUSR1) != 0)
			_exit(3);
		if (kill(target, SIGKILL) == 0 || errno != EACCES)
			_exit(4);
		_exit(0);
	}
	ATF_REQUIRE(read(ready[0], &c, 1) == 1 && read(ready[0], &c, 1) == 1);
	set_enforce(1);
	ATF_REQUIRE(write(start[1], "g", 1) == 1);
	ATF_REQUIRE(waitpid(sender, &status, 0) == sender);
	set_enforce(0);
	kill(target, SIGKILL);
	waitpid(target, NULL, 0);
	jail_remove(jid);
	ATF_REQUIRE(WIFEXITED(status));
	ATF_REQUIRE_INTEQ(0, WEXITSTATUS(status));
}
ATF_TC_CLEANUP(signal, tc)
{

	cleanup_mounts();
}

/* The first use of a new mount is getfsstat(2). */
static int
getfsstat_child(void *arg __unused)
{
	struct statfs sfs[64];
	int i, n;

	if ((n = getfsstat(NULL, 0, MNT_NOWAIT)) <= 0)
		return (1);
	if ((n = getfsstat(sfs, sizeof(sfs), MNT_NOWAIT)) <= 0)
		return (2);
	for (i = 0; i < n; i++)
		if (strstr(sfs[i].f_mntonname, "/" MNT2) != NULL)
			return (0);
	return (3);
}

ATF_TC_WITH_CLEANUP(mount_list);
ATF_TC_HEAD(mount_list, tc)
{

	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(mount_list, tc)
{
	int jid;

	require_module();
	load_policy(tc);
	jid = jail_setv(JAIL_CREATE, "name", "sebsd_test", "path", "/",
	    "persist", "true", "enforce_statfs", "0", "mac.sebsd", "1", NULL);
	ATF_REQUIRE_MSG(jid > 0, "jail_setv: %s", jail_errmsg);
	mount_tmpfs("multilabel");
	ATF_REQUIRE(mkdir(MNT2, 0755) == 0);
	ATF_REQUIRE_EQ(0, system("mount -t nullfs " MNT " " MNT2));
	ATF_CHECK_EQ(0, in_jail(jid, false, getfsstat_child, NULL));
	jail_remove(jid);
}
ATF_TC_CLEANUP(mount_list, tc)
{

	cleanup_mounts();
}

/* truncate(2) opens no file, but it needs write as an open does. */
static int
truncate_child(void *arg __unused)
{

	if (open(MNT "/f", O_WRONLY) >= 0 || errno != EACCES)
		return (1);
	if (truncate(MNT "/f", 0) == 0 || errno != EACCES)
		return (2);
	return (0);
}

ATF_TC_WITH_CLEANUP(truncate);
ATF_TC_HEAD(truncate, tc)
{

	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(truncate, tc)
{
	int jid;

	require_module();
	load_policy(tc);
	mount_tmpfs("multilabel");
	ATF_REQUIRE_EQ(0, system("echo x > " MNT "/f"));
	ATF_REQUIRE_EQ(0, set_label(MNT "/f", CTX("test_kill_target_t")));
	jid = make_jail("1");
	ATF_CHECK_EQ(0, in_jail(jid, true, truncate_child, NULL));
	jail_remove(jid);
}
ATF_TC_CLEANUP(truncate, tc)
{

	cleanup_mounts();
}

/* The append permission does not let a subject remove data of the file. */
static int
append_child(void *arg __unused)
{
	struct spacectl_range sr = { .r_offset = 0, .r_len = 1 };
	struct stat sb;
	int fd;

	if (open(MNT "/f", O_WRONLY) >= 0 || errno != EACCES)
		return (1);
	if ((fd = open(MNT "/f", O_WRONLY | O_APPEND)) < 0)
		return (2);
	if (write(fd, "y", 1) != 1)
		return (3);
	if (ftruncate(fd, 0) == 0 || errno != EACCES)
		return (4);
	if (open(MNT "/f", O_WRONLY | O_APPEND | O_TRUNC) >= 0 ||
	    errno != EACCES)
		return (5);
	if (fcntl(fd, F_SETFL, 0) == 0 || errno != EACCES)
		return (8);
	if (fspacectl(fd, SPACECTL_DEALLOC, &sr, 0, NULL) == 0 ||
	    errno != EACCES)
		return (6);
	if (fstat(fd, &sb) != 0 || sb.st_size != 3)
		return (7);
	return (0);
}

ATF_TC_WITH_CLEANUP(append);
ATF_TC_HEAD(append, tc)
{

	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(append, tc)
{
	int jid;

	require_module();
	/* The policy lacks append; this bit allows what the policy lacks. */
	load_changed(tc, 0x4, 0, false);
	mount_tmpfs("multilabel");
	ATF_REQUIRE_EQ(0, system("echo x > " MNT "/f"));
	ATF_REQUIRE_EQ(0, set_label(MNT "/f", CTX("test_kill_target_t")));
	jid = make_jail("1");
	ATF_CHECK_INTEQ(0, in_jail(jid, true, append_child, NULL));
	jail_remove(jid);
}
ATF_TC_CLEANUP(append, tc)
{

	cleanup_mounts();
}

/* Enforcing mode does not refuse a subject in a permissive type. */
static int
permissive_child(void *arg __unused)
{

	return (truncate(MNT "/f", 0) == 0 ? 0 : 1);
}

ATF_TC_WITH_CLEANUP(permissive_type);
ATF_TC_HEAD(permissive_type, tc)
{

	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(permissive_type, tc)
{
	int jid;

	require_module();
	load_policy(tc);
	mount_tmpfs("multilabel");
	ATF_REQUIRE_EQ(0, system("echo x > " MNT "/f"));
	ATF_REQUIRE_EQ(0, set_label(MNT "/f", CTX("test_kill_target_t")));
	jid = make_jail("1");
	ATF_CHECK_INTEQ(1, in_jail(jid, true, permissive_child, NULL));
	/* Each of the 46 types of the policy; bit 0 is not a type. */
	load_changed(tc, 0, ((1ULL << 46) - 1) << 1, false);
	ATF_CHECK_INTEQ(0, in_jail(jid, true, permissive_child, NULL));
	jail_remove(jid);
}
ATF_TC_CLEANUP(permissive_type, tc)
{

	cleanup_mounts();
}

#define	SHM	"/sebsd_test_shm"

/* shm_open(2) for writing needs write, not only open. */
static int
shm_child(void *arg __unused)
{

	return (shm_open(SHM, O_RDWR, 0) >= 0 ? 0 : 1);
}

ATF_TC_WITH_CLEANUP(shm_write);
ATF_TC_HEAD(shm_write, tc)
{

	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(shm_write, tc)
{
	char *recs[NREC];
	struct snl_state ss;
	uint16_t family;
	int jid, n;

	require_module();
	load_policy(tc);
	ATF_REQUIRE(shm_open(SHM, O_RDWR | O_CREAT, 0600) >= 0);
	jid = make_jail("1");
	ATF_REQUIRE(avc_join(&ss, &family));
	ATF_CHECK_INTEQ(0, in_domain(jid, CTX("test_valid_t"), false, NULL,
	    shm_child, NULL));
	jail_remove(jid);
	n = avc_read(&ss, family, recs);
	ATF_CHECK_INTEQ(1, rec_count(recs, n, " write ", "tclass=file"));
	snl_free(&ss);
}
ATF_TC_CLEANUP(shm_write, tc)
{

	(void)shm_unlink(SHM);
	cleanup_mounts();
}

/*
 * New access to a mapping, and the removal of O_APPEND.  The policy denies
 * write on test_kill_target_t.  It has none of the other permissions, so one
 * bit of the policy decides them.
 */
enum {
	MP_SHARED_WRITE, MP_SHARED_EXEC, MP_PRIVATE_WRITE, MP_PRIVATE_EXEC,
	MP_PRIVATE_WX, MP_CHANGED_EXEC, MP_WIRED_EXEC, MP_WIRED_CLEAN_EXEC,
	MP_UNLINKED_EXEC, MP_SHM_WRITE,
	MP_SHM_EXEC, MP_SHM_MMAP_WX, MP_ANON_EXEC, MP_ANON_MMAP, MP_ZERO_MMAP,
	MP_HEAP_EXEC, MP_STACK_EXEC, MP_LESS, MP_APPEND_KEEP, MP_APPEND_CLEAR,
	MP_NUM
};

/* The permissions that each step needs; NULL is none. */
static const char *const mp_perms[MP_NUM] = {
	[MP_SHARED_WRITE] =	" write ",
	[MP_SHARED_EXEC] =	" execute ",
	[MP_PRIVATE_EXEC] =	" execute ",
	[MP_PRIVATE_WX] =	" execute execmem ",
	[MP_CHANGED_EXEC] =	" execute execmod ",
	[MP_WIRED_EXEC] =	" execute execmod ",
	[MP_WIRED_CLEAN_EXEC] =	" execmem ",
	[MP_UNLINKED_EXEC] =	" execmem ",
	[MP_SHM_WRITE] =	" write ",
	[MP_SHM_EXEC] =		" execute ",
	[MP_SHM_MMAP_WX] =	" execute execmem ",
	[MP_ANON_EXEC] =	" execmem ",
	[MP_ANON_MMAP] =	" execmem ",
	[MP_ZERO_MMAP] =	" execmem ",
	[MP_HEAP_EXEC] =	" execmem execheap ",
	[MP_STACK_EXEC] =	" execmem execstack ",
	[MP_APPEND_CLEAR] =	" write ",
};

static const char *const mp_names[] = {
	" write ", " execute ", " execmod ", " execmem ", " execheap ",
	" execstack "
};

#define	RW	(PROT_READ | PROT_WRITE)
#define	RX	(PROT_READ | PROT_EXEC)

static int mp_fd;
static size_t mp_len;
static char *mp_mem;

static int
mp_map(int prot, int flags, int fd)
{

	mp_mem = mmap(NULL, mp_len, prot, flags, fd, 0);
	return (mp_mem == MAP_FAILED ? 1 : 0);
}

/* The steps before the checked one, in permissive mode. */
static int
mp_setup(void *arg)
{
	static char bss[256 * 1024];
	int op;

	op = *(int *)arg;
	mp_len = getpagesize();
	if ((mp_fd = open(MNT "/f", O_RDWR | (op == MP_APPEND_KEEP ||
	    op == MP_APPEND_CLEAR ? O_APPEND : 0))) < 0)
		return (1);
	switch (op) {
	case MP_SHARED_WRITE:
	case MP_SHARED_EXEC:
		return (mp_map(PROT_READ, MAP_SHARED, mp_fd));
	case MP_PRIVATE_WRITE:
	case MP_PRIVATE_EXEC:
	case MP_PRIVATE_WX:
		return (mp_map(PROT_READ, MAP_PRIVATE, mp_fd));
	case MP_LESS:
		return (mp_map(RW, MAP_SHARED, mp_fd));
	case MP_CHANGED_EXEC:
	case MP_WIRED_EXEC:
		if (mp_map(RW, MAP_PRIVATE, mp_fd) != 0)
			return (1);
		*mp_mem = 1;
		if (op == MP_CHANGED_EXEC)
			return (0);
		/* A wired mapping stops to be copy-on-write here. */
		return (mprotect(mp_mem, mp_len, PROT_READ) != 0 ||
		    mlock(mp_mem, mp_len) != 0 ||
		    mprotect(mp_mem, mp_len, RW) != 0);
	case MP_WIRED_CLEAN_EXEC:
		if (mp_map(PROT_READ, MAP_PRIVATE, mp_fd) != 0 ||
		    mlock(mp_mem, mp_len) != 0 ||
		    mprotect(mp_mem, mp_len, RW) != 0)
			return (1);
		*mp_mem = 1;
		return (0);
	case MP_UNLINKED_EXEC:
		close(mp_fd);
		if ((mp_fd = open(MNT "/u", O_RDONLY)) < 0 ||
		    mp_map(PROT_READ, MAP_PRIVATE, mp_fd) != 0)
			return (1);
		return (unlink(MNT "/u") != 0 || close(mp_fd) != 0);
	case MP_SHM_WRITE:
	case MP_SHM_EXEC:
	case MP_SHM_MMAP_WX:
		if ((mp_fd = shm_open(SHM, O_RDWR, 0)) < 0)
			return (1);
		if (op == MP_SHM_MMAP_WX)
			return (0);
		if (mp_map(PROT_READ, MAP_SHARED, mp_fd) != 0)
			return (1);
		/* The mapping is the last user. */
		return (close(mp_fd) != 0 || shm_unlink(SHM) != 0);
	case MP_ANON_EXEC:
		return (mp_map(RW, MAP_ANON, -1));
	case MP_ZERO_MMAP:
		return ((mp_fd = open("/dev/zero", O_RDWR)) < 0);
	case MP_HEAP_EXEC:
		mp_mem = (char *)roundup2((uintptr_t)bss, mp_len);
		*mp_mem = 1;
		return (0);
	case MP_STACK_EXEC:
		mp_len *= 16;
		return (mp_map(RW, MAP_STACK, -1));
	default:
		return (0);
	}
}

static int
mp_run(void *arg)
{
	int error;

	switch (*(int *)arg) {
	case MP_SHARED_WRITE:
	case MP_PRIVATE_WRITE:
	case MP_SHM_WRITE:
		error = mprotect(mp_mem, mp_len, RW);
		break;
	case MP_PRIVATE_WX:
		error = mprotect(mp_mem, mp_len, RW | PROT_EXEC);
		break;
	case MP_LESS:
		error = mprotect(mp_mem, mp_len, PROT_READ);
		break;
	case MP_SHM_MMAP_WX:
	case MP_ZERO_MMAP:
		error = mp_map(RW | PROT_EXEC, MAP_PRIVATE, mp_fd);
		break;
	case MP_ANON_MMAP:
		error = mp_map(RX, MAP_ANON, -1);
		break;
	case MP_APPEND_KEEP:
		error = fcntl(mp_fd, F_SETFL, O_APPEND | O_NONBLOCK);
		break;
	case MP_APPEND_CLEAR:
		error = fcntl(mp_fd, F_SETFL, 0);
		if ((error == 0) != ((fcntl(mp_fd, F_GETFL) & O_APPEND) == 0))
			return (99);
		break;
	default:
		error = mprotect(mp_mem, mp_len, RX);
		break;
	}
	return (error == 0 ? 0 : errno);
}

static void
mp_objects(void)
{
	int fd;

	ATF_REQUIRE_EQ(0, system("truncate -s 64k " MNT "/u"));
	(void)shm_unlink(SHM);
	ATF_REQUIRE((fd = shm_open(SHM, O_RDWR | O_CREAT, 0600)) >= 0);
	ATF_REQUIRE(ftruncate(fd, getpagesize()) == 0);
	close(fd);
}

ATF_TC_WITH_CLEANUP(mapping_access);
ATF_TC_HEAD(mapping_access, tc)
{

	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(mapping_access, tc)
{
	char *recs[NREC];
	struct snl_state ss;
	size_t i;
	pid_t pid;
	uint16_t family;
	int jid, n, op;
	bool found, needed, write;

	require_module();
	load_policy(tc);
	mount_tmpfs("multilabel");
	ATF_REQUIRE_EQ(0, system("truncate -s 64k " MNT "/f"));
	ATF_REQUIRE_EQ(0, set_label(MNT "/f", CTX("test_kill_target_t")));
	jid = make_jail("1");
	ATF_REQUIRE_MSG(jail_setv(JAIL_UPDATE, "name", "sebsd_test",
	    "allow.mlock", "true", NULL) == jid, "%s", jail_errmsg);

	for (op = 0; op < MP_NUM; op++) {
		/*
		 * Permissive mode writes a record of each permission.  The
		 * load clears the grants of the setup.
		 */
		mp_objects();
		pid = start_child(jid, CTX("test_valid_t"), mp_setup, mp_run,
		    &op);
		load_policy(tc);
		ATF_REQUIRE(avc_join(&ss, &family));
		ATF_CHECK_INTEQ_MSG(0, finish_child(pid), "permissive op %d",
		    op);
		n = avc_read(&ss, family, recs);
		for (i = 0; i < nitems(mp_names); i++) {
			needed = mp_perms[op] != NULL &&
			    strstr(mp_perms[op], mp_names[i]) != NULL;
			found = rec_count(recs, n, mp_names[i], "denied") > 0;
			ATF_CHECK_MSG(found == needed, "op %d:%srecord: %d",
			    op, mp_names[i], found);
		}
		snl_free(&ss);

		/* The policy denies all. */
		mp_objects();
		ATF_CHECK_INTEQ_MSG(mp_perms[op] != NULL ? EACCES : 0,
		    in_domain(jid, CTX("test_valid_t"), true, mp_setup, mp_run,
		    &op), "enforcing op %d", op);

		/* The policy denies only write. */
		load_changed(tc, 0x4, 0, false);
		mp_objects();
		write = mp_perms[op] != NULL &&
		    strstr(mp_perms[op], " write ") != NULL;
		ATF_CHECK_INTEQ_MSG(write ? EACCES : 0,
		    in_domain(jid, CTX("test_valid_t"), true, mp_setup, mp_run,
		    &op), "enforcing op %d, allowed", op);
	}
	jail_remove(jid);

	/* A process outside the jail. */
	load_policy(tc);
	set_enforce(1);
	for (op = 0; op < MP_NUM; op++) {
		mp_objects();
		ATF_CHECK_INTEQ_MSG(0, mp_setup(&op), "op %d", op);
		ATF_CHECK_INTEQ_MSG(0, mp_run(&op), "op %d", op);
	}
	set_enforce(0);
}
ATF_TC_CLEANUP(mapping_access, tc)
{

	(void)shm_unlink(SHM);
	cleanup_mounts();
}

/*
 * A file whose label the policy does not accept is unlabeled until a policy
 * that accepts it loads.
 */
ATF_TC_WITH_CLEANUP(reload_label);
ATF_TC_HEAD(reload_label, tc)
{

	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(reload_label, tc)
{
	static const char name[] = "test_different_valid_t";
	char path[PATH_MAX];
	size_t len;
	char *buf, *p;
	int n;

	require_module();
	load_policy(tc);
	mount_tmpfs("multilabel");
	ATF_REQUIRE_EQ(0, system("echo x > " MNT "/f"));
	ATF_REQUIRE_EQ(0, set_label(MNT "/f", CTX("test_different_valid_t")));
	ATF_REQUIRE(sysctlbyname("debug.try_reclaim_vnode", NULL, NULL,
	    MNT "/f", sizeof(MNT "/f")) == 0);

	/* The same policy with another name for the type. */
	snprintf(path, sizeof(path), "%s/%s",
	    atf_tc_get_config_var(tc, "srcdir"), POLICY);
	buf = read_file(path, &len);
	for (n = 0; (p = memmem(buf, len, name, strlen(name))) != NULL; n++)
		*p = 'T';
	ATF_REQUIRE(n > 0);
	ATF_REQUIRE_EQ(0, load(buf, len));
	free(buf);
	ATF_CHECK_STREQ("sebsd/" CTX("unlabeled_t"), label_of(MNT "/f", -1));
	load_policy(tc);
	ATF_CHECK_STREQ("sebsd/" CTX("test_different_valid_t"),
	    label_of(MNT "/f", -1));
}
ATF_TC_CLEANUP(reload_label, tc)
{

	cleanup_mounts();
}

static int
create_child(void *arg __unused)
{
	int fd;

	if ((fd = open(MNT "/f", O_RDWR | O_CREAT, 0644)) < 0)
		return (1);
	close(fd);
	if (mkdir(MNT "/d", 0755) != 0)
		return (2);
	return (0);
}

static int
relabel_child(void *arg __unused)
{

	if (set_label(MNT "/f", CTX("test_valid_t")) != 0)
		return (1);
	if (set_label(MNT "/f", CTX("test_different_valid_t")) != 0)
		return (2);
	if (set_label(MNT "/f", CTX("test_kill_target_t")) != EACCES)
		return (3);
	return (0);
}

/* The label of a file from the host does not change with its vnode. */
ATF_TC_WITH_CLEANUP(host_label);
ATF_TC_HEAD(host_label, tc)
{

	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(host_label, tc)
{

	require_module();
	load_changed(tc, 0, 0, true);
	mount_tmpfs("multilabel");
	ATF_REQUIRE_EQ(0, system("echo x > " MNT "/f"));
	ATF_CHECK_STREQ("sebsd/" CTX("tmpfs_t"), label_of(MNT "/f", -1));
	ATF_REQUIRE(sysctlbyname("debug.try_reclaim_vnode", NULL, NULL,
	    MNT "/f", sizeof(MNT "/f")) == 0);
	ATF_CHECK_STREQ("sebsd/" CTX("tmpfs_t"), label_of(MNT "/f", -1));
}
ATF_TC_CLEANUP(host_label, tc)
{

	cleanup_mounts();
}

ATF_TC_WITH_CLEANUP(file_labels);
ATF_TC_HEAD(file_labels, tc)
{

	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(file_labels, tc)
{
	char buf[SEBSD_CONTEXT_MAX];
	ssize_t n;
	int jid;

	require_module();
	load_policy(tc);
	mount_tmpfs("multilabel");
	jid = make_jail("1");

	/* A subject's new file takes the create rule; root has no attribute. */
	ATF_REQUIRE_INTEQ(0, in_jail(jid, false, create_child, NULL));
	ATF_REQUIRE_STREQ("sebsd/" CTX("unlabeled_file_t"), label_of(MNT "/f",
	    -1));
	ATF_REQUIRE_STREQ("sebsd/" CTX("unlabeled_file_t"), label_of(MNT "/d",
	    -1));
	n = extattr_get_file(MNT "/f", EXTATTR_NAMESPACE_SYSTEM, "sebsd", buf,
	    sizeof(buf));
	ATF_REQUIRE(n == (ssize_t)sizeof(CTX("unlabeled_file_t")));
	ATF_REQUIRE_STREQ(CTX("unlabeled_file_t"), buf);

	/* Only a relabel changes the attribute, also for root on the host. */
	ATF_REQUIRE_ERRNO(EPERM, extattr_set_file(MNT "/f",
	    EXTATTR_NAMESPACE_SYSTEM, "sebsd", "x", 1) < 0);
	ATF_REQUIRE_ERRNO(EPERM, extattr_delete_file(MNT "/f",
	    EXTATTR_NAMESPACE_SYSTEM, "sebsd") != 0);

	ATF_REQUIRE_INTEQ(0, in_jail(jid, true, relabel_child, NULL));
	ATF_REQUIRE_STREQ("sebsd/" CTX("test_different_valid_t"),
	    label_of(MNT "/f", -1));

	/* The label stays after the vnode is recycled. */
	ATF_REQUIRE(sysctlbyname("debug.try_reclaim_vnode", NULL, NULL,
	    MNT "/f", sizeof(MNT "/f")) == 0);
	ATF_REQUIRE_STREQ("sebsd/" CTX("test_different_valid_t"),
	    label_of(MNT "/f", -1));
	jail_remove(jid);
}
ATF_TC_CLEANUP(file_labels, tc)
{

	cleanup_mounts();
}

struct exec_arg {
	const char	*path;
	int		fd;
};

static int
exec_child(void *arg)
{
	struct exec_arg *e;

	e = arg;
	if (set_attr(SEBSD_ATTR_EXEC, CTX("exec_transition_target_t")) != 0)
		return (101);
	if (setcon(CTX("exec_transition_source_t")) != 0)
		return (102);
	if (dup2(e->fd, STDOUT_FILENO) < 0)
		return (103);
	execl(e->path, e->path, "-l", "sebsd", (char *)NULL);
	return (104);
}

/*
 * An exec with an exec context runs in it.  For a script the label of the
 * script decides; the interpreter and the run-time linker do not.
 */
static void
exec_transition(const atf_tc_t *tc, const char *opts, const char *path)
{
	struct exec_arg e;
	char out[256];
	ssize_t n;
	int fd, jid, p[2];

	require_module();
	load_policy(tc);
	mount_tmpfs(opts);
	ATF_REQUIRE((fd = open(MNT "/run.sh", O_WRONLY | O_CREAT, 0755)) >= 0);
	ATF_REQUIRE(dprintf(fd, "#!/bin/sh\n/usr/sbin/getpmac -l sebsd\n") >
	    0);
	close(fd);
	ATF_REQUIRE_EQ(0, system("cp /usr/sbin/getpmac " MNT "/getpmac"));
	ATF_REQUIRE_EQ(0, set_label(MNT "/run.sh",
	    CTX("executable_file_trans_t")));
	ATF_REQUIRE_EQ(0, set_label(MNT "/getpmac",
	    CTX("executable_file_trans_t")));
	if (strcmp(path, MNT2 "/run.sh") == 0) {
		ATF_REQUIRE(mkdir(MNT2, 0755) == 0 || errno == EEXIST);
		ATF_REQUIRE_EQ(0, system("mount -t nullfs " MNT " " MNT2));
		ATF_REQUIRE_STREQ("sebsd/" CTX("executable_file_trans_t"),
		    label_of(path, -1));
	}
	jid = make_jail("1");
	ATF_REQUIRE(pipe(p) == 0);
	e.path = path;
	e.fd = p[1];
	ATF_REQUIRE_INTEQ(0, in_jail(jid, false, exec_child, &e));
	close(p[1]);
	n = read(p[0], out, sizeof(out) - 1);
	ATF_REQUIRE(n > 0);
	out[n] = '\0';
	out[strcspn(out, "\n")] = '\0';
	ATF_REQUIRE_STREQ("sebsd/" CTX("exec_transition_target_t"), out);
	jail_remove(jid);
}

ATF_TC_WITH_CLEANUP(exec_transition);
ATF_TC_HEAD(exec_transition, tc)
{

	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(exec_transition, tc)
{

	exec_transition(tc, "multilabel", MNT "/run.sh");
}
ATF_TC_CLEANUP(exec_transition, tc)
{

	cleanup_mounts();
}

static int
exec_true_child(void *arg __unused)
{

	execl("/usr/bin/true", "true", (char *)NULL);
	return (127);
}

/* An exec in the domain of the process is no transition, also for SID 0. */
ATF_TC_WITH_CLEANUP(exec_same_domain);
ATF_TC_HEAD(exec_same_domain, tc)
{

	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(exec_same_domain, tc)
{
	struct snl_state ss;
	uint16_t family;
	int jid;

	require_module();
	load_policy(tc);
	ATF_REQUIRE(avc_join(&ss, &family));
	jid = make_jail("1");
	ATF_REQUIRE_INTEQ(0, in_jail(jid, false, exec_true_child, NULL));
	jail_remove(jid);
	ATF_CHECK(!avc_has(&ss, family, "{ transition }", "tclass=process"));
	snl_free(&ss);
}
ATF_TC_CLEANUP(exec_same_domain, tc)
{

	cleanup_mounts();
}

/* A dynamic ELF image, with no interpreter script. */
ATF_TC_WITH_CLEANUP(exec_transition_elf);
ATF_TC_HEAD(exec_transition_elf, tc)
{

	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(exec_transition_elf, tc)
{

	exec_transition(tc, "multilabel", MNT "/getpmac");
}
ATF_TC_CLEANUP(exec_transition_elf, tc)
{

	cleanup_mounts();
}

/* The kernel skips a transition on nosuid unless the policy decides. */
ATF_TC_WITH_CLEANUP(exec_transition_nosuid);
ATF_TC_HEAD(exec_transition_nosuid, tc)
{

	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(exec_transition_nosuid, tc)
{

	exec_transition(tc, "multilabel,nosuid", MNT "/run.sh");
}
ATF_TC_CLEANUP(exec_transition_nosuid, tc)
{

	cleanup_mounts();
}

/* nullfs shows and sets the label of the lower file. */
ATF_TC_WITH_CLEANUP(exec_transition_nullfs);
ATF_TC_HEAD(exec_transition_nullfs, tc)
{

	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(exec_transition_nullfs, tc)
{
	int fd;

	exec_transition(tc, "multilabel", MNT2 "/run.sh");
	ATF_REQUIRE_EQ(0, set_label(MNT2 "/run.sh", CTX("test_valid_t")));
	ATF_REQUIRE_STREQ("sebsd/" CTX("test_valid_t"),
	    label_of(MNT "/run.sh", -1));
	ATF_REQUIRE_STREQ("sebsd/" CTX("test_valid_t"),
	    label_of(MNT2 "/run.sh", -1));

	/* A relabel through the lower path shows at once through nullfs. */
	ATF_REQUIRE((fd = open(MNT2 "/run.sh", O_RDONLY)) >= 0);
	ATF_REQUIRE_EQ(0, set_label(MNT "/run.sh",
	    CTX("test_different_valid_t")));
	ATF_REQUIRE_STREQ("sebsd/" CTX("test_different_valid_t"),
	    label_of(NULL, fd));
	ATF_REQUIRE_STREQ("sebsd/" CTX("test_different_valid_t"),
	    label_of(MNT2 "/run.sh", -1));
	close(fd);
}
ATF_TC_CLEANUP(exec_transition_nullfs, tc)
{

	cleanup_mounts();
}

static int
peer_child(void *arg __unused)
{
	char want[SEBSD_CONTEXT_MAX + 8];
	struct sockaddr_un sun;
	socklen_t len;
	mac_t label;
	char *text;
	int fd, sv[2];

	if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0)
		return (1);
	strlcpy(want, label_of(NULL, sv[0]), sizeof(want));
	if (strcmp(want, "sebsd/" CTX("kernel_t")) != 0)
		return (2);
	if (mac_prepare(&label, "sebsd") != 0)
		return (3);
	len = sizeof(*label);
	if (getsockopt(sv[1], SOL_SOCKET, SO_PEERLABEL, label, &len) != 0)
		return (4);
	if (mac_to_text(label, &text) != 0 || strcmp(text, want) != 0)
		return (5);
	free(text);
	mac_free(label);

	/* A datagram connect calls the sendto check of the receiver. */
	if ((fd = socket(AF_UNIX, SOCK_DGRAM, 0)) < 0)
		return (6);
	memset(&sun, 0, sizeof(sun));
	sun.sun_family = AF_UNIX;
	strlcpy(sun.sun_path, MNT "/dgram", sizeof(sun.sun_path));
	if (bind(fd, (struct sockaddr *)&sun, SUN_LEN(&sun)) != 0)
		return (7);
	if ((sv[0] = socket(AF_UNIX, SOCK_DGRAM, 0)) < 0 ||
	    connect(sv[0], (struct sockaddr *)&sun, SUN_LEN(&sun)) != 0)
		return (8);
	return (0);
}

/* unix(4) peer labels and checks, and the denial records. */
ATF_TC_WITH_CLEANUP(unix_peer);
ATF_TC_HEAD(unix_peer, tc)
{

	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(unix_peer, tc)
{
	struct snl_state ss;
	uint16_t family;
	int jid;

	require_module();
	load_policy(tc);
	mount_tmpfs("multilabel");
	ATF_REQUIRE(avc_join(&ss, &family));
	jid = make_jail("1");
	ATF_REQUIRE_INTEQ(0, in_jail(jid, false, peer_child, NULL));
	jail_remove(jid);
	/* The policy has no unix_dgram_socket class: denied, permissive. */
	ATF_REQUIRE(avc_has(&ss, family, "tclass=unix_dgram_socket",
	    "{ sendto }"));
	snl_free(&ss);
}
ATF_TC_CLEANUP(unix_peer, tc)
{

	cleanup_mounts();
}

/*
 * A subject in the audit group with no capability2 audit_read: in
 * enforcing mode the group send refuses it at each record, and that
 * refusal must not make a record of its own.
 */
ATF_TC_WITH_CLEANUP(audit_listener);
ATF_TC_HEAD(audit_listener, tc)
{

	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(audit_listener, tc)
{
	struct snl_state js, ss;
	u_long d0, d1;
	size_t len;
	uint16_t family;
	int jid, ready[2], status;
	pid_t listener, pid;
	char c;

	require_module();
	load_policy(tc);
	ATF_REQUIRE(avc_join(&ss, &family));
	jid = make_jail("1");
	ATF_REQUIRE(pipe(ready) == 0);
	ATF_REQUIRE((listener = fork()) >= 0);
	if (listener == 0) {
		if (jail_attach(jid) != 0 || !avc_join(&js, NULL))
			_exit(1);
		(void)write(ready[1], "l", 1);
		for (;;)
			pause();
	}
	ATF_REQUIRE(read(ready[0], &c, 1) == 1);
	len = sizeof(d0);
	ATF_REQUIRE(sysctlbyname("security.mac.sebsd.audit_dropped", &d0, &len,
	    NULL, 0) == 0);
	set_enforce(1);
	ATF_REQUIRE((pid = fork()) >= 0);
	if (pid == 0) {
		if (jail_attach(jid) != 0)
			_exit(1);
		_exit(setcon(CTX("test_kill_target_t")) == EACCES ? 0 : 2);
	}
	ATF_REQUIRE(waitpid(pid, &status, 0) == pid);
	ATF_REQUIRE(avc_has(&ss, family, "{ dyntransition }",
	    "test_kill_target_t"));
	ATF_CHECK(!avc_has(&ss, family, "{ audit_read }", "capability2"));
	set_enforce(0);
	len = sizeof(d1);
	ATF_REQUIRE(sysctlbyname("security.mac.sebsd.audit_dropped", &d1, &len,
	    NULL, 0) == 0);
	kill(listener, SIGKILL);
	waitpid(listener, NULL, 0);
	jail_remove(jid);
	snl_free(&ss);
	ATF_REQUIRE(WIFEXITED(status));
	ATF_REQUIRE_INTEQ(0, WEXITSTATUS(status));
	ATF_REQUIRE_EQ(d0, d1);
}
ATF_TC_CLEANUP(audit_listener, tc)
{

	cleanup_mounts();
}

/*
 * unix(4) peers in the AOSP domains: shell may not connect to the sockets
 * of untrusted_app or send to them.  The socket files have a type that
 * shell may write.
 */
#define	SOCK	MNT "/s"
#define	DGRAM	MNT "/d"

struct peer_arg {
	int	sfd;		/* the stream socket */
	int	dfd;		/* the datagram socket */
	int	p[2];		/* a pipe to send */
};

static void
sun_of(struct sockaddr_un *sun, const char *path)
{

	memset(sun, 0, sizeof(*sun));
	sun->sun_family = AF_UNIX;
	strlcpy(sun->sun_path, path, sizeof(sun->sun_path));
}

static int
peer_bind(int type, const char *path)
{
	struct sockaddr_un sun;
	int fd;

	sun_of(&sun, path);
	if ((fd = socket(AF_UNIX, type, 0)) < 0)
		return (-1);
	if (bind(fd, (struct sockaddr *)&sun, SUN_LEN(&sun)) != 0 ||
	    (type == SOCK_STREAM && listen(fd, 1) != 0) ||
	    fcntl(fd, F_SETFL, O_NONBLOCK) != 0) {
		close(fd);
		return (-1);
	}
	return (fd);
}

static int
listener_setup(void *arg)
{
	struct peer_arg *a;

	a = arg;
	a->sfd = peer_bind(SOCK_STREAM, SOCK);
	a->dfd = peer_bind(SOCK_DGRAM, DGRAM);
	return (a->sfd < 0 || a->dfd < 0);
}

/* The refused peers left nothing in the queues of the listener. */
static int
listener_empty(void *arg)
{
	struct peer_arg *a;
	char c;

	a = arg;
	if (accept(a->sfd, NULL, NULL) >= 0 || errno != EAGAIN)
		return (1);
	if (recv(a->dfd, &c, 1, 0) >= 0 || errno != EAGAIN)
		return (2);
	return (0);
}

static int
listener_idle(void *arg __unused)
{

	return (0);
}

static int
sender_setup(void *arg)
{
	struct sockaddr_un sun;
	struct peer_arg *a;

	a = arg;
	sun_of(&sun, DGRAM);
	if ((a->dfd = socket(AF_UNIX, SOCK_DGRAM, 0)) < 0 ||
	    connect(a->dfd, (struct sockaddr *)&sun, SUN_LEN(&sun)) != 0)
		return (1);
	return (pipe(a->p) != 0);
}

static int
sender_refused(void *arg)
{
	char cbuf[CMSG_SPACE(sizeof(int))];
	struct sockaddr_un sun;
	struct peer_arg *a;
	struct cmsghdr *cm;
	struct msghdr msg;
	struct iovec iov;
	int fd;
	char c;

	a = arg;
	sun_of(&sun, SOCK);
	if ((fd = socket(AF_UNIX, SOCK_STREAM, 0)) < 0)
		return (1);
	if (connect(fd, (struct sockaddr *)&sun, SUN_LEN(&sun)) == 0 ||
	    errno != EACCES)
		return (2);
	close(fd);

	sun_of(&sun, DGRAM);
	c = 'x';
	if ((fd = socket(AF_UNIX, SOCK_DGRAM, 0)) < 0)
		return (3);
	if (sendto(fd, &c, 1, 0, (struct sockaddr *)&sun, SUN_LEN(&sun)) >= 0 ||
	    errno != EACCES)
		return (4);
	if (send(a->dfd, &c, 1, 0) >= 0 || errno != EACCES)
		return (5);

	/* The kernel releases the descriptor of a refused send. */
	iov.iov_base = &c;
	iov.iov_len = 1;
	memset(&msg, 0, sizeof(msg));
	msg.msg_iov = &iov;
	msg.msg_iovlen = 1;
	msg.msg_control = cbuf;
	msg.msg_controllen = sizeof(cbuf);
	cm = CMSG_FIRSTHDR(&msg);
	cm->cmsg_level = SOL_SOCKET;
	cm->cmsg_type = SCM_RIGHTS;
	cm->cmsg_len = CMSG_LEN(sizeof(int));
	memcpy(CMSG_DATA(cm), &a->p[1], sizeof(int));
	if (sendmsg(a->dfd, &msg, 0) >= 0 || errno != EACCES)
		return (6);
	close(a->p[1]);
	if (fcntl(a->p[0], F_SETFL, O_NONBLOCK) != 0 ||
	    read(a->p[0], &c, 1) != 0)
		return (7);
	return (0);
}

static void
peer_listen(int jid, struct peer_arg *a, int (*fn)(void *), pid_t *pidp)
{

	mount_tmpfs("multilabel");
	*pidp = start_child(jid, DOMAIN("untrusted_app"), listener_setup, fn,
	    a);
	ATF_REQUIRE_EQ(0, set_label(SOCK, CTX("shell_test_data_file")));
	ATF_REQUIRE_EQ(0, set_label(DGRAM, CTX("shell_test_data_file")));
}

ATF_TC_WITH_CLEANUP(unix_refused);
ATF_TC_HEAD(unix_refused, tc)
{

	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(unix_refused, tc)
{
	struct peer_arg a;
	pid_t listener, sender;
	int jid, lv, sv;

	load_aosp(tc);
	jid = make_jail("1");
	peer_listen(jid, &a, listener_empty, &listener);
	sender = start_child(jid, DOMAIN("shell"), sender_setup,
	    sender_refused, &a);
	set_enforce(1);
	sv = finish_child(sender);
	lv = finish_child(listener);
	set_enforce(0);
	jail_remove(jid);
	ATF_REQUIRE_INTEQ(0, sv);
	ATF_REQUIRE_INTEQ(0, lv);
}
ATF_TC_CLEANUP(unix_refused, tc)
{

	cleanup_mounts();
}

static int
connect_stream(void *arg __unused)
{
	struct sockaddr_un sun;
	int fd;

	sun_of(&sun, SOCK);
	if ((fd = socket(AF_UNIX, SOCK_STREAM, 0)) < 0 ||
	    connect(fd, (struct sockaddr *)&sun, SUN_LEN(&sun)) != 0)
		return (1);
	return (0);
}

static int
sendto_dgram(void *arg __unused)
{
	struct sockaddr_un sun;
	int fd;
	char c;

	sun_of(&sun, DGRAM);
	c = 'x';
	if ((fd = socket(AF_UNIX, SOCK_DGRAM, 0)) < 0 ||
	    sendto(fd, &c, 1, 0, (struct sockaddr *)&sun, SUN_LEN(&sun)) != 1)
		return (1);
	return (0);
}

/* Permissive mode: each refused operation succeeds and writes one record. */
ATF_TC_WITH_CLEANUP(unix_permissive);
ATF_TC_HEAD(unix_permissive, tc)
{

	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(unix_permissive, tc)
{
	char *recs[NREC];
	struct snl_state ss;
	struct peer_arg a;
	pid_t listener;
	uint16_t family;
	int jid, n;

	load_aosp(tc);
	ATF_REQUIRE(avc_join(&ss, &family));
	jid = make_jail("1");
	peer_listen(jid, &a, listener_idle, &listener);
	ATF_REQUIRE_INTEQ(0, in_domain(jid, DOMAIN("shell"), false, NULL,
	    connect_stream, NULL));
	n = avc_read(&ss, family, recs);
	ATF_CHECK_EQ(1, rec_count(recs, n, "{ connectto }",
	    "tcontext=" DOMAIN("untrusted_app")));
	ATF_REQUIRE_INTEQ(0, in_domain(jid, DOMAIN("shell"), false, NULL,
	    sendto_dgram, NULL));
	n = avc_read(&ss, family, recs);
	ATF_CHECK_EQ(1, rec_count(recs, n, "{ sendto }",
	    "tclass=unix_dgram_socket"));
	ATF_REQUIRE_INTEQ(0, finish_child(listener));
	jail_remove(jid);
	snl_free(&ss);
}
ATF_TC_CLEANUP(unix_permissive, tc)
{

	cleanup_mounts();
}

/*
 * Exec transitions in the AOSP domains.  The program reports its label,
 * issetugid() and its effective user ID in its exit status (see
 * sebsd_exec_helper.c); an exec error gives 100 plus the error.
 *	kernel to overlay_remounter: nosuid_transition, no noatsecure
 *	shell to runas: no nnp_transition or nosuid_transition, no noatsecure
 *	adbd to shell: noatsecure
 *	llkd may trace runas, shell may not
 */
#define	PROG	MNT "/prog"
#define	SETUGID	2
#define	SETEUID	4

struct prog_arg {
	const char	*label;		/* the domain after the exec */
	bool		nnp;		/* no-new-privileges */
	pid_t		pid;		/* the traced child */
	int		fd;		/* the program, for fexecve(2) */
};

static void
exec_prog(const atf_tc_t *tc, const char *opts, const char *type,
    bool setuid)
{
	char cmd[PATH_MAX + 64], ctx[128];

	mount_tmpfs(opts);
	snprintf(cmd, sizeof(cmd), "cp %s/sebsd_exec_helper " PROG,
	    atf_tc_get_config_var(tc, "srcdir"));
	ATF_REQUIRE_EQ(0, system(cmd));
	if (setuid) {
		ATF_REQUIRE(chown(PROG, 65534, 0) == 0);
		ATF_REQUIRE(chmod(PROG, 04755) == 0);
	}
	snprintf(ctx, sizeof(ctx), CTX("%s"), type);
	ATF_REQUIRE_EQ(0, set_label(PROG, ctx));
}

static int
nnp_setup(void *arg)
{
	struct prog_arg *e;
	int v;

	e = arg;
	v = PROC_NO_NEW_PRIVS_ENABLE;
	return (e->nnp && procctl(P_PID, getpid(), PROC_NO_NEW_PRIVS_CTL,
	    &v) != 0);
}

static int
exec_run(void *arg)
{
	struct prog_arg *e;

	e = arg;
	execl(PROG, PROG, e->label, (char *)NULL);
	return (100 + errno);
}

static int
exec_case(const atf_tc_t *tc, const char *opts, const char *from,
    const char *type, struct prog_arg *e, bool setuid, bool enforce)
{
	int jid, v;

	exec_prog(tc, opts, type, setuid);
	jid = make_jail("1");
	v = in_domain(jid, from, enforce, nnp_setup, exec_run, e);
	jail_remove(jid);
	(void)system("umount -f " MNT);
	return (v);
}

/*
 * The tracer forks a child in shell that asks to be traced.  It waits for
 * the child, so that both steps run before enforcing mode.
 */
static int
traced_setup(void *arg)
{
	struct prog_arg *e;
	int fds[2];
	bool ok;

	e = arg;
	if (pipe(fds) != 0 || (e->pid = fork()) < 0)
		return (1);
	if (e->pid == 0) {
		ok = setcon(DOMAIN("shell")) == 0 &&
		    ptrace(PT_TRACE_ME, 0, NULL, 0) == 0;
		if (write(fds[1], &ok, sizeof(ok)) != sizeof(ok) || !ok)
			_exit(99);
		go_wait();
		_exit(exec_run(e));
	}
	close(fds[1]);
	if (read(fds[0], &ok, sizeof(ok)) != sizeof(ok))
		ok = false;
	close(fds[0]);
	return (ok ? 0 : 1);
}

static int
traced_wait(void *arg)
{
	struct prog_arg *e;
	int status;

	e = arg;
	for (;;) {
		if (waitpid(e->pid, &status, 0) != e->pid)
			return (98);
		if (WIFEXITED(status))
			return (WEXITSTATUS(status));
		if (!WIFSTOPPED(status) ||
		    ptrace(PT_DETACH, e->pid, (caddr_t)1, 0) != 0)
			return (97);
	}
}

static int
traced_case(const atf_tc_t *tc, const char *tracer, bool setuid)
{
	struct prog_arg e = { .label = DOMAIN("runas") };
	pid_t pid;
	int jid, v;

	exec_prog(tc, "multilabel", "runas_exec", setuid);
	go_init();
	jid = make_jail("1");
	pid = start_child(jid, tracer, traced_setup, traced_wait, &e);
	set_enforce(1);
	*go = 1;
	v = finish_child(pid);
	set_enforce(0);
	jail_remove(jid);
	(void)system("umount -f " MNT);
	return (v);
}

/* nosuid: the policy decides with nosuid_transition (enforcing mode). */
ATF_TC_WITH_CLEANUP(exec_policy_nosuid);
ATF_TC_HEAD(exec_policy_nosuid, tc)
{

	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(exec_policy_nosuid, tc)
{
	struct prog_arg e = { .label = DOMAIN("overlay_remounter") };

	load_aosp(tc);
	ATF_CHECK_EQ(SETUGID, exec_case(tc, "multilabel,nosuid", NULL,
	    "overlay_remounter_exec", &e, false, true));
	e.label = DOMAIN("runas");
	ATF_CHECK_EQ(100 + EACCES, exec_case(tc, "multilabel,nosuid",
	    DOMAIN("shell"), "runas_exec", &e, false, true));
}
ATF_TC_CLEANUP(exec_policy_nosuid, tc)
{

	cleanup_mounts();
}

/* No-new-privileges without nnp_transition or a bound refuses. */
ATF_TC_WITH_CLEANUP(exec_policy_nnp);
ATF_TC_HEAD(exec_policy_nnp, tc)
{

	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(exec_policy_nnp, tc)
{
	struct prog_arg e = { .label = DOMAIN("runas"), .nnp = true };

	load_aosp(tc);
	ATF_CHECK_EQ(100 + EACCES, exec_case(tc, "multilabel",
	    DOMAIN("shell"), "runas_exec", &e, false, true));
	e.nnp = false;
	ATF_CHECK_EQ(SETUGID, exec_case(tc, "multilabel", DOMAIN("shell"),
	    "runas_exec", &e, false, true));
}
ATF_TC_CLEANUP(exec_policy_nnp, tc)
{

	cleanup_mounts();
}

/* A traced exec into a new domain needs process ptrace of the tracer. */
ATF_TC_WITH_CLEANUP(exec_policy_traced);
ATF_TC_HEAD(exec_policy_traced, tc)
{

	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(exec_policy_traced, tc)
{

	load_aosp(tc);
	ATF_CHECK_EQ(SETUGID, traced_case(tc, DOMAIN("llkd"), false));
	ATF_CHECK_EQ(100 + EPERM, traced_case(tc, DOMAIN("shell"), false));
}
ATF_TC_CLEANUP(exec_policy_traced, tc)
{

	cleanup_mounts();
}

/* noatsecure decides secure mode when the IDs do not change. */
ATF_TC_WITH_CLEANUP(exec_policy_secure);
ATF_TC_HEAD(exec_policy_secure, tc)
{

	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(exec_policy_secure, tc)
{
	struct prog_arg e = { .label = DOMAIN("shell") };

	load_aosp(tc);
	ATF_CHECK_EQ(0, exec_case(tc, "multilabel", DOMAIN("adbd"),
	    "shell_exec", &e, false, true));
}
ATF_TC_CLEANUP(exec_policy_secure, tc)
{

	cleanup_mounts();
}

/*
 * A transition where the kernel skips set-id never applies the set-user-ID
 * bit.  The program belongs to user 65534 and has mode 4755.
 */
ATF_TC_WITH_CLEANUP(exec_policy_setuid);
ATF_TC_HEAD(exec_policy_setuid, tc)
{

	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(exec_policy_setuid, tc)
{
	struct prog_arg e = { .label = DOMAIN("overlay_remounter") };

	load_aosp(tc);
	ATF_CHECK_EQ(SETUGID | SETEUID, exec_case(tc, "multilabel", NULL,
	    "overlay_remounter_exec", &e, true, true));
	ATF_CHECK_EQ(SETUGID, exec_case(tc, "multilabel,nosuid", NULL,
	    "overlay_remounter_exec", &e, true, true));
	ATF_CHECK_EQ(SETUGID, traced_case(tc, DOMAIN("llkd"), true));
	/*
	 * No AOSP domain has nnp_transition, so permissive mode decides; it
	 * also allows noatsecure.
	 */
	e.label = DOMAIN("runas");
	e.nnp = true;
	ATF_CHECK_EQ(0, exec_case(tc, "multilabel", DOMAIN("shell"),
	    "runas_exec", &e, true, false));
}
ATF_TC_CLEANUP(exec_policy_setuid, tc)
{

	cleanup_mounts();
}

static int
open_prog(void *arg)
{
	struct prog_arg *e;

	e = arg;
	e->fd = open(PROG, O_RDONLY | O_EXEC);
	return (e->fd < 0);
}

/* The program reports no label in capability mode; check the rest. */
static int
fexec_capmode(void *arg)
{
	char *argv[] = { __DECONST(char *, PROG), NULL, NULL };
	char *envp[] = { NULL };
	struct prog_arg *e;

	e = arg;
	argv[1] = __DECONST(char *, e->label);
	if (cap_enter() != 0)
		return (99);
	fexecve(e->fd, argv, envp);
	return (100 + errno);
}

/*
 * Capability mode keeps the rule of the kernel: no transition.  The program
 * then runs in the old domain, if the policy lets that domain execute it
 * without a transition.
 */
ATF_TC_WITH_CLEANUP(exec_policy_capmode);
ATF_TC_HEAD(exec_policy_capmode, tc)
{

	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(exec_policy_capmode, tc)
{
	struct prog_arg e = { .label = DOMAIN("kernel") };
	int jid, v;

	load_aosp(tc);
	exec_prog(tc, "multilabel", "overlay_remounter_exec", false);
	jid = make_jail("1");
	v = in_domain(jid, NULL, true, open_prog, fexec_capmode, &e);
	jail_remove(jid);
	if (v != 100 + EACCES) {
		ATF_CHECK(v < 100);
		ATF_CHECK_EQ(0, v & (SETUGID | SETEUID));
	}
}
ATF_TC_CLEANUP(exec_policy_capmode, tc)
{

	cleanup_mounts();
}

/*
 * The file hooks in the AOSP domains.  Each object has the type
 * shell_test_data_file: shell may use it, except link, and untrusted_app
 * may not.  Both may read the attributes of the tmpfs file system.
 */
#define	TREE	MNT "/t"

enum {
	OP_OPEN_READ, OP_OPEN_WRITE, OP_OPEN_APPEND, OP_ACCESS, OP_STAT,
	OP_CHMOD, OP_CHOWN, OP_UTIMES, OP_CHFLAGS, OP_GETEXTATTR,
	OP_SETEXTATTR, OP_LISTEXTATTR, OP_MMAP, OP_READDIR, OP_CREATE,
	OP_MKDIR, OP_UNLINK, OP_RMDIR, OP_RENAME, OP_LINK, OP_SYMLINK,
	OP_STATFS, OP_TRUNCATE, OP_CHDIR, OP_NUM
};

struct hook_arg {
	int	*res;		/* shared with the parent: errno of each op */
	int	fd;		/* TREE "/f", read and write */
	int	dfd;		/* TREE */
};

static int
hook_setup(void *arg)
{
	struct hook_arg *h;

	h = arg;
	return ((h->fd = open(TREE "/f", O_RDWR)) < 0 ||
	    (h->dfd = open(TREE, O_RDONLY | O_DIRECTORY)) < 0);
}

static int
open_close(const char *path, int flags)
{
	int fd;

	if ((fd = open(path, flags, 0644)) < 0)
		return (-1);
	close(fd);
	return (0);
}

static int
hook_op(struct hook_arg *h, int op)
{
	struct statfs sfs;
	struct stat sb;
	char buf[4096];
	off_t base;
	void *p;

	switch (op) {
	case OP_OPEN_READ:
		return (open_close(TREE "/f", O_RDONLY));
	case OP_OPEN_WRITE:
		return (open_close(TREE "/f", O_WRONLY));
	case OP_OPEN_APPEND:
		return (open_close(TREE "/f", O_WRONLY | O_APPEND));
	case OP_CREATE:
		return (open_close(TREE "/c", O_WRONLY | O_CREAT));
	case OP_ACCESS:
		return (access(TREE "/f", R_OK | W_OK));
	case OP_STAT:
		return (stat(TREE "/f", &sb));
	case OP_CHMOD:
		return (chmod(TREE "/f", 0644));
	case OP_CHOWN:
		return (chown(TREE "/f", 0, 0));
	case OP_UTIMES:
		return (utimes(TREE "/f", NULL));
	case OP_CHFLAGS:
		return (chflags(TREE "/f", 0));
	case OP_GETEXTATTR:
		return (extattr_get_file(TREE "/f", EXTATTR_NAMESPACE_USER,
		    "x", NULL, 0) < 0 ? -1 : 0);
	case OP_SETEXTATTR:
		return (extattr_set_file(TREE "/f", EXTATTR_NAMESPACE_USER,
		    "x", "1", 1) < 0 ? -1 : 0);
	case OP_LISTEXTATTR:
		return (extattr_list_file(TREE "/f", EXTATTR_NAMESPACE_USER,
		    NULL, 0) < 0 ? -1 : 0);
	case OP_MMAP:
		p = mmap(NULL, getpagesize(), PROT_READ, MAP_SHARED, h->fd, 0);
		return (p == MAP_FAILED ? -1 : 0);
	case OP_READDIR:
		base = 0;
		return (getdirentries(h->dfd, buf, sizeof(buf), &base) < 0 ?
		    -1 : 0);
	case OP_MKDIR:
		return (mkdir(TREE "/nd", 0755));
	case OP_UNLINK:
		return (unlink(TREE "/u"));
	case OP_RMDIR:
		return (rmdir(TREE "/rd"));
	case OP_RENAME:
		return (rename(TREE "/r1", TREE "/r2"));
	case OP_LINK:
		return (link(TREE "/f", TREE "/l"));
	case OP_SYMLINK:
		return (symlink("f", TREE "/sl"));
	case OP_STATFS:
		return (statfs(MNT, &sfs));
	case OP_TRUNCATE:
		return (truncate(TREE "/f", 0));
	default:
		return (chdir(TREE "/d"));
	}
}

static int
hook_run(void *arg)
{
	struct hook_arg *h;
	int op;

	h = arg;
	for (op = 0; op < OP_NUM; op++)
		h->res[op] = hook_op(h, op) == 0 ? 0 : errno;
	return (0);
}

/* Run the operations in domain ctx on a new tree. */
static void
hook_case(int jid, const char *ctx, bool enforce, struct hook_arg *h)
{

	(void)system("rm -rf " TREE);
	ATF_REQUIRE_EQ(0, system("mkdir " TREE " " TREE "/d " TREE "/rd && "
	    "echo x > " TREE "/f && touch " TREE "/u " TREE "/r1 && "
	    "setfmac sebsd/" CTX("shell_test_data_file") " " TREE " " TREE
	    "/d " TREE "/rd " TREE "/f " TREE "/u " TREE "/r1"));
	memset(h->res, 0xff, OP_NUM * sizeof(int));
	ATF_REQUIRE_INTEQ(0, in_domain(jid, ctx, enforce, hook_setup,
	    hook_run, h));
}

ATF_TC_WITH_CLEANUP(file_hooks);
ATF_TC_HEAD(file_hooks, tc)
{

	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(file_hooks, tc)
{
	char *recs[NREC];
	struct snl_state ss;
	struct hook_arg h;
	uint16_t family;
	int jid, n, op;

	load_aosp(tc);
	mount_tmpfs("multilabel");
	h.res = mmap(NULL, getpagesize(), PROT_READ | PROT_WRITE,
	    MAP_SHARED | MAP_ANON, -1, 0);
	ATF_REQUIRE(h.res != MAP_FAILED);
	ATF_REQUIRE(avc_join(&ss, &family));
	jid = make_jail("1");

	/* Permissive mode: each operation succeeds; the denials are written. */
	hook_case(jid, DOMAIN("untrusted_app"), false, &h);
	for (op = 0; op < OP_NUM; op++)
		ATF_CHECK_MSG(h.res[op] != EACCES, "permissive op %d", op);
	n = avc_read(&ss, family, recs);
	ATF_CHECK(rec_count(recs, n, " open ", "tclass=file") > 0);
	ATF_CHECK(rec_count(recs, n, " add_name ", "tclass=dir") > 0);
	ATF_CHECK(rec_count(recs, n, " unlink ", "tclass=file") > 0);

	/* Enforcing mode refuses them, also after the permissive grants. */
	hook_case(jid, DOMAIN("untrusted_app"), true, &h);
	for (op = 0; op < OP_NUM; op++)
		ATF_CHECK_MSG((h.res[op] == EACCES) == (op != OP_STATFS),
		    "untrusted_app op %d: %d", op, h.res[op]);

	hook_case(jid, DOMAIN("shell"), true, &h);
	for (op = 0; op < OP_NUM; op++)
		ATF_CHECK_MSG((h.res[op] == EACCES) == (op == OP_LINK),
		    "shell op %d: %d", op, h.res[op]);
	jail_remove(jid);
	snl_free(&ss);
}
ATF_TC_CLEANUP(file_hooks, tc)
{

	cleanup_mounts();
}

/*
 * Privileges: shell has no capability, so in permissive mode each mapped
 * privilege that the jail allows writes one record.  A privilege that the
 * jail refuses writes none.
 */
static int
priv_run(void *arg __unused)
{
	struct rlimit rl;
	gid_t gid;
	pid_t pid;
	int fd;

	if (chown(MNT "/own", 65534, -1) != 0 ||
	    (fd = open(MNT "/none", O_RDONLY)) < 0)
		return (1);
	close(fd);
	if ((fd = open(MNT "/none", O_WRONLY)) < 0)
		return (2);
	close(fd);
	if (chmod(MNT "/none", 0) != 0)
		return (3);
	if ((pid = fork()) == 0) {
		if (setuid(65534) == 0)
			pause();
		_exit(1);
	}
	usleep(100000);
	if (pid < 0 || kill(pid, 0) != 0 || kill(pid, SIGKILL) != 0)
		return (4);
	(void)waitpid(pid, NULL, 0);
	if (getrlimit(RLIMIT_NOFILE, &rl) != 0)
		return (5);
	rl.rlim_max++;
	if (setrlimit(RLIMIT_NOFILE, &rl) != 0 || chroot("/") != 0)
		return (6);
	/* The jail refuses these; no record. */
	(void)setpriority(PRIO_PROCESS, 0, -1);
	(void)mknod(MNT "/dev", S_IFCHR | 0600, 0);
	(void)kldload("sebsd_no_such_module");
	gid = 0;
	if (setgroups(1, &gid) != 0 || setuid(65534) != 0)
		return (7);
	return (0);
}

/* A user who is not root reaches no capability check. */
static int
priv_user_run(void *arg __unused)
{
	char buf[64];

	if (setuid(10000) != 0)
		return (1);
	(void)mlock(buf, sizeof(buf));
	return (open(MNT "/none", O_RDONLY) < 0 && errno == EACCES ? 0 : 2);
}

ATF_TC_WITH_CLEANUP(privileges);
ATF_TC_HEAD(privileges, tc)
{

	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(privileges, tc)
{
	static const char *const yes[] = { "chown", "dac_read_search",
	    "dac_override", "fowner", "kill", "sys_resource", "sys_chroot",
	    "setgid", "setuid" };
	static const char *const no[] = { "sys_nice", "mknod", "sys_module" };
	char *recs[NREC], perm[32];
	struct snl_state ss;
	uint16_t family;
	size_t i;
	int jid, n;

	load_aosp(tc);
	mount_tmpfs("multilabel");
	ATF_REQUIRE_EQ(0, system("touch " MNT "/own " MNT "/none && "
	    "chown 65534 " MNT "/none && chmod 0 " MNT "/none"));
	ATF_REQUIRE(avc_join(&ss, &family));
	jid = make_jail("1");
	ATF_REQUIRE_INTEQ(0, in_domain(jid, DOMAIN("shell"), false, NULL,
	    priv_run, NULL));
	ATF_REQUIRE_INTEQ(0, in_domain(jid, DOMAIN("untrusted_app"), false,
	    NULL, priv_user_run, NULL));
	jail_remove(jid);
	n = avc_read(&ss, family, recs);
	for (i = 0; i < nitems(yes); i++) {
		snprintf(perm, sizeof(perm), "{ %s }", yes[i]);
		ATF_CHECK_MSG(rec_count(recs, n, perm,
		    "scontext=" DOMAIN("shell")) == 1, "records of %s", yes[i]);
	}
	for (i = 0; i < nitems(no); i++) {
		snprintf(perm, sizeof(perm), "{ %s }", no[i]);
		ATF_CHECK_MSG(rec_count(recs, n, perm, "tclass=capability") ==
		    0, "a record of %s", no[i]);
	}
	ATF_CHECK(rec_count(recs, n, "{ dac_read_search }",
	    "scontext=" DOMAIN("untrusted_app")) == 0);
	snl_free(&ss);
}
ATF_TC_CLEANUP(privileges, tc)
{

	cleanup_mounts();
}

/*
 * Capabilities.  The policy has no capability class, so it denies all of
 * them, and with the bit 0x4 it allows them.
 */
enum {
	PC_SETCRED_UID, PC_SETCRED_GID, PC_SETCRED_BOTH, PC_FCHROOT,
	PC_SYSFLAGS, PC_STICKY, PC_JAIL, PC_PRIVSETS, PC_NUM
};

/* The capabilities of each operation. */
static const char *const cap_perms[PC_NUM] = {
	[PC_SETCRED_UID] = " setuid ",
	[PC_SETCRED_GID] = " setgid ",
	[PC_SETCRED_BOTH] = " setgid setuid ",
	[PC_FCHROOT] = " sys_chroot ",
	[PC_SYSFLAGS] = " linux_immutable ",
	[PC_STICKY] = " fowner ",
	[PC_JAIL] = " sys_admin ",
	[PC_PRIVSETS] = " setuid ",
};

static const char *const cap_names[] = { " setuid ", " setgid ",
    " sys_chroot ", " linux_immutable ", " fowner ", " sys_admin " };

static int cap_fd;

/* A user who is not root, with CAP_SETUID from mac_privsets(4). */
static int
cap_setup_privsets(void)
{
	struct privsets_args pa;

	memset(&pa, 0, sizeof(pa));
	pa.pa_sets.ps_securebits = PRIVSETS_SECBIT_KEEP_CAPS;
	if (mac_syscall(MAC_PRIVSETS_NAME, PRIVSETS_SECUREBITS, &pa) != 0 ||
	    setresuid(10000, 10000, 10000) != 0)
		return (1);
	memset(&pa, 0, sizeof(pa));
	pa.pa_sets.ps_effective = pa.pa_sets.ps_permitted =
	    PRIVSETS_CAP_BIT(7);
	return (mac_syscall(MAC_PRIVSETS_NAME, PRIVSETS_SET, &pa));
}

static int
cap_setup(void *arg)
{

	switch (*(int *)arg) {
	case PC_FCHROOT:
		cap_fd = open("/", O_RDONLY | O_DIRECTORY);
		return (cap_fd < 0);
	case PC_SYSFLAGS:
	case PC_STICKY:
		cap_fd = open(MNT "/f", O_RDWR);
		return (cap_fd < 0);
	case PC_PRIVSETS:
		return (cap_setup_privsets());
	}
	return (0);
}

static int
cap_run(void *arg)
{
	struct setcred wc = SETCRED_INITIALIZER;
	int error;

	wc.sc_uid = 10000;
	wc.sc_gid = 10000;
	error = 0;
	switch (*(int *)arg) {
	case PC_SETCRED_UID:
		error = setcred(SETCREDF_UID, &wc, sizeof(wc));
		break;
	case PC_SETCRED_GID:
		error = setcred(SETCREDF_GID, &wc, sizeof(wc));
		break;
	case PC_SETCRED_BOTH:
		error = setcred(SETCREDF_UID | SETCREDF_GID, &wc, sizeof(wc));
		break;
	case PC_FCHROOT:
		error = fchroot(cap_fd);
		break;
	case PC_SYSFLAGS:
		error = fchflags(cap_fd, SF_ARCHIVED);
		break;
	case PC_STICKY:
		error = fchmod(cap_fd, S_ISVTX | 0644);
		break;
	case PC_JAIL:
		error = jail_setv(JAIL_CREATE, "name", "c", "path", "/",
		    "persist", "true", NULL) < 0 ? -1 : 0;
		break;
	case PC_PRIVSETS:
		error = setuid(10001);
		break;
	}
	return (error == 0 ? 0 : errno);
}

/* A user who is not root and has no capability. */
static int
cap_user_setup(void *arg __unused)
{

	return (setuid(10000));
}

static int
cap_user_run(void *arg __unused)
{

	if (open(MNT "/f", O_WRONLY) != -1 || errno != EACCES)
		return (1);
	return (setuid(0) == -1 && errno == EPERM ? 0 : 2);
}

ATF_TC_WITH_CLEANUP(capabilities);
ATF_TC_HEAD(capabilities, tc)
{

	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "require.kmods", "mac_privsets");
}
ATF_TC_BODY(capabilities, tc)
{
	char *recs[NREC];
	struct snl_state ss;
	size_t i;
	pid_t pid;
	uint16_t family;
	int found, jid, n, needed, op;

	require_module();
	load_policy(tc);
	mount_tmpfs("multilabel");
	ATF_REQUIRE_EQ(0, system("touch " MNT "/f"));
	ATF_REQUIRE_EQ(0, set_label(MNT "/f", CTX("test_kill_target_t")));
	jid = make_jail("1");
	ATF_REQUIRE_MSG(jail_setv(JAIL_UPDATE, "name", "sebsd_test",
	    "allow.chflags", "true", NULL) == jid, "%s", jail_errmsg);

	for (op = 0; op < PC_NUM; op++) {
		/* The load clears the grants of the setup. */
		pid = start_child(jid, CTX("test_valid_t"), cap_setup,
		    cap_run, &op);
		load_policy(tc);
		ATF_REQUIRE(avc_join(&ss, &family));
		ATF_CHECK_INTEQ_MSG(0, finish_child(pid), "permissive op %d",
		    op);
		n = avc_read(&ss, family, recs);
		for (i = 0; i < nitems(cap_names); i++) {
			needed = strstr(cap_perms[op], cap_names[i]) != NULL;
			found = rec_count(recs, n, cap_names[i],
			    "tclass=capability");
			ATF_CHECK_MSG(found == needed, "op %d:%srecords: %d",
			    op, cap_names[i], found);
		}
		snl_free(&ss);
		(void)system("jail -r sebsd_test.c 2>/dev/null");
		ATF_REQUIRE(chflags(MNT "/f", 0) == 0);

		/* The check of the file comes before the capability. */
		ATF_CHECK_INTEQ_MSG(op == PC_SYSFLAGS || op == PC_STICKY ?
		    EACCES : EPERM,
		    in_domain(jid, CTX("test_valid_t"), true, cap_setup,
		    cap_run, &op), "enforcing op %d", op);

		load_changed(tc, 0x4, 0, false);
		if (op != PC_FCHROOT && op != PC_JAIL)
			ATF_CHECK_INTEQ_MSG(0, in_domain(jid,
			    CTX("test_valid_t"), true, cap_setup, cap_run,
			    &op), "enforcing op %d, allowed", op);
		ATF_REQUIRE(chflags(MNT "/f", 0) == 0);
		load_policy(tc);
	}

	/* This user gets the error and no record. */
	pid = start_child(jid, CTX("test_valid_t"), cap_user_setup,
	    cap_user_run, NULL);
	load_policy(tc);
	ATF_REQUIRE(avc_join(&ss, &family));
	ATF_CHECK_INTEQ(0, finish_child(pid));
	n = avc_read(&ss, family, recs);
	ATF_CHECK_INTEQ(0, rec_count(recs, n, "tclass=capability", "denied"));
	snl_free(&ss);
	jail_remove(jid);
}
ATF_TC_CLEANUP(capabilities, tc)
{

	cleanup_mounts();
}

/* mac_do(4) grants the privilege of setcred(2) to mdo(1). */
static int
mdo_setup(void *arg __unused)
{

	return (setuid(10000));
}

static int
mdo_run(void *arg __unused)
{

	execl("/usr/bin/mdo", "mdo", "-u", "root", "/usr/bin/true", NULL);
	return (99);
}

ATF_TC_WITH_CLEANUP(setcred_mdo);
ATF_TC_HEAD(setcred_mdo, tc)
{

	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "require.kmods", "mac_do");
	atf_tc_set_md_var(tc, "require.progs", "/usr/bin/mdo");
}
ATF_TC_BODY(setcred_mdo, tc)
{
	char *recs[NREC];
	struct snl_state ss;
	pid_t pid;
	uint16_t family;
	int jid, n;

	require_module();
	load_policy(tc);
	jid = make_jail("1");
	ATF_REQUIRE_MSG(jail_setv(JAIL_UPDATE, "name", "sebsd_test",
	    "mac.do.rules", "uid=10000>uid=0,gid=any,+gid=any", NULL) == jid,
	    "%s", jail_errmsg);
	pid = start_child(jid, CTX("test_valid_t"), mdo_setup, mdo_run, NULL);
	load_policy(tc);
	ATF_REQUIRE(avc_join(&ss, &family));
	ATF_CHECK_INTEQ(0, finish_child(pid));
	n = avc_read(&ss, family, recs);
	ATF_CHECK_INTEQ(1, rec_count(recs, n, " setuid ",
	    "tclass=capability"));
	snl_free(&ss);
	jail_remove(jid);
}
ATF_TC_CLEANUP(setcred_mdo, tc)
{

	cleanup_mounts();
}

/*
 * A pipe has the label of its creator, here a process outside the jail that
 * the policy does not let the domain read from.  A named pipe has the label
 * of its file, whoever opens it first.
 */
static int pipe_fds[2];

static int
fifo_setup(void *arg __unused)
{

	return ((cap_fd = open(MNT "/p", O_RDWR | O_NONBLOCK)) < 0);
}

static int
fifo_run(void *arg __unused)
{
	char c;

	if (read(pipe_fds[0], &c, 1) != -1 || errno != EACCES)
		return (1);
	if (read(cap_fd, &c, 1) != 1)
		return (2);
	return (write(cap_fd, &c, 1) == 1 ? 0 : 3);
}

ATF_TC_WITH_CLEANUP(named_pipe);
ATF_TC_HEAD(named_pipe, tc)
{

	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(named_pipe, tc)
{
	int fd, jid;

	require_module();
	load_policy(tc);
	mount_tmpfs("multilabel");
	ATF_REQUIRE(pipe(pipe_fds) == 0);
	ATF_REQUIRE(write(pipe_fds[1], "x", 1) == 1);
	ATF_REQUIRE(mkfifo(MNT "/p", 0600) == 0);
	ATF_REQUIRE((fd = open(MNT "/p", O_RDWR)) >= 0);
	ATF_REQUIRE(write(fd, "x", 1) == 1);
	jid = make_jail("1");
	ATF_CHECK_INTEQ(0, in_domain(jid, CTX("test_valid_t"), true,
	    fifo_setup, fifo_run, NULL));
	jail_remove(jid);
}
ATF_TC_CLEANUP(named_pipe, tc)
{

	cleanup_mounts();
}

static int
attr_errors_child(void *arg __unused)
{
	struct sebsd_attr_args a;
	char out[8];

	memset(&a, 0, sizeof(a));
	a.sa_attr = 99;
	if (mac_syscall("sebsd", SEBSD_GETATTR, &a) == 0 || errno != EINVAL)
		return (1);
	if (set_attr(SEBSD_ATTR_PREV, CTX("test_valid_t")) != EINVAL)
		return (2);
	if (set_attr(SEBSD_ATTR_EXEC, CTX("no_such_t")) != EINVAL)
		return (3);
	if (set_attr(SEBSD_ATTR_EXEC, CTX("test_valid_t")) != 0)
		return (4);
	a.sa_attr = SEBSD_ATTR_EXEC;
	a.sa_context.sb_ptr = (uintptr_t)out;
	a.sa_context.sb_len = sizeof(out);
	if (mac_syscall("sebsd", SEBSD_GETATTR, &a) == 0 || errno != ERANGE ||
	    a.sa_context.sb_len != sizeof(CTX("test_valid_t")))
		return (5);
	return (0);
}

/* The errors of the create query and the attribute commands. */
ATF_TC_WITH_CLEANUP(query_errors);
ATF_TC_HEAD(query_errors, tc)
{

	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(query_errors, tc)
{
	struct sebsd_create_args c;
	struct sebsd_access_args a;
	char out[SEBSD_CONTEXT_MAX];
	int jid;

	require_module();
	load_policy(tc);

	memset(&c, 0, sizeof(c));
	c.sc_scontext.sb_ptr = (uintptr_t)CTX("test_valid_t");
	c.sc_scontext.sb_len = strlen(CTX("test_valid_t"));
	c.sc_tcontext = c.sc_scontext;
	c.sc_result.sb_ptr = (uintptr_t)out;
	c.sc_result.sb_len = 4;
	ATF_REQUIRE_ERRNO(EINVAL, mac_syscall("sebsd", SEBSD_CREATE, &c) != 0);
	c.sc_class = 99999;
	ATF_REQUIRE_ERRNO(EINVAL, mac_syscall("sebsd", SEBSD_CREATE, &c) != 0);
	c.sc_class = 1;
	ATF_REQUIRE_ERRNO(ERANGE, mac_syscall("sebsd", SEBSD_CREATE, &c) != 0);
	ATF_REQUIRE(c.sc_result.sb_len > 4);
	c.sc_result.sb_len = sizeof(out);
	ATF_REQUIRE(mac_syscall("sebsd", SEBSD_CREATE, &c) == 0);
	c.sc_scontext.sb_ptr = (uintptr_t)CTX("no_such_t");
	c.sc_scontext.sb_len = strlen(CTX("no_such_t"));
	ATF_REQUIRE_ERRNO(EINVAL, mac_syscall("sebsd", SEBSD_CREATE, &c) != 0);

	memset(&a, 0, sizeof(a));
	a.sa_scontext = c.sc_tcontext;
	a.sa_tcontext = c.sc_tcontext;
	ATF_REQUIRE_ERRNO(EINVAL, mac_syscall("sebsd", SEBSD_ACCESS, &a) != 0);

	/* The attribute commands are for subjects only. */
	ATF_REQUIRE(set_attr(SEBSD_ATTR_EXEC, CTX("test_valid_t")) == EPERM);
	ATF_REQUIRE(get_attr(SEBSD_ATTR_EXEC, out, sizeof(out)) == EPERM);
	jid = make_jail("1");
	ATF_REQUIRE_INTEQ(0, in_jail(jid, false, attr_errors_child, NULL));
	jail_remove(jid);
}
ATF_TC_CLEANUP(query_errors, tc)
{

	cleanup_mounts();
}

struct blob {
	void	*buf;
	size_t	len;
};

static int
load_child(void *arg)
{
	struct blob *b;

	b = arg;
	return (load(b->buf, b->len) == EPERM ? 0 : 1);
}

/*
 * A broken policy gives EINVAL and keeps the old policy; a caller that is
 * not a manager gets EPERM.
 */
ATF_TC_WITH_CLEANUP(load_errors);
ATF_TC_HEAD(load_errors, tc)
{

	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(load_errors, tc)
{
	struct sebsd_status *st;
	char path[PATH_MAX];
	struct blob b;
	size_t len, n, step;
	uint32_t loads;
	uint8_t *buf, *big;
	pid_t pid;
	int bad, error, fd, jid, status;

	require_module();
	load_policy(tc);
	snprintf(path, sizeof(path), "%s/%s",
	    atf_tc_get_config_var(tc, "srcdir"), POLICY);
	buf = read_file(path, &len);
	ATF_REQUIRE((fd = open(SEBSD_DEVICE, O_RDONLY)) >= 0);
	st = mmap(NULL, getpagesize(), PROT_READ, MAP_SHARED, fd, 0);
	ATF_REQUIRE(st != MAP_FAILED);
	loads = st->ss_policyload;

	/* Each cut of the policy, and one byte more. */
	step = len / 128 + 1;
	for (n = 0; n < len; n += step)
		ATF_CHECK_EQ_MSG(EINVAL, load(buf, n), "length %zu", n);
	ATF_CHECK_EQ(EINVAL, load(buf, len - 1));
	ATF_REQUIRE((big = malloc(len + 1)) != NULL);
	memcpy(big, buf, len);
	big[len] = 0;
	ATF_CHECK_EQ(EINVAL, load(big, len + 1));
	/* The version follows the magic and the signature. */
	big[16] = 99;
	ATF_CHECK_EQ(EINVAL, load(big, len));
	ATF_REQUIRE_EQ(loads, st->ss_policyload);

	/* A host user who is not root, and root in a jail with mode 1. */
	ATF_REQUIRE((pid = fork()) >= 0);
	if (pid == 0)
		_exit(setuid(65534) != 0 ? 2 : load(buf, len) == EPERM ? 0 : 1);
	ATF_REQUIRE(waitpid(pid, &status, 0) == pid);
	ATF_REQUIRE(WIFEXITED(status));
	ATF_CHECK_EQ(0, WEXITSTATUS(status));
	b.buf = buf;
	b.len = len;
	jid = make_jail("1");
	ATF_CHECK_EQ(0, in_jail(jid, false, load_child, &b));
	jail_remove(jid);
	ATF_REQUIRE_EQ(loads, st->ss_policyload);

	/* A wrong count or ID in the policy: it loads or gives EINVAL. */
	bad = 0;
	for (n = 0; n + 4 <= len; n += step) {
		memcpy(big, buf, len);
		memset(big + n, 0xff, 4);
		error = load(big, len);
		ATF_CHECK_MSG(error == 0 || error == EINVAL,
		    "offset %zu: %d", n, error);
		if (error != 0)
			bad++;
	}
	ATF_CHECK(bad > 0);
	ATF_REQUIRE_EQ(0, load(buf, len));
	free(big);
	free(buf);
	munmap(st, getpagesize());
	close(fd);
}
ATF_TC_CLEANUP(load_errors, tc)
{

	cleanup_mounts();
}

ATF_TP_ADD_TCS(tp)
{

	ATF_TP_ADD_TC(tp, device);
	ATF_TP_ADD_TC(tp, query);
	ATF_TP_ADD_TC(tp, scope);
	ATF_TP_ADD_TC(tp, scope_set);
	ATF_TP_ADD_TC(tp, scope_remove);
	ATF_TP_ADD_TC(tp, setcon);
	ATF_TP_ADD_TC(tp, sid_refused);
	ATF_TP_ADD_TC(tp, attr_fork);
	ATF_TP_ADD_TC(tp, signal);
	ATF_TP_ADD_TC(tp, mount_list);
	ATF_TP_ADD_TC(tp, truncate);
	ATF_TP_ADD_TC(tp, append);
	ATF_TP_ADD_TC(tp, permissive_type);
	ATF_TP_ADD_TC(tp, shm_write);
	ATF_TP_ADD_TC(tp, mapping_access);
	ATF_TP_ADD_TC(tp, capabilities);
	ATF_TP_ADD_TC(tp, named_pipe);
	ATF_TP_ADD_TC(tp, setcred_mdo);
	ATF_TP_ADD_TC(tp, reload_label);
	ATF_TP_ADD_TC(tp, host_label);
	ATF_TP_ADD_TC(tp, file_labels);
	ATF_TP_ADD_TC(tp, exec_same_domain);
	ATF_TP_ADD_TC(tp, exec_transition);
	ATF_TP_ADD_TC(tp, exec_transition_elf);
	ATF_TP_ADD_TC(tp, exec_transition_nosuid);
	ATF_TP_ADD_TC(tp, exec_transition_nullfs);
	ATF_TP_ADD_TC(tp, unix_peer);
	ATF_TP_ADD_TC(tp, audit_listener);
	ATF_TP_ADD_TC(tp, query_errors);
	ATF_TP_ADD_TC(tp, load_errors);
	ATF_TP_ADD_TC(tp, unix_refused);
	ATF_TP_ADD_TC(tp, unix_permissive);
	ATF_TP_ADD_TC(tp, exec_policy_nosuid);
	ATF_TP_ADD_TC(tp, exec_policy_nnp);
	ATF_TP_ADD_TC(tp, exec_policy_traced);
	ATF_TP_ADD_TC(tp, exec_policy_secure);
	ATF_TP_ADD_TC(tp, exec_policy_setuid);
	ATF_TP_ADD_TC(tp, exec_policy_capmode);
	ATF_TP_ADD_TC(tp, file_hooks);
	ATF_TP_ADD_TC(tp, privileges);
	return (atf_no_error());
}
