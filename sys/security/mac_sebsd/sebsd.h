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

#ifndef _SECURITY_MAC_SEBSD_SEBSD_H_
#define	_SECURITY_MAC_SEBSD_SEBSD_H_

/*
 * The policy parser (sebsd_policy.c) and the security server (sebsd_ss.c)
 * also build in user space for fuzzing and tests, so they use only the
 * small set of interfaces below.
 */
#ifdef _KERNEL
#include <sys/param.h>
#include <sys/systm.h>
#include <sys/malloc.h>
#include <sys/fnv_hash.h>

#include <security/mac_sebsd/mac_sebsd.h>

MALLOC_DECLARE(M_SEBSD);

#define	sebsd_malloc(size)	malloc((size), M_SEBSD, M_WAITOK | M_ZERO)
#define	sebsd_free(p)		free((p), M_SEBSD)
#else
#include "mac_sebsd.h"
#include <sys/param.h>
#include <sys/fnv_hash.h>
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>

void	*sebsd_malloc(size_t size);
void	 sebsd_free(void *p);
#endif

#define	SEBSD_POLICY_MAX	((1 << 24) - 1)
#define	SEBSD_NAME_MAX		255
#define	SEBSD_PATH_MAX		1024
#define	SEBSD_FSTYPE_MAX	4096	/* the scan for duplicates is slow */
#define	SEBSD_CON_DEPTH		32	/* values that fit in a uint32_t */
#define	SEBSD_BOUNDS_DEPTH	8
#define	SEBSD_NPERM		32

/* Initial SIDs. */
#define	SEBSD_SID_KERNEL	1
#define	SEBSD_SID_SECURITY	2
#define	SEBSD_SID_UNLABELED	3
#define	SEBSD_SID_FILE		5
#define	SEBSD_SID_DEVNULL	27
#define	SEBSD_NISID		27

/* Policy capabilities that the module uses. */
#define	SEBSD_CAP_OPEN_PERMS		1
#define	SEBSD_CAP_EXTENDED_SOCKET_CLASS	2
#define	SEBSD_CAP_NNP_NOSUID_TRANSITION	5

/* Handle-unknown values of the policy configuration. */
#define	SEBSD_UNKNOWN_DENY	0
#define	SEBSD_UNKNOWN_REJECT	1
#define	SEBSD_UNKNOWN_ALLOW	2

/* fs_use behaviors, and the two that the module adds. */
#define	SEBSD_FS_XATTR		1
#define	SEBSD_FS_TRANS		2
#define	SEBSD_FS_TASK		3
#define	SEBSD_FS_GENFS		4

/* Class defaults. */
#define	SEBSD_DEF_SOURCE	1
#define	SEBSD_DEF_TARGET	2
#define	SEBSD_DEF_GLBLUB	7

struct sebsd_ebnode {
	uint32_t	start;
	uint64_t	map;
};

/* An extensible bitmap: nodes of 64 bits in increasing start order. */
struct sebsd_ebitmap {
	uint32_t	n;
	struct sebsd_ebnode *node;
};

struct sebsd_level {
	uint32_t	sens;
	struct sebsd_ebitmap cats;
};

/* A context; high is a copy of low for a single-level range. */
struct sebsd_context {
	uint32_t	user;
	uint32_t	role;
	uint32_t	type;
	struct sebsd_level low;
	struct sebsd_level high;
};

/* Constraint terms; the values are those of the binary policy. */
#define	SEBSD_TERM_NOT		1
#define	SEBSD_TERM_AND		2
#define	SEBSD_TERM_OR		3
#define	SEBSD_TERM_COMPARE	4
#define	SEBSD_TERM_NAMES	5

#define	SEBSD_CON_USER		0x1
#define	SEBSD_CON_ROLE		0x2
#define	SEBSD_CON_TYPE		0x4
#define	SEBSD_CON_TARGET	0x8
#define	SEBSD_CON_LEVELS	0x7e0	/* one bit for each level pair */
#define	SEBSD_CON_LEVEL_SHIFT	5

#define	SEBSD_OP_EQ		1
#define	SEBSD_OP_NE		2
#define	SEBSD_OP_DOM		3
#define	SEBSD_OP_DOMBY		4
#define	SEBSD_OP_INCOMP		5

struct sebsd_term {
	uint32_t	kind;
	uint32_t	attr;
	uint32_t	op;
	struct sebsd_ebitmap names;	/* SEBSD_TERM_NAMES only */
};

struct sebsd_constraint {
	uint32_t	av;
	uint32_t	nterm;
	struct sebsd_term *term;	/* in postfix order */
};

struct sebsd_class {
	const char	*name;
	const char	*perm[SEBSD_NPERM];	/* by permission ID - 1 */
	struct sebsd_constraint *constraint;
	uint32_t	nconstraint;
	uint8_t		def_user;
	uint8_t		def_role;
	uint8_t		def_type;
	uint8_t		def_range;
	bool		process_like;
};

struct sebsd_role {
	const char	*name;
	struct sebsd_ebitmap types;
};

struct sebsd_type {
	const char	*name;
	uint32_t	bounds;
	bool		attr;
};

struct sebsd_user {
	const char	*name;
	struct sebsd_ebitmap roles;
	struct sebsd_level low;
	struct sebsd_level high;
};

/* Kinds of access vector rules. */
#define	SEBSD_AV_ALLOW		0x0001
#define	SEBSD_AV_AUDITALLOW	0x0002
#define	SEBSD_AV_DONTAUDIT	0x0004
#define	SEBSD_AV_TRANSITION	0x0010
#define	SEBSD_AV_MEMBER		0x0020
#define	SEBSD_AV_CHANGE		0x0040
#define	SEBSD_AV_ENABLED	0x8000

#define	SEBSD_XP_IOCTLFUNC	1
#define	SEBSD_XP_IOCTLDRIVER	2
#define	SEBSD_XP_NLMSG		3

struct sebsd_avrule {
	uint16_t	src;
	uint16_t	tgt;
	uint16_t	cls;
	uint16_t	kind;
	union {
		uint32_t	av;
		uint32_t	type;
	} u;
};

/* An open hash table of indexes (index + 1; 0 is empty). */
struct sebsd_index {
	uint32_t	mask;
	uint32_t	*slot;
};

struct sebsd_avtab {
	uint32_t	n;
	struct sebsd_avrule *rule;
	struct sebsd_index index;	/* first rule of each key */
};

struct sebsd_roletrans {
	uint32_t	role;
	uint32_t	type;
	uint32_t	cls;
	uint32_t	newrole;
};

struct sebsd_rangetrans {
	uint32_t	stype;
	uint32_t	ttype;
	uint32_t	cls;
	struct sebsd_level low;
	struct sebsd_level high;
};

struct sebsd_ftitem {
	struct sebsd_ebitmap stypes;
	uint32_t	otype;
};

struct sebsd_ftrans {
	const char	*name;
	uint32_t	namelen;
	uint32_t	ttype;
	uint32_t	cls;
	uint32_t	nitem;
	struct sebsd_ftitem *item;
};

struct sebsd_fsuse {
	const char	*name;
	uint32_t	behavior;
	struct sebsd_context ctx;
};

struct sebsd_genfspath {
	const char	*path;
	uint32_t	len;
	uint32_t	cls;
	struct sebsd_context ctx;
};

struct sebsd_genfs {
	const char	*fstype;
	uint32_t	npath;
	struct sebsd_genfspath *path;
};

/* A name table: name to ID. */
struct sebsd_names {
	uint32_t	mask;
	struct sebsd_nent *slot;
};

struct sebsd_nent {
	const char	*name;
	uint32_t	id;
};

/*
 * Kernel classes: the classes that the hooks check.  Each has a fixed
 * list of permission names; the kernel permission bit is the index in
 * that list.
 */
enum sebsd_kclass {
	SEBSD_KC_PROCESS,
	SEBSD_KC_PROCESS2,
	SEBSD_KC_FILE,
	SEBSD_KC_DIR,
	SEBSD_KC_LNK_FILE,
	SEBSD_KC_CHR_FILE,
	SEBSD_KC_BLK_FILE,
	SEBSD_KC_FIFO_FILE,
	SEBSD_KC_SOCK_FILE,
	SEBSD_KC_FILESYSTEM,
	SEBSD_KC_CAPABILITY,
	SEBSD_KC_CAPABILITY2,
	SEBSD_KC_SECURITY,
	SEBSD_KC_SOCKET,
	SEBSD_KC_UNIX_STREAM_SOCKET,
	SEBSD_KC_UNIX_DGRAM_SOCKET,
	SEBSD_KC_TCP_SOCKET,
	SEBSD_KC_UDP_SOCKET,
	SEBSD_KC_RAWIP_SOCKET,
	SEBSD_KC_SCTP_SOCKET,
	SEBSD_KC_ICMP_SOCKET,
	SEBSD_KC_NETLINK_SOCKET,
	SEBSD_KC_NETLINK_ROUTE_SOCKET,
	SEBSD_KC_NETLINK_GENERIC_SOCKET,
	SEBSD_KC_NUM
};

/* Kernel permissions of the process class. */
enum {
	SEBSD_P_TRANSITION,
	SEBSD_P_SIGCHLD,
	SEBSD_P_SIGKILL,
	SEBSD_P_SIGSTOP,
	SEBSD_P_SIGNULL,
	SEBSD_P_SIGNAL,
	SEBSD_P_PTRACE,
	SEBSD_P_SETSCHED,
	SEBSD_P_SHARE,
	SEBSD_P_SETEXEC,
	SEBSD_P_SETFSCREATE,
	SEBSD_P_NOATSECURE,
	SEBSD_P_SIGINH,
	SEBSD_P_RLIMITINH,
	SEBSD_P_DYNTRANSITION,
	SEBSD_P_SETCURRENT,
	SEBSD_P_EXECMEM,
	SEBSD_P_SETSOCKCREATE,
	SEBSD_P_EXECHEAP,
	SEBSD_P_EXECSTACK
};

enum {
	SEBSD_P2_NNP_TRANSITION,
	SEBSD_P2_NOSUID_TRANSITION
};

/* Kernel permissions of the file classes; dir and file add their own. */
enum {
	SEBSD_F_IOCTL,
	SEBSD_F_READ,
	SEBSD_F_WRITE,
	SEBSD_F_CREATE,
	SEBSD_F_GETATTR,
	SEBSD_F_SETATTR,
	SEBSD_F_RELABELFROM,
	SEBSD_F_RELABELTO,
	SEBSD_F_APPEND,
	SEBSD_F_MAP,
	SEBSD_F_UNLINK,
	SEBSD_F_LINK,
	SEBSD_F_RENAME,
	SEBSD_F_EXECUTE,
	SEBSD_F_OPEN,
	SEBSD_F_AUDIT_ACCESS,
	SEBSD_F_EXECMOD,
	SEBSD_F_COMMON_NUM
};

enum {
	SEBSD_D_ADD_NAME = SEBSD_F_COMMON_NUM,
	SEBSD_D_REMOVE_NAME,
	SEBSD_D_REPARENT,
	SEBSD_D_SEARCH,
	SEBSD_D_RMDIR
};

enum {
	SEBSD_FL_EXECUTE_NO_TRANS = SEBSD_F_COMMON_NUM,
	SEBSD_FL_ENTRYPOINT
};

enum {
	SEBSD_FS_ASSOCIATE,
	SEBSD_FS_GETATTR
};

enum {
	SEBSD_S_COMPUTE_AV,
	SEBSD_S_COMPUTE_CREATE,
	SEBSD_S_CHECK_CONTEXT,
	SEBSD_S_LOAD_POLICY,
	SEBSD_S_SETENFORCE
};

/* Kernel permissions of the socket classes. */
enum {
	SEBSD_SO_IOCTL,
	SEBSD_SO_READ,
	SEBSD_SO_WRITE,
	SEBSD_SO_CREATE,
	SEBSD_SO_GETATTR,
	SEBSD_SO_BIND,
	SEBSD_SO_CONNECT,
	SEBSD_SO_LISTEN,
	SEBSD_SO_ACCEPT,
	SEBSD_SO_SENDTO,
	SEBSD_SO_CONNECTTO	/* unix_stream_socket only */
};

/* Kernel permissions of the capability classes: Linux capability numbers. */
enum {
	SEBSD_C_CHOWN,
	SEBSD_C_DAC_OVERRIDE,
	SEBSD_C_DAC_READ_SEARCH,
	SEBSD_C_FOWNER,
	SEBSD_C_FSETID,
	SEBSD_C_KILL,
	SEBSD_C_SETGID,
	SEBSD_C_SETUID,
	SEBSD_C_LINUX_IMMUTABLE = 9,
	SEBSD_C_NET_BIND_SERVICE,
	SEBSD_C_NET_ADMIN = 12,
	SEBSD_C_NET_RAW,
	SEBSD_C_IPC_OWNER = 15,
	SEBSD_C_SYS_MODULE,
	SEBSD_C_SYS_RAWIO,
	SEBSD_C_SYS_CHROOT,
	SEBSD_C_SYS_PTRACE,
	SEBSD_C_SYS_PACCT,
	SEBSD_C_SYS_ADMIN,
	SEBSD_C_SYS_BOOT,
	SEBSD_C_SYS_NICE,
	SEBSD_C_SYS_RESOURCE,
	SEBSD_C_SYS_TIME,
	SEBSD_C_SYS_TTY_CONFIG,
	SEBSD_C_MKNOD,
	SEBSD_C_AUDIT_WRITE = 29,
	SEBSD_C_AUDIT_CONTROL
};

enum {
	SEBSD_C2_MAC_ADMIN = 1,
	SEBSD_C2_AUDIT_READ = 5
};

#define	SEBSD_KPERM(p)		(1U << (p))

/* The map of one kernel class to the loaded policy. */
struct sebsd_kmap {
	uint32_t	cls;			/* policy class ID or 0 */
	uint32_t	known;			/* kernel bits in the policy */
	uint32_t	pbit[SEBSD_NPERM];	/* policy bit by kernel bit */
};

struct sebsd_chunk;

struct sebsd_policy {
	struct sebsd_chunk *arena;
	uint32_t	version;
	uint32_t	unknown;
	uint64_t	caps;
	struct sebsd_ebitmap permissive;
	uint32_t	nclass;
	struct sebsd_class *cls;		/* by ID - 1 */
	uint32_t	nrole;
	struct sebsd_role *role;
	uint32_t	ntype;
	struct sebsd_type *type;
	uint32_t	nuser;
	struct sebsd_user *user;
	uint32_t	nsens;
	const char	**sens;
	uint32_t	ncat;
	const char	**cat;
	struct sebsd_names class_names;
	struct sebsd_names role_names;
	struct sebsd_names type_names;
	struct sebsd_names user_names;
	struct sebsd_names sens_names;
	struct sebsd_names cat_names;
	struct sebsd_avtab av;
	struct sebsd_avtab tt;
	struct sebsd_roletrans *roletrans;
	struct sebsd_index roletrans_index;
	uint32_t	nroleallow;
	uint32_t	*roleallow;		/* pairs: role, new role */
	uint32_t	nftrans;
	struct sebsd_ftrans *ftrans;
	struct sebsd_index ftrans_index;
	uint32_t	nrangetrans;
	struct sebsd_rangetrans *rangetrans;
	struct sebsd_index rangetrans_index;
	struct sebsd_context isid[SEBSD_NISID + 1];
	uint32_t	isid_set;		/* bits 1 to SEBSD_NISID */
	uint32_t	nfsuse;
	struct sebsd_fsuse *fsuse;
	uint32_t	ngenfs;
	struct sebsd_genfs *genfs;
	struct sebsd_ebitmap *attrmap;		/* by type ID - 1 */
	struct sebsd_kmap kmap[SEBSD_KC_NUM];
};

/* An access decision in policy bits. */
struct sebsd_avd {
	uint32_t	allowed;
	uint32_t	auditallow;
	uint32_t	auditdeny;
	uint32_t	flags;
};

/* sebsd_policy.c */
int	sebsd_policy_load(const void *data, size_t len,
	    struct sebsd_policy **polp, const char **whyp);
void	sebsd_policy_free(struct sebsd_policy *pol);
void	*sebsd_policy_alloc(struct sebsd_policy *pol, size_t size);
uint32_t sebsd_names_find(const struct sebsd_names *names, const char *name,
	    size_t len);
bool	sebsd_eb_test(const struct sebsd_ebitmap *eb, uint32_t bit);
bool	sebsd_eb_subset(const struct sebsd_ebitmap *a,
	    const struct sebsd_ebitmap *b);
bool	sebsd_eb_equal(const struct sebsd_ebitmap *a,
	    const struct sebsd_ebitmap *b);
const struct sebsd_avrule *sebsd_avtab_find(const struct sebsd_avtab *tab,
	    uint32_t src, uint32_t tgt, uint32_t cls);
const struct sebsd_avrule *sebsd_avtab_next(const struct sebsd_avtab *tab,
	    const struct sebsd_avrule *r);
const struct sebsd_roletrans *sebsd_roletrans_find(
	    const struct sebsd_policy *pol, uint32_t role, uint32_t type,
	    uint32_t cls);
const struct sebsd_rangetrans *sebsd_rangetrans_find(
	    const struct sebsd_policy *pol, uint32_t stype, uint32_t ttype,
	    uint32_t cls);
uint32_t sebsd_ftrans_type(const struct sebsd_policy *pol, uint32_t stype,
	    uint32_t ttype, uint32_t cls, const char *name, size_t len);
bool	sebsd_level_dom(const struct sebsd_level *a,
	    const struct sebsd_level *b);
bool	sebsd_context_eq(const struct sebsd_context *a,
	    const struct sebsd_context *b);
const char *sebsd_kclass_name(enum sebsd_kclass kc);
const char *sebsd_kperm_name(enum sebsd_kclass kc, unsigned int bit);

/* sebsd_ss.c */
int	sebsd_context_parse(const struct sebsd_policy *pol, const char *s,
	    size_t len, struct sebsd_context *c);
void	sebsd_context_free(struct sebsd_context *c);
bool	sebsd_context_valid(const struct sebsd_policy *pol,
	    const struct sebsd_context *c);
size_t	sebsd_context_format(const struct sebsd_policy *pol,
	    const struct sebsd_context *c, char *buf, size_t size);
void	sebsd_compute_av(const struct sebsd_policy *pol,
	    const struct sebsd_context *s, const struct sebsd_context *t,
	    uint32_t cls, struct sebsd_avd *avd);
int	sebsd_compute_create(const struct sebsd_policy *pol,
	    const struct sebsd_context *s, const struct sebsd_context *t,
	    uint32_t cls, const char *name, size_t namelen,
	    struct sebsd_context *c);
void	sebsd_kdecision(const struct sebsd_policy *pol, enum sebsd_kclass kc,
	    const struct sebsd_avd *avd, struct sebsd_avd *kavd);
bool	sebsd_type_bounded(const struct sebsd_policy *pol, uint32_t child,
	    uint32_t parent);
const struct sebsd_fsuse *sebsd_fsuse_find(const struct sebsd_policy *pol,
	    const char *fstype);
const struct sebsd_context *sebsd_genfs_find(const struct sebsd_policy *pol,
	    const char *fstype, const char *path, size_t len, uint32_t cls);

#ifdef _KERNEL
struct sbuf;
struct sebsd_sidarr;

/*
 * The loaded policy and the context of each SID under it.  A load
 * replaces the state as a whole; readers hold a reference.
 */
struct sebsd_state {
	struct sebsd_policy *pol;
	struct sebsd_sidarr *sids;
	u_int		ref;
};

#define	SEBSD_SID_MAX		(1U << 20)
#define	SEBSD_SIDTEXT_MAX	(16U << 20)	/* bytes of the SID texts */

extern volatile u_int sebsd_gen;	/* cache generation; 0 before a load */
extern int	sebsd_enforce;
extern volatile uint32_t sebsd_polcaps;	/* capabilities of the loaded policy */

static __inline bool
sebsd_loaded(void)
{

	return (atomic_load_acq_int(&sebsd_gen) != 0);
}

/* sebsd_avc.c */
void	sebsd_avc_init(void);
int	sebsd_load(const void *data, size_t len, const char **whyp);
void	sebsd_avc_flush(void);
struct sebsd_state *sebsd_state_get(void);
void	sebsd_state_put(struct sebsd_state *st);
const struct sebsd_context *sebsd_sid_context(const struct sebsd_state *st,
	    uint32_t sid);
int	sebsd_context_to_sid(const struct sebsd_state *st,
	    const struct sebsd_context *c, bool create, uint32_t *sidp);
int	sebsd_text_to_sid(const struct sebsd_state *st, const char *s,
	    size_t len, uint32_t *sidp);
int	sebsd_sid_format(uint32_t sid, struct sbuf *sb);
u_int	sebsd_av(uint32_t ssid, uint32_t tsid, enum sebsd_kclass kc,
	    struct sebsd_avd *kavd);
void	sebsd_av_grant(uint32_t ssid, uint32_t tsid, enum sebsd_kclass kc,
	    u_int gen, uint32_t perms);
int	sebsd_new_sid(uint32_t ssid, uint32_t tsid, enum sebsd_kclass kc,
	    const char *name, size_t namelen, uint32_t *sidp);
size_t	sebsd_sid_text(uint32_t sid, char *buf, size_t size);

/* The state of one thread (osd(9)); 0 means unset. */
struct sebsd_td {
	uint32_t	exec;
	uint32_t	fscreate;
	uint32_t	sockcreate;
	uint32_t	newsid;		/* exec in progress */
	uint32_t	rename_sid;	/* rename in progress */
	bool		rename_dir;
};

struct prison;
struct thread;
struct ucred;

/* mac_sebsd.c */
struct sebsd_td *sebsd_td(struct thread *td, bool create);
uint32_t sebsd_cred_sid(struct ucred *cred);
uint32_t sebsd_prev_sid(struct thread *td);
int	sebsd_check(uint32_t ssid, uint32_t tsid, enum sebsd_kclass kc,
	    uint32_t perms);
void	sebsd_label_vnodes(void);
int	sebsd_request_sid(struct ucred *cred, const char *s, size_t len,
	    uint32_t self, enum sebsd_kclass kc, enum sebsd_kclass last,
	    uint32_t perms, uint32_t *sidp);

/* sebsd_if.c */
void	sebsd_if_init(void);
int	sebsd_prison_mode(struct prison *pr);
int	sebsd_manager(struct ucred *cred);
int	sebsd_syscall(struct thread *td, int call, void *arg);
void	sebsd_audit(uint32_t ssid, uint32_t tsid, enum sebsd_kclass kc,
	    uint32_t perms, bool denied, bool permissive, const char *name,
	    size_t namelen, const char *tctx);

#endif

#endif /* !_SECURITY_MAC_SEBSD_SEBSD_H_ */
