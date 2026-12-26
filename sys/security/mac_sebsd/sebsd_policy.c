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
 * Parser of the SELinux binary policy, versions 30 to 33 with MLS.  It
 * checks each length, count and ID before it uses it, and builds the
 * immutable tables of a policy in one arena.
 */

#include "sebsd.h"

#define	POLICY_MAGIC		0xf97cff8c
#define	POLICY_SIGNATURE	"SE Linux"
#define	POLICY_VERSION_MIN	30
#define	POLICY_VERSION_FTRANS	33	/* grouped filename transitions */
#define	POLICY_VERSION_MAX	33
#define	POLICY_SYMBOLS		8
#define	CONFIG_MLS		0x00000001
#define	CONFIG_REJECT_UNKNOWN	0x00000002
#define	CONFIG_ALLOW_UNKNOWN	0x00000004
#define	TYPE_ALIAS		0
#define	TYPE_PRIMARY		1
#define	TYPE_ATTRIBUTE		3
#define	ARENA_CHUNK		(64 * 1024)

struct sebsd_chunk {
	struct sebsd_chunk *next;
	size_t		size;
	size_t		used;
	char		data[];
};

struct cursor {
	const uint8_t	*p;
	size_t		left;
	uint32_t	version;
	const char	*why;
};

/* Kinds of names, by the bytes that they may have. */
enum name_kind {
	NAME_SYMBOL,		/* user, role, type, class, permission */
	NAME_MLS,		/* sensitivity and category */
	NAME_FS,		/* file system type */
	NAME_FILE,		/* filename transition */
	NAME_PATH		/* genfscon path */
};

static const char *const kc_name[SEBSD_KC_NUM] = {
	[SEBSD_KC_PROCESS] = "process",
	[SEBSD_KC_PROCESS2] = "process2",
	[SEBSD_KC_FILE] = "file",
	[SEBSD_KC_DIR] = "dir",
	[SEBSD_KC_LNK_FILE] = "lnk_file",
	[SEBSD_KC_CHR_FILE] = "chr_file",
	[SEBSD_KC_BLK_FILE] = "blk_file",
	[SEBSD_KC_FIFO_FILE] = "fifo_file",
	[SEBSD_KC_SOCK_FILE] = "sock_file",
	[SEBSD_KC_FILESYSTEM] = "filesystem",
	[SEBSD_KC_CAPABILITY] = "capability",
	[SEBSD_KC_CAPABILITY2] = "capability2",
	[SEBSD_KC_SECURITY] = "security",
	[SEBSD_KC_SOCKET] = "socket",
	[SEBSD_KC_UNIX_STREAM_SOCKET] = "unix_stream_socket",
	[SEBSD_KC_UNIX_DGRAM_SOCKET] = "unix_dgram_socket",
	[SEBSD_KC_TCP_SOCKET] = "tcp_socket",
	[SEBSD_KC_UDP_SOCKET] = "udp_socket",
	[SEBSD_KC_RAWIP_SOCKET] = "rawip_socket",
	[SEBSD_KC_SCTP_SOCKET] = "sctp_socket",
	[SEBSD_KC_ICMP_SOCKET] = "icmp_socket",
	[SEBSD_KC_NETLINK_SOCKET] = "netlink_socket",
	[SEBSD_KC_NETLINK_ROUTE_SOCKET] = "netlink_route_socket",
	[SEBSD_KC_NETLINK_GENERIC_SOCKET] = "netlink_generic_socket",
};

static const char *const kp_process[] = {
	"transition", "sigchld", "sigkill", "sigstop", "signull", "signal",
	"ptrace", "setsched", "share", "setexec", "setfscreate", "noatsecure",
	"siginh", "rlimitinh", "dyntransition", "setcurrent", "execmem",
	"setsockcreate", "execheap", "execstack", NULL
};
static const char *const kp_process2[] = {
	"nnp_transition", "nosuid_transition", NULL
};
#define	KP_FILE_COMMON							\
	"ioctl", "read", "write", "create", "getattr", "setattr",	\
	"relabelfrom", "relabelto", "append", "map", "unlink", "link",	\
	"rename", "execute", "open", "audit_access", "execmod"
static const char *const kp_file[] = {
	KP_FILE_COMMON, "execute_no_trans", "entrypoint", NULL
};
static const char *const kp_dir[] = {
	KP_FILE_COMMON, "add_name", "remove_name", "reparent", "search",
	"rmdir", NULL
};
static const char *const kp_file_other[] = { KP_FILE_COMMON, NULL };
static const char *const kp_filesystem[] = { "associate", "getattr", NULL };
static const char *const kp_capability[] = {
	"chown", "dac_override", "dac_read_search", "fowner", "fsetid", "kill",
	"setgid", "setuid", "setpcap", "linux_immutable", "net_bind_service",
	"net_broadcast", "net_admin", "net_raw", "ipc_lock", "ipc_owner",
	"sys_module", "sys_rawio", "sys_chroot", "sys_ptrace", "sys_pacct",
	"sys_admin", "sys_boot", "sys_nice", "sys_resource", "sys_time",
	"sys_tty_config", "mknod", "lease", "audit_write", "audit_control",
	"setfcap", NULL
};
static const char *const kp_capability2[] = {
	"mac_override", "mac_admin", "syslog", "wake_alarm", "block_suspend",
	"audit_read", "perfmon", "checkpoint_restore", "bpf", NULL
};
static const char *const kp_security[] = {
	"compute_av", "compute_create", "check_context", "load_policy",
	"setenforce", NULL
};
#define	KP_SOCKET_COMMON						\
	"ioctl", "read", "write", "create", "getattr", "bind",		\
	"connect", "listen", "accept", "sendto"
static const char *const kp_socket[] = { KP_SOCKET_COMMON, NULL };
static const char *const kp_unix_stream[] = {
	KP_SOCKET_COMMON, "connectto", NULL
};

static const char *const *const kc_perms[SEBSD_KC_NUM] = {
	[SEBSD_KC_PROCESS] = kp_process,
	[SEBSD_KC_PROCESS2] = kp_process2,
	[SEBSD_KC_FILE] = kp_file,
	[SEBSD_KC_DIR] = kp_dir,
	[SEBSD_KC_LNK_FILE] = kp_file_other,
	[SEBSD_KC_CHR_FILE] = kp_file_other,
	[SEBSD_KC_BLK_FILE] = kp_file_other,
	[SEBSD_KC_FIFO_FILE] = kp_file_other,
	[SEBSD_KC_SOCK_FILE] = kp_file_other,
	[SEBSD_KC_FILESYSTEM] = kp_filesystem,
	[SEBSD_KC_CAPABILITY] = kp_capability,
	[SEBSD_KC_CAPABILITY2] = kp_capability2,
	[SEBSD_KC_SECURITY] = kp_security,
	[SEBSD_KC_SOCKET] = kp_socket,
	[SEBSD_KC_UNIX_STREAM_SOCKET] = kp_unix_stream,
	[SEBSD_KC_UNIX_DGRAM_SOCKET] = kp_socket,
	[SEBSD_KC_TCP_SOCKET] = kp_socket,
	[SEBSD_KC_UDP_SOCKET] = kp_socket,
	[SEBSD_KC_RAWIP_SOCKET] = kp_socket,
	[SEBSD_KC_SCTP_SOCKET] = kp_socket,
	[SEBSD_KC_ICMP_SOCKET] = kp_socket,
	[SEBSD_KC_NETLINK_SOCKET] = kp_socket,
	[SEBSD_KC_NETLINK_ROUTE_SOCKET] = kp_socket,
	[SEBSD_KC_NETLINK_GENERIC_SOCKET] = kp_socket,
};

/* Common symbols are needed only while the classes load. */
struct common {
	const char	*name;
	const char	*perm[SEBSD_NPERM];
};

static int	parse_avtab(struct sebsd_policy *, struct cursor *);
static int	parse_classes(struct sebsd_policy *, struct cursor *,
		    struct common *, uint32_t, struct sebsd_names *);
static int	parse_commons(struct sebsd_policy *, struct cursor *,
		    struct common **, uint32_t *, struct sebsd_names *);
static int	parse_constraint(struct sebsd_policy *, struct cursor *,
		    struct sebsd_constraint *);
static int	parse_context(struct sebsd_policy *, struct cursor *,
		    struct sebsd_context *);
static int	parse_ebitmap(struct sebsd_policy *, struct cursor *,
		    struct sebsd_ebitmap *);
static int	parse_ftrans(struct sebsd_policy *, struct cursor *);
static int	parse_genfs(struct sebsd_policy *, struct cursor *);
static int	parse_level(struct sebsd_policy *, struct cursor *,
		    struct sebsd_level *);
static int	parse_mls_symbols(struct sebsd_policy *, struct cursor *);
static int	parse_name(struct sebsd_policy *, struct cursor *, uint32_t,
		    enum name_kind, const char **);
static int	parse_names(struct sebsd_policy *, struct cursor *,
		    struct sebsd_term *);
static int	parse_ocontexts(struct sebsd_policy *, struct cursor *,
		    uint32_t);
static int	parse_range(struct sebsd_policy *, struct cursor *,
		    struct sebsd_level *, struct sebsd_level *);
static int	parse_roles(struct sebsd_policy *, struct cursor *);
static int	parse_transitions(struct sebsd_policy *, struct cursor *);
static int	parse_types(struct sebsd_policy *, struct cursor *);
static int	parse_users(struct sebsd_policy *, struct cursor *);
static int	build_kmap(struct sebsd_policy *);
static int	check_constraint(const struct sebsd_policy *, struct cursor *,
		    const struct sebsd_constraint *);
static int	check_level(const struct sebsd_policy *,
		    const struct sebsd_level *);
static int	check_ids(const struct sebsd_ebitmap *, uint32_t);
static int	check_policy(struct sebsd_policy *, struct cursor *);
static int	index_add(struct sebsd_policy *, struct sebsd_index *, uint32_t,
		    uint32_t);
static void	index_init(struct sebsd_policy *, struct sebsd_index *,
		    uint32_t);
static int	names_add(struct sebsd_names *, const char *, uint32_t);
static void	names_init(struct sebsd_policy *, struct sebsd_names *,
		    uint32_t);
static bool	term_valid(const struct sebsd_term *);

const char *
sebsd_kclass_name(enum sebsd_kclass kc)
{

	return (kc_name[kc]);
}

/* The name of a kernel permission bit, or NULL. */
const char *
sebsd_kperm_name(enum sebsd_kclass kc, unsigned int bit)
{
	unsigned int i;

	for (i = 0; i < bit; i++)
		if (kc_perms[kc][i] == NULL)
			return (NULL);
	return (kc_perms[kc][bit]);
}

void *
sebsd_policy_alloc(struct sebsd_policy *pol, size_t size)
{
	struct sebsd_chunk *ch;
	size_t csize;
	void *p;

	size = roundup2(size, sizeof(uint64_t));
	ch = pol->arena;
	if (ch == NULL || ch->size - ch->used < size) {
		csize = MAX(size, ARENA_CHUNK);
		ch = sebsd_malloc(sizeof(*ch) + csize);
		ch->size = csize;
		ch->next = pol->arena;
		pol->arena = ch;
	}
	p = ch->data + ch->used;
	ch->used += size;
	return (p);
}

void
sebsd_policy_free(struct sebsd_policy *pol)
{
	struct sebsd_chunk *ch, *next;

	if (pol == NULL)
		return;
	for (ch = pol->arena; ch != NULL; ch = next) {
		next = ch->next;
		sebsd_free(ch);
	}
	sebsd_free(pol);
}

static int
fail(struct cursor *c, const char *why)
{

	if (c->why == NULL)
		c->why = why;
	return (EINVAL);
}

static int
cur_bytes(struct cursor *c, size_t n, const uint8_t **pp)
{

	if (n > c->left)
		return (fail(c, "short policy"));
	*pp = c->p;
	c->p += n;
	c->left -= n;
	return (0);
}

static int
cur_u16(struct cursor *c, uint16_t *v)
{
	const uint8_t *p;
	int error;

	if ((error = cur_bytes(c, 2, &p)) != 0)
		return (error);
	*v = (uint16_t)p[0] | (uint16_t)p[1] << 8;
	return (0);
}

static int
cur_u32(struct cursor *c, uint32_t *v)
{
	const uint8_t *p;
	int error;

	if ((error = cur_bytes(c, 4, &p)) != 0)
		return (error);
	*v = (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 |
	    (uint32_t)p[3] << 24;
	return (0);
}

static int
cur_u64(struct cursor *c, uint64_t *v)
{
	uint32_t lo, hi;
	int error;

	if ((error = cur_u32(c, &lo)) != 0 || (error = cur_u32(c, &hi)) != 0)
		return (error);
	*v = (uint64_t)hi << 32 | lo;
	return (0);
}

/*
 * Read a count and check that the count elements of at least min bytes
 * each can be in the rest of the policy.  This bounds each allocation by
 * the size of the policy.
 */
static int
cur_count(struct cursor *c, size_t min, uint32_t *n)
{
	int error;

	if ((error = cur_u32(c, n)) != 0)
		return (error);
	if ((uint64_t)*n * min > c->left)
		return (fail(c, "count too large"));
	return (0);
}

static void *
alloc_array(struct sebsd_policy *pol, uint32_t n, size_t size)
{

	if (n == 0)
		return (NULL);
	return (sebsd_policy_alloc(pol, (size_t)n * size));
}

static bool
name_byte_ok(uint8_t b, enum name_kind kind)
{

	if (b < 0x21 || b > 0x7e)
		return (false);
	switch (kind) {
	case NAME_MLS:
		if (b == '-' || b == '.')
			return (false);
		/* FALLTHROUGH */
	case NAME_SYMBOL:
		return (b != ':' && b != ',' && b != '+' && b != '/');
	case NAME_FILE:
		return (b != '/');
	case NAME_FS:
		return (b != '/');
	case NAME_PATH:
		return (true);
	}
	return (false);
}

/* Copy a name of len bytes with a NUL into the arena. */
static int
parse_name(struct sebsd_policy *pol, struct cursor *c, uint32_t len,
    enum name_kind kind, const char **namep)
{
	const uint8_t *p;
	char *name;
	uint32_t i, max;
	int error;

	max = kind == NAME_PATH ? SEBSD_PATH_MAX : SEBSD_NAME_MAX;
	if (len == 0 || len > max)
		return (fail(c, "bad name length"));
	if ((error = cur_bytes(c, len, &p)) != 0)
		return (error);
	for (i = 0; i < len; i++)
		if (!name_byte_ok(p[i], kind))
			return (fail(c, "bad byte in name"));
	if (kind == NAME_PATH && p[0] != '/')
		return (fail(c, "genfscon path without /"));
	name = sebsd_policy_alloc(pol, len + 1);
	memcpy(name, p, len);
	*namep = name;
	return (0);
}

static void
names_init(struct sebsd_policy *pol, struct sebsd_names *names, uint32_t n)
{
	uint32_t size;

	for (size = 16; size < 2 * n; size <<= 1)
		;
	names->mask = size - 1;
	names->slot = sebsd_policy_alloc(pol, size * sizeof(*names->slot));
}

static int
names_add(struct sebsd_names *names, const char *name, uint32_t id)
{
	uint32_t h;

	h = fnv_32_str(name, FNV1_32_INIT);
	for (;; h++) {
		h &= names->mask;
		if (names->slot[h].name == NULL)
			break;
		if (strcmp(names->slot[h].name, name) == 0)
			return (EEXIST);
	}
	names->slot[h].name = name;
	names->slot[h].id = id;
	return (0);
}

uint32_t
sebsd_names_find(const struct sebsd_names *names, const char *name,
    size_t len)
{
	const struct sebsd_nent *e;
	uint32_t h;

	if (names->slot == NULL || len == 0 || len > SEBSD_NAME_MAX ||
	    memchr(name, '\0', len) != NULL)
		return (0);
	h = fnv_32_buf(name, len, FNV1_32_INIT);
	for (;; h++) {
		e = &names->slot[h & names->mask];
		if (e->name == NULL)
			return (0);
		if (strncmp(e->name, name, len) == 0 && e->name[len] == '\0')
			return (e->id);
	}
}

static void
index_init(struct sebsd_policy *pol, struct sebsd_index *idx, uint32_t n)
{
	uint32_t size;

	for (size = 16; size < 2 * n; size <<= 1)
		;
	idx->mask = size - 1;
	idx->slot = sebsd_policy_alloc(pol, size * sizeof(*idx->slot));
}

/* The caller checks for a duplicate key before it adds. */
static int
index_add(struct sebsd_policy *pol __unused, struct sebsd_index *idx,
    uint32_t hash, uint32_t i)
{

	for (;; hash++) {
		hash &= idx->mask;
		if (idx->slot[hash] == 0) {
			idx->slot[hash] = i + 1;
			return (0);
		}
	}
}

static uint32_t
key_hash(uint32_t a, uint32_t b, uint32_t c)
{
	uint32_t key[3];

	key[0] = a;
	key[1] = b;
	key[2] = c;
	return (fnv_32_buf(key, sizeof(key), FNV1_32_INIT));
}

/* Extensible bitmaps. */

static int
parse_ebitmap(struct sebsd_policy *pol, struct cursor *c,
    struct sebsd_ebitmap *eb)
{
	uint32_t mapsize, highbit, n, i, next;
	int error;

	if ((error = cur_u32(c, &mapsize)) != 0 ||
	    (error = cur_u32(c, &highbit)) != 0 ||
	    (error = cur_count(c, 12, &n)) != 0)
		return (error);
	if (mapsize != 64)
		return (fail(c, "bad ebitmap node size"));
	eb->n = n;
	eb->node = alloc_array(pol, n, sizeof(*eb->node));
	next = 0;
	for (i = 0; i < n; i++) {
		if ((error = cur_u32(c, &eb->node[i].start)) != 0 ||
		    (error = cur_u64(c, &eb->node[i].map)) != 0)
			return (error);
		if ((eb->node[i].start & 63) != 0 || eb->node[i].map == 0 ||
		    eb->node[i].start < next || eb->node[i].start > 65536 - 64)
			return (fail(c, "bad ebitmap node"));
		next = eb->node[i].start + 64;
	}
	if (highbit != (n == 0 ? 0 : eb->node[n - 1].start + 64))
		return (fail(c, "bad ebitmap high bit"));
	return (0);
}

bool
sebsd_eb_test(const struct sebsd_ebitmap *eb, uint32_t bit)
{
	uint32_t lo, hi, mid, start;

	start = bit & ~63U;
	lo = 0;
	hi = eb->n;
	while (lo < hi) {
		mid = lo + (hi - lo) / 2;
		if (eb->node[mid].start == start)
			return ((eb->node[mid].map >> (bit & 63)) & 1);
		if (eb->node[mid].start < start)
			lo = mid + 1;
		else
			hi = mid;
	}
	return (false);
}

bool
sebsd_eb_subset(const struct sebsd_ebitmap *a, const struct sebsd_ebitmap *b)
{
	uint32_t i, j;

	j = 0;
	for (i = 0; i < a->n; i++) {
		while (j < b->n && b->node[j].start < a->node[i].start)
			j++;
		if (j == b->n || b->node[j].start != a->node[i].start ||
		    (a->node[i].map & ~b->node[j].map) != 0)
			return (false);
	}
	return (true);
}

bool
sebsd_eb_equal(const struct sebsd_ebitmap *a, const struct sebsd_ebitmap *b)
{
	uint32_t i;

	if (a->n != b->n)
		return (false);
	for (i = 0; i < a->n; i++)
		if (a->node[i].start != b->node[i].start ||
		    a->node[i].map != b->node[i].map)
			return (false);
	return (true);
}

/* Check that each bit i of eb names an ID i + 1 in 1..max. */
static int
check_ids(const struct sebsd_ebitmap *eb, uint32_t max)
{

	if (eb->n != 0 &&
	    eb->node[eb->n - 1].start + flsll(eb->node[eb->n - 1].map) > max)
		return (EINVAL);
	return (0);
}

bool
sebsd_level_dom(const struct sebsd_level *a, const struct sebsd_level *b)
{

	return (a->sens >= b->sens && sebsd_eb_subset(&b->cats, &a->cats));
}

bool
sebsd_context_eq(const struct sebsd_context *a, const struct sebsd_context *b)
{

	return (a->user == b->user && a->role == b->role &&
	    a->type == b->type && a->low.sens == b->low.sens &&
	    a->high.sens == b->high.sens &&
	    sebsd_eb_equal(&a->low.cats, &b->low.cats) &&
	    sebsd_eb_equal(&a->high.cats, &b->high.cats));
}

/* MLS levels and contexts in the policy. */

static int
parse_level(struct sebsd_policy *pol, struct cursor *c,
    struct sebsd_level *l)
{
	int error;

	if ((error = cur_u32(c, &l->sens)) != 0)
		return (error);
	return (parse_ebitmap(pol, c, &l->cats));
}

static int
parse_range(struct sebsd_policy *pol, struct cursor *c,
    struct sebsd_level *low, struct sebsd_level *high)
{
	uint32_t nlevel;
	int error;

	if ((error = cur_u32(c, &nlevel)) != 0)
		return (error);
	if (nlevel != 1 && nlevel != 2)
		return (fail(c, "bad MLS range"));
	if ((error = cur_u32(c, &low->sens)) != 0)
		return (error);
	if (nlevel == 2 && (error = cur_u32(c, &high->sens)) != 0)
		return (error);
	if ((error = parse_ebitmap(pol, c, &low->cats)) != 0)
		return (error);
	if (nlevel == 2)
		return (parse_ebitmap(pol, c, &high->cats));
	*high = *low;
	return (0);
}

static int
parse_context(struct sebsd_policy *pol, struct cursor *c,
    struct sebsd_context *ctx)
{
	int error;

	if ((error = cur_u32(c, &ctx->user)) != 0 ||
	    (error = cur_u32(c, &ctx->role)) != 0 ||
	    (error = cur_u32(c, &ctx->type)) != 0)
		return (error);
	return (parse_range(pol, c, &ctx->low, &ctx->high));
}

static int
check_level(const struct sebsd_policy *pol, const struct sebsd_level *l)
{

	if (l->sens == 0 || l->sens > pol->nsens || pol->sens[l->sens - 1] ==
	    NULL)
		return (EINVAL);
	return (check_ids(&l->cats, pol->ncat));
}

/*
 * IDs and validity of a context of the policy.  The symbol tables come
 * before each context in the file, so the user and role rules apply.
 */
static int
check_context(const struct sebsd_policy *pol, const struct sebsd_context *c)
{

	if (c->user == 0 || c->user > pol->nuser ||
	    c->role == 0 || c->role > pol->nrole ||
	    c->type == 0 || c->type > pol->ntype || pol->type[c->type - 1].attr)
		return (EINVAL);
	if (check_level(pol, &c->low) != 0 || check_level(pol, &c->high) != 0)
		return (EINVAL);
	return (sebsd_context_valid(pol, c) ? 0 : EINVAL);
}

/* Symbol tables. */

static int
parse_perm(struct sebsd_policy *pol, struct cursor *c,
    const char *perm[SEBSD_NPERM])
{
	const char *name;
	uint32_t len, id;
	int error;

	if ((error = cur_u32(c, &len)) != 0 || (error = cur_u32(c, &id)) != 0)
		return (error);
	if (id == 0 || id > SEBSD_NPERM)
		return (fail(c, "bad permission ID"));
	if ((error = parse_name(pol, c, len, NAME_SYMBOL, &name)) != 0)
		return (error);
	if (perm[id - 1] != NULL)
		return (fail(c, "duplicate permission ID"));
	perm[id - 1] = name;
	return (0);
}

static bool
perms_unique(const char *const perm[SEBSD_NPERM])
{
	int i, j;

	for (i = 0; i < SEBSD_NPERM; i++)
		for (j = i + 1; perm[i] != NULL && j < SEBSD_NPERM; j++)
			if (perm[j] != NULL && strcmp(perm[i], perm[j]) == 0)
				return (false);
	return (true);
}

static int
parse_commons(struct sebsd_policy *pol, struct cursor *c,
    struct common **commonp, uint32_t *ncommonp, struct sebsd_names *names)
{
	struct common *common;
	uint32_t primary, n, i, j, len, id, nprim, nperm;
	int error;

	if ((error = cur_u32(c, &primary)) != 0 ||
	    (error = cur_count(c, 16, &n)) != 0)
		return (error);
	if (primary > n || n > UINT16_MAX)
		return (fail(c, "bad primary count"));
	common = alloc_array(pol, n, sizeof(*common));
	names_init(pol, names, n);
	for (i = 0; i < n; i++) {
		if ((error = cur_u32(c, &len)) != 0 ||
		    (error = cur_u32(c, &id)) != 0 ||
		    (error = cur_u32(c, &nprim)) != 0 ||
		    (error = cur_u32(c, &nperm)) != 0)
			return (error);
		if (id == 0 || id > n || common[id - 1].name != NULL ||
		    nperm > SEBSD_NPERM || nprim > nperm)
			return (fail(c, "bad common symbol"));
		if ((error = parse_name(pol, c, len, NAME_SYMBOL,
		    &common[id - 1].name)) != 0)
			return (error);
		for (j = 0; j < nperm; j++)
			if ((error = parse_perm(pol, c,
			    common[id - 1].perm)) != 0)
				return (error);
		if (!perms_unique(common[id - 1].perm) ||
		    names_add(names, common[id - 1].name, id) != 0)
			return (fail(c, "duplicate common symbol name"));
	}
	*commonp = common;
	*ncommonp = n;
	return (0);
}

static bool
term_valid(const struct sebsd_term *t)
{
	uint32_t attr;

	attr = t->attr;
	switch (t->kind) {
	case SEBSD_TERM_NOT:
	case SEBSD_TERM_AND:
	case SEBSD_TERM_OR:
		return (true);
	case SEBSD_TERM_COMPARE:
		if ((attr & SEBSD_CON_LEVELS) != 0)
			return ((attr & ~SEBSD_CON_LEVELS) == 0 &&
			    (attr & (attr - 1)) == 0 &&
			    t->op >= SEBSD_OP_EQ && t->op <= SEBSD_OP_INCOMP);
		break;
	case SEBSD_TERM_NAMES:
		attr &= ~SEBSD_CON_TARGET;
		break;
	default:
		return (false);
	}
	return ((attr == SEBSD_CON_USER || attr == SEBSD_CON_ROLE ||
	    attr == SEBSD_CON_TYPE) &&
	    (t->op == SEBSD_OP_EQ || t->op == SEBSD_OP_NE));
}

static int
parse_names(struct sebsd_policy *pol, struct cursor *c, struct sebsd_term *t)
{
	struct sebsd_ebitmap incl = { 0 }, excl = { 0 };
	uint32_t flags;
	int error;

	if ((error = parse_ebitmap(pol, c, &t->names)) != 0 ||
	    (error = parse_ebitmap(pol, c, &incl)) != 0 ||
	    (error = parse_ebitmap(pol, c, &excl)) != 0 ||
	    (error = cur_u32(c, &flags)) != 0)
		return (error);
	if ((t->attr & SEBSD_CON_TYPE) == 0 &&
	    (incl.n != 0 || excl.n != 0 || flags != 0))
		return (fail(c, "bad constraint"));
	return (0);
}

static int
parse_constraint(struct sebsd_policy *pol, struct cursor *c,
    struct sebsd_constraint *con)
{
	struct sebsd_term *t;
	uint32_t depth, i;
	int error;

	if ((error = cur_u32(c, &con->av)) != 0 ||
	    (error = cur_count(c, 3 * sizeof(uint32_t), &con->nterm)) != 0)
		return (error);
	con->term = alloc_array(pol, con->nterm, sizeof(*con->term));
	depth = 0;
	for (i = 0; i < con->nterm; i++) {
		t = &con->term[i];
		if ((error = cur_u32(c, &t->kind)) != 0 ||
		    (error = cur_u32(c, &t->attr)) != 0 ||
		    (error = cur_u32(c, &t->op)) != 0)
			return (error);
		if (!term_valid(t))
			return (fail(c, "bad constraint"));
		switch (t->kind) {
		case SEBSD_TERM_NOT:
			if (depth < 1)
				return (fail(c, "bad constraint"));
			break;
		case SEBSD_TERM_AND:
		case SEBSD_TERM_OR:
			if (depth < 2)
				return (fail(c, "bad constraint"));
			depth--;
			break;
		default:
			if (depth == SEBSD_CON_DEPTH)
				return (fail(c, "constraint too deep"));
			depth++;
			break;
		}
		if (t->kind == SEBSD_TERM_NAMES &&
		    (error = parse_names(pol, c, t)) != 0)
			return (error);
	}
	if (depth != 1)
		return (fail(c, "bad constraint"));
	return (0);
}

static int
parse_classes(struct sebsd_policy *pol, struct cursor *c,
    struct common *common, uint32_t ncommon, struct sebsd_names *cnames)
{
	struct sebsd_class *cls;
	const char *cname;
	uint32_t primary, n, i, j, len, clen, id, nprim, nperm, ncon, nvt, cid;
	uint32_t def[4];
	int error;

	if ((error = cur_u32(c, &primary)) != 0 ||
	    (error = cur_count(c, 44, &n)) != 0)
		return (error);
	if (primary > n || n > UINT16_MAX)
		return (fail(c, "bad primary count"));
	pol->nclass = n;
	pol->cls = alloc_array(pol, n, sizeof(*pol->cls));
	names_init(pol, &pol->class_names, n);
	for (i = 0; i < n; i++) {
		if ((error = cur_u32(c, &len)) != 0 ||
		    (error = cur_u32(c, &clen)) != 0 ||
		    (error = cur_u32(c, &id)) != 0 ||
		    (error = cur_u32(c, &nprim)) != 0 ||
		    (error = cur_u32(c, &nperm)) != 0 ||
		    (error = cur_count(c, 8, &ncon)) != 0)
			return (error);
		if (id == 0 || id > n || pol->cls[id - 1].name != NULL ||
		    nperm > SEBSD_NPERM)
			return (fail(c, "bad class"));
		cls = &pol->cls[id - 1];
		if ((error = parse_name(pol, c, len, NAME_SYMBOL,
		    &cls->name)) != 0)
			return (error);
		cid = 0;
		if (clen != 0) {
			if ((error = parse_name(pol, c, clen, NAME_SYMBOL,
			    &cname)) != 0)
				return (error);
			cid = sebsd_names_find(cnames, cname, clen);
			if (cid == 0 || cid > ncommon)
				return (fail(c, "class with unknown common"));
			memcpy(cls->perm, common[cid - 1].perm,
			    sizeof(cls->perm));
			cls->process_like = strcmp(cname, "socket") == 0;
		}
		for (j = 0; j < nperm; j++)
			if ((error = parse_perm(pol, c, cls->perm)) != 0)
				return (error);
		if (!perms_unique(cls->perm))
			return (fail(c, "duplicate permission name"));
		for (j = 0, len = 0; j < SEBSD_NPERM; j++)
			len += cls->perm[j] != NULL;
		if (nprim > len)
			return (fail(c, "bad primary count"));
		cls->nconstraint = ncon;
		cls->constraint = alloc_array(pol, ncon,
		    sizeof(*cls->constraint));
		for (j = 0; j < ncon; j++)
			if ((error = parse_constraint(pol, c,
			    &cls->constraint[j])) != 0)
				return (error);
		if ((error = cur_u32(c, &nvt)) != 0)
			return (error);
		if (nvt != 0)
			return (fail(c, "validatetrans not supported"));
		for (j = 0; j < 4; j++)
			if ((error = cur_u32(c, &def[j])) != 0)
				return (error);
		if (def[0] > SEBSD_DEF_TARGET || def[1] > SEBSD_DEF_TARGET ||
		    def[2] > SEBSD_DEF_GLBLUB || def[3] > SEBSD_DEF_TARGET)
			return (fail(c, "bad class default"));
		cls->def_user = def[0];
		cls->def_role = def[1];
		cls->def_range = def[2];
		cls->def_type = def[3];
		if (strcmp(cls->name, "process") == 0)
			cls->process_like = true;
		if (names_add(&pol->class_names, cls->name, id) != 0)
			return (fail(c, "duplicate class name"));
	}
	return (0);
}

static int
parse_roles(struct sebsd_policy *pol, struct cursor *c)
{
	struct sebsd_role *r;
	struct sebsd_ebitmap dominates;
	uint32_t primary, n, i, len, id, bounds;
	int error;

	if ((error = cur_u32(c, &primary)) != 0 ||
	    (error = cur_count(c, 36, &n)) != 0)
		return (error);
	if (primary > n || n > UINT16_MAX)
		return (fail(c, "bad primary count"));
	pol->nrole = n;
	pol->role = alloc_array(pol, n, sizeof(*pol->role));
	names_init(pol, &pol->role_names, n);
	for (i = 0; i < n; i++) {
		if ((error = cur_u32(c, &len)) != 0 ||
		    (error = cur_u32(c, &id)) != 0)
			return (error);
		if (id == 0 || id > n || pol->role[id - 1].name != NULL)
			return (fail(c, "bad role ID"));
		r = &pol->role[id - 1];
		if ((error = cur_u32(c, &bounds)) != 0 ||
		    (error = parse_name(pol, c, len, NAME_SYMBOL,
		    &r->name)) != 0 ||
		    (error = parse_ebitmap(pol, c, &dominates)) != 0 ||
		    (error = parse_ebitmap(pol, c, &r->types)) != 0)
			return (error);
		if (check_ids(&dominates, n) != 0 || bounds > n ||
		    names_add(&pol->role_names, r->name, id) != 0)
			return (fail(c, "bad role"));
	}
	if (n == 0 || strcmp(pol->role[0].name, "object_r") != 0)
		return (fail(c, "role 1 is not object_r"));
	return (0);
}

static int
parse_types(struct sebsd_policy *pol, struct cursor *c)
{
	struct sebsd_type *t;
	const char *name;
	uint32_t primary, n, i, len, id, kind, bounds;
	int error;

	if ((error = cur_u32(c, &primary)) != 0 ||
	    (error = cur_count(c, 17, &n)) != 0)
		return (error);
	if (primary > n || primary > UINT16_MAX)
		return (fail(c, "bad primary count"));
	pol->ntype = primary;
	pol->type = alloc_array(pol, primary, sizeof(*pol->type));
	names_init(pol, &pol->type_names, n);
	for (i = 0; i < n; i++) {
		if ((error = cur_u32(c, &len)) != 0 ||
		    (error = cur_u32(c, &id)) != 0 ||
		    (error = cur_u32(c, &kind)) != 0 ||
		    (error = cur_u32(c, &bounds)) != 0 ||
		    (error = parse_name(pol, c, len, NAME_SYMBOL, &name)) != 0)
			return (error);
		if (id == 0 || id > primary || bounds > primary ||
		    (kind != TYPE_ALIAS && kind != TYPE_PRIMARY &&
		    kind != TYPE_ATTRIBUTE))
			return (fail(c, "bad type"));
		if (kind != TYPE_ALIAS) {
			t = &pol->type[id - 1];
			if (t->name != NULL)
				return (fail(c, "duplicate type ID"));
			t->name = name;
			t->bounds = bounds;
			t->attr = kind == TYPE_ATTRIBUTE;
		}
		/* Attributes have no name in contexts. */
		if (kind != TYPE_ATTRIBUTE &&
		    names_add(&pol->type_names, name, id) != 0)
			return (fail(c, "duplicate type name"));
	}
	for (i = 0; i < primary; i++)
		if (pol->type[i].name == NULL)
			return (fail(c, "type ID without a type"));
	return (0);
}

static int
parse_users(struct sebsd_policy *pol, struct cursor *c)
{
	struct sebsd_user *u;
	struct sebsd_level def;
	uint32_t primary, n, i, len, id, bounds;
	int error;

	if ((error = cur_u32(c, &primary)) != 0 ||
	    (error = cur_count(c, 60, &n)) != 0)
		return (error);
	if (primary > n || n > UINT16_MAX)
		return (fail(c, "bad primary count"));
	pol->nuser = n;
	pol->user = alloc_array(pol, n, sizeof(*pol->user));
	names_init(pol, &pol->user_names, n);
	for (i = 0; i < n; i++) {
		if ((error = cur_u32(c, &len)) != 0 ||
		    (error = cur_u32(c, &id)) != 0 ||
		    (error = cur_u32(c, &bounds)) != 0)
			return (error);
		if (id == 0 || id > n || pol->user[id - 1].name != NULL ||
		    bounds > n)
			return (fail(c, "bad user"));
		u = &pol->user[id - 1];
		if ((error = parse_name(pol, c, len, NAME_SYMBOL,
		    &u->name)) != 0 ||
		    (error = parse_ebitmap(pol, c, &u->roles)) != 0 ||
		    (error = parse_range(pol, c, &u->low, &u->high)) != 0 ||
		    (error = parse_level(pol, c, &def)) != 0)
			return (error);
		if (names_add(&pol->user_names, u->name, id) != 0)
			return (fail(c, "duplicate user name"));
	}
	return (0);
}

static int
parse_mls_symbols(struct sebsd_policy *pol, struct cursor *c)
{
	struct sebsd_level level;
	const char *name;
	uint32_t primary, n, i, len, id, alias;
	int error;

	/* Booleans: none. */
	if ((error = cur_u32(c, &primary)) != 0 ||
	    (error = cur_u32(c, &n)) != 0)
		return (error);
	if (n != 0)
		return (fail(c, "booleans not supported"));

	/* Sensitivities. */
	if ((error = cur_u32(c, &primary)) != 0 ||
	    (error = cur_count(c, 21, &n)) != 0)
		return (error);
	if (primary > n || primary > UINT16_MAX)
		return (fail(c, "bad primary count"));
	pol->nsens = primary;
	pol->sens = alloc_array(pol, primary, sizeof(*pol->sens));
	names_init(pol, &pol->sens_names, n);
	for (i = 0; i < n; i++) {
		if ((error = cur_u32(c, &len)) != 0 ||
		    (error = cur_u32(c, &alias)) != 0 ||
		    (error = parse_name(pol, c, len, NAME_MLS, &name)) != 0 ||
		    (error = parse_level(pol, c, &level)) != 0)
			return (error);
		id = level.sens;
		if (id == 0 || id > primary ||
		    (alias == 0 && pol->sens[id - 1] != NULL))
			return (fail(c, "bad sensitivity"));
		if (alias == 0)
			pol->sens[id - 1] = name;
		if (names_add(&pol->sens_names, name, id) != 0)
			return (fail(c, "duplicate sensitivity name"));
	}

	/* Categories. */
	if ((error = cur_u32(c, &primary)) != 0 ||
	    (error = cur_count(c, 13, &n)) != 0)
		return (error);
	if (primary > n || primary > UINT16_MAX)
		return (fail(c, "bad primary count"));
	pol->ncat = primary;
	pol->cat = alloc_array(pol, primary, sizeof(*pol->cat));
	names_init(pol, &pol->cat_names, n);
	for (i = 0; i < n; i++) {
		if ((error = cur_u32(c, &len)) != 0 ||
		    (error = cur_u32(c, &id)) != 0 ||
		    (error = cur_u32(c, &alias)) != 0 ||
		    (error = parse_name(pol, c, len, NAME_MLS, &name)) != 0)
			return (error);
		if (id == 0 || id > primary ||
		    (alias == 0 && pol->cat[id - 1] != NULL))
			return (fail(c, "bad category"));
		if (alias == 0)
			pol->cat[id - 1] = name;
		if (names_add(&pol->cat_names, name, id) != 0)
			return (fail(c, "duplicate category name"));
	}
	for (i = 0; i < pol->nsens; i++)
		if (pol->sens[i] == NULL)
			return (fail(c, "sensitivity ID without a name"));
	for (i = 0; i < pol->ncat; i++)
		if (pol->cat[i] == NULL)
			return (fail(c, "category ID without a name"));
	return (0);
}

/* Access vector rules. */

/* The table of a rule, or NULL for an extended permission rule. */
static struct sebsd_avtab *
avtab_of(struct sebsd_policy *pol, uint16_t kind)
{

	if ((kind & (SEBSD_AV_ALLOW | SEBSD_AV_AUDITALLOW |
	    SEBSD_AV_DONTAUDIT)) != 0)
		return (&pol->av);
	if ((kind & (SEBSD_AV_TRANSITION | SEBSD_AV_MEMBER |
	    SEBSD_AV_CHANGE)) != 0)
		return (&pol->tt);
	return (NULL);
}

const struct sebsd_avrule *
sebsd_avtab_find(const struct sebsd_avtab *tab, uint32_t src, uint32_t tgt,
    uint32_t cls)
{
	const struct sebsd_avrule *r;
	uint32_t h, i;

	if (tab->index.slot == NULL)
		return (NULL);
	for (h = key_hash(src, tgt, cls);; h++) {
		i = tab->index.slot[h & tab->index.mask];
		if (i == 0)
			return (NULL);
		r = &tab->rule[i - 1];
		if (r->src == src && r->tgt == tgt && r->cls == cls)
			return (r);
	}
}

/* The next rule with the same key as r, or NULL. */
const struct sebsd_avrule *
sebsd_avtab_next(const struct sebsd_avtab *tab, const struct sebsd_avrule *r)
{
	const struct sebsd_avrule *n;

	n = r + 1;
	if (n == tab->rule + tab->n || n->src != r->src || n->tgt != r->tgt ||
	    n->cls != r->cls)
		return (NULL);
	return (n);
}

static int
avtab_index(struct sebsd_policy *pol, struct sebsd_avtab *tab,
    struct cursor *c)
{
	const struct sebsd_avrule *r, *prev;
	uint32_t i;

	index_init(pol, &tab->index, tab->n);
	prev = NULL;
	for (i = 0; i < tab->n; i++) {
		r = &tab->rule[i];
		if (prev != NULL && r->src == prev->src &&
		    r->tgt == prev->tgt && r->cls == prev->cls)
			continue;
		if (sebsd_avtab_find(tab, r->src, r->tgt, r->cls) != NULL)
			return (fail(c, "access vector rules not grouped"));
		index_add(pol, &tab->index, key_hash(r->src, r->tgt, r->cls),
		    i);
		prev = r;
	}
	return (0);
}

static int
parse_avtab(struct sebsd_policy *pol, struct cursor *c)
{
	const uint8_t *p, *save;
	struct sebsd_avrule *r;
	struct sebsd_avtab *tab;
	uint32_t n, i;
	uint16_t src, tgt, cls, kind;
	size_t left;
	int error;

	if ((error = cur_count(c, 12, &n)) != 0)
		return (error);
	/* The first pass counts the rules of each group. */
	save = c->p;
	left = c->left;
	for (i = 0; i < n; i++) {
		if ((error = cur_u16(c, &src)) != 0 ||
		    (error = cur_u16(c, &tgt)) != 0 ||
		    (error = cur_u16(c, &cls)) != 0 ||
		    (error = cur_u16(c, &kind)) != 0)
			return (error);
		kind &= ~SEBSD_AV_ENABLED;
		if (!powerof2(kind) || (kind & 0x0777) == 0)
			return (fail(c, "bad access vector rule kind"));
		if (src == 0 || tgt == 0 || cls == 0 || src > pol->ntype ||
		    tgt > pol->ntype || cls > pol->nclass)
			return (fail(c, "bad access vector rule key"));
		tab = avtab_of(pol, kind);
		if (tab != NULL) {
			tab->n++;
			error = cur_bytes(c, 4, &p);
		} else if ((error = cur_bytes(c, 2 + 32, &p)) == 0 &&
		    (p[0] < SEBSD_XP_IOCTLFUNC || p[0] > SEBSD_XP_NLMSG))
			error = fail(c, "bad extended permission");
		if (error != 0)
			return (error);
	}
	pol->av.rule = alloc_array(pol, pol->av.n, sizeof(struct sebsd_avrule));
	pol->tt.rule = alloc_array(pol, pol->tt.n, sizeof(struct sebsd_avrule));
	pol->av.n = pol->tt.n = 0;
	c->p = save;
	c->left = left;
	for (i = 0; i < n; i++) {
		(void)cur_u16(c, &src);
		(void)cur_u16(c, &tgt);
		(void)cur_u16(c, &cls);
		(void)cur_u16(c, &kind);
		kind &= ~SEBSD_AV_ENABLED;
		if ((tab = avtab_of(pol, kind)) == NULL) {
			(void)cur_bytes(c, 2 + 32, &p);
			continue;
		}
		r = &tab->rule[tab->n++];
		r->src = src;
		r->tgt = tgt;
		r->cls = cls;
		r->kind = kind;
		(void)cur_u32(c, &r->u.av);
		if (tab == &pol->tt && (r->u.type == 0 ||
		    r->u.type > pol->ntype || pol->type[r->u.type - 1].attr))
			return (fail(c, "bad type rule"));
	}
	if ((error = avtab_index(pol, &pol->av, c)) != 0)
		return (error);
	return (avtab_index(pol, &pol->tt, c));
}

/* Role and range transitions, role allow rules. */

const struct sebsd_roletrans *
sebsd_roletrans_find(const struct sebsd_policy *pol, uint32_t role,
    uint32_t type, uint32_t cls)
{
	const struct sebsd_roletrans *rt;
	uint32_t h, i;

	if (pol->roletrans_index.slot == NULL)
		return (NULL);
	for (h = key_hash(role, type, cls);; h++) {
		i = pol->roletrans_index.slot[h & pol->roletrans_index.mask];
		if (i == 0)
			return (NULL);
		rt = &pol->roletrans[i - 1];
		if (rt->role == role && rt->type == type && rt->cls == cls)
			return (rt);
	}
}

static int
parse_transitions(struct sebsd_policy *pol, struct cursor *c)
{
	struct sebsd_roletrans *rt;
	uint32_t n, i;
	int error;

	if ((error = cur_count(c, 16, &n)) != 0)
		return (error);
	pol->roletrans = alloc_array(pol, n, sizeof(*pol->roletrans));
	index_init(pol, &pol->roletrans_index, n);
	for (i = 0; i < n; i++) {
		rt = &pol->roletrans[i];
		if ((error = cur_u32(c, &rt->role)) != 0 ||
		    (error = cur_u32(c, &rt->type)) != 0 ||
		    (error = cur_u32(c, &rt->newrole)) != 0 ||
		    (error = cur_u32(c, &rt->cls)) != 0)
			return (error);
		if (rt->role == 0 || rt->role > pol->nrole || rt->type == 0 ||
		    rt->type > pol->ntype || rt->newrole == 0 ||
		    rt->newrole > pol->nrole || rt->cls == 0 ||
		    rt->cls > pol->nclass)
			return (fail(c, "bad role transition"));
		if (sebsd_roletrans_find(pol, rt->role, rt->type,
		    rt->cls) != NULL)
			return (fail(c, "duplicate role transition"));
		index_add(pol, &pol->roletrans_index,
		    key_hash(rt->role, rt->type, rt->cls), i);
	}
	if ((error = cur_count(c, 8, &n)) != 0)
		return (error);
	pol->nroleallow = n;
	pol->roleallow = alloc_array(pol, 2 * n, sizeof(*pol->roleallow));
	for (i = 0; i < 2 * n; i++) {
		if ((error = cur_u32(c, &pol->roleallow[i])) != 0)
			return (error);
		if (pol->roleallow[i] == 0 || pol->roleallow[i] > pol->nrole)
			return (fail(c, "bad role allow rule"));
	}
	return (0);
}

const struct sebsd_rangetrans *
sebsd_rangetrans_find(const struct sebsd_policy *pol, uint32_t stype,
    uint32_t ttype, uint32_t cls)
{
	const struct sebsd_rangetrans *rt;
	uint32_t h, i;

	if (pol->rangetrans_index.slot == NULL)
		return (NULL);
	for (h = key_hash(stype, ttype, cls);; h++) {
		i = pol->rangetrans_index.slot[h & pol->rangetrans_index.mask];
		if (i == 0)
			return (NULL);
		rt = &pol->rangetrans[i - 1];
		if (rt->stype == stype && rt->ttype == ttype && rt->cls == cls)
			return (rt);
	}
}

/* Filename transitions. */

static const struct sebsd_ftrans *
ftrans_find(const struct sebsd_policy *pol, uint32_t ttype, uint32_t cls,
    const char *name, size_t len)
{
	const struct sebsd_ftrans *ft;
	uint32_t h, i;

	if (pol->ftrans_index.slot == NULL)
		return (NULL);
	h = fnv_32_buf(name, len, key_hash(ttype, cls, 0));
	for (;; h++) {
		i = pol->ftrans_index.slot[h & pol->ftrans_index.mask];
		if (i == 0)
			return (NULL);
		ft = &pol->ftrans[i - 1];
		if (ft->ttype == ttype && ft->cls == cls &&
		    ft->namelen == len && memcmp(ft->name, name, len) == 0)
			return (ft);
	}
}

uint32_t
sebsd_ftrans_type(const struct sebsd_policy *pol, uint32_t stype,
    uint32_t ttype, uint32_t cls, const char *name, size_t len)
{
	const struct sebsd_ftrans *ft;
	uint32_t i;

	ft = ftrans_find(pol, ttype, cls, name, len);
	if (ft == NULL)
		return (0);
	for (i = 0; i < ft->nitem; i++)
		if (sebsd_eb_test(&ft->item[i].stypes, stype - 1))
			return (ft->item[i].otype);
	return (0);
}

static int
ftrans_add(struct sebsd_policy *pol, struct cursor *c, struct sebsd_ftrans *ft,
    uint32_t i)
{
	uint32_t j;

	if (ft->ttype == 0 || ft->ttype > pol->ntype || ft->cls == 0 ||
	    ft->cls > pol->nclass)
		return (fail(c, "bad filename transition"));
	for (j = 0; j < ft->nitem; j++)
		if (ft->item[j].otype == 0 || ft->item[j].otype > pol->ntype ||
		    pol->type[ft->item[j].otype - 1].attr ||
		    check_ids(&ft->item[j].stypes, pol->ntype) != 0)
			return (fail(c, "bad filename transition"));
	if (ftrans_find(pol, ft->ttype, ft->cls, ft->name, ft->namelen) != NULL)
		return (fail(c, "duplicate filename transition"));
	index_add(pol, &pol->ftrans_index,
	    fnv_32_buf(ft->name, ft->namelen, key_hash(ft->ttype, ft->cls, 0)),
	    i);
	return (0);
}

static int
parse_ftrans(struct sebsd_policy *pol, struct cursor *c)
{
	struct sebsd_ftrans *ft;
	struct sebsd_ftitem *items;
	struct sebsd_ebnode *node;
	uint32_t n, i, j, len, stype, otype;
	int error;

	if ((error = cur_count(c, 17, &n)) != 0)
		return (error);
	pol->ftrans = alloc_array(pol, n, sizeof(*pol->ftrans));
	index_init(pol, &pol->ftrans_index, n);
	if (c->version >= POLICY_VERSION_FTRANS) {
		pol->nftrans = n;
		for (i = 0; i < n; i++) {
			ft = &pol->ftrans[i];
			if ((error = cur_u32(c, &len)) != 0 ||
			    (error = parse_name(pol, c, len, NAME_FILE,
			    &ft->name)) != 0 ||
			    (error = cur_u32(c, &ft->ttype)) != 0 ||
			    (error = cur_u32(c, &ft->cls)) != 0 ||
			    (error = cur_count(c, 16, &ft->nitem)) != 0)
				return (error);
			ft->namelen = len;
			ft->item = alloc_array(pol, ft->nitem,
			    sizeof(*ft->item));
			for (j = 0; j < ft->nitem; j++)
				if ((error = parse_ebitmap(pol, c,
				    &ft->item[j].stypes)) != 0 ||
				    (error = cur_u32(c,
				    &ft->item[j].otype)) != 0)
					return (error);
			if ((error = ftrans_add(pol, c, ft, i)) != 0)
				return (error);
		}
		return (0);
	}

	/*
	 * Before version 33 each entry has one source type, and the entries of
	 * one key are adjacent.  Each entry becomes one item with a single-bit
	 * source set; the items of a key share one array.
	 */
	items = alloc_array(pol, n, sizeof(*items));
	pol->nftrans = 0;
	ft = NULL;
	for (i = 0; i < n; i++) {
		const char *name;
		uint32_t ttype, cls;

		if ((error = cur_u32(c, &len)) != 0 ||
		    (error = parse_name(pol, c, len, NAME_FILE, &name)) != 0 ||
		    (error = cur_u32(c, &stype)) != 0 ||
		    (error = cur_u32(c, &ttype)) != 0 ||
		    (error = cur_u32(c, &cls)) != 0 ||
		    (error = cur_u32(c, &otype)) != 0)
			return (error);
		if (stype == 0 || stype > pol->ntype)
			return (fail(c, "bad filename transition"));
		if (ft == NULL || ft->ttype != ttype || ft->cls != cls ||
		    ft->namelen != len || memcmp(ft->name, name, len) != 0) {
			if (ft != NULL && (error = ftrans_add(pol, c, ft,
			    pol->nftrans - 1)) != 0)
				return (error);
			ft = &pol->ftrans[pol->nftrans++];
			ft->name = name;
			ft->namelen = len;
			ft->ttype = ttype;
			ft->cls = cls;
			ft->item = &items[i];
		}
		node = sebsd_policy_alloc(pol, sizeof(*node));
		node->start = (stype - 1) & ~63U;
		node->map = 1ULL << ((stype - 1) & 63);
		items[i].otype = otype;
		items[i].stypes.n = 1;
		items[i].stypes.node = node;
		ft->nitem++;
	}
	if (ft != NULL)
		return (ftrans_add(pol, c, ft, pol->nftrans - 1));
	return (0);
}

/* Object contexts: initial SIDs, file systems, network objects. */

static int
parse_ocontexts(struct sebsd_policy *pol, struct cursor *c, uint32_t nocon)
{
	struct sebsd_context ctx, ctx2;
	struct sebsd_fsuse *fu;
	const char *name;
	uint32_t n, i, j, sid, len, v;
	int error, list;

	for (list = 0; list < (int)nocon; list++) {
		if ((error = cur_count(c, 8, &n)) != 0)
			return (error);
		if (list == 5) {
			if (n > SEBSD_FSTYPE_MAX)
				return (fail(c, "too many fs_use rules"));
			pol->nfsuse = n;
			pol->fsuse = alloc_array(pol, n, sizeof(*pol->fsuse));
		}
		if (list >= 7 && n != 0)
			return (fail(c, "InfiniBand contexts not supported"));
		for (i = 0; i < n; i++) {
			switch (list) {
			case 0:		/* initial SIDs */
				if ((error = cur_u32(c, &sid)) != 0 ||
				    (error = parse_context(pol, c, &ctx)) != 0)
					return (error);
				if (sid == 0 || sid > SEBSD_NISID ||
				    (pol->isid_set & (1U << sid)) != 0)
					return (fail(c, "bad initial SID"));
				pol->isid[sid] = ctx;
				pol->isid_set |= 1U << sid;
				continue;
			case 1:		/* fs */
			case 3:		/* netif */
				if ((error = cur_u32(c, &len)) != 0 ||
				    (error = parse_name(pol, c, len, NAME_FS,
				    &name)) != 0 ||
				    (error = parse_context(pol, c,
				    &ctx)) != 0 ||
				    (error = parse_context(pol, c,
				    &ctx2)) != 0)
					return (error);
				if (check_context(pol, &ctx2) != 0)
					return (fail(c, "bad object context"));
				break;
			case 2:		/* port */
				for (j = 0; j < 3; j++)
					if ((error = cur_u32(c, &v)) != 0)
						return (error);
				if ((error = parse_context(pol, c, &ctx)) != 0)
					return (error);
				break;
			case 4:		/* node */
			case 6:		/* node6 */
				for (j = 0; j < (list == 4 ? 2U : 8U); j++)
					if ((error = cur_u32(c, &v)) != 0)
						return (error);
				if ((error = parse_context(pol, c, &ctx)) != 0)
					return (error);
				break;
			case 5:		/* fs_use */
				fu = &pol->fsuse[i];
				if ((error = cur_u32(c, &fu->behavior)) != 0 ||
				    (error = cur_u32(c, &len)) != 0 ||
				    (error = parse_name(pol, c, len, NAME_FS,
				    &fu->name)) != 0 ||
				    (error = parse_context(pol, c,
				    &fu->ctx)) != 0)
					return (error);
				if (fu->behavior < SEBSD_FS_XATTR ||
				    fu->behavior > SEBSD_FS_TASK)
					return (fail(c, "bad fs_use behavior"));
				ctx = fu->ctx;
				for (j = 0; j < i; j++)
					if (strcmp(pol->fsuse[j].name,
					    fu->name) == 0)
						return (fail(c,
						    "duplicate fs_use"));
				break;
			}
			if (check_context(pol, &ctx) != 0)
				return (fail(c, "bad object context"));
		}
	}
	return (0);
}

static int
parse_genfs(struct sebsd_policy *pol, struct cursor *c)
{
	struct sebsd_genfs *g;
	struct sebsd_genfspath *gp;
	uint32_t n, i, j, len;
	int error;

	if ((error = cur_count(c, 8, &n)) != 0)
		return (error);
	if (n > SEBSD_FSTYPE_MAX)
		return (fail(c, "too many genfscon types"));
	pol->ngenfs = n;
	pol->genfs = alloc_array(pol, n, sizeof(*pol->genfs));
	for (i = 0; i < n; i++) {
		g = &pol->genfs[i];
		if ((error = cur_u32(c, &len)) != 0 ||
		    (error = parse_name(pol, c, len, NAME_FS,
		    &g->fstype)) != 0 ||
		    (error = cur_count(c, 32, &g->npath)) != 0)
			return (error);
		for (j = 0; j < i; j++)
			if (strcmp(pol->genfs[j].fstype, g->fstype) == 0)
				return (fail(c, "duplicate genfscon"));
		g->path = alloc_array(pol, g->npath, sizeof(*g->path));
		for (j = 0; j < g->npath; j++) {
			gp = &g->path[j];
			if ((error = cur_u32(c, &gp->len)) != 0 ||
			    (error = parse_name(pol, c, gp->len, NAME_PATH,
			    &gp->path)) != 0 ||
			    (error = cur_u32(c, &gp->cls)) != 0 ||
			    (error = parse_context(pol, c, &gp->ctx)) != 0)
				return (error);
			if (gp->cls > pol->nclass ||
			    check_context(pol, &gp->ctx) != 0)
				return (fail(c, "bad genfscon"));
		}
	}
	return (0);
}

/* Checks that need all symbol tables. */

static int
check_bounds(const struct sebsd_policy *pol, uint32_t t)
{
	uint32_t depth, b;

	for (depth = 0, b = pol->type[t - 1].bounds; b != 0; depth++) {
		if (depth >= SEBSD_BOUNDS_DEPTH || pol->type[b - 1].attr)
			return (EINVAL);
		b = pol->type[b - 1].bounds;
	}
	return (0);
}

static int
check_constraint(const struct sebsd_policy *pol, struct cursor *c,
    const struct sebsd_constraint *con)
{
	const struct sebsd_term *t;
	uint32_t i, max;

	for (i = 0; i < con->nterm; i++) {
		t = &con->term[i];
		if (t->kind != SEBSD_TERM_NAMES)
			continue;
		if ((t->attr & SEBSD_CON_USER) != 0)
			max = pol->nuser;
		else if ((t->attr & SEBSD_CON_ROLE) != 0)
			max = pol->nrole;
		else
			max = pol->ntype;
		if (check_ids(&t->names, max) != 0)
			return (fail(c, "bad constraint name"));
	}
	return (0);
}

static int
check_policy(struct sebsd_policy *pol, struct cursor *c)
{
	const struct sebsd_class *cls;
	uint32_t i, j;
	int error;

	for (i = 0; i < pol->nrole; i++)
		if (check_ids(&pol->role[i].types, pol->ntype) != 0)
			return (fail(c, "bad role types"));
	for (i = 0; i < pol->ntype; i++)
		if (check_bounds(pol, i + 1) != 0)
			return (fail(c, "bad type bounds"));
	for (i = 0; i < pol->nuser; i++) {
		if (check_ids(&pol->user[i].roles, pol->nrole) != 0 ||
		    check_level(pol, &pol->user[i].low) != 0 ||
		    check_level(pol, &pol->user[i].high) != 0 ||
		    !sebsd_level_dom(&pol->user[i].high, &pol->user[i].low))
			return (fail(c, "bad user"));
	}
	for (i = 0; i < pol->nclass; i++) {
		cls = &pol->cls[i];
		if (cls->name == NULL)
			return (fail(c, "class ID without a class"));
		for (j = 0; j < cls->nconstraint; j++)
			if ((error = check_constraint(pol, c,
			    &cls->constraint[j])) != 0)
				return (error);
	}
	return (0);
}

static int
build_kmap(struct sebsd_policy *pol)
{
	const struct sebsd_class *cls;
	struct sebsd_kmap *km;
	const char *const *kp;
	int kc, i, j;

	for (kc = 0; kc < SEBSD_KC_NUM; kc++) {
		km = &pol->kmap[kc];
		km->cls = sebsd_names_find(&pol->class_names, kc_name[kc],
		    strlen(kc_name[kc]));
		if (km->cls == 0) {
			if (pol->unknown == SEBSD_UNKNOWN_REJECT)
				return (EINVAL);
			continue;
		}
		cls = &pol->cls[km->cls - 1];
		for (kp = kc_perms[kc], i = 0; kp[i] != NULL; i++) {
			for (j = 0; j < SEBSD_NPERM; j++)
				if (cls->perm[j] != NULL &&
				    strcmp(cls->perm[j], kp[i]) == 0)
					break;
			if (j == SEBSD_NPERM) {
				if (pol->unknown == SEBSD_UNKNOWN_REJECT)
					return (EINVAL);
				continue;
			}
			km->known |= 1U << i;
			km->pbit[i] = 1U << j;
		}
	}
	return (0);
}

int
sebsd_policy_load(const void *data, size_t len, struct sebsd_policy **polp,
    const char **whyp)
{
	struct sebsd_names common_names;
	struct sebsd_ebitmap caps;
	struct sebsd_policy *pol;
	struct common *common;
	struct cursor c;
	const uint8_t *p;
	uint32_t v, config, nsym, nocon, ncommon, i;
	int error;

	*polp = NULL;
	*whyp = NULL;
	if (len > SEBSD_POLICY_MAX) {
		*whyp = "policy too large";
		return (EFBIG);
	}
	c.p = data;
	c.left = len;
	c.version = 0;
	c.why = NULL;
	pol = sebsd_malloc(sizeof(*pol));
	common = NULL;
	ncommon = 0;

	if ((error = cur_u32(&c, &v)) != 0)
		goto out;
	if (v != POLICY_MAGIC) {
		error = fail(&c, "bad magic");
		goto out;
	}
	if ((error = cur_u32(&c, &v)) != 0)
		goto out;
	if (v != sizeof(POLICY_SIGNATURE) - 1 ||
	    (error = cur_bytes(&c, v, &p)) != 0 ||
	    memcmp(p, POLICY_SIGNATURE, v) != 0) {
		error = fail(&c, "bad signature");
		goto out;
	}
	if ((error = cur_u32(&c, &pol->version)) != 0)
		goto out;
	if (pol->version < POLICY_VERSION_MIN ||
	    pol->version > POLICY_VERSION_MAX) {
		error = fail(&c, "unsupported policy version");
		goto out;
	}
	c.version = pol->version;
	if ((error = cur_u32(&c, &config)) != 0)
		goto out;
	if ((config & CONFIG_MLS) == 0 ||
	    (config & (CONFIG_REJECT_UNKNOWN | CONFIG_ALLOW_UNKNOWN)) ==
	    (CONFIG_REJECT_UNKNOWN | CONFIG_ALLOW_UNKNOWN)) {
		error = fail(&c, "bad policy config");
		goto out;
	}
	pol->unknown = (config & CONFIG_REJECT_UNKNOWN) != 0 ?
	    SEBSD_UNKNOWN_REJECT : (config & CONFIG_ALLOW_UNKNOWN) != 0 ?
	    SEBSD_UNKNOWN_ALLOW : SEBSD_UNKNOWN_DENY;
	if ((error = cur_u32(&c, &nsym)) != 0 ||
	    (error = cur_u32(&c, &nocon)) != 0)
		goto out;
	if (nsym != POLICY_SYMBOLS ||
	    nocon != (pol->version >= 31 ? 9U : 7U)) {
		error = fail(&c, "bad section counts");
		goto out;
	}
	if ((error = parse_ebitmap(pol, &c, &caps)) != 0)
		goto out;
	if (caps.n != 0 && caps.node[0].start == 0)
		pol->caps = caps.node[0].map;
	if ((error = parse_ebitmap(pol, &c, &pol->permissive)) != 0 ||
	    (error = parse_commons(pol, &c, &common, &ncommon,
	    &common_names)) != 0 ||
	    (error = parse_classes(pol, &c, common, ncommon,
	    &common_names)) != 0 ||
	    (error = parse_roles(pol, &c)) != 0 ||
	    (error = parse_types(pol, &c)) != 0 ||
	    (error = parse_users(pol, &c)) != 0 ||
	    (error = parse_mls_symbols(pol, &c)) != 0 ||
	    (error = parse_avtab(pol, &c)) != 0)
		goto out;
	if (sebsd_eb_test(&pol->permissive, 0) ||
	    check_ids(&pol->permissive, pol->ntype + 1) != 0) {
		error = fail(&c, "bad permissive types");
		goto out;
	}
	/* Conditional rules: none. */
	if ((error = cur_u32(&c, &v)) != 0)
		goto out;
	if (v != 0) {
		error = fail(&c, "conditional rules not supported");
		goto out;
	}
	if ((error = parse_transitions(pol, &c)) != 0 ||
	    (error = parse_ftrans(pol, &c)) != 0 ||
	    (error = parse_ocontexts(pol, &c, nocon)) != 0 ||
	    (error = parse_genfs(pol, &c)) != 0)
		goto out;

	/* Range transitions. */
	if ((error = cur_count(&c, 24, &pol->nrangetrans)) != 0)
		goto out;
	pol->rangetrans = alloc_array(pol, pol->nrangetrans,
	    sizeof(*pol->rangetrans));
	index_init(pol, &pol->rangetrans_index, pol->nrangetrans);
	for (i = 0; i < pol->nrangetrans; i++) {
		struct sebsd_rangetrans *rt = &pol->rangetrans[i];

		if ((error = cur_u32(&c, &rt->stype)) != 0 ||
		    (error = cur_u32(&c, &rt->ttype)) != 0 ||
		    (error = cur_u32(&c, &rt->cls)) != 0 ||
		    (error = parse_range(pol, &c, &rt->low, &rt->high)) != 0)
			goto out;
		if (rt->stype == 0 || rt->stype > pol->ntype ||
		    rt->ttype == 0 || rt->ttype > pol->ntype ||
		    rt->cls == 0 || rt->cls > pol->nclass ||
		    check_level(pol, &rt->low) != 0 ||
		    check_level(pol, &rt->high) != 0 ||
		    !sebsd_level_dom(&rt->high, &rt->low) ||
		    sebsd_rangetrans_find(pol, rt->stype, rt->ttype,
		    rt->cls) != NULL) {
			error = fail(&c, "bad range transition");
			goto out;
		}
		index_add(pol, &pol->rangetrans_index,
		    key_hash(rt->stype, rt->ttype, rt->cls), i);
	}

	/* Type attribute maps. */
	pol->attrmap = alloc_array(pol, pol->ntype, sizeof(*pol->attrmap));
	for (i = 0; i < pol->ntype; i++) {
		if ((error = parse_ebitmap(pol, &c, &pol->attrmap[i])) != 0)
			goto out;
		if (check_ids(&pol->attrmap[i], pol->ntype) != 0 ||
		    (!pol->type[i].attr &&
		    !sebsd_eb_test(&pol->attrmap[i], i))) {
			error = fail(&c, "bad type attribute map");
			goto out;
		}
	}
	if (c.left != 0) {
		error = fail(&c, "trailing bytes");
		goto out;
	}
	if ((error = check_policy(pol, &c)) != 0)
		goto out;
	for (i = 1; i <= SEBSD_NISID; i++) {
		if ((pol->isid_set & (1U << i)) != 0 &&
		    check_context(pol, &pol->isid[i]) != 0) {
			error = fail(&c, "bad initial SID context");
			goto out;
		}
	}
	v = 1U << SEBSD_SID_KERNEL | 1U << SEBSD_SID_SECURITY |
	    1U << SEBSD_SID_UNLABELED | 1U << SEBSD_SID_FILE |
	    1U << SEBSD_SID_DEVNULL;
	if ((pol->isid_set & v) != v) {
		error = fail(&c, "missing initial SID");
		goto out;
	}
	if ((error = build_kmap(pol)) != 0) {
		c.why = "missing kernel class or permission";
		goto out;
	}
out:
	if (error != 0) {
		*whyp = c.why;
		sebsd_policy_free(pol);
		return (error);
	}
	*polp = pol;
	return (0);
}
