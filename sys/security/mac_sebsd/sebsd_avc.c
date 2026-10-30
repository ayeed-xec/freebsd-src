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
 * SIDs, the access vector cache and the policy load.
 *
 * A SID names one context for the life of the system.  The text table
 * keeps the canonical text of each dynamic SID, so a later policy can map
 * the same SIDs again.  A state holds one policy and the context of each
 * SID under it; a load builds a new state and swaps it in.  Readers that
 * need the state take a reference inside a short smr(9) section.
 *
 * Cache entries live in a fixed table.  Each entry has a sequence counter
 * with the seqc(9) rules, so a lookup takes no lock and stores nothing.
 */

#include <sys/param.h>
#include <sys/systm.h>
#include <sys/kernel.h>
#include <sys/lock.h>
#include <sys/malloc.h>
#include <sys/proc.h>
#include <sys/refcount.h>
#include <sys/sbuf.h>
#include <sys/smr.h>
#include <sys/sx.h>
#include <sys/sysctl.h>

#include <machine/atomic.h>

#include <security/mac_sebsd/sebsd.h>

MALLOC_DEFINE(M_SEBSD, "sebsd", "mac_sebsd policy and labels");

struct sebsd_sidtext {
	struct sebsd_sidtext *next;
	uint32_t	sid;
	uint32_t	hash;
	uint32_t	len;		/* without the NUL */
	char		text[];
};

struct sebsd_sidarr {
	struct sebsd_sidarr *old;	/* old arrays, freed with the state */
	uint32_t	cap;
	const struct sebsd_context *ctx[];	/* by SID; NULL: not valid */
};

struct avc_ent {
	u_int		seq;
	uint32_t	ssid;
	uint32_t	tsid;
	uint32_t	gen;
	uint16_t	kc;
	uint16_t	flags;
	uint32_t	v[3];
};

#define	AVC_SIZE	4096		/* a power of 2 */
#define	AVC_CREATE	0x8000		/* kc bit of a new-SID entry */
#define	AVC_NAMEFREE	0x8000		/* flag: the name does not matter */
#define	SIDHASH_SIZE	1024

volatile u_int sebsd_gen;
volatile uint32_t sebsd_polcaps;

static struct sebsd_state *sebsd_active;
static smr_t sebsd_smr;
static struct sx sebsd_sid_lock;
static struct sebsd_sidtext **sidtext;	/* by SID - SEBSD_NISID - 1 */
static uint32_t nsidtext, capsidtext;
static size_t	sidtext_size;
static struct sebsd_sidtext *sidhash[SIDHASH_SIZE];
static struct avc_ent *avc;

SYSCTL_DECL(_security_mac_sebsd);
SYSCTL_UINT(_security_mac_sebsd, OID_AUTO, sids, CTLFLAG_RD, &nsidtext, 0,
    "Number of dynamic SIDs");

void
sebsd_avc_init(void)
{

	sebsd_smr = smr_create("sebsd", 0, 0);
	sx_init(&sebsd_sid_lock, "sebsd sid");
	avc = malloc(AVC_SIZE * sizeof(*avc), M_SEBSD, M_WAITOK | M_ZERO);
}

static struct avc_ent *
avc_pair(uint32_t ssid, uint32_t tsid, uint32_t kc)
{
	uint32_t h;

	h = ssid * 0x9e3779b1U ^ tsid * 0x85ebca77U ^ kc * 0xc2b2ae3dU;
	h ^= h >> 15;
	return (&avc[h & (AVC_SIZE - 2)]);
}

static bool
avc_lookup(uint32_t ssid, uint32_t tsid, uint32_t kc, u_int gen,
    struct avc_ent *out)
{
	struct avc_ent *e;
	u_int s;
	int i;

	e = avc_pair(ssid, tsid, kc);
	for (i = 0; i < 2; i++, e++) {
		s = atomic_load_acq_int(&e->seq);
		if ((s & 1) != 0)
			continue;
		*out = *e;
		atomic_thread_fence_acq();
		if (atomic_load_int(&e->seq) != s)
			continue;
		if (out->gen == gen && out->ssid == ssid &&
		    out->tsid == tsid && out->kc == kc)
			return (true);
	}
	return (false);
}

static void
avc_insert(uint32_t ssid, uint32_t tsid, uint32_t kc, u_int gen,
    uint16_t flags, uint32_t v0, uint32_t v1, uint32_t v2)
{
	struct avc_ent *e;
	u_int s;

	/*
	 * Update the entry of the key if the second one has it, else use the
	 * first one unless it holds another key of this generation.  The
	 * reads are only a hint; the counter decides who writes.
	 */
	e = avc_pair(ssid, tsid, kc);
	if ((e[1].gen == gen && e[1].ssid == ssid && e[1].tsid == tsid &&
	    e[1].kc == kc) || (e[0].gen == gen && (e[0].ssid != ssid ||
	    e[0].tsid != tsid || e[0].kc != kc)))
		e++;
	s = atomic_load_int(&e->seq);
	if ((s & 1) != 0 || atomic_cmpset_acq_int(&e->seq, s, s + 1) == 0)
		return;
	atomic_thread_fence_rel();
	e->ssid = ssid;
	e->tsid = tsid;
	e->gen = gen;
	e->kc = kc;
	e->flags = flags;
	e->v[0] = v0;
	e->v[1] = v1;
	e->v[2] = v2;
	atomic_store_rel_int(&e->seq, s + 2);
}

struct sebsd_state *
sebsd_state_get(void)
{
	struct sebsd_state *st;

	smr_enter(sebsd_smr);
	st = atomic_load_ptr(&sebsd_active);
	if (st != NULL)
		refcount_acquire(&st->ref);
	smr_exit(sebsd_smr);
	return (st);
}

static void
state_free(struct sebsd_state *st)
{
	struct sebsd_sidarr *a, *next;
	struct sebsd_context *c;
	uint32_t i;

	for (i = SEBSD_NISID + 1; i < st->sids->cap; i++) {
		if ((c = __DECONST(struct sebsd_context *,
		    st->sids->ctx[i])) == NULL)
			continue;
		sebsd_context_free(c);
		free(c, M_SEBSD);
	}
	for (a = st->sids; a != NULL; a = next) {
		next = a->old;
		free(a, M_SEBSD);
	}
	sebsd_policy_free(st->pol);
	free(st, M_SEBSD);
}

void
sebsd_state_put(struct sebsd_state *st)
{

	if (refcount_release(&st->ref))
		state_free(st);
}

const struct sebsd_context *
sebsd_sid_context(const struct sebsd_state *st, uint32_t sid)
{
	const struct sebsd_sidarr *a;
	const struct sebsd_context *c;

	if (sid == 0)
		sid = SEBSD_SID_KERNEL;
	a = atomic_load_ptr(&st->sids);
	atomic_thread_fence_acq();
	c = sid < a->cap ? atomic_load_ptr(&a->ctx[sid]) : NULL;
	if (c == NULL)
		c = a->ctx[SEBSD_SID_UNLABELED];
	return (c);
}

static struct sebsd_sidarr *
sidarr_alloc(uint32_t n)
{
	struct sebsd_sidarr *a;
	uint32_t cap;

	for (cap = 64; cap < n; cap <<= 1)
		;
	a = malloc(offsetof(struct sebsd_sidarr, ctx) + cap * sizeof(a->ctx[0]),
	    M_SEBSD, M_WAITOK | M_ZERO);
	a->cap = cap;
	return (a);
}

/* The context of a SID text under pol, or NULL if it is not valid there. */
static struct sebsd_context *
text_context(const struct sebsd_policy *pol, const struct sebsd_sidtext *t)
{
	struct sebsd_context c, *nc;

	if (sebsd_context_parse(pol, t->text, t->len, &c) != 0)
		return (NULL);
	if (!sebsd_context_valid(pol, &c)) {
		sebsd_context_free(&c);
		return (NULL);
	}
	nc = malloc(sizeof(*nc), M_SEBSD, M_WAITOK);
	*nc = c;
	return (nc);
}

/*
 * Find the SID of a canonical context text, or make it if create is
 * true.  ENOENT: the text has no SID and create is false.
 */
static int
text_sid(const char *text, size_t len, bool create, uint32_t *sidp)
{
	struct sebsd_sidarr *a, *na;
	struct sebsd_sidtext *t, **nt;
	struct sebsd_state *st;
	struct sebsd_context *c;
	uint32_t h, sid;

	h = fnv_32_buf(text, len, FNV1_32_INIT);
	sx_xlock(&sebsd_sid_lock);
	for (t = sidhash[h % SIDHASH_SIZE]; t != NULL; t = t->next) {
		if (t->hash == h && t->len == len &&
		    memcmp(t->text, text, len) == 0) {
			*sidp = t->sid;
			sx_xunlock(&sebsd_sid_lock);
			return (0);
		}
	}
	if (!create) {
		sx_xunlock(&sebsd_sid_lock);
		return (ENOENT);
	}
	if (nsidtext == SEBSD_SID_MAX ||
	    sidtext_size + len + 1 > SEBSD_SIDTEXT_MAX) {
		sx_xunlock(&sebsd_sid_lock);
		return (ENOMEM);
	}
	sidtext_size += len + 1;
	if (nsidtext == capsidtext) {
		capsidtext = capsidtext == 0 ? 256 : capsidtext * 2;
		nt = malloc(capsidtext * sizeof(*nt), M_SEBSD, M_WAITOK);
		if (sidtext != NULL)
			memcpy(nt, sidtext, nsidtext * sizeof(*nt));
		free(sidtext, M_SEBSD);
		sidtext = nt;
	}
	t = malloc(sizeof(*t) + len + 1, M_SEBSD, M_WAITOK);
	memcpy(t->text, text, len);
	t->text[len] = '\0';
	t->len = len;
	t->hash = h;
	t->sid = sid = SEBSD_NISID + 1 + nsidtext;
	t->next = sidhash[h % SIDHASH_SIZE];
	sidhash[h % SIDHASH_SIZE] = t;
	sidtext[nsidtext++] = t;

	/* The load holds the SID lock, so the active state cannot change. */
	st = sebsd_active;
	c = text_context(st->pol, t);
	a = st->sids;
	if (sid >= a->cap) {
		na = sidarr_alloc(sid + 1);
		memcpy(na->ctx, a->ctx, a->cap * sizeof(a->ctx[0]));
		na->old = a;
		na->ctx[sid] = c;
		atomic_store_rel_ptr((volatile uintptr_t *)&st->sids,
		    (uintptr_t)na);
	} else
		atomic_store_rel_ptr((volatile uintptr_t *)&a->ctx[sid],
		    (uintptr_t)c);
	sx_xunlock(&sebsd_sid_lock);
	*sidp = sid;
	return (0);
}

int
sebsd_context_to_sid(const struct sebsd_state *st,
    const struct sebsd_context *c, bool create, uint32_t *sidp)
{
	const struct sebsd_policy *pol;
	size_t len;
	char *buf;
	int error;
	uint32_t i;

	pol = st->pol;
	for (i = 1; i <= SEBSD_NISID; i++) {
		if ((pol->isid_set & (1U << i)) != 0 &&
		    sebsd_context_eq(&pol->isid[i], c)) {
			*sidp = i;
			return (0);
		}
	}
	buf = malloc(SEBSD_CONTEXT_MAX, M_SEBSD, M_WAITOK);
	len = sebsd_context_format(pol, c, buf, SEBSD_CONTEXT_MAX);
	error = len > SEBSD_CONTEXT_MAX ? EINVAL :
	    text_sid(buf, len - 1, create, sidp);
	free(buf, M_SEBSD);
	return (error);
}

int
sebsd_text_to_sid(const struct sebsd_state *st, const char *s, size_t len,
    uint32_t *sidp)
{
	struct sebsd_context c;
	int error;

	if ((error = sebsd_context_parse(st->pol, s, len, &c)) != 0)
		return (error);
	if (sebsd_context_valid(st->pol, &c))
		error = sebsd_context_to_sid(st, &c, true, sidp);
	else
		error = EINVAL;
	sebsd_context_free(&c);
	return (error);
}

/*
 * The canonical text of a SID and its NUL in buf.  Returns the size that
 * the text needs (more than size if buf is short), or 0 before a load.
 */
size_t
sebsd_sid_text(uint32_t sid, char *buf, size_t size)
{
	struct sebsd_state *st;
	size_t len;

	if ((st = sebsd_state_get()) == NULL)
		return (0);
	len = sebsd_context_format(st->pol, sebsd_sid_context(st, sid), buf,
	    size);
	sebsd_state_put(st);
	return (len);
}

/*
 * Append the mac(3) form of a SID: the context with each ',' written as
 * '+', because mac(3) separates the elements of a label with ','.
 */
int
sebsd_sid_format(uint32_t sid, struct sbuf *sb)
{
	size_t i, len;
	char *buf;
	int error;

	buf = malloc(SEBSD_CONTEXT_MAX, M_SEBSD, M_WAITOK);
	len = sebsd_sid_text(sid, buf, SEBSD_CONTEXT_MAX);
	error = 0;
	if (len == 0 || len > SEBSD_CONTEXT_MAX)
		error = EINVAL;
	else {
		for (i = 0; i < len - 1; i++)
			if (buf[i] == ',')
				buf[i] = '+';
		if (sbuf_bcat(sb, buf, len - 1) != 0)
			error = EINVAL;
	}
	free(buf, M_SEBSD);
	return (error);
}

/* The decision and the cache generation that it belongs to. */
u_int
sebsd_av(uint32_t ssid, uint32_t tsid, enum sebsd_kclass kc,
    struct sebsd_avd *kavd)
{
	struct sebsd_avd avd;
	struct sebsd_state *st;
	struct avc_ent e;
	const struct sebsd_policy *pol;
	u_int gen;

	gen = atomic_load_acq_int(&sebsd_gen);
	if (avc_lookup(ssid, tsid, kc, gen, &e)) {
		kavd->allowed = e.v[0];
		kavd->auditallow = e.v[1];
		kavd->auditdeny = e.v[2];
		kavd->flags = e.flags;
		return (gen);
	}
	st = sebsd_state_get();
	pol = st->pol;
	memset(&avd, 0, sizeof(avd));
	if (pol->kmap[kc].cls != 0)
		sebsd_compute_av(pol, sebsd_sid_context(st, ssid),
		    sebsd_sid_context(st, tsid), pol->kmap[kc].cls, &avd);
	sebsd_kdecision(pol, kc, &avd, kavd);
	avc_insert(ssid, tsid, kc, gen, kavd->flags, kavd->allowed,
	    kavd->auditallow, kavd->auditdeny);
	sebsd_state_put(st);
	return (gen);
}

/*
 * A denial that permissive mode lets through: allow it in the cache, so
 * it is written once for each cache entry.  gen is the generation of the
 * decision; an entry of a later mode or policy does not get the grant.
 */
void
sebsd_av_grant(uint32_t ssid, uint32_t tsid, enum sebsd_kclass kc,
    u_int gen, uint32_t perms)
{
	struct avc_ent e;

	if (avc_lookup(ssid, tsid, kc, gen, &e))
		avc_insert(ssid, tsid, kc, gen, e.flags, e.v[0] | perms,
		    e.v[1], e.v[2]);
}

static bool
ftrans_any(const struct sebsd_policy *pol, uint32_t ttype, uint32_t cls)
{
	uint32_t i;

	for (i = 0; i < pol->nftrans; i++)
		if (pol->ftrans[i].ttype == ttype && pol->ftrans[i].cls == cls)
			return (true);
	return (false);
}

int
sebsd_new_sid(uint32_t ssid, uint32_t tsid, enum sebsd_kclass kc,
    const char *name, size_t namelen, uint32_t *sidp)
{
	const struct sebsd_context *s, *t;
	const struct sebsd_policy *pol;
	struct sebsd_context c;
	struct sebsd_state *st;
	struct avc_ent e;
	uint32_t cls;
	bool namefree;
	int error;
	u_int gen;

	gen = atomic_load_acq_int(&sebsd_gen);
	if (avc_lookup(ssid, tsid, kc | AVC_CREATE, gen, &e) &&
	    (name == NULL || (e.flags & AVC_NAMEFREE) != 0)) {
		*sidp = e.v[0];
		return (0);
	}
	st = sebsd_state_get();
	pol = st->pol;
	if ((cls = pol->kmap[kc].cls) == 0) {
		/* The policy has no such class: keep a label of the pair. */
		*sidp = kc == SEBSD_KC_PROCESS || kc >= SEBSD_KC_SOCKET ?
		    ssid : tsid;
		sebsd_state_put(st);
		return (0);
	}
	s = sebsd_sid_context(st, ssid);
	t = sebsd_sid_context(st, tsid);
	error = sebsd_compute_create(pol, s, t, cls, name, namelen, &c);
	if (error == 0) {
		if (!sebsd_context_valid(pol, &c) && sebsd_enforce)
			error = EACCES;
		else
			error = sebsd_context_to_sid(st, &c, true, sidp);
		sebsd_context_free(&c);
	}
	namefree = !ftrans_any(pol, t->type, cls);
	if (error == 0 && (name == NULL || namefree))
		avc_insert(ssid, tsid, kc | AVC_CREATE, gen,
		    namefree ? AVC_NAMEFREE : 0, *sidp, 0, 0);
	sebsd_state_put(st);
	return (error);
}

/*
 * Make each cache entry stale.  A miss reads the generation before it
 * takes the state, so an entry of an old state never gets a new
 * generation.  The caller serializes loads and flushes.
 */
void
sebsd_avc_flush(void)
{

	if (sebsd_active != NULL)
		atomic_add_rel_int(&sebsd_gen, 1);
}

int
sebsd_load(const void *data, size_t len, const char **whyp)
{
	struct sebsd_state *st, *old;
	struct sebsd_policy *pol;
	struct sebsd_sidarr *a;
	uint32_t i;
	int error;

	if ((error = sebsd_policy_load(data, len, &pol, whyp)) != 0)
		return (error);
	st = malloc(sizeof(*st), M_SEBSD, M_WAITOK | M_ZERO);
	st->pol = pol;
	refcount_init(&st->ref, 1);

	sx_xlock(&sebsd_sid_lock);
	a = st->sids = sidarr_alloc(SEBSD_NISID + 1 + nsidtext);
	for (i = 1; i <= SEBSD_NISID; i++)
		if ((pol->isid_set & (1U << i)) != 0)
			a->ctx[i] = &pol->isid[i];
	for (i = 0; i < nsidtext; i++)
		a->ctx[SEBSD_NISID + 1 + i] = text_context(pol, sidtext[i]);
	old = sebsd_active;
	sebsd_polcaps = (uint32_t)pol->caps;
	atomic_store_rel_ptr((volatile uintptr_t *)&sebsd_active,
	    (uintptr_t)st);
	atomic_add_rel_int(&sebsd_gen, 1);
	sx_xunlock(&sebsd_sid_lock);

	if (old != NULL) {
		smr_synchronize(sebsd_smr);
		sebsd_state_put(old);
	}
	return (0);
}
