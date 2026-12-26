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
 * The security server: contexts, access decisions and the contexts of new
 * objects, computed from a loaded policy.  Nothing here sleeps except the
 * functions that allocate category sets (context parse and create).
 */

#include "sebsd.h"

#define	ROLE_OBJECT_R		1

static int	eb_from_words(const uint64_t *, uint32_t,
		    struct sebsd_ebitmap *);
static int	level_parse(const struct sebsd_policy *, const char *, size_t,
		    struct sebsd_level *);
static size_t	level_format(const struct sebsd_policy *,
		    const struct sebsd_level *, char *, size_t, size_t);

/* Category sets. */

static void
eb_free(struct sebsd_ebitmap *eb)
{

	if (eb->node != NULL)
		sebsd_free(eb->node);
	eb->node = NULL;
	eb->n = 0;
}

static int
eb_copy(const struct sebsd_ebitmap *src, struct sebsd_ebitmap *dst)
{

	dst->n = src->n;
	dst->node = NULL;
	if (src->n == 0)
		return (0);
	dst->node = sebsd_malloc(src->n * sizeof(*dst->node));
	memcpy(dst->node, src->node, src->n * sizeof(*dst->node));
	return (0);
}

/* Build an ebitmap from nwords 64-bit words; word i holds bits 64 i on. */
static int
eb_from_words(const uint64_t *w, uint32_t nwords, struct sebsd_ebitmap *eb)
{
	uint32_t i, n;

	for (i = 0, n = 0; i < nwords; i++)
		n += w[i] != 0;
	eb->n = n;
	eb->node = NULL;
	if (n == 0)
		return (0);
	eb->node = sebsd_malloc(n * sizeof(*eb->node));
	for (i = 0, n = 0; i < nwords; i++) {
		if (w[i] == 0)
			continue;
		eb->node[n].start = i * 64;
		eb->node[n].map = w[i];
		n++;
	}
	return (0);
}

static int
eb_intersect(const struct sebsd_ebitmap *a, const struct sebsd_ebitmap *b,
    struct sebsd_ebitmap *r)
{
	uint32_t i, j, n;
	uint64_t m;

	r->n = 0;
	r->node = NULL;
	n = MIN(a->n, b->n);
	if (n == 0)
		return (0);
	r->node = sebsd_malloc(n * sizeof(*r->node));
	for (i = 0, j = 0; i < a->n && j < b->n;) {
		if (a->node[i].start < b->node[j].start)
			i++;
		else if (a->node[i].start > b->node[j].start)
			j++;
		else {
			m = a->node[i].map & b->node[j].map;
			if (m != 0) {
				r->node[r->n].start = a->node[i].start;
				r->node[r->n].map = m;
				r->n++;
			}
			i++;
			j++;
		}
	}
	if (r->n == 0)
		eb_free(r);
	return (0);
}

static bool
level_eq(const struct sebsd_level *a, const struct sebsd_level *b)
{

	return (a->sens == b->sens && sebsd_eb_equal(&a->cats, &b->cats));
}

void
sebsd_context_free(struct sebsd_context *c)
{

	if (c->high.cats.node != c->low.cats.node)
		eb_free(&c->high.cats);
	eb_free(&c->low.cats);
	memset(c, 0, sizeof(*c));
}

/* Text form of contexts. */

static uint32_t
find_name(const struct sebsd_names *names, const char *s, size_t len)
{

	if (len == 0 || len > SEBSD_NAME_MAX)
		return (0);
	return (sebsd_names_find(names, s, len));
}

static int
level_parse(const struct sebsd_policy *pol, const char *s, size_t len,
    struct sebsd_level *l)
{
	const char *p, *end, *colon, *comma, *dot;
	uint64_t *w;
	uint32_t nwords, lo, hi, i;
	int error;

	end = s + len;
	colon = memchr(s, ':', len);
	l->sens = find_name(&pol->sens_names, s, (colon != NULL ? colon : end) -
	    s);
	if (l->sens == 0)
		return (EINVAL);
	l->cats.n = 0;
	l->cats.node = NULL;
	if (colon == NULL)
		return (0);
	nwords = howmany(pol->ncat, 64);
	if (nwords == 0)
		return (EINVAL);
	w = sebsd_malloc(nwords * sizeof(*w));
	error = 0;
	for (p = colon + 1; error == 0; p = comma + 1) {
		comma = memchr(p, ',', end - p);
		if (comma == NULL)
			comma = end;
		dot = memchr(p, '.', comma - p);
		lo = find_name(&pol->cat_names, p, (dot != NULL ? dot : comma) -
		    p);
		hi = dot == NULL ? lo :
		    find_name(&pol->cat_names, dot + 1, comma - dot - 1);
		if (lo == 0 || hi == 0 || (dot != NULL && hi <= lo))
			error = EINVAL;
		for (i = lo; error == 0 && i <= hi; i++)
			w[(i - 1) / 64] |= 1ULL << ((i - 1) % 64);
		if (comma == end)
			break;
	}
	if (error == 0)
		error = eb_from_words(w, nwords, &l->cats);
	sebsd_free(w);
	return (error);
}

int
sebsd_context_parse(const struct sebsd_policy *pol, const char *s, size_t len,
    struct sebsd_context *c)
{
	const char *p[3], *end, *dash, *nul;
	size_t i;
	int error;

	memset(c, 0, sizeof(*c));
	nul = memchr(s, '\0', len);
	if (nul != NULL)
		len = nul - s;
	if (len == 0 || len >= SEBSD_CONTEXT_MAX)
		return (EINVAL);
	end = s + len;
	p[0] = s;
	for (i = 1; i < 3; i++) {
		p[i] = memchr(p[i - 1], ':', end - p[i - 1]);
		if (p[i] == NULL)
			return (EINVAL);
		p[i]++;
	}
	s = memchr(p[2], ':', end - p[2]);
	if (s == NULL)
		return (EINVAL);
	c->user = find_name(&pol->user_names, p[0], p[1] - 1 - p[0]);
	c->role = find_name(&pol->role_names, p[1], p[2] - 1 - p[1]);
	c->type = find_name(&pol->type_names, p[2], s - p[2]);
	if (c->user == 0 || c->role == 0 || c->type == 0)
		return (EINVAL);
	s++;
	dash = memchr(s, '-', end - s);
	if ((error = level_parse(pol, s, (dash != NULL ? dash : end) - s,
	    &c->low)) != 0)
		return (error);
	if (dash == NULL) {
		c->high = c->low;
		return (0);
	}
	if (memchr(dash + 1, '-', end - dash - 1) != NULL ||
	    (error = level_parse(pol, dash + 1, end - dash - 1,
	    &c->high)) != 0) {
		eb_free(&c->low.cats);
		return (EINVAL);
	}
	/* A range of two equal levels is one level. */
	if (level_eq(&c->low, &c->high)) {
		eb_free(&c->high.cats);
		c->high = c->low;
	}
	return (0);
}

static size_t
put(char *buf, size_t size, size_t off, const char *s)
{
	size_t len;

	len = strlen(s);
	if (off + len < size)
		memcpy(buf + off, s, len);
	return (off + len);
}

/*
 * Write a run of categories: one name, "a,b" for two, "a.b" for three or
 * more (bits are category IDs - 1).
 */
static size_t
run_format(const struct sebsd_policy *pol, uint32_t start, uint32_t last,
    bool first, char *buf, size_t size, size_t off)
{

	off = put(buf, size, off, first ? ":" : ",");
	off = put(buf, size, off, pol->cat[start]);
	if (last == start + 1)
		off = put(buf, size, off, ",");
	else if (last > start + 1)
		off = put(buf, size, off, ".");
	if (last != start)
		off = put(buf, size, off, pol->cat[last]);
	return (off);
}

static size_t
level_format(const struct sebsd_policy *pol, const struct sebsd_level *l,
    char *buf, size_t size, size_t off)
{
	uint32_t i, bit, start, last;
	uint64_t m;
	bool first, inrun;

	off = put(buf, size, off, pol->sens[l->sens - 1]);
	first = true;
	inrun = false;
	start = last = 0;
	for (i = 0; i < l->cats.n; i++) {
		for (m = l->cats.node[i].map; m != 0; m &= m - 1) {
			bit = l->cats.node[i].start + __builtin_ctzll(m);
			if (inrun && bit == last + 1) {
				last = bit;
				continue;
			}
			if (inrun) {
				off = run_format(pol, start, last, first, buf,
				    size, off);
				first = false;
			}
			start = last = bit;
			inrun = true;
		}
	}
	if (inrun)
		off = run_format(pol, start, last, first, buf, size, off);
	return (off);
}

size_t
sebsd_context_format(const struct sebsd_policy *pol,
    const struct sebsd_context *c, char *buf, size_t size)
{
	size_t off;

	off = put(buf, size, 0, pol->user[c->user - 1].name);
	off = put(buf, size, off, ":");
	off = put(buf, size, off, pol->role[c->role - 1].name);
	off = put(buf, size, off, ":");
	off = put(buf, size, off, pol->type[c->type - 1].name);
	off = put(buf, size, off, ":");
	off = level_format(pol, &c->low, buf, size, off);
	if (!level_eq(&c->low, &c->high)) {
		off = put(buf, size, off, "-");
		off = level_format(pol, &c->high, buf, size, off);
	}
	if (off < size)
		buf[off] = '\0';
	else if (size > 0)
		buf[0] = '\0';
	return (off + 1);
}

/* Validity of contexts. */
bool
sebsd_context_valid(const struct sebsd_policy *pol,
    const struct sebsd_context *c)
{
	const struct sebsd_user *u;

	if (!sebsd_level_dom(&c->high, &c->low))
		return (false);
	if (c->role == ROLE_OBJECT_R)
		return (true);
	u = &pol->user[c->user - 1];
	if (!sebsd_eb_test(&u->roles, c->role - 1) ||
	    !sebsd_eb_test(&pol->role[c->role - 1].types, c->type - 1))
		return (false);
	return (sebsd_level_dom(&c->low, &u->low) &&
	    sebsd_level_dom(&u->high, &c->low) &&
	    sebsd_level_dom(&u->high, &c->high) &&
	    sebsd_level_dom(&c->high, &u->low));
}

/* Access decisions. */

static uint32_t
context_id(const struct sebsd_context *ctx, uint32_t attr)
{

	if ((attr & SEBSD_CON_USER) != 0)
		return (ctx->user);
	if ((attr & SEBSD_CON_ROLE) != 0)
		return (ctx->role);
	return (ctx->type);
}

static bool
levels_hold(const struct sebsd_term *t, const struct sebsd_context *src,
    const struct sebsd_context *tgt)
{
	/* Indexes into level[], in the order of the SEBSD_CON_LEVELS bits. */
	static const uint8_t pairs[][2] = {
		{ 0, 2 }, { 0, 3 }, { 1, 2 }, { 1, 3 }, { 0, 1 }, { 2, 3 }
	};
	const struct sebsd_level *level[] = {
		&src->low, &src->high, &tgt->low, &tgt->high
	};
	const struct sebsd_level *l, *r;
	const uint8_t *pair;

	pair = pairs[ffs(t->attr >> SEBSD_CON_LEVEL_SHIFT) - 1];
	l = level[pair[0]];
	r = level[pair[1]];
	switch (t->op) {
	case SEBSD_OP_EQ:
		return (level_eq(l, r));
	case SEBSD_OP_NE:
		return (!level_eq(l, r));
	case SEBSD_OP_DOM:
		return (sebsd_level_dom(l, r));
	case SEBSD_OP_DOMBY:
		return (sebsd_level_dom(r, l));
	default:
		return (!sebsd_level_dom(l, r) && !sebsd_level_dom(r, l));
	}
}

static bool
term_holds(const struct sebsd_term *t, const struct sebsd_context *src,
    const struct sebsd_context *tgt)
{
	const struct sebsd_context *ctx;
	bool equal;

	if ((t->attr & SEBSD_CON_LEVELS) != 0)
		return (levels_hold(t, src, tgt));
	if (t->kind == SEBSD_TERM_NAMES) {
		ctx = (t->attr & SEBSD_CON_TARGET) != 0 ? tgt : src;
		equal = sebsd_eb_test(&t->names, context_id(ctx, t->attr) - 1);
	} else
		equal = context_id(src, t->attr) == context_id(tgt, t->attr);
	return (equal == (t->op == SEBSD_OP_EQ));
}

static bool
constraint_holds(const struct sebsd_constraint *con,
    const struct sebsd_context *src, const struct sebsd_context *tgt)
{
	const struct sebsd_term *t;
	uint32_t i, stack;

	/* The top value is bit 0; the loader limits the depth. */
	stack = 0;
	for (i = 0; i < con->nterm; i++) {
		t = &con->term[i];
		switch (t->kind) {
		case SEBSD_TERM_NOT:
			stack ^= 1;
			break;
		case SEBSD_TERM_AND:
			stack = (stack >> 1) & (stack | ~1U);
			break;
		case SEBSD_TERM_OR:
			stack = (stack >> 1) | (stack & 1);
			break;
		default:
			stack = stack << 1 | term_holds(t, src, tgt);
			break;
		}
	}
	return (stack != 0);
}

/* allow, auditallow and dontaudit for two types, with type bounds. */
static void
te_allowed(const struct sebsd_policy *pol, uint32_t stype, uint32_t ttype,
    uint32_t cls, struct sebsd_avd *avd, int depth)
{
	const struct sebsd_ebitmap *sa, *ta;
	const struct sebsd_avrule *r;
	struct sebsd_avd pavd;
	uint32_t i, j, a, b, bounds;
	uint64_t ms, mt;

	avd->allowed = 0;
	avd->auditallow = 0;
	avd->auditdeny = UINT32_MAX;
	avd->flags = 0;
	sa = &pol->attrmap[stype - 1];
	ta = &pol->attrmap[ttype - 1];
	for (i = 0; i < sa->n; i++) {
		for (ms = sa->node[i].map; ms != 0; ms &= ms - 1) {
			a = sa->node[i].start + __builtin_ctzll(ms) + 1;
			for (j = 0; j < ta->n; j++) {
				for (mt = ta->node[j].map; mt != 0;
				    mt &= mt - 1) {
					b = ta->node[j].start +
					    __builtin_ctzll(mt) + 1;
					for (r = sebsd_avtab_find(&pol->av, a,
					    b, cls); r != NULL;
					    r = sebsd_avtab_next(&pol->av, r)) {
						if (r->kind == SEBSD_AV_ALLOW)
							avd->allowed |= r->u.av;
						else if (r->kind ==
						    SEBSD_AV_AUDITALLOW)
							avd->auditallow |=
							    r->u.av;
						else
							avd->auditdeny &=
							    r->u.av;
					}
				}
			}
		}
	}
	bounds = pol->type[stype - 1].bounds;
	if (bounds != 0 && depth < SEBSD_BOUNDS_DEPTH) {
		te_allowed(pol, bounds, stype == ttype ? bounds : ttype, cls,
		    &pavd, depth + 1);
		avd->allowed &= pavd.allowed;
	}
}

/* The policy lacks the class if cls is 0. */
void
sebsd_compute_av(const struct sebsd_policy *pol, const struct sebsd_context *s,
    const struct sebsd_context *t, uint32_t cls, struct sebsd_avd *avd)
{
	const struct sebsd_class *c;
	const struct sebsd_kmap *km;
	uint32_t i, trans;

	if (cls != 0)
		te_allowed(pol, s->type, t->type, cls, avd, 0);
	if (sebsd_eb_test(&pol->permissive, s->type))
		avd->flags |= SEBSD_AVD_PERMISSIVE;
	if (cls == 0)
		return;
	c = &pol->cls[cls - 1];
	for (i = 0; i < c->nconstraint; i++)
		if ((avd->allowed & c->constraint[i].av) != 0 &&
		    !constraint_holds(&c->constraint[i], s, t))
			avd->allowed &= ~c->constraint[i].av;
	km = &pol->kmap[SEBSD_KC_PROCESS];
	if (cls == km->cls && s->role != t->role) {
		trans = km->pbit[SEBSD_P_TRANSITION] |
		    km->pbit[SEBSD_P_DYNTRANSITION];
		if ((avd->allowed & trans) != 0) {
			for (i = 0; i < pol->nroleallow; i++)
				if (pol->roleallow[2 * i] == s->role &&
				    pol->roleallow[2 * i + 1] == t->role)
					break;
			if (i == pol->nroleallow)
				avd->allowed &= ~trans;
		}
	}
}

/*
 * Map a decision in policy bits to the kernel bits of kclass kc.  The
 * policy's handle-unknown value decides each kernel permission that the
 * policy lacks.
 */
void
sebsd_kdecision(const struct sebsd_policy *pol, enum sebsd_kclass kc,
    const struct sebsd_avd *avd, struct sebsd_avd *kavd)
{
	const struct sebsd_kmap *km;
	uint32_t audit, i;

	km = &pol->kmap[kc];
	if (pol->unknown == SEBSD_UNKNOWN_ALLOW) {
		kavd->allowed = ~km->known;
		kavd->auditallow = 0;
		kavd->auditdeny = 0;
	} else {
		kavd->allowed = 0;
		kavd->auditallow = 0;
		kavd->auditdeny = ~km->known;
	}
	kavd->flags = avd->flags;
	audit = (avd->allowed & avd->auditallow) |
	    (~avd->allowed & avd->auditdeny);
	for (i = 0; i < SEBSD_NPERM; i++) {
		if ((km->known & (1U << i)) == 0)
			continue;
		if ((avd->allowed & km->pbit[i]) != 0)
			kavd->allowed |= 1U << i;
		if ((audit & km->pbit[i]) != 0) {
			if ((avd->allowed & km->pbit[i]) != 0)
				kavd->auditallow |= 1U << i;
			else
				kavd->auditdeny |= 1U << i;
		}
	}
}

bool
sebsd_type_bounded(const struct sebsd_policy *pol, uint32_t child,
    uint32_t parent)
{
	uint32_t t;

	for (t = pol->type[child - 1].bounds; t != 0;
	    t = pol->type[t - 1].bounds)
		if (t == parent)
			return (true);
	return (false);
}

/* New object contexts. */

static int
glblub(const struct sebsd_context *s, const struct sebsd_context *t,
    struct sebsd_context *c)
{
	int error;

	c->low.sens = MAX(s->low.sens, t->low.sens);
	c->high.sens = MIN(s->high.sens, t->high.sens);
	if ((error = eb_intersect(&s->low.cats, &t->low.cats,
	    &c->low.cats)) != 0)
		return (error);
	return (eb_intersect(&s->high.cats, &t->high.cats, &c->high.cats));
}

static int
level_copy(const struct sebsd_level *low, const struct sebsd_level *high,
    struct sebsd_context *c)
{

	c->low.sens = low->sens;
	eb_copy(&low->cats, &c->low.cats);
	c->high.sens = high->sens;
	if (level_eq(low, high))
		c->high.cats = c->low.cats;
	else
		eb_copy(&high->cats, &c->high.cats);
	return (0);
}

int
sebsd_compute_create(const struct sebsd_policy *pol,
    const struct sebsd_context *s, const struct sebsd_context *t,
    uint32_t cls, const char *name, size_t namelen, struct sebsd_context *c)
{
	const struct sebsd_class *k;
	const struct sebsd_roletrans *rt;
	const struct sebsd_rangetrans *rg;
	const struct sebsd_avrule *r;
	uint32_t type;
	int error;

	memset(c, 0, sizeof(*c));
	k = &pol->cls[cls - 1];
	c->user = k->def_user == SEBSD_DEF_TARGET ? t->user : s->user;

	rt = sebsd_roletrans_find(pol, s->role, t->type, cls);
	if (rt != NULL)
		c->role = rt->newrole;
	else if (k->def_role == SEBSD_DEF_SOURCE)
		c->role = s->role;
	else if (k->def_role == SEBSD_DEF_TARGET)
		c->role = t->role;
	else
		c->role = k->process_like ? s->role : ROLE_OBJECT_R;

	type = 0;
	if (namelen != 0)
		type = sebsd_ftrans_type(pol, s->type, t->type, cls, name,
		    namelen);
	for (r = type == 0 ? sebsd_avtab_find(&pol->tt, s->type, t->type,
	    cls) : NULL; r != NULL; r = sebsd_avtab_next(&pol->tt, r))
		if (r->kind == SEBSD_AV_TRANSITION) {
			type = r->u.type;
			break;
		}
	if (type == 0) {
		if (k->def_type == SEBSD_DEF_SOURCE)
			type = s->type;
		else if (k->def_type == SEBSD_DEF_TARGET)
			type = t->type;
		else
			type = k->process_like ? s->type : t->type;
	}
	c->type = type;

	rg = sebsd_rangetrans_find(pol, s->type, t->type, cls);
	if (rg != NULL)
		error = level_copy(&rg->low, &rg->high, c);
	else {
		switch (k->def_range) {
		case 1:		/* source low */
			error = level_copy(&s->low, &s->low, c);
			break;
		case 2:		/* source high */
			error = level_copy(&s->high, &s->high, c);
			break;
		case 3:		/* source low-high */
			error = level_copy(&s->low, &s->high, c);
			break;
		case 4:		/* target low */
			error = level_copy(&t->low, &t->low, c);
			break;
		case 5:		/* target high */
			error = level_copy(&t->high, &t->high, c);
			break;
		case 6:		/* target low-high */
			error = level_copy(&t->low, &t->high, c);
			break;
		case SEBSD_DEF_GLBLUB:
			error = glblub(s, t, c);
			break;
		default:
			error = k->process_like ?
			    level_copy(&s->low, &s->high, c) :
			    level_copy(&s->low, &s->low, c);
			break;
		}
	}
	if (error != 0)
		sebsd_context_free(c);
	return (error);
}

/* File system labeling. */

const struct sebsd_fsuse *
sebsd_fsuse_find(const struct sebsd_policy *pol, const char *fstype)
{
	uint32_t i;

	for (i = 0; i < pol->nfsuse; i++)
		if (strcmp(pol->fsuse[i].name, fstype) == 0)
			return (&pol->fsuse[i]);
	return (NULL);
}

const struct sebsd_context *
sebsd_genfs_find(const struct sebsd_policy *pol, const char *fstype,
    const char *path, size_t len, uint32_t cls)
{
	const struct sebsd_genfs *g;
	const struct sebsd_genfspath *gp, *best;
	uint32_t i;

	for (i = 0; i < pol->ngenfs; i++)
		if (strcmp(pol->genfs[i].fstype, fstype) == 0)
			break;
	if (i == pol->ngenfs)
		return (NULL);
	g = &pol->genfs[i];
	best = NULL;
	for (i = 0; i < g->npath; i++) {
		gp = &g->path[i];
		if ((gp->cls != 0 && cls != 0 && gp->cls != cls) ||
		    gp->len > len || memcmp(gp->path, path, gp->len) != 0)
			continue;
		if (best == NULL || gp->len > best->len)
			best = gp;
	}
	return (best != NULL ? &best->ctx : NULL);
}
