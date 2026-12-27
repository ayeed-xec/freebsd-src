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
 * mac_sebsd(4): SELinux policy decisions for the subjects of the jails
 * that have the mac.sebsd parameter.
 *
 * Each label slot holds a SID; SID 0 means that the object got no label
 * under a policy.  An object that exists before the first policy load
 * gets its label when a hook first needs it.  A mount slot holds the
 * labeling behavior and the file system SID; a socket slot holds the
 * kernel class and the SID.
 */

#include <sys/param.h>
#include <sys/systm.h>
#include <sys/domain.h>
#include <sys/eventhandler.h>
#include <sys/extattr.h>
#include <sys/fcntl.h>
#include <sys/filedesc.h>
#include <sys/filio.h>
#include <sys/imgact.h>
#include <sys/jail.h>
#include <sys/kernel.h>
#include <sys/lock.h>
#include <sys/malloc.h>
#include <sys/mman.h>
#include <sys/module.h>
#include <sys/mount.h>
#include <sys/mutex.h>
#include <sys/namei.h>
#include <sys/osd.h>
#include <sys/priv.h>
#include <sys/proc.h>
#include <sys/protosw.h>
#include <sys/sbuf.h>
#include <sys/selinfo.h>
#include <sys/pipe.h>		/* Must come after sys/selinfo.h */
#include <sys/signal.h>
#include <sys/socket.h>
#include <sys/socketvar.h>
#include <sys/vnode.h>

#include <fs/devfs/devfs.h>
#include <fs/nullfs/null.h>
#include <netinet/in.h>
#include <netlink/netlink.h>

#include <security/mac/mac_framework.h>
#include <security/mac/mac_policy.h>
#include <security/mac_sebsd/sebsd.h>

static int	sebsd_slot;
static u_int	sebsd_td_slot;

#define	SID(l)		((uint32_t)mac_label_get((l), sebsd_slot))
#define	SID_SET(l, s)	mac_label_set((l), sebsd_slot, (intptr_t)(s))
#define	VAL_SID(v)	((uint32_t)(v) & 0xffffff)
#define	VAL_HI(v)	((uint32_t)(v) >> 24)
#define	VAL(hi, sid)	((intptr_t)((uint32_t)(hi) << 24 | (sid)))

#define	FP(p)		SEBSD_KPERM(SEBSD_F_ ## p)

static bool
subject(struct ucred *cred)
{

	return (sebsd_loaded() && sebsd_prison_mode(cred->cr_prison) != 0);
}

/*
 * A credential has SID 0 until a relabel or a transition: the kernel SID.
 * Return the kernel SID itself, so an exec in the same domain compares
 * equal and is not a transition.
 */
uint32_t
sebsd_cred_sid(struct ucred *cred)
{
	uint32_t sid;

	sid = SID(cred->cr_label);
	return (sid != 0 ? sid : SEBSD_SID_KERNEL);
}

/* The SID before the last exec in the scope, else the kernel SID. */
uint32_t
sebsd_prev_sid(struct thread *td)
{
	uint32_t sid;

	sid = SID(td->td_proc->p_label);
	return (sid != 0 ? sid : SEBSD_SID_KERNEL);
}

/*
 * The decision for one request.  A denial returns error in enforcing
 * mode.  In permissive mode, or for a permissive domain, the cache then
 * allows the request, so each cache entry writes a denial once.
 */
static int
check_name(uint32_t ssid, uint32_t tsid, enum sebsd_kclass kc,
    uint32_t perms, const char *name, size_t namelen, bool noaudit,
    int error)
{
	struct sebsd_avd a;
	uint32_t audited, denied;
	u_int gen;
	bool permissive;

	gen = sebsd_av(ssid, tsid, kc, &a);
	denied = perms & ~a.allowed;
	audited = denied != 0 ? denied & a.auditdeny : perms & a.auditallow;
	permissive = sebsd_enforce == 0 ||
	    (a.flags & SEBSD_AVD_PERMISSIVE) != 0;
	if (audited != 0 && !noaudit)
		sebsd_audit(ssid, tsid, kc, audited, denied != 0, permissive,
		    name, namelen, NULL);
	if (denied == 0)
		return (0);
	if (!permissive)
		return (error);
	sebsd_av_grant(ssid, tsid, kc, gen, denied);
	return (0);
}

static int
check(uint32_t ssid, uint32_t tsid, enum sebsd_kclass kc, uint32_t perms)
{

	return (check_name(ssid, tsid, kc, perms, NULL, 0, false, EACCES));
}

int
sebsd_check(uint32_t ssid, uint32_t tsid, enum sebsd_kclass kc,
    uint32_t perms)
{

	return (check(ssid, tsid, kc, perms));
}

/*
 * The decision on a context t that has no SID yet: perms of ssid on t in
 * at least one class from kc to last.  It refuses only a denial that
 * takes effect and writes only that record; the check of the operation
 * writes the others on the new SID.
 */
static int
check_new(struct sebsd_state *st, uint32_t ssid,
    const struct sebsd_context *t, enum sebsd_kclass kc,
    enum sebsd_kclass last, uint32_t perms)
{
	struct sebsd_avd avd, kavd;
	const struct sebsd_policy *pol;
	enum sebsd_kclass k;
	uint32_t audited, denied;
	char *text;

	if (sebsd_enforce == 0)
		return (0);
	pol = st->pol;
	audited = 0;
	for (k = kc; k <= last; k++) {
		memset(&avd, 0, sizeof(avd));
		sebsd_compute_av(pol, sebsd_sid_context(st, ssid), t,
		    pol->kmap[k].cls, &avd);
		sebsd_kdecision(pol, k, &avd, &kavd);
		denied = perms & ~kavd.allowed;
		if (denied == 0 || (kavd.flags & SEBSD_AVD_PERMISSIVE) != 0)
			return (0);
		if (k == kc)
			audited = denied & kavd.auditdeny;
	}
	if (audited != 0) {
		text = malloc(SEBSD_CONTEXT_MAX, M_SEBSD, M_WAITOK);
		(void)sebsd_context_format(pol, t, text, SEBSD_CONTEXT_MAX);
		sebsd_audit(ssid, 0, kc, audited, true, false, NULL, 0, text);
		free(text, M_SEBSD);
	}
	return (EACCES);
}

/*
 * The SID of a context that a caller asks for in a label or an attribute.
 * A SID lives as long as the system, so a subject gets one for a context
 * that has none only if it has self on itself in class kc and perms on
 * the context in at least one class from kc to last.
 */
int
sebsd_request_sid(struct ucred *cred, const char *s, size_t len,
    uint32_t self, enum sebsd_kclass kc, enum sebsd_kclass last,
    uint32_t perms, uint32_t *sidp)
{
	struct sebsd_context c;
	struct sebsd_state *st;
	uint32_t ssid;
	int error;

	if ((st = sebsd_state_get()) == NULL)
		return (EINVAL);
	if ((error = sebsd_context_parse(st->pol, s, len, &c)) != 0) {
		sebsd_state_put(st);
		return (error);
	}
	if (!sebsd_context_valid(st->pol, &c))
		error = EINVAL;
	else if ((error = sebsd_context_to_sid(st, &c, !subject(cred),
	    sidp)) == ENOENT) {
		ssid = sebsd_cred_sid(cred);
		error = self == 0 ? 0 : check_new(st, ssid,
		    sebsd_sid_context(st, ssid), kc, kc, self);
		if (error == 0)
			error = check_new(st, ssid, &c, kc, last, perms);
		if (error == 0)
			error = sebsd_context_to_sid(st, &c, true, sidp);
	}
	sebsd_context_free(&c);
	sebsd_state_put(st);
	return (error);
}

/* Per-thread state. */

static void
td_dtor(void *value)
{

	free(value, M_SEBSD);
}

struct sebsd_td *
sebsd_td(struct thread *td, bool create)
{
	struct sebsd_td *t;
	void **rsv;

	t = osd_thread_get_unlocked(td, sebsd_td_slot);
	if (t != NULL || !create)
		return (t);
	rsv = osd_reserve(sebsd_td_slot);
	t = malloc(sizeof(*t), M_SEBSD, M_WAITOK | M_ZERO);
	(void)osd_thread_set_reserved(td, sebsd_td_slot, rsv, t);
	return (t);
}

/*
 * A new process copies the previous SID of its parent and the attributes
 * of the thread that forks.  proc0 has no MAC label, so its children keep
 * SID 0.  The copy cannot happen in a thread_ctor handler: fork1() and
 * thr_new() clear the OSD of the new thread after those handlers run.
 */
static void
sebsd_process_fork(void *arg __unused, struct proc *p1, struct proc *p2,
    int flags __unused)
{
	struct sebsd_td *pt, *t;

	if (p1->p_label != NULL)
		SID_SET(p2->p_label, SID(p1->p_label));
	pt = sebsd_td(curthread, false);
	if (pt == NULL || (pt->exec | pt->fscreate | pt->sockcreate) == 0)
		return;
	t = sebsd_td(FIRST_THREAD_IN_PROC(p2), true);
	t->exec = pt->exec;
	t->fscreate = pt->fscreate;
	t->sockcreate = pt->sockcreate;
}

static void
sebsd_process_exec(void *arg __unused, struct proc *p,
    struct image_params *imgp __unused)
{
	struct sebsd_td *t;

	if (!subject(p->p_ucred))
		return;
	SID_SET(p->p_label, sebsd_cred_sid(p->p_ucred));
	if ((t = sebsd_td(curthread, false)) != NULL)
		t->exec = t->fscreate = t->sockcreate = 0;
}

/* File system labels. */

static const struct {
	const char	*fstype;
	const char	*name;
} fsmap[] = {
	{ "ufs", "ext4" },
	{ "zfs", "ext4" },
	{ "tmpfs", "tmpfs" },
	{ "devfs", "devtmpfs" },
	{ "aprocfs", "proc" },
	{ "asysfs", "sysfs" },
	{ "fdescfs", "proc" },
};

static intptr_t
fs_value(struct sebsd_state *st, const char *name)
{
	const struct sebsd_context *c;
	const struct sebsd_fsuse *fu;
	uint32_t behavior, sid;

	if ((fu = sebsd_fsuse_find(st->pol, name)) != NULL) {
		behavior = fu->behavior;
		c = &fu->ctx;
	} else if ((c = sebsd_genfs_find(st->pol, name, "/", 1,
	    st->pol->kmap[SEBSD_KC_DIR].cls)) != NULL)
		behavior = SEBSD_FS_GENFS;
	else
		behavior = SEBSD_FS_XATTR;
	if (c == NULL || sebsd_context_to_sid(st, c, true, &sid) != 0)
		sid = SEBSD_SID_UNLABELED;
	return (VAL(behavior, sid));
}

/*
 * The behavior and the SID of a mount.  A nullfs mount shows the file
 * system below it.
 */
static intptr_t
mount_value(struct mount *mp)
{
	struct sebsd_state *st;
	const char *name;
	intptr_t v;
	u_int i;

	if ((v = mac_label_get(mp->mnt_label, sebsd_slot)) != 0)
		return (v);
	name = mp->mnt_stat.f_fstypename;
	if (strcmp(name, "nullfs") == 0)
		v = mount_value(MOUNTTONULLMOUNT(mp)->nullm_vfs);
	else {
		for (i = 0; i < nitems(fsmap); i++)
			if (strcmp(name, fsmap[i].fstype) == 0) {
				name = fsmap[i].name;
				break;
			}
		st = sebsd_state_get();
		v = fs_value(st, name);
		sebsd_state_put(st);
	}
	mac_label_set(mp->mnt_label, sebsd_slot, v);
	return (v);
}

/*
 * The same value for a caller that holds a mutex, or 0 if nothing set it
 * yet.  The busy count keeps the lower mount of a nullfs mount.
 */
static intptr_t
mount_value_nosleep(struct mount *mp)
{
	intptr_t v;

	if ((v = mac_label_get(mp->mnt_label, sebsd_slot)) != 0 ||
	    strcmp(mp->mnt_stat.f_fstypename, "nullfs") != 0 ||
	    vfs_busy(mp, MBF_NOWAIT) != 0)
		return (v);
	v = mount_value_nosleep(MOUNTTONULLMOUNT(mp)->nullm_vfs);
	vfs_unbusy(mp);
	return (v);
}

/* A nullfs mount has no lower mount yet; its first use sets the value. */
static void
sebsd_mount_create(struct ucred *cred, struct mount *mp,
    struct label *mplabel)
{

	if (sebsd_loaded() &&
	    strcmp(mp->mnt_stat.f_fstypename, "nullfs") != 0)
		(void)mount_value(mp);
}

/*
 * The SID in the attribute of a vnode.  noattr is the SID of a vnode with no
 * attribute; nosupp is the SID of a vnode whose file system keeps no
 * attribute on it (a UFS device node), as mac_mls uses the mount label.
 */
static uint32_t
xattr_sid(struct vnode *vp, uint32_t noattr, uint32_t nosupp)
{
	struct sebsd_state *st;
	uint32_t sid;
	char *buf;
	int error, len;

	buf = malloc(SEBSD_CONTEXT_MAX, M_SEBSD, M_WAITOK);
	len = SEBSD_CONTEXT_MAX;
	error = vn_extattr_get(vp, IO_NODELOCKED, EXTATTR_NAMESPACE_SYSTEM,
	    SEBSD_POLICY_NAME, &len, buf, curthread);
	if (error == ENOATTR)
		sid = noattr;
	else if (error == EOPNOTSUPP)
		sid = nosupp;
	else if (error != 0)
		sid = SEBSD_SID_UNLABELED;
	else if (len == SEBSD_CONTEXT_MAX && buf[len - 1] != '\0')
		sid = SEBSD_SID_UNLABELED;	/* a longer attribute, cut */
	else {
		if (len > 0 && buf[len - 1] == '\0')
			len--;
		st = sebsd_state_get();
		if (sebsd_text_to_sid(st, buf, len, &sid) != 0)
			sid = SEBSD_SID_UNLABELED;
		sebsd_state_put(st);
	}
	free(buf, M_SEBSD);
	return (sid);
}

static int
xattr_write(struct vnode *vp, uint32_t sid)
{
	size_t len;
	char *buf;
	int error;

	buf = malloc(SEBSD_CONTEXT_MAX, M_SEBSD, M_WAITOK);
	len = sebsd_sid_text(sid, buf, SEBSD_CONTEXT_MAX);
	if (len == 0 || len > SEBSD_CONTEXT_MAX)
		error = EINVAL;
	else
		error = vn_extattr_set(vp, IO_NODELOCKED,
		    EXTATTR_NAMESPACE_SYSTEM, SEBSD_POLICY_NAME, len, buf,
		    curthread);
	free(buf, M_SEBSD);
	return (error);
}

/* The label of a vnode under the policy; the vnode is locked. */
static uint32_t
vnode_label(struct vnode *vp)
{
	struct mount *mp;
	intptr_t v;

	if ((mp = vp->v_mount) == NULL)
		return (SEBSD_SID_UNLABELED);
	v = mount_value(mp);
	if ((mp->mnt_flag & MNT_MULTILABEL) != 0) {
		if (VAL_HI(v) == SEBSD_FS_XATTR)
			return (xattr_sid(vp, SEBSD_SID_FILE, VAL_SID(v)));
		if (VAL_HI(v) == SEBSD_FS_TRANS)
			return (xattr_sid(vp, VAL_SID(v), VAL_SID(v)));
	}
	return (VAL_SID(v));
}

static uint32_t
vnode_sid(struct vnode *vp, struct label *vl)
{
	uint32_t sid;

	if ((sid = SID(vl)) == 0) {
		sid = vnode_label(vp);
		SID_SET(vl, sid);
	}
	return (sid);
}

static enum sebsd_kclass
vtype_class(int type)
{

	switch (type) {
	case VDIR:
		return (SEBSD_KC_DIR);
	case VLNK:
		return (SEBSD_KC_LNK_FILE);
	case VCHR:
		return (SEBSD_KC_CHR_FILE);
	case VBLK:
		return (SEBSD_KC_BLK_FILE);
	case VFIFO:
		return (SEBSD_KC_FIFO_FILE);
	case VSOCK:
		return (SEBSD_KC_SOCK_FILE);
	default:
		return (SEBSD_KC_FILE);
	}
}

/*
 * After a load, label each mount and each vnode that has no label, and
 * each vnode whose label the policy before did not accept.  mac(3) reads
 * a vnode label with no check hook, so the check-time labeling alone could
 * show such a vnode as unlabeled.
 *
 * A vnode of a loopback mount can share its lock with the vnode that the
 * mount covers, which an unmount holds while it waits for the busy count.
 * The walk therefore does not lock it.  With multilabel its label is the
 * label of the lower vnode.
 */
void
sebsd_label_vnodes(void)
{
	struct mount *mp, *nmp;
	struct vnode *vp, *mvp;
	intptr_t v;
	bool loopback;

	mtx_lock(&mountlist_mtx);
	for (mp = TAILQ_FIRST(&mountlist); mp != NULL; mp = nmp) {
		if (vfs_busy(mp, MBF_NOWAIT | MBF_MNTLSTLOCK) != 0) {
			nmp = TAILQ_NEXT(mp, mnt_list);
			continue;
		}
		v = mount_value(mp);
		loopback = (mp->mnt_vfc->vfc_flags & VFCF_LOOPBACK) != 0;
		MNT_VNODE_FOREACH_ALL(vp, mp, mvp) {
			if (vp->v_type == VNON || vp->v_label == NULL ||
			    (SID(vp->v_label) != 0 &&
			    SID(vp->v_label) != SEBSD_SID_UNLABELED)) {
				VI_UNLOCK(vp);
				continue;
			}
			if (loopback) {
				if ((mp->mnt_flag & MNT_MULTILABEL) == 0)
					SID_SET(vp->v_label, VAL_SID(v));
				VI_UNLOCK(vp);
				continue;
			}
			vholdl(vp);
			if (vn_lock(vp, LK_INTERLOCK | LK_EXCLUSIVE) == 0) {
				SID_SET(vp->v_label, vnode_label(vp));
				VOP_UNLOCK(vp);
			}
			vdrop(vp);
		}
		mtx_lock(&mountlist_mtx);
		nmp = TAILQ_NEXT(mp, mnt_list);
		vfs_unbusy(mp);
	}
	mtx_unlock(&mountlist_mtx);
}

/* Labels: initialization, copies, mac(3) text. */

static void
sebsd_init_label(struct label *label)
{

	SID_SET(label, 0);
}

static int
sebsd_init_label_waitcheck(struct label *label, int flag __unused)
{

	SID_SET(label, 0);
	return (0);
}

static void
sebsd_copy_label(struct label *src, struct label *dest)
{

	mac_label_set(dest, sebsd_slot, mac_label_get(src, sebsd_slot));
}

static int
externalize(uint32_t sid, char *element, struct sbuf *sb, int *claimed)
{

	if (strcmp(element, SEBSD_POLICY_NAME) != 0 || !sebsd_loaded())
		return (0);
	(*claimed)++;
	return (sebsd_sid_format(sid, sb));
}

static int
sebsd_cred_externalize_label(struct label *label, char *element,
    struct sbuf *sb, int *claimed)
{

	return (externalize(SID(label), element, sb, claimed));
}

static int
sebsd_object_externalize_label(struct label *label, char *element,
    struct sbuf *sb, int *claimed)
{
	uint32_t sid;

	if ((sid = SID(label)) == 0)
		sid = SEBSD_SID_UNLABELED;
	return (externalize(sid, element, sb, claimed));
}

static int
sebsd_socket_externalize_label(struct label *label, char *element,
    struct sbuf *sb, int *claimed)
{

	return (externalize(VAL_SID(mac_label_get(label, sebsd_slot)),
	    element, sb, claimed));
}

/*
 * mac(3) writes ',' in a context as '+'; see sebsd_sid_format().  The
 * framework calls these hooks before the relabel check, and the vnode hook
 * gets no vnode.  A SID lives as long as the system, so a caller outside
 * the scope needs the privilege of the relabel check first, and a subject
 * makes a new SID only if the relabel check can pass: setcurrent and
 * dyntransition for a process, relabelto in some file class for a file.
 */
static int
internalize(struct label *label, char *element, char *data, int *claimed,
    bool proc)
{
	struct ucred *cred;
	uint32_t sid;
	char *p;
	int error;

	if (strcmp(element, SEBSD_POLICY_NAME) != 0)
		return (0);
	(*claimed)++;
	cred = curthread->td_ucred;
	if (!subject(cred) && priv_check_cred(cred, proc ? PRIV_MAC_SEBSD :
	    PRIV_VFS_EXTATTR_SYSTEM) != 0)
		return (EPERM);
	for (p = data; *p != '\0'; p++)
		if (*p == '+')
			*p = ',';
	if (proc)
		error = sebsd_request_sid(cred, data, p - data,
		    SEBSD_KPERM(SEBSD_P_SETCURRENT), SEBSD_KC_PROCESS,
		    SEBSD_KC_PROCESS, SEBSD_KPERM(SEBSD_P_DYNTRANSITION), &sid);
	else
		error = sebsd_request_sid(cred, data, p - data, 0,
		    SEBSD_KC_FILE, SEBSD_KC_SOCK_FILE, FP(RELABELTO), &sid);
	if (error == 0)
		SID_SET(label, sid);
	return (error);
}

static int
sebsd_cred_internalize_label(struct label *label, char *element,
    char *data, int *claimed)
{

	return (internalize(label, element, data, claimed, true));
}

static int
sebsd_vnode_internalize_label(struct label *label, char *element,
    char *data, int *claimed)
{

	return (internalize(label, element, data, claimed, false));
}

/* Credentials. */

static int
sebsd_cred_check_relabel(struct ucred *cred, struct label *newlabel)
{
	struct sebsd_state *st;
	struct proc *p, *pp;
	uint32_t nsid, osid, tsid;
	int error;

	if ((nsid = SID(newlabel)) == 0)
		return (0);
	if (!subject(cred))
		return (priv_check_cred(cred, PRIV_MAC_SEBSD));
	osid = sebsd_cred_sid(cred);
	error = check(osid, osid, SEBSD_KC_PROCESS,
	    SEBSD_KPERM(SEBSD_P_SETCURRENT));
	if (error == 0)
		error = check(osid, nsid, SEBSD_KC_PROCESS,
		    SEBSD_KPERM(SEBSD_P_DYNTRANSITION));
	p = curproc;
	PROC_LOCK_ASSERT(p, MA_OWNED);
	if (error == 0 && p->p_numthreads > 1) {
		st = sebsd_state_get();
		if (!sebsd_type_bounded(st->pol,
		    sebsd_sid_context(st, nsid)->type,
		    sebsd_sid_context(st, osid)->type) && sebsd_enforce)
			error = EACCES;
		sebsd_state_put(st);
	}
	if (error == 0 && (p->p_flag & P_TRACED) != 0) {
		pp = p->p_pptr;
		PROC_LOCK(pp);
		tsid = sebsd_cred_sid(pp->p_ucred);
		PROC_UNLOCK(pp);
		error = check(tsid, nsid, SEBSD_KC_PROCESS,
		    SEBSD_KPERM(SEBSD_P_PTRACE));
	}
	return (error);
}

static void
sebsd_cred_relabel(struct ucred *cred, struct label *newlabel)
{
	uint32_t sid;

	if ((sid = SID(newlabel)) != 0)
		SID_SET(cred->cr_label, sid);
}

/* Privileges: the capability that guards the same operation on Linux. */
static bool
priv_cap(int priv, enum sebsd_kclass *kcp, u_int *bitp)
{
	u_int bit;

	*kcp = SEBSD_KC_CAPABILITY;
	switch (priv) {
	case PRIV_CRED_SETUID:
	case PRIV_CRED_SETEUID:
	case PRIV_CRED_SETRESUID:
	case PRIV_CRED_SETREUID:
	case PRIV_PROC_SETLOGIN:
		bit = SEBSD_C_SETUID;
		break;
	case PRIV_CRED_SETGID:
	case PRIV_CRED_SETEGID:
	case PRIV_CRED_SETRESGID:
	case PRIV_CRED_SETREGID:
	case PRIV_CRED_SETGROUPS:
		bit = SEBSD_C_SETGID;
		break;
	case PRIV_VFS_CHOWN:
		bit = SEBSD_C_CHOWN;
		break;
	case PRIV_VFS_WRITE:
	case PRIV_VFS_EXEC:
	case PRIV_VFS_READ_DIR:
		bit = SEBSD_C_DAC_OVERRIDE;
		break;
	case PRIV_VFS_READ:
	case PRIV_VFS_LOOKUP:
		bit = SEBSD_C_DAC_READ_SEARCH;
		break;
	case PRIV_VFS_ADMIN:
	case PRIV_VFS_LINK:
	case PRIV_VFS_STICKYFILE:
		bit = SEBSD_C_FOWNER;
		break;
	case PRIV_VFS_RETAINSUGID:
	case PRIV_VFS_SETGID:
		bit = SEBSD_C_FSETID;
		break;
	case PRIV_SIGNAL_DIFFCRED:
	case PRIV_SIGNAL_SUGID:
	case PRIV_SIGNAL_DIFFJAIL:
		bit = SEBSD_C_KILL;
		break;
	case PRIV_VFS_SYSFLAGS:
		bit = SEBSD_C_LINUX_IMMUTABLE;
		break;
	case PRIV_NETINET_RESERVEDPORT:
		bit = SEBSD_C_NET_BIND_SERVICE;
		break;
	case PRIV_NET_ROUTE:
	case PRIV_NET_SETIFMTU:
	case PRIV_NET_SETIFFLAGS:
	case PRIV_NET_SETIFCAP:
	case PRIV_NET_SETIFNAME:
	case PRIV_NET_SETIFMETRIC:
	case PRIV_NET_SETIFPHYS:
	case PRIV_NET_SETIFMAC:
	case PRIV_NET_SETIFVNET:
	case PRIV_NET_SETLANPCP:
	case PRIV_NET_ADDMULTI:
	case PRIV_NET_DELMULTI:
	case PRIV_NET_HWIOCTL:
	case PRIV_NET_SETLLADDR:
	case PRIV_NET_ADDIFGROUP:
	case PRIV_NET_DELIFGROUP:
	case PRIV_NET_IFCREATE:
	case PRIV_NET_IFDESTROY:
	case PRIV_NET_ADDIFADDR:
	case PRIV_NET_DELIFADDR:
	case PRIV_NET_SETIFDESCR:
	case PRIV_NET_SETIFFIB:
	case PRIV_NET_BRIDGE:
	case PRIV_NET_GIF:
	case PRIV_NET_GRE:
	case PRIV_NET_LAGG:
	case PRIV_NET_ME:
	case PRIV_NET_OVPN:
	case PRIV_NET_TAP:
	case PRIV_NET_WG:
	case PRIV_NET80211_VAP_GETKEY:
	case PRIV_NET80211_VAP_MANAGE:
	case PRIV_NETGRAPH_CONTROL:
	case PRIV_NETINET_ADDRCTRL6:
	case PRIV_NETINET_ND6:
	case PRIV_NETINET_SCOPE6:
	case PRIV_NETINET_ALIFETIME6:
	case PRIV_NETINET_MROUTE:
	case PRIV_NETINET_IPFW:
	case PRIV_NETINET_PF:
	case PRIV_NETINET_DUMMYNET:
	case PRIV_NETINET_IPSEC:
	case PRIV_NETINET_SETHDROPTS:
	case PRIV_NETINET_BINDANY:
	case PRIV_NETINET_CARP:
	case PRIV_NETINET_DIVERT:
	case PRIV_NETINET_GETCRED:
		bit = SEBSD_C_NET_ADMIN;
		break;
	case PRIV_NETINET_RAW:
	case PRIV_NET_RAW:
	case PRIV_NET_BPF:
	case PRIV_NETBLUETOOTH_RAW:
		bit = SEBSD_C_NET_RAW;
		break;
	case PRIV_IPC_READ:
	case PRIV_IPC_WRITE:
	case PRIV_IPC_ADMIN:
		bit = SEBSD_C_IPC_OWNER;
		break;
	case PRIV_KLD_LOAD:
	case PRIV_KLD_UNLOAD:
		bit = SEBSD_C_SYS_MODULE;
		break;
	case PRIV_IO:
	case PRIV_KMEM_WRITE:
	case PRIV_VMM_PPTDEV:
		bit = SEBSD_C_SYS_RAWIO;
		break;
	case PRIV_VFS_CHROOT:
	case PRIV_VFS_FCHROOT:
		bit = SEBSD_C_SYS_CHROOT;
		break;
	case PRIV_DEBUG_DIFFCRED:
	case PRIV_DEBUG_SUGID:
	case PRIV_DEBUG_DIFFJAIL:
		bit = SEBSD_C_SYS_PTRACE;
		break;
	case PRIV_ACCT:
		bit = SEBSD_C_SYS_PACCT;
		break;
	case PRIV_VFS_MOUNT:
	case PRIV_VFS_MOUNT_OWNER:
	case PRIV_VFS_MOUNT_EXPORTED:
	case PRIV_VFS_MOUNT_PERM:
	case PRIV_VFS_MOUNT_SUIDDIR:
	case PRIV_VFS_MOUNT_NONUSER:
	case PRIV_VFS_UNMOUNT:
	case PRIV_SYSCTL_WRITE:
	case PRIV_SYSCTL_WRITEJAIL:
	case PRIV_JAIL_ATTACH:
	case PRIV_JAIL_REMOVE:
	case PRIV_JAIL_SET:
	case PRIV_MQ_ADMIN:
	case PRIV_NFS_DAEMON:
	case PRIV_NFS_LOCKD:
	case PRIV_VFS_EXTATTR_SYSTEM:
	case PRIV_VFS_GETFH:
	case PRIV_VFS_GETQUOTA:
	case PRIV_VFS_SETQUOTA:
		bit = SEBSD_C_SYS_ADMIN;
		break;
	case PRIV_REBOOT:
		bit = SEBSD_C_SYS_BOOT;
		break;
	case PRIV_SCHED_DIFFCRED:
	case PRIV_SCHED_SETPRIORITY:
	case PRIV_SCHED_RTPRIO:
	case PRIV_SCHED_SETPOLICY:
	case PRIV_SCHED_SET:
	case PRIV_SCHED_SETPARAM:
	case PRIV_SCHED_CPUSET:
	case PRIV_SCHED_IDPRIO:
	case PRIV_SCHED_DIFFJAIL:
		bit = SEBSD_C_SYS_NICE;
		break;
	case PRIV_PROC_LIMIT:
	case PRIV_PROC_SETRLIMIT:
	case PRIV_IPC_MSGSIZE:
		bit = SEBSD_C_SYS_RESOURCE;
		break;
	case PRIV_CLOCK_SETTIME:
	case PRIV_ADJTIME:
	case PRIV_NTP_ADJTIME:
	case PRIV_SETTIMEOFDAY:
		bit = SEBSD_C_SYS_TIME;
		break;
	case PRIV_TTY_CONSOLE:
	case PRIV_TTY_DRAINWAIT:
	case PRIV_TTY_DTRWAIT:
	case PRIV_TTY_EXCLUSIVE:
	case PRIV_TTY_STI:
	case PRIV_TTY_SETA:
		bit = SEBSD_C_SYS_TTY_CONFIG;
		break;
	case PRIV_VFS_MKNOD_DEV:
		bit = SEBSD_C_MKNOD;
		break;
	case PRIV_AUDIT_SUBMIT:
		bit = SEBSD_C_AUDIT_WRITE;
		break;
	case PRIV_AUDIT_CONTROL:
	case PRIV_AUDIT_FAILSTOP:
	case PRIV_AUDIT_SETAUDIT:
		bit = SEBSD_C_AUDIT_CONTROL;
		break;
	case PRIV_AUDIT_GETAUDIT:
		*kcp = SEBSD_KC_CAPABILITY2;
		bit = SEBSD_C2_AUDIT_READ;
		break;
	case PRIV_MAC_PARTITION:
	case PRIV_MAC_PRIVS:
	case PRIV_MAC_SEBSD:
		*kcp = SEBSD_KC_CAPABILITY2;
		bit = SEBSD_C2_MAC_ADMIN;
		break;
	default:
		return (false);
	}
	*bitp = bit;
	return (true);
}

/*
 * The framework asks before the jail and superuser rules, also for users
 * who are not root.  Check only what those rules or another policy would
 * grant, so a process does not reach a capability check for a privilege
 * that it cannot get.  A jail does not limit PRIV_VFS_LOOKUP, which has its
 * own handler in priv_check_cred(), and prison_priv_check() must not see it.
 * Root in a jail gets PRIV_VFS_READ_DIR only from a policy.
 */
static bool
priv_granted(struct ucred *cred, int priv)
{

	if (priv != PRIV_VFS_LOOKUP && prison_priv_check(cred, priv) != 0)
		return (false);
	if ((priv == PRIV_PROC_LIMIT ? cred->cr_ruid : cred->cr_uid) == 0 &&
	    priv != PRIV_VFS_READ_DIR)
		return (true);
	return (mac_priv_grant(cred, priv) == 0);
}

static int
sebsd_priv_check(struct ucred *cred, int priv)
{
	enum sebsd_kclass kc;
	uint32_t sid;
	u_int bit;

	if (!subject(cred) || !priv_cap(priv, &kc, &bit) ||
	    !priv_granted(cred, priv))
		return (0);
	sid = sebsd_cred_sid(cred);
	return (check_name(sid, sid, kc, SEBSD_KPERM(bit), NULL, 0, false,
	    EPERM));
}

/*
 * setcred(2) has one privilege; the flags tell the capabilities.  This hook
 * must not ask if a policy grants the privilege, because mac_do(4) can answer
 * only after all policies ran this hook.  So it also checks a process that
 * then fails without the privilege.
 */
static int
sebsd_cred_check_setcred(u_int flags, const struct ucred *old,
    struct ucred *new __unused)
{
	struct ucred *cred;
	uint32_t perms, sid;

	cred = __DECONST(struct ucred *, old);
	perms = 0;
	if ((flags & (SETCREDF_UID | SETCREDF_RUID | SETCREDF_SVUID)) != 0)
		perms |= SEBSD_KPERM(SEBSD_C_SETUID);
	if ((flags & (SETCREDF_GID | SETCREDF_RGID | SETCREDF_SVGID |
	    SETCREDF_SUPP_GROUPS)) != 0)
		perms |= SEBSD_KPERM(SEBSD_C_SETGID);
	if (perms == 0 || !subject(cred))
		return (0);
	sid = sebsd_cred_sid(cred);
	return (check_name(sid, sid, SEBSD_KC_CAPABILITY, perms, NULL, 0,
	    false, EPERM));
}

/* Processes. */

static int
sebsd_proc_check_signal(struct ucred *cred, struct proc *p, int signum)
{
	u_int perm;

	if (!subject(cred))
		return (0);
	switch (signum) {
	case 0:
		perm = SEBSD_P_SIGNULL;
		break;
	case SIGKILL:
		perm = SEBSD_P_SIGKILL;
		break;
	case SIGSTOP:
		perm = SEBSD_P_SIGSTOP;
		break;
	case SIGCHLD:
		perm = SEBSD_P_SIGCHLD;
		break;
	default:
		perm = SEBSD_P_SIGNAL;
		break;
	}
	return (check(sebsd_cred_sid(cred), sebsd_cred_sid(p->p_ucred),
	    SEBSD_KC_PROCESS, SEBSD_KPERM(perm)));
}

static int
sebsd_proc_check_debug(struct ucred *cred, struct proc *p)
{

	if (!subject(cred))
		return (0);
	return (check(sebsd_cred_sid(cred), sebsd_cred_sid(p->p_ucred),
	    SEBSD_KC_PROCESS, SEBSD_KPERM(SEBSD_P_PTRACE)));
}

static int
sebsd_proc_check_sched(struct ucred *cred, struct proc *p)
{

	if (!subject(cred))
		return (0);
	return (check(sebsd_cred_sid(cred), sebsd_cred_sid(p->p_ucred),
	    SEBSD_KC_PROCESS, SEBSD_KPERM(SEBSD_P_SETSCHED)));
}

/* Exec. */

static int
sebsd_vnode_check_exec(struct ucred *cred, struct vnode *vp,
    struct label *vplabel, struct image_params *imgp,
    struct label *execlabel)
{
	struct sebsd_state *st;
	struct sebsd_td *t;
	struct proc *p, *pp;
	uint32_t fsid, nsid, ssid, tsid;
	u_int av;
	int error;
	bool nnp, nosuid, traced;

	if (execlabel != NULL && SID(execlabel) != 0)
		return (EINVAL);
	if (!subject(cred))
		return (0);
	ssid = sebsd_cred_sid(cred);
	fsid = vnode_sid(vp, vplabel);
	/*
	 * The interpreter of a script and the ELF run-time linker only need
	 * execute.  The image activator loads the linker with image_params
	 * of its own that have no arguments, after the process_exec handler,
	 * so it must keep the SID that the first file gave.
	 */
	if (imgp->interpreted != 0 || imgp->args == NULL)
		return (check(ssid, fsid, SEBSD_KC_FILE, FP(EXECUTE)));

	t = sebsd_td(curthread, true);
	t->newsid = 0;
	/* As the set-id bits, a transition does not apply in this mode. */
	if ((cred->cr_flags & CRED_FLAG_CAPMODE) != 0)
		nsid = ssid;
	else if (t->exec != 0)
		nsid = t->exec;
	else if ((error = sebsd_new_sid(ssid, fsid, SEBSD_KC_PROCESS, NULL, 0,
	    &nsid)) != 0)
		return (error);
	if (nsid == ssid)
		return (check(ssid, fsid, SEBSD_KC_FILE, FP(EXECUTE) |
		    SEBSD_KPERM(SEBSD_FL_EXECUTE_NO_TRANS)));

	p = imgp->proc;
	error = check(ssid, fsid, SEBSD_KC_FILE, FP(EXECUTE));
	if (error == 0)
		error = check(ssid, nsid, SEBSD_KC_PROCESS,
		    SEBSD_KPERM(SEBSD_P_TRANSITION));
	nnp = (p->p_flag2 & P2_NO_NEW_PRIVS) != 0;
	nosuid = (vp->v_mount->mnt_flag & MNT_NOSUID) != 0;
	if (error == 0 && (nnp || nosuid)) {
		st = sebsd_state_get();
		if (!sebsd_type_bounded(st->pol,
		    sebsd_sid_context(st, nsid)->type,
		    sebsd_sid_context(st, ssid)->type)) {
			if ((sebsd_polcaps &
			    (1U << SEBSD_CAP_NNP_NOSUID_TRANSITION)) != 0) {
				av = 0;
				if (nnp)
					av |= SEBSD_KPERM(
					    SEBSD_P2_NNP_TRANSITION);
				if (nosuid)
					av |= SEBSD_KPERM(
					    SEBSD_P2_NOSUID_TRANSITION);
				error = check(ssid, nsid, SEBSD_KC_PROCESS2,
				    av);
			} else if (sebsd_enforce)
				error = EACCES;
		}
		sebsd_state_put(st);
	}
	if (error == 0)
		error = check(nsid, fsid, SEBSD_KC_FILE,
		    SEBSD_KPERM(SEBSD_FL_ENTRYPOINT));
	if (error == 0) {
		traced = false;
		tsid = 0;
		PROC_LOCK(p);
		if ((p->p_flag & P_TRACED) != 0) {
			pp = p->p_pptr;
			PROC_LOCK(pp);
			tsid = sebsd_cred_sid(pp->p_ucred);
			PROC_UNLOCK(pp);
			traced = true;
		}
		PROC_UNLOCK(p);
		if (traced)
			error = check_name(tsid, nsid, SEBSD_KC_PROCESS,
			    SEBSD_KPERM(SEBSD_P_PTRACE), NULL, 0, false, EPERM);
	}
	if (error == 0 && p->p_pd->pd_refcount > 1)
		error = check(ssid, nsid, SEBSD_KC_PROCESS,
		    SEBSD_KPERM(SEBSD_P_SHARE));
	if (error == 0) {
		t->newsid = nsid;
	}
	return (error);
}

/*
 * vnode_check_exec has checked the mount flags, the tracer and
 * no-new-privileges, so the transition also happens where the kernel
 * would skip it.  noatsecure decides secure mode.
 */
static int
sebsd_vnode_execve_will_transition_flags(struct ucred *old, struct vnode *vp,
    struct label *vplabel, struct label *interpvplabel,
    struct image_params *imgp, struct label *execlabel, int *flagsp)
{
	struct sebsd_td *t;
	uint32_t osid;

	if (!subject(old) || (t = sebsd_td(curthread, false)) == NULL)
		return (0);
	osid = sebsd_cred_sid(old);
	if (t->newsid == 0 || t->newsid == osid)
		return (0);
	*flagsp = MAC_EXEC_ANYWAY;
	if (check(osid, t->newsid, SEBSD_KC_PROCESS,
	    SEBSD_KPERM(SEBSD_P_NOATSECURE)) == 0)
		*flagsp |= MAC_EXEC_NOSECURE;
	return (1);
}

static void
sebsd_vnode_execve_transition(struct ucred *old, struct ucred *new,
    struct vnode *vp, struct label *vplabel, struct label *interpvplabel,
    struct image_params *imgp, struct label *execlabel)
{
	struct sebsd_td *t;

	if ((t = sebsd_td(curthread, false)) == NULL || t->newsid == 0)
		return;
	SID_SET(new->cr_label, t->newsid);
	t->newsid = 0;
}

/* Vnode labels. */

static int
sebsd_vnode_associate_extattr(struct mount *mp, struct label *mplabel,
    struct vnode *vp, struct label *vplabel)
{

	if (sebsd_loaded())
		SID_SET(vplabel, vnode_label(vp));
	return (0);
}

/* No sleep here: use the mount SID only if it is known. */
static void
sebsd_vnode_associate_singlelabel(struct mount *mp, struct label *mplabel,
    struct vnode *vp, struct label *vplabel)
{

	SID_SET(vplabel, VAL_SID(mac_label_get(mplabel, sebsd_slot)));
}

/* The SID of a new file. */
static int
new_file_sid(struct ucred *cred, struct vnode *dvp, struct label *dvplabel,
    int type, struct componentname *cnp, uint32_t *sidp)
{
	struct sebsd_td *t;
	intptr_t mv;
	uint32_t ssid;

	ssid = sebsd_cred_sid(cred);
	mv = mount_value(dvp->v_mount);
	t = sebsd_td(curthread, false);
	if (t != NULL && t->fscreate != 0 && VAL_HI(mv) != SEBSD_FS_GENFS) {
		*sidp = t->fscreate;
		return (0);
	}
	if (VAL_HI(mv) == SEBSD_FS_TASK) {
		*sidp = ssid;
		return (0);
	}
	return (sebsd_new_sid(ssid, vnode_sid(dvp, dvplabel),
	    vtype_class(type), cnp->cn_nameptr, cnp->cn_namelen, sidp));
}

static int
sebsd_vnode_create_extattr(struct ucred *cred, struct mount *mp,
    struct label *mplabel, struct vnode *dvp, struct label *dvplabel,
    struct vnode *vp, struct label *vplabel, struct componentname *cnp)
{
	uint32_t sid;
	int error;

	if (!sebsd_loaded())
		return (0);
	if (!subject(cred)) {
		SID_SET(vplabel, vnode_label(vp));
		return (0);
	}
	if ((error = new_file_sid(cred, dvp, dvplabel, vp->v_type, cnp,
	    &sid)) != 0)
		return (error);
	if ((error = xattr_write(vp, sid)) == 0)
		SID_SET(vplabel, sid);
	return (error);
}

static int
sebsd_vnode_setlabel_extattr(struct ucred *cred, struct vnode *vp,
    struct label *vplabel, struct label *intlabel)
{
	uint32_t sid;

	if ((sid = SID(intlabel)) == 0)
		return (0);
	return (xattr_write(vp, sid));
}

static void
sebsd_vnode_relabel(struct ucred *cred, struct vnode *vp,
    struct label *vplabel, struct label *newlabel)
{
	uint32_t sid;

	if ((sid = SID(newlabel)) != 0)
		SID_SET(vplabel, sid);
}

/* devfs keeps labels in its directory entries. */

static uint32_t
devfs_sid(struct mount *mp)
{

	return (sebsd_loaded() ? VAL_SID(mount_value(mp)) : 0);
}

static void
sebsd_devfs_create_device(struct ucred *cred, struct mount *mp,
    struct cdev *dev, struct devfs_dirent *de, struct label *delabel)
{
	struct sebsd_state *st;
	uint32_t sid;
	intptr_t v;

	sid = devfs_sid(mp);
	if (cred != NULL && subject(cred) &&
	    strncmp(devtoname(dev), "pts/", 4) == 0) {
		st = sebsd_state_get();
		v = fs_value(st, "devpts");
		sebsd_state_put(st);
		if (sebsd_new_sid(sebsd_cred_sid(cred), VAL_SID(v),
		    SEBSD_KC_CHR_FILE, NULL, 0, &sid) != 0)
			sid = devfs_sid(mp);
	}
	SID_SET(delabel, sid);
}

static void
sebsd_devfs_create_directory(struct mount *mp, char *dirname,
    int dirnamelen, struct devfs_dirent *de, struct label *delabel)
{

	SID_SET(delabel, devfs_sid(mp));
}

static void
sebsd_devfs_create_symlink(struct ucred *cred, struct mount *mp,
    struct devfs_dirent *dd, struct label *ddlabel, struct devfs_dirent *de,
    struct label *delabel)
{

	SID_SET(delabel, devfs_sid(mp));
}

static void
sebsd_devfs_vnode_associate(struct mount *mp, struct label *mplabel,
    struct devfs_dirent *de, struct label *delabel, struct vnode *vp,
    struct label *vplabel)
{

	SID_SET(vplabel, SID(delabel));
}

static void
sebsd_devfs_update(struct mount *mp, struct devfs_dirent *de,
    struct label *delabel, struct vnode *vp, struct label *vplabel)
{

	SID_SET(delabel, SID(vplabel));
}

/* Vnode checks. */

static int
vcheck(struct ucred *cred, struct vnode *vp, struct label *vl, uint32_t perms)
{

	if (!subject(cred))
		return (0);
	return (check(sebsd_cred_sid(cred), vnode_sid(vp, vl),
	    vtype_class(vp->v_type), perms));
}

static int
sebsd_vnode_check_open(struct ucred *cred, struct vnode *vp,
    struct label *vplabel, accmode_t accmode)
{
	uint32_t perms;

	if (!subject(cred) || (accmode & (VREAD | VWRITE | VAPPEND)) == 0)
		return (0);
	if (vp->v_type == VSOCK)
		return (vcheck(cred, vp, vplabel, FP(WRITE)));
	perms = 0;
	if ((accmode & VREAD) != 0)
		perms |= FP(READ);
	if ((accmode & VAPPEND) != 0)
		perms |= FP(APPEND);
	else if ((accmode & VWRITE) != 0)
		perms |= FP(WRITE);
	if ((sebsd_polcaps & (1U << SEBSD_CAP_OPEN_PERMS)) != 0)
		perms |= FP(OPEN);
	return (vcheck(cred, vp, vplabel, perms));
}

/*
 * truncate(2), ftruncate(2), fspacectl(2), writes with no open file and a
 * descriptor that loses O_APPEND.  The open check covers the other writes
 * through a descriptor.
 */
static int
sebsd_vnode_check_write(struct ucred *active_cred, struct ucred *file_cred,
    struct vnode *vp, struct label *vplabel)
{

	if (file_cred != NOCRED)
		return (0);
	return (vcheck(active_cred, vp, vplabel, FP(WRITE)));
}

static int
sebsd_vnode_check_access(struct ucred *cred, struct vnode *vp,
    struct label *vplabel, accmode_t accmode)
{
	struct sebsd_avd a;
	enum sebsd_kclass kc;
	uint32_t perms, ssid, tsid;

	if (!subject(cred))
		return (0);
	kc = vtype_class(vp->v_type);
	perms = 0;
	if ((accmode & VREAD) != 0)
		perms |= FP(READ);
	if ((accmode & (VWRITE | VAPPEND)) != 0)
		perms |= FP(WRITE);
	if ((accmode & VEXEC) != 0)
		perms |= kc == SEBSD_KC_DIR ? SEBSD_KPERM(SEBSD_D_SEARCH) :
		    FP(EXECUTE);
	if (perms == 0)
		return (0);
	ssid = sebsd_cred_sid(cred);
	tsid = vnode_sid(vp, vplabel);
	sebsd_av(ssid, tsid, kc, &a);
	return (check_name(ssid, tsid, kc, perms, NULL, 0,
	    (a.auditdeny & FP(AUDIT_ACCESS)) == 0, EACCES));
}

static int
dir_check(struct ucred *cred, struct vnode *dvp, struct label *dvplabel,
    u_int perm)
{

	return (check(sebsd_cred_sid(cred), vnode_sid(dvp, dvplabel),
	    SEBSD_KC_DIR, SEBSD_KPERM(SEBSD_D_SEARCH) | SEBSD_KPERM(perm)));
}

static int
sebsd_vnode_check_create(struct ucred *cred, struct vnode *dvp,
    struct label *dvplabel, struct componentname *cnp, struct vattr *vap)
{
	uint32_t nsid, ssid;
	int error;

	if (!subject(cred))
		return (0);
	ssid = sebsd_cred_sid(cred);
	if ((error = dir_check(cred, dvp, dvplabel, SEBSD_D_ADD_NAME)) != 0 ||
	    (error = new_file_sid(cred, dvp, dvplabel, vap->va_type, cnp,
	    &nsid)) != 0)
		return (error);
	error = check(ssid, nsid, vtype_class(vap->va_type), FP(CREATE));
	if (error == 0)
		error = check(nsid, VAL_SID(mount_value(dvp->v_mount)),
		    SEBSD_KC_FILESYSTEM, SEBSD_KPERM(SEBSD_FS_ASSOCIATE));
	return (error);
}

static int
sebsd_vnode_check_link(struct ucred *cred, struct vnode *dvp,
    struct label *dvplabel, struct vnode *vp, struct label *vplabel,
    struct componentname *cnp)
{
	int error;

	if (!subject(cred))
		return (0);
	error = dir_check(cred, dvp, dvplabel, SEBSD_D_ADD_NAME);
	if (error == 0)
		error = vcheck(cred, vp, vplabel, FP(LINK));
	return (error);
}

static int
sebsd_vnode_check_unlink(struct ucred *cred, struct vnode *dvp,
    struct label *dvplabel, struct vnode *vp, struct label *vplabel,
    struct componentname *cnp)
{
	int error;

	if (!subject(cred))
		return (0);
	error = dir_check(cred, dvp, dvplabel, SEBSD_D_REMOVE_NAME);
	if (error == 0)
		error = vcheck(cred, vp, vplabel, vp->v_type == VDIR ?
		    SEBSD_KPERM(SEBSD_D_RMDIR) : FP(UNLINK));
	return (error);
}

static int
sebsd_vnode_check_rename_from(struct ucred *cred, struct vnode *dvp,
    struct label *dvplabel, struct vnode *vp, struct label *vplabel,
    struct componentname *cnp)
{
	struct sebsd_td *t;
	int error;

	if (!subject(cred))
		return (0);
	error = dir_check(cred, dvp, dvplabel, SEBSD_D_REMOVE_NAME);
	if (error == 0)
		error = vcheck(cred, vp, vplabel, FP(RENAME));
	t = sebsd_td(curthread, true);
	t->rename_sid = vnode_sid(vp, vplabel);
	t->rename_dir = vp->v_type == VDIR;
	return (error);
}

static int
sebsd_vnode_check_rename_to(struct ucred *cred, struct vnode *dvp,
    struct label *dvplabel, struct vnode *vp, struct label *vplabel,
    int samedir, struct componentname *cnp)
{
	struct sebsd_td *t;
	uint32_t perms;
	int error;

	if (!subject(cred))
		return (0);
	perms = SEBSD_KPERM(SEBSD_D_ADD_NAME);
	if (!samedir)
		perms |= SEBSD_KPERM(SEBSD_D_SEARCH);
	error = check(sebsd_cred_sid(cred), vnode_sid(dvp, dvplabel),
	    SEBSD_KC_DIR, perms);
	if (error == 0 && vp != NULL)
		error = vcheck(cred, vp, vplabel, vp->v_type == VDIR ?
		    SEBSD_KPERM(SEBSD_D_RMDIR) : FP(UNLINK));
	t = sebsd_td(curthread, false);
	if (error == 0 && !samedir && t != NULL && t->rename_dir)
		error = check(sebsd_cred_sid(cred), t->rename_sid,
		    SEBSD_KC_DIR, SEBSD_KPERM(SEBSD_D_REPARENT));
	return (error);
}

static int
sebsd_vnode_check_readdir(struct ucred *cred, struct vnode *dvp,
    struct label *dvplabel)
{

	return (vcheck(cred, dvp, dvplabel, FP(READ)));
}

static int
sebsd_vnode_check_search(struct ucred *cred, struct vnode *dvp,
    struct label *dvplabel)
{

	return (vcheck(cred, dvp, dvplabel, SEBSD_KPERM(SEBSD_D_SEARCH)));
}

static int
sebsd_vnode_check_stat(struct ucred *active_cred, struct ucred *file_cred,
    struct vnode *vp, struct label *vplabel)
{

	return (vcheck(active_cred, vp, vplabel, FP(GETATTR)));
}

static int
sebsd_vnode_check_setmode(struct ucred *cred, struct vnode *vp,
    struct label *vplabel, mode_t mode)
{

	return (vcheck(cred, vp, vplabel, FP(SETATTR)));
}

static int
sebsd_vnode_check_setowner(struct ucred *cred, struct vnode *vp,
    struct label *vplabel, uid_t uid, gid_t gid)
{

	return (vcheck(cred, vp, vplabel, FP(SETATTR)));
}

static int
sebsd_vnode_check_setutimes(struct ucred *cred, struct vnode *vp,
    struct label *vplabel, struct timespec atime, struct timespec mtime)
{

	return (vcheck(cred, vp, vplabel, FP(SETATTR)));
}

static int
sebsd_vnode_check_setflags(struct ucred *cred, struct vnode *vp,
    struct label *vplabel, u_long flags)
{

	return (vcheck(cred, vp, vplabel, FP(SETATTR)));
}

static int
sebsd_vnode_check_setacl(struct ucred *cred, struct vnode *vp,
    struct label *vplabel, acl_type_t type, struct acl *acl)
{

	return (vcheck(cred, vp, vplabel, FP(SETATTR)));
}

static int
sebsd_vnode_check_aclop(struct ucred *cred, struct vnode *vp,
    struct label *vplabel, acl_type_t type)
{

	return (vcheck(cred, vp, vplabel, FP(SETATTR)));
}

static int
sebsd_vnode_check_getacl(struct ucred *cred, struct vnode *vp,
    struct label *vplabel, acl_type_t type)
{

	return (vcheck(cred, vp, vplabel, FP(GETATTR)));
}

static int
sebsd_vnode_check_getextattr(struct ucred *cred, struct vnode *vp,
    struct label *vplabel, int attrnamespace, const char *name)
{

	return (vcheck(cred, vp, vplabel, FP(GETATTR)));
}

static int
sebsd_vnode_check_listextattr(struct ucred *cred, struct vnode *vp,
    struct label *vplabel, int attrnamespace)
{

	return (vcheck(cred, vp, vplabel, FP(GETATTR)));
}

/*
 * The attribute and the vnode label must agree, so only a relabel changes
 * the attribute; this applies to each credential.
 */
static int
sebsd_vnode_check_setextattr(struct ucred *cred, struct vnode *vp,
    struct label *vplabel, int attrnamespace, const char *name)
{

	if (attrnamespace == EXTATTR_NAMESPACE_SYSTEM &&
	    strcmp(name, SEBSD_POLICY_NAME) == 0)
		return (EPERM);
	return (vcheck(cred, vp, vplabel, FP(SETATTR)));
}

/* The permissions on the mapped object; changed is false for mmap(2). */
static uint32_t
map_perms(int prot, int flags, bool changed)
{
	uint32_t perms;

	perms = 0;
	if ((flags & MAP_SHARED) != 0 && (prot & PROT_WRITE) != 0)
		perms |= FP(WRITE);
	if ((prot & PROT_EXEC) != 0)
		perms |= changed ? FP(EXECUTE) | FP(EXECMOD) : FP(EXECUTE);
	return (perms);
}

static int
check_self(struct ucred *cred, uint32_t perms)
{
	uint32_t sid;

	if (!subject(cred))
		return (0);
	sid = sebsd_cred_sid(cred);
	return (check(sid, sid, SEBSD_KC_PROCESS, perms));
}

/* A private mapping that is writable and executable. */
static int
check_execmem(struct ucred *cred, int prot, int flags)
{

	if ((flags & MAP_SHARED) != 0 ||
	    (prot & (PROT_WRITE | PROT_EXEC)) != (PROT_WRITE | PROT_EXEC))
		return (0);
	return (check_self(cred, SEBSD_KPERM(SEBSD_P_EXECMEM)));
}

static int
sebsd_vnode_check_mmap(struct ucred *cred, struct vnode *vp,
    struct label *vplabel, int prot, int flags)
{
	int error;

	error = vcheck(cred, vp, vplabel, FP(MAP) | FP(READ) |
	    map_perms(prot, flags, false));
	return (error != 0 ? error : check_execmem(cred, prot, flags));
}

static int
sebsd_vnode_check_mprotect(struct ucred *cred, struct vnode *vp,
    struct label *vplabel, int prot, int flags, bool changed)
{
	uint32_t perms;
	int error;

	if ((perms = map_perms(prot, flags, changed)) == 0)
		return (0);
	error = vcheck(cred, vp, vplabel, perms);
	return (error != 0 ? error : check_execmem(cred, prot, flags));
}

static int
sebsd_proc_check_exec_anon(struct ucred *cred, int type)
{
	uint32_t perms;

	perms = SEBSD_KPERM(SEBSD_P_EXECMEM);
	if (type == MAC_EXECMEM_HEAP)
		perms |= SEBSD_KPERM(SEBSD_P_EXECHEAP);
	else if (type == MAC_EXECMEM_STACK)
		perms |= SEBSD_KPERM(SEBSD_P_EXECSTACK);
	return (check_self(cred, perms));
}

static int
sebsd_vnode_check_relabel(struct ucred *cred, struct vnode *vp,
    struct label *vplabel, struct label *newlabel)
{
	enum sebsd_kclass kc;
	uint32_t nsid, osid, ssid;
	int error;

	if ((nsid = SID(newlabel)) == 0)
		return (0);
	if (!subject(cred))
		return (priv_check_cred(cred, PRIV_VFS_EXTATTR_SYSTEM));
	ssid = sebsd_cred_sid(cred);
	osid = vnode_sid(vp, vplabel);
	kc = vtype_class(vp->v_type);
	error = check(ssid, osid, kc, FP(RELABELFROM));
	if (error == 0)
		error = check(ssid, nsid, kc, FP(RELABELTO));
	if (error == 0)
		error = check(nsid, VAL_SID(mount_value(vp->v_mount)),
		    SEBSD_KC_FILESYSTEM, SEBSD_KPERM(SEBSD_FS_ASSOCIATE));
	return (error);
}

static int
sebsd_mount_check_stat(struct ucred *cred, struct mount *mp,
    struct label *mplabel)
{
	intptr_t v;

	if (!subject(cred))
		return (0);
	v = mount_value_nosleep(mp);
	return (check(sebsd_cred_sid(cred), v != 0 ? VAL_SID(v) :
	    SEBSD_SID_UNLABELED, SEBSD_KC_FILESYSTEM,
	    SEBSD_KPERM(SEBSD_FS_GETATTR)));
}

/* Sockets. */

static enum sebsd_kclass
socket_class(int domain, int type, int protocol)
{
	bool ext;

	ext = (sebsd_polcaps & (1U << SEBSD_CAP_EXTENDED_SOCKET_CLASS)) != 0;
	switch (domain) {
	case PF_LOCAL:
		return (type == SOCK_DGRAM ? SEBSD_KC_UNIX_DGRAM_SOCKET :
		    SEBSD_KC_UNIX_STREAM_SOCKET);
	case PF_INET:
	case PF_INET6:
		if (protocol == IPPROTO_SCTP)
			return (ext ? SEBSD_KC_SCTP_SOCKET :
			    SEBSD_KC_RAWIP_SOCKET);
		if (type == SOCK_STREAM && (protocol == 0 ||
		    protocol == IPPROTO_TCP))
			return (SEBSD_KC_TCP_SOCKET);
		if (type == SOCK_DGRAM && (protocol == 0 ||
		    protocol == IPPROTO_UDP))
			return (SEBSD_KC_UDP_SOCKET);
		if (type == SOCK_DGRAM && (protocol == IPPROTO_ICMP ||
		    protocol == IPPROTO_ICMPV6))
			return (ext ? SEBSD_KC_ICMP_SOCKET :
			    SEBSD_KC_RAWIP_SOCKET);
		return (SEBSD_KC_RAWIP_SOCKET);
	case PF_NETLINK:
		if (protocol == NETLINK_ROUTE)
			return (SEBSD_KC_NETLINK_ROUTE_SOCKET);
		if (protocol == NETLINK_GENERIC)
			return (SEBSD_KC_NETLINK_GENERIC_SOCKET);
		return (SEBSD_KC_NETLINK_SOCKET);
	case PF_ROUTE:
		return (SEBSD_KC_NETLINK_ROUTE_SOCKET);
	default:
		return (SEBSD_KC_SOCKET);
	}
}

static enum sebsd_kclass
so_class(struct socket *so)
{

	return (socket_class(so->so_proto->pr_domain->dom_family,
	    so->so_type, so->so_proto->pr_protocol));
}

static int
new_socket_sid(struct ucred *cred, enum sebsd_kclass kc, uint32_t *sidp)
{
	struct sebsd_td *t;
	uint32_t ssid;

	t = sebsd_td(curthread, false);
	if (t != NULL && t->sockcreate != 0) {
		*sidp = t->sockcreate;
		return (0);
	}
	ssid = sebsd_cred_sid(cred);
	return (sebsd_new_sid(ssid, ssid, kc, NULL, 0, sidp));
}

/*
 * The class and SID of a socket.  A socket made before the first load
 * gets the kernel SID.
 */
static intptr_t
so_value(struct socket *so, struct label *solabel)
{
	intptr_t v;

	if ((v = mac_label_get(solabel, sebsd_slot)) == 0) {
		v = VAL(so_class(so), SEBSD_SID_KERNEL);
		mac_label_set(solabel, sebsd_slot, v);
	}
	return (v);
}

static int
socheck(struct ucred *cred, struct socket *so, struct label *solabel,
    u_int perm)
{
	intptr_t v;

	if (!subject(cred))
		return (0);
	v = so_value(so, solabel);
	return (check(sebsd_cred_sid(cred), VAL_SID(v), VAL_HI(v),
	    SEBSD_KPERM(perm)));
}

/*
 * unix(4): a connect checks the client socket on the listener (stream) or
 * on the receiver (datagram); a datagram send checks the sender on the
 * receiver.
 */
static int
unix_check(struct ucred *cred, struct socket *so, struct label *solabel,
    struct socket *so2, struct label *so2label, bool connect)
{
	intptr_t v, v2;
	u_int perm;

	if (!subject(cred))
		return (0);
	v = so_value(so, solabel);
	v2 = so_value(so2, so2label);
	perm = connect && VAL_HI(v2) == SEBSD_KC_UNIX_STREAM_SOCKET ?
	    SEBSD_SO_CONNECTTO : SEBSD_SO_SENDTO;
	return (check(VAL_SID(v), VAL_SID(v2), VAL_HI(v2), SEBSD_KPERM(perm)));
}

static int
sebsd_socket_check_connectto(struct ucred *cred, struct socket *so,
    struct label *solabel, struct socket *so2, struct label *so2label)
{

	return (unix_check(cred, so, solabel, so2, so2label, true));
}

static int
sebsd_socket_check_sendto(struct ucred *cred, struct socket *so,
    struct label *solabel, struct socket *so2, struct label *so2label)
{

	return (unix_check(cred, so, solabel, so2, so2label, false));
}

static int
sebsd_socket_check_create(struct ucred *cred, int domain, int type,
    int protocol)
{
	enum sebsd_kclass kc;
	uint32_t sid;
	int error;

	if (!subject(cred))
		return (0);
	kc = socket_class(domain, type, protocol);
	if ((error = new_socket_sid(cred, kc, &sid)) != 0)
		return (error);
	return (check(sebsd_cred_sid(cred), sid, kc,
	    SEBSD_KPERM(SEBSD_SO_CREATE)));
}

static void
sebsd_socket_create(struct ucred *cred, struct socket *so,
    struct label *solabel)
{
	enum sebsd_kclass kc;
	uint32_t sid;

	if (!sebsd_loaded())
		return;
	kc = so_class(so);
	if (!subject(cred) || new_socket_sid(cred, kc, &sid) != 0)
		sid = sebsd_cred_sid(cred);
	mac_label_set(solabel, sebsd_slot, VAL(kc, sid));
}

static void
sebsd_socket_newconn(struct socket *oldso, struct label *oldsolabel,
    struct socket *newso, struct label *newsolabel)
{

	mac_label_set(newsolabel, sebsd_slot,
	    mac_label_get(oldsolabel, sebsd_slot));
}

static void
sebsd_socketpeer_set_from_socket(struct socket *oldso,
    struct label *oldsolabel, struct socket *newso,
    struct label *newsopeerlabel)
{

	SID_SET(newsopeerlabel,
	    VAL_SID(mac_label_get(oldsolabel, sebsd_slot)));
}

static int
sebsd_socket_check_bind(struct ucred *cred, struct socket *so,
    struct label *solabel, struct sockaddr *sa)
{

	return (socheck(cred, so, solabel, SEBSD_SO_BIND));
}

static int
sebsd_socket_check_connect(struct ucred *cred, struct socket *so,
    struct label *solabel, struct sockaddr *sa)
{

	return (socheck(cred, so, solabel, SEBSD_SO_CONNECT));
}

static int
sebsd_socket_check_listen(struct ucred *cred, struct socket *so,
    struct label *solabel)
{

	return (socheck(cred, so, solabel, SEBSD_SO_LISTEN));
}

static int
sebsd_socket_check_accept(struct ucred *cred, struct socket *so,
    struct label *solabel)
{

	return (socheck(cred, so, solabel, SEBSD_SO_ACCEPT));
}

static int
sebsd_socket_check_send(struct ucred *cred, struct socket *so,
    struct label *solabel)
{

	return (socheck(cred, so, solabel, SEBSD_SO_WRITE));
}

static int
sebsd_socket_check_receive(struct ucred *cred, struct socket *so,
    struct label *solabel)
{

	return (socheck(cred, so, solabel, SEBSD_SO_READ));
}

static int
sebsd_socket_check_stat(struct ucred *cred, struct socket *so,
    struct label *solabel)
{

	return (socheck(cred, so, solabel, SEBSD_SO_GETATTR));
}

/*
 * Pipes: the label of the creator, class fifo_file.  A named pipe has the
 * label of its vnode, which open(2) and fstat(2) check.
 */

static void
sebsd_pipe_create(struct ucred *cred, struct pipepair *pp,
    struct label *pplabel)
{

	SID_SET(pplabel, sebsd_cred_sid(cred));
}

static int
pcheck(struct ucred *cred, struct pipepair *pp, struct label *pplabel,
    uint32_t perms)
{

	if (!subject(cred) || (pp->pp_rpipe.pipe_type & PIPE_TYPE_NAMED) != 0)
		return (0);
	return (check(sebsd_cred_sid(cred), SID(pplabel), SEBSD_KC_FIFO_FILE,
	    perms));
}

static int
sebsd_pipe_check_read(struct ucred *cred, struct pipepair *pp,
    struct label *pplabel)
{

	return (pcheck(cred, pp, pplabel, FP(READ)));
}

static int
sebsd_pipe_check_write(struct ucred *cred, struct pipepair *pp,
    struct label *pplabel)
{

	return (pcheck(cred, pp, pplabel, FP(WRITE)));
}

static int
sebsd_pipe_check_stat(struct ucred *cred, struct pipepair *pp,
    struct label *pplabel)
{

	return (pcheck(cred, pp, pplabel, FP(GETATTR)));
}

/*
 * fcntl(2) sets O_NONBLOCK and O_ASYNC with FIONBIO and FIOASYNC calls;
 * those are not ioctl(2) requests.
 */
static int
sebsd_pipe_check_ioctl(struct ucred *cred, struct pipepair *pp,
    struct label *pplabel, unsigned long cmd, void *data)
{

	if (cmd == FIONBIO || cmd == FIOASYNC)
		return (0);
	return (pcheck(cred, pp, pplabel, FP(IOCTL)));
}

/* POSIX shared memory: a file on the tmpfs file system label. */

static uint32_t
new_shm_sid(struct ucred *cred)
{
	struct sebsd_state *st;
	uint32_t sid;
	intptr_t v;

	if (!subject(cred))
		return (SEBSD_SID_FILE);
	st = sebsd_state_get();
	v = fs_value(st, "tmpfs");
	sebsd_state_put(st);
	if (sebsd_new_sid(sebsd_cred_sid(cred), VAL_SID(v), SEBSD_KC_FILE,
	    NULL, 0, &sid) != 0)
		sid = SEBSD_SID_FILE;
	return (sid);
}

static void
sebsd_posixshm_create(struct ucred *cred, struct shmfd *shmfd,
    struct label *shmlabel)
{

	if (sebsd_loaded())
		SID_SET(shmlabel, new_shm_sid(cred));
}

static int
shmcheck(struct ucred *cred, struct label *shmlabel, uint32_t perms)
{
	uint32_t sid;

	if (!subject(cred))
		return (0);
	if ((sid = SID(shmlabel)) == 0)
		sid = SEBSD_SID_FILE;
	return (check(sebsd_cred_sid(cred), sid, SEBSD_KC_FILE, perms));
}

static int
sebsd_posixshm_check_create(struct ucred *cred, const char *path)
{

	if (!subject(cred))
		return (0);
	return (check(sebsd_cred_sid(cred), new_shm_sid(cred), SEBSD_KC_FILE,
	    FP(CREATE)));
}

static int
sebsd_posixshm_check_open(struct ucred *cred, struct shmfd *shmfd,
    struct label *shmlabel, accmode_t accmode)
{
	uint32_t perms;

	/* shm_open(2) passes the open flags, not an access mode. */
	perms = FP(OPEN);
	if ((accmode & FREAD) != 0)
		perms |= FP(READ);
	if ((accmode & FWRITE) != 0)
		perms |= FP(WRITE);
	return (shmcheck(cred, shmlabel, perms));
}

static int
sebsd_posixshm_check_mmap(struct ucred *cred, struct shmfd *shmfd,
    struct label *shmlabel, int prot, int flags)
{
	int error;

	error = shmcheck(cred, shmlabel, FP(MAP) | FP(READ) |
	    map_perms(prot, flags, false));
	return (error != 0 ? error : check_execmem(cred, prot, flags));
}

static int
sebsd_posixshm_check_mprotect(struct ucred *cred, struct shmfd *shmfd,
    struct label *shmlabel, int prot, int flags, bool changed)
{
	uint32_t perms;
	int error;

	if ((perms = map_perms(prot, flags, changed)) == 0)
		return (0);
	error = shmcheck(cred, shmlabel, perms);
	return (error != 0 ? error : check_execmem(cred, prot, flags));
}

static int
sebsd_posixshm_check_rw(struct ucred *active_cred, struct ucred *file_cred,
    struct shmfd *shmfd, struct label *shmlabel)
{

	return (shmcheck(active_cred, shmlabel, FP(WRITE)));
}

static int
sebsd_posixshm_check_read(struct ucred *active_cred,
    struct ucred *file_cred, struct shmfd *shmfd, struct label *shmlabel)
{

	return (shmcheck(active_cred, shmlabel, FP(READ)));
}

static int
sebsd_posixshm_check_stat(struct ucred *active_cred,
    struct ucred *file_cred, struct shmfd *shmfd, struct label *shmlabel)
{

	return (shmcheck(active_cred, shmlabel, FP(GETATTR)));
}

static int
sebsd_posixshm_check_setmode(struct ucred *cred, struct shmfd *shmfd,
    struct label *shmlabel, mode_t mode)
{

	return (shmcheck(cred, shmlabel, FP(SETATTR)));
}

static int
sebsd_posixshm_check_setowner(struct ucred *cred, struct shmfd *shmfd,
    struct label *shmlabel, uid_t uid, gid_t gid)
{

	return (shmcheck(cred, shmlabel, FP(SETATTR)));
}

static int
sebsd_posixshm_check_unlink(struct ucred *cred, struct shmfd *shmfd,
    struct label *shmlabel)
{

	return (shmcheck(cred, shmlabel, FP(UNLINK)));
}

/* Module. */

static void
sebsd_init(struct mac_policy_conf *mpc)
{

	sebsd_avc_init();
	sebsd_td_slot = osd_thread_register(td_dtor);
	EVENTHANDLER_REGISTER(process_fork, sebsd_process_fork, NULL,
	    EVENTHANDLER_PRI_ANY);
	EVENTHANDLER_REGISTER(process_exec, sebsd_process_exec, NULL,
	    EVENTHANDLER_PRI_ANY);
	sebsd_if_init();
}

static struct mac_policy_ops sebsd_ops = {
	.mpo_init = sebsd_init,
	.mpo_syscall = sebsd_syscall,
	.mpo_priv_check = sebsd_priv_check,

	.mpo_cred_check_relabel = sebsd_cred_check_relabel,
	.mpo_cred_check_setcred = sebsd_cred_check_setcred,
	.mpo_cred_copy_label = sebsd_copy_label,
	.mpo_cred_externalize_label = sebsd_cred_externalize_label,
	.mpo_cred_init_label = sebsd_init_label,
	.mpo_cred_internalize_label = sebsd_cred_internalize_label,
	.mpo_cred_relabel = sebsd_cred_relabel,

	.mpo_devfs_create_device = sebsd_devfs_create_device,
	.mpo_devfs_create_directory = sebsd_devfs_create_directory,
	.mpo_devfs_create_symlink = sebsd_devfs_create_symlink,
	.mpo_devfs_init_label = sebsd_init_label,
	.mpo_devfs_update = sebsd_devfs_update,
	.mpo_devfs_vnode_associate = sebsd_devfs_vnode_associate,

	.mpo_mount_check_stat = sebsd_mount_check_stat,
	.mpo_mount_create = sebsd_mount_create,
	.mpo_mount_init_label = sebsd_init_label,

	.mpo_pipe_check_ioctl = sebsd_pipe_check_ioctl,
	.mpo_pipe_check_read = sebsd_pipe_check_read,
	.mpo_pipe_check_stat = sebsd_pipe_check_stat,
	.mpo_pipe_check_write = sebsd_pipe_check_write,
	.mpo_pipe_copy_label = sebsd_copy_label,
	.mpo_pipe_create = sebsd_pipe_create,
	.mpo_pipe_externalize_label = sebsd_cred_externalize_label,
	.mpo_pipe_init_label = sebsd_init_label,

	.mpo_posixshm_check_create = sebsd_posixshm_check_create,
	.mpo_posixshm_check_mmap = sebsd_posixshm_check_mmap,
	.mpo_posixshm_check_mprotect = sebsd_posixshm_check_mprotect,
	.mpo_posixshm_check_open = sebsd_posixshm_check_open,
	.mpo_posixshm_check_read = sebsd_posixshm_check_read,
	.mpo_posixshm_check_setmode = sebsd_posixshm_check_setmode,
	.mpo_posixshm_check_setowner = sebsd_posixshm_check_setowner,
	.mpo_posixshm_check_stat = sebsd_posixshm_check_stat,
	.mpo_posixshm_check_truncate = sebsd_posixshm_check_rw,
	.mpo_posixshm_check_unlink = sebsd_posixshm_check_unlink,
	.mpo_posixshm_check_write = sebsd_posixshm_check_rw,
	.mpo_posixshm_create = sebsd_posixshm_create,
	.mpo_posixshm_init_label = sebsd_init_label,

	.mpo_proc_check_debug = sebsd_proc_check_debug,
	.mpo_proc_check_exec_anon = sebsd_proc_check_exec_anon,
	.mpo_proc_check_sched = sebsd_proc_check_sched,
	.mpo_proc_check_signal = sebsd_proc_check_signal,
	.mpo_proc_init_label = sebsd_init_label,

	.mpo_socket_check_accept = sebsd_socket_check_accept,
	.mpo_socket_check_bind = sebsd_socket_check_bind,
	.mpo_socket_check_connect = sebsd_socket_check_connect,
	.mpo_socket_check_connectto = sebsd_socket_check_connectto,
	.mpo_socket_check_create = sebsd_socket_check_create,
	.mpo_socket_check_listen = sebsd_socket_check_listen,
	.mpo_socket_check_receive = sebsd_socket_check_receive,
	.mpo_socket_check_send = sebsd_socket_check_send,
	.mpo_socket_check_sendto = sebsd_socket_check_sendto,
	.mpo_socket_check_stat = sebsd_socket_check_stat,
	.mpo_socket_copy_label = sebsd_copy_label,
	.mpo_socket_create = sebsd_socket_create,
	.mpo_socket_externalize_label = sebsd_socket_externalize_label,
	.mpo_socket_init_label = sebsd_init_label_waitcheck,
	.mpo_socket_newconn = sebsd_socket_newconn,
	.mpo_socketpeer_externalize_label = sebsd_object_externalize_label,
	.mpo_socketpeer_init_label = sebsd_init_label_waitcheck,
	.mpo_socketpeer_set_from_socket = sebsd_socketpeer_set_from_socket,

	.mpo_vnode_associate_extattr = sebsd_vnode_associate_extattr,
	.mpo_vnode_associate_singlelabel = sebsd_vnode_associate_singlelabel,
	.mpo_vnode_check_access = sebsd_vnode_check_access,
	.mpo_vnode_check_chdir = sebsd_vnode_check_search,
	.mpo_vnode_check_chroot = sebsd_vnode_check_search,
	.mpo_vnode_check_create = sebsd_vnode_check_create,
	.mpo_vnode_check_deleteacl = sebsd_vnode_check_aclop,
	.mpo_vnode_check_deleteextattr = sebsd_vnode_check_setextattr,
	.mpo_vnode_check_exec = sebsd_vnode_check_exec,
	.mpo_vnode_check_getacl = sebsd_vnode_check_getacl,
	.mpo_vnode_check_getextattr = sebsd_vnode_check_getextattr,
	.mpo_vnode_check_link = sebsd_vnode_check_link,
	.mpo_vnode_check_listextattr = sebsd_vnode_check_listextattr,
	.mpo_vnode_check_mmap = sebsd_vnode_check_mmap,
	.mpo_vnode_check_mprotect = sebsd_vnode_check_mprotect,
	.mpo_vnode_check_open = sebsd_vnode_check_open,
	.mpo_vnode_check_readdir = sebsd_vnode_check_readdir,
	.mpo_vnode_check_relabel = sebsd_vnode_check_relabel,
	.mpo_vnode_check_rename_from = sebsd_vnode_check_rename_from,
	.mpo_vnode_check_rename_to = sebsd_vnode_check_rename_to,
	.mpo_vnode_check_setacl = sebsd_vnode_check_setacl,
	.mpo_vnode_check_setextattr = sebsd_vnode_check_setextattr,
	.mpo_vnode_check_setflags = sebsd_vnode_check_setflags,
	.mpo_vnode_check_setmode = sebsd_vnode_check_setmode,
	.mpo_vnode_check_setowner = sebsd_vnode_check_setowner,
	.mpo_vnode_check_setutimes = sebsd_vnode_check_setutimes,
	.mpo_vnode_check_stat = sebsd_vnode_check_stat,
	.mpo_vnode_check_unlink = sebsd_vnode_check_unlink,
	.mpo_vnode_check_write = sebsd_vnode_check_write,
	.mpo_vnode_copy_label = sebsd_copy_label,
	.mpo_vnode_create_extattr = sebsd_vnode_create_extattr,
	.mpo_vnode_execve_transition = sebsd_vnode_execve_transition,
	.mpo_vnode_execve_will_transition_flags =
	    sebsd_vnode_execve_will_transition_flags,
	.mpo_vnode_externalize_label = sebsd_object_externalize_label,
	.mpo_vnode_init_label = sebsd_init_label,
	.mpo_vnode_internalize_label = sebsd_vnode_internalize_label,
	.mpo_vnode_relabel = sebsd_vnode_relabel,
	.mpo_vnode_setlabel_extattr = sebsd_vnode_setlabel_extattr,
};

MAC_POLICY_SET(&sebsd_ops, sebsd, "SELinux policy",
    MPC_LOADTIME_FLAG_NOTLATE, &sebsd_slot);
MODULE_DEPEND(sebsd, netlink, 1, 1, 1);
