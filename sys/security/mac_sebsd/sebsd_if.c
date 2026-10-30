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
 * The interfaces of mac_sebsd(4): the jail parameter mac.sebsd, the sysctl
 * tree, /dev/sebsd with the status page and the policy load, the commands
 * of mac_syscall(2), and the output of the audit records.
 */

#include <sys/param.h>
#include <sys/systm.h>
#include <sys/conf.h>
#include <sys/fcntl.h>
#include <sys/jail.h>
#include <sys/kernel.h>
#include <sys/lock.h>
#include <sys/malloc.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/mutex.h>
#include <sys/osd.h>
#include <sys/priv.h>
#include <sys/proc.h>
#include <sys/rwlock.h>
#include <sys/sbuf.h>
#include <sys/sx.h>
#include <sys/syslog.h>
#include <sys/sysctl.h>
#include <sys/taskqueue.h>
#include <sys/time.h>
#include <sys/ucred.h>

#include <vm/vm.h>
#include <vm/pmap.h>
#include <vm/vm_extern.h>
#include <vm/vm_object.h>
#include <vm/vm_page.h>
#include <vm/vm_pager.h>

#include <net/vnet.h>
#include <netlink/netlink.h>
#include <netlink/netlink_ctl.h>
#include <netlink/netlink_generic.h>

#include <security/mac_sebsd/sebsd.h>

#define	SEBSD_NPRISON		64
#define	SEBSD_AUDIT_RING	256
#define	SEBSD_POLICY_VERSION	33

int	sebsd_enforce;
TUNABLE_INT("security.mac.sebsd.enforce", &sebsd_enforce);

static struct sx sebsd_mgmt_lock;
SX_SYSINIT(sebsd_mgmt, &sebsd_mgmt_lock, "sebsd management");

/*
 * Jail scope.  The subject prisons are in a small table that a check
 * reads with no lock: each word is a prison pointer with the mode in its
 * two low bits.  A word never moves, so a reader that scans up to the
 * high-water mark finds each subject prison.  The osd value of a prison
 * in the table is the prison itself.  Its destructor clears the word just
 * before the prison is freed, after the last process of the prison is
 * gone.  The destructor runs under an rmlock, so a mutex serializes the
 * writers.
 */
static uintptr_t sebsd_prisons[SEBSD_NPRISON];
static u_int	sebsd_nprisons;
static struct mtx sebsd_prison_mtx;
MTX_SYSINIT(sebsd_prison, &sebsd_prison_mtx, "sebsd prisons", MTX_DEF);
static u_int	sebsd_jail_slot;

int
sebsd_prison_mode(struct prison *pr)
{
	uintptr_t v;
	u_int i, n;

	if (pr == &prison0)
		return (0);
	n = atomic_load_acq_int(&sebsd_nprisons);
	for (i = 0; i < n; i++) {
		v = atomic_load_ptr(&sebsd_prisons[i]);
		if ((v & ~(uintptr_t)3) == (uintptr_t)pr)
			return ((int)(v & 3));
	}
	return (0);
}

static int
prison_set_mode(struct prison *pr, int mode)
{
	uintptr_t v;
	void **rsv;
	u_int i, n, slot;

	v = mode != 0 ? (uintptr_t)pr | mode : 0;
	if (v != 0) {
		rsv = osd_reserve(sebsd_jail_slot);
		prison_lock(pr);
		(void)osd_jail_set_reserved(pr, sebsd_jail_slot, rsv, pr);
		prison_unlock(pr);
	}
	mtx_lock(&sebsd_prison_mtx);
	n = sebsd_nprisons;
	for (i = 0, slot = n; i < n; i++) {
		if ((sebsd_prisons[i] & ~(uintptr_t)3) == (uintptr_t)pr) {
			slot = i;
			break;
		}
		if (sebsd_prisons[i] == 0 && slot == n)
			slot = i;
	}
	if (slot == n) {
		if (v == 0 || n == SEBSD_NPRISON) {
			mtx_unlock(&sebsd_prison_mtx);
			return (v == 0 ? 0 : ENOSPC);
		}
		atomic_store_rel_ptr(&sebsd_prisons[n], v);
		atomic_store_rel_int(&sebsd_nprisons, n + 1);
	} else
		atomic_store_rel_ptr(&sebsd_prisons[slot], v);
	mtx_unlock(&sebsd_prison_mtx);
	return (0);
}

static void
sebsd_jail_dtor(void *value)
{

	(void)prison_set_mode(value, 0);
}

SYSCTL_JAIL_PARAM_DECL(mac);
SYSCTL_JAIL_PARAM(_mac, sebsd, CTLTYPE_INT | CTLFLAG_RW, "I",
    "mac_sebsd(4) scope: 0 none, 1 subject, 2 subject and manager");

/* A child of a subject prison is a subject with the same mode. */
static int
sebsd_jail_create(void *obj, void *data __unused)
{
	struct prison *pr;

	pr = obj;
	return (prison_set_mode(pr, sebsd_prison_mode(pr->pr_parent)));
}

static int
sebsd_jail_get(void *obj, void *data)
{
	struct vfsoptlist *opts;
	int error, mode;

	opts = data;
	mode = sebsd_prison_mode(obj);
	error = vfs_setopt(opts, "mac.sebsd", &mode, sizeof(mode));
	return (error == ENOENT ? 0 : error);
}

/*
 * Only a host credential with PRIV_MAC_SEBSD sets the parameter.  A child
 * of a subject prison keeps the mode of its parent, and a prison with
 * children keeps its mode, so the children never leave the scope of
 * their parent.
 */
static int
sebsd_jail_check(void *obj, void *data)
{
	struct prison *pr;
	struct thread *td;
	int error, mode, pmode;

	pr = obj;
	td = curthread;
	error = vfs_copyopt(data, "mac.sebsd", &mode, sizeof(mode));
	if (error == ENOENT)
		return (0);
	if (error != 0)
		return (error);
	if (mode < 0 || mode > 2)
		return (EINVAL);
	if (jailed(td->td_ucred) || priv_check(td, PRIV_MAC_SEBSD) != 0)
		return (EPERM);
	pmode = sebsd_prison_mode(pr->pr_parent);
	if ((pmode != 0 && mode != pmode) ||
	    (pr->pr_childcount != 0 && mode != sebsd_prison_mode(pr)))
		return (EPERM);
	return (0);
}

static int
sebsd_jail_set(void *obj, void *data)
{
	int mode;

	if (vfs_copyopt(data, "mac.sebsd", &mode, sizeof(mode)) != 0)
		return (0);
	return (prison_set_mode(obj, mode));
}

static const osd_method_t sebsd_jail_methods[PR_MAXMETHOD] = {
	[PR_METHOD_CREATE] = sebsd_jail_create,
	[PR_METHOD_GET] = sebsd_jail_get,
	[PR_METHOD_CHECK] = sebsd_jail_check,
	[PR_METHOD_SET] = sebsd_jail_set,
};

/*
 * A manager loads the policy and sets the mode: root in a prison with
 * mode 2, or a host credential with PRIV_MAC_SEBSD.
 */
int
sebsd_manager(struct ucred *cred)
{

	if (jailed(cred))
		return (sebsd_prison_mode(cred->cr_prison) == 2 &&
		    cred->cr_uid == 0 ? 0 : EPERM);
	return (priv_check_cred(cred, PRIV_MAC_SEBSD));
}

/* A manager that is also a subject needs the policy permission too. */
static int
manager_check(struct ucred *cred, u_int perm)
{
	int error;

	if ((error = sebsd_manager(cred)) != 0)
		return (error);
	if (!sebsd_loaded() || sebsd_prison_mode(cred->cr_prison) == 0)
		return (0);
	return (sebsd_check(sebsd_cred_sid(cred), SEBSD_SID_SECURITY,
	    SEBSD_KC_SECURITY, SEBSD_KPERM(perm)));
}

/* The status page, with the layout of the SELinux status page. */

static vm_object_t	status_obj;
static struct sebsd_status *status;
static uint32_t		policyload;

static void
status_update(void)
{
	struct sebsd_state *st;
	uint32_t deny;

	sx_assert(&sebsd_mgmt_lock, SA_XLOCKED);
	deny = 0;
	if ((st = sebsd_state_get()) != NULL) {
		deny = st->pol->unknown != SEBSD_UNKNOWN_ALLOW;
		sebsd_state_put(st);
	}
	atomic_store_rel_32(&status->ss_sequence, status->ss_sequence + 1);
	atomic_thread_fence_rel();
	status->ss_enforcing = sebsd_enforce;
	status->ss_policyload = policyload;
	status->ss_deny_unknown = deny;
	atomic_store_rel_32(&status->ss_sequence, status->ss_sequence + 1);
}

/* /dev/sebsd */

static d_open_t		sebsd_dev_open;
static d_ioctl_t	sebsd_dev_ioctl;
static d_mmap_single_t	sebsd_dev_mmap_single;

static struct cdevsw sebsd_cdevsw = {
	.d_version =	D_VERSION,
	.d_name =	"sebsd",
	.d_open =	sebsd_dev_open,
	.d_ioctl =	sebsd_dev_ioctl,
	.d_mmap_single = sebsd_dev_mmap_single,
};

/*
 * No descriptor with write access: devfs gives write in the maximum
 * protection of a shared mapping only to such a descriptor.
 */
static int
sebsd_dev_open(struct cdev *dev, int oflags, int devtype, struct thread *td)
{

	return ((oflags & FWRITE) != 0 ? EPERM : 0);
}

static int
sebsd_dev_mmap_single(struct cdev *dev, vm_ooffset_t *offset,
    vm_size_t size, struct vm_object **object, int nprot)
{

	if (*offset != 0 || size != PAGE_SIZE ||
	    (nprot & (PROT_WRITE | PROT_EXEC)) != 0)
		return (EINVAL);
	vm_object_reference(status_obj);
	*object = status_obj;
	return (0);
}

static int
policy_load(struct thread *td, const struct sebsd_load *sl)
{
	const char *why;
	void *buf;
	int error;
	bool first;

	if ((error = manager_check(td->td_ucred, SEBSD_S_LOAD_POLICY)) != 0)
		return (error);
	if (sl->sl_len > SEBSD_POLICY_MAX)
		return (EFBIG);
	buf = malloc(sl->sl_len, M_SEBSD, M_WAITOK);
	error = copyin((const void *)(uintptr_t)sl->sl_data, buf, sl->sl_len);
	if (error == 0) {
		sx_xlock(&sebsd_mgmt_lock);
		first = !sebsd_loaded();
		why = NULL;
		error = sebsd_load(buf, sl->sl_len, &why);
		if (error == 0) {
			policyload++;
			status_update();
		}
		sx_xunlock(&sebsd_mgmt_lock);
		if (error != 0 && why != NULL)
			log(LOG_WARNING, "sebsd: policy refused: %s\n", why);
		if (error == 0 && first)
			sebsd_label_vnodes();
	}
	free(buf, M_SEBSD);
	return (error);
}

static int
sebsd_dev_ioctl(struct cdev *dev, u_long cmd, caddr_t data, int fflag,
    struct thread *td)
{

	if (cmd != SEBSDIOC_LOAD)
		return (ENOTTY);
	return (policy_load(td, (struct sebsd_load *)data));
}

static void
sebsd_dev_init(void *arg __unused)
{
	vm_offset_t kva;
	vm_page_t m;

	kva = kva_alloc(PAGE_SIZE);
	status_obj = vm_pager_allocate(OBJT_PHYS, 0, PAGE_SIZE,
	    VM_PROT_READ | VM_PROT_WRITE, 0, thread0.td_ucred);
	VM_OBJECT_WLOCK(status_obj);
	m = vm_page_grab(status_obj, 0, VM_ALLOC_ZERO | VM_ALLOC_WIRED);
	vm_page_valid(m);
	vm_page_xunbusy(m);
	VM_OBJECT_WUNLOCK(status_obj);
	pmap_qenter(kva, &m, 1);
	status = (struct sebsd_status *)kva;
	status->ss_version = SEBSD_STATUS_VERSION;
	status->ss_enforcing = sebsd_enforce;
	make_dev(&sebsd_cdevsw, 0, UID_ROOT, GID_WHEEL, 0444, "sebsd");
}
SYSINIT(sebsd_dev, SI_SUB_DRIVERS, SI_ORDER_ANY, sebsd_dev_init, NULL);

/* sysctl */

SYSCTL_DECL(_security_mac);
SYSCTL_NODE(_security_mac, OID_AUTO, sebsd,
    CTLFLAG_RW | CTLFLAG_MPSAFE, 0, "mac_sebsd(4) policy");

static u_long	audit_dropped;
SYSCTL_ULONG(_security_mac_sebsd, OID_AUTO, audit_dropped, CTLFLAG_RD,
    &audit_dropped, 0, "Audit records dropped because the ring was full");

static int
sysctl_enforce(SYSCTL_HANDLER_ARGS)
{
	int error, v;

	v = sebsd_enforce;
	error = sysctl_handle_int(oidp, &v, 0, req);
	if (error != 0 || req->newptr == NULL)
		return (error);
	if (v != 0 && v != 1)
		return (EINVAL);
	if ((error = manager_check(req->td->td_ucred,
	    SEBSD_S_SETENFORCE)) != 0)
		return (error);
	sx_xlock(&sebsd_mgmt_lock);
	sebsd_enforce = v;
	/* Permissive mode put its denials in the cache as grants. */
	sebsd_avc_flush();
	status_update();
	sx_xunlock(&sebsd_mgmt_lock);
	return (0);
}
SYSCTL_PROC(_security_mac_sebsd, OID_AUTO, enforce,
    CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_PRISON | CTLFLAG_MPSAFE, NULL, 0,
    sysctl_enforce, "I", "Enforcing mode (1) or permissive mode (0)");

enum { INFO_ENABLED, INFO_LOADED, INFO_MLS, INFO_DENY, INFO_REJECT };

static int
sysctl_info(SYSCTL_HANDLER_ARGS)
{
	struct sebsd_state *st;
	int v;

	v = 0;
	switch (arg2) {
	case INFO_ENABLED:
		v = sebsd_prison_mode(req->td->td_ucred->cr_prison) != 0;
		break;
	case INFO_LOADED:
	case INFO_MLS:
		v = sebsd_loaded();
		break;
	default:
		if ((st = sebsd_state_get()) == NULL)
			break;
		v = arg2 == INFO_DENY ?
		    st->pol->unknown != SEBSD_UNKNOWN_ALLOW :
		    st->pol->unknown == SEBSD_UNKNOWN_REJECT;
		sebsd_state_put(st);
		break;
	}
	return (sysctl_handle_int(oidp, &v, 0, req));
}
SYSCTL_PROC(_security_mac_sebsd, OID_AUTO, enabled,
    CTLTYPE_INT | CTLFLAG_RD | CTLFLAG_MPSAFE, NULL, INFO_ENABLED,
    sysctl_info, "I", "The caller's prison is in the scope");
SYSCTL_PROC(_security_mac_sebsd, OID_AUTO, loaded,
    CTLTYPE_INT | CTLFLAG_RD | CTLFLAG_MPSAFE, NULL, INFO_LOADED,
    sysctl_info, "I", "A policy is loaded");
SYSCTL_PROC(_security_mac_sebsd, OID_AUTO, mls,
    CTLTYPE_INT | CTLFLAG_RD | CTLFLAG_MPSAFE, NULL, INFO_MLS,
    sysctl_info, "I", "The loaded policy has MLS");
SYSCTL_PROC(_security_mac_sebsd, OID_AUTO, deny_unknown,
    CTLTYPE_INT | CTLFLAG_RD | CTLFLAG_MPSAFE, NULL, INFO_DENY,
    sysctl_info, "I", "The policy denies unknown permissions");
SYSCTL_PROC(_security_mac_sebsd, OID_AUTO, reject_unknown,
    CTLTYPE_INT | CTLFLAG_RD | CTLFLAG_MPSAFE, NULL, INFO_REJECT,
    sysctl_info, "I", "The policy refuses unknown classes");
SYSCTL_INT(_security_mac_sebsd, OID_AUTO, policyvers,
    CTLFLAG_RD, SYSCTL_NULL_INT_PTR, SEBSD_POLICY_VERSION,
    "Newest policy version that the module reads");

/* mac_syscall(2) */

static int
copyin_str(const struct sebsd_buf *b, char **sp)
{
	char *s;
	int error;

	if (b->sb_len >= SEBSD_CONTEXT_MAX)
		return (EINVAL);
	s = malloc(b->sb_len + 1, M_SEBSD, M_WAITOK);
	if ((error = copyin((const void *)(uintptr_t)b->sb_ptr, s,
	    b->sb_len)) != 0) {
		free(s, M_SEBSD);
		return (error);
	}
	s[b->sb_len] = '\0';
	*sp = s;
	return (0);
}

/* len counts the NUL; a short buffer gives ERANGE and the needed size. */
static int
copyout_str(struct sebsd_buf *b, const void *s, size_t len)
{
	size_t size;

	size = b->sb_len;
	b->sb_len = len;
	if (size < len)
		return (ERANGE);
	return (copyout(s, (void *)(uintptr_t)b->sb_ptr, len));
}

static int
parse_arg(const struct sebsd_state *st, const struct sebsd_buf *b,
    struct sebsd_context *c)
{
	char *s;
	int error;

	if ((error = copyin_str(b, &s)) != 0)
		return (error);
	error = sebsd_context_parse(st->pol, s, b->sb_len, c);
	free(s, M_SEBSD);
	if (error == 0 && !sebsd_context_valid(st->pol, c)) {
		sebsd_context_free(c);
		error = EINVAL;
	}
	return (error);
}

static int
format_out(const struct sebsd_state *st, const struct sebsd_context *c,
    struct sebsd_buf *b)
{
	size_t len;
	char *buf;
	int error;

	buf = malloc(SEBSD_CONTEXT_MAX, M_SEBSD, M_WAITOK);
	len = sebsd_context_format(st->pol, c, buf, SEBSD_CONTEXT_MAX);
	error = len > SEBSD_CONTEXT_MAX ? EINVAL : copyout_str(b, buf, len);
	free(buf, M_SEBSD);
	return (error);
}

/*
 * A new context of an attribute needs the permission that its use checks:
 * transition at exec, create of a file or of a socket.
 */
static int
cmd_attr(struct thread *td, int call, struct sebsd_attr_args *a)
{
	struct sebsd_td *t;
	uint32_t *attrp, sid;
	size_t len;
	char *buf, *s;
	enum sebsd_kclass kc, last;
	u_int nperm, perm;
	int error;

	t = sebsd_td(td, true);
	switch (a->sa_attr) {
	case SEBSD_ATTR_EXEC:
		attrp = &t->exec;
		perm = SEBSD_P_SETEXEC;
		kc = last = SEBSD_KC_PROCESS;
		nperm = SEBSD_P_TRANSITION;
		break;
	case SEBSD_ATTR_FSCREATE:
		attrp = &t->fscreate;
		perm = SEBSD_P_SETFSCREATE;
		kc = SEBSD_KC_FILE;
		last = SEBSD_KC_SOCK_FILE;
		nperm = SEBSD_F_CREATE;
		break;
	case SEBSD_ATTR_SOCKCREATE:
		attrp = &t->sockcreate;
		perm = SEBSD_P_SETSOCKCREATE;
		kc = SEBSD_KC_SOCKET;
		last = SEBSD_KC_NETLINK_GENERIC_SOCKET;
		nperm = SEBSD_SO_CREATE;
		break;
	case SEBSD_ATTR_PREV:
		if (call == SEBSD_SETATTR)
			return (EINVAL);
		attrp = NULL;
		perm = nperm = 0;
		kc = last = SEBSD_KC_PROCESS;
		break;
	default:
		return (EINVAL);
	}
	if (call == SEBSD_GETATTR) {
		sid = attrp != NULL ? *attrp : sebsd_prev_sid(td);
		if (sid == 0) {
			a->sa_context.sb_len = 0;
			return (0);
		}
		buf = malloc(SEBSD_CONTEXT_MAX, M_SEBSD, M_WAITOK);
		len = sebsd_sid_text(sid, buf, SEBSD_CONTEXT_MAX);
		error = len == 0 || len > SEBSD_CONTEXT_MAX ? EINVAL :
		    copyout_str(&a->sa_context, buf, len);
		free(buf, M_SEBSD);
		return (error);
	}
	sid = sebsd_cred_sid(td->td_ucred);
	if ((error = sebsd_check(sid, sid, SEBSD_KC_PROCESS,
	    SEBSD_KPERM(perm))) != 0)
		return (error);
	if (a->sa_context.sb_len == 0) {
		*attrp = 0;
		return (0);
	}
	if ((error = copyin_str(&a->sa_context, &s)) != 0)
		return (error);
	error = sebsd_request_sid(td->td_ucred, s, a->sa_context.sb_len, 0, kc,
	    last, SEBSD_KPERM(nperm), &sid);
	free(s, M_SEBSD);
	if (error == 0)
		*attrp = sid;
	return (error);
}

static const char *const isid_name[SEBSD_NISID + 1] = {
	NULL, "kernel", "security", "unlabeled", "fs", "file", "file_labels",
	"init", "any_socket", "port", "netif", "netmsg", "node", "igmp_packet",
	"icmp_socket", "tcp_socket", "sysctl_modprobe", "sysctl", "sysctl_fs",
	"sysctl_kernel", "sysctl_net", "sysctl_net_unix", "sysctl_vm",
	"sysctl_dev", "kmod", "policy", "scmp_packet", "devnull",
};

static int
cmd_class(const struct sebsd_state *st, struct sebsd_class_args *a)
{
	const struct sebsd_class *cls;
	size_t len, n;
	uint32_t id;
	char *buf, *s;
	int error, i;

	if ((error = copyin_str(&a->sc_name, &s)) != 0)
		return (error);
	id = sebsd_names_find(&st->pol->class_names, s, a->sc_name.sb_len);
	free(s, M_SEBSD);
	if (id == 0)
		return (EINVAL);
	cls = &st->pol->cls[id - 1];
	buf = malloc(SEBSD_NPERM * (SEBSD_NAME_MAX + 1), M_SEBSD, M_WAITOK);
	for (len = 0, i = 0; i < SEBSD_NPERM; i++) {
		n = 0;
		if (cls->perm[i] != NULL) {
			n = strlen(cls->perm[i]);
			memcpy(buf + len, cls->perm[i], n);
		}
		buf[len + n] = '\0';
		len += n + 1;
	}
	a->sc_index = id;
	error = copyout_str(&a->sc_perms, buf, len);
	free(buf, M_SEBSD);
	return (error);
}

static int
cmd_query(struct thread *td, int call, void *args, bool subj)
{
	struct sebsd_context s, t, c;
	struct sebsd_access_args *aa;
	struct sebsd_create_args *ca;
	struct sebsd_context_args *xa;
	struct sebsd_initial_args *ia;
	struct sebsd_avd avd;
	struct sebsd_state *st;
	char *name;
	u_int perm;
	uint32_t i;
	int error;

	switch (call) {
	case SEBSD_ACCESS:
		perm = SEBSD_S_COMPUTE_AV;
		break;
	case SEBSD_CREATE:
		perm = SEBSD_S_COMPUTE_CREATE;
		break;
	case SEBSD_CONTEXT:
		perm = SEBSD_S_CHECK_CONTEXT;
		break;
	default:
		perm = 0;
		break;
	}
	if (subj && call != SEBSD_INITIAL && call != SEBSD_CLASS &&
	    (error = sebsd_check(sebsd_cred_sid(td->td_ucred),
	    SEBSD_SID_SECURITY, SEBSD_KC_SECURITY, SEBSD_KPERM(perm))) != 0)
		return (error);

	st = sebsd_state_get();
	switch (call) {
	case SEBSD_ACCESS:
		aa = args;
		if (aa->sa_class == 0 || aa->sa_class > st->pol->nclass) {
			error = EINVAL;
			break;
		}
		if ((error = parse_arg(st, &aa->sa_scontext, &s)) != 0)
			break;
		if ((error = parse_arg(st, &aa->sa_tcontext, &t)) == 0) {
			sebsd_compute_av(st->pol, &s, &t, aa->sa_class, &avd);
			aa->sa_allowed = avd.allowed;
			aa->sa_decided = ~0U;
			aa->sa_auditallow = avd.auditallow;
			aa->sa_auditdeny = avd.auditdeny;
			aa->sa_seqno = policyload;
			aa->sa_flags = avd.flags;
			sebsd_context_free(&t);
		}
		sebsd_context_free(&s);
		break;
	case SEBSD_CREATE:
		ca = args;
		if (ca->sc_class == 0 || ca->sc_class > st->pol->nclass) {
			error = EINVAL;
			break;
		}
		name = NULL;
		if (ca->sc_name.sb_len != 0 &&
		    (error = copyin_str(&ca->sc_name, &name)) != 0)
			break;
		if ((error = parse_arg(st, &ca->sc_scontext, &s)) == 0) {
			if ((error = parse_arg(st, &ca->sc_tcontext, &t)) ==
			    0) {
				error = sebsd_compute_create(st->pol, &s, &t,
				    ca->sc_class, name, ca->sc_name.sb_len, &c);
				if (error == 0) {
					if (!sebsd_context_valid(st->pol, &c) &&
					    sebsd_enforce)
						error = EACCES;
					else
						error = format_out(st, &c,
						    &ca->sc_result);
					sebsd_context_free(&c);
				}
				sebsd_context_free(&t);
			}
			sebsd_context_free(&s);
		}
		free(name, M_SEBSD);
		break;
	case SEBSD_CONTEXT:
		xa = args;
		if ((error = parse_arg(st, &xa->sc_context, &c)) == 0) {
			error = format_out(st, &c, &xa->sc_result);
			sebsd_context_free(&c);
		}
		break;
	case SEBSD_INITIAL:
		ia = args;
		if ((error = copyin_str(&ia->si_name, &name)) != 0)
			break;
		for (i = 1; i <= SEBSD_NISID; i++)
			if (strcmp(name, isid_name[i]) == 0)
				break;
		free(name, M_SEBSD);
		if (i > SEBSD_NISID || (st->pol->isid_set & (1U << i)) == 0)
			error = EINVAL;
		else
			error = format_out(st, &st->pol->isid[i],
			    &ia->si_result);
		break;
	default:
		error = cmd_class(st, args);
		break;
	}
	sebsd_state_put(st);
	return (error);
}

int
sebsd_syscall(struct thread *td, int call, void *arg)
{
	union {
		struct sebsd_attr_args	attr;
		struct sebsd_access_args access;
		struct sebsd_create_args create;
		struct sebsd_context_args context;
		struct sebsd_initial_args initial;
		struct sebsd_class_args class;
	} u;
	size_t size;
	int error, error2;
	bool subj;

	switch (call) {
	case SEBSD_GETATTR:
	case SEBSD_SETATTR:
		size = sizeof(u.attr);
		break;
	case SEBSD_ACCESS:
		size = sizeof(u.access);
		break;
	case SEBSD_CREATE:
		size = sizeof(u.create);
		break;
	case SEBSD_CONTEXT:
		size = sizeof(u.context);
		break;
	case SEBSD_INITIAL:
		size = sizeof(u.initial);
		break;
	case SEBSD_CLASS:
		size = sizeof(u.class);
		break;
	default:
		return (EINVAL);
	}
	if (!sebsd_loaded())
		return (ENOENT);
	subj = sebsd_prison_mode(td->td_ucred->cr_prison) != 0;
	if (!subj && (call == SEBSD_GETATTR || call == SEBSD_SETATTR ||
	    sebsd_manager(td->td_ucred) != 0))
		return (EPERM);
	if ((error = copyin(arg, &u, size)) != 0)
		return (error);
	if (call == SEBSD_GETATTR || call == SEBSD_SETATTR)
		error = cmd_attr(td, call, &u.attr);
	else
		error = cmd_query(td, call, &u, subj);
	if (error == 0 || error == ERANGE) {
		error2 = copyout(&u, arg, size);
		if (error == 0)
			error = error2;
	}
	return (error);
}

/*
 * Audit records.  A hook copies a fixed record into the ring; a task
 * formats it and sends it to the netlink group of the subject's vnet and
 * to the kernel log.
 */

struct arec {
	struct prison	*pr;
	char		*tctx;		/* target with no SID */
	uint32_t	ssid;
	uint32_t	tsid;
	uint32_t	perms;
	pid_t		pid;
	uint16_t	kc;
	bool		denied;
	bool		permissive;
	char		comm[MAXCOMLEN + 1];
	char		name[64];
};

static struct arec	*ring;
static u_int		ring_head, ring_count;
static struct mtx	ring_mtx;
static struct task	audit_task;
static struct thread	*audit_td;
static uint16_t		nl_family;
static uint32_t		nl_group;

/*
 * tctx is the target context of a check on a context with no SID, else
 * NULL.  Only a caller that can sleep passes it: the record keeps a copy.
 */
void
sebsd_audit(uint32_t ssid, uint32_t tsid, enum sebsd_kclass kc,
    uint32_t perms, bool denied, bool permissive, const char *name,
    size_t namelen, const char *tctx)
{
	struct thread *td;
	struct arec *r;
	char *t;

	td = curthread;
	/*
	 * A group send checks the privilege of each netlink socket of the
	 * vnet.  A record of such a check would cause another send, and in
	 * enforcing mode that never ends.
	 */
	if (td == atomic_load_ptr(&audit_td))
		return;
	t = tctx != NULL ? strdup(tctx, M_SEBSD) : NULL;
	mtx_lock(&ring_mtx);
	if (ring_count == SEBSD_AUDIT_RING) {
		audit_dropped++;
		mtx_unlock(&ring_mtx);
		free(t, M_SEBSD);
		return;
	}
	r = &ring[(ring_head + ring_count++) % SEBSD_AUDIT_RING];
	r->tctx = t;
	r->ssid = ssid;
	r->tsid = tsid;
	r->perms = perms;
	r->kc = kc;
	r->denied = denied;
	r->permissive = permissive;
	r->pid = td->td_proc->p_pid;
	strlcpy(r->comm, td->td_proc->p_comm, sizeof(r->comm));
	namelen = MIN(namelen, sizeof(r->name) - 1);
	if (name != NULL)
		memcpy(r->name, name, namelen);
	r->name[name != NULL ? namelen : 0] = '\0';
	r->pr = td->td_ucred->cr_prison;
	prison_hold(r->pr);
	mtx_unlock(&ring_mtx);
	taskqueue_enqueue(taskqueue_thread, &audit_task);
}

/* A string with a space, a control byte or a '"' goes out in hex. */
static void
audit_str(struct sbuf *sb, const char *key, const char *s)
{
	const u_char *p;

	for (p = (const u_char *)s; *p != '\0'; p++)
		if (*p <= 0x20 || *p >= 0x7f || *p == '"')
			break;
	if (*p == '\0') {
		sbuf_printf(sb, " %s=\"%s\"", key, s);
		return;
	}
	sbuf_printf(sb, " %s=", key);
	for (p = (const u_char *)s; *p != '\0'; p++)
		sbuf_printf(sb, "%02X", *p);
}

static void
audit_format(struct sbuf *sb, const struct arec *r)
{
	const char *perm;
	char *ctx;
	size_t len;
	u_int bit;

	sbuf_printf(sb, "avc: %s {", r->denied ? "denied" : "granted");
	for (bit = 0; bit < SEBSD_NPERM; bit++)
		if ((r->perms & (1U << bit)) != 0 &&
		    (perm = sebsd_kperm_name(r->kc, bit)) != NULL)
			sbuf_printf(sb, " %s", perm);
	sbuf_printf(sb, " } for pid=%d", r->pid);
	audit_str(sb, "comm", r->comm);
	if (r->name[0] != '\0')
		audit_str(sb, "name", r->name);
	ctx = malloc(SEBSD_CONTEXT_MAX, M_SEBSD, M_WAITOK);
	len = sebsd_sid_text(r->ssid, ctx, SEBSD_CONTEXT_MAX);
	if (len != 0 && len <= SEBSD_CONTEXT_MAX)
		sbuf_printf(sb, " scontext=%s", ctx);
	if (r->tctx != NULL)
		sbuf_printf(sb, " tcontext=%s", r->tctx);
	else if ((len = sebsd_sid_text(r->tsid, ctx, SEBSD_CONTEXT_MAX)) != 0 &&
	    len <= SEBSD_CONTEXT_MAX)
		sbuf_printf(sb, " tcontext=%s", ctx);
	free(ctx, M_SEBSD);
	sbuf_printf(sb, " tclass=%s permissive=%d", sebsd_kclass_name(r->kc),
	    r->permissive);
}

static void
audit_send(struct prison *pr, const char *text)
{
	struct nlmsghdr hdr = { .nlmsg_type = nl_family };
	struct genlmsghdr *ghdr;
	struct nl_writer nw;

	CURVNET_SET(pr->pr_vnet);
	if (nl_writer_group(&nw, NLMSG_LARGE, NETLINK_GENERIC, nl_group,
	    PRIV_AUDIT_GETAUDIT, true)) {
		if (nlmsg_reply(&nw, &hdr, sizeof(struct genlmsghdr)) &&
		    (ghdr = nlmsg_reserve_object(&nw, struct genlmsghdr)) !=
		    NULL) {
			ghdr->cmd = SEBSD_NLCMD_AVC;
			ghdr->version = 0;
			ghdr->reserved = 0;
			nlattr_add_string(&nw, SEBSD_NLA_TEXT, text);
			nlmsg_end(&nw);
		}
		nlmsg_flush(&nw);
	}
	CURVNET_RESTORE();
}

/*
 * One run sends at most a ring of records, so that the other tasks of the
 * shared taskqueue thread run between two runs.
 */
static void
audit_task_fn(void *arg __unused, int pending __unused)
{
	static struct timeval last;
	static int curpps;
	struct sbuf *sb;
	struct arec r;
	u_int n;

	sb = sbuf_new_auto();
	atomic_store_ptr(&audit_td, curthread);
	for (n = 0;; n++) {
		mtx_lock(&ring_mtx);
		if (ring_count == 0) {
			mtx_unlock(&ring_mtx);
			break;
		}
		if (n == SEBSD_AUDIT_RING) {
			mtx_unlock(&ring_mtx);
			taskqueue_enqueue(taskqueue_thread, &audit_task);
			break;
		}
		r = ring[ring_head];
		ring_head = (ring_head + 1) % SEBSD_AUDIT_RING;
		ring_count--;
		mtx_unlock(&ring_mtx);

		sbuf_clear(sb);
		audit_format(sb, &r);
		if (sbuf_finish(sb) == 0) {
			if (nl_group != 0)
				audit_send(r.pr, sbuf_data(sb));
			if (ppsratecheck(&last, &curpps, 20))
				log(LOG_NOTICE, "%s\n", sbuf_data(sb));
		}
		free(r.tctx, M_SEBSD);
		prison_free(r.pr);
	}
	atomic_store_ptr(&audit_td, NULL);
	sbuf_delete(sb);
}

static void
sebsd_nl_init(void *arg __unused)
{

	nl_family = genl_register_family(SEBSD_NL_FAMILY, 0, 1,
	    SEBSD_NLA_MAX);
	if (nl_family != 0)
		nl_group = genl_register_group(nl_family, SEBSD_NL_GROUP);
}
SYSINIT(sebsd_nl, SI_SUB_PROTO_DOMAIN, SI_ORDER_ANY, sebsd_nl_init, NULL);

void
sebsd_if_init(void)
{

	sebsd_jail_slot = osd_jail_register(sebsd_jail_dtor,
	    sebsd_jail_methods);
	ring = malloc(SEBSD_AUDIT_RING * sizeof(*ring), M_SEBSD,
	    M_WAITOK | M_ZERO);
	mtx_init(&ring_mtx, "sebsd audit", NULL, MTX_DEF);
	TASK_INIT(&audit_task, 0, audit_task_fn, NULL);
}
