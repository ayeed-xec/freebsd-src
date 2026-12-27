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
 * Linux capability sets on top of priv(9).  Each credential carries the
 * effective, permitted, inheritable, bounding and ambient sets and the
 * securebits word.  A privilege maps to one capability: uid 0 needs it in
 * the effective set, and another uid with it in the effective set is
 * granted the privilege.  Privileges without a capability keep the uid
 * rule.
 *
 * The label also holds the uids from when the sets were last written.  The
 * uid rules of capabilities(7) are applied from those to the current uids
 * when a process gets a new credential, and when the sets are read, for a
 * credential that no process has.
 */

#include <sys/param.h>
#include <sys/systm.h>
#include <sys/imgact.h>
#include <sys/jail.h>
#include <sys/kernel.h>
#include <sys/lock.h>
#include <sys/malloc.h>
#include <sys/module.h>
#include <sys/mount.h>
#include <sys/mutex.h>
#include <sys/priv.h>
#include <sys/proc.h>
#include <sys/stat.h>
#include <sys/ucred.h>
#include <sys/vnode.h>

#include <security/mac/mac_framework.h>
#include <security/mac/mac_policy.h>
#include <security/mac_privsets/mac_privsets.h>

/* The Linux capability numbers that the table and the rules use. */
#define	CAP_CHOWN		0
#define	CAP_DAC_OVERRIDE	1
#define	CAP_DAC_READ_SEARCH	2
#define	CAP_FOWNER		3
#define	CAP_FSETID		4
#define	CAP_KILL		5
#define	CAP_SETGID		6
#define	CAP_SETUID		7
#define	CAP_SETPCAP		8
#define	CAP_LINUX_IMMUTABLE	9
#define	CAP_NET_BIND_SERVICE	10
#define	CAP_NET_ADMIN		12
#define	CAP_NET_RAW		13
#define	CAP_IPC_LOCK		14
#define	CAP_IPC_OWNER		15
#define	CAP_SYS_MODULE		16
#define	CAP_SYS_RAWIO		17
#define	CAP_SYS_CHROOT		18
#define	CAP_SYS_PTRACE		19
#define	CAP_SYS_PACCT		20
#define	CAP_SYS_ADMIN		21
#define	CAP_SYS_BOOT		22
#define	CAP_SYS_NICE		23
#define	CAP_SYS_RESOURCE	24
#define	CAP_SYS_TIME		25
#define	CAP_SYS_TTY_CONFIG	26
#define	CAP_MKNOD		27
#define	CAP_AUDIT_WRITE		29
#define	CAP_AUDIT_CONTROL	30
#define	CAP_MAC_ADMIN		33
#define	CAP_SYSLOG		34
#define	CAP_PERFMON		38

/* A table entry is the capability plus one, so that 0 is "no capability". */
#define	C(cap)	((cap) + 1)

static const uint8_t privsets_table[_PRIV_HIGHEST] = {
	[PRIV_VFS_CHOWN] = C(CAP_CHOWN),

	[PRIV_VFS_READ] = C(CAP_DAC_OVERRIDE),
	[PRIV_VFS_WRITE] = C(CAP_DAC_OVERRIDE),
	[PRIV_VFS_EXEC] = C(CAP_DAC_OVERRIDE),
	[PRIV_VFS_READ_DIR] = C(CAP_DAC_OVERRIDE),

	[PRIV_VFS_LOOKUP] = C(CAP_DAC_READ_SEARCH),

	[PRIV_VFS_ADMIN] = C(CAP_FOWNER),
	[PRIV_VFS_STICKYFILE] = C(CAP_FOWNER),
	[PRIV_VFS_LINK] = C(CAP_FOWNER),

	[PRIV_VFS_RETAINSUGID] = C(CAP_FSETID),
	[PRIV_VFS_SETGID] = C(CAP_FSETID),

	[PRIV_SIGNAL_DIFFCRED] = C(CAP_KILL),
	[PRIV_SIGNAL_SUGID] = C(CAP_KILL),
	[PRIV_SIGNAL_DIFFJAIL] = C(CAP_KILL),

	[PRIV_CRED_SETGID] = C(CAP_SETGID),
	[PRIV_CRED_SETEGID] = C(CAP_SETGID),
	[PRIV_CRED_SETGROUPS] = C(CAP_SETGID),
	[PRIV_CRED_SETREGID] = C(CAP_SETGID),
	[PRIV_CRED_SETRESGID] = C(CAP_SETGID),

	[PRIV_CRED_SETUID] = C(CAP_SETUID),
	[PRIV_CRED_SETEUID] = C(CAP_SETUID),
	[PRIV_CRED_SETREUID] = C(CAP_SETUID),
	[PRIV_CRED_SETRESUID] = C(CAP_SETUID),
	[PRIV_CRED_SETCRED] = C(CAP_SETUID),
	[PRIV_PROC_SETLOGIN] = C(CAP_SETUID),

	[PRIV_VFS_SYSFLAGS] = C(CAP_LINUX_IMMUTABLE),
	[PRIV_VFS_CHFLAGS_DEV] = C(CAP_LINUX_IMMUTABLE),

	[PRIV_NETINET_RESERVEDPORT] = C(CAP_NET_BIND_SERVICE),

	[PRIV_NET_BRIDGE] = C(CAP_NET_ADMIN),
	[PRIV_NET_GRE] = C(CAP_NET_ADMIN),
	[PRIV_NET_ROUTE] = C(CAP_NET_ADMIN),
	[PRIV_NET_TAP] = C(CAP_NET_ADMIN),
	[PRIV_NET_SETIFMTU] = C(CAP_NET_ADMIN),
	[PRIV_NET_SETIFFLAGS] = C(CAP_NET_ADMIN),
	[PRIV_NET_SETIFCAP] = C(CAP_NET_ADMIN),
	[PRIV_NET_SETIFNAME] = C(CAP_NET_ADMIN),
	[PRIV_NET_SETIFMETRIC] = C(CAP_NET_ADMIN),
	[PRIV_NET_SETIFPHYS] = C(CAP_NET_ADMIN),
	[PRIV_NET_SETIFMAC] = C(CAP_NET_ADMIN),
	[PRIV_NET_ADDMULTI] = C(CAP_NET_ADMIN),
	[PRIV_NET_DELMULTI] = C(CAP_NET_ADMIN),
	[PRIV_NET_HWIOCTL] = C(CAP_NET_ADMIN),
	[PRIV_NET_SETLLADDR] = C(CAP_NET_ADMIN),
	[PRIV_NET_ADDIFGROUP] = C(CAP_NET_ADMIN),
	[PRIV_NET_DELIFGROUP] = C(CAP_NET_ADMIN),
	[PRIV_NET_IFCREATE] = C(CAP_NET_ADMIN),
	[PRIV_NET_IFDESTROY] = C(CAP_NET_ADMIN),
	[PRIV_NET_ADDIFADDR] = C(CAP_NET_ADMIN),
	[PRIV_NET_DELIFADDR] = C(CAP_NET_ADMIN),
	[PRIV_NET_LAGG] = C(CAP_NET_ADMIN),
	[PRIV_NET_GIF] = C(CAP_NET_ADMIN),
	[PRIV_NET_SETIFVNET] = C(CAP_NET_ADMIN),
	[PRIV_NET_SETIFDESCR] = C(CAP_NET_ADMIN),
	[PRIV_NET_SETIFFIB] = C(CAP_NET_ADMIN),
	[PRIV_NET_VXLAN] = C(CAP_NET_ADMIN),
	[PRIV_NET_SETLANPCP] = C(CAP_NET_ADMIN),
	[PRIV_NET_OVPN] = C(CAP_NET_ADMIN),
	[PRIV_NET_ME] = C(CAP_NET_ADMIN),
	[PRIV_NET_WG] = C(CAP_NET_ADMIN),
	[PRIV_NET80211_VAP_GETKEY] = C(CAP_NET_ADMIN),
	[PRIV_NET80211_VAP_MANAGE] = C(CAP_NET_ADMIN),
	[PRIV_NET80211_VAP_SETMAC] = C(CAP_NET_ADMIN),
	[PRIV_NET80211_CREATE_VAP] = C(CAP_NET_ADMIN),
	[PRIV_NETGRAPH_CONTROL] = C(CAP_NET_ADMIN),
	[PRIV_NETINET_IPFW] = C(CAP_NET_ADMIN),
	[PRIV_NETINET_DIVERT] = C(CAP_NET_ADMIN),
	[PRIV_NETINET_PF] = C(CAP_NET_ADMIN),
	[PRIV_NETINET_DUMMYNET] = C(CAP_NET_ADMIN),
	[PRIV_NETINET_CARP] = C(CAP_NET_ADMIN),
	[PRIV_NETINET_MROUTE] = C(CAP_NET_ADMIN),
	[PRIV_NETINET_GETCRED] = C(CAP_NET_ADMIN),
	[PRIV_NETINET_ADDRCTRL6] = C(CAP_NET_ADMIN),
	[PRIV_NETINET_ND6] = C(CAP_NET_ADMIN),
	[PRIV_NETINET_SCOPE6] = C(CAP_NET_ADMIN),
	[PRIV_NETINET_ALIFETIME6] = C(CAP_NET_ADMIN),
	[PRIV_NETINET_IPSEC] = C(CAP_NET_ADMIN),
	[PRIV_NETINET_REUSEPORT] = C(CAP_NET_ADMIN),
	[PRIV_NETINET_SETHDROPTS] = C(CAP_NET_ADMIN),
	[PRIV_NETINET_BINDANY] = C(CAP_NET_ADMIN),
	[PRIV_NETINET_HASHKEY] = C(CAP_NET_ADMIN),

	[PRIV_NETINET_RAW] = C(CAP_NET_RAW),
	[PRIV_NET_RAW] = C(CAP_NET_RAW),
	[PRIV_NET_BPF] = C(CAP_NET_RAW),
	[PRIV_NETBLUETOOTH_RAW] = C(CAP_NET_RAW),

	[PRIV_VM_MLOCK] = C(CAP_IPC_LOCK),
	[PRIV_VM_MUNLOCK] = C(CAP_IPC_LOCK),
	[PRIV_SYSCTL_MEMLOCK] = C(CAP_IPC_LOCK),

	[PRIV_IPC_READ] = C(CAP_IPC_OWNER),
	[PRIV_IPC_WRITE] = C(CAP_IPC_OWNER),
	[PRIV_IPC_ADMIN] = C(CAP_IPC_OWNER),

	[PRIV_KLD_LOAD] = C(CAP_SYS_MODULE),
	[PRIV_KLD_UNLOAD] = C(CAP_SYS_MODULE),
	[PRIV_FIRMWARE_LOAD] = C(CAP_SYS_MODULE),

	[PRIV_IO] = C(CAP_SYS_RAWIO),
	[PRIV_KMEM_WRITE] = C(CAP_SYS_RAWIO),
	[PRIV_DRIVER] = C(CAP_SYS_RAWIO),
	[PRIV_CPUCTL_WRMSR] = C(CAP_SYS_RAWIO),
	[PRIV_CPUCTL_UPDATE] = C(CAP_SYS_RAWIO),
	[PRIV_VMM_PPTDEV] = C(CAP_SYS_RAWIO),

	[PRIV_VFS_CHROOT] = C(CAP_SYS_CHROOT),
	[PRIV_VFS_FCHROOT] = C(CAP_SYS_CHROOT),

	[PRIV_DEBUG_DIFFCRED] = C(CAP_SYS_PTRACE),
	[PRIV_DEBUG_SUGID] = C(CAP_SYS_PTRACE),
	[PRIV_DEBUG_UNPRIV] = C(CAP_SYS_PTRACE),
	[PRIV_DEBUG_DIFFJAIL] = C(CAP_SYS_PTRACE),
	[PRIV_PROC_MEM_WRITE] = C(CAP_SYS_PTRACE),

	[PRIV_ACCT] = C(CAP_SYS_PACCT),

	[PRIV_VFS_MOUNT] = C(CAP_SYS_ADMIN),
	[PRIV_VFS_UNMOUNT] = C(CAP_SYS_ADMIN),
	[PRIV_VFS_MOUNT_OWNER] = C(CAP_SYS_ADMIN),
	[PRIV_VFS_MOUNT_EXPORTED] = C(CAP_SYS_ADMIN),
	[PRIV_VFS_MOUNT_PERM] = C(CAP_SYS_ADMIN),
	[PRIV_VFS_MOUNT_SUIDDIR] = C(CAP_SYS_ADMIN),
	[PRIV_VFS_MOUNT_NONUSER] = C(CAP_SYS_ADMIN),
	[PRIV_SWAPON] = C(CAP_SYS_ADMIN),
	[PRIV_SWAPOFF] = C(CAP_SYS_ADMIN),
	[PRIV_SETDUMPER] = C(CAP_SYS_ADMIN),
	[PRIV_SYSCTL_WRITE] = C(CAP_SYS_ADMIN),
	[PRIV_SYSCTL_WRITEJAIL] = C(CAP_SYS_ADMIN),
	[PRIV_SYSCTL_DEBUG] = C(CAP_SYS_ADMIN),
	[PRIV_KENV_SET] = C(CAP_SYS_ADMIN),
	[PRIV_KENV_UNSET] = C(CAP_SYS_ADMIN),
	[PRIV_JAIL_ATTACH] = C(CAP_SYS_ADMIN),
	[PRIV_JAIL_SET] = C(CAP_SYS_ADMIN),
	[PRIV_JAIL_REMOVE] = C(CAP_SYS_ADMIN),
	[PRIV_VFS_EXTATTR_SYSTEM] = C(CAP_SYS_ADMIN),
	[PRIV_VFS_FHOPEN] = C(CAP_SYS_ADMIN),
	[PRIV_VFS_FHSTAT] = C(CAP_SYS_ADMIN),
	[PRIV_VFS_FHSTATFS] = C(CAP_SYS_ADMIN),
	[PRIV_VFS_GETFH] = C(CAP_SYS_ADMIN),
	[PRIV_VFS_SETQUOTA] = C(CAP_SYS_ADMIN),
	[PRIV_VFS_GETQUOTA] = C(CAP_SYS_ADMIN),
	[PRIV_UFS_EXTATTRCTL] = C(CAP_SYS_ADMIN),
	[PRIV_UFS_QUOTAOFF] = C(CAP_SYS_ADMIN),
	[PRIV_UFS_QUOTAON] = C(CAP_SYS_ADMIN),
	[PRIV_UFS_SETUSE] = C(CAP_SYS_ADMIN),
	[PRIV_DEVFS_RULE] = C(CAP_SYS_ADMIN),
	[PRIV_DEVFS_SYMLINK] = C(CAP_SYS_ADMIN),
	[PRIV_RANDOM_RESEED] = C(CAP_SYS_ADMIN),
	[PRIV_SEEOTHERUIDS] = C(CAP_SYS_ADMIN),
	[PRIV_SEEOTHERGIDS] = C(CAP_SYS_ADMIN),
	[PRIV_SEEJAILPROC] = C(CAP_SYS_ADMIN),
	[PRIV_VM_MADV_PROTECT] = C(CAP_SYS_ADMIN),
	[PRIV_MQ_ADMIN] = C(CAP_SYS_ADMIN),
	[PRIV_SEM_WRITE] = C(CAP_SYS_ADMIN),
	[PRIV_PROC_SETLOGINCLASS] = C(CAP_SYS_ADMIN),
	[PRIV_RCTL_ADD_RULE] = C(CAP_SYS_ADMIN),
	[PRIV_RCTL_REMOVE_RULE] = C(CAP_SYS_ADMIN),
	[PRIV_KDB_SET_BACKEND] = C(CAP_SYS_ADMIN),
	[PRIV_NFS_DAEMON] = C(CAP_SYS_ADMIN),
	[PRIV_ZFS_POOL_CONFIG] = C(CAP_SYS_ADMIN),

	[PRIV_REBOOT] = C(CAP_SYS_BOOT),

	[PRIV_SCHED_DIFFCRED] = C(CAP_SYS_NICE),
	[PRIV_SCHED_SETPRIORITY] = C(CAP_SYS_NICE),
	[PRIV_SCHED_RTPRIO] = C(CAP_SYS_NICE),
	[PRIV_SCHED_SETPOLICY] = C(CAP_SYS_NICE),
	[PRIV_SCHED_SET] = C(CAP_SYS_NICE),
	[PRIV_SCHED_SETPARAM] = C(CAP_SYS_NICE),
	[PRIV_SCHED_CPUSET] = C(CAP_SYS_NICE),
	[PRIV_SCHED_CPUSET_INTR] = C(CAP_SYS_NICE),
	[PRIV_SCHED_IDPRIO] = C(CAP_SYS_NICE),
	[PRIV_SCHED_DIFFJAIL] = C(CAP_SYS_NICE),

	[PRIV_MAXFILES] = C(CAP_SYS_RESOURCE),
	[PRIV_MAXPROC] = C(CAP_SYS_RESOURCE),
	[PRIV_PROC_LIMIT] = C(CAP_SYS_RESOURCE),
	[PRIV_PROC_SETRLIMIT] = C(CAP_SYS_RESOURCE),
	[PRIV_VFS_BLOCKRESERVE] = C(CAP_SYS_RESOURCE),
	[PRIV_VFS_EXCEEDQUOTA] = C(CAP_SYS_RESOURCE),
	[PRIV_IPC_MSGSIZE] = C(CAP_SYS_RESOURCE),
	[PRIV_PIPEBUF] = C(CAP_SYS_RESOURCE),
	[PRIV_VM_SWAP_NOQUOTA] = C(CAP_SYS_RESOURCE),
	[PRIV_VM_SWAP_NORLIMIT] = C(CAP_SYS_RESOURCE),

	[PRIV_ADJTIME] = C(CAP_SYS_TIME),
	[PRIV_NTP_ADJTIME] = C(CAP_SYS_TIME),
	[PRIV_CLOCK_SETTIME] = C(CAP_SYS_TIME),
	[PRIV_SETTIMEOFDAY] = C(CAP_SYS_TIME),

	[PRIV_TTY_CONSOLE] = C(CAP_SYS_TTY_CONFIG),
	[PRIV_TTY_DRAINWAIT] = C(CAP_SYS_TTY_CONFIG),
	[PRIV_TTY_DTRWAIT] = C(CAP_SYS_TTY_CONFIG),
	[PRIV_TTY_EXCLUSIVE] = C(CAP_SYS_TTY_CONFIG),
	[PRIV_TTY_STI] = C(CAP_SYS_TTY_CONFIG),
	[PRIV_TTY_SETA] = C(CAP_SYS_TTY_CONFIG),

	[PRIV_VFS_MKNOD_DEV] = C(CAP_MKNOD),
	[PRIV_VFS_MKNOD_BAD] = C(CAP_MKNOD),
	[PRIV_VFS_MKNOD_WHT] = C(CAP_MKNOD),

	[PRIV_AUDIT_SUBMIT] = C(CAP_AUDIT_WRITE),

	[PRIV_AUDIT_CONTROL] = C(CAP_AUDIT_CONTROL),
	[PRIV_AUDIT_FAILSTOP] = C(CAP_AUDIT_CONTROL),
	[PRIV_AUDIT_GETAUDIT] = C(CAP_AUDIT_CONTROL),
	[PRIV_AUDIT_SETAUDIT] = C(CAP_AUDIT_CONTROL),

	[PRIV_MAC_PARTITION] = C(CAP_MAC_ADMIN),
	[PRIV_MAC_PRIVS] = C(CAP_MAC_ADMIN),
	[PRIV_MAC_SEBSD] = C(CAP_MAC_ADMIN),

	[PRIV_MSGBUF] = C(CAP_SYSLOG),

	[PRIV_PMC_MANAGE] = C(CAP_PERFMON),
	[PRIV_PMC_SYSTEM] = C(CAP_PERFMON),
	[PRIV_DTRACE_KERNEL] = C(CAP_PERFMON),
	[PRIV_DTRACE_PROC] = C(CAP_PERFMON),
	[PRIV_DTRACE_USER] = C(CAP_PERFMON),
	[PRIV_KTRACE] = C(CAP_PERFMON),
};

#undef C

struct privsets_label {
	struct privsets	pl_sets;
	/* The uids when the sets were last written. */
	uid_t		pl_ruid;
	uid_t		pl_euid;
	uid_t		pl_suid;
};

static MALLOC_DEFINE(M_PRIVSETS, "mac_privsets", "capability sets");

static int privsets_slot;

#define	SLOT(l)	((struct privsets_label *)mac_label_get((l), privsets_slot))

#define	CAPBIT(cap)	PRIVSETS_CAP_BIT(cap)

/* The capabilities that give "priv", or 0 if the uid rule decides. */
static uint64_t
privsets_priv_caps(int priv)
{
	if (priv <= 0 || priv >= (int)nitems(privsets_table) ||
	    privsets_table[priv] == 0)
		return (0);
	/* Two capabilities permit a file read and a directory search. */
	if (priv == PRIV_VFS_READ || priv == PRIV_VFS_LOOKUP)
		return (CAPBIT(CAP_DAC_OVERRIDE) | CAPBIT(CAP_DAC_READ_SEARCH));
	return (CAPBIT(privsets_table[priv] - 1));
}

static bool
privsets_has_root(uid_t ruid, uid_t euid, uid_t suid)
{
	return (ruid == 0 || euid == 0 || suid == 0);
}

/*
 * The current sets of "cred": the label sets after the uid rules from the
 * uids of the label to the uids of the credential.
 */
static void
privsets_current(const struct ucred *cred, struct privsets *ps)
{
	const struct privsets_label *pl;

	pl = SLOT(cred->cr_label);
	*ps = pl->pl_sets;
	if ((ps->ps_securebits & PRIVSETS_SECBIT_NO_SETUID_FIXUP) != 0)
		return;
	if (privsets_has_root(pl->pl_ruid, pl->pl_euid, pl->pl_suid) &&
	    !privsets_has_root(cred->cr_ruid, cred->cr_uid, cred->cr_svuid)) {
		if ((ps->ps_securebits & PRIVSETS_SECBIT_KEEP_CAPS) == 0)
			ps->ps_permitted = 0;
		ps->ps_effective = 0;
		ps->ps_ambient = 0;
	} else if (pl->pl_euid == 0 && cred->cr_uid != 0)
		ps->ps_effective = 0;
	else if (pl->pl_euid != 0 && cred->cr_uid == 0)
		ps->ps_effective = ps->ps_permitted;
}

/* Write "ps" and the uids of "cred" into the label of "cred". */
static void
privsets_store(struct ucred *cred, const struct privsets *ps)
{
	struct privsets_label *pl;

	pl = SLOT(cred->cr_label);
	pl->pl_sets = *ps;
	pl->pl_ruid = cred->cr_ruid;
	pl->pl_euid = cred->cr_uid;
	pl->pl_suid = cred->cr_svuid;
}

/*
 * A new credential has the sets of uid 0 and uids 0 in the label, so the
 * uid rules give a credential of another uid empty sets: the uid rule of
 * FreeBSD.
 */
static void
privsets_cred_init_label(struct label *label)
{
	struct privsets_label *pl;

	pl = malloc(sizeof(*pl), M_PRIVSETS, M_WAITOK | M_ZERO);
	pl->pl_sets.ps_effective = PRIVSETS_CAP_ALL;
	pl->pl_sets.ps_permitted = PRIVSETS_CAP_ALL;
	pl->pl_sets.ps_bounding = PRIVSETS_CAP_ALL;
	mac_label_set(label, privsets_slot, (intptr_t)pl);
}

static void
privsets_cred_destroy_label(struct label *label)
{
	free(SLOT(label), M_PRIVSETS);
	mac_label_set(label, privsets_slot, 0);
}

static void
privsets_cred_copy_label(struct label *src, struct label *dest)
{
	*SLOT(dest) = *SLOT(src);
}

static void
privsets_cred_set(struct ucred *cred)
{
	struct privsets ps;

	privsets_current(cred, &ps);
	privsets_store(cred, &ps);
}

/*
 * CAP_SETUID gives PRIV_CRED_SETCRED, but a change of the groups also needs
 * CAP_SETGID.
 */
static int
privsets_cred_check_setcred(u_int flags, const struct ucred *old,
    struct ucred *new)
{
	struct privsets ps;

	if ((flags & (SETCREDF_GID | SETCREDF_RGID | SETCREDF_SVGID |
	    SETCREDF_SUPP_GROUPS)) == 0 || !prison_allow(new, PR_ALLOW_SUSER))
		return (0);
	privsets_current(old, &ps);
	return ((ps.ps_effective & CAPBIT(CAP_SETUID)) != 0 &&
	    (ps.ps_effective & CAPBIT(CAP_SETGID)) == 0 ? EPERM : 0);
}

static int
privsets_priv_check(struct ucred *cred, int priv)
{
	struct privsets ps;
	uint64_t caps;

	if (cred->cr_uid != 0 || (caps = privsets_priv_caps(priv)) == 0)
		return (0);
	privsets_current(cred, &ps);
	return ((ps.ps_effective & caps) != 0 ? 0 : EPERM);
}

static int
privsets_priv_grant(struct ucred *cred, int priv)
{
	struct privsets ps;
	uint64_t caps;

	/* Without the superuser policy, uid 0 and the sets give nothing. */
	if (cred->cr_uid == 0 || (caps = privsets_priv_caps(priv)) == 0 ||
	    !prison_allow(cred, PR_ALLOW_SUSER))
		return (EPERM);
	privsets_current(cred, &ps);
	return ((ps.ps_effective & caps) != 0 ? 0 : EPERM);
}

/* A debugger can use each capability that its target is permitted. */
static int
privsets_proc_check_debug(struct ucred *cred, struct proc *p)
{
	struct privsets ps, target;

	privsets_current(cred, &ps);
	privsets_current(p->p_ucred, &target);
	return ((target.ps_permitted & ~ps.ps_permitted) == 0 ||
	    (ps.ps_effective & CAPBIT(CAP_SYS_PTRACE)) != 0 ? 0 : EPERM);
}

/*
 * The sets after an execve(2) to the uids of "new", by the rules of
 * capabilities(7) with no file capabilities: a file run with uid 0 has
 * full file sets.
 */
static void
privsets_exec(struct ucred *old, uid_t ruid, uid_t euid, bool setid,
    struct privsets *ps)
{
	uint64_t fperm, finh;
	bool feff, root;

	privsets_current(old, ps);
	root = (ps->ps_securebits & PRIVSETS_SECBIT_NOROOT) == 0 &&
	    (ruid == 0 || euid == 0);
	fperm = finh = root ? PRIVSETS_CAP_ALL : 0;
	feff = root && euid == 0;
	if (setid)
		ps->ps_ambient = 0;
	ps->ps_permitted = (ps->ps_inheritable & finh) |
	    (fperm & ps->ps_bounding) | ps->ps_ambient;
	ps->ps_effective = feff ? ps->ps_permitted : ps->ps_ambient;
	ps->ps_securebits &= ~PRIVSETS_SECBIT_KEEP_CAPS;
}

/*
 * A transition makes the process set-id for the exec (P_SUGID), so ask for
 * one only when the exec changes the sets or runs a set-id file.  The
 * transition is necessary also where the kernel ignores the set-id bits,
 * since it takes capabilities away.
 */
static int
privsets_vnode_execve_will_transition_flags(struct ucred *old,
    struct vnode *vp, struct label *vplabel, struct label *interpvplabel,
    struct image_params *imgp, struct label *execlabel, int *flagsp)
{
	struct privsets cur, ps;
	struct proc *p;

	*flagsp = MAC_EXEC_ANYWAY;
	p = imgp->proc;
	/*
	 * A set-id exec changes the credential anyway.  Where the kernel
	 * ignores the set-id bits, a transition would only set P_SUGID.
	 */
	if ((((imgp->attr->va_mode & S_ISUID) != 0 &&
	    imgp->attr->va_uid != old->cr_uid) ||
	    ((imgp->attr->va_mode & S_ISGID) != 0 &&
	    imgp->attr->va_gid != old->cr_gid)) &&
	    (old->cr_flags & CRED_FLAG_CAPMODE) == 0 &&
	    (vp->v_mount->mnt_flag & MNT_NOSUID) == 0 &&
	    (p->p_flag & P_TRACED) == 0 &&
	    (p->p_flag2 & P2_NO_NEW_PRIVS) == 0)
		return (1);
	privsets_current(old, &cur);
	privsets_exec(old, old->cr_ruid, old->cr_uid, false, &ps);
	return (memcmp(&ps, &cur, sizeof(ps)) != 0);
}

static void
privsets_vnode_execve_transition(struct ucred *old, struct ucred *new,
    struct vnode *vp, struct label *vplabel, struct label *interpvplabel,
    struct image_params *imgp, struct label *execlabel)
{
	struct privsets cur, ps;
	struct proc *p;

	p = imgp->proc;
	PROC_LOCK_ASSERT(p, MA_OWNED);
	privsets_exec(old, new->cr_ruid, new->cr_uid,
	    new->cr_uid != old->cr_uid || new->cr_gid != old->cr_gid, &ps);
	/* These processes do not get a capability that they did not have. */
	if ((p->p_flag & P_TRACED) != 0 ||
	    (p->p_flag2 & P2_NO_NEW_PRIVS) != 0 ||
	    (old->cr_flags & CRED_FLAG_CAPMODE) != 0) {
		privsets_current(old, &cur);
		ps.ps_permitted &= cur.ps_permitted;
		ps.ps_effective &= ps.ps_permitted;
	}
	privsets_store(new, &ps);
}

static int
privsets_check_cap(int cap)
{
	return (cap < 0 || cap > PRIVSETS_CAP_LAST ? EINVAL : 0);
}

/* Change the current sets "cur" of the caller as the call asks. */
static int
privsets_change(int call, const struct privsets_args *pa,
    struct privsets *cur)
{
	const struct privsets *nw;
	uint32_t changed, locked;
	bool setpcap;

	nw = &pa->pa_sets;
	setpcap = (cur->ps_effective & CAPBIT(CAP_SETPCAP)) != 0;
	switch (call) {
	case PRIVSETS_SET:
		if (((nw->ps_effective | nw->ps_permitted |
		    nw->ps_inheritable) & ~PRIVSETS_CAP_ALL) != 0)
			return (EINVAL);
		if ((nw->ps_permitted & ~cur->ps_permitted) != 0 ||
		    (nw->ps_effective & ~nw->ps_permitted) != 0 ||
		    (nw->ps_inheritable & ~(cur->ps_inheritable |
		    cur->ps_bounding)) != 0)
			return (EPERM);
		if (!setpcap && (nw->ps_inheritable &
		    ~(cur->ps_inheritable | cur->ps_permitted)) != 0)
			return (EPERM);
		cur->ps_effective = nw->ps_effective;
		cur->ps_permitted = nw->ps_permitted;
		cur->ps_inheritable = nw->ps_inheritable;
		cur->ps_ambient &= cur->ps_permitted & cur->ps_inheritable;
		return (0);
	case PRIVSETS_BOUND_DROP:
		if (privsets_check_cap(pa->pa_cap) != 0)
			return (EINVAL);
		if (!setpcap)
			return (EPERM);
		cur->ps_bounding &= ~CAPBIT(pa->pa_cap);
		return (0);
	case PRIVSETS_AMBIENT:
		if ((nw->ps_ambient & ~PRIVSETS_CAP_ALL) != 0)
			return (EINVAL);
		if ((nw->ps_ambient & ~cur->ps_ambient) != 0 &&
		    ((cur->ps_securebits &
		    PRIVSETS_SECBIT_NO_CAP_AMBIENT_RAISE) != 0 ||
		    (nw->ps_ambient & ~(cur->ps_permitted &
		    cur->ps_inheritable)) != 0))
			return (EPERM);
		cur->ps_ambient = nw->ps_ambient;
		return (0);
	case PRIVSETS_SECUREBITS:
		if ((nw->ps_securebits & ~PRIVSETS_SECBIT_ALL) != 0)
			return (EINVAL);
		changed = nw->ps_securebits ^ cur->ps_securebits;
		/* Each lock bit is the bit above the bit that it locks. */
		locked = (cur->ps_securebits & 0xaa) >> 1;
		if ((changed & (locked | (cur->ps_securebits & 0xaa))) != 0)
			return (EPERM);
		if ((changed & ~PRIVSETS_SECBIT_KEEP_CAPS) != 0 && !setpcap)
			return (EPERM);
		cur->ps_securebits = nw->ps_securebits;
		return (0);
	default:
		return (EINVAL);
	}
}

static int
privsets_get(struct thread *td, struct privsets_args *pa)
{
	struct privsets ps;
	struct ucred *cred;
	struct proc *p;
	int error;

	if (pa->pa_pid == 0 || pa->pa_pid == td->td_proc->p_pid)
		cred = crhold(td->td_ucred);
	else {
		p = pfind(pa->pa_pid);
		if (p == NULL)
			return (ESRCH);
		error = p_cansee(td, p);
		if (error != 0) {
			PROC_UNLOCK(p);
			return (error);
		}
		cred = crhold(p->p_ucred);
		PROC_UNLOCK(p);
	}
	privsets_current(cred, &ps);
	crfree(cred);
	pa->pa_sets = ps;
	return (0);
}

static int
privsets_set(struct thread *td, int call, const struct privsets_args *pa)
{
	struct privsets ps;
	struct ucred *newcred, *oldcred;
	struct proc *p;
	int error;

	p = td->td_proc;
	newcred = crget();
	PROC_LOCK(p);
	oldcred = crcopysafe(p, newcred);
	privsets_current(oldcred, &ps);
	error = privsets_change(call, pa, &ps);
	if (error != 0) {
		PROC_UNLOCK(p);
		crfree(newcred);
		return (error);
	}
	privsets_store(newcred, &ps);
	proc_set_cred(p, newcred);
	PROC_UNLOCK(p);
	crfree(oldcred);
	return (0);
}

static int
privsets_syscall(struct thread *td, int call, void *arg)
{
	struct privsets_args pa;
	int error;

	error = copyin(arg, &pa, sizeof(pa));
	if (error != 0)
		return (error);
	if (pa.pa_sets.ps_spare != 0)
		return (EINVAL);
	if (call == PRIVSETS_GET) {
		error = privsets_get(td, &pa);
		if (error == 0)
			error = copyout(&pa, arg, sizeof(pa));
		return (error);
	}
	return (privsets_set(td, call, &pa));
}

static struct mac_policy_ops privsets_ops = {
	.mpo_cred_check_setcred = privsets_cred_check_setcred,
	.mpo_cred_copy_label = privsets_cred_copy_label,
	.mpo_cred_destroy_label = privsets_cred_destroy_label,
	.mpo_cred_init_label = privsets_cred_init_label,
	.mpo_cred_set = privsets_cred_set,
	.mpo_priv_check = privsets_priv_check,
	.mpo_priv_grant = privsets_priv_grant,
	.mpo_proc_check_debug = privsets_proc_check_debug,
	.mpo_syscall = privsets_syscall,
	.mpo_vnode_execve_transition = privsets_vnode_execve_transition,
	.mpo_vnode_execve_will_transition_flags =
	    privsets_vnode_execve_will_transition_flags,
};

MAC_POLICY_SET(&privsets_ops, mac_privsets, "MAC/privsets",
    MPC_LOADTIME_FLAG_NOTLATE, &privsets_slot);
