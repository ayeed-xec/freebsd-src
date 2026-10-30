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

#ifndef _FS_APROCFS_APROCFS_H_
#define	_FS_APROCFS_APROCFS_H_

#ifdef _KERNEL

MALLOC_DECLARE(M_APROCFS);

/* bionic-freebsd counts clock ticks in Android's HZ. */
#define	APROCFS_CLK_TCK		100

/*
 * Node types.  The vnode of a node is identified by its key: the type, the
 * process, the thread, the descriptor, the flags and the interface.  No
 * other state is kept; each operation looks the process or the interface
 * up again.  The asysfs nodes use the same code.
 */
enum aprocfs_type {
	APROCFS_NONE = 0,
	APROCFS_ROOT,		/* / */
	APROCFS_SELF,		/* /self */
	APROCFS_VERSION,	/* /version */
	APROCFS_SYS,		/* /sys */
	APROCFS_SYSKERNEL,	/* /sys/kernel */
	APROCFS_PIDMAX,		/* /sys/kernel/pid_max */
	APROCFS_PROC,		/* /<pid>, or /<tid> with ak_tid set */
	APROCFS_TASKDIR,	/* /<pid>/task */
	APROCFS_TASK,		/* /<pid>/task/<tid> */
	APROCFS_FDDIR,		/* fd */
	APROCFS_FD,		/* fd/<n> */
	APROCFS_CMDLINE,	/* cmdline */
	APROCFS_COMM,		/* comm */
	APROCFS_EXE,		/* exe */
	APROCFS_MAPS,		/* maps */
	APROCFS_STAT,		/* stat */
	APROCFS_STATUS,		/* status */
	APROCFS_NET,		/* /net */
	APROCFS_NETUNIX,	/* /net/unix */
	APROCFS_MOUNTSLINK,	/* /mounts */
	APROCFS_MOUNTS,		/* mounts */
	APROCFS_UPTIME,		/* /uptime */
	APROCFS_SYSSTAT,	/* /stat */
	APROCFS_MEMINFO,	/* /meminfo */
	APROCFS_VMSTAT,		/* /vmstat */
	APROCFS_FILESYSTEMS,	/* /filesystems */
	APROCFS_MODULES,	/* /modules */
	APROCFS_PARTITIONS,	/* /partitions */
	APROCFS_HOSTNAME,	/* /sys/kernel/hostname */
	APROCFS_DOMAINNAME,	/* /sys/kernel/domainname */
	APROCFS_OSRELEASE,	/* /sys/kernel/osrelease */
	APROCFS_OSTYPE,		/* /sys/kernel/ostype */
	APROCFS_KVERSION,	/* /sys/kernel/version */
	APROCFS_THREADSMAX,	/* /sys/kernel/threads-max */
	APROCFS_RANDOM,		/* /sys/kernel/random */
	APROCFS_BOOTID,		/* /sys/kernel/random/boot_id */
	APROCFS_UUID,		/* /sys/kernel/random/uuid */
	APROCFS_ENTROPY,	/* /sys/kernel/random/entropy_avail */
	APROCFS_POOLSIZE,	/* /sys/kernel/random/poolsize */
	APROCFS_CWD,		/* cwd */
	APROCFS_FDINFODIR,	/* fdinfo */
	APROCFS_FDINFO,		/* fdinfo/<n> */
	APROCFS_NETDEVSTAT,	/* /net/dev */
	APROCFS_IFINET6,	/* /net/if_inet6 */
	APROCFS_ROUTE,		/* /net/route */
	APROCFS_TCP,		/* /net/tcp */
	APROCFS_TCP6,		/* /net/tcp6 */
	APROCFS_UDP,		/* /net/udp */
	APROCFS_UDP6,		/* /net/udp6 */
	APROCFS_RAW,		/* /net/raw */
	APROCFS_RAW6,		/* /net/raw6 */
	ASYSFS_ROOT,		/* asysfs / */
	ASYSFS_CLASS,		/* /class */
	ASYSFS_CLASSNET,	/* /class/net */
	ASYSFS_NETLINK,		/* /class/net/<if> */
	ASYSFS_DEVICES,		/* /devices */
	ASYSFS_SYSTEM,		/* /devices/system */
	ASYSFS_CPU,		/* /devices/system/cpu */
	ASYSFS_ONLINE,		/* /devices/system/cpu/online */
	ASYSFS_POSSIBLE,	/* /devices/system/cpu/possible */
	ASYSFS_PRESENT,		/* /devices/system/cpu/present */
	ASYSFS_VIRTUAL,		/* /devices/virtual */
	ASYSFS_VIRTNET,		/* /devices/virtual/net */
	ASYSFS_NETDEV,		/* /devices/virtual/net/<if> */
	ASYSFS_NETADDR,		/* /devices/virtual/net/<if>/address */
	APROCFS_NTYPES
};

/* The asysfs nodes come after the aprocfs nodes. */
#define	APROCFS_ASYSFS(key)	((key)->ak_type >= ASYSFS_ROOT)

/* ak_flags */
#define	APROCFS_KF_TASK	0x0001	/* below task/<tid> */
#define	APROCFS_KF_ANON	0x0002	/* fd/<n> of a file with no path */

struct aprocfs_key {
	enum aprocfs_type	ak_type;
	pid_t			ak_pid;		/* 0 for a global node */
	lwpid_t			ak_tid;		/* 0 for the process view */
	int			ak_fd;		/* fd/<n> only */
	int			ak_flags;
	u_int			ak_ifindex;	/* an interface (asysfs) */
};

struct aprocfs_node {
	struct aprocfs_key	an_key;
};

#define	VTOAPN(vp)	((struct aprocfs_node *)(vp)->v_data)

extern struct vop_vector aprocfs_vnodeops;
extern struct vop_vector asysfs_vnodeops;

int	aprocfs_fd_anon(struct thread *td, struct proc *p, int fd,
	    bool *anonp, struct vnode **vpp);
int	aprocfs_fill(struct thread *td, const struct aprocfs_key *key,
	    struct sbuf *sb, off_t limit);
int	aprocfs_getproc(struct thread *td, const struct aprocfs_key *key,
	    int flags, struct proc **pp);
int	aprocfs_ifindex(struct thread *td, const char *name, size_t len,
	    u_int *idxp);
int	aprocfs_link(struct thread *td, const struct aprocfs_key *key,
	    struct sbuf *sb);
int	aprocfs_netfill(struct thread *td, const struct aprocfs_key *key,
	    struct sbuf *sb);
int	aprocfs_sysfill(struct thread *td, const struct aprocfs_key *key,
	    struct sbuf *sb);
int	aprocfs_vget(struct mount *mp, const struct aprocfs_key *key,
	    int lkflags, struct vnode **vpp);

#endif /* _KERNEL */

#endif /* !_FS_APROCFS_APROCFS_H_ */
