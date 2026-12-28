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
 * process, the thread, the descriptor, the flags and the interface or the
 * device.  Only maps keeps other state, struct aprocfs_mapspos; each operation
 * looks the process or the device up again.  The asysfs nodes use the same
 * code.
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
	APROCFS_KPAGECOUNT,	/* /kpagecount */
	APROCFS_KPAGEFLAGS,	/* /kpageflags */
	APROCFS_PAGEMAP,	/* pagemap */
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
	ASYSFS_BUS,		/* /bus */
	ASYSFS_PCIBUS,		/* /bus/pci */
	ASYSFS_PCIDEVS,		/* /bus/pci/devices */
	ASYSFS_PCIDEV,		/* /bus/pci/devices/<slot> */
	ASYSFS_PCIUEVENT,	/* <slot>/uevent */
	ASYSFS_PCIVENDOR,	/* <slot>/vendor */
	ASYSFS_PCIDEVICE,	/* <slot>/device */
	ASYSFS_PCICLASS,	/* <slot>/class */
	ASYSFS_PCISUBVENDOR,	/* <slot>/subsystem_vendor */
	ASYSFS_PCISUBDEVICE,	/* <slot>/subsystem_device */
	ASYSFS_PCIREVISION,	/* <slot>/revision */
	ASYSFS_PCICONFIG,	/* <slot>/config */
	ASYSFS_USBBUS,		/* /bus/usb */
	ASYSFS_USBDEVS,		/* /bus/usb/devices */
	ASYSFS_USBDEV,		/* /bus/usb/devices/<dev> */
	ASYSFS_USBUEVENT,	/* <dev>/uevent */
	ASYSFS_USBIDVENDOR,	/* <dev>/idVendor */
	ASYSFS_USBIDPRODUCT,	/* <dev>/idProduct */
	ASYSFS_USBBUSNUM,	/* <dev>/busnum */
	ASYSFS_USBDEVNUM,	/* <dev>/devnum */
	ASYSFS_USBMANUFACTURER,	/* <dev>/manufacturer */
	ASYSFS_USBPRODUCT,	/* <dev>/product */
	ASYSFS_POWER,		/* /class/power_supply */
	ASYSFS_SUPPLY,		/* /class/power_supply/{AC,BAT0} */
	ASYSFS_PSTYPE,		/* <supply>/type */
	ASYSFS_PSONLINE,	/* AC/online */
	ASYSFS_PSPRESENT,	/* BAT0/present */
	ASYSFS_PSCAPACITY,	/* BAT0/capacity */
	ASYSFS_PSSTATUS,	/* BAT0/status */
	ASYSFS_THERMAL,		/* /class/thermal */
	ASYSFS_TZONE,		/* /class/thermal/thermal_zone<n> */
	ASYSFS_TZTYPE,		/* thermal_zone<n>/type */
	ASYSFS_TZTEMP,		/* thermal_zone<n>/temp */
	APROCFS_NTYPES
};

/* The asysfs nodes come after the aprocfs nodes. */
#define	APROCFS_ASYSFS(key)	((key)->ak_type >= ASYSFS_ROOT)

/* ak_id of a power supply. */
#define	ASYSFS_SUPPLY_AC	0
#define	ASYSFS_SUPPLY_BAT	1

/* ak_flags */
#define	APROCFS_KF_TASK	0x0001	/* below task/<tid> */
#define	APROCFS_KF_ANON	0x0002	/* fd/<n> of a file with no path */

struct aprocfs_key {
	enum aprocfs_type	ak_type;
	pid_t			ak_pid;		/* 0 for a global node */
	lwpid_t			ak_tid;		/* 0 for the process view */
	int			ak_fd;		/* fd/<n> only */
	int			ak_flags;
	u_int			ak_id;		/* an interface or a device */
};

/*
 * The place in a maps file where a read stopped.  The map can change before
 * the next read, so that read cannot find its place by the offset alone.
 */
struct aprocfs_mapspos {
	struct ucred	*mp_cred;	/* of the open file */
	struct sbuf	*mp_line;	/* the last line */
	size_t		 mp_done;	/* bytes of it that the reader has */
	off_t		 mp_off;	/* the offset after the read */
	off_t		 mp_skip;	/* bytes to skip */
	vm_offset_t	 mp_next;	/* the end of the last entry */
};

struct aprocfs_node {
	struct aprocfs_key	an_key;
	struct aprocfs_mapspos	*an_mapspos;	/* the vnode interlock */
};

#define	VTOAPN(vp)	((struct aprocfs_node *)(vp)->v_data)

/* The data of a mount; it does not change after the mount. */
struct aprocfs_mount {
	int			am_flags;
};

/* am_flags */
#define	APROCFS_MNT_PAGEMAP	0x0001	/* frame numbers, kpage files */

#define	VFSTOAPM(mp)	((struct aprocfs_mount *)(mp)->mnt_data)

/*
 * A read of a binary node: an array of 8-byte entries in the native byte
 * order.  aprocfs_bin_start() sets ab_nent and takes what the node needs
 * for the whole read.  aprocfs_bin_fill() fills n entries from the entry
 * first and holds no lock when it returns.  aprocfs_bin_end() releases
 * what aprocfs_bin_start() took.
 */
struct aprocfs_bin {
	const struct aprocfs_key *ab_key;
	struct ucred		*ab_cred;	/* of the open file */
	struct proc		*ab_proc;	/* pagemap: held */
	struct vmspace		*ab_vm;		/* pagemap: referenced */
	uint64_t		 ab_nent;	/* entries in the node */
	int			 ab_mntflags;	/* am_flags of the mount */
	bool			 ab_frames;	/* pagemap: frame numbers */
};

extern struct vop_vector aprocfs_vnodeops;
extern struct vop_vector asysfs_vnodeops;

/*
 * The walk of a device directory calls this for each entry, perhaps with a
 * mutex held, so it must not sleep.  It returns false to stop the walk.
 */
typedef bool	aprocfs_walk_t(void *arg, const char *name,
	    const struct aprocfs_key *key);

void	aprocfs_bin_end(struct thread *td, struct aprocfs_bin *ab);
int	aprocfs_bin_fill(struct aprocfs_bin *ab, uint64_t first, u_int n,
	    uint64_t *buf);
int	aprocfs_bin_start(struct thread *td, struct aprocfs_bin *ab);
int	aprocfs_devfill(struct thread *td, const struct aprocfs_key *key,
	    struct sbuf *sb);
int	aprocfs_devlookup(struct thread *td, const struct aprocfs_key *dkey,
	    const char *name, size_t len, struct aprocfs_key *key);
int	aprocfs_devwalk(struct thread *td, const struct aprocfs_key *dkey,
	    aprocfs_walk_t *fn, void *arg);
int	aprocfs_fd_anon(struct thread *td, struct proc *p, int fd,
	    bool *anonp, struct vnode **vpp);
int	aprocfs_fill(struct thread *td, const struct aprocfs_key *key,
	    struct sbuf *sb);
int	aprocfs_getproc(struct thread *td, const struct aprocfs_key *key,
	    int flags, struct proc **pp);
int	aprocfs_ifindex(struct thread *td, const char *name, size_t len,
	    u_int *idxp);
int	aprocfs_kpage_fill(struct aprocfs_bin *ab, uint64_t first, u_int n,
	    uint64_t *buf);
int	aprocfs_kpage_open(struct mount *mp);
int	aprocfs_kpage_start(struct aprocfs_bin *ab);
int	aprocfs_link(struct thread *td, const struct aprocfs_key *key,
	    struct sbuf *sb);
int	aprocfs_maps(struct thread *td, const struct aprocfs_key *key,
	    struct aprocfs_mapspos *pos, struct uio *uio);
int	aprocfs_netfill(struct thread *td, const struct aprocfs_key *key,
	    struct sbuf *sb);
void	aprocfs_pagemap_end(struct thread *td, struct aprocfs_bin *ab);
int	aprocfs_pagemap_fill(struct aprocfs_bin *ab, uint64_t first, u_int n,
	    uint64_t *buf);
int	aprocfs_pagemap_start(struct thread *td, struct aprocfs_bin *ab);
int	aprocfs_sysfill(struct thread *td, const struct aprocfs_key *key,
	    struct sbuf *sb);
int	aprocfs_vget(struct mount *mp, const struct aprocfs_key *key,
	    int lkflags, struct vnode **vpp);

#endif /* _KERNEL */

#endif /* !_FS_APROCFS_APROCFS_H_ */
