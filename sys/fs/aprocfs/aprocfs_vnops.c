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
 * Vnode operations of aprocfs and asysfs.
 *
 * A vnode stands for a key (type, pid, tid, descriptor, flags, interface)
 * and holds nothing else, except that a maps vnode also holds the place of
 * the last read.  Vnodes are found through vfs_hash and recycled
 * when they become inactive, so a vnode lives only while someone uses it.
 * Lookups bypass the name cache: the names under the root and under task/
 * and fd/ come and go with the processes, and the names under class/net
 * with the interfaces of the reader's vnet.
 *
 * The content operations (read, readdir, readlink) unlock the vnode while
 * they work, as pseudofs does: they take the allproc lock, process locks
 * and descriptor table locks, may sleep, and copy out to user memory.
 */

#include <sys/param.h>
#include <sys/systm.h>
#include <sys/dirent.h>
#include <sys/fcntl.h>
#include <sys/file.h>
#include <sys/hash.h>
#include <sys/jail.h>
#include <sys/limits.h>
#include <sys/lock.h>
#include <sys/malloc.h>
#include <sys/mount.h>
#include <sys/mutex.h>
#include <sys/namei.h>
#include <sys/proc.h>
#include <sys/resourcevar.h>
#include <sys/sbuf.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sx.h>
#include <sys/uio.h>
#include <sys/unistd.h>
#include <sys/vnode.h>

#include <net/if.h>
#include <net/if_var.h>
#include <net/vnet.h>

#include <vm/vm.h>
#include <vm/pmap.h>

#include <fs/aprocfs/aprocfs.h>

/*
 * The st_blksize of every node, as Linux procfs gives it.  stdio buffers
 * are sized from it.
 */
#define	APROCFS_BLKSIZE		1024
/* Names are pids, tids, descriptor numbers and the fixed names. */
#define	APROCFS_NAMELEN		32
#define	APROCFS_DIRENTSZ	_GENERIC_DIRLEN(APROCFS_NAMELEN)
/* The most entries that one readdir call returns. */
#define	APROCFS_DIRMAX		1024
/* The entries of one chunk of a binary read: 4 KB. */
#define	APROCFS_BINCHUNK	512

struct aprocfs_ent {
	const char		*ae_name;
	enum aprocfs_type	 ae_type;
};

static const struct aprocfs_ent aprocfs_root_ents[] = {
	{ "filesystems", APROCFS_FILESYSTEMS },
	{ "kpagecount",	APROCFS_KPAGECOUNT },
	{ "kpageflags",	APROCFS_KPAGEFLAGS },
	{ "meminfo",	APROCFS_MEMINFO },
	{ "modules",	APROCFS_MODULES },
	{ "mounts",	APROCFS_MOUNTSLINK },
	{ "net",	APROCFS_NET },
	{ "partitions",	APROCFS_PARTITIONS },
	{ "self",	APROCFS_SELF },
	{ "stat",	APROCFS_SYSSTAT },
	{ "sys",	APROCFS_SYS },
	{ "uptime",	APROCFS_UPTIME },
	{ "version",	APROCFS_VERSION },
	{ "vmstat",	APROCFS_VMSTAT },
	{ NULL,		APROCFS_NONE }
};

static const struct aprocfs_ent aprocfs_net_ents[] = {
	{ "dev",	APROCFS_NETDEVSTAT },
	{ "if_inet6",	APROCFS_IFINET6 },
	{ "raw",	APROCFS_RAW },
	{ "raw6",	APROCFS_RAW6 },
	{ "route",	APROCFS_ROUTE },
	{ "tcp",	APROCFS_TCP },
	{ "tcp6",	APROCFS_TCP6 },
	{ "udp",	APROCFS_UDP },
	{ "udp6",	APROCFS_UDP6 },
	{ "unix",	APROCFS_NETUNIX },
	{ NULL,		APROCFS_NONE }
};

static const struct aprocfs_ent aprocfs_sys_ents[] = {
	{ "kernel",	APROCFS_SYSKERNEL },
	{ NULL,		APROCFS_NONE }
};

static const struct aprocfs_ent aprocfs_syskernel_ents[] = {
	{ "domainname",	APROCFS_DOMAINNAME },
	{ "hostname",	APROCFS_HOSTNAME },
	{ "osrelease",	APROCFS_OSRELEASE },
	{ "ostype",	APROCFS_OSTYPE },
	{ "pid_max",	APROCFS_PIDMAX },
	{ "random",	APROCFS_RANDOM },
	{ "threads-max", APROCFS_THREADSMAX },
	{ "version",	APROCFS_KVERSION },
	{ NULL,		APROCFS_NONE }
};

static const struct aprocfs_ent aprocfs_random_ents[] = {
	{ "boot_id",	APROCFS_BOOTID },
	{ "entropy_avail", APROCFS_ENTROPY },
	{ "poolsize",	APROCFS_POOLSIZE },
	{ "uuid",	APROCFS_UUID },
	{ NULL,		APROCFS_NONE }
};

/* A process directory.  A thread directory has the same without task. */
static const struct aprocfs_ent aprocfs_proc_ents[] = {
	{ "cmdline",	APROCFS_CMDLINE },
	{ "comm",	APROCFS_COMM },
	{ "cwd",	APROCFS_CWD },
	{ "exe",	APROCFS_EXE },
	{ "fd",		APROCFS_FDDIR },
	{ "fdinfo",	APROCFS_FDINFODIR },
	{ "maps",	APROCFS_MAPS },
	{ "mounts",	APROCFS_MOUNTS },
	{ "pagemap",	APROCFS_PAGEMAP },
	{ "stat",	APROCFS_STAT },
	{ "status",	APROCFS_STATUS },
	{ "task",	APROCFS_TASKDIR },
	{ NULL,		APROCFS_NONE }
};

static const struct aprocfs_ent asysfs_root_ents[] = {
	{ "bus",	ASYSFS_BUS },
	{ "class",	ASYSFS_CLASS },
	{ "devices",	ASYSFS_DEVICES },
	{ NULL,		APROCFS_NONE }
};

static const struct aprocfs_ent asysfs_class_ents[] = {
	{ "net",	ASYSFS_CLASSNET },
	{ "power_supply", ASYSFS_POWER },
	{ "thermal",	ASYSFS_THERMAL },
	{ NULL,		APROCFS_NONE }
};

static const struct aprocfs_ent asysfs_devices_ents[] = {
	{ "system",	ASYSFS_SYSTEM },
	{ "virtual",	ASYSFS_VIRTUAL },
	{ NULL,		APROCFS_NONE }
};

static const struct aprocfs_ent asysfs_system_ents[] = {
	{ "cpu",	ASYSFS_CPU },
	{ NULL,		APROCFS_NONE }
};

static const struct aprocfs_ent asysfs_cpu_ents[] = {
	{ "online",	ASYSFS_ONLINE },
	{ "possible",	ASYSFS_POSSIBLE },
	{ "present",	ASYSFS_PRESENT },
	{ NULL,		APROCFS_NONE }
};

static const struct aprocfs_ent asysfs_virtual_ents[] = {
	{ "net",	ASYSFS_VIRTNET },
	{ NULL,		APROCFS_NONE }
};

/* An interface directory: the files that ifconfig reads. */
static const struct aprocfs_ent asysfs_netdev_ents[] = {
	{ "address",	ASYSFS_NETADDR },
	{ NULL,		APROCFS_NONE }
};

static const struct aprocfs_ent asysfs_bus_ents[] = {
	{ "pci",	ASYSFS_PCIBUS },
	{ "usb",	ASYSFS_USBBUS },
	{ NULL,		APROCFS_NONE }
};

static const struct aprocfs_ent asysfs_pcibus_ents[] = {
	{ "devices",	ASYSFS_PCIDEVS },
	{ NULL,		APROCFS_NONE }
};

/* A PCI function: the files that lspci and the Android HALs read. */
static const struct aprocfs_ent asysfs_pcidev_ents[] = {
	{ "class",	ASYSFS_PCICLASS },
	{ "config",	ASYSFS_PCICONFIG },
	{ "device",	ASYSFS_PCIDEVICE },
	{ "revision",	ASYSFS_PCIREVISION },
	{ "subsystem_device", ASYSFS_PCISUBDEVICE },
	{ "subsystem_vendor", ASYSFS_PCISUBVENDOR },
	{ "uevent",	ASYSFS_PCIUEVENT },
	{ "vendor",	ASYSFS_PCIVENDOR },
	{ NULL,		APROCFS_NONE }
};

static const struct aprocfs_ent asysfs_usbbus_ents[] = {
	{ "devices",	ASYSFS_USBDEVS },
	{ NULL,		APROCFS_NONE }
};

/* A USB device: the files that lsusb reads. */
static const struct aprocfs_ent asysfs_usbdev_ents[] = {
	{ "busnum",	ASYSFS_USBBUSNUM },
	{ "devnum",	ASYSFS_USBDEVNUM },
	{ "idProduct",	ASYSFS_USBIDPRODUCT },
	{ "idVendor",	ASYSFS_USBIDVENDOR },
	{ "manufacturer", ASYSFS_USBMANUFACTURER },
	{ "product",	ASYSFS_USBPRODUCT },
	{ "uevent",	ASYSFS_USBUEVENT },
	{ NULL,		APROCFS_NONE }
};

static const struct aprocfs_ent asysfs_ac_ents[] = {
	{ "online",	ASYSFS_PSONLINE },
	{ "type",	ASYSFS_PSTYPE },
	{ NULL,		APROCFS_NONE }
};

static const struct aprocfs_ent asysfs_bat_ents[] = {
	{ "capacity",	ASYSFS_PSCAPACITY },
	{ "present",	ASYSFS_PSPRESENT },
	{ "status",	ASYSFS_PSSTATUS },
	{ "type",	ASYSFS_PSTYPE },
	{ NULL,		APROCFS_NONE }
};

static const struct aprocfs_ent asysfs_tzone_ents[] = {
	{ "temp",	ASYSFS_TZTEMP },
	{ "type",	ASYSFS_TZTYPE },
	{ NULL,		APROCFS_NONE }
};

/* The window of a readdir call, in entries. */
struct aprocfs_dirctx {
	const struct aprocfs_key *dc_key;	/* the directory */
	struct sbuf	*dc_sb;
	off_t		 dc_idx;
	off_t		 dc_first;
	int		 dc_count;
	int		 dc_max;
};

/* A read of a text node. */
struct aprocfs_readctx {
	struct uio	*rc_uio;
	off_t		 rc_skip;	/* bytes before the offset */
};

static vop_access_t	aprocfs_access;
static vop_getattr_t	aprocfs_getattr;
static vop_inactive_t	aprocfs_inactive;
static vop_lookup_t	aprocfs_lookup;
static vop_open_t	aprocfs_open;
static vop_pathconf_t	aprocfs_pathconf;
static vop_read_t	aprocfs_read;
static vop_readdir_t	aprocfs_readdir;
static vop_readlink_t	aprocfs_readlink;
static vop_reclaim_t	aprocfs_reclaim;
static vop_stat_t	aprocfs_stat;

static int	aprocfs_child(struct thread *td,
		    const struct aprocfs_key *dkey, const char *name,
		    size_t len, struct aprocfs_key *key, struct vnode **vpp);
static int	aprocfs_check(enum aprocfs_type type);
static bool	aprocfs_dev_cb(void *arg, const char *name,
		    const struct aprocfs_key *key);
static bool	aprocfs_dirent(struct aprocfs_dirctx *dc, const char *name,
		    uint8_t type, ino_t fileid);
static const struct aprocfs_ent *aprocfs_ents(const struct aprocfs_key *key);
static int	aprocfs_fd_cb(struct proc *p, int fd, struct file *fp,
		    void *arg);
static ino_t	aprocfs_fileid(const struct aprocfs_key *key);
static int	aprocfs_id(const char *name, size_t len, int *idp);
static int	aprocfs_if_cb(if_t ifp, void *arg);
static bool	aprocfs_isbin(enum aprocfs_type type);
static bool	aprocfs_lookup_unlocked(enum aprocfs_type type);
static void	aprocfs_mapspos_free(struct aprocfs_mapspos *pos);
static void	aprocfs_parent(const struct aprocfs_key *key,
		    struct aprocfs_key *pkey);
static int	aprocfs_read_bin(struct vnode *vp, struct uio *uio,
		    struct ucred *cred);
static int	aprocfs_read_maps(struct vnode *vp, struct uio *uio,
		    struct ucred *cred);
static int	aprocfs_readdir_fill(struct thread *td,
		    const struct aprocfs_key *key, struct aprocfs_dirctx *dc);
static int	aprocfs_vcmp(struct vnode *vp, void *arg);
static int	aprocfs_vget_cb(struct mount *mp, void *arg, int lkflags,
		    struct vnode **vpp);
static __enum_uint8(vtype) aprocfs_vtype(const struct aprocfs_key *key);

struct vop_vector aprocfs_vnodeops = {
	.vop_default =		&default_vnodeops,

	.vop_access =		aprocfs_access,
	.vop_fdatasync =	VOP_EINVAL,
	.vop_fsync =		VOP_EINVAL,
	.vop_getattr =		aprocfs_getattr,
	.vop_inactive =		aprocfs_inactive,
	.vop_lookup =		aprocfs_lookup,
	.vop_open =		aprocfs_open,
	.vop_pathconf =		aprocfs_pathconf,
	.vop_read =		aprocfs_read,
	.vop_readdir =		aprocfs_readdir,
	.vop_readlink =		aprocfs_readlink,
	.vop_reclaim =		aprocfs_reclaim,
	.vop_stat =		aprocfs_stat,
};
VFS_VOP_VECTOR_REGISTER(aprocfs_vnodeops);

/* asysfs: fsync(2) and fdatasync(2) give 0, as Linux sysfs does. */
struct vop_vector asysfs_vnodeops = {
	.vop_default =		&aprocfs_vnodeops,

	.vop_fdatasync =	VOP_NULL,
	.vop_fsync =		VOP_NULL,
};
VFS_VOP_VECTOR_REGISTER(asysfs_vnodeops);

/* The type is in the low eight bits of a file number. */
CTASSERT(APROCFS_NTYPES <= 256);

static __enum_uint8(vtype)
aprocfs_vtype(const struct aprocfs_key *key)
{

	switch (key->ak_type) {
	case APROCFS_ROOT:
	case APROCFS_SYS:
	case APROCFS_SYSKERNEL:
	case APROCFS_RANDOM:
	case APROCFS_PROC:
	case APROCFS_TASKDIR:
	case APROCFS_TASK:
	case APROCFS_FDDIR:
	case APROCFS_FDINFODIR:
	case APROCFS_NET:
	case ASYSFS_ROOT:
	case ASYSFS_CLASS:
	case ASYSFS_CLASSNET:
	case ASYSFS_DEVICES:
	case ASYSFS_SYSTEM:
	case ASYSFS_CPU:
	case ASYSFS_VIRTUAL:
	case ASYSFS_VIRTNET:
	case ASYSFS_NETDEV:
	case ASYSFS_BUS:
	case ASYSFS_PCIBUS:
	case ASYSFS_PCIDEVS:
	case ASYSFS_PCIDEV:
	case ASYSFS_USBBUS:
	case ASYSFS_USBDEVS:
	case ASYSFS_USBDEV:
	case ASYSFS_POWER:
	case ASYSFS_SUPPLY:
	case ASYSFS_THERMAL:
	case ASYSFS_TZONE:
		return (VDIR);
	case APROCFS_SELF:
	case APROCFS_EXE:
	case APROCFS_CWD:
	case APROCFS_MOUNTSLINK:
	case ASYSFS_NETLINK:
		return (VLNK);
	case APROCFS_FD:
		return ((key->ak_flags & APROCFS_KF_ANON) != 0 ? VCHR : VLNK);
	default:
		return (VREG);
	}
}

/* The extra check of a node, after p_cansee(). */
static int
aprocfs_check(enum aprocfs_type type)
{

	switch (type) {
	case APROCFS_FDDIR:
	case APROCFS_FD:
	case APROCFS_MAPS:
	case APROCFS_CWD:
	case APROCFS_FDINFODIR:
	case APROCFS_FDINFO:
	case APROCFS_PAGEMAP:
		return (PGET_CANDEBUG);
	default:
		return (0);
	}
}

/* A node read through aprocfs_bin_start() and aprocfs_bin_fill(). */
static bool
aprocfs_isbin(enum aprocfs_type type)
{

	switch (type) {
	case APROCFS_KPAGECOUNT:
	case APROCFS_KPAGEFLAGS:
	case APROCFS_PAGEMAP:
		return (true);
	default:
		return (false);
	}
}

/*
 * A stable file number: the owner (thread or process) in the upper half,
 * the descriptor or the interface and the type in the lower half.
 */
static ino_t
aprocfs_fileid(const struct aprocfs_key *key)
{
	uint64_t id, owner;

	owner = key->ak_tid != 0 ? (uint64_t)key->ak_tid :
	    (uint64_t)key->ak_pid;
	id = key->ak_type == APROCFS_FD || key->ak_type == APROCFS_FDINFO ?
	    (uint64_t)key->ak_fd : (uint64_t)key->ak_id;
	return ((ino_t)(owner << 32 | id << 8 | (uint64_t)key->ak_type));
}

static const struct aprocfs_ent *
aprocfs_ents(const struct aprocfs_key *key)
{

	switch (key->ak_type) {
	case APROCFS_ROOT:
		return (aprocfs_root_ents);
	case APROCFS_NET:
		return (aprocfs_net_ents);
	case APROCFS_SYS:
		return (aprocfs_sys_ents);
	case APROCFS_SYSKERNEL:
		return (aprocfs_syskernel_ents);
	case APROCFS_RANDOM:
		return (aprocfs_random_ents);
	case APROCFS_PROC:
	case APROCFS_TASK:
		return (aprocfs_proc_ents);
	case ASYSFS_ROOT:
		return (asysfs_root_ents);
	case ASYSFS_CLASS:
		return (asysfs_class_ents);
	case ASYSFS_DEVICES:
		return (asysfs_devices_ents);
	case ASYSFS_SYSTEM:
		return (asysfs_system_ents);
	case ASYSFS_CPU:
		return (asysfs_cpu_ents);
	case ASYSFS_VIRTUAL:
		return (asysfs_virtual_ents);
	case ASYSFS_NETDEV:
		return (asysfs_netdev_ents);
	case ASYSFS_BUS:
		return (asysfs_bus_ents);
	case ASYSFS_PCIBUS:
		return (asysfs_pcibus_ents);
	case ASYSFS_PCIDEV:
		return (asysfs_pcidev_ents);
	case ASYSFS_USBBUS:
		return (asysfs_usbbus_ents);
	case ASYSFS_USBDEV:
		return (asysfs_usbdev_ents);
	case ASYSFS_SUPPLY:
		return (key->ak_id == ASYSFS_SUPPLY_AC ? asysfs_ac_ents :
		    asysfs_bat_ents);
	case ASYSFS_TZONE:
		return (asysfs_tzone_ents);
	default:
		return (NULL);
	}
}

static void
aprocfs_parent(const struct aprocfs_key *key, struct aprocfs_key *pkey)
{

	memset(pkey, 0, sizeof(*pkey));
	switch (key->ak_type) {
	case APROCFS_SYSKERNEL:
		pkey->ak_type = APROCFS_SYS;
		break;
	case APROCFS_RANDOM:
		pkey->ak_type = APROCFS_SYSKERNEL;
		break;
	case ASYSFS_ROOT:
	case ASYSFS_CLASS:
	case ASYSFS_DEVICES:
	case ASYSFS_BUS:
		pkey->ak_type = ASYSFS_ROOT;
		break;
	case ASYSFS_CLASSNET:
	case ASYSFS_POWER:
	case ASYSFS_THERMAL:
		pkey->ak_type = ASYSFS_CLASS;
		break;
	case ASYSFS_SYSTEM:
	case ASYSFS_VIRTUAL:
		pkey->ak_type = ASYSFS_DEVICES;
		break;
	case ASYSFS_CPU:
		pkey->ak_type = ASYSFS_SYSTEM;
		break;
	case ASYSFS_VIRTNET:
		pkey->ak_type = ASYSFS_VIRTUAL;
		break;
	case ASYSFS_NETDEV:
		pkey->ak_type = ASYSFS_VIRTNET;
		break;
	case ASYSFS_PCIBUS:
	case ASYSFS_USBBUS:
		pkey->ak_type = ASYSFS_BUS;
		break;
	case ASYSFS_PCIDEVS:
		pkey->ak_type = ASYSFS_PCIBUS;
		break;
	case ASYSFS_PCIDEV:
		pkey->ak_type = ASYSFS_PCIDEVS;
		break;
	case ASYSFS_USBDEVS:
		pkey->ak_type = ASYSFS_USBBUS;
		break;
	case ASYSFS_USBDEV:
		pkey->ak_type = ASYSFS_USBDEVS;
		break;
	case ASYSFS_SUPPLY:
		pkey->ak_type = ASYSFS_POWER;
		break;
	case ASYSFS_TZONE:
		pkey->ak_type = ASYSFS_THERMAL;
		break;
	case APROCFS_TASKDIR:
		pkey->ak_type = APROCFS_PROC;
		pkey->ak_pid = key->ak_pid;
		break;
	case APROCFS_TASK:
		pkey->ak_type = APROCFS_TASKDIR;
		pkey->ak_pid = key->ak_pid;
		break;
	case APROCFS_FDDIR:
	case APROCFS_FDINFODIR:
		pkey->ak_type = (key->ak_flags & APROCFS_KF_TASK) != 0 ?
		    APROCFS_TASK : APROCFS_PROC;
		pkey->ak_pid = key->ak_pid;
		pkey->ak_tid = key->ak_tid;
		pkey->ak_flags = key->ak_flags & APROCFS_KF_TASK;
		break;
	default:
		pkey->ak_type = APROCFS_ROOT;
		break;
	}
}

static int
aprocfs_vcmp(struct vnode *vp, void *arg)
{
	const struct aprocfs_key *key;

	key = arg;
	return (memcmp(&VTOAPN(vp)->an_key, key, sizeof(*key)) != 0);
}

int
aprocfs_vget(struct mount *mp, const struct aprocfs_key *key, int lkflags,
    struct vnode **vpp)
{
	struct aprocfs_node *an;
	struct vnode *vp;
	u_int hash;
	int error;

	hash = hash32_buf(key, sizeof(*key), HASHINIT);
	error = vfs_hash_get(mp, hash, lkflags, curthread, vpp, aprocfs_vcmp,
	    __DECONST(void *, key));
	if (error != 0 || *vpp != NULL)
		return (error);

	an = malloc(sizeof(*an), M_APROCFS, M_WAITOK | M_ZERO);
	an->an_key = *key;
	if (APROCFS_ASYSFS(key))
		error = getnewvnode("asysfs", mp, &asysfs_vnodeops, &vp);
	else
		error = getnewvnode("aprocfs", mp, &aprocfs_vnodeops, &vp);
	if (error != 0) {
		free(an, M_APROCFS);
		return (error);
	}
	vp->v_data = an;
	vp->v_type = aprocfs_vtype(key);
	if (key->ak_type == APROCFS_ROOT || key->ak_type == ASYSFS_ROOT)
		vp->v_vflag |= VV_ROOT;
	if (vp->v_type == VCHR)
		vp->v_vflag |= VV_READLINK;
	vn_lock(vp, LK_EXCLUSIVE | LK_RETRY);
	error = insmntque(vp, mp);
	if (error != 0) {
		free(an, M_APROCFS);
		*vpp = NULL;
		return (error);
	}
	vn_set_state(vp, VSTATE_CONSTRUCTED);
	error = vfs_hash_insert(vp, hash, lkflags, curthread, vpp, aprocfs_vcmp,
	    __DECONST(void *, key));
	if (error != 0 || *vpp != NULL)
		return (error);
	*vpp = vp;
	return (0);
}

static int
aprocfs_vget_cb(struct mount *mp, void *arg, int lkflags, struct vnode **vpp)
{

	return (aprocfs_vget(mp, arg, lkflags, vpp));
}

/* A decimal id without a sign or leading zeros. */
static int
aprocfs_id(const char *name, size_t len, int *idp)
{
	size_t i;
	long id;

	if (len == 0 || len > 10 || (name[0] == '0' && len > 1))
		return (ENOENT);
	id = 0;
	for (i = 0; i < len; i++) {
		if (name[i] < '0' || name[i] > '9')
			return (ENOENT);
		id = id * 10 + (name[i] - '0');
	}
	if (id > INT_MAX)
		return (ENOENT);
	*idp = (int)id;
	return (0);
}

/*
 * Find the key of the entry "name" in the directory dkey.  The caller has
 * checked that the reader may search the directory.  vpp is set for a
 * lookup that follows the entry, and for fd/<n> *vpp may come back with
 * the vnode of the descriptor in place of the entry (aprocfs_fd_anon()).
 */
static int
aprocfs_child(struct thread *td, const struct aprocfs_key *dkey,
    const char *name, size_t len, struct aprocfs_key *key, struct vnode **vpp)
{
	const struct aprocfs_ent *ae;
	struct thread *td2;
	struct proc *p;
	int error, id;
	bool anon;

	memset(key, 0, sizeof(*key));
	ae = aprocfs_ents(dkey);
	for (; ae != NULL && ae->ae_name != NULL; ae++) {
		if (ae->ae_type == APROCFS_TASKDIR && dkey->ak_tid != 0)
			continue;
		if (strlen(ae->ae_name) == len &&
		    memcmp(ae->ae_name, name, len) == 0) {
			key->ak_type = ae->ae_type;
			key->ak_pid = dkey->ak_pid;
			key->ak_tid = dkey->ak_tid;
			key->ak_flags = dkey->ak_flags & APROCFS_KF_TASK;
			key->ak_id = dkey->ak_id;
			return (0);
		}
	}

	/* An interface of the reader's vnet, by its name. */
	if (dkey->ak_type == ASYSFS_CLASSNET ||
	    dkey->ak_type == ASYSFS_VIRTNET) {
		error = aprocfs_ifindex(td, name, len, &key->ak_id);
		if (error != 0)
			return (error);
		key->ak_type = dkey->ak_type == ASYSFS_CLASSNET ?
		    ASYSFS_NETLINK : ASYSFS_NETDEV;
		return (0);
	}

	/* A device, by the name that the walk of its directory gives it. */
	if (dkey->ak_type == ASYSFS_PCIDEVS ||
	    dkey->ak_type == ASYSFS_USBDEVS || dkey->ak_type == ASYSFS_POWER ||
	    dkey->ak_type == ASYSFS_THERMAL)
		return (aprocfs_devlookup(td, dkey, name, len, key));

	if (aprocfs_id(name, len, &id) != 0)
		return (ENOENT);
	switch (dkey->ak_type) {
	case APROCFS_ROOT:
		/* A thread id resolves too, as on Linux, but is not listed. */
		if (id == 0 || pget(id, PGET_CANSEE, &p) != 0)
			return (ENOENT);
		key->ak_type = APROCFS_PROC;
		key->ak_pid = p->p_pid;
		key->ak_tid = id > PID_MAX ? id : 0;
		PROC_UNLOCK(p);
		return (0);
	case APROCFS_TASKDIR:
		error = aprocfs_getproc(td, dkey, 0, &p);
		if (error != 0)
			return (error);
		FOREACH_THREAD_IN_PROC(p, td2) {
			if (td2->td_tid == id)
				break;
		}
		PROC_UNLOCK(p);
		if (td2 == NULL)
			return (ENOENT);
		key->ak_type = APROCFS_TASK;
		key->ak_pid = dkey->ak_pid;
		key->ak_tid = id;
		key->ak_flags = APROCFS_KF_TASK;
		return (0);
	case APROCFS_FDDIR:
		error = aprocfs_getproc(td, dkey, PGET_CANDEBUG, &p);
		if (error != 0)
			return (error);
		/* An exiting process has no descriptors to hold. */
		if ((p->p_flag & P_WEXIT) != 0) {
			PROC_UNLOCK(p);
			return (ENOENT);
		}
		_PHOLD(p);
		PROC_UNLOCK(p);
		error = aprocfs_fd_anon(td, p, id, &anon,
		    p == td->td_proc ? vpp : NULL);
		PRELE(p);
		if (error != 0)
			return (error);
		/*
		 * Without a following lookup (lstat(2), readlink(2)) every
		 * entry is a link.  A following lookup of a descriptor with
		 * no path that did not come back in *vpp gets the node that
		 * open(2) duplicates.
		 */
		key->ak_type = APROCFS_FD;
		key->ak_pid = dkey->ak_pid;
		key->ak_tid = dkey->ak_tid;
		key->ak_fd = id;
		key->ak_flags = (dkey->ak_flags & APROCFS_KF_TASK) |
		    (anon && vpp != NULL ? APROCFS_KF_ANON : 0);
		return (0);
	case APROCFS_FDINFODIR:
		error = aprocfs_getproc(td, dkey, PGET_CANDEBUG, &p);
		if (error != 0)
			return (error);
		if ((p->p_flag & P_WEXIT) != 0) {
			PROC_UNLOCK(p);
			return (ENOENT);
		}
		_PHOLD(p);
		PROC_UNLOCK(p);
		error = aprocfs_fd_anon(td, p, id, &anon, NULL);
		PRELE(p);
		if (error != 0)
			return (error);
		key->ak_type = APROCFS_FDINFO;
		key->ak_pid = dkey->ak_pid;
		key->ak_tid = dkey->ak_tid;
		key->ak_fd = id;
		key->ak_flags = dkey->ak_flags & APROCFS_KF_TASK;
		return (0);
	default:
		return (ENOENT);
	}
}

/*
 * The directories whose lookup takes a lock that is not taken under a vnode
 * lock: the descriptor table lock, the bus topology lock of the PCI list,
 * and the sysctl lock and Giant of the ACPI files.  The USB list is looked
 * up the same way.
 */
static bool
aprocfs_lookup_unlocked(enum aprocfs_type type)
{

	switch (type) {
	case APROCFS_FDDIR:
	case APROCFS_FDINFODIR:
	case ASYSFS_PCIDEVS:
	case ASYSFS_USBDEVS:
	case ASYSFS_POWER:
	case ASYSFS_THERMAL:
		return (true);
	default:
		return (false);
	}
}

static int
aprocfs_lookup(struct vop_lookup_args *ap)
{
	struct componentname *cnp;
	struct aprocfs_key dkey, key;
	struct vnode *dvp, *fvp;
	int error, locked;
	bool follow;

	cnp = ap->a_cnp;
	dvp = ap->a_dvp;
	*ap->a_vpp = NULL;
	follow = (cnp->cn_flags & (ISLASTCN | FOLLOW)) != ISLASTCN;
	if (dvp->v_type != VDIR)
		return (ENOTDIR);
	if ((cnp->cn_flags & ISLASTCN) != 0 &&
	    (cnp->cn_nameiop == DELETE || cnp->cn_nameiop == RENAME))
		return (EOPNOTSUPP);
	error = VOP_ACCESS(dvp, VEXEC, cnp->cn_cred, curthread);
	if (error != 0)
		return (error);

	if (cnp->cn_namelen == 1 && cnp->cn_nameptr[0] == '.') {
		vref(dvp);
		*ap->a_vpp = dvp;
		return (0);
	}
	if ((cnp->cn_flags & ISDOTDOT) != 0) {
		aprocfs_parent(&VTOAPN(dvp)->an_key, &key);
		return (vn_vget_ino_gen(dvp, aprocfs_vget_cb, &key,
		    cnp->cn_lkflags, ap->a_vpp));
	}
	dkey = VTOAPN(dvp)->an_key;
	if (!aprocfs_lookup_unlocked(dkey.ak_type)) {
		error = aprocfs_child(curthread, &dkey, cnp->cn_nameptr,
		    cnp->cn_namelen, &key, NULL);
	} else {
		/*
		 * Look the entry up with the directory unlocked.  A vnode of
		 * the descriptor is locked before the directory, as
		 * vn_vget_ino_gen() does.
		 */
		fvp = NULL;
		locked = VOP_ISLOCKED(dvp);
		vhold(dvp);
		VOP_UNLOCK(dvp);
		error = aprocfs_child(curthread, &dkey, cnp->cn_nameptr,
		    cnp->cn_namelen, &key, follow ? &fvp : NULL);
		if (fvp != NULL)
			vn_lock(fvp, cnp->cn_lkflags | LK_RETRY);
		vn_lock(dvp, locked | LK_RETRY);
		vdrop(dvp);
		if (error == 0 && VN_IS_DOOMED(dvp))
			error = ENOENT;
		if (fvp != NULL) {
			if (error != 0) {
				vput(fvp);
				return (error);
			}
			*ap->a_vpp = fvp;
			return (0);
		}
	}
	if (error != 0)
		return (error);
	return (aprocfs_vget(dvp->v_mount, &key, cnp->cn_lkflags, ap->a_vpp));
}

static int
aprocfs_getattr(struct vop_getattr_args *ap)
{
	const struct aprocfs_key *key;
	struct vnode *vp;
	struct vattr *vap;
	struct timeval bt, tv;
	struct thread *td;
	struct proc *p;
	int error;

	vp = ap->a_vp;
	vap = ap->a_vap;
	key = &VTOAPN(vp)->an_key;
	td = curthread;

	vattr_null(vap);
	vap->va_type = vp->v_type;
	vap->va_nlink = vp->v_type == VDIR ? 2 : 1;
	vap->va_uid = 0;
	vap->va_gid = 0;
	vap->va_fsid = vp->v_mount->mnt_stat.f_fsid.val[0];
	vap->va_fileid = aprocfs_fileid(key);
	vap->va_size = 0;
	/* Linux sysfs gives the page size. */
	vap->va_blocksize = APROCFS_ASYSFS(key) ? PAGE_SIZE : APROCFS_BLKSIZE;
	vap->va_bytes = 0;
	vap->va_gen = 0;
	vap->va_flags = 0;
	vap->va_rdev = NODEV;
	vap->va_filerev = 0;
	switch (vp->v_type) {
	case VDIR:
		vap->va_mode = key->ak_type == APROCFS_FDDIR ? 0500 : 0555;
		break;
	case VLNK:
		vap->va_mode = 0777;
		break;
	default:
		/* The kpage files show physical memory: root only. */
		vap->va_mode = key->ak_type == APROCFS_KPAGECOUNT ||
		    key->ak_type == APROCFS_KPAGEFLAGS ? 0400 : 0444;
		break;
	}
	getboottime(&bt);
	TIMEVAL_TO_TIMESPEC(&bt, &vap->va_mtime);

	if (key->ak_pid != 0) {
		error = aprocfs_getproc(td, key, 0, &p);
		if (error != 0)
			return (error);
		/* As Linux: a set-id process belongs to root. */
		if ((p->p_flag & P_SUGID) == 0) {
			vap->va_uid = p->p_ucred->cr_uid;
			vap->va_gid = p->p_ucred->cr_gid;
		}
		tv = p->p_stats->p_start;
		timevaladd(&tv, &bt);
		TIMEVAL_TO_TIMESPEC(&tv, &vap->va_mtime);
		PROC_UNLOCK(p);
		/*
		 * The mode of fd/<n> does not show the open mode: that needs
		 * the descriptor table lock, which is not taken under a vnode
		 * lock.
		 */
		if (key->ak_type == APROCFS_FD)
			vap->va_mode = S_IRWXU;
	}
	vap->va_atime = vap->va_ctime = vap->va_birthtime = vap->va_mtime;
	return (0);
}

/* vop_stdstat() makes st_blksize at least a page, which asysfs keeps. */
static int
aprocfs_stat(struct vop_stat_args *ap)
{
	int error;

	error = VOP_STAT_APV(&default_vnodeops, ap);
	if (error == 0 && !APROCFS_ASYSFS(&VTOAPN(ap->a_vp)->an_key))
		ap->a_sb->st_blksize = APROCFS_BLKSIZE;
	return (error);
}

static int
aprocfs_access(struct vop_access_args *ap)
{
	struct vattr va;
	int error;

	error = VOP_GETATTR(ap->a_vp, &va, ap->a_cred);
	if (error != 0)
		return (error);
	return (vaccess(ap->a_vp->v_type, va.va_mode, va.va_uid, va.va_gid,
	    ap->a_accmode, ap->a_cred));
}

static int
aprocfs_open(struct vop_open_args *ap)
{
	const struct aprocfs_key *key;
	struct vnode *vp;
	struct thread *td;
	struct proc *p;
	int error;

	vp = ap->a_vp;
	key = &VTOAPN(vp)->an_key;
	td = curthread;
	if (key->ak_pid != 0) {
		error = aprocfs_getproc(td, key, aprocfs_check(key->ak_type),
		    &p);
		if (error != 0)
			return (error);
		PROC_UNLOCK(p);
	}

	/*
	 * A descriptor with no path: open(2) duplicates it, as fdescfs(5)
	 * does.  There is no way to reach the file of another process.
	 */
	if (vp->v_type == VCHR) {
		if (key->ak_pid != td->td_proc->p_pid)
			return (EOPNOTSUPP);
		td->td_dupfd = key->ak_fd;
		return (ENODEV);
	}
	if ((ap->a_mode & FWRITE) != 0)
		return (EACCES);
	if (key->ak_type == APROCFS_KPAGECOUNT ||
	    key->ak_type == APROCFS_KPAGEFLAGS)
		return (aprocfs_kpage_open(vp->v_mount));
	return (0);
}

/*
 * Give the text of a node to the reader, without the part before the offset
 * of the read.
 */
static int
aprocfs_read_drain(void *arg, const char *data, int len)
{
	struct aprocfs_readctx *rc;
	int error;

	rc = arg;
	if (rc->rc_skip > 0) {
		len = MIN(len, rc->rc_skip);
		rc->rc_skip -= len;
		return (len);
	}
	if (rc->rc_uio->uio_resid == 0)
		return (-ENOBUFS);
	len = MIN(len, rc->rc_uio->uio_resid);
	error = uiomove(__DECONST(char *, data), len, rc->rc_uio);
	return (error != 0 ? -error : len);
}

static int
aprocfs_read(struct vop_read_args *ap)
{
	struct aprocfs_key key;
	struct aprocfs_readctx rc;
	struct vnode *vp;
	struct uio *uio;
	struct sbuf *sb;
	int error, locked;

	vp = ap->a_vp;
	uio = ap->a_uio;
	if (vp->v_type == VDIR)
		return (EISDIR);
	if (vp->v_type != VREG)
		return (EINVAL);
	if (uio->uio_offset < 0)
		return (EINVAL);
	if (uio->uio_resid == 0)
		return (0);
	if (aprocfs_isbin(VTOAPN(vp)->an_key.ak_type))
		return (aprocfs_read_bin(vp, uio, ap->a_cred));
	if (VTOAPN(vp)->an_key.ak_type == APROCFS_MAPS)
		return (aprocfs_read_maps(vp, uio, ap->a_cred));
	key = VTOAPN(vp)->an_key;
	rc.rc_uio = uio;
	rc.rc_skip = uio->uio_offset;

	locked = VOP_ISLOCKED(vp);
	vhold(vp);
	VOP_UNLOCK(vp);
	sb = sbuf_new(NULL, NULL, PAGE_SIZE, SBUF_FIXEDLEN);
	sbuf_set_drain(sb, aprocfs_read_drain, &rc);
	error = aprocfs_fill(curthread, &key, sb);
	if (error == 0)
		error = sbuf_finish(sb);
	else if (sbuf_error(sb) != 0)
		error = sbuf_error(sb);
	if (uio->uio_resid == 0)
		error = 0;	/* The reader has all that it asked for. */
	sbuf_delete(sb);
	vn_lock(vp, locked | LK_RETRY);
	vdrop(vp);
	return (error);
}

/*
 * Read a binary node one chunk at a time.  The node fills a chunk with its
 * locks held and drops them before the copy: a process that reads its own
 * pagemap can fault on its own map in uiomove().  The offset is compared
 * with the end of the node, never added to the residual count, so a large
 * offset cannot overflow.  The count is short only at the end of the node.
 */
static int
aprocfs_read_bin(struct vnode *vp, struct uio *uio, struct ucred *cred)
{
	struct aprocfs_bin ab;
	struct aprocfs_key key;
	uint64_t *buf;
	uint64_t first;
	size_t len, off;
	u_int n;
	int error, locked;

	key = VTOAPN(vp)->an_key;
	memset(&ab, 0, sizeof(ab));
	ab.ab_key = &key;
	ab.ab_cred = cred;
	/* The mount data is freed at unmount: read it under the vnode lock. */
	ab.ab_mntflags = VFSTOAPM(vp->v_mount)->am_flags;

	locked = VOP_ISLOCKED(vp);
	vhold(vp);
	VOP_UNLOCK(vp);
	buf = malloc(APROCFS_BINCHUNK * sizeof(*buf), M_APROCFS, M_WAITOK);
	error = aprocfs_bin_start(curthread, &ab);
	if (error == 0) {
		while (uio->uio_resid > 0) {
			first = (uint64_t)uio->uio_offset / sizeof(*buf);
			if (first >= ab.ab_nent)
				break;
			n = MIN(ab.ab_nent - first, APROCFS_BINCHUNK);
			error = aprocfs_bin_fill(&ab, first, n, buf);
			if (error != 0)
				break;
			off = (uint64_t)uio->uio_offset % sizeof(*buf);
			len = MIN(n * sizeof(*buf) - off,
			    (size_t)uio->uio_resid);
			error = uiomove((char *)buf + off, (int)len, uio);
			if (error != 0)
				break;
		}
		aprocfs_bin_end(curthread, &ab);
	}
	free(buf, M_APROCFS);
	vn_lock(vp, locked | LK_RETRY);
	vdrop(vp);
	return (error);
}

static void
aprocfs_mapspos_free(struct aprocfs_mapspos *pos)
{

	if (pos == NULL)
		return;
	sbuf_delete(pos->mp_line);
	crfree(pos->mp_cred);
	free(pos, M_APROCFS);
}

/*
 * Read maps.  A read at the offset where the last read stopped, with the same
 * credential, continues at the address where that read stopped.  Other reads
 * get the text at their offset.  The vnode keeps the place of the last read
 * only, for all open files.
 */
static int
aprocfs_read_maps(struct vnode *vp, struct uio *uio, struct ucred *cred)
{
	struct aprocfs_key key;
	struct aprocfs_mapspos *old, *pos;
	struct aprocfs_node *an;
	int error, locked;

	an = VTOAPN(vp);
	key = an->an_key;
	VI_LOCK(vp);
	pos = an->an_mapspos;
	if (pos != NULL && uio->uio_offset != 0 &&
	    pos->mp_off == uio->uio_offset && pos->mp_cred == cred)
		an->an_mapspos = NULL;
	else
		pos = NULL;
	VI_UNLOCK(vp);

	locked = VOP_ISLOCKED(vp);
	vhold(vp);
	VOP_UNLOCK(vp);
	if (pos == NULL) {
		pos = malloc(sizeof(*pos), M_APROCFS, M_WAITOK | M_ZERO);
		pos->mp_cred = crhold(cred);
		pos->mp_line = sbuf_new_auto();
		pos->mp_skip = uio->uio_offset;
	}
	error = aprocfs_maps(curthread, &key, pos, uio);
	pos->mp_off = uio->uio_offset;
	vn_lock(vp, locked | LK_RETRY);
	/* A read that did not reach its offset has no place. */
	if (pos->mp_skip == 0 && !VN_IS_DOOMED(vp)) {
		VI_LOCK(vp);
		old = an->an_mapspos;
		an->an_mapspos = pos;
		VI_UNLOCK(vp);
		pos = old;
	}
	aprocfs_mapspos_free(pos);
	vdrop(vp);
	return (error);
}

static int
aprocfs_readlink(struct vop_readlink_args *ap)
{
	struct aprocfs_key key;
	struct vnode *vp;
	struct sbuf *sb;
	int error, locked;

	vp = ap->a_vp;
	key = VTOAPN(vp)->an_key;
	locked = VOP_ISLOCKED(vp);
	vhold(vp);
	VOP_UNLOCK(vp);
	sb = sbuf_new_auto();
	error = aprocfs_link(curthread, &key, sb);
	if (sbuf_finish(sb) != 0 && error == 0)
		error = ENAMETOOLONG;
	if (error == 0)
		error = uiomove(sbuf_data(sb), (int)sbuf_len(sb), ap->a_uio);
	sbuf_delete(sb);
	vn_lock(vp, locked | LK_RETRY);
	vdrop(vp);
	return (error);
}

/*
 * Add one entry to the window of a readdir call.  The buffer was sized
 * before any lock was taken, so this does not sleep.  Returns false when
 * the window is full.
 */
static bool
aprocfs_dirent(struct aprocfs_dirctx *dc, const char *name, uint8_t type,
    ino_t fileid)
{
	struct dirent d;

	if (dc->dc_count >= dc->dc_max)
		return (false);
	if (dc->dc_idx++ < dc->dc_first)
		return (true);
	memset(&d, 0, APROCFS_DIRENTSZ);
	d.d_fileno = fileid;
	d.d_off = dc->dc_idx * APROCFS_DIRENTSZ;
	d.d_reclen = APROCFS_DIRENTSZ;
	d.d_type = type;
	d.d_namlen = strlcpy(d.d_name, name, APROCFS_NAMELEN + 1);
	sbuf_bcat(dc->dc_sb, &d, APROCFS_DIRENTSZ);
	dc->dc_count++;
	return (true);
}

static int
aprocfs_fd_cb(struct proc *p, int fd, struct file *fp __unused, void *arg)
{
	struct aprocfs_dirctx *dc;
	struct aprocfs_key key;
	char name[APROCFS_NAMELEN];

	dc = arg;
	memset(&key, 0, sizeof(key));
	key.ak_type = dc->dc_key->ak_type == APROCFS_FDDIR ? APROCFS_FD :
	    APROCFS_FDINFO;
	key.ak_pid = p->p_pid;
	key.ak_tid = dc->dc_key->ak_tid;
	key.ak_fd = fd;
	snprintf(name, sizeof(name), "%d", fd);
	return (aprocfs_dirent(dc, name, key.ak_type == APROCFS_FD ? DT_LNK :
	    DT_REG, aprocfs_fileid(&key)) ? 0 : ENOSPC);
}

/* One device, as the walk of its directory names it. */
static bool
aprocfs_dev_cb(void *arg, const char *name, const struct aprocfs_key *key)
{

	return (aprocfs_dirent(arg, name, DT_DIR, aprocfs_fileid(key)));
}

/* One interface: a link in class/net, a directory in devices/virtual/net. */
static int
aprocfs_if_cb(if_t ifp, void *arg)
{
	struct aprocfs_dirctx *dc;
	struct aprocfs_key key;
	bool link;

	dc = arg;
	link = dc->dc_key->ak_type == ASYSFS_CLASSNET;
	memset(&key, 0, sizeof(key));
	key.ak_type = link ? ASYSFS_NETLINK : ASYSFS_NETDEV;
	key.ak_id = if_getindex(ifp);
	return (aprocfs_dirent(dc, if_name(ifp), link ? DT_LNK : DT_DIR,
	    aprocfs_fileid(&key)) ? 0 : ENOSPC);
}

static int
aprocfs_readdir_fill(struct thread *td, const struct aprocfs_key *key,
    struct aprocfs_dirctx *dc)
{
	const struct aprocfs_ent *ae;
	struct aprocfs_key ckey, pkey;
	struct epoch_tracker et;
	char name[APROCFS_NAMELEN];
	struct thread *td2;
	struct proc *p;
	int error;

	aprocfs_parent(key, &pkey);
	if (!aprocfs_dirent(dc, ".", DT_DIR, aprocfs_fileid(key)) ||
	    !aprocfs_dirent(dc, "..", DT_DIR, aprocfs_fileid(&pkey)))
		return (0);
	for (ae = aprocfs_ents(key); ae != NULL && ae->ae_name != NULL; ae++) {
		if (ae->ae_type == APROCFS_TASKDIR && key->ak_tid != 0)
			continue;
		memset(&ckey, 0, sizeof(ckey));
		ckey.ak_type = ae->ae_type;
		ckey.ak_pid = key->ak_pid;
		ckey.ak_tid = key->ak_tid;
		ckey.ak_id = key->ak_id;
		if (!aprocfs_dirent(dc, ae->ae_name,
		    IFTODT(VTTOIF(aprocfs_vtype(&ckey))),
		    aprocfs_fileid(&ckey)))
			return (0);
	}

	memset(&ckey, 0, sizeof(ckey));
	switch (key->ak_type) {
	case APROCFS_ROOT:
		ckey.ak_type = APROCFS_PROC;
		sx_slock(&allproc_lock);
		FOREACH_PROC_IN_SYSTEM(p) {
			PROC_LOCK(p);
			if (p->p_state == PRS_NEW || p->p_pid == 0 ||
			    p_cansee(td, p) != 0) {
				PROC_UNLOCK(p);
				continue;
			}
			ckey.ak_pid = p->p_pid;
			PROC_UNLOCK(p);
			snprintf(name, sizeof(name), "%d", ckey.ak_pid);
			if (!aprocfs_dirent(dc, name, DT_DIR,
			    aprocfs_fileid(&ckey)))
				break;
		}
		sx_sunlock(&allproc_lock);
		return (0);
	case APROCFS_TASKDIR:
		error = aprocfs_getproc(td, key, 0, &p);
		if (error != 0)
			return (error);
		ckey.ak_type = APROCFS_TASK;
		ckey.ak_pid = key->ak_pid;
		FOREACH_THREAD_IN_PROC(p, td2) {
			ckey.ak_tid = td2->td_tid;
			snprintf(name, sizeof(name), "%d", ckey.ak_tid);
			if (!aprocfs_dirent(dc, name, DT_DIR,
			    aprocfs_fileid(&ckey)))
				break;
		}
		PROC_UNLOCK(p);
		return (0);
	case APROCFS_FDDIR:
	case APROCFS_FDINFODIR:
		error = aprocfs_getproc(td, key, PGET_CANDEBUG, &p);
		if (error != 0)
			return (error);
		if ((p->p_flag & P_WEXIT) != 0) {
			PROC_UNLOCK(p);
			return (0);
		}
		_PHOLD(p);
		PROC_UNLOCK(p);
		error = fget_remote_foreach(td, p, aprocfs_fd_cb, dc);
		PRELE(p);
		/* ENOSPC: the window is full.  ENOENT: no descriptor table. */
		return (error == ENOSPC || error == ENOENT ? 0 : error);
	case ASYSFS_CLASSNET:
	case ASYSFS_VIRTNET:
		/* The dirent buffer is ready, so nothing sleeps here. */
		CURVNET_SET(TD_TO_VNET(td));
		NET_EPOCH_ENTER(et);
		(void)if_foreach(aprocfs_if_cb, dc);
		NET_EPOCH_EXIT(et);
		CURVNET_RESTORE();
		return (0);
	case ASYSFS_PCIDEVS:
	case ASYSFS_USBDEVS:
	case ASYSFS_POWER:
	case ASYSFS_THERMAL:
		return (aprocfs_devwalk(td, key, aprocfs_dev_cb, dc));
	default:
		return (0);
	}
}

static int
aprocfs_readdir(struct vop_readdir_args *ap)
{
	struct aprocfs_dirctx dc;
	struct aprocfs_key key;
	struct vnode *vp;
	struct uio *uio;
	int error, locked;

	vp = ap->a_vp;
	uio = ap->a_uio;
	if (vp->v_type != VDIR)
		return (ENOTDIR);
	/* aprocfs cannot be exported, so nothing asks for cookies. */
	if (ap->a_ncookies != NULL)
		return (EOPNOTSUPP);
	if (uio->uio_offset < 0 || uio->uio_offset % APROCFS_DIRENTSZ != 0)
		return (EINVAL);
	if (uio->uio_resid < APROCFS_DIRENTSZ)
		return (EINVAL);
	key = VTOAPN(vp)->an_key;

	dc.dc_key = &key;
	dc.dc_idx = 0;
	dc.dc_first = uio->uio_offset / APROCFS_DIRENTSZ;
	dc.dc_count = 0;
	dc.dc_max = MIN(uio->uio_resid / APROCFS_DIRENTSZ, APROCFS_DIRMAX);
	/* One byte more for the NUL that ends an sbuf. */
	dc.dc_sb = sbuf_new(NULL, NULL, dc.dc_max * APROCFS_DIRENTSZ + 1,
	    SBUF_FIXEDLEN);

	locked = VOP_ISLOCKED(vp);
	vhold(vp);
	VOP_UNLOCK(vp);
	error = aprocfs_readdir_fill(curthread, &key, &dc);
	if (error == 0)
		error = sbuf_finish(dc.dc_sb);
	if (error == 0 && sbuf_len(dc.dc_sb) > 0)
		error = uiomove(sbuf_data(dc.dc_sb), (int)sbuf_len(dc.dc_sb),
		    uio);
	if (ap->a_eofflag != NULL)
		*ap->a_eofflag = error == 0 && dc.dc_count < dc.dc_max;
	sbuf_delete(dc.dc_sb);
	vn_lock(vp, locked | LK_RETRY);
	vdrop(vp);
	return (error);
}

static int
aprocfs_pathconf(struct vop_pathconf_args *ap)
{

	switch (ap->a_name) {
	case _PC_NAME_MAX:
		*ap->a_retval = APROCFS_NAMELEN;
		return (0);
	case _PC_LINK_MAX:
		*ap->a_retval = 2;
		return (0);
	default:
		return (vop_stdpathconf(ap));
	}
}

/* Drop a vnode as soon as nobody uses it. */
static int
aprocfs_inactive(struct vop_inactive_args *ap)
{

	vrecycle(ap->a_vp);
	return (0);
}

static int
aprocfs_reclaim(struct vop_reclaim_args *ap)
{
	struct vnode *vp;

	vp = ap->a_vp;
	vfs_hash_remove(vp);
	aprocfs_mapspos_free(VTOAPN(vp)->an_mapspos);
	free(vp->v_data, M_APROCFS);
	vp->v_data = NULL;
	return (0);
}
