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
 * aprocfs and asysfs: a /proc and a /sys in the layout that Linux programs
 * read, for the Android jail.  See aprocfs(4) and asysfs(4).
 */

#include <sys/param.h>
#include <sys/systm.h>
#include <sys/jail.h>
#include <sys/kernel.h>
#include <sys/lock.h>
#include <sys/malloc.h>
#include <sys/module.h>
#include <sys/mount.h>
#include <sys/mutex.h>
#include <sys/proc.h>
#include <sys/vnode.h>

#include <fs/aprocfs/aprocfs.h>

MALLOC_DEFINE(M_APROCFS, "aprocfs", "aprocfs nodes and buffers");

static vfs_mount_t	aprocfs_mount;
static vfs_root_t	aprocfs_root;
static vfs_statfs_t	aprocfs_statfs;
static vfs_unmount_t	aprocfs_unmount;

static struct vfsops	asysfs_vfsops;

static const char *aprocfs_opts[] = {
	"from",
	"pagemap",
	NULL
};

static const char *asysfs_opts[] = {
	"from",
	NULL
};

static int
aprocfs_mount(struct mount *mp)
{
	struct aprocfs_mount *amp;
	const char *from;
	int error;
	bool pagemap;

	if ((mp->mnt_flag & (MNT_UPDATE | MNT_ROOTFS)) != 0)
		return (EOPNOTSUPP);
	if (vfs_filteropt(mp->mnt_optnew, mp->mnt_op == &asysfs_vfsops ?
	    asysfs_opts : aprocfs_opts) != 0)
		return (EINVAL);
	/* Frame numbers show physical memory; a jail cannot ask for them. */
	pagemap = vfs_flagopt(mp->mnt_optnew, "pagemap", NULL, 0) != 0;
	if (pagemap && jailed(curthread->td_ucred))
		return (EPERM);
	amp = malloc(sizeof(*amp), M_APROCFS, M_WAITOK | M_ZERO);
	if (pagemap)
		amp->am_flags |= APROCFS_MNT_PAGEMAP;
	mp->mnt_data = amp;
	MNT_ILOCK(mp);
	mp->mnt_kern_flag |= MNTK_LOOKUP_SHARED | MNTK_EXTENDED_SHARED;
	MNT_IUNLOCK(mp);
	vfs_getnewfsid(mp);
	from = vfs_getopts(mp->mnt_optnew, "from", &error);
	vfs_mountedfrom(mp, error == 0 && from[0] != '\0' ? from :
	    mp->mnt_vfc->vfc_name);
	return (0);
}

static int
aprocfs_unmount(struct mount *mp, int mntflags)
{
	int error;

	error = vflush(mp, 0, (mntflags & MNT_FORCE) != 0 ? FORCECLOSE : 0,
	    curthread);
	if (error != 0)
		return (error);
	free(mp->mnt_data, M_APROCFS);
	mp->mnt_data = NULL;
	return (0);
}

static int
aprocfs_root(struct mount *mp, int flags, struct vnode **vpp)
{
	struct aprocfs_key key;

	memset(&key, 0, sizeof(key));
	key.ak_type = mp->mnt_op == &asysfs_vfsops ? ASYSFS_ROOT : APROCFS_ROOT;
	return (aprocfs_vget(mp, &key, flags, vpp));
}

static int
aprocfs_statfs(struct mount *mp, struct statfs *sbp)
{

	sbp->f_bsize = PAGE_SIZE;
	sbp->f_iosize = PAGE_SIZE;
	sbp->f_blocks = 0;
	sbp->f_bfree = 0;
	sbp->f_bavail = 0;
	sbp->f_files = 0;
	sbp->f_ffree = 0;
	return (0);
}

static struct vfsops aprocfs_vfsops = {
	.vfs_mount =		aprocfs_mount,
	.vfs_root =		aprocfs_root,
	.vfs_statfs =		aprocfs_statfs,
	.vfs_unmount =		aprocfs_unmount,
};

/* asysfs shares everything but its root. */
static struct vfsops asysfs_vfsops = {
	.vfs_mount =		aprocfs_mount,
	.vfs_root =		aprocfs_root,
	.vfs_statfs =		aprocfs_statfs,
	.vfs_unmount =		aprocfs_unmount,
};

static struct vfsconf aprocfs_vfsconf = {
	.vfc_version =	VFS_VERSION,
	.vfc_name =	"aprocfs",
	.vfc_vfsops =	&aprocfs_vfsops,
	.vfc_typenum =	-1,
	.vfc_flags =	VFCF_SYNTHETIC | VFCF_JAIL,
};

static struct vfsconf asysfs_vfsconf = {
	.vfc_version =	VFS_VERSION,
	.vfc_name =	"asysfs",
	.vfc_vfsops =	&asysfs_vfsops,
	.vfc_typenum =	-1,
	.vfc_flags =	VFCF_SYNTHETIC | VFCF_JAIL,
};

/*
 * The linker unloads the modules of a file one at a time and stops at the
 * first one that refuses, so a busy aprocfs alone would still lose asysfs.
 * Keep both while either one is mounted.
 */
static int
aprocfs_modevent(module_t mod, int type, void *data)
{

	if (type == MOD_UNLOAD && (aprocfs_vfsconf.vfc_refcount != 0 ||
	    asysfs_vfsconf.vfc_refcount != 0))
		return (EBUSY);
	return (vfs_modevent(mod, type, data));
}

static moduledata_t aprocfs_mod = {
	"aprocfs",
	aprocfs_modevent,
	&aprocfs_vfsconf
};
DECLARE_MODULE(aprocfs, aprocfs_mod, SI_SUB_VFS, SI_ORDER_MIDDLE);
MODULE_VERSION(aprocfs, 1);

static moduledata_t asysfs_mod = {
	"asysfs",
	aprocfs_modevent,
	&asysfs_vfsconf
};
DECLARE_MODULE(asysfs, asysfs_mod, SI_SUB_VFS, SI_ORDER_MIDDLE);
/* Version 1 was a pseudofs(9) module of its own. */
MODULE_VERSION(asysfs, 2);
MODULE_DEPEND(asysfs, pci, 1, 1, 1);
MODULE_DEPEND(asysfs, usb, 1, 1, 1);
