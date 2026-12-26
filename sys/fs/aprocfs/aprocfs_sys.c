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
 * The system files of aprocfs: uptime, stat, meminfo, vmstat, filesystems,
 * modules, partitions and the kernel names of sys/kernel.
 */

#include <sys/param.h>
#include <sys/systm.h>
#include <sys/dirent.h>
#include <sys/fcntl.h>
#include <sys/kernel.h>
#include <sys/linker.h>
#include <sys/lock.h>
#include <sys/malloc.h>
#include <sys/mount.h>
#include <sys/mutex.h>
#include <sys/pcpu.h>
#include <sys/proc.h>
#include <sys/resource.h>
#include <sys/sbuf.h>
#include <sys/smp.h>
#include <sys/stat.h>
#include <sys/sx.h>
#include <sys/syscallsubr.h>
#include <sys/sysctl.h>
#include <sys/vmmeter.h>

#include <vm/vm.h>
#include <vm/vm_object.h>
#include <vm/swap_pager.h>

#include <fs/aprocfs/aprocfs.h>

/* Kilobytes in a number of pages. */
#define	APROCFS_KB(pages)	((uintmax_t)(pages) * (PAGE_SIZE / 1024))
/* Statclock ticks in the clock ticks of bionic-freebsd. */
#define	APROCFS_CPTICKS(t)	((uintmax_t)(t) * APROCFS_CLK_TCK / stathz)

/* A loaded file of the linker, for modules. */
struct aprocfs_kld {
	char		 kl_name[MAXNAMLEN + 1];
	size_t		 kl_size;
	int		 kl_id;
	int		 kl_ndeps;
	int		*kl_deps;
};

struct aprocfs_kldctx {
	struct aprocfs_kld	*kc_klds;
	int			 kc_max;
	int			 kc_n;
};

static void	aprocfs_cpuline(struct sbuf *sb, const char *name,
		    const long *cp);
static int	aprocfs_do_kstring(struct thread *td, const char *name,
		    struct sbuf *sb);
static int	aprocfs_do_meminfo(struct thread *td, struct sbuf *sb);
static void	aprocfs_do_modules(struct sbuf *sb);
static int	aprocfs_do_partitions(struct thread *td, struct sbuf *sb);
static int	aprocfs_do_sysstat(struct thread *td, struct sbuf *sb);
static int	aprocfs_kld_cb(linker_file_t lf, void *arg);
static int	aprocfs_kld_count(linker_file_t lf, void *arg);
static void	aprocfs_uuid(struct sbuf *sb, const uint8_t *u);

/* Linux makes the boot id once for each boot; aprocfs makes it at load. */
static uint8_t	aprocfs_bootid[16];

static void
aprocfs_bootid_init(void *arg __unused)
{

	arc4random_buf(aprocfs_bootid, sizeof(aprocfs_bootid));
}
SYSINIT(aprocfs_bootid, SI_SUB_VFS, SI_ORDER_ANY, aprocfs_bootid_init, NULL);

int
aprocfs_sysfill(struct thread *td, const struct aprocfs_key *key,
    struct sbuf *sb)
{
	struct timeval up;
	struct vfsconf *vfsp;
	uint64_t idle;
	uint8_t u[16];
	size_t len;
	int error, i, maxthread;

	switch (key->ak_type) {
	case APROCFS_UPTIME:
		getmicrouptime(&up);
		idle = 0;
		CPU_FOREACH(i)
			idle += pcpu_find(i)->pc_cp_time[CP_IDLE];
		sbuf_printf(sb, "%jd.%02ld %ju.%02ju\n", (intmax_t)up.tv_sec,
		    up.tv_usec / 10000, (uintmax_t)(idle / stathz),
		    (uintmax_t)(idle % stathz * 100 / stathz));
		return (0);
	case APROCFS_SYSSTAT:
		return (aprocfs_do_sysstat(td, sb));
	case APROCFS_MEMINFO:
		return (aprocfs_do_meminfo(td, sb));
	case APROCFS_VMSTAT:
		/* pgpgin and pgpgout count kB, pswpin and pswpout pages. */
		sbuf_printf(sb, "nr_free_pages %u\npgpgin %ju\npgpgout %ju\n"
		    "pswpin %ju\npswpout %ju\npgfault %ju\n", vm_free_count(),
		    APROCFS_KB(VM_CNT_FETCH(v_vnodepgsin)),
		    APROCFS_KB(VM_CNT_FETCH(v_vnodepgsout)),
		    (uintmax_t)VM_CNT_FETCH(v_swappgsin),
		    (uintmax_t)VM_CNT_FETCH(v_swappgsout),
		    (uintmax_t)VM_CNT_FETCH(v_vm_faults));
		return (0);
	case APROCFS_FILESYSTEMS:
		/*
		 * Linux marks a file system that needs no device "nodev".  A
		 * file system that a jail can mount needs none.
		 */
		vfsconf_slock();
		TAILQ_FOREACH(vfsp, &vfsconf, vfc_list)
			sbuf_printf(sb, "%s\t%s\n", (vfsp->vfc_flags &
			    (VFCF_SYNTHETIC | VFCF_NETWORK | VFCF_LOOPBACK |
			    VFCF_JAIL)) != 0 ? "nodev" : "", vfsp->vfc_name);
		vfsconf_sunlock();
		return (0);
	case APROCFS_MODULES:
		aprocfs_do_modules(sb);
		return (0);
	case APROCFS_PARTITIONS:
		return (aprocfs_do_partitions(td, sb));
	case APROCFS_HOSTNAME:
		return (aprocfs_do_kstring(td, "kern.hostname", sb));
	case APROCFS_DOMAINNAME:
		return (aprocfs_do_kstring(td, "kern.domainname", sb));
	case APROCFS_OSRELEASE:
		return (aprocfs_do_kstring(td, "kern.osrelease", sb));
	case APROCFS_OSTYPE:
		return (aprocfs_do_kstring(td, "kern.ostype", sb));
	case APROCFS_KVERSION:
		return (aprocfs_do_kstring(td, "kern.version", sb));
	case APROCFS_THREADSMAX:
		len = sizeof(maxthread);
		error = kernel_sysctlbyname(td, "kern.maxthread", &maxthread,
		    &len, NULL, 0, NULL, 0);
		if (error != 0)
			return (error);
		sbuf_printf(sb, "%d\n", maxthread);
		return (0);
	case APROCFS_BOOTID:
		aprocfs_uuid(sb, aprocfs_bootid);
		return (0);
	case APROCFS_UUID:
		arc4random_buf(u, sizeof(u));
		aprocfs_uuid(sb, u);
		return (0);
	/* Linux gives these two fixed values since its random rework. */
	case APROCFS_ENTROPY:
	case APROCFS_POOLSIZE:
		sbuf_cat(sb, "256\n");
		return (0);
	default:
		return (EINVAL);
	}
}

/* One cpu line of stat: the ten Linux counters, five of them FreeBSD's. */
static void
aprocfs_cpuline(struct sbuf *sb, const char *name, const long *cp)
{

	sbuf_printf(sb, "%s %ju %ju %ju %ju 0 %ju 0 0 0 0\n", name,
	    APROCFS_CPTICKS(cp[CP_USER]), APROCFS_CPTICKS(cp[CP_NICE]),
	    APROCFS_CPTICKS(cp[CP_SYS]), APROCFS_CPTICKS(cp[CP_IDLE]),
	    APROCFS_CPTICKS(cp[CP_INTR]));
}

static int
aprocfs_do_sysstat(struct thread *td, struct sbuf *sb)
{
	struct vmtotal total;
	struct timeval bt;
	long cp[CPUSTATES];
	char name[16];
	size_t len;
	int error, i;

	len = sizeof(total);
	error = kernel_sysctlbyname(td, "vm.vmtotal", &total, &len, NULL, 0,
	    NULL, 0);
	if (error != 0)
		return (error);
	read_cpu_time(cp);
	aprocfs_cpuline(sb, "cpu ", cp);
	CPU_FOREACH(i) {
		snprintf(name, sizeof(name), "cpu%d", i);
		aprocfs_cpuline(sb, name, pcpu_find(i)->pc_cp_time);
	}
	getboottime(&bt);
	sbuf_printf(sb, "intr %ju\nctxt %ju\nbtime %jd\nprocesses %ju\n"
	    "procs_running %d\nprocs_blocked %d\n",
	    (uintmax_t)VM_CNT_FETCH(v_intr), (uintmax_t)VM_CNT_FETCH(v_swtch),
	    (intmax_t)bt.tv_sec, (uintmax_t)(VM_CNT_FETCH(v_forks) +
	    VM_CNT_FETCH(v_vforks) + VM_CNT_FETCH(v_rforks)), total.t_rq,
	    total.t_dw);
	return (0);
}

/*
 * The keys that FreeBSD can give, in the Linux order.  Cached counts the
 * resident pages of files and of shared memory, as Linux does; the walk of
 * the object list is the one of vmtotal().
 */
static int
aprocfs_do_meminfo(struct thread *td, struct sbuf *sb)
{
	vm_object_t obj;
	uint64_t files, shmem;
	long bufspace;
	size_t len;
	u_int active, free, inactive, laundry;
	int error, swtotal, swused;

	len = sizeof(active);
	error = kernel_sysctlbyname(td, "vm.stats.vm.v_active_count",
	    &active, &len, NULL, 0, NULL, 0);
	if (error == 0)
		error = kernel_sysctlbyname(td, "vm.stats.vm.v_inactive_count",
		    &inactive, &len, NULL, 0, NULL, 0);
	if (error == 0)
		error = kernel_sysctlbyname(td, "vm.stats.vm.v_laundry_count",
		    &laundry, &len, NULL, 0, NULL, 0);
	len = sizeof(bufspace);
	if (error == 0)
		error = kernel_sysctlbyname(td, "vfs.bufspace", &bufspace,
		    &len, NULL, 0, NULL, 0);
	if (error != 0)
		return (error);
	free = vm_free_count();
	swap_pager_status(&swtotal, &swused);
	files = shmem = 0;
	mtx_lock(&vm_object_list_mtx);
	TAILQ_FOREACH(obj, &vm_object_list, object_list) {
		if ((obj->flags & OBJ_FICTITIOUS) != 0)
			continue;
		if (obj->type == OBJT_VNODE)
			files += obj->resident_page_count;
		else if ((obj->flags & (OBJ_ANON | OBJ_SWAP)) == OBJ_SWAP)
			shmem += obj->resident_page_count;
	}
	mtx_unlock(&vm_object_list_mtx);
	sbuf_printf(sb, "%-16s%8ju kB\n", "MemTotal:",
	    APROCFS_KB(vm_cnt.v_page_count));
	sbuf_printf(sb, "%-16s%8ju kB\n", "MemFree:", APROCFS_KB(free));
	sbuf_printf(sb, "%-16s%8ju kB\n", "MemAvailable:",
	    APROCFS_KB(free + inactive));
	sbuf_printf(sb, "%-16s%8ju kB\n", "Buffers:",
	    (uintmax_t)bufspace / 1024);
	sbuf_printf(sb, "%-16s%8ju kB\n", "Cached:", APROCFS_KB(files + shmem));
	sbuf_printf(sb, "%-16s%8ju kB\n", "SwapCached:", (uintmax_t)0);
	sbuf_printf(sb, "%-16s%8ju kB\n", "Active:", APROCFS_KB(active));
	sbuf_printf(sb, "%-16s%8ju kB\n", "Inactive:",
	    APROCFS_KB(inactive + laundry));
	sbuf_printf(sb, "%-16s%8ju kB\n", "SwapTotal:", APROCFS_KB(swtotal));
	sbuf_printf(sb, "%-16s%8ju kB\n", "SwapFree:",
	    APROCFS_KB(swtotal - swused));
	sbuf_printf(sb, "%-16s%8ju kB\n", "Shmem:", APROCFS_KB(shmem));
	return (0);
}

static int
aprocfs_kld_count(linker_file_t lf __unused, void *arg)
{

	(*(int *)arg)++;
	return (0);
}

static int
aprocfs_kld_cb(linker_file_t lf, void *arg)
{
	struct aprocfs_kldctx *kc;
	struct aprocfs_kld *k;
	char *dot;
	int i;

	kc = arg;
	if (lf == linker_kernel_file)
		return (0);
	if (kc->kc_n == kc->kc_max)
		return (1);
	k = &kc->kc_klds[kc->kc_n++];
	strlcpy(k->kl_name, lf->filename, sizeof(k->kl_name));
	if ((dot = strrchr(k->kl_name, '.')) != NULL && strcmp(dot, ".ko") == 0)
		*dot = '\0';
	k->kl_size = lf->size;
	k->kl_id = lf->id;
	k->kl_deps = malloc(sizeof(int) * MAX(lf->ndeps, 1), M_APROCFS,
	    M_WAITOK);
	for (i = 0; i < lf->ndeps; i++)
		k->kl_deps[i] = lf->deps[i]->id;
	k->kl_ndeps = lf->ndeps;
	return (0);
}

/*
 * modules: "name size refs users state address", as Linux gives it to a
 * reader without privilege.  The users of a file are the files that depend
 * on it; the kernel itself is not a module.
 */
static void
aprocfs_do_modules(struct sbuf *sb)
{
	struct aprocfs_kldctx kc;
	int i, j, l, n;

	n = 0;
	linker_file_foreach(aprocfs_kld_count, &n);
	memset(&kc, 0, sizeof(kc));
	kc.kc_max = n;
	kc.kc_klds = malloc(sizeof(*kc.kc_klds) * MAX(n, 1), M_APROCFS,
	    M_WAITOK);
	linker_file_foreach(aprocfs_kld_cb, &kc);
	for (i = 0; i < kc.kc_n; i++) {
		n = 0;
		for (j = 0; j < kc.kc_n; j++)
			for (l = 0; l < kc.kc_klds[j].kl_ndeps; l++)
				if (kc.kc_klds[j].kl_deps[l] ==
				    kc.kc_klds[i].kl_id)
					n++;
		sbuf_printf(sb, "%s %zu %d ", kc.kc_klds[i].kl_name,
		    kc.kc_klds[i].kl_size, n);
		if (n == 0)
			sbuf_putc(sb, '-');
		for (j = 0; j < kc.kc_n; j++)
			for (l = 0; l < kc.kc_klds[j].kl_ndeps; l++)
				if (kc.kc_klds[j].kl_deps[l] ==
				    kc.kc_klds[i].kl_id)
					sbuf_printf(sb, "%s,",
					    kc.kc_klds[j].kl_name);
		sbuf_cat(sb, " Live 0x0000000000000000\n");
	}
	for (i = 0; i < kc.kc_n; i++)
		free(kc.kc_klds[i].kl_deps, M_APROCFS);
	free(kc.kc_klds, M_APROCFS);
}

/*
 * partitions: the disks and partitions of kern.geom.conftxt whose node the
 * reader sees in its /dev, with the major and minor of that node.
 */
static int
aprocfs_do_partitions(struct thread *td, struct sbuf *sb)
{
	struct stat st;
	char path[SPECNAMELEN + 6], *buf, *class, *line, *name, *next, *size;
	size_t len;
	int error;

	error = kernel_sysctlbyname(td, "kern.geom.conftxt", NULL, NULL, NULL,
	    0, &len, 0);
	if (error != 0)
		return (error);
	len += len / 8 + 1;
	buf = malloc(len, M_APROCFS, M_WAITOK);
	error = kernel_sysctlbyname(td, "kern.geom.conftxt", buf, &len, NULL,
	    0, &len, 0);
	if (error != 0) {
		free(buf, M_APROCFS);
		return (error);
	}
	buf[len - 1] = '\0';
	sbuf_cat(sb, "major minor  #blocks  name\n\n");
	for (line = buf; line != NULL; line = next) {
		next = strchr(line, '\n');
		if (next != NULL)
			*next++ = '\0';
		/* "depth class name mediasize ..." */
		(void)strsep(&line, " ");
		class = strsep(&line, " ");
		name = strsep(&line, " ");
		size = strsep(&line, " ");
		if (size == NULL || (strcmp(class, "DISK") != 0 &&
		    strcmp(class, "PART") != 0))
			continue;
		snprintf(path, sizeof(path), "/dev/%s", name);
		if (kern_statat(td, 0, AT_FDCWD, path, UIO_SYSSPACE,
		    &st) != 0 || !S_ISCHR(st.st_mode))
			continue;
		sbuf_printf(sb, "%4u %8u %10ju %s\n", major(st.st_rdev),
		    minor(st.st_rdev), strtouq(size, NULL, 10) / 1024, name);
	}
	free(buf, M_APROCFS);
	return (0);
}

/*
 * A string sysctl and a newline.  The version is what uname(3) makes of it:
 * newlines and tabs become spaces.  An empty domain name is "(none)", as on
 * Linux.
 */
static int
aprocfs_do_kstring(struct thread *td, const char *name, struct sbuf *sb)
{
	char *buf;
	size_t len;
	int error, i;

	buf = malloc(MAXPATHLEN, M_APROCFS, M_WAITOK);
	len = MAXPATHLEN;
	error = kernel_sysctlbyname(td, __DECONST(char *, name), buf, &len,
	    NULL, 0, &len, 0);
	if (error != 0) {
		free(buf, M_APROCFS);
		return (error);
	}
	buf[MIN(len, MAXPATHLEN - 1)] = '\0';
	for (i = 0; buf[i] != '\0'; i++)
		if (buf[i] == '\n' || buf[i] == '\t')
			buf[i] = ' ';
	while (i > 0 && buf[i - 1] == ' ')
		buf[--i] = '\0';
	sbuf_printf(sb, "%s\n", i == 0 && strcmp(name, "kern.domainname") == 0 ?
	    "(none)" : buf);
	free(buf, M_APROCFS);
	return (0);
}

/* A version 4 UUID in the 8-4-4-4-12 form. */
static void
aprocfs_uuid(struct sbuf *sb, const uint8_t *u)
{
	int i;

	for (i = 0; i < 16; i++) {
		if (i == 4 || i == 6 || i == 8 || i == 10)
			sbuf_putc(sb, '-');
		if (i == 6)
			sbuf_printf(sb, "%02x", (u[i] & 0x0f) | 0x40);
		else if (i == 8)
			sbuf_printf(sb, "%02x", (u[i] & 0x3f) | 0x80);
		else
			sbuf_printf(sb, "%02x", u[i]);
	}
	sbuf_putc(sb, '\n');
}
