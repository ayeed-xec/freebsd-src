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
 * The page accounting nodes of aprocfs: /<pid>/pagemap with one entry for
 * each virtual page of a process, and /kpagecount and /kpageflags with one
 * entry for each physical page frame, in the binary layout of Linux.  The
 * values come from the VM objects and from struct vm_page.
 */

#include <sys/param.h>
#include <sys/systm.h>
#include <sys/lock.h>
#include <sys/malloc.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/mutex.h>
#include <sys/proc.h>
#include <sys/ptrace.h>
#include <sys/rwlock.h>
#include <sys/sx.h>

#include <vm/vm.h>
#include <vm/vm_param.h>
#include <vm/pmap.h>
#include <vm/vm_map.h>
#include <vm/vm_object.h>
#include <vm/vm_page.h>
#include <vm/vm_pager.h>
#include <vm/vm_phys.h>
#include <vm/vm_reserv.h>

#include <fs/aprocfs/aprocfs.h>

/* A pagemap entry. */
#define	APROCFS_PM_PRESENT	(1ULL << 63)	/* in memory */
#define	APROCFS_PM_SWAP		(1ULL << 62)	/* in swap */
#define	APROCFS_PM_FILE		(1ULL << 61)	/* a file or shared page */
#define	APROCFS_PM_PFRAME	((1ULL << 55) - 1)	/* the frame number */

/* A kpageflags entry. */
#define	APROCFS_KPF_REFERENCED	(1ULL << 2)
#define	APROCFS_KPF_UPTODATE	(1ULL << 3)
#define	APROCFS_KPF_DIRTY	(1ULL << 4)
#define	APROCFS_KPF_LRU		(1ULL << 5)
#define	APROCFS_KPF_ACTIVE	(1ULL << 6)
#define	APROCFS_KPF_MMAP	(1ULL << 11)
#define	APROCFS_KPF_ANON	(1ULL << 12)
#define	APROCFS_KPF_SWAPBACKED	(1ULL << 14)
#define	APROCFS_KPF_UNEVICTABLE	(1ULL << 18)
#define	APROCFS_KPF_NOPAGE	(1ULL << 20)
#define	APROCFS_KPF_THP		(1ULL << 22)

static uint64_t	aprocfs_kpagecount(vm_paddr_t pa);
static uint64_t	aprocfs_kpageflags(vm_paddr_t pa);
static vm_object_t aprocfs_page_lock(vm_page_t m);
static vm_object_t aprocfs_page_mappings(vm_page_t m, u_int *countp);
static void	aprocfs_pagemap_entry(struct aprocfs_bin *ab,
		    vm_map_entry_t entry, vm_offset_t start, vm_offset_t end,
		    uint64_t *buf);
static uint64_t	aprocfs_pagemap_page(struct aprocfs_bin *ab,
		    vm_map_entry_t entry, vm_offset_t addr);
static uint64_t	aprocfs_pagemap_pmap(struct aprocfs_bin *ab, vm_offset_t addr);

/*
 * pagemap has one entry for each page from 0 to the end of the user map.
 * The read holds the process and its vmspace; each chunk takes the map
 * lock again.  An exiting process or a system process has no entries, as
 * for maps.  Frame numbers show physical memory, so only a reader with
 * the effective uid 0 on a mount with the pagemap option gets them.
 */
int
aprocfs_pagemap_start(struct thread *td, struct aprocfs_bin *ab)
{
	struct vmspace *vm;
	struct proc *p;
	int error;

	error = aprocfs_getproc(td, ab->ab_key, PGET_CANDEBUG, &p);
	if (error != 0)
		return (error);
	if (p->p_state != PRS_NORMAL ||
	    (p->p_flag & (P_WEXIT | P_SYSTEM)) != 0) {
		PROC_UNLOCK(p);
		return (0);
	}
	_PHOLD(p);
	PROC_UNLOCK(p);
	error = proc_vmspace_ref(td, p, PRVM_CHECK_DEBUG, &vm);
	if (error != 0) {
		PRELE(p);
		/* ESRCH: the process lost its vmspace on the way out. */
		return (error == ESRCH ? 0 : error);
	}
	ab->ab_proc = p;
	ab->ab_vm = vm;
	ab->ab_nent = atop(vm_map_max(&vm->vm_map));
	ab->ab_frames = (ab->ab_mntflags & APROCFS_MNT_PAGEMAP) != 0 &&
	    ab->ab_cred->cr_uid == 0;
	return (0);
}

void
aprocfs_pagemap_end(struct thread *td, struct aprocfs_bin *ab)
{

	if (ab->ab_proc == NULL)
		return;
	proc_vmspace_unref(td, ab->ab_proc, PRVM_CHECK_DEBUG, ab->ab_vm);
	PRELE(ab->ab_proc);
}

int
aprocfs_pagemap_fill(struct aprocfs_bin *ab, uint64_t first, u_int n,
    uint64_t *buf)
{
	vm_map_entry_t entry;
	vm_offset_t end, start;
	vm_map_t map;

	memset(buf, 0, n * sizeof(*buf));
	map = &ab->ab_vm->vm_map;
	start = ptoa(first);
	end = start + ptoa(n);
	vm_map_lock_read(map);
	if (!vm_map_lookup_entry(map, start, &entry))
		entry = vm_map_entry_succ(entry);
	for (; entry != &map->header && entry->start < end;
	    entry = vm_map_entry_succ(entry)) {
		aprocfs_pagemap_entry(ab, entry, MAX(start, entry->start),
		    MIN(end, entry->end),
		    buf + atop(MAX(start, entry->start) - start));
	}
	vm_map_unlock_read(map);
	return (0);
}

/*
 * The entries of [start, end) in one map entry.  Lock the object chain
 * from the top object down, as for kern.proc.vmmap, so the chain cannot
 * change during the walk.
 */
static void
aprocfs_pagemap_entry(struct aprocfs_bin *ab, vm_map_entry_t entry,
    vm_offset_t start, vm_offset_t end, uint64_t *buf)
{
	vm_object_t nobj, obj, tobj;
	vm_offset_t addr;

	sx_assert(&ab->ab_vm->vm_map.lock, SA_SLOCKED);
	if ((entry->eflags & (MAP_ENTRY_GUARD | MAP_ENTRY_IS_SUB_MAP)) != 0)
		return;
	obj = entry->object.vm_object;
	for (tobj = obj; tobj != NULL; tobj = tobj->backing_object)
		VM_OBJECT_RLOCK(tobj);
	for (addr = start; addr < end; addr += PAGE_SIZE)
		*buf++ = aprocfs_pagemap_page(ab, entry, addr);
	for (tobj = obj; tobj != NULL; tobj = nobj) {
		nobj = tobj->backing_object;
		VM_OBJECT_RUNLOCK(tobj);
	}
}

/*
 * One pagemap entry, from the first object of the chain that has the page,
 * resident or in swap.  A valid page of anonymous memory is present: the
 * object maps it at this address whether or not the pmap holds a
 * translation for it now, as the pmap may drop one at any time.  A page
 * that is not present is in swap when its object holds a swap block for
 * it, also if the page is resident but not yet valid.  A page of a file or
 * a shared memory object shows only while this pmap maps it: its residency
 * alone would tell what other processes read, as mincore(2) avoids too.  An
 * unmanaged object, such as a device, has no record of its mappings but the
 * pmap.
 */
static uint64_t
aprocfs_pagemap_page(struct aprocfs_bin *ab, vm_map_entry_t entry,
    vm_offset_t addr)
{
	vm_page_t m;
	vm_object_t obj;
	vm_paddr_t pa;
	vm_pindex_t pindex;
	uint64_t pme;

	obj = entry->object.vm_object;
	if (obj != NULL && (obj->flags & OBJ_UNMANAGED) != 0)
		return (aprocfs_pagemap_pmap(ab, addr));
	pme = 0;
	pindex = OFF_TO_IDX(entry->offset + (addr - entry->start));
	for (; obj != NULL; obj = obj->backing_object) {
		VM_OBJECT_ASSERT_LOCKED(obj);
		if ((obj->flags & OBJ_ANON) == 0 &&
		    (pmap_mincore(vmspace_pmap(ab->ab_vm), addr, &pa) &
		    MINCORE_INCORE) == 0)
			return (0);
		m = vm_page_lookup(obj, pindex);
		if (m != NULL && vm_page_any_valid(m)) {
			pme = APROCFS_PM_PRESENT;
			if (ab->ab_frames)
				pme |= atop(VM_PAGE_TO_PHYS(m)) &
				    APROCFS_PM_PFRAME;
			break;
		}
		if ((obj->flags & OBJ_SWAP) != 0 &&
		    vm_pager_has_page(obj, pindex, NULL, NULL)) {
			pme = APROCFS_PM_SWAP;
			break;
		}
		if (m != NULL)
			break;
		pindex += OFF_TO_IDX(obj->backing_object_offset);
	}
	if (obj != NULL && ((obj->flags & OBJ_ANON) == 0 ||
	    entry->inheritance == VM_INHERIT_SHARE))
		pme |= APROCFS_PM_FILE;
	return (pme);
}

/*
 * The entry of a page of an unmanaged object, from the pmap.
 * pmap_mincore() gives no address for a page that is both modified and
 * referenced, so the frame comes from pmap_extract().
 */
static uint64_t
aprocfs_pagemap_pmap(struct aprocfs_bin *ab, vm_offset_t addr)
{
	vm_paddr_t pa;
	pmap_t pmap;

	pmap = vmspace_pmap(ab->ab_vm);
	if ((pmap_mincore(pmap, addr, &pa) & MINCORE_INCORE) == 0)
		return (0);
	if (!ab->ab_frames)
		return (APROCFS_PM_PRESENT | APROCFS_PM_FILE);
	if ((pa = pmap_extract(pmap, addr)) == 0)
		return (0);
	return (APROCFS_PM_PRESENT | APROCFS_PM_FILE |
	    (atop(pa) & APROCFS_PM_PFRAME));
}

/*
 * The kpage files need the pagemap mount option.  A scan reads every
 * struct vm_page, so first initialize the pages that the boot left to the
 * lazy init thread; this does nothing once they are done.
 */
int
aprocfs_kpage_open(struct mount *mp)
{

	if ((VFSTOAPM(mp)->am_flags & APROCFS_MNT_PAGEMAP) == 0)
		return (EACCES);
#ifdef VM_FREEPOOL_LAZYINIT
	vm_phys_lazy_init();
#endif
	return (0);
}

/* One entry for each frame up to the end of the last memory segment. */
int
aprocfs_kpage_start(struct aprocfs_bin *ab)
{

	ab->ab_nent = atop(vm_phys_segs[vm_phys_nsegs - 1].end);
	return (0);
}

int
aprocfs_kpage_fill(struct aprocfs_bin *ab, uint64_t first, u_int n,
    uint64_t *buf)
{
	u_int i;

	for (i = 0; i < n; i++) {
		if (ab->ab_key->ak_type == APROCFS_KPAGECOUNT)
			buf[i] = aprocfs_kpagecount(ptoa(first + i));
		else
			buf[i] = aprocfs_kpageflags(ptoa(first + i));
	}
	return (0);
}

/*
 * Lock the object of a page.  Until the object lock is held, the page can
 * move to another object, as in a collapse, or be freed, so check that it
 * is still there, as mincore(2) does.  VM objects are type stable, so the
 * lock of a stale object pointer is safe to take.  Returns the locked
 * object, or NULL for a page without one.
 */
static vm_object_t
aprocfs_page_lock(vm_page_t m)
{
	vm_object_t obj;

	for (;;) {
		obj = atomic_load_ptr(&m->object);
		if (obj == NULL)
			return (NULL);
		VM_OBJECT_RLOCK(obj);
		if (m->object == obj)
			return (obj);
		VM_OBJECT_RUNLOCK(obj);
	}
}

/*
 * Lock the object of a page and count the user map entries that map the
 * page.  The count walks the shadows of the object; when it cannot get the
 * lock of a shadow, release the object and start again.  Returns the
 * locked object, or NULL for a page without one.
 */
static vm_object_t
aprocfs_page_mappings(vm_page_t m, u_int *countp)
{
	vm_object_t obj;

	while ((obj = aprocfs_page_lock(m)) != NULL) {
		if (vm_object_page_mappings(obj, m->pindex, countp) == 0)
			return (obj);
		VM_OBJECT_RUNLOCK(obj);
		maybe_yield();
	}
	return (NULL);
}

static uint64_t
aprocfs_kpagecount(vm_paddr_t pa)
{
	vm_object_t obj;
	vm_page_t m;
	u_int count;

	m = PHYS_TO_VM_PAGE(pa);
	if (m == NULL)
		return (0);
	obj = aprocfs_page_mappings(m, &count);
	if (obj == NULL)
		return (0);
	VM_OBJECT_RUNLOCK(obj);
	return (count);
}

static uint64_t
aprocfs_kpageflags(vm_paddr_t pa)
{
	vm_page_astate_t as;
	vm_object_t obj;
	vm_page_t m;
	uint64_t flags;
	u_int count;

	m = PHYS_TO_VM_PAGE(pa);
	if (m == NULL)
		return (APROCFS_KPF_NOPAGE);
	flags = 0;
	as = vm_page_astate_load(m);
	if (as.queue != PQ_NONE)
		flags |= APROCFS_KPF_LRU;
	if (as.queue == PQ_ACTIVE)
		flags |= APROCFS_KPF_ACTIVE;
	if (vm_page_wired(m) || as.queue == PQ_UNSWAPPABLE)
		flags |= APROCFS_KPF_UNEVICTABLE;
	obj = aprocfs_page_mappings(m, &count);
	if (obj == NULL)
		return (flags);
	VM_OBJECT_ASSERT_LOCKED(m->object);
	if (vm_page_all_valid(m))
		flags |= APROCFS_KPF_UPTODATE;
	if ((obj->flags & OBJ_ANON) != 0)
		flags |= APROCFS_KPF_ANON;
	if ((obj->flags & OBJ_SWAP) != 0)
		flags |= APROCFS_KPF_SWAPBACKED;
#if VM_NRESERVLEVEL > 0
	/* The largest reservation is the size of a superpage mapping. */
	if ((m->flags & PG_FICTITIOUS) == 0 &&
	    vm_reserv_level_iffullpop(m) == VM_NRESERVLEVEL - 1)
		flags |= APROCFS_KPF_THP;
#endif
	if ((m->oflags & VPO_UNMANAGED) == 0) {
		if ((as.flags & PGA_REFERENCED) != 0 || pmap_is_referenced(m))
			flags |= APROCFS_KPF_REFERENCED;
		if (m->dirty != 0 || pmap_is_modified(m))
			flags |= APROCFS_KPF_DIRTY;
		if (count != 0)
			flags |= APROCFS_KPF_MMAP;
	}
	VM_OBJECT_RUNLOCK(obj);
	return (flags);
}
