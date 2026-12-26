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
 * Radio switches.  A driver registers one switch for each radio.  Each
 * switch has a soft state, which /dev/rfkill sets, and a hard state, which
 * the driver reports; the radio is blocked when either is set.  Each open
 * of /dev/rfkill reads one event for each switch and then one for each
 * change, in the layout of the Linux events.
 *
 * Locking: rfkill_sx serializes the changes and the calls of the drivers'
 * set_block functions, which can sleep.  rfkill_mtx protects the event
 * queues of the open files.  The order is rfkill_sx, then rfkill_mtx.
 * A driver must not call rfkill_set_hw_state() from its set_block
 * function.
 */

#include <sys/param.h>
#include <sys/systm.h>
#include <sys/conf.h>
#include <sys/event.h>
#include <sys/fcntl.h>
#include <sys/kernel.h>
#include <sys/lock.h>
#include <sys/malloc.h>
#include <sys/module.h>
#include <sys/mutex.h>
#include <sys/poll.h>
#include <sys/priv.h>
#include <sys/proc.h>
#include <sys/queue.h>
#include <sys/rfkill.h>
#include <sys/selinfo.h>
#include <sys/sx.h>
#include <sys/uio.h>

#define	RFKILL_QLEN	1000	/* events kept for each open file */

struct rfkill {
	TAILQ_ENTRY(rfkill)	rf_link;
	rfkill_set_block_t	*rf_set_block;
	void			*rf_arg;
	uint32_t		rf_idx;
	uint8_t			rf_type;
	bool			rf_soft;
	bool			rf_hard;
	bool			rf_blocked;	/* soft or hard, as last set */
	char			rf_name[RFKILL_NAMELEN];
};

struct rfkill_file {
	LIST_ENTRY(rfkill_file)	rff_link;
	struct selinfo		rff_sel;
	u_int			rff_head;
	u_int			rff_count;
	struct rfkill_event	rff_ev[RFKILL_QLEN];
};

static MALLOC_DEFINE(M_RFKILL, "rfkill", "radio switches");

static struct sx rfkill_sx;
SX_SYSINIT(rfkill_sx, &rfkill_sx, "rfkill");
static struct mtx rfkill_mtx;
MTX_SYSINIT(rfkill_mtx, &rfkill_mtx, "rfkill events", MTX_DEF);

static TAILQ_HEAD(, rfkill) rfkill_list = TAILQ_HEAD_INITIALIZER(rfkill_list);
static LIST_HEAD(, rfkill_file) rfkill_files =
    LIST_HEAD_INITIALIZER(rfkill_files);
static uint32_t rfkill_next_idx;
/* The soft state of the last CHANGE_ALL of each type, for new switches. */
static bool rfkill_type_soft[RFKILL_TYPE_MAX + 1];
static struct cdev *rfkill_dev;
static bool rfkill_gone;	/* the device goes away */

static void
rfkill_fill(const struct rfkill *rf, int op, struct rfkill_event *ev)
{
	ev->idx = rf->rf_idx;
	ev->type = rf->rf_type;
	ev->op = op;
	ev->soft = rf->rf_soft;
	ev->hard = rf->rf_hard;
}

static void
rfkill_queue(struct rfkill_file *rff, const struct rfkill_event *ev)
{
	mtx_assert(&rfkill_mtx, MA_OWNED);
	/* A full queue loses its oldest event. */
	if (rff->rff_count == RFKILL_QLEN) {
		rff->rff_head = (rff->rff_head + 1) % RFKILL_QLEN;
		rff->rff_count--;
	}
	rff->rff_ev[(rff->rff_head + rff->rff_count) % RFKILL_QLEN] = *ev;
	rff->rff_count++;
	selwakeuppri(&rff->rff_sel, PZERO);
	KNOTE_LOCKED(&rff->rff_sel.si_note, 0);
	wakeup(rff);
}

static void
rfkill_event(const struct rfkill *rf, int op)
{
	struct rfkill_event ev;
	struct rfkill_file *rff;

	sx_assert(&rfkill_sx, SA_XLOCKED);
	rfkill_fill(rf, op, &ev);
	mtx_lock(&rfkill_mtx);
	LIST_FOREACH(rff, &rfkill_files, rff_link)
		rfkill_queue(rff, &ev);
	mtx_unlock(&rfkill_mtx);
}

/* Tell the driver when the radio changes between blocked and not. */
static void
rfkill_apply(struct rfkill *rf)
{
	bool blocked;

	sx_assert(&rfkill_sx, SA_XLOCKED);
	blocked = rf->rf_soft || rf->rf_hard;
	if (blocked == rf->rf_blocked)
		return;
	atomic_store_bool(&rf->rf_blocked, blocked);
	rf->rf_set_block(rf->rf_arg, blocked);
}

static void
rfkill_set_soft(struct rfkill *rf, bool soft)
{
	sx_assert(&rfkill_sx, SA_XLOCKED);
	if (rf->rf_soft == soft)
		return;
	rf->rf_soft = soft;
	rfkill_apply(rf);
	rfkill_event(rf, RFKILL_OP_CHANGE);
}

struct rfkill *
rfkill_register(int type, const char *name, rfkill_set_block_t *set_block,
    void *arg)
{
	struct rfkill *rf;

	KASSERT(type > RFKILL_TYPE_ALL && type <= RFKILL_TYPE_MAX,
	    ("rfkill_register: bad type %d", type));
	rf = malloc(sizeof(*rf), M_RFKILL, M_WAITOK | M_ZERO);
	rf->rf_type = type;
	rf->rf_set_block = set_block;
	rf->rf_arg = arg;
	strlcpy(rf->rf_name, name, sizeof(rf->rf_name));

	sx_xlock(&rfkill_sx);
	rf->rf_idx = rfkill_next_idx++;
	TAILQ_INSERT_TAIL(&rfkill_list, rf, rf_link);
	rf->rf_soft = rfkill_type_soft[type];
	rfkill_apply(rf);
	rfkill_event(rf, RFKILL_OP_ADD);
	sx_xunlock(&rfkill_sx);
	return (rf);
}

void
rfkill_unregister(struct rfkill *rf)
{
	sx_xlock(&rfkill_sx);
	TAILQ_REMOVE(&rfkill_list, rf, rf_link);
	rfkill_event(rf, RFKILL_OP_DEL);
	sx_xunlock(&rfkill_sx);
	free(rf, M_RFKILL);
}

bool
rfkill_is_blocked(struct rfkill *rf)
{
	return (rf != NULL && atomic_load_bool(&rf->rf_blocked));
}

void
rfkill_set_hw_state(struct rfkill *rf, bool blocked)
{
	sx_xlock(&rfkill_sx);
	if (rf->rf_hard != blocked) {
		rf->rf_hard = blocked;
		rfkill_apply(rf);
		rfkill_event(rf, RFKILL_OP_CHANGE);
	}
	sx_xunlock(&rfkill_sx);
}

static void
rfkill_dtor(void *arg)
{
	struct rfkill_file *rff;

	rff = arg;
	mtx_lock(&rfkill_mtx);
	LIST_REMOVE(rff, rff_link);
	mtx_unlock(&rfkill_mtx);
	seldrain(&rff->rff_sel);
	knlist_clear(&rff->rff_sel.si_note, 0);
	knlist_destroy(&rff->rff_sel.si_note);
	free(rff, M_RFKILL);
}

static int
rfkill_open(struct cdev *dev, int oflags, int devtype, struct thread *td)
{
	struct rfkill_event ev;
	struct rfkill_file *rff;
	struct rfkill *rf;
	int error;

	rff = malloc(sizeof(*rff), M_RFKILL, M_WAITOK | M_ZERO);
	knlist_init_mtx(&rff->rff_sel.si_note, &rfkill_mtx);
	error = devfs_set_cdevpriv(rff, rfkill_dtor);
	if (error != 0) {
		knlist_destroy(&rff->rff_sel.si_note);
		free(rff, M_RFKILL);
		return (error);
	}
	/* One ADD event for each switch, then the changes. */
	sx_slock(&rfkill_sx);
	mtx_lock(&rfkill_mtx);
	TAILQ_FOREACH(rf, &rfkill_list, rf_link) {
		rfkill_fill(rf, RFKILL_OP_ADD, &ev);
		rfkill_queue(rff, &ev);
	}
	LIST_INSERT_HEAD(&rfkill_files, rff, rff_link);
	mtx_unlock(&rfkill_mtx);
	sx_sunlock(&rfkill_sx);
	return (0);
}

static int
rfkill_read(struct cdev *dev, struct uio *uio, int ioflag)
{
	struct rfkill_event ev;
	struct rfkill_file *rff;
	int error;

	error = devfs_get_cdevpriv((void **)&rff);
	if (error != 0)
		return (error);
	if (uio->uio_resid < (ssize_t)sizeof(ev))
		return (EINVAL);
	mtx_lock(&rfkill_mtx);
	while (rff->rff_count == 0) {
		if (rfkill_gone) {
			mtx_unlock(&rfkill_mtx);
			return (ENXIO);
		}
		if ((ioflag & O_NONBLOCK) != 0) {
			mtx_unlock(&rfkill_mtx);
			return (EAGAIN);
		}
		error = mtx_sleep(rff, &rfkill_mtx, PCATCH, "rfkill", 0);
		if (error != 0) {
			mtx_unlock(&rfkill_mtx);
			return (error);
		}
	}
	ev = rff->rff_ev[rff->rff_head];
	rff->rff_head = (rff->rff_head + 1) % RFKILL_QLEN;
	rff->rff_count--;
	mtx_unlock(&rfkill_mtx);
	return (uiomove(&ev, sizeof(ev), uio));
}

static int
rfkill_write(struct cdev *dev, struct uio *uio, int ioflag)
{
	struct rfkill_event ev;
	struct rfkill *rf;
	int error, t;

	error = priv_check(uio->uio_td, PRIV_NET80211_VAP_MANAGE);
	if (error != 0)
		return (error);
	if (uio->uio_resid < (ssize_t)sizeof(ev))
		return (EINVAL);
	error = uiomove(&ev, sizeof(ev), uio);
	if (error != 0)
		return (error);
	if (ev.type > RFKILL_TYPE_MAX)
		return (EINVAL);

	sx_xlock(&rfkill_sx);
	switch (ev.op) {
	case RFKILL_OP_CHANGE:
		TAILQ_FOREACH(rf, &rfkill_list, rf_link)
			if (rf->rf_idx == ev.idx)
				break;
		if (rf == NULL) {
			error = EINVAL;
			break;
		}
		rfkill_set_soft(rf, ev.soft != 0);
		break;
	case RFKILL_OP_CHANGE_ALL:
		if (ev.type == RFKILL_TYPE_ALL) {
			for (t = 0; t <= RFKILL_TYPE_MAX; t++)
				rfkill_type_soft[t] = ev.soft != 0;
		} else
			rfkill_type_soft[ev.type] = ev.soft != 0;
		TAILQ_FOREACH(rf, &rfkill_list, rf_link)
			if (ev.type == RFKILL_TYPE_ALL ||
			    rf->rf_type == ev.type)
				rfkill_set_soft(rf, ev.soft != 0);
		break;
	default:
		error = EINVAL;
		break;
	}
	sx_xunlock(&rfkill_sx);
	return (error);
}

static int
rfkill_ioctl(struct cdev *dev, u_long cmd, caddr_t data, int fflag,
    struct thread *td)
{
	struct rfkill_name *rn;
	struct rfkill *rf;

	if (cmd != RFKILLIOCGNAME)
		return (ENOTTY);
	rn = (struct rfkill_name *)data;
	sx_slock(&rfkill_sx);
	TAILQ_FOREACH(rf, &rfkill_list, rf_link)
		if (rf->rf_idx == rn->rn_idx)
			break;
	if (rf != NULL)
		strlcpy(rn->rn_name, rf->rf_name, sizeof(rn->rn_name));
	sx_sunlock(&rfkill_sx);
	return (rf != NULL ? 0 : EINVAL);
}

static int
rfkill_poll(struct cdev *dev, int events, struct thread *td)
{
	struct rfkill_file *rff;
	int revents;

	if (devfs_get_cdevpriv((void **)&rff) != 0)
		return (events & (POLLHUP | POLLIN | POLLRDNORM | POLLOUT |
		    POLLWRNORM));
	revents = events & (POLLOUT | POLLWRNORM);
	mtx_lock(&rfkill_mtx);
	if (rff->rff_count != 0)
		revents |= events & (POLLIN | POLLRDNORM);
	else if ((events & (POLLIN | POLLRDNORM)) != 0)
		selrecord(td, &rff->rff_sel);
	mtx_unlock(&rfkill_mtx);
	return (revents);
}

static void
rfkill_kqdetach(struct knote *kn)
{
	struct rfkill_file *rff;

	rff = kn->kn_hook;
	knlist_remove(&rff->rff_sel.si_note, kn, 0);
}

static int
rfkill_kqevent(struct knote *kn, long hint)
{
	struct rfkill_file *rff;

	rff = kn->kn_hook;
	mtx_assert(&rfkill_mtx, MA_OWNED);
	kn->kn_data = rff->rff_count * sizeof(struct rfkill_event);
	return (rff->rff_count != 0);
}

static const struct filterops rfkill_read_filterops = {
	.f_isfd = 1,
	.f_detach = rfkill_kqdetach,
	.f_event = rfkill_kqevent,
};

static int
rfkill_kqfilter(struct cdev *dev, struct knote *kn)
{
	struct rfkill_file *rff;
	int error;

	if (kn->kn_filter != EVFILT_READ)
		return (EINVAL);
	error = devfs_get_cdevpriv((void **)&rff);
	if (error != 0)
		return (error);
	kn->kn_fop = &rfkill_read_filterops;
	kn->kn_hook = rff;
	knlist_add(&rff->rff_sel.si_note, kn, 0);
	return (0);
}

/* Wake the readers so that destroy_dev() does not wait for an event. */
static void
rfkill_purge(struct cdev *dev)
{
	struct rfkill_file *rff;

	mtx_lock(&rfkill_mtx);
	rfkill_gone = true;
	LIST_FOREACH(rff, &rfkill_files, rff_link)
		wakeup(rff);
	mtx_unlock(&rfkill_mtx);
}

static struct cdevsw rfkill_cdevsw = {
	.d_version = D_VERSION,
	.d_name = "rfkill",
	.d_open = rfkill_open,
	.d_read = rfkill_read,
	.d_write = rfkill_write,
	.d_ioctl = rfkill_ioctl,
	.d_poll = rfkill_poll,
	.d_kqfilter = rfkill_kqfilter,
	.d_purge = rfkill_purge,
};

static int
rfkill_modevent(module_t mod, int type, void *data)
{
	switch (type) {
	case MOD_LOAD:
		rfkill_dev = make_dev(&rfkill_cdevsw, 0, UID_ROOT, GID_WHEEL,
		    0644, "rfkill");
		return (0);
	case MOD_UNLOAD:
		sx_slock(&rfkill_sx);
		if (!TAILQ_EMPTY(&rfkill_list)) {
			sx_sunlock(&rfkill_sx);
			return (EBUSY);
		}
		sx_sunlock(&rfkill_sx);
		destroy_dev(rfkill_dev);
		return (0);
	default:
		return (EOPNOTSUPP);
	}
}

static moduledata_t rfkill_mod = {
	"rfkill",
	rfkill_modevent,
	NULL
};

DECLARE_MODULE(rfkill, rfkill_mod, SI_SUB_DRIVERS, SI_ORDER_FIRST);
MODULE_VERSION(rfkill, 1);
