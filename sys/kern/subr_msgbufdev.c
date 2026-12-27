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
 * /dev/msgbuf: a read-only view of the kernel message buffer.  Unlike
 * /dev/klog, it does not consume the buffer.  Each open file has its own
 * read position, starts at the oldest complete line and can follow new
 * output.  Reads return whole lines, and a line without a priority gets
 * the prefix "<4>" (LOG_WARNING), so that each line has one.
 */

#include <sys/param.h>
#include <sys/systm.h>
#include <sys/conf.h>
#include <sys/condvar.h>
#include <sys/ctype.h>
#include <sys/event.h>
#include <sys/fcntl.h>
#include <sys/filio.h>
#include <sys/kernel.h>
#include <sys/lock.h>
#include <sys/malloc.h>
#include <sys/msgbuf.h>
#include <sys/mutex.h>
#include <sys/poll.h>
#include <sys/priv.h>
#include <sys/proc.h>
#include <sys/selinfo.h>
#include <sys/uio.h>
#include <sys/vnode.h>

#define	MSGDEV_DEFPRI	"<4>"
#define	MSGDEV_PRILEN	(sizeof(MSGDEV_DEFPRI) - 1)
#define	MSGDEV_MAXREAD	8192
#define	MSGDEV_PERIOD	(SBT_1S / 10)

static MALLOC_DEFINE(M_MSGDEV, "msgbufdev", "/dev/msgbuf readers");

struct msgdev_reader {
	u_int	mr_seq;		/* next byte of the message buffer */
	bool	mr_midline;	/* the prefix of this line was given */
	bool	mr_skipline;	/* drop bytes up to the next newline */
};

static d_open_t		msgdev_open;
static d_read_t		msgdev_read;
static d_ioctl_t	msgdev_ioctl;
static d_poll_t		msgdev_poll;
static d_kqfilter_t	msgdev_kqfilter;

static struct cdevsw msgdev_cdevsw = {
	.d_version =	D_VERSION,
	.d_open =	msgdev_open,
	.d_read =	msgdev_read,
	.d_ioctl =	msgdev_ioctl,
	.d_poll =	msgdev_poll,
	.d_kqfilter =	msgdev_kqfilter,
	.d_name =	"msgbuf",
};

static void	msgdev_kqdetach(struct knote *kn);
static int	msgdev_kqread(struct knote *kn, long hint);

static const struct filterops msgdev_read_filterops = {
	.f_isfd =	1,
	.f_detach =	msgdev_kqdetach,
	.f_event =	msgdev_kqread,
	.f_copy =	knote_triv_copy,
};

/*
 * The writers of the message buffer can run in any context, so they do
 * not wake readers.  A callout looks for new output while a reader is
 * open.  msgbuf_lock protects the readers and the state below.
 */
static struct callout	msgdev_callout;
static struct cv	msgdev_cv;
static struct selinfo	msgdev_sel;
static int		msgdev_nreaders;
static u_int		msgdev_wseq;

static u_int
msgdev_getwseq(void)
{
	u_int wseq;

	mtx_lock_spin(&msgbufp->msg_lock);
	wseq = msgbufp->msg_wseq;
	mtx_unlock_spin(&msgbufp->msg_lock);
	return (wseq);
}

static void
msgdev_timeout(void *arg __unused)
{
	u_int wseq;

	mtx_assert(&msgbuf_lock, MA_OWNED);
	wseq = msgdev_getwseq();
	if (wseq != msgdev_wseq) {
		msgdev_wseq = wseq;
		selwakeuppri(&msgdev_sel, PZERO);
		KNOTE_LOCKED(&msgdev_sel.si_note, 0);
		cv_broadcastpri(&msgdev_cv, PZERO);
	}
	callout_reset_sbt(&msgdev_callout, MSGDEV_PERIOD, 0, msgdev_timeout,
	    NULL, C_PREL(1));
}

static bool
msgdev_haspri(const char *p, size_t len)
{
	size_t i;

	if (len < 3 || p[0] != '<')
		return (false);
	for (i = 1; i < len && isdigit(p[i]); i++)
		;
	return (i > 1 && i < len && p[i] == '>');
}

/*
 * Finish a line of len bytes at line.  At the start of a line, the bytes
 * of the line start MSGDEV_PRILEN bytes after line, so that there is room
 * for the default prefix.  Return the new length.
 */
static size_t
msgdev_endline(char *line, size_t len, bool midline)
{
	char *raw;

	if (midline)
		return (len);
	raw = line + MSGDEV_PRILEN;
	len -= MSGDEV_PRILEN;
	if (msgdev_haspri(raw, len)) {
		memmove(line, raw, len);
		return (len);
	}
	memcpy(line, MSGDEV_DEFPRI, MSGDEV_PRILEN);
	return (len + MSGDEV_PRILEN);
}

/*
 * Copy the whole lines that fit in buf from the message buffer and move
 * the read position past them.  If the first line does not fit, copy the
 * part that fits; the next call gives the rest.  A line that the writer
 * overwrote before it was read is dropped.  Return the number of bytes in
 * buf, or 0 if no complete line is available.
 */
static size_t
msgdev_fill(struct msgdev_reader *mr, char *buf, size_t len)
{
	char chunk[128];
	size_t done, n, start;
	u_int base, next, seq;
	int got, i;
	bool midline, skip;

	mtx_assert(&msgbuf_lock, MA_OWNED);
	done = start = 0;
	seq = mr->mr_seq;
	midline = mr->mr_midline;
	skip = mr->mr_skipline;
	n = midline ? 0 : MSGDEV_PRILEN;
	for (;;) {
		next = seq;
		got = msgbuf_peekbytes(msgbufp, chunk, sizeof(chunk), &next);
		if (got == 0)
			return (done);
		base = MSGBUF_SEQSUB(msgbufp, next, (u_int)got);
		if (base != seq) {
			midline = false;
			skip = true;
			n = start + MSGDEV_PRILEN;
			mr->mr_seq = base;
			mr->mr_midline = false;
			mr->mr_skipline = true;
		}
		for (i = 0; i < got; i++) {
			seq = MSGBUF_SEQADD(msgbufp, base, (u_int)i + 1);
			/*
			 * The buffer has no NUL bytes, except in the part
			 * that msgbuf_clear() zeroed.  New output starts a
			 * new line after it.
			 */
			if (chunk[i] == '\0' || (skip && chunk[i] == '\n')) {
				midline = skip = false;
				n = start + MSGDEV_PRILEN;
				mr->mr_seq = seq;
				mr->mr_midline = false;
				mr->mr_skipline = false;
				continue;
			}
			if (skip)
				continue;
			if (n == len)
				goto full;
			buf[n++] = chunk[i];
			if (chunk[i] != '\n')
				continue;
			n = start + msgdev_endline(buf + start, n - start,
			    midline);
			done = start = n;
			midline = false;
			mr->mr_seq = seq;
			mr->mr_midline = false;
			n = start + MSGDEV_PRILEN;
			if (n >= len)
				return (done);
		}
		seq = next;
	}
full:
	if (done != 0)
		return (done);
	done = msgdev_endline(buf, n, midline);
	mr->mr_seq = MSGBUF_SEQADD(msgbufp, base, (u_int)i);
	mr->mr_midline = true;
	return (done);
}

/*
 * Return true if a complete line is ready for the reader.  Move the read
 * position past the part that msgbuf_clear() zeroed, so that the next call
 * does not search it again.
 */
static bool
msgdev_ready(struct msgdev_reader *mr)
{
	char chunk[64];
	u_int next, seq;
	int got, i;
	bool skip;

	mtx_assert(&msgbuf_lock, MA_OWNED);
	seq = mr->mr_seq;
	skip = mr->mr_skipline;
	for (;;) {
		next = seq;
		got = msgbuf_peekbytes(msgbufp, chunk, sizeof(chunk), &next);
		if (got == 0)
			return (false);
		if (MSGBUF_SEQSUB(msgbufp, next, (u_int)got) != seq)
			skip = true;
		for (i = 0; i < got; i++) {
			if (chunk[i] == '\0') {
				skip = false;
				mr->mr_seq = MSGBUF_SEQSUB(msgbufp, next,
				    (u_int)(got - i - 1));
				mr->mr_midline = false;
				mr->mr_skipline = false;
			} else if (chunk[i] == '\n') {
				if (!skip)
					return (true);
				skip = false;
			}
		}
		seq = next;
	}
}

static void
msgdev_dtor(void *data)
{

	mtx_lock(&msgbuf_lock);
	if (--msgdev_nreaders == 0)
		callout_stop(&msgdev_callout);
	mtx_unlock(&msgbuf_lock);
	free(data, M_MSGDEV);
}

static int
msgdev_open(struct cdev *dev __unused, int flags, int mode __unused,
    struct thread *td)
{
	struct msgdev_reader *mr;
	int error;

	if ((flags & FWRITE) != 0)
		return (EPERM);
	error = priv_check(td, PRIV_MSGBUF);
	if (error != 0)
		return (error);
	mr = malloc(sizeof(*mr), M_MSGDEV, M_WAITOK | M_ZERO);
	error = devfs_set_cdevpriv(mr, msgdev_dtor);
	if (error != 0) {
		free(mr, M_MSGDEV);
		return (error);
	}

	mtx_lock(&msgbuf_lock);
	/* If the buffer wrapped, its first line is probably incomplete. */
	msgbuf_peekbytes(msgbufp, NULL, 0, &mr->mr_seq);
	mr->mr_skipline = (mr->mr_seq != 0);
	if (msgdev_nreaders++ == 0) {
		msgdev_wseq = msgdev_getwseq();
		callout_reset_sbt(&msgdev_callout, MSGDEV_PERIOD, 0,
		    msgdev_timeout, NULL, C_PREL(1));
	}
	mtx_unlock(&msgbuf_lock);
	return (0);
}

static int
msgdev_read(struct cdev *dev __unused, struct uio *uio, int ioflag)
{
	struct msgdev_reader *mr;
	char *buf;
	size_t len, n;
	int error;

	error = devfs_get_cdevpriv((void **)&mr);
	if (error != 0)
		return (error);
	if (uio->uio_resid == 0)
		return (0);
	if ((size_t)uio->uio_resid <= MSGDEV_PRILEN)
		return (EINVAL);
	len = MIN(uio->uio_resid, MSGDEV_MAXREAD);
	buf = malloc(len, M_MSGDEV, M_WAITOK);

	mtx_lock(&msgbuf_lock);
	while ((n = msgdev_fill(mr, buf, len)) == 0) {
		if ((ioflag & IO_NDELAY) != 0) {
			error = EAGAIN;
			break;
		}
		error = cv_wait_sig(&msgdev_cv, &msgbuf_lock);
		if (error != 0)
			break;
	}
	mtx_unlock(&msgbuf_lock);

	if (n != 0)
		error = uiomove(buf, n, uio);
	free(buf, M_MSGDEV);
	return (error);
}

static int
msgdev_ioctl(struct cdev *dev __unused, u_long cmd, caddr_t data __unused,
    int flag __unused, struct thread *td __unused)
{

	switch (cmd) {
	case FIONBIO:
		return (0);
	default:
		return (ENOTTY);
	}
}

static int
msgdev_poll(struct cdev *dev __unused, int events, struct thread *td)
{
	struct msgdev_reader *mr;
	int revents;

	if (devfs_get_cdevpriv((void **)&mr) != 0)
		return (POLLNVAL);
	revents = 0;
	if ((events & (POLLIN | POLLRDNORM)) != 0) {
		mtx_lock(&msgbuf_lock);
		if (msgdev_ready(mr))
			revents = events & (POLLIN | POLLRDNORM);
		else
			selrecord(td, &msgdev_sel);
		mtx_unlock(&msgbuf_lock);
	}
	return (revents);
}

static int
msgdev_kqfilter(struct cdev *dev __unused, struct knote *kn)
{
	struct msgdev_reader *mr;
	int error;

	if (kn->kn_filter != EVFILT_READ)
		return (EINVAL);
	error = devfs_get_cdevpriv((void **)&mr);
	if (error != 0)
		return (error);
	kn->kn_fop = &msgdev_read_filterops;
	kn->kn_hook = mr;
	knlist_add(&msgdev_sel.si_note, kn, 0);
	return (0);
}

static int
msgdev_kqread(struct knote *kn, long hint __unused)
{
	struct msgdev_reader *mr;
	u_int unread;

	mtx_assert(&msgbuf_lock, MA_OWNED);
	mr = kn->kn_hook;
	if (!msgdev_ready(mr))
		return (0);
	unread = MSGBUF_SEQSUB(msgbufp, msgdev_getwseq(), mr->mr_seq);
	kn->kn_data = MIN(unread, msgbufp->msg_size);
	return (1);
}

static void
msgdev_kqdetach(struct knote *kn)
{

	knlist_remove(&msgdev_sel.si_note, kn, 0);
}

static void
msgdev_init(void *arg __unused)
{

	cv_init(&msgdev_cv, "msgbuf");
	callout_init_mtx(&msgdev_callout, &msgbuf_lock, 0);
	knlist_init_mtx(&msgdev_sel.si_note, &msgbuf_lock);
	make_dev_credf(MAKEDEV_ETERNAL, &msgdev_cdevsw, 0, NULL, UID_ROOT,
	    GID_WHEEL, 0444, "msgbuf");
}
SYSINIT(msgbufdev, SI_SUB_DRIVERS, SI_ORDER_MIDDLE, msgdev_init, NULL);
