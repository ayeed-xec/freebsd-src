/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Ayeed Shaikh <ayeedxec@gmail.com>
 * All rights reserved.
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

#include <sys/param.h>
#include <sys/systm.h>
#include <sys/errno.h>
#include <sys/fcntl.h>
#include <sys/mutex.h>
#include <sys/proc.h>
#include <sys/syscallsubr.h>
#include <sys/sysent.h>
#include <sys/time.h>
#include <sys/uio.h>
#include <sys/umtx.h>
#include <sys/umtxvar.h>

#include <machine/frame.h>

#include <bsm/audit_kevents.h>
#include <compat/linux/linux_errno.h>
#include <compat/linux/linux_errno.inc>

#include "android_sysent.h"

/*
 * Android arm64 system call numbers and constants.  The values match
 * LINUX_SYS_linux_* in sys/arm64/linux/linux_syscall.h, LINUX_FUTEX_* in
 * sys/compat/linux/linux_futex.h, and LINUX_O_* in
 * sys/compat/linux/linux_file.h and sys/arm64/linux/linux.h.
 */
#define	ANDROID_AT_FDCWD		-100

#define	ANDROID_O_RDONLY		000000000
#define	ANDROID_O_WRONLY		000000001
#define	ANDROID_O_RDWR			000000002
#define	ANDROID_O_ACCMODE		000000003
#define	ANDROID_O_CREAT			000000100
#define	ANDROID_O_EXCL			000000200
#define	ANDROID_O_NOCTTY		000000400
#define	ANDROID_O_TRUNC			000001000
#define	ANDROID_O_APPEND		000002000
#define	ANDROID_O_NONBLOCK		000004000
#define	ANDROID_O_NDELAY		ANDROID_O_NONBLOCK
#define	ANDROID_O_SYNC			000010000
#define	ANDROID_O_ASYNC			000020000
#define	ANDROID_O_DIRECTORY		000040000
#define	ANDROID_O_NOFOLLOW		000100000
#define	ANDROID_O_DIRECT		000200000
#define	ANDROID_O_LARGEFILE		000400000
#define	ANDROID_O_CLOEXEC		002000000
#define	ANDROID_O_PATH			010000000
#define	ANDROID_SYS_openat		56
#define	ANDROID_SYS_close		57
#define	ANDROID_SYS_read		63
#define	ANDROID_SYS_write		64
#define	ANDROID_SYS_futex		98
#define	ANDROID_SYS_getpid		172
#define	ANDROID_SYS_gettid		178

#define	ANDROID_FUTEX_WAIT		0
#define	ANDROID_FUTEX_WAKE		1
#define	ANDROID_FUTEX_PRIVATE_FLAG	128

struct android_openat_args {
	syscallarg_t fd;
	syscallarg_t path;
	syscallarg_t flags;
	syscallarg_t mode;
};

struct android_close_args {
	syscallarg_t fd;
};

struct android_read_args {
	syscallarg_t fd;
	syscallarg_t buf;
	syscallarg_t nbyte;
};

struct android_write_args {
	syscallarg_t fd;
	syscallarg_t buf;
	syscallarg_t nbyte;
};

struct android_futex_args {
	syscallarg_t uaddr;
	syscallarg_t op;
	syscallarg_t val;
	syscallarg_t timeout;
	syscallarg_t uaddr2;
	syscallarg_t val3;
};

static int
android_nosys(struct thread *td, void *uap __unused)
{

	return (ENOSYS);
}

static int
android_getpid(struct thread *td, void *uap __unused)
{

	td->td_retval[0] = td->td_proc->p_pid;
	return (0);
}

static int
android_gettid(struct thread *td, void *uap __unused)
{

	td->td_retval[0] = td->td_tid;
	return (0);
}

static int
android_read(struct thread *td, void *uap)
{
	struct android_read_args *uarg = uap;
	struct iovec aiov;
	struct uio auio;
	size_t nbyte;
	int error;

	nbyte = (size_t)uarg->nbyte;
	if (nbyte > IOSIZE_MAX)
		return (EINVAL);
	aiov.iov_base = (void *)(uintptr_t)uarg->buf;
	aiov.iov_len = nbyte;
	auio.uio_iov = &aiov;
	auio.uio_iovcnt = 1;
	auio.uio_offset = -1;
	auio.uio_resid = nbyte;
	auio.uio_segflg = UIO_USERSPACE;
	auio.uio_rw = UIO_READ;
	auio.uio_td = td;
	error = kern_readv(td, (int)uarg->fd, &auio);
	return (error);
}

static int
android_write(struct thread *td, void *uap)
{
	struct android_write_args *uarg = uap;
	struct iovec aiov;
	struct uio auio;
	size_t nbyte;
	int error;

	nbyte = (size_t)uarg->nbyte;
	if (nbyte > IOSIZE_MAX)
		return (EINVAL);
	aiov.iov_base = (void *)(uintptr_t)uarg->buf;
	aiov.iov_len = nbyte;
	auio.uio_iov = &aiov;
	auio.uio_iovcnt = 1;
	auio.uio_offset = -1;
	auio.uio_resid = nbyte;
	auio.uio_segflg = UIO_USERSPACE;
	auio.uio_rw = UIO_WRITE;
	auio.uio_td = td;
	error = kern_writev(td, (int)uarg->fd, &auio);
	return (error);
}

static int
android_close(struct thread *td, void *uap)
{
	struct android_close_args *uarg = uap;

	return (kern_close(td, (int)uarg->fd));
}

static int
android_openflags(int l_flags)
{
	int bsd_flags;

	bsd_flags = 0;
	switch (l_flags & ANDROID_O_ACCMODE) {
	case ANDROID_O_WRONLY:
		bsd_flags |= O_WRONLY;
		break;
	case ANDROID_O_RDWR:
		bsd_flags |= O_RDWR;
		break;
	default:
		bsd_flags |= O_RDONLY;
	}
	if (l_flags & ANDROID_O_NDELAY)
		bsd_flags |= O_NONBLOCK;
	if (l_flags & ANDROID_O_APPEND)
		bsd_flags |= O_APPEND;
	if (l_flags & ANDROID_O_SYNC)
		bsd_flags |= O_FSYNC;
	if (l_flags & ANDROID_O_CLOEXEC)
		bsd_flags |= O_CLOEXEC;
	if (l_flags & ANDROID_O_NONBLOCK)
		bsd_flags |= O_NONBLOCK;
	if (l_flags & ANDROID_O_ASYNC)
		bsd_flags |= O_ASYNC;
	if (l_flags & ANDROID_O_CREAT)
		bsd_flags |= O_CREAT;
	if (l_flags & ANDROID_O_TRUNC)
		bsd_flags |= O_TRUNC;
	if (l_flags & ANDROID_O_EXCL)
		bsd_flags |= O_EXCL;
	if (l_flags & ANDROID_O_NOCTTY)
		bsd_flags |= O_NOCTTY;
	if (l_flags & ANDROID_O_DIRECT)
		bsd_flags |= O_DIRECT;
	if (l_flags & ANDROID_O_NOFOLLOW)
		bsd_flags |= O_NOFOLLOW;
	if (l_flags & ANDROID_O_DIRECTORY)
		bsd_flags |= O_DIRECTORY;
	if (l_flags & ANDROID_O_PATH)
		bsd_flags |= O_PATH;
	return (bsd_flags);
}

static int
android_openat(struct thread *td, void *uap)
{
	struct android_openat_args *uarg = uap;
	const char *path;
	int bsd_flags, dirfd, error;

	bsd_flags = android_openflags((int)uarg->flags);
	dirfd = (int)uarg->fd;
	if (dirfd == ANDROID_AT_FDCWD)
		dirfd = AT_FDCWD;
	path = (const char *)(uintptr_t)uarg->path;
	do {
		error = kern_openat(td, dirfd, path, UIO_USERSPACE, bsd_flags,
		    (int)uarg->mode);
	} while (error == ERELOOKUP);
	if (error == EMLINK)
		error = ELOOP;
	return (error);
}

static int
android_futex(struct thread *td, void *uap)
{
	struct android_futex_args *uarg = uap;
	struct _umtx_time ut, *utp;
	struct timespec ts;
	uint32_t *uaddr;
	int error, op, private;

	uaddr = (uint32_t *)(uintptr_t)uarg->uaddr;
	if (((uintptr_t)uaddr & (sizeof(*uaddr) - 1)) != 0)
		return (EINVAL);
	op = (int)uarg->op;
	private = (op & ANDROID_FUTEX_PRIVATE_FLAG) != 0;
	op &= ~ANDROID_FUTEX_PRIVATE_FLAG;
	switch (op) {
	case ANDROID_FUTEX_WAIT:
		utp = NULL;
		if (uarg->timeout != 0) {
			error = copyin((const void *)(uintptr_t)uarg->timeout,
			    &ts, sizeof(ts));
			if (error != 0)
				return (error);
			if (ts.tv_sec < 0 || ts.tv_nsec < 0 ||
			    ts.tv_nsec >= 1000000000)
				return (EINVAL);
			ut._timeout = ts;
			ut._flags = 0;
			ut._clockid = CLOCK_MONOTONIC;
			utp = &ut;
		}
		error = kern_umtx_futex_wait(td, uaddr, (uint32_t)uarg->val,
		    utp, private);
		return (error);
	case ANDROID_FUTEX_WAKE:
		error = kern_umtx_futex_wake(td, uaddr, (int)uarg->val,
		    private);
		return (error);
	default:
		return (ENOSYS);
	}
}

static struct sysent android_sysent[] = {
	{ .sy_narg = 4, .sy_call = (sy_call_t *)android_openat,
	  .sy_auevent = AUE_OPENAT_RWTC, .sy_flags = SYF_CAPENABLED,
	  .sy_thrcnt = SY_THR_STATIC },
	{ .sy_narg = 1, .sy_call = (sy_call_t *)android_close,
	  .sy_auevent = AUE_CLOSE, .sy_flags = SYF_CAPENABLED,
	  .sy_thrcnt = SY_THR_STATIC },
	{ .sy_narg = 3, .sy_call = (sy_call_t *)android_read,
	  .sy_auevent = AUE_READ, .sy_flags = SYF_CAPENABLED,
	  .sy_thrcnt = SY_THR_STATIC },
	{ .sy_narg = 3, .sy_call = (sy_call_t *)android_write,
	  .sy_auevent = AUE_WRITE, .sy_flags = SYF_CAPENABLED,
	  .sy_thrcnt = SY_THR_STATIC },
	{ .sy_narg = 6, .sy_call = (sy_call_t *)android_futex,
	  .sy_auevent = AUE_NULL, .sy_flags = SYF_CAPENABLED,
	  .sy_thrcnt = SY_THR_STATIC },
	{ .sy_narg = 0, .sy_call = (sy_call_t *)android_getpid,
	  .sy_auevent = AUE_GETPID, .sy_flags = SYF_CAPENABLED,
	  .sy_thrcnt = SY_THR_STATIC },
	{ .sy_narg = 0, .sy_call = (sy_call_t *)android_gettid,
	  .sy_auevent = AUE_NULL, .sy_flags = SYF_CAPENABLED,
	  .sy_thrcnt = SY_THR_STATIC },
	/* Any other number. */
	{ .sy_narg = 0, .sy_call = (sy_call_t *)android_nosys,
	  .sy_auevent = AUE_NULL, .sy_flags = SYF_CAPENABLED,
	  .sy_thrcnt = SY_THR_STATIC },
};

struct sysent *
android_sysent_lookup(u_int code)
{
	static const u_int codes[] = {
		ANDROID_SYS_openat,
		ANDROID_SYS_close,
		ANDROID_SYS_read,
		ANDROID_SYS_write,
		ANDROID_SYS_futex,
		ANDROID_SYS_getpid,
		ANDROID_SYS_gettid,
	};
	u_int i;

	_Static_assert(nitems(android_sysent) == nitems(codes) + 1,
	    "android_sysent and codes do not match");
	for (i = 0; i < nitems(codes); i++) {
		if (code == codes[i])
			break;
	}
	return (&android_sysent[i]);
}

bool
android_sysent_contains(const struct sysent *callp)
{

	return (callp >= &android_sysent[0] &&
	    callp < &android_sysent[nitems(android_sysent)]);
}

/*
 * An Android system call returns a negative errno in x0.  It preserves all
 * other registers and the condition flags.
 */
void
android_set_syscall_retval(struct thread *td, int error)
{
	struct trapframe *frame;

	frame = td->td_frame;
	switch (error) {
	case 0:
		frame->tf_x[0] = td->td_retval[0];
		break;
	case ERESTART:
		frame->tf_elr -= 4;
		break;
	case EJUSTRETURN:
		break;
	default:
		if (error < 0 || error > ELAST)
			error = EINVAL;
		frame->tf_x[0] = linux_errtbl[error];
		break;
	}
}
