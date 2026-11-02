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
 * A GEOM class for the ioprio(2) tests.  It makes one provider,
 * "ioprio_test", that reads as zeros and records the I/O priority tag of
 * the last read in the sysctl debug.ioprio_test_last.
 */

#include <sys/param.h>
#include <sys/systm.h>
#include <sys/bio.h>
#include <sys/kernel.h>
#include <sys/malloc.h>
#include <sys/module.h>
#include <sys/sysctl.h>

#include <geom/geom.h>

#define	IOPRIO_TEST_CLASS	"IOPRIO_TEST"
#define	IOPRIO_TEST_SIZE	(1024 * 1024)

static int ioprio_test_last = -1;
SYSCTL_INT(_debug, OID_AUTO, ioprio_test_last, CTLFLAG_RD,
    &ioprio_test_last, 0, "I/O priority tag of the last read");

static void
ioprio_test_start(struct bio *bp)
{
	if (bp->bio_cmd != BIO_READ) {
		g_io_deliver(bp, EOPNOTSUPP);
		return;
	}
	atomic_store_int(&ioprio_test_last, bp->bio_ioprio);
	/* The provider does not take unmapped requests. */
	bzero(bp->bio_data, bp->bio_length);
	bp->bio_completed = bp->bio_length;
	g_io_deliver(bp, 0);
}

static int
ioprio_test_access(struct g_provider *pp, int r, int w, int e)
{
	return (w > 0 ? EROFS : 0);
}

static void
ioprio_test_init(struct g_class *mp)
{
	struct g_provider *pp;
	struct g_geom *gp;

	g_topology_assert();
	gp = g_new_geomf(mp, "%s", "ioprio_test");
	gp->start = ioprio_test_start;
	gp->access = ioprio_test_access;
	pp = g_new_providerf(gp, "%s", "ioprio_test");
	pp->mediasize = IOPRIO_TEST_SIZE;
	pp->sectorsize = DEV_BSIZE;
	g_error_provider(pp, 0);
}

static int
ioprio_test_destroy_geom(struct gctl_req *req, struct g_class *mp,
    struct g_geom *gp)
{
	g_topology_assert();
	g_wither_geom(gp, ENXIO);
	return (0);
}

static struct g_class ioprio_test_class = {
	.name = IOPRIO_TEST_CLASS,
	.version = G_VERSION,
	.init = ioprio_test_init,
	.destroy_geom = ioprio_test_destroy_geom,
};

DECLARE_GEOM_CLASS(ioprio_test_class, ioprio_bio_test);
