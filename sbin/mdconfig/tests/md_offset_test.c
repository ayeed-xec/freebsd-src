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

#include <sys/param.h>
#include <sys/disk.h>
#include <sys/ioctl.h>
#include <sys/mdioctl.h>

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <atf-c.h>

#define	IMG_FILE	"md_offset.img"
#define	UNITS_FILE	"md_offset.units"
#define	IMG_SIZE	(64 * 1024)
#define	SECT		512

static char img_path[PATH_MAX];

/*
 * Make the backing file: sector n of the file holds the byte n + 1, so
 * each sector can be told from the others.
 */
static void
img_create(void)
{
	char buf[SECT];
	int fd, i;

	fd = open(IMG_FILE, O_RDWR | O_CREAT | O_TRUNC, 0600);
	ATF_REQUIRE(fd >= 0);
	for (i = 0; i < IMG_SIZE / SECT; i++) {
		memset(buf, i + 1, sizeof(buf));
		ATF_REQUIRE_EQ(SECT, write(fd, buf, sizeof(buf)));
	}
	ATF_REQUIRE_EQ(0, close(fd));
	ATF_REQUIRE(realpath(IMG_FILE, img_path) != NULL);
}

static int
mdctl_open(void)
{
	int fd;

	fd = open("/dev/" MDCTL_NAME, O_RDWR);
	if (fd < 0 && errno == ENOENT)
		atf_tc_skip("md(4) is not in the kernel");
	ATF_REQUIRE_MSG(fd >= 0, "open: %s", strerror(errno));
	return (fd);
}

static void
mdio_init(struct md_ioctl *mdio, enum md_types type, off_t mediasize)
{
	memset(mdio, 0, sizeof(*mdio));
	mdio->md_version = MDIOVERSION;
	mdio->md_type = type;
	mdio->md_mediasize = mediasize;
	mdio->md_options = MD_AUTOUNIT;
	if (type == MD_VNODE)
		mdio->md_file = img_path;
}

/*
 * Attach a disk and return 0 or the errno.  Each unit that the kernel
 * makes goes in a file, so the cleanup can detach it.
 */
static int
md_attach(int ctl, struct md_ioctl *mdio)
{
	FILE *f;

	if (ioctl(ctl, MDIOCATTACH, mdio) != 0)
		return (errno);
	f = fopen(UNITS_FILE, "a");
	ATF_REQUIRE(f != NULL);
	fprintf(f, "%u\n", mdio->md_unit);
	ATF_REQUIRE_EQ(0, fclose(f));
	return (0);
}

static void
md_cleanup(void)
{
	struct md_ioctl mdio;
	FILE *f;
	unsigned unit;
	int ctl;

	f = fopen(UNITS_FILE, "r");
	if (f == NULL)
		return;
	ctl = open("/dev/" MDCTL_NAME, O_RDWR);
	while (ctl >= 0 && fscanf(f, "%u", &unit) == 1) {
		memset(&mdio, 0, sizeof(mdio));
		mdio.md_version = MDIOVERSION;
		mdio.md_unit = unit;
		mdio.md_options = MD_FORCE;
		(void)ioctl(ctl, MDIOCDETACH, &mdio);
	}
	if (ctl >= 0)
		close(ctl);
	fclose(f);
}

static int
md_dev_open(unsigned unit)
{
	char path[32];
	int fd;

	snprintf(path, sizeof(path), "/dev/%s%u", MD_NAME, unit);
	fd = open(path, O_RDWR);
	ATF_REQUIRE_MSG(fd >= 0, "open %s: %s", path, strerror(errno));
	return (fd);
}

static void
check_sector(int fd, off_t off, int val)
{
	char buf[SECT], want[SECT];

	memset(want, val, sizeof(want));
	ATF_REQUIRE_EQ(SECT, pread(fd, buf, sizeof(buf), off));
	ATF_REQUIRE_MSG(memcmp(buf, want, sizeof(buf)) == 0,
	    "sector at %jd: got 0x%02x, want 0x%02x", (intmax_t)off,
	    (unsigned char)buf[0], val);
}

ATF_TC_WITH_CLEANUP(offset_rw);
ATF_TC_HEAD(offset_rw, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "I/O to a vnode disk with MD_OFFSET goes to the file at the offset");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(offset_rw, tc)
{
	struct md_ioctl mdio;
	char buf[SECT];
	off_t size;
	int ctl, dev, fd, i;

	img_create();
	ctl = mdctl_open();
	mdio_init(&mdio, MD_VNODE, IMG_SIZE - 4096);
	mdio.md_options |= MD_OFFSET;
	mdio.md_offset = 4096;
	ATF_REQUIRE_EQ(0, md_attach(ctl, &mdio));

	dev = md_dev_open(mdio.md_unit);
	ATF_REQUIRE_EQ(0, ioctl(dev, DIOCGMEDIASIZE, &size));
	ATF_REQUIRE_EQ(IMG_SIZE - 4096, size);
	check_sector(dev, 0, 4096 / SECT + 1);
	check_sector(dev, size - SECT, IMG_SIZE / SECT);

	memset(buf, 0xee, sizeof(buf));
	ATF_REQUIRE_EQ(SECT, pwrite(dev, buf, sizeof(buf), 0));
	ATF_REQUIRE_EQ(0, close(dev));

	fd = open(IMG_FILE, O_RDONLY);
	ATF_REQUIRE(fd >= 0);
	for (i = 0; i < 4096 / SECT; i++)
		check_sector(fd, i * SECT, i + 1);
	check_sector(fd, 4096, 0xee);
	check_sector(fd, 4096 + SECT, 4096 / SECT + 2);
	ATF_REQUIRE_EQ(0, close(fd));
	ATF_REQUIRE_EQ(0, close(ctl));
}
ATF_TC_CLEANUP(offset_rw, tc)
{
	md_cleanup();
}

ATF_TC_WITH_CLEANUP(offset_query);
ATF_TC_HEAD(offset_query, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "MDIOCQUERY gives MD_OFFSET and the offset of a vnode disk");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(offset_query, tc)
{
	struct md_ioctl mdio, q;
	char file[PATH_MAX];
	int ctl;

	img_create();
	ctl = mdctl_open();
	mdio_init(&mdio, MD_VNODE, 16 * SECT);
	mdio.md_options |= MD_OFFSET;
	mdio.md_offset = 8192;
	ATF_REQUIRE_EQ(0, md_attach(ctl, &mdio));

	memset(&q, 0, sizeof(q));
	q.md_version = MDIOVERSION;
	q.md_unit = mdio.md_unit;
	q.md_file = file;
	ATF_REQUIRE_EQ(0, ioctl(ctl, MDIOCQUERY, &q));
	ATF_REQUIRE_EQ(MD_VNODE, q.md_type);
	ATF_REQUIRE((q.md_options & MD_OFFSET) != 0);
	ATF_REQUIRE_EQ(8192, q.md_offset);
	ATF_REQUIRE_EQ(16 * SECT, q.md_mediasize);
	ATF_REQUIRE_STREQ(img_path, file);
	ATF_REQUIRE_EQ(0, close(ctl));
}
ATF_TC_CLEANUP(offset_query, tc)
{
	md_cleanup();
}

ATF_TC_WITH_CLEANUP(offset_einval_type);
ATF_TC_HEAD(offset_einval_type, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "MD_OFFSET on a disk that is not a vnode disk fails with EINVAL");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(offset_einval_type, tc)
{
	struct md_ioctl mdio;
	int ctl;

	ctl = mdctl_open();
	mdio_init(&mdio, MD_MALLOC, 1024 * 1024);
	mdio.md_options |= MD_OFFSET;
	ATF_REQUIRE_EQ(EINVAL, md_attach(ctl, &mdio));
	mdio_init(&mdio, MD_SWAP, 1024 * 1024);
	mdio.md_options |= MD_OFFSET;
	ATF_REQUIRE_EQ(EINVAL, md_attach(ctl, &mdio));
	mdio_init(&mdio, MD_NULL, 1024 * 1024);
	mdio.md_options |= MD_OFFSET;
	ATF_REQUIRE_EQ(EINVAL, md_attach(ctl, &mdio));
	ATF_REQUIRE_EQ(0, close(ctl));
}
ATF_TC_CLEANUP(offset_einval_type, tc)
{
	md_cleanup();
}

ATF_TC_WITH_CLEANUP(offset_einval_value);
ATF_TC_HEAD(offset_einval_value, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "A negative or unaligned offset fails with EINVAL");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(offset_einval_value, tc)
{
	struct md_ioctl mdio;
	int ctl;

	img_create();
	ctl = mdctl_open();
	mdio_init(&mdio, MD_VNODE, 8 * SECT);
	mdio.md_options |= MD_OFFSET;
	mdio.md_offset = 100;
	ATF_REQUIRE_EQ(EINVAL, md_attach(ctl, &mdio));
	mdio_init(&mdio, MD_VNODE, 8 * SECT);
	mdio.md_options |= MD_OFFSET;
	mdio.md_offset = -SECT;
	ATF_REQUIRE_EQ(EINVAL, md_attach(ctl, &mdio));
	mdio_init(&mdio, MD_VNODE, 8 * 4096);
	mdio.md_sectorsize = 4096;
	mdio.md_options |= MD_OFFSET;
	mdio.md_offset = SECT;
	ATF_REQUIRE_EQ(EINVAL, md_attach(ctl, &mdio));
	ATF_REQUIRE_EQ(0, close(ctl));
}
ATF_TC_CLEANUP(offset_einval_value, tc)
{
	md_cleanup();
}

ATF_TC_WITH_CLEANUP(offset_einval_size);
ATF_TC_HEAD(offset_einval_size, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "A disk that goes past the end of the file fails with EINVAL");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(offset_einval_size, tc)
{
	struct md_ioctl mdio;
	int ctl;

	img_create();
	ctl = mdctl_open();
	mdio_init(&mdio, MD_VNODE, IMG_SIZE - 4096 + SECT);
	mdio.md_options |= MD_OFFSET;
	mdio.md_offset = 4096;
	ATF_REQUIRE_EQ(EINVAL, md_attach(ctl, &mdio));
	mdio_init(&mdio, MD_VNODE, SECT);
	mdio.md_options |= MD_OFFSET;
	mdio.md_offset = 2 * IMG_SIZE;
	ATF_REQUIRE_EQ(EINVAL, md_attach(ctl, &mdio));
	mdio_init(&mdio, MD_VNODE, SECT);
	mdio.md_options |= MD_OFFSET;
	mdio.md_offset = IMG_SIZE;
	ATF_REQUIRE_EQ(EINVAL, md_attach(ctl, &mdio));
	ATF_REQUIRE_EQ(0, close(ctl));
}
ATF_TC_CLEANUP(offset_einval_size, tc)
{
	md_cleanup();
}

ATF_TC_WITH_CLEANUP(offset_resize);
ATF_TC_HEAD(offset_resize, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "MDIOCRESIZE keeps a vnode disk with an offset inside the file");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(offset_resize, tc)
{
	struct md_ioctl mdio, r;
	int ctl;

	img_create();
	ctl = mdctl_open();
	mdio_init(&mdio, MD_VNODE, 8 * SECT);
	mdio.md_options |= MD_OFFSET;
	mdio.md_offset = 4096;
	ATF_REQUIRE_EQ(0, md_attach(ctl, &mdio));

	memset(&r, 0, sizeof(r));
	r.md_version = MDIOVERSION;
	r.md_unit = mdio.md_unit;
	r.md_mediasize = IMG_SIZE - 4096;
	ATF_REQUIRE_EQ(0, ioctl(ctl, MDIOCRESIZE, &r));
	r.md_mediasize = IMG_SIZE - 4096 + SECT;
	ATF_REQUIRE_ERRNO(EINVAL, ioctl(ctl, MDIOCRESIZE, &r) == -1);
	r.md_mediasize = IMG_SIZE - 4096;
	r.md_options = MD_OFFSET;
	ATF_REQUIRE_ERRNO(EINVAL, ioctl(ctl, MDIOCRESIZE, &r) == -1);
	ATF_REQUIRE_EQ(0, close(ctl));
}
ATF_TC_CLEANUP(offset_resize, tc)
{
	md_cleanup();
}

ATF_TC_WITH_CLEANUP(nooffset_junk);
ATF_TC_HEAD(nooffset_junk, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Without MD_OFFSET the kernel ignores md_offset and the pad");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(nooffset_junk, tc)
{
	struct md_ioctl mdio, q;
	char file[PATH_MAX];
	off_t size;
	int ctl, dev;

	img_create();
	ctl = mdctl_open();
	mdio_init(&mdio, MD_VNODE, IMG_SIZE);
	mdio.md_offset = 4096 + 100;
	memset(mdio.md_pad, 0xa5, sizeof(mdio.md_pad));
	ATF_REQUIRE_EQ(0, md_attach(ctl, &mdio));

	dev = md_dev_open(mdio.md_unit);
	ATF_REQUIRE_EQ(0, ioctl(dev, DIOCGMEDIASIZE, &size));
	ATF_REQUIRE_EQ(IMG_SIZE, size);
	check_sector(dev, 0, 1);
	check_sector(dev, IMG_SIZE - SECT, IMG_SIZE / SECT);
	ATF_REQUIRE_EQ(0, close(dev));

	memset(&q, 0, sizeof(q));
	q.md_version = MDIOVERSION;
	q.md_unit = mdio.md_unit;
	q.md_file = file;
	q.md_offset = 12345;
	ATF_REQUIRE_EQ(0, ioctl(ctl, MDIOCQUERY, &q));
	ATF_REQUIRE((q.md_options & MD_OFFSET) == 0);
	ATF_REQUIRE_EQ(0, q.md_offset);
	ATF_REQUIRE_EQ(IMG_SIZE, q.md_mediasize);
	ATF_REQUIRE_EQ(0, close(ctl));
}
ATF_TC_CLEANUP(nooffset_junk, tc)
{
	md_cleanup();
}

ATF_TP_ADD_TCS(tp)
{
	ATF_TP_ADD_TC(tp, offset_rw);
	ATF_TP_ADD_TC(tp, offset_query);
	ATF_TP_ADD_TC(tp, offset_einval_type);
	ATF_TP_ADD_TC(tp, offset_einval_value);
	ATF_TP_ADD_TC(tp, offset_einval_size);
	ATF_TP_ADD_TC(tp, offset_resize);
	ATF_TP_ADD_TC(tp, nooffset_junk);
	return (atf_no_error());
}
