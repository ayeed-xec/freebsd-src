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
 * The device files of asysfs: bus/pci/devices, bus/usb/devices,
 * class/power_supply and class/thermal.  The walk of a directory gives
 * the name and the key of each entry, and a lookup walks the directory
 * and compares the names, so no name needs a parser.
 */

#include <sys/param.h>
#include <sys/systm.h>
#include <sys/bus.h>
#include <sys/callout.h>
#include <sys/condvar.h>
#include <sys/endian.h>
#include <sys/lock.h>
#include <sys/malloc.h>
#include <sys/mount.h>
#include <sys/mutex.h>
#include <sys/pciio.h>
#include <sys/priv.h>
#include <sys/proc.h>
#include <sys/sbuf.h>
#include <sys/sx.h>
#include <sys/sysctl.h>

#include <dev/acpica/acpiio.h>
#include <dev/pci/pcireg.h>
#include <dev/pci/pcivar.h>
#include <dev/usb/usb.h>
#include <dev/usb/usbdi.h>
#include <dev/usb/usb_core.h>
#include <dev/usb/usb_process.h>
#include <dev/usb/usb_device.h>
#include <dev/usb/usb_controller.h>
#include <dev/usb/usb_bus.h>

#include <fs/aprocfs/aprocfs.h>

/*
 * The config bytes of a PCI function: Linux shows the header to every
 * reader and the rest to a privileged one.
 */
#define	APROCFS_PCICFG		64
#define	APROCFS_PCICFG_PRIV	256

/* A PCI function as Linux names it: the domain, the bus and devfn. */
#define	APROCFS_PCIID(cfg)						\
	((cfg)->domain << 16 | (cfg)->bus << 8 |			\
	    (((cfg)->slot << 3 | (cfg)->func) & 0xff))

/* A USB device: the unit of its bus and its index on the bus. */
#define	APROCFS_USBID(unit, idx)	((u_int)(unit) << 8 | (idx))

/* A PCI function, copied under the bus topology lock. */
struct aprocfs_pci {
	uint32_t	ap_config[APROCFS_PCICFG_PRIV / 4];
	char		ap_driver[32];
	uint32_t	ap_domain;
	int		ap_cfglen;
	uint16_t	ap_device;
	uint16_t	ap_subdevice;
	uint16_t	ap_subvendor;
	uint16_t	ap_vendor;
	uint8_t		ap_bus;
	uint8_t		ap_class;
	uint8_t		ap_devfn;
	uint8_t		ap_progif;
	uint8_t		ap_revid;
	uint8_t		ap_subclass;
};

/* The copy of a USB device. */
struct aprocfs_usb {
	struct usb_device_descriptor au_desc;
	char		au_str[256];
	int		au_addr;
	int		au_bus;
};

/* A lookup: the name to find and the key that it gets. */
struct aprocfs_devfind {
	const char		*df_name;
	struct aprocfs_key	*df_key;
	size_t			 df_len;
	bool			 df_found;
};

static bool	aprocfs_devfind_cb(void *arg, const char *name,
		    const struct aprocfs_key *key);
static int	aprocfs_do_pci(struct thread *td,
		    const struct aprocfs_key *key, struct sbuf *sb);
static int	aprocfs_do_supply(struct thread *td,
		    const struct aprocfs_key *key, struct sbuf *sb);
static int	aprocfs_do_tzone(struct thread *td,
		    const struct aprocfs_key *key, struct sbuf *sb);
static int	aprocfs_do_usb(const struct aprocfs_key *key, struct sbuf *sb);
static int	aprocfs_pci_get(struct thread *td,
		    const struct aprocfs_key *key, struct aprocfs_pci *ap);
static void	aprocfs_pci_walk(aprocfs_walk_t *fn, void *arg);
static void	aprocfs_supply_walk(struct thread *td, aprocfs_walk_t *fn,
		    void *arg);
static int	aprocfs_sysint(struct thread *td, const char *name, int *vp);
static int	aprocfs_tztemp(struct thread *td, int unit, int *vp);
static void	aprocfs_tzone_walk(struct thread *td, aprocfs_walk_t *fn,
		    void *arg);
static int	aprocfs_usb_get(const struct aprocfs_key *key,
		    struct aprocfs_usb *au);
static void	aprocfs_usb_name(struct usb_device *udev, int unit,
		    char *name, size_t len);
static void	aprocfs_usb_walk(aprocfs_walk_t *fn, void *arg);

int
aprocfs_devwalk(struct thread *td, const struct aprocfs_key *dkey,
    aprocfs_walk_t *fn, void *arg)
{

	switch (dkey->ak_type) {
	case ASYSFS_PCIDEVS:
		aprocfs_pci_walk(fn, arg);
		return (0);
	case ASYSFS_USBDEVS:
		aprocfs_usb_walk(fn, arg);
		return (0);
	case ASYSFS_POWER:
		aprocfs_supply_walk(td, fn, arg);
		return (0);
	case ASYSFS_THERMAL:
		aprocfs_tzone_walk(td, fn, arg);
		return (0);
	default:
		return (ENOTDIR);
	}
}

static bool
aprocfs_devfind_cb(void *arg, const char *name, const struct aprocfs_key *key)
{
	struct aprocfs_devfind *df;

	df = arg;
	if (strlen(name) != df->df_len ||
	    memcmp(name, df->df_name, df->df_len) != 0)
		return (true);
	*df->df_key = *key;
	df->df_found = true;
	return (false);
}

int
aprocfs_devlookup(struct thread *td, const struct aprocfs_key *dkey,
    const char *name, size_t len, struct aprocfs_key *key)
{
	struct aprocfs_devfind df;
	int error;

	df.df_name = name;
	df.df_len = len;
	df.df_key = key;
	df.df_found = false;
	error = aprocfs_devwalk(td, dkey, aprocfs_devfind_cb, &df);
	if (error != 0)
		return (error);
	return (df.df_found ? 0 : ENOENT);
}

int
aprocfs_devfill(struct thread *td, const struct aprocfs_key *key,
    struct sbuf *sb)
{

	switch (key->ak_type) {
	case ASYSFS_PCIUEVENT:
	case ASYSFS_PCIVENDOR:
	case ASYSFS_PCIDEVICE:
	case ASYSFS_PCICLASS:
	case ASYSFS_PCISUBVENDOR:
	case ASYSFS_PCISUBDEVICE:
	case ASYSFS_PCIREVISION:
	case ASYSFS_PCICONFIG:
		return (aprocfs_do_pci(td, key, sb));
	case ASYSFS_USBUEVENT:
	case ASYSFS_USBIDVENDOR:
	case ASYSFS_USBIDPRODUCT:
	case ASYSFS_USBBUSNUM:
	case ASYSFS_USBDEVNUM:
	case ASYSFS_USBMANUFACTURER:
	case ASYSFS_USBPRODUCT:
		return (aprocfs_do_usb(key, sb));
	case ASYSFS_PSTYPE:
	case ASYSFS_PSONLINE:
	case ASYSFS_PSPRESENT:
	case ASYSFS_PSCAPACITY:
	case ASYSFS_PSSTATUS:
		return (aprocfs_do_supply(td, key, sb));
	case ASYSFS_TZTYPE:
	case ASYSFS_TZTEMP:
		return (aprocfs_do_tzone(td, key, sb));
	default:
		return (EINVAL);
	}
}

/* The PCI functions, in the order of pci_devq, as pciconf -l lists them. */
static void
aprocfs_pci_walk(aprocfs_walk_t *fn, void *arg)
{
	struct pci_devinfo *dinfo;
	struct aprocfs_key key;
	char name[16];
	pcicfgregs *cfg;

	memset(&key, 0, sizeof(key));
	key.ak_type = ASYSFS_PCIDEV;
	bus_topo_lock();
	STAILQ_FOREACH(dinfo, &pci_devq, pci_links) {
		cfg = &dinfo->cfg;
		/* The key has 16 bits for the domain. */
		if (cfg->domain > 0xffff)
			continue;
		key.ak_id = APROCFS_PCIID(cfg);
		snprintf(name, sizeof(name), "%04x:%02x:%02x.%x", cfg->domain,
		    cfg->bus, (key.ak_id & 0xff) >> 3, key.ak_id & 7);
		if (!fn(arg, name, &key))
			break;
	}
	bus_topo_unlock();
}

static int
aprocfs_pci_get(struct thread *td, const struct aprocfs_key *key,
    struct aprocfs_pci *ap)
{
	struct pci_devinfo *dinfo;
	pcicfgregs *cfg;
	int i;

	ap->ap_cfglen = 0;
	if (key->ak_type == ASYSFS_PCICONFIG)
		ap->ap_cfglen = priv_check(td, PRIV_DRIVER) == 0 ?
		    APROCFS_PCICFG_PRIV : APROCFS_PCICFG;
	cfg = NULL;
	bus_topo_lock();
	STAILQ_FOREACH(dinfo, &pci_devq, pci_links) {
		cfg = &dinfo->cfg;
		if (cfg->domain <= 0xffff && APROCFS_PCIID(cfg) == key->ak_id)
			break;
	}
	if (dinfo == NULL) {
		bus_topo_unlock();
		return (ENOENT);
	}
	ap->ap_domain = cfg->domain;
	ap->ap_bus = cfg->bus;
	ap->ap_devfn = key->ak_id & 0xff;
	ap->ap_vendor = cfg->vendor;
	ap->ap_device = cfg->device;
	ap->ap_subvendor = cfg->subvendor;
	ap->ap_subdevice = cfg->subdevice;
	ap->ap_class = cfg->baseclass;
	ap->ap_subclass = cfg->subclass;
	ap->ap_progif = cfg->progif;
	ap->ap_revid = cfg->revid;
	ap->ap_driver[0] = '\0';
	if (device_is_attached(cfg->dev))
		strlcpy(ap->ap_driver, device_get_name(cfg->dev),
		    sizeof(ap->ap_driver));
	for (i = 0; i < ap->ap_cfglen / 4; i++)
		ap->ap_config[i] = htole32(pci_read_config(cfg->dev, i * 4,
		    4));
	bus_topo_unlock();
	return (0);
}

static int
aprocfs_do_pci(struct thread *td, const struct aprocfs_key *key,
    struct sbuf *sb)
{
	struct aprocfs_pci ap;
	u_int class;
	int error;

	error = aprocfs_pci_get(td, key, &ap);
	if (error != 0)
		return (error);
	class = ap.ap_class << 16 | ap.ap_subclass << 8 | ap.ap_progif;
	switch (key->ak_type) {
	case ASYSFS_PCIUEVENT:
		if (ap.ap_driver[0] != '\0')
			sbuf_printf(sb, "DRIVER=%s\n", ap.ap_driver);
		sbuf_printf(sb, "PCI_CLASS=%X\nPCI_ID=%04X:%04X\n"
		    "PCI_SUBSYS_ID=%04X:%04X\nPCI_SLOT_NAME=%04x:%02x:%02x.%x\n"
		    "MODALIAS=pci:v%08Xd%08Xsv%08Xsd%08Xbc%02Xsc%02Xi%02X\n",
		    class, ap.ap_vendor, ap.ap_device, ap.ap_subvendor,
		    ap.ap_subdevice, ap.ap_domain, ap.ap_bus, ap.ap_devfn >> 3,
		    ap.ap_devfn & 7, ap.ap_vendor, ap.ap_device,
		    ap.ap_subvendor, ap.ap_subdevice, ap.ap_class,
		    ap.ap_subclass, ap.ap_progif);
		break;
	case ASYSFS_PCIVENDOR:
		sbuf_printf(sb, "0x%04x\n", ap.ap_vendor);
		break;
	case ASYSFS_PCIDEVICE:
		sbuf_printf(sb, "0x%04x\n", ap.ap_device);
		break;
	case ASYSFS_PCICLASS:
		sbuf_printf(sb, "0x%06x\n", class);
		break;
	case ASYSFS_PCISUBVENDOR:
		sbuf_printf(sb, "0x%04x\n", ap.ap_subvendor);
		break;
	case ASYSFS_PCISUBDEVICE:
		sbuf_printf(sb, "0x%04x\n", ap.ap_subdevice);
		break;
	case ASYSFS_PCIREVISION:
		sbuf_printf(sb, "0x%02x\n", ap.ap_revid);
		break;
	default:
		sbuf_bcat(sb, ap.ap_config, ap.ap_cfglen);
		break;
	}
	return (0);
}

/*
 * The name of a USB device as Linux gives it: usb<bus> for a root hub,
 * else <bus>-<port>[.<port>...], the ports from the root hub down.  Linux
 * counts the buses from 1.
 */
static void
aprocfs_usb_name(struct usb_device *udev, int unit, char *name, size_t len)
{
	uint8_t port[USB_HUB_MAX_DEPTH + 1];
	struct sbuf sb;
	int n;

	sbuf_new(&sb, name, len, SBUF_FIXEDLEN);
	if (udev->parent_hub == NULL) {
		sbuf_printf(&sb, "usb%d", unit + 1);
	} else {
		for (n = 0; udev->parent_hub != NULL && n < (int)nitems(port);
		    udev = udev->parent_hub)
			port[n++] = udev->port_no;
		sbuf_printf(&sb, "%d-%u", unit + 1, port[--n]);
		while (n > 0)
			sbuf_printf(&sb, ".%u", port[--n]);
	}
	(void)sbuf_finish(&sb);
}

/*
 * The USB devices of each bus.  usb_ref_lock keeps a device from being
 * freed, as for an open of its ugen node, so the walk must not sleep.
 */
static void
aprocfs_usb_walk(aprocfs_walk_t *fn, void *arg)
{
	struct aprocfs_key key;
	struct usb_device *udev;
	struct usb_bus *bus;
	char name[32];
	devclass_t dc;
	int idx, unit;
	bool more;

	dc = devclass_find("usbus");
	if (dc == NULL)
		return;
	memset(&key, 0, sizeof(key));
	key.ak_type = ASYSFS_USBDEV;
	more = true;
	mtx_lock(&usb_ref_lock);
	for (unit = 0; more && unit < devclass_get_maxunit(dc); unit++) {
		bus = devclass_get_softc(dc, unit);
		if (bus == NULL || bus->devices == NULL)
			continue;
		for (idx = USB_ROOT_HUB_ADDR; more && idx < bus->devices_max;
		    idx++) {
			udev = bus->devices[idx];
			if (udev == NULL || udev->state == USB_STATE_DETACHED)
				continue;
			aprocfs_usb_name(udev, unit, name, sizeof(name));
			key.ak_id = APROCFS_USBID(unit, idx);
			more = fn(arg, name, &key);
		}
	}
	mtx_unlock(&usb_ref_lock);
}

static int
aprocfs_usb_get(const struct aprocfs_key *key, struct aprocfs_usb *au)
{
	struct usb_device *udev;
	struct usb_bus *bus;
	const char *s;
	devclass_t dc;
	u_int idx;
	int error;
	uint8_t locked;

	dc = devclass_find("usbus");
	if (dc == NULL)
		return (ENOENT);
	idx = key->ak_id & 0xff;
	error = ENOENT;
	mtx_lock(&usb_ref_lock);
	bus = devclass_get_softc(dc, key->ak_id >> 8);
	udev = bus != NULL && bus->devices != NULL &&
	    idx < bus->devices_max ? bus->devices[idx] : NULL;
	if (udev != NULL && udev->state != USB_STATE_DETACHED &&
	    udev->refcount != USB_DEV_REF_MAX) {
		/* The control lock covers the strings of the device. */
		udev->refcount++;
		mtx_unlock(&usb_ref_lock);
		locked = usbd_ctrl_lock(udev);
		au->au_desc = udev->ddesc;
		au->au_bus = (key->ak_id >> 8) + 1;
		au->au_addr = udev->address;
		s = key->ak_type == ASYSFS_USBMANUFACTURER ?
		    udev->manufacturer : udev->product;
		strlcpy(au->au_str, s != NULL ? s : "", sizeof(au->au_str));
		if (locked != 0)
			usbd_ctrl_unlock(udev);
		mtx_lock(&usb_ref_lock);
		if (--udev->refcount == 0)
			cv_broadcast(&udev->ref_cv);
		error = 0;
	}
	mtx_unlock(&usb_ref_lock);
	return (error);
}

static int
aprocfs_do_usb(const struct aprocfs_key *key, struct sbuf *sb)
{
	struct aprocfs_usb au;
	int error;

	error = aprocfs_usb_get(key, &au);
	if (error != 0)
		return (error);
	switch (key->ak_type) {
	case ASYSFS_USBUEVENT:
		sbuf_printf(sb, "DEVTYPE=usb_device\nDRIVER=usb\n"
		    "PRODUCT=%x/%x/%x\nTYPE=%d/%d/%d\nBUSNUM=%03d\n"
		    "DEVNUM=%03d\n", UGETW(au.au_desc.idVendor),
		    UGETW(au.au_desc.idProduct), UGETW(au.au_desc.bcdDevice),
		    au.au_desc.bDeviceClass, au.au_desc.bDeviceSubClass,
		    au.au_desc.bDeviceProtocol, au.au_bus, au.au_addr);
		break;
	case ASYSFS_USBIDVENDOR:
		sbuf_printf(sb, "%04x\n", UGETW(au.au_desc.idVendor));
		break;
	case ASYSFS_USBIDPRODUCT:
		sbuf_printf(sb, "%04x\n", UGETW(au.au_desc.idProduct));
		break;
	case ASYSFS_USBBUSNUM:
		sbuf_printf(sb, "%d\n", au.au_bus);
		break;
	case ASYSFS_USBDEVNUM:
		sbuf_printf(sb, "%d\n", au.au_addr);
		break;
	default:
		sbuf_printf(sb, "%s\n", au.au_str);
		break;
	}
	return (0);
}

static int
aprocfs_sysint(struct thread *td, const char *name, int *vp)
{
	size_t len;

	len = sizeof(*vp);
	return (kernel_sysctlbyname(td, __DECONST(char *, name), vp, &len,
	    NULL, 0, NULL, 0));
}

/* The ACPI AC adapter and the batteries, which acpi_battery adds up. */
static void
aprocfs_supply_walk(struct thread *td, aprocfs_walk_t *fn, void *arg)
{
	struct aprocfs_key key;
	int v;

	memset(&key, 0, sizeof(key));
	key.ak_type = ASYSFS_SUPPLY;
	if (aprocfs_sysint(td, "hw.acpi.acline", &v) == 0) {
		key.ak_id = ASYSFS_SUPPLY_AC;
		if (!fn(arg, "AC", &key))
			return;
	}
	if (aprocfs_sysint(td, "hw.acpi.battery.units", &v) == 0 && v > 0) {
		key.ak_id = ASYSFS_SUPPLY_BAT;
		(void)fn(arg, "BAT0", &key);
	}
}

static int
aprocfs_do_supply(struct thread *td, const struct aprocfs_key *key,
    struct sbuf *sb)
{
	int error, life, state;

	switch (key->ak_type) {
	case ASYSFS_PSTYPE:
		sbuf_cat(sb, key->ak_id == ASYSFS_SUPPLY_AC ? "Mains\n" :
		    "Battery\n");
		return (0);
	case ASYSFS_PSONLINE:
		error = aprocfs_sysint(td, "hw.acpi.acline", &state);
		if (error == 0)
			sbuf_printf(sb, "%d\n", state != 0);
		return (error);
	default:
		break;
	}
	error = aprocfs_sysint(td, "hw.acpi.battery.state", &state);
	if (error == 0)
		error = aprocfs_sysint(td, "hw.acpi.battery.life", &life);
	if (error != 0)
		return (error);
	switch (key->ak_type) {
	case ASYSFS_PSPRESENT:
		sbuf_printf(sb, "%d\n", state != ACPI_BATT_STAT_NOT_PRESENT);
		break;
	case ASYSFS_PSCAPACITY:
		sbuf_printf(sb, "%d\n", MIN(MAX(life, 0), 100));
		break;
	default:
		if ((state & ACPI_BATT_STAT_INVALID) == ACPI_BATT_STAT_INVALID)
			sbuf_cat(sb, "Unknown\n");
		else if ((state & ACPI_BATT_STAT_CHARGING) != 0)
			sbuf_cat(sb, "Charging\n");
		else if ((state & ACPI_BATT_STAT_DISCHARG) != 0)
			sbuf_cat(sb, "Discharging\n");
		else if (life >= 100)
			sbuf_cat(sb, "Full\n");
		else
			sbuf_cat(sb, "Not charging\n");
		break;
	}
	return (0);
}

/* The temperature of an ACPI thermal zone, in tenths of a kelvin. */
static int
aprocfs_tztemp(struct thread *td, int unit, int *vp)
{
	char name[48];

	snprintf(name, sizeof(name), "hw.acpi.thermal.tz%d.temperature",
	    unit);
	return (aprocfs_sysint(td, name, vp));
}

static void
aprocfs_tzone_walk(struct thread *td, aprocfs_walk_t *fn, void *arg)
{
	struct aprocfs_key key;
	char name[32];
	devclass_t dc;
	int unit, v;

	dc = devclass_find("acpi_tz");
	if (dc == NULL)
		return;
	memset(&key, 0, sizeof(key));
	key.ak_type = ASYSFS_TZONE;
	for (unit = 0; unit < devclass_get_maxunit(dc); unit++) {
		if (aprocfs_tztemp(td, unit, &v) != 0)
			continue;
		snprintf(name, sizeof(name), "thermal_zone%d", unit);
		key.ak_id = unit;
		if (!fn(arg, name, &key))
			break;
	}
}

/* Linux shows a zone in millidegrees Celsius; ACPI zones are "acpitz". */
static int
aprocfs_do_tzone(struct thread *td, const struct aprocfs_key *key,
    struct sbuf *sb)
{
	int error, v;

	error = aprocfs_tztemp(td, key->ak_id, &v);
	if (error != 0)
		return (error);
	if (key->ak_type == ASYSFS_TZTYPE)
		sbuf_cat(sb, "acpitz\n");
	else
		sbuf_printf(sb, "%d\n", (v - 2731) * 100);
	return (0);
}
