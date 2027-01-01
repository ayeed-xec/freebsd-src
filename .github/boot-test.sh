#!/bin/sh
#
# Copyright (c) 2026 Ayeed Shaikh <Ayeed.AI10@race.reva.edu.in>
#
# SPDX-License-Identifier: BSD-2-Clause
#
# Redistribution and use in source and binary forms, with or without
# modification, are permitted provided that the following conditions
# are met:
# 1. Redistributions of source code must retain the above copyright
#    notice, this list of conditions and the following disclaimer.
# 2. Redistributions in binary form must reproduce the above copyright
#    notice, this list of conditions and the following disclaimer in the
#    documentation and/or other materials provided with the distribution.
#
# THIS SOFTWARE IS PROVIDED BY THE AUTHOR AND CONTRIBUTORS ``AS IS'' AND
# ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
# IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
# ARE DISCLAIMED.  IN NO EVENT SHALL THE AUTHOR OR CONTRIBUTORS BE LIABLE
# FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
# DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
# OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
# HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
# LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
# OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
# SUCH DAMAGE.
#
# usage: .github/boot-test.sh kernel-dir dist-dir obj-dir
#
# Start a new amd64 kernel in QEMU and run a set of kyua(1) tests.
#
# kernel-dir	DESTDIR of "make installkernel"
# dist-dir	base.txz and tests.txz of the FreeBSD release
# obj-dir	object directory with makefs(8) and mkimg(1)
#
# The tests are those of the release, so a test that only this branch has
# does not run.  The guest writes its results to a second disk and powers
# off.  A panic restarts the guest, which stops QEMU.  The result is a
# failure after a panic, without a complete report, or if a test fails that
# is not in boot-test.known.
#
# The log is public.  It has no console text from the first sign of a kernel
# fault or from the start of the tests on, and only the names of failed tests.
#
# Exit 0 without a new failure, 1 with one, 2 for an error.

set -eu
export LC_ALL=C

# The directories of /usr/tests to run.
tests="sys/kern sys/vm sys/posixshm sys/aio"
OVMF=/usr/share/OVMF/OVMF_CODE_4M.fd
known=$(cd "$(dirname "$0")" && pwd)/boot-test.known
fault="panic|fatal|[^e]fault|kernel trap|kassert|assertion|kdb: |lock order"
fault="$fault|modified after free|stopped at"

if [ $# -ne 3 ]; then
	echo "usage: boot-test.sh kernel-dir dist-dir obj-dir" >&2
	exit 2
fi
kernel=$1
dist=$2
obj=$3
artifacts=${FORK_CHECKS_ARTIFACTS:-$PWD/fork-checks-artifacts}
tmp=$(mktemp -d) || exit 2
console=$tmp/console
trap '
	mkdir -p "$artifacts"
	cp "$console" "$artifacts/console.txt" 2> /dev/null || true
	sudo cp "$tmp/results/kyua.txt" "$artifacts/kyua.txt" 2> /dev/null || true
	sudo cp "$tmp/results/kyua-failed.txt" "$artifacts/kyua-failed.txt" 2> /dev/null || true
	sudo rm -rf "$tmp"' EXIT
makefs=$(find "$obj" -path "*/legacy/*" -type f -name makefs)
mkimg=$(find "$obj" -path "*/legacy/*" -type f -name mkimg)
if [ ! -x "$makefs" ] || [ ! -x "$mkimg" ]; then
	echo "no makefs or mkimg in $obj" >&2
	exit 2
fi

# Show the end of the boot messages.  Stop at the first sign of a kernel fault
# and at the start of the tests, because a test can cause a fault.
fail()
{
	tr -d '\r' < "$console" | awk -v fault="$fault" '
		tolower($0) ~ fault {
			print "The rest is not shown: it can be a kernel fault."
			exit
		}
		/^FreeBSD boot-test/ {
			print "The tests started."
			exit
		}
		{ print }' | tail -60
	echo "$*"
	exit 1
}

echo "== Make the disk image"
root=$tmp/root
mkdir -p "$root" "$tmp/esp/EFI/BOOT"
for f in base tests; do
	sudo tar --numeric-owner --warning=no-unknown-keyword \
	    -xpf "$dist/$f.txz" -C "$root"
done
for d in $tests; do
	if ! sudo test -e "$root/usr/tests/$d/Kyuafile"; then
		echo "no tests in $d" >&2
		exit 2
	fi
done
sudo cp -R "$kernel/boot/kernel" "$root/boot/"
cp "$root/boot/loader.efi" "$tmp/esp/EFI/BOOT/BOOTX64.EFI"

cat > "$tmp/loader.conf" <<EOF
autoboot_delay="-1"
console="comconsole"
debug.debugger_on_panic="0"
hw.efi.poweroff="0"
kern.panic_reboot_wait_time="0"
EOF
cat > "$tmp/fstab" <<EOF
/dev/gpt/rootfs	/	ufs	rw	1	1
tmpfs	/tmp	tmpfs	rw,mode=1777	0	0
EOF
cat > "$tmp/rc.conf" <<EOF
hostname="boot-test"
sendmail_enable="NONE"
dumpdev="NO"
EOF
cat > "$tmp/rc.local" <<EOF
uname -a
mkdir /tmp/results
cd /usr/tests
kyua test $tests > /tmp/results/kyua.txt 2>&1
kyua report --verbose --results-filter=failed > /tmp/results/kyua-failed.txt 2>&1
tar -cf /dev/vtbd1 -C /tmp/results .
shutdown -p now
EOF
sudo cp "$tmp/loader.conf" "$root/boot/loader.conf"
sudo cp "$tmp/fstab" "$tmp/rc.conf" "$tmp/rc.local" "$root/etc/"

sudo "$makefs" -t ffs -B little -s 4g -f 20000 -o version=2 \
    "$tmp/root.img" "$root"
sudo rm -rf "$root"
"$makefs" -t msdos -s 40m -o fat_type=16 "$tmp/esp.img" "$tmp/esp"
sudo "$mkimg" -s gpt -p "efi:=$tmp/esp.img" \
    -p "freebsd-ufs/rootfs:=$tmp/root.img" -o "$tmp/disk.img"
sudo rm "$tmp/root.img"
truncate -s 64m "$tmp/results.img"

if [ -e /dev/kvm ]; then
	echo "== Start the kernel with KVM"
	accel=kvm
	limit=2400
else
	echo "== Start the kernel WITHOUT KVM, in slow emulation"
	accel=tcg
	limit=7200
fi
rc=0
sudo timeout "$limit" qemu-system-x86_64 -machine q35 -accel "$accel" \
    -cpu max -smp 4 -m 4g -nodefaults -display none -serial stdio -no-reboot \
    -drive "if=pflash,format=raw,readonly=on,file=$OVMF" \
    -drive "if=virtio,format=raw,file=$tmp/disk.img" \
    -drive "if=virtio,format=raw,file=$tmp/results.img" \
    < /dev/null > "$console" 2>&1 || rc=$?
if [ "$rc" -ne 0 ]; then
	fail "QEMU ended with $rc (124 is the time limit)."
fi
# ACPI prints this line at the end of a clean power off.
if grep -aqE 'panic: |Fatal (trap|double fault)' "$console" ||
    ! grep -aq 'Powering system off' "$console"; then
	fail "The kernel did not power off cleanly."
fi
mkdir "$tmp/results"
sudo tar -xf "$tmp/results.img" -C "$tmp/results" 2> /dev/null || true
if [ ! -s "$tmp/results/kyua.txt" ]; then
	fail "The guest gave no report."
fi

echo "== Results"
grep -a -m 1 '^FreeBSD boot-test' "$console" || true
awk '
	FILENAME == ARGV[1] {
		if (!/^#/ && NF > 0)
			known[$1] = 1
		next
	}
	/^[0-9]+\/[0-9]+ passed \(/ { done = 1 }
	$2 == "->" {
		sub(/:$/, "", $3)
		n[$3]++
		if ($3 != "failed" && $3 != "broken")
			next
		if ($1 in known) {
			print "known: " $1
			next
		}
		print "NEW: " $1 " " $3
		bad = 1
	}
	END {
		for (r in n)
			print n[r], r
		if (!done || n["passed"] == 0) {
			print "The run is not complete."
			bad = 1
		}
		exit bad
	}' "$known" "$tmp/results/kyua.txt"
