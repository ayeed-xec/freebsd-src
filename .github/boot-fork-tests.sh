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
# usage: .github/boot-fork-tests.sh root-dir obj-dir
#
# Start the amd64 kernel and the tests of this branch in QEMU and run the
# tests that the branch adds or changes with kyua(1).
#
# root-dir	DESTDIR of "make installworld installkernel distribution"
# obj-dir	object directory with the makefs(8) and mkimg(1) of the toolchain
#
# Unlike boot-test.sh, which runs the release tests on a release user land,
# this runs the tests built from this tree on the user land built from this
# tree, so the tests of new system calls and subsystems are present.  The
# fork's kernel modules are loaded before the tests start; tests that need a
# module that does not load fail and are reported.
#
# The guest writes its results to a second disk and powers off.  A panic
# restarts the guest, which stops QEMU.  The result is a failure after a
# panic, without a complete report, or if a test fails that is not in
# fork-tests.known.
#
# The log is public.  It has no console text from the first sign of a kernel
# fault or from the start of the tests on, and only the names of failed tests.
#
# Exit 0 without a new failure, 1 with one, 2 for an error.

set -eu
export LC_ALL=C

# The directories of /usr/tests to run.  Keep each list on one line: it is
# expanded into the rc.local heredoc below, where a newline ends the command.
tests="sys/kern sys/vm sys/posixshm sys/aio sys/file sys/fs sys/netinet sys/mac sys/audit sys/kqueue"
# The kernel has MAC_MAX_SLOTS (4) per-policy label slots: mac_sebsd,
# mac_privsets, mac_test and mac_partition use all four.  The other MAC
# policies do not need a slot.
modules="aprocfs nullfs mac_sebsd mac_privsets mac_test mac_partition mac_do mac_ipacl mac_bsdextended mac_portacl ioprio_bio_test"
OVMF=${OVMF:-/usr/share/OVMF/OVMF_CODE_4M.fd}
QEMU=${QEMU:-qemu-system-x86_64}
known=$(cd "$(dirname "$0")" && pwd)/fork-tests.known
fault="panic|fatal|[^e]fault|kernel trap|kassert|assertion|kdb: |lock order"
fault="$fault|modified after free|stopped at"

if [ $# -ne 2 ]; then
	echo "usage: boot-fork-tests.sh root-dir obj-dir" >&2
	exit 2
fi
rootdir=$1
obj=$(cd "$2" && pwd)
artifacts=${FORK_TESTS_ARTIFACTS:-$PWD/fork-tests-artifacts}
tmp=$(mktemp -d) || exit 2
console=$tmp/console
trap '
	mkdir -p "$artifacts"
	cp "$console" "$artifacts/console.txt" 2> /dev/null || true
	cp "$tmp/results/kldstat.txt" "$artifacts/kldstat.txt" 2> /dev/null || true
	cp "$tmp/results/kyua.txt" "$artifacts/kyua.txt" 2> /dev/null || true
	cp "$tmp/results/kyua-failed.txt" "$artifacts/kyua-failed.txt" 2> /dev/null || true
	rm -rf "$tmp"' EXIT
makefs=$(find "$obj" -path "*/legacy/*" -type f -name makefs | head -n 1)
mkimg=$(find "$obj" -path "*/legacy/*" -type f -name mkimg | head -n 1)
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
			print "A kernel fault or a test result:"
			print
			print "The rest is not shown: it can be a kernel fault."
			exit
		}
		/^FreeBSD fork-tests/ {
			print "The tests started."
			exit
		}
		{ print }' | tail -60
	echo "$*"
	exit 1
}

echo "== Make the disk image"
cp -a "$rootdir" "$tmp/root"
root=$tmp/root
mkdir -p "$tmp/esp/EFI/BOOT"
for d in $tests; do
	if ! test -e "$root/usr/tests/$d/Kyuafile"; then
		echo "no tests in $d" >&2
		exit 2
	fi
done
cp "$root/boot/loader.efi" "$tmp/esp/EFI/BOOT/BOOTX64.EFI"

cat > "$tmp/loader.conf" <<EOF
autoboot_delay="-1"
console="comconsole"
debug.debugger_on_panic="0"
hw.efi.poweroff="0"
kern.panic_reboot_wait_time="0"
# mac_ipacl enforces by default with an empty rule list, which refuses every
# address on an interface inside a jail; the tests/sys/mac/ipacl tests set
# their own rules and turn enforcement back on.
security.mac.ipacl.ipv4="0"
security.mac.ipacl.ipv6="0"
# mac_portacl refuses a bind to an address of a family other than AF_INET
# and AF_INET6 with EINVAL, and tests/sys/netinet/socket_afinet binds
# family 0; the tests/sys/mac/portacl tests turn enforcement on themselves.
security.mac.portacl.enabled="0"
EOF
# MAC policies refuse to load after boot; kyua does not load modules itself,
# so every module the tests need goes into loader.conf.
for m in $modules; do
	echo "${m}_load=\"YES\"" >> "$tmp/loader.conf"
done
cat > "$tmp/fstab" <<EOF
/dev/gpt/rootfs	/	ufs	rw	1	1
EOF
# No tmpfs on /tmp: the kyua work directory is /tmp, and the VM runs it on
# the root UFS image, where the tests pass.
cat > "$tmp/rc.conf" <<EOF
hostname="fork-tests"
sendmail_enable="NONE"
dumpdev="NO"
EOF
cat > "$tmp/rc.local" <<EOF
uname -a
echo "FreeBSD fork-tests \$(uname -r)" > /dev/console
mkdir /tmp/results
ifconfig lo0 inet 127.0.0.1 netmask 255.0.0.0 up
kldstat > /tmp/results/kldstat.txt 2>&1
cat /tmp/results/kldstat.txt > /dev/console
cd /usr/tests
kyua test $tests > /tmp/results/kyua.txt 2>&1
kyua report --verbose --results-filter=failed > /tmp/results/kyua-failed.txt 2>&1
tar -cf /dev/vtbd1 -C /tmp/results .
shutdown -p now
EOF
cp "$tmp/loader.conf" "$root/boot/loader.conf"
cp "$tmp/fstab" "$tmp/rc.conf" "$tmp/rc.local" "$root/etc/"

# A cross-build installs with NO_ROOT: owners and modes are in METALOG.
# makefs takes them from there; the files added here are not in it yet.
metal=
if [ -f "$root/METALOG" ]; then
	metal=$tmp/METALOG
	cp "$root/METALOG" "$metal"
	for f in boot/loader.conf etc/fstab etc/rc.conf etc/rc.local; do
		echo "./$f type=file uname=root gname=wheel mode=0644" \
		    >> "$metal"
	done
fi
if [ -n "$metal" ]; then
	# installworld, installkernel and distribution each append to METALOG,
	# so paths they share appear more than once: -DD accepts that quietly.
	( cd "$root" && "$makefs" -DD -N "$root/etc" -t ffs -B little -s 7g \
	    -f 200000 -o version=2 "$tmp/root.img" "$metal" )
else
	"$makefs" -t ffs -B little -s 7g -f 200000 -o version=2 \
	    "$tmp/root.img" "$root"
fi
rm -rf "$root"
"$makefs" -t msdos -s 40m -o fat_type=16 "$tmp/esp.img" "$tmp/esp"
"$mkimg" -s gpt -p "efi:=$tmp/esp.img" \
    -p "freebsd-ufs/rootfs:=$tmp/root.img" -o "$tmp/disk.img"
rm "$tmp/root.img"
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
timeout "$limit" "$QEMU" -machine q35 -accel "$accel" \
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
tar -xf "$tmp/results.img" -C "$tmp/results" 2> /dev/null || true
if [ ! -s "$tmp/results/kyua.txt" ]; then
	fail "The guest gave no report."
fi

echo "== Results"
grep -a -m 1 '^FreeBSD fork-tests' "$console" || true
for m in $modules; do
	if ! grep -aq " $m\.ko" "$tmp/results/kldstat.txt" 2> /dev/null; then
		echo "A kernel module did not load: $m"
		exit 1
	fi
done
if grep -aq 'module_register_init: MOD_LOAD' "$console"; then
	echo "A kernel module failed to initialize."
	exit 1
fi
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
