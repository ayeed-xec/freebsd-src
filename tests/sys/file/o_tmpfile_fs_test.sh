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

fs_head()
{
	atf_set "require.user" "root"
	atf_set "require.progs" "mdconfig newfs mount umount"
	atf_set "timeout" "180"
}

disk()
{
	atf_check truncate -s "${1:-64m}" image
	atf_check -o save:md.unit mdconfig -a -t vnode -f "$(pwd)/image"
	device="/dev/$(cat md.unit)"
	atf_check mkdir mnt
}

ufs_mount()
{
	disk
	case " $* " in
	*" -j "*)
		atf_check -o ignore -e match:'soft updates journaling set' \
		    newfs "$@" "$device"
		;;
	*)
		atf_check -o ignore newfs "$@" "$device"
		;;
	esac
	atf_check mount "$device" "$(pwd)/mnt"
	atf_check chmod 0777 mnt
}

# GEOM makes the journal provider on a later taste; wait for it.
journal_wait()
{
	for i in $(jot 50); do
		[ -c "$1.journal" ] && return
		sleep 0.2
	done
	atf_fail "no provider $1.journal"
}

# UFS on a gjournal provider; gjournal wants a journal of 100 MB or more.
# With -h the journal attaches to this disk name only, not to its ufsid
# label.  The argument is the UFS version.
gjournal_mount()
{
	disk 256m
	atf_check -o ignore -e ignore gjournal label -h -s 128m "$device"
	journal_wait "$device"
	atf_check -o ignore newfs -O "${1:-2}" -J "$device.journal"
	atf_check mount -o async "$device.journal" "$(pwd)/mnt"
	atf_check chmod 0777 mnt
}

# Attach the crash image as a disk, as fsck_ffs -p checks disks only.
crash_disk()
{
	atf_check -o save:image.unit mdconfig -a -t vnode -f "$(pwd)/crash.img"
	crashdev="/dev/$(cat image.unit)"
}

# Check a crash image: the recovery of fsck_ffs -p, then a full check that
# finds no unreferenced inode.
crash_check()
{
	atf_check -o save:recover.log -e ignore fsck_ffs -p "$1"
	atf_check -o save:check.log fsck_ffs -fn "$1"
	atf_check -s exit:1 grep -E 'UNREF FILE|CLEAR\?|SALVAGE\?|MODIFIED' \
	    check.log
}

cases()
{
	test="$(atf_get_srcdir)/o_tmpfile_test"
	for tc in basic mode writeonly invalid paths empty_path \
	    removed_directory immutable fhopen_reject link_name exclusive \
	    capsicum ordinary ordinary_removed threads path_ordinary path_long \
	    path_suffix \
	    path_saved path_link path_jail; do
		atf_check -o ignore -e ignore "$test" -r "$(pwd)/result" \
		    -v directory="$(pwd)/mnt" "$tc"
		atf_check -o match:'^passed$' cat result
	done
}

fs_cleanup()
{
	for name in mnt/file-mount/covered mnt lower; do
		if mount -p | awk -v p="$(pwd)/$name" \
		    '$2 == p { found = 1 } END { exit !found }'; then
			umount -f "$(pwd)/$name"
		fi
	done
	for unit in image.unit md.unit; do
		if [ -f $unit ]; then
			# A stopped journal comes back on a label of the disk
			# (ufsid), so detach by force, as the mirror tests do.
			gjournal stop -f "$(cat $unit).journal" 2>/dev/null
			mdconfig -d -u "$(cat $unit)" -o force
		fi
	done
}

atf_test_case tmpfs cleanup
tmpfs_head() { fs_head; }
tmpfs_body()
{
	atf_check mkdir mnt
	atf_check mount -t tmpfs tmpfs "$(pwd)/mnt"
	cases
}
tmpfs_cleanup() { fs_cleanup; }

atf_test_case ufs cleanup
ufs_head() { fs_head; }
ufs_body()
{
	ufs_mount -O 2
	cases
}
ufs_cleanup() { fs_cleanup; }

atf_test_case softupdates cleanup
softupdates_head() { fs_head; }
softupdates_body()
{
	ufs_mount -O 2 -U
	cases
}
softupdates_cleanup() { fs_cleanup; }

atf_test_case nullfs cleanup
nullfs_head() { fs_head; }
nullfs_body()
{
	atf_check mkdir lower mnt
	atf_check mount -t tmpfs tmpfs "$(pwd)/lower"
	atf_check mount -t nullfs "$(pwd)/lower" "$(pwd)/mnt"
	cases
}
nullfs_cleanup() { fs_cleanup; }

atf_test_case suj cleanup
suj_head() { fs_head; }
suj_body()
{
	ufs_mount -O 2 -j
	cases
}
suj_cleanup() { fs_cleanup; }

atf_test_case gjournal cleanup
gjournal_head()
{
	fs_head
	atf_set "require.kmods" "geom_journal"
}
gjournal_body()
{
	gjournal_mount
	cases
}
gjournal_cleanup() { fs_cleanup; }

atf_test_case msdosfs cleanup
msdosfs_head() { fs_head; }
msdosfs_body()
{
	disk
	atf_check -o ignore newfs_msdos -h 1 -u 32 "$device"
	atf_check mount -t msdosfs "$device" "$(pwd)/mnt"
	atf_check "$(atf_get_srcdir)/o_tmpfile_helper" error "$(pwd)/mnt" 45
}
msdosfs_cleanup() { fs_cleanup; }

atf_test_case readonly cleanup
readonly_head() { fs_head; }
readonly_body()
{
	ufs_mount -O 2
	atf_check mount -u -o ro "$(pwd)/mnt"
	atf_check "$(atf_get_srcdir)/o_tmpfile_helper" error "$(pwd)/mnt" 30
}
readonly_cleanup() { fs_cleanup; }

atf_test_case no_inodes cleanup
no_inodes_head() { fs_head; }
no_inodes_body()
{
	atf_check mkdir mnt
	atf_check mount -t tmpfs -o inodes=16 tmpfs "$(pwd)/mnt"
	atf_check "$(atf_get_srcdir)/o_tmpfile_helper" exhaust "$(pwd)/mnt" 28
}
no_inodes_cleanup() { fs_cleanup; }

atf_test_case nullfs_no_inodes cleanup
nullfs_no_inodes_head()
{
	atf_set "descr" "A closed unnamed file leaves nullfs and the disk"
	fs_head
}
nullfs_no_inodes_body()
{
	ufs_mount -O 2 -i 1048576
	atf_check mkdir upper
	atf_check mount -t nullfs -o cache "$(pwd)/mnt" "$(pwd)/upper"
	atf_check "$(atf_get_srcdir)/o_tmpfile_helper" exhaust \
	    "$(pwd)/upper" 28
}
nullfs_no_inodes_cleanup()
{
	umount -f "$(pwd)/upper"
	fs_cleanup
}

atf_test_case suj_no_space cleanup
suj_no_space_head()
{
	atf_set "descr" "Make unnamed files while the journal has no space"
	fs_head
}
suj_no_space_body()
{
	ufs_mount -O 2 -j
	atf_check -o save:max_softdeps sysctl -n debug.softdep.max_softdeps
	max=$(cat max_softdeps)
	# A limit that stays at 0 suspends the file system for all time.
	while sysctl debug.softdep.max_softdeps=0; do
		sysctl "debug.softdep.max_softdeps=$max"
		sleep 0.02
	done > /dev/null &
	low=$(sysctl -n debug.softdep.journal_low)
	atf_check "$(atf_get_srcdir)/o_tmpfile_helper" repeat "$(pwd)/mnt"
	kill $!
	wait
	atf_check -o ignore sysctl "debug.softdep.max_softdeps=$max"
	atf_check test "$(sysctl -n debug.softdep.journal_low)" -gt "$low"
}
suj_no_space_cleanup()
{
	if [ -f max_softdeps ]; then
		sysctl "debug.softdep.max_softdeps=$(cat max_softdeps)"
	fi
	fs_cleanup
}

atf_test_case inode_quota cleanup
inode_quota_head() { fs_head; }
inode_quota_body()
{
	ufs_mount -O 2
	atf_check -e ignore "$(atf_get_srcdir)/o_tmpfile_helper" quota \
	    "$(pwd)/mnt"
}
inode_quota_cleanup() { fs_cleanup; }

atf_test_case crash cleanup
crash_head() { fs_head; }
crash_body()
{
	ufs_mount -O 2 -U
	atf_check "$(atf_get_srcdir)/o_tmpfile_helper" crash "$(pwd)/mnt" \
	    "$device" "$(pwd)/crash.img"
	atf_check -o save:fsck.log fsck_ffs -fy crash.img
	atf_check -o match:'UNREF FILE' cat fsck.log
	atf_check -o match:'CLEAR\? yes' cat fsck.log
	atf_check -o save:check.log fsck_ffs -fn crash.img
	atf_check -o match:'^2 files, 2 used,' cat check.log
	atf_check -s exit:1 grep -E 'UNREF FILE|CLEAR\?|SALVAGE\?|MODIFIED' \
	    check.log
}
crash_cleanup() { fs_cleanup; }

atf_test_case crash_suj cleanup
crash_suj_head() { fs_head; }
crash_suj_body()
{
	ufs_mount -O 2 -j
	atf_check "$(atf_get_srcdir)/o_tmpfile_helper" crash "$(pwd)/mnt" \
	    "$device" "$(pwd)/crash.img"
	crash_disk
	crash_check "$crashdev"
	atf_check -o match:'SU\+J Recovering' cat recover.log
}
crash_suj_cleanup() { fs_cleanup; }

atf_test_case crash_suj_named cleanup
crash_suj_named_head() { fs_head; }
crash_suj_named_body()
{
	ufs_mount -O 2 -j
	atf_check "$(atf_get_srcdir)/o_tmpfile_helper" crashname \
	    "$(pwd)/mnt" "$device" "$(pwd)/crash.img" "$(pwd)/mnt/named"
	crash_disk
	crash_check "$crashdev"
	atf_check umount "$(pwd)/mnt"
	atf_check mount -o ro "$crashdev" "$(pwd)/mnt"
	atf_check -o inline:unnamed cat mnt/named
}
crash_suj_named_cleanup() { fs_cleanup; }

atf_test_case crash_suj_fresh cleanup
crash_suj_fresh_head() { fs_head; }
crash_suj_fresh_body()
{
	ufs_mount -O 2 -j
	# newfs -j leaves the root directory with a full block, and the first
	# new name truncates it.  A crash can catch that truncation half done,
	# also for ordinary files: let it finish first.
	atf_check touch mnt/first
	atf_check umount "$(pwd)/mnt"
	atf_check mount "$device" "$(pwd)/mnt"
	atf_check "$(atf_get_srcdir)/o_tmpfile_helper" crashfresh \
	    "$(pwd)/mnt" "$device" "$(pwd)/crash.img" "$(pwd)/mnt/named"
	crash_disk
	atf_check -o ignore -e ignore fsck_ffs -p "$crashdev"
	# The journal recovery can leave wrong free counts in the superblock,
	# also for ordinary files.
	atf_check -o save:check.log fsck_ffs -fn "$crashdev"
	atf_check -s exit:1 grep -E \
	    'UNREF|CLEAR\?|MARKED FREE|INCORRECT|SUMMARY INFORMATION|BIT MAPS' \
	    check.log
	atf_check umount "$(pwd)/mnt"
	atf_check mount -o ro "$crashdev" "$(pwd)/mnt"
	atf_check -o inline:unnamed cat mnt/named
}
crash_suj_fresh_cleanup() { fs_cleanup; }

# The argument is the UFS version.
crash_gjournal_check()
{
	gjournal_mount "$1"
	atf_check "$(atf_get_srcdir)/o_tmpfile_helper" crashjournal \
	    "$(pwd)/mnt" "$device" "$(pwd)/crash.img"
	# The copy has the journal id and the disk name of the original: put
	# it in place of the original disk, as after a reboot.
	atf_check umount "$(pwd)/mnt"
	atf_check gjournal stop "$device.journal"
	atf_check mdconfig -d -u "$(cat md.unit)"
	atf_check mdconfig -a -t vnode -f "$(pwd)/crash.img" -u "$(cat md.unit)"
	journal_wait "$device"
	# The crash left the inode counted as unreferenced, and the fast
	# gjournal check of fsck_ffs -p frees it.
	# dumpfs shows the count of UFS2 only.
	[ "$1" = 1 ] || atf_check -o match:'unrefs[[:space:]]+1$' \
	    dumpfs "$device.journal"
	crash_check "$device.journal"
	[ "$1" = 1 ] || atf_check -o match:'unrefs[[:space:]]+0$' \
	    dumpfs "$device.journal"
	atf_check mount -o ro "$device.journal" "$(pwd)/mnt"
	atf_check -o inline:named cat mnt/neighbor
}

atf_test_case crash_gjournal cleanup
crash_gjournal_head()
{
	fs_head
	atf_set "require.kmods" "geom_journal"
}
crash_gjournal_body() { crash_gjournal_check 2; }
crash_gjournal_cleanup() { fs_cleanup; }

atf_test_case crash_gjournal_ufs1 cleanup
crash_gjournal_ufs1_head()
{
	fs_head
	atf_set "require.kmods" "geom_journal"
}
crash_gjournal_ufs1_body() { crash_gjournal_check 1; }
crash_gjournal_ufs1_cleanup() { fs_cleanup; }

atf_test_case path_unmount cleanup
path_unmount_head() { fs_head; }
path_unmount_body()
{
	atf_check mkdir mnt
	atf_check mount -t tmpfs tmpfs "$(pwd)/mnt"
	atf_check -o ignore -e ignore "$(atf_get_srcdir)/o_tmpfile_test" \
	    -r "$(pwd)/result" -v unmount="$(pwd)/mnt" forced_unmount
	atf_check -o match:'^passed$' cat result
}
path_unmount_cleanup() { fs_cleanup; }

atf_test_case file_mount_ufs cleanup
file_mount_ufs_head() { fs_head; }
file_mount_ufs_body()
{
	ufs_mount -O 2
	atf_check -o ignore -e ignore "$(atf_get_srcdir)/o_tmpfile_test" \
	    -r "$(pwd)/result" -v directory="$(pwd)/mnt" file_mount
	atf_check -o match:'^passed$' cat result
}
file_mount_ufs_cleanup() { fs_cleanup; }

atf_test_case file_mount_tmpfs cleanup
file_mount_tmpfs_head() { fs_head; }
file_mount_tmpfs_body()
{
	atf_check mkdir mnt
	atf_check mount -t tmpfs tmpfs "$(pwd)/mnt"
	atf_check -o ignore -e ignore "$(atf_get_srcdir)/o_tmpfile_test" \
	    -r "$(pwd)/result" -v directory="$(pwd)/mnt" file_mount
	atf_check -o match:'^passed$' cat result
}
file_mount_tmpfs_cleanup() { fs_cleanup; }

atf_test_case path_memory cleanup
path_memory_head() { fs_head; }
path_memory_body()
{
	atf_check mkdir mnt
	atf_check mount -t tmpfs tmpfs "$(pwd)/mnt"
	atf_check -o ignore -e ignore "$(atf_get_srcdir)/o_tmpfile_test" \
	    -r "$(pwd)/result" -v directory="$(pwd)/mnt" path_saved
	atf_check -o match:'^passed$' cat result
	atf_check -o save:memory vmstat -m
	atf_check awk \
	    '$1 == "tmpfile" { found = 1; if ($2 != 0) exit 1 }
	    END { if (!found) exit 1 }' memory
}
path_memory_cleanup() { fs_cleanup; }

atf_test_case path_fallback cleanup
path_fallback_head() { fs_head; }
path_fallback_body()
{
	atf_check -o save:fast_lookup sysctl -n vfs.cache.param.fast_lookup
	atf_check -o ignore sysctl vfs.cache.param.fast_lookup=0
	atf_check mkdir mnt
	atf_check mount -t tmpfs tmpfs "$(pwd)/mnt"
	atf_check -o ignore -e ignore "$(atf_get_srcdir)/o_tmpfile_test" \
	    -r "$(pwd)/result" -v directory="$(pwd)/mnt" path_saved
	atf_check -o match:'^passed$' cat result
}
path_fallback_cleanup()
{
	if [ -f fast_lookup ]; then
		sysctl "vfs.cache.param.fast_lookup=$(cat fast_lookup)"
	fi
	fs_cleanup
}

atf_init_test_cases()
{
	atf_add_test_case file_mount_ufs
	atf_add_test_case file_mount_tmpfs
	atf_add_test_case path_fallback
	atf_add_test_case path_unmount
	atf_add_test_case path_memory
	atf_add_test_case tmpfs
	atf_add_test_case ufs
	atf_add_test_case softupdates
	atf_add_test_case nullfs
	atf_add_test_case suj
	atf_add_test_case gjournal
	atf_add_test_case msdosfs
	atf_add_test_case readonly
	atf_add_test_case no_inodes
	atf_add_test_case nullfs_no_inodes
	atf_add_test_case suj_no_space
	atf_add_test_case inode_quota
	atf_add_test_case crash
	atf_add_test_case crash_suj
	atf_add_test_case crash_suj_named
	atf_add_test_case crash_suj_fresh
	atf_add_test_case crash_gjournal
	atf_add_test_case crash_gjournal_ufs1
}
