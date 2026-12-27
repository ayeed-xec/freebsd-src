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
# usage: .github/check-style.sh checkstyle9.pl patch
#
# Run checkstyle9.pl on the added lines of a patch.  An error or a warning
# fails the check, unless .github/style-accepted has the message and the line.
#
# Exit 0 without another finding, 1 with one, 2 for an error.

set -eu

if [ $# -ne 2 ]; then
	echo "usage: check-style.sh checkstyle9.pl patch" >&2
	exit 2
fi
accepted=$(dirname "$0")/style-accepted
if [ ! -s "$2" ]; then
	echo "style check passed: no C change"
	exit 0
fi
# checkstyle9.pl takes an added line of "++" and white space for the name of the
# next file, and then does not read the rest.
if ! awk '/^diff --git / { header = 1 }
	/^@@ / { header = 0 }
	!header && /^\+\+\+[ \t\f\v\r]/ { print "cannot check: " $0; bad = 1 }
	END { exit bad }' "$2"; then
	exit 1
fi
out=$(mktemp)
trap 'rm -f "$out"' EXIT
# With --quiet, --terse prints the "total:" line also for a clean patch.
rc=0
perl "$1" --terse --quiet --strict --color=never --patch "$2" \
    > "$out" 2>&1 || rc=$?
if ! grep -q '^total: ' "$out"; then
	cat "$out"
	echo "checkstyle9.pl failed" >&2
	exit 2
fi
if [ "$rc" -eq 0 ]; then
	echo "style check passed"
	exit 0
fi
# A finding is "patch:line of the patch: ERROR: message".
awk -v patch="$2" '
	FILENAME == ARGV[1] {
		if (!/^# / && $0 != "#" && NF)
			ok[$0]
		next
	}
	FILENAME == ARGV[2] { text[FNR] = substr($0, 2); next }
	index($0, patch ":") == 1 {
		s = substr($0, length(patch) + 2)
		n = s + 0
		sub(/^[0-9]+: /, "", s)
		if (s !~ /^(ERROR|WARNING): /)
			next
		found++
		sub(/^[A-Z]+: /, "", s)
		code = text[n]
		gsub(/^[ \t]+|[ \t]+$/, "", code)
		if ((s "\t" code) in ok || (s "\t*") in ok) {
			print "accepted: " s ": " code
			next
		}
		print s ": " code
		bad++
	}
	/^total: / { total = $2 + $4 }
	END {
		if (found != total) {
			print "read " found + 0 " of " total " findings"
			exit 2
		}
		print found " findings, " bad + 0 " not accepted"
		exit (bad > 0)
	}' "$accepted" "$2" "$out"
