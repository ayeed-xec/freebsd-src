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
# usage: .github/check-license.sh base head
#
# Check the license of what head adds to base:
#
# - A new source file has the BSD-2-Clause SPDX line and the license text.
# - A new file that matches a pattern of .github/imported-files is not ours.
#   It keeps its license, which must be a permissive one.
# - No added line has a GPL marker.  A changed or renamed file keeps the
#   license that it has, so only its added lines are read.
#
# A path with another character than A-Z a-z 0-9 . _ / + @ = , - and a new
# submodule are findings, because the checks cannot read them.
#
# Exit 0 without a finding, 1 with one, 2 for an error.

set -eu
export LC_ALL=C

# The brackets keep the patterns from matching this file.
gpl='GPL[- ]?v?[0-9]|GNU ([A-Za-z]+ )?Gen[e]ral Public License'
gpl="$gpl|SPDX-License-Identifier:.*GP[L]|MODULE_LICENS[E]|EXPORT_SYMBOL_GP[L]|under the GP[L]"
permissive='SPDX-License-Identifier: \(?(BSD-[23]-Clause|MIT|ISC|Apache-2\.0)'
permissive="$permissive|Redistribution and use in source and binary forms"
permissive="$permissive|Permission to use, copy, modify"
permissive="$permissive|Permission is hereby granted"
permissive="$permissive|Licensed under the Apache License"

if [ $# -ne 2 ]; then
	echo "usage: check-license.sh base head" >&2
	exit 2
fi
cd "$(git rev-parse --show-toplevel)"
base=$(git rev-parse --verify "$1^{commit}") || exit 2
head=$(git rev-parse --verify "$2^{commit}") || exit 2
tmp=$(mktemp -d) || exit 2
trap 'rm -rf "$tmp"' EXIT
imported=.github/imported-files
status=0

fail()
{
	echo "$*"
	status=1
}

is_source()
{
	case ${1##*/} in
	*.[chCHSsyl]|*.cc|*.cpp|*.cxx|*.c++|*.hh|*.hpp|*.hxx|*.h++|*.inc|\
	*.inl|*.sx|*.asm|*.awk|*.d|*.java|*.kt|*.lua|*.m|*.mk|*.pl|*.py|\
	*.rs|*.sh|*.[1-9]|*.cmake|Makefile*|CMakeLists.txt|\
	SYSCALLS.*.TXT)
		return 0 ;;
	esac
	return 1
}

: > "$tmp/patterns"
if git cat-file -e "$head:$imported" 2>/dev/null; then
	git show "$head:$imported" | sed -e 's/#.*//' -e 's/[[:space:]]*$//' \
	    -e '/^$/d' > "$tmp/patterns"
fi
is_imported()
{
	while read -r pattern; do
		# shellcheck disable=SC2254
		case $1 in
		$pattern)	return 0 ;;
		esac
	done < "$tmp/patterns"
	return 1
}

git diff --no-ext-diff --find-renames --name-only --diff-filter=d \
    "$base" "$head" > "$tmp/paths"
if grep '[^A-Za-z0-9._/+@=,-]' "$tmp/paths" > "$tmp/found"; then
	fail "paths with a character that is not allowed:"
	cat "$tmp/found"
fi
git diff --no-ext-diff --find-renames --raw "$base" "$head" > "$tmp/raw"
if grep -q '^:[0-7]* 160000' "$tmp/raw"; then
	fail "submodules are not allowed"
fi

git diff --no-ext-diff --find-renames --name-only --diff-filter=AT \
    "$base" "$head" > "$tmp/new"
new=0
while IFS= read -r f; do
	new=$((new + 1))
	git cat-file blob "$head:$f" > "$tmp/file" 2>/dev/null || {
		fail "$f: cannot read the file"
		continue
	}
	is_source "$f" || head -n 1 "$tmp/file" | grep -q '^#!' || continue
	if is_imported "$f"; then
		# A file of preprocessor lines only has no notice.
		if ! head -n 40 "$tmp/file" | grep -qE "$permissive" &&
		    grep -qvE '^[[:space:]]*(#.*)?$' "$tmp/file"; then
			fail "$f: an imported file without a permissive license"
		fi
		continue
	fi
	head -n 12 "$tmp/file" |
	    grep -q 'SPDX-License-Identifier: BSD-2-Clause' ||
	    fail "$f: no BSD-2-Clause SPDX line"
	head -n 40 "$tmp/file" |
	    grep -q 'Redistribution and use in source and binary forms' ||
	    fail "$f: no BSD-2-Clause license text"
done < "$tmp/new"

# "file:line: text" for each added line.
# A PR can call a file binary in .gitattributes or with a NUL byte.
git diff --no-ext-diff --no-textconv --no-color --text --find-renames \
    --unified=0 --src-prefix=a/ --dst-prefix=b/ "$base" "$head" > "$tmp/bytes"
tr -d '\000' < "$tmp/bytes" > "$tmp/diff"
awk '/^diff --git / { header = 1; next }
	header && /^\+\+\+ / { file = substr($0, 7); next }
	/^@@ / {
		header = 0
		split($3, at, ",")
		line = substr(at[1], 2)
		next
	}
	!header && /^\+/ { print file ":" line++ ": " substr($0, 2) }
' "$tmp/diff" > "$tmp/lines"
if grep -aiE "$gpl" "$tmp/lines" > "$tmp/found"; then
	fail "GPL markers in added lines:"
	cut -c 1-200 "$tmp/found"
fi

[ "$status" -ne 0 ] || echo "license check passed: $new new files," \
    "$(wc -l < "$tmp/lines" | tr -d ' ') added lines"
exit "$status"
