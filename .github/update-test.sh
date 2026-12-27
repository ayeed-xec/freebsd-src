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
# usage: .github/update-test.sh dir upstream fork branch base
#
# Apply the changes of a branch of the fork to the newest releng branch of
# upstream, in the new repository dir, and write a report in Markdown.  base
# is the upstream commit that the branch starts from.
#
# Each releng branch has its own commits for the same corrections, so a merge
# of two of them conflicts without a change of ours.  With base as the merge
# base, only our changes are applied.
#
# Without a conflict, dir has the result checked out.
#
# Exit 0 for a report, with or without conflicts, and 2 for an error.

set -eu
export LC_ALL=C

if [ $# -ne 5 ]; then
	echo "usage: update-test.sh dir upstream fork branch base" >&2
	exit 2
fi
dir=$1 upstream=$2 fork=$3 branch=$4 base=$5

heads=$(git ls-remote "$upstream" 'refs/heads/releng/[0-9]*') || exit 2
releng=$(echo "$heads" | sed -n 's,.*refs/heads/\(releng/[0-9.]*\)$,\1,p' |
    sort -t / -k 2 -V | tail -n 1)
if [ -z "$releng" ]; then
	echo "update-test.sh: no releng branch in $upstream" >&2
	exit 2
fi

releng=releng/15.1
git init -q "$dir"
cd "$dir"
git remote add upstream "$upstream"
git remote add fork "$fork"
fetch="git fetch -q --no-tags --depth=1 --filter=blob:none"
$fetch upstream "+refs/heads/$releng:refs/heads/new" "+$base:refs/heads/base" ||
    exit 2
$fetch fork "+refs/heads/$branch:refs/heads/ours" || exit 2

rc=0
git -c core.quotePath=false merge-tree --write-tree --name-only --no-messages \
    --merge-base=base new ours > .git/result || rc=$?
if [ "$rc" -gt 1 ]; then
	echo "update-test.sh: git merge-tree failed" >&2
	exit 2
fi
tree=$(sed -n 1p .git/result)
sed 1d .git/result > .git/files

blocks=0
while read -r file; do
	n=$(git cat-file blob "$tree:$file" | grep -ac '^<<<<<<< ') || true
	blocks=$((blocks + ${n:-0}))
	echo "| \`$file\` | ${n:-0} |"
done < .git/files > .git/table

cat <<EOF
## Update of $branch to $releng

| | Commit |
|---|---|
| $releng | $(git rev-parse new) |
| $branch | $(git rev-parse ours) |
| Base | $(git rev-parse base) |

**Files with a conflict: $(wc -l < .git/files | tr -d ' '), conflict blocks: $blocks**

EOF
if [ "$rc" -ne 0 ]; then
	echo "| File | Blocks |"
	echo "|---|---|"
	cat .git/table
	exit 0
fi
commit=$(git -c user.name=update-test -c user.email=update-test@localhost \
    commit-tree -p new -m "Apply $branch" "$tree")
git checkout -q --detach "$commit" || exit 2
