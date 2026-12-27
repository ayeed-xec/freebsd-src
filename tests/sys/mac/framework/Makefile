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

PACKAGE=	tests

TESTSDIR=	${TESTSBASE}/sys/mac/framework
BINDIR=		${TESTSDIR}

MAN=

ATF_TESTS_C+=	exec_lomac_test
ATF_TESTS_C+=	exec_transition_test
ATF_TESTS_C+=	mprotect_test
ATF_TESTS_C+=	setproc_sugid_test
ATF_TESTS_C+=	unix_peer_test

PROGS+=		exec_lomac_helper

LIBADD.mprotect_test+=	pthread

# The mac_test(4) counters are global.
.for t in exec_transition_test mprotect_test unix_peer_test
TEST_METADATA.$t+=	required_kmods="mac_test"
TEST_METADATA.$t+=	is_exclusive="true"
.endfor

# mac_lomac(4) loads at boot only; the test skips without it.
TEST_METADATA.exec_lomac_test+=	required_user="root"

TEST_METADATA.setproc_sugid_test+=	required_kmods="mac_partition"
TEST_METADATA.setproc_sugid_test+=	required_user="root"

.include <bsd.test.mk>
