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
 * The program that the exec tests of mac_sebsd(4) run in a new domain.  It
 * is static, so a domain with no access to the shared libraries can run it,
 * and it reports through its exit status:
 *	1	the label is not "sebsd/" followed by argv[1]
 *	2	issetugid() is 1
 *	4	the effective user ID is not the real user ID
 */

#include <sys/types.h>
#include <sys/mac.h>

#include <stdlib.h>
#include <string.h>
#include <unistd.h>

int
main(int argc, char **argv)
{
	mac_t label;
	char *text;
	int r;

	r = 1;
	if (argc == 2 && mac_prepare(&label, "sebsd") == 0) {
		if (mac_get_proc(label) == 0 &&
		    mac_to_text(label, &text) == 0) {
			if (strncmp(text, "sebsd/", 6) == 0 &&
			    strcmp(text + 6, argv[1]) == 0)
				r = 0;
			free(text);
		}
		mac_free(label);
	}
	if (issetugid())
		r |= 2;
	if (geteuid() != getuid())
		r |= 4;
	return (r);
}
