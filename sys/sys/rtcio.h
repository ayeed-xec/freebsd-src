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

#ifndef _SYS_RTCIO_H_
#define	_SYS_RTCIO_H_

#include <sys/ioccom.h>

/*
 * Time of a real-time clock, as the clock keeps it.  The members have the
 * meaning and the range of the first nine members of struct tm.  The clock
 * does not keep tm_wday, tm_yday and tm_isdst: a read computes tm_wday and
 * tm_yday and sets tm_isdst to 0, a set ignores the three.
 */
struct rtc_time {
	int	tm_sec;
	int	tm_min;
	int	tm_hour;
	int	tm_mday;
	int	tm_mon;
	int	tm_year;
	int	tm_wday;
	int	tm_yday;
	int	tm_isdst;
};

/* Wake alarm of a real-time clock. */
struct rtc_wkalrm {
	unsigned char	enabled;
	unsigned char	pending;
	struct rtc_time	time;
};

#define	RTCIOCRDTIME	_IOR('R', 1, struct rtc_time)
#define	RTCIOCSETTIME	_IOW('R', 2, struct rtc_time)
#define	RTCIOCWKALMRD	_IOR('R', 3, struct rtc_wkalrm)
#define	RTCIOCWKALMSET	_IOW('R', 4, struct rtc_wkalrm)

#endif /* !_SYS_RTCIO_H_ */
