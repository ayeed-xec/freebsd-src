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
# Parse STOCK vs FORK bench.txt files and print a comparison table (markdown).
# Each round i runs STOCK and FORK once, in alternating order.  The table
# shows medians, the paired median ratio, the sign test and the unpaired
# Welch t-test of every benchmark.

function abs(x) {
	return (x < 0 ? -x : x)
}

function lgamma(z,    x, t) {
	z -= 1
	x = 0.99999999999980993 \
	    + 676.5203681218851 / (z + 1) \
	    - 1259.1392167224028 / (z + 2) \
	    + 771.32342877765313 / (z + 3) \
	    - 176.61502916214059 / (z + 4) \
	    + 12.507343278686905 / (z + 5) \
	    - 0.13857109526572012 / (z + 6) \
	    + 9.9843695780195716e-6 / (z + 7) \
	    + 1.5056327351493116e-7 / (z + 8)
	t = z + 7.5
	return (0.5 * log(2 * 3.14159265358979323846) \
	    + (z + 0.5) * log(t) - t + log(x))
}

function betainc(a, b, x,    lbeta, front, f, c, d, i, m, num) {
	if (x <= 0)
		return (0)
	if (x >= 1)
		return (1)
	lbeta = lgamma(a) + lgamma(b) - lgamma(a + b)
	front = exp(log(x) * a + log(1 - x) * b - lbeta) / a
	f = 1
	c = 1
	d = 0
	for (i = 0; i < 200; i++) {
		m = int(i / 2)
		if (i == 0)
			num = 1
		else if (i % 2 == 0)
			num = m * (b - m) * x / ((a + 2 * m - 1) * (a + 2 * m))
		else
			num = -(a + m) * (a + b + m) * x / ((a + 2 * m) * (a + 2 * m + 1))
		d = 1 + num * d
		if (abs(d) < 1e-30)
			d = 1e-30
		d = 1 / d
		c = 1 + num / c
		if (abs(c) < 1e-30)
			c = 1e-30
		f *= c * d
		if (abs(1 - c * d) < 1e-12)
			break
	}
	return (front * (f - 1))
}

function comb(n, r,    i, res) {
	if (r < 0 || r > n)
		return (0)
	if (r > n - r)
		r = n - r
	res = 1
	for (i = 1; i <= r; i++)
		res = res * (n - r + i) / i
	return (res)
}

function sign_p(ratios, n,    up, down, k, j, tail) {
	up = 0
	down = 0
	for (j = 1; j <= n; j++) {
		if (ratios[j] > 1)
			up++
		else if (ratios[j] < 1)
			down++
	}
	k = (up > down ? up : down)
	tail = 0
	for (j = k; j <= n; j++)
		tail += comb(n, j)
	tail /= 2 ^ n
	return (tail * 2 > 1 ? 1 : tail * 2)
}

function collect(arr, kind, name,    i, n) {
	split("", arr)
	n = 0
	for (i = 1; i <= ROUNDS; i++) {
		if ((kind, name, i) in vals) {
			n++
			arr[n] = vals[kind, name, i]
		}
	}
	return (n)
}

function load(kind, dir,    i, path, line, rc, done, a, name) {
	for (i = 1; i <= ROUNDS; i++) {
		path = dir "/run_bench_" kind "_" i "/bench.txt"
		rc = (getline line < path)
		if (rc < 0)
			continue
		done = 0
		while (rc > 0) {
			if (line ~ /^DONE/)
				done = 1
			if (line ~ /^[^[:space:]]+[[:space:]]+[0-9.]+[[:space:]]+ns\/op/) {
				split(line, a, /[[:space:]]+/)
				name = a[1]
				vals[kind, name, i] = a[2] + 0
				has[kind, name] = 1
				names[name] = 1
			}
			rc = (getline line < path)
		}
		close(path)
		if (!done)
			printf("warning: %s has no DONE line\n", path) > "/dev/stderr"
	}
}

function median(a, n,    b, i, j, key) {
	if (n == 0)
		return (0)
	for (i = 1; i <= n; i++)
		b[i] = a[i]
	for (i = 2; i <= n; i++) {
		key = b[i]
		j = i - 1
		while (j >= 1 && b[j] > key) {
			b[j + 1] = b[j]
			j--
		}
		b[j + 1] = key
	}
	if (n % 2 == 1)
		return (b[(n + 1) / 2])
	return ((b[n / 2] + b[n / 2 + 1]) / 2)
}

function mean(a, n,    i, s) {
	s = 0
	for (i = 1; i <= n; i++)
		s += a[i]
	return (s / n)
}

function variance(a, n,    i, m, s) {
	if (n < 2)
		return (0)
	m = mean(a, n)
	s = 0
	for (i = 1; i <= n; i++)
		s += (a[i] - m) ^ 2
	return (s / (n - 1))
}

function welch(s, ns, f, nf,    ma, mb, va, vb, se, t, df) {
	if (ns < 2 || nf < 2)
		return (-1)
	ma = mean(s, ns)
	mb = mean(f, nf)
	va = variance(s, ns)
	vb = variance(f, nf)
	se = sqrt(va / ns + vb / nf)
	if (se == 0)
		return (ma == mb ? 1 : 0)
	t = abs(ma - mb) / se
	df = (va / ns + vb / nf) ^ 2 / ((va / ns) ^ 2 / (ns - 1) + (vb / nf) ^ 2 / (nf - 1))
	return (betainc(df / 2, 0.5, df / (df + t * t)))
}

BEGIN {
	ROUNDS = 10
	W = ENVIRON["BENCH_DIR"]
	if (W == "")
		W = "/vercel/sandbox/work"
	load("stock", W)
	load("fork", W)
	for (name in names)
		sorted[++nn] = name
	for (i = 2; i <= nn; i++) {
		key = sorted[i]
		j = i - 1
		while (j >= 1 && sorted[j] > key) {
			sorted[j + 1] = sorted[j]
			j--
		}
		sorted[j + 1] = key
	}
	compared = 0
	for (i = 1; i <= nn; i++) {
		name = sorted[i]
		if (("stock", name) in has && ("fork", name) in has)
			compared++
	}
	alpha = 0.05 / (compared > 1 ? compared : 1)
	print "| test | stock median ns | fork median ns | fork/stock | paired median ratio (n) | sign p | stock mean±sd (n) | fork mean±sd (n) | Welch p | verdict |"
	print "|---|---|---|---|---|---|---|---|---|---|"
	for (idx = 1; idx <= nn; idx++) {
		name = sorted[idx]
		ns = collect(s, "stock", name)
		nf = collect(f, "fork", name)
		if (ns == 0 || nf == 0) {
			why = (ns == 0 ? "n/a on stock" : "n/a on fork")
			if (ns > 0)
				printf("| %s | %.1f | n/a | n/a | n/a | n/a | %.1f±%.1f (%d) | n/a | n/a | %s |\n", name, median(s, ns), mean(s, ns), sqrt(variance(s, ns)), ns, why)
			else
				printf("| %s | n/a | %.1f | n/a | n/a | n/a | n/a | %.1f±%.1f (%d) | n/a | %s |\n", name, median(f, nf), mean(f, nf), sqrt(variance(f, nf)), nf, why)
			continue
		}
		ms = median(s, ns)
		mf = median(f, nf)
		if (ms != 0)
			ratio = sprintf("%.1f%%", mf / ms * 100)
		else
			ratio = "nan%"
		np = 0
		split("", pairs)
		for (r = 1; r <= ROUNDS; r++) {
			if (("stock", name, r) in vals && ("fork", name, r) in vals) {
				sv = vals["stock", name, r]
				fv = vals["fork", name, r]
				if (sv != 0) {
					np++
					pairs[np] = fv / sv
				}
			}
		}
		if (np > 0)
			pr = sprintf("%.1f%% (%d)", median(pairs, np) * 100, np)
		else
			pr = "nan% (0)"
		if (np >= 2)
			sp = sprintf("%.3f", sign_p(pairs, np))
		else
			sp = "nan"
		p = welch(s, ns, f, nf)
		if (p < 0) {
			ps = "nan"
			verdict = "no significant difference"
		} else {
			ps = sprintf("%.4f", p)
			if (p >= 0.05)
				verdict = "no significant difference"
			else {
				verdict = (mf > ms ? "fork slower" : "fork faster")
				if (p >= alpha)
					verdict = verdict " (not after 26-way correction)"
			}
		}
		printf("| %s | %.1f | %.1f | %s | %s | %s | %.1f±%.1f (%d) | %.1f±%.1f (%d) | %s | %s |\n", name, ms, mf, ratio, pr, sp, mean(s, ns), sqrt(variance(s, ns)), ns, mean(f, nf), sqrt(variance(f, nf)), nf, ps, verdict)
	}
	print ""
	printf("%d tests compared STOCK vs FORK; Bonferroni threshold for %d comparisons: p < %.5f.  Fork-only syscalls are listed as n/a on stock.\n", compared, compared, alpha)
}
