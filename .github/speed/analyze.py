#!/usr/bin/env python3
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
"""Parse STOCK vs FORK bench.txt files and print a comparison table (markdown).

Each round i runs STOCK and FORK once, in alternating order.  Besides the
unpaired Welch t-test of report/speed/analyze.py's first version, the table
shows the median of the per-round paired ratios and a two-sided sign test,
which are less sensitive to the slow drift of the emulated host.
"""
import math, os, re, statistics, sys

W = os.environ.get("BENCH_DIR", "/vercel/sandbox/work")
TEST_RE = re.compile(r"^(\S+)\s+([0-9.]+)\s+ns/op")
ROUNDS = 10


def load(kind):
    """test name -> list of (round, value), only for complete runs."""
    runs = {}
    for i in range(1, ROUNDS + 1):
        path = f"{W}/run_bench_{kind}_{i}/bench.txt"
        if not os.path.exists(path):
            continue
        done = False
        with open(path) as f:
            for line in f:
                if line.startswith("DONE"):
                    done = True
                m = TEST_RE.match(line)
                if m:
                    runs.setdefault(m.group(1), {})[i] = float(m.group(2))
        if not done:
            print(f"warning: {path} has no DONE line", file=sys.stderr)
    return runs


def welch(a, b):
    na, nb = len(a), len(b)
    if na < 2 or nb < 2:
        return float("nan")
    ma, mb = statistics.mean(a), statistics.mean(b)
    va, vb = statistics.variance(a), statistics.variance(b)
    se = math.sqrt(va / na + vb / nb)
    if se == 0:
        return 1.0 if ma == mb else 0.0
    t = abs(ma - mb) / se
    df = (va / na + vb / nb) ** 2 / ((va / na) ** 2 / (na - 1) + (vb / nb) ** 2 / (nb - 1))
    x = df / (df + t * t)
    return betainc(df / 2, 0.5, x)


def betainc(a, b, x):
    if x <= 0:
        return 0.0
    if x >= 1:
        return 1.0
    lbeta = math.lgamma(a) + math.lgamma(b) - math.lgamma(a + b)
    front = math.exp(math.log(x) * a + math.log(1 - x) * b - lbeta) / a
    f, c, d = 1.0, 1.0, 0.0
    for i in range(0, 200):
        m = i // 2
        if i == 0:
            num = 1.0
        elif i % 2 == 0:
            num = m * (b - m) * x / ((a + 2 * m - 1) * (a + 2 * m))
        else:
            num = -(a + m) * (a + b + m) * x / ((a + 2 * m) * (a + 2 * m + 1))
        d = 1.0 + num * d
        if abs(d) < 1e-30:
            d = 1e-30
        d = 1.0 / d
        c = 1.0 + num / c
        if abs(c) < 1e-30:
            c = 1e-30
        f *= c * d
        if abs(1.0 - c * d) < 1e-12:
            break
    return front * (f - 1.0)


def sign_p(ratios):
    """Two-sided sign test of the per-round ratios against 1.0."""
    n = len(ratios)
    up = sum(1 for r in ratios if r > 1.0)
    down = sum(1 for r in ratios if r < 1.0)
    k = max(up, down)
    tail = sum(math.comb(n, j) for j in range(k, n + 1)) / 2 ** n
    return min(1.0, 2 * tail)


def main():
    stock = load("stock")
    fork = load("fork")
    names = sorted(set(stock) | set(fork))
    compared = [n for n in names if stock.get(n) and fork.get(n)]
    alpha = 0.05 / max(1, len(compared))
    print("| test | stock median ns | fork median ns | fork/stock | paired median ratio (n) | sign p | stock mean±sd (n) | fork mean±sd (n) | Welch p | verdict |")
    print("|---|---|---|---|---|---|---|---|---|---|")
    for n in names:
        sd = stock.get(n, {})
        fd = fork.get(n, {})
        s = [sd[i] for i in sorted(sd)]
        f = [fd[i] for i in sorted(fd)]
        if not s or not f:
            why = "n/a on stock" if not s else "n/a on fork"
            if s:
                print(f"| {n} | {statistics.median(s):.1f} | n/a | n/a | n/a | n/a | "
                      f"{statistics.mean(s):.1f}±{statistics.stdev(s):.1f} ({len(s)}) | n/a | n/a | {why} |")
            else:
                print(f"| {n} | n/a | {statistics.median(f):.1f} | n/a | n/a | n/a | n/a | "
                      f"{statistics.mean(f):.1f}±{statistics.stdev(f):.1f} ({len(f)}) | n/a | {why} |")
            continue
        ms, mf = statistics.median(s), statistics.median(f)
        ratio = mf / ms * 100 if ms else float("nan")
        pairs = [fd[i] / sd[i] for i in sorted(set(sd) & set(fd)) if sd[i]]
        pr = statistics.median(pairs) * 100 if pairs else float("nan")
        sp = sign_p(pairs) if len(pairs) >= 2 else float("nan")
        p = welch(s, f)
        if p != p or p >= 0.05:
            verdict = "no significant difference"
        else:
            verdict = "fork slower" if mf > ms else "fork faster"
            if p >= alpha:
                verdict += " (not after 26-way correction)"
        print(f"| {n} | {ms:.1f} | {mf:.1f} | {ratio:.1f}% | "
              f"{pr:.1f}% ({len(pairs)}) | {sp:.3f} | "
              f"{statistics.mean(s):.1f}±{statistics.stdev(s):.1f} ({len(s)}) | "
              f"{statistics.mean(f):.1f}±{statistics.stdev(f):.1f} ({len(f)}) | "
              f"{p:.4f} | {verdict} |")
    print()
    print(f"{len(compared)} tests compared STOCK vs FORK; Bonferroni threshold "
          f"for {len(compared)} comparisons: p < {alpha:.5f}.  Fork-only syscalls "
          "are listed as n/a on stock.")


if __name__ == "__main__":
    main()
