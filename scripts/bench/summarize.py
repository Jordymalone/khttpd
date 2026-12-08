#!/usr/bin/env python3
"""Summarize htstress CSV results written by run_htstress.sh.

    summarize.py results/e1.csv [--by label,c] [--base v0-kthread]

For each group it prints n, median, IQR and the coefficient of variation.
With --base, it also prints each group's median ratio to the base group and
a 95% bootstrap confidence interval for that ratio. A claim such as "X% more
requests/sec" should quote the ratio together with its interval, and only
when the interval excludes 1.0.

Uses only the Python standard library.
"""
import argparse
import csv
import random
import statistics
from collections import defaultdict


def quantile(xs, q):
    xs = sorted(xs)
    pos = (len(xs) - 1) * q
    lo, hi = int(pos), min(int(pos) + 1, len(xs) - 1)
    return xs[lo] + (xs[hi] - xs[lo]) * (pos - lo)


def bootstrap_ratio(a, b, iters=10000, seed=1):
    """95% CI of median(a) / median(b), resampling both groups."""
    rng = random.Random(seed)
    ratios = []
    for _ in range(iters):
        ra = [rng.choice(a) for _ in a]
        rb = [rng.choice(b) for _ in b]
        ratios.append(statistics.median(ra) / statistics.median(rb))
    return quantile(ratios, 0.025), quantile(ratios, 0.975)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("csv")
    ap.add_argument("--by", default="label", help="comma-separated columns")
    ap.add_argument("--base", help="label of the baseline group")
    args = ap.parse_args()
    keys = args.by.split(",")

    groups = defaultdict(list)
    with open(args.csv) as f:
        for row in csv.DictReader(f):
            if not row["rps"]:
                continue
            groups[tuple(row[k] for k in keys)].append(float(row["rps"]))

    print(f"{','.join(keys):<24} {'n':>3} {'median':>12} {'IQR':>10} {'CV%':>6}"
          + ("   ratio  [95% CI]" if args.base else ""))
    for key in sorted(groups, key=lambda k: [int(x) if x.isdigit() else x for x in k]):
        xs = groups[key]
        med = statistics.median(xs)
        iqr = quantile(xs, 0.75) - quantile(xs, 0.25)
        cv = statistics.stdev(xs) / statistics.mean(xs) * 100 if len(xs) > 1 else 0
        line = f"{','.join(key):<24} {len(xs):>3} {med:>12.1f} {iqr:>10.1f} {cv:>6.2f}"
        if args.base:
            base_key = tuple(args.base if k == "label" else v for k, v in zip(keys, key))
            base = groups.get(base_key)
            if base and base_key != key:
                lo, hi = bootstrap_ratio(xs, base)
                line += f"   {med / statistics.median(base):.3f}  [{lo:.3f}, {hi:.3f}]"
        print(line)


if __name__ == "__main__":
    main()
