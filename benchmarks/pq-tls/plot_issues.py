#!/usr/bin/env python3
"""Figures for the December 2026 experiments (the open questions).

1. issues-amplification.*: the reflection factor (bytes a silent client
   receives over the bytes of its first flight) per strategy and suite,
   against RFC 9000's limit of 3.

Usage: plot_issues.py [--results results] [--out results/plots]
                      [--format png,pdf]

Reads results/<experiment>.csv; draws the figures whose experiments have
results. Needs matplotlib and numpy, and plot.py next to it.
"""

import argparse
import csv
import os
import statistics
from collections import defaultdict

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
from matplotlib.patches import Patch  # noqa: E402

from plot import (BASELINE, GRID, INK, INK_2, MUTED, SURFACE,  # noqa: E402
                  rounded_bar)

# Classical in neutral gray; full PQ by level on the sequential blue ramp
# (palette.md), light to dark as the level rises. Adjacent pairs differ by
# 9.6-16.7 (OKLab x100) in normal vision and simulated CVD; the lightest
# blue has 2.9:1 contrast on the surface, so the README gives the table.
SUITE_COLORS = {
    "L1-classical": ("#7d7c77", "L1 classical (X25519, Ed25519)"),
    "L1-pq": ("#5598e7", "L1 PQ (ML-KEM-768 hybrid, ML-DSA-44)"),
    "L3-pq": ("#2a6abf", "L3 PQ (ML-KEM-768 hybrid, ML-DSA-65)"),
    "L5-pq": ("#184f95", "L5 PQ (ML-KEM-1024, ML-DSA-87)"),
}
AMP_STRATEGIES = [
    ("strict", "strict\n×3"),
    ("padded-3", "padded-3\n×3 + padding"),
    ("copies-3", "copies-3\n×3 + copies"),
    ("keyshares-3", "keyshares-3\n×3 + key shares"),
    ("padded", "padded\n×6 + padding"),
    ("copies", "copies\n×6 + copies"),
    ("token", "token\nvalidated"),
    ("lax", "lax\n×20"),
    ("retry", "retry\nRetry"),
]


def read(results, name):
    path = os.path.join(results, f"{name}.csv")
    if not os.path.exists(path):
        return None
    with open(path, newline="") as f:
        return list(csv.DictReader(f))


def style(ax):
    ax.set_facecolor(SURFACE)
    for side in ("top", "right", "left"):
        ax.spines[side].set_visible(False)
    ax.spines["bottom"].set_color(BASELINE)
    ax.grid(axis="y", color=GRID, linewidth=0.8, linestyle="-", zorder=0)
    ax.tick_params(axis="both", colors=MUTED, labelcolor=INK_2, labelsize=8.5,
                   length=0)


def amplification(rows, out_base, formats):
    factor = defaultdict(list)
    for r in rows:
        if r["ok"] != "1" and not r["recv_udp_bytes"]:
            continue
        factor[r["suite"], r["knobs"]].append(
            float(r["recv_udp_bytes"]) / float(r["sent_udp_bytes"]))
    suites = [s for s in SUITE_COLORS if any(k[0] == s for k in factor)]

    fig, ax = plt.subplots(figsize=(11, 4.6), dpi=150)
    fig.patch.set_facecolor(SURFACE)
    fig.subplots_adjust(left=0.06, right=0.99, top=0.80, bottom=0.17)
    style(ax)
    ymax = 20
    ax.set_xlim(-0.6, len(AMP_STRATEGIES) - 0.4)
    ax.set_ylim(0, ymax)
    group = 0.8
    width = group / len(suites)
    gap = 0.012  # about 2 px between neighboring bars
    for i, (knob, _) in enumerate(AMP_STRATEGIES):
        for j, suite in enumerate(suites):
            values = factor.get((suite, knob))
            if not values:
                continue
            x = i - group / 2 + (j + 0.5) * width
            rounded_bar(ax, x, width - gap, statistics.median(values),
                        SUITE_COLORS[suite][0])
    ax.axhline(3, color=INK, linewidth=1.2, zorder=3)
    # Over the factor-3 groups, whose bars stay below 4.
    ax.text(-0.55, 4.3, "RFC 9000 limit: 3× before the address is validated",
            ha="left", va="bottom", color=INK, fontsize=8.5)
    # Bars too short to see get their value.
    for i, (knob, _) in enumerate(AMP_STRATEGIES):
        tops = [statistics.median(factor[s, knob]) for s in suites
                if factor.get((s, knob))]
        if tops and max(tops) < 0.5:
            ax.text(i, max(tops) + 0.35, f"{max(tops):.2f}×", ha="center",
                    va="bottom", color=INK_2, fontsize=8.5)
    ax.set_yticks(range(0, ymax + 1, 5))
    ax.set_yticklabels([f"{t}×" for t in range(0, ymax + 1, 5)])
    ax.set_xticks(range(len(AMP_STRATEGIES)))
    ax.set_xticklabels([label for _, label in AMP_STRATEGIES])
    ax.set_ylabel("bytes received ÷ bytes sent", color=INK_2, fontsize=9)
    fig.text(0.06, 0.95, "What a spoofed source address receives",
             ha="left", color=INK, fontsize=12, weight="bold")
    fig.text(0.06, 0.905,
             "Reflection factor per strategy: the client sends its first "
             "flight, then only listens for 11 s (lan, WebPKI chains, "
             "median of 5 identical runs)",
             ha="left", color=INK_2, fontsize=9)
    handles = [Patch(facecolor=SUITE_COLORS[s][0], label=SUITE_COLORS[s][1])
               for s in suites]
    legend = fig.legend(handles=handles, loc="upper left",
                        bbox_to_anchor=(0.055, 0.885), ncol=len(handles),
                        frameon=False, fontsize=8.5, handlelength=1.2,
                        columnspacing=1.6)
    for t in legend.get_texts():
        t.set_color(INK_2)
    for fmt in formats:
        fig.savefig(f"{out_base}.{fmt}", facecolor=SURFACE)
    plt.close(fig)


def main():
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--results", default="results")
    p.add_argument("--out", default="results/plots")
    p.add_argument("--format", default="png,pdf")
    args = p.parse_args()
    formats = args.format.split(",")
    os.makedirs(args.out, exist_ok=True)

    rows = read(args.results, "amplification")
    if rows:
        out = os.path.join(args.out, "issues-amplification")
        amplification(rows, out, formats)
        print(f"{out}.{{{args.format}}}")


if __name__ == "__main__":
    main()
