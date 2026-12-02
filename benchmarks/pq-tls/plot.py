#!/usr/bin/env python3
"""Bar charts of the "webpki" experiment's timings.

One figure per transport strategy and metric (TTFB, TTLB), with a panel per
network path. In each panel the bars are grouped by security level (1, 3, 5),
with one bar per suite kind: classical, PQ key exchange only, full PQ. A bar
is the median over the successful runs; the whisker is the median plus and
minus one standard deviation (clipped at zero), and the markers are the 90th
and 99th percentiles. The y-axis of a path is the same in every strategy's
figure, so the figures can be compared side by side.

Usage: plot.py [--csv results/webpki.csv] [--out results/plots]
               [--ttfb-size 1KB] [--ttlb-size 1MB] [--format png,pdf]

Writes OUT/webpki-stats.csv (every network, strategy, size and suite: n,
median, mean, std and percentiles; the table view of the charts) and
OUT/webpki-<metric>-<size>-<strategy>.<format>.

Needs matplotlib and numpy (not part of the harness).
"""

import argparse
import csv
import os
import sys
from collections import defaultdict

import numpy as np

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
from matplotlib.lines import Line2D  # noqa: E402
from matplotlib.patches import FancyBboxPatch, Patch  # noqa: E402

NETWORKS = ["lan", "broadband", "lte", "slow4g", "longhaul"]
STRATEGIES = {
    "strict": "strict (RFC defaults: amplification ×3, initial window 10)",
    "lax": "lax (amplification ×20, initial window 30)",
    "padded": "padded (amplification ×6, padded client flight, initial window 30)",
    "token": "token (validated address: no amplification limit, initial window 10)",
    "retry": "retry (Retry address validation, initial window 30)",
}
LEVELS = [1, 3, 5]
KINDS = [
    ("classical", "Classical"),
    ("pq-kex", "PQ key exchange, classical signatures"),
    ("pq", "Full PQ (ML-KEM + ML-DSA)"),
]
METRICS = {"ttfb": ("ttfb_ms", "Time to first byte"),
           "ttlb": ("ttlb_ms", "Time to last byte")}
PERCENTILES = [5, 25, 50, 75, 90, 95, 99]

# Reference palette (dataviz skill, palette.md): categorical slots 1-3, which
# validate all-pairs in light mode, and the light chart chrome.
SERIES = ["#2a78d6", "#eb6834", "#1baf7a"]
SURFACE = "#fcfcfb"
INK = "#0b0b0b"
INK_2 = "#52514e"
MUTED = "#898781"
GRID = "#e1e0d9"
BASELINE = "#c3c2b7"


def compute_stats(path):
    values = defaultdict(list)
    paths = {}
    with open(path) as f:
        for r in csv.DictReader(f):
            if r["ok"] not in ("1", "True", "true"):
                continue
            paths.setdefault(r["network"], (r["path_rtt_ms"], r["down_kbit"], r["up_kbit"]))
            for metric, (column, _) in METRICS.items():
                values[(r["network"], r["knobs"], r["size"], r["suite"], metric)].append(
                    float(r[column]))
    rows = []
    for (network, strategy, size, suite, metric), xs in sorted(values.items()):
        a = np.asarray(xs)
        row = {"network": network, "strategy": strategy, "size": size, "suite": suite,
               "metric": metric, "n": len(a), "mean": a.mean(),
               "std": a.std(ddof=1) if len(a) > 1 else 0.0}
        for p, v in zip(PERCENTILES, np.percentile(a, PERCENTILES)):
            row[f"p{p}"] = v
        rows.append(row)
    return rows, paths


def write_stats(rows, paths, out):
    fields = ["network", "path_rtt_ms", "down_kbit", "up_kbit", "strategy", "size",
              "suite", "metric", "n", "mean", "std"] + [f"p{p}" for p in PERCENTILES]
    with open(out, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=fields)
        w.writeheader()
        for row in rows:
            rtt, down, up = paths[row["network"]]
            w.writerow({**row, "path_rtt_ms": rtt, "down_kbit": down, "up_kbit": up,
                        **{k: f"{row[k]:.3f}" for k in ["mean", "std"]
                           + [f"p{p}" for p in PERCENTILES]}})


def read_stats(path):
    rows, paths = [], {}
    with open(path) as f:
        for r in csv.DictReader(f):
            for k in ["mean", "std"] + [f"p{p}" for p in PERCENTILES]:
                r[k] = float(r[k])
            r["n"] = int(r["n"])
            paths.setdefault(r["network"], (r["path_rtt_ms"], r["down_kbit"], r["up_kbit"]))
            rows.append(r)
    return rows, paths


def path_label(network, path):
    rtt, down, up = path

    def rate(kbit):
        kbit = float(kbit)
        return f"{kbit / 1000:g}" if kbit >= 1000 else f"{kbit / 1000:.2g}"

    parts = [f"{float(rtt):g} ms RTT"] if rtt not in ("", "0") else ["no added delay"]
    if down and up:
        parts.append(f"{rate(down)}/{rate(up)} Mbit/s")
    return f"{network}\n" + ", ".join(parts)


def rounded_bar(ax, x, width, height, color, radius_px=4):
    """A bar with rounded corners at its data end and square at the baseline.

    The patch extends below zero by the corner radius and is clipped by the
    axes (whose y-axis starts at zero), which squares the baseline end.
    """
    fig = ax.figure
    bbox = ax.get_position()
    ax_w = bbox.width * fig.get_figwidth() * fig.dpi
    ax_h = bbox.height * fig.get_figheight() * fig.dpi
    x0, x1 = ax.get_xlim()
    y0, y1 = ax.get_ylim()
    dx = (x1 - x0) / ax_w  # data units per pixel
    dy = (y1 - y0) / ax_h
    r_px = min(radius_px, width / dx / 2, max(height / dy, 0) / 2)
    if r_px <= 0.2:
        ax.bar(x, height, width, color=color, linewidth=0, zorder=2)
        return
    ax.add_patch(FancyBboxPatch(
        (x - width / 2, -r_px * dy), width, height + r_px * dy,
        boxstyle=f"round,pad=0,rounding_size={r_px * dx}",
        mutation_aspect=dy / dx, facecolor=color, edgecolor="none", zorder=2))


def plot(rows, paths, metric, size, strategy, ylims, out_base, formats):
    cell = {(r["network"], r["suite"]): r for r in rows
            if r["metric"] == metric and r["size"] == size and r["strategy"] == strategy}
    fig, axes = plt.subplots(1, len(NETWORKS), figsize=(17, 4.6), dpi=150)
    fig.patch.set_facecolor(SURFACE)
    fig.subplots_adjust(left=0.045, right=0.99, top=0.72, bottom=0.12, wspace=0.28)
    width, step = 0.24, 0.27
    for ax, network in zip(axes, NETWORKS):
        ax.set_facecolor(SURFACE)
        ax.set_xlim(-0.55, len(LEVELS) - 0.45)
        ax.set_ylim(0, ylims[network])
        for spine in ("top", "right", "left"):
            ax.spines[spine].set_visible(False)
        ax.spines["bottom"].set_color(BASELINE)
        ax.grid(axis="y", color=GRID, linewidth=0.8, linestyle="-", zorder=0)
        ax.set_axisbelow(True)
        ax.tick_params(axis="both", colors=MUTED, labelcolor=INK_2, labelsize=9,
                       length=0)
        ax.yaxis.set_major_formatter(matplotlib.ticker.FuncFormatter(
            lambda v, _: f"{v:,.0f}" if abs(v - round(v)) < 1e-9 else f"{v:,.1f}"))
        ax.set_xticks(range(len(LEVELS)), [f"Level {lv}" for lv in LEVELS])
        ax.set_title(path_label(network, paths[network]), color=INK, fontsize=10,
                     loc="left")
        for gi, level in enumerate(LEVELS):
            for ki, (kind, _) in enumerate(KINDS):
                r = cell.get((network, f"L{level}-{kind}"))
                if r is None:
                    continue
                x = gi + (ki - 1) * step
                med, std = r["p50"], r["std"]
                rounded_bar(ax, x, width, med, SERIES[ki])
                lo, hi = max(med - std, 0), med + std
                ax.plot([x, x], [lo, min(hi, ylims[network])], color=INK_2,
                        linewidth=1, zorder=3, solid_capstyle="butt")
                for y in (lo, hi):
                    if y <= ylims[network]:
                        ax.plot([x - 0.05, x + 0.05], [y, y], color=INK_2,
                                linewidth=1, zorder=3)
                for p, marker in (("p90", "D"), ("p99", "^")):
                    v = r[p]
                    clipped = v > ylims[network]
                    ax.plot(x, min(v, ylims[network]), marker=marker,
                            markersize=4.5 if marker == "D" else 5.5,
                            markerfacecolor=SURFACE if clipped else INK,
                            markeredgecolor=INK if clipped else SURFACE,
                            markeredgewidth=0.9, zorder=4, clip_on=False)
        if network == NETWORKS[0]:
            ax.set_ylabel("ms", color=INK_2, fontsize=9)
    fig.suptitle(f"{METRICS[metric][1]} ({size} response), {STRATEGIES[strategy]}",
                 x=0.045, y=0.975, ha="left", color=INK, fontsize=12.5)
    fig.text(0.045, 0.905,
             "WebPKI chains, no loss. Bar: median. Whisker: median ± 1 standard "
             "deviation. Markers: 90th and 99th percentiles (hollow if above the "
             "axis). Same y-axis per path in every strategy's figure.",
             color=INK_2, fontsize=9, ha="left")
    handles = [Patch(facecolor=c, label=label) for c, (_, label) in zip(SERIES, KINDS)]
    handles += [
        Line2D([], [], color=INK_2, linewidth=1, label="± 1 std"),
        Line2D([], [], marker="D", linestyle="none", markersize=4.5,
               markerfacecolor=INK, markeredgecolor=SURFACE, label="p90"),
        Line2D([], [], marker="^", linestyle="none", markersize=5.5,
               markerfacecolor=INK, markeredgecolor=SURFACE, label="p99"),
    ]
    leg = fig.legend(handles=handles, loc="upper left", bbox_to_anchor=(0.04, 0.89),
                     ncol=len(handles), frameon=False, fontsize=9, handlelength=1.2,
                     columnspacing=1.6)
    for t in leg.get_texts():
        t.set_color(INK_2)
    for fmt in formats:
        fig.savefig(f"{out_base}.{fmt}", facecolor=SURFACE)
    plt.close(fig)


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--csv", default="results/webpki.csv")
    ap.add_argument("--out", default="results/plots")
    ap.add_argument("--ttfb-size", default="1KB")
    ap.add_argument("--ttlb-size", default="1MB")
    ap.add_argument("--format", default="png,pdf")
    args = ap.parse_args()
    os.makedirs(args.out, exist_ok=True)

    stats_path = os.path.join(args.out, "webpki-stats.csv")
    if (os.path.exists(stats_path)
            and os.path.getmtime(stats_path) > os.path.getmtime(args.csv)):
        rows, paths = read_stats(stats_path)
    else:
        print(f"reading {args.csv}", file=sys.stderr)
        rows, paths = compute_stats(args.csv)
        write_stats(rows, paths, stats_path)
        rows, paths = read_stats(stats_path)
    print(f"stats: {stats_path}", file=sys.stderr)

    formats = args.format.split(",")
    for metric, size in (("ttfb", args.ttfb_size), ("ttlb", args.ttlb_size)):
        sel = [r for r in rows if r["metric"] == metric and r["size"] == size]
        # One y-axis per path, shared by the strategies: up to the largest
        # median + std, or p90 if that is higher (p99 may stick out: its marker
        # is drawn hollow at the top edge).
        ylims = {}
        for network in NETWORKS:
            top = max(max(r["p50"] + r["std"], r["p90"])
                      for r in sel if r["network"] == network)
            ylims[network] = nice_ceiling(top * 1.06)
        for strategy in STRATEGIES:
            base = os.path.join(args.out, f"webpki-{metric}-{size}-{strategy}")
            plot(rows, paths, metric, size, strategy, ylims, base, formats)
            print(f"{base}.{{{args.format}}}", file=sys.stderr)


def nice_ceiling(v):
    mag = 10 ** np.floor(np.log10(v))
    for m in (1, 1.2, 1.5, 2, 2.5, 3, 4, 5, 6, 8, 10):
        if v <= m * mag:
            return m * mag
    return 10 * mag


if __name__ == "__main__":
    main()
