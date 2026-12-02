#!/usr/bin/env python3
"""Bar charts of the "webpki" experiment's timings, strategies side by side.

One figure per metric: TTFB of a small response and TTLB of a large one. Its
rows are the suite kinds (classical; PQ key exchange with classical
signatures; full PQ), and its columns the network paths. In each panel the
bars are grouped by security level (1, 3, 5), and within a level the five
transport strategies stand side by side, always in the same order and color:
strict, lax, padded, token, retry. A bar is the median over the successful
runs; the whisker is the median plus and minus one standard deviation
(clipped at zero), and the markers are the 90th and 99th percentiles. In the
PQ rows, a line over each bar marks the median of the classical suite at
the same level under the same strategy. A path's panels share their y-axis.

Usage: plot.py [--csv results/webpki.csv] [--out results/plots]
               [--ttfb-size 1KB] [--ttlb-size 1MB] [--format png,pdf]

Writes OUT/webpki-stats.csv (every network, strategy, size and suite: n,
median, mean, std and percentiles; the table view of the charts) and
OUT/webpki-<metric>-<size>.<format>.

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
# Strategy -> legend label (amplification factor, initial window).
STRATEGIES = {
    "strict": "strict (×3, 10)",
    "lax": "lax (×20, 30)",
    "padded": "padded (×6 + padding, 30)",
    "token": "token (no limit, 10)",
    "retry": "retry (Retry, 30)",
}
LEVELS = [1, 3, 5]
KINDS = [
    ("classical", "Classical"),
    ("pq-kex", "PQ key exchange,\nclassical signatures"),
    ("pq", "Full PQ\n(ML-KEM + ML-DSA)"),
]
METRICS = {"ttfb": ("ttfb_ms", "Time to first byte"),
           "ttlb": ("ttlb_ms", "Time to last byte")}
PERCENTILES = [5, 25, 50, 75, 90, 95, 99]

# Reference palette (dataviz skill, palette.md): categorical slots 1-5 in
# their fixed order, which passes the adjacent-pair checks (the bars of a
# group touch only their neighbors), and the light chart chrome.
SERIES = ["#2a78d6", "#eb6834", "#1baf7a", "#eda100", "#e87ba4"]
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


def plot(rows, paths, metric, size, ylims, out_base, formats):
    cell = {(r["network"], r["suite"], r["strategy"]): r for r in rows
            if r["metric"] == metric and r["size"] == size}
    nrows, ncols = len(KINDS), len(NETWORKS)
    fig, axes = plt.subplots(nrows, ncols, figsize=(19, 11), dpi=150,
                             squeeze=False)
    fig.patch.set_facecolor(SURFACE)
    fig.subplots_adjust(left=0.118, right=0.99, top=0.855, bottom=0.04,
                        wspace=0.22, hspace=0.32)
    n = len(STRATEGIES)
    step = 0.17
    width = step - 0.02
    for ri, (kind, kind_label) in enumerate(KINDS):
        for ci, network in enumerate(NETWORKS):
            ax = axes[ri][ci]
            top = ylims[network]
            ax.set_facecolor(SURFACE)
            ax.set_xlim(-0.5, len(LEVELS) - 0.5)
            ax.set_ylim(0, top)
            for spine in ("top", "right", "left"):
                ax.spines[spine].set_visible(False)
            ax.spines["bottom"].set_color(BASELINE)
            ax.grid(axis="y", color=GRID, linewidth=0.8, linestyle="-", zorder=0)
            ax.set_axisbelow(True)
            ax.tick_params(axis="both", colors=MUTED, labelcolor=INK_2,
                           labelsize=9, length=0)
            ax.yaxis.set_major_formatter(matplotlib.ticker.FuncFormatter(
                lambda v, _: f"{v:,.0f}" if abs(v - round(v)) < 1e-9
                else f"{v:,.1f}"))
            ax.set_xticks(range(len(LEVELS)), [f"Level {lv}" for lv in LEVELS])
            if ri == 0:
                ax.set_title(path_label(network, paths[network]), color=INK,
                             fontsize=10.5, loc="left", pad=10)
            if ci == 0:
                ax.set_ylabel("ms", color=INK_2, fontsize=9)
                bbox = ax.get_position()
                fig.text(0.008, (bbox.y0 + bbox.y1) / 2, kind_label,
                         ha="left", va="center", color=INK, fontsize=10.5)
            for gi, level in enumerate(LEVELS):
                for si, strategy in enumerate(STRATEGIES):
                    r = cell.get((network, f"L{level}-{kind}", strategy))
                    if r is None:
                        continue
                    x = gi + (si - (n - 1) / 2) * step
                    # The classical suite's median under the same strategy,
                    # over each PQ bar.
                    ref = cell.get((network, f"L{level}-classical", strategy))
                    if kind != "classical" and ref is not None \
                            and ref["p50"] <= top:
                        ax.plot([x - 0.4 * width, x + 0.4 * width],
                                [ref["p50"]] * 2,
                                color=INK, linewidth=1.6, zorder=5,
                                solid_capstyle="butt")
                    med, std = r["p50"], r["std"]
                    rounded_bar(ax, x, width, min(med, top), SERIES[si],
                                radius_px=3)
                    lo, hi = max(med - std, 0), min(med + std, top)
                    if hi > lo:
                        ax.plot([x, x], [lo, hi], color=INK_2, linewidth=0.9,
                                zorder=3)
                    for p, marker, size_pt in (("p90", "D", 3.6),
                                               ("p99", "^", 4.4)):
                        v = r[p]
                        clipped = v > top
                        ax.plot(x, min(v, top), marker=marker,
                                markersize=size_pt,
                                markerfacecolor=SURFACE if clipped else INK,
                                markeredgecolor=INK if clipped else SURFACE,
                                markeredgewidth=0.8, zorder=4, clip_on=False)
    fig.suptitle(f"{METRICS[metric][1]} ({size} response), by transport "
                 f"strategy", x=0.118, y=0.985, ha="left", color=INK,
                 fontsize=14)
    fig.text(0.118, 0.948,
             "WebPKI chains, no loss. Bar: median; whisker: median ± 1 "
             "standard deviation; markers: 90th and 99th percentiles (hollow "
             "if above the axis). Strategies give the amplification factor "
             "and the initial window in packets.",
             color=INK_2, fontsize=9.5, ha="left")
    handles = [Patch(facecolor=c, label=label)
               for c, label in zip(SERIES, STRATEGIES.values())]
    handles += [
        Line2D([], [], color=INK, linewidth=1.6,
               label="classical, same strategy (median)"),
        Line2D([], [], color=INK_2, linewidth=0.9, label="± 1 std"),
        Line2D([], [], marker="D", linestyle="none", markersize=3.6,
               markerfacecolor=INK, markeredgecolor=SURFACE, label="p90"),
        Line2D([], [], marker="^", linestyle="none", markersize=4.4,
               markerfacecolor=INK, markeredgecolor=SURFACE, label="p99"),
    ]
    leg = fig.legend(handles=handles, loc="upper left",
                     bbox_to_anchor=(0.113, 0.935), ncol=len(handles),
                     markerscale=1.6,
                     frameon=False, fontsize=9.5, handlelength=1.4,
                     columnspacing=1.5)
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
            and (not os.path.exists(args.csv)
                 or os.path.getmtime(stats_path) > os.path.getmtime(args.csv))):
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
        # One y-axis per path: up to the largest median + std, or p90 if
        # that is higher (a p99 above it is drawn hollow at the top edge).
        ylims = {}
        for network in NETWORKS:
            top = max(max(r["p50"] + r["std"], r["p90"])
                      for r in sel if r["network"] == network)
            ylims[network] = nice_ceiling(top * 1.06)
        base = os.path.join(args.out, f"webpki-{metric}-{size}")
        plot(rows, paths, metric, size, ylims, base, formats)
        print(f"{base}.{{{args.format}}}", file=sys.stderr)



def nice_ceiling(v):
    mag = 10 ** np.floor(np.log10(v))
    for m in (1, 1.2, 1.5, 2, 2.5, 3, 4, 5, 6, 8, 10):
        if v <= m * mag:
            return m * mag
    return 10 * mag


if __name__ == "__main__":
    main()
