#!/usr/bin/env python3
"""Four figures on tuning QUIC for post-quantum TLS.

1. transition-1-flight.*: why PQ needs changes. The server's handshake
   flight of each suite against the limits on what it may send before the
   client answers: the amplification budget (3 × the client's first flight)
   and the initial congestion window, as quiche's defaults and as the
   relaxed values. On the right, the handshake's round trips under strict
   and padded.
2. transition-2-round-trips.*: what each strategy buys. Handshake round
   trips per suite and strategy, on longhaul (200 ms, 100 Mbit/s, where
   sending the flight takes little time).
3. transition-3-ttfb.*: what that means for the time to first byte. Each
   PQ suite's extra TTFB over the classical suite of its level under strict
   (today's default), per strategy and path.
4. transition-4-stalls.*: whether the changes are safe under loss. The
   share of handshakes caught in the stall (20 or more probe timeouts, failed
   or late), per strategy in webpki-loss and per limit in the stall
   experiment, with 95% Wilson intervals.

Usage: plot_transition.py [--results results] [--out results/plots]
                          [--format png,pdf]

Reads results/{webpki,webpki-baselines,webpki-loss,stall}.csv (decompress
results/*.csv.xz first). Needs matplotlib and numpy, and plot.py next to it.
"""

import argparse
import csv
import math
import os
import statistics
import sys
from collections import defaultdict

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
from matplotlib.lines import Line2D  # noqa: E402
from matplotlib.patches import FancyBboxPatch, Patch  # noqa: E402

from plot import (BASELINE, GRID, INK, INK_2, MUTED, SERIES,  # noqa: E402
                  STRATEGIES, SURFACE, nice_ceiling, path_label, read_stats)

STRATEGY_NAMES = list(STRATEGIES)
COLOR = dict(zip(STRATEGY_NAMES, SERIES))
# Neutral fill for data that is not a strategy.
NEUTRAL = "#7d7c77"
# Sequential blue ramp (palette.md), for the round-trip heatmap.
RAMP = {1: "#cde2fb", 2: "#5598e7", 3: "#184f95"}

# (suite, label, level). The baselines come from webpki-baselines.
FLIGHT_ROWS = [
    ("L1-classical", "Ed25519, X25519", 1),
    ("L1-classical-ecdsa", "ECDSA P-256, X25519", 1),
    ("L1-classical-rsa2048", "RSA-2048, X25519", 1),
    ("L1-classical-rsa", "RSA-3072, X25519", 1),
    ("L1-pq-kex", "Ed25519, X25519MLKEM768", 1),
    ("L1-pq", "ML-DSA-44, X25519MLKEM768", 1),
    ("L3-classical", "ECDSA P-384, P-384", 3),
    ("L3-pq-kex", "ECDSA P-384, X25519MLKEM768", 3),
    ("L3-pq", "ML-DSA-65, X25519MLKEM768", 3),
    ("L5-classical", "ECDSA P-521, P-521", 5),
    ("L5-pq-kex", "ECDSA P-521, ML-KEM-1024", 5),
    ("L5-pq", "ML-DSA-87, ML-KEM-1024", 5),
]
GRID_ROWS = [r for r in FLIGHT_ROWS
             if r[0].split("-", 1)[1] in ("classical", "pq-kex", "pq")]
PQ_ROWS = [r for r in GRID_ROWS if not r[0].endswith("classical")]
GRID_SUITES = {r[0] for r in GRID_ROWS}

# quiche's congestion window during the handshake: packets × the configured
# payload size (1350 bytes), although handshake datagrams are 1200 bytes.
PAYLOAD = 1350
DGRAM = 1200
# Datagrams the "padded" client sends per signature algorithm (run.py's
# auto_pad at an amplification factor of 6); classical ones are not padded.
PAD = {"L1-pq": 3, "L3-pq": 4, "L5-pq": 5}

STRATEGY_NOTES = {
    "strict": ("×3, window 10", "the RFCs' defaults"),
    "lax": ("×20, window 30", "departs from both RFCs"),
    "padded": ("×6 + padding, window 30", "departs from both, less"),
    "token": ("validated, window 10", "complies with both"),
    "retry": ("Retry, window 30", "departs from RFC 9002"),
}


def ok(r):
    return r["ok"] in ("1", "True", "true")


def wilson(k, n, z=1.96):
    if n == 0:
        return 0.0, 0.0
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return max(c - h, 0.0), min(c + h, 1.0)


def style(ax, grid_axis="y"):
    ax.set_facecolor(SURFACE)
    for spine in ("top", "right"):
        ax.spines[spine].set_visible(False)
    ax.spines["left" if grid_axis == "x" else "bottom"].set_color(BASELINE)
    ax.spines["bottom" if grid_axis == "x" else "left"].set_visible(False)
    ax.grid(axis=grid_axis, color=GRID, linewidth=0.8, linestyle="-", zorder=0)
    ax.set_axisbelow(True)
    ax.tick_params(axis="both", colors=MUTED, labelcolor=INK_2, labelsize=9,
                   length=0)


def header(fig, title, subtitle, x=0.02):
    fig.suptitle(title, x=x, y=0.985, ha="left", color=INK, fontsize=14)
    fig.text(x, 0.935, subtitle, color=INK_2, fontsize=9.5, ha="left",
             va="top", linespacing=1.5)


def legend(fig, handles, anchor, ncol=None):
    leg = fig.legend(handles=handles, loc="upper left", bbox_to_anchor=anchor,
                     ncol=ncol or len(handles), frameon=False, fontsize=9.5,
                     handlelength=1.4, columnspacing=1.5)
    for t in leg.get_texts():
        t.set_color(INK_2)


def hbar(ax, y, height, length, color, radius_px=3):
    """A horizontal bar, rounded at its data end and square at the axis."""
    fig = ax.figure
    bbox = ax.get_position()
    w = bbox.width * fig.get_figwidth() * fig.dpi
    h = bbox.height * fig.get_figheight() * fig.dpi
    x0, x1 = ax.get_xlim()
    y0, y1 = ax.get_ylim()
    dx, dy = (x1 - x0) / w, abs(y1 - y0) / h
    r = min(radius_px, height / dy / 2, length / dx / 2)
    ax.add_patch(FancyBboxPatch(
        (-r * dx, y - height / 2), length + r * dx, height,
        boxstyle=f"round,pad=0,rounding_size={r * dy}",
        mutation_aspect=dx / dy, facecolor=color, edgecolor="none", zorder=2))


def vbar(ax, x, width, height, color, radius_px=3):
    fig = ax.figure
    bbox = ax.get_position()
    w = bbox.width * fig.get_figwidth() * fig.dpi
    h = bbox.height * fig.get_figheight() * fig.dpi
    x0, x1 = ax.get_xlim()
    y0, y1 = ax.get_ylim()
    dx, dy = (x1 - x0) / w, (y1 - y0) / h
    r = min(radius_px, width / dx / 2, max(height, 0) / dy / 2)
    if r <= 0.2:
        ax.bar(x, height, width, color=color, linewidth=0, zorder=2)
        return
    ax.add_patch(FancyBboxPatch(
        (x - width / 2, -r * dy), width, height + r * dy,
        boxstyle=f"round,pad=0,rounding_size={r * dx}",
        mutation_aspect=dy / dx, facecolor=color, edgecolor="none", zorder=2))


def save(fig, base, formats):
    for fmt in formats:
        fig.savefig(f"{base}.{fmt}", facecolor=SURFACE)
    plt.close(fig)
    print(f"{base}.{{{','.join(formats)}}}", file=sys.stderr)


# --- data -------------------------------------------------------------------

def load_handshakes(results):
    """Median handshake (in path round trips) and server flight bytes."""
    rtts = defaultdict(list)
    flights = defaultdict(list)
    sources = [("webpki.csv", "longhaul"), ("webpki-baselines.csv", "broadband")]
    for name, network in sources:
        with open(os.path.join(results, name)) as f:
            for r in csv.DictReader(f):
                if not ok(r) or r["size"] != "1KB" or r["network"] != network:
                    continue
                # The grid suites come from webpki, on longhaul.
                if name != "webpki.csv" and r["suite"] in GRID_SUITES:
                    continue
                rtt = float(r["path_rtt_ms"])
                key = (r["suite"], r["knobs"])
                rtts[key].append(float(r["handshake_ms"]) / rtt)
                if r["knobs"] == "lax":
                    flights[r["suite"]].append(int(r["hs_recv_udp_bytes"]))
    return ({k: statistics.median(v) for k, v in rtts.items()},
            {k: statistics.median(v) for k, v in flights.items()})


def load_stalls(results):
    """Stalled runs (20 or more PTOs) and runs, per (experiment, suite, knobs)."""
    stalls = defaultdict(int)
    runs = defaultdict(int)
    for name in ("webpki-loss.csv", "stall.csv"):
        with open(os.path.join(results, name)) as f:
            for r in csv.DictReader(f):
                key = (r["experiment"], r["suite"], r["knobs"])
                runs[key] += 1
                if int(r["pto_count"] or 0) >= 20 and (
                        ok(r) or r["established"] in ("False", "0", "false")):
                    stalls[key] += 1
    return stalls, runs


# --- figure 1 -----------------------------------------------------------------

def fig_flight(flights, rtts, out, formats):
    rows = [r for r in FLIGHT_ROWS if r[0] in flights]
    # Rows top to bottom, with a gap between levels.
    ys, y, prev = [], 0.0, None
    for suite, _, level in rows:
        if prev is not None and level != prev:
            y += 0.6
        ys.append(y)
        y += 1
        prev = level
    fig, ax = plt.subplots(figsize=(14, 8.2), dpi=150)
    fig.patch.set_facecolor(SURFACE)
    fig.subplots_adjust(left=0.27, right=0.86, top=0.70, bottom=0.07)
    style(ax, grid_axis="x")
    xmax = 44_000
    ax.set_xlim(0, xmax)
    ax.set_ylim(ys[-1] + 0.7, -0.7)
    ax.set_yticks(ys, [f"L{lv}  {label}" for _, label, lv in rows])
    ax.tick_params(axis="y", labelsize=10, labelcolor=INK)
    ax.xaxis.set_major_formatter(matplotlib.ticker.FuncFormatter(
        lambda v, _: f"{v / 1000:g} KB"))
    ax.set_xticks(range(0, xmax + 1, 4000))

    w10, w30 = 10 * PAYLOAD, 30 * PAYLOAD
    for x, color, label in ((w10, COLOR["strict"], "window 10"),
                            (w30, COLOR["padded"], "window 30")):
        ax.axvline(x, color=color, linewidth=1.6, zorder=1)
        ax.text(x, -0.75, f"{label}: {x / 1000:g} KB", ha="center",
                va="bottom", color=INK_2, fontsize=9)

    for (suite, _, _), y in zip(rows, ys):
        flight = flights[suite]
        hbar(ax, y, 0.56, flight, NEUTRAL)
        # The client's first flight: one datagram, or two with an ML-KEM
        # key share; "padded" pads ML-DSA suites to PAD datagrams.
        ch = 2 if "pq" in suite else 1
        budgets = [(3 * ch * DGRAM, COLOR["strict"])]
        budgets.append((6 * PAD.get(suite, ch) * DGRAM, COLOR["padded"]))
        # The value label goes after the bar, or after a budget tick it
        # would otherwise overlap.
        lx = flight
        for b, _ in sorted(budgets):
            if flight - 400 < b < lx + 3400:
                lx = max(lx, b)
        if flight > 8000:
            # Long bars carry their value inside the end.
            ax.text(flight - 400, y, f"{flight / 1000:.1f} KB", va="center",
                    ha="right", color="#ffffff", fontsize=8.5, zorder=5)
        else:
            ax.text(lx + 400, y, f"{flight / 1000:.1f} KB", va="center",
                    ha="left", color=INK_2, fontsize=8.5)
        for b, color in budgets:
            ax.plot([b, b], [y - 0.38, y + 0.38], color=color, linewidth=3,
                    solid_capstyle="butt", zorder=4)
        # Round trips under strict and padded, from the measurements.
        s, p = rtts.get((suite, "strict")), rtts.get((suite, "padded"))
        if s is not None and p is not None:
            ax.text(1.02, y, f"{round(s)}  →  {round(p)}",
                    transform=ax.get_yaxis_transform(), va="center",
                    ha="left", color=INK, fontsize=10)
    ax.text(1.02, -0.75, "round trips\nstrict → padded",
            transform=ax.get_yaxis_transform(), ha="left", va="bottom",
            color=INK_2, fontsize=9)

    header(fig, "Why post-quantum certificates cost round trips",
           "Bar: the UDP bytes the server sends before the client completes "
           "the handshake (WebPKI chains, lax, no loss). To arrive in one "
           "round trip they must fit both\nthe amplification budget (the "
           "client's first flight × the factor) and the initial congestion "
           "window; what does not fit waits for the client's answer.\nRound "
           "trips measured on longhaul; ECDSA P-256 and RSA (webpki-baselines) "
           "on broadband.")
    legend(fig, [
        Line2D([], [], color=COLOR["strict"], linewidth=3,
               label="strict: amplification budget (3 × ClientHello)"),
        Line2D([], [], color=COLOR["strict"], linewidth=1.6,
               label="strict, token: window 10 packets"),
        Line2D([], [], color=COLOR["padded"], linewidth=3,
               label="padded: amplification budget (6 × padded first flight)"),
        Line2D([], [], color=COLOR["padded"], linewidth=1.6,
               label="lax, padded, retry: window 30 packets"),
    ], (0.265, 0.835), ncol=2)
    save(fig, os.path.join(out, "transition-1-flight"), formats)


# --- figure 2 -----------------------------------------------------------------

def fig_round_trips(rtts, out, formats):
    rows = GRID_ROWS
    fig, ax = plt.subplots(figsize=(13, 7.4), dpi=150)
    fig.patch.set_facecolor(SURFACE)
    fig.subplots_adjust(left=0.25, right=0.98, top=0.72, bottom=0.04)
    ax.set_facecolor(SURFACE)
    for spine in ax.spines.values():
        spine.set_visible(False)
    ax.set_xlim(-0.5, len(STRATEGY_NAMES) - 0.5)
    ax.set_ylim(len(rows) - 0.5, -0.5)
    ax.tick_params(length=0, labelsize=10, labelcolor=INK)
    ax.set_yticks(range(len(rows)),
                  [f"L{lv}  {label}" for _, label, lv in rows])
    ax.xaxis.tick_top()
    ax.set_xticks(range(len(STRATEGY_NAMES)),
                  [f"{s}\n{STRATEGY_NOTES[s][0]}\n{STRATEGY_NOTES[s][1]}"
                   for s in STRATEGY_NAMES], fontsize=9.5, color=INK)
    gap = 0.04
    for yi, (suite, _, _) in enumerate(rows):
        for xi, strategy in enumerate(STRATEGY_NAMES):
            v = rtts.get((suite, strategy))
            if v is None:
                continue
            n = min(max(round(v), 1), 3)
            ax.add_patch(FancyBboxPatch(
                (xi - 0.5 + gap, yi - 0.5 + gap), 1 - 2 * gap, 1 - 2 * gap,
                boxstyle="round,pad=0,rounding_size=0.06",
                facecolor=RAMP[n], edgecolor="none"))
            ax.text(xi, yi, f"{v:.1f}", ha="center", va="center",
                    fontsize=12, color="#ffffff" if n >= 2 else INK)
    header(fig, "Handshake round trips by strategy",
           "Median handshake on longhaul (200 ms RTT, 100 Mbit/s), in round "
           "trips of the path; WebPKI chains, no loss. Classical suites take "
           "one,\nand so does post-quantum key exchange; ML-DSA certificates "
           "need both limits raised (lax, padded).")
    save(fig, os.path.join(out, "transition-2-round-trips"), formats)


# --- figure 3 -----------------------------------------------------------------

def fig_ttfb(stats_rows, paths, out, formats):
    med = {(r["network"], r["suite"], r["strategy"]): r["p50"]
           for r in stats_rows if r["metric"] == "ttfb" and r["size"] == "1KB"}
    networks = ["broadband", "lte", "slow4g", "longhaul"]
    rows = PQ_ROWS
    fig, axes = plt.subplots(1, len(networks), figsize=(17, 7.6), dpi=150,
                             sharey=True)
    fig.patch.set_facecolor(SURFACE)
    fig.subplots_adjust(left=0.165, right=0.99, top=0.69, bottom=0.08,
                        wspace=0.12)
    n = len(STRATEGY_NAMES)
    dodge = 0.13
    for ax, network in zip(axes, networks):
        style(ax, grid_axis="x")
        rtt = float(paths[network][0])
        deltas = []
        for yi, (suite, _, level) in enumerate(rows):
            base = med[(network, f"L{level}-classical", "strict")]
            for si, strategy in enumerate(STRATEGY_NAMES):
                v = med[(network, suite, strategy)] - base
                deltas.append(v)
                ax.plot(v, yi + (si - (n - 1) / 2) * dodge, "o", markersize=6,
                        markerfacecolor=COLOR[strategy],
                        markeredgecolor=SURFACE, markeredgewidth=1.2, zorder=3)
        lo = min(min(deltas), 0)
        hi = max(max(deltas), 2 * rtt)
        pad = (hi - lo) * 0.05
        ax.set_xlim(lo - pad, nice_ceiling(hi + pad))
        ax.set_ylim(len(rows) - 0.5, -0.5)
        for k, label in ((0, "classical,\nstrict"), (rtt, "+1 RTT"),
                         (2 * rtt, "+2 RTT")):
            ax.axvline(k, color=INK if k == 0 else BASELINE,
                       linewidth=1.2 if k == 0 else 1, zorder=1)
            ax.text(k, -0.62, label, ha="center", va="bottom", color=INK_2,
                    fontsize=8.5)
        ax.set_title(path_label(network, paths[network]), color=INK,
                     fontsize=10.5, loc="left", pad=34)
        ax.set_xlabel("extra TTFB, ms", color=INK_2, fontsize=9)
        for yi in range(1, len(rows)):
            ax.axhline(yi - 0.5, color=GRID, linewidth=0.8, zorder=0)
    axes[0].set_yticks(range(len(rows)),
                       [f"L{lv}  {label}" for _, label, lv in rows])
    axes[0].tick_params(axis="y", labelsize=10, labelcolor=INK)
    header(fig, "What PQ adds to the time to first byte, by strategy",
           "Median TTFB of a 1 KB response minus that of the classical suite "
           "of the same level under strict (today's default); WebPKI chains, "
           "no loss.\nlax and padded bring full PQ to within the time it takes "
           "to send the larger flight; token and retry leave one round trip.",
           x=0.012)
    legend(fig, [Line2D([], [], marker="o", linestyle="none", markersize=7,
                        markerfacecolor=COLOR[s], markeredgecolor=SURFACE,
                        label=STRATEGIES[s]) for s in STRATEGY_NAMES],
           (0.16, 0.865))
    save(fig, os.path.join(out, "transition-3-ttfb"), formats)


# --- figure 4 -----------------------------------------------------------------

def fig_stalls(stalls, runs, out, formats):
    fig, axes = plt.subplots(1, 3, figsize=(17, 6.4), dpi=150,
                             gridspec_kw={"width_ratios": [5, 5, 7.5]})
    fig.patch.set_facecolor(SURFACE)
    fig.subplots_adjust(left=0.05, right=0.99, top=0.74, bottom=0.16,
                        wspace=0.22)
    tops = []

    def bars(ax, items, title):
        # items: (label, color, k, n)
        for xi, (label, color, k, n) in enumerate(items):
            p = 100 * k / n
            lo, hi = (100 * v for v in wilson(k, n))
            tops.append(hi)
            ax._bars = getattr(ax, "_bars", []) + [(xi, p, lo, hi, color, k, n)]
        ax.set_xlim(-0.6, len(items) - 0.4)
        ax.set_xticks(range(len(items)), [i[0] for i in items])
        ax.set_title(title, color=INK, fontsize=10.5, loc="left", pad=10)

    ax1, ax2, ax3 = axes
    for ax, suite in ((ax1, "L1-pq"), (ax2, "L5-pq")):
        style(ax)
        items = [(s, COLOR[s], stalls[("webpki-loss", suite, s)],
                  runs[("webpki-loss", suite, s)]) for s in STRATEGY_NAMES]
        bars(ax, items, f"webpki-loss: {suite}\n(9,000 runs per strategy: "
                        "3 paths × 6 loss models)")
    style(ax3)
    settings = [("default", "×3\nw 10"), ("relax-amp", "×1000\nw 10"),
                ("relax-cwnd", "×3\nw 1000"),
                ("relax-amp-cwnd", "×1000\nw 1000")]
    items = []
    for suite in ("L1-pq", "L3-pq", "L5-pq"):
        for knobs, label in settings:
            items.append((f"{label}", NEUTRAL, stalls[("stall", suite, knobs)],
                          runs[("stall", suite, knobs)]))
    bars(ax3, items, "stall experiment: which limit causes it (×: amplification "
                     "factor, w: initial window)\n(bare chains, 50 ms, 5% and 10% "
                     "loss, 4,000 runs per bar)")
    ax3.set_xticks(range(len(items)), [i[0] for i in items], fontsize=8.5)
    for gi, suite in enumerate(("L1-pq", "L3-pq", "L5-pq")):
        ax3.text(gi * 4 + 1.5, -0.13, suite, transform=ax3.get_xaxis_transform(),
                 ha="center", va="top", color=INK, fontsize=10)
        if gi:
            ax3.axvline(gi * 4 - 0.5, color=GRID, linewidth=0.8)

    top = nice_ceiling(max(tops) * 1.08)
    for ax in axes:
        ax.set_ylim(0, top)
        ax.yaxis.set_major_formatter(matplotlib.ticker.FuncFormatter(
            lambda v, _: f"{v:g}%"))
        for xi, p, lo, hi, color, k, n in ax._bars:
            vbar(ax, xi, 0.62, p, color)
            if hi > 0:
                ax.plot([xi, xi], [lo, hi], color=INK_2, linewidth=1, zorder=3)
            ax.text(xi, hi + top * 0.015,
                    (f"{p:.1f}%" if p >= 0.1 else f"{p:.2f}%") if k else "0",
                    ha="center", va="bottom", color=INK_2, fontsize=8)
    axes[0].set_ylabel("stalled handshakes", color=INK_2, fontsize=9)
    header(fig, "Handshakes that stall under loss: raise the window, not only "
                "the amplification limit",
           "A stalled handshake has 20 or more probe timeouts; it fails at the "
           "deadline or completes late. Whisker: 95% Wilson interval. The "
           "classical and\nPQ-key-exchange suites never stalled. Lifting only "
           "the amplification limit (token, ×1000 with window 10) makes stalls "
           "more frequent; a larger window\nremoves them, except for ML-DSA-87's "
           "flight, which nearly fills a window of 30.", x=0.012)
    save(fig, os.path.join(out, "transition-4-stalls"), formats)


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--results", default="results")
    ap.add_argument("--out", default="results/plots")
    ap.add_argument("--format", default="png,pdf")
    args = ap.parse_args()
    formats = args.format.split(",")
    os.makedirs(args.out, exist_ok=True)

    stats_path = os.path.join(args.out, "webpki-stats.csv")
    if not os.path.exists(stats_path):
        sys.exit(f"{stats_path} is missing: run plot.py first")
    stats_rows, paths = read_stats(stats_path)

    rtts, flights = load_handshakes(args.results)
    stalls, runs = load_stalls(args.results)
    fig_flight(flights, rtts, args.out, formats)
    fig_round_trips(rtts, args.out, formats)
    fig_ttfb(stats_rows, paths, args.out, formats)
    fig_stalls(stalls, runs, args.out, formats)


if __name__ == "__main__":
    main()
