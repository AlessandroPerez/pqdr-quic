#!/usr/bin/env python3
"""Three figures in the forms the prior work uses, to compare with it.

1. literature-1-size.*: the extra time to last byte of full PQ over
   classical, in percent, against the response size, as in Kampanakis &
   Childs-Klein (MADWeb 2024), Figs. 10 and 12. One line per strategy; the
   baseline is the classical suite of the same level under the same
   strategy, so the line is PQ's cost alone and not the strategy's.
2. literature-2-loss.*: the median time to first byte against the loss
   rate, with 95% confidence intervals, as in Raavi et al. (ISC 2022),
   Fig. 2 (which plots means). One line per strategy. Montenegro et al.
   (Computer Networks 2026) give the same relation as a table: the change
   from no loss to 20% and a regression slope in ms per 1% loss (Tables 9
   and 10).
3. literature-3-cdf.*: the distribution (CDF) of the time to first byte
   under loss, as in Kampanakis & Childs-Klein, Figs. 8, 13 and 14, and
   Sikeridis et al. (NDSS 2020), Fig. 4. One curve per strategy; the y-axis
   is stretched at both ends (logit scale) so the slowest few percent, where
   the stalls are, can be seen.

Under loss, a run that failed counts as slower than every run that
completed: it stays in the denominator of the CDF and raises the median and
the percentiles instead of being dropped. Percentiles here are order
statistics (numpy's "inverted_cdf"); the median's interval is the
order-statistic (distribution-free) one.

Usage: plot_literature.py [--results results] [--out results/plots]
                          [--cdf-loss bern5] [--format png,pdf]

Reads OUT/webpki-stats.csv (written by plot.py) for figure 1, and
results/webpki-loss.csv and results/webpki.csv (its 35 KB runs, the no-loss
point) for figures 2 and 3; decompress results/*.csv.xz first. Writes
OUT/literature-loss-stats.csv: runs, failures, median with its 95%
interval, and percentiles for every path, loss model (Bernoulli and
Gilbert-Elliott), suite and strategy, the table view of figures 2 and 3.
Figure 1's medians are in webpki-stats.csv. Needs matplotlib and numpy, and
plot.py and plot_transition.py next to it.
"""

import argparse
import csv
import math
import os
import sys
from collections import defaultdict

import numpy as np

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
from matplotlib.lines import Line2D  # noqa: E402
from matplotlib.ticker import (FixedLocator, FuncFormatter,  # noqa: E402
                               NullFormatter, NullLocator)

from plot import (INK, INK_2, NETWORKS, STRATEGIES, SURFACE,  # noqa: E402
                  GRID, nice_ceiling, path_label, read_stats)
from plot_transition import (COLOR, FLIGHT_ROWS, STRATEGY_NAMES,  # noqa: E402
                             header, legend, save, style)

SUITE_LABEL = {suite: label for suite, label, _ in FLIGHT_ROWS}
KIND = {"classical": "classical", "pq-kex": "PQ key exchange",
        "pq": "full PQ"}
SIZES = [("1KB", 1_000), ("8KB", 8_000), ("35KB", 35_000),
         ("100KB", 100_000), ("1MB", 1_000_000)]
SIZE_SUITES = ["L1-pq", "L3-pq", "L5-pq"]

# webpki-loss: 35 KB responses, 500 runs per cell; webpki gives the no-loss
# point (1,000 runs).
LOSS_SIZE = "35KB"
LOSS_SUITES = ["L1-classical", "L1-pq-kex", "L1-pq", "L5-pq"]
LOSS_NETWORKS = ["broadband", "lte", "slow4g"]
LOSS_MODELS = ["none", "bern1", "bern3", "bern5", "bern10", "ge1", "ge3"]
BERNOULLI = [("none", 0), ("bern1", 1), ("bern3", 3), ("bern5", 5),
             ("bern10", 10)]
LOSS_LABEL = {"bern1": "1%", "bern3": "3%", "bern5": "5%", "bern10": "10%",
              "ge1": "1% in bursts (Gilbert-Elliott)",
              "ge3": "3% in bursts (Gilbert-Elliott)"}
PCTS = [50, 75, 90, 95, 99]
DEADLINE_S = 60  # run.py's CLIENT_DEADLINE_MS


def ok(r):
    return r["ok"] in ("1", "True", "true")


def suite_label(suite):
    level, kind = suite.split("-", 1)
    algs = SUITE_LABEL[suite].replace(", ", "\n")
    return f"Level {level[1]}, {KIND[kind]}\n{algs}"


def row_labels(fig, axes, suites):
    for ax, suite in zip(axes[:, 0], suites):
        bbox = ax.get_position()
        fig.text(0.008, (bbox.y0 + bbox.y1) / 2, suite_label(suite),
                 ha="left", va="center", color=INK, fontsize=10.5,
                 linespacing=1.35)


def strategy_handles():
    return [Line2D([], [], color=COLOR[s], linewidth=2.4, label=STRATEGIES[s])
            for s in STRATEGY_NAMES]


# --- data -----------------------------------------------------------------

def percentile(a, q):
    """Order-statistic percentile of a sorted list (inf for failed runs)."""
    return a[max(math.ceil(q / 100 * len(a)), 1) - 1]


def median_ci(a, z=1.96):
    """The 95% interval of the median of a sorted list, from order
    statistics: ranks n/2 - z sqrt(n)/2 and 1 + n/2 + z sqrt(n)/2."""
    n = len(a)
    h = z * math.sqrt(n) / 2
    lo = min(max(round(n / 2 - h), 1), n)
    hi = min(max(round(1 + n / 2 + h), 1), n)
    return a[lo - 1], a[hi - 1]


def read_loss_runs(results):
    """TTFB (ms) per (network, loss model, suite, strategy), inf if failed."""
    runs = defaultdict(list)
    for name in ("webpki-loss.csv", "webpki.csv"):
        path = os.path.join(results, name)
        print(f"reading {path}", file=sys.stderr)
        with open(path) as f:
            # Skip other sizes before parsing (webpki.csv is 200 MB).
            lines = (line for line in f
                     if f",{LOSS_SIZE}," in line or line.startswith("exp"))
            for r in csv.DictReader(lines):
                if (r["size"] != LOSS_SIZE or r["network"] not in LOSS_NETWORKS
                        or r["suite"] not in LOSS_SUITES):
                    continue
                key = (r["network"], r["loss_model"], r["suite"], r["knobs"])
                runs[key].append(float(r["ttfb_ms"]) if ok(r) else math.inf)
    for v in runs.values():
        v.sort()
    return runs


def loss_stats(runs, paths):
    rows = []
    for (network, model, suite, strategy), a in sorted(runs.items()):
        lo, hi = median_ci(a)
        row = {"network": network, "path_rtt_ms": paths[network][0],
               "loss_model": model,
               "loss_pct": dict(BERNOULLI).get(model, model[2:]),
               "suite": suite, "strategy": strategy, "runs": len(a),
               "failed": sum(math.isinf(v) for v in a),
               "p50_lo": lo, "p50_hi": hi}
        for q in PCTS:
            row[f"p{q}"] = percentile(a, q)
        rows.append(row)
    return rows


STATS_FIELDS = (["network", "path_rtt_ms", "loss_model", "loss_pct", "suite",
                 "strategy", "runs", "failed", "p50", "p50_lo", "p50_hi"]
                + [f"p{q}" for q in PCTS if q != 50])


def write_loss_stats(rows, path):
    with open(path, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=STATS_FIELDS)
        w.writeheader()
        for row in rows:
            w.writerow({k: (f"{row[k]:.3f}" if isinstance(row[k], float)
                            else row[k]) for k in STATS_FIELDS})


def read_loss_stats(path):
    stats = {}
    with open(path) as f:
        for r in csv.DictReader(f):
            for k in STATS_FIELDS[8:]:
                r[k] = float(r[k])
            r["runs"], r["failed"] = int(r["runs"]), int(r["failed"])
            stats[(r["network"], r["loss_model"], r["suite"],
                   r["strategy"])] = r
    return stats


# --- figure 1 ---------------------------------------------------------------

def fig_size(stats_rows, paths, out, formats):
    med = {(r["network"], r["suite"], r["strategy"], r["size"]): r["p50"]
           for r in stats_rows if r["metric"] == "ttlb"}
    inc = {}
    for network in NETWORKS:
        for suite in SIZE_SUITES:
            ref = suite.replace("-pq", "-classical")
            for s in STRATEGY_NAMES:
                for size, _ in SIZES:
                    c = med[(network, ref, s, size)]
                    inc[(network, suite, s, size)] = (
                        100 * (med[(network, suite, s, size)] - c) / c)
    top = nice_ceiling(max(inc.values()) * 1.04)
    bottom = min(min(inc.values()), 0)
    bottom = -nice_ceiling(-bottom * 1.04) if bottom < 0 else 0

    fig, axes = plt.subplots(len(SIZE_SUITES), len(NETWORKS),
                             figsize=(19, 10.5), dpi=150, squeeze=False)
    fig.patch.set_facecolor(SURFACE)
    fig.subplots_adjust(left=0.118, right=0.99, top=0.78, bottom=0.06,
                        wspace=0.16, hspace=0.25)
    xs = [b for _, b in SIZES]
    n = len(STRATEGY_NAMES)
    for ri, suite in enumerate(SIZE_SUITES):
        for ci, network in enumerate(NETWORKS):
            ax = axes[ri][ci]
            style(ax)
            ax.set_xscale("log")
            ax.set_xlim(xs[0] / 1.6, xs[-1] * 1.6)
            ax.set_ylim(bottom, top)
            ax.xaxis.set_major_locator(FixedLocator(xs))
            ax.xaxis.set_minor_locator(NullLocator())
            ax.xaxis.set_major_formatter(FuncFormatter(
                lambda v, _: dict((b, s) for s, b in SIZES).get(round(v), "")
                .replace("KB", "k").replace("MB", "M")))
            ax.yaxis.set_major_formatter(FuncFormatter(
                lambda v, _: f"{v:+.0f}%" if v else "0"))
            if ri < len(SIZE_SUITES) - 1:
                ax.tick_params(axis="x", labelbottom=False)
            if ci:
                ax.tick_params(axis="y", labelleft=False)
            # Zero: as fast as classical under the same strategy.
            ax.axhline(0, color=INK, linewidth=1, zorder=1)
            for si, s in enumerate(STRATEGY_NAMES):
                dodge = 10 ** (0.03 * (si - (n - 1) / 2))
                ax.plot([x * dodge for x in xs],
                        [inc[(network, suite, s, size)] for size, _ in SIZES],
                        color=COLOR[s], linewidth=1.8, marker="o",
                        markersize=5, markerfacecolor=COLOR[s],
                        markeredgecolor=SURFACE, markeredgewidth=1,
                        zorder=3 + si)
            if ri == 0:
                ax.set_title(path_label(network, paths[network]), color=INK,
                             fontsize=10.5, loc="left", pad=10)
    for ax in axes[-1]:
        ax.set_xlabel("response size, bytes (log scale)", color=INK_2,
                      fontsize=9)
    for ax in axes[:, 0]:
        ax.set_ylabel("extra TTLB over classical", color=INK_2, fontsize=9)
    row_labels(fig, axes, SIZE_SUITES)
    header(fig, "How the cost of PQ fades with the response size, by strategy",
           "Median time to last byte of each full-PQ suite over that of the "
           "classical suite of the same level under the same strategy (the "
           "form of Kampanakis & Childs-Klein, MADWeb 2024,\nFigs. 10 and 12); "
           "WebPKI chains, no loss; lax and padded coincide. With the window "
           "raised (lax, padded, retry) PQ adds under 10% except on slow4g, "
           "where the larger flight\ntakes time to send, and on lan, where "
           "the differences are CPU time (fractions of a millisecond): "
           "ML-DSA-44 is slower than Ed25519, ML-DSA-65 and -87 faster than "
           "BoringSSL's\nP-384 and P-521. Under strict, PQ still adds 9-24% "
           "at 1 MB on broadband, lte and longhaul.",
           x=0.118)
    legend(fig, strategy_handles() + [
        Line2D([], [], color=INK, linewidth=1,
               label="classical, same strategy")], (0.113, 0.855))
    save(fig, os.path.join(out, "literature-1-size"), formats)


# --- figure 2 ---------------------------------------------------------------

def fig_loss(stats, paths, out, formats):
    fig, axes = plt.subplots(len(LOSS_SUITES), len(LOSS_NETWORKS),
                             figsize=(15, 13), dpi=150, squeeze=False)
    fig.patch.set_facecolor(SURFACE)
    fig.subplots_adjust(left=0.175, right=0.99, top=0.80, bottom=0.05,
                        wspace=0.14, hspace=0.22)
    n = len(STRATEGY_NAMES)
    dodge = 0.09
    # Loss rates evenly spaced, as Kampanakis & Childs-Klein do.
    pos = {m: i for i, (m, _) in enumerate(BERNOULLI)}
    for ci, network in enumerate(LOSS_NETWORKS):
        top = nice_ceiling(1.06 * max(
            stats[(network, m, suite, s)]["p50_hi"]
            for m, _ in BERNOULLI for suite in LOSS_SUITES
            for s in STRATEGY_NAMES))
        for ri, suite in enumerate(LOSS_SUITES):
            ax = axes[ri][ci]
            style(ax)
            ax.set_xlim(-0.5, len(BERNOULLI) - 0.5)
            ax.set_ylim(0, top)
            ax.set_xticks(range(len(BERNOULLI)),
                          [f"{p}%" for _, p in BERNOULLI])
            ax.yaxis.set_major_formatter(FuncFormatter(
                lambda v, _: f"{v:,.0f}"))
            if ri < len(LOSS_SUITES) - 1:
                ax.tick_params(axis="x", labelbottom=False)
            for si, s in enumerate(STRATEGY_NAMES):
                off = (si - (n - 1) / 2) * dodge
                pts = [stats[(network, m, suite, s)] for m, _ in BERNOULLI]
                xs = [pos[m] + off for m, _ in BERNOULLI]
                ax.vlines(xs, [r["p50_lo"] for r in pts],
                          [min(r["p50_hi"], top) for r in pts],
                          color=COLOR[s], linewidth=1.3, zorder=2 + si)
                ax.plot(xs, [r["p50"] for r in pts], color=COLOR[s],
                        linewidth=1.8, marker="o", markersize=5,
                        markerfacecolor=COLOR[s], markeredgecolor=SURFACE,
                        markeredgewidth=1, zorder=3 + si)
            if ri == 0:
                ax.set_title(path_label(network, paths[network]), color=INK,
                             fontsize=10.5, loc="left", pad=10)
            if ci == 0:
                ax.set_ylabel("median TTFB, ms", color=INK_2, fontsize=9)
    for ax in axes[-1]:
        ax.set_xlabel("random loss in each direction", color=INK_2,
                      fontsize=9)
    row_labels(fig, axes, LOSS_SUITES)
    header(fig, "Time to first byte against the loss rate, by strategy",
           "Median TTFB of a 35 KB response (the form of Raavi et al., ISC "
           "2022, Fig. 2, which plots means); whisker: 95% confidence\n"
           "interval of the median. Failed runs count as the slowest. WebPKI "
           "chains; 0% from webpki (1,000 runs), the rest from webpki-loss "
           "(500 runs\nper point). The tails, where strict and token stall, "
           "are in literature-3-cdf; bursty loss is in "
           "literature-loss-stats.csv.", x=0.012)
    legend(fig, strategy_handles(), (0.007, 0.885))
    save(fig, os.path.join(out, "literature-2-loss"), formats)


# --- figure 3 ---------------------------------------------------------------

def fig_cdf(runs, model, paths, out, formats):
    fig, axes = plt.subplots(len(LOSS_SUITES), len(LOSS_NETWORKS),
                             figsize=(15, 13), dpi=150, squeeze=False)
    fig.patch.set_facecolor(SURFACE)
    fig.subplots_adjust(left=0.19, right=0.99, top=0.80, bottom=0.05,
                        wspace=0.10, hspace=0.22)
    xmin, xmax = 0.05, 90
    ymin, ymax = 0.04, 0.999
    yticks = [0.05, 0.25, 0.5, 0.75, 0.9, 0.95, 0.99, 0.998]
    xticks = [0.1, 0.3, 1, 3, 10, 30, DEADLINE_S]
    for ri, suite in enumerate(LOSS_SUITES):
        for ci, network in enumerate(LOSS_NETWORKS):
            ax = axes[ri][ci]
            style(ax)
            ax.grid(axis="x", color=GRID, linewidth=0.8, zorder=0)
            ax.set_xscale("log")
            ax.set_yscale("logit")
            ax.set_xlim(xmin, xmax)
            ax.set_ylim(ymin, ymax)
            ax.xaxis.set_major_locator(FixedLocator(xticks))
            ax.xaxis.set_minor_locator(NullLocator())
            ax.xaxis.set_major_formatter(FuncFormatter(lambda v, _: f"{v:g} s"))
            ax.yaxis.set_major_locator(FixedLocator(yticks))
            ax.yaxis.set_minor_locator(NullLocator())
            ax.yaxis.set_minor_formatter(NullFormatter())
            ax.yaxis.set_major_formatter(FuncFormatter(
                lambda v, _: f"{100 * v:g}%"))
            if ri < len(LOSS_SUITES) - 1:
                ax.tick_params(axis="x", labelbottom=False)
            if ci:
                ax.tick_params(axis="y", labelleft=False)
            ax.axvline(DEADLINE_S, color=INK, linewidth=1, zorder=1)
            if ri == 0:
                ax.text(DEADLINE_S, ymax, "deadline ", ha="right", va="top",
                        color=INK_2, fontsize=8.5)
            failed = []
            for si, s in enumerate(STRATEGY_NAMES):
                a = runs[(network, model, suite, s)]
                done = np.array([v for v in a if math.isfinite(v)]) / 1000
                if not len(done):
                    continue
                y = np.arange(1, len(done) + 1) / len(a)
                # Runs that never completed keep the curve flat to the edge;
                # a curve that completes exits through the top.
                xs = np.concatenate([[done[0]], done, [xmax]])
                ys = np.minimum(np.concatenate([[0], y, [y[-1]]]),
                                (ymax + 1) / 2)
                ys[0] = ymin / 2
                ax.step(xs, ys, where="post", color=COLOR[s], linewidth=1.6,
                        zorder=3 + si)
                if len(done) < len(a):
                    failed.append(f"{s} {100 * (1 - len(done) / len(a)):.1f}%")
            if failed:
                # Top left, where no curve goes.
                ax.text(0.02, 0.97, "did not finish:\n" + "\n".join(failed),
                        transform=ax.transAxes, ha="left", va="top",
                        color=INK_2, fontsize=8.5, zorder=10,
                        bbox=dict(facecolor=SURFACE, edgecolor="none",
                                  pad=1.5))
            if ri == 0:
                ax.set_title(path_label(network, paths[network]), color=INK,
                             fontsize=10.5, loc="left", pad=10)
            if ci == 0:
                ax.set_ylabel("runs with TTFB ≤ x", color=INK_2, fontsize=9)
    for ax in axes[-1]:
        ax.set_xlabel("TTFB (log scale)", color=INK_2, fontsize=9)
    row_labels(fig, axes, LOSS_SUITES)
    header(fig, f"Distribution of the time to first byte at "
                f"{LOSS_LABEL[model]} loss, by strategy",
           "Share of runs (35 KB response, 500 per curve) whose TTFB is at "
           "most x; random loss in each direction, WebPKI chains. The same "
           "form as Kampanakis & Childs-Klein\n(Figs. 8, 13, 14) and "
           "Sikeridis et al. (Fig. 4), but with both axes stretched so the "
           "slowest few percent show: curves that stay below the top did "
           "not finish\nwithin the 60 s deadline. Full PQ under strict and "
           "token (window 10) has the longest tails.", x=0.012)
    legend(fig, strategy_handles(), (0.007, 0.875))
    save(fig, os.path.join(out, "literature-3-cdf"), formats)


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--results", default="results")
    ap.add_argument("--out", default="results/plots")
    ap.add_argument("--cdf-loss", default="bern5",
                    choices=[m for m in LOSS_MODELS if m != "none"])
    ap.add_argument("--format", default="png,pdf")
    args = ap.parse_args()
    formats = args.format.split(",")
    os.makedirs(args.out, exist_ok=True)

    stats_path = os.path.join(args.out, "webpki-stats.csv")
    if not os.path.exists(stats_path):
        sys.exit(f"{stats_path} is missing: run plot.py first")
    stats_rows, paths = read_stats(stats_path)
    fig_size(stats_rows, paths, args.out, formats)

    runs = read_loss_runs(args.results)
    loss_path = os.path.join(args.out, "literature-loss-stats.csv")
    write_loss_stats(loss_stats(runs, paths), loss_path)
    print(f"stats: {loss_path}", file=sys.stderr)
    fig_loss(read_loss_stats(loss_path), paths, args.out, formats)
    fig_cdf(runs, args.cdf_loss, paths, args.out, formats)


if __name__ == "__main__":
    main()
