#!/usr/bin/env python3
"""Summarizes run.py results as Markdown.

Usage: analyze.py RESULTS.csv [...] [--out REPORT.md]

- Summary: median TTFB and TTLB of each suite on each network path, and the
  difference to the classical suite of the same security level.
- Per path, loss model and response size: p50/p75/p90 of the handshake time,
  TTFB and TTLB, and the difference of medians to the classical suite of
  the same level, with a bootstrap 95% confidence interval.
- Knobs: handshake time and TTFB in round trips of the emulated path,
  datagrams sent each way before the handshake completed, probe timeouts,
  and which transport limits the extra round trips come from.
- Stall: how often handshakes never complete, by transport limit.
- Strategies: in experiments that run several transport strategies (strict,
  lax, padded), each suite under each strategy against the same suite under
  the strict one.
"""

import argparse
import collections
import csv
import random
import statistics
import sys

SUITE_ORDER = [
    "L1-classical",
    "L1-classical-ecdsa",
    "L1-classical-rsa2048",
    "L1-classical-rsa",
    "L1-pq-kex",
    "L1-pq-sig",
    "L1-pq",
    "L3-classical",
    "L3-pq",
    "L5-classical",
    "L5-pq",
]

NETWORK_ORDER = ["loopback", "lan", "broadband", "lte", "slow4g", "3g",
                 "longhaul", "wan-50ms"]

LOSS_ORDER = ["none", "bern1", "bern3", "bern5", "bern10", "ge1", "ge3"]

KNOBS = ["amp", "cwnd", "payload", "irtt", "pacing"]

KNOB_ORDER = (["default"] + [f"relax-{k}" for k in KNOBS] +
              ["relax-amp-cwnd", "all-relaxed"] +
              [f"only-{k}" for k in KNOBS] + ["payload-1200", "irtt-100"] +
              ["strict", "lax", "padded", "token", "retry"])

# The strategy the others are compared with, by experiment kind.
BASE_STRATEGIES = ("strict", "default")

KNOB_NAMES = {
    "amp": "anti-amplification limit",
    "cwnd": "initial congestion window",
    "payload": "UDP payload size",
    "irtt": "initial RTT",
    "pacing": "pacing",
}

EXPERIMENT_ORDER = ["webpki", "webpki-baselines", "webpki-loss", "suites",
                    "baselines", "loss", "knobs", "loss-irtt", "stall"]

# Experiments with a summary table (lossless, every path).
SUMMARY_EXPERIMENTS = ["webpki", "suites"]

CHAIN_NAMES = {
    "bare": "bare chains (no SCTs)",
    "webpki": "WebPKI chains (2 SCTs)",
}

# A client that never got the handshake done but kept probing: in a stall
# it sends a probe about every 2 RTTs until its deadline, whereas a slow
# handshake backs off and sends a few.
STALL_MIN_PTOS = 20


def order(value, ordering):
    return (ordering.index(value) if value in ordering else len(ordering),
            value)


def num(row, field):
    value = row.get(field, "")
    return float(value) if value not in ("", None) else None


def values(rows, field):
    return [v for v in (num(r, field) for r in rows) if v is not None]


def quantile(vals, q):
    if not vals:
        return None
    if len(vals) == 1:
        return vals[0]
    cuts = statistics.quantiles(vals, n=100, method="inclusive")
    return cuts[round(q * 100) - 1]


def median_of(rows, field):
    v = values(rows, field)
    return statistics.median(v) if v else None


def bootstrap_median_diff(a, b, n=1000, seed=0):
    """95% interval for median(a) - median(b), resampling both."""
    rng = random.Random(seed)
    diffs = sorted(
        statistics.median(rng.choices(a, k=len(a))) -
        statistics.median(rng.choices(b, k=len(b)))
        for _ in range(n))
    return diffs[int(0.025 * n)], diffs[int(0.975 * n) - 1]


def fmt(value, digits=1):
    return "–" if value is None else f"{value:.{digits}f}"


def table(header, rows):
    out = ["| " + " | ".join(header) + " |",
           "|" + "|".join("---" for _ in header) + "|"]
    out += ["| " + " | ".join(map(str, r)) + " |" for r in rows]
    return "\n".join(out) + "\n"


def rate(kbit):
    kbit = float(kbit)
    return f"{kbit / 1000:g} Mbit/s" if kbit >= 1000 else f"{kbit:g} kbit/s"


def path_title(row):
    if row["network"] == "loopback":
        return "loopback (no shaping)"
    parts = [f"{float(row['path_rtt_ms']):g} ms RTT"]
    if row.get("down_kbit"):
        parts.append(f"{rate(row['down_kbit'])} down, "
                     f"{rate(row['up_kbit'])} up")
    else:
        parts.append("no bandwidth limit")
    if row["loss_model"] != "none":
        kind = "bursty" if row["loss_model"].startswith("ge") else "random"
        parts.append(f"{float(row['loss_pct']):g}% {kind} loss each way")
    return f"{row['network']} ({', '.join(parts)})"


def baseline(level):
    return f"L{level}-classical"


def load(paths):
    rows, failures, failed_rows = [], collections.Counter(), []
    for path in paths:
        with open(path, newline="") as f:
            for row in csv.DictReader(f):
                row.setdefault("loss_model", "none")
                row.setdefault("chain", "bare")
                row.setdefault("pad", "0")
                row.setdefault("retry", "off")
                key = (row["experiment"], row["network"], row["loss_model"],
                       row["suite"], row["knobs"], row["size"])
                if row["ok"] == "1":
                    rows.append(row)
                else:
                    failures[key] += 1
                    failed_rows.append(row)
    return rows, failures, failed_rows


def is_stall(row):
    return (row["ok"] != "1" and row.get("established") != "True" and
            (num(row, "pto_count") or 0) >= STALL_MIN_PTOS)


def wilson(k, n, z=1.96):
    """95% Wilson score interval for a proportion k/n."""
    if n == 0:
        return None, None
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * (p * (1 - p) / n + z * z / (4 * n * n)) ** 0.5 / d
    return max(0.0, c - h), min(1.0, c + h)


def runs_cell(n, failed):
    return f"{n}" + (f" ({failed} failed)" if failed else "")


def limits(row):
    if row.get("retry") == "on":
        return (f"address validated by a Retry, initial window "
                f"{row['cwnd']} packets")
    if row.get("knobs") == "token":
        return (f"address validated by a token (emulated: amplification "
                f"factor {row['amp']}), initial window {row['cwnd']} packets")
    out = (f"amplification factor {row['amp']}, initial window "
           f"{row['cwnd']} packets")
    if row.get("pad", "0") not in ("", "0"):
        out += f", client first flight padded to {row['pad']} datagrams"
    return out


def knob_label(rows):
    """The transport settings, for headings."""
    r = rows[0]
    if r["knobs"] == "default":
        return f"quiche's limits ({limits(r)})"
    if r["knobs"] == "padded" and len({x.get("pad") for x in rows}) > 1:
        return (f"padded ({limits({**r, 'pad': '0'})}, client first flight "
                "padded per suite)")
    if r["knobs"] in ("strict", "lax", "padded", "token", "retry"):
        return f"{r['knobs']} ({limits(r)})"
    return f"settings \"{r['knobs']}\""


def summary_report(rows, experiment, knob):
    """Suite x network medians for the smallest and largest response."""
    rows = [r for r in rows if r["experiment"] == experiment and
            r["loss_model"] == "none" and r["knobs"] == knob]
    if not rows:
        return ""

    sizes = sorted({(int(r["size_bytes"]), r["size"]) for r in rows})
    networks = sorted({r["network"] for r in rows},
                      key=lambda n: order(n, NETWORK_ORDER))
    suites = sorted({r["suite"] for r in rows},
                    key=lambda s: order(s, SUITE_ORDER))
    levels = {r["suite"]: r["level"] for r in rows}

    cells = collections.defaultdict(list)
    for r in rows:
        cells[(r["suite"], r["network"], r["size"])].append(r)

    title = (f"Summary: \"{experiment}\", "
             f"{CHAIN_NAMES.get(rows[0]['chain'], rows[0]['chain'])}, "
             f"{knob_label(rows)}")
    out = [f"## {title}\n",
           "Medians in milliseconds; in brackets the difference to the "
           "classical suite of the same level.\n"]

    for (_, size), field, title in ((sizes[0], "ttfb_ms", "TTFB"),
                                    (sizes[-1], "ttlb_ms", "TTLB")):
        out.append(f"**{title}, {size} response**\n")
        lines = []
        for s in suites:
            base = baseline(levels[s])
            line = [s]
            for n in networks:
                v = median_of(cells[(s, n, size)], field)
                b = median_of(cells[(base, n, size)], field)
                if v is None:
                    line.append("–")
                elif s == base or b is None:
                    line.append(fmt(v))
                else:
                    line.append(f"{fmt(v)} ({(v - b) / b * 100:+.0f}%)")
            lines.append(line)
        out.append(table(["Suite"] + networks, lines))

    return "\n".join(out)


def suites_report(rows, failures, experiment):
    """Per path, loss model and size: percentiles and differences."""
    rows = [r for r in rows if r["experiment"] == experiment]
    if not rows:
        return ""

    out = [f"## Experiment \"{experiment}\"\n",
           "p50 [p75, p90] in milliseconds. Δ is the difference of medians "
           "to the classical suite of the same level, with a bootstrap 95% "
           "confidence interval.\n"]

    several = len({r["knobs"] for r in rows}) > 1
    groups = collections.defaultdict(list)
    for r in rows:
        groups[(r["network"], r["loss_model"], r["size"], r["knobs"])] \
            .append(r)

    for key in sorted(groups, key=lambda k: (order(k[0], NETWORK_ORDER),
                                             order(k[1], LOSS_ORDER),
                                             int(groups[k][0]["size_bytes"]),
                                             order(k[3], KNOB_ORDER))):
        network, loss_model, size, knob = key
        group = groups[key]
        heading = f"### {path_title(group[0])}, {size} response"
        if several:
            heading += f", {knob_label(group)}"
        out.append(heading + "\n")

        by_suite = collections.defaultdict(list)
        for r in group:
            by_suite[r["suite"]].append(r)

        lines = []
        for suite in sorted(by_suite, key=lambda s: order(s, SUITE_ORDER)):
            rs = by_suite[suite]
            base = baseline(rs[0]["level"])
            cells = [suite, rs[0]["kex"], rs[0]["cert"],
                     rs[0]["cert_chain_bytes"],
                     fmt(median_of(rs, "handshake_ms"))]

            for field in ("ttfb_ms", "ttlb_ms"):
                v = values(rs, field)
                cells.append(f"{fmt(quantile(v, 0.5))} "
                             f"[{fmt(quantile(v, 0.75))}, "
                             f"{fmt(quantile(v, 0.9))}]")

            for field in ("ttfb_ms", "ttlb_ms"):
                v = values(rs, field)
                b = values(by_suite.get(base, []), field)
                if suite == base or not v or not b:
                    cells.append("")
                    continue
                d = statistics.median(v) - statistics.median(b)
                lo, hi = bootstrap_median_diff(v, b)
                cells.append(
                    f"{d:+.1f} ({d / statistics.median(b) * 100:+.0f}%) "
                    f"[{lo:+.1f}, {hi:+.1f}]")

            failed = failures[(experiment, network, loss_model, suite, knob,
                               size)]
            cells.append(runs_cell(len(rs), failed))
            lines.append(cells)

        out.append(table(
            ["Suite", "Key exchange", "Certificate", "Chain bytes",
             "Handshake p50", "TTFB", "TTLB", "Δ TTFB", "Δ TTLB", "Runs"],
            lines))

    return "\n".join(out)


def handshake_cell(rs):
    """Median handshake [p90], in round trips of the path if it has a
    delay, otherwise in milliseconds."""
    rtt = num(rs[0], "path_rtt_ms") or 0
    v = values(rs, "handshake_ms")
    if not v:
        return "–"
    if rtt > 0:
        v = [x / rtt for x in v]
        return f"{fmt(quantile(v, 0.5), 2)} [{fmt(quantile(v, 0.9), 2)}]"
    return f"{fmt(quantile(v, 0.5))} [{fmt(quantile(v, 0.9))}] ms"


def strategy_report(rows, failures, failed_rows, experiment):
    """Each suite under each transport strategy against the same suite under
    the strict one, in the same experiment."""
    rows = [r for r in rows if r["experiment"] == experiment]
    strategies = sorted({r["knobs"] for r in rows},
                        key=lambda k: order(k, KNOB_ORDER))
    base = next((b for b in BASE_STRATEGIES if b in strategies), None)
    others = [k for k in strategies if k != base]
    if base is None or not others:
        return ""

    cells = collections.defaultdict(lambda: collections.defaultdict(list))
    for r in rows:
        cells[(r["network"], r["loss_model"], r["size"], r["suite"])][
            r["knobs"]].append(r)
    cells = {k: v for k, v in cells.items() if base in v}

    lossy = any(k[1] != "none" for k in cells)
    stalls = collections.Counter(
        (r["network"], r["loss_model"], r["size"], r["suite"], r["knobs"])
        for r in failed_rows if r["experiment"] == experiment and is_stall(r))

    def failed(network, loss_model, size, suite, knob):
        n = failures[(experiment, network, loss_model, suite, knob, size)]
        st = stalls[(network, loss_model, size, suite, knob)]
        return f"{n}" + (f" ({st} stalled)" if st else "")

    def describe(k):
        rs = [r for r in rows if r["knobs"] == k]
        pads = sorted({(order(r["suite"], SUITE_ORDER), r["suite"],
                        r.get("pad", "0")) for r in rs})
        base_desc = limits({**rs[0], "pad": "0"})
        if len({p for _, _, p in pads}) <= 1:
            return limits(rs[0])
        padded = [f"{s} {p}" for _, s, p in pads if p not in ("", "0")]
        return (f"{base_desc}, client first flight padded per suite to "
                f"{', '.join(padded)} datagrams, the others not")

    out = [f"## Experiment \"{experiment}\": transport strategies\n",
           "Everything else the same and interleaved in the same rounds:\n",
           "".join(f"- **{k}**: {describe(k)}\n" for k in strategies),
           f"\nHandshake: p50 in round trips of the path, per strategy "
           f"({' / '.join(strategies)}). TTFB and TTLB: the {base} median in "
           f"milliseconds, and each other strategy's difference to it with a "
           "bootstrap 95% confidence interval.\n"]

    paths = sorted({k[:2] for k in cells},
                   key=lambda k: (order(k[0], NETWORK_ORDER),
                                  order(k[1], LOSS_ORDER)))
    for network, loss_model in paths:
        keys = sorted((k for k in cells if k[:2] == (network, loss_model)),
                      key=lambda k: (int(cells[k][base][0]["size_bytes"]),
                                     order(k[3], SUITE_ORDER)))
        rtt = num(cells[keys[0]][base][0], "path_rtt_ms") or 0
        out.append(f"### {path_title(cells[keys[0]][base][0])}\n")
        lines = []
        for key in keys:
            size, suite = key[2], key[3]
            by = cells[key]
            hs = []
            for k in strategies:
                m = median_of(by.get(k, []), "handshake_ms")
                hs.append("–" if m is None else
                          fmt(m / rtt, 2) if rtt > 0 else f"{fmt(m)} ms")
            line = [size, suite, " / ".join(hs)]
            for field in ("ttfb_ms", "ttlb_ms"):
                b = values(by[base], field)
                mb = statistics.median(b)
                line.append(fmt(mb))
                for k in others:
                    a = values(by.get(k, []), field)
                    if not a:
                        line.append("–")
                        continue
                    ma = statistics.median(a)
                    lo, hi = bootstrap_median_diff(a, b)
                    line.append(f"{ma - mb:+.1f} ({(ma - mb) / mb * 100:+.0f}%) "
                                f"[{lo:+.1f}, {hi:+.1f}]")
            if lossy:
                line.append(" / ".join(failed(*key, k) for k in strategies))
            lines.append(line)
        header = (["Size", "Suite", "Handshake (RTTs)", f"TTFB {base}"] +
                  [f"Δ TTFB {k}" for k in others] + [f"TTLB {base}"] +
                  [f"Δ TTLB {k}" for k in others])
        if lossy:
            header.append("Failed (" + " / ".join(strategies) + ")")
        out.append(table(header, lines))

    return "\n".join(out)


def knobs_report(rows, failures, experiment):
    rows = [r for r in rows if r["experiment"] == experiment]
    if not rows:
        return ""

    out = [f"## Experiment \"{experiment}\": transport limits\n"]

    groups = collections.defaultdict(list)
    for r in rows:
        groups[(r["network"], r["loss_model"])].append(r)

    for key in sorted(groups, key=lambda k: (order(k[0], NETWORK_ORDER),
                                             order(k[1], LOSS_ORDER))):
        group = groups[key]
        rtt = float(group[0]["path_rtt_ms"])
        lossy = group[0]["loss_model"] != "none"
        out.append(f"### {path_title(group[0])}\n")

        cells = collections.defaultdict(list)
        for r in group:
            cells[(r["suite"], r["knobs"])].append(r)

        suites = sorted({r["suite"] for r in group},
                        key=lambda s: order(s, SUITE_ORDER))
        profiles = sorted({r["knobs"] for r in group},
                          key=lambda k: order(k, KNOB_ORDER))

        def stat(suite, profile, field, how, per_rtt=True):
            v = values(cells.get((suite, profile), []), field)
            if not v:
                return None
            m = how(v)
            return m / rtt if per_rtt and rtt else m

        def p90(v):
            return quantile(v, 0.9)

        unit = "round trips" if rtt else "ms"
        stats = [("median", statistics.median)]
        if lossy:
            # Losses are rare events: the tail and the mean show them.
            stats += [("90th percentile", p90), ("mean", statistics.mean)]

        for field, title in (("handshake_ms", "Handshake"),
                             ("ttfb_ms", "TTFB")):
            for name, how in stats:
                out.append(f"**{title}, {name}, in {unit}**\n")
                lines = [[s] + [fmt(stat(s, p, field, how), 2)
                                for p in profiles] for s in suites]
                out.append(table(["Suite"] + profiles, lines))

        out.append("**Settings, and traffic until the client completed the "
                   "handshake (medians; PTOs: mean)**\n")
        out.append("Datagrams and UDP payload bytes each way, counted by the "
                   "client, padding included (as the anti-amplification "
                   "limit counts them).\n")
        lines = []
        for p in profiles:
            for s in suites:
                rs = cells.get((s, p), [])
                if not rs:
                    continue
                failed = sum(n for k, n in failures.items()
                             if k[:4] == (experiment,) + key + (s,) and
                             k[4] == p)

                def med(field):
                    return stat(s, p, field, statistics.median, False)

                lines.append([
                    p, s, rs[0]["amp"], rs[0]["cwnd"], rs[0]["payload"],
                    rs[0]["irtt"], rs[0].get("pacing", ""),
                    fmt(med("handshake_ms")),
                    fmt(med("hs_sent_datagrams"), 0),
                    fmt(med("hs_sent_udp_bytes"), 0),
                    fmt(med("hs_recv_datagrams"), 0),
                    fmt(med("hs_recv_udp_bytes"), 0),
                    fmt(stat(s, p, "hs_pto_count", statistics.mean, False),
                        2),
                    runs_cell(len(rs), failed),
                ])
        out.append(table(
            ["Setting", "Suite", "amp", "cwnd", "payload", "irtt ms",
             "pacing", "Handshake ms", "Client datagrams", "Client bytes",
             "Server datagrams", "Server bytes", "PTOs", "Runs"],
            lines))

        if not rtt or "default" not in profiles:
            continue

        base = "L1-classical"
        out.append("**Extra handshake round trips, and the limits behind "
                   "them (medians)**\n")
        out.append(f"\"Extra\" compares the suite with {base}. \"Saved\" "
                   "compares the defaults with relax-X (X relaxed alone); "
                   "\"caused\" compares only-X (everything but X relaxed) "
                   "with all-relaxed.\n")

        knobs = [k for k in KNOBS if f"relax-{k}" in profiles or
                 f"only-{k}" in profiles]

        def diff(a, b):
            return None if a is None or b is None else a - b

        lines = []
        for s in suites:
            hs = {p: stat(s, p, "handshake_ms", statistics.median)
                  for p in profiles}
            base_hs = {p: stat(base, p, "handshake_ms", statistics.median)
                       for p in profiles}

            row = [s, fmt(diff(hs.get("default"), base_hs.get("default")),
                          2)]
            for k in knobs:
                saved = diff(hs.get("default"), hs.get(f"relax-{k}"))
                caused = diff(hs.get(f"only-{k}"), hs.get("all-relaxed"))
                row.append(f"{fmt(saved, 2)} / {fmt(caused, 2)}")
            row.append(fmt(diff(hs.get("all-relaxed"),
                                base_hs.get("all-relaxed")), 2))
            lines.append(row)
        out.append(table(
            ["Suite", "Extra at defaults"] +
            [f"{KNOB_NAMES[k]}: saved / caused" for k in knobs] +
            ["Extra, all relaxed"],
            lines))

    return "\n".join(out)


def stall_report(rows, failed_rows, experiment):
    """Share of handshakes that never complete, per transport setting."""
    ok = [r for r in rows if r["experiment"] == experiment]
    bad = [r for r in failed_rows if r["experiment"] == experiment]
    if not ok and not bad:
        return ""

    cells = collections.defaultdict(lambda: ([], []))
    for r in ok:
        cells[(r["network"], r["loss_model"], r["suite"], r["knobs"])][0] \
            .append(r)
    for r in bad:
        cells[(r["network"], r["loss_model"], r["suite"], r["knobs"])][1] \
            .append(r)

    out = [f"## Experiment \"{experiment}\": handshakes that never "
           "complete\n",
           f"A stall is a run that never completed the handshake and whose "
           f"client sent at least {STALL_MIN_PTOS} probes before its "
           "deadline. Rates with a 95% Wilson interval; \"other\" counts the "
           "remaining failures; the handshake median is over completed "
           "runs, in round trips.\n"]

    paths = sorted({k[:2] for k in cells},
                   key=lambda k: (order(k[0], NETWORK_ORDER),
                                  order(k[1], LOSS_ORDER)))
    for network, loss in paths:
        sample = next(iter(cells[k][0] or cells[k][1]
                           for k in cells if k[:2] == (network, loss)))[0]
        rtt = float(sample["path_rtt_ms"])
        out.append(f"### {path_title(sample)}\n")
        lines = []
        keys = sorted((k for k in cells if k[:2] == (network, loss)),
                      key=lambda k: (order(k[2], SUITE_ORDER),
                                     order(k[3], KNOB_ORDER)))
        for k in keys:
            good, failed = cells[k]
            n = len(good) + len(failed)
            stalls = sum(map(is_stall, failed))
            lo, hi = wilson(stalls, n)
            r0 = good[0] if good else failed[0]
            hs = median_of(good, "handshake_ms")
            lines.append([
                k[2], k[3], r0["amp"], r0["cwnd"], n, stalls,
                f"{stalls / n * 100:.2f}% [{lo * 100:.2f}, {hi * 100:.2f}]",
                len(failed) - stalls,
                fmt(hs / rtt if hs is not None else None, 2),
            ])
        out.append(table(["Suite", "Setting", "amp", "cwnd", "Runs",
                          "Stalls", "Stall rate", "Other failures",
                          "Handshake (RTTs)"], lines))

    return "\n".join(out)


def main():
    p = argparse.ArgumentParser(description=__doc__,
                                formatter_class=argparse.RawTextHelpFormatter)
    p.add_argument("csv", nargs="+")
    p.add_argument("--out", help="write the report here instead of stdout")
    args = p.parse_args()

    rows, failures, failed_rows = load(args.csv)
    experiments = sorted({r["experiment"] for r in rows} |
                         {k[0] for k in failures},
                         key=lambda e: order(e, EXPERIMENT_ORDER))

    parts = ["# PQ TLS over QUIC: benchmark report\n",
             f"{len(rows)} successful runs, {sum(failures.values())} "
             "failed.\n"]
    for e in SUMMARY_EXPERIMENTS:
        knobs = sorted({r["knobs"] for r in rows if r["experiment"] == e},
                       key=lambda k: order(k, KNOB_ORDER))
        parts += [summary_report(rows, e, k) for k in knobs]
    for e in experiments:
        if e in ("knobs", "loss-irtt"):
            parts.append(knobs_report(rows, failures, e))
            if any(is_stall(r) for r in failed_rows if r["experiment"] == e):
                parts.append(stall_report(rows, failed_rows, e))
        elif e == "stall":
            parts.append(stall_report(rows, failed_rows, e))
        else:
            parts.append(suites_report(rows, failures, e))
            if any(is_stall(r) for r in failed_rows if r["experiment"] == e):
                parts.append(stall_report(rows, failed_rows, e))
            parts.append(strategy_report(rows, failures, failed_rows, e))

    report = "\n".join(p for p in parts if p)
    if args.out:
        with open(args.out, "w") as f:
            f.write(report)
    else:
        sys.stdout.write(report)


if __name__ == "__main__":
    main()
