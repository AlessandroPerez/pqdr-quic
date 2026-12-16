#!/usr/bin/env python3
"""Markdown tables for the December 2026 experiments (the open questions).

Reads results/<experiment>.csv for each experiment that has one:
amplification, kernel-check, first-flight, first-flight-loss, certs, hint,
bottleneck, bottleneck-competing, resume, burst, cc, cpu,
first-flight-parity, ngtcp2, ngtcp2-loss; and, from the
patched-quiche worktree's results (FIXES_RESULTS, by default
../pqdr-quic-fixes/benchmarks/pq-tls/results next to this repository),
stall-fix. analyze.py covers the first set.

Failed runs count as the slowest when percentiles of a time are given
(shown as ">60 s" when the percentile falls on one), and are counted per
cell.

Usage: ./analyze_issues.py [--out results/issues-report.md] [experiment ...]
"""

import argparse
import collections
import csv
import functools
import itertools
import json
import os
import pathlib
import statistics
import sys

import analyze
import model

HERE = pathlib.Path(__file__).resolve().parent
RESULTS = HERE / "results"
# The patched-quiche experiments' CSVs live on the branch pq-quic-fixes.
FIXES_RESULTS = pathlib.Path(os.environ.get(
    "FIXES_RESULTS",
    HERE.parents[2] / "pqdr-quic-fixes" / "benchmarks" / "pq-tls"
    / "results"))

# Share of QUIC connections with a request that resume a session
# (Cloudflare, November 2024; LITERATURE.md).
RESUMED_SHARE = 0.37

KNOB_ORDER = ["strict", "lax", "padded", "padded-3", "hinted-3", "copies",
              "copies-3", "keyshares-3", "parity", "parity-3",
              "keyshares-parity-3", "token", "retry"]
NETWORKS = analyze.NETWORK_ORDER
SUITES = analyze.SUITE_ORDER + ["L1-pq-mixed", "L1-pq-mtc", "L5-pq-mtc"]
LOSSES = analyze.LOSS_ORDER + ["ge3-b2", "ge3-b6", "ge3-b10", "bern1-up",
                              "bern5-up", "bern10-up"]
BOTTLENECKS = ["deep", "bdp1", "bdp05", "fq_codel", "cake"]


def read(name):
    path = RESULTS / f"{name}.csv"
    if not path.exists():
        path = FIXES_RESULTS / f"{name}.csv"
    if not path.exists():
        return None
    with open(path, newline="") as f:
        return list(csv.DictReader(f))


def ok(rows):
    return [r for r in rows if r["ok"] == "1"]


def by(rows, *keys):
    groups = collections.defaultdict(list)
    for r in rows:
        groups[tuple(r[k] for k in keys)].append(r)
    return groups


def sort_key(field):
    orders = {"suite": SUITES, "network": NETWORKS, "knobs": KNOB_ORDER,
              "loss_model": LOSSES, "bottleneck": BOTTLENECKS}
    ordering = orders.get(field, [])
    return lambda v: analyze.order(v, ordering)


def distinct(rows, field):
    return sorted({r[field] for r in rows}, key=sort_key(field))


def knob_sort(knobs):
    """Base strategies first, then their variants after each."""
    def key(k):
        base = next((b for b in sorted(KNOB_ORDER, key=len, reverse=True)
                     if k == b or k.startswith(b + "-")), k)
        return (analyze.order(base, KNOB_ORDER), k != base, k)
    return sorted(knobs, key=key)


def median(rows, field):
    return analyze.median_of(rows, field)


def tail(rows, field, q):
    """Quantile q of a time, failed runs counting as infinitely slow."""
    vals = [analyze.num(r, field) if r["ok"] == "1" else float("inf")
            for r in rows]
    vals = sorted(v for v in vals if v is not None)
    if not vals:
        return None
    return vals[min(len(vals) - 1, int(q * len(vals)))]


def ms(value):
    if value is None:
        return "–"
    if value == float("inf"):
        return ">60 s"
    return f"{value:.0f}"


def first_dgrams(row):
    """The client's first flight in datagrams: the ClientHello's or the
    padding's, whichever is more."""
    return model.first_flight_bytes(row) // model.DGRAM


def failed(rows):
    return sum(r["ok"] != "1" for r in rows)


def pivot(rows, row_keys, col_key, cell, cols=None):
    """A table with a row per row_keys value and a column per col_key."""
    if cols is None:
        cols = distinct(rows, col_key)
        if col_key == "knobs":
            cols = knob_sort(cols)
    groups = by(rows, *row_keys, col_key)
    keys = sorted({k[:-1] for k in groups},
                  key=lambda k: tuple(sort_key(f)(v)
                                      for f, v in zip(row_keys, k)))
    body = [list(k) + [cell(groups.get(k + (c,), [])) for c in cols]
            for k in keys]
    return analyze.table(list(row_keys) + cols, body)


# -- the experiments ---------------------------------------------------------


def amplification(rows):
    """Reflection: bytes the muted client received over bytes it sent."""
    def cell(rs):
        if not rs:
            return "–"
        factors = sorted(round(float(r["recv_udp_bytes"]) /
                               float(r["sent_udp_bytes"]), 2) for r in rs)
        spread = "" if factors[0] == factors[-1] else \
            f" ({factors[0]:.2f}–{factors[-1]:.2f})"
        return f"{statistics.median(factors):.2f}x{spread}"

    def bytes_cell(rs):
        if not rs:
            return "–"
        return (f"{median(rs, 'sent_udp_bytes'):.0f} → "
                f"{median(rs, 'recv_udp_bytes'):.0f}")

    return ("## amplification\n\nReflection factor: bytes the silent client "
            "received in 11 s over the bytes of its first flight (median of "
            f"{len(rows) // len(by(rows, 'suite', 'knobs'))} runs; the range "
            "if they differ).\n\n" +
            pivot(rows, ["suite"], "knobs", cell) +
            "\nBytes sent → received:\n\n" +
            pivot(rows, ["suite"], "knobs", bytes_cell))


def kernel_check(rows):
    """The same cells of webpki on the earlier kernel."""
    keys = {(r["network"], r["suite"], r["knobs"], r["size"]) for r in rows}
    old = collections.defaultdict(list)
    for path in [RESULTS / "webpki.csv"]:
        if not path.exists():
            return "## kernel-check\n\nNeeds results/webpki.csv.\n"
        with open(path, newline="") as f:
            for r in csv.DictReader(f):
                k = (r["network"], r["suite"], r["knobs"], r["size"])
                if k in keys and r["ok"] == "1":
                    old[k].append(r)
    new = by(ok(rows), "network", "suite", "knobs", "size")
    body = []
    for k in sorted(keys, key=lambda k: (sort_key("network")(k[0]),
                                         sort_key("suite")(k[1]),
                                         sort_key("knobs")(k[2]))):
        line = list(k[:3])
        for field in ("handshake_ms", "ttfb_ms"):
            a = analyze.values(new.get(k, []), field)
            b = analyze.values(old.get(k, []), field)
            if not a or not b:
                line += ["–", "–", "–"]
                continue
            lo, hi = analyze.bootstrap_median_diff(a, b)
            line += [f"{statistics.median(b):.1f}",
                     f"{statistics.median(a):.1f}",
                     f"{statistics.median(a) - statistics.median(b):+.1f} "
                     f"[{lo:+.1f}, {hi:+.1f}]"]
        body.append(line)
    return ("## kernel-check\n\nThe same cells as `webpki` (1 KB), on kernel "
            "7.3.6 against the earlier runs on 7.2.15: medians (ms) and the "
            "difference, new − old, with a 95% bootstrap interval.\n\n" +
            analyze.table(["network", "suite", "knobs", "handshake 7.2",
                           "handshake 7.3", "diff", "TTFB 7.2", "TTFB 7.3",
                           "diff"], body))


def first_flight(rows):
    def cell(rs):
        good = ok(rs)
        if not good:
            return "–"
        f = failed(rs)
        return (f"{median(good, 'ttfb_ms'):.0f} ({first_dgrams(rs[0])} dg)" +
                (f", {f} failed" if f else ""))

    return ("## first-flight\n\nMedian TTFB (ms) of a 1 KB response; the "
            "client's first flight in datagrams (dg).\n\n" +
            pivot(rows, ["network", "suite"], "knobs", cell))


def under_loss(rows, title, what):
    def cell(rs):
        if not rs:
            return "–"
        f = failed(rs)
        return (f"{ms(tail(rs, 'ttfb_ms', 0.5))} / "
                f"{ms(tail(rs, 'ttfb_ms', 0.9))} / "
                f"{ms(tail(rs, 'ttfb_ms', 0.99))}" +
                (f" ({f} failed)" if f else ""))

    return (f"## {title}\n\n{what} TTFB median / 90th / 99th percentile (ms), "
            "failed runs counted as the slowest.\n\n" +
            pivot(rows, ["network", "loss_model", "suite"], "knobs", cell))


def loss_costs(rows):
    """What the losses cost, robust to the few runs in the tail: the share
    of runs whose handshake needed a client probe timeout, the share whose
    TTFB exceeded 1 s (failed runs included), and the mean TTFB of the runs
    that completed."""
    def cell(rs):
        if not rs:
            return "–"
        done = ok(rs)
        pto = sum(int(r["hs_pto_count"] or 0) > 0 for r in done)
        slow = sum(r["ok"] != "1" or float(r["ttfb_ms"]) > 1000 for r in rs)
        mean = (statistics.mean(float(r["ttfb_ms"]) for r in done)
                if done else None)
        return (f"{100 * pto / len(rs):.0f}% / {100 * slow / len(rs):.1f}% / "
                f"{ms(mean)}")

    return ("Handshakes with a client probe timeout / TTFB over 1 s or failed "
            "/ mean TTFB of completed runs (ms):\n\n" +
            pivot(rows, ["network", "loss_model", "suite"], "knobs", cell))


def certs(rows):
    def cell(rs):
        good = ok(rs)
        if not good:
            return "–"
        return (f"{median(good, 'hs_recv_udp_bytes') / 1000:.1f} KB, "
                f"{median(good, 'handshake_ms'):.0f} ms")

    return ("## certs\n\nThe server's flight (UDP bytes the client received "
            "until the handshake completed) and the median handshake.\n\n" +
            pivot(rows, ["network", "suite"], "knobs", cell))


def hint(rows):
    def cell(rs):
        good = ok(rs)
        if not good:
            return "–"
        rtt = float(rs[0]["path_rtt_ms"])
        hs = median(good, "handshake_ms")
        return (f"{first_dgrams(rs[0])} dg, {hs:.0f} ms "
                f"({hs / rtt:.1f} RTT)")

    return ("## hint\n\nThe client's first flight (datagrams: the table's "
            "padding, `padded-3`, against the server's announced flight, "
            "`hinted-3`) and the median handshake.\n\n" +
            pivot(rows, ["network", "suite"], "knobs", cell))


def bottleneck(rows):
    rerun = read("bottleneck-competing")
    note = ""
    if rerun:
        redone = {link(r) for r in rerun}
        rows = [r for r in rows if link(r) not in redone] + rerun
        note = ("The drop-tail cells with a competing flow are "
                "`bottleneck-competing`'s, which ran them again with the "
                "flow sending one segment per buffer (see that section).")

    def cell(rs):
        good = ok(rs)
        if not good:
            return "–"
        out = (f"{median(good, 'ttfb_ms'):.0f} / "
               f"{median(good, 'ttlb_ms'):.0f} ms")
        lost = analyze.values(good, "server_lost_packets")
        if lost:
            out += f", lost {statistics.mean(lost):.1f}"
        f = failed(rs)
        return out + (f", {f} failed" if f else "")

    return ("## bottleneck\n\nMedian TTFB / TTLB of 35 KB, and the packets "
            "the server declared lost before the response (its handshake "
            "flight: it reports its counts in the response header), mean "
            "per connection; per queue and competing flows." +
            (" " + note if note else "") + "\n\n" +
            pivot(rows, ["network", "bottleneck", "competing", "suite"],
                  "knobs", cell))


def link(row):
    """A row's path and bottleneck: what bottleneck-competing reran."""
    return row["network"], row["bottleneck"], row["competing"]


def queue_stats(name):
    """The downlink bottleneck queue at the end of each phase of an
    experiment: {(network, bottleneck, competing): netem's statistics}."""
    path = RESULTS / f"{name}.qdisc.jsonl"
    out = {}
    if not path.exists():
        return out
    for line in path.read_text().splitlines():
        phase = json.loads(line)
        queues = [q for qs in phase["qdisc"].values() for q in qs
                  if q.get("handle") == "10:" and q["kind"] == "netem"]
        # The server's end (the downlink) comes first.
        if queues:
            out[(phase["network"], phase["bottleneck"],
                 str(phase["competing"]))] = queues[0]
    return out


def bottleneck_competing(rows):
    """The drop-tail cells with a competing flow: bottleneck's first runs,
    whose download sent two TCP segments per buffer, against the rerun,
    one per buffer."""
    redone = {link(r) for r in rows}
    first = [r for r in read("bottleneck") or [] if link(r) in redone]
    old_q, new_q = queue_stats("bottleneck"), queue_stats(
        "bottleneck-competing")

    def times(rs):
        good = ok(rs)
        if not good:
            return "–"
        out = (f"{median(good, 'ttfb_ms'):.0f} / "
               f"{median(good, 'ttlb_ms'):.0f}")
        lost = analyze.values(good, "server_lost_packets")
        if lost and statistics.mean(lost) >= 0.05:
            out += f" (lost {statistics.mean(lost):.1f})"
        f = failed(rs)
        return out + (f", {f} failed" if f else "")

    def queue(q):
        if not q:
            return "–"
        if not q["qlen"]:
            return "empty"
        return (f"{q['qlen']} buffers, {q['backlog'] / 1000:.0f} KB "
                f"({q['backlog'] / q['qlen']:.0f} B each)")

    old_by = by(first, "network", "bottleneck", "suite", "knobs")
    new_by = by(rows, "network", "bottleneck", "suite", "knobs")
    knobs = knob_sort(distinct(rows, "knobs"))
    keys = sorted({k[:3] for k in new_by},
                  key=lambda k: tuple(sort_key(f)(v) for f, v in
                                      zip(["network", "bottleneck", "suite"],
                                          k)))
    body = [list(k) + [f"{times(old_by.get(k + (c,), []))} → "
                       f"{times(new_by.get(k + (c,), []))}" for c in knobs]
            for k in keys]
    queues = []
    for network, bneck in sorted({k[:2] for k in keys},
                                 key=lambda k: (sort_key("network")(k[0]),
                                                sort_key("bottleneck")(k[1]))):
        o, n = (old_q.get((network, bneck, "1")),
                new_q.get((network, bneck, "1")))
        limit = (n or o or {}).get("options", {}).get("limit", "–")
        queues.append([network, bneck, limit, queue(o), queue(n)])
    return ("## bottleneck-competing\n\nThe drop-tail cells with a "
            "competing flow, run again with the download sending one TCP "
            "segment per buffer (`gso_max_segs 1`), against bottleneck's "
            "first runs, whose buffers held two. Median TTFB / TTLB of 35 KB "
            "(ms), first runs → rerun, and the server's packets declared "
            "lost in the handshake, mean per connection, where at least "
            "0.05.\n\n" +
            analyze.table(["network", "bottleneck", "suite"] + knobs, body) +
            "\nThe downlink queue at the end of each phase (its limit in "
            "buffers): first runs, rerun.\n\n" +
            analyze.table(["network", "bottleneck", "limit", "first runs",
                           "rerun"], queues))



def resume(rows):
    good = ok(rows)
    groups = by(good, "network", "suite", "knobs")
    body = []
    for network in distinct(good, "network"):
        for suite in distinct(good, "suite"):
            full = groups.get((network, suite, "strict"), [])
            res = groups.get((network, suite, "strict-resume"), [])
            zrtt = groups.get((network, suite, "strict-0rtt"), [])
            if not full:
                continue
            f, r, z = (median(x, "ttfb_ms") if x else None
                       for x in (full, res, zrtt))
            resumed = sum(x["resumed"] == "True" for x in res)
            early = sum(x["zero_rtt"] == "True" for x in zrtt)
            line = [network, suite, ms(f), ms(r), ms(z),
                    f"{resumed}/{len(res)}", f"{early}/{len(zrtt)}"]
            for other in (r, z):
                line.append(ms((1 - RESUMED_SHARE) * f + RESUMED_SHARE * other)
                            if other is not None else "–")
            body.append(line)
    return ("## resume\n\nMedian TTFB (ms): a full handshake, a resumed one, "
            "a resumed one with the request as 0-RTT data; how many runs "
            "resumed and had their 0-RTT data accepted; and the medians "
            f"weighted as if {RESUMED_SHARE:.0%} of connections resume "
            "(Cloudflare), without and with 0-RTT.\n\n" +
            analyze.table(["network", "suite", "full", "resumed", "0-RTT",
                           "resumed runs", "0-RTT accepted",
                           "weighted", "weighted 0-RTT"], body))


def cc(rows):
    def cell(rs):
        good = ok(rs)
        if not good:
            return "–"
        f = failed(rs)
        return (f"{median(good, 'ttfb_ms'):.0f} / "
                f"{median(good, 'ttlb_ms'):.0f}" +
                (f" ({f} failed)" if f else ""))

    return ("## cc\n\nMedian TTFB / TTLB (ms), CUBIC (quiche's default) "
            "against BBRv2.\n\n" +
            pivot(rows, ["size", "network", "suite"], "knobs", cell))


def cpu(rows):
    good = ok(rows)
    body = []
    for (suite,), rs in sorted(by(good, "suite").items(),
                               key=lambda kv: sort_key("suite")(kv[0][0])):
        c = analyze.values(rs, "client_hs_cpu_us")
        s = analyze.values(rs, "server_hs_cpu_us")
        st = analyze.values(rs, "server_cpu_us")
        if not s:
            continue
        sm = statistics.median(s)
        body.append([suite, rs[0]["kex"], rs[0]["cert"], len(rs),
                     f"{statistics.median(c):.0f}",
                     f"{analyze.quantile(c, 0.9):.0f}",
                     f"{sm:.0f}", f"{analyze.quantile(s, 0.9):.0f}",
                     f"{statistics.median(st):.0f}",
                     f"{1e6 / sm:.0f}"])
    return ("## cpu\n\nCPU time (µs) of the handshake, client and server, "
            "each pinned to its own core (`lan`, WebPKI chains, 1 KB): "
            "median and 90th percentile; the server's CPU for the whole "
            "connection; and the handshakes one server core completes per "
            "second at that median.\n\n" +
            analyze.table(["suite", "kex", "cert", "runs", "client",
                           "client p90", "server", "server p90",
                           "server, connection", "handshakes/core/s"], body))


# Each direction's loss, per packet: Bernoulli (rate) or Gilbert (mean rate,
# mean burst), as run.py's LOSS_MODELS; the uplink's, for the first flight.
UPLINK_LOSS = {"bern5": ("bern", 0.05), "bern10": ("bern", 0.10),
               "bern10-up": ("bern", 0.10), "bern5-up": ("bern", 0.05),
               "ge3": ("ge", 0.03, 3)}

PARITY_PAIRS = [("copies", "parity"), ("copies-3", "parity-3"),
                ("keyshares-3", "keyshares-parity-3")]

# A ClientHello that cannot be completed waits for the client's probe
# timeout (about 1 s at quiche's initial RTT of 333 ms).
SLOW_MS = 900


@functools.lru_cache(maxsize=None)
def loss_patterns(loss, n):
    """P(pattern) of n back-to-back datagrams on the uplink (1 = lost)."""
    out = {}
    for pat in itertools.product((0, 1), repeat=n):
        if loss[0] == "bern":
            q = loss[1]
            out[pat] = q ** sum(pat) * (1 - q) ** (n - sum(pat))
            continue
        _, mean, burst = loss
        r = 1 / burst
        p = r * mean / (1 - mean)
        prob = 0.0
        for bad, weight in ((0, 1 - mean), (1, mean)):
            for lost in pat:
                step = (1 - r) if bad else p
                weight *= step if lost else 1 - step
                bad = lost
            prob += weight
        out[pat] = prob
    return out


def unrecoverable(loss, h, c, parity):
    """P(the server cannot complete the ClientHello from the first flight):
    with copies (sent in turn), when every copy of a ClientHello datagram is
    lost; with parity, when fewer than h of the c datagrams arrive."""
    total = 0.0
    for pat, prob in loss_patterns(loss, c).items():
        if parity:
            bad = c - sum(pat) < h
        else:
            bad = any(all(pat[k] for k in range(i, c, h)) for i in range(h))
        total += prob * bad
    return total


def first_flight_parity(rows, title="first-flight-parity"):
    def share(rs, test):
        return f"{100 * sum(map(test, rs)) / len(rs):.1f}%" if rs else "–"

    def slow(r):
        return r["ok"] != "1" or float(r["handshake_ms"]) > SLOW_MS

    # Over three round trips: a ClientHello datagram that the server could
    # not have from the first flight is resent by the client after its loss
    # detection, 3-10 round trips in all. Only that slows a handshake when
    # the loss is on the uplink alone (bern10-up); with two-way loss, losses
    # of the server's flight do too.
    def late(r):
        return (r["ok"] != "1" or float(r["handshake_ms"])
                > 3 * float(r["path_rtt_ms"]))

    def mean(rs):
        v = [float(r["handshake_ms"]) for r in rs if r["ok"] == "1"]
        return f"{sum(v) / len(v):.1f}" if v else "–"

    groups = by(rows, "network", "loss_model", "suite", "knobs")
    body = []
    for (network, loss_model, suite) in sorted(
            {k[:3] for k in groups},
            key=lambda k: (sort_key("network")(k[0]),
                           sort_key("loss_model")(k[1]),
                           sort_key("suite")(k[2]))):
        for copies, parity in PARITY_PAIRS:
            a = groups.get((network, loss_model, suite, copies), [])
            b = groups.get((network, loss_model, suite, parity), [])
            if not a or not b:
                continue
            h = model.client_hello_bytes(b[0]) // model.DGRAM
            c = first_dgrams(b[0])
            loss = UPLINK_LOSS.get(loss_model)
            pred = (f"{100 * unrecoverable(loss, h, c, False):.2f}% / "
                    f"{100 * unrecoverable(loss, h, c, True):.3f}%"
                    if loss else "–")
            rebuilt = share(b, lambda r: (r.get("server_rebuilt") or "0")
                            not in ("", "0"))
            body.append([
                network, loss_model, suite, f"{copies} / {parity}",
                f"{h} / {c}", pred,
                f"{share(a, slow)} / {share(b, slow)}",
                f"{share(a, late)} / {share(b, late)}",
                f"{ms(tail(a, 'handshake_ms', 0.99))} / "
                f"{ms(tail(b, 'handshake_ms', 0.99))}",
                f"{ms(tail(a, 'handshake_ms', 0.5))} / "
                f"{ms(tail(b, 'handshake_ms', 0.5))}",
                f"{mean(a)} / {mean(b)}",
                rebuilt,
                f"{failed(a)} / {failed(b)}",
            ])
    return (f"## {title}\n\nCopies against parity datagrams "
            "(the same number), each pair copies / parity: the ClientHello's "
            "datagrams and the first flight's (H / C); the predicted share of "
            "first flights from which the ClientHello cannot be completed "
            f"(computed from the uplink's loss); handshakes over {SLOW_MS} ms "
            "(a probe timeout) or failed; handshakes over three round trips "
            "or failed (with loss on the uplink only, the ClientHello's "
            "repairs); the handshake's 99th percentile and "
            "median and the mean of completed handshakes (ms); parity "
            "runs in which the server rebuilt a "
            "ClientHello datagram; failed runs.\n\n" +
            analyze.table(["path", "loss", "suite", "strategies", "H / C",
                           "unrecoverable (predicted)", f"> {SLOW_MS} ms",
                           "> 3 RTT", "p99", "median", "mean", "rebuilt",
                           "failed"], body))


# A stalled handshake: the client sent at least this many probes, whether
# or not the handshake completed (analyze.py's STALL_MIN_PTOS).
STALL_PROBES = 20

FIX_KNOBS = ["strict", "strict-losstimer", "strict-stallfix",
             "strict-recoveryfixes", "strict-fixes-1472", "ngtcp2"]


def stall_fix(rows, title="stall-fix", what="Patched quiche (branch "
              "pq-quic-fixes)"):
    def stalled(r):
        return (analyze.num(r, "pto_count") or 0) >= STALL_PROBES

    body = []
    for (loss,), rs in sorted(by(rows, "loss_model").items(),
                              key=lambda kv: sort_key("loss_model")(kv[0][0])):
        groups = by(rs, "knobs")
        for knob in FIX_KNOBS:
            g = groups.get((knob,), [])
            if not g:
                continue
            n = len(g)
            st = sum(map(stalled, g))
            lo, hi = analyze.wilson(st, n)
            meds = " / ".join(ms(median(ok(s), "handshake_ms"))
                              for (_,), s in sorted(
                                  by(g, "suite").items(),
                                  key=lambda kv: sort_key("suite")(kv[0][0])))
            body.append([loss, knob, n, failed(g), st,
                         f"{st / n * 100:.2f}% [{lo * 100:.2f}, "
                         f"{hi * 100:.2f}]",
                         # The client's deadline here is 20 s.
                         ms(tail(g, "handshake_ms", 0.99)).replace(
                             ">60 s", ">20 s"), meds])
    return (f"## {title}\n\n{what}, bare "
            "chains, wan-50ms, 1 KB, L1-pq, L3-pq and L5-pq pooled. Stalled: "
            f"{STALL_PROBES} or more client probes, failed or completed late "
            "(95% Wilson interval). p99 handshake with failed runs as the "
            "slowest; median handshake per suite (L1 / L3 / L5-pq).\n\n" +
            analyze.table(["loss", "knobs", "runs", "failed", "stalled",
                           "stalled %", "p99 handshake",
                           "median handshake"], body))



OTHER_STACK_KNOBS = ["strict", "ngtcp2", "ngtcp2-padded-3", "ngtcp2-retry"]


def other_stack(rows):
    """Median handshake per knob, with the server's flight (datagrams) and
    the round trips observed against the model's, quiche's server (strict)
    against ngtcp2's."""
    groups = by(ok(rows), "network", "suite", "knobs")
    body = []
    for (network, suite) in sorted(
            {k[:2] for k in groups},
            key=lambda k: (sort_key("network")(k[0]),
                           sort_key("suite")(k[1]))):
        cells = []
        for knob in OTHER_STACK_KNOBS:
            rs = groups.get((network, suite, knob))
            if not rs:
                cells.append("–")
                continue
            r = dict(rs[0])
            for f in ("handshake_ms", "hs_recv_udp_bytes",
                      "hs_recv_datagrams"):
                r[f] = statistics.median(float(x[f]) for x in rs)
            flight = r["hs_recv_udp_bytes"]
            first = model.first_flight_bytes(r)
            window = (model.NGTCP2_WINDOW if r.get("server") == "ngtcp2"
                      else int(r["cwnd"]) * int(r["payload"]))
            retry = r.get("retry") == "on"
            n = model.rounds(flight, first, float(r["amp"]), window, retry)
            rtt = float(r["path_rtt_ms"])
            seen = round((r["handshake_ms"]
                          - model.predicted_ms(r, 0, flight, first)) / rtt)
            cells.append(f"{r['handshake_ms']:.0f} ms, "
                         f"{r['hs_recv_datagrams']:.0f} dg, "
                         f"{seen} RTT ({n})")
        body.append([network, suite] + cells)
    return ("## ngtcp2\n\nThe same client against quiche's server (strict: "
            "quiche's defaults) and ngtcp2's (unmodified: its defaults, "
            "padding to the table at factor 3, Retry). Per cell: median "
            "handshake, the datagrams of the server's flight, and the round "
            "trips observed (the model's in brackets; ngtcp2's window "
            f"{model.NGTCP2_WINDOW} bytes).\n\n" +
            analyze.table(["network", "suite"] + OTHER_STACK_KNOBS, body))


def round_trips(r):
    """A run's handshake in round trips of the path, less the time to send
    its flights at the path's rates (as model.py validate counts them)."""
    flight = float(r["hs_recv_udp_bytes"])
    first = model.first_flight_bytes(r)
    serial = model.predicted_ms(r, 0, flight, first)
    return round((float(r["handshake_ms"]) - serial) /
                 float(r["path_rtt_ms"]))


WINDOW_KNOBS = ["strict", "token", "iw30", "token-iw30", "padded-3"]


def window_only(rows):
    """Each lever alone: the 30-packet window without padding (iw30), with a
    token (token-iw30), against strict, token and padded-3."""
    def cell(rs):
        done = ok(rs)
        if not done:
            return "–"
        return (f"{statistics.median_low(round_trips(r) for r in done)} "
                f"({len(rs)}" + (f", {failed(rs)} failed)" if failed(rs)
                                 else ")"))
    return ("## The window without padding, and with a token\n\n"
            "`window-only` (WebPKI chains, longhaul, no loss, 1 KB): median "
            "handshake in round trips of the path (runs).\n\n" +
            pivot(rows, ["network", "suite"], "knobs", cell,
                  cols=WINDOW_KNOBS))


SPARE_KNOBS = ["parity-3", "parity-3-s1", "parity-3-s2"]


def parity_spare(rows):
    """parity-3 with 0, 1 and 2 datagrams more than the flight needs, under
    loss on the uplink: the share of handshakes that took one round trip."""
    def cell(rs):
        if not rs:
            return "–"
        one = sum(r["ok"] == "1" and round_trips(r) <= 1 for r in rs)
        lo, hi = analyze.wilson(one, len(rs))
        return (f"{100 * one / len(rs):.1f}% [{100 * lo:.1f}, "
                f"{100 * hi:.1f}]" + (f", {failed(rs)} failed"
                                      if failed(rs) else ""))
    return ("## Spare datagrams\n\n`parity-spare` (WebPKI chains, 1 KB, "
            "loss on the uplink only): the share of handshakes that took one "
            "round trip [95% Wilson interval], with the first flight sized "
            "exactly (`parity-3`) and with one or two datagrams more.\n\n" +
            pivot(rows, ["network", "loss_model", "suite"], "knobs", cell,
                  cols=SPARE_KNOBS))


REPORTS = {
    "amplification": amplification,
    "kernel-check": kernel_check,
    "first-flight": first_flight,
    "first-flight-loss": lambda rows: under_loss(
        rows, "first-flight-loss", "Padding against copies under loss, 35 KB:")
    + "\n" + loss_costs(rows),
    "certs": certs,
    "hint": hint,
    "bottleneck": bottleneck,
    "bottleneck-competing": bottleneck_competing,
    "resume": resume,
    "burst": lambda rows: under_loss(
        rows, "burst", "3% loss in bursts of 2, 6 and 10 packets, 35 KB:")
    + "\n" + loss_costs(rows),
    "cc": cc,
    "cpu": cpu,
    "first-flight-parity": first_flight_parity,
    "first-flight-parity-paths": lambda rows: first_flight_parity(
        rows, "first-flight-parity-paths"),
    "stall-fix": stall_fix,
    "ngtcp2": lambda rows: other_stack(rows),
    "ngtcp2-loss": lambda rows: stall_fix(
        rows, "ngtcp2-loss", "quiche's server (strict) against ngtcp2's "
        "(unmodified, its defaults)"),
    "window-only": window_only,
    "parity-spare": parity_spare,
}


def main():
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("experiments", nargs="*", default=list(REPORTS))
    p.add_argument("--out", help="write the report here instead of stdout")
    args = p.parse_args()
    parts = ["# PQ TLS over QUIC: the open questions\n"]
    for name in args.experiments:
        rows = read(name)
        if not rows:
            continue
        parts.append(REPORTS[name](rows))
    report = "\n".join(parts)
    if args.out:
        pathlib.Path(args.out).write_text(report)
    else:
        sys.stdout.write(report)


if __name__ == "__main__":
    main()
