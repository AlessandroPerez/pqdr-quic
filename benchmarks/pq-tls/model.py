#!/usr/bin/env python3
"""An analytic model of the handshake's round trips, validated on the runs.

The server's handshake flight (S bytes of UDP payload, as the client
receives it) leaves in rounds, one per round trip:

- Round 1 is limited by the anti-amplification budget, a times the bytes of
  the client's first flight (C: its ClientHello datagrams and any padding),
  and by the initial congestion window, W = cwnd packets x the maximum UDP
  payload size (quiche counts the window in those, though handshake
  datagrams are 1200 bytes; ngtcp2's server, 10 x 1200 bytes).
- The client's acknowledgements arrive a round trip later. Its first
  Handshake packet validates its address, which lifts the amplification
  limit; from then on the window alone limits the server.
- The window grows by the bytes acknowledged (slow start), but only after a
  round that the window limited: after a round that the amplification
  budget limited, the window was underused and does not grow (RFC 9002,
  section 7.8).

So the handshake takes one round trip if S <= min(a*C, W), and the server's
flight needs as many more rounds as slow start takes to send the rest. A
Retry adds one round trip and validates the address (no amplification
limit). The time is then

    handshake = rounds x RTT + H x 8 / up + max(S x 8 / down,
                                                (C - H) x 8 / up) (+ CPU)

(H: the ClientHello's datagrams, which the server waits for; the rest of
the first flight, padding or copies, crosses the uplink while the flight
crosses the downlink), and the first response byte comes one round trip
later.

Usage:
    ./model.py cells               # per-cell medians of results/*.csv
                                   #   -> work/cells.csv (slow: reads all)
    ./model.py validate            # predicted vs observed, no-loss cells
    ./model.py requirements        # what one round trip needs, per suite
"""

import argparse
import collections
import csv
import math
import pathlib
import statistics
import sys

HERE = pathlib.Path(__file__).resolve().parent
RESULTS = HERE / "results"
CELLS = HERE / "work" / "cells.csv"

# Handshake datagrams (quiche sends 1200-byte datagrams until the handshake
# completes).
DGRAM = 1200

# ngtcp2's initial window (ngtcp2_cc_compute_initcwnd: min(10 x 1200,
# max(2 x 1200, 14720)) for its 1200-byte handshake datagrams); its server
# has no setting for it.
NGTCP2_WINDOW = 12_000

# ClientHello datagrams per key exchange (measured: an ML-KEM key share
# pushes the ClientHello past one datagram).
CH_DATAGRAMS = {"X25519": 1, "P-256": 1, "P-384": 1, "P-521": 1,
                "X25519MLKEM768": 2, "MLKEM1024": 2}

# The columns that identify a cell.
CELL_KEYS = ["experiment", "network", "path_rtt_ms", "down_kbit", "up_kbit",
             "loss_model", "bottleneck", "competing", "suite", "kex", "cert",
             "chain", "knobs", "amp", "cwnd", "payload", "irtt", "pacing",
             "pad", "retry", "pad_with", "min_copies", "cc", "compress",
             "suppress", "resume", "key_shares", "server", "size"]

# Medians kept per cell.
CELL_STATS = ["handshake_ms", "ttfb_ms", "ttlb_ms", "hs_recv_udp_bytes",
              "hs_sent_udp_bytes", "hs_sent_datagrams", "hs_recv_datagrams",
              "sent_datagrams", "sent_udp_bytes"]


def rounds(flight, first, amp, window, retry=False, growth=False):
    """Round trips until the client has the server's whole flight.

    flight: server flight bytes; first: client first-flight bytes; amp:
    amplification factor; window: initial congestion window in bytes.

    growth: whether the window grows by the bytes of an amplification-
    limited round 1. RFC 9002 (section 7.8) says it should not; quiche
    decides per acknowledgement, with one app-limited flag that each send
    sets, so the window grows by the round-1 bytes acknowledged after the
    server has filled its window again in round 2: none when the
    acknowledgements arrive together, some when a rate-limited link spaces
    them. growth=True gives the lower bound on round trips.
    """
    budget = math.inf if retry else amp * first
    sent = min(budget, window)
    n = 2 if retry else 1
    if flight <= sent:
        return n

    cwnd = window + (sent if window <= budget or growth else 0)
    while sent < flight:
        n += 1
        sent += cwnd
        cwnd += cwnd
    return n


# With key shares for X25519MLKEM768, ML-KEM-1024 and X25519 ("key_shares":
# "all", plus the suite's own group), the ClientHello takes 3 datagrams
# (measured: 3,600 bytes from an otherwise unpadded classical client).
CH_DATAGRAMS_ALL_SHARES = 3


def client_hello_bytes(row):
    """The ClientHello's datagrams, in bytes: what the server waits for."""
    datagrams = CH_DATAGRAMS[row["kex"]]
    if row.get("key_shares") == "all":
        datagrams = CH_DATAGRAMS_ALL_SHARES
    return datagrams * DGRAM


def first_flight_bytes(row):
    """The client's first flight, in bytes, from a cell's knobs."""
    datagrams = client_hello_bytes(row) // DGRAM
    pad = row.get("pad") or "0"
    if pad.isdigit():
        datagrams = max(datagrams, int(pad))
    # Copies and parity: each ClientHello datagram's worth at least
    # min_copies times.
    copies = row.get("min_copies") or "1"
    if copies.isdigit():
        datagrams = max(datagrams, int(copies) * client_hello_bytes(row) // DGRAM)
    return datagrams * DGRAM


def predicted_ms(row, n, flight, first):
    rtt = float(row["path_rtt_ms"])
    down = float(row["down_kbit"]) if row.get("down_kbit") else None
    up = float(row["up_kbit"]) if row.get("up_kbit") else None
    hello = min(first, client_hello_bytes(row))
    down_ms = flight * 8 / down if down else 0.0
    # The server answers once the ClientHello is in; the datagrams that
    # follow it (padding, copies) cross the uplink while the flight crosses
    # the downlink, and each releases a x its size of the flight.
    up_ms = hello * 8 / up if up else 0.0
    rest_ms = (first - hello) * 8 / up if up else 0.0
    return n * rtt + up_ms + max(down_ms, rest_ms)


def cells(args):
    """Per-cell medians of every results/*.csv (successful runs only)."""
    groups = collections.defaultdict(lambda: collections.defaultdict(list))
    counts = collections.Counter()
    for path in sorted(RESULTS.glob("*.csv")):
        print(f"reading {path.name}", file=sys.stderr, flush=True)
        with open(path, newline="") as f:
            for row in csv.DictReader(f):
                key = tuple(row.get(k, "") for k in CELL_KEYS)
                counts[key, "runs"] += 1
                if row["ok"] != "1":
                    continue
                counts[key, "ok"] += 1
                stats = groups[key]
                for field in CELL_STATS:
                    if row.get(field):
                        stats[field].append(float(row[field]))

    CELLS.parent.mkdir(exist_ok=True)
    with open(CELLS, "w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(CELL_KEYS + ["runs", "ok"] + CELL_STATS)
        for key in sorted(set(k for k, _ in counts)):
            stats = groups.get(key, {})
            writer.writerow(
                list(key) + [counts[key, "runs"], counts[key, "ok"]] +
                [statistics.median(stats[s]) if stats.get(s) else ""
                 for s in CELL_STATS])
    print(f"cells: {CELLS}", file=sys.stderr)


def load_cells():
    with open(CELLS, newline="") as f:
        return list(csv.DictReader(f))


def validate(args):
    """Predicted against observed round trips and handshake times."""
    rows = [r for r in load_cells()
            if r["loss_model"] == "none" and r["handshake_ms"] and
            float(r["path_rtt_ms"]) > 0 and r["bottleneck"] in ("", "deep") and
            r["resume"] in ("", "off") and r["competing"] in ("", "0")]
    hits = collections.Counter()
    within = collections.Counter()
    total = collections.Counter()
    errors = collections.defaultdict(list)
    misses = []
    for r in rows:
        flight = float(r["hs_recv_udp_bytes"])
        first = first_flight_bytes(r)
        window = (NGTCP2_WINDOW if r.get("server") == "ngtcp2"
                  else int(r["cwnd"]) * int(r["payload"]))
        retry = r.get("retry") == "on"
        n = rounds(flight, first, float(r["amp"]), window, retry)
        n_min = rounds(flight, first, float(r["amp"]), window, retry, True)
        rtt = float(r["path_rtt_ms"])
        observed_ms = float(r["handshake_ms"])
        # Observed round trips: what is left after serialisation, in RTTs.
        serial = predicted_ms(r, 0, flight, first)
        observed = round((observed_ms - serial) / rtt)
        group = (r["experiment"], r["network"])
        total[group] += 1
        hits[group] += observed == n
        within[group] += n_min <= observed <= n
        errors[group].append(
            (predicted_ms(r, n, flight, first) - observed_ms) / observed_ms)
        if observed != n:
            misses.append((r, n, observed, flight, first, window))

    print("experiment network cells rounds-match within-bounds "
          "median-error p90-|error|")
    for group in sorted(total):
        errs = errors[group]
        abs_errs = sorted(abs(e) for e in errs)
        print(f"{group[0]} {group[1]} {total[group]} "
              f"{hits[group]}/{total[group]} "
              f"{within[group]}/{total[group]} "
              f"{statistics.median(errs) * 100:+.1f}% "
              f"{abs_errs[int(0.9 * (len(abs_errs) - 1))] * 100:.1f}%")
    print(f"all: {sum(hits.values())}/{sum(total.values())} cells match, "
          f"{sum(within.values())} within bounds")
    if args.misses:
        print("\nmisses: experiment network suite knobs size  predicted "
              "observed  S C W")
        for r, n, observed, flight, first, window in misses:
            print(f"  {r['experiment']} {r['network']} {r['suite']} "
                  f"{r['knobs']} {r['size']}  {n} {observed}  "
                  f"{flight:.0f} {first} {window} "
                  f"hs={float(r['handshake_ms']):.0f}ms")


def requirements(args):
    """What one round trip needs per suite: padding at amp 3, window.

    S is the smallest per-cell median of the server's flight over the
    no-loss cells of the suite and chain variant: cells that took more round
    trips also count the server's probes, which a one-round-trip flight
    does not send.
    """
    rows = [r for r in load_cells()
            if r["loss_model"] == "none" and r["hs_recv_udp_bytes"] and
            r["handshake_ms"] and float(r["hs_recv_udp_bytes"]) > 0 and
            r["resume"] in ("", "off") and r["bottleneck"] in ("", "deep") and
            r["competing"] in ("", "0")]
    flights = collections.defaultdict(list)
    for r in rows:
        variant = (r["suite"], r["kex"], r["chain"],
                   r.get("compress") or "none", r.get("suppress") or "off")
        flights[variant].append(float(r["hs_recv_udp_bytes"]))
    print("suite chain compress suppress  S  ClientHello -> 1-RTT needs: "
          "first-flight datagrams at a=3 (a=6), window packets of 1350 B; "
          "S over an unpadded ClientHello")
    for variant, values in sorted(flights.items()):
        suite, kex, chain, compress, suppress = variant
        flight = min(values)
        ch = CH_DATAGRAMS[kex]
        need3 = max(ch, math.ceil(flight / (3 * DGRAM)))
        need6 = max(ch, math.ceil(flight / (6 * DGRAM)))
        packets = math.ceil(flight / 1350)
        print(f"{suite} {chain} {compress} {suppress}  {flight:.0f}  {ch} -> "
              f"{need3} ({need6}) datagrams, {packets} packets; "
              f"S/C={flight / (ch * DGRAM):.1f}x")


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("cells").set_defaults(func=cells)
    v = sub.add_parser("validate")
    v.add_argument("--misses", action="store_true",
                   help="list the cells whose round trips the model misses")
    v.set_defaults(func=validate)
    sub.add_parser("requirements").set_defaults(func=requirements)
    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
