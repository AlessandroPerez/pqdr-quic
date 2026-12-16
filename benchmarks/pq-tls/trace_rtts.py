#!/usr/bin/env python3
"""Handshake round trips counted from packet traces, against the ones derived
from durations (analyze_issues.round_trips).

run.py --pcap captures, per phase, the UDP datagrams at the client's
interface: the server's as they arrive, the client's after its netem qdisc,
half a round trip (plus their serialization on the uplink) after they were
sent. For each run, the server's datagrams that arrive before the client
completes its handshake (located from the client's first datagram and its
reported handshake time) fall into waves: a new wave starts after a gap of
more than a third of the path's round trip, since within a flight the
server's datagrams follow each other at the downlink's rate or, when the
amplification budget paces them, as the client's datagrams arrive. The
handshake's round trips are its waves.

    ./trace_rtts.py results/trace.csv results/trace-pcap/
"""

import argparse
import collections
import csv
import pathlib
import struct
import sys

import analyze_issues

SERVER_IP = None  # any: the capture holds only the test's datagrams


def datagrams(path):
    """(time in ms, source port, destination port, UDP payload length)
    for every IPv4/UDP datagram of an Ethernet pcap."""
    data = path.read_bytes()
    magic = struct.unpack_from("<I", data, 0)[0]
    if magic == 0xA1B2C3D4:
        endian, scale = "<", 1e-3
    elif magic == 0xA1B23C4D:
        endian, scale = "<", 1e-6
    else:
        sys.exit(f"{path}: not a little-endian pcap")
    if struct.unpack_from(endian + "I", data, 20)[0] != 1:
        sys.exit(f"{path}: not Ethernet")
    off = 24
    while off + 16 <= len(data):
        sec, frac, incl, _ = struct.unpack_from(endian + "IIII", data, off)
        pkt = data[off + 16: off + 16 + incl]
        off += 16 + incl
        if len(pkt) < 14 + 20 + 8 or pkt[12:14] != b"\x08\x00":
            continue
        ihl = (pkt[14] & 0x0F) * 4
        if pkt[14 + 9] != 17:
            continue
        sport, dport, ulen = struct.unpack_from(">HHH", pkt, 14 + ihl)
        yield sec * 1e3 + frac * scale, sport, dport, ulen - 8


def waves(times, gap):
    n = 0
    last = None
    for t in sorted(times):
        if last is None or t - last > gap:
            n += 1
        last = t
    return n


def phase_key(r):
    return "-".join(str(r[k]) for k in ("experiment", "network", "loss_model",
                                        "bottleneck", "competing"))


def main():
    p = argparse.ArgumentParser(description=__doc__,
                                formatter_class=argparse.RawTextHelpFormatter)
    p.add_argument("csv")
    p.add_argument("pcap_dir")
    args = p.parse_args()

    rows = list(csv.DictReader(open(args.csv)))
    by_phase = collections.defaultdict(list)
    for r in rows:
        by_phase[phase_key(r)].append(r)

    cells = collections.defaultdict(lambda: [0, 0, collections.Counter()])
    unmatched = 0
    for key, phase_rows in by_phase.items():
        pcap = pathlib.Path(args.pcap_dir) / f"{key}.pcap"
        ports = {int(r["port"]) for r in phase_rows}
        # Per run: the server's arrival times and the client's first tap.
        # A run starts with the client's padded Initial (smaller datagrams
        # from a new port are the warm-up's last, which netem delayed into
        # the capture); a client port that the kernel reuses for a later
        # run to the same server starts a new run after a silence.
        arrivals = collections.defaultdict(list)
        first_tap = {}
        order = collections.defaultdict(list)
        current = {}
        last_seen = {}
        for t, sport, dport, size in datagrams(pcap):
            if sport in ports:
                flow = (sport, dport)
            elif dport in ports:
                flow = (dport, sport)
            else:
                continue
            quiet = t - last_seen.get(flow, -1e18) > 2000
            last_seen[flow] = t
            if dport in ports and size >= 1200 and (
                    flow not in current or quiet):
                run = (*flow, len(order[flow[0]]))
                current[flow] = run
                first_tap[run] = t
                order[flow[0]].append(run)
            if sport in ports and flow in current:
                arrivals[current[flow]].append(t)

        per_port = collections.defaultdict(list)
        for r in phase_rows:
            per_port[int(r["port"])].append(r)
        for port, port_rows in per_port.items():
            clients = order[port]
            if len(clients) != len(port_rows):
                unmatched += len(port_rows)
                print(f"{key} port {port}: {len(port_rows)} runs, "
                      f"{len(clients)} connections in the trace",
                      file=sys.stderr)
                continue
            for r, run in zip(port_rows, clients):
                if r["ok"] != "1":
                    continue
                rtt = float(r["path_rtt_ms"])
                up = float(r["up_kbit"] or 0)
                # The client's first datagram, 1,200 bytes of UDP payload
                # and 42 of headers, waits for its serialization too.
                ser = (1242 * 8 / up) if up else 0.0
                start = first_tap[run] - rtt / 2 - ser
                end = start + float(r["handshake_ms"]) + rtt / 2
                hs = [t for t in arrivals[run] if t <= end]
                traced = waves(hs, rtt / 3)
                derived = analyze_issues.round_trips(r)
                cell = cells[(r["network"], r["knobs"])]
                cell[0] += 1
                cell[1] += traced == derived
                cell[2][(derived, traced)] += 1

    total = sum(c[0] for c in cells.values())
    agree = sum(c[1] for c in cells.values())
    print(f"runs compared: {total}, agreeing: {agree} "
          f"({100 * agree / max(total, 1):.1f}%), unmatched: {unmatched}")
    for (network, knobs), (n, ok, pairs) in sorted(cells.items()):
        if ok < n:
            diff = ", ".join(f"derived {d} traced {t}: {k}"
                             for (d, t), k in sorted(pairs.items()) if d != t)
            print(f"  {network:9} {knobs:14} {ok}/{n}  {diff}")
    by_net = collections.defaultdict(lambda: [0, 0])
    for (network, _), (n, ok, _) in cells.items():
        by_net[network][0] += n
        by_net[network][1] += ok
    for network, (n, ok) in sorted(by_net.items()):
        print(f"{network}: {ok}/{n}")


if __name__ == "__main__":
    main()
