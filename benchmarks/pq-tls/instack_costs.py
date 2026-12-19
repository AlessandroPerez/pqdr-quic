#!/usr/bin/env python3
"""What the fill costs, measured by the client that writes it inside its
stack.

run.py measures the fill's costs (a thin uplink, connections that start
together, a short bottleneck queue, a server that paces) with pq-client,
which builds the fill beside quiche. This repeats those experiments with
work/stacks/aioquic_fill_client.py, whose fill is written by aioquic's own
packet builder and is subject to its congestion control and loss recovery,
and which makes the same HTTP/3 request (--request), against the unmodified
quiche server (pq-server) over real ML-DSA chains.

Experiments (--experiment):

  thin-uplink  one connection on the thinup path (50 ms, 750 kbit/s up),
               whose uplink takes 128 ms to carry a ten-datagram flight;
  concurrent   one, three or six connections started together;
  queue        a deep or a 16-packet bottleneck queue on lte, with quiche's
               server at its default window or 30 packets, under Cubic
               (which sends its window at once) or BBRv2 (which paces what
               exceeds ten packets from the initial RTT).

Fills: none (the ClientHello alone), padding (PADDING to ten datagrams) and
renumbered+padding (the ClientHello again, then PADDING, to ten).

One CSV row per connection. down_drops: packets that the queues on the
server's side dropped during the run (all of its connections).
"""

import argparse
import csv
import json
import os
import pathlib
import random
import subprocess
import sys
import time

import interop_credit as ic
import interop_handshake as ih
import run

HERE = run.HERE

# name: (networks, bottlenecks, chains, server settings, fills, sizes,
# loads, runs per cell). A server setting is (cc, cwnd, irtt), None for
# quiche's default.
CUBIC, BBR2 = "cubic", "bbr2_gcongestion"
EXPERIMENTS = {
    "thin-uplink": (
        ["thinup"], ["deep"], ["plain", "pq-m65", "pq-m87", "pq-w65"],
        [(CUBIC, None, None)], ["none", "padding", "renumbered+padding"],
        ["1KB"], [1], 100),
    "concurrent": (
        ["slow4g", "lte", "broadband"], ["deep"], ["plain", "pq-w65"],
        [(CUBIC, None, None)], ["none", "renumbered+padding"],
        ["1KB"], [1, 3, 6], 30),
    "queue": (
        ["lte"], ["deep", "pkt16"], ["plain", "pq-w65", "pq-w87"],
        [(CUBIC, None, None), (CUBIC, 30, None), (BBR2, None, None),
         (BBR2, 30, None), (BBR2, 30, 100)],
        ["none", "renumbered+padding"], ["1KB", "35KB"], [1], 40),
}

FIELDS = ["experiment", "network", "path_rtt_ms", "bottleneck", "chain",
          "server_cc", "server_cwnd", "server_irtt", "fill", "size", "load",
          "rep", "established", "handshake_ms", "ttfb_ms", "first_body_ms",
          "ttlb_ms", "body_bytes", "hs_sent_datagrams", "hs_sent_udp_bytes",
          "hs_recv_datagrams", "hs_recv_udp_bytes", "first_flight_datagrams",
          "pto_count", "lost_packets", "cwnd", "rtt_ms", "down_drops",
          "local_error", "peer_error", "error"]


def client_cmd(net, port, chain, fill, size, initial_rtt):
    ca = ih.CERTS / "root.pem"
    if chain in ih.PQ_CHAINS:
        ca = HERE / "work" / ih.PQ_CHAINS[chain][0] / ih.PQ_CHAINS[chain][1] \
            / "root.pem"
    cmd = net.client_prefix() + [
        str(ic.STACKS_DIR / "venv" / "bin" / "python"),
        str(ic.STACKS_DIR / "aioquic_fill_client.py"),
        "--connect", f"{net.server_ip}:{port}", "--ca", str(ca),
        "--alpn", "h3", "--fill-to", str(ih.FILL_TO), "--request", f"/{size}.bin",
        "--deadline", "12", "--initial-rtt", str(initial_rtt)]
    if chain in ih.PQ_CHAINS:
        cmd += ["--mldsa"]
    if fill != "none":
        cmd += ["--fill", fill]
    return cmd


def drops(net):
    """Packets dropped so far by the queues on the server's side."""
    return sum(q.get("drops", 0)
               for q in net.qdisc_stats().get(net.SRV_IF, []))


def run_load(net, port, chain, fill, size, load, initial_rtt):
    """`load` connections started together: their timings, or the error."""
    cmd = client_cmd(net, port, chain, fill, size, initial_rtt)
    if load > 1:
        # Past the interpreters' start-up, so that all connect at once.
        cmd += ["--start-at", str(time.time() + 1.0)]
    procs = [subprocess.Popen(cmd, stdout=subprocess.DEVNULL,
                              stderr=subprocess.PIPE, text=True)
             for _ in range(load)]
    results = []
    for proc in procs:
        try:
            _, err = proc.communicate(timeout=40)
        except subprocess.TimeoutExpired:
            proc.kill()
            results.append((None, "client hung"))
            continue
        timing = None
        for line in err.splitlines():
            if line.startswith("TIMING "):
                timing = json.loads(line[len("TIMING "):])
        results.append((timing, " | ".join(err.splitlines()[-2:])[:300]))
    return results


def main():
    p = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    p.add_argument("--experiment", choices=list(EXPERIMENTS), required=True)
    p.add_argument("--reps", type=int, help="runs per cell [default: the "
                   "experiment's]")
    p.add_argument("--chains", help="only these chains, comma-separated")
    p.add_argument("--networks", help="only these paths, comma-separated")
    p.add_argument("--out", help="[default: results/instack-NAME.csv]")
    p.add_argument("--initial-rtt", type=float, default=0.333,
                   help="the client's initial RTT in seconds [default: "
                   "0.333, RFC 9002's]")
    p.add_argument("--seed", type=int, default=1)
    p.add_argument("--fill-to", type=int, default=ih.FILL_TO,
                   help="datagrams in a filled first flight [default: "
                   "%(default)s]")
    args = p.parse_args()
    ih.FILL_TO = args.fill_to
    (networks, bottlenecks, chains, servers, fills, sizes, loads,
     reps) = EXPERIMENTS[args.experiment]
    reps = args.reps or reps
    if args.chains:
        chains = [c for c in chains if c in args.chains.split(",")]
    if args.networks:
        networks = [n for n in networks if n in args.networks.split(",")]
    out = pathlib.Path(args.out or HERE / "results" /
                       f"instack-{args.experiment}.csv")
    rng = random.Random(args.seed)

    # The classical chain: interop_handshake's leaf with a 16-byte
    # extension under its ECDSA intermediate.
    ih.CHAINS["plain"] = 16
    net = run.Netns()
    net.setup()
    ic.gen_certs(net.server_ip)
    for name, size in ih.CHAINS.items():
        ih.gen_chain(name, size, net.server_ip)
    ic.WWW.mkdir(parents=True, exist_ok=True)
    for size, n in (("1KB", 1000), ("35KB", 35000)):
        if not (ic.WWW / f"{size}.bin").exists():
            (ic.WWW / f"{size}.bin").write_bytes(os.urandom(n))
    log_dir = HERE / "results" / "interop-handshake-logs"
    log_dir.mkdir(parents=True, exist_ok=True)

    new = not out.exists()
    port = 4500
    with open(out, "a", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=FIELDS, extrasaction="ignore")
        if new:
            writer.writeheader()
        for network in networks:
            rtt, down, up = run.NETWORKS[network]
            for bottleneck in bottlenecks:
                net.shape(rtt, down, up, run.LOSS_MODELS["none"][1],
                          run.BOTTLENECKS[bottleneck])
                for chain in chains:
                    for cc, cwnd, irtt in servers:
                        port += 1
                        server = ih.Server(net, "quiche", port, log_dir,
                                           chain)
                        server.cmd += ["--cc", cc]
                        if cwnd:
                            server.cmd += ["--cwnd", str(cwnd)]
                        if irtt:
                            server.cmd += ["--irtt", str(irtt)]
                        server.start()
                        # One unrecorded connection, for first-time costs.
                        run_load(net, port, chain, "none", sizes[0], 1,
                                 args.initial_rtt)
                        cells = [(fill, size, load) for fill in fills
                                 for size in sizes for load in loads]
                        for rep in range(reps):
                            rng.shuffle(cells)
                            for fill, size, load in cells:
                                base = {
                                    "experiment": args.experiment,
                                    "network": network, "path_rtt_ms": rtt,
                                    "bottleneck": bottleneck, "chain": chain,
                                    "server_cc": cc,
                                    "server_cwnd": cwnd or "",
                                    "server_irtt": irtt or "", "fill": fill,
                                    "size": size, "load": load, "rep": rep}
                                if not server.alive():
                                    server.stop()
                                    server.start()
                                    base["error"] = "server restarted"
                                before = drops(net)
                                results = run_load(net, port, chain, fill,
                                                   size, load,
                                                   args.initial_rtt)
                                # Let the queue drain before the next run.
                                time.sleep(0.2)
                                dropped = drops(net) - before
                                for timing, err in results:
                                    row = dict(base, down_drops=dropped)
                                    if timing is None:
                                        row["established"] = False
                                        row["error"] = err
                                    else:
                                        row.update(timing)
                                    writer.writerow(row)
                                f.flush()
                        server.stop()
                        print(f"{network} {bottleneck} {chain} {cc} "
                              f"{cwnd or ''} {irtt or ''}: done", flush=True)
    net.teardown()


if __name__ == "__main__":
    sys.exit(main())
