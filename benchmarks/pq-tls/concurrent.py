#!/usr/bin/env python3
"""What a filled first flight costs when a client opens several connections
at once over a slow uplink.

run.py measures one connection at a time, where the fill crosses the uplink
while the server's flight crosses the downlink, and costs no time. A browser
opens several connections together, and on a 750 kbit/s uplink ten
1,200-byte datagrams take 128 ms to send: the fill of one connection then
stands in front of the ClientHello of the next.

Here K clients (pq-client, separate processes, as separate connections of
one page load) start together, each with a full handshake and one 1 KB
request to the same server (pq-server, quiche, its defaults), with the
ClientHello alone (strict) or the first flight filled to ten datagrams with
renumbered copies (renum-10). Recorded per client: its handshake and TTFB,
measured from its own start.

    ./concurrent.py [--reps 30] [--bin-dir work/bin-fill]
    ./concurrent.py summary [CSV]
"""

import argparse
import csv
import json
import pathlib
import statistics
import subprocess
import sys
import time

import run

HERE = run.HERE

SUITES = ["L1-classical", "L1-pq-kex", "L3-pq"]
NETWORKS = ["slow4g", "lte", "broadband"]
CLIENTS = [1, 3, 6]
STRATEGIES = ["strict", "renum-10"]

FIELDS = ["network", "path_rtt_ms", "suite", "strategy", "clients", "rep",
          "client", "established", "handshake_ms", "ttfb_ms", "ttlb_ms",
          "pto_count", "sent_udp_bytes", "error"]


def client_cmd(bench, port, suite, knobs):
    _, kex, cert = run.SUITES[suite]
    return bench.net.client_prefix() + [
        str(bench.bin / "pq-client"),
        "--connect", f"{bench.net.server_ip}:{port}",
        "--ca", str(bench.certs / cert / "root.pem"),
        "--groups", kex,
        "--sigalgs", run.SIGALGS[cert],
        "--idle-timeout", "10000",
        "--deadline", "30000",
    ] + run.knob_args(knobs) + [f"https://localhost:{port}/1KB.bin"]


def main():
    p = argparse.ArgumentParser(description=__doc__,
                                formatter_class=argparse.RawTextHelpFormatter)
    p.add_argument("--reps", type=int, default=30)
    p.add_argument("--bin-dir", default=str(HERE / "harness" / "target" /
                                            "release"))
    p.add_argument("--work-dir", default=str(HERE / "work"))
    p.add_argument("--out", default=str(HERE / "results" / "concurrent.csv"))
    p.add_argument("--seed", type=int, default=1)
    args = p.parse_args()
    args.loopback, args.server_log, args.base_port = False, None, 4433

    bench = run.Bench(args)
    bench.chain = "webpki"
    bench.certs = bench.work / run.CHAINS["webpki"]
    bench.prepare(SUITES, ["webpki"])
    bench.net.setup()
    profiles = run.knob_profiles(0)

    out = pathlib.Path(args.out)
    new = not out.exists()
    with open(out, "a", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=FIELDS)
        if new:
            writer.writeheader()
        for network in NETWORKS:
            rtt, down, up = run.NETWORKS[network]
            bench.net.shape(rtt, down, up, [], None)
            # One server per suite and strategy: the server's settings are
            # the defaults either way.
            cells = []
            port = args.base_port
            for suite in SUITES:
                for strategy in STRATEGIES:
                    knobs = {**run.DEFAULT_KNOBS, **profiles[strategy]}
                    bench.start_server(port, suite, {**knobs, "pad": 0})
                    cells.append((port, suite, strategy, knobs))
                    port += 1
            time.sleep(1.0)
            for port, suite, _, knobs in cells:
                subprocess.run(client_cmd(bench, port, suite, knobs),
                               stdout=subprocess.DEVNULL,
                               stderr=subprocess.DEVNULL, timeout=60)
            for rep in range(args.reps):
                order = [(c, k) for c in cells for k in CLIENTS]
                bench.rng.shuffle(order)
                for (port, suite, strategy, knobs), k in order:
                    cmd = client_cmd(bench, port, suite, knobs)
                    procs = [subprocess.Popen(cmd, stdout=subprocess.DEVNULL,
                                              stderr=subprocess.PIPE,
                                              text=True) for _ in range(k)]
                    for i, proc in enumerate(procs):
                        row = {"network": network, "path_rtt_ms": rtt,
                               "suite": suite, "strategy": strategy,
                               "clients": k, "rep": rep, "client": i,
                               "error": ""}
                        try:
                            _, err = proc.communicate(timeout=60)
                        except subprocess.TimeoutExpired:
                            proc.kill()
                            err = ""
                        for line in err.splitlines():
                            if line.startswith("TIMING "):
                                t = json.loads(line[len("TIMING "):])
                                for key in FIELDS:
                                    if key in t:
                                        row[key] = t[key]
                                break
                        else:
                            row["error"] = " | ".join(
                                err.splitlines()[-2:])[:200] or "no timing"
                        writer.writerow(row)
                    f.flush()
                    # Let the queues drain before the next cell.
                    time.sleep(0.05)
            bench.stop_servers()
            print(f"{network}: done", flush=True)
    bench.net.teardown()
    summarize(out)


def summarize(path):
    rows = [r for r in csv.DictReader(open(path)) if r["ttfb_ms"]]
    failed = sum(1 for r in csv.DictReader(open(path)) if not r["ttfb_ms"])
    cells = {}
    for r in rows:
        key = (r["network"], r["suite"], int(r["clients"]), r["strategy"])
        cells.setdefault(key, {}).setdefault(r["rep"], []).append(
            (float(r["handshake_ms"]), float(r["ttfb_ms"])))
    print(f"{len(rows)} clients, {failed} without a response")
    print("network suite clients strategy: median handshake / TTFB of all "
          "clients; median of the slowest client's TTFB per load")
    for key in sorted(cells):
        reps = cells[key].values()
        hs = statistics.median(h for rep in reps for h, _ in rep)
        ttfb = statistics.median(t for rep in reps for _, t in rep)
        worst = statistics.median(max(t for _, t in rep) for rep in reps)
        print(f"  {key[0]:9} {key[1]:12} {key[2]} {key[3]:9} "
              f"{hs:7.1f} / {ttfb:7.1f} ms; slowest {worst:7.1f} ms "
              f"({len(reps)} loads)")


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "summary":
        summarize(sys.argv[2] if len(sys.argv) > 2 else
                  HERE / "results" / "concurrent.csv")
    else:
        main()
