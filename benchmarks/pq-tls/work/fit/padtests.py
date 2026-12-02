#!/usr/bin/env python3
"""Padding tests in the pqfit namespaces: TTFB and handshake round trips of
each (path, loss, profile, suite). Paths: run.NETWORKS names or
RTT/DOWN/UP specs (kbit/s, 0 = unlimited)."""
import os, sys, time, types, statistics, pathlib
BENCH = pathlib.Path("/home/dev/pqdr-quic/benchmarks/pq-tls")
sys.path.insert(0, str(BENCH)); sys.path.insert(0, str(BENCH / "work/fit"))
import run
from fitcheck import DiagNet

def path(spec):
    if spec in run.NETWORKS:
        return spec, run.NETWORKS[spec]
    r, d, u = (int(x) for x in spec.split("/"))
    return spec, (r, d or None, u or None)

def main():
    paths = [path(p) for p in sys.argv[1].split(",")]
    losses = sys.argv[2].split(",")
    suites = sys.argv[3].split(",")
    profiles = {}
    for spec in sys.argv[4].split(";"):
        name, _, kvs = spec.partition(":")
        k = dict(run.DEFAULT_KNOBS)
        for kv in filter(None, kvs.split(",")):
            a, b = kv.split("="); k[a] = b
        profiles[name] = k
    reps = int(sys.argv[5])
    args = types.SimpleNamespace(bin_dir=os.environ["BIN"], work_dir=str(BENCH / "work"), loopback=False, seed=1)
    b = run.Bench(args); b.certs = BENCH / "work/certs-webpki"; b.net = DiagNet(); b.net.setup()
    b.deadline_ms = int(os.environ.get("DEADLINE", "20000"))
    try:
        for name, (rtt, down, up) in paths:
            for loss in losses:
                b.net.shape(rtt, down, up, run.LOSS_MODELS[loss][1])
                port = 5800
                configs = []
                for pn, k in profiles.items():
                    for s in suites:
                        port += 1; b.start_server(port, s, k); configs.append((port, pn, s, k))
                time.sleep(0.5)
                res = {c[1:3]: [] for c in configs}
                fails = {c[1:3]: 0 for c in configs}
                for _ in range(reps):
                    for port, pn, s, k in configs:
                        t, err = b.run_client(port, s, k, "1KB")
                        if err: fails[(pn, s)] += 1
                        else: res[(pn, s)].append((t["ttfb_ms"], t["handshake_ms"] / max(rtt, 1), t["hs_sent_udp_bytes"]))
                b.stop_servers()
                for (pn, s), v in res.items():
                    tt = sorted(x[0] for x in v); hs = [x[1] for x in v]
                    q = lambda p: tt[min(len(tt) - 1, int(p * len(tt)))]
                    multi = sum(h > 1.6 for h in hs) / len(hs) * 100
                    print(f"{name:12} {loss:6} {pn:10} {s:13} n={len(v):4} ttfb p50 {q(.5):7.1f} p90 {q(.9):7.1f} "
                          f">1RTT {multi:5.1f}% up {statistics.median(x[2] for x in v):6.0f} fails {fails[(pn, s)]}", flush=True)
    finally:
        b.stop_servers(); b.net.teardown()

main()
