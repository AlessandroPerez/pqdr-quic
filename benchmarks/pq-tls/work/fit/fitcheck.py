#!/usr/bin/env python3
"""Quick check, in namespaces of its own, of which amp/cwnd values give a
1-RTT handshake per suite and path. Uses the benchmark's binaries read-only
and runs everything under nice 19."""

import statistics
import sys
import types
import os
import pathlib

BENCH = pathlib.Path("/home/dev/pqdr-quic/benchmarks/pq-tls")
sys.path.insert(0, str(BENCH))
import run  # noqa: E402


class DiagNet(run.Netns):
    SRV, CLI = "pqfit-srv", "pqfit-cli"
    SRV_IF, CLI_IF = "pqfit-s", "pqfit-c"
    SRV_IP, CLI_IP = "10.97.0.1", "10.97.0.2"
    server_ip = SRV_IP

    def prefix(self, ns):
        return super().prefix(ns) + ["nice", "-n", "19"]


def main():
    nets = sys.argv[1].split(",")
    suites = sys.argv[2].split(",")
    profiles = {}
    for spec in sys.argv[3].split(";"):
        name, _, kvs = spec.partition(":")
        k = dict(run.DEFAULT_KNOBS)
        for kv in filter(None, kvs.split(",")):
            a, b = kv.split("=")
            k[a] = b
        profiles[name] = k
    reps = int(sys.argv[4]) if len(sys.argv) > 4 else 5

    args = types.SimpleNamespace(
        bin_dir=os.environ.get("BIN", str(BENCH / "harness/target/release")),
        work_dir=str(BENCH / "work"), loopback=False, seed=1)
    b = run.Bench(args)
    if os.environ.get("CHAIN"):
        b.certs = BENCH / "work" / run.CHAINS[os.environ["CHAIN"]]
    b.net = DiagNet()
    b.net.setup()
    port = 5600
    try:
        for net in nets:
            rtt, down, up = run.NETWORKS[net]
            b.net.shape(rtt, down, up, [])
            for pname, knobs in profiles.items():
                for suite in suites:
                    port += 1
                    b.start_server(port, suite, knobs)
                    import time
                    time.sleep(0.3)
                    hs, tf, fails = [], [], 0
                    for _ in range(reps):
                        t, err = b.run_client(port, suite, knobs, "1KB")
                        if err:
                            fails += 1
                        else:
                            hs.append(t["handshake_ms"] / max(rtt, 1)); tf.append(t["ttfb_ms"])
                    b.stop_servers()
                    print(f"{net:10} {pname:14} {suite:13} "
                          f"hs/RTT median {statistics.median(hs):.2f} ttfb {statistics.median(tf):.1f} "
                          f"max {max(hs):.2f} fails {fails}", flush=True)
    finally:
        b.stop_servers()
        b.net.teardown()


if __name__ == "__main__":
    main()
