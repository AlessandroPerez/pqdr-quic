#!/usr/bin/env python3
"""Filled first flights against public QUIC servers: are they answered?

The emulated paths of run.py have no middleboxes, rate limiters or deployed
servers. This script sends real first flights, from this host, to public
HTTP/3 servers: the ClientHello alone (two 1,200-byte datagrams with
X25519MLKEM768) and first flights filled to 4, 7 and 10 datagrams with valid
Initial packets, by the client that fills inside aioquic's stack
(work/stacks/aioquic_fill_client.py). Each run is one handshake, closed as
soon as it completes: no request is sent. It records whether the handshake
completed, its time, the time to the server's first datagram (about one
round trip), what arrived in the server's first round, and Retry packets.

Load: one handshake at a time, at most one a second over all hosts, so each
host sees one handshake every HOSTS seconds; a filled first flight is 12 KB,
the initial window of RFC 9002, which any QUIC client may send.

    ./internet_fill.py --probe          # which hosts answer over QUIC
    ./internet_fill.py --reps 20 --out results/internet-fill.csv
    ./internet_fill.py --hosts pqc.pqcrypta.com --mldsa --ca root.crt \\
        --gap 3 --out results/internet-fill-mldsa.csv
"""

import argparse
import csv
import json
import pathlib
import random
import socket
import subprocess
import time

HERE = pathlib.Path(__file__).resolve().parent
PY = HERE / "work" / "stacks" / "venv" / "bin" / "python"
CLIENT = HERE / "work" / "stacks" / "aioquic_fill_client.py"

# Public HTTP/3 servers of different operators and QUIC stacks, and the
# public test servers of QUIC implementers.
HOSTS = """
www.google.com www.youtube.com quic.rocks
www.cloudflare.com cloudflare-quic.com blog.cloudflare.com quic.tech
www.facebook.com www.instagram.com
www.fastly.com www.reddit.com www.nytimes.com www.theguardian.com
www.akamai.com www.microsoft.com www.bing.com www.tiktok.com
aws.amazon.com docs.aws.amazon.com
www.litespeedtech.com http3-test.litespeedtech.com
nginx.org quic.nginx.org
caddyserver.com www.haproxy.org
quic.aiortc.org nghttp2.org test.privateoctopus.com h2o.examp1e.net
www.shopify.com discord.com www.dropbox.com www.mozilla.org www.apple.com
www.linkedin.com www.pinterest.com www.snapchat.com www.spotify.com
www.uber.com www.netflix.com www.wikipedia.org www.alibaba.com
www.taobao.com yandex.ru www.cdn77.com www.bunny.net www.gcore.com
www.keycdn.com www.wordpress.com www.zoom.us www.ebay.com www.paypal.com
""".split()

# (name, fill, datagrams of the first flight)
CONFIGS = [
    ("none", None, 2),
    ("once-4", "renumbered+padding", 4),
    ("once-7", "renumbered+padding", 7),
    ("once-10", "renumbered+padding", 10),
    ("pads-10", "padding", 10),
]

FIELDS = ["time", "host", "ip", "config", "rep", "established",
          "handshake_ms", "first_recv_ms", "wave1_datagrams", "wave1_bytes",
          "retries", "hs_sent_datagrams", "hs_sent_udp_bytes",
          "hs_recv_datagrams", "hs_recv_udp_bytes", "pto_count",
          "lost_packets", "acked_packets", "fill_packets", "rtt_ms", "cwnd",
          "first_flight_datagrams", "local_error", "peer_error", "error",
          "delay_ms", "arrival_ms", "arrival_types", "policy",
          "token_presented", "token_received"]


DELAY = 0.0
POLICY = ""
TOKENS = ""

# On request (--configs): no fill but the NEW_TOKEN of the previous visit,
# and the path MTU draft's first flight (seven probes of 1,239-1,472 bytes
# ahead of the ClientHello).
EXTRA_CONFIGS = [
    ("token", "token", 2),
    ("draft", "draft", 9),
]


def handshake(host, ip, fill, fill_to, ca, mldsa=False):
    cmd = [str(PY), str(CLIENT), "--connect", f"{ip}:443", "--server-name",
           host, "--ca", ca, "--alpn", "h3", "--deadline", "5",
           "--fill-to", str(fill_to), "--delay", str(DELAY)]
    if mldsa:
        cmd.append("--mldsa")
    if fill == "policy":
        # The client decides, from its cache of earlier visits (POLICY).
        cmd += ["--cache", POLICY, "--cache-key", host]
    elif fill == "token":
        # No fill: present the NEW_TOKEN of the last visit, wait for the next.
        cmd += ["--token-file", TOKENS, "--token-key", host, "--linger", "1.0"]
    elif fill:
        cmd += ["--fill", fill]
    try:
        proc = subprocess.run(cmd, stdout=subprocess.DEVNULL,
                              stderr=subprocess.PIPE, text=True, timeout=20)
    except subprocess.TimeoutExpired:
        return None, "client hung"
    for line in proc.stderr.splitlines():
        if line.startswith("TIMING "):
            return json.loads(line[len("TIMING "):]), ""
    return None, " | ".join(proc.stderr.splitlines()[-2:])[:300]


def resolve(host):
    try:
        return socket.getaddrinfo(host, 443, socket.AF_INET,
                                  socket.SOCK_DGRAM)[0][4][0]
    except OSError:
        return None


def main():
    p = argparse.ArgumentParser(description=__doc__,
                                formatter_class=argparse.RawTextHelpFormatter)
    p.add_argument("--hosts", help="comma-separated [default: the list]")
    p.add_argument("--probe", action="store_true",
                   help="one handshake without a fill per host; print "
                   "those that complete")
    p.add_argument("--reps", type=int, default=20)
    p.add_argument("--gap", type=float, default=1.0,
                   help="seconds between handshakes [default: 1]")
    p.add_argument("--out", default=str(HERE / "results" /
                                        "internet-fill.csv"))
    p.add_argument("--seed", type=int, default=1)
    p.add_argument("--ca", help="root certificate file [default: the "
                   "public roots of certifi]")
    p.add_argument("--mldsa", action="store_true",
                   help="offer ML-DSA signature schemes, for a server "
                   "with an ML-DSA chain")
    p.add_argument("--delay", type=float, default=0.0,
                   help="seconds the client holds every datagram before "
                   "sending it and before reading it, so that round "
                   "trips can be counted at nearby servers [default: 0]")
    p.add_argument("--configs", help="only these first flights, "
                   "comma-separated [default: all]")
    p.add_argument("--policy", action="store_true",
                   help="--reps successive visits per host by a client "
                   "that decides the fill from its cache of earlier "
                   "visits (a new cache, beside --out)")
    args = p.parse_args()
    global DELAY, CONFIGS, POLICY, TOKENS
    DELAY = args.delay
    if args.policy:
        CONFIGS = [("policy", "policy", 10)]
        cache = pathlib.Path(args.out).with_suffix(".cache.json")
        cache.unlink(missing_ok=True)
        POLICY = str(cache)
    elif args.configs:
        CONFIGS = [c for c in CONFIGS + EXTRA_CONFIGS
                   if c[0] in args.configs.split(",")]
        if "token" in args.configs.split(","):
            tokens = pathlib.Path(args.out).with_suffix(".tokens.json")
            tokens.unlink(missing_ok=True)
            TOKENS = str(tokens)
    ca = args.ca or subprocess.run(
        [str(PY), "-c", "import certifi; print(certifi.where())"],
        capture_output=True, text=True, check=True).stdout.strip()
    hosts = args.hosts.split(",") if args.hosts else HOSTS
    addrs = {h: resolve(h) for h in hosts}

    if args.probe:
        ok = []
        for host in hosts:
            if addrs[host] is None:
                print(f"{host}: no IPv4 address")
                continue
            t, err = handshake(host, addrs[host], None, 2, ca, args.mldsa)
            time.sleep(args.gap)
            if t and t["established"]:
                ok.append(host)
                print(f"{host} {addrs[host]}: {t['handshake_ms']:.0f} ms, "
                      f"first datagram after {t.get('first_recv_ms')} ms, "
                      f"{t['hs_recv_udp_bytes']} B, retries {t['retries']}")
            else:
                why = err or (t["local_error"] or t["peer_error"])
                print(f"{host} {addrs[host]}: no QUIC handshake ({why})")
        print(",".join(ok))
        return

    rng = random.Random(args.seed)
    out = pathlib.Path(args.out)
    new = not out.exists()
    with open(out, "a", newline="") as f:
        w = csv.DictWriter(f, fieldnames=FIELDS)
        if new:
            w.writeheader()
        for rep in range(args.reps):
            cells = [(h, c) for h in hosts if addrs[h] for c in CONFIGS]
            rng.shuffle(cells)
            for host, (name, fill, fill_to) in cells:
                row = {"time": round(time.time()), "host": host,
                       "ip": addrs[host], "config": name, "rep": rep}
                t, err = handshake(host, addrs[host], fill, fill_to, ca,
                                   args.mldsa)
                if t is None:
                    row["error"] = err
                else:
                    row.update({k: t[k] for k in FIELDS if k in t})
                w.writerow(row)
                f.flush()
                time.sleep(args.gap)
            print(f"rep {rep}: done", flush=True)


if __name__ == "__main__":
    main()
