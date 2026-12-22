#!/usr/bin/env python3
"""Whole handshakes behind a filled first flight, against ten QUIC servers.

interop_credit.py asks whether a server counts one fill datagram. This asks
what a first flight filled to the client's initial window (ten 1,200-byte
datagrams, RFC 9002 section 7.2) does to the handshake at each stack's
example server, unmodified and with its defaults: its round trips, for every
kind of fill and every order in which the fill can arrive.

Chains (ECDSA P-256, so that every stack can serve them; a private
extension in the leaf makes the flight as large as a post-quantum one):

  small   a server flight of about 10.5 KB, like a level-5 Merkle Tree
          Certificate's (10.9 KB): above the 7.2 KB that a two-datagram
          ClientHello buys at factor 3, within a 10-packet initial window,
          so that only the amplification limit costs it a round trip;
  large   about 24.6 KB, like an ML-DSA-65 WebPKI chain's: three round trips
          under the RFCs' defaults, two once the budget covers it. Not for
          aioquic, whose server cannot send more than 16,384 bytes of
          handshake messages.
  xl      about 33.5 KB, like an ML-DSA-87 WebPKI chain's (--chains xl):
          one round trip needs a window that covers it. Not for aioquic.

Fills, each to ten datagrams with the ClientHello's two:

  none         the ClientHello alone;
  renumbered   the ClientHello's Initial packets again, under packet numbers
               of their own;
  pings        Initial packets that hold a PING and PADDING;
  copies       byte-identical copies of the ClientHello's datagrams;
  parity       parity datagrams of the erasure code, Handshake-typed, at a
               server that does not decode them: undecryptable filler;
  parity-0rtt  the same with the 0-RTT long-header type.

Orders: after the ClientHello (ch-first), between its two datagrams
(between), before it (fill-first).

The client (pq-client, quiche) closes the connection once its handshake
completes (--handshake-only): the servers speak different application
protocols.

--client aioquic runs another client, work/stacks/aioquic_fill_client.py:
aioquic, which writes the fill itself, inside its packet builder, loss
recovery and congestion control, where pq-client builds it beside quiche.
Its fills are padding, renumbered and renumbered+padding, after the
ClientHello; its rows also give its congestion window and bytes in flight
once the handshake completes, and the packets it declared lost.

--loss MODEL adds one of run.py's loss models to the path (bern5: 5% in
each direction; bern5-up: on the uplink only).

    ./interop_handshake.py [--stacks quiche,...] [--reps 10]
    ./interop_handshake.py summary [CSV]
"""

import argparse
import csv
import json
import os
import pathlib
import random
import re
import statistics
import subprocess
import sys

import interop_credit as ic
import run

HERE = run.HERE
CERTS = ic.CERTS
FILL_TO = 10

# Chain -> bytes of the leaf's private extension.
CHAINS = {"small": 7_500, "large": 21_000, "xl": 29_900}

ORDERS = ("ch-first", "between", "fill-first")
CONFIGS = [(None, None)] + [
    (fill, order)
    for fill in ("renumbered", "pings", "parity", "parity-0rtt")
    for order in ORDERS
] + [("copies", "ch-first"), ("copies", "between")]
# Initial packets of PADDING only (pq-client --pad-with padding), and one
# renumbered copy of the ClientHello before them (renumbered+padding): run
# with --fills, by a client that has them.
EXTRA = [(fill, order) for fill in ("padding", "renumbered+padding")
         for order in ORDERS]
BIN = HERE / "harness" / "target" / "release"
# Chains of run.py with ML-DSA signatures (served by quiche and ngtcp2, to
# --client aioquic, which then verifies ML-DSA): name -> (directory under
# work/, certificate).
PQ_CHAINS = {
    "pq-w44": ("certs-webpki", "mldsa44"),
    "pq-w65": ("certs-webpki", "mldsa65"),
    "pq-w87": ("certs-webpki", "mldsa87"),
    "pq-mix": ("certs-webpki", "mldsa44-mixed"),
    "pq-b44": ("certs", "mldsa44"),
    "pq-b65": ("certs", "mldsa65"),
    "pq-b87": ("certs", "mldsa87"),
    "pq-m44": ("certs-webpki", "mldsa44-mtc"),
    "pq-m65": ("certs-webpki", "mldsa65-mtc"),
    "pq-m87": ("certs-webpki", "mldsa87-mtc"),
}
# --server-cwnd: quiche's initial window in packets (its default otherwise).
SERVER_CWND = None
# --initial-rtt: the aioquic client's initial RTT in seconds. RFC 9002's by
# default: aioquic's own, 0.1, puts its first probe timeout at 200 ms, the
# long-haul path's RTT, and probes that leave before the server's first
# flight arrives buy it further budget.
INITIAL_RTT = None


def gen_chain(name, size, server_ip):
    """A leaf with a `size`-byte extension under interop_credit's
    intermediate, its chain, and an NSS database with it for neqo."""
    d = CERTS
    if (d / f"chain-{name}.pem").exists() and (d / f"nssdb-{name}").exists():
        return
    leaf = f"leaf-{name}"
    ic.openssl("genpkey", "-algorithm", "EC", "-pkeyopt",
               "ec_paramgen_curve:P-256", "-out", d / f"{leaf}.key")
    (d / f"{leaf}.ext").write_text(
        f"subjectAltName=DNS:localhost,IP:{server_ip}\n"
        "basicConstraints=critical,CA:FALSE\n"
        "keyUsage=critical,digitalSignature\n"
        "extendedKeyUsage=serverAuth\n"
        "1.3.6.1.4.1.55555.1=ASN1:FORMAT:HEX,OCTETSTRING:"
        + os.urandom(size).hex() + "\n")
    ic.openssl("req", "-new", "-key", d / f"{leaf}.key", "-subj",
               "/CN=localhost", "-out", d / f"{leaf}.csr")
    ic.openssl("x509", "-req", "-in", d / f"{leaf}.csr", "-CA",
               d / "intermediate.pem", "-CAkey", d / "intermediate.key",
               "-set_serial", random.getrandbits(63), "-days", "3650",
               "-extfile", d / f"{leaf}.ext", "-out", d / f"{leaf}.pem")
    (d / f"chain-{name}.pem").write_text(
        (d / f"{leaf}.pem").read_text() +
        (d / "intermediate.pem").read_text())
    db = d / f"nssdb-{name}"
    db.mkdir(exist_ok=True)
    subprocess.run(["certutil", "-N", "-d", f"sql:{db}", "--empty-password"],
                   check=True)
    ic.openssl("pkcs12", "-export", "-in", d / f"{leaf}.pem", "-inkey",
               d / f"{leaf}.key", "-certfile", d / "intermediate.pem",
               "-name", "pqtls", "-passout", "pass:", "-out",
               d / f"{leaf}.p12")
    subprocess.run(["pk12util", "-i", d / f"{leaf}.p12", "-d", f"sql:{db}",
                    "-W", ""], check=True, stdout=subprocess.DEVNULL)


class Server(ic.Server):
    """interop_credit's server, over another chain."""

    def __init__(self, net, stack, port, log_dir, chain):
        super().__init__(net, stack, port, log_dir)
        new_chain = str(CERTS / f"chain-{chain}.pem")
        new_key = str(CERTS / f"leaf-{chain}.key")
        if chain in PQ_CHAINS:
            if stack not in ("quiche", "ngtcp2"):
                sys.exit(f"{chain}: an ML-DSA chain, for quiche and ngtcp2")
            d = HERE / "work" / PQ_CHAINS[chain][0] / PQ_CHAINS[chain][1]
            new_chain, new_key = str(d / "chain.pem"), str(d / "leaf.key")
        swaps = {
            str(CERTS / "chain.pem"): new_chain,
            str(CERTS / "chain-small.pem"): new_chain,
            str(CERTS / "leaf.key"): new_key,
            str(CERTS / "leaf-small.key"): new_key,
            str(CERTS / "nssdb"): str(CERTS / f"nssdb-{chain}"),
        }
        # One pass, longest first: lsquic names chain and key in one
        # argument, and a swapped path must not be swapped again.
        pattern = re.compile("|".join(
            re.escape(old) for old in sorted(swaps, key=len, reverse=True)))
        self.cmd = [pattern.sub(lambda m: swaps[m.group(0)], arg)
                    for arg in self.cmd]
        if chain in PQ_CHAINS and stack == "quiche":
            i = self.cmd.index("--sigalgs")
            self.cmd[i + 1] = run.SIGALGS[PQ_CHAINS[chain][1]]
        if SERVER_CWND and stack == "quiche":
            self.cmd += ["--cwnd", str(SERVER_CWND)]


def client(net, port, fill, order, chain=None):
    cmd = net.client_prefix() + [
        str(BIN / "pq-client"),
        "--connect", f"{net.server_ip}:{port}",
        "--ca", str(CERTS / "root.pem"),
        "--groups", ic.GROUPS, "--key-shares", ic.GROUPS,
        "--sigalgs", ic.SIGALGS, "--alpn", ic.ALPN,
        "--idle-timeout", "10000", "--payload", "1200",
        "--handshake-only", "on", "--deadline", "8000",
    ]
    if fill:
        cmd += ["--pad", str(FILL_TO), "--pad-with", fill.split("-")[0],
                "--order", order, "--fill-type",
                "0rtt" if fill.endswith("-0rtt") else "handshake"]
    cmd += [f"https://localhost:{port}/1KB.bin"]
    proc = subprocess.run(cmd, stdout=subprocess.DEVNULL,
                          stderr=subprocess.PIPE, text=True, timeout=40)
    for line in proc.stderr.splitlines():
        if line.startswith("TIMING "):
            return json.loads(line[len("TIMING "):]), proc.stderr
    return None, proc.stderr


def aioquic_client(net, port, fill, order, chain=None):
    """The same handshake by aioquic, with the fill written by its stack."""
    ca = CERTS / "root.pem"
    if chain in PQ_CHAINS:
        ca = HERE / "work" / PQ_CHAINS[chain][0] / PQ_CHAINS[chain][1] \
            / "root.pem"
    cmd = net.client_prefix() + [
        str(ic.STACKS_DIR / "venv" / "bin" / "python"),
        str(ic.STACKS_DIR / "aioquic_fill_client.py"),
        "--connect", f"{net.server_ip}:{port}",
        "--ca", str(ca), "--alpn", ic.ALPN,
        "--fill-to", str(FILL_TO),
    ]
    if chain in PQ_CHAINS:
        cmd += ["--mldsa"]
    if fill == "policy":
        # The client decides: its cache of earlier visits to this server.
        cmd += ["--cache", str(POLICY_CACHE), "--cache-key", POLICY_KEY[0]]
    elif fill == "token":
        # No fill: the client presents the NEW_TOKEN that its last visit
        # to this server received, and waits for the next one.
        cmd += ["--token-file", str(TOKEN_FILE), "--token-key",
                POLICY_KEY[0], "--linger", "0.7"]
    elif fill:
        cmd += ["--fill", fill, "--order", order or "ch-first"]
    if INITIAL_RTT:
        cmd += ["--initial-rtt", str(INITIAL_RTT)]
    proc = subprocess.run(cmd, stdout=subprocess.DEVNULL,
                          stderr=subprocess.PIPE, text=True, timeout=40)
    for line in proc.stderr.splitlines():
        if line.startswith("TIMING "):
            return json.loads(line[len("TIMING "):]), proc.stderr
    return None, proc.stderr


# --fills token: the file of NEW_TOKEN tokens per cell.
TOKEN_FILE = None
# --policy: the cache file and the current cell's key in it.
POLICY_CACHE = None
POLICY_KEY = [""]

FIELDS = ["network", "path_rtt_ms", "stack", "version", "chain", "fill",
          "order", "rep", "established", "handshake_ms", "pto_count",
          "hs_sent_datagrams", "hs_sent_udp_bytes", "hs_recv_datagrams",
          "hs_recv_udp_bytes", "peer_error", "local_error", "server_alive",
          "error"]
# --loss and --client aioquic add columns (to a file of their own).
EXTRA_FIELDS = ["loss", "client", "initial_rtt", "cwnd", "bytes_in_flight",
                "ssthresh", "rtt_ms", "lost_packets", "lost_bytes", "acked_packets",
                "fill_packets", "first_flight_datagrams",
                "first_flight_in_flight"]


def main():
    global BIN, CONFIGS, FIELDS, client, SERVER_CWND, INITIAL_RTT, FILL_TO
    p = argparse.ArgumentParser(description=__doc__,
                                formatter_class=argparse.RawTextHelpFormatter)
    p.add_argument("--stacks", default=",".join(ic.STACKS))
    p.add_argument("--chains", default="small,large")
    p.add_argument("--reps", type=int, default=10)
    p.add_argument("--networks", default="broadband,longhaul")
    p.add_argument("--out", default=str(HERE / "results" /
                                        "interop-handshake.csv"))
    p.add_argument("--seed", type=int, default=1)
    p.add_argument("--bin-dir",
                   help="directory of pq-client [default: the harness's]")
    p.add_argument("--fills", help="only these fills, comma-separated, "
                   "beside the handshake without one [default: all but "
                   "padding]")
    p.add_argument("--client", choices=["quiche", "aioquic"],
                   default="quiche")
    p.add_argument("--loss", choices=list(run.LOSS_MODELS), default="none")
    p.add_argument("--orders", default="ch-first",
                   help="--client aioquic: where its fill arrives, of "
                   "ch-first,between,fill-first [default: ch-first]")
    p.add_argument("--sizes", help="further chains, NAME=BYTES of the "
                   "leaf's extension, comma-separated (name them in --chains)")
    p.add_argument("--server-cwnd", type=int,
                   help="quiche's initial window in packets, recorded in "
                   "the column server_cwnd [default: quiche's]")
    p.add_argument("--policy", action="store_true",
                   help="--client aioquic: --reps successive visits per "
                   "server, chain and path by a client that decides the "
                   "fill from its cache of earlier visits (a new cache "
                   "per run)")
    p.add_argument("--initial-rtt", type=float, default=0.333,
                   help="--client aioquic: its initial RTT in seconds, "
                   "recorded in the column initial_rtt [default: "
                   "%(default)s, RFC 9002's]")
    p.add_argument("--fill-to", type=int, default=FILL_TO,
                   help="datagrams in a filled first flight [default: "
                   "%(default)s]")
    args = p.parse_args()
    SERVER_CWND, INITIAL_RTT = args.server_cwnd, args.initial_rtt
    FILL_TO = args.fill_to
    for item in (args.sizes or "").split(","):
        if item:
            name, size = item.split("=")
            CHAINS[name] = int(size)
    if args.server_cwnd or args.sizes or args.client == "aioquic":
        FIELDS = FIELDS + ["server_cwnd"]
    if args.bin_dir:
        BIN = pathlib.Path(args.bin_dir)
    if args.client == "aioquic" or args.loss != "none":
        FIELDS = FIELDS + EXTRA_FIELDS
    if args.client == "aioquic":
        client = aioquic_client
        CONFIGS = [(None, None)] + [
            (fill, order)
            for fill in ("padding", "renumbered", "renumbered+padding")
            for order in args.orders.split(",")]
    if args.policy:
        global POLICY_CACHE
        if args.client != "aioquic":
            sys.exit("--policy is for --client aioquic")
        CONFIGS = [("policy", None)]
        FIELDS = FIELDS + ["policy", "first_recv_ms", "wave1_bytes"]
        POLICY_CACHE = pathlib.Path(args.out).with_suffix(".cache.json")
        POLICY_CACHE.unlink(missing_ok=True)
    elif args.fills:
        # --client aioquic, on request: the path MTU draft's flight
        # (larger probes with CRYPTO copies ahead of the ClientHello), and
        # no fill but a NEW_TOKEN from the previous visit.
        extra = ([("draft", None), ("token", None)]
                 if args.client == "aioquic" else EXTRA)
        if args.client == "aioquic" and {"draft", "token"} & set(
                args.fills.split(",")):
            global TOKEN_FILE
            FIELDS = FIELDS + ["token_presented", "token_received",
                               "first_recv_ms", "wave1_bytes"]
            TOKEN_FILE = pathlib.Path(args.out).with_suffix(".tokens.json")
            TOKEN_FILE.unlink(missing_ok=True)
        CONFIGS = [c for c in CONFIGS + extra
                   if c[0] is None or c[0] in args.fills.split(",")]
    rng = random.Random(args.seed)

    net = run.Netns()
    net.setup()
    ic.gen_certs(net.server_ip)
    for name, size in CHAINS.items():
        gen_chain(name, size, net.server_ip)
    if args.client != "aioquic" and set(args.chains.split(",")) & set(
            PQ_CHAINS):
        sys.exit("the pq- chains are for --client aioquic")
    ic.WWW.mkdir(parents=True, exist_ok=True)
    if not (ic.WWW / "1KB.bin").exists():
        (ic.WWW / "1KB.bin").write_bytes(os.urandom(1000))
    log_dir = HERE / "results" / "interop-handshake-logs"
    log_dir.mkdir(parents=True, exist_ok=True)

    out = pathlib.Path(args.out)
    new = not out.exists()
    with open(out, "a", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=FIELDS)
        if new:
            writer.writeheader()
        for network in args.networks.split(","):
            rtt, down, up = run.NETWORKS[network]
            net.shape(rtt, down, up, run.LOSS_MODELS[args.loss][1])
            port = 4433
            for stack in args.stacks.split(","):
                for chain in args.chains.split(","):
                    port += 1
                    if stack == "aioquic" and chain != "small":
                        continue
                    run_cell(net, network, rtt, stack, chain, port, args,
                             rng, writer, f, log_dir)
    net.teardown()
    summarize(out)


def run_cell(net, network, rtt, stack, chain, port, args, rng, writer, f,
             log_dir):
    server = Server(net, stack, port, log_dir, chain)
    server.start()
    version = ic.stack_version(stack)
    # One unrecorded handshake, for first-time costs.
    client(net, port, None, None, chain)
    POLICY_KEY[0] = f"{network} {stack} {chain}"
    for rep in range(args.reps):
        order = CONFIGS[:]
        rng.shuffle(order)
        for fill, fill_order in order:
            row = {"network": network, "path_rtt_ms": rtt, "stack": stack,
                   "version": version, "chain": chain, "fill": fill or "none",
                   "order": fill_order or "", "rep": rep, "error": "",
                   "loss": args.loss, "client": args.client,
                   "server_cwnd": SERVER_CWND or "",
                   "initial_rtt": INITIAL_RTT
                   if args.client == "aioquic" else ""}
            row = {k: v for k, v in row.items() if k in FIELDS}
            if not server.alive():
                server.stop()
                server.start()
                row["error"] = "server had exited; restarted before this run"
            try:
                timing, err = client(net, port, fill, fill_order, chain)
            except subprocess.TimeoutExpired:
                timing, err = None, "client hung"
            row["server_alive"] = server.alive()
            if timing is None:
                row["error"] = " | ".join(err.splitlines()[-2:])[:300]
            else:
                for k in FIELDS:
                    if k in timing and k not in row:
                        row[k] = timing[k]
            writer.writerow(row)
            f.flush()
    server.stop()
    print(f"{network} {stack} {version} {chain}: done", flush=True)


def summarize(path):
    rows = list(csv.DictReader(open(path)))
    cells = {}
    for r in rows:
        key = (r["network"], r["stack"], r["chain"], r["fill"], r["order"])
        cells.setdefault(key, []).append(r)
    last = None
    for key in sorted(cells):
        network, stack, chain, fill, order = key
        rs = cells[key]
        done = [r for r in rs if r["established"] == "True"]
        if (network, stack, chain) != last:
            last = (network, stack, chain)
            print(f"{network} {stack} {chain}")
        if not done:
            print(f"    {fill:11} {order:10} none of {len(rs)} established: "
                  f"{rs[0]['error'] or rs[0]['peer_error']}")
            continue
        rtt = float(rs[0]["path_rtt_ms"])
        ms = statistics.median(float(r["handshake_ms"]) for r in done)
        flight = statistics.median(int(r["hs_recv_udp_bytes"]) for r in done)
        ptos = sum(int(r["pto_count"] or 0) for r in done)
        print(f"    {fill:11} {order:10} {len(done):2}/{len(rs):2} "
              f"{ms:7.1f} ms = {ms / rtt:4.2f} RTT, flight {flight:6.0f} B, "
              f"{ptos} PTOs")


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "summary":
        summarize(sys.argv[2] if len(sys.argv) > 2 else
                  HERE / "results" / "interop-handshake.csv")
    else:
        main()
