#!/usr/bin/env python3
"""Does a QUIC server count the datagrams that fill a client's first flight
toward its anti-amplification budget, whatever they are and wherever they
arrive?

Each stack's example server (work/stacks/build.sh; ngtcp2's from
work/ngtcp2/build.sh; quiche's is pq-server, without the parity decoder),
unmodified and with its defaults, serves an oversized classical chain (an
ECDSA P-256 leaf carrying a 36 KB extension, and its intermediate), so that
its flight exceeds three times any first flight here and the budget, not the
congestion window, decides what it sends. The client (pq-client) sends a
two-datagram ClientHello (X25519MLKEM768 and X25519 key shares), optionally
one 1,200-byte fill datagram, and then nothing: it counts the bytes that
arrive within --mute-ms, which is what a spoofed address would receive.

Fills: an undecryptable Handshake-typed datagram with the connection's IDs
(junk), a parity datagram of the erasure code (parity), the same two with the
0-RTT long-header type (junk-0rtt, parity-0rtt), or a copy of the
ClientHello's first datagram (copies). Orders: after the ClientHello
(ch-first), between its two datagrams, when the server has the connection but
no Handshake keys (between), or before it, when the server has no connection
yet (fill-first). A server that counts a fill datagram sends 3 x 1,200 bytes
more than without it.

Paths: the zero-delay link of run.py's namespaces, where the datagrams
arrive back to back, and broadband (30 ms, 20 Mbit/s up), where they arrive
0.5 ms apart; on both, in the order they were sent.

    ./interop_credit.py [--stacks quiche,ngtcp2,...] [--reps 5]
"""

import argparse
import csv
import json
import os
import pathlib
import random
import statistics
import subprocess
import sys
import time

import run

HERE = run.HERE
STACKS_DIR = HERE / "work" / "stacks"
BIN = STACKS_DIR / "bin"
CERTS = STACKS_DIR / "certs"
WWW = STACKS_DIR / "www"

GROUPS = "X25519MLKEM768:X25519"
SIGALGS = "ecdsa_secp256r1_sha256"
ALPN = "h3,hq-interop,hq-29"
FILL = 1                 # fill datagrams, of 1,200 bytes
EXTENSION_BYTES = 36_000
# For aioquic, whose server's Handshake flight cannot exceed 16,384 bytes: a
# flight of about 14 KB, still above the largest budget here (10.8 KB).
SMALL_EXTENSION_BYTES = 12_500

# (fill, order); fill None: the ClientHello alone. "-0rtt": the same
# datagram with the 0-RTT long-header type in place of Handshake's.
CONFIGS = [(None, None)] + [
    (fill, order)
    for fill in ("junk", "junk-0rtt", "parity", "parity-0rtt")
    for order in ("ch-first", "between", "fill-first")
] + [("copies", "ch-first"), ("copies", "between")]


def server_cmd(stack, ip, port):
    """The server's command line: its example server, with its defaults
    except the address, the certificate and what it serves."""
    chain, key = str(CERTS / "chain.pem"), str(CERTS / "leaf.key")
    www = str(WWW)
    if stack == "quiche":
        return [str(HERE / "harness" / "target" / "release" / "pq-server"),
                "--listen", f"{ip}:{port}", "--chain", chain, "--key", key,
                "--root", www, "--groups", run.SERVER_GROUPS,
                "--sigalgs", SIGALGS, "--idle-timeout", "10000"]
    if stack == "ngtcp2":
        return [str(run.NGTCP2_SERVER), ip, str(port), key, chain, "-d", www,
                "-q", "--groups", "X25519MLKEM768:X25519:P-256",
                "--no-gso"]
    if stack == "quic-go":
        return [str(BIN / "quic-go-server"), "-bind", f"{ip}:{port}",
                "-cert", chain, "-key", key, "-www", www]
    if stack == "aioquic":
        # aioquic writes a server's Handshake flight into a 16,384-byte
        # buffer (CRYPTO_BUFFER_SIZE), so it gets the smaller chain.
        return [str(STACKS_DIR / "venv" / "bin" / "python"),
                str(STACKS_DIR / "aioquic_server.py"), "--host", ip,
                "--port", str(port), "--cert",
                str(CERTS / "chain-small.pem"), "--key",
                str(CERTS / "leaf-small.key")]
    if stack == "quinn":
        return [str(BIN / "quinn-server"), "--listen", f"{ip}:{port}",
                "--key", key, "--cert", chain, www]
    if stack == "picoquic":
        return [str(BIN / "picoquic-server"), "-c", chain, "-k", key,
                "-p", str(port), "-w", www]
    if stack == "lsquic":
        return [str(BIN / "lsquic-server"), "-c", f"localhost,{chain},{key}",
                "-s", f"{ip}:{port}", "-r", www]
    if stack == "neqo":
        return [str(BIN / "neqo-server"), "--db", str(CERTS / "nssdb"),
                "--key", "pqtls", f"{ip}:{port}"]
    if stack == "s2n-quic":
        return [str(BIN / "s2n-quic-qns"), "interop", "server", "--ip", ip,
                "--port", str(port), "--certificate", chain,
                "--private-key", key, "--www-dir", www,
                "--application-protocols", "h3"]
    if stack == "tquic":
        return [str(BIN / "tquic-server"), "-c", chain, "-k", key,
                "-l", f"{ip}:{port}", "--root", www]
    raise ValueError(stack)


STACKS = ["quiche", "ngtcp2", "quic-go", "aioquic", "quinn", "picoquic",
          "lsquic", "neqo", "s2n-quic", "tquic"]


def openssl(*args):
    subprocess.run(["openssl", *map(str, args)], check=True,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def gen_certs(server_ip):
    """Root, intermediate and an oversized leaf, all ECDSA P-256 (and a
    smaller leaf for aioquic), and an NSS database with the leaf for neqo."""
    if (CERTS / "chain-small.pem").exists() and (CERTS / "nssdb").exists():
        return
    CERTS.mkdir(parents=True, exist_ok=True)
    d = CERTS
    for name in ("root", "intermediate", "leaf"):
        openssl("genpkey", "-algorithm", "EC", "-pkeyopt",
                "ec_paramgen_curve:P-256", "-out", d / f"{name}.key")
    openssl("req", "-x509", "-new", "-key", d / "root.key", "-subj",
            "/CN=pqtls interop root", "-days", "3650", "-out", d / "root.pem",
            "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign")
    (d / "intermediate.ext").write_text(
        "basicConstraints=critical,CA:TRUE,pathlen:0\n"
        "keyUsage=critical,keyCertSign,cRLSign\n")
    openssl("req", "-new", "-key", d / "intermediate.key", "-subj",
            "/CN=pqtls interop intermediate", "-out", d / "intermediate.csr")
    openssl("x509", "-req", "-in", d / "intermediate.csr", "-CA",
            d / "root.pem", "-CAkey", d / "root.key", "-set_serial",
            random.getrandbits(63), "-days", "3650", "-extfile",
            d / "intermediate.ext", "-out", d / "intermediate.pem")
    # A private, non-critical extension makes the flight large, as an
    # ML-DSA chain would, with a signature every stack supports.
    for leaf, size in (("leaf", EXTENSION_BYTES),
                       ("leaf-small", SMALL_EXTENSION_BYTES)):
        if leaf != "leaf":
            openssl("genpkey", "-algorithm", "EC", "-pkeyopt",
                    "ec_paramgen_curve:P-256", "-out", d / f"{leaf}.key")
        (d / f"{leaf}.ext").write_text(
            f"subjectAltName=DNS:localhost,IP:{server_ip}\n"
            "basicConstraints=critical,CA:FALSE\n"
            "keyUsage=critical,digitalSignature\n"
            "extendedKeyUsage=serverAuth\n"
            "1.3.6.1.4.1.55555.1=ASN1:FORMAT:HEX,OCTETSTRING:"
            + os.urandom(size).hex() + "\n")
        openssl("req", "-new", "-key", d / f"{leaf}.key", "-subj",
                "/CN=localhost", "-out", d / f"{leaf}.csr")
        openssl("x509", "-req", "-in", d / f"{leaf}.csr", "-CA",
                d / "intermediate.pem", "-CAkey", d / "intermediate.key",
                "-set_serial", random.getrandbits(63), "-days", "3650",
                "-extfile", d / f"{leaf}.ext", "-out", d / f"{leaf}.pem")
        chain = "chain" if leaf == "leaf" else "chain-small"
        (d / f"{chain}.pem").write_text((d / f"{leaf}.pem").read_text() +
                                        (d / "intermediate.pem").read_text())
    # neqo (NSS) reads its certificate and key from a database.
    db = d / "nssdb"
    db.mkdir(exist_ok=True)
    subprocess.run(["certutil", "-N", "-d", f"sql:{db}", "--empty-password"],
                   check=True)
    openssl("pkcs12", "-export", "-in", d / "leaf.pem", "-inkey",
            d / "leaf.key", "-certfile", d / "intermediate.pem", "-name",
            "pqtls", "-passout", "pass:", "-out", d / "leaf.p12")
    subprocess.run(["pk12util", "-i", d / "leaf.p12", "-d", f"sql:{db}",
                    "-W", ""], check=True, stdout=subprocess.DEVNULL)


class Server:
    def __init__(self, net, stack, port, log_dir):
        self.net, self.stack, self.port = net, stack, port
        self.cmd = server_cmd(stack, net.server_ip, port)
        self.log = open(log_dir / f"server-{stack}.log", "ab")
        self.proc = None

    def start(self):
        if not pathlib.Path(self.cmd[0]).exists():
            sys.exit(f"{self.cmd[0]} not found: run work/stacks/build.sh")
        self.proc = subprocess.Popen(
            self.net.server_prefix() + self.cmd, stdout=self.log,
            stderr=self.log, cwd=STACKS_DIR)
        time.sleep(2)

    def alive(self):
        return self.proc is not None and self.proc.poll() is None

    def stop(self):
        if self.proc is not None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
        # Under the namespace these are sudo processes: make sure the
        # server itself is gone. Only this namespace's: process IDs are not
        # per network namespace, and a run in another one (PQTLS_NS) has
        # servers of the same path.
        pattern = self.cmd[1 if self.stack == "aioquic" else 0]
        pids = subprocess.run(
            ["sudo", "-n", "ip", "netns", "pids", self.net.SRV],
            capture_output=True, text=True).stdout.split()
        for pid in pids:
            try:
                with open(f"/proc/{pid}/cmdline", "rb") as f:
                    cmdline = f.read().replace(b"\0", b" ").decode()
            except OSError:
                continue
            if pattern in cmdline:
                subprocess.run(["sudo", "-n", "kill", "-KILL", pid],
                               check=False, stdout=subprocess.DEVNULL,
                               stderr=subprocess.DEVNULL)
        self.proc = None


def client(net, port, fill, order, mute_ms):
    cmd = net.client_prefix() + [
        str(HERE / "harness" / "target" / "release" / "pq-client"),
        "--connect", f"{net.server_ip}:{port}",
        "--ca", str(CERTS / "root.pem"),
        "--groups", GROUPS, "--key-shares", GROUPS,
        "--sigalgs", SIGALGS, "--alpn", ALPN,
        "--idle-timeout", "10000", "--payload", "1200",
    ]
    if mute_ms:
        cmd += ["--mute", str(mute_ms)]
    else:
        cmd += ["--deadline", "5000"]
    if fill:
        cmd += ["--pad", str(2 + FILL), "--pad-with", fill.split("-")[0],
                "--order", order, "--fill-type",
                "0rtt" if fill.endswith("-0rtt") else "handshake"]
    cmd += [f"https://localhost:{port}/1KB.bin"]
    proc = subprocess.run(cmd, stdout=subprocess.DEVNULL,
                          stderr=subprocess.PIPE, text=True,
                          timeout=(mute_ms or 5000) / 1000 + 30)
    timing, types, last_ms = None, [], 0.0
    for line in proc.stderr.splitlines():
        if line.startswith("TIMING "):
            timing = json.loads(line[len("TIMING "):])
        elif line.startswith("MUTE "):
            parts = line.split()
            last_ms = float(parts[1])
            types.append(parts[-1])
    return timing, types, last_ms, proc.stderr


def stack_version(stack):
    src = STACKS_DIR / "src" / stack
    if stack == "aioquic":
        return "1.9.3 (PyPI)"
    if stack == "quiche":
        # The quiche/ tree this repository builds, unmodified upstream.
        tree = run.git("rev-parse", "--short", "HEAD:quiche")
        return f"tree {tree}"
    if stack == "ngtcp2":
        src = HERE / "work" / "ngtcp2" / "src" / "ngtcp2"
    if not src.exists():
        return ""
    tag = subprocess.run(["git", "-C", src, "describe", "--tags", "--always"],
                         capture_output=True, text=True).stdout.strip()
    return tag


FIELDS = ["network", "stack", "version", "fill", "order", "rep", "sent_datagrams",
          "sent_udp_bytes", "recv_datagrams", "recv_udp_bytes", "last_ms",
          "types", "server_alive", "error"]


def main():
    p = argparse.ArgumentParser(description=__doc__,
                                formatter_class=argparse.RawTextHelpFormatter)
    p.add_argument("--stacks", default=",".join(STACKS))
    p.add_argument("--reps", type=int, default=5)
    p.add_argument("--mute-ms", type=int, default=5000)
    p.add_argument("--networks", default="lan,broadband")
    p.add_argument("--out", default=str(HERE / "results" /
                                        "interop-credit.csv"))
    p.add_argument("--seed", type=int, default=1)
    args = p.parse_args()
    rng = random.Random(args.seed)
    stacks = args.stacks.split(",")

    net = run.Netns()
    net.setup()
    gen_certs(net.server_ip)
    WWW.mkdir(parents=True, exist_ok=True)
    (WWW / "1KB.bin").write_bytes(os.urandom(1000))
    log_dir = HERE / "results" / "interop-credit-logs"
    log_dir.mkdir(parents=True, exist_ok=True)

    out = pathlib.Path(args.out)
    new = not out.exists()
    with open(out, "a", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=FIELDS)
        if new:
            writer.writeheader()
        for network in args.networks.split(","):
            rtt, down, up = run.NETWORKS[network]
            net.shape(rtt, down, up, [])
            for i, stack in enumerate(stacks):
                run_stack(net, network, stack, 4433 + i, args, rng, writer,
                          f, log_dir)
                summarize(out, [stack], network)
    net.teardown()


def run_stack(net, network, stack, port, args, rng, writer, f, log_dir):
    server = Server(net, stack, port, log_dir)
    server.start()
    version = stack_version(stack)
    timing, _, _, err = client(net, port, None, None, 0)
    ok = bool(timing and timing["established"])
    print(f"{network} {stack} {version}: handshake "
          f"{'established' if ok else 'NOT established'}"
          f"{'' if ok else ': ' + ' | '.join(err.splitlines()[-2:])[:300]}",
          flush=True)
    for rep in range(args.reps):
        order = CONFIGS[:]
        rng.shuffle(order)
        for fill, fill_order in order:
            restarted = False
            if not server.alive():
                server.stop()
                server.start()
                restarted = True
            timing, types, last_ms, err = client(
                net, port, fill, fill_order, args.mute_ms)
            row = {"network": network, "stack": stack, "version": version,
                   "fill": fill or "none", "order": fill_order or "",
                   "rep": rep, "last_ms": last_ms, "types": " ".join(types),
                   "server_alive": server.alive(), "error": ""}
            if restarted:
                row["error"] = "server had exited; restarted before this run"
            if timing is None:
                row["error"] = " | ".join(err.splitlines()[-2:])
            else:
                for k in ("sent_datagrams", "sent_udp_bytes",
                          "recv_datagrams", "recv_udp_bytes"):
                    row[k] = timing[k]
            writer.writerow(row)
            f.flush()
    server.stop()


def summarize(path, stacks=None, network=None):
    rows = [r for r in csv.DictReader(open(path))
            if network is None or r["network"] == network]
    for stack in stacks or sorted({r["stack"] for r in rows}):
        cells = {}
        for r in rows:
            if r["stack"] == stack and not r["error"]:
                cells.setdefault((r["fill"], r["order"]), []).append(r)
        base = cells.get(("none", ""))
        if not base:
            print(f"  {stack}: no baseline")
            continue
        b = statistics.median(int(r["recv_udp_bytes"]) for r in base)
        sent = statistics.median(int(r["sent_udp_bytes"]) for r in base)
        print(f"  {stack}: ClientHello alone: {b:.0f} bytes back "
              f"({b / sent:.2f} x {sent:.0f})")
        for (fill, order), rs in sorted(cells.items()):
            if fill == "none":
                continue
            m = statistics.median(int(r["recv_udp_bytes"]) for r in rs)
            credit = (m - b) / (3 * 1200 * FILL)
            print(f"    {fill:6} {order:10} {m:7.0f} bytes, "
                  f"fill credited x{credit:.2f} ({len(rs)} runs)")


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "summary":
        summarize(sys.argv[2] if len(sys.argv) > 2 else
                  HERE / "results" / "interop-credit.csv")
    else:
        main()
