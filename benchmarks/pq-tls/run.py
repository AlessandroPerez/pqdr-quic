#!/usr/bin/env python3
"""Post-quantum TLS over QUIC: TTFB and TTLB benchmark.

Measures, with unmodified upstream quiche (see harness/):

- "suites": time to first byte (TTFB) and time to last byte (TTLB) of
  HTTP/3 requests with classical and post-quantum TLS 1.3 key exchanges and
  signatures at matching security levels, over network paths taken from web
  performance practice (see LITERATURE.md);
- "baselines": the same for the common classical certificates (Ed25519,
  ECDSA P-256, RSA-2048, RSA-3072) against ML-DSA-44;
- "loss": the same under random (Bernoulli) and bursty (Gilbert-Elliott)
  packet loss;
- "knobs": whether the extra round trips of post-quantum handshakes come
  from QUIC's transport limits, by relaxing them one at a time and all but
  one at a time: the anti-amplification limit, the initial congestion
  window, the UDP payload size, the initial RTT and pacing;
- "loss-irtt": the initial RTT and pacing on a lossy path, where probe
  timeouts come into play.

The client and the server run in two network namespaces joined by a veth pair
(MTU 1500); `tc netem` on each end sets the delay, bandwidth and loss of each
direction. This needs root through `sudo -n`. With --loopback, both run on
127.0.0.1 without any shaping instead.

Every run is a new client process making a full handshake (no resumption,
no 0-RTT) and one GET request. Results go to one CSV file per experiment,
one row per run; see analyze.py.
"""

import argparse
import csv
import datetime
import json
import os
import pathlib
import platform
import random
import shlex
import subprocess
import sys
import time

HERE = pathlib.Path(__file__).resolve().parent
REPO = HERE.parent.parent

# Certificate chain (see gen_certs.sh) -> TLS 1.3 signature scheme.
SIGALGS = {
    "ed25519": "ed25519",
    "ecdsa-p256": "ecdsa_secp256r1_sha256",
    "ecdsa-p384": "ecdsa_secp384r1_sha384",
    "ecdsa-p521": "ecdsa_secp521r1_sha512",
    "rsa-2048": "rsa_pss_rsae_sha256",
    "rsa-3072": "rsa_pss_rsae_sha256",
    "mldsa44": "mldsa44",
    "mldsa65": "mldsa65",
    "mldsa87": "mldsa87",
}

# Suite -> (NIST security level, key exchange group, certificate chain).
#
# Levels: X25519, Ed25519, ECDSA P-256 and RSA-3072 are about 128-bit
# (level 1), P-384 192-bit (level 3), P-521 256-bit (level 5). ML-DSA-44,
# -65 and -87 are levels 2, 3 and 5. BoringSSL's only ML-KEM groups are the
# hybrid X25519MLKEM768 (ML-KEM-768: level 3) and MLKEM1024 (level 5), so
# level 1 uses the hybrid too.
SUITES = {
    "L1-classical": (1, "X25519", "ed25519"),
    "L1-classical-ecdsa": (1, "X25519", "ecdsa-p256"),
    "L1-classical-rsa": (1, "X25519", "rsa-3072"),
    # RSA-2048 (about 112-bit) is below level 1, but common on the web.
    "L1-classical-rsa2048": (1, "X25519", "rsa-2048"),
    "L1-pq-kex": (1, "X25519MLKEM768", "ed25519"),
    "L1-pq-sig": (1, "X25519", "mldsa44"),
    "L1-pq": (1, "X25519MLKEM768", "mldsa44"),
    "L3-classical": (3, "P-384", "ecdsa-p384"),
    "L3-pq-kex": (3, "X25519MLKEM768", "ecdsa-p384"),
    "L3-pq": (3, "X25519MLKEM768", "mldsa65"),
    "L5-classical": (5, "P-521", "ecdsa-p521"),
    "L5-pq-kex": (5, "MLKEM1024", "ecdsa-p521"),
    "L5-pq": (5, "MLKEM1024", "mldsa87"),
}

# A run that takes longer than this is recorded as failed (the slowest
# successful runs, 35 KB on slow4g with 10% loss, take a few seconds).
CLIENT_DEADLINE_MS = 60_000

# The server accepts every group; the client offers only the suite's.
SERVER_GROUPS = "X25519MLKEM768:MLKEM1024:X25519:P-256:P-384:P-521"

# Network path -> (RTT ms, downlink kbit/s, uplink kbit/s); None means no
# bandwidth limit. Sources in LITERATURE.md.
NETWORKS = {
    # No delay: the cost of the cryptography alone.
    "lan": (0, None, None),
    # WebPageTest "Cable" (28 ms); FCC MBA cable 12-24 ms; Paquin et al.
    # 31 ms. The bandwidth is our choice.
    "broadband": (30, 100_000, 20_000),
    # WebPageTest "LTE"; median LTE RTT 70 ms (Huang et al., SIGCOMM 2013).
    "lte": (70, 12_000, 12_000),
    # Lighthouse's default and Chrome DevTools "Slow 4G" (WebPageTest
    # "3G Fast"): "roughly the 75th percentile of 4G connections".
    "slow4g": (150, 1_600, 750),
    # WebPageTest "3G".
    "3g": (300, 1_600, 768),
    # Paquin et al. 195.7 ms; Kampanakis & Childs-Klein 200 ms.
    "longhaul": (200, 100_000, 100_000),
    # Knob experiments: delay only, so that time comes from round trips.
    "wan-50ms": (50, None, None),
    # Used with --loopback.
    "loopback": (0, None, None),
}


def gilbert(mean_pct, burst=3):
    """netem arguments for bursty loss: a Gilbert model in which the bad
    state loses every packet and the good state none, with `mean_pct`
    loss overall and bursts of `burst` packets on average."""
    r = 1 / burst
    m = mean_pct / 100
    p = r * m / (1 - m)
    return ["loss", "gemodel", f"{p * 100:.4f}%", f"{r * 100:.4f}%", "100%",
            "0%"]


# Loss model -> (mean loss %, netem arguments), each direction independently.
# Main sweep 0-5% (most connections see under 1%; Google measured 2.5%
# retransmissions on average), 10% as a stress case, and bursty loss at the
# same means (netem's older correlated-loss option is known to be flawed).
# The burst length of 3 packets is our choice.
LOSS_MODELS = {
    "none": (0, []),
    "bern1": (1, ["loss", "1%"]),
    "bern3": (3, ["loss", "3%"]),
    "bern5": (5, ["loss", "5%"]),
    "bern10": (10, ["loss", "10%"]),
    "ge1": (1, gilbert(1)),
    "ge3": (3, gilbert(3)),
}

# quiche's defaults (those of its examples for the payload size); quiche
# paces by default. "pad": the datagrams the client pads its first flight to
# (0: none). "retry": whether the server validates new clients with a Retry.
DEFAULT_KNOBS = {"amp": 3, "cwnd": 10, "payload": 1350, "irtt": 333,
                 "pacing": "on", "pad": 0, "retry": "off"}

KNOBS = ["amp", "cwnd", "payload", "irtt", "pacing"]

# Client padding for "pad": "auto": the datagrams a first flight needs so
# that the given amplification factor covers the server's flight over the
# WebPKI chain of the signature algorithm the client offers (measured:
# ML-DSA-44 18.5 KB, -65 24.6 KB, -87 33.5 KB; the classical ones at most
# 2.8 KB, which the ClientHello alone covers), plus MARGIN datagrams. A
# client knows which algorithms it offers, though not the server's exact
# chain.
WEBPKI_FLIGHT_BYTES = {"mldsa44": 18_544, "mldsa65": 24_634,
                       "mldsa87": 33_461}
PAD_MARGIN = 0


def auto_pad(cert, amp):
    flight = WEBPKI_FLIGHT_BYTES.get(cert, 0)
    return -(-flight // (amp * 1200)) + PAD_MARGIN if flight else 0


# Transport strategies for the WebPKI experiments (README, "Transport
# strategies"); the rest stays at quiche's defaults. Measured at 50 ms
# without loss, ML-DSA-87's WebPKI flight (33.5 KB) needs an amplification
# factor of 14 behind a two-datagram ClientHello and an initial window of 26
# packets.
STRATEGIES = {
    # RFC 9000's 3x amplification limit (a MUST) and RFC 9002's initial
    # window of 10 packets (a SHOULD): quiche's defaults.
    "strict": {},
    # Both limits fitted to the largest flight, with some margin; 30 packets
    # is also Cloudflare's initial window (LITERATURE.md).
    "lax": {"amp": 20, "cwnd": 30},
    # The client pads its first flight, so a smaller factor is enough: a
    # balance between the two levers (amplification 3 -> 6). It pads only
    # as much as the signature algorithm it offers needs (auto_pad): 3, 4
    # and 5 datagrams for ML-DSA-44, -65 and -87, none for classical
    # signatures. Padding costs latency on slow uplinks and extra margin
    # did not help under loss (README, "Transport strategies").
    "padded": {"amp": 6, "cwnd": 30, "pad": "auto"},
    # The client's address is already validated, as with a NEW_TOKEN token
    # from an earlier connection (RFC 9000, section 8.1.3), so the server has
    # no amplification limit from the first packet; RFC 9002's window. quiche
    # does not implement NEW_TOKEN, so the server emulates it by lifting the
    # limit (a factor no flight reaches); the token's few dozen bytes would
    # ride in the client's padded Initial.
    "token": {"amp": 1000},
    # A first contact validated with a stateless Retry (RFC 9000, section
    # 8.1.2), which quiche supports: one more round trip, then no
    # amplification limit; the same window as lax and padded.
    "retry": {"cwnd": 30, "retry": "on"},
}


def knob_profiles(rtt_ms):
    """Transport settings for the knob experiments.

    "relax-X" relaxes limit X alone: if that removes the extra round trips,
    X was the only limit in the way. "only-X" relaxes every limit except X:
    if the extra round trips come back, X alone is enough to cause them.
    """
    relaxed = {
        "amp": 1000,
        "cwnd": 1000,
        # The largest UDP payload in a 1500-byte IPv4 MTU.
        "payload": 1472,
        # The initial RTT estimate matching the path.
        "irtt": max(1, round(rtt_ms)),
        # Send the flight at once.
        "pacing": "off",
    }

    profiles = {"default": {}}
    for knob in KNOBS:
        profiles[f"relax-{knob}"] = {knob: relaxed[knob]}
    profiles["all-relaxed"] = dict(relaxed)
    for knob in KNOBS:
        profiles[f"only-{knob}"] = {
            k: v for k, v in relaxed.items() if k != knob
        }
    # The smallest payload QUIC allows, and Chromium's initial RTT.
    profiles["payload-1200"] = {"payload": 1200}
    profiles["irtt-100"] = {"irtt": 100}
    # Both limits behind the extra round trips, and nothing else.
    profiles["relax-amp-cwnd"] = {"amp": relaxed["amp"],
                                  "cwnd": relaxed["cwnd"]}
    profiles.update(STRATEGIES)
    return profiles


# Certificate chains (gen_certs.sh's CHAIN) -> directory in the work dir.
# "bare": the minimum a valid chain needs. "webpki": shaped like a public
# CA's, with two embedded SCTs (5 signatures and 2 public keys per
# handshake).
CHAINS = {"bare": "certs", "webpki": "certs-webpki"}

# Response sizes (bytes). Sources in LITERATURE.md: a small response; the
# median image and median non-resumed QUIC connection (about 8 kB); the
# median HTML document (33-35 KB); 100 KB and 1 MB as in Paquin et al.; the
# median desktop page (2.4 MB).
SIZES = {
    "1KB": 1_000,
    "8KB": 8_000,
    "35KB": 35_000,
    "100KB": 100_000,
    "1MB": 1_000_000,
    "2.4MB": 2_400_000,
}

# Per level: classical, PQ key exchange with a classical signature, and
# full PQ.
GRID_SUITES = ["L1-classical", "L1-pq-kex", "L1-pq",
               "L3-classical", "L3-pq-kex", "L3-pq",
               "L5-classical", "L5-pq-kex", "L5-pq"]

CORE_SUITES = ["L1-classical", "L1-pq-kex", "L1-pq-sig", "L1-pq",
               "L3-classical", "L3-pq", "L5-classical", "L5-pq"]

# Experiment -> suites, network paths, loss models, {size: runs}, knobs, and
# optionally the certificate chain (default "bare") and the client's deadline
# in ms (default CLIENT_DEADLINE_MS).
EXPERIMENTS = {
    "knobs": {
        "suites": ["L1-classical", "L1-pq-kex", "L1-pq", "L3-pq", "L5-pq"],
        "networks": ["wan-50ms"],
        "loss": ["none"],
        "sizes": {"1KB": 200},
        "knobs": [k for k in knob_profiles(50)
                  if k not in ("relax-amp-cwnd", *STRATEGIES)],
    },
    "suites": {
        "suites": CORE_SUITES,
        "networks": ["lan", "broadband", "lte", "slow4g", "longhaul"],
        "loss": ["none"],
        "sizes": {"1KB": 1000, "8KB": 1000, "35KB": 1000, "100KB": 200,
                  "1MB": 200},
        "knobs": ["default"],
    },
    "baselines": {
        "suites": ["L1-classical", "L1-classical-ecdsa",
                   "L1-classical-rsa2048", "L1-classical-rsa", "L1-pq"],
        "networks": ["broadband", "lte"],
        "loss": ["none"],
        "sizes": {"1KB": 300, "35KB": 300},
        "knobs": ["default"],
    },
    "loss": {
        "suites": ["L1-classical", "L1-pq-kex", "L1-pq", "L3-pq"],
        "networks": ["broadband", "lte", "slow4g"],
        "loss": ["bern1", "bern3", "bern5", "bern10", "ge1", "ge3"],
        "sizes": {"35KB": 500},
        "knobs": ["default"],
    },
    "loss-irtt": {
        "suites": ["L1-classical", "L1-pq-kex", "L3-pq"],
        "networks": ["wan-50ms"],
        "loss": ["bern5"],
        "sizes": {"1KB": 1000},
        "knobs": ["default", "relax-irtt", "irtt-100", "relax-pacing",
                  "all-relaxed", "only-irtt", "only-pacing"],
    },
    # WebPKI-shaped chains, each configuration with the three transport
    # strategies, interleaved in the same rounds.
    "webpki": {
        "suites": GRID_SUITES,
        "networks": ["lan", "broadband", "lte", "slow4g", "longhaul"],
        "loss": ["none"],
        "sizes": {"1KB": 1000, "8KB": 1000, "35KB": 1000, "100KB": 200,
                  "1MB": 200},
        "knobs": list(STRATEGIES),
        "chain": "webpki",
    },
    "webpki-baselines": {
        "suites": ["L1-classical", "L1-classical-ecdsa",
                   "L1-classical-rsa2048", "L1-classical-rsa", "L1-pq"],
        "networks": ["broadband", "lte"],
        "loss": ["none"],
        "sizes": {"1KB": 300, "35KB": 300},
        "knobs": list(STRATEGIES),
        "chain": "webpki",
    },
    "webpki-loss": {
        "suites": ["L1-classical", "L1-pq-kex", "L1-pq", "L5-pq"],
        "networks": ["broadband", "lte", "slow4g"],
        "loss": ["bern1", "bern3", "bern5", "bern10", "ge1", "ge3"],
        "sizes": {"35KB": 500},
        "knobs": list(STRATEGIES),
        "chain": "webpki",
    },
    # Handshakes that never complete under loss (see README): which of the
    # two limits, the amplification limit or the initial congestion window,
    # they depend on. A stalled client sends a probe every ~2 RTTs until
    # its deadline, so 20 s tells stalls from slow handshakes (which have
    # few, backed-off probes) and keeps the experiment short.
    "stall": {
        "suites": ["L1-pq", "L3-pq", "L5-pq"],
        "networks": ["wan-50ms"],
        "loss": ["bern5", "bern10"],
        "sizes": {"1KB": 2000},
        "knobs": ["default", "relax-amp", "relax-cwnd", "relax-amp-cwnd"],
        "deadline_ms": 20_000,
    },
}

TIMING_FIELDS = [
    "established",
    "handshake_ms",
    "ttfb_ms",
    "first_body_ms",
    "ttlb_ms",
    "body_bytes",
    "group",
    "sigalg",
    "cert_chain_bytes",
    "sent_packets",
    "recv_packets",
    "lost_packets",
    "sent_datagrams",
    "sent_udp_bytes",
    "recv_datagrams",
    "recv_udp_bytes",
    "rtt_ms",
    "min_rtt_ms",
    "pto_count",
    "hs_sent_packets",
    "hs_recv_packets",
    "hs_sent_datagrams",
    "hs_sent_udp_bytes",
    "hs_recv_datagrams",
    "hs_recv_udp_bytes",
    "hs_pto_count",
    "deadline_exceeded",
    "closed",
    "local_error",
    "peer_error",
]

CSV_FIELDS = [
    "experiment",
    "network",
    "path_rtt_ms",
    "down_kbit",
    "up_kbit",
    "loss_model",
    "loss_pct",
    "suite",
    "level",
    "kex",
    "cert",
    "chain",
    "knobs",
    "amp",
    "cwnd",
    "payload",
    "irtt",
    "pacing",
    "pad",
    "retry",
    "size",
    "size_bytes",
    "rep",
    "ok",
    "error",
] + TIMING_FIELDS


def sudo(*args, check=True):
    return subprocess.run(
        ["sudo", "-n", *map(str, args)],
        check=check,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        text=True,
    )


class Netns:
    """Client and server namespaces joined by a veth pair, shaped by netem."""

    SRV, CLI = "pqtls-srv", "pqtls-cli"
    SRV_IF, CLI_IF = "pqtls-s", "pqtls-c"
    SRV_IP, CLI_IP = "10.99.0.1", "10.99.0.2"

    def __init__(self):
        self.uid, self.gid = os.getuid(), os.getgid()

    def setup(self):
        self.teardown()

        sudo("ip", "netns", "add", self.SRV)
        sudo("ip", "netns", "add", self.CLI)
        sudo("ip", "link", "add", self.SRV_IF, "type", "veth",
             "peer", "name", self.CLI_IF)
        sudo("ip", "link", "set", self.SRV_IF, "netns", self.SRV)
        sudo("ip", "link", "set", self.CLI_IF, "netns", self.CLI)

        for ns, dev, ip in ((self.SRV, self.SRV_IF, self.SRV_IP),
                            (self.CLI, self.CLI_IF, self.CLI_IP)):
            sudo("ip", "-n", ns, "addr", "add", f"{ip}/24", "dev", dev)
            sudo("ip", "-n", ns, "link", "set", dev, "mtu", "1500", "up")
            sudo("ip", "-n", ns, "link", "set", "lo", "up")

        # Static neighbor entries: otherwise the first packet to a new
        # address waits for ARP, which crosses the delayed link too.
        srv_mac = self.mac(self.SRV, self.SRV_IF)
        cli_mac = self.mac(self.CLI, self.CLI_IF)
        sudo("ip", "-n", self.SRV, "neigh", "replace", self.CLI_IP, "lladdr",
             cli_mac, "dev", self.SRV_IF, "nud", "permanent")
        sudo("ip", "-n", self.CLI, "neigh", "replace", self.SRV_IP, "lladdr",
             srv_mac, "dev", self.CLI_IF, "nud", "permanent")

    @staticmethod
    def mac(ns, dev):
        out = subprocess.run(
            ["sudo", "-n", "ip", "-n", ns, "-j", "link", "show", "dev", dev],
            check=True, capture_output=True, text=True).stdout
        return json.loads(out)[0]["address"]

    def shape(self, rtt_ms, down_kbit, up_kbit, loss_args):
        # Each direction is delayed, rate-limited and subject to loss once,
        # on its sending end. The queue holds well over a bandwidth-delay
        # product (netem's default is 1000 packets).
        for ns, dev, rate in ((self.SRV, self.SRV_IF, down_kbit),
                              (self.CLI, self.CLI_IF, up_kbit)):
            # Re-create the qdisc: changing it in place keeps settings the
            # new command leaves out, such as a previous path's rate.
            sudo("ip", "netns", "exec", ns, "tc", "qdisc", "del", "dev", dev,
                 "root", check=False)
            cmd = ["ip", "netns", "exec", ns, "tc", "qdisc", "add", "dev",
                   dev, "root", "netem", "delay", f"{rtt_ms / 2}ms",
                   "limit", "100000"]
            if rate:
                cmd += ["rate", f"{rate}kbit"]
            sudo(*cmd, *loss_args)

    def teardown(self):
        for ns in (self.SRV, self.CLI):
            sudo("ip", "netns", "del", ns, check=False)

    def prefix(self, ns):
        return ["sudo", "-n", "ip", "netns", "exec", ns, "setpriv",
                f"--reuid={self.uid}", f"--regid={self.gid}",
                "--clear-groups", "--"]

    def server_prefix(self):
        return self.prefix(self.SRV)

    def client_prefix(self):
        return self.prefix(self.CLI)

    server_ip = SRV_IP


class Loopback:
    """No namespaces and no shaping: everything on 127.0.0.1."""

    server_ip = "127.0.0.1"

    def setup(self):
        pass

    def shape(self, *_):
        pass

    def teardown(self):
        pass

    def server_prefix(self):
        return []

    def client_prefix(self):
        return []


def knob_args(knobs):
    return [
        "--amp", str(knobs["amp"]),
        "--cwnd", str(knobs["cwnd"]),
        "--payload", str(knobs["payload"]),
        "--irtt", str(knobs["irtt"]),
        "--pacing", knobs["pacing"],
        "--pad", str(knobs["pad"]),
        "--retry", knobs["retry"],
    ]


class Bench:
    def __init__(self, args):
        self.args = args
        self.bin = pathlib.Path(args.bin_dir)
        self.work = pathlib.Path(args.work_dir)
        self.chain = "bare"
        self.certs = self.work / CHAINS[self.chain]
        self.www = pathlib.Path(args.work_dir) / "www"
        self.net = Loopback() if args.loopback else Netns()
        self.servers = []
        self.rng = random.Random(args.seed)
        self.deadline_ms = CLIENT_DEADLINE_MS

    def prepare(self, suites, chains):
        for name in ("pq-server", "pq-client"):
            if not (self.bin / name).exists():
                sys.exit(f"{self.bin / name} not found: build the harness "
                         "with `cargo build --release` in harness/")

        needed = sorted({SUITES[s][2] for s in suites})
        for chain in sorted(chains):
            certs = self.work / CHAINS[chain]
            missing = [a for a in needed
                       if not (certs / a / "chain.pem").exists()]
            if missing:
                subprocess.run(
                    [str(HERE / "gen_certs.sh"), str(certs)],
                    env={**os.environ, "ALGS": " ".join(missing),
                         "CHAIN": chain},
                    check=True,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )

        self.www.mkdir(parents=True, exist_ok=True)
        for name, size in SIZES.items():
            path = self.www / f"{name}.bin"
            if not path.exists() or path.stat().st_size != size:
                path.write_bytes(os.urandom(size))

    def start_server(self, port, suite, knobs):
        cert = SUITES[suite][2]
        cmd = self.net.server_prefix() + [
            str(self.bin / "pq-server"),
            "--listen", f"{self.net.server_ip}:{port}",
            "--chain", str(self.certs / cert / "chain.pem"),
            "--key", str(self.certs / cert / "leaf.key"),
            "--root", str(self.www),
            "--groups", SERVER_GROUPS,
            "--sigalgs", SIGALGS[cert],
            "--idle-timeout", "30000",
        ] + knob_args(knobs)

        proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL)
        self.servers.append(proc)
        return proc

    def stop_servers(self):
        # Under the namespaces, these are sudo processes, which pass the
        # signal on to the server.
        for proc in self.servers:
            proc.terminate()
        for proc in self.servers:
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
        if self.servers and not self.args.loopback:
            subprocess.run(["sudo", "-n", "pkill", "-KILL", "-f",
                            f"pq-server --listen {self.net.server_ip}:"],
                           check=False)
        self.servers = []

    def run_client(self, port, suite, knobs, size):
        _, kex, cert = SUITES[suite]
        cmd = self.net.client_prefix() + [
            str(self.bin / "pq-client"),
            "--connect", f"{self.net.server_ip}:{port}",
            "--ca", str(self.certs / cert / "root.pem"),
            "--groups", kex,
            "--sigalgs", SIGALGS[cert],
            "--idle-timeout", "10000",
            # The client gives up by itself, and reports how far it got.
            "--deadline", str(self.deadline_ms),
        ] + knob_args(knobs) + [f"https://localhost:{port}/{size}.bin"]

        try:
            proc = subprocess.run(cmd, stdout=subprocess.DEVNULL,
                                  stderr=subprocess.PIPE, text=True,
                                  timeout=self.deadline_ms / 1000 + 30)
        except subprocess.TimeoutExpired:
            subprocess.run(["sudo", "-n", "pkill", "-KILL", "-f",
                            f"pq-client --connect {self.net.server_ip}:{port}"],
                           check=False)
            return None, "client hung past its deadline"

        for line in proc.stderr.splitlines():
            if line.startswith("TIMING "):
                timing = json.loads(line[len("TIMING "):])
                break
        else:
            tail = " | ".join(proc.stderr.strip().splitlines()[-3:])
            return None, f"no timing (exit {proc.returncode}): {tail}"

        if timing.get("deadline_exceeded"):
            return timing, (
                "deadline exceeded: "
                f"established={timing['established']}, "
                f"body={timing['body_bytes']}, closed={timing['closed']}, "
                f"ptos={timing['pto_count']}, lost={timing['lost_packets']}")
        if not timing["established"] or timing["ttlb_ms"] is None:
            return timing, (f"incomplete (exit {proc.returncode}): "
                            f"closed={timing.get('closed')}, "
                            f"local error {timing.get('local_error')}, "
                            f"peer error {timing.get('peer_error')}")
        if timing["body_bytes"] != SIZES[size]:
            return timing, (f"received {timing['body_bytes']} bytes, "
                            f"not {SIZES[size]}")
        if timing["group"] != kex:
            return timing, f"negotiated group {timing['group']}, not {kex}"
        if timing["sigalg"] != SIGALGS[cert]:
            return timing, (f"negotiated signature {timing['sigalg']}, "
                            f"not {SIGALGS[cert]}")
        return timing, ""

    def run_phase(self, writer, experiment, network, loss_model, suites,
                  sizes, knob_names):
        """Runs every configuration on one network path with one loss model.

        `sizes` maps each response size to its number of runs. Each round
        runs the configurations due in it in a new random order; a size with
        fewer runs than the most is spread evenly over the rounds."""
        rtt, down, up = NETWORKS[network]
        loss_pct, loss_args = LOSS_MODELS[loss_model]
        self.net.shape(rtt, down, up, loss_args)

        profiles = knob_profiles(rtt)
        configs = []
        port = self.args.base_port
        for suite in suites:
            for name in knob_names:
                knobs = {**DEFAULT_KNOBS, **profiles[name]}
                if knobs["pad"] == "auto":
                    knobs["pad"] = auto_pad(SUITES[suite][2], knobs["amp"])
                self.start_server(port, suite, knobs)
                configs.append((port, suite, name, knobs))
                port += 1
        time.sleep(1.0)

        # One unrecorded request per server first, so that no measured run
        # pays for first-time costs (page cache, lazy initialization).
        for port, suite, _, knobs in configs:
            for _ in range(3):
                _, error = self.run_client(port, suite, knobs, "1KB")
                if not error:
                    break
            else:
                sys.exit(f"warm-up request to {suite} failed: {error}")

        rounds = max(sizes.values())
        total = len(configs) * sum(sizes.values())
        done = failed = 0
        start = time.monotonic()
        label = network + ("" if loss_model == "none" else f"/{loss_model}")

        for rep in range(rounds):
            due = [s for s, n in sizes.items()
                   if (rep * n) // rounds != ((rep + 1) * n) // rounds]
            trials = [(c, s) for c in configs for s in due]
            self.rng.shuffle(trials)

            for (port, suite, knob_name, knobs), size in trials:
                level, kex, cert = SUITES[suite]
                timing, error = self.run_client(port, suite, knobs, size)

                row = {
                    "experiment": experiment,
                    "network": network,
                    "path_rtt_ms": rtt,
                    "down_kbit": down or "",
                    "up_kbit": up or "",
                    "loss_model": loss_model,
                    "loss_pct": loss_pct,
                    "suite": suite,
                    "level": level,
                    "kex": kex,
                    "cert": cert,
                    "chain": self.chain,
                    "knobs": knob_name,
                    **knobs,
                    "size": size,
                    "size_bytes": SIZES[size],
                    "rep": rep,
                    "ok": int(not error),
                    "error": error,
                }
                for field in TIMING_FIELDS:
                    value = (timing or {}).get(field)
                    row[field] = "" if value is None else value
                writer.writerow(row)

                done += 1
                failed += bool(error)
                if done % 200 == 0 or done == total:
                    rate = done / (time.monotonic() - start)
                    print(f"  {experiment} {label}: {done}/{total} runs, "
                          f"{failed} failed, "
                          f"{(total - done) / rate / 60:.0f} min left",
                          flush=True)

        self.stop_servers()

    def plan(self):
        """(experiment, networks, loss models, suites, sizes, knobs,
        chain)."""
        plan = []
        for name in self.args.experiment:
            exp = EXPERIMENTS[name]
            networks = self.args.networks or exp["networks"]
            if self.args.loopback:
                networks = ["loopback"]

            sizes = dict(exp["sizes"])
            if self.args.sizes:
                default = max(sizes.values())
                sizes = {s: sizes.get(s, default) for s in self.args.sizes}
            if self.args.reps:
                sizes = {s: self.args.reps for s in sizes}
            sizes = {s: max(1, round(n * self.args.reps_scale))
                     for s, n in sizes.items()}

            plan.append((
                name,
                networks,
                self.args.loss or exp["loss"],
                self.args.suites or exp["suites"],
                sizes,
                self.args.knobs or exp["knobs"],
                self.args.chain or exp.get("chain", "bare"),
            ))
        return plan

    def run(self):
        plan = self.plan()
        self.prepare({s for p in plan for s in p[3]}, {p[6] for p in plan})

        out_dir = pathlib.Path(self.args.out_dir)
        out_dir.mkdir(parents=True, exist_ok=True)

        for name, networks, losses, suites, sizes, knobs, chain in plan:
            runs = (len(networks) * len(losses) * len(suites) * len(knobs) *
                    sum(sizes.values()))
            print(f"{name}: {runs} runs ({chain} chains)", flush=True)

        self.net.setup()
        try:
            for name, networks, losses, suites, sizes, knobs, chain in plan:
                out = out_dir / f"{name}.csv"
                self.chain = chain
                self.certs = self.work / CHAINS[chain]
                write_metadata(out.with_suffix(".json"), self.args, name)
                self.deadline_ms = EXPERIMENTS[name].get("deadline_ms",
                                                         CLIENT_DEADLINE_MS)

                with open(out, "w", newline="") as f:
                    writer = csv.DictWriter(f, fieldnames=CSV_FIELDS)
                    writer.writeheader()

                    for network in networks:
                        for loss_model in losses:
                            self.run_phase(writer, name, network, loss_model,
                                           suites, sizes, knobs)
                            f.flush()

                print(f"results: {out}", flush=True)
        finally:
            self.stop_servers()
            self.net.teardown()


def git(*args):
    try:
        return subprocess.run(["git", "-C", str(REPO), *args], check=True,
                              capture_output=True, text=True).stdout.strip()
    except (subprocess.CalledProcessError, FileNotFoundError):
        return ""


def locked_versions(lock, names):
    """Versions of the given crates in a Cargo.lock file."""
    versions, name = {}, None
    try:
        for line in open(lock):
            if line.startswith("name = "):
                name = line.split('"')[1]
            elif line.startswith("version = ") and name in names:
                versions[name] = line.split('"')[1]
    except OSError:
        pass
    return versions


def write_metadata(path, args, experiment):
    cpu = ""
    try:
        for line in open("/proc/cpuinfo"):
            if line.startswith("model name"):
                cpu = line.split(":", 1)[1].strip()
                break
    except OSError:
        pass

    meta = {
        "date": datetime.datetime.now().astimezone().isoformat(),
        "command": " ".join(map(shlex.quote, sys.argv)),
        "experiment": experiment,
        "design": EXPERIMENTS[experiment],
        "args": vars(args),
        "commit": git("rev-parse", "HEAD"),
        # The quiche sources, as a git tree: compare with upstream's.
        "quiche_tree": git("rev-parse", "HEAD:quiche"),
        "quiche_modified": bool(git("status", "--porcelain", "--",
                                    "quiche")),
        "harness_lock": locked_versions(HERE / "harness" / "Cargo.lock",
                                        ("quiche", "boring", "boring-sys")),
        "kernel": platform.release(),
        "cpu": cpu,
        "cpus": os.cpu_count(),
        "suites": SUITES,
        "networks": NETWORKS,
        "loss_models": LOSS_MODELS,
        "default_knobs": DEFAULT_KNOBS,
        "strategies": STRATEGIES,
        "webpki_flight_bytes": WEBPKI_FLIGHT_BYTES,
        "pad_margin": PAD_MARGIN,
    }
    path.write_text(json.dumps(meta, indent=2) + "\n")


def main():
    p = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    p.add_argument("experiment", nargs="+", choices=list(EXPERIMENTS),
                   help="which experiments to run, in this order")
    p.add_argument("--reps", type=int,
                   help="runs per configuration, for every size (default: "
                   "the experiment's, per size)")
    p.add_argument("--reps-scale", type=float, default=1.0,
                   help="multiply the runs per configuration, e.g. 0.01 for "
                   "a quick check")
    p.add_argument("--suites", nargs="+", choices=list(SUITES),
                   help="override the experiment's suites")
    p.add_argument("--networks", nargs="+", choices=list(NETWORKS),
                   help="override the experiment's network paths")
    p.add_argument("--loss", nargs="+", choices=list(LOSS_MODELS),
                   help="override the experiment's loss models")
    p.add_argument("--sizes", nargs="+", choices=list(SIZES),
                   help="override the experiment's response sizes")
    p.add_argument("--knobs", nargs="+", choices=list(knob_profiles(0)),
                   help="override the experiment's transport settings")
    p.add_argument("--chain", choices=list(CHAINS),
                   help="certificate chains (default: the experiment's)")
    p.add_argument("--loopback", action="store_true",
                   help="run on 127.0.0.1 without namespaces or shaping")
    p.add_argument("--out-dir", default=str(HERE / "results"),
                   help="where to write <experiment>.csv and .json "
                   "(default: results/)")
    p.add_argument("--work-dir", default=str(HERE / "work"),
                   help="certificates and served files (default: work/)")
    p.add_argument("--bin-dir",
                   default=str(HERE / "harness" / "target" / "release"))
    p.add_argument("--base-port", type=int, default=4500)
    p.add_argument("--seed", type=int, default=1)
    args = p.parse_args()

    Bench(args).run()


if __name__ == "__main__":
    main()
