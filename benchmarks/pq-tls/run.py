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
    # ML-DSA-44 leaf under an ML-DSA-65 intermediate and an ML-DSA-87 root.
    "mldsa44-mixed": "mldsa44",
    # Merkle Tree Certificate-sized: the leaf alone, with an inclusion proof
    # in place of the CA's signature and no SCTs (see gen_certs.sh).
    "mldsa44-mtc": "mldsa44",
    "mldsa65-mtc": "mldsa65",
    "mldsa87-mtc": "mldsa87",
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
    "L1-pq-mixed": (1, "X25519MLKEM768", "mldsa44-mixed"),
    "L1-pq-mtc": (1, "X25519MLKEM768", "mldsa44-mtc"),
    "L3-pq-mtc": (3, "X25519MLKEM768", "mldsa65-mtc"),
    "L5-pq-mtc": (5, "MLKEM1024", "mldsa87-mtc"),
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
    # A thin uplink on a short path: a ten-datagram first flight (12 KB)
    # takes 128 ms to cross it, more than two round trips, so the client's
    # Finished and request queue behind its own fill.
    "thinup": (50, 12_000, 750),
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
    # Burst-length sweep at 3% (ge3 has bursts of 3 packets).
    "ge3-b2": (3, gilbert(3, burst=2)),
    "ge3-b6": (3, gilbert(3, burst=6)),
    "ge3-b10": (3, gilbert(3, burst=10)),
    # Loss on the uplink only (client to server), the server's packets all
    # arriving: what the client's first flight loses, alone. The netem
    # arguments per direction.
    "bern10-up": (10, {"up": ["loss", "10%"], "down": []}),
    "bern5-up": (5, {"up": ["loss", "5%"], "down": []}),
    "bern1-up": (1, {"up": ["loss", "1%"], "down": []}),
}

# Bottleneck queue -> (kind, size in bandwidth-delay products of each
# direction). None: netem's own queue of 100,000 packets, deeper than any
# flight. The other queues sit after the delay, at the rate limit:
# "tail", a drop-tail queue (a second netem that only rate-limits, under the
# first); "fq_codel", fq_codel's AQM behind an htb shaper; "cake", CAKE with
# its own shaper (flow isolation on, as by default).
BOTTLENECKS = {
    "deep": None,
    "bdp1": ("tail", 1.0),
    "bdp05": ("tail", 0.5),
    # Drop-tail queues of a fixed number of packets, shorter than a
    # post-quantum handshake flight, whatever the path.
    "pkt8": ("pkts", 8),
    "pkt16": ("pkts", 16),
    "pkt32": ("pkts", 32),
    "fq_codel": ("fq_codel", None),
    "cake": ("cake", None),
}

# quiche's defaults (those of its examples for the payload size); quiche
# paces by default. "pad": the datagrams the client pads its first flight to
# (0: none). "retry": whether the server validates new clients with a Retry.
DEFAULT_KNOBS = {"amp": 3, "cwnd": 10, "payload": 1350, "irtt": 333,
                 "pacing": "on", "pad": 0, "retry": "off",
                 # Server: release response data as a window of this many
                 # packets in slow start would (0: quiche's window alone).
                 "app_cwnd": 0,
                 # What the padding is: undecryptable datagrams ("junk") or
                 # copies of the first flight's; each first-flight datagram
                 # sent at least min_copies times.
                 "pad_with": "junk", "min_copies": 1,
                 # Congestion control (quiche's name).
                 "cc": "cubic",
                 # RFC 8879 certificate compression, offered and used.
                 "compress": "none",
                 # "on": the server sends the leaf alone; the client has the
                 # intermediate (as with Firefox's preloaded intermediates).
                 "suppress": "off",
                 # "on": resume a session from an earlier connection (not
                 # recorded); "0rtt": and send the request as 0-RTT data.
                 "resume": "off",
                 # "all": the client offers, and sends key shares for, the
                 # suite's group and also KEY_SHARE_GROUPS' others (the
                 # suite's first, so the server still picks it).
                 "key_shares": "suite",
                 # The server's QUIC stack: the harness's pq-server
                 # (quiche) or "ngtcp2", ngtcp2's example server
                 # (NGTCP2_SERVER), unmodified, with OpenSSL. ngtcp2's
                 # server has no settings for the amplification factor (3)
                 # or the initial window (10 datagrams of 1,200 bytes), so
                 # "amp", "cwnd", "payload", "irtt" and "pacing" do not
                 # apply to it; "retry" and "cc" do, and the client's
                 # knobs ("pad", "pad_with", ...) are unchanged.
                 "server": "quiche",
                 # "fill-first": the client sends its padding before the
                 # first flight's own datagrams, as if each had overtaken
                 # the ClientHello on the path.
                 "order": "ch-first",
                 # "off": a quiche server that does not decode parity
                 # (its datagrams reach quiche as they arrive).
                 "decoder": "on",
                 # The long-header type of padding and parity datagrams:
                 # "handshake" or "0rtt".
                 "fill_type": "handshake"}

# ngtcp2's example server, built by work/ngtcp2/build.sh (README, "Another
# QUIC stack").
NGTCP2_SERVER = pathlib.Path(os.environ.get(
    "PQTLS_NGTCP2_SERVER",
    HERE / "work" / "ngtcp2" / "build" / "examples" / "osslserver"))

# The groups of "key_shares": "all": a share for each family a server might
# prefer, so that none needs a HelloRetryRequest (BoringSSL's
# SSL_set1_client_key_shares).
KEY_SHARE_GROUPS = ["X25519MLKEM768", "MLKEM1024", "X25519"]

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
    # By the signature algorithm the client offers: all it knows.
    flight = WEBPKI_FLIGHT_BYTES.get(SIGALGS[cert], 0)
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
    # Each of the two levers alone, to complete the grid: the window of
    # lax and padded at factor 3 without padding, and with a token.
    "iw30": {"cwnd": 30},
    "token-iw30": {"amp": 1000, "cwnd": 30},
    # A first contact validated with a stateless Retry (RFC 9000, section
    # 8.1.2), which quiche supports: one more round trip, then no
    # amplification limit; the same window as lax and padded.
    "retry": {"cwnd": 30, "retry": "on"},
}

# Variants of padded that keep RFC 9000's 3x limit, or make the padding
# useful: copies of the first flight's datagrams instead of undecryptable
# ones, which earn the same allowance and replace a lost original. The copy
# strategies send every first flight at least twice, classical ones
# included.
FIRST_FLIGHT = {
    "padded-3": {"cwnd": 30, "pad": "auto"},
    # The 30-packet window for the handshake flight alone: the server's
    # application releases the response as a 10-packet window in slow
    # start would (pq-server --app-window), since quiche has one initial
    # window for both.
    "padded-3-app10": {"cwnd": 30, "pad": "auto", "app_cwnd": 10},
    "renum-pads-10-iw30-app10": {"cwnd": 30, "pad": 10,
                                 "pad_with": "renumbered+padding",
                                 "app_cwnd": 10},
    "copies": {"amp": 6, "cwnd": 30, "pad": "auto", "pad_with": "copies",
               "min_copies": 2},
    "copies-3": {"cwnd": 30, "pad": "auto", "pad_with": "copies",
                 "min_copies": 2},
    # The first flight filled with key shares a server might want instead
    # (avoiding a HelloRetryRequest), then copies up to what the signature
    # needs, under the 3x limit.
    "keyshares-3": {"cwnd": 30, "pad": "auto", "pad_with": "copies",
                    "key_shares": "all"},
    # Padded to the server's own flight, as the server might announce it
    # (say, in a DNS HTTPS record): "pad": "hint" is measured once per
    # server before the runs (Bench.hint_pad), instead of auto_pad's table.
    "hinted-3": {"cwnd": 30, "pad": "hint"},
    # Parity datagrams of a systematic erasure code over the ClientHello's
    # datagrams (harness/src/parity.rs) instead of copies, as many as copies,
    # copies-3 and keyshares-3 send: the server rebuilds the ClientHello
    # from any H of the first flight's datagrams. The server decodes, as one
    # that announced it would: an emulated extension, the decoder sitting in
    # front of the unmodified quiche.
    "parity": {"amp": 6, "cwnd": 30, "pad": "auto", "pad_with": "parity",
               "min_copies": 2},
    "parity-3": {"cwnd": 30, "pad": "auto", "pad_with": "parity",
                 "min_copies": 2},
    "keyshares-parity-3": {"cwnd": 30, "pad": "auto", "pad_with": "parity",
                           "key_shares": "all"},
    # parity-3 with one and two datagrams more than the flight needs
    # ("spare"): a lost datagram then still leaves the server budget for its
    # whole flight.
    "parity-3-s1": {"cwnd": 30, "pad": "auto", "pad_with": "parity",
                    "min_copies": 2, "spare": 1},
    "parity-3-s2": {"cwnd": 30, "pad": "auto", "pad_with": "parity",
                    "min_copies": 2, "spare": 2},
    "parity-3-first": {"cwnd": 30, "pad": "auto", "pad_with": "parity",
                       "min_copies": 2, "order": "fill-first"},
    # copies-3 and parity-3 at RFC 9002's window of 10 packets (quiche's
    # default): what the fill achieves at a server that keeps its window.
    "copies-3-iw10": {"pad": "auto", "pad_with": "copies", "min_copies": 2},
    "parity-3-iw10": {"pad": "auto", "pad_with": "parity", "min_copies": 2},
    # The pessimistic fill: every first flight filled with copies to the
    # client's own initial window (RFC 9002, section 7.2: 10 datagrams of
    # 1,200 bytes), whatever the server, enough at factor 3 for any flight
    # up to 36 KB; at the server's default window (copies-10, a server and a
    # client within RFC 9000 and RFC 9002), and at a 30-packet window.
    "copies-10": {"pad": 10, "pad_with": "copies", "min_copies": 2},
    "copies-10-iw30": {"cwnd": 30, "pad": 10, "pad_with": "copies",
                       "min_copies": 2},
    # The same room filled with parity, for a server that decodes it: what
    # the erasure code costs against copies in time and CPU.
    "parity-10-iw30": {"cwnd": 30, "pad": 10, "pad_with": "parity",
                       "min_copies": 2},
    # The fill within RFC 9000 as well: the ClientHello's Initial packets
    # again, each under a packet number of its own ("renumbered"; copies
    # repeat packet numbers, which section 12.3 forbids a sender), to the
    # client's initial window at the server's default window and at 30
    # packets, and to the table at factor 3; and Initial packets that hold
    # a PING and PADDING ("pings"), the padding RFC 9000 itself describes.
    "renum-10": {"pad": 10, "pad_with": "renumbered"},
    "renum-10-iw30": {"cwnd": 30, "pad": 10, "pad_with": "renumbered"},
    "renum-3": {"cwnd": 30, "pad": "auto", "pad_with": "renumbered",
                "min_copies": 2},
    "keyshares-renum-3": {"cwnd": 30, "pad": "auto",
                          "pad_with": "renumbered", "key_shares": "all"},
    "pings-10": {"pad": 10, "pad_with": "pings"},
    "pings-10-iw30": {"cwnd": 30, "pad": 10, "pad_with": "pings"},
    # Initial packets of PADDING frames only: valid packets that are not
    # ack-eliciting, so that the server counts them and owes no
    # acknowledgement (renumbered copies and PINGs are each acknowledged,
    # by quiche in a padded datagram).
    "pads-10": {"pad": 10, "pad_with": "padding"},
    "pads-10-iw30": {"cwnd": 30, "pad": 10, "pad_with": "padding"},
    # Both: each ClientHello datagram once more as a renumbered copy, then
    # PADDING-only packets. One repetition against the loss of a ClientHello
    # datagram, and two packets for the server to acknowledge, not eight.
    "renum-pads-10": {"pad": 10, "pad_with": "renumbered+padding"},
    "renum-pads-10-iw30": {"cwnd": 30, "pad": 10,
                           "pad_with": "renumbered+padding"},
    # Five datagrams in all, what a server at RFC 9002's window can use, at
    # factor 3 and the default window: PADDING, one renumbered copy of each
    # ClientHello datagram that fits and then PADDING, and parity; with the
    # two-datagram ClientHello of one post-quantum key share, and with the
    # three-datagram one of KEY_SHARE_GROUPS, of which two copies fit.
    "pads-5": {"pad": 5, "pad_with": "padding"},
    "renum-pads-5": {"pad": 5, "pad_with": "renumbered+padding"},
    "parity0-5": {"pad": 5, "pad_with": "parity", "fill_type": "0rtt"},
    "keyshares-pads-5": {"pad": 5, "pad_with": "padding",
                         "key_shares": "all"},
    "keyshares-renum-pads-5": {"pad": 5, "pad_with": "renumbered+padding",
                               "key_shares": "all"},
    "keyshares-parity0-5": {"pad": 5, "pad_with": "parity",
                            "key_shares": "all", "fill_type": "0rtt"},
    # Parity with the 0-RTT long-header type, which more servers count than
    # the Handshake type (interop_credit.py): at a server that decodes, at
    # the default window and at 30 packets, and at one that does not.
    "parity0-10": {"pad": 10, "pad_with": "parity", "fill_type": "0rtt"},
    "parity0-10-iw30": {"cwnd": 30, "pad": 10, "pad_with": "parity",
                        "fill_type": "0rtt"},
    "parity0-3": {"cwnd": 30, "pad": "auto", "pad_with": "parity",
                  "min_copies": 2, "fill_type": "0rtt"},
    "keyshares-parity0-3": {"cwnd": 30, "pad": "auto", "pad_with": "parity",
                            "key_shares": "all", "fill_type": "0rtt"},
    "parity0-3-first": {"cwnd": 30, "pad": "auto", "pad_with": "parity",
                        "min_copies": 2, "fill_type": "0rtt",
                        "order": "fill-first"},
    "parity0-3-nodec": {"cwnd": 30, "pad": "auto", "pad_with": "parity",
                        "min_copies": 2, "fill_type": "0rtt",
                        "decoder": "off"},
    "parity0-3-nodec-first": {"cwnd": 30, "pad": "auto",
                              "pad_with": "parity", "min_copies": 2,
                              "fill_type": "0rtt", "decoder": "off",
                              "order": "fill-first"},
    "parity-3-nodec": {"cwnd": 30, "pad": "auto", "pad_with": "parity",
                       "min_copies": 2, "decoder": "off"},
    "parity-3-nodec-first": {"cwnd": 30, "pad": "auto", "pad_with": "parity",
                             "min_copies": 2, "decoder": "off",
                             "order": "fill-first"},
}

# The first-flight strategies again, over chains that the server shrinks.
for _strategy in ("padded-3", "hinted-3"):
    for _variant, _knobs in (("brotli", {"compress": "brotli"}),
                             ("suppress", {"suppress": "on"})):
        FIRST_FLIGHT[f"{_strategy}-{_variant}"] = {
            **FIRST_FLIGHT[_strategy], **_knobs}

# Settings that change what the server sends, or the congestion control,
# on top of strict (quiche's defaults) unless named otherwise.
VARIANTS = {
    "strict-brotli": {"compress": "brotli"},
    "strict-suppress": {"suppress": "on"},
    "strict-brotli-suppress": {"compress": "brotli", "suppress": "on"},
    "strict-resume": {"resume": "on"},
    "strict-0rtt": {"resume": "0rtt"},
    "strict-bbr2": {"cc": "bbr2_gcongestion"},
    "lax-bbr2": {"amp": 20, "cwnd": 30, "cc": "bbr2_gcongestion"},
    "padded-bbr2": {"amp": 6, "cwnd": 30, "pad": "auto",
                    "cc": "bbr2_gcongestion"},
    # The fill at a server that paces: quiche's BBRv2 sends a burst of ten
    # packets and paces the rest of its window from the initial RTT.
    "renum-pads-10-bbr2": {"pad": 10, "pad_with": "renumbered+padding",
                           "cc": "bbr2_gcongestion"},
    "renum-pads-10-iw30-bbr2": {"cwnd": 30, "pad": 10,
                                "pad_with": "renumbered+padding",
                                "cc": "bbr2_gcongestion"},
    # ... and with the initial RTT set to 100 ms, which triples the rate.
    "renum-pads-10-iw30-bbr2-irtt100": {"cwnd": 30, "pad": 10,
                                        "pad_with": "renumbered+padding",
                                        "cc": "bbr2_gcongestion",
                                        "irtt": 100},
}


# The same client against another QUIC stack's server (ngtcp2, unmodified):
# its defaults (as strict), the client padding to the table at factor 3, and
# a Retry.
OTHER_STACKS = {
    "ngtcp2": {"server": "ngtcp2"},
    "ngtcp2-padded-3": {"server": "ngtcp2", "pad": "auto"},
    "ngtcp2-retry": {"server": "ngtcp2", "retry": "on"},
    # Parity datagrams at servers that do not decode them (quiche without
    # the decoder, ngtcp2), and sent ahead of the ClientHello.
    "ngtcp2-parity-3": {"server": "ngtcp2", "pad": "auto",
                        "pad_with": "parity", "min_copies": 2},
    "ngtcp2-parity-3-first": {"server": "ngtcp2", "pad": "auto",
                              "pad_with": "parity", "min_copies": 2,
                              "order": "fill-first"},
    "ngtcp2-renum-10": {"server": "ngtcp2", "pad": 10,
                        "pad_with": "renumbered"},
    "ngtcp2-pads-10": {"server": "ngtcp2", "pad": 10, "pad_with": "padding"},
    "ngtcp2-renum-pads-10": {"server": "ngtcp2", "pad": 10,
                             "pad_with": "renumbered+padding"},
    "ngtcp2-parity0-3": {"server": "ngtcp2", "pad": "auto",
                         "pad_with": "parity", "min_copies": 2,
                         "fill_type": "0rtt"},
    "ngtcp2-parity0-3-first": {"server": "ngtcp2", "pad": "auto",
                               "pad_with": "parity", "min_copies": 2,
                               "fill_type": "0rtt", "order": "fill-first"},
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
    profiles.update(FIRST_FLIGHT)
    profiles.update(VARIANTS)
    profiles.update(OTHER_STACKS)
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
    # A slice of "webpki" again, after the move from kernel 7.2.15 to 7.3.6
    # (and with the server's x-pq-server-stats response header): the medians
    # should match.
    "kernel-check": {
        "suites": ["L1-classical", "L1-pq", "L5-pq"],
        "networks": ["broadband", "lte", "slow4g"],
        "loss": ["none"],
        "sizes": {"1KB": 200},
        "knobs": ["strict", "padded"],
        "chain": "webpki",
    },
    # Who sizes the padding: the client from the signature algorithm it
    # offers (padded-3, auto_pad's table), or the server, announcing its
    # flight (hinted-3), over chains the table does not know: mixed levels,
    # Merkle Tree Certificates, compressed, intermediate suppressed.
    "hint": {
        "suites": ["L1-classical", "L1-pq", "L1-pq-mixed", "L1-pq-mtc",
                   "L3-pq", "L5-pq", "L5-pq-mtc"],
        "networks": ["lte", "longhaul"],
        "loss": ["none"],
        "sizes": {"1KB": 60},
        "knobs": ["strict", "padded-3", "hinted-3", "padded-3-brotli",
                  "hinted-3-brotli", "padded-3-suppress",
                  "hinted-3-suppress"],
        "chain": "webpki",
    },
    # The CPU time of a handshake, client and server, each pinned to a core
    # of its own, on the path without delay; in one round trip (lax), so
    # that the server writes its whole flight at once. Needs an otherwise
    # idle machine.
    "cpu": {
        "suites": ["L1-classical", "L1-classical-ecdsa", "L1-classical-rsa",
                   "L1-pq-kex", "L1-pq-sig", "L1-pq", "L1-pq-mtc",
                   "L3-classical", "L3-pq-kex", "L3-pq", "L5-classical",
                   "L5-pq-kex", "L5-pq", "L5-pq-mtc"],
        "networks": ["lan"],
        "loss": ["none"],
        "sizes": {"1KB": 500},
        "knobs": ["lax"],
        "chain": "webpki",
        "pin": {"server": 2, "client": 3},
    },
    # What a spoofed source address receives: the client sends its first
    # flight and then nothing (--mute), and counts what the server sends
    # within 11 s; the server gives up after 10 s of silence.
    "amplification": {
        "suites": ["L1-classical", "L1-pq", "L3-pq", "L5-pq"],
        "networks": ["lan"],
        "loss": ["none"],
        "sizes": {"1KB": 5},
        "knobs": ["strict", "lax", "padded", "padded-3", "copies",
                  "copies-3", "keyshares-3", "token", "retry"],
        "chain": "webpki",
        "mute_ms": 11_000,
        "server_idle_ms": 10_000,
    },
    # The same for the fills made of valid Initial packets, which the
    # server also acknowledges.
    "fill-reflection": {
        "suites": ["L1-classical", "L1-pq-kex", "L1-pq", "L3-pq", "L5-pq"],
        "networks": ["lan"],
        "loss": ["none"],
        "sizes": {"1KB": 5},
        "knobs": ["strict", "copies-10", "renum-10", "pings-10",
                  "renum-10-iw30", "ngtcp2", "ngtcp2-renum-10"],
        "chain": "webpki",
        "mute_ms": 11_000,
        "server_idle_ms": 10_000,
    },
    # The first-flight strategies that keep RFC 9000's 3x limit or pad with
    # copies, against strict, lax and padded, without loss.
    "first-flight": {
        "suites": ["L1-classical", "L1-pq-kex", "L1-pq", "L3-pq", "L5-pq"],
        "networks": ["broadband", "lte", "slow4g", "longhaul"],
        "loss": ["none"],
        "sizes": {"1KB": 150},
        "knobs": ["strict", "lax", "padded", "padded-3", "copies-3",
                  "keyshares-3"],
        "chain": "webpki",
    },
    # The pessimistic fill (copies-10) against servers that need no fill
    # (classical signatures, with and without ML-KEM): what it costs them,
    # and what it gives ML-DSA servers with and without a larger window.
    "pessimistic": {
        "suites": ["L1-classical", "L1-pq-kex", "L1-pq", "L3-pq", "L5-pq"],
        "networks": ["broadband", "lte", "slow4g", "longhaul"],
        "loss": ["none"],
        "sizes": {"1KB": 100, "35KB": 100},
        "knobs": ["strict", "copies-10", "iw30", "copies-10-iw30",
                  "parity-10-iw30"],
        "chain": "webpki",
    },
    # What each fill costs in CPU at the client (sending, and encoding
    # parity) and at the server (receiving, discarding, and decoding
    # parity), against no fill, on the zero-delay link, client and server
    # pinned to a core each, as in "cpu".
    "pessimistic-cpu": {
        "suites": ["L1-classical", "L1-pq-kex", "L1-pq", "L3-pq", "L5-pq"],
        "networks": ["lan"],
        "loss": ["none"],
        "sizes": {"1KB": 300},
        "knobs": ["strict", "iw30", "padded-3", "copies-3", "parity-3",
                  "copies-10", "copies-10-iw30", "parity-10-iw30"],
        "chain": "webpki",
        "pin": {"server": 2, "client": 3},
    },
    # The fill within RFC 9000 section 12.3 too (renum-10: renumbered
    # copies; pings-10: valid padding packets) against the byte-identical
    # copies of "pessimistic", at the default window and at 30 packets.
    "fill": {
        "suites": ["L1-classical", "L1-pq-kex", "L1-pq", "L3-pq", "L5-pq"],
        "networks": ["broadband", "lte", "slow4g", "longhaul"],
        "loss": ["none"],
        "sizes": {"1KB": 100, "35KB": 100},
        "knobs": ["strict", "copies-10", "renum-10", "pings-10", "iw30",
                  "renum-10-iw30", "parity0-10-iw30"],
        "chain": "webpki",
    },
    # The same fill at servers that keep their window, over the chains a
    # private PKI or Merkle Tree Certificates would send: bare chains
    # (fill-bare) and MTC-sized leaves and a mixed chain (fill-small).
    "fill-bare": {
        "suites": ["L1-pq", "L3-pq", "L5-pq"],
        "networks": ["broadband", "lte", "slow4g", "longhaul"],
        "loss": ["none"],
        "sizes": {"1KB": 100},
        "knobs": ["strict", "renum-10", "iw30", "renum-10-iw30", "ngtcp2",
                  "ngtcp2-renum-10"],
    },
    "fill-small": {
        "suites": ["L1-pq-mtc", "L3-pq-mtc", "L5-pq-mtc", "L1-pq-mixed"],
        "networks": ["broadband", "lte", "slow4g", "longhaul"],
        "loss": ["none"],
        "sizes": {"1KB": 100},
        "knobs": ["strict", "renum-10", "renum-10-iw30", "ngtcp2",
                  "ngtcp2-renum-10"],
        "chain": "webpki",
    },
    "fill-ngtcp2": {
        "suites": ["L1-classical", "L1-pq-kex", "L1-pq", "L3-pq", "L5-pq"],
        "networks": ["broadband", "lte", "slow4g", "longhaul"],
        "loss": ["none"],
        "sizes": {"1KB": 100},
        "knobs": ["ngtcp2", "ngtcp2-renum-10"],
        "chain": "webpki",
    },
    # The pessimistic fill under loss, on the uplink only and both ways: a
    # lost fill datagram costs budget, and ML-DSA-87's flight needs all ten.
    "fill-loss": {
        "suites": ["L1-pq", "L3-pq", "L5-pq"],
        "networks": ["lte", "longhaul"],
        "loss": ["bern1-up", "bern5-up", "bern5"],
        "sizes": {"1KB": 300},
        "knobs": ["strict", "renum-10", "iw30", "renum-10-iw30",
                  "pings-10-iw30", "parity0-10-iw30"],
        "chain": "webpki",
    },
    # CPU of the fills, as "pessimistic-cpu".
    "fill-cpu": {
        "suites": ["L1-classical", "L1-pq-kex", "L1-pq", "L3-pq", "L5-pq"],
        "networks": ["lan"],
        "loss": ["none"],
        "sizes": {"1KB": 300},
        "knobs": ["strict", "iw30", "copies-10", "renum-10", "pings-10",
                  "copies-10-iw30", "renum-10-iw30", "pings-10-iw30",
                  "parity0-10-iw30", "parity-10-iw30"],
        "chain": "webpki",
        "pin": {"server": 2, "client": 3},
    },
    # A three-datagram ClientHello in the room an announced size leaves (six
    # datagrams for ML-DSA-44): renumbered copies against parity with the
    # 0-RTT type, with loss on the uplink only, enough runs for the tail.
    "parity-tail": {
        "suites": ["L1-pq"],
        "networks": ["broadband", "lte", "longhaul"],
        "loss": ["bern5-up", "bern10-up"],
        "sizes": {"1KB": 2000},
        "knobs": ["keyshares-renum-3", "keyshares-parity0-3"],
        "chain": "webpki",
    },
    # 0-RTT-typed parity at servers that do not decode it, behind and ahead
    # of the ClientHello (as "parity-interop" for the Handshake type).
    "parity0-interop": {
        "suites": ["L1-pq", "L3-pq", "L5-pq"],
        "networks": ["lte", "longhaul"],
        "loss": ["none"],
        "sizes": {"1KB": 100},
        "knobs": ["parity0-3", "parity0-3-first", "parity0-3-nodec",
                  "parity0-3-nodec-first", "ngtcp2-padded-3",
                  "ngtcp2-parity0-3", "ngtcp2-parity0-3-first"],
        "chain": "webpki",
    },
    # The fill of padding-only Initial packets, which elicit no
    # acknowledgement: its time against renumbered copies (WebPKI and bare
    # chains, both servers), its CPU, what a silent client receives, and
    # what it leaves unrepaired under loss.
    "fill-pads": {
        "suites": ["L1-classical", "L1-pq-kex", "L1-pq", "L3-pq", "L5-pq"],
        "networks": ["broadband", "lte", "slow4g", "longhaul"],
        "loss": ["none"],
        "sizes": {"1KB": 100},
        "knobs": ["strict", "renum-10", "pads-10", "renum-10-iw30",
                  "pads-10-iw30", "ngtcp2-renum-10", "ngtcp2-pads-10"],
        "chain": "webpki",
    },
    "fill-pads-bare": {
        "suites": ["L1-pq", "L3-pq", "L5-pq"],
        "networks": ["broadband", "lte", "slow4g", "longhaul"],
        "loss": ["none"],
        "sizes": {"1KB": 100},
        "knobs": ["strict", "renum-10", "pads-10", "ngtcp2-pads-10"],
    },
    "fill-pads-cpu": {
        "suites": ["L1-classical", "L1-pq-kex", "L1-pq", "L3-pq", "L5-pq"],
        "networks": ["lan"],
        "loss": ["none"],
        "sizes": {"1KB": 300},
        "knobs": ["strict", "copies-10", "renum-10", "pads-10",
                  "renum-10-iw30", "pads-10-iw30"],
        "chain": "webpki",
        "pin": {"server": 2, "client": 3},
    },
    "fill-pads-reflection": {
        "suites": ["L1-classical", "L1-pq-kex", "L1-pq", "L3-pq", "L5-pq"],
        "networks": ["lan"],
        "loss": ["none"],
        "sizes": {"1KB": 5},
        "knobs": ["strict", "renum-10", "pads-10", "pads-10-iw30",
                  "ngtcp2-pads-10"],
        "chain": "webpki",
        "mute_ms": 11_000,
        "server_idle_ms": 10_000,
    },
    # One renumbered copy of the ClientHello, then PADDING-only packets
    # (renum-pads): time and bytes without loss, what the one copy repairs
    # under loss, CPU, and what a silent client receives.
    "fill-rp": {
        "suites": ["L1-classical", "L1-pq-kex", "L1-pq", "L3-pq", "L5-pq"],
        "networks": ["broadband", "lte", "slow4g", "longhaul"],
        "loss": ["none"],
        "sizes": {"1KB": 100},
        "knobs": ["strict", "pads-10", "renum-pads-10",
                  "renum-pads-10-iw30", "ngtcp2", "ngtcp2-renum-pads-10"],
        "chain": "webpki",
    },
    "fill-rp-loss": {
        "suites": ["L1-pq", "L3-pq", "L5-pq"],
        "networks": ["lte", "longhaul"],
        "loss": ["bern1-up", "bern5-up", "bern5"],
        "sizes": {"1KB": 300},
        "knobs": ["renum-pads-10", "renum-pads-10-iw30", "pads-10-iw30"],
        "chain": "webpki",
    },
    # The recommended fill under loss at a second server: ngtcp2's, with
    # its defaults, against no fill. Does the fill make ngtcp2 stall, as
    # it does quiche at its default window?
    "fill-ngtcp2-loss": {
        "suites": ["L1-pq", "L3-pq", "L5-pq"],
        "networks": ["lte", "longhaul"],
        "loss": ["bern5-up", "bern5"],
        "sizes": {"1KB": 300},
        "knobs": ["ngtcp2", "ngtcp2-renum-pads-10"],
        "chain": "webpki",
    },
    # And both servers at 3% loss in both directions.
    "fill-loss3": {
        "suites": ["L1-pq", "L3-pq", "L5-pq"],
        "networks": ["lte", "longhaul"],
        "loss": ["bern3"],
        "sizes": {"1KB": 300},
        "knobs": ["strict", "renum-pads-10", "ngtcp2",
                  "ngtcp2-renum-pads-10"],
        "chain": "webpki",
    },
    # The ngtcp2-renum-pads-10 rows of the two experiments above, again:
    # the client that measured them failed to remove the acknowledgements
    # of the fill from ngtcp2's later Initial packets, whose packet numbers
    # do not start at zero and are sent truncated (parity::hide_fill_acks,
    # fixed since), and quiche then closed the connection.
    "fill-ngtcp2-loss2": {
        "suites": ["L1-pq", "L3-pq", "L5-pq"],
        "networks": ["lte", "longhaul"],
        "loss": ["bern5-up", "bern3", "bern5"],
        "sizes": {"1KB": 300},
        "knobs": ["ngtcp2-renum-pads-10"],
        "chain": "webpki",
    },
    # The recommended fill over the chains of fill-bare and fill-small.
    "fill-rp-bare": {
        "suites": ["L1-pq", "L3-pq", "L5-pq"],
        "networks": ["broadband", "lte", "slow4g", "longhaul"],
        "loss": ["none"],
        "sizes": {"1KB": 100},
        "knobs": ["strict", "renum-pads-10", "renum-pads-10-iw30", "ngtcp2",
                  "ngtcp2-renum-pads-10"],
    },
    "fill-rp-small": {
        "suites": ["L1-pq-mtc", "L3-pq-mtc", "L5-pq-mtc", "L1-pq-mixed"],
        "networks": ["broadband", "lte", "slow4g", "longhaul"],
        "loss": ["none"],
        "sizes": {"1KB": 100},
        "knobs": ["strict", "renum-pads-10", "renum-pads-10-iw30", "ngtcp2",
                  "ngtcp2-renum-pads-10"],
        "chain": "webpki",
    },
    "fill-rp-cpu": {
        "suites": ["L1-classical", "L1-pq-kex", "L1-pq", "L3-pq", "L5-pq"],
        "networks": ["lan"],
        "loss": ["none"],
        "sizes": {"1KB": 300},
        "knobs": ["strict", "renum-10", "pads-10", "renum-pads-10"],
        "chain": "webpki",
        "pin": {"server": 2, "client": 3},
    },
    "fill-rp-reflection": {
        "suites": ["L1-classical", "L1-pq-kex", "L1-pq", "L3-pq", "L5-pq"],
        "networks": ["lan"],
        "loss": ["none"],
        "sizes": {"1KB": 5},
        "knobs": ["renum-pads-10", "renum-pads-10-iw30"],
        "chain": "webpki",
        "mute_ms": 11_000,
        "server_idle_ms": 10_000,
    },
    "fill-pads-loss": {
        "suites": ["L1-pq", "L3-pq", "L5-pq"],
        "networks": ["lte", "longhaul"],
        "loss": ["bern5-up", "bern5"],
        "sizes": {"1KB": 300},
        "knobs": ["renum-10", "pads-10", "renum-10-iw30", "pads-10-iw30"],
        "chain": "webpki",
    },
    # The same under loss: copies against undecryptable padding.
    "first-flight-loss": {
        "suites": ["L1-classical", "L1-pq", "L5-pq"],
        "networks": ["broadband", "lte"],
        "loss": ["bern5", "bern10", "ge3"],
        "sizes": {"35KB": 200},
        "knobs": ["padded", "copies", "padded-3", "copies-3",
                  "keyshares-3"],
        "chain": "webpki",
    },
    # Parity against copies, the same number of datagrams: what a lost
    # ClientHello datagram costs with each. bern10-up loses only the client's
    # packets, so that what is measured is the first flight; bern5 and ge3
    # are the usual losses in both directions.
    "first-flight-parity": {
        "suites": ["L1-pq", "L5-pq"],
        "networks": ["broadband"],
        "loss": ["bern10-up", "bern5", "ge3"],
        "sizes": {"1KB": 500},
        "knobs": ["copies", "parity", "copies-3", "parity-3", "keyshares-3",
                  "keyshares-parity-3"],
        "chain": "webpki",
    },
    # The same pairs on the paths where a lost ClientHello datagram costs
    # most (a round trip of 70 and 200 ms), at 5 and 10% loss on the uplink
    # only: does parity's advantage over copies hold beyond broadband?
    "first-flight-parity-paths": {
        "suites": ["L1-pq", "L5-pq"],
        "networks": ["lte", "longhaul"],
        "loss": ["bern5-up", "bern10-up"],
        "sizes": {"1KB": 500},
        "knobs": ["copies", "parity", "copies-3", "parity-3", "keyshares-3",
                  "keyshares-parity-3"],
        "chain": "webpki",
    },
    # What a first flight of five datagrams should carry, at factor 3 and
    # the default window. The chain's leaf has the size of a Merkle Tree
    # Certificate (8.3 KB flight), so any three of the five datagrams buy
    # one round trip, if the server can complete the ClientHello from them.
    "first-flight-five": {
        "suites": ["L3-pq-mtc"],
        "networks": ["lte"],
        "loss": ["bern5-up", "bern5", "ge3"],
        "sizes": {"1KB": 500},
        "knobs": ["pads-5", "renum-pads-5", "parity0-5", "keyshares-pads-5",
                  "keyshares-renum-pads-5", "keyshares-parity0-5"],
        "chain": "webpki",
    },
    # The same at 1% loss on the uplink, where the losses are rarer.
    "first-flight-five-1pc": {
        "suites": ["L3-pq-mtc"],
        "networks": ["lte"],
        "loss": ["bern1-up"],
        "sizes": {"1KB": 1000},
        "knobs": ["keyshares-pads-5", "keyshares-renum-pads-5",
                  "keyshares-parity0-5"],
        "chain": "webpki",
    },
    # Another QUIC stack's server (ngtcp2, unmodified, with OpenSSL) for the
    # same client: are the round trips the amplification limit's and the
    # window's, as the model says, and not quiche's? Its defaults against
    # quiche's (strict), padding to the table and a Retry.
    "ngtcp2": {
        "suites": ["L1-classical", "L1-pq-kex", "L1-pq", "L3-pq", "L5-pq"],
        "networks": ["broadband", "lte", "slow4g", "longhaul"],
        "loss": ["none"],
        "sizes": {"1KB": 100},
        "knobs": ["strict", "ngtcp2", "ngtcp2-padded-3", "ngtcp2-retry"],
        "chain": "webpki",
    },
    # What a server that does not decode makes of parity datagrams (quiche
    # without the decoder, ngtcp2), and what parity that overtakes the
    # ClientHello earns at each: every parity datagram sent first, the
    # worst case of reordering on the path.
    "parity-interop": {
        "suites": ["L1-pq", "L3-pq", "L5-pq"],
        "networks": ["lte", "longhaul"],
        "loss": ["none"],
        "sizes": {"1KB": 100},
        "knobs": ["parity-3", "parity-3-first", "parity-3-nodec",
                  "parity-3-nodec-first", "ngtcp2-padded-3",
                  "ngtcp2-parity-3", "ngtcp2-parity-3-first"],
        "chain": "webpki",
    },
    # A first flight sized exactly loses budget with any datagram: one or
    # two spare datagrams against none, under uplink loss from 1 to 10%.
    "parity-spare": {
        "suites": ["L1-pq", "L3-pq", "L5-pq"],
        "networks": ["lte", "longhaul"],
        "loss": ["bern1-up", "bern5-up", "bern10-up"],
        "sizes": {"1KB": 300},
        "knobs": ["parity-3", "parity-3-s1", "parity-3-s2"],
        "chain": "webpki",
    },
    # The window without the padding (factor 3), and with a token, on the
    # WebPKI chains and the path of Table II: which lever removes which
    # round trip.
    "window-only": {
        "suites": ["L1-classical", "L1-pq-kex", "L1-pq", "L3-pq", "L5-pq"],
        "networks": ["longhaul"],
        "loss": ["none"],
        "sizes": {"1KB": 100},
        "knobs": ["strict", "token", "iw30", "token-iw30", "padded-3"],
        "chain": "webpki",
    },
    # Does ngtcp2's server stall under loss as quiche's does (stall,
    # stall-fix)? The same cells as stall-fix.
    # Round trips counted from packet traces (--pcap), to check the ones
    # derived from durations, plus the fill at the default window.
    "trace": {
        "suites": GRID_SUITES,
        "networks": ["broadband", "lte", "slow4g", "longhaul"],
        "loss": ["none"],
        "sizes": {"1KB": 10},
        "knobs": ["strict", "token", "iw30", "token-iw30", "retry", "lax",
                  "padded-3", "copies-3-iw10", "parity-3-iw10"],
        "chain": "webpki",
    },
    "ngtcp2-loss": {
        "suites": ["L1-pq", "L3-pq", "L5-pq"],
        "networks": ["wan-50ms"],
        "loss": ["bern5", "bern10"],
        "sizes": {"1KB": 600},
        "knobs": ["strict", "ngtcp2"],
        "deadline_ms": 20_000,
    },
    # Making the server's flight smaller: certificate compression,
    # intermediate suppression, a mixed-level chain and MTC-sized
    # certificates, under quiche's defaults.
    "certs": {
        "suites": ["L1-classical", "L1-pq", "L3-pq", "L5-pq", "L1-pq-mixed",
                   "L1-pq-mtc", "L5-pq-mtc"],
        "networks": ["lte", "longhaul"],
        "loss": ["none"],
        "sizes": {"1KB": 100},
        "knobs": ["strict", "strict-brotli", "strict-suppress",
                  "strict-brotli-suppress"],
        "chain": "webpki",
    },
    # Resumed connections (no certificate), with and without 0-RTT.
    "resume": {
        "suites": ["L1-classical", "L1-pq-kex", "L1-pq", "L3-pq", "L5-pq"],
        "networks": ["broadband", "lte", "slow4g", "longhaul"],
        "loss": ["none"],
        "sizes": {"1KB": 100},
        "knobs": ["strict", "strict-resume", "strict-0rtt"],
        "chain": "webpki",
    },
    # BBRv2 (quiche's gcongestion) against Cubic.
    "cc": {
        "suites": ["L1-classical", "L1-pq", "L5-pq"],
        "networks": ["broadband", "lte", "slow4g", "longhaul"],
        "loss": ["none"],
        "sizes": {"35KB": 100, "1MB": 40},
        "knobs": ["strict", "lax", "padded", "strict-bbr2", "lax-bbr2",
                  "padded-bbr2"],
        "chain": "webpki",
    },
    # Gilbert-Elliott burst length at 3% mean loss.
    "burst": {
        "suites": ["L1-classical", "L1-pq", "L5-pq"],
        "networks": ["broadband", "lte"],
        "loss": ["ge3-b2", "ge3-b6", "ge3-b10"],
        "sizes": {"35KB": 200},
        "knobs": ["strict", "padded", "copies"],
        "chain": "webpki",
    },
    # Finite drop-tail buffers at the bottleneck, alone and with a competing
    # TCP Cubic download that keeps the buffer full.
    "bottleneck": {
        "suites": ["L1-classical", "L1-pq", "L5-pq"],
        "networks": ["lte", "slow4g"],
        "loss": ["none"],
        "sizes": {"35KB": 80},
        "knobs": ["strict", "lax", "padded-3", "copies-3"],
        "chain": "webpki",
        "bottlenecks": ["bdp1", "bdp05", "fq_codel", "cake"],
        "competing": [0, 1],
    },
    # bottleneck's drop-tail cells with a competing flow, again, with the
    # download sending one segment per buffer (see Netns.setup): in
    # "bottleneck" its buffers held two, so its queues held twice the bytes
    # named. The AQMs were not affected (CAKE splits such buffers, fq_codel
    # drops by delay), nor the cells without the flow.
    # The 30-packet window for the handshake flight alone (app10), against
    # the same window for everything and quiche's default, behind the
    # drop-tail queues that dropped the response's tail in "bottleneck".
    "bottleneck-app": {
        "suites": ["L1-classical", "L1-pq", "L5-pq"],
        "networks": ["lte", "slow4g"],
        "loss": ["none"],
        "sizes": {"35KB": 80},
        "knobs": ["strict", "padded-3", "padded-3-app10",
                  "renum-pads-10-iw30", "renum-pads-10-iw30-app10"],
        "chain": "webpki",
        "bottlenecks": ["bdp1", "bdp05"],
        "competing": [0],
    },
    # The window for the handshake flight alone, with the packets that the
    # handshake flight lost charged to the response's window (pq-server
    # --app-window as of "bottleneck-carry"; before, only quiche's own,
    # larger window knew of them): bottleneck-short's 16-packet queue, which
    # drops the tail of an ML-DSA flight, and bottleneck-app's half-BDP
    # queue, which drops the response's.
    "bottleneck-carry": {
        "suites": ["L1-classical", "L3-pq", "L5-pq"],
        "networks": ["lte", "slow4g"],
        "loss": ["none"],
        "sizes": {"1KB": 40, "35KB": 60},
        "knobs": ["strict", "renum-pads-10", "renum-pads-10-iw30",
                  "renum-pads-10-iw30-app10"],
        "chain": "webpki",
        "bottlenecks": ["pkt16", "bdp05"],
        "competing": [0],
    },
    # The server's RTT estimate when the response starts, and the response's
    # time, behind a first flight that the client fills: a handshake in one
    # round trip leaves the server one RTT sample where three round trips
    # leave it three, and on a thin uplink the client's acknowledgements
    # queue behind the fill. Cubic, which does not pace its window, against
    # BBRv2, whose pacing rate comes from the estimate.
    "rtt-estimate": {
        "suites": ["L1-classical", "L3-pq-mtc", "L3-pq"],
        "networks": ["lte", "thinup", "longhaul"],
        "loss": ["none"],
        "sizes": {"35KB": 40, "1MB": 20},
        "knobs": ["strict", "renum-pads-10", "renum-pads-10-iw30-app10",
                  "strict-bbr2", "renum-pads-10-bbr2",
                  "renum-pads-10-iw30-bbr2"],
        "chain": "webpki",
    },
    # Queues shorter than the handshake flight, on paths whose uplink does
    # not pace the server through its amplification budget (bottleneck-app's
    # slow 4G did): does a 30-packet window overflow them with the handshake
    # flight itself, and what does that cost?
    "bottleneck-short": {
        "suites": ["L1-classical", "L3-pq", "L5-pq"],
        "networks": ["lte", "broadband"],
        "loss": ["none"],
        "sizes": {"1KB": 60, "35KB": 40},
        "knobs": ["strict", "renum-pads-10", "renum-pads-10-iw30",
                  "renum-pads-10-iw30-app10"],
        "chain": "webpki",
        "bottlenecks": ["pkt8", "pkt16", "pkt32"],
        "competing": [0],
    },
    # The same short queues with a server that paces its flight: quiche's
    # BBRv2 (a burst of ten packets, then 2.885 windows per initial RTT)
    # against Cubic, which sends its window at once. "deep" has no queue
    # limit: what the pacing costs by itself.
    "bottleneck-paced": {
        "suites": ["L1-classical", "L3-pq", "L5-pq"],
        "networks": ["lte"],
        "loss": ["none"],
        "sizes": {"1KB": 60, "35KB": 40},
        "knobs": ["strict", "renum-pads-10", "renum-pads-10-iw30",
                  "strict-bbr2", "renum-pads-10-bbr2",
                  "renum-pads-10-iw30-bbr2",
                  "renum-pads-10-iw30-bbr2-irtt100"],
        "chain": "webpki",
        "bottlenecks": ["deep", "pkt16"],
        "competing": [0],
    },
    # A path on which the fill takes longer to send than a round trip.
    "thin-uplink": {
        "suites": ["L1-classical", "L1-pq-kex", "L3-pq", "L3-pq-mtc",
                   "L5-pq-mtc"],
        "networks": ["thinup"],
        "loss": ["none"],
        "sizes": {"1KB": 100},
        "knobs": ["strict", "pads-10", "renum-pads-10"],
        "chain": "webpki",
    },
    "bottleneck-competing": {
        "suites": ["L1-classical", "L1-pq", "L5-pq"],
        "networks": ["lte", "slow4g"],
        "loss": ["none"],
        "sizes": {"35KB": 80},
        "knobs": ["strict", "lax", "padded-3", "copies-3"],
        "chain": "webpki",
        "bottlenecks": ["bdp1", "bdp05"],
        "competing": [1],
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
    "resumed",
    "zero_rtt",
    "server_sent_packets",
    "server_lost_packets",
    "server_retrans_packets",
    "server_lost_bytes",
    # The server's smoothed and minimum RTT when it sent the response
    # headers (us): the estimate with which the response starts.
    "server_rtt_us",
    "server_min_rtt_us",
    # With --pad-with parity: ClientHello datagrams the server rebuilt.
    "server_rebuilt",
    # CPU time of the handshake (to established) and of the connection
    # (client: to the end; server: to the response headers), us.
    "client_hs_cpu_us",
    "client_cpu_us",
    "server_hs_cpu_us",
    "server_cpu_us",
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
    "bottleneck",
    "competing",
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
    "pad_with",
    "min_copies",
    "cc",
    "compress",
    "suppress",
    "resume",
    "key_shares",
    "server",
    "order",
    "decoder",
    "fill_type",
    "app_cwnd",
    "size",
    "size_bytes",
    "rep",
    "ok",
    "error",
    "port",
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

    # PQTLS_NS: another prefix (and subnet), to run beside a run in the
    # default namespaces. Runs side by side need a subnet each (PQTLS_NET,
    # such as 10.97.0): servers and clients are stopped by their address.
    _P = os.environ.get("PQTLS_NS", "pqtls")
    _NET = os.environ.get("PQTLS_NET",
                          "10.99.0" if _P == "pqtls" else "10.98.0")
    SRV, CLI = f"{_P}-srv", f"{_P}-cli"
    SRV_IF, CLI_IF = f"{_P}-s", f"{_P}-c"
    SRV_IP, CLI_IP = f"{_NET}.1", f"{_NET}.2"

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
            # One TCP segment per buffer: netem counts, drops and delays
            # buffers, and with the veth's default (TSO) the competing
            # download's held two segments each, so a drop-tail queue of N
            # packets held twice the bytes. (Since 5 December 2026; the
            # "bottleneck" experiment ran without it.) This does not split
            # UDP GSO buffers, which are segmented after the qdisc: hence
            # ngtcp2's --no-gso.
            sudo("ip", "-n", ns, "link", "set", dev, "gso_max_segs", "1")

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

    def shape(self, rtt_ms, down_kbit, up_kbit, loss_args, bottleneck=None):
        # Each direction is delayed, rate-limited and subject to loss once,
        # on its sending end. The queue holds well over a bandwidth-delay
        # product (netem's default is 1000 packets).
        #
        # With a bottleneck (see BOTTLENECKS), the rate limit moves to a
        # queue under the delay: a drop-tail queue of that many
        # bandwidth-delay products (in 1250-byte packets, at least 2), or an
        # AQM.
        all_loss_args = loss_args
        for ns, dev, rate, way in ((self.SRV, self.SRV_IF, down_kbit, "down"),
                                   (self.CLI, self.CLI_IF, up_kbit, "up")):
            loss_args = (all_loss_args[way] if isinstance(all_loss_args, dict)
                         else all_loss_args)
            # Re-create the qdisc: changing it in place keeps settings the
            # new command leaves out, such as a previous path's rate.
            sudo("ip", "netns", "exec", ns, "tc", "qdisc", "del", "dev", dev,
                 "root", check=False)
            cmd = ["ip", "netns", "exec", ns, "tc", "qdisc", "add", "dev",
                   dev, "root", "handle", "1:", "netem", "delay",
                   f"{rtt_ms / 2}ms", "limit", "100000"]
            if rate and bottleneck is None:
                cmd += ["rate", f"{rate}kbit"]
            if sudo(*cmd, *loss_args, check=False).returncode:
                # Once seen after a previous run's teardown: retry.
                time.sleep(1)
                sudo("ip", "netns", "exec", ns, "tc", "qdisc", "del", "dev",
                     dev, "root", check=False)
                sudo(*cmd, *loss_args)
            if not rate or bottleneck is None:
                continue

            tc = ["ip", "netns", "exec", ns, "tc"]
            kind, bdp = bottleneck
            if kind in ("tail", "pkts"):
                packets = (bdp if kind == "pkts" else
                           max(2, round(bdp * rate * rtt_ms / 8 / 1250)))
                sudo(*tc, "qdisc", "add", "dev", dev, "parent", "1:1",
                     "handle", "10:", "netem", "rate", f"{rate}kbit",
                     "limit", str(packets))
            elif kind == "fq_codel":
                sudo(*tc, "qdisc", "add", "dev", dev, "parent", "1:1",
                     "handle", "10:", "htb", "default", "1")
                sudo(*tc, "class", "add", "dev", dev, "parent", "10:",
                     "classid", "10:1", "htb", "rate", f"{rate}kbit", "ceil",
                     f"{rate}kbit")
                sudo(*tc, "qdisc", "add", "dev", dev, "parent", "10:1",
                     "handle", "20:", "fq_codel")
            elif kind == "cake":
                sudo(*tc, "qdisc", "add", "dev", dev, "parent", "1:1",
                     "handle", "10:", "cake", "bandwidth", f"{rate}kbit",
                     "besteffort")
            else:
                raise ValueError(kind)

    def qdisc_stats(self):
        """tc's statistics of both ends, as JSON."""
        stats = {}
        for ns, dev in ((self.SRV, self.SRV_IF), (self.CLI, self.CLI_IF)):
            out = subprocess.run(
                ["sudo", "-n", "ip", "netns", "exec", ns, "tc", "-s", "-j",
                 "qdisc", "show", "dev", dev],
                capture_output=True, text=True).stdout
            stats[dev] = json.loads(out or "[]")
        return stats

    def competing_flow(self):
        """A TCP download from the server's namespace to the client's that
        runs until stopped (the kernel's default congestion control, Cubic):
        it keeps the bottleneck's buffer full. Returns the processes."""
        sink = subprocess.Popen(self.client_prefix() + [
            sys.executable, "-c",
            "import socket  # pqtls-competing\n"
            "s = socket.socket()\n"
            "s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)\n"
            "s.bind(('0.0.0.0', 5201)); s.listen(1)\n"
            "c, _ = s.accept()\n"
            "while c.recv(1 << 16): pass\n"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        time.sleep(0.5)
        source = subprocess.Popen(self.server_prefix() + [
            sys.executable, "-c",
            "import socket  # pqtls-competing\n"
            f"s = socket.create_connection(('{self.CLI_IP}', 5201))\n"
            "b = bytes(1 << 16)\n"
            "while True: s.sendall(b)\n"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return [sink, source]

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

    def shape(self, *_, **__):
        pass

    def qdisc_stats(self):
        return {}

    def competing_flow(self):
        sys.exit("--loopback has no competing flow")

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
        "--pad-with", knobs["pad_with"],
        "--min-copies", str(knobs["min_copies"]),
        "--cc", knobs["cc"],
        "--compress", knobs["compress"],
        "--order", knobs["order"],
        "--decoder", knobs["decoder"],
        "--fill-type", knobs["fill_type"],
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
        self.mute_ms = None
        self.pin_cores = None
        self.server_idle_ms = 30_000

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

        # For intermediate suppression: the client's trust anchors plus the
        # intermediate it already has (an MTC-sized chain has none: it is
        # the leaf alone already).
        for chain in chains:
            for alg in needed:
                d = self.work / CHAINS[chain] / alg
                intermediate = d / "intermediate.pem"
                (d / "anchors.pem").write_text(
                    (d / "root.pem").read_text() +
                    (intermediate.read_text() if intermediate.exists()
                     else ""))

        self.www.mkdir(parents=True, exist_ok=True)
        for name, size in SIZES.items():
            path = self.www / f"{name}.bin"
            if not path.exists() or path.stat().st_size != size:
                path.write_bytes(os.urandom(size))

    def start_server(self, port, suite, knobs):
        cert = SUITES[suite][2]
        chain = "leaf.pem" if knobs["suppress"] == "on" else "chain.pem"
        if knobs["server"] == "ngtcp2":
            return self.start_ngtcp2_server(port, cert, chain, knobs)
        cmd = self.net.server_prefix() + [
            *self.pin("server"),
            str(self.bin / "pq-server"),
            "--listen", f"{self.net.server_ip}:{port}",
            "--chain", str(self.certs / cert / chain),
            "--key", str(self.certs / cert / "leaf.key"),
            "--root", str(self.www),
            "--groups", SERVER_GROUPS,
            "--sigalgs", SIGALGS[cert],
            "--idle-timeout", str(self.server_idle_ms),
            "--early-data", "on" if knobs["resume"] == "0rtt" else "off",
            "--app-window", str(knobs["app_cwnd"]),
        ] + knob_args(knobs)

        log = subprocess.DEVNULL
        if self.args.server_log:
            log = open(pathlib.Path(self.args.server_log) /
                       f"server-{port}-{suite}.log", "ab")
        proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=log)
        self.servers.append(proc)
        return proc

    def start_ngtcp2_server(self, port, cert, chain, knobs):
        if not NGTCP2_SERVER.exists():
            sys.exit(f"{NGTCP2_SERVER} not found: run work/ngtcp2/build.sh")
        if knobs["compress"] != "none" or knobs["resume"] != "off":
            sys.exit("the ngtcp2 server supports neither compress nor "
                     "resume here")
        cmd = self.net.server_prefix() + [
            *self.pin("server"),
            str(NGTCP2_SERVER),
            self.net.server_ip, str(port),
            str(self.certs / cert / "leaf.key"),
            str(self.certs / cert / chain),
            "-d", str(self.www),
            "-q",
            "--groups", SERVER_GROUPS,
            "--timeout", f"{self.server_idle_ms}ms",
            # ngtcp2's names; quiche's default, CUBIC, is ngtcp2's too.
            "--cc", {"cubic": "cubic", "reno": "reno",
                     "bbr2_gcongestion": "bbr"}[knobs["cc"]],
            # One datagram per send, as the quiche harness does. With UDP
            # GSO a burst crosses the veth pair as one buffer, so netem
            # drops, delays and rate-limits the burst as a unit: its loss
            # is no longer per datagram (measured: 7.1% of the buffers at
            # 10% loss, whole bursts at a time).
            "--no-gso",
        ] + (["-V"] if knobs["retry"] == "on" else [])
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
            subprocess.run(["sudo", "-n", "pkill", "-KILL", "-f",
                            f"{NGTCP2_SERVER.name} {self.net.server_ip} "],
                           check=False)
        self.servers = []

    def pin(self, who):
        """taskset arguments that pin the server and the client to cores of
        their own (EXPERIMENTS[...]["pin"]), or none."""
        if not self.pin_cores:
            return []
        return ["taskset", "-c", str(self.pin_cores[who])]

    def hint_pad(self, port, suite, knobs):
        """The first-flight datagrams for "pad": "hint": enough for the
        amplification limit to cover the server's flight, measured with an
        unrecorded client that pads far beyond any flight, so that the
        flight arrives in one round trip."""
        if self.mute_ms:
            sys.exit('"pad": "hint" needs a client that is not muted')
        probe = {**knobs, "pad": int(os.environ.get("PQTLS_HINT_PROBE", 16)),
                 "pad_with": "junk", "min_copies": 1}
        for _ in range(3):
            timing, error = self.run_client(port, suite, probe, "1KB")
            if not error:
                break
        else:
            sys.exit(f"hint probe to {suite} failed: {error}")
        flight = timing["hs_recv_udp_bytes"]
        pad = -(-flight // (knobs["amp"] * 1200))
        print(f"  hint: {suite} port {port}: flight {flight} bytes -> "
              f"{pad} datagrams", flush=True)
        return pad

    def run_client(self, port, suite, knobs, size, session=None):
        """Runs one client. With knobs["resume"], first runs one that is not
        recorded, to get a session to resume."""
        _, kex, cert = SUITES[suite]
        anchors = "anchors.pem" if knobs["suppress"] == "on" else "root.pem"
        groups = [kex]
        if knobs["key_shares"] == "all":
            groups += [g for g in KEY_SHARE_GROUPS if g != kex]
        cmd = self.net.client_prefix() + [
            *self.pin("client"),
            str(self.bin / "pq-client"),
            "--connect", f"{self.net.server_ip}:{port}",
            "--ca", str(self.certs / cert / anchors),
            "--groups", ":".join(groups),
            "--sigalgs", SIGALGS[cert],
            "--idle-timeout", "10000",
            # The client gives up by itself, and reports how far it got.
            "--deadline", str(self.deadline_ms),
        ] + knob_args(knobs)

        if self.mute_ms:
            cmd += ["--mute", str(self.mute_ms)]
        if knobs["key_shares"] == "all":
            cmd += ["--key-shares", ":".join(groups)]

        if session is not None:
            cmd += ["--session-out", str(session)]
        elif knobs["resume"] != "off":
            path = self.work / f"session-{port}.bin"
            path.unlink(missing_ok=True)
            for _ in range(3):
                _, error = self.run_client(port, suite, knobs, size, path)
                if not error and path.exists():
                    break
            else:
                return None, f"no session to resume: {error}"
            cmd += ["--session-in", str(path),
                    "--early-data", "on" if knobs["resume"] == "0rtt"
                    else "off"]

        cmd += [f"https://localhost:{port}/{size}.bin"]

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

        if self.mute_ms:
            return timing, ""
        if knobs["resume"] != "off" and session is None:
            if not timing.get("resumed"):
                return timing, "session not resumed"
            if knobs["resume"] == "0rtt" and not timing.get("zero_rtt"):
                return timing, "request not sent as 0-RTT"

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

    def start_capture(self, experiment, network, loss_model, bottleneck,
                      competing):
        """With --pcap, a tcpdump of the client's interface (UDP headers
        and the first bytes of QUIC; whole datagrams with PQTLS_SNAPLEN=0)
        for the measured runs of one phase.
        Datagrams from the server are captured as they arrive; the client's
        after its netem qdisc, half a round trip after they were sent."""
        if not self.args.pcap or isinstance(self.net, Loopback):
            return None
        name = "-".join(str(x) for x in (experiment, network, loss_model,
                                         bottleneck, competing))
        out = open(pathlib.Path(self.args.pcap) / f"{name}.pcap", "wb")
        proc = subprocess.Popen(
            ["sudo", "-n", "ip", "netns", "exec", self.net.CLI, "tcpdump",
             "-i", self.net.CLI_IF, "-n", "-U", "-s",
             os.environ.get("PQTLS_SNAPLEN", "96"), "-w", "-",
             "udp"],
            stdout=out, stderr=subprocess.PIPE, text=True)
        line = proc.stderr.readline()
        if "listening" not in line:
            sys.exit(f"tcpdump did not start: {line.strip()}")
        return proc, out

    def stop_capture(self, capture):
        if capture is None:
            return
        proc, out = capture
        time.sleep(1.0)
        subprocess.run(["sudo", "-n", "pkill", "-INT", "-f",
                        f"tcpdump -i {self.net.CLI_IF}"], check=False)
        proc.wait(timeout=10)
        out.close()

    def run_phase(self, writer, experiment, network, loss_model, suites,
                  sizes, knob_names, bottleneck="deep", competing=0,
                  stats=None):
        """Runs every configuration on one network path with one loss model
        (and bottleneck buffer, and number of competing flows).

        `sizes` maps each response size to its number of runs. Each round
        runs the configurations due in it in a new random order; a size with
        fewer runs than the most is spread evenly over the rounds."""
        rtt, down, up = NETWORKS[network]
        loss_pct, loss_args = LOSS_MODELS[loss_model]
        self.net.shape(rtt, down, up, loss_args, BOTTLENECKS[bottleneck])

        profiles = knob_profiles(rtt)
        configs = []
        port = self.args.base_port
        for suite in suites:
            for name in knob_names:
                knobs = {**DEFAULT_KNOBS, **profiles[name]}
                if knobs["pad"] == "auto":
                    knobs["pad"] = (auto_pad(SUITES[suite][2], knobs["amp"]) +
                                    knobs.pop("spare", 0))
                # Padding is the client's; "hint" is resolved below.
                self.start_server(port, suite, {**knobs, "pad": 0})
                configs.append((port, suite, name, knobs))
                port += 1
        time.sleep(1.0)

        for port, suite, _, knobs in configs:
            if knobs["pad"] == "hint":
                knobs["pad"] = self.hint_pad(port, suite, knobs)

        # One unrecorded request per server first, so that no measured run
        # pays for first-time costs (page cache, lazy initialization). Not
        # for --mute clients, whose timing does not matter.
        for port, suite, _, knobs in configs if not self.mute_ms else []:
            for _ in range(3):
                _, error = self.run_client(port, suite, knobs, "1KB")
                if not error:
                    break
            else:
                sys.exit(f"warm-up request to {suite} failed: {error}")

        capture = self.start_capture(experiment, network, loss_model,
                                     bottleneck, competing)

        flows = [self.net.competing_flow() for _ in range(competing)]
        if flows:
            # Let the download fill the buffer.
            time.sleep(5)

        rounds = max(sizes.values())
        total = len(configs) * sum(sizes.values())
        done = failed = 0
        start = time.monotonic()
        label = network + ("" if loss_model == "none" else f"/{loss_model}")
        if bottleneck != "deep" or competing:
            label += f"/{bottleneck}/{competing} competing"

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
                    "bottleneck": bottleneck,
                    "competing": competing,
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
                    "port": port,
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

        if stats is not None:
            stats.write(json.dumps({
                "network": network, "loss_model": loss_model,
                "bottleneck": bottleneck, "competing": competing,
                "qdisc": self.net.qdisc_stats()}) + "\n")
            stats.flush()

        self.stop_capture(capture)

        for flow in flows:
            for proc in flow:
                proc.terminate()
        if flows:
            subprocess.run(["sudo", "-n", "pkill", "-KILL", "-f",
                            "pqtls-competing"],
                           check=False)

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

    @staticmethod
    def links(name):
        """(bottleneck buffer, competing flows) pairs of an experiment."""
        exp = EXPERIMENTS[name]
        return [(b, c) for b in exp.get("bottlenecks", ["deep"])
                for c in exp.get("competing", [0])]

    def run(self):
        plan = self.plan()
        self.prepare({s for p in plan for s in p[3]}, {p[6] for p in plan})

        out_dir = pathlib.Path(self.args.out_dir)
        out_dir.mkdir(parents=True, exist_ok=True)

        for name, networks, losses, suites, sizes, knobs, chain in plan:
            runs = (len(networks) * len(losses) * len(suites) * len(knobs) *
                    sum(sizes.values()) * len(self.links(name)))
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
                self.mute_ms = EXPERIMENTS[name].get("mute_ms")
                self.pin_cores = EXPERIMENTS[name].get("pin")
                self.server_idle_ms = EXPERIMENTS[name].get("server_idle_ms",
                                                            30_000)

                with open(out, "w", newline="") as f, \
                        open(out.with_suffix(".qdisc.jsonl"), "w") as stats:
                    writer = csv.DictWriter(f, fieldnames=CSV_FIELDS)
                    writer.writeheader()

                    for network in networks:
                        for loss_model in losses:
                            for bottleneck, competing in self.links(name):
                                self.run_phase(writer, name, network,
                                               loss_model, suites, sizes,
                                               knobs, bottleneck, competing,
                                               stats)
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


def ngtcp2_versions():
    """ngtcp2's source version and the OpenSSL it runs with, if built."""
    src = HERE / "work" / "ngtcp2" / "src" / "ngtcp2"
    if not NGTCP2_SERVER.exists():
        return None
    out = {}
    try:
        out["ngtcp2"] = subprocess.run(
            ["git", "-C", str(src), "describe", "--tags"],
            capture_output=True, text=True, check=True).stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        pass
    try:
        out["openssl"] = subprocess.run(
            ["openssl", "version"], capture_output=True, text=True,
            check=True).stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        pass
    return out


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
        "ngtcp2": ngtcp2_versions(),
        "kernel": platform.release(),
        "cpu": cpu,
        "cpus": os.cpu_count(),
        "suites": SUITES,
        "networks": NETWORKS,
        "loss_models": LOSS_MODELS,
        "bottlenecks": BOTTLENECKS,
        "first_flight": FIRST_FLIGHT,
        "key_share_groups": KEY_SHARE_GROUPS,
        "variants": VARIANTS,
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
    p.add_argument("--server-log",
                   help="directory for the quiche servers' stderr "
                        "(default: discarded)")
    p.add_argument("--pcap",
                   help="directory for a packet capture per phase, taken at "
                        "the client's interface (default: none)")
    p.add_argument("--seed", type=int, default=1)
    args = p.parse_args()

    Bench(args).run()


if __name__ == "__main__":
    main()
