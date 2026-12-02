# Post-quantum TLS over QUIC: TTFB and TTLB

This benchmark measures what post-quantum TLS 1.3 costs an HTTP/3 request over
QUIC, using **unmodified upstream quiche**. It compares classical and
post-quantum key exchanges and signatures at matching security levels, over
emulated real-world network paths. It also tests which QUIC transport limits
cause the extra round trips of post-quantum handshakes.

The only settings that differ between runs are the network paths and these
transport limits, set through quiche's own `Config` API, and, for one
strategy, how much the client pads its first flight.

- **TTFB** (time to first byte): from the moment the client starts the
  connection (before it generates its key share) until the response headers
  arrive.
- **TTLB** (time to last byte): from the same start until the end of the
  response body.
- **Handshake**: from the same start until the client has completed the TLS
  handshake.

Every run is a new client process making a full handshake: no session
resumption, no 0-RTT, and full certificate chain verification against the
chain's root.

## Setup

- **Network**: the client and the server run in two network namespaces
  joined by a veth pair with a 1500-byte MTU. `tc netem` on each end sets the
  delay (half the RTT each way), bandwidth and loss of each direction, so up-
  and downlink can differ. The qdisc is re-created for every path: changing
  a netem qdisc in place keeps settings the new command leaves out, such as
  the previous path's rate. Neighbor (ARP) entries are static, so no run waits
  for address resolution. One unrecorded request per server precedes the
  measured runs.
- **Certificates** (`gen_certs.sh`, OpenSSL 3.5 or later): for each
  algorithm, a root CA, an intermediate CA and a leaf for `localhost`, all
  with that algorithm. The server sends the leaf and the intermediate; the
  client trusts the root.
- **Forcing algorithms**: the client offers a single key exchange group and
  accepts a single signature algorithm; the server signs with that algorithm
  only. The client records the group and signature algorithm the handshake
  negotiated, and a run fails if they differ from the suite's.
- **Order**: all servers of an experiment run side by side, one per
  configuration, and the client goes through the configurations in a new
  random order in each repetition. Slow drift in machine speed then affects
  all configurations alike.
- **Client and server**: `harness/`, see [quiche and the harness](#quiche-and-the-harness).
  The server does not send a Retry, except in the `retry` strategy: a Retry
  validates the client's address, which lifts the anti-amplification limit,
  and costs a round trip.
  It does not use GSO, since netem would treat a GSO batch as one packet. Both
  use QUIC version 1 and flow control windows large enough not to limit the
  transfer.

The parameters come from the literature: see [LITERATURE.md](LITERATURE.md)
for the sources.

### Suites

| Suite | Level | Key exchange | Certificate chain | Chain sent: bare | Chain sent: WebPKI |
|---|---|---|---|---|---|
| L1-classical | 1 | X25519 | Ed25519 | 769 B | 1,541 B |
| L1-classical-ecdsa | 1 | X25519 | ECDSA P-256 | 905 B | 1,691 B |
| L1-classical-rsa2048 | (112-bit) | X25519 | RSA-2048 | 1,692 B | 2,469 B |
| L1-classical-rsa | 1 | X25519 | RSA-3072 | 2,204 B | 2,981 B |
| L1-pq-kex | 1 | X25519MLKEM768 | Ed25519 | 769 B | 1,541 B |
| L1-pq-sig | 1 | X25519 | ML-DSA-44 | 8,089 B | 13,562 B |
| L1-pq | 1 | X25519MLKEM768 | ML-DSA-44 | 8,089 B | 13,562 B |
| L3-classical | 3 | P-384 | ECDSA P-384 | 1,027 B | 1,816 B |
| L3-pq-kex | 3 | X25519MLKEM768 | ECDSA P-384 | 1,027 B | 1,816 B |
| L3-pq | 3 | X25519MLKEM768 | ML-DSA-65 | 11,147 B | 18,398 B |
| L5-classical | 5 | P-521 | ECDSA P-521 | 1,176 B | 1,963 B |
| L5-pq-kex | 5 | ML-KEM-1024 | ECDSA P-521 | 1,176 B | 1,963 B |
| L5-pq | 5 | ML-KEM-1024 | ML-DSA-87 | 15,063 B | 24,950 B |

- **Levels:** NIST security categories.
  - X25519, Ed25519, ECDSA P-256 and RSA-3072 are about 128-bit (level 1);
    P-384 is 192-bit (3); P-521 is 256-bit (5).
  - ML-DSA-44, -65 and -87 are levels 2, 3 and 5.
  - RSA-2048 is below level 1, but common on the web.
  - BoringSSL's only ML-KEM groups are the hybrid X25519MLKEM768 (ML-KEM-768
    is level 3) and ML-KEM-1024 (level 5), so level 1 uses the hybrid too.
- **Chain sent:** the leaf plus the intermediate, DER-encoded; the client
  holds the root, which is not sent. On top of it, the server's
  CertificateVerify carries a signature: 64 B for Ed25519; 2,420, 3,309 and
  4,627 B for ML-DSA-44, -65 and -87. See [Certificate chains](#certificate-chains)
  for the two kinds of chain.
- **The grid** (the `webpki*` experiments): at each level, classical
  (ECDHE with EdDSA or ECDSA), PQ key exchange with a classical signature
  (`-pq-kex`: protects against harvest-now-decrypt-later, which signatures
  are not exposed to; what Chrome and Cloudflare deploy today), and full PQ.
  - BoringSSL's TLS groups are X25519, P-256/384/521, X25519MLKEM768 and
    ML-KEM-1024. X-Wing is in its libcrypto but not a TLS group;
    X25519MLKEM768 combines the same parts (X25519 and ML-KEM-768) and has
    the same sizes on the wire (1,216 B from the client, 1,120 B back), so
    its timings carry over. Level 5 has no hybrid, only ML-KEM-1024.
  - BoringSSL has no Ed448, so EdDSA is only at level 1; levels 3 and 5 use
    ECDSA, which BoringSSL computes much more slowly than Ed25519 (visible on
    `lan`).
- **Single-primitive suites:** `L1-pq-kex` and `L1-pq-sig` change one
  primitive each, to separate the cost of post-quantum key exchange from that
  of post-quantum signatures. `L1-pq-sig` (ML-DSA without ML-KEM) is not a
  sensible deployment and only appears in the bare-chain experiments; it is
  the worst case for the amplification limit, as its classical ClientHello
  fits in one datagram.

### Certificate chains

Both kinds have the shape of a web PKI chain: a root CA (the client's trust
anchor), an intermediate CA and a leaf, all with the suite's algorithm. The
server sends the leaf and the intermediate, which is what about 70% of
popular servers send (Fotouhi Tehrani et al.; most others add a
cross-signed root) and Let's Encrypt's usual chain.

- **Bare** (`work/certs`): only what path validation needs. The handshake
  carries 3 signatures (the two certificates' and CertificateVerify) and 2
  public keys.
- **WebPKI** (`work/certs-webpki`): shaped like a public CA's certificates
  under the CA/Browser Forum Baseline Requirements: organization names,
  18-byte random serial numbers, CA-issuers and CRL URLs, the
  domain-validated policy, and **two embedded SCTs**, as Chrome's
  Certificate Transparency policy asks of certificates valid up to 180 days.
  The handshake then carries 5 signatures and 2 public keys, the count
  Cloudflare and Kampanakis & Childs-Klein give for a typical handshake. The
  ML-DSA chains' SCTs are ML-DSA signatures of the same level (an
  all-post-quantum web PKI, as in Cloudflare's and Chrome's ~14 KB
  estimates for ML-DSA-44); the classical chains' are ECDSA P-256, as
  today's CT logs use. With CertificateVerify, ML-DSA-44's authentication
  data is 16.0 KB (literature: about 14–15 KB of signatures and keys alone);
  RSA-2048's chain is 2.5 KB (Kampanakis & Childs-Klein's "typical 2.5KB
  classical chain").

The SCTs have the real structure (RFC 6962) and size but sign a stand-in
message, as the client does not check them; for ML-DSA, whose SCTs RFC 6962
has no code point for, the algorithm bytes are its TLS SignatureScheme. No
OCSP staple is sent (Let's Encrypt no longer runs OCSP; the count of 5
excludes it). Sources in [LITERATURE.md](LITERATURE.md).

### Network paths

| Path | RTT | Downlink | Uplink | Source |
|---|---|---|---|---|
| lan | 0 | unlimited | unlimited | the cryptography alone |
| broadband | 30 ms | 100 Mbit/s | 20 Mbit/s | WebPageTest "Cable" (28 ms); FCC cable 12–24 ms; Paquin et al. 31 ms (bandwidth: our choice) |
| lte | 70 ms | 12 Mbit/s | 12 Mbit/s | WebPageTest "LTE"; median LTE RTT (Huang et al. 2013) |
| slow4g | 150 ms | 1.6 Mbit/s | 750 kbit/s | Lighthouse and Chrome DevTools "Slow 4G" (75th percentile of 4G) |
| 3g | 300 ms | 1.6 Mbit/s | 768 kbit/s | WebPageTest "3G" (optional) |
| longhaul | 200 ms | 100 Mbit/s | 100 Mbit/s | Paquin et al. 196 ms; Kampanakis & Childs-Klein 200 ms |
| wan-50ms | 50 ms | unlimited | unlimited | knob experiments: delay only |

### Packet loss

Each direction loses packets independently. The loss models are:

| Model | Mean loss | Kind |
|---|---|---|
| bern1, bern3, bern5 | 1%, 3%, 5% | random (Bernoulli) |
| bern10 | 10% | random, stress case |
| ge1, ge3 | 1%, 3% | bursty: a Gilbert model that loses everything in its bad state; bursts of 3 packets on average (our choice) |

- **Why 0–5% plus a 10% stress case:** most connections see under 1% loss,
  Google measured 2.5% retransmissions on average, and Paquin et al. found a
  knee at 3–5%. Rates of 20–40%, as in some earlier papers, are rare on the
  Internet (Sikeridis et al.).
- **Bursty loss uses `gemodel`:** netem's older correlated-loss option is
  known to be flawed.

### Response sizes

| Size | Why |
|---|---|
| 1 KB | a small response: TTFB is mostly handshake |
| 8 KB | median image; median non-resumed QUIC connection (7.8 kB, Cloudflare) |
| 35 KB | median HTML document (HTTP Archive 2025) |
| 100 KB | Paquin et al., Kampanakis & Childs-Klein; 84% of QUIC connections are smaller |
| 1 MB | Paquin et al. |
| 2.4 MB | median desktop page (optional) |

### Experiments

| Experiment | Suites | Paths | Loss | Sizes (runs each) | Runs |
|---|---|---|---|---|---|
| `knobs` | L1-classical, L1-pq-kex, L1-pq, L3-pq, L5-pq | wan-50ms | none | 1 KB (200) | 14,000 |
| `suites` | the 8 L*-classical / L*-pq / L1-pq-kex / L1-pq-sig | lan, broadband, lte, slow4g, longhaul | none | 1, 8, 35 KB (1,000); 100 KB, 1 MB (200) | 136,000 |
| `baselines` | L1-classical, -ecdsa, -rsa2048, -rsa, L1-pq | broadband, lte | none | 1, 35 KB (300) | 6,000 |
| `loss` | L1-classical, L1-pq-kex, L1-pq, L3-pq | broadband, lte, slow4g | the six above | 35 KB (500) | 36,000 |
| `loss-irtt` | L1-classical, L1-pq-kex, L3-pq | wan-50ms | bern5 | 1 KB (1,000) | 21,000 |
| `stall` | L1-pq, L3-pq, L5-pq | wan-50ms | bern5, bern10 | 1 KB (2,000) | 48,000 |
| `webpki` | the 9 of the grid | as `suites` | none | as `suites` | 765,000 |
| `webpki-baselines` | as `baselines` | as `baselines` | none | as `baselines` | 30,000 |
| `webpki-loss` | L1-classical, L1-pq-kex, L1-pq, L5-pq | as `loss` | as `loss` | as `loss` | 180,000 |

- **Chains:** the `webpki*` experiments use the WebPKI chains, the others the
  bare ones. The bare results are a lower bound on the authentication data.
- **Strategies:** the `webpki*` experiments run every configuration with
  each of the five [transport strategies](#transport-strategies),
  interleaved in the same rounds; the others use quiche's limits (or, for
  the knob experiments, the settings below).
- **About 1,000 runs per configuration** is common in the literature
  (Kampanakis & Childs-Klein, Sikeridis et al., NIST NCCoE). The large sizes
  get 200, spread evenly over the rounds.
- **Configurations are interleaved:** within each round they run in a new
  random order.

### Transport limits (knob experiments)

Five QUIC transport settings shape how fast a large server flight can leave
before the client answers:

| Knob | quiche default | Relaxed | Why it matters |
|---|---|---|---|
| Anti-amplification limit (`amp`) | 3 | 1000 | Until the client's address is validated, the server may send at most 3 times the bytes it received (RFC 9000, section 8.1). |
| Initial congestion window (`cwnd`) | 10 packets | 1000 packets | The server may have at most this much data in flight before the first ACKs. |
| UDP payload size (`payload`) | 1350 (as in quiche's examples) | 1472 | Largest datagram; 1472 bytes is the most a 1500-byte IPv4 MTU carries. |
| Initial RTT (`irtt`) | 333 ms | the path's RTT | The RTT estimate before the first sample: it sets the first probe timeouts (PTOs) and, with pacing, the first sending rate. |
| Pacing (`pacing`) | on | off | quiche's pacer spreads packets over the RTT estimate (NIST NCCoE found a 65–70 ms penalty from pacing at the 333 ms initial RTT). |

For each suite, the `knobs` experiment runs these settings:

- `default`: quiche's settings.
- `relax-X`: limit X relaxed alone. If the extra round trips disappear, X was
  the only limit in the way.
- `only-X`: every limit relaxed except X. If extra round trips remain, X alone
  is enough to cause them.
- `all-relaxed`: all five relaxed.
- `payload-1200` and `irtt-100`: the smallest payload QUIC allows, and
  Chromium's initial RTT.

`loss-irtt` repeats the initial-RTT and pacing settings with 5% loss, where
probe timeouts fire.

`stall` measures how often handshakes never complete under loss (see
[Stalled handshakes](#stalled-handshakes)). It crosses the amplification limit
with the initial congestion window: `default`, `relax-amp`, `relax-cwnd` and
`relax-amp-cwnd` (both relaxed, everything else at quiche's defaults). Its
client deadline is 20 s instead of 60 s. A stalled client probes about every
2 RTTs, so it is told apart from a slow handshake by its number of probes
(`analyze.py` counts 20 or more).

### Transport strategies

The knob experiments show that only two limits cost PQ certificates round
trips: the amplification limit and the initial congestion window. Five
strategies deal with them; everything else stays at quiche's defaults:

| Strategy | Amplification factor | Initial window | Client's first flight | RFCs |
|---|---|---|---|---|
| `strict` | 3 | 10 packets | the ClientHello (1 or 2 datagrams) | quiche's defaults, as RFC 9000 §8.1 (MUST) and RFC 9002 §7.2 (SHOULD) |
| `lax` | 20 | 30 packets | the ClientHello | departs from both |
| `padded` | 6 | 30 packets | padded to what the offered signature needs: 3, 4, 5 datagrams for ML-DSA-44, -65, -87; classical signatures none | departs from both, less from the MUST |
| `token` | none: address already validated | 10 packets | the ClientHello | complies with both (RFC 9000 §8.1.3) |
| `retry` | none after a Retry | 30 packets | the ClientHello, twice | departs from RFC 9002's SHOULD |

- **lax** fits both limits to the largest flight, ML-DSA-87's 33.5 KB over
  the WebPKI chain (it needs a factor of 14 behind a two-datagram ClientHello
  and a window of 26 packets), with some margin. 30 packets is also
  Cloudflare's initial window.
- **padded** lets the client earn the allowance instead: the server may send
  amplification factor × what it received. The factor is a balance between
  the two extremes, 20 without padding and 3 with 10 datagrams (12 KB):
  both levers grow by about the same factor. The client pads its first
  flight only as far as the signature algorithm it offers needs, with
  1200-byte datagrams: the server's flight over the WebPKI chain is 18.5,
  24.6 and 33.5 KB for ML-DSA-44, -65 and -87, so 3, 4 and 5 datagrams
  (6 × 3,600, 4,800 and 6,000 B); classical signatures' flights (2–4.3 KB)
  fit behind the ClientHello. A real client knows which algorithms it
  offers, though not the server's exact chain. The window still has to
  grow: even level 1's flight needs about 14 packets.
- **token** is a returning client whose address the server has already
  validated, with a NEW_TOKEN token from an earlier connection (RFC 9000,
  section 8.1.3): no amplification limit from the first packet, and RFC
  9002's window, so it complies with both RFCs. quiche does not implement
  NEW_TOKEN (its server never sends one, and its client cannot put one in its
  first Initial), so the server emulates the validated address by lifting
  the limit (an amplification factor of 1000, which no flight reaches). On
  the wire, the token's few dozen bytes would ride in the client's
  already-padded first Initial.
- **retry** is a first contact validated with a stateless Retry (RFC 9000,
  section 8.1.2), which quiche supports: the server answers the first
  Initial with a Retry and a token, the client sends its ClientHello again
  with the token, and the server, now with the address validated, sends its
  flight without an amplification limit. One more round trip, for every
  suite; the window is lax's and padded's. The harness's token follows
  quiche's example server (the client's IP address and original connection
  ID, unencrypted); a production token is encrypted and a few dozen bytes
  longer.
- Validation lifts only the amplification limit. With `token`'s window of 10,
  the full-PQ flights (14–26 packets) still need a second round trip: at 50
  ms, ML-DSA-44, -65 and -87 took 2.05, 2.05 and 2.07 round trips (`strict`
  2.05, 3.06, 3.07; classical 1.02); with `retry`, every suite took one
  more round trip than with `lax` (5 runs each).
- Smallest values that work, WebPKI chains, 50 ms without loss, with every
  other limit relaxed: amplification L1-pq ≤ 8, L3-pq 12, L5-pq 14 (L1-pq-sig
  16); window L1-pq and L1-pq-sig ≤ 14, L3-pq 20, L5-pq 26. With the bare
  chains: 6, 8, 10 (L1-pq-sig 10) and ≤ 12, 14, 18.
- With `strict`, the WebPKI chains take three round trips for ML-DSA-65 and
  -87 and two for ML-DSA-44.

**Choosing the padding** (`work/fit`, separate namespaces, before the main
runs):

- *No proposal is standardized* (LITERATURE.md, "Client padding and the
  amplification limit"): Huitema suggested following the Initial with a
  padded MTU probe, and noted that it does not lift the initial window;
  repeating the ClientHello and raising the factor (10–15×) were floated;
  nothing was adopted.
- *Free on the five paths:* every amplification factor × padding pair that
  covers the flight — 20 × none, 14 × none, 10 × 3, 7 × 4, 6 × 5, 5 × 6, 4 × 7
  and 3 × 10 datagrams — gave the same TTFB on all five paths, padded
  classical suites included (5 runs each), even on slow4g's 750 kbit/s
  uplink: the padding has crossed the uplink before the client sends
  anything else, a round trip later.
- *Not free on slow uplinks at short RTTs:* it costs about padding bytes ×
  8 / uplink rate − RTT. At 20 ms RTT, padding to 5 datagrams cost a
  classical handshake 19 ms with 1 Mbit/s up and 59 ms with 500 kbit/s
  (none with 2.5 Mbit/s); 10 datagrams cost 68 and 158 ms. At 500 kbit/s,
  ML-DSA-87 padded to 5 datagrams was slower than `strict`. Hence padding
  only the suites that need it.
- *No margin needed under loss:* on broadband with 5% and 10% loss (250 runs
  each), ML-DSA-44 and -87 padded to the exact fit (5 datagrams at factor
  6) had the same median TTFB as `lax` and as 1–2 datagrams more, or factor
  3 with 10–12 datagrams (at 5% loss 95–97 ms, `strict` 125–157 ms); the
  90th percentiles differed within noise. They failed at most once in 250
  runs (the exact fit never), while `strict` lost 2–6% of handshakes to
  stalls.

**How the client pads.** The server counts every datagram it can attribute
to the connection toward its allowance, "including datagrams that contain
packets that are all discarded" (RFC 9000, section 8.1). quiche cannot send
a PADDING-only Initial packet before the handshake (`send_ack_eliciting()`
only takes effect once the connection is established), so `pq-client
--pad N` follows its ClientHello with 1200-byte Handshake packets carrying the
connection's IDs and random bytes, until its first flight has N datagrams.
The server counts them, fails to decrypt them and discards them (quiche
drops undecryptable packets once the connection has processed a valid one).
On the wire and in the server's accounting they are the same as padding;
unlike copies of the ClientHello, they add no redundancy against loss.

### Stalled handshakes

With quiche's defaults, some handshakes with an ML-DSA chain never complete
under loss: 16 of 4,000 L3-pq connections at 5% loss in `loss-irtt`, none of
3,000 with the limits relaxed. qlog traces of reproductions show the
mechanism:

1. The ML-KEM key share makes the ServerHello about 1.2 KB, so it spans two
   Initial packets, and one of them is lost.
2. Meanwhile the server's Handshake packets (the certificate flight) fill its
   congestion window.
3. Without the whole ServerHello, the client has no Handshake keys. It can't
   decrypt those packets, so it never acknowledges them, and the server never
   declares them lost.
4. The lost ServerHello data is queued for retransmission behind that full
   window.
5. The server's probe timeouts probe only the Handshake space, because no
   Initial packet is in flight any more. Those probes are more
   undecryptable data.

Both ends keep acknowledging each other's probes, so neither times out; the
client gives up at its deadline. RFC 9002 (section 6.2.4) recommends probing
"other packet number spaces with in-flight data" because "the peer might only
have receive keys for one of the two". Here the Initial space has data
waiting but none in flight. The benchmark keeps quiche unmodified and reports
these runs as failures.

Step 2 needs a server flight larger than the congestion window, so the
initial window is the trigger: the `stall` experiment never stalled with the
window relaxed, and stalled more often with only the amplification limit
relaxed (see [Results](#handshakes-that-stall)). Some stalled handshakes do
complete, after seconds to a minute, when a probe happens to get through. They
count as successful runs, with 20 or more probes; `analyze.py`'s stall tables
count only those that failed.

The reproduction tools are in `work/livelock`. `repro.py` reruns L3-pq as in
`loss-irtt` (50 ms, 5% loss) with qlog until a handshake fails, and `qtl.py`
prints a trace's timeline. A qlog-enabled copy of
the harness is in `work/livelock/harness`, and two traces are kept. The issue
draft for quiche, `upstream-issue-draft.md`, has not been filed.

## Running

Prerequisites: Rust 1.85+, a C/C++ compiler, CMake and libclang (to build
BoringSSL through the `boring-sys` crate, which generates its bindings with
bindgen), OpenSSL 3.5+ (for the ML-DSA certificates), Python 3, iproute2 and
`sudo` without a password prompt (for the namespaces and netem).

```bash
cd benchmarks/pq-tls
(cd harness && cargo build --release)
# If libclang is not found: set LIBCLANG_PATH to the directory holding
# libclang.so (the `libclang` Python package ships one).

./run.py knobs loss-irtt baselines suites loss   # about a day (bare chains)
./run.py webpki webpki-baselines webpki-loss     # about 5 days
./run.py stall                                   # about 8 hours
./run.py knobs --reps-scale 0.05                 # a quick check
./analyze.py results/*.csv --out results/report.md
./plot.py                                        # bar charts, see below
./plot_transition.py                             # the four summary figures
./plot_literature.py                             # prior work's forms
harness/target/release/crypto-speed              # the primitives' timings
```

The results in this branch are committed compressed: `xz -dk
results/*.csv.xz` restores the CSV files (the uncompressed files are ignored
by git).

`run.py` generates the certificates and the served files in `work/` on its
first run. Options:

- `--reps N`: runs per configuration for every size (default: the
  experiment's, per size); `--reps-scale F` multiplies them;
- `--suites`, `--networks`, `--loss`, `--sizes`, `--knobs`: override an
  experiment's lists, for example `./run.py suites --networks lte --sizes 1KB`;
- `--chain bare|webpki`: override an experiment's certificate chains;
- `--loopback`: no namespaces or shaping, everything on 127.0.0.1 (no root
  needed, but no RTT either).

Each experiment writes `results/<experiment>.csv`, one row per run, and a
JSON file with the design, the command, the git commit, the git tree hash of `quiche/` (identical to
upstream's), whether `quiche/` has local changes, the locked versions of
quiche, `boring` and `boring-sys`, the kernel and the CPU. `analyze.py` turns
one or more CSV files into Markdown tables.

`plot.py` (needs matplotlib and numpy) draws the `webpki` timings as bar
charts in `results/plots/`, with the strategies side by side. There is one
figure per metric: TTFB of the 1 KB response and TTLB of the 1 MB one
(`--ttfb-size` and `--ttlb-size` choose others).

- **Layout:** a row per suite kind (classical, PQ key exchange, full PQ) and a
  column per path. Within each security level, the five strategies stand in
  the same order and color.
- **Marks:** a bar is the median, its whisker ± 1 standard deviation, and two
  markers give the 90th and 99th percentiles. In the PQ rows, a line over
  each bar marks the classical suite's median under the same strategy.
- **Axes:** a path's panels share their y-axis.

`webpki-stats.csv` holds the numbers behind the charts.

`plot_transition.py` (same requirements, after `plot.py`) draws four figures,
`results/plots/transition-*`, on what QUIC needs for post-quantum TLS:

1. **The flights:** each suite's server flight against the amplification
   budgets and initial windows.
2. **Round trips:** handshake round trips per suite and strategy.
3. **Extra TTFB:** each PQ suite's extra TTFB over classical under strict,
   per strategy and path.
4. **Stall rates:** under loss, per strategy and per limit.

`plot_literature.py` (same requirements, after `plot.py`) draws the data in
the forms the prior work uses (see
[LITERATURE.md](LITERATURE.md#how-results-are-presented)), as
`results/plots/literature-*`:

1. **Response size:** the extra TTLB of full PQ over classical, in percent,
   against the response size (as Kampanakis & Childs-Klein, Figs. 10 and
   12). The baseline is the classical suite of the same level under the same
   strategy, so the line shows PQ's cost alone.
2. **Loss rate:** the median TTFB against the loss rate, with 95% intervals
   (as Raavi et al., Fig. 2).
3. **Distribution:** CDFs of the TTFB at one loss rate (`--cdf-loss`,
   default `bern5`), on a logit y-axis so the slowest few percent show.

Under loss, failed runs count as the slowest instead of being dropped.
`literature-loss-stats.csv` holds the numbers behind figures 2 and 3, for
every loss model, the bursty ones included.

`harness/target/release/crypto-speed` times the handshake's public-key
operations in the same BoringSSL (see [On lan](#on-lan-the-cryptography)).

## quiche and the harness

- **quiche** is upstream's `master` as of commit `ac43c0d2` (23 November
  2026), unmodified: this branch only adds `benchmarks/pq-tls/`. Every
  result file records the git tree hash of `quiche/`
  (`504c2e09…`), which matches upstream's.
- **TLS** is quiche's default: BoringSSL through the `boring` crate,
  version 5.6.0 (locked in `harness/Cargo.lock`). `boring-sys` 5.6.0 bundles
  BoringSSL from October 2026 (`BORINGSSL_API_VERSION` 44), which has ML-KEM
  and ML-DSA in TLS, and always applies its `boring-pq.patch`. That patch
  adds the legacy Kyber draft groups and backports two ML-DSA changes:
  ML-DSA is advertised only in TLS 1.3, and clients accept it by default.
  Neither changes the forced suites measured here.
- **Harness** (`harness/`, a Cargo workspace of its own so that quiche's
  stays untouched): an HTTP/3 client (`pq-client`) and server (`pq-server`)
  adapted from quiche's `examples/http3-client.rs` and `http3-server.rs`.
  - TLS settings (groups, signature algorithms, certificates, the client's
    trust anchor) go through `Config::with_boring_ssl_ctx_builder`, the hook
    quiche provides for a custom BoringSSL context. The client verifies the
    server's chain and name: a wrong root or name fails the handshake.
  - The transport settings use quiche's `Config` setters:
    `set_max_amplification_factor`, `set_initial_congestion_window_packets`,
    `set_max_send_udp_payload_size` / `set_max_recv_udp_payload_size`,
    `set_initial_rtt` and `enable_pacing`.
  - Pacing: quiche's pacer gives each packet a send time (`SendInfo.at`).
    quiche's own server hands it to the kernel (`SO_TXTIME`), which netem
    does not apply, so the harness holds each packet until its send time,
    to within 1 ms: its event loop's timers have millisecond resolution.
    Linux's `fq` scheduler also sends in small bursts. With `--pacing off`,
    packets leave as soon as quiche produces them.
  - With `--pad N`, the client pads its first flight to N datagrams; with
    `--retry on`, the server validates new clients with a stateless Retry
    (see [Transport strategies](#transport-strategies)).
  - The client sends its whole first flight before waiting for the server.
    The example sends a single datagram and then waits, so a ClientHello too
    large for one datagram — any with an ML-KEM key share — would take an
    extra round trip; real clients send the whole flight at once.
  - The client records the negotiated group and signature algorithm (from a
    BoringSSL handshake callback) and prints its timings as one line of JSON
    on stderr: handshake, TTFB, TTLB, body size, certificate chain size, and
    packet and datagram counts, in total and when the handshake completed.
    It counts datagrams itself, padding included, as the anti-amplification
    limit counts them (quiche's byte counts leave padding out).
  - After the last response it sends CONNECTION_CLOSE and exits, without
    waiting out the draining period, which is not measured.
  - With `--deadline`, it gives up after that long (60 s in `run.py`) and
    reports how far it got: handshake, bytes received, probe timeouts, lost
    packets, and the connection's state and error codes. Such runs count as
    failed.

- **crypto-speed** (`harness/src/bin/crypto-speed.rs`) calls BoringSSL
  through `boring-sys`. It times key generation, key agreement or
  encapsulation, signing and verification for X25519, Ed25519, P-256/384/521,
  ML-KEM-768/1024 and ML-DSA-44/65/87.

quiche sends at most 1200-byte datagrams until the handshake completes,
whatever the configured payload size
(`Connection::max_send_udp_payload_size`), so during the handshake the
payload size only changes the congestion window, which quiche counts as
packets × payload size.

## Results

All the experiments ran between 25 November and 2 December 2026, on
unmodified upstream quiche (`ac43c0d2`). There were 1,236,000 runs, of which
1,133 failed.

Where to find the results:

- The full tables, with bootstrap confidence intervals, are in
  [results/report.md](results/report.md), from `analyze.py`. The report
  starts with a summary.
- The raw data is in `results/*.csv.xz`, with the design and environment of
  each experiment in `results/*.json`.
- The bar charts of the `webpki` timings are in [results/plots](results/plots).
- `results/daily-*.md` are the reports written while the runs progressed.

The four figures below summarize what QUIC needs for post-quantum TLS
(`plot_transition.py`):

![The server's handshake flight against the amplification budgets and initial windows](results/plots/transition-1-flight.png)

![Handshake round trips per suite and strategy](results/plots/transition-2-round-trips.png)

![Extra TTFB of PQ suites over classical under strict, per strategy and path](results/plots/transition-3-ttfb.png)

![Stalled handshakes under loss, per strategy and per limit](results/plots/transition-4-stalls.png)

The same data in the forms the prior work uses (`plot_literature.py`; see
[LITERATURE.md](LITERATURE.md#how-results-are-presented)):

![Extra TTLB of full PQ over classical against the response size, per strategy and path](results/plots/literature-1-size.png)

- **Response size:** with the window raised (lax, padded, retry), full PQ adds
  under 10% to the time to last byte at every size on broadband, lte and
  longhaul. On those paths, under strict, it adds 50-98% at 1 KB, and still
  9-24% at 1 MB.
  - token, limited only by the window, behaves like Kampanakis &
    Childs-Klein's TCP with a window of 10 (their Fig. 4b): its extra round
    trip is gone by 100 KB on broadband and longhaul.
  - On slow4g sending the larger flight takes time under every strategy,
    but its share falls to 1-5% at 1 MB.
  - Kampanakis & Childs-Klein measured 4-5% at 300 KiB over 1 Mbit/s with a
    window of 20 (Table II).

![Median TTFB against the loss rate, per strategy](results/plots/literature-2-loss.png)

- **Loss rate:**
  - Up to 3% loss, lax and padded keep L1-pq's median at its no-loss value,
    below strict's and token's.
  - At 10%, strict and retry have the highest medians, for both PQ suites on
    every path.
  - Up to 5% loss, the classical and PQ-key-exchange medians differ only by
    retry's extra round trip; at 10% they spread.

![CDFs of TTFB at 5% loss, per strategy](results/plots/literature-3-cdf.png)

- **Distribution at 5% loss:** the strategies differ most in the tail.
  - Under strict and token, 2-4% of L1-pq handshakes never finished within
    60 s; under lax, padded and retry, none failed.
  - Under strict, 3-4% of L5-pq handshakes took over 10 s, against 1% or
    less under the other strategies.
  - The classical and PQ-key-exchange suites have no such tail.

### Round trips

Handshake medians in round trips, `webpki` (WebPKI chains), longhaul (200 ms,
100 Mbit/s, where sending the flight takes little time):

| Suite | Server flight | strict | lax | padded | token | retry |
|---|---|---|---|---|---|---|
| L1/L3/L5-classical | 2–4.3 KB | 1.0 | 1.0 | 1.0 | 1.0 | 2.0 |
| L1-pq (ML-DSA-44) | 18.5 KB | 2.0 | 1.0 | 1.0 | 2.0 | 2.0 |
| L3-pq (ML-DSA-65) | 24.6 KB | 3.0 | 1.0 | 1.0 | 2.0 | 2.0 |
| L5-pq (ML-DSA-87) | 33.5 KB | 3.0 | 1.0 | 1.0 | 2.0 | 2.0 |

- **PQ key exchange never adds a round trip.** This requires the client to
  send its whole two-datagram ClientHello at once. On slow4g's 750 kbit/s
  uplink, the second datagram costs `pq-kex` 6–8% of TTFB.
- **PQ signatures add round trips, and only two limits cause them:** the
  amplification limit and the initial congestion window.
  - `knobs` relaxed every limit alone and in combination (bare chains, 50
    ms).
  - The payload size had no effect.
  - The initial RTT and pacing added no round trips. Under loss, the initial
    RTT changes the means and the tails but not the medians: it sets the
    first probe timeouts (`loss-irtt`).
- **lax and padded give a one-round-trip handshake for every suite**, on
  every path.
  - padded matches lax in every cell, so an amplification factor of 6 is
    enough, together with exact-fit padding of the client's flight to 3, 4
    or 5 datagrams.
- **token** removes the amplification limit but keeps RFC 9002's window of
  10 packets, so full PQ still takes 2 round trips.
- **retry** adds a round trip to every suite.
- **With WebPKI chains, classical RSA-3072 also takes 2 round trips under
  strict** (`webpki-baselines`: +33 ms on broadband, +74 ms on lte, against Ed25519).
  token brings it back to 1. RSA-2048, ECDSA P-256 and Ed25519 fit in 1
  under strict.

### TTFB and TTLB

TTFB of a 1 KB response, full PQ against classical at the same level
(`webpki`, medians):

| | lan | broadband | lte | slow4g | longhaul |
|---|---|---|---|---|---|
| L1-pq, strict | +82% | +51% | +55% | +65% | +50% |
| L1-pq, lax/padded | +76% | +3% | +9% | +26% | +0% |
| L5-pq, strict | −72% | +70% | +89% | +102% | +95% |
| L5-pq, lax/padded | −73% | −10% | +8% | +45% | −2% |
| L5-pq, token | −72% | +31% | +48% | +77% | +47% |

- **What remains under lax and padded is the time to send the flight** over
  the rate-limited paths: 12 Mbit/s on lte, 1.6 Mbit/s on slow4g.
- **On lan, the differences are CPU time**, a few milliseconds. Full PQ beats
  classical at levels 3 and 5 only because BoringSSL computes P-384 and P-521
  slowly (see [On lan](#on-lan-the-cryptography)).
- **A window of 30 also shortens large responses.** The 1 MB TTLB under lax
  drops by these amounts against strict:

  | | broadband | lte | slow4g | longhaul |
  |---|---|---|---|---|
  | classical suites | 46 ms | 83 ms | 77 ms | 381 ms |
  | full PQ | 73–95 ms | 158–191 ms | 171–256 ms | 581–765 ms |

- **Under a window of 10, large-response TTLB understates the PQ handshake's
  cost.**
  - quiche's Cubic grows its window from ACKs only when the sender is not
    app-limited (`recovery/congestion/cubic.rs`, `on_packet_acked`). An
    amplification-limited server is app-limited.
  - A PQ flight that fills the window does grow it, so the transfer that
    follows starts one round trip ahead.
  - On longhaul under strict, L5-pq's TTFB is 392 ms above classical, but its
    1 MB TTLB only 206 ms. With a window of 30, the transfer after the first
    byte takes the same time for every suite.
  - The code path is confirmed, and the timings fit it, but this hasn't been
    traced per run.

### On lan: the cryptography

On lan, full PQ is faster than classical at levels 3 and 5 (L5: 3.5 against
12.6 ms TTFB), but slower at level 1 (2.4 against 1.3 ms). `crypto-speed`
shows why. It times each operation in microseconds, in the benchmark's
BoringSSL, on the machine that ran the benchmark (a QEMU virtual CPU):

| | keygen | ECDH / decap | encap | sign | verify |
|---|---|---|---|---|---|
| X25519, Ed25519 | 27 | 43 | | 28 | 56 |
| P-256 | 12 | 62 | | 25 | 73 |
| P-384 | 501 | 541 | | 585 | 578 |
| P-521 | 1,266 | 1,369 | | 1,484 | 1,468 |
| ML-KEM-768 / -1024 | 36 / 53 | 33 / 43 | 22 / 28 | | |
| ML-DSA-44 / -65 / -87 | | | | 262 / 398 / 478 | 69 / 110 / 182 |

A handshake needs these operations:

- the client's key share and the server's (two keygens, or one keygen and
  one encapsulation);
- two key agreements (or one decapsulation);
- the server's CertificateVerify signature;
- three verifications by the client: the two certificates and
  CertificateVerify. The SCTs are not checked.

Summed per suite, these account for the lan TTFB:

| Suite | Cryptography | lan TTFB | Rest |
|---|---|---|---|
| L1-classical | 0.34 ms | 1.3 ms | 1.0 ms |
| L1-pq | 0.70 ms | 2.4 ms | 1.7 ms |
| L3-classical | 4.40 ms | 5.5 ms | 1.1 ms |
| L3-pq | 0.96 ms | 2.9 ms | 1.9 ms |
| L5-classical | 11.16 ms | 12.6 ms | 1.4 ms |
| L5-pq | 1.15 ms | 3.5 ms | 2.4 ms |

- **The NIST curves above P-256 are slow in this BoringSSL.** Every P-521
  operation costs about 1.4 ms, 20–100× more than P-256's, so most of
  classical L3 and L5's time is ECDH and ECDSA.
- **For full PQ, the cryptography is about 1 ms.** The rest grows with the
  flight: encrypting, sending and receiving its 17–30 datagrams.
- **The comparison at levels 3 and 5 is a property of BoringSSL, not of PQ.**
  OpenSSL 4.1 computes P-521 2.5–4.6× faster on the same machine (sign 0.32
  ms, verify 0.62 ms, ECDH 0.37 ms). Deployments rarely use P-384 or P-521.
- **On the emulated paths these are a few milliseconds** against 60–800 ms.

### Handshakes that stall

The [stall](#stalled-handshakes) occurs only when the server's handshake
flight is limited by the congestion window.

**`stall`** (bare chains, wan-50ms, 5% and 10% loss, 4,000 runs per cell). The
cells count stalled runs, both the handshakes that failed and those that
completed late:

| | default (amp 3, cwnd 10) | amp 1000 | cwnd 1000 | both 1000 |
|---|---|---|---|---|
| L1-pq | 31 | 127 | 0 | 0 |
| L3-pq | 57 | 77 | 0 | 0 |
| L5-pq | 54 | 67 | 0 | 0 |

- **Relaxing the window removes the stall:** 0 in 24,000 runs.
- **Relaxing only the amplification limit makes it more frequent** (up to 4×
  for L1-pq), since the server then fills its window at once.

**`webpki-loss`** (WebPKI chains, 35 KB, broadband, lte and slow4g, 6 loss
models, 9,000 runs per cell). Each cell gives failed + late runs:

| | strict | lax | padded | token | retry |
|---|---|---|---|---|---|
| L1-pq | 213 + 23 (2.6%) | 0 | 0 | 137 + 40 (2.0%) | 1 (0.01%) |
| L5-pq | 24 + 202 (2.5%) | 8 + 77 (0.9%) | 5 + 79 (0.9%) | 17 + 97 (1.3%) | 4 + 75 (0.9%) |
| L1-classical, L1-pq-kex | 0 | 0 | 0 | 0 | 0 |

- **A window of 30 is enough for L1-pq's 18.5 KB flight.** It is not quite
  enough for L5-pq's 33.5 KB flight, about 28 datagrams.
- **Most L5-pq stalls end late**, after 2–60 s (median 16 s).
- **With the bare chains** (`loss`), L3-pq stalled in 2.5% of its runs and
  L1-pq in 0.9%. The classical and `pq-kex` suites never did.
- **Under loss, lax and padded keep their round trip of advantage.** At 5%
  loss, L5-pq's median TTFB goes from strict to lax as follows:
  - broadband: 157 → 97 ms;
  - lte: 366 → 237 ms;
  - slow4g: 872 → 651 ms.

### Other observations

- **Under random loss, classical has the worst TTFB tail.**
  - At 5% loss, about 10% of classical handshakes wait one full probe
    timeout, about 1 s from the 333 ms initial RTT. Each PQ suite sees about
    1%.
  - On broadband, the p90 TTFB is 1,063 ms for classical and 269–299 ms for
    PQ.
  - The likely reason: a lost one-datagram flight has no RTT sample yet. The
    PQ suites' multi-datagram flights get their surviving datagrams
    acknowledged and recover in about one RTT.
  - This does not hold under bursty loss. It hasn't been traced per run.
- **109 `webpki-loss` runs (0.06%) failed without stalling**, across all
  suites, 100 of them under bursty loss. Their handshakes reached the
  client's 10 s idle timeout after 3 probe timeouts. retry had 51 of them.
- **Unexplained so far:**
  - On lan, retry costs the classical and `pq-kex` suites 3–13% (up to 1.5
    ms).
  - With the bare chains, L5-pq takes 3 round trips on longhaul and at 50
    ms, against 2 on the other paths, with the same packet counts.
