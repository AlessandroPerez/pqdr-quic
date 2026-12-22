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
| L1-pq-mixed | 1 | X25519MLKEM768 | ML-DSA-44 leaf, ML-DSA-65 intermediate, ML-DSA-87 root | – | 17,340 B |
| L1-pq-mtc | 1 | X25519MLKEM768 | ML-DSA-44 key in an MTC-sized leaf (emulated) | – | 2,439 B |
| L5-pq-mtc | 5 | ML-KEM-1024 | ML-DSA-87 key in an MTC-sized leaf (emulated) | – | 3,719 B |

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
- **Mixed and MTC suites** (December 2026, WebPKI only): see
  [Experiments for the open questions](#experiments-for-the-open-questions-december-2026).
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
| ge1, ge3 | 1%, 3% | bursty: a Gilbert model that loses everything in its bad state; bursts of 3 packets on average (our choice), counted in packets, not time |
| bern10-up | 10% on the uplink only | random; the server's packets all arrive, so the first flight's losses show alone (`first-flight-parity`) |
| bern5-up | 5% on the uplink only | the same at half the rate (`first-flight-parity-paths`) |

- **Why 0–5% plus a 10% stress case:** most connections see under 1% loss,
  Google measured 2.5% retransmissions on average, and Paquin et al. found a
  knee at 3–5%. Rates of 20–40%, as in some earlier papers, are rare on the
  Internet (Sikeridis et al.).
- **Bursty loss uses `gemodel`:** netem's older correlated-loss option is
  known to be flawed.
- **netem's Gilbert model is clocked by packets, not by time.** A burst
  lasts the same number of packets however sparse the traffic, so across
  probe timeouts (1 to 4 s apart) a 6- or 10-packet burst becomes an
  outage of seconds, which ends some handshakes at the idle timeout,
  classical ones as often as PQ ones: 1-4% of the runs at bursts of 6 and
  10 packets, 0.3% at 3 (ge3), 0.1% or less at 2. See [Loss burst
  length](#loss-burst-length). Random loss is not affected.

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

### Runs by experiment

The emulated runs behind the paper's results, in handshakes (691 failed):

| Experiments | Runs |
|---|---:|
| Main grid: suites, paths, limits | 765,000 |
| Chains, settings, model, other solutions | 243,200 |
| Filled first flight: gains, costs, loss | 154,850 |
| Erasure code, announced size | 108,480 |
| Queues, windows, RTT estimate | 39,600 |
| Second client | 46,660 |
| Ten server stacks | 29,660 |
| **Total** | **1,387,450** |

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
- **Each limit costs a round trip of its own** (`window-only`, WebPKI
  chains, longhaul, no loss, 1 KB, 100 runs per cell; none of the 2,500
  runs failed). `iw30` is factor 3 with a 30-packet window and no fill,
  `token-iw30` a validated address with a 30-packet window. Median
  handshake in round trips of the path:

  | Suite | strict | token | iw30 | token-iw30 | padded-3 |
  |---|---|---|---|---|---|
  | L1-classical | 1 | 1 | 1 | 1 | 1 |
  | L1-pq-kex | 1 | 1 | 1 | 1 | 1 |
  | L1-pq | 2 | 2 | 2 | 1 | 1 |
  | L3-pq | 3 | 2 | 2 | 1 | 1 |
  | L5-pq | 3 | 2 | 2 | 1 | 1 |

  The larger window alone left two round trips at every ML-DSA level, as
  the token alone did; only both together, or the fill with the larger
  window (`padded-3`), gave one.
- Smallest values that work, WebPKI chains, 50 ms without loss, with every
  other limit relaxed: amplification L1-pq 8, L3-pq 11, L5-pq 14 (L1-pq-sig
  16); window L1-pq and L1-pq-sig 14, L3-pq 19, L5-pq 25. These are what
  S <= min(aC, W) gives (C = 2,400 bytes, W in 1,350-byte packets); the
  first sweep tried only even values and reported 12, 20 and 26. Rechecked
  on 15 December 2026 with `work/fit/fitcheck.py` (5 runs per value: factor
  7, 8, 10-14 and windows 13, 14, 19, 20, 25, 26). Factor 7, 10 and 13 took
  two round trips for L1-pq, L3-pq and L5-pq, and window 13 for L1-pq; the
  windows just below 19 and 25 were not run (the equation gives 18.2 and
  24.8 packets), only 14 and 20, which took two. With the bare chains: 6,
  8, 10 (L1-pq-sig 10) and ≤ 12, 14, 18.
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
draft for quiche, `upstream-issue-draft.md`, has not been filed. A fix that
lets a probe timeout also probe the Initial space removed every stall in
10,800 runs, on the branch `pq-quic-fixes`; quiche's loss-timer bug (RFC 9002
erratum 9169) should not be fixed without it (see [The stall and loss-timer
fixes](#the-stall-and-loss-timer-fixes-patched-quiche)).

### Experiments for the open questions (December 2026)

A second set of experiments, run on kernel 7.3.6 (the first set ran on
7.2.15). All use the WebPKI chains and quiche unmodified. `kernel-check`
repeated a slice of `webpki` (L1-classical, L1-pq, L5-pq; strict and
padded; broadband, lte, slow4g; 200 runs each) on the new kernel: every
median handshake and TTFB was within 0.3 ms (0.1%) of the first set's, so
the two sets compare directly.

| Experiment | Question | Suites | Paths | Loss / queue | Configurations | Runs each | Runs |
|---|---|---|---|---|---|---|---|
| `amplification` | What does a spoofed source address receive? | L1-classical, L1-pq, L3-pq, L5-pq | lan | none | the strategies, `padded-3`, `copies`, `copies-3`, `keyshares-3` | 5 | 180 |
| `kernel-check` | Same machine after the kernel update? | L1-classical, L1-pq, L5-pq | broadband, lte, slow4g | none | strict, padded | 200 | 3,600 |
| `first-flight` | What can fill a compliant first flight? | the five of `knobs` | broadband, lte, slow4g, longhaul | none | strict, lax, padded, padded-3, copies-3, keyshares-3 | 150 | 18,000 |
| `first-flight-loss` | Do copies help under loss? | L1-classical, L1-pq, L5-pq | broadband, lte | bern5, bern10, ge3 | padded, copies, padded-3, copies-3, keyshares-3 | 200 (35 KB) | 18,000 |
| `certs` | Compression, suppressed intermediates, mixed levels, MTC | L1-classical, L1-pq, L3-pq, L5-pq, L1-pq-mixed, L1-pq-mtc, L5-pq-mtc | lte, longhaul | none | strict ± brotli ± suppression | 100 | 5,600 |
| `hint` | Padding sized by the client's table or by the server | as `certs` | lte, longhaul | none | strict, padded-3, hinted-3, each with brotli or suppression | 60 | 5,880 |
| `bottleneck` | Is a 30-packet initial window safe? | L1-classical, L1-pq, L5-pq | lte, slow4g | drop-tail 1 and 0.5 BDP, fq_codel, CAKE; 0 or 1 competing TCP flow | strict, lax, padded-3, copies-3 | 80 (35 KB) | 15,360 |
| `bottleneck-competing` | The same with the competing flow sending one packet per buffer | L1-classical, L1-pq, L5-pq | lte, slow4g | drop-tail 1 and 0.5 BDP; 1 competing TCP flow | strict, lax, padded-3, copies-3 | 80 (35 KB) | 3,840 |
| `bottleneck-app` | Is the 30-packet window safe when only the handshake flight may use it? | L1-classical, L1-pq, L5-pq | lte, slow4g | drop-tail 1 and 0.5 BDP; no competing flow | strict, padded-3, padded-3-app10, renum-pads-10-iw30, renum-pads-10-iw30-app10 | 80 (35 KB) | 4,800 |
| `resume` | How much of the cost survives resumption and 0-RTT? | the five of `knobs` | broadband, lte, slow4g, longhaul | none | strict, strict-resume, strict-0rtt | 100 | 6,000 |
| `burst` | Does the loss burst length matter? | L1-classical, L1-pq, L5-pq | broadband, lte | 3% in bursts of 2, 6, 10 | strict, padded, copies | 200 (35 KB) | 10,800 |
| `cc` | CUBIC against BBRv2 | L1-classical, L1-pq, L5-pq | broadband, lte, slow4g, longhaul | none | strict, lax, padded, each with BBRv2 | 100 (35 KB), 40 (1 MB) | 10,080 |
| `cpu` | The handshake's CPU time, client and server | 14, classical and PQ, MTC | lan | none | lax, client and server pinned to a core each | 500 | 7,000 |
| `first-flight-parity` | Parity datagrams of an erasure code instead of copies | L1-pq, L5-pq | broadband | bern10-up, bern5, ge3 | copies, parity, copies-3, parity-3, keyshares-3, keyshares-parity-3 | 500 | 18,000 |
| `first-flight-parity-paths` | The same on longer paths, at two rates of uplink loss | L1-pq, L5-pq | lte, longhaul | bern5-up, bern10-up | as `first-flight-parity` | 500 | 24,000 |
| `first-flight-five`, `first-flight-five-1pc` | What a five-datagram flight should hold, at the default factor and window, with a ClientHello of two or three datagrams | L3-pq-mtc | lte | bern5-up, bern5, ge3; bern1-up | pads-5, renum-pads-5, parity0-5, and each with `--key-shares all` (at 1% only these) | 500; 1,000 | 12,000 |
| `parity-interop` | Parity at servers without a decoder, and parity that overtakes the ClientHello | L1-pq, L3-pq, L5-pq | lte, longhaul | none | parity-3, parity-3-first, parity-3-nodec, parity-3-nodec-first, ngtcp2-padded-3, ngtcp2-parity-3, ngtcp2-parity-3-first | 100 | 4,200 |
| `trace` | Do packet traces count the round trips we derive from the duration? And does the fill need the larger window? | the nine of `webpki` | broadband, lte, slow4g, longhaul | none | strict, token, iw30, token-iw30, retry, lax, padded-3, copies-3-iw10, parity-3-iw10; client-side tcpdump (`--pcap`) | 10 (1 KB) | 3,240 |
| `pessimistic` | The pessimistic fill: every first flight filled to the client's initial window (10 datagrams) with copies, at the server's default window and at 30 packets; parity in the same room | the five of `first-flight` | broadband, lte, slow4g, longhaul | none | strict, copies-10, iw30, copies-10-iw30, parity-10-iw30 | 100 (1 KB, 35 KB) | 20,000 |
| `pessimistic-cpu` | What each fill costs in CPU at the client (sending, encoding parity) and at the server (receiving, decoding) | the five of `first-flight` | lan | none | strict, iw30, padded-3, copies-3, parity-3, copies-10, copies-10-iw30, parity-10-iw30; client and server pinned to a core each | 300 | 12,000 |
| `interop-credit` (`interop_credit.py`) | Which of ten QUIC servers count a fill datagram toward the amplification budget, by fill type and arrival order | oversized ECDSA P-256 chain | lan, broadband | none | none, copies, Handshake- and 0-RTT-typed padding and parity; after, between and ahead of the ClientHello | 8 | 2,400 |
| `ngtcp2` | Does another QUIC stack's server take the same round trips? | the five of `knobs` | broadband, lte, slow4g, longhaul | none | strict (quiche), ngtcp2, ngtcp2-padded-3, ngtcp2-retry | 100 | 8,000 |
| `ngtcp2-loss` | Does it stall under loss as quiche does? | L1-pq, L3-pq, L5-pq (bare chains) | wan-50ms | bern5, bern10 | strict (quiche), ngtcp2 | 600 | 7,200 |
| `fill` | The fill as valid Initial packets against byte-identical copies, at the default window and at 30 packets | the five of `first-flight` | broadband, lte, slow4g, longhaul | none | strict, copies-10, renum-10, pings-10, iw30, renum-10-iw30, parity0-10-iw30 | 50 (1 KB, 35 KB) | 14,000 |
| `fill-bare`, `fill-small`, `fill-ngtcp2` | The same fill over bare chains, MTC-sized leaves and a mixed chain, at quiche and ngtcp2 | L1-pq, L3-pq, L5-pq (bare); L1-pq-mtc, L3-pq-mtc, L5-pq-mtc, L1-pq-mixed; the five of `first-flight` | broadband, lte, slow4g, longhaul | none | strict, renum-10, iw30, renum-10-iw30, ngtcp2, ngtcp2-renum-10 | 100 | 19,200 |
| `fill-loss` | The fill under loss, on the uplink and both ways | L1-pq, L3-pq, L5-pq | lte, longhaul | bern1-up, bern5-up, bern5 | strict, renum-10, iw30, renum-10-iw30, pings-10-iw30, parity0-10-iw30 | 300 | 32,400 |
| `fill-cpu` | CPU of each fill, client and server | the five of `first-flight` | lan | none | strict, iw30, copies-10, renum-10, pings-10, and with iw30; parity0-10-iw30, parity-10-iw30; pinned | 300 | 15,000 |
| `fill-reflection` | What a silent client receives behind each fill | the five of `first-flight` | lan | none | strict, copies-10, renum-10, pings-10, renum-10-iw30, ngtcp2, ngtcp2-renum-10 | 5 | 175 |
| `interop-handshake` (`interop_handshake.py`) | Do ten QUIC servers complete the handshake behind each fill, in each order of arrival, and in how many round trips? | two ECDSA chains (10.5 and 24.6 KB flights) | broadband, longhaul | none | none, renumbered, pings, padding, renumbered+padding, copies, Handshake- and 0-RTT-typed parity; after, between and ahead of the ClientHello | 5 | 4,370 |
| `interop-handshake-xl` (`interop_handshake.py --chains xl`) | Does a 33.5 KB flight take one round trip behind the fill at servers with their default windows? | one ECDSA chain (33.5 KB flight), nine servers | broadband, longhaul | none | none, renumbered, padding, renumbered+padding; after, between and ahead of the ClientHello | 5 | 900 |
| `fill-loss3`, `fill-ngtcp2-loss`, `fill-ngtcp2-loss2` | The recommended fill under loss at ngtcp2, and at 3% loss at both servers (`-loss2`: the ngtcp2 rows behind the fill again, with the corrected client) | L1-pq, L3-pq, L5-pq | lte, longhaul | bern3; bern5-up, bern5 | strict, renum-pads-10, ngtcp2, ngtcp2-renum-pads-10 | 300 | 7,200; 7,200; 5,400 |
| `fill-rp-bare`, `fill-rp-small` | One renumbered copy, then PADDING, over the chains of `fill-bare` and `fill-small` | as those | broadband, lte, slow4g, longhaul | none | strict, renum-pads-10, renum-pads-10-iw30, ngtcp2, ngtcp2-renum-pads-10 | 100 | 6,000; 8,000 |
| `interop-aioquic-client`, `interop-aioquic-client-loss` (`interop_handshake.py --client aioquic [--loss bern5]`) | The fill written inside aioquic's stack: round trips, the stack's window, losses and probe timeouts | two ECDSA chains (10.5 and 24.6 KB flights), ten servers | broadband, longhaul; lte | none; bern5 | none, padding, renumbered, renumbered+padding, after the ClientHello | 10; 40 | 1,520; 3,040 |
| `interop-aioquic-sizes`, `-iw30`, `-iw30-b` (`interop_handshake.py --client aioquic --sizes ... [--server-cwnd 30]`) | Does the fill inside a stack gain the round trips of the first client, for every flight size? | ten ECDSA chains sized to the flights of the ML-DSA chains (6.5-33.9 KB), quiche and ngtcp2; quiche with a 30-packet window | broadband, lte, slow4g, longhaul | none | none, renumbered+padding | 40 (`-iw30-b`: slow4g and longhaul again) | 6,400; 3,200; 1,600 |
| `interop-aioquic-loss2` (`--client aioquic --loss ... --server-cwnd 30`) | The fill inside a stack under loss, at quiche (default and 30-packet window) and ngtcp2 | one ECDSA chain (24.6 KB flight) | lte | bern5-up, bern3, bern5 | none, renumbered+padding | 300 | 5,400 |
| `interop-aioquic-pq`, `-iw30` (`interop_handshake.py --client aioquic --chains pq-... [--server-cwnd 30]`) | The central table with real ML-DSA chains and a client that verifies them, filling inside its stack | run.py's ten ML-DSA chains (WebPKI, mixed, bare, MTC-sized), served by quiche and ngtcp2; quiche with a 30-packet window | broadband, lte, slow4g, longhaul | none | none, renumbered+padding | 40 | 6,400; 3,200 |
| `interop-aioquic-pq-loss` (`--chains pq-w65 --loss ...`) | The same client and ML-DSA-65's WebPKI chain under random and bursty loss | quiche, ngtcp2; quiche with a 30-packet window (bern5, ge3) | lte | bern5-up, bern5, ge3, ge3-b10 | none, renumbered+padding | 300 | 6,000 |
| `interop-aioquic-client30` (`--client aioquic --chains small,large,xl`) | The fill inside a stack at ten servers, with enough runs per cell to see variance | three ECDSA chains (10.5, 24.6, 33.5 KB flights) at ten servers (aioquic: the first only) | broadband, longhaul | none | none, padding, renumbered, renumbered+padding | 30 | 6,720 |
| `internet-fill`, `internet-fill-mldsa` (`internet_fill.py`) | Do filled first flights complete at public servers, and what do the servers send back? | 33 public HTTP/3 servers (classical chains) and one public server with an ML-DSA-87 chain | the Internet, one vantage point, IPv4 | as found | ClientHello alone; renumbered+padding to 4, 7, 10 datagrams; padding to 10 | 20 | 3,300; 100 |
| `interop-handshake-30` (`interop_handshake.py --reps 30`) | The ten-server table at 30 runs per cell, every fill in every order | one ECDSA chain (10.5 KB flight), ten servers | longhaul | none | none; renumbered, pings, padding, renumbered+padding, parity, parity-0rtt in three orders; copies in two | 30 | 6,300 |
| `interop-aioquic-orders` (`--client aioquic --orders ...`) | The same orders of arrival for the fill written inside aioquic's stack | one ECDSA chain (10.5 KB flight), ten servers | longhaul | none | none; padding, renumbered, renumbered+padding in three orders | 30 | 3,000 |
| `interop-aioquic-smtc` (`--client aioquic --sizes smtc=8460`) | A flight the size of a standalone Merkle Tree Certificate's (11.3 KB) | one ECDSA chain, quiche and ngtcp2 | broadband, lte, slow4g, longhaul | none | none, renumbered+padding | 40 | 640 |
| `interop-aioquic-pq-loss-b` (`--chains pq-w65 --loss ... --reps 700`) | 700 more runs per cell at ngtcp2, for intervals on the tail | ML-DSA-65 WebPKI chain, ngtcp2 | lte | bern5, ge3-b10 | none, renumbered+padding | 700 | 2,800 |
| `internet-fill-delay`, `internet-fill-order` (`internet_fill.py --delay 0.05`) | Round trips at public servers, behind a delay added at the client; why some handshakes meet a probe timeout | 33 public HTTP/3 servers; three of them | the Internet, one vantage point, IPv4, 50 ms held at the client each way | as found | ClientHello alone, once-4, once-10, pads-10; ClientHello alone | 20 | 2,640; 60 |
| `bottleneck-carry` | The window for the handshake flight alone, with the handshake flight's losses charged to the response's window | L1-classical, L3-pq, L5-pq | lte, slow4g (queues of 16 packets and half a BDP) | none | strict, renum-pads-10, renum-pads-10-iw30, renum-pads-10-iw30-app10 | 40 (1 KB), 60 (35 KB) | 4,800 |
| `rtt-estimate` | The server's RTT estimate when the response starts, and the response's time, behind a filled first flight | L1-classical, L3-pq-mtc, L3-pq | lte, thinup, longhaul | none | strict, renum-pads-10, renum-pads-10-iw30-app10, each also with BBRv2 (the last as one window of 30) | 40 (35 KB), 20 (1 MB) | 3,240 |
| `bottleneck-paced` | A 30-packet window paced by quiche's BBRv2 against Cubic's burst, behind no queue limit and 16 packets | L1-classical, L3-pq, L5-pq | lte | none | strict, renum-pads-10, renum-pads-10-iw30, each with Cubic and BBRv2; BBRv2 with a 100 ms initial RTT | 60 (1 KB), 40 (35 KB) | 4,200 |
| `thin-uplink` | The fill on an uplink it takes longer than a round trip to cross | L1-classical, L1-pq-kex, L3-pq, L3-pq-mtc, L5-pq-mtc | thinup (50 ms, 12 Mbit/s down, 750 kbit/s up) | none | strict, pads-10, renum-pads-10 | 100 | 1,500 |
| `interop-aioquic-policy`, `-pq`, `internet-fill-policy`, `-mldsa` (`--policy`) | A client that fills only where its cache of earlier visits shows a gain | ten servers with four ECDSA chains; quiche and ngtcp2 with ten ML-DSA chains; 33 public servers and the ML-DSA-87 host | longhaul; lte, longhaul; the Internet | none | decided by the client per visit | 10 visits | 370; 400; 330; 10 |
| `interop-aioquic-draft`, `-pq` (`--client aioquic --fills padding,draft,token`) | The path MTU draft's first flight and a NEW_TOKEN from the previous visit, against the PADDING fill | two ECDSA chains (10.5 and 24.6 KB flights), ten servers; six ML-DSA chains, quiche and ngtcp2 | longhaul; longhaul, lte | none | none, padding, draft, token | 30; 20 | 2,280; 1,920 |
| `interop-aioquic-fillonly` (`--client aioquic --orders fill-only`) | The fill arrives alone: the ClientHello's two datagrams are lost | one ECDSA chain (10.5 KB flight), ten servers | longhaul | the ClientHello's first copies dropped at the client | none; padding, renumbered, renumbered+padding | 10 | 400 |
| `internet-fill-token` (`internet_fill.py --configs none,token,draft,pads-10 --delay 0.05`) | Tokens and the draft's flight at public servers | 33 public HTTP/3 servers | the Internet, one vantage point | none | none, token, draft, pads-10 | 10 | 1,320 |
| `interop-aioquic-pq-fill5`, `interop-aioquic-client-fill5`, `interop-aioquic-pq-loss-fill5`, `instack-thin-uplink-fill5`, `instack-concurrent-fill5` (`--fill-to 5`) | A first flight filled to five datagrams instead of ten: gains, the ten servers, loss, a thin uplink, six connections at once | ML-DSA chains at quiche and ngtcp2; ECDSA chains at ten servers | longhaul, lte; thinup; slow4g | none; bern5, ge3 | none, padding, renumbered+padding | 40; 30; 300; 100; 30 loads | 12,510 |
| `interop-aioquic-pq-copy5`, `interop-aioquic-client-copy5`, `interop-aioquic-pq-loss-copy5`, `instack-thin-uplink-copy5`, `instack-concurrent-copy5` (`--fill-to 5`, corrected client) | The five `-fill5` experiments again: their `renumbered+padding` flights held four datagrams, not five | as `-fill5` | as `-fill5` | as `-fill5` | as `-fill5` | as `-fill5` | 12,510 |
| `interop-aioquic-pq-five`, `interop-aioquic-client-five`, `interop-aioquic-pq-loss-five` (`--fill-to 5`, corrected client, `--initial-rtt 0.333`) | The three `interop-aioquic-*-copy5` experiments again, whose client ran with aioquic's initial RTT of 0.1 s; replace them and the `-fill5` ones | as `-fill5` | longhaul, lte, broadband; longhaul, broadband; lte | as `-fill5` | none, padding, renumbered+padding | 40; 30; 300 | 14,220 |
| `instack-thin-uplink`, `instack-concurrent`, `instack-queue` (`instack_costs.py`) | The fill's costs again, by the client that writes it inside its stack and makes the same HTTP/3 request | a classical chain and ML-DSA chains (MTC-sized and WebPKI), quiche | thinup; slow4g, lte, broadband; lte behind no queue limit and 16 packets | none | none, padding, renumbered+padding; quiche with Cubic or BBRv2, default window or 30 packets | 100; 30 loads of 1, 3, 6; 40 | 1,200; 3,600; 4,800 |
| `stall-trace-quiche-client`, `stall-trace-aioquic-client` (`run.py fill-loss3 --pcap`, `interop_handshake.py --client aioquic --loss bern5` under tcpdump; `trace_serverhello.py`) | Why do handshakes at quiche's server stall under loss, and why more often behind a fill? | L3-pq (WebPKI); one ECDSA chain (24.6 KB flight) | lte | bern5 | strict, renum-pads-10; none, renumbered+padding | 300; 250 | 600; 500 |
| `bottleneck-short` | Is the 30-packet window safe behind a queue shorter than the handshake flight? | L1-classical, L3-pq, L5-pq | lte, broadband | drop-tail of 8, 16 and 32 packets; no competing flow | strict, renum-pads-10, renum-pads-10-iw30, renum-pads-10-iw30-app10 | 60 (1 KB), 40 (35 KB) | 7,200 |
| `interop-picoquic-nofill`, `interop-picoquic-fill` | When does picoquic answer with a Retry, and what does a fill meet then? | one ECDSA chain (10.5 KB flight), picoquic | broadband | none | none; renumbered+padding in three orders | 120; 40 | 120; 160 |
| `concurrent` (`concurrent.py`) | What the fill costs when several connections start together | L1-classical, L1-pq-kex, L3-pq | broadband, lte, slow4g | none | strict, renum-10; 1, 3 or 6 clients at once | 30 loads | 5,400 handshakes |
| `parity0-interop` | `parity-interop` with the 0-RTT type | L1-pq, L3-pq, L5-pq | lte, longhaul | none | parity0-3, -first, -nodec, -nodec-first, ngtcp2-padded-3, ngtcp2-parity0-3, -first | 100 | 4,200 |
| `parity-tail` | A three-datagram ClientHello in a six-datagram room: one renumbered copy of each datagram against parity | L1-pq | broadband, lte, longhaul | bern5-up, bern10-up | keyshares-renum-3, keyshares-parity0-3 | 2,000 | 24,000 |
| `fill-pads`, `fill-pads-bare`, `fill-pads-loss`, `fill-pads-cpu`, `fill-pads-reflection` | The fill as PADDING-only Initial packets, which are not ack-eliciting: time, loss, CPU, reflection | as `fill`, `fill-bare`, `fill-loss`, `fill-cpu`, `fill-reflection` | as those | none; bern5-up, bern5 | pads-10, pads-10-iw30, ngtcp2-pads-10 against renum-10, renum-10-iw30 | 100; 300; 300; 5 | 42,325 |
| `fill-rp`, `fill-rp-loss`, `fill-rp-cpu`, `fill-rp-reflection` | One renumbered copy of the ClientHello, then PADDING-only packets | as `fill-pads` and its companions | as those | none; bern1-up, bern5-up, bern5 | renum-pads-10, renum-pads-10-iw30, ngtcp2-renum-pads-10 | 100; 300; 300; 5 | 34,250 |
| `fill-bare-trace` (`run.py fill-bare --pcap`) | Why does the fill cost ngtcp2 a few milliseconds, and when does a 12.7 KB flight pass its window? | L1-pq, L3-pq (bare) | lte, longhaul | none | ngtcp2, ngtcp2-renum-10, ngtcp2-pads-10 | 3, with packet traces | 36 |

**First-flight strategies.** All keep RFC 9000's factor of 3 and use a
30-packet window; they differ in what makes the first flight large enough:

- `padded-3`: undecryptable padding datagrams, as many as the offered
  signature algorithm needs at factor 3 (`auto_pad`: 6, 7 and 10 datagrams
  for ML-DSA-44, -65 and -87);
- `padded-3-app10`, `renum-pads-10-iw30-app10`: the same flights and the
  same 30-packet window in quiche, with the response released by the
  application as a 10-packet window would (`--app-window 10`): the larger
  window for the handshake flight alone;
- `copies` (factor 6) and `copies-3` (factor 3): copies of the ClientHello's
  own datagrams instead (each at least twice), which the server counts the
  same way and which survive the loss of one;
- `keyshares-3`: key shares for X25519MLKEM768, MLKEM1024 and X25519
  (BoringSSL's `SSL_set1_client_key_shares`), so that a server preferring
  any of them needs no HelloRetryRequest, then copies;
- `hinted-3`: padding to the server's own flight, ceil(S / 3,600)
  datagrams, as a server could announce it (see
  `work/drafts/first-flight-design.md`); `run.py` measures S once per
  server before the runs, with a client padded well beyond it;
- `parity` (factor 6), `parity-3` and `keyshares-parity-3`: as `copies`,
  `copies-3` and `keyshares-3`, the same number of datagrams, but parity
  datagrams of a systematic erasure code over the ClientHello's datagrams
  instead of copies (`harness/src/parity.rs`). The ClientHello's own
  datagrams go first and unchanged, so the server starts at once; from
  any H of the first flight's datagrams (H: the ClientHello's), the server
  rebuilds the ClientHello. Copies need a copy of each lost datagram.
- `parity-3-first`, `parity-3-nodec`, `parity-3-nodec-first`,
  `ngtcp2-parity-3`, `ngtcp2-parity-3-first`: `parity-3` at a quiche
  server without the decoder (`-nodec`) or at ngtcp2's, and with every
  parity datagram sent before the ClientHello's own (`-first`), the worst
  case of reordering on the path (`parity-interop`).
- `copies-3-iw10`, `parity-3-iw10`: `copies-3` and `parity-3` at
  quiche's default window of 10 packets (`trace`).
- `renum-10`, `pings-10`, `pads-10`, `renum-pads-10`: the first flight
  filled to ten datagrams with valid Initial packets, which have packet
  numbers of their own: the ClientHello's packets sealed again, as a
  retransmission carries its CRYPTO frames (`--pad-with renumbered`); a
  PING frame and PADDING (`pings`); PADDING only, which is not
  ack-eliciting (`padding`); or one renumbered copy of each ClientHello
  datagram, then PADDING-only packets (`renumbered+padding`). At quiche's
  default window, with 30 packets (`-iw30`), or at ngtcp2's server
  (`ngtcp2-` in front).
- `parity0-...`: the `parity` strategies with the parity datagrams under
  the long header of a 0-RTT packet instead of a Handshake packet
  (`--fill-type 0rtt`); `keyshares-renum-3`: `keyshares-3` with
  renumbered copies.

**Another QUIC stack.** The same client (quiche) against ngtcp2's
example server, `osslserver` from ngtcp2 1.26.0, unmodified, with
OpenSSL 4.1 (ML-KEM and ML-DSA) and nghttp3, built by
`work/ngtcp2/build.sh`. It serves the same files with the same
certificates and groups on the same paths. Its server has no setting for
the amplification factor (3, as RFC 9000 requires) or the initial window
(min(10 × 1,200, max(2 × 1,200, 14,720)) = 12,000 bytes for its
1,200-byte handshake datagrams), so only its defaults are measured,
with the client padding to the table at factor 3 (`ngtcp2-padded-3`)
and with a Retry (`ngtcp2-retry`, its `-V`). The server's own counters
(lost packets, CPU) are not reported; everything else is the client's.
It runs with `--no-gso`, so that it sends one datagram per system call
as quiche's server does (see [Offloaded bursts in
netem](#what-this-benchmark-does-not-cover)). A first run of both
experiments with its default, UDP GSO, is kept as `ngtcp2-gso` and
`ngtcp2-gso-loss`. It is not a loss measurement: netem dropped whole
bursts.

**The parity code (an emulated extension).** A Reed-Solomon-type
(maximum-distance-separable) code over GF(2^8): the parity coefficients
form a Cauchy matrix, whose square submatrices are all invertible, scaled
so that the first parity datagram is the XOR of the ClientHello's. A parity
datagram is 1,200 bytes, as a ClientHello datagram, in the form of a
long-header Handshake packet with the connection's IDs: a client has no
Handshake keys in its first flight, so no genuine Handshake packet can be
there, and a server that does not decode counts it toward the
amplification limit and drops it as undecryptable, as it does the
padding. The decoder sits in `pq-server` in front of the unmodified quiche
(enabled by `--pad-with parity`, as a server that had announced it would
decode, unless `--decoder off`). It identifies the ClientHello datagrams by their packet numbers,
read with the Initial keys every server derives from the client's DCID,
holds parity datagrams back only while the ClientHello is incomplete, and
hands quiche the rebuilt datagrams in their place, so quiche counts
exactly the bytes that arrived. A rebuilt datagram is passed on only if its
packet authenticates with the Initial keys (the code leaves out its first
byte's protected bits and its length, which that check finds). The server
reports the datagrams it rebuilt (`server_rebuilt`). `cargo test` checks
every loss pattern of a real quiche ClientHello and that an unmodified
quiche server answers a rebuilt one.

**Certificate variants.**

- `brotli`: RFC 8879 certificate compression, offered by the client and
  used by the server (cached per chain, as servers do).
- `suppress`: the server sends the leaf alone; the client has the
  intermediate among its anchors (as with Firefox's preloaded
  intermediates, or what Trust Anchor IDs would let a server know).
- `L1-pq-mixed`: an ML-DSA-44 leaf under an ML-DSA-65 intermediate and an
  ML-DSA-87 root.
- `L1-pq-mtc`, `L5-pq-mtc`: the size of a landmark-relative Merkle Tree
  Certificate (draft-ietf-plants-merkle-tree-certs-09, section 6.5: 23
  hashes, 736 bytes, "with no signatures"): the leaf alone, no SCTs, an
  Ed25519 anchor the client trusts directly, and a private extension of
  random bytes the size of the inclusion proof. Emulated by size, not
  implemented.

**Bottlenecks.** By default netem's own queue holds 100,000 packets, deeper
than any flight. A `bottleneck` queue sits after the delay at the rate
limit: a drop-tail queue of 1 or 0.5 bandwidth-delay products (a second
netem that only rate-limits, with a packet limit), fq_codel behind an HTB
shaper, or CAKE with its own shaper. With a competing flow, a bulk TCP
download (CUBIC) runs through the same queue for 5 s before and during the
runs. It sends one segment per buffer (`gso_max_segs 1` on the veth pair)
since `bottleneck-competing`, which ran `bottleneck`'s drop-tail cells
with that flow again (see [Offloaded bursts in
netem](#what-this-benchmark-does-not-cover)); their results replace the
first runs'. The server reports its own packet counts in a response header
(`x-pq-server-stats`: sent, lost, retransmitted), since the client cannot
see what its flight lost; written before the response body, they cover
the handshake, not the response. `results/<experiment>.qdisc.jsonl` keeps
the queues' drop and backlog counters per phase (both directions, all
flows).

**Loss bursts.** `ge3` keeps 3% mean loss with bursts of 3 packets on
average; `burst` varies the mean burst (2, 6, 10) at the same rate. The
measured burst lengths span that range (LITERATURE.md): wired paths 1-2
(Jiang & Schulzrinne; Loguinov & Radha), residential broadband with a 99th
percentile of 4 (Ellis et al.), 3G runs of 5-6 (Baltrūnas et al.), campus
Wi-Fi a heavy-tailed mean of 5.4 (da Silva & Pedroso), Starlink mostly
multi-packet (Michel et al.).

**Resumption.** `strict-resume` first runs an unrecorded connection that
saves its session ticket, then the measured one resumes it (no certificate,
no signature); `strict-0rtt` also sends the request as 0-RTT data. The
client checks that the session was resumed and the 0-RTT data accepted.

**Amplification.** The client sends its first flight and then only counts
what arrives for 11 s (`pq-client --mute`), as the victim of a spoofed
address would. The server's idle timeout (10 s) ends its probes.

**CPU.** Client and server read their thread's CPU time from the scheduler
(`/proc/thread-self/schedstat`, nanoseconds) when the connection starts,
when the handshake completes and at the end; the server reports its own in
the response header. Both are single-threaded.

**Patched quiche.** Three experimental changes to quiche, each behind a
`Config` switch that is off by default, live on the branch `pq-quic-fixes`
(not this one, which keeps quiche unmodified), with their own experiments
(`stall-fix`, `hs-datagram`):

- PTOs also probe an earlier packet number space with data waiting (the
  stall above);
- RFC 9002 erratum 9169 in the loss timer (quiche drops the Initial and
  Handshake spaces' time-threshold loss timer while a later space has none);
- handshake datagrams as large as the client's, instead of 1200 bytes.

### What this benchmark does not cover

- **Loss episodes that last a span of time.** All bursty loss here (`ge1`,
  `ge3`, `burst`) is netem's Gilbert model, which changes state per
  packet: a burst is a number of packets, however far apart they are
  sent. Real loss episodes (a radio fade, a handover, a full queue) last
  a span of time and take whatever is sent during it. The two differ
  most when packets are sparse. Across probe timeouts 1-4 s apart, a
  packet-clocked burst of 6-10 packets becomes an outage of seconds, and
  the 0.1-4% of bursty-loss runs that ended at the client's idle timeout
  (classical ones as often as PQ) come from that (see [Loss burst
  length](#loss-burst-length)). The reverse also holds: within a flight,
  a time-based outage of tens of milliseconds would take a whole flight,
  which a burst of 3 packets on average rarely does. So the failure
  counts and the tails under bursty loss describe this model, not the
  Internet; the comparisons between strategies under the same model
  (padding against copies, copies against parity) are what they
  support. A time-based loss model was not run. The results without loss
  and under random loss do not depend on this.

- **Internet paths.** Every path is emulated: two network namespaces on one
  machine, joined by netem. No remote hosts were available. Real paths add
  what netem leaves out: middleboxes that rate-limit or drop UDP, path MTU
  below 1500 bytes, ACK compression, reordering, and competing traffic
  under other congestion controllers. The `bottleneck` experiment covers
  shallow queues, AQM and one competing TCP flow, not these, and does not
  record what the QUIC bursts cost the competing flow.
- **Offloaded bursts in netem.** netem queues, delays and drops the
  kernel's packet buffers, not packets on a wire. A sender that uses UDP
  GSO or TCP segmentation offload hands the veth pair one buffer for
  several packets, which netem then drops or delays as one, and which
  counts as one packet against a queue's limit. A real link would
  receive them as separate packets.
  - quiche's server and client send one datagram per buffer. ngtcp2's
    server does with `--no-gso`. Its first runs, with GSO, lost 7.1% of
    the server's buffers at 10% loss, against the 9.9% netem dropped from
    quiche's datagrams. A dropped buffer took its whole burst, so losses
    came in fewer, larger bursts, and more handshakes saw none: at 10%
    loss, L1-pq completed in the loss-free time in 343 of 600 runs, and
    in 184 of 600 without GSO.
  - The competing TCP flow in `bottleneck` did not: its buffers held two
    segments, about 3 KB, judging from the queues' backlog at the end of
    a phase. With that flow, the drop-tail queues, whose limits count
    buffers, held up to twice the bytes they are named for (lte, 1 BDP:
    50 buffers, 150 KB, in a queue of 84 packets). `bottleneck-competing`
    ran those cells again with `gso_max_segs 1` on the veth pair, with
    which TCP sends one segment per buffer (lte, 1 BDP: 54 buffers,
    82 KB); the results here are its. The shallower queues shortened
    every median, most on lte at 1 BDP (strict, L5-pq: TTLB 782 → 597
    ms), and left the conclusions as they were, with one detail: on
    slow4g at 1 BDP, the 30-packet window had saved L5-pq time in the
    first runs (TTLB 1,406 → 1,198 ms) and now costs it (1,140 →
    1,172), as it costs every suite there. All 3,840 runs completed.
    Cells without a competing flow are not affected, and neither are
    fq_codel (it drops by delay) and CAKE (it splits the buffers).
    `gso_max_segs` does not split UDP GSO buffers, which are segmented
    after the queue, hence ngtcp2's `--no-gso`.
- **Bare metal, other CPUs.** One KVM virtual machine with 4 vCPUs and a
  reduced instruction set (see [On lan](#on-lan-the-cryptography)). Client
  and server share it. `cpu` pins each to its own vCPU (`taskset`), which
  the hypervisor may still move between physical cores. No ARM client
  (phones) was measured.
- **Other QUIC stacks.** quiche, and ngtcp2's server against quiche's
  client (`ngtcp2`, `ngtcp2-loss`): one other server, with its defaults,
  and no other client. ngtcp2's server could not be given a larger window
  or another amplification factor without changing it, so the one-round-
  trip configuration was measured on quiche only. Other stacks (msquic,
  picoquic, Chromium's, Apple's) were not measured.
- **NEW_TOKEN.** quiche does not implement it; `token` emulates a validated
  address (see [Transport strategies](#transport-strategies)).
- **Composite signatures** (ML-DSA plus a classical signature): BoringSSL
  offers ML-DSA-44, -65 and -87 as TLS signature schemes but no composite
  ones. By size, ML-DSA-44 + Ed25519 adds 32 bytes per public key and 64
  per signature, about 400 bytes to a WebPKI handshake (2 keys, 5
  signatures): less than a datagram.
- **Merkle Tree Certificates** are emulated by size (`L1-pq-mtc`,
  `L5-pq-mtc`), not implemented: no inclusion proof is checked.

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
./run.py amplification kernel-check first-flight first-flight-loss certs \
    bottleneck resume burst cc hint              # about a day
./run.py bottleneck-competing                    # about an hour
./run.py cpu                                     # on an idle machine
./run.py first-flight-parity                     # about an hour
./run.py first-flight-parity-paths               # about 3 hours
./run.py first-flight-five first-flight-five-1pc # 9 minutes in eight parallel parts
./run.py parity-interop                          # about an hour
(cd harness && cargo test --release decoder_timing -- --ignored --nocapture)
(cd harness && cargo test --release decoder_flood -- --ignored --nocapture)
./run.py window-only                             # about half an hour
./run.py trace --pcap results/trace-pcap         # about an hour
./trace_rtts.py results/trace.csv results/trace-pcap/  # traced round trips
                                                 # (unxz -k results/trace-pcap/*.pcap.xz)
(cd harness && cargo test --release decoder_vouched_flood -- --ignored --nocapture)
./run.py parity-spare                            # about 4 hours
work/ngtcp2/build.sh                             # ngtcp2's server
./run.py ngtcp2 ngtcp2-loss                      # about 2 hours
./model.py cells && ./model.py validate          # the round-trip model
./analyze_issues.py --out results/issues-report.md  # December tables
./plot_issues.py                                 # December figures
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
  needed, but no RTT either);
- `--bin-dir`, `--work-dir`, `--out-dir`, `--base-port`: where the binaries,
  certificates and results are, and the servers' first port. With the
  environment variable `PQTLS_NS=<prefix>`, the namespaces get that prefix
  and the subnet 10.98.0.0/24, so that a second run can go beside one in the
  default namespaces; `PQTLS_NET=<10.x.y>` gives each further run its own
  subnet.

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
  - Added for the open questions: `--pad-with junk|copies|parity`,
    `--min-copies N` and `--order ch-first|fill-first` (what pads the
    first flight, and whether the padding goes first), `--decoder on|off`
    (server: decode parity), `--key-shares LIST`
    (key shares beyond the first group, set from BoringSSL's
    handshake-start callback), `--compress none|brotli|zlib` (both ends),
    `--cc NAME` (quiche's congestion control), `--session-in/--session-out
    FILE` and `--early-data on|off` (resumption and 0-RTT), and `--mute MS`
    (send the first flight, then only count what arrives).
  - Added for the fills of valid packets: `--pad-with
    renumbered|pings|padding|renumbered+padding` and `--fill-type
    handshake|0rtt`. The client builds these Initial packets beside
    quiche (`harness/src/parity.rs`), sealed with the Initial keys that
    anyone derives from the client's first destination connection ID, and
    numbers them from 16 (`FILL_PACKET_NUMBER`), beyond any Initial packet
    number quiche reaches itself; RFC 9000 section 12.3 lets a sender skip
    numbers. Two workarounds keep quiche unmodified. A server acknowledges
    the fill's packets, which quiche did not send and would treat as a
    protocol violation (RFC 9000 section 13.1), so the client removes those
    acknowledgement ranges from the server's Initial packets before quiche
    sees them (`hide_fill_acks`). And quiche drops the rest of a datagram
    after a packet it has no keys for, where RFC 9000 section 12.2 has it
    process the remaining packets, so a late Initial acknowledgement
    coalesced ahead of a Handshake packet would cost that packet: the
    client hands quiche the packets of a datagram one at a time
    (`first_packet_len`). A client that implements the fill needs neither.
  - The server adds an `x-pq-server-stats` header to each response: its
    packets sent, lost and retransmitted so far, and its CPU time for the
    handshake and the connection. The client records them with its own
    CPU times.
  - `--app-window N` (run.py's `app_cwnd`): the server's application
    releases response data as a congestion window of N packets would,
    whatever quiche's own window. quiche has one initial window for the
    handshake flight and for application data; with a 30-packet window in
    quiche and `--app-window 10`, the 30 packets serve the handshake
    flight alone, which emulates a handshake-only allowance without
    changing quiche. The window grows by the bytes quiche reports
    acknowledged since the response began (slow start). Since
    `bottleneck-carry`, packets that quiche declares lost are charged to
    it as congestion events (window x 0.7, never below two packets, then
    one packet per window acknowledged; one event per window in flight),
    and the handshake flight's losses are the first such event: the
    response never starts from more than a default connection with the
    same losses would. Before, only quiche's own, larger window knew of
    them. An approximation: the count of acknowledged bytes includes
    headers and the handshake's last acknowledgements, and the
    application sees acknowledgements only when quiche calls it (1 MB
    took 2% longer on lte and 25% longer on thinup than under strict,
    with the old binary as with the new).
  - The server's `x-pq-server-stats` header also carries its smoothed and
    minimum RTT when it sent the response headers (`server_rtt_us`,
    `server_min_rtt_us` in the results, since `rtt-estimate`).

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

### Round trips in packet traces

`trace` (3,240 runs) captured every datagram at the client with tcpdump
and `trace_rtts.py` counted the round trips as waves of server datagrams
(gaps of more than a third of the RTT) before the handshake completed. On
broadband, LTE and long-haul they agree with the round trips derived from
the duration (`analyze_issues.round_trips`) in every run (2,430). On
slow4g they agree in 790 of 810: under `strict`, ML-DSA-65 and -87
(20 runs) show three waves, as the model predicts, where the derivation
counts two, since sending the flight at 1.6 Mbit/s takes most of a round
trip and the derivation subtracts it.

At quiche's default window of 10 packets, filling the first flight to the
factor of 3 (`copies-3-iw10`, `parity-3-iw10`) took two round trips for
every ML-DSA suite on every path (720 runs), as `token` does: the window
then limits the flight.

### A model of the round trips

`model.py` predicts the handshake's round trips from four numbers: the
server's flight S (UDP bytes), the client's first flight C, the
amplification factor a and the initial window W (packets × payload size,
as quiche counts it):

- **Round 1:** the server sends min(a × C, W). If that covers S, the
  handshake takes one round trip.
- **Then:** the client's first Handshake packet validates its address, so
  only the window limits the server, and the window grows by the bytes
  acknowledged (slow start). After a round limited by the amplification
  budget rather than the window, it does not grow (RFC 9002, section 7.8:
  an underused window must not).
- **A Retry** adds a round trip and removes the amplification limit.

So the handshake takes one round trip if and only if **S ≤ min(a × C, W)**,
and the time is about rounds × RTT + H × 8 / uplink + max(S × 8 /
downlink, (C − H) × 8 / uplink), where H is the ClientHello's datagrams:
the server answers once it has the ClientHello, and the rest of the first
flight (padding, copies) crosses the uplink while the server's flight
crosses the downlink (see [Filling the first
flight](#filling-the-first-flight)).

On every no-loss cell with a completed handshake (1,786 cells: `knobs`,
`suites`, `baselines`, `webpki`, `webpki-baselines`, and from December
`kernel-check`, `first-flight`, `certs`, `resume`'s full handshakes, `cc`,
`hint` and `ngtcp2`), the model gives the measured round trips in 1,717.
Of the other 69, 29 sit between it and its variant in which the window
grows after round 1 too (1,746 within these bounds):

- quiche keeps a single app-limited flag, set at each send to whether the
  window still had room, and checks it when acknowledgements arrive.
  Whether round 1's acknowledgements grow the window then depends on when
  they arrive. On delay-only paths they arrive together, before the
  server's next send: no growth. On rate-limited paths they arrive spread
  out, some after the server has filled its window again: partial growth.
  So L5-pq's bare flight (24.3 KB) took 3 round trips on `wan-50ms` and
  `longhaul` but 2 on `broadband`, `lte` and `slow4g` (`suites`, 15
  cells), L3-pq's WebPKI flight (26.1 KB with probes) 2 instead of 3
  on `slow4g` (`webpki`, `first-flight` and `resume` strict, 7 cells), and
  on `lte`
  the mixed ML-DSA-44 chain and L3-pq's compressed one (22.7 and 24.0 KB)
  2 instead of 3 (`certs` and `hint`, 4 cells; 3 on longhaul).
- ngtcp2's server, 3 cells: L3-pq's WebPKI flight on `slow4g`, 2 round
  trips instead of 3 under ngtcp2 as under quiche (`ngtcp2`, one cell
  each), and L1-pq on `longhaul`. ngtcp2's L1-pq flight is exactly the
  19,200 bytes that 2 round trips carry (7,200 + 12,000). On `longhaul`,
  83 of 100 runs also had a 660-byte datagram that the client counted
  with the flight, which put it over by the model's count.
- 12 outside the bounds are L5-pq's WebPKI flight on `slow4g`, under
  strict (`webpki`, `kernel-check`, `first-flight`, `resume`, `cc`,
  `ngtcp2`) and under ngtcp2's server: at 1.6 Mbit/s its 34-35 KB take
  longer to cross the link than a round trip, so sending overlaps the
  round trips and subtracting the serialisation, as `validate` does to
  count them, undercounts.
- 12 are BBRv2's paced flights (`cc`, lax and padded: L1-pq and L5-pq on
  broadband, L5-pq on lte): the pacing spreads the flight over more than a
  round trip, which the model leaves out (see [BBRv2 against
  Cubic](#bbrv2-against-cubic)).
- The other 16 take one round trip where the model predicts two, because
  the client counted one 1,200-byte datagram that the server did not
  charge against its budget: L3-pq with a 7-datagram first flight
  (`first-flight` padded-3, copies-3, keyshares-3; 25.8 KB against 3 ×
  8,400 = 25,200, 24.6 KB on longhaul; also `hint` padded-3) and the
  MTC-sized L1-pq leaf on lte (`certs` and `hint` strict, 5 cells; 7.9 KB
  against 7,200, 6.7 KB on longhaul). The
  datagram is the server's acknowledgement of the first ClientHello
  datagram, sent before the second arrives: quiche pads it to 1,200 bytes
  and charges its 72-byte packet (the accounting bug in
  [Amplification](#amplification-what-a-spoofed-address-receives)). In
  `certs`, all 24 PQ cells on lte received exactly one such datagram more
  than on longhaul (100 Mbit/s, where the ClientHello's datagrams arrive
  together), and the 4 classical cells (a one-datagram ClientHello) none;
  keyshares-3's three-datagram ClientHello gets it on longhaul too. Fed
  the two datagrams one at a time in process, a quiche server sends 1,200
  + 7,128 bytes; together, 7,200.

Per experiment and path, the median error of the predicted handshake time
is between −5.5% and +4.2% (the model leaves out CPU time and pacing), and
90% of the cells are within 0.5–19.5%; where the model is a round trip off
in more than a tenth of the cells, more: `suites` on the three
rate-limited paths (L5-pq) 38–45%, `cc` on broadband (BBRv2) 45%, `certs`
on lte 90%.

What one round trip needs at a = 3 (`./model.py requirements`):

| Suite (WebPKI) | Server flight S | ClientHello | First flight C ≥ S / 3 | Window W ≥ S |
|---|---|---|---|---|
| L1-classical | 2.1 KB | 1 datagram | 1 datagram | 2 packets |
| L1-pq-kex | 3.2 KB | 2 | 2 | 3 |
| L1-pq | 18.5 KB | 2 | 6 | 14 |
| L3-pq | 24.6 KB | 2 | 7 | 19 |
| L5-pq | 33.5 KB | 2 | 10 | 25 |

`first-flight` confirms the first-flight column on all four of its paths:
with a 30-packet window, 6, 7 and 10 datagrams at factor 3 (3, 4 and 5 at
factor 6) gave one round trip.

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
BoringSSL build, on the machine that ran the benchmark (a QEMU virtual CPU;
medians of 10 runs, 5 pinned to a core and 5 not, which agree within 1%):

| | keygen | ECDH / decap | encap | sign | verify |
|---|---|---|---|---|---|
| X25519, Ed25519 | 29 | 50 | | 31 | 56 |
| P-256 | 12 | 62 | | 25 | 73 |
| P-384 | 504 | 542 | | 583 | 561 |
| P-521 | 1,272 | 1,378 | | 1,487 | 1,462 |
| ML-KEM-768 / -1024 | 55 / 79 | 44 / 56 | 27 / 33 | | |
| ML-DSA-44 / -65 / -87 | | | | 341 / 553 / 665 | 98 / 158 / 273 |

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
| L1-classical | 0.36 ms | 1.3 ms | 0.9 ms |
| L1-pq | 0.92 ms | 2.4 ms | 1.5 ms |
| L3-classical | 4.36 ms | 5.5 ms | 1.1 ms |
| L3-pq | 1.31 ms | 2.9 ms | 1.6 ms |
| L5-classical | 11.17 ms | 12.6 ms | 1.4 ms |
| L5-pq | 1.65 ms | 3.5 ms | 1.9 ms |

- **The NIST curves above P-256 are slow in this BoringSSL.** Every P-521
  operation costs about 1.4 ms, 20–100× more than P-256's, so most of
  classical L3 and L5's time is ECDH and ECDSA.
- **For full PQ, the cryptography is 0.9–1.7 ms.** The rest grows with the
  flight: encrypting, sending and receiving its 17–30 datagrams.
- **The benchmark's BoringSSL is built at -O2.** The harness's release
  profile keeps debug symbols, as quiche's does, so `boring-sys` builds
  BoringSSL as CMake's RelWithDebInfo (`-O2 -g`) rather than Release
  (`-O3`). A Release build of the same BoringSSL source timed ML-KEM and
  ML-DSA 18–53% faster (ML-DSA-44 sign 262 µs, verify 69; ML-KEM-768
  keygen 36), X25519 and Ed25519 signing 8–15% faster, and the NIST
  curves within 3%. An earlier version of this table came from that
  build; the one above is the build the benchmark ran with.
- **The comparison at levels 3 and 5 is a property of BoringSSL, not of PQ.**
  OpenSSL 4.1 computes P-521 2.5–4.6× faster on the same machine (sign 0.32
  ms, verify 0.62 ms, ECDH 0.37 ms). Deployments rarely use P-384 or P-521.
- **On the emulated paths these are a few milliseconds** against 60–800 ms.
- **The virtual CPU lacks the instructions BoringSSL's fast paths use.**
  The VM's CPU model ("QEMU Virtual CPU version 2.5+") offers SSE4.2,
  SSSE3 and AES-NI, but not AVX, AVX2, BMI2, ADX, MOVBE, PCLMULQDQ or the
  SHA extensions. So BoringSSL falls back, on both sides of the comparison:
  ML-KEM and ML-DSA hash with one Keccak at a time instead of four in
  parallel (AVX2); X25519 and P-256 skip their MULX/ADX assembly; AES-GCM
  computes GHASH without carry-less multiplication, which slows the packet
  protection of every datagram. On current x86 server CPUs all of these
  operations are faster, and the ratios between them may differ. The
  absolute CPU times here (this section, `cpu`) are therefore an upper
  bound for such machines, not a measurement of them.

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
  They are the packet-clocked bursts of [Loss burst
  length](#loss-burst-length): one burst that outlasts the probes.
- **With the bare chains, L5-pq takes 3 round trips on longhaul and at 50
  ms, against 2 on the other paths, with the same packet counts.** The
  difference is in when the acknowledgements arrive, not in what is sent:
  see [A model of the round trips](#a-model-of-the-round-trips).
- **Unexplained so far:** on lan, retry costs the classical and `pq-kex`
  suites 3–13% (up to 1.5 ms).

### Amplification: what a spoofed address receives

An attacker who spoofs a victim's source address sends ClientHellos to a
QUIC server, and everything the server sends goes to the victim. The factor
that matters is the reflection factor: bytes the victim receives over bytes
the attacker sends. RFC 9000 (section 8) caps it at 3 before the address is
validated. Every strategy here changes either the factor the server allows
or what the client sends, so each is checked against it.

`amplification` (lan, WebPKI chains): the client sends its first flight and
then stays silent for 11 s, counting what arrives, as a victim would. The
server keeps probing until its budget or its 10 s idle timeout runs out.
The 5 runs of each cell were identical to the byte.

![Reflection factor per strategy and suite](results/plots/issues-amplification.png)

| Strategy | L1-classical | L1-pq | L3-pq | L5-pq |
|---|---|---|---|---|
| strict (factor 3, window 10) | 3.86x | 3.00x | 3.00x | 3.00x |
| padded-3 (padding, factor 3) | 3.86x | 3.16x | 3.00x | 3.09x |
| copies-3 (ClientHello copies, factor 3) | 3.96x | 3.16x | 3.00x | 3.09x |
| keyshares-3 (key shares, then copies, factor 3) | 2.64x | 3.16x | 3.00x | 3.09x |
| padded (factor 6) | 7.93x | 6.31x | 6.23x | 6.18x |
| copies (factor 6) | 3.96x | 5.81x | 6.23x | 6.18x |
| token (no limit: a validated address) | 7.93x | 9.02x | 9.02x | 8.65x |
| lax (factor 20, window 30) | 7.93x | 11.62x | 14.16x | 17.46x |
| retry (stateless Retry) | 0.07x | 0.07x | 0.07x | 0.07x |

In bytes, for L5-pq: strict 2,400 sent, 7,200 received; padded-3 12,000
and 37,059; lax 2,400 and 41,909; retry 2,400 and 180.

- **Padding at factor 3 keeps the limit.** The server's budget grows with
  the padding, and the attacker has to send the padding too. RFC 9000
  (section 8.1) counts all bytes of datagrams uniquely attributed to the
  connection, including those whose packets are all discarded, so both
  undecryptable padding and duplicate ClientHellos count. A padded first
  flight reflects more bytes per attempt (37 KB for L5-pq), not more per
  byte the attacker sends.
- **Raising the factor raises the reflection one for one.** Factor 6
  reflects about 6x; factor 20 up to 17x (the 30-packet window and the
  flight's size keep it below 20).
- **Classical flights reflect what their probes add up to.** A classical
  flight is 2 KB; behind a factor of 6 or more, the server's probes over
  the 10 s, not the budget, make up the 9.5 KB the victim receives
  (7.93x).
- **Address validation removes reflection.** A Retry is all a spoofer
  gets (90 bytes per ClientHello datagram). A NEW_TOKEN token is bound to
  the address it was issued to, so a spoofer cannot present one for the
  victim's address; the `token` row is what a server sends to an address
  it has validated (the window and the probes cap it at 8.7–9x).
- **quiche exceeds its own limit by up to 0.86x.** The 3.86x and 3.09–3.16x
  cells come from an accounting bug: the server pads datagrams that carry
  Initial packets to 1,200 bytes after charging only the packets against
  its budget, so padded probes spend budget a second time. The PQ flights
  under strict spend the whole budget in their first burst and stay at
  exactly 3.00x here, where both ClientHello datagrams arrive together.
  When the uplink spaces them, the server acknowledges the first in a
  padded datagram charged 72 bytes: 8,328 bytes for 2,400 (3.47x),
  reproduced in process (`work/drafts/repro-uncharged-ack.rs`) and seen
  in every PQ handshake on the rate-limited paths (see [A model of the
  round trips](#a-model-of-the-round-trips)). (Issue draft, not filed:
  `work/drafts/upstream-issue-initial-padding.md`.)

### Filling the first flight

`first-flight` (WebPKI chains, no loss, 150 runs per cell; none of the
18,000 runs failed) asks what a client can send at factor 3 so that the
server's whole flight leaves in the first round trip. Median TTFB of a 1 KB
response, in ms, with the first flight's datagrams in parentheses (every
cell: `results/issues-report.md`):

| Suite | Path | strict | lax (×20) | padded (×6) | padded-3 | copies-3 | keyshares-3 |
|---|---|---|---|---|---|---|---|
| L1-classical | slow4g | 347 (1) | 347 (1) | 347 (1) | 347 (1) | 347 (1) | 373 (3) |
| L1-pq | slow4g | 571 (2) | 437 (2) | 437 (3) | 438 (6) | 438 (6) | 451 (6) |
| L5-pq | slow4g | 718 (2) | 516 (2) | 516 (5) | 516 (10) | 516 (10) | 529 (10) |
| L1-pq | longhaul | 604 (2) | 404 (2) | 404 (3) | 404 (6) | 404 (6) | 404 (6) |
| L3-pq | longhaul | 804 (2) | 405 (2) | 405 (4) | 405 (7) | 405 (7) | 405 (7) |
| L5-pq | longhaul | 805 (2) | 406 (2) | 406 (5) | 406 (10) | 406 (10) | 406 (10) |

- **Factor 3 is enough.** With a 30-packet window and a first flight of
  S / 3 (6, 7 and 10 datagrams for the ML-DSA-44, -65 and -87 chains),
  every PQ suite took one round trip on all four paths; padded-3 and
  copies-3 came within 1 ms of lax's TTFB at factor 20. strict (two datagrams, window 10) costs L1-pq
  one round trip and L3-pq and L5-pq two: 200 and 400 ms on longhaul.
- **Padding and copies cost no time.** They follow the ClientHello, and
  the server starts its flight as soon as it has the ClientHello. Each
  further datagram releases 3,600 bytes, which take longer to cross the
  downlink (18 ms on slow4g's 1.6 Mbit/s) than the datagram takes to cross
  the uplink (12.8 ms at 750 kbit/s), so the downlink stays the
  bottleneck: L5-pq's eight extra datagrams on slow4g, 102 ms of uplink,
  moved its TTFB by less than 1 ms. Where the uplink is slower than a
  third of the downlink, the model predicts that the padding would pace
  the flight instead (not measured).
- **A larger ClientHello does cost time.** Three key shares make the
  ClientHello three datagrams, and the server needs all of them before it
  answers: one more than the PQ suites' two (+13–14 ms on slow4g, at
  most 2 ms elsewhere) and two more than L1-classical's one (+26 ms on slow4g).
  What the server has to read before answering pays its uplink time;
  what follows the ClientHello does not.
- **Without loss, copies and padding are identical** to the millisecond;
  under loss, copies win (next section).

### Copies against padding under loss

`first-flight-loss` (WebPKI chains, broadband and lte, 35 KB responses, 200
runs per cell). Of its 18,000 runs, 11 failed: 7 PQ handshakes in the probe
livelock (see [Other observations](#other-observations)) and 4 classical ones
at the client's 10 s idle timeout after repeated probe timeouts.

padded-3 → copies-3, the same number of datagrams at factor 3 (for
L1-classical, its one ClientHello datagram against two copies of it),
pooled over both paths:

| Loss | Suites | Handshakes with a probe timeout | TTFB over 1 s or failed | Mean TTFB |
|---|---|---|---|---|
| 5% random | L1-pq, L5-pq | 21.2% → 9.1% | 2.5% → 1.2% | 299 → 256 ms |
| 10% random | L1-pq, L5-pq | 33.5% → 21.4% | 7.4% → 5.2% | 569 → 419 ms |
| 3% in bursts of 3 | L1-pq, L5-pq | 7.1% → 4.4% | 3.9% → 1.6% | 279 → 215 ms |
| 5% random | L1-classical | 10.8% → 6.2% | 10.5% → 5.8% | 284 → 220 ms |
| 10% random | L1-classical | 23.0% → 11.5% | 23.0% → 10.2% | 539 → 310 ms |
| 3% in bursts of 3 | L1-classical | 4.5% → 2.5% | 3.0% → 3.2% | 179 → 173 ms |

Per path and suite, with percentiles: `results/issues-report.md`. The
percentiles' tails rest on a few runs each at 200 runs per cell; the
shares above are steadier.

- **Copies remove the probe timeouts that a lost ClientHello datagram
  causes.** Under random loss, 12 points fewer PQ handshakes needed one (±
  3.5 at 5%, ± 4.3 at 10%; 95% intervals), close to the share of first
  flights that lose a ClientHello datagram (10% of two-datagram
  ClientHellos at 5% loss, 19% at 10%). With padding, the lost datagram is
  sent again a round trip or more later; a copy is there already. The mean
  TTFB falls by 14% and 26%.
- **Under bursty loss the gain is small** (2.7 ± 2.3 points): a burst
  takes the copies with the originals, as the computed shares in
  `work/drafts/first-flight-design.md` say it would.
- **A one-datagram ClientHello gains the most in the tail.** If it is
  lost, the client hears nothing and waits a whole probe timeout (about
  1 s at quiche's initial RTT of 333 ms); sent twice, it is lost whole
  half as often or less: at 10% loss, 23% → 10% of TTFBs over 1 s. When
  one of a PQ ClientHello's two datagrams is lost, the server acknowledges
  the other, and the client repairs it within a round trip or two.
- **Key shares (`keyshares-3`) against copies-3: no consistent
  difference** for the PQ suites. They make the ClientHello three
  datagrams, each sent fewer times.
- **What copies cannot reach** are the losses of the server's flight (16
  to 29 datagrams for the PQ suites) and of later packets, which account
  for nearly all of the probe timeouts that remain: at these rates, copies
  leave the ClientHello unrecoverable in under 0.2% of first flights
  (computed). Parity datagrams instead of copies close most of the rest
  of that gap: see [Parity datagrams against
  copies](#parity-datagrams-against-copies-emulated-extension).

### Smaller server flights

`certs` (WebPKI chains, no loss, quiche's defaults: factor 3, window 10,
100 runs per cell; none failed). The server's flight and the handshake in
round trips on longhaul (200 ms; lte gives the same round trips but for
3 cells, see [A model of the round trips](#a-model-of-the-round-trips)),
and the first flight one round trip would need at factor 3
(`./model.py requirements`):

| Suite | As sent | brotli | Intermediate suppressed | Both | First flight for 1 RTT |
|---|---|---|---|---|---|
| L1-classical | 2.1 KB, 1 | 1.6 KB, 1 | 1.4 KB, 1 | 1.2 KB, 1 | 1 datagram |
| L1-pq | 18.6 KB, 2 | 17.9 KB, 2 | 13.9 KB, 2 | 13.8 KB, 2 | 6 → 4 |
| L3-pq | 24.8 KB, 3 | 24.0 KB, 3 | 18.5 KB, 2 | 18.2 KB, 2 | 7 → 6 |
| L5-pq | 33.8 KB, 3 | 33.1 KB, 3 | 25.3 KB, 3 | 25.1 KB, 3 | 10 → 7 |
| L1-pq-mixed | 22.7 KB, 3 | 21.9 KB, 3 | 14.9 KB, 2 | 14.7 KB, 2 | 7 → 5 |
| L1-pq-mtc | 6.7 KB, 1 | 6.7 KB, 1 | – | – | 2 (no padding) |
| L5-pq-mtc | 10.9 KB, 2 | 10.9 KB, 2 | – | – | 4 |

(The MTC suites have no intermediate to suppress or text to compress; their
columns repeat. "6 → 4": as sent → both.)

- **Compression does little for ML-DSA chains:** 0.7–0.8 KB of every PQ
  flight (2–4%), against a quarter of the classical one. ML-DSA keys and
  signatures are incompressible; brotli takes only the names, extensions
  and SCT headers. It changed no round count on longhaul.
- **Suppressing the intermediate saves its key and its signature:** 4.7 KB
  for L1-pq, 6.3 KB for L3-pq, 8.5 KB for L5-pq, 7.8 KB for the mixed chain.
  Under strict it saves a round trip only where the rest fits in round 2
  (7.2 + 13.5 KB): L3-pq and the mixed chain, 3 → 2. L1-pq stays above the
  first round's 7.2 KB, L5-pq above the second's 20.7 KB.
- **A chain is as heavy as its intermediate.** An ML-DSA-44 leaf under an
  ML-DSA-65 intermediate and an ML-DSA-87 root sends 4.1 KB and a round
  trip more than an all-ML-DSA-44 chain; suppressed, 1 KB more (the leaf's
  ML-DSA-65 signature).
- **An MTC-sized leaf is the only change here that gives one round trip
  without padding** (L1: 6.7 KB, under the 7.2 KB budget of an unpadded
  two-datagram ClientHello): 202 ms on longhaul against 201 ms for
  L1-classical, 77 against 73 ms on lte. Its margin is 0.5 KB. At level 5
  (10.9 KB) it takes two round trips, or a four-datagram first flight.
- **For X.509 chains, the server's flight shrinks the padding but does not
  remove it:** suppression and compression together take L5-pq from 10 to
  7 datagrams and L1-pq from 6 to 4. The `hint` experiment measures
  padding sized to each variant.

### Is a 30-packet initial window safe?

`bottleneck` (WebPKI chains, 35 KB responses, no loss but the queue's, 80
runs per cell; none of the 15,360 runs failed, nor any of the 3,840 of
`bottleneck-competing`, whose drop-tail cells with a competing flow replace
`bottleneck`'s). strict keeps quiche's
window of 10 packets; padded-3, copies-3 and lax raise it to 30 (lax also
the factor, to 20). Medians, strict → padded-3, no competing flow (the
queue's limit in packets, downlink / uplink):

| Path, queue | L1-classical TTLB | L1-pq TTFB | L1-pq TTLB | L5-pq TTFB | L5-pq TTLB |
|---|---|---|---|---|---|
| lte, drop-tail 1 BDP (84 / 84) | 231 → 169 ms | 225 → 158 | 309 → 182 | 295 → 169 | 375 → 193 |
| lte, drop-tail 0.5 BDP (42 / 42) | 231 → 169 | 225 → 158 | 309 → 182 | 295 → 169 | 375 → 193 |
| lte, fq_codel | 226 → 165 | 219 → 153 | 302 → 177 | 289 → 164 | 366 → 188 |
| lte, CAKE | 285 → 220 | 221 → 222 | 306 → 297 | 295 → 223 | 437 → 298 |
| slow4g, drop-tail 1 BDP (24 / 11) | **618 → 1,013** | 572 → 439 | **830 → 1,098** | 720 → 517 | **941 → 1,171** |
| slow4g, drop-tail 0.5 BDP (12 / 6) | **659 → 1,350** | 572 → 439 | **886 → 1,424** | 842 → 575 | **1,207 → 1,564** |
| slow4g, fq_codel | 558 → 579 | 502 → 387 | 752 → 665 | 642 → 582 | 850 → 860 |
| slow4g, CAKE | 634 → 594 | 528 → 413 | 789 → 723 | 667 → 488 | 888 → 798 |

copies-3 matches padded-3 within 10 ms in every cell. With a competing
flow, and lax: `results/issues-report.md`.

- **Where the buffer holds the burst, the larger window only saves time.**
  On lte, whose drop-tail buffers hold 84 and 42 packets, the queues
  dropped nothing, and the window of 30 saved 62–182 ms of TTLB for every
  suite. fq_codel and CAKE absorbed the bursts too, dropping at most about
  one handshake packet per connection (CAKE on lte also under strict):
  TTLB −178 to +21 ms against strict on both paths. With a competing TCP
  download filling the buffer, the window saved more on lte (L5-pq at 1
  BDP: 597 → 262 ms) and cost at most 6% on slow4g behind fq_codel or
  CAKE (L1-pq 985 → 1,042 ms).
- **Where it does not, the response's burst loses its tail, for classical
  suites as much as PQ.** On slow4g (1.6 Mbit/s), a 1-BDP drop-tail buffer
  holds 24 packets and half of one 12. With a window of 30, the 35 KB
  response leaves in one burst of about 27 packets; the queue drops the
  last ones, and with nothing sent behind them they are recovered only
  after a timeout. The response took 270 → 665 ms after the first byte at
  1 BDP and 311 → 1,003 ms at 0.5 BDP (L1-classical), the same in all 80
  runs. Under strict, slow start sends 10 and then 20 packets. For PQ, the
  handshake's round trips saved (TTFB −133 to −267 ms) do not make up for
  it. With a competing download in the same queue, the same: TTLB 675 →
  1,014 ms (L1-classical), 905 → 1,104 (L1-pq) and 1,140 → 1,172 (L5-pq)
  at 1 BDP.
- **The handshake flight itself did not overflow at factor 3.** The server
  can send its flight only as the client's datagrams arrive, 3,600 bytes
  for each, one every 12.8 ms on slow4g's uplink: the padding paces the
  flight. L5-pq's 28 datagrams crossed the 12-packet buffer without loss
  (TTFB 842 → 575 ms). lax, at factor 20, sent them in one burst and lost
  4 at 1 BDP and 20 at 0.5 BDP: TTFB 961 and 1,278 ms, slower than
  strict.
- **A shallow uplink drops the padding.** slow4g's 0.5-BDP uplink buffer
  holds 6 datagrams; L5-pq's first flight of 10 lost its last 4 (padding
  or copies, after the ClientHello; 648 drops in the client's queue, 4 per
  run), and with them 14.4 KB of budget: TTFB 575 ms against 517 at 1 BDP.
- So the 30-packet window is safe for the handshake flight when the
  amplification limit, fed by the padding, paces it, but not as a window
  for the connection's first data on slow paths with small drop-tail
  buffers, as larger initial windows are not for TCP. Limiting the larger
  window to the handshake flight would keep the first and avoid the
  second (emulated below; quiche has one window for both). What the
  bursts cost the competing flow was not recorded.

**The window for the handshake flight alone** (`bottleneck-app`: the
drop-tail queues without a competing flow, 80 runs per cell, none of
4,800 failed). `padded-3-app10` and `renum-pads-10-iw30-app10` keep
quiche's window at 30 packets and have the server's application release
the response as a 10-packet window in slow start would (`pq-server
--app-window 10`): an emulation, outside quiche, of a larger window that
only the handshake flight may use. Median TTFB / TTLB in ms; the two
fills give the same within 2 ms, and so do the two queues on lte:

| Path, queue | Suite | strict | padded-3 (one window of 30) | padded-3-app10 |
|---|---|---|---|---|
| lte, both queues | L1-classical | 145 / 231 | 145 / 169 | 145 / 230 |
| | L1-pq | 225 / 310 | 158 / 182 | 158 / 243 |
| | L5-pq | 296 / 375 | 169 / 193 | 169 / 254 |
| slow4g, 1 BDP (24 / 11) | L1-classical | 348 / 618 | 348 / 1,013 | 348 / 610 |
| | L1-pq | 572 / 830 | 439 / 1,099 | 439 / 701 |
| | L5-pq | 720 / 941 | 517 / 1,172 | 517 / 779 |
| slow4g, 0.5 BDP (12 / 6) | L1-classical | 348 / 659 | 348 / 1,351 | 348 / 774 |
| | L1-pq | 572 / 886 | 439 / 1,424 | 439 / 865 |
| | L5-pq | 842 / 1,208 | 575 / 1,565 | 575 / 1,001 |

- **At 1 BDP the split keeps the handshake's gain and the response's
  safety.** The first byte arrives as with one window of 30 (L5-pq 720 →
  517 ms), the response then takes what it takes under strict (262 ms
  after the first byte against 270 for L1-classical), and the downlink
  queue dropped nothing (0 drops in separate runs of strict and
  `padded-3-app10`, 6 per response with one window of 30).
- **At 0.5 BDP it is far better than one window, and for L1-classical
  worse than strict.** The 12-packet queue dropped 4 packets of each
  response under the split, against 24 with one window; strict lost 1
  per L1-classical response and about 8 per L5-pq connection (its
  handshake flight's later rounds included). L5-pq: TTLB 1,208 → 1,001
  ms; L1-classical: 659 → 774 ms. The application's count is coarser
  than a transport's (it grows by every acknowledged byte, the
  handshake's last ones included), so its second burst is larger than
  strict's.
- **On lte the split gives up the response's own gain** (L1-classical
  TTLB 230 against 169 ms with one window of 30), as intended: the
  response starts from 10 packets, and only the handshake's round trips
  are saved (L5-pq 375 → 254 ms).

**Queues shorter than the flight** (`bottleneck-short`: drop-tail queues of
8, 16 and 32 packets at the link rate, lte and broadband, no competing
flow; 7,200 runs, none failed). The queues above hold at least 12 packets
on a path whose uplink paces the fill; here the uplink delivers the fill in
8 ms (lte) or less, and the server's flight (21 and 28 datagrams for L3-pq
and L5-pq) leaves in one burst. Median TTFB of a 1 KB response in ms, the
server packets declared lost per handshake behind a 30-packet window, and
the median TTLB of a 35 KB response:

| Path, queue | Suite | strict | renum-pads-10 | renum-pads-10-iw30 | server packets lost at 30 | 35 KB TTLB: strict / -iw30 / -iw30-app10 |
|---|---|---|---|---|---|---|
| lte, 8 packets | L1-classical | 145 | 145 | 145 | 0.0 | 361 / 660 / 374 |
|  | L3-pq | 361 | 361 | 298 | 9.5 | 645 / 519 / 525 |
|  | L5-pq | 363 | 361 | 293 | 11.6 | 582 / 514 / 516 |
| lte, 16 packets | L1-classical | 145 | 145 | 145 | 0.0 | 231 / 350 / 230 |
|  | L3-pq | 289 | 225 | 246 | 1.4 | 430 / 465 / 331 |
|  | L5-pq | 296 | 232 | 307 | 6.7 | 440 / 455 / 392 |
| lte, 32 packets | L1-classical | 145 | 145 | 145 | 0.0 | 231 / 169 / 230 |
|  | L3-pq | 289 | 226 | 163 | 0.0 | 371 / 187 / 248 |
|  | L5-pq | 296 | 232 | 169 | 0.0 | 375 / 194 / 255 |
| broadband, 8 packets | L1-classical | 63 | 63 | 63 | 0.0 | 154 / 130 / 130 |
|  | L3-pq | 156 | 156 | 96 | 2.4 | 247 / 192 / 174 |
|  | L5-pq | 187 | 156 | 97 | 3.6 | 278 / 193 / 187 |
| broadband, 16 packets | L1-classical | 63 | 63 | 63 | 0.0 | 95 / 126 / 130 |
|  | L3-pq | 125 | 96 | 66 | 0.1 | 157 / 129 / 133 |
|  | L5-pq | 127 | 98 | 67 | 0.2 | 158 / 130 / 134 |
| broadband, 32 packets | L1-classical | 63 | 63 | 63 | 0.0 | 95 / 66 / 95 |
|  | L3-pq | 125 | 96 | 66 | 0.0 | 157 / 69 / 98 |
|  | L5-pq | 127 | 97 | 67 | 0.0 | 158 / 70 / 100 |

- **Behind a 16-packet queue on lte, one window of 30 is slower than the
  fill at the default window, and for L5-pq slower than strict.** The
  queue drops 1.4 and 6.7 packets of the L3-pq and L5-pq flights; the
  fill at the default window loses nothing and keeps its round trip.
- **Behind 8 packets every ML-DSA flight overflows, under strict too**
  (6.8-6.9 packets per handshake on lte), and the larger window is still
  the fastest; behind 32 packets nothing is dropped.
- **In no cell is the fill at the default window slower than strict.**
- **The window for the handshake flight alone keeps the classical
  response safe** (lte, 16 packets: 230 ms against 350 with one window
  and 231 under strict) but not the handshake flight, which is the
  burst.

### Resumption

`resume` (WebPKI chains, no loss, quiche's defaults, 100 runs per cell;
none of the 6,000 failed, and every resumed run resumed and had its 0-RTT
data accepted). Median TTFB, full handshake / resumed / resumed with the
request as 0-RTT data (ms):

| Path | L1-classical | L1-pq-kex | L1-pq | L3-pq | L5-pq |
|---|---|---|---|---|---|
| broadband | 63 / 62 / 31 | 63 / 63 / 32 | 95 / 63 / 32 | 125 / 63 / 32 | 126 / 63 / 32 |
| lte | 145 / 145 / 73 | 147 / 147 / 75 | 225 / 147 / 75 | 288 / 147 / 75 | 295 / 147 / 75 |
| slow4g | 347 / 346 / 177 | 373 / 373 / 197 | 571 / 373 / 197 | 671 / 373 / 197 | 719 / 373 / 198 |
| longhaul | 402 / 402 / 201 | 402 / 402 / 201 | 604 / 402 / 201 | 804 / 402 / 202 | 805 / 402 / 201 |

- **A resumed PQ handshake takes one round trip on every path, under
  strict.** Without a certificate or a signature, the server's flight is
  3.6 KB (the ServerHello with the ML-KEM ciphertext, and Finished),
  within the 7.2 KB that a two-datagram ClientHello allows. Every PQ suite
  then times exactly as `L1-pq-kex`: what remains is the key exchange,
  which resumption keeps (a fresh key share with the PSK), and which costs
  nothing over classical but on slow4g's uplink (+27 ms).
- **0-RTT halves the TTFB** for every suite, PQ and classical alike.
- **Only first visits pay for the signatures.** If 37% of connections
  resume (Cloudflare's share for QUIC connections with a request), the PQ
  suites' extra TTFB over classical falls by 37%: L5-pq on longhaul +403 →
  +254 ms on average, the same with 0-RTT. The first-flight strategies
  still matter for the other 63%.

### Loss burst length

`burst` (WebPKI chains, broadband and lte, 35 KB responses, 3% loss in
each direction in bursts of 2, 6 and 10 packets on average, 200 runs per
cell, 10,800 runs). padded and copies run at factor 6 with a 30-packet
window (see [Transport strategies](#transport-strategies)). Pooled over
both paths, strict / padded / copies:

| Mean burst | Suites | Handshakes with a probe timeout | TTFB over 1 s or failed | Failed |
|---|---|---|---|---|
| 2 packets | L1-pq, L5-pq | 13.4% / 7.8% / 5.5% | 5.8% / 2.6% / 1.2% | 1.50% / 0 / 0 |
| 6 | L1-pq, L5-pq | 10.6% / 8.1% / 6.4% | 7.8% / 6.8% / 4.1% | 1.75% / 0.62% / 0.50% |
| 10 | L1-pq, L5-pq | 9.2% / 6.0% / 6.6% | 11.0% / 7.0% / 6.6% | 4.38% / 2.62% / 1.38% |
| 2 | L1-classical | 7.2% / 5.8% / 4.8% | 5.8% / 6.2% / 5.5% | 0.25% / 0.25% / 0 |
| 6 | L1-classical | 3.5% / 6.8% / 1.8% | 4.8% / 8.2% / 2.8% | 1.00% / 1.00% / 0.25% |
| 10 | L1-classical | 2.5% / 4.0% / 3.2% | 6.0% / 7.8% / 7.0% | 3.50% / 3.75% / 3.75% |

Each PQ row pools 800 runs per strategy, each classical row 400: a share
near 6% is known to about ± 1.7 and ± 2.3 points (95%). Per path and
suite, with percentiles: `results/issues-report.md`.

- **At the same mean loss, longer bursts are fewer and longer loss
  episodes.** Under strict, fewer handshakes needed a probe timeout as
  the bursts grew (PQ 13.4% → 9.2%, classical 7.2% → 2.5%), but more of
  the PQ ones took over 1 s (5.8% → 11.0%): a burst that takes a datagram
  and its retransmission costs two probe timeouts or more.
- **Copies help against short bursts only.** Against padding, PQ
  handshakes over 1 s: 2.6% → 1.2% at bursts of 2, 6.8% → 4.1% at 6,
  7.0% → 6.6% at 10. A burst of 6 or 10 packets takes the copies with the
  originals, as the computed shares in `work/drafts/first-flight-design.md`
  say; parity datagrams would do no better, since any code needs some of
  the flight to arrive.
- **With padding or copies, PQ handshakes are not more fragile than
  classical ones under long bursts:** at bursts of 10, 7.0% and 6.6% over
  1 s, against 7.8% and 7.0%. Under strict they are (11.0% against 6.0%):
  their extra round trips are exposed to more loss.
- **The failures, 157 (1.5%), are almost all a property of netem's loss
  model, not of the suites.**
  - 16 are the stall (all L1-pq under strict, 11 of them at bursts of 2;
    see [Stalled handshakes](#stalled-handshakes)).
  - The other 141 ended at the client's 10 s idle timeout, having
    received nothing for 10 s: 92 received nothing at all (after the first
    flight and 3 probe timeouts, 6 to 10 datagrams over about 7 s), 15
    received part of the server's flight, and 34 completed the handshake
    and then lost the rest of the response and every probe of the
    server's.
  - netem's Gilbert model changes state per packet, not per unit of time.
    A burst of 10 packets on average lasts 10 packets however far apart
    they are sent: during a transfer that is milliseconds, across probes
    that back off to 1, 2 and 4 s apart it is an outage of seconds. The
    chance that n consecutive packets are all lost is 3% × (1 − 1/b)^(n−1)
    for a mean burst of b: for the client's 6 to 8 datagrams, 1.4-1.8% at
    b = 10, 0.8-1.2% at 6 and 0.02-0.09% at 2. The share of runs that
    received nothing was 1.9%, 0.5% and 0.08%: the same order, rising with
    the burst length as the model's does, though at b = 6 at half the
    rate computed for the uplink alone (not traced further). At bursts of
    3, `webpki-loss` (30,000 runs per loss model) had 0.20% of its runs
    receive nothing under ge3 and 0.06% under ge1, against 0.18-0.40% and
    0.06-0.13% computed the same way (ge1 has 1% loss). Classical
    handshakes, with fewer packets to lose, failed at least as often as
    PQ ones (3.5-3.75% at b = 10, against 1.4-4.4%).
  - So these runs measure an outage longer than the idle timeout, which
    ends any handshake. Under random loss, which has no memory, it is
    rare (`webpki-loss`: 10 idle timeouts in 120,000 runs, at 5% and
    10%); under bursts of 3 it is the idle timeouts in [Other
    observations](#other-observations). A loss model clocked by time
    (outages of a set duration) would separate the two; it was not run.

### BBRv2 against Cubic

`cc` (WebPKI chains, no loss, 100 runs per cell with 35 KB responses and 40
with 1 MB; none of the 10,080 failed). quiche's default is Cubic; BBRv2 is
its `bbr2_gcongestion`. Median times, Cubic → BBRv2 (ms; padded times as
lax):

| Path | Suite | TTFB, strict | TTFB, lax | TTLB 35 KB, strict | TTLB 1 MB, strict |
|---|---|---|---|---|---|
| broadband | L1-classical | 63 → 63 | 63 → 63 | 95 → 137 | 265 → 348 |
| broadband | L1-pq | 95 → 111 | 64 → 92 | 127 → 164 | 294 → 368 |
| broadband | L5-pq | 126 → 137 | 67 → 109 | 157 → 169 | 304 → 357 |
| lte | L1-classical | 145 → 145 | 145 → 145 | 231 → 300 | 1,011 → 1,091 |
| lte | L1-pq | 225 → 260 | 158 → 176 | 309 → 367 | 1,098 → 1,149 |
| lte | L5-pq | 295 → 315 | 169 → 223 | 375 → 388 | 1,119 → 1,169 |
| slow4g | L1-classical | 348 → 348 | 348 → 348 | 618 → 682 | 6,085 → 5,910 |
| slow4g | L1-pq | 572 → 619 | 438 → 443 | 830 → 855 | 6,271 → 6,098 |
| slow4g | L5-pq | 719 → 743 | 517 → 520 | 941 → 926 | 6,407 → 6,156 |
| longhaul | L1-classical | 402 → 402 | 402 → 402 | 604 → 809 | 1,619 → 2,010 |
| longhaul | L1-pq | 604 → 706 | 404 → 439 | 806 → 993 | 1,821 → 2,155 |
| longhaul | L5-pq | 805 → 861 | 406 → 488 | 1,006 → 1,070 | 1,837 → 2,203 |

- **BBRv2 paces the server's flight from its first packet, at a rate
  computed from quiche's default RTT.** Before any RTT sample, quiche's
  BBRv2 sets its pacing rate to 2.885 × the initial window / the smoothed
  RTT, which is then the 333 ms default (`initial_pacing_rate` in
  `recovery/gcongestion/bbr2.rs`), after an unpaced burst of 10 packets
  (`pacer.rs`). For a 30-packet window that is about 2.5 Mbit/s. After
  the first acknowledgement it sends one initial window per minimum RTT
  until its bandwidth estimate takes over. Cubic sends what the window
  and the amplification limit allow at once.
- **With the limits lifted (lax, padded), this takes back much of the
  one-round-trip gain for PQ flights.** Classical flights fit in the
  unpaced burst and do not change. L1-pq's 18.5 KB flight leaves 7.7 KB to
  pace, 25 ms at 2.5 Mbit/s: broadband 64 → 92 ms (handshake 34 → 59
  ms). L5-pq's 33.5 KB is paced until the first acknowledgement raises
  the rate: broadband 67 → 109 ms, longhaul 406 → 488. Over classical,
  L5-pq's TTFB under lax goes from +4 to +86 ms on longhaul.
- **Under strict, the round trips stay those of the amplification limit**
  (the model matches every strict BBRv2 cell), and each is slower by the
  pacing: PQ TTFB +11 to +102 ms.
- **The response is slower too, for every suite:** up to one round trip
  more for 35 KB (longhaul classical 604 → 809 ms), and 1 MB slower on
  every path but slow4g, where the link limits the transfer and BBRv2 is
  3-4% faster.
- **A server could pace its handshake flight faster.** quiche lets an
  application set BBRv2's initial pacing rate (`BbrParams`'
  `initial_pacing_rate_bytes_per_second`, through the experimental
  `Config::set_custom_bbr_params`, behind the `internal` feature); a
  server that knows its flight could pace it within a round trip. Not
  measured.

### Who sizes the first flight: the client's table or the server

`hint` (WebPKI chains as in `certs`, lte and longhaul, no loss, 60 runs
per cell; none of the 5,880 failed). `padded-3` pads to what the client's
table assumes for the signature algorithm it offers; `hinted-3` pads to
ceil(S / 3,600) datagrams, S measured from the server before the runs, as
its operator would publish it (see `work/drafts/first-flight-design.md`).
Datagrams in the client's first flight and median handshake on longhaul
(RTT 200 ms):

| Suite | S (KB) | strict | padded-3 (table) | hinted-3 | hinted-3 with suppression |
|---|---|---|---|---|---|
| L1-classical | 2.1 | 1, 201 ms | 1, 201 ms | 1, 201 ms | 1, 201 ms |
| L1-pq | 18.5 | 2, 403 ms | 6, 203 ms | 6, 203 ms | 4, 203 ms |
| L3-pq | 24.6 | 2, 603 ms | 7, 204 ms | 7, 204 ms | 6, 204 ms |
| L5-pq | 33.5 | 2, 604 ms | 10, 205 ms | 10, 206 ms | 7, 205 ms |
| L1-pq-mixed | 22.5 | 2, 603 ms | 6, **403 ms** | 7, 204 ms | 5, 203 ms |
| L1-pq-mtc | 6.7 | 2, 202 ms | **6**, 202 ms | 2, 202 ms | 2, 202 ms |
| L5-pq-mtc | 10.9 | 2, 403 ms | **10**, 203 ms | 4, 203 ms | 4, 203 ms |

- **The server's size gives one round trip for every chain**, on both
  paths, with as many datagrams as the flight needs and no more.
- **The table is wrong both ways, as expected.** For the mixed chain (an
  ML-DSA-44 leaf under ML-DSA-65 and -87 CAs) it pads for ML-DSA-44, 6
  datagrams where 7 are needed: two round trips, 403 ms on longhaul
  against 204 ms hinted (146 against 89 ms on lte). For the MTC-sized
  certificates it pads for a WebPKI chain: 6 and 10 datagrams where 2
  and 4 suffice. Padding after the ClientHello costs no time (202 and 203
  ms either way) but uplink bytes: 10.2 against 5.5 KB per connection
  (L1-pq-mtc) and 15.2 against 8.0 KB (L5-pq-mtc), client UDP bytes
  over the whole connection.
- **A hint follows what the server does to its flight**; a table cannot.
  With suppressed intermediates L5-pq needs 7 datagrams instead of 10,
  L1-pq 4 instead of 6; brotli saves at most one.
- **On lte the measured flights were 1,200 bytes larger** (S 25.8 KB for
  L3-pq, 7.9 KB for L1-pq-mtc): they include the server's padded
  acknowledgement of the first ClientHello datagram (see [A model of the
  round trips](#a-model-of-the-round-trips)). A hint measured there asks
  for one datagram more in 7 of the 21 chain variants (L1-pq-mtc 3
  instead of 2 in all three, L3-pq 8 instead of 7, L1-pq with brotli or
  suppression, L5-pq with suppression), which costs uplink bytes and no
  time.
- **Model:** 95 of the 98 cells match; the other 3 are the patterns
  already traced (the mixed chain under strict on lte, partial window
  growth; L1-pq-mtc strict and L3-pq padded-3 on lte, the uncharged
  acknowledgement).

### The pessimistic fill: gains, time and CPU

`pessimistic` (WebPKI chains, four paths, no loss, 100 runs per cell; none
of the 20,000 failed). `copies-10` fills every first flight to ten
datagrams, the client's initial window, with copies of the ClientHello,
whatever the server; `copies-10-iw30` and `parity-10-iw30` add a 30-packet
server window. Median handshake (ms), 1 KB response:

| Path | Suite | strict | copies-10 | iw30 | copies-10-iw30 | parity-10-iw30 |
|---|---|---|---|---|---|---|
| broadband | L1-classical | 32 | 32 | 32 | 32 | 32 |
| broadband | L1-pq-kex | 32 | 32 | 32 | 32 | 32 |
| broadband | L1-pq | 64 | 64 | 64 | 34 | 34 |
| broadband | L3-pq | 94 | 65 | 65 | 35 | 35 |
| broadband | L5-pq | 96 | 66 | 67 | 37 | 37 |
| lte | L1-classical | 73 | 73 | 73 | 73 | 73 |
| lte | L1-pq-kex | 75 | 75 | 75 | 75 | 75 |
| lte | L1-pq | 153 | 149 | 153 | 86 | 86 |
| lte | L3-pq | 217 | 154 | 157 | 91 | 90 |
| lte | L5-pq | 224 | 160 | 164 | 97 | 97 |
| slow4g | L1-classical | 175 | 175 | 175 | 175 | 175 |
| slow4g | L1-pq-kex | 194 | 194 | 194 | 194 | 194 |
| slow4g | L1-pq | 407 | 382 | 407 | 274 | 274 |
| slow4g | L3-pq | 507 | 415 | 439 | 306 | 306 |
| slow4g | L5-pq | 555 | 463 | 485 | 352 | 352 |
| longhaul | L1-classical | 201 | 201 | 201 | 201 | 201 |
| longhaul | L1-pq-kex | 202 | 202 | 202 | 202 | 202 |
| longhaul | L1-pq | 403 | 403 | 403 | 203 | 203 |
| longhaul | L3-pq | 603 | 404 | 404 | 204 | 204 |
| longhaul | L5-pq | 605 | 405 | 405 | 206 | 206 |

Median TTLB (ms), 35 KB response:

| Path | Suite | strict | copies-10 | iw30 | copies-10-iw30 | parity-10-iw30 |
|---|---|---|---|---|---|---|
| broadband | L1-classical | 95 | 95 | 66 | 66 | 66 |
| broadband | L1-pq-kex | 96 | 96 | 66 | 66 | 66 |
| broadband | L1-pq | 127 | 127 | 98 | 68 | 68 |
| broadband | L3-pq | 157 | 127 | 99 | 69 | 69 |
| broadband | L5-pq | 158 | 128 | 100 | 70 | 70 |
| lte | L1-classical | 231 | 231 | 169 | 169 | 169 |
| lte | L1-pq-kex | 233 | 233 | 171 | 171 | 171 |
| lte | L1-pq | 309 | 304 | 249 | 182 | 182 |
| lte | L3-pq | 371 | 307 | 253 | 187 | 187 |
| lte | L5-pq | 375 | 310 | 260 | 193 | 193 |
| slow4g | L1-classical | 618 | 618 | 528 | 528 | 528 |
| slow4g | L1-pq-kex | 644 | 644 | 555 | 555 | 555 |
| slow4g | L1-pq | 830 | 797 | 752 | 619 | 619 |
| slow4g | L3-pq | 914 | 815 | 784 | 651 | 651 |
| slow4g | L5-pq | 941 | 837 | 830 | 697 | 697 |
| longhaul | L1-classical | 604 | 604 | 405 | 405 | 405 |
| longhaul | L1-pq-kex | 604 | 604 | 405 | 405 | 405 |
| longhaul | L1-pq | 806 | 805 | 607 | 407 | 407 |
| longhaul | L3-pq | 1006 | 806 | 608 | 408 | 408 |
| longhaul | L5-pq | 1006 | 807 | 609 | 409 | 409 |

- **At the default server window the fill saves ML-DSA-65 and -87 a round
  trip** (29, 63 and 200 ms of TTFB on broadband, lte and longhaul; 92 ms
  on slow4g, whose downlink paces the flight). ML-DSA-44's 18.5 KB flight
  exceeds quiche's 13,500-byte window and keeps two round trips.
- **With a 30-packet window every level takes one.**
- **The fill costs no time where it is not needed**: at classical and
  ML-KEM-only servers, handshake, TTFB and TTLB stayed within 0.1 ms of
  strict on every path, for both sizes (bootstrap 95% intervals of the
  differences in medians within 0.1 ms). On slow4g the fill's 12 KB take
  128 ms of the uplink, inside the 150 ms round trip.
- **Parity in the same room costs no time either**: `parity-10-iw30`'s
  TTFB and TTLB were within 0.1 ms of `copies-10-iw30`'s in all 40 cells.

`pessimistic-cpu` (lan, 1 KB, client and server pinned to a core each,
300 runs per cell; none of the 12,000 failed). Median CPU per handshake
(µs), server, counted from the first datagram's arrival, so the decoder's
work is included:

| Strategy | L1-classical | L1-pq-kex | L1-pq | L3-pq | L5-pq |
|---|---|---|---|---|---|
| strict | 328 | 448 | 870 | 1206 | 1362 |
| iw30 | 330 | 449 | 888 | 1114 | 1268 |
| padded-3 | 330 | 448 | 892 | 1154 | 1338 |
| copies-3 | 353 | 480 | 920 | 1150 | 1382 |
| parity-3 | 376 | 514 | 950 | 1136 | 1408 |
| copies-10 | 457 | 568 | 1014 | 1288 | 1431 |
| copies-10-iw30 | 456 | 567 | 952 | 1182 | 1344 |
| parity-10-iw30 | 496 | 602 | 1036 | 1228 | 1406 |

Client, counted from before the connection is created, so encoding parity
is included:

| Strategy | L1-classical | L1-pq-kex | L1-pq | L3-pq | L5-pq |
|---|---|---|---|---|---|
| strict | 672 | 816 | 1253 | 1757 | 2006 |
| iw30 | 664 | 753 | 1256 | 1736 | 2054 |
| padded-3 | 661 | 763 | 1240 | 1570 | 2092 |
| copies-3 | 666 | 762 | 1230 | 1612 | 2038 |
| parity-3 | 697 | 771 | 1281 | 1769 | 2099 |
| copies-10 | 653 | 800 | 1216 | 1754 | 1978 |
| copies-10-iw30 | 713 | 792 | 1241 | 1718 | 2070 |
| parity-10-iw30 | 744 | 846 | 1284 | 1778 | 2108 |

- **The server pays 14-15 µs per fill datagram**, to receive and
  discard it (9 and 8 of them after a classical and a hybrid ClientHello): the pessimistic fill adds 129 µs to a classical handshake
  (+39%), 120 with ML-KEM only (+27%), 144 for ML-DSA-44 (+17%), 82 for
  ML-DSA-65 (+7%) and 69 for ML-DSA-87 (+5%). An announced size spares
  servers that need less.
- **Parity costs the server 35-84 µs more than copies** in the same room
  (decoding a whole first flight takes 12-17 µs in a warm loop, 17-28 when
  it rebuilds two or three datagrams).
- **At the client no fill stands out from the noise.** Encoding takes
  8.7-10.1 µs per parity datagram (`cargo test --release decoder_timing --
  --ignored`), sent after the ClientHello, so about 70 µs for the eight of
  `parity-10-iw30`; the client's medians vary by 40-190 µs across the
  strategies without parity (L3-pq: 1,570 to 1,757 µs), which is larger.

### Larger handshake datagrams (patched quiche)

`hs-datagram`, on the branch `pq-quic-fixes` (patched quiche, see
[Experiments for the open questions](#experiments-for-the-open-questions-december-2026);
its CSV is in that branch's `results/`). WebPKI chains, no loss, 100
runs per cell, none of the 6,000 failed. quiche sends its handshake in
1,200-byte datagrams whatever the client sends; with the patch it sends
datagrams as large as the largest it has received from the client, and
the client pads its Initial datagrams to its own size (1,350 bytes, or
1,472 with `-1472`). Median handshake and the datagrams of the server's
flight:

| Path | Suite | strict | hsdgram (1,350) | hsdgram-1472 | padded-3 | padded-3, hsdgram-1472 |
|---|---|---|---|---|---|---|
| wan-50ms | L1-pq | 102 ms, 16 | 102 ms, 14 | 102 ms, 13 | 52 ms, 16 | 52 ms, 13 |
| wan-50ms | L3-pq | 153 ms, 22 | 153 ms, 19 | 153 ms, 17 | 53 ms, 21 | 53 ms, 17 |
| wan-50ms | L5-pq | 154 ms, 29 | 154 ms, 25 | 154 ms, 23 | 53 ms, 28 | 53 ms, 23 |
| lte | L1-pq | 153 ms, 18 | 153 ms, 15 | 152 ms, 14 | 86 ms, 17 | 86 ms, 15 |
| lte | L3-pq | 217 ms, 26 | **157 ms**, 20 | **157 ms**, 18 | 91 ms, 22 | 91 ms, 20 |
| lte | L5-pq | 224 ms, 36 | 223 ms, 26 | 222 ms, 24 | 97 ms, 29 | 97 ms, 28 |

L1-classical and L1-pq-kex (2 to 4 datagrams) did not change.
`strict-fixes-1472` (the two recovery fixes as well) timed as
hsdgram-1472: without loss the fixes do nothing.

- **Larger datagrams save packets, not round trips.** The server's PQ
  flight takes 19-23% fewer datagrams at 1,472 bytes on wan-50ms (L5-pq
  29 → 23; more on lte, where strict's flights carry extra datagrams) and
  1-2% fewer bytes (fewer packet headers). The
  amplification limit and the window count bytes, so the round trips
  stay: 2 for L1-pq and 3 for L3-pq and L5-pq under strict on wan-50ms,
  one round trip with padding.
- **Except at a boundary.** On lte, L3-pq took 2 round trips instead of 3
  in every run (157 against 217 ms). Its flight sits where the window's
  partial growth decides (see [A model of the round
  trips](#a-model-of-the-round-trips)). The client's two ClientHello
  datagrams of 1,350 bytes instead of 1,200 (900 bytes more budget in
  round 1) and the smaller flight (0.4-0.6 KB) were enough.
- **Fewer packets means fewer to lose.** Under loss (`stall-fix`, next
  section) the server lost 8-46% fewer packets per handshake with
  1,472-byte datagrams (least for L5-pq), which shortened the median
  and the 75th percentile but not the tail.

### The stall and loss-timer fixes (patched quiche)

`stall-fix`, on the branch `pq-quic-fixes` (its CSV is in that branch's
`results/`). Bare chains, wan-50ms, 5% and 10% random loss, 1 KB, 600
runs per suite and knob (L1-pq, L3-pq, L5-pq), 18,000 runs, client
deadline 20 s. The knobs switch on the [stall](#stalled-handshakes) fix
(PTOs also probe an earlier space with data waiting), RFC 9002 erratum
9169 in the loss timer, both, or both with 1,472-byte handshake
datagrams. A run counts as stalled if its client sent 20 or more probes,
whether it failed or completed late. Per 1,800 runs (the three suites
pooled), with the median handshake per suite:

| quiche | stalled, 5% loss | stalled, 10% loss | p99 handshake, 10% | median handshake, 10% (L1 / L3 / L5-pq) |
|---|---|---|---|---|
| unmodified (strict) | 7 (0.39%) | 33 (1.83%) | 15.5 s | 211 / 254 / 258 ms |
| loss-timer fix only | 75 (4.17%) | 169 (9.39%) | >20 s | 159 / 210 / 247 ms |
| stall fix only | 0 | 1 (0.06%) | 3.2 s | 209 / 254 / 262 ms |
| both fixes | 0 | 1 (0.06%) | 3.1 s | 160 / 210 / 253 ms |
| both, 1,472-byte datagrams | 0 | 1 (0.06%) | 3.2 s | 159 / 160 / 211 ms |

- **The stall fix removes the stall.** Not one of the 10,800 runs with it
  failed the stall's way: handshake not established and 165-195 probes
  in 20 s. Unpatched, 20 runs failed that way, and 20 more completed
  late. Unmodified quiche stalled about as often as in `stall` (1.1%
  against 1.2%). Three runs with the fixes failed (out of 10,800, at 10%
  loss), not by stalling: two connections closed without an error (the
  idle timeout), and one completed its handshake but received no
  response within 20 s.
- **The loss-timer fix alone makes the stall 5-10 times more frequent**
  (4.2% against 0.4% at 5% loss, 9.4% against 1.8% at 10%). The likely
  mechanism, not traced per run: unpatched, the lost Initial packet
  stays in flight until a probe timeout, and that probe goes to the
  Initial space, so it resends the ServerHello outside the window. With
  the erratum's loss timer, the time threshold declares the packet lost
  first. It leaves the flight, its data waits behind the full window,
  and the probes go only to the Handshake space (step 5 of [Stalled
  handshakes](#stalled-handshakes)). With this fix alone, most of
  L5-pq's stalls completed late (49 of 56 at 10%), as in `webpki-loss`.
- **With the stall fix, the loss-timer fix pays off.** At 10% loss, the
  median handshake is one round trip (50 ms) shorter for L1-pq and
  L3-pq (211 → 160, 254 → 210 ms): a loss is declared 9/8 of an RTT
  after a later packet's acknowledgement rather than at a probe
  timeout. At 5% loss the medians do not move.
- **The two fixes belong together.** Released alone, the erratum's fix
  would make this stall more frequent in quiche.
- **1,472-byte datagrams also saved a round trip for L5-pq's bare chain
  on wan-50ms**: 153 → 103 ms in the runs without loss (the case in
  [Other observations](#other-observations) that takes 3 round trips at
  50 ms and 2 elsewhere). It is another flight at the window's boundary,
  like L3-pq's on lte.

### Server CPU per handshake

`cpu` (`lan`, WebPKI chains, 1 KB, lax, 500 runs per suite, none
failed). Client and server each pinned to its own vCPU, on an otherwise
idle machine. CPU time of the handshake, in microseconds, read from the
scheduler (see [Experiments for the open questions](#experiments-for-the-open-questions-december-2026)), and the handshakes one
server core completes per second at the median:

| Suite | Key exchange, certificate | Server, median | Server, p90 | Client, median | Handshakes per server core per second |
|---|---|---|---|---|---|
| L1-classical | X25519, Ed25519 | 346 | 372 | 678 | 2,890 |
| L1-classical-ecdsa | X25519, ECDSA P-256 | 360 | 383 | 706 | 2,774 |
| L1-classical-rsa | X25519, RSA-3072 | 3,277 | 3,351 | 733 | 305 |
| L1-pq-kex | X25519MLKEM768, Ed25519 | 459 | 495 | 740 | 2,179 |
| L1-pq-sig | X25519, ML-DSA-44 | 763 | 1,122 | 1,275 | 1,311 |
| L1-pq | X25519MLKEM768, ML-DSA-44 | 850 | 1,316 | 1,283 | 1,177 |
| L1-pq-mtc | X25519MLKEM768, ML-DSA-44 (MTC) | 734 | 1,105 | 1,064 | 1,362 |
| L3-classical | P-384, ECDSA P-384 | 1,936 | 1,988 | 3,036 | 517 |
| L3-pq-kex | X25519MLKEM768, ECDSA P-384 | 1,020 | 1,056 | 1,983 | 980 |
| L3-pq | X25519MLKEM768, ML-DSA-65 | 1,117 | 1,734 | 1,546 | 895 |
| L5-classical | P-521, ECDSA P-521 | 4,527 | 4,602 | 7,421 | 221 |
| L5-pq-kex | ML-KEM-1024, ECDSA P-521 | 1,883 | 1,933 | 5,091 | 531 |
| L5-pq | ML-KEM-1024, ML-DSA-87 | 1,267 | 1,829 | 2,042 | 789 |
| L5-pq-mtc | ML-KEM-1024, ML-DSA-87 (MTC) | 1,018 | 1,533 | 1,150 | 983 |

- **At level 1, full PQ costs the server 2.5 times the CPU of classical**
  (850 against 346 µs; 1,177 handshakes per core per second against
  2,890). The two halves roughly add up: on top of L1-classical, the
  hybrid key share costs 113 µs (L1-pq-kex) and the ML-DSA-44
  certificate 417 µs (L1-pq-sig), 876 µs in all against 850 measured. The
  signature is most of it (ML-DSA-44 signs in 341 µs here, Ed25519 in
  31), and the larger flight's packet protection the rest. Against an
  RSA-3072 certificate, full PQ is 3.9 times cheaper.
- **At levels 3 and 5, full PQ is cheaper than the NIST curves**: L3-pq
  1,117 against 1,936 µs, L5-pq 1,267 against 4,527, for the reason in
  [On lan](#on-lan-the-cryptography).
- **ML-DSA makes the server's time vary.** The p90 is 1.4-1.6 times the
  median for every ML-DSA suite and within 8% of it for the others. ML-DSA
  signing repeats its main loop until the candidate signature passes its
  bounds (rejection sampling, 4 to 5 times on average), so the number
  of repetitions varies from one signature to the next.
- **The client pays more than the server** in every suite but RSA's,
  since it checks three signatures and the server makes one: 1,283
  against 850 µs for L1-pq. MTC saves 17% of the client's time for L1-pq and 44% for L5-pq,
  but the emulation checks no inclusion proof (see [What this benchmark
  does not cover](#what-this-benchmark-does-not-cover)).
- **Per byte an attacker sends, full PQ costs the server about 1.2 times
  more than classical.** A spoofed ClientHello costs the server the whole
  handshake's CPU before the address is validated. An X25519MLKEM768
  ClientHello takes two datagrams (2,400 bytes), the classical one one. So
  keeping one server core busy takes about 23 Mbit/s of ClientHellos for
  L1-pq, against 28 Mbit/s for L1-classical. A server that also accepts
  X25519 alone with its ML-DSA certificate (L1-pq-sig) can be kept busy
  with one-datagram ClientHellos: 13 Mbit/s per core, 2.2 times cheaper
  for the attacker than classical. A stateless Retry costs the server no
  public-key operation, so a server under attack can switch to it, at the
  price of one round trip for legitimate clients.
- **These are upper bounds for current servers.** The virtual CPU lacks
  AVX2 and the other extensions BoringSSL's fast paths use (see [On
  lan](#on-lan-the-cryptography)), which slows ML-KEM and ML-DSA's Keccak
  hashing and the packet protection of every datagram.

`crypto-speed`, run 5 times pinned to a core and 5 times not, gave
medians within 1% of each other: pinning makes no difference on this VM.
Its timings are in [On lan](#on-lan-the-cryptography), which they
replaced: the earlier table came from a BoringSSL build at `-O3`, the
benchmark's is at `-O2`, and ML-KEM and ML-DSA ran 18-53% slower in
the latter. The lan TTFB measured here matches the earlier runs (L1-pq
2.43 against 2.4 ms, L5-classical 12.66 against 12.6).

### Parity datagrams against copies (emulated extension)

`first-flight-parity` (WebPKI chains, broadband, 1 KB, 500 runs per
cell, 18,000 runs). The client fills its first flight with parity
datagrams of a systematic erasure code over its ClientHello datagrams
instead of copies, the same number of datagrams. The server's side
decodes them in front of unmodified quiche (`harness/src/parity.rs`; the
wire format is in `work/drafts/first-flight-design.md`): it is a
protocol extension emulated in the harness, not something QUIC servers
do. Three pairs: `copies` / `parity` (factor 6), `copies-3` / `parity-3`
(factor 3, padded to the table) and `keyshares-3` /
`keyshares-parity-3` (a three-datagram ClientHello). bern10-up loses 10%
of the client's packets and none of the server's, so the first flight is
all that is measured.

With loss on the uplink only, a handshake took more than 3 round trips
only when the server could not complete the ClientHello from the first
flight, and the client had to resend a datagram. These are the
runs over 3 round trips (or failed), against the share computed from the
loss alone:

| bern10-up | ClientHello / first flight | copies: measured (computed) | parity: measured (computed) |
|---|---|---|---|
| L1-pq, factor 6 | 2 / 4 datagrams | 1.6% (2.0%) | 0 (0.37%) |
| L1-pq, factor 3 | 2 / 6 | 0.2% (0.20%) | 0 (0.006%) |
| L1-pq, three key shares | 3 / 6 | 2.6% (3.0%) | 0.2% (0.13%) |
| L5-pq, factor 6 | 2 / 5 | 1.0% (1.1%) | 0 (0.05%) |
| L5-pq, factor 3 | 2 / 10 | 0 (0.00%) | 0 (0.00%) |
| L5-pq, three key shares | 3 / 10 | 0 (0.21%) | 0 (0.00%) |
| All six | | 27 of 3,000 (computed 32) | 1 of 3,000 (computed 3) |

- **Parity does what the computation says.** Copies left the ClientHello
  incomplete in 27 of 3,000 first flights, parity in 1. The gain is
  largest where copies are thin: two datagrams per ClientHello datagram
  (factor 6) or a three-datagram ClientHello.
- **An incomplete ClientHello costs 3-10 round trips here, not a probe
  timeout.** The server acknowledges the datagrams that arrived, so the
  client finds the missing one lost and resends it (110-310 ms against a
  34 ms median). The mean handshake fell by 6% for L1-pq at factor 6
  (37.9 → 35.6 ms) and 4% with three key shares, and did not change
  measurably in the other pairs.
- **The decoder rebuilt datagrams in 1,036 handshakes, and all of them
  completed** (two datagrams in 86, three in 8). The share of parity runs
  that needed a rebuild matches the chance of losing a ClientHello
  datagram: 19-20% at 10% uplink loss with two datagrams (computed 19%),
  25% with three (27%), 9-12% at 5% (9.8%).
- **With loss in both directions, the difference disappears.** At 5%
  random loss, 17-30% of handshakes took more than 3 round trips with
  either, because of losses of the server's 16-29 datagrams. One of the
  twelve comparisons differs by more than chance would usually give
  (`copies-3`, L1-pq: 23.8% against 17.4%), but the ClientHello
  accounts for at most 0.02 points of it.
- **Under bursts (ge3) they are equal**, as computed (copies 0.16-1.8%,
  parity 0.16-1.8%): a burst takes consecutive datagrams, and with too
  few left no code can rebuild. Two parity runs failed under ge3, and no
  copies runs. Neither failure involved the decoder: in each, the client
  received nothing after 3 probes and closed at the idle timeout, the
  outage of [Loss burst length](#loss-burst-length).
- **Losing any datagram still costs the budget.** With the flight sized
  exactly (L5-pq at factor 3, 10 datagrams), a lost datagram of either
  kind leaves the server short, and the median handshake was 2 round
  trips (64 ms) with copies and with parity alike.

#### On LTE and long-haul, at 5% and 10% uplink loss

`first-flight-parity-paths` (the same six pairs and WebPKI chains, lte
and longhaul, bern5-up and bern10-up, 500 runs per cell, 24,000 runs, none
failed). Runs over 3 round trips or failed, against the count computed
from the loss alone (six configurations, 3,000 first flights per path and
rate):

| Path | Loss | copies: measured (computed) | parity: measured (computed) |
|---|---|---|---|
| broadband (above) | bern10-up | 27 (32) | 1 (3) |
| lte | bern10-up | 31 (32) | 2 (3) |
| longhaul | bern10-up | 36 (32) | 1 (3) |
| lte | bern5-up | 6 (8) | 0 (0.3) |
| longhaul | bern5-up | 6 (8) | 0 (0.3) |

- **The path does not change what parity repairs.** With loss on the
  uplink only, whether the first flight completes depends on the loss
  alone; over the three paths at 10%, copies left 94 of 9,000 ClientHellos
  incomplete (computed 97) and parity 4 (computed 8).
- **These are the slowest handshakes.** At 10%, parity cut the 99th
  percentile of L1-pq at factor 6 from 127 / 364 / 806 ms to 64 / 149 /
  403 ms (broadband / lte / longhaul), and with three key shares from
  143 / 339 / 1,005 ms to 65 / 152 / 404 ms. L5-pq at factor 6 went from
  157 / 366 / 406 ms to 66 / 155 / 405 ms: on longhaul under 1% of its
  first flights stayed incomplete with copies, so its 99th percentile was
  not one of them.
- **The means move little.** Over the 30 cells with uplink loss
  (broadband's six and these 24), the mean handshake fell by more than its
  95% interval in five, by 3-11% (most: longhaul, three key shares,
  321.8 → 286.8 ms), and rose in none. The broadband 4% with three key
  shares above is within its interval (±9%).
- **The decoder rebuilt datagrams in 1,966 of the 12,000 parity runs; all
  completed, none over 3 round trips.** Over both experiments, a rebuild
  was needed in 18.8% of the parity runs with a two-datagram ClientHello
  at 10% uplink loss (computed 19%) and 25.6% with three (27.1%); in this
  experiment at 5%, 10.1% and 14.3% (computed 9.8% and 14.3%).
- **A flight sized exactly still loses its budget with any datagram**: at
  factor 3 with L5-pq (10 datagrams), the median handshake at 10% took 2
  round trips with copies and parity alike on lte (147 ms) and longhaul
  (403 ms), and 1 at 5%.

#### The decoder's cost

`harness/src/parity.rs`, test `decoder_timing` (ignored by default; run
with `cargo test --release decoder_timing -- --ignored --nocapture`):
median of 2,000 runs over real quiche ClientHellos, key derivation and
packet authentication included. Encoding one parity datagram took
8.5-10.0 µs; a decoder pass over a first flight that lost nothing,
12.0-17.3 µs; rebuilding two lost datagrams, 17.0-20.0 µs; three,
27.3-28.2 µs. That is 1-3% of a PQ handshake's server CPU (850-1,267 µs,
[Server CPU per handshake](#server-cpu-per-handshake)). (Before the
decoder's state was bounded, a pass without loss took 6.8-8.2 µs: it now
authenticates every ClientHello datagram it sees, to know which
connection IDs a real Initial vouches for.)

#### Five datagrams at the default factor

`first-flight-five` and `first-flight-five-1pc` (22 December 2026, 12,000
runs, 5 failed) ask what the five-datagram flight that the paper recommends
should hold: PADDING, a renumbered copy of each ClientHello datagram that
fits and then PADDING, or 0-RTT-typed parity. Nothing at the server is
relaxed (factor 3, 10 packets). The chain is ML-DSA-65's MTC-sized one, whose
8.3 KB flight needs three of the five datagrams for its budget. The
ClientHello takes two datagrams with one key share and three with
`--key-shares all` (X25519MLKEM768, MLKEM1024, X25519), of which copies then
cover two. Share of handshakes above one round trip (over 1.5 path RTTs, or
failed), LTE, with the share computed for independent loss in brackets:

| Loss | ClientHello | padding | copies | parity | Runs per cell |
|---|---|---|---|---|---|
| 1% up | 3 datagrams | 3.4% (3.0) | 1.2% (1.0) | 0 (0.001) | 1,000 |
| 5% up | 3 datagrams | 12.8% (14.3) | 5.4% (5.5) | 0 (0.12) | 500 |
| 5% up | 2 datagrams | 6.8% (9.8) | 0.4% (0.5) | 0 (0.12) | 500 |
| 5% both ways | 3 datagrams | 44.0% | 32.8% | 31.8% | 500 |
| 5% both ways | 2 datagrams | 37.6% | 30.2% | 31.2% | 500 |
| bursts of 3, both ways | 3 datagrams | 13.0% | 14.2% | 13.4% | 500 |
| bursts of 3, both ways | 2 datagrams | 13.6% | 10.2% | 10.6% | 500 |

- **With loss on the uplink only, the calculation holds** for copies and
  parity in every cell. Padding with a two-datagram ClientHello came out
  below it (6.8%, 95% interval 4.9-9.4, against 9.8).
- **The gain over copies is in the tail and needs a ClientHello of three
  datagrams:** the 99th-percentile handshake is 259 ms behind copies and 82
  ms behind parity at 1%, 260 and 81 ms at 5%. With two datagrams, copies do
  nearly as well. The mean TTFB does not differ between copies and parity
  beyond its intervals in any cell.
- **With loss both ways the server's flight decides:** copies and parity do
  not differ, and both beat padding at 5% random loss with three datagrams.
  Under bursts none differs.
- The decoder rebuilt datagrams in 140 handshakes with uplink loss, and all
  completed. The 5 failures are in the runs with loss both ways, at quiche's
  server.

The runs were split into eight parts run side by side, each in its own
namespaces and subnet (`PQTLS_NS`, `PQTLS_NET`); servers and clients are
stopped by address, so parts must not share a subnet. The four-core machine's
load average was 0.2 to 0.5 whenever sampled, and the median handshake (80 ms) is that of the
serial smoke test.

#### The decoder's state, and a flood of forged parity

The decoder holds parity only while a ClientHello is incomplete, within
these bounds (`harness/src/parity.rs`):

- at most 16 datagrams per connection ID;
- 2 s for an incomplete ClientHello (`HOLD`), after which its datagrams
  are dropped; a completed one is remembered for 30 s (`KEEP`), so that
  late parity is passed on, not held again;
- 16 MiB held in all (`MAX_HELD_BYTES`), 65,536 connection IDs;
- 1 MiB (`MAX_ORPHAN_BYTES`) for parity that no authenticated Initial
  vouches for: parity that arrives before its ClientHello, or forged
  parity. Once this pool is full, such parity is passed on unheld, as to
  a server without a decoder.

An Initial is vouched for only if it authenticates with the Initial keys
of its connection ID, which a spoofer can compute but must then spend a
real ClientHello datagram on (counted toward the amplification budget
like any other).

Test `decoder_flood` (ignored; `cargo test --release decoder_flood --
--ignored --nocapture`) sends 2 million forged parity datagrams, each for
a new connection ID, at a simulated million per second, with 200 honest
flights among them, each a two-datagram ClientHello that lost its second
datagram and one parity datagram. The decoder spent 142 ns per
forged datagram, held at most 1,166,400 bytes (1,047,600 of them without
an Initial) in 1,072 flights, and rebuilt all 100 honest ClientHellos
whose Initial arrived before their parity. The 100 whose parity arrived
first found the orphan pool full and were passed on: such a client then
does as against a server without a decoder (two round trips, above).

A client's own Handshake packets, once it has the server's reply, are no
parity: they are addressed to the connection ID the server chose, which
`pq-server` keeps from the decoder, and they are shorter than 1,200 bytes,
which the decoder requires of parity (a parity datagram is as long as a
ClientHello datagram). The first run of `parity-spare` (16 December 2026)
had neither check. About one in 64 of a client's Handshake-only datagrams
has a protected packet-number byte that reads as the parity marker, and
one in four of those as a one-datagram ClientHello: the decoder then
sliced past the end of a datagram of about 70 bytes and the server
panicked. That happened in 5 of its 54 cells, and every later run of the
cell failed (861 of 16,200 runs). The run was discarded and repeated
with both checks (test `passes_a_client_handshake_ack`). None of the
earlier experiments with the decoder (`first-flight-parity`,
`first-flight-parity-paths`, `parity-interop`; 22,200 runs with it) had
a failure of this kind.

A spoofer can also vouch: Initial keys follow from the connection ID,
so it can send a valid Initial with forged parity behind it. The decoder
tries to decode a flight as soon as it holds as many parity datagrams as
the ClientHello lacks, and drops it when the rebuilt packet does not
authenticate (no subset search: the client's retransmission completes the
ClientHello, as without a decoder). A spoofed flight therefore holds at
most H − 1 ≤ 3 datagrams. Test `decoder_vouched_flood` (ignored) sends,
over 4 s of simulated time, spoofed flights of a real ClientHello Initial
and two forged parity datagrams claiming four sources, each for a new
connection ID, with 200 honest flights among them (the first datagram of a
two-datagram ClientHello and its one parity datagram):

| Spoofed flights/s | Spoofed traffic | ns per datagram | Held at most | Honest flights rebuilt |
|---|---|---|---|---|
| 1,000 | 29 Mbit/s | 4,822 | 7.2 MB | 200/200 |
| 2,000 | 58 Mbit/s | 4,684 | 14.4 MB | 200/200 |
| 4,000 | 115 Mbit/s | 4,323 | 16.8 MB (the cap) | 0/200 |
| 6,000 | 173 Mbit/s | 4,165 | 16.8 MB | 0/200 |
| 10,000 | 288 Mbit/s | 3,972 | 16.8 MB | 0/200 |

Each vouched datagram costs microseconds, not the 142 ns of an orphan,
because the decoder authenticates the Initial. Once the pool is full,
honest parity is passed on as padding. A spoofer at that rate also opens
a server connection per Initial, the load at which a server should answer
with Retry instead (`cpu`).

#### Servers without a decoder, and parity that overtakes the ClientHello

`parity-interop` (WebPKI chains, lte and longhaul, no loss, 1 KB
responses, 100 runs per cell; none of the 4,200 runs failed): `parity-3`
at the decoding quiche server, at a quiche server without the decoder
(`--decoder off`) and at ngtcp2's, each with the parity datagrams after the
ClientHello's own and, the worst case of reordering on the path, all
before them (`--order fill-first`). Median handshake in round trips of the
path (lte / longhaul):

| Server | Parity | L1-pq | L3-pq | L5-pq |
|---|---|---|---|---|
| quiche, decoder | after | 1.23 / 1.02 | 1.29 / 1.02 | 1.39 / 1.03 |
| quiche, decoder | before | 1.23 / 1.02 | 1.30 / 1.02 | 1.39 / 1.03 |
| quiche, no decoder | after | 1.23 / 1.02 | 1.29 / 1.02 | 1.39 / 1.03 |
| quiche, no decoder | before | 2.23 / 2.02 | 2.31 / 2.02 | 2.44 / 2.03 |
| ngtcp2, padding (`ngtcp2-padded-3`) | after | 2.20 / 2.10 | 2.26 / 2.10 | 2.52 / 2.36 |
| ngtcp2 | after | 2.19 / 2.10 | 2.27 / 2.10 | 2.52 / 2.36 |
| ngtcp2 | before | 2.24 / 2.02 | 3.17 / 3.02 | 3.34 / 3.17 |

- **Behind the ClientHello, a server without a decoder counts parity as
  padding.** quiche without the decoder took the decoding server's single
  round trip; ngtcp2 matched its padded handshakes within 1 ms (two round
  trips, for its window of 12,000 bytes).
- **Ahead of the ClientHello, it drops them** (RFC 9000, section 5.2.2:
  a Handshake packet that matches no connection is ignored): quiche
  without the decoder took two round trips at every level, ngtcp2 three
  for L3-pq and L5-pq (L1-pq's two are its window's anyway).
- **The decoder holds them**, and rebuilt the ClientHello from the parity
  alone, before the ClientHello's own datagrams arrived, in all 600 runs;
  one round trip, as in order. A rebuilt packet must authenticate with the
  Initial keys, so this is no more than an Initial would cause. The
  decoder's state is bounded (above).

#### Spare datagrams against uplink loss

`parity-spare` (WebPKI chains, lte and longhaul, loss on the uplink only,
1 KB responses, 300 runs per cell; 1 of the 16,200 runs failed, an
isolated timeout): `parity-3` fills the first flight exactly to the
server's flight divided by three (6, 7 and 10 datagrams for L1-pq, L3-pq
and L5-pq), `parity-3-s1` and `parity-3-s2` with one and two datagrams
more. A lost datagram still costs its 3,600 bytes of budget, so the share
of handshakes that took one round trip [95% Wilson interval]:

| network | loss_model | suite | parity-3 | parity-3-s1 | parity-3-s2 |
|---|---|---|---|---|---|
| lte | bern1-up | L1-pq | 92.3% [88.8, 94.8] | 99.3% [97.6, 99.8] | 100.0% [98.7, 100.0] |
| lte | bern1-up | L3-pq | 91.3% [87.6, 94.0] | 99.3% [97.6, 99.8] | 100.0% [98.7, 100.0] |
| lte | bern1-up | L5-pq | 91.3% [87.6, 94.0] | 99.3% [97.6, 99.8] | 100.0% [98.7, 100.0] |
| lte | bern5-up | L1-pq | 74.3% [69.1, 78.9] | 97.3% [94.8, 98.6] | 99.7% [98.1, 99.9] |
| lte | bern5-up | L3-pq | 70.7% [65.3, 75.5] | 92.7% [89.1, 95.1] | 99.3% [97.6, 99.8] |
| lte | bern5-up | L5-pq | 60.0% [54.4, 65.4] | 87.0% [82.7, 90.3] | 98.3% [96.2, 99.3] |
| lte | bern10-up | L1-pq | 58.0% [52.3, 63.4] | 87.0% [82.7, 90.3] | 95.3% [92.3, 97.2] |
| lte | bern10-up | L3-pq | 50.3% [44.7, 56.0] | 79.3% [74.4, 83.5] | 94.3% [91.1, 96.4] |
| lte | bern10-up | L5-pq | 35.3% [30.1, 40.9] | 67.3% [61.8, 72.4] | 87.7% [83.5, 90.9] |
| longhaul | bern1-up | L1-pq | 94.7% [91.5, 96.7] | 99.7% [98.1, 99.9] | 100.0% [98.7, 100.0] |
| longhaul | bern1-up | L3-pq | 91.3% [87.6, 94.0] | 99.7% [98.1, 99.9] | 100.0% [98.7, 100.0] |
| longhaul | bern1-up | L5-pq | 89.7% [85.7, 92.6] | 100.0% [98.7, 100.0] | 100.0% [98.7, 100.0] |
| longhaul | bern5-up | L1-pq | 72.0% [66.7, 76.8] | 93.7% [90.3, 95.9] | 99.3% [97.6, 99.8] |
| longhaul | bern5-up | L3-pq | 68.0% [62.5, 73.0] | 96.3% [93.6, 97.9] | 98.7% [96.6, 99.5] |
| longhaul | bern5-up | L5-pq | 66.0% [60.5, 71.1] | 89.3% [85.3, 92.3] | 99.7% [98.1, 99.9] |
| longhaul | bern10-up | L1-pq | 52.7% [47.0, 58.2], 1 failed | 84.7% [80.2, 88.3] | 97.0% [94.4, 98.4] |
| longhaul | bern10-up | L3-pq | 46.0% [40.4, 51.7] | 80.7% [75.8, 84.7] | 95.7% [92.7, 97.5] |
| longhaul | bern10-up | L5-pq | 36.7% [31.4, 42.3] | 68.7% [63.2, 73.7] | 87.0% [82.7, 90.3] |

Pooled over the two paths (600 runs per cell), against the binomial
probability that at most k of the n + k datagrams are lost:

| Uplink loss | exact (k = 0) | one spare | two spare |
|---|---|---|---|
| 1% | 90.5-93.5% (model 90.4-94.1) | 99.5-99.7% (99.5-99.8) | 100% (100) |
| 5% | 63.0-73.2% (59.9-73.5) | 88.2-95.5% (89.8-95.6) | 99.0-99.5% (98.0-99.4) |
| 10% | 36.0-55.3% (34.9-53.1) | 68.0-85.8% (69.7-85.0) | 87.3-96.2% (88.9-96.2) |

Every pooled cell's 95% Wilson interval contains the model's value (per
path, 2 of 54 do not, as about 3 would by chance). For L5-pq at factor 3 the
exact fill, 10 datagrams of 1,200 bytes, is already the client's whole
initial window (RFC 9002, section 7.2), so a spare datagram there exceeds
it.

### Another QUIC stack: ngtcp2's server

`ngtcp2` (WebPKI chains, 1 KB, no loss, 100 runs per cell; none of the
8,000 runs failed). The same quiche client against quiche's server
(strict) and ngtcp2's `osslserver`, unmodified: its defaults, the client
padding to the table at factor 3 (`ngtcp2-padded-3`), and a Retry
(`ngtcp2-retry`). ngtcp2's server sends its handshake in full 1,200-byte
datagrams, and its initial window is 12,000 bytes (quiche's: 13,500).
Median handshake, round trips in brackets:

| Path | Suite | quiche (strict) | ngtcp2 | ngtcp2-padded-3 | ngtcp2-retry |
|---|---|---|---|---|---|
| broadband | L1-classical | 32 ms (1) | 32 ms (1) | 32 ms (1) | 63 ms (2) |
| broadband | L1-pq | 64 ms (2) | 65 ms (2) | 67 ms (2) | 98 ms (3) |
| broadband | L3-pq | 94 ms (3) | 95 ms (3) | 68 ms (2) | 99 ms (3) |
| broadband | L5-pq | 95 ms (3) | 99 ms (3) | 76 ms (2) | 106 ms (3) |
| lte | L1-pq | 153 ms (2) | 154 ms (2) | 154 ms (2) | 226 ms (3) |
| lte | L3-pq | 217 ms (3) | 218 ms (3) | 158 ms (2) | 231 ms (3) |
| lte | L5-pq | 223 ms (3) | 227 ms (3) | 176 ms (2) | 248 ms (3) |
| slow4g | L3-pq | 507 ms (2) | 512 ms (2) | 414 ms (2) | 586 ms (3) |
| slow4g | L5-pq | 555 ms (2) | 556 ms (2) | 463 ms (2) | 630 ms (3) |
| longhaul | L1-pq | 403 ms (2) | 404 ms (2) | 420 ms (2) | 621 ms (3) |
| longhaul | L3-pq | 603 ms (3) | 604 ms (3) | 421 ms (2) | 621 ms (3) |
| longhaul | L5-pq | 604 ms (3) | 633 ms (3) | 471 ms (2) | 672 ms (3) |

L1-classical and L1-pq-kex took 1 round trip on every path under both
servers (2 with Retry). Every cell: `results/issues-report.md`.

- **ngtcp2's server takes the same round trips as quiche's in all 20
  cells**, and its handshakes are within 5% of quiche's (most within 2%).
  The model, given ngtcp2's window, gives its round trips in 57 of the 60
  ngtcp2 cells (see [A model of the round
  trips](#a-model-of-the-round-trips)). The extra round trips of PQ
  certificates come from the amplification limit and the initial window
  that RFC 9000 and RFC 9002 set, not from one implementation.
- **Padding the first flight helps ngtcp2 only as far as its window
  allows.** With the client padding to factor 3, the amplification limit
  no longer binds, and L3-pq and L5-pq took 2 round trips instead of 3 on
  every path (lte L5-pq 227 → 176 ms, longhaul 633 → 471 ms). They did
  not take 1, as under quiche with a 30-packet window: their 22-35 KB
  flights are larger than 12,000 bytes. L1-pq's 19.2 KB stayed at 2. A
  one-round-trip handshake needs both the client's first flight and the
  server's window, as in [Filling the first
  flight](#filling-the-first-flight), on a second stack as on quiche.
- **A Retry costs L1-pq a round trip, and L3-pq and L5-pq almost
  nothing.** Retry validates the address, so the server is limited only
  by its window from then on. For the larger flights, the Retry's round
  trip takes the place of the amplification-limited one: 3 round trips
  either way on broadband, lte and longhaul, 4-39 ms longer. On slow4g,
  where they took 2 without it, a Retry made it 3 (+74 ms).
- **ngtcp2 fills its datagrams.** L5-pq's flight took 28-30 datagrams of
  1,200 bytes against quiche's 33-36, of which some are partly filled
  (33.6 against 35.2 KB).

Under loss (`ngtcp2-loss`: bare chains, wan-50ms, 1 KB, 600 runs per
suite and server, client deadline 20 s, as `stall-fix`, whose patched
quiche is the third row). Per 1,800 runs (L1-pq, L3-pq and L5-pq
pooled); "loss-free time": completed in the round trips of a run without
loss:

| Server | Loss | failed | stalled | loss-free time | p75 | p90 | p99 |
|---|---|---|---|---|---|---|---|
| quiche, unmodified | 5% | 7 | 9 (0.50%) | 48.9% | 254 ms | 362 ms | 1.35 s |
| quiche, both fixes (`stall-fix`) | 5% | 0 | 0 | 52.1% | 211 ms | 398 ms | 1.30 s |
| ngtcp2 | 5% | 0 | 0 | 46.5% | 231 ms | 354 ms | 1.15 s |
| quiche, unmodified | 10% | 22 | 35 (1.94%) | 21.7% | 434 ms | 1.20 s | >20 s |
| quiche, both fixes (`stall-fix`) | 10% | 1 | 1 (0.06%) | 26.2% | 361 ms | 1.15 s | 3.11 s |
| ngtcp2 | 10% | 0 | 1 (0.06%) | 21.2% | 360 ms | 618 ms | 2.22 s |

- **ngtcp2's server did not stall.** None of its 3,600 handshakes failed;
  one, at 10% loss, sent 20 or more probes (35) and completed in 4.0 s.
  Unmodified quiche, in the same runs, stalled in 44 and failed in 29, as
  in `stall` and `stall-fix`. ngtcp2 already does what the stall fix
  adds to quiche: while it has Initial keys, each datagram it sends in
  the handshake, a probe included, begins with an Initial packet if
  Initial CRYPTO data is waiting, data declared lost included
  (`conn_write_handshake_pkts` in `lib/ngtcp2_conn.c`). The lost ServerHello goes out with the next
  probe, whatever the window. So the stall is quiche's, and with the fix
  quiche stalls as rarely as ngtcp2.
- **Short of the stall, the three recover alike.** The share of
  handshakes completed in the loss-free round trips is within 6 points
  across the three servers at both loss rates, and patched quiche's
  median at 10% matches ngtcp2's (160 / 210 / 253 against 160 / 211 / 258
  ms for L1 / L3 / L5-pq). At 5%, ngtcp2's median for L5-pq is a round
  trip longer (204 against 154 ms), only because 47% of its runs completed
  in the loss-free 3 round trips against quiche's 55%: the median sits at
  the boundary.
- **ngtcp2's tail at 10% loss is shorter.** Its 90th percentile is
  618 ms against 1.15-1.20 s for quiche, patched or not: fewer of its
  handshakes waited about a second, the probe timeout before any RTT
  sample (3 × 333 ms). In the 1.1-1.3 s band: 43 ngtcp2 handshakes
  against 100 and 108 for quiche. Not traced per run.

### Ten QUIC servers: which count the fill

`interop_credit.py` (2,400 runs, none failed; servers built by
`work/stacks/build.sh`). Each server's example or interop server, at
its defaults: quiche (this repository's tree, upstream), ngtcp2 1.26.0
(`osslserver`), quic-go v0.66.0, aioquic 1.9.3 (`work/stacks/aioquic_server.py`),
quinn 0.11.12, picoquic b561872 (15 December 2026), lsquic v4.13.0, neqo
v0.37.0, s2n-quic v1.93.0 (`s2n-quic-qns`) and tquic v1.6.0. The client
offers X25519MLKEM768 and ECDSA P-256, sends its two-datagram ClientHello
and one 1,200-byte fill datagram (`--pad 3`), then stays silent
(`--mute 4000`) and counts what the server sends. The chain is ECDSA with
a 36,000-byte private extension in the leaf, so that every stack can
serve a flight larger than its budget; aioquic gets a 12,500-byte one,
since its crypto buffer caps a server's handshake messages at 16,384 bytes
(`CRYPTO_BUFFER_SIZE`), too few for the ML-DSA-65 and -87 WebPKI chains
(ML-DSA-44's, about 16.2 KB of messages, is borderline; not tested). A credited
fill datagram adds 3 x 1,200 bytes to what the server sends.

Servers that counted the fill datagram, of ten (zero-delay link /
broadband; padding and parity behaved alike in every cell):

| Fill | After the ClientHello | Between its datagrams | Ahead of it |
|---|---|---|---|
| Copies | 9 / 9 | 9 / 9 | - |
| Handshake-typed | 7 / 8 | 6 / 7 | 1 / 0 |
| 0-RTT-typed | 9 / 9 | 9 / 9 | 3 / 2 |

- **picoquic counted no fill**: it credits a received Initial or 0-RTT
  packet only after decrypting it (`packet.c`, `initial_data_received`),
  and duplicates not at all, though RFC 9000 section 8.1 requires counting
  datagrams whose packets are all discarded. It also sends a packet only
  if a full-size one fits the budget, so it sent 6.3 KB of its 7.2 KB.
- **quinn never counted Handshake-typed filler**: its endpoint routes
  packets by the client's original connection ID only if they are Initial
  or 0-RTT (`quinn-proto/src/endpoint.rs`).
- **quic-go counted Handshake-typed filler only on broadband**, where the
  connection was registered before the filler arrived; it queues 0-RTT
  packets for unknown connections and counted a queued one twice (2.0
  datagrams credited for 1 sent).
- **neqo stalls on Handshake-typed filler between the ClientHello's
  datagrams**: its server discards the Initial keys on receiving a
  Handshake packet for the connection, before decrypting it
  (`neqo-transport/src/connection/mod.rs`, in `preprocess_packet`), so the
  rest of the ClientHello cannot be decrypted. It sent one 62-byte
  acknowledgement and nothing more (RFC 9001 section 4.9.1 discards
  Initial keys once a Handshake packet is successfully processed).
- **lsquic answers filler ahead of the ClientHello with a Retry on
  broadband**: its mini connection, ticked before any ClientHello
  arrived, asks for one (`lsquic_mini_conn_ietf.c`); on the zero-delay
  link the whole flight arrived before the tick, and it counted the fill.
- **Ahead of the ClientHello**, 0-RTT-typed filler was counted by servers
  that buffer 0-RTT packets (tquic, quic-go, and lsquic on the zero-delay
  link); Handshake-typed filler only by lsquic, on the zero-delay link.
- quiche and tquic sent about 1.1 KB more than three times the ClientHello
  on broadband (8,328 and 8,340 bytes), with or without fill.

The 0-RTT type carries the same header layout as the Handshake type, and
a client that does not offer early data sends no genuine 0-RTT packets,
so a decoder can tell parity apart as before.



### The fill as valid Initial packets

The fills above are byte-identical copies, which repeat packet numbers
(RFC 9000 section 12.3 forbids a sender that), or datagrams that are not
packets. `fill` and the experiments after it fill with valid Initial
packets, which every server must process, to ten datagrams whatever the
suite: the ClientHello's packets sealed again under packet numbers of
their own (`renum-10`), a PING frame and PADDING (`pings-10`), PADDING
only, which is not ack-eliciting (`pads-10`), or one renumbered copy of
each ClientHello datagram and PADDING-only packets after it
(`renum-pads-10`). `fill` (50 runs per cell, 1 KB and 35 KB), `fill-bare`,
`fill-small` and `fill-ngtcp2` (100 runs per cell, 1 KB) ran 33,200
handshakes without loss; none failed. Median TTFB (ms), 1 KB, WebPKI
chains, quiche's server:

| Path | Suite | strict | copies-10 | renum-10 | pings-10 | iw30 | renum-10-iw30 | parity0-10-iw30 |
|---|---|---|---|---|---|---|---|---|
| broadband | L1-classical | 63 | 63 | 63 | 63 | 63 | 63 | 63 |
| broadband | L1-pq-kex | 63 | 63 | 64 | 64 | 63 | 64 | 63 |
| broadband | L1-pq | 95 | 95 | 95 | 95 | 95 | 65 | 65 |
| broadband | L3-pq | 125 | 96 | 96 | 96 | 96 | 66 | 66 |
| broadband | L5-pq | 126 | 97 | 97 | 97 | 97 | 67 | 67 |
| lte | L1-classical | 145 | 145 | 145 | 145 | 145 | 145 | 145 |
| lte | L1-pq-kex | 147 | 147 | 147 | 147 | 147 | 147 | 147 |
| lte | L1-pq | 225 | 221 | 221 | 221 | 225 | 158 | 158 |
| lte | L3-pq | 289 | 225 | 225 | 225 | 229 | 163 | 162 |
| lte | L5-pq | 295 | 232 | 232 | 232 | 236 | 170 | 169 |
| slow4g | L1-classical | 347 | 347 | 347 | 347 | 347 | 347 | 347 |
| slow4g | L1-pq-kex | 373 | 373 | 373 | 373 | 373 | 373 | 373 |
| slow4g | L1-pq | 571 | 546 | 546 | 546 | 571 | 441 | 438 |
| slow4g | L3-pq | 671 | 578 | 579 | 579 | 602 | 472 | 470 |
| slow4g | L5-pq | 719 | 627 | 627 | 627 | 649 | 520 | 516 |
| longhaul | L1-classical | 402 | 402 | 402 | 402 | 402 | 402 | 402 |
| longhaul | L1-pq-kex | 402 | 402 | 403 | 403 | 402 | 403 | 402 |
| longhaul | L1-pq | 604 | 603 | 604 | 604 | 604 | 404 | 404 |
| longhaul | L3-pq | 804 | 605 | 605 | 605 | 605 | 405 | 405 |
| longhaul | L5-pq | 805 | 606 | 606 | 606 | 606 | 406 | 406 |

- **The valid fills take the time of the copies**: median handshake, TTFB
  and TTLB of `renum-10` within 0.4 ms of `copies-10`'s, and `pings-10`'s
  within 0.2 ms of `renum-10`'s, in all 40 cells.
- **At servers that need no fill it costs no time**: classical and
  ML-KEM-only medians within 0.3 ms of strict on every path and for both
  sizes.
- **0-RTT-typed parity** behind a 30-packet window lay within 0.6 ms of
  `renum-10-iw30`, and was up to 3.7 ms faster for ML-DSA on slow4g,
  where it draws no acknowledgements.
- **PADDING and one copy before it take the same time** (`fill-pads`,
  `fill-pads-bare`, `fill-rp`: 30,800 runs, 100 per cell, none failed):
  the medians of `pads-10` lay within 0.2 ms of `renum-10`'s in the same
  run, and those of `renum-pads-10` within 0.1 ms of `pads-10`'s, on all
  four paths. Behind a 30-packet window on slow4g, `pads-10-iw30` and
  `renum-pads-10-iw30` were up to 3.7 and 2.3 ms sooner than
  `renum-10-iw30`, and `ngtcp2-pads-10` up to 8.6 ms sooner than
  `ngtcp2-renum-10`.

Median handshake in round trips on longhaul, by chain (`S`: the server's
first flight), at quiche (window 13,500 bytes) and ngtcp2 (12,000):

| Chain | Suite | S (KB) | strict | renum-10 | renum-10-iw30 | ngtcp2 | ngtcp2-renum-10 |
|---|---|---|---|---|---|---|---|
| WebPKI | L1-pq | 18.5 | 2 | 2 | 1 | 2 | 2 |
| WebPKI | L3-pq | 24.6 | 3 | 2 | 1 | 3 | 2 |
| WebPKI | L5-pq | 33.5 | 3 | 2 | 1 | 3 | 2 |
| mixed | L1-pq-mixed | 22.6 | 3 | 2 | 1 | 3 | 2 |
| bare | L1-pq | 12.7 | 2 | 1 | 1 | 2 | 2 |
| bare | L3-pq | 16.9 | 2 | 2 | 1 | 2 | 2 |
| bare | L5-pq | 23.0 | 3 | 2 | 1 | 3 | 2 |
| MTC-sized | L1-pq-mtc | 6.7 | 1 | 1 | 1 | 1 | 1 |
| MTC-sized | L3-pq-mtc | 8.3 | 2 | 1 | 1 | 2 | 1 |
| MTC-sized | L5-pq-mtc | 10.9 | 2 | 1 | 1 | 2 | 1 |

With the fill the amplification limit no longer binds, and a flight takes
one round trip if the server's window covers it. The bare ML-DSA-44
flight (12.7 KB) straddles ngtcp2's window: one round trip in 58% of
runs on broadband and 49% on lte with `ngtcp2-renum-10`, 65% and 90%
with `ngtcp2-pads-10`, and in none on longhaul (see [ngtcp2 behind the
fill](#ngtcp2-behind-the-fill-in-packet-traces)). The round-trip estimate (duration less
the time to send the flights at the path's rates) is not valid for a
filled flight on slow4g, where the fill's 128 ms on the uplink run in
parallel with the server's flight; compare times there.

#### Under loss

`fill-loss`, `fill-pads-loss` and `fill-rp-loss` (WebPKI chains, lte and
longhaul, 1 KB, 300 runs per cell and experiment; 63,000 runs, of which
141, 196 and 109 failed, all with 5% loss in both directions). Cells that
two experiments share are pooled (600 runs). Share of handshakes at one
round trip (%), lte / longhaul:

| Loss | Suite | renum-10-iw30 | renum-pads-10-iw30 | pads-10-iw30 | pings-10-iw30 | parity0-10-iw30 |
|---|---|---|---|---|---|---|
| 1% uplink | L1-pq | 100.0 / 100.0 | 100.0 / 100.0 | 98.0 / 98.7 | 98.7 / 99.0 | 100.0 / 100.0 |
| 1% uplink | L3-pq | 100.0 / 100.0 | 100.0 / 100.0 | 99.0 / 98.0 | 98.7 / 98.0 | 100.0 / 100.0 |
| 1% uplink | L5-pq | 92.3 / 91.3 | 89.3 / 90.7 | 90.7 / 92.0 | 90.0 / 92.0 | 90.7 / 91.7 |
| 5% uplink | L1-pq | 100.0 / 100.0 | 100.0 / 100.0 | 91.2 / 91.3 | 90.3 / 92.3 | 100.0 / 100.0 |
| 5% uplink | L3-pq | 99.8 / 100.0 | 99.3 / 99.7 | 90.8 / 88.7 | 92.3 / 90.3 | 100.0 / 100.0 |
| 5% uplink | L5-pq | 59.7 / 57.5 | 57.0 / 62.3 | 58.5 / 59.8 | 66.7 / 65.0 | 61.3 / 61.7 |
| 5% both ways | L1-pq | 43.8 / 47.7 | 44.7 / 39.3 | 40.0 / 40.8 | 37.7 / 37.0 | 42.0 / 42.0 |
| 5% both ways | L3-pq | 31.8 / 35.5 | 36.0 / 31.3 | 31.2 / 29.5 | 34.0 / 27.7 | 36.7 / 31.3 |
| 5% both ways | L5-pq | 13.3 / 14.0 | 14.0 / 15.7 | 13.2 / 13.8 | 15.3 / 12.0 | 13.3 / 14.0 |

`strict`, `iw30` and the fills at the default window never take one round
trip for these chains. Handshakes whose TTFB exceeded the cell's median by
150 ms or more, or that failed (%), on lte: a probe timeout or worse.

| Loss | Suite | strict | iw30 | renum-10 | renum-pads-10 | pads-10 | renum-10-iw30 | renum-pads-10-iw30 | pads-10-iw30 | pings-10-iw30 | parity0-10-iw30 |
|---|---|---|---|---|---|---|---|---|---|---|---|
| 1% uplink | L1-pq | 4.7 | 3.7 | 0.7 | 0.7 | - | 1.3 | 0.7 | 3.3 | 1.3 | 1.0 |
| 1% uplink | L3-pq | 2.3 | 3.0 | 1.7 | 1.0 | - | 1.0 | 0.7 | 1.7 | 2.3 | 1.0 |
| 1% uplink | L5-pq | 3.0 | 4.0 | 1.3 | 1.0 | - | 0.7 | 0.7 | 4.0 | 3.3 | 2.0 |
| 5% uplink | L1-pq | 14.7 | 13.0 | 6.0 | 6.3 | 17.3 | 4.2 | 4.3 | 12.5 | 15.0 | 1.7 |
| 5% uplink | L3-pq | 15.0 | 13.7 | 4.7 | 6.0 | 20.0 | 5.0 | 5.0 | 14.2 | 11.7 | 5.0 |
| 5% uplink | L5-pq | 15.7 | 14.7 | 6.3 | 7.3 | 18.7 | 4.8 | 4.7 | 15.3 | 14.0 | 3.0 |
| 5% both ways | L1-pq | 19.7 | 22.3 | 16.8 | 18.3 | 23.0 | 18.5 | 15.3 | 24.0 | 21.0 | 20.3 |
| 5% both ways | L3-pq | 24.3 | 23.7 | 18.5 | 15.3 | 20.0 | 17.2 | 18.7 | 20.8 | 21.7 | 16.3 |
| 5% both ways | L5-pq | 19.0 | 18.7 | 19.7 | 20.0 | 25.0 | 16.2 | 21.3 | 25.8 | 23.7 | 18.3 |

- **ML-DSA-87's flight needs all ten datagrams** (0.95^10 = 60%); levels 1
  and 3 have four and three to spare.
- **A renumbered copy repairs a lost ClientHello datagram; PINGs and
  PADDING do not.** With 5% uplink loss, `pings-10-iw30` and
  `pads-10-iw30` kept one round trip in 89-92% of handshakes at levels 1
  and 3, the share of first flights that keep both ClientHello datagrams
  (0.95^2 = 90%); `renum-10-iw30` in all but one of 2,400, and
  `renum-pads-10-iw30`, with a single copy, in 99.3-100%.
- **The repetition helps an unmodified server too**: at quiche's default
  window with 5% uplink loss, 15-16% of handshakes were delayed under
  `strict` and 17-20% behind `pads-10`, against 5-6% behind `renum-10`
  and 6-7% behind `renum-pads-10`.
- **The 90th percentile is not a stable summary here.** With 5-6% of
  handshakes delayed, it sits at the edge of the distribution: `renum-10`'s
  90th-percentile TTFB for L1-pq and L3-pq on lte was 222 and 226 ms in
  `fill-loss` and 301 and 305 ms in `fill-pads-loss`. The shares above
  are the comparison to use.
- **Stalls**: handshakes that failed or whose TTFB exceeded 5 s, with 5%
  loss both ways, lte and longhaul pooled. At quiche's default window:
  `strict` 38 of 1,800 (2.1%), `pads-10` 76 of 1,800 (4.2%),
  `renum-pads-10` 100 of 1,800 (5.6%), `renum-10` 211 of 3,600 (5.9%).
  Behind a 30-packet window at levels 1 and 3: `iw30` 3 of 1,200,
  `renum-10-iw30` 6 of 2,400, `renum-pads-10-iw30` 5 of 1,200,
  `pads-10-iw30` 7 of 2,400, `pings-10-iw30` and `parity0-10-iw30` 2 of
  1,200 each (0.2-0.4%); at level 5, 0-2.2%.

The stalls behind the fill are quiche's server stall (see [Stalled
handshakes](#stalled-handshakes)), which is more frequent when the
amplification limit does not bind. A trace is kept in
`work/livelock/trace-fill-stall` (`work/livelock/repro-fill.py`, L1-pq,
50 ms, 5% loss, `renum-10`; the twelfth run failed). The server's Initial
packet 0 (CRYPTO 0-1122, the ServerHello's first part) is lost; its
retransmissions carry CRYPTO 0-1119 and 0-746, three bytes short because
the ACK frame beside them, now with the fill's range, is longer, and
bytes 1119-1122 are never sent again; the server then probes the
Handshake space only, and the client never gets Handshake keys. The
harness ends such a handshake early: once the client's own Initial
packet numbers reach 16, where the fill's begin (`FILL_PACKET_NUMBER`),
the server drops them as duplicates, and the idle timeout closes the
connection after 10 s ("incomplete ... closed=True") where a stalled
`strict` run ends at its deadline. A client that builds the fill
itself numbers its packets consecutively.

#### One copy, then PADDING, over the other chains

`fill-rp-bare` and `fill-rp-small` (14,000 runs, none failed) repeat
`fill-bare` and `fill-small` with one renumbered copy of each ClientHello
datagram and then PADDING (`renum-pads-10`), at quiche's default window,
behind 30 packets and at ngtcp2. With `fill-rp` (WebPKI chains) they give
the same median round trips on longhaul as `renum-10` in every cell: the
MTC-sized chains of levels 3 and 5 and the bare ML-DSA-44 chain go from two
round trips to one (TTFB 30, 66-67, 200 and 128-132 ms lower on broadband,
lte, longhaul and slow4g), the WebPKI chains of levels 3 and 5, the mixed
chain and the bare ML-DSA-87 chain from three to two, and every chain takes
one behind a 30-packet window. The bare ML-DSA-44 chain at ngtcp2, at the
edge of its window, took one round trip in 52% of runs on broadband and 55%
on lte (58% and 49% behind `renum-10`). Medians without a fill matched the
earlier runs within 0.3 ms, although `fill-ngtcp2-loss2` ran beside these
in a second pair of namespaces (but for the mixed chain at ngtcp2 on
broadband, which takes two or three round trips in about equal shares, so
that its median moves between them).

#### Under loss at a second server, and at 3% loss

`fill-loss3` (quiche and ngtcp2, 3% loss in both directions),
`fill-ngtcp2-loss` (ngtcp2, 5% on the uplink and in both directions) and
`fill-ngtcp2-loss2`: L1-pq, L3-pq and L5-pq with WebPKI chains on lte and
longhaul, 300 runs per cell, without a fill and behind one renumbered copy
and PADDING to ten datagrams. Stalled handshakes (failed, or a TTFB over
5 s) of 1,800 per cell, and the median TTFB on lte / longhaul:

| Server | Loss | no fill: stalled | TTFB (ms) | fill: stalled | TTFB (ms) |
|---|---|---|---|---|---|
| quiche | 3% both ways | 20 (1.1%) | 296 / 805 | 52 (2.9%) | 289 / 606 |
| ngtcp2 | 3% both ways | 0 | 301 / 844 | 0 | 257 / 826 |
| ngtcp2 | 5% both ways | 0 | 320 / 1,021 | 1 (took over 5 s) | 309 / 863 |
| ngtcp2 | 5% uplink | 0 | 293 / 824 | 0 | 233 / 626 |

- **ngtcp2 does not stall behind the fill**: no handshake of 5,400 failed
  with it and none of 5,400 without. The stall above is quiche's server,
  at 3% loss as at 5%, and more frequent behind the fill (2.9% against
  1.1%).
- **The `ngtcp2-renum-pads-10` rows of `fill-loss3.csv` and
  `fill-ngtcp2-loss.csv` are superseded by `fill-ngtcp2-loss2.csv`** and
  must not be used: 113 of their 5,400 handshakes failed with the
  client's own PROTOCOL_VIOLATION, a defect of this harness. The client
  removes the server's acknowledgements of the fill before quiche sees
  them (`parity::hide_fill_acks`), and read the server's packet numbers
  as sent; ngtcp2's do not start at zero, and once the client has
  acknowledged one it sends the next in fewer bytes, so a late
  acknowledgement of the fill (after a probe timeout, hence only under
  loss) went through to quiche, which closes on an acknowledgement of a
  packet it did not send. The filter now decodes packet numbers against
  the largest seen (RFC 9000, Appendix A.3); `fill-ngtcp2-loss2` reran
  those rows with it (`work/bin-fix`), in a second pair of namespaces
  (`PQTLS_NS`). Runs without loss and runs at quiche's server, whose
  numbers start at zero, were not affected; the client with the fill
  inside aioquic's stack has no such filter.

#### Bytes on the downlink

Median UDP bytes the client received over the whole connection (KB, 1 KB
response; `fill`, `fill-ngtcp2`, `fill-pads`, `fill-rp`):

| Path | Suite | strict | renum-10 | pings-10 | pads-10 | renum-pads-10 | ngtcp2 | ngtcp2-renum-10 | ngtcp2-pads-10 | ngtcp2-renum-pads-10 |
|---|---|---|---|---|---|---|---|---|---|---|
| lte | L1-classical | 3.9 | 14.7 | 14.7 | 3.9 | 5.1 | 6.1 | 8.1 | 6.1 | 7.5 |
| lte | L1-pq-kex | 6.2 | 15.9 | 15.9 | 6.2 | 8.7 | 7.4 | 10.4 | 7.4 | 9.9 |
| lte | L1-pq | 21.6 | 29.0 | 29.0 | 21.7 | 21.8 | 22.9 | 23.4 | 22.9 | 23.0 |
| lte | L3-pq | 27.9 | 35.4 | 35.3 | 28.0 | 28.2 | 28.9 | 29.4 | 28.9 | 28.9 |
| lte | L5-pq | 37.1 | 44.4 | 44.4 | 37.1 | 37.2 | 38.6 | 39.1 | 38.6 | 38.7 |
| longhaul | L1-classical | 3.9 | 11.1 | 9.9 | 3.9 | 3.9 | 6.1 | 7.6 | 6.1 | 7.4 |
| longhaul | L1-pq-kex | 5.0 | 9.8 | 9.8 | 5.0 | 5.0 | 7.4 | 7.6 | 7.4 | 7.4 |
| longhaul | L1-pq | 20.3 | 20.4 | 20.4 | 20.4 | 20.4 | 23.6 | 23.0 | 23.0 | 23.0 |
| longhaul | L3-pq | 26.5 | 26.5 | 26.5 | 26.5 | 26.5 | 28.9 | 29.0 | 29.0 | 29.0 |
| longhaul | L5-pq | 36.1 | 35.6 | 35.6 | 35.6 | 35.6 | 41.0 | 38.6 | 38.6 | 38.6 |

- **quiche answers every ack-eliciting fill packet with a datagram of its
  own, padded to 1,200 bytes** (`quiche/src/lib.rs`: any datagram with an
  Initial packet is padded), where RFC 9000 section 14.1 requires that of
  datagrams with ack-eliciting Initial packets only: 10.8 KB more for a
  classical handshake, 9.6 KB with ML-KEM only and 7.3 KB with ML-DSA
  behind `renum-10` or `pings-10`; less on longhaul, where the fill
  arrives within a millisecond and several packets share an
  acknowledgement. ngtcp2 sent 0.5-2.9 KB more.
- **PADDING-only packets elicit no acknowledgement**: behind `pads-10`
  both servers sent what they send without a fill, within 0.1 KB.
- **One renumbered copy costs one or two acknowledgements**: at most
  2.4 KB more at quiche and 2.5 KB at ngtcp2.

#### CPU

`fill-cpu` (lan, 1 KB, client and server pinned to a core each, 300 runs
per cell; none of the 15,000 failed). Median server CPU per handshake
(µs):

| Suite | strict | iw30 | copies-10 | renum-10 | pings-10 | copies-10-iw30 | renum-10-iw30 | pings-10-iw30 | parity0-10-iw30 | parity-10-iw30 |
|---|---|---|---|---|---|---|---|---|---|---|
| L1-classical | 324 | 326 | 452 | 468 | 464 | 449 | 466 | 463 | 460 | 483 |
| L1-pq-kex | 440 | 443 | 561 | 573 | 588 | 551 | 572 | 582 | 571 | 591 |
| L1-pq | 875 | 874 | 998 | 1060 | 1024 | 935 | 962 | 972 | 952 | 983 |
| L3-pq | 1165 | 1116 | 1206 | 1302 | 1288 | 1114 | 1188 | 1210 | 1144 | 1210 |
| L5-pq | 1372 | 1270 | 1407 | 1439 | 1466 | 1336 | 1346 | 1396 | 1341 | 1371 |

- **`renum-10` adds 144 µs to a classical handshake** (95% bootstrap
  interval of the difference of medians +142 to +146; 44%) and 133 µs
  with ML-KEM only (+132 to +135), 16 µs per fill datagram, which the
  server decrypts, finds to hold CRYPTO data it has, and acknowledges.
- **For ML-DSA the cost is 67-186 µs and the levels do not separate**
  (intervals +103 to +208, +89 to +233 and -39 to +110 at levels 1, 3
  and 5).
- **Byte-identical copies cost 12-16 µs less** (discarded before
  decryption); **0-RTT-typed parity, decoder included, 7 µs less than
  renumbered copies** for the classical handshake (-8 to -5) and the
  same with ML-KEM only (-2.5 to +1).

`fill-pads-cpu` (9,000 runs) and `fill-rp-cpu` (6,000), the same setup,
none failed; the first six columns are one run's, the last four the
other's, whose `strict` baseline lay 12-14 us higher for the first two
suites:

| Suite | strict | copies-10 | renum-10 | pads-10 | renum-10-iw30 | pads-10-iw30 | strict | renum-10 | pads-10 | renum-pads-10 |
|---|---|---|---|---|---|---|---|---|---|---|
| L1-classical | 324 | 446 | 465 | 460 | 466 | 462 | 336 | 482 | 478 | 473 |
| L1-pq-kex | 437 | 558 | 570 | 582 | 575 | 581 | 451 | 589 | 605 | 593 |
| L1-pq | 874 | 991 | 1000 | 1028 | 1000 | 962 | 905 | 1046 | 1070 | 1062 |
| L3-pq | 1183 | 1274 | 1278 | 1292 | 1198 | 1228 | 1138 | 1266 | 1298 | 1286 |
| L5-pq | 1331 | 1410 | 1432 | 1449 | 1380 | 1334 | 1339 | 1476 | 1485 | 1402 |

`pads-10` cost 136 us over `strict` for the classical handshake (+134 to
+138) and 145 us with ML-KEM only (+143 to +146.5); `renum-pads-10` 137
(+135 to +139) and 142 (+141 to +145), within 12 us of `renum-10` and
`pads-10` in the same run. For ML-DSA the intervals overlap.

#### What a silent client receives

`fill-reflection`, `fill-pads-reflection` and `fill-rp-reflection` (lan,
5 runs per cell, 350 in all, identical to the byte within a cell; the
client sends its first flight and counts for 11 s). Bytes received over bytes sent:

| Strategy | L1-classical | L1-pq-kex | L1-pq | L3-pq | L5-pq |
|---|---|---|---|---|---|
| strict | 3.86 | 3.47 | 3.00 | 3.00 | 3.00 |
| renum-10, copies-10, pings-10, pads-10, renum-pads-10 | 0.79 | 0.99 | 1.80 | 1.80 | 1.73 |
| renum-10-iw30, pads-10-iw30, renum-pads-10-iw30 | 0.79 | 0.99 | 2.32 | 2.83 | 3.09 |
| ngtcp2 | 3.00 | 2.53 | 3.00 | 3.00 | 3.00 |
| ngtcp2-renum-10 | 0.71 | 0.91 | 1.51 | 1.51 | 1.51 |
| ngtcp2-pads-10 | 0.60 | 0.91 | 1.51 | 1.51 | 1.51 |

The fill lowers the ratio, since the spoofer sends what it wants
reflected, and raises the bytes: up to 21.6 KB at the default window and
37.1 KB behind 30 packets, for 12 KB sent, against 7.2 KB for a
2.4 KB ClientHello. quiche's ratio above 3 under strict is its padding,
which it does not charge to the budget.

#### Several connections at once

`concurrent.py` (30 page loads per cell; 5,400 handshakes, none without
a response). 1, 3 or 6 clients start together, each with a full
handshake and a 1 KB request to one quiche server at its defaults.
Median TTFB (ms):

| Path | Suite | Clients | strict | renum-10 |
|---|---|---|---|---|
| broadband | L1-classical | 1 | 63 | 63 |
| broadband | L1-classical | 3 | 63 | 64 |
| broadband | L1-classical | 6 | 63 | 70 |
| broadband | L1-pq-kex | 1 | 63 | 63 |
| broadband | L1-pq-kex | 3 | 65 | 66 |
| broadband | L1-pq-kex | 6 | 64 | 70 |
| broadband | L3-pq | 1 | 125 | 96 |
| broadband | L3-pq | 3 | 127 | 99 |
| broadband | L3-pq | 6 | 125 | 103 |
| lte | L1-classical | 1 | 145 | 145 |
| lte | L1-classical | 3 | 146 | 146 |
| lte | L1-classical | 6 | 145 | 161 |
| lte | L1-pq-kex | 1 | 147 | 147 |
| lte | L1-pq-kex | 3 | 150 | 151 |
| lte | L1-pq-kex | 6 | 150 | 165 |
| lte | L3-pq | 1 | 289 | 225 |
| lte | L3-pq | 3 | 301 | 237 |
| lte | L3-pq | 6 | 314 | 260 |
| slow4g | L1-classical | 1 | 347 | 347 |
| slow4g | L1-classical | 3 | 367 | 595 |
| slow4g | L1-classical | 6 | 390 | 1015 |
| slow4g | L1-pq-kex | 1 | 373 | 373 |
| slow4g | L1-pq-kex | 3 | 407 | 621 |
| slow4g | L1-pq-kex | 6 | 450 | 1063 |
| slow4g | L3-pq | 1 | 671 | 578 |
| slow4g | L3-pq | 3 | 812 | 853 |
| slow4g | L3-pq | 6 | 1170 | 1363 |

**Alone, the fill costs no time; beside other connections on a slow
uplink it does.** On slow4g (750 kbit/s up) one fill takes 128 ms to
send, and each queues ahead of the next connection's ClientHello and
request: six classical handshakes went from 390 to 1,015 ms, and six
with ML-DSA-65, which the fill speeds up by 92 ms alone, lost 193 ms. On
lte and broadband, six classical handshakes lost 16 and 7 ms, and six
with ML-DSA-65 still gained 54 and 22 ms.

#### Ten servers: full handshakes behind each fill

`interop_handshake.py` (5 runs per cell, broadband and longhaul; 4,370
handshakes in three batches: 2,850, then 570 each for `padding` and
`renumbered+padding`, each batch with its own runs without a fill). Full
handshakes against the ten servers of [Ten QUIC
servers](#ten-quic-servers-which-count-the-fill), over two ECDSA chains
sized to a 10.5 KB flight (`small`) and a 24.6 KB one (`large`; not at
aioquic), behind each fill to ten datagrams and in each order. picoquic
answers with a Retry once it holds 64 half-open connections, which the
fifth repetition of the first batch reached; its `rep` 4 of that batch is
left out (60 rows, 4,310 used). Median handshake in round trips on
longhaul, `small` chain, fill after / between / ahead of the ClientHello's
two datagrams:

| Server | none | renumbered | pings | padding | renumbered+padding | copies | 0-RTT-typed | Handshake-typed |
|---|---|---|---|---|---|---|---|---|
| quiche | 2 | 1 / 1 / 1 | 1 / 1 / 1 | 1 / 1 / 1 | 1 / 1 / 1 | 1 / 1 | 1 / 1 / 2 | 1 / 1 / 2 |
| ngtcp2 | 2 | 1 / 1 / 1 | 1 / 1 / 2 | 1 / 1 / 2 | 1 / 1 / 1 | 1 / 1 | 1 / 1 / 2 | 1 / 1 / 2 |
| quic-go | 2 | 1 / 1 / 1 | 1 / 1 / 1 | 1 / 1 / 1 | 1 / 1 / 1 | 1 / 1 | 1 / 1 / 1 | 1 / 1 / 2 |
| aioquic | 2 | 1 / 1 / 1 | 1 / 1 / 1 | 1 / 1 / 1 | 1 / 1 / 1 | 1 / 1 | 1 / 1 / 2 | 1 / 1 / 2 |
| quinn | 2 | 1 / 1 / 1 | 1 / 1 / 1 | 1 / 1 / 1 | 1 / 1 / 1 | 1 / 1 | 1 / 1 / 2 | 2 / 2 / 2 |
| picoquic | 2 | 1 / 1 / 1 | 1 / 1 / 1 | 1 / 1 / 1 | 1 / 1 / 1 | 2 / 2 | 2 / 2 / 2 | 2 / 2 / 2 |
| lsquic | 2 | 1 / 1 / 1 | 1 / 1 / 2 | 1 / 1 / 2 | 1 / 1 / 1 | 1 / 1 | 1 / 1 / 2 | 1 / 1 / 2 |
| neqo | 2 | 2 / 2 / 2 | 1.2 / 1.2 / 1.2 | 1.2 / 1.2 / 1.2 | 2 / 2 / 2 | 1.2 / 1.2 | 1.2 / 1.2 / 2 | 1 / fails / 2 |
| s2n-quic | 2 | 1 / 1 / 1 | 1 / 1 / 1 | 1 / 1 / 1 | 1 / 1 / 1 | 1 / 1 | 1 / 1 / 2 | 1 / 1 / 2 |
| tquic | 2 | 1 / 1 / 1 | 1 / 1 / 1 | 1 / 1 / 1 | 1 / 1 / 1 | 1 / 1 | 1 / 1 / 1 | 1 / 1 / 2 |

Median UDP bytes received until the handshake completed (KB), same cells:

| Server | none | renumbered | pings | padding | renumbered+padding | copies | 0-RTT-typed | Handshake-typed |
|---|---|---|---|---|---|---|---|---|
| quiche | 10.4 | 15.2 / 14.0 / 15.2 | 14.0 / 20.0 / 20.0 | 10.4 / 11.6 / 11.6 | 10.4 / 12.8 / 12.8 | 10.4 / 11.6 | 10.4 / 11.6 / 10.4 | 10.4 / 11.6 / 10.4 |
| ngtcp2 | 10.8 | 10.9 / 11.0 / 11.0 | 11.0 / 11.4 / 10.8 | 10.9 / 10.9 / 10.8 | 10.9 / 10.9 / 10.9 | 10.9 / 10.9 | 10.9 / 10.9 / 10.8 | 10.9 / 10.9 / 10.8 |
| quic-go | 10.3 | 10.8 / 10.8 / 10.8 | 10.8 / 10.7 / 10.7 | 10.3 / 10.3 / 10.3 | 10.4 / 10.4 / 10.4 | 10.3 / 10.3 | 10.3 / 10.4 / 10.3 | 10.3 / 10.3 / 10.3 |
| aioquic | 10.4 | 19.1 / 13.2 / 19.1 | 12.0 / 12.0 / 12.0 | 10.4 / 10.4 / 11.5 | 17.6 / 11.7 / 10.4 | 10.4 / 10.4 | 10.4 / 10.4 / 10.4 | 10.4 / 10.4 / 10.4 |
| quinn | 9.4 | 9.6 / 9.6 / 9.5 | 9.6 / 9.7 / 9.7 | 9.2 / 9.3 / 9.3 | 9.3 / 9.4 / 9.4 | 9.3 / 9.3 | 9.3 / 9.3 / 9.4 | 9.4 / 9.4 / 9.4 |
| picoquic | 10.3 | 15.6 / 15.7 / 15.6 | 15.6 / 11.1 / 11.1 | 14.3 / 10.7 / 10.7 | 15.6 / 15.7 / 15.6 | 10.3 / 10.3 | 10.3 / 10.3 / 10.3 | 10.3 / 10.3 / 10.3 |
| lsquic | 9.3 | 9.5 / 9.5 / 9.5 | 9.5 / 9.2 / 9.3 | 9.5 / 9.2 / 9.3 | 9.5 / 9.5 / 9.5 | 9.2 / 9.2 | 9.2 / 9.2 / 9.3 | 9.2 / 9.2 / 9.3 |
| neqo | 10.4 | 13.3 / 13.3 / 13.3 | 12.2 / 10.9 / 10.9 | 10.4 / 10.4 / 10.4 | 12.9 / 12.9 / 12.9 | 10.4 / 10.4 | 10.4 / 10.4 / 10.4 | 10.4 / fails / 10.4 |
| s2n-quic | 11.5 | 15.4 / 16.7 / 16.6 | 15.5 / 21.6 / 21.6 | 11.5 / 11.6 / 11.6 | 11.6 / 14.1 / 14.0 | 11.5 / 11.5 | 11.5 / 11.5 / 11.5 | 11.5 / 11.5 / 11.5 |
| tquic | 9.1 | 16.3 / 16.3 / 15.1 | 16.3 / 19.9 / 18.7 | 10.3 / 10.3 / 10.3 | 10.3 / 11.5 / 11.5 | 9.1 / 10.3 | 9.1 / 10.3 / 9.1 | 9.1 / 10.3 / 10.3 |

The `large` chain, round trips on longhaul:

| Server | none | renumbered | pings | padding | renumbered+padding | copies | 0-RTT-typed | Handshake-typed |
|---|---|---|---|---|---|---|---|---|
| quiche | 3 | 2 / 2 / 2 | 2 / 2 / 2 | 2 / 2 / 2 | 2 / 2 / 2 | 2 / 2 | 2 / 2 / 3 | 2 / 2 / 3 |
| ngtcp2 | 3 | 2.1 / 2.1 / 2.1 | 2.1 / 2.1 / 3 | 2.1 / 2.1 / 3 | 2.1 / 2.1 / 2.1 | 2.1 / 2.1 | 2.1 / 2.1 / 3 | 2.1 / 2.1 / 3 |
| quic-go | 2.1 | 1 / 1 / 1 | 1 / 1 / 1 | 1 / 1 / 1 | 1 / 1 / 1 | 1 / 1 | 1 / 1 / 1 | 1 / 1 / 2.1 |
| aioquic | - | - | - | - | - | - | - | - |
| quinn | 3 | 2 / 2 / 2 | 2 / 2.5 / 2.5 | 2.4 / 2.5 / 2.4 | 2.4 / 2 / 2 | 2.6 / 2.4 | 2.4 / 2.4 / 3 | 3 / 3 / 3 |
| picoquic | 2 | 2 / 2 / 2 | 2 / 2 / 2 | 2 / 2 / 2 | 2 / 2 / 2 | 2 / 2 | 2 / 2 / 2 | 2 / 2 / 2 |
| lsquic | 2 | 1 / 1 / 1 | 1 / 1 / 2 | 1 / 1 / 2 | 1 / 1 / 1 | 1 / 1 | 1 / 1 / 2 | 1 / 1 / 2 |
| neqo | 2.4 | 2.3 / 2.3 / 2.3 | 2.3 / 2.3 / 2.3 | 2.3 / 2.3 / 2.3 | 2.3 / 2.3 / 2.3 | 2.3 / 2.3 | 2.3 / 2.3 / 2.4 | 2.1 / fails / 2.4 |
| s2n-quic | 2.3 | 2.2 / 2.2 / 2.2 | 2.2 / 2.3 / 2.3 | 2.3 / 2.3 / 2.3 | 2.2 / 2.3 / 2.3 | 2.3 / 2.3 | 2.3 / 2.3 / 2.3 | 2.3 / 2.3 / 2.3 |
| tquic | 2 | 1.2 / 1.2 / 1.2 | 1.2 / 1.2 / 1.2 | 1.2 / 1.2 / 1.2 | 1.2 / 1.2 / 1.2 | 1.2 / 1.2 | 1.2 / 1.2 / 1.2 | 1.2 / 1.2 / 2 |

- **Every handshake completed but 20**: Handshake-typed filler between
  the ClientHello's datagrams at neqo (see above).
- **Renumbered copies, ten or one: one round trip at nine servers in
  every order.** neqo answers the duplicate CRYPTO data by resending its
  own flight (RFC 9002 section 6.2.3 allows it), 2.5-2.9 KB more, and
  keeps two.
- **PINGs and PADDING: all ten behind or between**, eight ahead (not
  ngtcp2 and lsquic).
- **neqo's handshakes take a fixed 36-40 ms more than a round trip**
  (1.2 round trips on longhaul); on broadband, whose round trip is
  shorter than that, no fill made its handshake faster (2.2 round trips
  with or without).
- **picoquic counted no copy and no filler**, as in `interop_credit`.
- **The large flight** went from three round trips to two at quiche,
  ngtcp2 and quinn and from two to one at quic-go, lsquic and tquic,
  whose windows cover it; picoquic, neqo and s2n-quic took 2.0-2.4 with
  or without the fill.
- **Bytes.** Six servers answered the ack-eliciting fills with
  1.6-10.8 KB more than without (quiche, aioquic, picoquic, neqo,
  s2n-quic, tquic). Behind PADDING only picoquic sent over 1.5 KB more
  (4.0 KB, fill after the ClientHello); behind one renumbered copy and
  PADDING, aioquic, picoquic and neqo (7.2, 5.3 and 2.5 KB). tquic's
  flight without a fill is 9.1 or 10.3 KB from run to run.

A 33.5 KB flight, the size of the ML-DSA-87 WebPKI chain's
(`--chains xl`, `results/interop-handshake-xl.csv`: nine servers, since
aioquic sends at most 16,384 bytes of handshake messages; the three fills
of valid packets with a PADDING or renumbered tail, three orders, 5 runs
per cell, 900 handshakes, all completed). Median handshake in round trips
on longhaul, without a fill and with it after the ClientHello:

| Server | no fill | renumbered | padding | renumbered+padding |
|---|---|---|---|---|
| quiche | 3.02 | 2.02 | 2.02 | 2.02 |
| ngtcp2 | 3.18 | 2.35 | 2.35 | 2.35 |
| quic-go | 2.19 | 1.02 | 1.03 | 1.02 |
| quinn | 3.03 | 2.38 | 3.02 | 3.02 |
| picoquic | 3.02 | 2.03 | 2.03 | 2.03 |
| lsquic | 2.02 | 1.02 | 1.02 | 1.02 |
| neqo | 3.16 | 3.03 | 2.46 | 3.03 |
| s2n-quic | 3.23 | 2.53 | 2.61 | 2.53 |
| tquic | 2.16 | 1.33 | 1.33 | 1.33 |

- **quic-go and lsquic carried 33.5 KB in one round trip behind the fill,
  with their default windows**, in every order (lsquic not behind PADDING
  ahead of the ClientHello, which it does not count), on broadband too
  (1.20-1.32 round trips of 30 ms). The one-round-trip result for the
  largest chain therefore does not rest on quiche's window setting or on
  how quiche charges its budget: these servers received 32.8-34.3 KB of
  flight for the 12.0 KB the client sent.
- tquic went from 2.2 to 1.3 round trips on longhaul, and took 3.2 on
  broadband with or without the fill.
- quiche, ngtcp2 and picoquic went from three round trips to two, as
  their windows allow; quinn only behind renumbered copies ahead of or
  after the ClientHello (2.4), s2n-quic to 2.5-2.6, neqo to 2.5 behind
  PADDING only.

#### picoquic's Retry

picoquic's server answers with a Retry once it holds 64 half-open
connections (`PICOQUIC_DEFAULT_HALF_OPEN_RETRY_THRESHOLD`), and the
client of this harness leaves once the handshake completes, so one server
instance reaches that count after 64 handshakes whatever they carry: 57 of
120 handshakes in a row **without any fill** were answered with a Retry
(`results/interop-picoquic-nofill.csv`), the 64th and later. The fill does
not trigger it.

In that mode (`results/interop-picoquic-fill.csv`, 160 handshakes, 17
with a Retry among those that completed):

- picoquic sends **one Retry per datagram** of the first flight, 110
  bytes each (ten for a filled flight, 1.1 KB for the 12 KB received), and
  the handshake takes two round trips with the fill after or between the
  ClientHello's datagrams (12 of 12), as without a fill (5 of 5).
- With the fill **ahead of** the ClientHello, all 8 handshakes failed,
  and 3 of 3 on loopback, for each of the three fills. The cause is this
  client, not the fill: picoquic's token holds the packet number of the
  Initial it answers and rejects a retried Initial whose number is not
  greater (`picoquic_verify_retry_token`, `token_pn >= initial_pn`). The
  client here builds the fill beside quiche with packet numbers above
  quiche's own, so quiche's retried ClientHello does not exceed the number
  of the fill packet that drew the first Retry. A stack that numbers the
  fill itself keeps its numbers increasing: aioquic with the fill inside
  its stack (below) completed behind each fill against picoquic in Retry
  mode, on loopback, received ten Retry packets and did not fill again.

#### The fill inside a client stack (aioquic)

`work/stacks/aioquic_fill_client.py` subclasses aioquic 1.9.3's
`QuicConnection`, unmodified, and overrides `_write_handshake` to add the
fill after the first ClientHello: PADDING-only Initial packets,
renumbered copies of the ClientHello's CRYPTO data, or one copy and then
PADDING, each in a datagram of its own, to ten datagrams. The packets are
built by aioquic's `QuicPacketBuilder`: they take the connection's packet
numbers, count in its bytes in flight within its 12,000-byte initial
window (11.2, 7.9 and 10.3 KB for the three fills; aioquic pads an Initial
datagram outside the packet and counts the packet), and are acknowledged
or declared lost by its recovery, which moves its Cubic window. Run with
`./interop_handshake.py --client aioquic [--loss MODEL]`; the client
reports its window, bytes in flight, packets acknowledged and declared
lost, and probe timeouts when the handshake completes.

Without loss (`results/interop-aioquic-client.csv`: ten servers, the 10.5
and 24.6 KB flights, broadband and longhaul, 10 runs per cell, 1,520
handshakes, all completed). Median handshake in round trips on broadband,
no fill / padding / renumbered / renumbered+padding, beside the client
built on quiche (fill after the ClientHello):

| Server | 10.5 KB, quiche client | 10.5 KB, aioquic client | 24.6 KB, quiche client | 24.6 KB, aioquic client |
|---|---|---|---|---|
| quiche | 2.11 / 1.10 / 1.10 / 1.10 | 2.25 / 1.18 / 1.19 / 1.19 | 3.13 / 2.15 / 2.15 / 2.15 | 3.28 / 2.31 / 2.32 / 2.31 |
| ngtcp2 | 2.12 / 1.11 / 1.11 / 1.11 | 2.26 / 1.19 / 1.20 / 1.20 | 3.13 / 2.24 / 2.24 / 2.21 | 3.29 / 2.30 / 2.33 / 2.31 |
| quic-go | 2.12 / 1.11 / 1.11 / 1.11 | 2.26 / 1.19 / 1.20 / 1.20 | 2.20 / 1.16 / 1.16 / 1.16 | 2.34 / 1.20 / 1.20 / 1.20 |
| aioquic | 2.16 / 1.14 / 1.16 / 1.16 | 2.30 / 1.22 / 1.22 / 1.22 | - | - |
| quinn | 2.12 / 1.10 / 1.10 / 1.10 | 2.26 / 1.20 / 1.20 / 1.20 | 3.18 / 2.60 / 2.14 / 2.16 | 3.33 / 2.78 / 2.32 / 2.31 |
| picoquic | 2.12 / 1.11 / 1.11 / 1.11 | 2.25 / 1.19 / 1.19 / 1.19 | 2.17 / 2.14 / 2.15 / 2.14 | 2.29 / 2.30 / 2.32 / 2.30 |
| lsquic | 2.10 / 1.09 / 1.10 / 1.10 | 2.24 / 1.18 / 1.18 / 1.18 | 2.15 / 1.15 / 1.15 / 1.15 | 2.28 / 1.19 / 1.19 / 1.18 |
| neqo | 2.17 / 2.16 / 2.31 / 2.24 | 2.31 / 2.31 / 2.44 / 2.39 | 2.61 / 2.77 / 3.16 / 3.11 | 2.80 / 2.87 / 3.48 / 3.07 |
| s2n-quic | 2.13 / 1.10 / 1.10 / 1.10 | 2.26 / 1.20 / 1.20 / 1.20 | 2.44 / 2.45 / 2.38 / 2.38 | 2.57 / 2.59 / 2.55 / 2.53 |
| tquic | 2.10 / 1.09 / 1.10 / 1.10 | 2.24 / 1.18 / 1.18 / 1.18 | 2.28 / 2.26 / 2.30 / 2.28 | 2.38 / 2.37 / 2.37 / 2.37 |

- **The two clients gain the same round trips at the same servers**; the
  Python client is 0.05-0.15 round trips of 30 ms slower throughout.
- No fill packet was declared lost and, on broadband, no handshake that
  took one round trip met a probe timeout.
- **The fill does not hold the window after the handshake.** When the
  handshake completed, the stack had its last flight alone in flight
  (1.1 KB) and a window of 13.6 KB without a fill; behind one copy and
  PADDING, 15.1 KB at eight servers (they had acknowledged the copies),
  13.6 KB at lsquic (which acknowledged no fill packet) and 22.3 KB at
  picoquic (which acknowledged the PADDING too); behind renumbered
  copies, 19.9 KB at nine. Unacknowledged fill packets leave bytes in
  flight when the Initial keys are discarded (RFC 9002 section 6.4).
- On longhaul the round trips are not comparable: aioquic's initial RTT
  is 100 ms, so its first probe timeout (200 ms) fires as the first
  response arrives, with or without a fill, and resends the ClientHello.

Under 5% loss in both directions on LTE (`--loss bern5 --networks lte`,
`results/interop-aioquic-client-loss.csv`: 40 runs per cell, 3,040
handshakes, 8 s deadline):

| Flight | Fill | n | failed | one round trip | probe timeout | a loss taken for congestion | mean handshake (ms) | 90th pct. (ms) |
|---|---|---|---|---|---|---|---|---|
| 10.5 KB, ten servers | none | 400 | 1 | 0% | 21% | 4.2% | 227 | 367 |
| | padding | 400 | 0 | 64% | 14% | 6.5% | 159 | 297 |
| | renumbered | 400 | 0 | 65% | 16% | 6.0% | 135 | 202 |
| | renumbered+padding | 400 | 2 | 66% | 17% | 1.8% | 133 | 218 |
| 24.6 KB, nine servers | none | 360 | 0 | 0% | 38% | 5.8% | 307 | 500 |
| | padding | 360 | 2 | 9% | 23% | 6.4% | 266 | 445 |
| | renumbered | 360 | 2 | 14% | 20% | 5.3% | 211 | 263 |
| | renumbered+padding | 360 | 4 | 11% | 21% | 1.9% | 214 | 259 |

- **Ten of the eleven failures were at quiche** (one without a fill, nine
  behind one), one at neqo, and none in 2,400 handshakes at the other
  eight servers: the stall of "Under loss" above is quiche's.
- The stack took a lost packet for congestion in 1.8% of handshakes
  behind one copy and PADDING and in 6.4% behind PADDING, against 5.0%
  without a fill (both flights): a lost fill packet is a congestion event
  to it, since RFC 9000 section 14.4 exempts only path MTU probes, but
  the Initial keys are usually discarded before it is declared lost.
- neqo took one round trip in 1 of 80 handshakes of the 10.5 KB flight
  behind a fill that repeats the ClientHello, and met a probe timeout in
  68-85% of its handshakes behind such a fill.

##### Every flight size, at quiche and ngtcp2

`interop-aioquic-sizes` and `-iw30` (ten ECDSA chains whose flights have
the sizes of the ML-DSA chains' at quiche: `--sizes
m44=3860,m65=5400,m87=7880,b44=9610,b65=13630,w44=15160,mix=19080,b87=19470`
and the chains `large` and `xl`, extension bytes found by calibration;
`--initial-rtt 0.333`, quiche's initial RTT, so that longhaul is
comparable; four paths, 40 runs per cell; `-iw30-b` repeats slow4g and
longhaul behind the 30-packet window; 11,200 handshakes, none failed).
Round trips counted as for the first client (the handshake less the time
to send its flights, in RTTs of the path, rounded; median per cell),
on broadband / lte / slow4g / longhaul:

| Flight (at quiche) | stands for | quiche: no fill | quiche: fill | ngtcp2: no fill | ngtcp2: fill | quiche, 30 packets: no fill | fill |
|---|---|---|---|---|---|---|---|
| 6.5 KB | MTC-sized, ML-DSA-44 | 1 1 1 1 | 1 1 1 1 | 1 1 1 1 | 1 1 1 1 | 1 1 1 1 | 1 1 1 1 |
| 8.1 KB | MTC-sized, ML-DSA-65 | 2 2 2 2 | 1 1 1 1 | 2 2 2 2 | 1 1 1 1 | 2 2 2 2 | 1 1 1 1 |
| 10.7 KB | MTC-sized, ML-DSA-87 | 2 2 2 2 | 1 1 1 1 | 2 2 2 2 | 1 1 1 1 | 2 2 2 2 | 1 1 1 1 |
| 12.5 KB | bare, ML-DSA-44 | 2 2 2 2 | 1 1 1 1 | 2 2 2 2 | 1 2 2 2 | 2 2 2 2 | 1 1 1 1 |
| 16.7 KB | bare, ML-DSA-65 | 2 2 2 2 | 2 2 2 2 | 2 2 2 2 | 2 2 2 2 | 2 2 2 2 | 1 1 1 1 |
| 18.3 KB | WebPKI, ML-DSA-44 | 2 2 2 2 | 2 2 2 2 | 2 2 2 2 | 2 2 2 2 | 2 2 2 2 | 1 1 1 1 |
| 22.9 KB | bare, ML-DSA-87 | 3 2 2 3 | 2 2 2 2 | 3 2 2 3 | 2 2 2 2 | 2 2 2 2 | 1 1 1 1 |
| 22.5 KB | mixed | 3 2 2 3 | 2 2 2 2 | 3 2 2 3 | 2 2 2 2 | 2 2 2 2 | 1 1 1 1 |
| 24.6 KB | WebPKI, ML-DSA-65 | 3 3 2 3 | 2 2 2 2 | 3 3 2 3 | 2 2 2 2 | 2 2 2 2 | 1 1 1 1 |
| 33.9 KB | WebPKI, ML-DSA-87 | 3 3 2 3 | 2 2 2 2 | 3 3 2 3 | 3 2 2 3 | 2 2 2 2 | 1 1 1 1 |

- **At quiche the stack's fill gains the first client's round trips in
  all 80 cells** (`fill-rp`, `fill-rp-bare`, `fill-rp-small`: `strict`
  and `renum-pads-10`), and behind a 30-packet window every flight takes
  one round trip, as `renum-pads-10-iw30` does.
- **At ngtcp2 it does in 77 of 80.** Behind the fill the largest flight
  (34.8 KB at ngtcp2) keeps three round trips on broadband and longhaul,
  where the first client took two (471 ms on longhaul); the 13.2 KB
  flight takes two on lte, where the first client took one in 55% of
  runs; and the 25.2 KB flight, counted as two, takes 2.5 on longhaul
  (the first client: 2.1). The two clients acknowledge differently, and
  ngtcp2's window grows by the bytes acknowledged: in packet traces on
  longhaul, the client built on quiche answers ngtcp2's first round with
  7-9 datagrams of acknowledgements (`fill-bare-trace`), aioquic with
  one, and behind that one ngtcp2's second round carries 12 of the 19
  datagrams that remain of the largest flight; the last 7 wait for the
  next acknowledgement
  (`results/trace-pcap/interop-aioquic-ngtcp2-longhaul.pcap.xz`: 4 runs
  per cell of the two largest flights, with the fill and without).

##### Loss on lte, at quiche and ngtcp2

`interop-aioquic-loss2` (the 24.6 KB flight, lte, 300 runs per cell, 8 s
deadline; 5,400 handshakes, 34 failed, all at quiche's default window).
Stalled: failed or over 5 s; means and medians over completed handshakes:

| Loss | Server | Fill | n | stalled (95% interval) | one round trip | at most two | median (ms) | mean (ms) | a loss taken for congestion |
|---|---|---|---|---|---|---|---|---|---|
| bern5-up | quiche | none | 300 | 0 (0.0-1.3%) | 0% | 22% | 220 | 215 | 2.0% |
| bern5-up | quiche | renumbered+padding | 300 | 0 (0.0-1.3%) | 0% | 100% | 157 | 158 | 0.7% |
| bern5-up | quiche, 30-packet window | none | 300 | 0 (0.0-1.3%) | 0% | 91% | 160 | 179 | 3.0% |
| bern5-up | quiche, 30-packet window | renumbered+padding | 300 | 0 (0.0-1.3%) | 100% | 100% | 93 | 93 | 0.0% |
| bern5-up | ngtcp2 | none | 300 | 0 (0.0-1.3%) | 0% | 0% | 221 | 242 | 0.0% |
| bern5-up | ngtcp2 | renumbered+padding | 300 | 0 (0.0-1.3%) | 0% | 92% | 162 | 170 | 0.7% |
| bern3 | quiche | none | 300 | 1 (0.1-1.9%) | 0% | 20% | 225 | 274 | 5.0% |
| bern3 | quiche | renumbered+padding | 300 | 7 (1.1-4.7%) | 0% | 60% | 158 | 198 | 2.0% |
| bern3 | quiche, 30-packet window | none | 300 | 0 (0.0-1.3%) | 0% | 49% | 220 | 229 | 1.0% |
| bern3 | quiche, 30-packet window | renumbered+padding | 300 | 0 (0.0-1.3%) | 59% | 92% | 93 | 147 | 1.0% |
| bern3 | ngtcp2 | none | 300 | 0 (0.0-1.3%) | 0% | 0% | 224 | 256 | 0.0% |
| bern3 | ngtcp2 | renumbered+padding | 300 | 0 (0.0-1.3%) | 0% | 55% | 174 | 211 | 1.0% |
| bern5 | quiche | none | 300 | 6 (0.9-4.3%) | 0% | 6% | 228 | 306 | 6.8% |
| bern5 | quiche | renumbered+padding | 300 | 20 (4.4-10.1%) | 0% | 46% | 220 | 241 | 5.0% |
| bern5 | quiche, 30-packet window | none | 300 | 0 (0.0-1.3%) | 0% | 32% | 225 | 280 | 4.0% |
| bern5 | quiche, 30-packet window | renumbered+padding | 300 | 0 (0.0-1.3%) | 38% | 82% | 155 | 172 | 5.3% |
| bern5 | ngtcp2 | none | 300 | 0 (0.0-1.3%) | 0% | 0% | 231 | 308 | 0.7% |
| bern5 | ngtcp2 | renumbered+padding | 300 | 0 (0.0-1.3%) | 0% | 36% | 231 | 236 | 2.3% |

- **The fill gains under loss at both servers**: a mean handshake of 241
  against 306 ms at quiche and 236 against 308 ms at ngtcp2 under 5% loss
  both ways, and 172 against 281 ms behind quiche's 30-packet window,
  where 38% of handshakes keep one round trip.
- **The stack takes few fill losses for congestion**: it declares a
  packet lost in 5.0% of handshakes behind the fill and 6.8% without at
  quiche, 2.3% and 0.7% at ngtcp2.
- **quiche's default window stalls this client too, and more often behind
  the fill**: 6.7% against 2.0% under 5% loss, 2.3% against 0.3% under
  3%. ngtcp2 and quiche's 30-packet window stalled in none of 3,600.

##### Real ML-DSA chains, verified by the client

`aioquic_fill_client.py --mldsa` offers the ML-DSA signature schemes
(0x0904-0x0906), verifies an ML-DSA CertificateVerify with the
`cryptography` package (OpenSSL 4.1) and verifies chain and host name
with OpenSSL alone, since `cryptography` cannot parse the embedded SCTs
of the WebPKI-shaped chains. `interop_handshake.py --chains pq-...`
serves run.py's own ML-DSA chains at quiche and ngtcp2 (`pq-w44/w65/w87`
WebPKI, `pq-mix`, `pq-b44/b65/b87` bare, `pq-m44/m65/m87` MTC-sized).
The client offers X25519MLKEM768 at every level, so its level-5 flights
are 0.5-0.8 KB below the first client's (ML-KEM-1024).
`interop-aioquic-pq` and `-iw30`: four paths, 40 runs per cell, 9,600
handshakes, none failed. Median round trips on broadband / lte / slow4g
/ longhaul:

| Chain (`--chains`) | Flight at quiche / ngtcp2 | quiche: no fill | quiche: fill | ngtcp2: no fill | ngtcp2: fill | quiche, 30 packets: no fill | fill |
|---|---|---|---|---|---|---|---|
| MTC-sized, ML-DSA-44 (`pq-m44`) | 6.6 / 7.2 KB | 1 1 1 1 | 1 1 1 1 | 1 1 1 1 | 1 1 1 1 | 1 1 1 1 | 1 1 1 1 |
| MTC-sized, ML-DSA-65 (`pq-m65`) | 8.2 / 9.6 KB | 2 2 2 2 | 1 1 1 1 | 2 2 2 2 | 1 1 1 1 | 2 2 2 2 | 1 1 1 1 |
| MTC-sized, ML-DSA-87 (`pq-m87`) | 10.3 / 10.8 KB | 2 2 2 2 | 1 1 1 1 | 2 2 2 2 | 1 1 1 1 | 2 2 2 2 | 1 1 1 1 |
| bare, ML-DSA-44 (`pq-b44`) | 12.6 / 13.2 KB | 2 2 2 2 | 1 1 1 1 | 2 2 2 2 | 1 2 2 2 | 2 2 2 2 | 1 1 1 1 |
| bare, ML-DSA-65 (`pq-b65`) | 16.7 / 18.0 KB | 2 2 2 2 | 2 2 2 2 | 2 2 2 2 | 2 2 2 2 | 2 2 2 2 | 1 1 1 1 |
| WebPKI, ML-DSA-44 (`pq-w44`) | 18.3 / 19.2 KB | 2 2 2 2 | 2 2 2 2 | 2 2 2 2 | 2 2 2 2 | 2 2 2 2 | 1 1 1 1 |
| bare, ML-DSA-87 (`pq-b87`) | 22.3 / 22.8 KB | 3 2 2 3 | 2 2 2 2 | 3 2 2 3 | 2 2 2 2 | 2 2 2 2 | 1 1 1 1 |
| mixed (`pq-mix`) | 22.4 / 22.8 KB | 3 2 2 3 | 2 2 2 2 | 3 2 2 3 | 2 2 2 2 | 2 2 2 2 | 1 1 1 1 |
| WebPKI, ML-DSA-65 (`pq-w65`) | 24.4 / 25.2 KB | 3 3 2 3 | 2 2 2 2 | 3 3 2 3 | 3 2 2 2 | 2 2 2 2 | 1 1 1 1 |
| WebPKI, ML-DSA-87 (`pq-w87`) | 32.7 / 33.6 KB | 3 3 2 3 | 2 2 2 2 | 3 3 2 3 | 3 2 2 3 | 2 2 2 2 | 1 1 1 1 |

- **Real ML-DSA chains give the round trips of the first client in all
  80 cells at quiche**, and one round trip for every chain behind a
  30-packet window.
- **At ngtcp2 they differ in 4 of 80**: behind the fill, ML-DSA-87's
  WebPKI flight keeps three round trips on broadband and longhaul and
  ML-DSA-65's on broadband (3 in 32 of 40 runs), where the first client
  took two, and the bare ML-DSA-44 chain takes two on lte (one in 48% of
  runs; the first client: 55%). The cause is the acknowledgements, as in
  the traces above.
- Median handshake, no fill -> fill: the chains that go from two round
  trips to one gain 32, 67, 132 and 202 ms on broadband, lte, slow4g and
  longhaul; behind 30 packets the WebPKI chains of ML-DSA-65 and -87
  gain 63, 127 and 403 ms on broadband, lte and longhaul against the
  default window without a fill.

##### Random and bursty loss with the ML-DSA-65 chain

`interop-aioquic-pq-loss` (`pq-w65`, a 24.4 KB flight, lte, loss in both
directions unless `-up`, 300 runs per cell, 8 s deadline; 6,000
handshakes, 57 failed). `ge3` is 3% loss in bursts of three packets on
average, `ge3-b10` in bursts of ten. Percentiles count a failed run as
the slowest:

| Loss | Server | Fill | n | failed (95% interval) | over 1 s | at most two round trips | median | p90 | p95 | p99 (ms) | a loss taken for congestion |
|---|---|---|---|---|---|---|---|---|---|---|---|
| bern5-up | ngtcp2 | none | 300 | 0 (0.0-1.3%) | 0 | 0% | 222 | 234 | 435 | 443 | 0.3% |
| bern5-up | ngtcp2 | renumbered+padding | 300 | 0 (0.0-1.3%) | 0 | 95% | 162 | 165 | 174 | 237 | 3.3% |
| bern5-up | quiche | none | 300 | 0 (0.0-1.3%) | 0 | 37% | 221 | 224 | 239 | 438 | 5.7% |
| bern5-up | quiche | renumbered+padding | 300 | 0 (0.0-1.3%) | 0 | 100% | 157 | 158 | 159 | 159 | 2.7% |
| bern5 | ngtcp2 | none | 300 | 0 (0.0-1.3%) | 1 | 0% | 233 | 456 | 598 | 897 | 0.3% |
| bern5 | ngtcp2 | renumbered+padding | 300 | 0 (0.0-1.3%) | 2 | 39% | 230 | 311 | 511 | 613 | 7.3% |
| bern5 | quiche | none | 300 | 0 (0.0-1.3%) | 3 | 6% | 227 | 523 | 592 | 944 | 4.7% |
| bern5 | quiche | renumbered+padding | 300 | 8 (1.4-5.2%) | 11 | 40% | 224 | 309 | 588 | failed | 9.6% |
| bern5 | quiche, 30-packet window | none | 300 | 0 (0.0-1.3%) | 4 | 29% | 228 | 417 | 548 | 1303 | 4.3% |
| bern5 | quiche, 30-packet window | renumbered+padding | 300 | 0 (0.0-1.3%) | 3 | 78% | 159 | 443 | 519 | 699 | 10.3% |
| ge3 | ngtcp2 | none | 300 | 3 (0.3-2.9%) | 5 | 0% | 222 | 310 | 553 | 4885 | 0.0% |
| ge3 | ngtcp2 | renumbered+padding | 300 | 2 (0.2-2.4%) | 6 | 81% | 162 | 238 | 369 | 1511 | 1.3% |
| ge3 | quiche | none | 300 | 8 (1.4-5.2%) | 12 | 15% | 221 | 296 | 871 | failed | 2.4% |
| ge3 | quiche | renumbered+padding | 300 | 10 (1.8-6.0%) | 11 | 79% | 158 | 234 | 583 | failed | 3.1% |
| ge3 | quiche, 30-packet window | none | 300 | 0 (0.0-1.3%) | 11 | 75% | 160 | 309 | 827 | 1675 | 1.0% |
| ge3 | quiche, 30-packet window | renumbered+padding | 300 | 1 (0.1-1.9%) | 2 | 89% | 94 | 226 | 382 | 761 | 2.3% |
| ge3-b10 | ngtcp2 | none | 300 | 6 (0.9-4.3%) | 8 | 0% | 222 | 224 | 298 | failed | 0.0% |
| ge3-b10 | ngtcp2 | renumbered+padding | 300 | 3 (0.3-2.9%) | 17 | 88% | 162 | 242 | 1108 | 7040 | 2.7% |
| ge3-b10 | quiche | none | 300 | 9 (1.6-5.6%) | 16 | 32% | 221 | 371 | 1074 | failed | 0.7% |
| ge3-b10 | quiche | renumbered+padding | 300 | 7 (1.1-4.7%) | 10 | 89% | 157 | 223 | 446 | failed | 2.7% |

- **At ngtcp2 the fill shortens the tail under random loss** (p90 456 to
  311 ms, p95 598 to 511, p99 897 to 613 under 5% both ways; none
  failed) and the median where the loss is on the uplink only or bursty
  (222 to 162 ms).
- **Bursts of ten are the exception at ngtcp2**: 17 handshakes over a
  second behind the fill against 8, though 3 failed against 6.
- **quiche's default window fails behind the fill under random loss**
  (8 of 300 against 0), as with the ECDSA chain above; under bursty loss
  it fails as often without the fill (17 of 600 each). Behind its
  30-packet window one handshake failed in 1,200.

##### Ten servers, 30 runs per cell

`interop-aioquic-client30` (6,720 handshakes, all completed, no packet
declared lost by the stack).

`longhaul`: median round trips without a fill / `padding` / `renumbered` / `renumbered+padding`, and KB received without a fill -> behind `renumbered+padding`:

| Server | 10.5 KB flight (`small`) | KB | 24.6 KB (`large`) | KB | 33.5 KB (`xl`) | KB |
|---|---|---|---|---|---|---|
| quiche | 2.03 / 1.02 / 1.02 / 1.02 | 10.3 -> 10.3 | 3.03 / 2.03 / 2.03 / 2.03 | 24.6 -> 24.6 | 3.03 / 2.03 / 2.03 / 2.03 | 33.9 -> 33.9 |
| ngtcp2 | 2.03 / 1.02 / 1.02 / 1.02 | 10.8 -> 10.9 | 3.03 / 2.48 / 2.03 / 2.48 | 25.2 -> 25.3 | 3.30 / 3.03 / 3.03 / 3.03 | 34.8 -> 34.9 |
| quic-go | 2.03 / 1.02 / 1.02 / 1.02 | 10.3 -> 10.4 | 2.08 / 1.02 / 1.02 / 1.02 | 24.3 -> 24.4 | 2.20 / 1.01 / 1.01 / 1.01 | 33.5 -> 33.6 |
| aioquic | 2.04 / 1.03 / 1.02 / 1.02 | 10.2 -> 17.4 | - | - | - | - |
| quinn | 2.03 / 1.02 / 1.02 / 1.02 | 9.4 -> 9.3 | 3.04 / 2.46 / 2.03 / 2.03 | 23.5 -> 23.5 | 3.04 / 2.46 / 2.41 / 2.44 | 32.7 -> 32.8 |
| picoquic | 2.03 / 1.02 / 1.02 / 1.02 | 10.3 -> 15.9 | 2.03 / 2.03 / 2.03 / 2.03 | 24.3 -> 29.2 | 3.04 / 2.03 / 2.03 / 2.03 | 33.6 -> 37.3 |
| lsquic | 2.03 / 1.02 / 1.02 / 1.02 | 9.1 -> 9.1 | 2.03 / 1.01 / 1.01 / 1.01 | 23.1 -> 23.1 | 2.03 / 1.01 / 1.01 / 1.01 | 32.4 -> 32.4 |
| neqo | 2.04 / 1.20 / 2.04 / 2.04 | 10.2 -> 12.8 | 2.42 / 2.26 / 3.04 / 2.32 | 24.3 -> 26.9 | 3.14 / 2.44 / 3.15 / 3.28 | 33.6 -> 53.7 |
| s2n-quic | 2.03 / 1.02 / 1.02 / 1.02 | 11.4 -> 11.5 | 2.32 / 2.33 / 2.25 / 2.25 | 25.6 -> 25.6 | 3.17 / 2.54 / 2.54 / 2.55 | 34.9 -> 34.9 |
| tquic | 2.03 / 1.02 / 1.02 / 1.02 | 9.0 -> 9.0 | 2.03 / 1.20 / 1.19 / 1.20 | 23.1 -> 23.1 | 2.15 / 1.32 / 1.31 / 1.32 | 32.3 -> 32.3 |

`broadband`: median round trips without a fill / `padding` / `renumbered` / `renumbered+padding`, and KB received without a fill -> behind `renumbered+padding`:

| Server | 10.5 KB flight (`small`) | KB | 24.6 KB (`large`) | KB | 33.5 KB (`xl`) | KB |
|---|---|---|---|---|---|---|
| quiche | 2.20 / 1.03 / 1.03 / 1.03 | 11.5 -> 12.7 | 3.19 / 2.15 / 2.16 / 2.16 | 25.8 -> 25.9 | 3.20 / 2.18 / 2.19 / 2.18 | 35.1 -> 35.2 |
| ngtcp2 | 2.20 / 1.04 / 1.04 / 1.04 | 10.8 -> 10.9 | 3.21 / 2.16 / 2.18 / 2.17 | 25.2 -> 25.2 | 3.46 / 3.17 / 3.20 / 3.19 | 34.8 -> 34.9 |
| quic-go | 2.21 / 1.04 / 1.04 / 1.04 | 10.3 -> 10.4 | 2.25 / 1.04 / 1.04 / 1.04 | 24.3 -> 24.4 | 2.35 / 1.05 / 1.05 / 1.05 | 33.6 -> 33.7 |
| aioquic | 2.25 / 1.07 / 1.07 / 1.07 | 10.2 -> 17.4 | - | - | - | - |
| quinn | 2.21 / 1.04 / 1.05 / 1.05 | 9.4 -> 9.4 | 3.25 / 2.64 / 2.17 / 2.17 | 23.5 -> 23.6 | 3.25 / 2.67 / 2.48 / 2.64 | 32.8 -> 32.9 |
| picoquic | 2.20 / 1.03 / 1.03 / 1.03 | 10.3 -> 22.1 | 2.20 / 2.17 / 2.17 / 2.17 | 26.2 -> 36.1 | 3.26 / 2.20 / 2.20 / 2.20 | 35.5 -> 45.4 |
| lsquic | 2.20 / 1.02 / 1.03 / 1.02 | 9.1 -> 9.1 | 2.20 / 1.03 / 1.03 / 1.03 | 23.1 -> 23.1 | 2.20 / 1.13 / 1.14 / 1.14 | 32.4 -> 32.4 |
| neqo | 2.25 / 2.16 / 2.26 / 2.19 | 10.2 -> 12.8 | 2.72 / 2.72 / 3.33 / 2.92 | 24.3 -> 26.9 | 3.34 / 3.20 / 3.53 / 3.59 | 33.6 -> 52.5 |
| s2n-quic | 2.21 / 1.04 / 1.04 / 1.04 | 11.4 -> 11.6 | 2.51 / 2.48 / 2.40 / 2.39 | 25.6 -> 25.7 | 3.34 / 2.73 / 2.70 / 2.70 | 34.9 -> 35.0 |
| tquic | 2.19 / 1.02 / 1.03 / 1.03 | 10.2 -> 11.5 | 2.26 / 2.21 / 2.21 / 2.21 | 24.3 -> 24.4 | 3.09 / 3.05 / 3.19 / 3.18 | 33.5 -> 33.7 |

- **The 10.5 KB flight** takes one round trip behind `padding` at all
  ten servers on longhaul, in every run, and behind the fills that
  repeat the ClientHello at nine (neqo resends its own flight and keeps
  two). On broadband neqo keeps two behind `padding` too.
- **The 24.6 and 33.5 KB flights** take one round trip at quic-go and
  lsquic on both paths and at tquic on longhaul; they go from three to
  two at quiche, quinn (and picoquic for the larger one).
- **Bytes**: behind `renumbered+padding`, aioquic sends 7.2 KB more of
  the small flight, picoquic 5.6 KB (also behind `padding`) and neqo
  2.6 KB; neqo sends 20 KB more of the largest flight.
- The stack's window at the end of the handshake is 13.6 KB without a
  fill and 13.6-18.2 KB behind `renumbered+padding` (22.3 KB at
  picoquic, which acknowledges the PADDING).

#### Why quiche stalls behind a fill

Packet traces at the client of 1,100 handshakes under 5% loss both ways
on lte: 600 with the client built on quiche (`run.py fill-loss3 --pcap`,
L3-pq, `strict` and `renum-pads-10`, 300 each;
`results/stall-trace-quiche-client.csv.xz`: 22 failed, 4 without a fill
and 18 behind it) and 500 with aioquic's stack
(`results/stall-trace-aioquic-client.csv.xz`: 12 failed, 3 and 9).
`trace_serverhello.py PCAP` decrypts the server's Initial packets and
reports, per connection, which bytes of the ServerHello's CRYPTO stream
reached the client (`results/stall-trace-*.serverhello.txt`; the pcaps,
34 and 21 MB, are not in the repository).

- **In every failed handshake the client never received the whole
  ServerHello** (22 of 22 and 12 of 12; every other connection received
  it whole; the 13th incomplete connection of the second trace is the
  unrecorded warm-up). Without the ServerHello the client has no
  Handshake keys, cannot read the rest of the flight, and the server's
  retransmissions never repair it.
- **quiche's server retransmits a lost part of its ServerHello short of
  its end and does not send the rest.** In 22 of the 34, the CRYPTO bytes
  that arrived leave a gap of 2-6 bytes just before the last 56: the
  retransmitted Initial packet carries a longer ACK frame than the
  original (more ranges, or a longer ack delay), has that much less room
  for CRYPTO data, and the bytes that no longer fit are never sent. In
  the others the retransmission was cut to 350-700 bytes by the
  amplification budget, or the first or last part never arrived.
- **A fill makes the small gap frequent** (21 of the 22 are behind a
  fill). Without a fill, a client that misses the ServerHello resends its
  ClientHello after a probe timeout, and quiche answers a ClientHello
  with a full-length retransmission. Behind a fill, the acknowledgements
  that the later fill packets draw tell the client that its ClientHello
  arrived; the retransmission is then the server's own probe, about
  220 ms later, with the longer ACK frame.
- This is a defect of one server, not of the fill or of the RFCs: ngtcp2
  stalled in 1 of 3,600 (`fill-ngtcp2-loss2`) and 0 of 900
  (`interop-aioquic-loss2`) handshakes behind a fill, and behind a
  30-packet window quiche's ServerHello and the flight leave together
  and the stalls all but vanish. Not reported upstream yet.

#### 0-RTT-typed parity at servers that do not decode, and its tail

`parity0-interop` (4,200 runs, none failed), as `parity-interop` with
the 0-RTT type: behind the ClientHello, parity that is not decoded is
filler (one round trip at quiche behind a 30-packet window, ngtcp2 as
`ngtcp2-padded-3`); ahead of it, it costs the round trip of an unfilled
flight at both servers, and none at a server that decodes.

`parity-tail` (L1-pq, a three-datagram ClientHello in the six-datagram
room that ML-DSA-44's flight needs, 2,000 runs per cell, 24,000 in all;
one failed). One renumbered copy of each datagram loses the ClientHello
with probability 1-(1-p^2)^3, 0.7% at 5% uplink loss and 3.0% at 10%;
parity, complete from any three of six, in 0.01% and 0.13%. Handshakes
in which the client's probe timer fired, pooled over broadband, lte and
longhaul: 11.2% with renumbered copies and 9.5% with parity at 5% loss,
21.5% and 19.2% at 10% (differences 1.7 and 2.3 points, standard errors
0.6 and 0.7). Most timeouts follow the loss of later packets; mean TTFB
differed by 0-17 ms, with bootstrap intervals that include zero in every
cell, and the 99th percentiles do not order the two.

#### ngtcp2 behind the fill, in packet traces

Where the fill saves ngtcp2's server no round trip it costs 1-17 ms of
TTFB (bare L3-pq on longhaul: 608 ms without, 625 ms behind `renum-10` or
`pads-10`), and the bare ML-DSA-44 flight (12.7 KB) takes one round trip
or two. `fill-bare-trace` (bare L1-pq and L3-pq, lte and longhaul, `ngtcp2`,
`ngtcp2-renum-10`, `ngtcp2-pads-10`, 3 runs each with `--pcap`; 36 runs,
none failed; `results/fill-bare-trace.csv.xz` and
`results/trace-pcap/fill-bare-*.pcap.xz`) shows both:

- **ngtcp2 paces the second round.** Without the fill, the amplification
  limit stops it at 7.2 KB, below its window, and on the client's
  acknowledgement it sends the rest in one burst. Behind the fill it
  sends its whole window (ten 1,200-byte datagrams) in the first round;
  in the second it sends the two datagrams that the first acknowledgement
  frees and then waits for its pacer, which in slow start allows twice
  the window per smoothed round trip (`ngtcp2_cc.c`): 16.8 ms on
  longhaul before the last three datagrams of the bare ML-DSA-65 flight.
- **The 12.7 KB flight passes a 12.0 KB window when a packet is cut
  short.** ngtcp2 sends a packet while its bytes in flight are below the
  window (`conn_cwnd_is_zero`). On lte the fill's datagrams arrive 0.8 ms
  apart, the server starts its flight on the ClientHello's two, and the
  amplification limit cuts the sixth datagram short (1,125 bytes): after
  ten datagrams 11,925 bytes are in flight, and the eleventh goes out. On
  longhaul (100 Mbit/s) the whole fill has arrived before the server
  sends, ten full datagrams fill the window exactly, and the last waits
  for an acknowledgement.

#### Public servers over the Internet

`internet_fill.py` sends first flights from this host to public HTTP/3
servers with the client that fills inside aioquic's stack: the
ClientHello alone (two 1,200-byte datagrams, X25519MLKEM768), first
flights of 4, 7 and 10 datagrams behind `renumbered+padding` (`once-N`)
and of 10 behind `padding` (`pads-10`). Each run is one handshake,
closed when it completes; no request is sent. One handshake a second
over all hosts (each host: one about every 35 s), IPv4, one vantage
point. `--probe` lists the hosts that complete a QUIC handshake: 33 of
52 tried (CDNs, large sites, and the test servers of QUIC implementers).
`results/internet-fill.csv.xz`: 33 hosts, 20 runs per cell, 3,300
handshakes, 10 failed.

`first_recv_ms` is the time from the first datagram sent to the first
received, about a round trip plus the server's computation; 25 of the 33
hosts are within 12 ms, where round trips cannot be counted from times.

| Host | time to first datagram (ms) | KB received, no fill | completed: none | once-4 | once-7 | once-10 | pads-10 | KB behind once-10 | pads-10 | Retry |
|---|---|---|---|---|---|---|---|---|---|---|
| blog.cloudflare.com | 11 | 6.5 | 20/20 | 20/20 | 20/20 | 20/20 | 20/20 | 6.5 | 6.5 |  |
| caddyserver.com | 180 | 5.3 | 20/20 | 20/20 | 20/20 | 20/20 | 20/20 | 5.4 | 5.3 |  |
| cloudflare-quic.com | 12 | 5.3 | 20/20 | 20/20 | 20/20 | 20/20 | 20/20 | 5.3 | 5.3 |  |
| discord.com | 10 | 5.3 | 20/20 | 20/20 | 20/20 | 20/20 | 20/20 | 5.3 | 5.3 |  |
| h2o.examp1e.net | 253 | 5.6 | 20/20 | 20/20 | 20/20 | 20/20 | 20/20 | 5.6 | 5.6 |  |
| nghttp2.org | 267 | 6.0 | 20/20 | 20/20 | 20/20 | 20/20 | 20/20 | 6.0 | 6.0 |  |
| pqc.pqcrypta.com | 145 | 23.0 | 20/20 | 20/20 | 20/20 | 20/20 | 20/20 | 23.0 | 23.0 |  |
| quic.aiortc.org | 52 | 5.3 | 20/20 | 20/20 | 20/20 | 20/20 | 20/20 | 10.5 | 5.3 |  |
| quic.nginx.org | 21 | 5.5 | 20/20 | 20/20 | 20/20 | 20/20 | 20/20 | 11.5 | 5.5 |  |
| www.akamai.com | 10 | 6.4 | 20/20 | 20/20 | 20/20 | 20/20 | 20/20 | 7.7 | 6.4 |  |
| www.alibaba.com | 10 | 8.4 | 20/20 | 20/20 | 20/20 | 20/20 | 20/20 | 9.6 | 8.4 |  |
| www.bing.com | 10 | 8.0 | 20/20 | 20/20 | 20/20 | 20/20 | 20/20 | 9.2 | 8.0 |  |
| www.cloudflare.com | 11 | 5.4 | 20/20 | 20/20 | 20/20 | 20/20 | 20/20 | 5.4 | 6.6 |  |
| www.dropbox.com | 11 | 6.3 | 20/20 | 20/20 | 20/20 | 20/20 | 20/20 | 6.3 | 6.3 |  |
| www.ebay.com | 11 | 11.5 | 20/20 | 20/20 | 20/20 | 20/20 | 20/20 | 12.7 | 11.5 |  |
| www.facebook.com | 8 | 4.7 | 20/20 | 20/20 | 20/20 | 20/20 | 20/20 | 4.8 | 4.8 |  |
| www.fastly.com | 9 | 6.0 | 20/20 | 20/20 | 20/20 | 20/20 | 20/20 | 6.0 | 6.0 |  |
| www.google.com | 10 | 9.8 | 20/20 | 20/20 | 20/20 | 20/20 | 20/20 | 10.4 | 10.4 |  |
| www.haproxy.org | 38 | 5.7 | 20/20 | 20/20 | 20/20 | 20/20 | 20/20 | 5.7 | 5.7 |  |
| www.instagram.com | 8 | 5.0 | 20/20 | 20/20 | 20/20 | 20/20 | 20/20 | 5.0 | 5.0 |  |
| www.linkedin.com | 11 | 7.7 | 20/20 | 20/20 | 20/20 | 20/20 | 20/20 | 7.7 | 7.7 |  |
| www.litespeedtech.com | 313 | 12.0 | 19/20 | 20/20 | 20/20 | 20/20 | 20/20 | 12.0 | 12.1 | 13 |
| www.mozilla.org | 12 | 7.6 | 20/20 | 20/20 | 20/20 | 20/20 | 20/20 | 7.6 | 7.6 |  |
| www.paypal.com | 10 | 8.5 | 20/20 | 20/20 | 20/20 | 20/20 | 20/20 | 8.5 | 8.5 |  |
| www.pinterest.com | 10 | 8.1 | 20/20 | 20/20 | 20/20 | 20/20 | 20/20 | 8.1 | 8.1 |  |
| www.reddit.com | 10 | 6.5 | 20/20 | 20/20 | 20/20 | 20/20 | 20/20 | 6.5 | 6.5 |  |
| www.shopify.com | 11 | 5.3 | 20/20 | 20/20 | 20/20 | 20/20 | 20/20 | 5.3 | 5.3 |  |
| www.snapchat.com | 10 | 6.8 | 20/20 | 20/20 | 20/20 | 20/20 | 20/20 | 8.0 | 6.8 |  |
| www.spotify.com | 10 | 7.6 | 20/20 | 20/20 | 20/20 | 20/20 | 20/20 | 7.6 | 7.6 |  |
| www.taobao.com | 10 | 6.1 | 20/20 | 20/20 | 20/20 | 20/20 | 20/20 | 18.2 | 6.1 |  |
| www.theguardian.com | 10 | 9.2 | 20/20 | 20/20 | 20/20 | 20/20 | 20/20 | 9.2 | 9.2 |  |
| www.wordpress.com | 10 | 5.3 | 20/20 | 17/20 | 16/20 | 18/20 | 20/20 | 11.3 | 5.3 |  |
| www.youtube.com | 11 | 9.8 | 20/20 | 20/20 | 20/20 | 20/20 | 20/20 | 10.3 | 10.4 |  |
| yandex.ru | 61 | 5.1 | 20/20 | 20/20 | 20/20 | 20/20 | 20/20 | 6.2 | 6.2 | 100 |

- **Completion**: 659 of 660 without a fill, 660 of 660 behind
  `pads-10`, and 1,971 of 1,980 behind `once`: all nine failures at one
  site (www.wordpress.com: 3, 4 and 2 of 20 behind 4, 7 and 10
  datagrams), where the client received only small datagrams
  (acknowledgements) until its deadline.
- **Bytes**: ten hosts sent 1.1-12 KB more behind `once-10` than without
  a fill; four of them their whole flight again (quic.aiortc.org,
  quic.nginx.org, www.wordpress.com; www.taobao.com twice), which
  RFC 9002 section 6.2.3 allows on duplicate CRYPTO data. Behind
  `pads-10`, two sent 1.1-1.2 KB more.
- **Retry**: yandex.ru answered every first flight with a Retry;
  www.litespeedtech.com answered 13 of 60 first flights of 7 or 10
  datagrams with one and none of 40 of 2 or 4 datagrams.
- **No gain to measure**: on the paths long enough to count round trips,
  no classical flight exceeds the 7.2 KB that the ClientHello buys.
  The run behind a delay at the client, below, measures one.

**A public server with an ML-DSA-87 chain.** `pqc.pqcrypta.com` (a
demonstration endpoint that accepts only clients offering ML-DSA-87)
serves a leaf and an issuing CA signed with ML-DSA-87 over QUIC. Its
root is at `https://pqcrypta.com/pqc/cnsa2-root-ca.crt` (SHA-256
`F5:15:81:D7:AD:58:22:3D:6B:8D:A9:FB:3B:19:9B:32:D4:5A:B8:1A:D2:2B:D7:40:1B:2A:FE:2E:22:A5:40:63`,
as the site publishes it):

    ./internet_fill.py --hosts pqc.pqcrypta.com --mldsa --ca cnsa2-root-ca.crt \
        --gap 3 --out results/internet-fill-mldsa.csv

100 handshakes, all completed with the chain verified
(`results/internet-fill-mldsa.csv.xz`; about 145 ms to the first
datagram, a 23.0 KB flight):

| First flight | Server's first round | Handshake (median) | in round trips |
|---|---|---|---|
| ClientHello alone (2 datagrams) | 6 datagrams, 7.2 KB (20 of 20) | 294 ms | 2.0 |
| `once-4` | 10 datagrams, 12.0 KB (20 of 20) | 294 ms | 2.0 |
| `once-7` | 10 datagrams (20 of 20) | 295 ms | 2.0 |
| `once-10` | 10 datagrams (17 of 20), 11 (3) | 300 ms | 2.0 |
| `pads-10` | 10 datagrams (20 of 20) | 297 ms | 2.0 |

Both limits show, on a real path and with a real chain: without a fill
the first round is three times the ClientHello, behind any fill it is
the server's ten-packet window, and the 23 KB flight exceeds that
window, so the fill gains no round trip here.

#### Ten servers at 30 runs per cell, from both clients

`interop-handshake` above ran 5 handshakes per cell. Two reruns on the
long-haul path give 30 per cell, for the 10.5 KB flight:

    PQTLS_NS=pqb ./interop_handshake.py --bin-dir <current build> --networks longhaul \
        --chains small --reps 30 \
        --fills renumbered,pings,padding,renumbered+padding,copies,parity,parity-0rtt \
        --out results/interop-handshake-30.csv
    PQTLS_NS=pqc ./interop_handshake.py --client aioquic \
        --orders ch-first,between,fill-first --networks longhaul --chains small \
        --reps 30 --initial-rtt 0.333 --out results/interop-aioquic-orders.csv

The client on aioquic's stack now takes `--order` too: it writes the
fill after the ClientHello, as its stack does, and sends the datagrams
in the order asked, as a path that reorders would deliver them.

- **First client** (`interop-handshake-30`, 6,300 handshakes): the
  counts of the table above hold, and within a cell every run agrees,
  but for one of quic-go's behind Handshake-typed parity after the
  ClientHello. 47 handshakes failed: all 30 at neqo behind
  Handshake-typed filler between the ClientHello's datagrams, and 17 at
  picoquic in Retry mode with the fill ahead of the ClientHello.
  picoquic answered 43 filled handshakes with Retry packets (19 or more
  datagrams received, or a failure); they are left out of the counts.
- **Second client** (`interop-aioquic-orders`, 3,000 handshakes, none
  failed): one round trip at 10, 10 and 8 servers behind `padding`
  (after, between, ahead: ngtcp2 and lsquic do not count it ahead), and
  at 9, 9 and 9 behind `renumbered` and `renumbered+padding` (neqo keeps
  two). Servers sending over 1.5 KB more than without a fill: 6
  (`renumbered`), 1 (`padding`: picoquic), 3 (`renumbered+padding`:
  aioquic, neqo, picoquic). These are the first client's counts.

A pitfall: `harness/target/release` is a build directory and can be
older than the sources. The first attempt at this rerun used a
`pq-client` without the `padding` fills; `interop_handshake.py` records
the client's usage error in the `error` column, and the rows were
discarded.

#### A standalone-MTC-sized flight

A standalone Merkle Tree Certificate with its cosignatures gives an
11.3 KB flight in the concurrent study cited in the paper. An ECDSA
chain sized to it, at quiche and ngtcp2 on the four paths, with the
client on aioquic's stack (`interop-aioquic-smtc`, 640 handshakes, none
failed; flights of 11.3 to 13.1 KB as sent):

    PQTLS_NS=pqd ./interop_handshake.py --client aioquic --stacks quiche,ngtcp2 \
        --sizes smtc=8460 --chains smtc --networks broadband,lte,longhaul,slow4g \
        --reps 40 --fills renumbered+padding --initial-rtt 0.333 \
        --out results/interop-aioquic-smtc.csv

| Path | quiche, no fill | filled | ngtcp2, no fill | filled |
|---|---|---|---|---|
| broadband | 68 ms | 36 ms | 68 ms | 36 ms |
| lte | 151 ms | 84 ms | 152 ms | 85 ms |
| slow4g | 372 ms | 243 ms | 376 ms | 247 ms |
| longhaul | 407 ms | 205 ms | 407 ms | 205 ms |

Two round trips without the fill and one behind it, in every run.

#### Loss at ngtcp2 with 1,000 handshakes per cell, and intervals

300 handshakes per cell do not separate tail percentiles.
`interop-aioquic-pq-loss-b` adds 700 per cell at ngtcp2 for 5% random
loss and for 3% loss in bursts of ten (2,800 handshakes). Pooled with
`interop-aioquic-pq-loss` (1,000 per cell; 95% intervals, Wilson's for
shares and bootstrapped for percentiles; a failed run counts as 8 s):

| Loss | First flight | failed | median | over 300 ms | over 500 ms | over 1 s or failed | p99 |
|---|---|---|---|---|---|---|---|
| 5% random | ClientHello alone | 0 | 233 ms | 26.6% [24.0, 29.4] | 7.4% [5.9, 9.2] | 0.6% [0.3, 1.3] | 906 ms [869, 1,003] |
| 5% random | filled | 0 | 231 ms | 15.1% [13.0, 17.5] | 8.4% [6.8, 10.3] | 0.7% [0.3, 1.4] | 698 ms [640, 1,206] |
| 3%, bursts of ten | ClientHello alone | 16 | 222 ms | 7.2% [5.8, 9.0] | 5.6% [4.3, 7.2] | 3.9% [2.9, 5.3] | failed |
| 3%, bursts of ten | filled | 15 | 162 ms | 7.8% [6.3, 9.6] | 6.7% [5.3, 8.4] | 4.8% [3.6, 6.3] | failed |

Under random loss the fill takes 38% of handshakes from three round
trips to two and cuts the share over 300 ms; the slowest tenth does not
change. With 300 runs per cell, bursts of ten had looked worse behind
the fill (17 handshakes over a second against 8); with 1,000 the two
do not differ.

#### Public servers behind a delay at the client

Most public servers are about 10 ms from the vantage point, too close
to count round trips. `aioquic_fill_client.py --delay SECONDS` holds
every datagram that long before it is sent and before it is delivered
to the stack, so that the server sees a longer path too.
`internet_fill.py --delay 0.05` repeated the measurement with it
(`internet-fill-delay`: the same 33 hosts, the ClientHello alone,
`once-4`, `once-10` and `pads-10`, 20 handshakes each, one a second,
no request; 2,640 handshakes):

    ./internet_fill.py --hosts <the 33> --configs none,once-4,once-10,pads-10 \
        --reps 20 --gap 1 --delay 0.05 --out results/internet-fill-delay.csv

| Host | to first datagram (ms) | KB in first round, no fill | flight (KB) | one round trip: none | once-4 | once-10 | pads-10 | completed: none | once-4 | once-10 | pads-10 |
|---|---|---|---|---|---|---|---|---|---|---|---|
| blog.cloudflare.com | 111 | 6.5 | 6.5 | 20/20 | 15/20 | 19/20 | 17/20 | 20/20 | 20/20 | 20/20 | 20/20 |
| caddyserver.com | 281 | 5.3 | 5.3 | 20/20 | 20/20 | 20/20 | 20/20 | 20/20 | 20/20 | 20/20 | 20/20 |
| cloudflare-quic.com | 111 | 5.3 | 5.3 | 18/20 | 15/20 | 16/20 | 14/20 | 20/20 | 20/20 | 20/20 | 20/20 |
| discord.com | 111 | 5.3 | 5.3 | 17/20 | 16/20 | 14/20 | 17/20 | 20/20 | 20/20 | 20/20 | 20/20 |
| h2o.examp1e.net | 352 | 5.6 | 5.6 | 18/20 | 19/20 | 18/20 | 19/20 | 20/20 | 20/20 | 20/20 | 20/20 |
| nghttp2.org | 365 | 6.0 | 6.0 | 20/20 | 20/20 | 20/20 | 19/20 | 20/20 | 20/20 | 20/20 | 20/20 |
| quic.aiortc.org | 150 | 5.3 | 5.3 | 20/20 | 20/20 | 20/20 | 20/20 | 20/20 | 20/20 | 20/20 | 20/20 |
| quic.nginx.org | 120 | 5.5 | 5.5 | 20/20 | 20/20 | 20/20 | 20/20 | 20/20 | 20/20 | 20/20 | 20/20 |
| www.akamai.com | 110 | 6.4 | 6.4 | 20/20 | 20/20 | 20/20 | 20/20 | 20/20 | 20/20 | 20/20 | 20/20 |
| www.alibaba.com | 110 | 8.4 | 8.4 | 20/20 | 20/20 | 20/20 | 20/20 | 20/20 | 20/20 | 20/20 | 20/20 |
| www.bing.com | 111 | 8.0 | 8.0 | 20/20 | 20/20 | 20/20 | 20/20 | 20/20 | 20/20 | 20/20 | 20/20 |
| www.cloudflare.com | 111 | 5.4 | 5.4 | 15/20 | 14/20 | 18/20 | 12/20 | 20/20 | 20/20 | 20/20 | 20/20 |
| www.dropbox.com | 113 | 6.3 | 6.3 | 20/20 | 20/20 | 20/20 | 20/20 | 20/20 | 20/20 | 20/20 | 20/20 |
| www.ebay.com | 111 | 11.5 | 11.5 | 20/20 | 20/20 | 19/20 | 20/20 | 20/20 | 20/20 | 20/20 | 20/20 |
| www.facebook.com | 110 | 4.7 | 4.7 | 20/20 | 20/20 | 20/20 | 20/20 | 20/20 | 20/20 | 20/20 | 20/20 |
| www.fastly.com | 111 | 6.0 | 6.0 | 18/20 | 20/20 | 19/20 | 20/20 | 20/20 | 20/20 | 20/20 | 20/20 |
| www.google.com | 110 | 7.2 | 9.1 | 0/20 | 20/20 | 20/20 | 20/20 | 20/20 | 20/20 | 20/20 | 20/20 |
| www.haproxy.org | 139 | 5.7 | 5.7 | 20/20 | 20/20 | 20/20 | 20/20 | 20/20 | 20/20 | 20/20 | 20/20 |
| www.instagram.com | 110 | 5.0 | 5.0 | 20/20 | 20/20 | 20/20 | 20/20 | 20/20 | 20/20 | 20/20 | 20/20 |
| www.linkedin.com | 112 | 7.7 | 7.7 | 20/20 | 20/20 | 20/20 | 20/20 | 20/20 | 20/20 | 20/20 | 20/20 |
| www.litespeedtech.com | 411 | 6.6 | 6.6 | 20/20 | 19/19 | 17/20 | 11/20 | 20/20 | 19/20 | 20/20 | 20/20 |
| www.mozilla.org | 112 | 7.6 | 7.6 | 18/20 | 18/20 | 19/20 | 19/20 | 20/20 | 20/20 | 20/20 | 20/20 |
| www.paypal.com | - | - | - | - | - | - | - | 0/20 | 0/20 | 0/20 | 0/20 |
| www.pinterest.com | 110 | 8.1 | 8.1 | 16/20 | 13/20 | 15/20 | 16/20 | 20/20 | 20/20 | 20/20 | 20/20 |
| www.reddit.com | 111 | 6.5 | 6.5 | 18/20 | 15/20 | 17/20 | 16/20 | 20/20 | 20/20 | 20/20 | 20/20 |
| www.shopify.com | 112 | 5.3 | 5.3 | 18/20 | 17/20 | 20/20 | 19/20 | 20/20 | 20/20 | 20/20 | 20/20 |
| www.snapchat.com | 111 | 6.8 | 6.8 | 20/20 | 20/20 | 20/20 | 20/20 | 20/20 | 20/20 | 20/20 | 20/20 |
| www.spotify.com | 111 | 7.6 | 7.6 | 18/20 | 13/20 | 17/20 | 19/20 | 20/20 | 20/20 | 20/20 | 20/20 |
| www.taobao.com | 109 | 6.1 | 6.1 | 20/20 | 20/20 | 20/20 | 20/20 | 20/20 | 20/20 | 20/20 | 20/20 |
| www.theguardian.com | 111 | 9.2 | 9.2 | 15/20 | 11/20 | 17/20 | 14/20 | 20/20 | 20/20 | 20/20 | 20/20 |
| www.wordpress.com | 112 | 5.3 | 5.3 | 12/20 | 11/13 | 8/10 | 8/20 | 20/20 | 13/20 | 10/20 | 20/20 |
| www.youtube.com | 110 | 7.2 | 9.1 | 0/20 | 20/20 | 20/20 | 20/20 | 20/20 | 20/20 | 20/20 | 20/20 |
| yandex.ru | 161 | 0.3 | 5.1 | 0/20 | 0/20 | 0/20 | 0/20 | 20/20 | 20/20 | 20/20 | 20/20 |

"One round trip" counts handshakes that took under 1.5 times the time
to the first datagram and met no Retry.

- **A gain on a real path.** `www.google.com` and `www.youtube.com`
  send a 9.1 KB flight and keep the limit: without a fill their first
  round is 7,248 bytes and the handshake takes two round trips, in all
  40 handshakes (219 to 232 ms). Behind every fill, of 4 datagrams or
  10, repeated ClientHello or PADDING, the flight arrives in the first
  round and the handshake takes one, in all 120 (127 to 135 ms).
- **Eight servers exceed the limit.** Eight further hosts have flights
  above 7.2 KB (7.6 to 11.5 KB) and send them whole in their first
  round, against a 2.4 KB ClientHello.
- **Completion.** `www.paypal.com` refused all 80 handshakes of this
  run with a TLS alert (handshake_failure), with a fill and without;
  it had completed all 100 in the first run. Without it: 640 of 640
  without a fill, 640 of 640 behind `pads-10`, 1,262 of 1,280 behind
  `once` (17 failures at `www.wordpress.com`, one at
  `www.litespeedtech.com`). Over both runs: 1,299 of 1,300 without a
  fill, 1,300 of 1,300 behind `pads-10`, 3,233 of 3,260 behind `once`.
- **Retry.** `yandex.ru` again answered every first flight with a
  Retry. `www.litespeedtech.com` answered 12 of 40 first flights of 10
  datagrams so and none of 40 of 2 or 4 (25 of 100 and none of 80 over
  both runs).
- **Probe timeouts are not the fill's.** At the 27 hosts within 200 ms
  that sent no Retry, the client met a probe timeout in 6.9% of
  handshakes without a fill (37 of 540; 95% interval 5.0 to 9.3%),
  10.5% behind `once-4`, 6.2% behind `once-10` and 9.1% behind
  `pads-10` (intervals overlap). `internet-fill-order` shows the cause:
  the client now records the packet types of each arriving datagram
  (`arrival_types`), and in 60 handshakes without a fill at three hosts
  the 6 with a probe timeout are exactly the 6 in which a Handshake
  packet arrived ahead of an Initial packet of the server's flight.
  aioquic discards a packet it has no keys for yet, and waits for the
  retransmission.

Limits: one vantage point, IPv4, classical chains, and a delay added
at the client, not a longer path.

#### A paced 30-packet window behind a short queue

`bottleneck-short` showed that a 30-packet window sent at once loses the
tail of an ML-DSA flight behind a 16-packet queue on lte. `bottleneck-paced`
repeats those cells at a server that paces: quiche's BBRv2, which sends ten
packets at once and paces the rest at 2.885 initial windows per initial RTT
(333 ms by default; see [BBRv2 against Cubic](#bbrv2-against-cubic)),
against Cubic, which sends its window at once (lte; no queue limit and 16
packets; 60 runs per cell for 1 KB and 40 for 35 KB; 4,200 runs, none
failed; medians in ms):

    ./run.py bottleneck-paced --bin-dir <current build>

| Server | L3-pq TTFB, deep / 16 packets | L5-pq TTFB, deep / 16 packets | packets lost (L3, L5), 16 packets | 35 KB TTLB behind 16 packets: classical, L3-pq, L5-pq |
|---|---|---|---|---|
| Cubic, defaults (`strict`) | 289 / 289 | 296 / 296 | 0, 0 | 231, 430, 440 |
| Cubic, fill (`renum-pads-10`) | 226 / 226 | 232 / 232 | 0, 0 | 231, 368, 378 |
| Cubic, fill, 30 packets (`renum-pads-10-iw30`) | 163 / 246 | 169 / 307 | 1.5, 6.6 | 350, 394, 455 |
| BBRv2, defaults (`strict-bbr2`) | 286 / 286 | 315 / 315 | 0, 0 | 301, 393, 390 |
| BBRv2, fill (`renum-pads-10-bbr2`) | 283 / 283 | 339 / 339 | 0, 0 | 305, 418, 430 |
| BBRv2, fill, 30 packets (`renum-pads-10-iw30-bbr2`) | 198 / 198 | 223 / 223 | 0, 0 | 217, 277, 278 |
| BBRv2, fill, 30 packets, initial RTT 100 ms (`renum-pads-10-iw30-bbr2-irtt100`) | 169 / 169 | 185 / 185 | 0, 0 | 217, 248, 261 |

- **Pacing keeps the window's gain behind the short queue.** BBRv2 lost no
  packet in any run. Behind 16 packets its 30-packet window took 198 and
  223 ms to the first byte for L3-pq and L5-pq, where the same window sent
  at once took 246 and 307 (1.5 and 6.6 packets lost) and the defaults 289
  and 296.
- **The initial RTT sets the price.** The pacing rate comes from the
  333 ms default, the server having no sample: 29 and 38 ms against an
  unlimited queue's unpaced flight. With `--irtt 100` the paced flight
  takes what the deep queue gives (169 and 185 ms).
- **The response gains too.** Paced, the 35 KB response behind 16 packets
  takes 217, 277 and 278 ms, against 231, 430 and 440 under the defaults
  and 350, 394 and 455 for the unpaced 30-packet window.
- **At the default window, this pacer takes the fill's gain away.** With
  BBRv2 and ten packets, the fill lifts the amplification limit, the first
  round is the window, and BBRv2 spreads the second round over most of a
  round trip: 283 ms against 286 without a fill for L3-pq, and 339 against
  315 for L5-pq, where Cubic gives 226 and 232 against 289 and 296.

#### The handshake flight's losses, charged to the response's window

`bottleneck-carry` (4,800 runs, none failed; `--bin-dir work/bin-carry`)
repeats the split window (`renum-pads-10-iw30-app10`) with `--app-window`
charging lost packets to the response's window (see the harness notes
above). Median TTFB / TTLB of a 35 KB response in ms, and the server
packets lost before the response began:

| Path, queue | Suite | strict | fill, default window | fill, one window of 30 | split, losses charged | lost before the response (split) |
|---|---|---|---|---|---|---|
| lte, 16 packets | L1-classical | 145 / 231 | 145 / 231 | 145 / 305 | 145 / 230 | 0 |
| | L3-pq | 289 / 430 | 226 / 368 | 246 / 394 | 246 / 397 | 1.6 |
| | L5-pq | 296 / 440 | 232 / 378 | 307 / 455 | 307 / 458 | 6.7 |
| slow4g, 16 packets | L1-classical | 348 / 618 | 348 / 618 | 348 / 972 | 348 / 610 | 0 |
| | L3-pq | 672 / 971 | 580 / 886 | 471 / 1,080 | 471 / 734 | 0 |
| | L5-pq | 720 / 1,040 | 929 / 1,227 | 518 / 1,121 | 518 / 781 | 0 |
| slow4g, half a BDP | L1-classical | 348 / 659 | 348 / 659 | 348 / 1,351 | 348 / 774 | 0 |
| | L3-pq | 837 / 1,208 | 775 / 1,151 | 530 / 1,520 | 530 / 956 | 0 |
| | L5-pq | 842 / 1,208 | 896 / 1,253 | 576 / 1,565 | 576 / 1,002 | 0 |

- **Where the handshake flight fits the queue, nothing changes**: the
  slow4g and classical cells are those of `bottleneck-app` and
  `bottleneck-short` (the uplink paces the flight on slow4g, and it loses
  nothing).
- **Where the flight overflows the queue, the response now pays for it.**
  On lte behind 16 packets the ML-DSA flights lose 1.6 and 6.7 packets,
  and the response starts from 7 packets in congestion avoidance: 151 ms
  after its first byte, where the uncharged window of `bottleneck-short`
  took 85 ms (TTLB 331 and 392 ms then, 397 and 458 now). The split is
  then no faster than one window of 30, and for L5-pq slower than strict
  (458 against 440 ms). That loss is the flight's own burst: pacing
  removes it ([above](#a-paced-30-packet-window-behind-a-short-queue)).
- On lte behind half a BDP nothing is lost and the cells repeat
  `bottleneck-app` (not shown).

#### The server's RTT estimate when the response starts

`rtt-estimate` (3,240 runs, none failed; `--bin-dir work/bin-rtt`). A
handshake in one round trip leaves the server one RTT sample where three
round trips leave it three, and on a thin uplink the client's
acknowledgements queue behind the fill. The server's smoothed RTT when it
sent the response headers, and the time from the first to the last byte of
a 35 KB response (medians, ms):

| Path (RTT) | Suite | Server's smoothed RTT: strict / fill / fill, split | 35 KB after the first byte, Cubic: strict / fill / fill, split | BBRv2: strict / fill / fill, 30 packets |
|---|---|---|---|---|
| lte (70) | L1-classical | 72 / 72 / 72 | 86 / 86 / 85 | 156 / 160 / 72 |
| | L3-pq-mtc | 73 / 74 / 73 | 86 / 86 / 85 | 131 / 166 / 79 |
| | L3-pq | 76 / 74 / 80 | 82 / 81 / 85 | 107 / 131 / 79 |
| thinup (50) | L1-classical | 65 / 132 / 132 | 67 / 67 / 66 | 118 / 157 / 107 |
| | L3-pq-mtc | 70 / 127 / 127 | 67 / 67 / 66 | 115 / 180 / 104 |
| | L3-pq | 59 / 71 / 105 | 63 / 62 / 66 | 80 / 103 / 104 |
| longhaul (200) | L1-classical | 201 / 201 / 201 | 202 / 202 / 202 | 408 / 408 / 163 |
| | L3-pq-mtc | 201 / 201 / 201 | 202 / 202 / 202 | 360 / 326 / 184 |
| | L3-pq | 201 / 201 / 201 | 202 / 202 / 202 | 265 / 263 / 132 |

- **On symmetric paths the estimate is right**, after one round trip as
  after three (within 10 ms of the path's RTT).
- **On the thin uplink the fill doubles it**: 132 ms behind ten datagrams
  against 65 without, on a 50 ms path. The server's minimum RTT is 132 ms
  too, since its only samples so far are of acknowledgements that queued
  behind the fill.
- **Cubic's response does not notice**: it does not pace from the
  estimate, and the response takes the same time after its first byte
  (within 4 ms) on every path. 1 MB behaves alike, but for the WebPKI
  chain on thinup (791 ms without the fill, 865 ms with).
- **BBRv2's response is slower after a shorter handshake** at the default
  window: by 24-35 ms on lte, where the fill saved a round trip and the
  estimate was right, and by 23-65 ms on thinup; not on longhaul. On lte
  the cause is therefore not the RTT estimate; BBRv2 builds its model from
  the handshake's acknowledgements, and a shorter handshake gives it
  fewer (not traced). TTLB under BBRv2, strict / fill: lte 301 / 305, 355
  / 324, 393 / 414; thinup 253 / 361, 320 / 416, 349 / 440; longhaul 810
  / 811, 979 / 743, 1,037 / 959.
- Not measured: the estimate under loss, and a server that sets its
  initial RTT from a previous connection (RFC 9002, section 6.2.2).

#### A thin uplink: the fill takes longer than a round trip

On the four paths the fill crosses the uplink within a round trip. `thinup`
is a 50 ms path with a 750 kbit/s uplink (12 Mbit/s down): a ten-datagram
first flight takes 128 ms to cross it. `thin-uplink` (five suites, `strict`,
`pads-10`, `renum-pads-10`, 1 KB, 100 runs per cell; 1,500 runs, none
failed; medians in ms):

    ./run.py thin-uplink --bin-dir <current build>

| Suite | flight (KB) | handshake: strict → pads-10 | TTFB: strict → pads-10 → renum-pads-10 |
|---|---|---|---|
| L1-classical | 2.1 | 66 → 66 | 135 → 203 → 203 |
| L1-pq-kex | 4.4 | 80 → 80 | 161 → 216 → 216 |
| L3-pq-mtc | 9.5 | 143 → 91 | 200 → 221 → 222 |
| L5-pq-mtc | 12.1 | 156 → 104 | 213 → 224 → 225 |
| L3-pq | 26.1 | 195 → 217 | 252 → 279 → 280 |

The client's Finished and its request queue behind its own fill. Where the
fill saves a round trip (the MTC-sized chains) the handshake completes
52 ms sooner and the first byte arrives 11 to 21 ms later; where it saves
none, the first byte arrives 27 to 68 ms later.

#### A client that fills only where a fill gained

`aioquic_fill_client.py --cache FILE` decides the fill from what earlier
visits to the same server found (`cache_decide`): two visits without a
fill; then, if these took more than one round trip and the server's flight
exceeds three times the ClientHello, two visits behind PADDING to the
⌈flight / 3,600⌉ datagrams the flight needs and one to spare; then the fill
stays if the faster filled visit was at least half a round trip shorter
than the faster unfilled one. After a Retry it does not fill. Round trips
are the handshake time over the time to the server's first datagram.

    PQTLS_NS=pqd ./interop_handshake.py --client aioquic --policy \
        --sizes plain=16 --chains plain,small,large,xl --networks longhaul \
        --reps 10 --initial-rtt 0.333 --out results/interop-aioquic-policy.csv
    PQTLS_NS=pqd ./interop_handshake.py --client aioquic --policy \
        --stacks quiche,ngtcp2 --chains pq-w44,...,pq-m87 --networks lte,longhaul \
        --reps 10 --initial-rtt 0.333 --out results/interop-aioquic-policy-pq.csv
    ./internet_fill.py --hosts <the 33> --policy --reps 10 --gap 1 --delay 0.05 \
        --out results/internet-fill-policy.csv

`--policy` makes `--reps` successive visits per server with a new cache
(written beside the CSV as `.cache.json`); the `policy` column gives the
state of each visit (`learn`, `none`, `trial`, `keep`, `stop`, `retry`).

- **In emulation** (770 handshakes, none failed): ten servers with a
  classical chain and the 10.5, 24.6 and 33.5 KB flights on longhaul (37
  cells; aioquic's server only the 10.5 KB flight), and quiche and ngtcp2 with
  the ten ML-DSA chains on lte and longhaul (40 cells). The client never
  filled in 13 cells (flight within the ClientHello's budget), tried and
  stopped in 19 (the fill changed the handshake by at most 0.06 round
  trips), and kept the fill in 45, with 4 (16 cells), 5 (5), 8 (13), 9 (1)
  or 10 (10) datagrams, where the later visits were 0.55 to 1.17 round
  trips shorter than the unfilled ones.
- **At 33 public servers** behind the 50 ms delay line (330 handshakes,
  none failed): the client kept a fill at `www.google.com` and
  `www.youtube.com`, of four datagrams, and took one round trip there from
  the third visit on (two before); it never filled at 30 others and
  stopped at `yandex.ru` on its Retry. Settled, it sends two datagrams more
  at two servers; the window-sized fill sends eight more at each.
- **At the ML-DSA-87 server** (`internet-fill-policy-mldsa`, 10
  handshakes): two visits behind eight datagrams, no gain, no fill after.

#### The path MTU draft's flight, and a token instead of a fill

draft-seemann-quic-ppdplpmtud-00 (section 4.1) has a client send, within
its initial window, seven probes of 1,472, 1,433, 1,394, 1,355, 1,317,
1,278 and 1,239 bytes ahead of a two-datagram ClientHello, the probes
carrying copies of the ClientHello's CRYPTO data: 11,888 bytes.
`aioquic_fill_client.py --fill draft` builds that flight inside aioquic's
stack (each probe an Initial packet with the next range of the CRYPTO data,
the whole of it again once it has all been copied, and PADDING; the
ClientHello follows, whole). It is our reading of the draft, not the
draft authors' proof of concept. The socket is set to
`IP_PMTUDISC_PROBE`, and a "message too long" error counts as a lost probe.

`--token-file FILE` makes the client present the NEW_TOKEN that its last
visit to the server received, and store the one it receives (`--linger`
keeps the connection open until one arrives); `--fills token` in
`interop_handshake.py` and `--configs token` in `internet_fill.py` use it,
so that the first visit of a cell has no token and the others do.

    PQTLS_NS=pqe ./interop_handshake.py --client aioquic --fills padding,draft,token \
        --chains small,large --networks longhaul --reps 30 --initial-rtt 0.333 \
        --out results/interop-aioquic-draft.csv
    PQTLS_NS=pqf ./interop_handshake.py --client aioquic --fills padding,draft,token \
        --stacks quiche,ngtcp2 --chains pq-m44,pq-m65,pq-m87,pq-w44,pq-w65,pq-w87 \
        --networks longhaul,lte --reps 20 --initial-rtt 0.333 \
        --out results/interop-aioquic-draft-pq.csv

Median handshake in path RTTs on longhaul (2,280 handshakes at ten
servers, none failed; "token" is the 29 visits with a token; "-": the
server issued none):

| Server | 10.5 KB: none | padding | draft | token | 24.6 KB: none | padding | draft | token |
|---|---|---|---|---|---|---|---|---|
| quiche | 2.0 | 1.0 | 1.0 | - | 3.0 | 2.0 | 2.0 | - |
| ngtcp2 | 2.0 | 1.0 | 1.0 | 1.0 | 3.0 | 2.5 | 2.5 | 2.5 |
| quic-go | 2.0 | 1.0 | 1.0 | 1.0 | 2.1 | 1.0 | 1.0 | 1.2 |
| aioquic | 2.0 | 1.0 | 1.0 | - | | | | |
| quinn | 2.0 | 1.0 | 1.0 | 1.0 | 3.0 | 2.5 | 2.0 | 2.5 |
| picoquic | 2.0 | 1.0 | 1.0 | 1.0 | 2.0 | 2.0 | 2.0 | 2.0 |
| lsquic | 2.0 | 1.0 | 1.0 | 2.0 | 2.0 | 1.0 | 1.0 | 2.0 |
| neqo | 2.0 | 1.2 | 2.0 | 2.0 | 2.4 | 2.3 | 2.3 | 2.4 |
| s2n-quic | 2.0 | 1.0 | 1.0 | - | 2.3 | 2.3 | 2.3 | - |
| tquic | 2.0 | 1.0 | 1.0 | 1.0 | 2.0 | 1.2 | 1.2 | 1.2 |

- **The draft's flight** took the round trips of the PADDING fill at nine
  servers for the small flight. neqo kept two, as it does behind any fill
  that repeats CRYPTO data: it answers the duplicate by sending its own
  flight again, and the client met a probe timeout in all 30 runs. Six
  servers sent 2.8 to 10.4 KB more than without a fill (aioquic's its whole
  flight again; quiche 3.0, neqo 2.8, s2n-quic 3.8, tquic 4.8, picoquic
  5.6); behind PADDING only picoquic did (5.6 KB).
- **Tokens**: seven servers issue a NEW_TOKEN; quiche's, aioquic's and
  s2n-quic's do not. With the token and a first flight of 2.4 KB, the client
  took the fill's round trips at ngtcp2, quic-go, quinn, picoquic and tquic
  for both flights. lsquic and neqo issue tokens and kept the round trips of
  a client without one.
- **ML-DSA chains** (1,920 handshakes at quiche and ngtcp2, none failed):
  the draft's flight took the PADDING fill's round trips in all 24 cells,
  and a token did in all 12 at ngtcp2, with first flights of 2.4 to 3.8 KB
  against 12.0 to 13.4.

#### The fill arrives alone

`--order fill-only` drops the ClientHello's datagrams of the first flight
at the client, as a path that loses both would, so that the server first
sees the fill (10.5 KB flight on longhaul, initial RTT 333 ms, 10 runs per
cell; 400 handshakes, none failed):

    PQTLS_NS=pqg ./interop_handshake.py --client aioquic --orders fill-only \
        --chains small --networks longhaul --reps 10 --initial-rtt 0.333 \
        --out results/interop-aioquic-fillonly.csv

- **Behind `renumbered+padding`** (one copy of the ClientHello in the
  fill) the handshake completed in one round trip at nine servers and in
  1.2 at neqo, with no probe timeout: the copy stood in. Behind
  `renumbered`, likewise at nine; neqo took two.
- **Behind `padding`** the server has no ClientHello. The client waited
  its probe timeout (666 ms) and sent the ClientHello again; the handshake
  then took one round trip at seven servers and 1.2 at neqo (871 to 906 ms
  in all), so these eight had counted the fill. ngtcp2 took two more round
  trips (1,073 ms: it does not count a fill that arrives ahead of the
  ClientHello), and lsquic answered the fill so that the client resent
  the ClientHello without waiting (406 ms, two round trips).

Without a fill, a first flight lost whole costs the probe timeout and two
round trips at these servers (1,073 ms).

#### Tokens and the draft's flight at public servers

    ./internet_fill.py --hosts <the 33> --configs none,token,draft,pads-10 \
        --reps 10 --gap 1 --delay 0.05 --out results/internet-fill-token.csv

Ten visits per server and first flight, behind the 50 ms delay line, one
handshake a second over all servers (1,320 handshakes). A first attempt
at this run was stopped early and discarded: the client
exited on the kernel's "message too long" for the 1,472-byte probe (the
path MTU from the vantage point is 1,492 bytes), which it now counts as a
lost probe.

- **Completion**: all 330 without a fill, all 330 in the token
  configuration (123 without a token, 207 with one) and all 330 behind
  `pads-10` completed. Behind `draft`, 263 of 330 did.
- **The draft's flight failed** in all ten handshakes at each of six sites
  that one CDN serves (`www.fastly.com`, `www.mozilla.org`,
  `www.paypal.com`, `www.reddit.com`, `www.spotify.com`,
  `www.theguardian.com`) and in seven of ten at `www.litespeedtech.com`.
  At the six sites the client received the server's Initial (1,280 bytes)
  and the short tail of its flight, never the large Handshake datagrams,
  and the server went on as if the flight had arrived. Fifteen further
  handshakes at `www.fastly.com` with `--probe-sizes`, nine of them without
  the client's delay line: with a largest probe of 1,280, 1,281, 1,350,
  1,362, 1,368, 1,375 or 1,388 bytes the handshake completed, and the
  server's Handshake datagrams were as large as that probe; with 1,394,
  1,397, 1,400 (three times), 1,433 or the draft's sizes (twice) it failed
  in the same way. So these servers size their datagrams by the largest
  datagram they received from the client, and their datagrams above 1,388
  bytes did not reach the vantage point. The path is not the cause on our
  side: ICMP echoes of 1,280 to 1,492 bytes (IP) made the round trip to the
  same address (`ping -M do`), `tracepath` reports a path MTU of 1,492, and
  `h2o.examp1e.net` answered the draft's flight with 1,433-byte datagrams
  that arrived. A probe tells a server what the path carries towards it,
  not what it carries back. A capture also shows the 1,472-byte probe
  leaving the host and the first router answering "need to frag (mtu
  1492)".
- **A Retry for the draft's flight**: `nghttp2.org` answered each of the
  ten with Retry packets (two round trips, against one for every other
  first flight there).
- **Where the limit binds** (`www.google.com`, `www.youtube.com`): two
  round trips without a fill, one behind `pads-10` and behind `draft`.
- **Tokens**: 23 of the 33 servers issued a NEW_TOKEN. With it and no fill,
  the two servers above took one round trip (1.18 against 2.03), and
  `yandex.ru`, which answers every first flight with a Retry, sent none
  and took one round trip, not two. The ten that issued none:
  `blog.cloudflare.com`, `cloudflare-quic.com`, `www.cloudflare.com`,
  `discord.com`, `www.shopify.com`, `www.linkedin.com`, `www.taobao.com`,
  `www.wordpress.com`, `quic.aiortc.org` and `quic.nginx.org`.

#### The fill's costs, by the client that writes it inside its stack

`thin-uplink`, `concurrent`, `bottleneck-short` and `bottleneck-paced`
measure the fill's costs with pq-client, which builds the fill beside
quiche, outside its congestion control. `instack_costs.py` repeats them
with `aioquic_fill_client.py`, whose fill is written by aioquic's packet
builder and counted by its congestion control and loss recovery. With
`--request PATH` that client makes the same HTTP/3 GET after the handshake
(sent with its Finished) and reports `ttfb_ms` and `ttlb_ms`;
`--start-at EPOCH` makes several clients connect at the same instant. The
server is the unmodified quiche server (`pq-server`), over a classical
chain (`plain`) and real ML-DSA chains; the client's initial RTT is 333 ms.

    PQTLS_NS=pqi ./instack_costs.py --experiment thin-uplink
    PQTLS_NS=pqi ./instack_costs.py --experiment concurrent
    PQTLS_NS=pqh ./instack_costs.py --experiment queue

**Thin uplink** (`instack-thin-uplink`: thinup, 1 KB response, 100 runs per
cell; 1,200 runs, none failed; medians in ms, handshake / TTFB):

| Chain | no fill | PADDING to ten | one copy, then PADDING |
|---|---|---|---|
| classical | 82 / 160 | 83 / 214 | 83 / 214 |
| ML-DSA-65, MTC-sized | 147 / 203 | 95 / 221 | 95 / 221 |
| ML-DSA-87, MTC-sized | 148 / 205 | 96 / 223 | 96 / 223 |
| ML-DSA-65, WebPKI | 199 / 256 | 220 / 278 | 220 / 279 |

As with the first client: where the fill saves a round trip the handshake
completes about 52 ms sooner, but the request queues behind the fill on the
750 kbit/s uplink and the first byte arrives 18 ms later; where it saves
none, it costs 22 to 54 ms.

**Several connections at once** (`instack-concurrent`: 1, 3 or 6 clients
started at the same instant, 30 loads of each; 3,600 connections, none
failed; median TTFB in ms, no fill → one copy, then PADDING):

| Path | Chain | 1 client | 3 clients | 6 clients |
|---|---|---|---|---|
| slow4g | classical | 371 → 372 | 411 → 612 | 451 → 1,049 |
| slow4g | ML-DSA-65, WebPKI | 605 → 579 | 709 → 851 | 1,018 → 1,369 |
| lte | classical | 153 → 153 | 156 → 158 | 160 → 174 |
| lte | ML-DSA-65, WebPKI | 295 → 231 | 306 → 242 | 313 → 258 |
| broadband | classical | 70 → 70 | 71 → 72 | 73 → 82 |
| broadband | ML-DSA-65, WebPKI | 133 → 103 | 136 → 106 | 139 → 116 |

The pattern is the first client's (`concurrent`): on slow4g, whose uplink
takes 128 ms to carry one filled flight, each fill queues ahead of the
next connection's ClientHello and request; on lte and broadband six
classical connections lose 14 and 9 ms and six with ML-DSA-65 still gain
55 and 23 ms.

**Queues and pacing** (`instack-queue`: lte, no queue limit and a drop-tail
queue of 16 packets; 40 runs per cell; 4,800 runs, none failed). Median TTFB
of a 1 KB response in ms, no fill → one copy, then PADDING; in brackets the
mean packets the queue dropped behind the fill:

| Server | queue | classical | ML-DSA-65, WebPKI | ML-DSA-87, WebPKI |
|---|---|---|---|---|
| Cubic, default window | none | 153 → 154 | 296 → 231 | 301 → 238 |
| Cubic, default window | 16 | 153 → 154 | 295 → 231 [0] | 301 → 315 [1.7] |
| Cubic, 30 packets | none | 153 → 154 | 235 → 168 | 241 → 174 |
| Cubic, 30 packets | 16 | 153 → 154 | 234 → 251 [2.7] | 397 → 312 [12.0] |
| BBRv2, default window | none | 153 → 154 | 288 → 285 | 317 → 340 |
| BBRv2, default window | 16 | 153 → 154 | 288 → 291 [0] | 316 → 339 [0] |
| BBRv2, 30 packets | none | 153 → 154 | 261 → 201 | 283 → 227 |
| BBRv2, 30 packets | 16 | 153 → 154 | 261 → 201 [0] | 283 → 227 [0] |
| BBRv2, 30 packets, initial RTT 100 ms | 16 | 153 → 154 | 261 → 173 [0] | 283 → 188 [0] |

Median TTLB of a 35 KB response behind the 16-packet queue, no fill → fill:

| Server | classical | ML-DSA-65, WebPKI | ML-DSA-87, WebPKI |
|---|---|---|---|
| Cubic, default window | 239 → 240 | 378 → 314 | 446 → 461 |
| Cubic, 30 packets | 313 → 313 | 393 → 444 | 542 → 459 |
| BBRv2, default window | 307 → 311 | 392 → 416 | 394 → 431 |
| BBRv2, 30 packets | 223 → 223 | 338 → 278 | 360 → 281 |
| BBRv2, 30 packets, initial RTT 100 ms | 223 → 224 | 338 → 250 | 360 → 265 |

- **Paced, the 30-packet window loses nothing** behind the 16-packet queue
  and the first byte arrives at 201 and 227 ms behind the fill (173 and 188
  with an initial RTT of 100 ms, the same as behind no queue limit), against
  295 and 301 at Cubic's default window without a fill. The first client's
  figures in `bottleneck-paced` are within 8 ms of these.
- **Unpaced, it loses the flight's tail**: 2.7 and 12 packets of the
  ML-DSA-65 and -87 flights (251 and 312 ms). Without a fill, a 30-packet
  window sends the rest of ML-DSA-87's flight at once in its second round
  and loses 8.3 packets (397 ms).
- **At BBRv2's default window the fill gains nothing**: 285 to 291 ms
  against 288 for ML-DSA-65, and 339 to 340 against 316 to 317 for
  ML-DSA-87, as with the first client.
- **One cell differs from the first client's**: at Cubic's default window
  behind the 16-packet queue, the fill made ML-DSA-87's handshake slower
  (315 ms against 301). This client acknowledges quiche's first round in
  one datagram; quiche's window then covers the rest of the flight, which
  leaves at once and lost two packets in 34 of 40 runs. pq-client, whose
  acknowledgements come in several datagrams, lost none there
  (`bottleneck-short`: 232 ms).

#### A first flight of five datagrams

An unmodified server's initial window is at most 14,720 bytes (RFC 9002,
section 7.2), which five client datagrams cover at a factor of three
(18,000 bytes): datagrams six to ten can pay only at a server with a
larger window. `--fill-to 5` (`interop_handshake.py`, `instack_costs.py`)
fills the first flight to five datagrams, 3.6 KB beyond the ClientHello,
by the client that fills inside aioquic's stack:

    ./interop_handshake.py --client aioquic --fill-to 5 --fills padding,renumbered+padding \
        --stacks quiche,ngtcp2 --chains pq-m44,...,pq-w87 --networks longhaul,lte,broadband --reps 40
    ./interop_handshake.py --client aioquic --fill-to 5 --fills padding,renumbered+padding \
        --chains small,large --networks longhaul,broadband --reps 30
    ./interop_handshake.py --client aioquic --fill-to 5 --fills padding,renumbered+padding \
        --stacks ngtcp2,quiche --chains pq-w65 --networks lte --loss bern5 --reps 300   # and ge3
    ./instack_costs.py --experiment thin-uplink --fill-to 5
    ./instack_costs.py --experiment concurrent --networks slow4g --fill-to 5

**The client's initial RTT decides long-haul's round trips.** aioquic
assumes 0.1 s, so its first probe timeout is 200 ms, longhaul's RTT.
Where the probes leave before the server's first flight arrives, they
bring the server further budget, and the 22-25 KB flights take two round
trips at quiche and quinn instead of three (every run with two probes
before completing did, no run without; column `pto_count`). Eight sessions
ran without `--initial-rtt 0.333`: `interop-aioquic-client`,
`-client-loss`, and the `interop-aioquic-*-fill5` and `-copy5` ones. The
"variation between sessions" that they showed was this timer. Since
22 December 0.333 s (RFC 9002) is the default and every row records it
(`initial_rtt`). The `*-five` sessions (14,220 handshakes) are the ones to
use; without a fill they agree with the other 0.333 s sessions within
0.05 round trips at all ten servers:

- **Gains** (7,200, none failed): behind a copy in five and in ten
  datagrams the medians lie within 1.8 ms in 59 of 60 cells. The other is
  the bare ML-DSA-44 chain at ngtcp2 on lte (12.7 KB against a window of
  12.0): one round trip in 20 of 40 runs behind five and 19 of 40 behind
  ten.
- **Ten servers** (3,420, none failed): the 10.5 KB flight took one round
  trip on longhaul behind five datagrams of PADDING at all ten (1.2 at
  neqo) and behind a copy at nine (neqo resends its flight); on broadband
  at nine, where neqo gains nothing. For the 24.6 KB flight on longhaul
  PADDING gave quiche 3.0 -> 2.0, ngtcp2 and quinn 3.0 -> 2.5, neqo
  2.4 -> 2.3, and the others at most 0.1.
- **Under loss** (3,600): at ngtcp2 under 5% random loss 29.3% of
  handshakes took over 300 ms without a fill, 24.7% behind PADDING (not
  significant) and 16.7% behind a copy. At quiche 8 of 600 failed without
  a fill and 42 of 1,200 behind one.

**The copies of 19 December held four datagrams.** The client counted a
packet that it had opened and then left empty, so its
`renumbered+padding` flights in the five `*-fill5` files stopped at four
datagrams (`first_flight_datagrams` says so); PADDING flights held five.
The client is fixed, and the five experiments ran again on 22 December
as `*-copy5`, with their controls (12,510 handshakes); of these, the
`instack-*` ones (which set the initial RTT) are still in use. The last
bullets describe the `*-fill5` runs; the corrected copies gave:

- **Gains:** the medians behind a copy in five and in ten datagrams lie
  within 1.1 ms in all 40 cells (4,800 handshakes, none failed).
- **Ten servers** (1,710, none failed): the 10.5 KB flight took one round
  trip behind a five-datagram copy at nine servers, aioquic among them;
  neqo resent its flight and took two. For the 24.6 KB flight quiche and
  quinn took two round trips without a fill in this session, and three in
  that of 19 December (the client's timer, above).
- **Under loss** (3,600): at ngtcp2 under 5% random loss the share over
  300 ms fell from 29.3% to 16.0% (PADDING) and 19.3% (copy). At quiche
  8 of 600 failed without a fill and 50 of 1,200 behind one. Over both
  sessions, with flights of exactly five datagrams: 17 of 1,200 (1.4%)
  without and 68 of 1,800 (3.8%) with a fill.
- **A thin uplink** (1,200, none failed): unchanged.
- **Six connections at once on slow4g** (1,200, none failed): median TTFB
  at a classical server 451 -> 653 ms, where four datagrams gave 571; with
  ML-DSA-65, 1,018 -> 1,029 ms.

The runs of 19 December, whose copies are flights of four datagrams:

- **Gains: as with ten.** Over the ten ML-DSA chains at quiche and ngtcp2
  on longhaul and lte (4,800 handshakes, none failed), the median
  handshake behind five datagrams lay within 1 ms of the one behind ten
  in 39 of 40 cells; the exception is the bare ML-DSA-44 chain at ngtcp2
  on lte, at the edge of its window, where PADDING gave one round trip
  and a renumbered copy two. Without a fill, quiche's handshakes for the
  22-25 KB flights on longhaul are bimodal between two and three round
  trips from run to run (the client's timer, above).
- **Ten servers** (1,710 handshakes, none failed). The 10.5 KB flight
  took one round trip behind five datagrams of PADDING at all ten (1.2 at
  neqo); behind a renumbered copy and PADDING at eight: neqo and aioquic
  resent their flight and took two (aioquic sent 17.5 KB, not 10.3). The
  24.6 KB flight went from three round trips to two at quiche and quinn
  and to 2.5 at ngtcp2 and neqo; quic-go, lsquic and tquic, whose windows
  cover it, need more than five datagrams for their one round trip (2.0
  behind five, 1.0-1.2 behind ten).
- **Under loss** (ML-DSA-65 WebPKI chain, lte, 300 runs per cell, 3,600
  handshakes). At ngtcp2 under 5% random loss the share over 300 ms fell
  from 30.3% to 20.3% (PADDING) and 15.7% (copy), the median stayed at
  229-232 ms and the share over 500 ms did not fall (6.0% against
  8.0-8.7%); under bursts of three the median fell from 222 to 161-162 ms.
  One ngtcp2 handshake failed. At quiche 9 of 600 failed without a fill
  and 41 of 1,200 behind one (its stall, see above).
- **A thin uplink** (1,200 runs, none failed). Five datagrams cost a
  classical handshake nothing (TTFB 160 ms with and without; ten: 214 ms)
  and cut the MTC-sized ML-DSA-65 chain's TTFB from 203 to 166 ms (ten:
  221 ms) and the WebPKI chain's from 256 to 224 ms (ten: 278 ms).
- **Six connections at once on slow4g** (1,200 handshakes, none failed).
  Median TTFB at a classical server 450 -> 571 ms (ten: 1,049 ms); with
  ML-DSA-65, 1,018 -> 1,032 ms (ten: 1,369 ms).
