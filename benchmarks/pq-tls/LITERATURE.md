# Literature basis for the benchmark parameters

Sources for choosing response sizes, network paths, loss rates, repetitions
and QUIC settings, collected in November 2026, and for how the results are
presented, collected in December 2026. [P] means read in the primary
source, [S] secondary (someone citing it), [D] derived here. Items marked
"unverified" could not be checked against a primary source.

## Response sizes

**Real-world web objects**: HTTP Archive Web Almanac 2025, page weight
chapter (July 2025 crawl) [P]
https://almanac.httparchive.org/en/2025/page-weight

- Page weight p10/p25/p50/p75/p90:
  - desktop 607 / 1,275 / 2,412 / 4,570 / 9,179 KB;
  - mobile 516 / 1,127 / 2,164 / 4,119 / 8,337 KB.
- Median HTML document: 35 KB on desktop, 33 KB on mobile.
- Median image: 8 KB, p90 183–186 KB.
- Median JS file: about 4.6 KB, p90 about 80 KB.
- Requests per page, p50: 77 desktop / 72 mobile in the text, but the
  chapter's figure totals give 73 / 68. The chapter is inconsistent.

**Per-connection QUIC traffic**: Cloudflare, Nov 2024 [P]
https://blog.cloudflare.com/another-look-at-pq-signatures/

- Median server-to-client bytes: 7.8 kB on non-resumed connections, 4.4 kB on
  resumed ones.
- 37% of QUIC connections with a request are resumptions.
- Only 15.8% of connections transfer more than 100 kB.
- Median compressed certificate chain: 3.2 kB.

**Sizes used in prior work**

- Paquin, Stebila, Tamvada, PQCrypto 2020 [P]: 1, 10, 100, 1000 kB pages.
  https://eprint.iacr.org/2019/1447
- Kampanakis & Childs-Klein, MADWeb 2024 [P]: 0, 50, 100, 200, 300 KiB, with
  TTFB and TTLB. This is the closest prior work to this benchmark.
  https://www.ndss-symposium.org/wp-content/uploads/madweb2024-10-paper.pdf
- Sikeridis et al., NDSS 2020 [P]: 0.6 KB.
  https://www.ndss-symposium.org/wp-content/uploads/2020/02/24203-paper.pdf
- Kempf et al., IFIP Networking 2024 [P]: 1 B (TTFB as handshake time).
  https://arxiv.org/abs/2405.09264

**Authentication data**

- A WebPKI handshake carries 5 signatures and 2 public keys: 1,248 B
  classical, 14,724 B with ML-DSA-44 [P].
  https://pkic.org/events/2025/pqc-conference-austin-us/WED_PLENARY_1500_Luke-Valenta_Why-the-Internet-isnt-ready-for-PQ-Certificates.pdf
- Chrome: "a naive swap to ML-DSA would add ~14KB" [P].
  https://blog.google/chromium/advancing-our-amazing-bet-on-asymmetric/

## Certificate chains

**Chain shape**

- Fotouhi Tehrani et al., arXiv 2401.18053 (Tranco list, Mozilla trust store)
  [P], Table V:
  - 65–73% of hosts send the shortest valid chain;
  - 16–27% send one certificate more, 5–10% two more (e.g. cross-signed
    roots);
  - under 1.5% send fewer.
  https://arxiv.org/abs/2401.18053
- Let's Encrypt, "Chains of Trust" (updated November 2026) [P]: "Usually this
  chain consists of just the end-entity certificate and one intermediate."
  Its intermediates are ECDSA P-384 or RSA-2048.
  https://letsencrypt.org/certificates/
- Kampanakis & Childs-Klein, MADWeb 2024 [P], section III: "A typical TLS 1.3
  handshake today (with a certificate chain of one end-entity, one
  intermediate Certificate Authority (CA), and one Root CA cert) includes
  three Signed Certificate Timestamps, one CertificateVerify and two X.509
  signatures and two public keys". They put that at ~14 KB (ML-DSA-44) and
  ~19 KB (ML-DSA-65), ~11 and ~14 KB without the intermediate. They tested a
  "typical 2.5KB" classical chain and 8 and 16 KB simulated PQ chains, built
  from bloated RSA certificates.
- NIST NCCoE SP 1800-38C preliminary draft [P]: RSA-2048 chain with one
  intermediate; "18 KB PEM encoded cert chain (Dilithium-2 WebPKI equivalent
  with one intermediate CA)", 10 KB without the intermediate, 22 KB for
  Dilithium-3; the bloated certificates were "of similar size to Dilithium-2,
  3 WebPKI certificates (with 2 Signed Certificate Timestamps [SCTs])".
  (PEM is base64: about 4/3 of the bytes sent.)

**Signatures per handshake**

- Cloudflare, "The state of the post-quantum Internet" (2024) [P, partly via
  summary]: a first visit to their site sends "six signatures and two public
  keys": the chain's, the handshake signature, two SCTs and an OCSP staple.
  Without the staple, 5 signatures; ML-DSA-44 throughout adds 14.7 kB.
  Leaving out intermediates brings an ML-DSA-44-only handshake under 13 kB.
  https://blog.cloudflare.com/pq-2024
- Cloudflare, "Sizing up post-quantum signatures" (2021) [P]: "we sent six
  signatures: two in the certificate chain; one handshake signature; one
  OCSP staple and finally two SCTs". With Cloudflare's initial window of 30
  packets, ~17 kB extra slowed the median handshake by 20% and 35 kB by 40%;
  with a window of 10 they expected the "wall" at about 10 kB.
  https://blog.cloudflare.com/sizing-up-post-quantum-signatures/

**Certificate Transparency and revocation**

- Chrome CT policy [P]: 2 SCTs from distinct logs for certificates valid up
  to 180 days, 3 beyond.
  https://googlechrome.github.io/CertificateTransparency/ct_policy.html
- Let's Encrypt removed OCSP URLs from certificates on 7 May 2025 and shut its
  OCSP responders down on 6 August 2025 [P]; certificates carry CRL URLs
  instead.
  https://letsencrypt.org/2024/12/05/ending-ocsp/
  https://letsencrypt.org/2025/08/06/ocsp-service-has-reached-end-of-life

**Used here** [D]: leaf + intermediate sent, root at the client; two embedded
SCTs; no OCSP staple; Baseline Requirements extensions (see gen_certs.sh).
This gives 5 signatures and 2 public keys per handshake.

## Network paths

**WebPageTest connectivity profiles** (all with 0% loss) [P]
https://github.com/catchpoint/WebPageTest/blob/master/www/settings/connectivity.ini.sample

| Profile | Down / Up | RTT |
|---|---|---|
| FIOS | 20 / 5 Mbit/s | 4 ms |
| Cable | 5 / 1 Mbit/s | 28 ms |
| DSL | 1.5 Mbit/s / 384 kbit/s | 50 ms |
| 4G Fast | 10.24 / 10.24 Mbit/s | 40 ms |
| LTE | 12 / 12 Mbit/s | 70 ms |
| 4G | 9 / 9 Mbit/s | 170 ms |
| 3G Fast | 1.6 Mbit/s / 768 kbit/s | 150 ms |
| 3G | 1.6 Mbit/s / 768 kbit/s | 300 ms |

**Browser tooling**

- Lighthouse default `mobileSlow4G`: 150 ms RTT, 1.6 Mbit/s down,
  750 kbit/s up, "roughly the 75th percentile of 4G connections" [P].
  https://github.com/GoogleChrome/lighthouse/blob/main/core/config/constants.js
- Chrome DevTools [P]: "Slow 4G" targets 150 ms and 1.6 Mbit/s / 750 kbit/s;
  "Fast 4G" targets 60 ms and 9 / 1.5 Mbit/s. DevTools throttles per request
  and applies multipliers, so use the target values with netem [D].
  https://github.com/ChromeDevTools/devtools-frontend/blob/main/front_end/core/sdk/NetworkManager.ts

**Measured RTTs**

- FCC Measuring Broadband America, 13th report [P]: median idle RTT is 7–14 ms
  for fiber, 12–24 ms for cable and 23–34 ms for DSL.
  https://data.fcc.gov/download/measuring-broadband-america/2023/2023-Fixed-Measuring-Broadband-America-Report.pdf
- LTE, Huang et al., SIGCOMM 2013 [P]: RTT p5/p50/p95 of 30/70/467 ms and a
  median downlink of 9.2 Mbit/s.
  https://web.eecs.umich.edu/~zmao/Papers/lte_sigcomm13.pdf
- 5G NSA, Xu et al., SIGCOMM 2020 [P]: mean one-way latency 21.8 ms.
  https://www.cs.princeton.edu/courses/archive/spring21/cos563/papers/5G_measurement.pdf

**Measured loss**

- Google, Flach et al., SIGCOMM 2013 [P]: 10% of TCP connections saw at least
  one loss, with an average retransmission rate of 2.5%.
  https://raghavan.usc.edu//papers/latency-sigcomm13.pdf
- LTE, Huang et al. [P]: median downlink retransmission rate 0.06%.
- FCC MBA [P]: 0–4% of subscribers per ISP see ≥1% loss at peak times.
- Firefox telemetry, cited by Paquin [S]: 89% of samples below 1% loss, 95%
  below 4.3%.

**Loss rates used in PQ TLS papers**

- Paquin: 0–20%.
- Raavi (ISC 2022): 0–40% (https://par.nsf.gov/servlets/purl/10423198).
- Kampanakis: 0, 1, 3, 5, 10%.
- Sosnowski (CoNEXT 2023): 10% (https://doi.org/10.1145/3624354.3630585).
- Sikeridis argue that high rates are "not very common on the Internet
  today".

## Real versus emulated networks

- Paquin et al. chose their emulated RTTs to match Azure inter-region RTTs
  (about 6, 31, 70 and 199 ms) and re-ran over the Internet [P].
- Sikeridis et al. measured on the real Internet (GCP regions) only, with
  3,000 handshakes spread over a full day [P].
- Kampanakis & Weibel (NIST 6th PQC conference, 2025) served real pages from
  AWS and measured them with webpagetest.org [P].
  https://csrc.nist.gov/csrc/media/events/2025/sixth-pqc-standardization-conference/(yet%20another)%20analysis%20of%20mlwes%20performance%20impact.pdf
- Emulated only, read in December 2026 [P]:
  - Kampanakis & Childs-Klein (MADWeb 2024): "Linux namespaces in a
    Ubuntu 22.04 virtual machine instance", joined by veth pairs, netem
    in between, one EC2 t2.medium; the setup here, "following the same
    rationale" as Paquin et al.
  - Schwabe, Stebila, Wiggers, KEMTLS (ACM CCS 2020): network namespaces
    and NetEm, "the same methodology as" Paquin et al.
  - Raavi et al. (ISC 2022): client and server VMs on one physical
    machine, tc/netem. Their reasons: it excludes the noise between a
    local client and a remote server, and it allows controlling drop
    rates and delays.
  - Montenegro, Rios, Bonilla (Computer Networks 2026): Docker
    containers on one physical server, network conditions with Pumba.
  - Kempf et al. (IFIP Networking 2024): bare-metal testbed, RTT below
    0.1 ms; no Internet paths.
  - Sosnowski et al. (CoNEXT 2023 companion): a 3-node hardware testbed
    with netem (from the authors' artifact site; the paper's text was
    not extracted).
- Real paths [P]: Sikeridis et al. (above; a local machine and GCP
  n1-standard-2 instances) and Celi et al., "Implementing and Measuring
  KEMTLS" (LATINCRYPT 2021: "a distributed network that is subject to
  actual Internet traffic conditions and that spans two continents";
  they describe the original KEMTLS paper's benchmarks as "over emulated
  networks").
- Raavi et al. followed their emulated QUIC study with "Post-quantum QUIC
  protocol in cloud networking" (EuCNC/6G Summit 2023), servers in
  several locations [S: cited by Montenegro et al.].
- So [D]: of the ten papers above read in the primary source, six
  emulated only, including the closest to this benchmark (Kampanakis &
  Childs-Klein) and the one at the most selective venue (KEMTLS, CCS). Real paths appear where the
  claim is about deployment (Sikeridis, Celi, Kampanakis & Weibel) or as
  a second check (Paquin). None of these appeared at a measurement venue
  (IMC, PAM, TMA).
- Mahimahi (USENIX ATC 2015) replays cellular traces (Verizon, T-Mobile,
  AT&T LTE; US, 2012–13) [P].
  https://github.com/ravinet/mahimahi/tree/master/traces
- netem pitfalls (man page; Jurgelionis et al., ICCCN 2011) [P]:
  - jitter reorders packets unless a `pfifo` child is added;
  - the old correlated-loss mode is flawed: use `loss gemodel` or
    `loss state`;
  - rate shaping is limited by timer granularity;
  - the default queue `limit` is 1000 packets.

## QUIC-specific factors

- **RFC requirements** [P]:
  - RFC 9000 §8.1: the 3× anti-amplification limit;
  - RFC 9001 §4.4: chain size is "critical to performance in QUIC";
  - RFC 9002 §7.2: initial window 10 × max datagram size, at most 14,720 B;
    kInitialRtt is 333 ms.
- **Fastly 2020** [P]: the certificate budget is 3,333–4,356 B for client
  Initials of 1200–1452 B; 40–44% of chains exceed it uncompressed.
  https://www.fastly.com/blog/quic-handshake-tls-compression-certificates-extension-study
- **Nawrocki et al., CoNEXT 2022** [P]:
  - 35% of QUIC server certificates exceed the amplification limit;
  - Firefox's client Initial is 1357 B, Chromium's 1250 B.
  https://arxiv.org/abs/2211.02421
- **NIST NCCoE SP 1800-38C preliminary draft** (s2n-quic, about 60 ms RTT)
  [P]:
  - a 10 KB chain costs one extra round trip, 22 KB two;
  - with the limits raised, a 65–70 ms penalty remained from **pacing with
    the 333 ms initial RTT**, and it disappeared at an initial RTT of 50 ms.
  https://www.nccoe.nist.gov/sites/default/files/2023-12/pqc-migration-nist-sp-1800-38c-preliminary-draft.pdf
- **Cloudflare, "Sizing up post-quantum signatures"** (TCP only) [P]:
  - with Cloudflare's initial window of 30 packets, there is a wall at about
    40 kB of extra data;
  - with a window of 10 it would be at about 10 kB.
  https://blog.cloudflare.com/sizing-up-post-quantum-signatures/
- **Chrome's Kyber rollout** [P]: the two-packet ClientHello added 4% median
  latency on desktop.
- **Mitigations**:
  - certificate compression (RFC 8879);
  - intermediate suppression, which brings ML-DSA-44 under 13 kB [P]
    (https://blog.cloudflare.com/pq-2024);
  - abridged certificates (draft-ietf-tls-cert-abridge, expired);
  - Merkle Tree Certificates (draft-ietf-plants-merkle-tree-certs-08). A
    Chrome/Cloudflare experiment measured p50 105 vs 116 ms with them [P].
    https://datatracker.ietf.org/meeting/125/materials/slides-125-plants-mtc-experiment-early-results-01

## Client padding and the amplification limit

Nothing has been standardized; the proposals are mailing-list ideas.

- **RFC 9000 §8.1** [P]: servers "MUST count all of the payload bytes
  received in datagrams that are uniquely attributed to a single connection.
  This includes datagrams that contain packets that are successfully
  processed and datagrams that contain packets that are all discarded."
- **Huitema, QUIC WG list, 31 March 2023** [P]: "The client could send a 1200
  bytes initial, immediately followed by an 8KB initial MTU Probe. If the
  probe arrives, the server gets extra anti-amplification credits"; a 1500
  byte probe gives "4.5KB of extra credits", enough for one round trip if the
  server's flight is under 8.1 KB; "a neat trick, which does not require any
  change in the standard". Caveat: the 8 KB probe may be dropped.
  https://mid.mail-archive.com/quic@ietf.org/msg02775.html
- **Tuexen's reply and Huitema, 1 April 2023** [P]: the initial window still
  limits the server: "sending large packets takes care of the amplification
  limit, but does not lift the congestion control limits" (and the server
  keeps 1200-byte packets until it probes the path MTU itself).
  https://mid.mail-archive.com/quic@ietf.org/msg02776.html
  https://mid.mail-archive.com/quic@ietf.org/msg02777.html
- **Huitema, forwarded by Kampanakis to the TLS list, 10 November 2024** [P]:
  "the QUIC handshake will require an extra RTT: if the server flight is
  larger than 3 times the Client Hello"; "Clients could try to mitigate the
  amplification limit by repeating the Client Hello several time, but they
  typically don't do that today."
  https://mail-archive.com/tls@ietf.org/msg18663.html
- **Raising the factor** [P]: Kampanakis floated "Tweaking the amplification
  window to 10-15x" (QUIC list, December 2023); Thomson: "increasing
  amplification by a factor of 3-5 over our existing value (3x) seems
  unwise"; Kampanakis: amplification "is unique to QUIC, DTLS", tokens are
  "not a general solution". No conclusion.
  https://mail-archive.com/quic@ietf.org/msg03090.html
  https://mail-archive.com/quic@ietf.org/msg03093.html
- **Nawrocki et al., CoNEXT 2022** [P, sections 2–4]: browsers' Initials are
  1250 (Chromium) to 1357 bytes (Firefox); growing them from 1200 to 1472
  bytes shifted only about 1% of handshakes to one round trip (classical
  chains of 2022). Their recommendations (certificate compression,
  coalescing, counting padding and resends toward the limit) were read only
  in summary [S].
  https://arxiv.org/abs/2211.02421
- **Kempf et al., IFIP Networking 2024** [P]: "By using larger MTU values, the
  ClientHello can be padded to larger sizes, which can mitigate this issue."
  https://arxiv.org/abs/2405.09264
- **NIST SP 1800-38C preliminary draft** [P], section 7.3: avoiding the extra
  round trips needs a much larger amplification window ("which increases
  amplification attack risks"), a larger initial window and a realistic
  initial RTT; other options are trimming the authentication data and
  validation tokens.

- **Address validation** [P]: a server can lift the limit by validating the
  client's address: with a Retry, which costs a round trip (RFC 9000
  §8.1.2), or with a token from an earlier connection sent in a NEW_TOKEN
  frame and presented in the client's first Initial (§8.1.3). quiche
  implements Retry but not NEW_TOKEN ("NewToken frames are never sent by
  quiche", quiche/src/lib.rs). Kampanakis: tokens are "not a general
  solution" (first visits); NIST lists "validation tokens" among the
  options.

**Measured here** [D] (work/fit, 5–20 runs per cell; README, "Transport
strategies"): padding is free while it crosses the uplink within about one
round trip, and costs roughly (padding bytes × 8 / uplink rate − RTT)
beyond that — e.g. 5 datagrams cost a classical handshake 19 ms at 20 ms RTT
and 1 Mbit/s up, 59 ms at 500 kbit/s; none on the five benchmark paths.
Under 5% and 10% loss, padding beyond the exact fit did not help.

## Repetitions

- About 1,000 connections per configuration is common: Kampanakis, Sikeridis,
  Raavi, NCCoE.
- Paquin used 4,500–6,000 samples per point.
- Report p50/p75/p90; p95/p99 need several thousand samples.
- Interleave configurations to avoid drift between batches (Paquin;
  Cloudflare's second experiment).

## How results are presented

Collected in December 2026 from the papers' figures [P]. Paquin et al. could
not be downloaded.

**Kampanakis & Childs-Klein, MADWeb 2024** [P] (TLS over TCP):

- Handshake time as grouped bars per percentile (50th, 75th, 90th):
  classical against PQ chains of 8 and 16 KB, one panel per loss rate or
  RTT (Figs. 3, 4a, 5a-b, 6).
- The same as a % increase over classical (Figs. 5c, 7).
- The TTLB % increase over classical against the response size (0-200 KiB),
  one line per percentile, one panel per loss rate (Figs. 4b, 10, 12), and
  at 300 KiB as tables (Tables II, III).
- CDFs on linear axes: handshake time per chain size and loss rate (Fig. 8),
  TTLB per loss rate (Figs. 13, 14).

**Sikeridis et al., NDSS 2020** [P]:

- Mean ± standard deviation bars per signature algorithm, for one and two
  intermediates (Figs. 3, 7a).
- Empirical CDFs (Figs. 4, 7b).
- Cumulative bytes over 200 handshakes, and the mean certificate transfer
  time (Figs. 6, 8).
- Handshake time from clients around the world (Fig. 9); server connections
  per second (Figs. 11, 12).

**Raavi et al., ISC 2022** [P]: the mean with 95% confidence intervals per
algorithm (Fig. 1); handshake time against the drop rate (0-40%), one line
per algorithm, TCP/TLS and QUIC side by side (Fig. 2).

**Montenegro, Rios, Bonilla, Computer Networks 2026** [P]:

- Violin plots per key exchange, TLS and QUIC side by side, one figure per
  security level (Figs. 3-5).
- The same grouped by added delay, with tables of the coefficient of
  variation, the share of outliers and a slope (Figs. 7-9).
- Handshake bytes (Fig. 6).
- Uniform loss (5, 10, 20%) as tables only: the change from no loss to 20%,
  and a regression slope in ms per 1% loss (Tables 9, 10).
- Gilbert-Elliott loss as violins on a log10 axis (Figs. 10, 11).

https://www.nics.uma.es/wp-content/papers/Monte2026pqc.pdf

**Sosnowski et al., CoNEXT 2023** [P]:

- Medians only.
- How far each key-agreement and signature pair's latency deviates from the
  sum of its parts, as dot plots per level (Fig. 3).
- Algorithms ranked by log latency (Fig. 4).
- A white-box table of CPU cost and packets (Table 3).

**Kempf et al., IFIP Networking 2024** [P]: boxplots (median, mean,
quartiles) of goodput; tables of median TTFB and handshake packet counts;
key sizes by NIST level.

**Nawrocki et al., CoNEXT 2022** [P] (classical chains, measured on the
Internet):

- Handshake outcome (1-RTT, Retry, multi-RTT, amplifying) as stacked bars
  against the client's Initial size (Fig. 3).
- Certificate chain sizes as stacked horizontal bars, with dotted lines at
  3× the Initial (Fig. 7).
- A CDF of the amplification factor, with a line at 3×.

**NIST NCCoE SP 1800-38C preliminary draft** [P] (s2n-quic):

- QUIC connection time per configuration, with brackets marking "1 extra
  RTT due to Initial Congestion Window / Amplification Protection" and the
  65 ms pacing delay (Figs. 4, 5).
- Fig. 5 crosses the amplification budget (3.6 or 20 KB), the initial window
  (14 or 25 KB) and the initial RTT (333 or 50 ms).

**Cloudflare** [P]:

- "Sizing up post-quantum signatures" (2021): handshake time (weighted
  median and 75th percentile) against added dummy kB, absolute and as %
  slowdown over a control, showing the wall at about 40 kB; and missing
  requests against added kB.
- 2024 posts: signature tables normalized to a baseline algorithm.

**Conventions** [D]:

- Medians and percentiles (50th/75th/90th) are more common than means; means
  appear with a standard deviation (Sikeridis) or a 95% interval (Raavi).
- The PQ cost is shown as a % increase over a classical baseline on the same
  stack.
- Papers that measure both protocols put TLS-over-TCP and QUIC side by side.
- No paper reports handshakes that stall; Montenegro counts outliers.

**Used here** [D] (`plot.py`, `plot_transition.py`, `plot_literature.py`):

- **plot.py:** `webpki-ttfb-1KB` and `webpki-ttlb-1MB` are Sikeridis's
  mean ± std bars, but with the median, plus p90 and p99 markers.
- **plot_transition.py:**
  - `transition-1-flight` follows Nawrocki's Fig. 7: sizes against the
    limits.
  - `transition-2-round-trips` and `transition-3-ttfb` answer the question
    of NCCoE's Figs. 4-5 (which setting removes which round trip), for five
    strategies and four paths.
  - `transition-4-stalls` has no counterpart.
- **plot_literature.py:**
  - `literature-1-size` is Kampanakis's Figs. 10 and 12, with lines per
    strategy instead of percentile and panels per path instead of loss rate.
  - `literature-2-loss` is Raavi's Fig. 2, with medians and their
    distribution-free 95% intervals instead of means.
  - `literature-3-cdf` is Kampanakis's Figs. 13-14 and Sikeridis's Fig. 4,
    with time on a log axis and the y-axis on a logit scale, so the slowest
    few percent show.

**Not read**: Rigon et al., CNS 2025
(https://researchr.org/publication/RigonFCF25); Souvatzidaki & Limniotis,
Cryptography 9(4), 2025 (https://www.mdpi.com/2410-387X/9/4/73).

## Unverified

- Ookla 2025 global median latencies (fixed about 9 ms, mobile about 25 ms):
  press summaries only.
- The Firefox loss telemetry: taken from Paquin's citation.
- "About 1.5% slower per kB": from Cloudflare slides, not the 2021 blog.
- The NCCoE figures come from a preliminary draft.
