# PQ TLS over QUIC: benchmark report

## Final summary, 2 December 2026

**All runs are done.** About 1.24 million runs over unmodified upstream quiche (ac43c0d2) with BoringSSL. Paths are emulated with netem in network namespaces.

| Experiment | Runs | Failed | Finished |
|---|---|---|---|
| knobs, loss-irtt, baselines, suites, loss (bare chains) | 213,000 | 332 | 25–26 Nov |
| webpki (3×3 suite grid × 5 strategies × 5 paths × 5 sizes) | 765,000 | 0 | 30 Nov, 08:02 |
| webpki-baselines | 30,000 | 0 | 30 Nov, 09:20 |
| webpki-loss | 180,000 | 518 | 2 Dec, 00:09 |
| stall | 48,000 | 283 | 2 Dec, 07:39 |

The five transport strategies:

| Strategy | Amplification factor | Initial window | Other |
|---|---|---|---|
| strict (RFC 9000 / 9002) | 3 | 10 | |
| lax | 20 | 30 | |
| padded | 6 | 30 | exact-fit client padding |
| token | 1000 (emulated NEW_TOKEN) | 10 | |
| retry | real Retry | 30 | |

**1. A one-round-trip PQ handshake needs the server's flight to fit in both limits.**

- With realistic WebPKI chains, the full-PQ server flight is 18.5 KB at L1, 24.6 KB at L3 and 33.5 KB at L5. Under strict, that costs +1 RTT at L1, and +2 RTT at L3 and L5 (handshakes of 2, 3 and 3 RTT on longhaul, against 1 for classical).
- **lax and padded give one round trip on every path, at every level.** The handshake takes about 1.2 RTT.
- **padded matches lax** in every cell. Exact-fit padding to amplification factor 6 is enough, at no latency cost, even on slow4g.
- **token** lifts the amplification limit but keeps a window of 10, so full PQ still takes 2 RTT.
- **retry** adds 1 RTT to every suite.
- **pq-kex** (ML-KEM with a classical signature) never adds a round trip.

TTFB for a 1 KB response, full PQ against classical at the same level:

| | lan | broadband | lte | slow4g | longhaul |
|---|---|---|---|---|---|
| L1-pq, strict | +82% | +51% | +55% | +65% | +50% |
| L1-pq, lax/padded | +76% | +3% | +9% | +26% | +0% |
| L5-pq, strict | −72% | +70% | +89% | +102% | +95% |
| L5-pq, lax/padded | −73% | −10% | +8% | +45% | −2% |
| L5-pq, token | −72% | +31% | +48% | +77% | +47% |

- What remains under lax and padded is the time to send the flight on rate-limited links: 12 Mbit/s on lte, 1.6 Mbit/s on slow4g.
- On lan, the differences are CPU time, and ML-DSA signs faster than ECDSA P-384 or P-521.
- An initial window of 30 also shortens 1 MB downloads for every suite: by 46 ms on broadband, 83 ms on lte, 77 ms on slow4g and 380 ms on longhaul.
- **Classical RSA-3072** with a WebPKI chain also needs 2 RTT under strict, like ML-DSA-44. token fixes it; RSA-2048, ECDSA and Ed25519 fit in 1 RTT.

**2. The handshake stall is caused by the congestion window, not the amplification limit.**

The stall is the loop of ≥ 20 PTOs diagnosed earlier with qlog: the lost Initial's retransmission is blocked by the congestion window, and the probes go only to the Handshake space.

**The stall experiment** (wan-50ms, bare chains, 2,000 runs per cell, 20 s deadline) counts stalled runs, including those that connected late, out of 4,000 runs (5% and 10% loss together):

| | default (3, 10) | amplification only (1000, 10) | window only (3, 1000) | both (1000, 1000) |
|---|---|---|---|---|
| L1-pq | 31 | 127 | 0 | 0 |
| L3-pq | 57 | 77 | 0 | 0 |
| L5-pq | 54 | 67 | 0 | 0 |

- **Lifting the window removes the stall entirely**: 0 in 24,000 runs.
- **Lifting only the amplification limit makes the stall more frequent**, up to 4× for L1-pq: the server can then fill its window at once.
- With the amplification limit alone lifted, another 44 runs missed the deadline with a handful of backed-off PTOs.

**webpki-loss** (35 KB responses, 3 paths × 6 loss models, 500 runs per cell) shows the same pattern. Each cell is failed + late runs:

| | strict | lax | padded | token | retry |
|---|---|---|---|---|---|
| L1-pq | 213 + 23 (2.6%) | 0 | 0 | 137 + 40 (2.0%) | 1 (0.01%) |
| L5-pq | 24 + 202 (2.5%) | 8 + 77 (0.9%) | 5 + 79 (0.9%) | 17 + 97 (1.3%) | 4 + 75 (0.9%) |
| L1-classical, L1-pq-kex | 0 | 0 | 0 | 0 | 0 |

- A window of 30 is enough for L1-pq's 18.5 KB flight.
- It is not quite enough for L5-pq's 33.5 KB flight, about 28 datagrams.
- Most L5-pq stalls end in a connection after 2–60 s (median 16 s), so the failure counts and the stall tables below undercount them.
- Under loss, lax and padded keep their round trip of advantage. At 5% loss, L5-pq's median TTFB moves from strict to lax as follows:
  - broadband: 157 → 97 ms;
  - lte: 366 → 237 ms;
  - slow4g: 872 → 651 ms.

**3. Other findings**

- **Under random loss, classical has the worst TTFB tail.**
  - About 10% of classical handshakes at 5% loss wait one full PTO, about 1 s from the 333 ms initial RTT. PQ suites see about 1%.
  - At 5% loss on broadband, the p90 TTFB is 1,063 ms for classical and 269–299 ms for PQ.
  - The likely reason: a lost one-datagram flight has no RTT sample yet. Multi-datagram PQ flights get the surviving datagrams acknowledged and recover in about one RTT.
- **Large-response TTLB can understate the PQ handshake cost** under an initial window of 10. quiche's Cubic grows the window only when the sender isn't app-limited, and an amplification-limited server is app-limited.
  - So a PQ flight that fills the window gives the transfer that follows a 1 RTT head start.
  - For L5-pq on longhaul under strict, TTFB is +392 ms but 1 MB TTLB only +206 ms.
- **109 other failures in webpki-loss** (0.06%), across all suites including classical. The handshake reached the client's 10 s idle timeout after 3 PTOs, 100 of them under bursty loss.
  - retry has the most, 51.
- **On lan, retry costs classical and pq-kex 3–13%** (under 1.5 ms). This is still unexplained.

**Not done:** nothing is committed. The upstream issue draft about the stall (`work/livelock/upstream-issue-draft.md`) hasn't been filed. These are your decisions.

1234867 successful runs, 1133 failed.

## Summary: "webpki", WebPKI chains (2 SCTs), strict (amplification factor 3, initial window 10 packets)

Medians in milliseconds; in brackets the difference to the classical suite of the same level.

**TTFB, 1KB response**

| Suite | lan | broadband | lte | slow4g | longhaul |
|---|---|---|---|---|---|
| L1-classical | 1.3 | 62.6 | 144.9 | 346.5 | 401.9 |
| L1-pq-kex | 1.5 (+17%) | 63.3 (+1%) | 146.6 (+1%) | 373.0 (+8%) | 402.1 (+0%) |
| L1-pq | 2.4 (+82%) | 94.9 (+51%) | 224.6 (+55%) | 570.6 (+65%) | 603.6 (+50%) |
| L3-classical | 5.5 | 66.8 | 148.8 | 350.4 | 406.1 |
| L3-pq | 2.9 (-47%) | 124.6 (+87%) | 288.4 (+94%) | 670.3 (+91%) | 803.7 (+98%) |
| L5-classical | 12.6 | 73.9 | 156.4 | 354.7 | 413.1 |
| L5-pq | 3.5 (-72%) | 125.9 (+70%) | 295.2 (+89%) | 718.2 (+102%) | 804.9 (+95%) |
| L3-pq-kex | 3.7 (-34%) | 65.4 (-2%) | 148.9 (+0%) | 373.6 (+7%) | 404.3 (-0%) |
| L5-pq-kex | 7.3 (-42%) | 68.5 (-7%) | 153.0 (-2%) | 375.6 (+6%) | 407.8 (-1%) |

**TTLB, 1MB response**

| Suite | lan | broadband | lte | slow4g | longhaul |
|---|---|---|---|---|---|
| L1-classical | 10.0 | 265.1 | 1010.7 | 6085.1 | 1619.4 |
| L1-pq-kex | 10.2 (+2%) | 265.8 (+0%) | 1012.5 (+0%) | 6111.5 (+0%) | 1619.6 (+0%) |
| L1-pq | 11.2 (+12%) | 293.9 (+11%) | 1098.3 (+9%) | 6270.3 (+3%) | 1821.1 (+12%) |
| L3-classical | 14.3 | 269.3 | 1014.7 | 6088.9 | 1623.6 |
| L3-pq | 11.8 (-18%) | 316.7 (+18%) | 1136.4 (+12%) | 6387.3 (+5%) | 2006.8 (+24%) |
| L5-classical | 21.3 | 276.4 | 1022.3 | 6093.2 | 1630.6 |
| L5-pq | 11.9 (-44%) | 304.3 (+10%) | 1119.4 (+10%) | 6406.9 (+5%) | 1836.8 (+13%) |
| L3-pq-kex | 12.1 (-16%) | 267.9 (-1%) | 1014.8 (+0%) | 6112.1 (+0%) | 1621.8 (-0%) |
| L5-pq-kex | 15.7 (-26%) | 271.1 (-2%) | 1018.9 (-0%) | 6114.2 (+0%) | 1625.3 (-0%) |

## Summary: "webpki", WebPKI chains (2 SCTs), lax (amplification factor 20, initial window 30 packets)

Medians in milliseconds; in brackets the difference to the classical suite of the same level.

**TTFB, 1KB response**

| Suite | lan | broadband | lte | slow4g | longhaul |
|---|---|---|---|---|---|
| L1-classical | 1.3 | 62.6 | 144.9 | 346.6 | 401.9 |
| L1-pq-kex | 1.5 (+17%) | 63.3 (+1%) | 146.6 (+1%) | 373.0 (+8%) | 402.1 (+0%) |
| L1-pq | 2.3 (+76%) | 64.5 (+3%) | 157.7 (+9%) | 437.3 (+26%) | 403.7 (+0%) |
| L3-classical | 5.5 | 66.8 | 148.8 | 350.4 | 406.1 |
| L3-pq | 2.8 (-49%) | 65.4 (-2%) | 162.3 (+9%) | 469.2 (+34%) | 404.7 (-0%) |
| L5-classical | 12.6 | 73.8 | 156.4 | 354.7 | 413.1 |
| L5-pq | 3.4 (-73%) | 66.7 (-10%) | 168.9 (+8%) | 515.4 (+45%) | 405.9 (-2%) |
| L3-pq-kex | 3.7 (-34%) | 65.4 (-2%) | 148.9 (+0%) | 373.6 (+7%) | 404.3 (-0%) |
| L5-pq-kex | 7.3 (-42%) | 68.5 (-7%) | 153.0 (-2%) | 375.6 (+6%) | 407.8 (-1%) |

**TTLB, 1MB response**

| Suite | lan | broadband | lte | slow4g | longhaul |
|---|---|---|---|---|---|
| L1-classical | 9.8 | 219.3 | 927.9 | 6008.4 | 1238.8 |
| L1-pq-kex | 9.7 (-1%) | 220.0 (+0%) | 929.6 (+0%) | 6035.3 (+0%) | 1239.0 (+0%) |
| L1-pq | 10.7 (+10%) | 221.1 (+1%) | 940.6 (+1%) | 6099.6 (+2%) | 1240.6 (+0%) |
| L3-classical | 13.9 | 223.4 | 931.8 | 6012.3 | 1242.9 |
| L3-pq | 10.9 (-22%) | 222.1 (-1%) | 945.3 (+1%) | 6131.5 (+2%) | 1241.6 (-0%) |
| L5-classical | 20.5 | 230.5 | 939.4 | 6016.5 | 1250.0 |
| L5-pq | 11.8 (-43%) | 223.3 (-3%) | 951.9 (+1%) | 6177.6 (+3%) | 1242.7 (-1%) |
| L3-pq-kex | 12.0 (-14%) | 222.0 (-1%) | 931.9 (+0%) | 6035.8 (+0%) | 1241.1 (-0%) |
| L5-pq-kex | 15.7 (-24%) | 225.2 (-2%) | 936.0 (-0%) | 6037.9 (+0%) | 1244.6 (-0%) |

## Summary: "webpki", WebPKI chains (2 SCTs), padded (amplification factor 6, initial window 30 packets, client first flight padded per suite)

Medians in milliseconds; in brackets the difference to the classical suite of the same level.

**TTFB, 1KB response**

| Suite | lan | broadband | lte | slow4g | longhaul |
|---|---|---|---|---|---|
| L1-classical | 1.3 | 62.6 | 144.9 | 346.6 | 401.9 |
| L1-pq-kex | 1.5 (+17%) | 63.3 (+1%) | 146.6 (+1%) | 373.0 (+8%) | 402.1 (+0%) |
| L1-pq | 2.3 (+75%) | 64.5 (+3%) | 157.7 (+9%) | 437.3 (+26%) | 403.8 (+0%) |
| L3-classical | 5.5 | 66.8 | 148.8 | 350.4 | 406.1 |
| L3-pq | 2.8 (-49%) | 65.4 (-2%) | 162.3 (+9%) | 469.2 (+34%) | 404.7 (-0%) |
| L5-classical | 12.6 | 73.9 | 156.4 | 354.7 | 413.1 |
| L5-pq | 3.4 (-73%) | 66.7 (-10%) | 168.9 (+8%) | 515.3 (+45%) | 405.9 (-2%) |
| L3-pq-kex | 3.7 (-33%) | 65.4 (-2%) | 148.9 (+0%) | 373.6 (+7%) | 404.3 (-0%) |
| L5-pq-kex | 7.3 (-42%) | 68.5 (-7%) | 153.0 (-2%) | 375.6 (+6%) | 407.8 (-1%) |

**TTLB, 1MB response**

| Suite | lan | broadband | lte | slow4g | longhaul |
|---|---|---|---|---|---|
| L1-classical | 9.5 | 219.2 | 927.9 | 6008.4 | 1238.7 |
| L1-pq-kex | 10.0 (+5%) | 219.9 (+0%) | 929.6 (+0%) | 6035.3 (+0%) | 1239.0 (+0%) |
| L1-pq | 10.8 (+13%) | 221.2 (+1%) | 940.6 (+1%) | 6099.6 (+2%) | 1240.6 (+0%) |
| L3-classical | 13.7 | 223.5 | 931.8 | 6012.3 | 1242.9 |
| L3-pq | 11.1 (-19%) | 222.1 (-1%) | 945.3 (+1%) | 6131.5 (+2%) | 1241.5 (-0%) |
| L5-classical | 20.8 | 230.5 | 939.4 | 6016.5 | 1250.0 |
| L5-pq | 11.5 (-45%) | 223.4 (-3%) | 951.9 (+1%) | 6177.6 (+3%) | 1242.8 (-1%) |
| L3-pq-kex | 11.9 (-13%) | 222.0 (-1%) | 931.9 (+0%) | 6035.8 (+0%) | 1241.1 (-0%) |
| L5-pq-kex | 15.6 (-25%) | 225.3 (-2%) | 936.0 (-0%) | 6037.9 (+0%) | 1244.7 (-0%) |

## Summary: "webpki", WebPKI chains (2 SCTs), token (address validated by a token (emulated: amplification factor 1000), initial window 10 packets)

Medians in milliseconds; in brackets the difference to the classical suite of the same level.

**TTFB, 1KB response**

| Suite | lan | broadband | lte | slow4g | longhaul |
|---|---|---|---|---|---|
| L1-classical | 1.3 | 62.6 | 144.9 | 346.5 | 401.9 |
| L1-pq-kex | 1.5 (+16%) | 63.3 (+1%) | 146.6 (+1%) | 373.0 (+8%) | 402.1 (+0%) |
| L1-pq | 2.4 (+79%) | 94.6 (+51%) | 220.4 (+52%) | 545.0 (+57%) | 603.2 (+50%) |
| L3-classical | 5.5 | 66.8 | 148.8 | 350.4 | 406.1 |
| L3-pq | 2.9 (-48%) | 95.5 (+43%) | 225.2 (+51%) | 578.0 (+65%) | 604.1 (+49%) |
| L5-classical | 12.6 | 73.8 | 156.4 | 354.7 | 413.1 |
| L5-pq | 3.5 (-72%) | 96.7 (+31%) | 232.1 (+48%) | 626.6 (+77%) | 605.3 (+47%) |
| L3-pq-kex | 3.7 (-33%) | 65.4 (-2%) | 148.9 (+0%) | 373.6 (+7%) | 404.3 (-0%) |
| L5-pq-kex | 7.3 (-42%) | 68.5 (-7%) | 153.0 (-2%) | 375.6 (+6%) | 407.8 (-1%) |

**TTLB, 1MB response**

| Suite | lan | broadband | lte | slow4g | longhaul |
|---|---|---|---|---|---|
| L1-classical | 9.9 | 265.1 | 1010.7 | 6085.1 | 1619.4 |
| L1-pq-kex | 10.4 (+4%) | 265.8 (+0%) | 1012.5 (+0%) | 6111.5 (+0%) | 1619.6 (+0%) |
| L1-pq | 11.1 (+11%) | 289.9 (+9%) | 1085.3 (+7%) | 6221.9 (+2%) | 1642.7 (+1%) |
| L3-classical | 14.0 | 269.3 | 1014.7 | 6088.9 | 1623.5 |
| L3-pq | 11.6 (-17%) | 284.0 (+5%) | 1064.8 (+5%) | 6285.6 (+3%) | 1643.0 (+1%) |
| L5-classical | 21.5 | 276.4 | 1022.3 | 6093.2 | 1630.6 |
| L5-pq | 12.4 (-42%) | 273.5 (-1%) | 1048.6 (+3%) | 6304.9 (+3%) | 1630.4 (-0%) |
| L3-pq-kex | 12.4 (-12%) | 267.9 (-1%) | 1014.8 (+0%) | 6112.1 (+0%) | 1621.7 (-0%) |
| L5-pq-kex | 15.8 (-27%) | 271.0 (-2%) | 1018.9 (-0%) | 6114.1 (+0%) | 1625.2 (-0%) |

## Summary: "webpki", WebPKI chains (2 SCTs), retry (address validated by a Retry, initial window 30 packets)

Medians in milliseconds; in brackets the difference to the classical suite of the same level.

**TTFB, 1KB response**

| Suite | lan | broadband | lte | slow4g | longhaul |
|---|---|---|---|---|---|
| L1-classical | 1.4 | 93.3 | 216.0 | 510.7 | 602.3 |
| L1-pq-kex | 1.7 (+20%) | 94.1 (+1%) | 217.8 (+1%) | 537.2 (+5%) | 602.6 (+0%) |
| L1-pq | 2.5 (+73%) | 95.3 (+2%) | 228.9 (+6%) | 601.6 (+18%) | 604.2 (+0%) |
| L3-classical | 6.2 | 98.0 | 220.5 | 515.0 | 607.0 |
| L3-pq | 3.0 (-51%) | 96.2 (-2%) | 233.5 (+6%) | 633.5 (+23%) | 605.1 (-0%) |
| L5-classical | 14.0 | 105.9 | 228.9 | 520.2 | 614.9 |
| L5-pq | 3.6 (-75%) | 97.5 (-8%) | 240.1 (+5%) | 679.7 (+31%) | 606.3 (-1%) |
| L3-pq-kex | 3.9 (-37%) | 96.2 (-2%) | 220.1 (-0%) | 537.8 (+4%) | 604.7 (-0%) |
| L5-pq-kex | 7.4 (-47%) | 99.3 (-6%) | 224.2 (-2%) | 539.8 (+4%) | 608.2 (-1%) |

**TTLB, 1MB response**

| Suite | lan | broadband | lte | slow4g | longhaul |
|---|---|---|---|---|---|
| L1-classical | 9.6 | 250.0 | 999.0 | 6172.5 | 1439.1 |
| L1-pq-kex | 10.2 (+6%) | 250.7 (+0%) | 1000.8 (+0%) | 6199.5 (+0%) | 1439.4 (+0%) |
| L1-pq | 11.0 (+15%) | 251.9 (+1%) | 1011.9 (+1%) | 6263.9 (+1%) | 1441.0 (+0%) |
| L3-classical | 14.6 | 254.7 | 1003.5 | 6176.9 | 1443.9 |
| L3-pq | 11.5 (-21%) | 252.9 (-1%) | 1016.5 (+1%) | 6295.8 (+2%) | 1441.9 (-0%) |
| L5-classical | 22.3 | 262.6 | 1011.9 | 6182.1 | 1451.7 |
| L5-pq | 11.8 (-47%) | 254.1 (-3%) | 1023.1 (+1%) | 6341.9 (+3%) | 1443.2 (-1%) |
| L3-pq-kex | 12.3 (-15%) | 252.8 (-1%) | 1003.1 (-0%) | 6200.0 (+0%) | 1441.5 (-0%) |
| L5-pq-kex | 15.5 (-30%) | 255.9 (-3%) | 1007.2 (-0%) | 6202.1 (+0%) | 1445.0 (-0%) |

## Summary: "suites", bare chains (no SCTs), quiche's limits (amplification factor 3, initial window 10 packets)

Medians in milliseconds; in brackets the difference to the classical suite of the same level.

**TTFB, 1KB response**

| Suite | lan | broadband | lte | slow4g | longhaul |
|---|---|---|---|---|---|
| L1-classical | 1.3 | 62.6 | 145.2 | 346.6 | 401.9 |
| L1-pq-kex | 1.5 (+16%) | 63.3 (+1%) | 146.9 (+1%) | 372.3 (+7%) | 402.1 (+0%) |
| L1-pq-sig | 2.0 (+57%) | 93.9 (+50%) | 221.3 (+52%) | 538.8 (+55%) | 603.2 (+50%) |
| L1-pq | 2.2 (+73%) | 94.3 (+51%) | 220.5 (+52%) | 539.8 (+56%) | 603.0 (+50%) |
| L3-classical | 5.5 | 66.8 | 149.3 | 349.2 | 406.1 |
| L3-pq | 2.7 (-51%) | 95.0 (+42%) | 223.8 (+50%) | 562.1 (+61%) | 603.7 (+49%) |
| L5-classical | 12.5 | 73.8 | 156.4 | 353.5 | 413.1 |
| L5-pq | 3.3 (-74%) | 96.1 (+30%) | 228.6 (+46%) | 595.0 (+68%) | 804.0 (+95%) |

**TTLB, 1MB response**

| Suite | lan | broadband | lte | slow4g | longhaul |
|---|---|---|---|---|---|
| L1-classical | 9.3 | 265.1 | 1011.0 | 6085.1 | 1619.4 |
| L1-pq-kex | 9.6 (+3%) | 265.7 (+0%) | 1012.8 (+0%) | 6110.8 (+0%) | 1619.6 (+0%) |
| L1-pq-sig | 10.1 (+8%) | 296.4 (+12%) | 1087.1 (+8%) | 6277.4 (+3%) | 1820.7 (+12%) |
| L1-pq | 10.3 (+11%) | 296.9 (+12%) | 1086.3 (+7%) | 6278.3 (+3%) | 1820.6 (+12%) |
| L3-classical | 13.7 | 269.3 | 1015.2 | 6087.7 | 1623.6 |
| L3-pq | 10.6 (-23%) | 297.5 (+10%) | 1088.9 (+7%) | 6293.0 (+3%) | 1821.2 (+12%) |
| L5-classical | 20.6 | 276.3 | 1022.2 | 6092.0 | 1630.6 |
| L5-pq | 11.2 (-45%) | 291.8 (+6%) | 1085.5 (+6%) | 6321.6 (+4%) | 1847.1 (+13%) |

## Experiment "webpki"

p50 [p75, p90] in milliseconds. Δ is the difference of medians to the classical suite of the same level, with a bootstrap 95% confidence interval.

### lan (0 ms RTT, no bandwidth limit), 1KB response, strict (amplification factor 3, initial window 10 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 1.0 | 1.3 [1.3, 1.4] | 1.3 [1.3, 1.4] |  |  | 1000 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 1.2 | 1.5 [1.6, 1.6] | 1.5 [1.6, 1.6] | +0.2 (+17%) [+0.2, +0.2] | +0.2 (+17%) [+0.2, +0.2] | 1000 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 2.1 | 2.4 [2.6, 2.8] | 2.4 [2.6, 2.8] | +1.1 (+82%) [+1.1, +1.1] | +1.1 (+82%) [+1.1, +1.1] | 1000 |
| L3-classical | P-384 | ecdsa-p384 | 1816 | 5.2 | 5.5 [5.5, 5.6] | 5.5 [5.5, 5.6] |  |  | 1000 |
| L3-pq | X25519MLKEM768 | mldsa65 | 18398 | 2.6 | 2.9 [3.2, 3.6] | 2.9 [3.2, 3.6] | -2.6 (-47%) [-2.6, -2.6] | -2.6 (-47%) [-2.6, -2.6] | 1000 |
| L5-classical | P-521 | ecdsa-p521 | 1963 | 12.2 | 12.6 [12.6, 12.8] | 12.6 [12.6, 12.8] |  |  | 1000 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 3.2 | 3.5 [3.8, 4.2] | 3.5 [3.8, 4.2] | -9.1 (-72%) [-9.1, -9.0] | -9.1 (-72%) [-9.1, -9.0] | 1000 |
| L3-pq-kex | X25519MLKEM768 | ecdsa-p384 | 1816 | 3.3 | 3.7 [3.7, 3.8] | 3.7 [3.7, 3.8] | -1.8 (-34%) [-1.8, -1.8] | -1.8 (-33%) [-1.8, -1.8] | 1000 |
| L5-pq-kex | MLKEM1024 | ecdsa-p521 | 1963 | 6.9 | 7.3 [7.3, 7.4] | 7.3 [7.3, 7.5] | -5.3 (-42%) [-5.3, -5.3] | -5.3 (-42%) [-5.3, -5.3] | 1000 |

### lan (0 ms RTT, no bandwidth limit), 1KB response, lax (amplification factor 20, initial window 30 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 1.0 | 1.3 [1.3, 1.4] | 1.3 [1.3, 1.4] |  |  | 1000 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 1.2 | 1.5 [1.6, 1.6] | 1.5 [1.6, 1.6] | +0.2 (+17%) [+0.2, +0.2] | +0.2 (+17%) [+0.2, +0.2] | 1000 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 2.0 | 2.3 [2.5, 2.7] | 2.3 [2.5, 2.7] | +1.0 (+76%) [+1.0, +1.0] | +1.0 (+76%) [+1.0, +1.0] | 1000 |
| L3-classical | P-384 | ecdsa-p384 | 1816 | 5.2 | 5.5 [5.5, 5.6] | 5.5 [5.5, 5.6] |  |  | 1000 |
| L3-pq | X25519MLKEM768 | mldsa65 | 18398 | 2.4 | 2.8 [3.0, 3.4] | 2.8 [3.0, 3.4] | -2.7 (-49%) [-2.7, -2.7] | -2.7 (-49%) [-2.7, -2.7] | 1000 |
| L5-classical | P-521 | ecdsa-p521 | 1963 | 12.2 | 12.6 [12.6, 12.8] | 12.6 [12.6, 12.8] |  |  | 1000 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 3.0 | 3.4 [3.7, 3.9] | 3.4 [3.7, 4.0] | -9.2 (-73%) [-9.2, -9.1] | -9.2 (-73%) [-9.2, -9.1] | 1000 |
| L3-pq-kex | X25519MLKEM768 | ecdsa-p384 | 1816 | 3.3 | 3.7 [3.7, 3.8] | 3.7 [3.7, 3.8] | -1.8 (-34%) [-1.8, -1.8] | -1.8 (-33%) [-1.8, -1.8] | 1000 |
| L5-pq-kex | MLKEM1024 | ecdsa-p521 | 1963 | 6.9 | 7.3 [7.3, 7.4] | 7.3 [7.3, 7.4] | -5.3 (-42%) [-5.3, -5.3] | -5.3 (-42%) [-5.3, -5.3] | 1000 |

### lan (0 ms RTT, no bandwidth limit), 1KB response, padded (amplification factor 6, initial window 30 packets, client first flight padded per suite)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 1.0 | 1.3 [1.3, 1.4] | 1.3 [1.3, 1.4] |  |  | 1000 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 1.2 | 1.5 [1.6, 1.6] | 1.5 [1.6, 1.6] | +0.2 (+17%) [+0.2, +0.2] | +0.2 (+17%) [+0.2, +0.2] | 1000 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 2.0 | 2.3 [2.5, 2.7] | 2.3 [2.5, 2.7] | +1.0 (+75%) [+1.0, +1.0] | +1.0 (+75%) [+1.0, +1.0] | 1000 |
| L3-classical | P-384 | ecdsa-p384 | 1816 | 5.2 | 5.5 [5.5, 5.6] | 5.5 [5.5, 5.6] |  |  | 1000 |
| L3-pq | X25519MLKEM768 | mldsa65 | 18398 | 2.5 | 2.8 [3.1, 3.4] | 2.8 [3.1, 3.4] | -2.7 (-49%) [-2.7, -2.7] | -2.7 (-49%) [-2.7, -2.7] | 1000 |
| L5-classical | P-521 | ecdsa-p521 | 1963 | 12.2 | 12.6 [12.6, 12.9] | 12.6 [12.6, 12.9] |  |  | 1000 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 3.0 | 3.4 [3.6, 4.0] | 3.4 [3.6, 4.0] | -9.2 (-73%) [-9.2, -9.2] | -9.2 (-73%) [-9.2, -9.2] | 1000 |
| L3-pq-kex | X25519MLKEM768 | ecdsa-p384 | 1816 | 3.3 | 3.7 [3.7, 3.8] | 3.7 [3.7, 3.8] | -1.8 (-33%) [-1.8, -1.8] | -1.8 (-33%) [-1.8, -1.8] | 1000 |
| L5-pq-kex | MLKEM1024 | ecdsa-p521 | 1963 | 6.9 | 7.3 [7.3, 7.4] | 7.3 [7.3, 7.4] | -5.3 (-42%) [-5.3, -5.3] | -5.3 (-42%) [-5.3, -5.3] | 1000 |

### lan (0 ms RTT, no bandwidth limit), 1KB response, token (address validated by a token (emulated: amplification factor 1000), initial window 10 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 1.0 | 1.3 [1.3, 1.4] | 1.3 [1.3, 1.4] |  |  | 1000 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 1.2 | 1.5 [1.6, 1.6] | 1.5 [1.6, 1.6] | +0.2 (+16%) [+0.2, +0.2] | +0.2 (+16%) [+0.2, +0.2] | 1000 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 2.1 | 2.4 [2.5, 2.8] | 2.4 [2.5, 2.8] | +1.0 (+79%) [+1.0, +1.1] | +1.0 (+78%) [+1.0, +1.1] | 1000 |
| L3-classical | P-384 | ecdsa-p384 | 1816 | 5.2 | 5.5 [5.5, 5.6] | 5.5 [5.5, 5.6] |  |  | 1000 |
| L3-pq | X25519MLKEM768 | mldsa65 | 18398 | 2.6 | 2.9 [3.1, 3.5] | 2.9 [3.2, 3.5] | -2.6 (-48%) [-2.6, -2.6] | -2.6 (-48%) [-2.6, -2.6] | 1000 |
| L5-classical | P-521 | ecdsa-p521 | 1963 | 12.2 | 12.6 [12.6, 12.8] | 12.6 [12.6, 12.8] |  |  | 1000 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 3.2 | 3.5 [3.8, 4.1] | 3.5 [3.8, 4.1] | -9.1 (-72%) [-9.1, -9.0] | -9.1 (-72%) [-9.1, -9.0] | 1000 |
| L3-pq-kex | X25519MLKEM768 | ecdsa-p384 | 1816 | 3.3 | 3.7 [3.7, 3.8] | 3.7 [3.7, 3.8] | -1.8 (-33%) [-1.8, -1.8] | -1.8 (-33%) [-1.8, -1.8] | 1000 |
| L5-pq-kex | MLKEM1024 | ecdsa-p521 | 1963 | 6.9 | 7.3 [7.3, 7.4] | 7.3 [7.3, 7.4] | -5.3 (-42%) [-5.3, -5.3] | -5.3 (-42%) [-5.3, -5.3] | 1000 |

### lan (0 ms RTT, no bandwidth limit), 1KB response, retry (address validated by a Retry, initial window 30 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 1.1 | 1.4 [1.5, 1.5] | 1.5 [1.5, 1.5] |  |  | 1000 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 1.4 | 1.7 [1.8, 1.8] | 1.7 [1.8, 1.8] | +0.3 (+20%) [+0.3, +0.3] | +0.3 (+20%) [+0.3, +0.3] | 1000 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 2.2 | 2.5 [2.7, 2.9] | 2.5 [2.7, 2.9] | +1.1 (+73%) [+1.0, +1.1] | +1.1 (+73%) [+1.0, +1.1] | 1000 |
| L3-classical | P-384 | ecdsa-p384 | 1816 | 5.8 | 6.2 [6.2, 6.3] | 6.2 [6.2, 6.3] |  |  | 1000 |
| L3-pq | X25519MLKEM768 | mldsa65 | 18398 | 2.6 | 3.0 [3.2, 3.6] | 3.0 [3.2, 3.6] | -3.2 (-51%) [-3.2, -3.1] | -3.2 (-51%) [-3.2, -3.1] | 1000 |
| L5-classical | P-521 | ecdsa-p521 | 1963 | 13.7 | 14.0 [14.1, 14.3] | 14.1 [14.1, 14.3] |  |  | 1000 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 3.2 | 3.6 [3.9, 4.2] | 3.6 [3.9, 4.2] | -10.5 (-75%) [-10.5, -10.5] | -10.5 (-75%) [-10.5, -10.5] | 1000 |
| L3-pq-kex | X25519MLKEM768 | ecdsa-p384 | 1816 | 3.5 | 3.9 [3.9, 4.0] | 3.9 [3.9, 4.0] | -2.3 (-37%) [-2.3, -2.3] | -2.3 (-37%) [-2.3, -2.3] | 1000 |
| L5-pq-kex | MLKEM1024 | ecdsa-p521 | 1963 | 7.1 | 7.4 [7.5, 7.6] | 7.5 [7.5, 7.6] | -6.6 (-47%) [-6.6, -6.6] | -6.6 (-47%) [-6.6, -6.6] | 1000 |

### lan (0 ms RTT, no bandwidth limit), 8KB response, strict (amplification factor 3, initial window 10 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 1.0 | 1.3 [1.4, 1.4] | 1.4 [1.4, 1.4] |  |  | 1000 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 1.2 | 1.6 [1.6, 1.6] | 1.6 [1.6, 1.6] | +0.2 (+16%) [+0.2, +0.2] | +0.2 (+16%) [+0.2, +0.2] | 1000 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 2.1 | 2.4 [2.6, 2.8] | 2.4 [2.6, 2.8] | +1.1 (+79%) [+1.1, +1.1] | +1.1 (+79%) [+1.0, +1.1] | 1000 |
| L3-classical | P-384 | ecdsa-p384 | 1816 | 5.2 | 5.5 [5.6, 5.7] | 5.5 [5.6, 5.7] |  |  | 1000 |
| L3-pq | X25519MLKEM768 | mldsa65 | 18398 | 2.6 | 3.0 [3.2, 3.6] | 3.0 [3.2, 3.6] | -2.6 (-46%) [-2.6, -2.5] | -2.6 (-46%) [-2.6, -2.5] | 1000 |
| L5-classical | P-521 | ecdsa-p521 | 1963 | 12.2 | 12.6 [12.7, 12.9] | 12.6 [12.7, 12.9] |  |  | 1000 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 3.2 | 3.5 [3.8, 4.2] | 3.5 [3.8, 4.2] | -9.1 (-72%) [-9.1, -9.1] | -9.1 (-72%) [-9.1, -9.1] | 1000 |
| L3-pq-kex | X25519MLKEM768 | ecdsa-p384 | 1816 | 3.3 | 3.7 [3.7, 3.8] | 3.7 [3.7, 3.8] | -1.8 (-33%) [-1.8, -1.8] | -1.8 (-33%) [-1.8, -1.8] | 1000 |
| L5-pq-kex | MLKEM1024 | ecdsa-p521 | 1963 | 6.9 | 7.3 [7.3, 7.4] | 7.3 [7.3, 7.5] | -5.3 (-42%) [-5.3, -5.3] | -5.3 (-42%) [-5.3, -5.3] | 1000 |

### lan (0 ms RTT, no bandwidth limit), 8KB response, lax (amplification factor 20, initial window 30 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 1.0 | 1.3 [1.4, 1.4] | 1.4 [1.4, 1.4] |  |  | 1000 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 1.2 | 1.6 [1.6, 1.6] | 1.6 [1.6, 1.6] | +0.2 (+17%) [+0.2, +0.2] | +0.2 (+16%) [+0.2, +0.2] | 1000 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 2.0 | 2.3 [2.5, 2.7] | 2.3 [2.5, 2.7] | +1.0 (+73%) [+1.0, +1.0] | +1.0 (+73%) [+1.0, +1.0] | 1000 |
| L3-classical | P-384 | ecdsa-p384 | 1816 | 5.2 | 5.5 [5.6, 5.7] | 5.5 [5.6, 5.7] |  |  | 1000 |
| L3-pq | X25519MLKEM768 | mldsa65 | 18398 | 2.5 | 2.8 [3.1, 3.4] | 2.8 [3.1, 3.4] | -2.7 (-49%) [-2.7, -2.7] | -2.7 (-49%) [-2.7, -2.7] | 1000 |
| L5-classical | P-521 | ecdsa-p521 | 1963 | 12.2 | 12.6 [12.7, 12.9] | 12.6 [12.7, 12.9] |  |  | 1000 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 3.0 | 3.4 [3.7, 4.1] | 3.4 [3.7, 4.1] | -9.2 (-73%) [-9.2, -9.2] | -9.2 (-73%) [-9.2, -9.2] | 1000 |
| L3-pq-kex | X25519MLKEM768 | ecdsa-p384 | 1816 | 3.3 | 3.7 [3.7, 3.8] | 3.7 [3.7, 3.8] | -1.8 (-33%) [-1.8, -1.8] | -1.8 (-33%) [-1.8, -1.8] | 1000 |
| L5-pq-kex | MLKEM1024 | ecdsa-p521 | 1963 | 6.9 | 7.3 [7.3, 7.5] | 7.3 [7.3, 7.5] | -5.3 (-42%) [-5.3, -5.3] | -5.3 (-42%) [-5.3, -5.3] | 1000 |

### lan (0 ms RTT, no bandwidth limit), 8KB response, padded (amplification factor 6, initial window 30 packets, client first flight padded per suite)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 1.0 | 1.3 [1.4, 1.4] | 1.4 [1.4, 1.4] |  |  | 1000 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 1.2 | 1.6 [1.6, 1.6] | 1.6 [1.6, 1.6] | +0.2 (+17%) [+0.2, +0.2] | +0.2 (+17%) [+0.2, +0.2] | 1000 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 2.0 | 2.3 [2.5, 2.8] | 2.4 [2.5, 2.8] | +1.0 (+74%) [+1.0, +1.0] | +1.0 (+73%) [+1.0, +1.0] | 1000 |
| L3-classical | P-384 | ecdsa-p384 | 1816 | 5.2 | 5.5 [5.6, 5.7] | 5.5 [5.6, 5.7] |  |  | 1000 |
| L3-pq | X25519MLKEM768 | mldsa65 | 18398 | 2.5 | 2.8 [3.1, 3.5] | 2.8 [3.1, 3.5] | -2.7 (-49%) [-2.7, -2.7] | -2.7 (-49%) [-2.7, -2.7] | 1000 |
| L5-classical | P-521 | ecdsa-p521 | 1963 | 12.2 | 12.6 [12.7, 12.9] | 12.6 [12.7, 12.9] |  |  | 1000 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 3.0 | 3.4 [3.6, 4.0] | 3.4 [3.7, 4.0] | -9.2 (-73%) [-9.2, -9.2] | -9.2 (-73%) [-9.2, -9.2] | 1000 |
| L3-pq-kex | X25519MLKEM768 | ecdsa-p384 | 1816 | 3.3 | 3.7 [3.7, 3.8] | 3.7 [3.7, 3.8] | -1.8 (-33%) [-1.8, -1.8] | -1.8 (-33%) [-1.8, -1.8] | 1000 |
| L5-pq-kex | MLKEM1024 | ecdsa-p521 | 1963 | 6.9 | 7.3 [7.3, 7.4] | 7.3 [7.3, 7.4] | -5.3 (-42%) [-5.3, -5.3] | -5.3 (-42%) [-5.3, -5.3] | 1000 |

### lan (0 ms RTT, no bandwidth limit), 8KB response, token (address validated by a token (emulated: amplification factor 1000), initial window 10 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 1.0 | 1.4 [1.4, 1.4] | 1.4 [1.4, 1.4] |  |  | 1000 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 1.2 | 1.6 [1.6, 1.6] | 1.6 [1.6, 1.6] | +0.2 (+16%) [+0.2, +0.2] | +0.2 (+16%) [+0.2, +0.2] | 1000 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 2.1 | 2.4 [2.6, 2.8] | 2.4 [2.6, 2.8] | +1.0 (+77%) [+1.0, +1.1] | +1.1 (+78%) [+1.0, +1.1] | 1000 |
| L3-classical | P-384 | ecdsa-p384 | 1816 | 5.2 | 5.5 [5.6, 5.7] | 5.5 [5.6, 5.7] |  |  | 1000 |
| L3-pq | X25519MLKEM768 | mldsa65 | 18398 | 2.5 | 2.9 [3.1, 3.4] | 2.9 [3.1, 3.5] | -2.6 (-48%) [-2.7, -2.6] | -2.6 (-48%) [-2.7, -2.6] | 1000 |
| L5-classical | P-521 | ecdsa-p521 | 1963 | 12.2 | 12.6 [12.7, 12.8] | 12.6 [12.7, 12.8] |  |  | 1000 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 3.2 | 3.5 [3.8, 4.1] | 3.5 [3.8, 4.1] | -9.1 (-72%) [-9.1, -9.1] | -9.1 (-72%) [-9.1, -9.1] | 1000 |
| L3-pq-kex | X25519MLKEM768 | ecdsa-p384 | 1816 | 3.3 | 3.7 [3.7, 3.8] | 3.7 [3.7, 3.8] | -1.8 (-33%) [-1.8, -1.8] | -1.8 (-33%) [-1.8, -1.8] | 1000 |
| L5-pq-kex | MLKEM1024 | ecdsa-p521 | 1963 | 6.9 | 7.3 [7.3, 7.5] | 7.3 [7.3, 7.5] | -5.3 (-42%) [-5.3, -5.3] | -5.3 (-42%) [-5.3, -5.3] | 1000 |

### lan (0 ms RTT, no bandwidth limit), 8KB response, retry (address validated by a Retry, initial window 30 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 1.1 | 1.5 [1.5, 1.5] | 1.5 [1.5, 1.5] |  |  | 1000 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 1.4 | 1.8 [1.8, 1.8] | 1.8 [1.8, 1.8] | +0.3 (+20%) [+0.3, +0.3] | +0.3 (+20%) [+0.3, +0.3] | 1000 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 2.1 | 2.5 [2.7, 2.9] | 2.5 [2.7, 2.9] | +1.0 (+70%) [+1.0, +1.1] | +1.0 (+70%) [+1.0, +1.1] | 1000 |
| L3-classical | P-384 | ecdsa-p384 | 1816 | 5.8 | 6.2 [6.2, 6.3] | 6.2 [6.2, 6.3] |  |  | 1000 |
| L3-pq | X25519MLKEM768 | mldsa65 | 18398 | 2.6 | 3.0 [3.3, 3.6] | 3.0 [3.3, 3.6] | -3.2 (-51%) [-3.2, -3.2] | -3.2 (-51%) [-3.2, -3.2] | 1000 |
| L5-classical | P-521 | ecdsa-p521 | 1963 | 13.7 | 14.1 [14.1, 14.4] | 14.1 [14.1, 14.4] |  |  | 1000 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 3.2 | 3.6 [3.8, 4.2] | 3.6 [3.8, 4.2] | -10.5 (-75%) [-10.5, -10.5] | -10.5 (-75%) [-10.5, -10.5] | 1000 |
| L3-pq-kex | X25519MLKEM768 | ecdsa-p384 | 1816 | 3.5 | 3.9 [3.9, 4.0] | 3.9 [3.9, 4.0] | -2.3 (-37%) [-2.3, -2.3] | -2.3 (-37%) [-2.3, -2.3] | 1000 |
| L5-pq-kex | MLKEM1024 | ecdsa-p521 | 1963 | 7.1 | 7.5 [7.5, 7.6] | 7.5 [7.5, 7.6] | -6.6 (-47%) [-6.6, -6.6] | -6.6 (-47%) [-6.6, -6.6] | 1000 |

### lan (0 ms RTT, no bandwidth limit), 35KB response, strict (amplification factor 3, initial window 10 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 1.0 | 1.4 [1.4, 1.4] | 1.6 [1.7, 1.7] |  |  | 1000 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 1.2 | 1.6 [1.6, 1.6] | 1.8 [1.9, 1.9] | +0.2 (+16%) [+0.2, +0.2] | +0.2 (+13%) [+0.2, +0.2] | 1000 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 2.1 | 2.4 [2.6, 2.8] | 2.7 [2.9, 3.1] | +1.1 (+79%) [+1.1, +1.1] | +1.1 (+65%) [+1.1, +1.1] | 1000 |
| L3-classical | P-384 | ecdsa-p384 | 1816 | 5.2 | 5.5 [5.6, 5.7] | 5.8 [5.8, 6.0] |  |  | 1000 |
| L3-pq | X25519MLKEM768 | mldsa65 | 18398 | 2.6 | 2.9 [3.2, 3.6] | 3.2 [3.5, 3.8] | -2.6 (-47%) [-2.6, -2.6] | -2.6 (-45%) [-2.6, -2.6] | 1000 |
| L5-classical | P-521 | ecdsa-p521 | 1963 | 12.2 | 12.6 [12.7, 12.9] | 12.9 [12.9, 13.1] |  |  | 1000 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 3.2 | 3.5 [3.8, 4.2] | 3.8 [4.0, 4.4] | -9.1 (-72%) [-9.1, -9.0] | -9.1 (-71%) [-9.1, -9.1] | 1000 |
| L3-pq-kex | X25519MLKEM768 | ecdsa-p384 | 1816 | 3.3 | 3.7 [3.7, 3.8] | 4.0 [4.0, 4.1] | -1.8 (-33%) [-1.8, -1.8] | -1.9 (-32%) [-1.9, -1.8] | 1000 |
| L5-pq-kex | MLKEM1024 | ecdsa-p521 | 1963 | 6.9 | 7.3 [7.3, 7.5] | 7.6 [7.6, 7.7] | -5.3 (-42%) [-5.3, -5.3] | -5.3 (-41%) [-5.3, -5.3] | 1000 |

### lan (0 ms RTT, no bandwidth limit), 35KB response, lax (amplification factor 20, initial window 30 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 1.0 | 1.4 [1.4, 1.4] | 1.5 [1.6, 1.6] |  |  | 1000 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 1.2 | 1.6 [1.6, 1.6] | 1.8 [1.8, 1.8] | +0.2 (+17%) [+0.2, +0.2] | +0.2 (+14%) [+0.2, +0.2] | 1000 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 2.0 | 2.4 [2.5, 2.7] | 2.5 [2.7, 2.9] | +1.0 (+74%) [+1.0, +1.0] | +1.0 (+64%) [+1.0, +1.0] | 1000 |
| L3-classical | P-384 | ecdsa-p384 | 1816 | 5.2 | 5.5 [5.6, 5.7] | 5.7 [5.8, 5.9] |  |  | 1000 |
| L3-pq | X25519MLKEM768 | mldsa65 | 18398 | 2.4 | 2.8 [3.1, 3.4] | 3.0 [3.2, 3.6] | -2.7 (-49%) [-2.7, -2.7] | -2.7 (-48%) [-2.7, -2.7] | 1000 |
| L5-classical | P-521 | ecdsa-p521 | 1963 | 12.2 | 12.6 [12.7, 12.8] | 12.8 [12.8, 13.0] |  |  | 1000 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 3.0 | 3.4 [3.7, 4.0] | 3.6 [3.9, 4.2] | -9.2 (-73%) [-9.2, -9.2] | -9.2 (-72%) [-9.2, -9.2] | 1000 |
| L3-pq-kex | X25519MLKEM768 | ecdsa-p384 | 1816 | 3.3 | 3.7 [3.7, 3.8] | 3.9 [3.9, 4.0] | -1.8 (-33%) [-1.8, -1.8] | -1.8 (-32%) [-1.8, -1.8] | 1000 |
| L5-pq-kex | MLKEM1024 | ecdsa-p521 | 1963 | 6.9 | 7.3 [7.4, 7.5] | 7.5 [7.5, 7.7] | -5.3 (-42%) [-5.3, -5.3] | -5.3 (-41%) [-5.3, -5.3] | 1000 |

### lan (0 ms RTT, no bandwidth limit), 35KB response, padded (amplification factor 6, initial window 30 packets, client first flight padded per suite)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 1.0 | 1.4 [1.4, 1.4] | 1.5 [1.6, 1.6] |  |  | 1000 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 1.2 | 1.6 [1.6, 1.6] | 1.8 [1.8, 1.8] | +0.2 (+17%) [+0.2, +0.2] | +0.2 (+15%) [+0.2, +0.2] | 1000 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 2.0 | 2.4 [2.6, 2.8] | 2.5 [2.7, 3.0] | +1.0 (+74%) [+1.0, +1.0] | +1.0 (+65%) [+1.0, +1.0] | 1000 |
| L3-classical | P-384 | ecdsa-p384 | 1816 | 5.2 | 5.5 [5.6, 5.7] | 5.7 [5.7, 5.8] |  |  | 1000 |
| L3-pq | X25519MLKEM768 | mldsa65 | 18398 | 2.5 | 2.8 [3.1, 3.5] | 3.0 [3.3, 3.6] | -2.7 (-49%) [-2.7, -2.7] | -2.7 (-47%) [-2.7, -2.7] | 1000 |
| L5-classical | P-521 | ecdsa-p521 | 1963 | 12.2 | 12.6 [12.7, 12.9] | 12.8 [12.8, 13.0] |  |  | 1000 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 3.0 | 3.4 [3.7, 4.0] | 3.6 [3.9, 4.2] | -9.2 (-73%) [-9.2, -9.2] | -9.2 (-72%) [-9.2, -9.2] | 1000 |
| L3-pq-kex | X25519MLKEM768 | ecdsa-p384 | 1816 | 3.3 | 3.7 [3.7, 3.8] | 3.9 [3.9, 4.0] | -1.8 (-33%) [-1.8, -1.8] | -1.8 (-32%) [-1.8, -1.8] | 1000 |
| L5-pq-kex | MLKEM1024 | ecdsa-p521 | 1963 | 6.9 | 7.3 [7.3, 7.5] | 7.5 [7.5, 7.6] | -5.3 (-42%) [-5.3, -5.3] | -5.3 (-41%) [-5.3, -5.3] | 1000 |

### lan (0 ms RTT, no bandwidth limit), 35KB response, token (address validated by a token (emulated: amplification factor 1000), initial window 10 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 1.0 | 1.4 [1.4, 1.4] | 1.6 [1.7, 1.7] |  |  | 1000 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 1.2 | 1.6 [1.6, 1.6] | 1.9 [1.9, 1.9] | +0.2 (+16%) [+0.2, +0.2] | +0.2 (+14%) [+0.2, +0.2] | 1000 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 2.1 | 2.4 [2.6, 2.8] | 2.6 [2.8, 3.0] | +1.0 (+76%) [+1.0, +1.1] | +1.0 (+62%) [+1.0, +1.0] | 1000 |
| L3-classical | P-384 | ecdsa-p384 | 1816 | 5.2 | 5.5 [5.6, 5.7] | 5.8 [5.8, 5.9] |  |  | 1000 |
| L3-pq | X25519MLKEM768 | mldsa65 | 18398 | 2.6 | 2.9 [3.1, 3.5] | 3.1 [3.4, 3.7] | -2.6 (-48%) [-2.7, -2.6] | -2.7 (-46%) [-2.7, -2.6] | 1000 |
| L5-classical | P-521 | ecdsa-p521 | 1963 | 12.2 | 12.6 [12.7, 12.9] | 12.9 [12.9, 13.2] |  |  | 1000 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 3.2 | 3.5 [3.8, 4.2] | 3.8 [4.1, 4.4] | -9.1 (-72%) [-9.1, -9.1] | -9.1 (-71%) [-9.1, -9.1] | 1000 |
| L3-pq-kex | X25519MLKEM768 | ecdsa-p384 | 1816 | 3.3 | 3.7 [3.7, 3.8] | 4.0 [4.0, 4.1] | -1.8 (-33%) [-1.8, -1.8] | -1.8 (-32%) [-1.8, -1.8] | 1000 |
| L5-pq-kex | MLKEM1024 | ecdsa-p521 | 1963 | 6.9 | 7.3 [7.3, 7.5] | 7.6 [7.6, 7.7] | -5.3 (-42%) [-5.3, -5.3] | -5.3 (-41%) [-5.3, -5.3] | 1000 |

### lan (0 ms RTT, no bandwidth limit), 35KB response, retry (address validated by a Retry, initial window 30 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 1.1 | 1.5 [1.5, 1.5] | 1.7 [1.7, 1.7] |  |  | 1000 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 1.4 | 1.8 [1.8, 1.8] | 2.0 [2.0, 2.0] | +0.3 (+19%) [+0.3, +0.3] | +0.3 (+18%) [+0.3, +0.3] | 1000 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 2.2 | 2.5 [2.7, 2.9] | 2.7 [2.9, 3.1] | +1.1 (+71%) [+1.0, +1.1] | +1.1 (+64%) [+1.0, +1.1] | 1000 |
| L3-classical | P-384 | ecdsa-p384 | 1816 | 5.8 | 6.2 [6.2, 6.3] | 6.4 [6.4, 6.5] |  |  | 1000 |
| L3-pq | X25519MLKEM768 | mldsa65 | 18398 | 2.6 | 3.0 [3.3, 3.6] | 3.2 [3.5, 3.8] | -3.2 (-51%) [-3.2, -3.2] | -3.2 (-50%) [-3.2, -3.1] | 1000 |
| L5-classical | P-521 | ecdsa-p521 | 1963 | 13.7 | 14.1 [14.2, 14.4] | 14.3 [14.3, 14.6] |  |  | 1000 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 3.2 | 3.6 [3.9, 4.2] | 3.8 [4.0, 4.4] | -10.5 (-74%) [-10.5, -10.5] | -10.5 (-74%) [-10.5, -10.5] | 1000 |
| L3-pq-kex | X25519MLKEM768 | ecdsa-p384 | 1816 | 3.5 | 3.9 [3.9, 4.0] | 4.1 [4.1, 4.2] | -2.3 (-37%) [-2.3, -2.3] | -2.3 (-36%) [-2.3, -2.3] | 1000 |
| L5-pq-kex | MLKEM1024 | ecdsa-p521 | 1963 | 7.1 | 7.5 [7.5, 7.7] | 7.7 [7.7, 7.8] | -6.6 (-47%) [-6.6, -6.6] | -6.6 (-46%) [-6.6, -6.6] | 1000 |

### lan (0 ms RTT, no bandwidth limit), 100KB response, strict (amplification factor 3, initial window 10 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 1.0 | 1.4 [1.4, 1.4] | 2.3 [2.3, 2.3] |  |  | 200 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 1.2 | 1.6 [1.6, 1.7] | 2.5 [2.5, 2.6] | +0.2 (+16%) [+0.2, +0.2] | +0.2 (+10%) [+0.2, +0.2] | 200 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 2.1 | 2.4 [2.6, 2.9] | 3.3 [3.5, 3.8] | +1.1 (+77%) [+1.0, +1.1] | +1.1 (+47%) [+1.0, +1.1] | 200 |
| L3-classical | P-384 | ecdsa-p384 | 1816 | 5.2 | 5.6 [5.6, 5.7] | 6.5 [6.5, 6.6] |  |  | 200 |
| L3-pq | X25519MLKEM768 | mldsa65 | 18398 | 2.6 | 2.9 [3.2, 3.6] | 3.8 [4.1, 4.4] | -2.6 (-47%) [-2.7, -2.5] | -2.7 (-41%) [-2.7, -2.6] | 200 |
| L5-classical | P-521 | ecdsa-p521 | 1963 | 12.2 | 12.6 [12.7, 13.0] | 13.5 [13.6, 13.9] |  |  | 200 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 3.2 | 3.5 [3.8, 4.2] | 4.3 [4.5, 5.0] | -9.1 (-72%) [-9.1, -9.1] | -9.2 (-68%) [-9.2, -9.2] | 200 |
| L3-pq-kex | X25519MLKEM768 | ecdsa-p384 | 1816 | 3.3 | 3.7 [3.7, 3.8] | 4.6 [4.6, 4.7] | -1.8 (-33%) [-1.9, -1.8] | -1.9 (-29%) [-1.9, -1.9] | 200 |
| L5-pq-kex | MLKEM1024 | ecdsa-p521 | 1963 | 6.9 | 7.3 [7.4, 7.5] | 8.2 [8.2, 8.4] | -5.3 (-42%) [-5.3, -5.3] | -5.3 (-39%) [-5.3, -5.3] | 200 |

### lan (0 ms RTT, no bandwidth limit), 100KB response, lax (amplification factor 20, initial window 30 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 1.0 | 1.4 [1.4, 1.4] | 2.1 [2.1, 2.2] |  |  | 200 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 1.2 | 1.6 [1.6, 1.7] | 2.3 [2.3, 2.4] | +0.2 (+17%) [+0.2, +0.2] | +0.2 (+9%) [+0.2, +0.2] | 200 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 1.9 | 2.4 [2.5, 2.7] | 3.1 [3.2, 3.5] | +1.0 (+71%) [+1.0, +1.0] | +1.0 (+45%) [+0.9, +1.0] | 200 |
| L3-classical | P-384 | ecdsa-p384 | 1816 | 5.2 | 5.6 [5.6, 5.7] | 6.3 [6.4, 6.4] |  |  | 200 |
| L3-pq | X25519MLKEM768 | mldsa65 | 18398 | 2.5 | 2.9 [3.2, 3.6] | 3.6 [3.9, 4.3] | -2.6 (-48%) [-2.7, -2.6] | -2.7 (-42%) [-2.8, -2.6] | 200 |
| L5-classical | P-521 | ecdsa-p521 | 1963 | 12.2 | 12.6 [12.7, 12.9] | 13.3 [13.4, 13.5] |  |  | 200 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 3.0 | 3.4 [3.7, 4.2] | 4.2 [4.5, 4.9] | -9.2 (-73%) [-9.2, -9.1] | -9.1 (-69%) [-9.2, -9.1] | 200 |
| L3-pq-kex | X25519MLKEM768 | ecdsa-p384 | 1816 | 3.3 | 3.7 [3.8, 3.8] | 4.4 [4.5, 4.6] | -1.9 (-33%) [-1.9, -1.8] | -1.9 (-29%) [-1.9, -1.8] | 200 |
| L5-pq-kex | MLKEM1024 | ecdsa-p521 | 1963 | 6.9 | 7.3 [7.4, 7.5] | 8.1 [8.1, 8.2] | -5.3 (-42%) [-5.3, -5.3] | -5.3 (-40%) [-5.3, -5.2] | 200 |

### lan (0 ms RTT, no bandwidth limit), 100KB response, padded (amplification factor 6, initial window 30 packets, client first flight padded per suite)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 1.0 | 1.4 [1.4, 1.4] | 2.1 [2.1, 2.2] |  |  | 200 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 1.2 | 1.6 [1.6, 1.7] | 2.3 [2.4, 2.4] | +0.2 (+16%) [+0.2, +0.2] | +0.3 (+12%) [+0.2, +0.3] | 200 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 2.0 | 2.4 [2.6, 2.8] | 3.1 [3.3, 3.6] | +1.0 (+73%) [+1.0, +1.0] | +1.0 (+48%) [+1.0, +1.0] | 200 |
| L3-classical | P-384 | ecdsa-p384 | 1816 | 5.2 | 5.6 [5.6, 5.7] | 6.3 [6.3, 6.4] |  |  | 200 |
| L3-pq | X25519MLKEM768 | mldsa65 | 18398 | 2.5 | 2.9 [3.2, 3.5] | 3.6 [3.9, 4.3] | -2.7 (-48%) [-2.7, -2.6] | -2.6 (-42%) [-2.7, -2.6] | 200 |
| L5-classical | P-521 | ecdsa-p521 | 1963 | 12.2 | 12.6 [12.7, 12.9] | 13.3 [13.4, 13.6] |  |  | 200 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 3.0 | 3.4 [3.7, 4.1] | 4.1 [4.5, 4.8] | -9.2 (-73%) [-9.2, -9.1] | -9.2 (-69%) [-9.2, -9.1] | 200 |
| L3-pq-kex | X25519MLKEM768 | ecdsa-p384 | 1816 | 3.3 | 3.7 [3.7, 3.8] | 4.4 [4.5, 4.6] | -1.8 (-33%) [-1.9, -1.8] | -1.8 (-29%) [-1.8, -1.8] | 200 |
| L5-pq-kex | MLKEM1024 | ecdsa-p521 | 1963 | 6.9 | 7.3 [7.4, 7.4] | 8.0 [8.1, 8.2] | -5.3 (-42%) [-5.3, -5.3] | -5.3 (-40%) [-5.3, -5.3] | 200 |

### lan (0 ms RTT, no bandwidth limit), 100KB response, token (address validated by a token (emulated: amplification factor 1000), initial window 10 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 1.0 | 1.4 [1.4, 1.4] | 2.3 [2.3, 2.4] |  |  | 200 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 1.2 | 1.6 [1.6, 1.6] | 2.5 [2.5, 2.6] | +0.2 (+16%) [+0.2, +0.2] | +0.2 (+10%) [+0.2, +0.2] | 200 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 2.1 | 2.4 [2.6, 2.8] | 3.2 [3.4, 3.6] | +1.0 (+74%) [+1.0, +1.1] | +1.0 (+42%) [+0.9, +1.0] | 200 |
| L3-classical | P-384 | ecdsa-p384 | 1816 | 5.2 | 5.6 [5.6, 5.7] | 6.4 [6.5, 6.6] |  |  | 200 |
| L3-pq | X25519MLKEM768 | mldsa65 | 18398 | 2.6 | 2.9 [3.1, 3.5] | 3.7 [4.0, 4.4] | -2.6 (-48%) [-2.7, -2.6] | -2.7 (-42%) [-2.7, -2.7] | 200 |
| L5-classical | P-521 | ecdsa-p521 | 1963 | 12.2 | 12.6 [12.7, 13.0] | 13.5 [13.6, 13.9] |  |  | 200 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 3.2 | 3.5 [3.8, 4.2] | 4.4 [4.7, 5.0] | -9.1 (-72%) [-9.1, -9.0] | -9.2 (-68%) [-9.2, -9.1] | 200 |
| L3-pq-kex | X25519MLKEM768 | ecdsa-p384 | 1816 | 3.3 | 3.7 [3.7, 3.8] | 4.6 [4.6, 4.7] | -1.8 (-33%) [-1.9, -1.8] | -1.8 (-28%) [-1.8, -1.8] | 200 |
| L5-pq-kex | MLKEM1024 | ecdsa-p521 | 1963 | 6.9 | 7.3 [7.3, 7.4] | 8.2 [8.2, 8.3] | -5.3 (-42%) [-5.3, -5.3] | -5.3 (-40%) [-5.4, -5.3] | 200 |

### lan (0 ms RTT, no bandwidth limit), 100KB response, retry (address validated by a Retry, initial window 30 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 1.1 | 1.5 [1.5, 1.5] | 2.2 [2.2, 2.3] |  |  | 200 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 1.4 | 1.8 [1.8, 1.8] | 2.5 [2.6, 2.6] | +0.3 (+20%) [+0.3, +0.3] | +0.3 (+14%) [+0.3, +0.3] | 200 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 2.2 | 2.6 [2.8, 3.0] | 3.3 [3.6, 3.8] | +1.1 (+72%) [+1.0, +1.1] | +1.1 (+50%) [+1.1, +1.2] | 200 |
| L3-classical | P-384 | ecdsa-p384 | 1816 | 5.8 | 6.2 [6.3, 6.3] | 7.0 [7.0, 7.1] |  |  | 200 |
| L3-pq | X25519MLKEM768 | mldsa65 | 18398 | 2.7 | 3.0 [3.3, 3.7] | 3.8 [4.0, 4.4] | -3.2 (-51%) [-3.2, -3.1] | -3.2 (-46%) [-3.2, -3.1] | 200 |
| L5-classical | P-521 | ecdsa-p521 | 1963 | 13.7 | 14.1 [14.2, 14.6] | 14.8 [14.9, 15.3] |  |  | 200 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 3.3 | 3.7 [3.9, 4.3] | 4.4 [4.7, 5.0] | -10.4 (-74%) [-10.5, -10.4] | -10.4 (-70%) [-10.5, -10.4] | 200 |
| L3-pq-kex | X25519MLKEM768 | ecdsa-p384 | 1816 | 3.5 | 3.9 [4.0, 4.0] | 4.7 [4.7, 4.8] | -2.3 (-37%) [-2.3, -2.3] | -2.3 (-33%) [-2.3, -2.3] | 200 |
| L5-pq-kex | MLKEM1024 | ecdsa-p521 | 1963 | 7.1 | 7.5 [7.5, 7.7] | 8.2 [8.2, 8.4] | -6.6 (-47%) [-6.6, -6.6] | -6.6 (-45%) [-6.6, -6.6] | 200 |

### lan (0 ms RTT, no bandwidth limit), 1MB response, strict (amplification factor 3, initial window 10 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 1.0 | 1.5 [1.5, 1.5] | 10.0 [10.1, 10.4] |  |  | 200 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 1.2 | 1.7 [1.8, 1.8] | 10.2 [10.3, 10.6] | +0.2 (+16%) [+0.2, +0.3] | +0.2 (+2%) [+0.2, +0.3] | 200 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 2.1 | 2.6 [2.7, 3.0] | 11.2 [11.5, 11.7] | +1.1 (+74%) [+1.1, +1.1] | +1.2 (+12%) [+1.2, +1.3] | 200 |
| L3-classical | P-384 | ecdsa-p384 | 1816 | 5.2 | 5.7 [5.8, 5.8] | 14.3 [14.5, 14.7] |  |  | 200 |
| L3-pq | X25519MLKEM768 | mldsa65 | 18398 | 2.7 | 3.1 [3.4, 3.8] | 11.8 [12.1, 12.6] | -2.5 (-45%) [-2.6, -2.5] | -2.5 (-18%) [-2.6, -2.4] | 200 |
| L5-classical | P-521 | ecdsa-p521 | 1963 | 12.2 | 12.7 [12.8, 12.9] | 21.3 [21.4, 21.7] |  |  | 200 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 3.2 | 3.7 [4.0, 4.3] | 11.9 [12.3, 12.7] | -9.0 (-71%) [-9.1, -9.0] | -9.4 (-44%) [-9.5, -9.3] | 200 |
| L3-pq-kex | X25519MLKEM768 | ecdsa-p384 | 1816 | 3.3 | 3.8 [3.9, 4.0] | 12.1 [12.2, 12.5] | -1.8 (-32%) [-1.9, -1.8] | -2.2 (-16%) [-2.3, -2.2] | 200 |
| L5-pq-kex | MLKEM1024 | ecdsa-p521 | 1963 | 6.9 | 7.4 [7.5, 7.6] | 15.7 [15.8, 16.0] | -5.3 (-42%) [-5.3, -5.3] | -5.6 (-26%) [-5.6, -5.6] | 200 |

### lan (0 ms RTT, no bandwidth limit), 1MB response, lax (amplification factor 20, initial window 30 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 1.0 | 1.5 [1.5, 1.6] | 9.8 [9.9, 10.0] |  |  | 200 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 1.2 | 1.7 [1.8, 1.8] | 9.7 [9.8, 10.0] | +0.2 (+16%) [+0.2, +0.2] | -0.1 (-1%) [-0.1, -0.1] | 200 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 2.0 | 2.5 [2.7, 2.9] | 10.7 [11.0, 11.3] | +1.0 (+69%) [+1.0, +1.1] | +0.9 (+10%) [+0.9, +1.0] | 200 |
| L3-classical | P-384 | ecdsa-p384 | 1816 | 5.2 | 5.7 [5.9, 6.0] | 13.9 [14.5, 14.7] |  |  | 200 |
| L3-pq | X25519MLKEM768 | mldsa65 | 18398 | 2.4 | 2.9 [3.3, 3.6] | 10.9 [11.2, 11.7] | -2.8 (-48%) [-2.8, -2.7] | -3.0 (-22%) [-3.1, -2.9] | 200 |
| L5-classical | P-521 | ecdsa-p521 | 1963 | 12.2 | 12.7 [12.8, 13.0] | 20.5 [20.7, 21.1] |  |  | 200 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 3.0 | 3.6 [3.9, 4.4] | 11.8 [12.2, 12.6] | -9.1 (-72%) [-9.2, -9.1] | -8.7 (-43%) [-8.8, -8.6] | 200 |
| L3-pq-kex | X25519MLKEM768 | ecdsa-p384 | 1816 | 3.3 | 3.8 [3.9, 3.9] | 12.0 [12.1, 12.3] | -1.9 (-33%) [-1.9, -1.8] | -1.9 (-14%) [-2.0, -1.9] | 200 |
| L5-pq-kex | MLKEM1024 | ecdsa-p521 | 1963 | 6.9 | 7.4 [7.5, 7.6] | 15.7 [15.8, 16.0] | -5.3 (-41%) [-5.3, -5.3] | -4.9 (-24%) [-4.9, -4.8] | 200 |

### lan (0 ms RTT, no bandwidth limit), 1MB response, padded (amplification factor 6, initial window 30 packets, client first flight padded per suite)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 1.0 | 1.5 [1.5, 1.6] | 9.5 [9.6, 9.8] |  |  | 200 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 1.2 | 1.7 [1.8, 1.8] | 10.0 [10.1, 10.3] | +0.2 (+16%) [+0.2, +0.3] | +0.5 (+5%) [+0.5, +0.5] | 200 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 1.9 | 2.5 [2.7, 2.9] | 10.8 [11.0, 11.3] | +1.0 (+67%) [+1.0, +1.1] | +1.2 (+13%) [+1.2, +1.3] | 200 |
| L3-classical | P-384 | ecdsa-p384 | 1816 | 5.2 | 5.7 [5.7, 5.8] | 13.7 [13.7, 14.0] |  |  | 200 |
| L3-pq | X25519MLKEM768 | mldsa65 | 18398 | 2.5 | 3.0 [3.2, 3.7] | 11.1 [11.4, 11.8] | -2.6 (-46%) [-2.7, -2.6] | -2.6 (-19%) [-2.6, -2.5] | 200 |
| L5-classical | P-521 | ecdsa-p521 | 1963 | 12.2 | 12.7 [12.8, 13.0] | 20.8 [20.9, 21.2] |  |  | 200 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 3.1 | 3.6 [3.9, 4.2] | 11.5 [11.8, 12.2] | -9.1 (-72%) [-9.2, -9.1] | -9.3 (-45%) [-9.4, -9.2] | 200 |
| L3-pq-kex | X25519MLKEM768 | ecdsa-p384 | 1816 | 3.3 | 3.8 [3.8, 3.9] | 11.9 [12.0, 12.2] | -1.9 (-33%) [-1.9, -1.9] | -1.7 (-13%) [-1.8, -1.7] | 200 |
| L5-pq-kex | MLKEM1024 | ecdsa-p521 | 1963 | 6.9 | 7.4 [7.5, 7.6] | 15.6 [15.7, 15.9] | -5.3 (-42%) [-5.3, -5.3] | -5.2 (-25%) [-5.3, -5.2] | 200 |

### lan (0 ms RTT, no bandwidth limit), 1MB response, token (address validated by a token (emulated: amplification factor 1000), initial window 10 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 1.0 | 1.5 [1.5, 1.6] | 9.9 [10.1, 10.3] |  |  | 200 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 1.2 | 1.7 [1.7, 1.8] | 10.4 [10.5, 10.9] | +0.2 (+14%) [+0.2, +0.2] | +0.4 (+4%) [+0.4, +0.5] | 200 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 2.1 | 2.5 [2.7, 2.9] | 11.1 [11.3, 11.7] | +1.1 (+72%) [+1.0, +1.1] | +1.1 (+11%) [+1.1, +1.2] | 200 |
| L3-classical | P-384 | ecdsa-p384 | 1816 | 5.2 | 5.7 [5.7, 5.9] | 14.0 [14.2, 14.4] |  |  | 200 |
| L3-pq | X25519MLKEM768 | mldsa65 | 18398 | 2.6 | 3.1 [3.3, 3.7] | 11.6 [12.0, 12.5] | -2.6 (-46%) [-2.7, -2.6] | -2.4 (-17%) [-2.5, -2.3] | 200 |
| L5-classical | P-521 | ecdsa-p521 | 1963 | 12.2 | 12.7 [12.8, 13.0] | 21.5 [21.6, 21.9] |  |  | 200 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 3.2 | 3.6 [3.9, 4.4] | 12.4 [12.8, 13.1] | -9.1 (-72%) [-9.1, -9.1] | -9.1 (-42%) [-9.2, -9.1] | 200 |
| L3-pq-kex | X25519MLKEM768 | ecdsa-p384 | 1816 | 3.3 | 3.8 [3.9, 4.0] | 12.4 [12.5, 12.7] | -1.9 (-33%) [-1.9, -1.8] | -1.7 (-12%) [-1.7, -1.6] | 200 |
| L5-pq-kex | MLKEM1024 | ecdsa-p521 | 1963 | 6.9 | 7.4 [7.5, 7.7] | 15.8 [16.0, 16.5] | -5.3 (-42%) [-5.3, -5.3] | -5.8 (-27%) [-5.8, -5.7] | 200 |

### lan (0 ms RTT, no bandwidth limit), 1MB response, retry (address validated by a Retry, initial window 30 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 1.1 | 1.6 [1.6, 1.7] | 9.6 [9.7, 9.9] |  |  | 200 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 1.4 | 1.9 [2.0, 2.0] | 10.2 [10.3, 10.5] | +0.3 (+18%) [+0.3, +0.3] | +0.6 (+6%) [+0.6, +0.6] | 200 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 2.2 | 2.7 [2.9, 3.0] | 11.0 [11.2, 11.5] | +1.1 (+66%) [+1.0, +1.1] | +1.4 (+15%) [+1.4, +1.5] | 200 |
| L3-classical | P-384 | ecdsa-p384 | 1816 | 5.8 | 6.3 [6.4, 6.5] | 14.6 [14.7, 15.0] |  |  | 200 |
| L3-pq | X25519MLKEM768 | mldsa65 | 18398 | 2.7 | 3.2 [3.5, 3.8] | 11.5 [11.9, 12.3] | -3.1 (-49%) [-3.2, -3.1] | -3.0 (-21%) [-3.1, -3.0] | 200 |
| L5-classical | P-521 | ecdsa-p521 | 1963 | 13.7 | 14.2 [14.3, 14.5] | 22.3 [22.5, 22.8] |  |  | 200 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 3.2 | 3.8 [4.1, 4.4] | 11.8 [12.2, 12.5] | -10.5 (-74%) [-10.5, -10.4] | -10.5 (-47%) [-10.6, -10.5] | 200 |
| L3-pq-kex | X25519MLKEM768 | ecdsa-p384 | 1816 | 3.5 | 4.0 [4.1, 4.2] | 12.3 [12.5, 12.9] | -2.3 (-36%) [-2.3, -2.3] | -2.2 (-15%) [-2.3, -2.2] | 200 |
| L5-pq-kex | MLKEM1024 | ecdsa-p521 | 1963 | 7.1 | 7.6 [7.7, 7.8] | 15.5 [15.6, 15.9] | -6.6 (-46%) [-6.6, -6.6] | -6.8 (-30%) [-6.8, -6.7] | 200 |

### broadband (30 ms RTT, 100 Mbit/s down, 20 Mbit/s up), 1KB response, strict (amplification factor 3, initial window 10 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 31.6 | 62.6 [62.7, 62.8] | 62.6 [62.7, 62.8] |  |  | 1000 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 32.3 | 63.3 [63.3, 63.4] | 63.3 [63.4, 63.4] | +0.7 (+1%) [+0.7, +0.7] | +0.7 (+1%) [+0.7, +0.7] | 1000 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 64.4 | 94.9 [95.1, 95.3] | 94.9 [95.1, 95.3] | +32.3 (+51%) [+32.2, +32.3] | +32.3 (+51%) [+32.2, +32.3] | 1000 |
| L3-classical | P-384 | ecdsa-p384 | 1816 | 35.8 | 66.8 [66.9, 67.0] | 66.8 [66.9, 67.0] |  |  | 1000 |
| L3-pq | X25519MLKEM768 | mldsa65 | 18398 | 94.1 | 124.6 [124.9, 125.2] | 124.6 [124.9, 125.3] | +57.8 (+87%) [+57.8, +57.9] | +57.8 (+87%) [+57.8, +57.9] | 1000 |
| L5-classical | P-521 | ecdsa-p521 | 1963 | 42.8 | 73.9 [73.9, 74.2] | 73.9 [73.9, 74.2] |  |  | 1000 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 95.4 | 125.9 [126.2, 126.6] | 125.9 [126.2, 126.6] | +52.1 (+70%) [+52.0, +52.1] | +52.1 (+70%) [+52.0, +52.1] | 1000 |
| L3-pq-kex | X25519MLKEM768 | ecdsa-p384 | 1816 | 34.4 | 65.4 [65.5, 65.6] | 65.4 [65.5, 65.6] | -1.4 (-2%) [-1.4, -1.4] | -1.4 (-2%) [-1.4, -1.4] | 1000 |
| L5-pq-kex | MLKEM1024 | ecdsa-p521 | 1963 | 38.0 | 68.5 [69.0, 69.1] | 68.5 [69.0, 69.1] | -5.3 (-7%) [-5.3, -5.3] | -5.3 (-7%) [-5.3, -5.3] | 1000 |

### broadband (30 ms RTT, 100 Mbit/s down, 20 Mbit/s up), 1KB response, lax (amplification factor 20, initial window 30 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 31.6 | 62.6 [62.7, 62.8] | 62.6 [62.7, 62.8] |  |  | 1000 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 32.3 | 63.3 [63.4, 63.4] | 63.3 [63.4, 63.4] | +0.7 (+1%) [+0.7, +0.7] | +0.7 (+1%) [+0.7, +0.7] | 1000 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 34.0 | 64.5 [64.7, 64.9] | 64.5 [64.7, 64.9] | +1.9 (+3%) [+1.9, +1.9] | +1.9 (+3%) [+1.9, +1.9] | 1000 |
| L3-classical | P-384 | ecdsa-p384 | 1816 | 35.8 | 66.8 [66.9, 67.0] | 66.8 [66.9, 67.0] |  |  | 1000 |
| L3-pq | X25519MLKEM768 | mldsa65 | 18398 | 34.9 | 65.4 [65.7, 66.0] | 65.4 [65.7, 66.0] | -1.4 (-2%) [-1.4, -1.3] | -1.4 (-2%) [-1.4, -1.3] | 1000 |
| L5-classical | P-521 | ecdsa-p521 | 1963 | 42.8 | 73.8 [73.9, 74.1] | 73.9 [73.9, 74.1] |  |  | 1000 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 36.2 | 66.7 [67.0, 67.3] | 66.7 [67.0, 67.3] | -7.1 (-10%) [-7.2, -7.1] | -7.1 (-10%) [-7.2, -7.1] | 1000 |
| L3-pq-kex | X25519MLKEM768 | ecdsa-p384 | 1816 | 34.4 | 65.4 [65.5, 65.6] | 65.4 [65.5, 65.6] | -1.4 (-2%) [-1.4, -1.4] | -1.4 (-2%) [-1.4, -1.4] | 1000 |
| L5-pq-kex | MLKEM1024 | ecdsa-p521 | 1963 | 38.0 | 68.5 [69.0, 69.1] | 68.5 [69.0, 69.1] | -5.3 (-7%) [-5.3, -5.3] | -5.3 (-7%) [-5.3, -5.3] | 1000 |

### broadband (30 ms RTT, 100 Mbit/s down, 20 Mbit/s up), 1KB response, padded (amplification factor 6, initial window 30 packets, client first flight padded per suite)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 31.6 | 62.6 [62.7, 62.8] | 62.6 [62.7, 62.8] |  |  | 1000 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 32.3 | 63.3 [63.4, 63.4] | 63.3 [63.4, 63.4] | +0.7 (+1%) [+0.6, +0.7] | +0.6 (+1%) [+0.6, +0.7] | 1000 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 34.0 | 64.5 [64.8, 65.0] | 64.5 [64.8, 65.0] | +1.9 (+3%) [+1.9, +1.9] | +1.9 (+3%) [+1.9, +1.9] | 1000 |
| L3-classical | P-384 | ecdsa-p384 | 1816 | 35.8 | 66.8 [66.9, 67.0] | 66.8 [66.9, 67.0] |  |  | 1000 |
| L3-pq | X25519MLKEM768 | mldsa65 | 18398 | 34.9 | 65.4 [65.7, 66.0] | 65.4 [65.7, 66.0] | -1.4 (-2%) [-1.4, -1.4] | -1.4 (-2%) [-1.4, -1.4] | 1000 |
| L5-classical | P-521 | ecdsa-p521 | 1963 | 42.8 | 73.9 [73.9, 74.2] | 73.9 [73.9, 74.2] |  |  | 1000 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 36.2 | 66.7 [67.0, 67.4] | 66.7 [67.0, 67.4] | -7.2 (-10%) [-7.2, -7.1] | -7.2 (-10%) [-7.2, -7.1] | 1000 |
| L3-pq-kex | X25519MLKEM768 | ecdsa-p384 | 1816 | 34.4 | 65.4 [65.5, 65.6] | 65.4 [65.5, 65.6] | -1.4 (-2%) [-1.4, -1.4] | -1.4 (-2%) [-1.4, -1.4] | 1000 |
| L5-pq-kex | MLKEM1024 | ecdsa-p521 | 1963 | 38.0 | 68.5 [69.0, 69.1] | 68.5 [69.0, 69.1] | -5.3 (-7%) [-5.3, -5.3] | -5.3 (-7%) [-5.3, -5.3] | 1000 |

### broadband (30 ms RTT, 100 Mbit/s down, 20 Mbit/s up), 1KB response, token (address validated by a token (emulated: amplification factor 1000), initial window 10 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 31.6 | 62.6 [62.7, 62.8] | 62.6 [62.7, 62.8] |  |  | 1000 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 32.3 | 63.3 [63.4, 63.4] | 63.3 [63.4, 63.4] | +0.7 (+1%) [+0.7, +0.7] | +0.7 (+1%) [+0.7, +0.7] | 1000 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 64.0 | 94.6 [94.8, 95.0] | 94.6 [94.8, 95.0] | +31.9 (+51%) [+31.9, +32.0] | +31.9 (+51%) [+31.9, +32.0] | 1000 |
| L3-classical | P-384 | ecdsa-p384 | 1816 | 35.8 | 66.8 [66.9, 67.0] | 66.8 [66.9, 67.0] |  |  | 1000 |
| L3-pq | X25519MLKEM768 | mldsa65 | 18398 | 64.9 | 95.5 [95.7, 96.1] | 95.5 [95.7, 96.1] | +28.7 (+43%) [+28.6, +28.7] | +28.7 (+43%) [+28.6, +28.7] | 1000 |
| L5-classical | P-521 | ecdsa-p521 | 1963 | 42.8 | 73.8 [73.9, 74.2] | 73.9 [73.9, 74.2] |  |  | 1000 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 66.2 | 96.7 [97.0, 97.4] | 96.7 [97.0, 97.4] | +22.9 (+31%) [+22.9, +22.9] | +22.9 (+31%) [+22.9, +22.9] | 1000 |
| L3-pq-kex | X25519MLKEM768 | ecdsa-p384 | 1816 | 34.4 | 65.4 [65.5, 65.5] | 65.4 [65.5, 65.5] | -1.4 (-2%) [-1.4, -1.4] | -1.4 (-2%) [-1.4, -1.4] | 1000 |
| L5-pq-kex | MLKEM1024 | ecdsa-p521 | 1963 | 38.0 | 68.5 [69.0, 69.1] | 68.6 [69.0, 69.1] | -5.3 (-7%) [-5.3, -5.3] | -5.3 (-7%) [-5.3, -5.3] | 1000 |

### broadband (30 ms RTT, 100 Mbit/s down, 20 Mbit/s up), 1KB response, retry (address validated by a Retry, initial window 30 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 62.3 | 93.3 [93.4, 93.5] | 93.3 [93.4, 93.5] |  |  | 1000 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 63.1 | 94.1 [94.1, 94.2] | 94.1 [94.1, 94.2] | +0.8 (+1%) [+0.7, +0.8] | +0.8 (+1%) [+0.7, +0.8] | 1000 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 64.8 | 95.3 [95.5, 95.7] | 95.3 [95.5, 95.7] | +2.0 (+2%) [+2.0, +2.0] | +2.0 (+2%) [+2.0, +2.0] | 1000 |
| L3-classical | P-384 | ecdsa-p384 | 1816 | 67.0 | 98.0 [98.1, 98.3] | 98.0 [98.1, 98.3] |  |  | 1000 |
| L3-pq | X25519MLKEM768 | mldsa65 | 18398 | 65.7 | 96.2 [96.5, 96.9] | 96.2 [96.5, 96.9] | -1.8 (-2%) [-1.8, -1.8] | -1.8 (-2%) [-1.8, -1.8] | 1000 |
| L5-classical | P-521 | ecdsa-p521 | 1963 | 74.9 | 105.9 [106.0, 106.2] | 105.9 [106.0, 106.2] |  |  | 1000 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 67.0 | 97.5 [97.8, 98.2] | 97.5 [97.8, 98.2] | -8.4 (-8%) [-8.5, -8.4] | -8.4 (-8%) [-8.5, -8.4] | 1000 |
| L3-pq-kex | X25519MLKEM768 | ecdsa-p384 | 1816 | 65.2 | 96.2 [96.3, 96.4] | 96.2 [96.3, 96.4] | -1.8 (-2%) [-1.8, -1.8] | -1.8 (-2%) [-1.8, -1.8] | 1000 |
| L5-pq-kex | MLKEM1024 | ecdsa-p521 | 1963 | 68.8 | 99.3 [99.8, 99.9] | 99.3 [99.8, 99.9] | -6.6 (-6%) [-6.6, -6.6] | -6.6 (-6%) [-6.6, -6.6] | 1000 |

### broadband (30 ms RTT, 100 Mbit/s down, 20 Mbit/s up), 8KB response, strict (amplification factor 3, initial window 10 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 31.6 | 62.7 [62.7, 62.8] | 63.2 [63.3, 63.4] |  |  | 1000 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 32.3 | 63.3 [63.4, 63.4] | 63.9 [63.9, 64.0] | +0.7 (+1%) [+0.7, +0.7] | +0.7 (+1%) [+0.6, +0.7] | 1000 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 64.4 | 94.9 [95.1, 95.3] | 95.5 [95.6, 95.9] | +32.2 (+51%) [+32.2, +32.3] | +32.2 (+51%) [+32.2, +32.3] | 1000 |
| L3-classical | P-384 | ecdsa-p384 | 1816 | 35.8 | 66.8 [66.9, 67.0] | 67.4 [67.5, 67.6] |  |  | 1000 |
| L3-pq | X25519MLKEM768 | mldsa65 | 18398 | 94.1 | 124.7 [124.9, 125.2] | 125.2 [125.5, 125.8] | +57.8 (+87%) [+57.8, +57.9] | +57.8 (+86%) [+57.8, +57.9] | 1000 |
| L5-classical | P-521 | ecdsa-p521 | 1963 | 42.8 | 73.9 [74.0, 74.2] | 74.5 [74.6, 74.8] |  |  | 1000 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 95.3 | 125.9 [126.2, 126.5] | 126.5 [126.7, 127.1] | +52.0 (+70%) [+52.0, +52.0] | +52.0 (+70%) [+52.0, +52.0] | 1000 |
| L3-pq-kex | X25519MLKEM768 | ecdsa-p384 | 1816 | 34.4 | 65.5 [65.5, 65.6] | 66.0 [66.1, 66.1] | -1.4 (-2%) [-1.4, -1.4] | -1.4 (-2%) [-1.4, -1.4] | 1000 |
| L5-pq-kex | MLKEM1024 | ecdsa-p521 | 1963 | 38.0 | 68.6 [69.0, 69.1] | 69.1 [69.6, 69.7] | -5.3 (-7%) [-5.3, -5.3] | -5.3 (-7%) [-5.4, -5.3] | 1000 |

### broadband (30 ms RTT, 100 Mbit/s down, 20 Mbit/s up), 8KB response, lax (amplification factor 20, initial window 30 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 31.6 | 62.7 [62.7, 62.8] | 63.2 [63.3, 63.4] |  |  | 1000 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 32.3 | 63.3 [63.4, 63.4] | 63.9 [63.9, 64.0] | +0.7 (+1%) [+0.7, +0.7] | +0.7 (+1%) [+0.6, +0.7] | 1000 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 34.0 | 64.6 [64.7, 65.0] | 65.1 [65.3, 65.5] | +1.9 (+3%) [+1.9, +1.9] | +1.9 (+3%) [+1.9, +1.9] | 1000 |
| L3-classical | P-384 | ecdsa-p384 | 1816 | 35.8 | 66.8 [66.9, 67.0] | 67.4 [67.5, 67.6] |  |  | 1000 |
| L3-pq | X25519MLKEM768 | mldsa65 | 18398 | 34.9 | 65.5 [65.8, 66.2] | 66.0 [66.3, 66.7] | -1.4 (-2%) [-1.4, -1.3] | -1.4 (-2%) [-1.4, -1.3] | 1000 |
| L5-classical | P-521 | ecdsa-p521 | 1963 | 42.8 | 73.9 [74.0, 74.2] | 74.4 [74.5, 74.8] |  |  | 1000 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 36.2 | 66.7 [67.0, 67.4] | 67.3 [67.6, 67.9] | -7.2 (-10%) [-7.2, -7.1] | -7.2 (-10%) [-7.2, -7.1] | 1000 |
| L3-pq-kex | X25519MLKEM768 | ecdsa-p384 | 1816 | 34.4 | 65.5 [65.5, 65.6] | 66.0 [66.1, 66.1] | -1.4 (-2%) [-1.4, -1.4] | -1.4 (-2%) [-1.4, -1.4] | 1000 |
| L5-pq-kex | MLKEM1024 | ecdsa-p521 | 1963 | 38.0 | 68.6 [69.0, 69.1] | 69.1 [69.6, 69.7] | -5.3 (-7%) [-5.3, -5.3] | -5.3 (-7%) [-5.3, -5.3] | 1000 |

### broadband (30 ms RTT, 100 Mbit/s down, 20 Mbit/s up), 8KB response, padded (amplification factor 6, initial window 30 packets, client first flight padded per suite)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 31.6 | 62.7 [62.7, 62.8] | 63.2 [63.3, 63.4] |  |  | 1000 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 32.3 | 63.3 [63.4, 63.4] | 63.9 [63.9, 64.0] | +0.7 (+1%) [+0.7, +0.7] | +0.6 (+1%) [+0.6, +0.7] | 1000 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 34.0 | 64.6 [64.7, 64.9] | 65.1 [65.3, 65.5] | +1.9 (+3%) [+1.9, +1.9] | +1.9 (+3%) [+1.9, +1.9] | 1000 |
| L3-classical | P-384 | ecdsa-p384 | 1816 | 35.8 | 66.8 [66.9, 67.1] | 67.4 [67.5, 67.6] |  |  | 1000 |
| L3-pq | X25519MLKEM768 | mldsa65 | 18398 | 34.9 | 65.5 [65.7, 66.1] | 66.0 [66.3, 66.6] | -1.4 (-2%) [-1.4, -1.4] | -1.4 (-2%) [-1.4, -1.4] | 1000 |
| L5-classical | P-521 | ecdsa-p521 | 1963 | 42.8 | 73.9 [73.9, 74.2] | 74.4 [74.5, 74.8] |  |  | 1000 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 36.2 | 66.7 [67.0, 67.4] | 67.3 [67.6, 68.0] | -7.1 (-10%) [-7.2, -7.1] | -7.1 (-10%) [-7.2, -7.1] | 1000 |
| L3-pq-kex | X25519MLKEM768 | ecdsa-p384 | 1816 | 34.4 | 65.5 [65.5, 65.6] | 66.0 [66.1, 66.1] | -1.4 (-2%) [-1.4, -1.4] | -1.4 (-2%) [-1.4, -1.4] | 1000 |
| L5-pq-kex | MLKEM1024 | ecdsa-p521 | 1963 | 38.0 | 68.6 [69.0, 69.1] | 69.1 [69.6, 69.7] | -5.3 (-7%) [-5.3, -5.3] | -5.3 (-7%) [-5.3, -5.3] | 1000 |

### broadband (30 ms RTT, 100 Mbit/s down, 20 Mbit/s up), 8KB response, token (address validated by a token (emulated: amplification factor 1000), initial window 10 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 31.6 | 62.7 [62.7, 62.8] | 63.2 [63.3, 63.4] |  |  | 1000 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 32.3 | 63.3 [63.4, 63.4] | 63.9 [63.9, 64.0] | +0.7 (+1%) [+0.7, +0.7] | +0.7 (+1%) [+0.7, +0.7] | 1000 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 64.1 | 94.6 [94.8, 95.0] | 95.2 [95.3, 95.6] | +32.0 (+51%) [+31.9, +32.0] | +31.9 (+51%) [+31.9, +32.0] | 1000 |
| L3-classical | P-384 | ecdsa-p384 | 1816 | 35.8 | 66.8 [66.9, 67.0] | 67.4 [67.5, 67.6] |  |  | 1000 |
| L3-pq | X25519MLKEM768 | mldsa65 | 18398 | 65.0 | 95.5 [95.8, 96.2] | 96.1 [96.3, 96.7] | +28.7 (+43%) [+28.6, +28.7] | +28.6 (+42%) [+28.6, +28.7] | 1000 |
| L5-classical | P-521 | ecdsa-p521 | 1963 | 42.8 | 73.9 [73.9, 74.2] | 74.4 [74.5, 74.7] |  |  | 1000 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 66.2 | 96.8 [97.1, 97.4] | 97.4 [97.7, 98.0] | +22.9 (+31%) [+22.9, +22.9] | +22.9 (+31%) [+22.9, +22.9] | 1000 |
| L3-pq-kex | X25519MLKEM768 | ecdsa-p384 | 1816 | 34.4 | 65.4 [65.5, 65.6] | 66.0 [66.1, 66.1] | -1.4 (-2%) [-1.4, -1.4] | -1.4 (-2%) [-1.4, -1.4] | 1000 |
| L5-pq-kex | MLKEM1024 | ecdsa-p521 | 1963 | 38.0 | 68.6 [69.0, 69.1] | 69.1 [69.6, 69.7] | -5.3 (-7%) [-5.3, -5.3] | -5.3 (-7%) [-5.3, -5.3] | 1000 |

### broadband (30 ms RTT, 100 Mbit/s down, 20 Mbit/s up), 8KB response, retry (address validated by a Retry, initial window 30 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 62.3 | 93.3 [93.4, 93.5] | 93.9 [94.0, 94.1] |  |  | 1000 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 63.1 | 94.1 [94.1, 94.2] | 94.7 [94.7, 94.8] | +0.8 (+1%) [+0.8, +0.8] | +0.7 (+1%) [+0.7, +0.8] | 1000 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 64.8 | 95.3 [95.5, 95.7] | 95.9 [96.1, 96.3] | +2.0 (+2%) [+2.0, +2.0] | +2.0 (+2%) [+2.0, +2.0] | 1000 |
| L3-classical | P-384 | ecdsa-p384 | 1816 | 67.0 | 98.0 [98.1, 98.2] | 98.6 [98.7, 98.8] |  |  | 1000 |
| L3-pq | X25519MLKEM768 | mldsa65 | 18398 | 65.7 | 96.2 [96.5, 96.9] | 96.8 [97.1, 97.5] | -1.8 (-2%) [-1.8, -1.8] | -1.8 (-2%) [-1.8, -1.8] | 1000 |
| L5-classical | P-521 | ecdsa-p521 | 1963 | 74.9 | 105.9 [106.0, 106.3] | 106.5 [106.6, 106.9] |  |  | 1000 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 67.0 | 97.5 [97.8, 98.1] | 98.1 [98.3, 98.7] | -8.4 (-8%) [-8.5, -8.4] | -8.4 (-8%) [-8.5, -8.4] | 1000 |
| L3-pq-kex | X25519MLKEM768 | ecdsa-p384 | 1816 | 65.2 | 96.2 [96.3, 96.4] | 96.8 [96.8, 97.0] | -1.8 (-2%) [-1.8, -1.8] | -1.8 (-2%) [-1.8, -1.8] | 1000 |
| L5-pq-kex | MLKEM1024 | ecdsa-p521 | 1963 | 68.8 | 99.3 [99.8, 99.9] | 99.9 [100.4, 100.5] | -6.6 (-6%) [-6.6, -6.6] | -6.6 (-6%) [-6.6, -6.6] | 1000 |

### broadband (30 ms RTT, 100 Mbit/s down, 20 Mbit/s up), 35KB response, strict (amplification factor 3, initial window 10 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 31.6 | 62.7 [62.7, 62.8] | 94.7 [94.8, 94.9] |  |  | 1000 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 32.3 | 63.3 [63.4, 63.4] | 95.4 [95.4, 95.5] | +0.7 (+1%) [+0.7, +0.7] | +0.7 (+1%) [+0.7, +0.7] | 1000 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 64.4 | 94.9 [95.1, 95.4] | 126.8 [127.0, 127.3] | +32.2 (+51%) [+32.2, +32.3] | +32.1 (+34%) [+32.1, +32.1] | 1000 |
| L3-classical | P-384 | ecdsa-p384 | 1816 | 35.8 | 66.8 [66.9, 67.1] | 98.9 [99.0, 99.2] |  |  | 1000 |
| L3-pq | X25519MLKEM768 | mldsa65 | 18398 | 94.1 | 124.7 [124.9, 125.3] | 156.4 [156.6, 157.0] | +57.8 (+87%) [+57.8, +57.8] | +57.5 (+58%) [+57.5, +57.5] | 1000 |
| L5-classical | P-521 | ecdsa-p521 | 1963 | 42.8 | 73.9 [74.0, 74.2] | 105.9 [106.0, 106.3] |  |  | 1000 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 95.3 | 125.9 [126.2, 126.6] | 157.2 [157.5, 157.9] | +52.0 (+70%) [+52.0, +52.1] | +51.3 (+48%) [+51.2, +51.3] | 1000 |
| L3-pq-kex | X25519MLKEM768 | ecdsa-p384 | 1816 | 34.4 | 65.5 [65.5, 65.6] | 97.5 [97.5, 97.7] | -1.4 (-2%) [-1.4, -1.4] | -1.4 (-1%) [-1.4, -1.4] | 1000 |
| L5-pq-kex | MLKEM1024 | ecdsa-p521 | 1963 | 38.0 | 68.6 [69.1, 69.1] | 100.6 [101.1, 101.2] | -5.3 (-7%) [-5.3, -5.3] | -5.3 (-5%) [-5.3, -5.3] | 1000 |

### broadband (30 ms RTT, 100 Mbit/s down, 20 Mbit/s up), 35KB response, lax (amplification factor 20, initial window 30 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 31.6 | 62.7 [62.7, 62.8] | 65.6 [65.6, 65.7] |  |  | 1000 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 32.3 | 63.3 [63.4, 63.4] | 66.2 [66.3, 66.3] | +0.7 (+1%) [+0.7, +0.7] | +0.7 (+1%) [+0.6, +0.7] | 1000 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 34.0 | 64.6 [64.7, 65.0] | 67.4 [67.6, 67.8] | +1.9 (+3%) [+1.9, +1.9] | +1.9 (+3%) [+1.9, +1.9] | 1000 |
| L3-classical | P-384 | ecdsa-p384 | 1816 | 35.8 | 66.8 [66.9, 67.0] | 69.7 [69.8, 69.9] |  |  | 1000 |
| L3-pq | X25519MLKEM768 | mldsa65 | 18398 | 34.9 | 65.5 [65.7, 66.0] | 68.3 [68.6, 68.9] | -1.4 (-2%) [-1.4, -1.4] | -1.4 (-2%) [-1.4, -1.4] | 1000 |
| L5-classical | P-521 | ecdsa-p521 | 1963 | 42.8 | 73.9 [74.0, 74.2] | 76.8 [76.8, 77.0] |  |  | 1000 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 36.2 | 66.7 [67.0, 67.4] | 69.6 [69.9, 70.2] | -7.1 (-10%) [-7.2, -7.1] | -7.1 (-9%) [-7.2, -7.1] | 1000 |
| L3-pq-kex | X25519MLKEM768 | ecdsa-p384 | 1816 | 34.4 | 65.5 [65.5, 65.6] | 68.3 [68.4, 68.5] | -1.4 (-2%) [-1.4, -1.4] | -1.4 (-2%) [-1.4, -1.4] | 1000 |
| L5-pq-kex | MLKEM1024 | ecdsa-p521 | 1963 | 38.0 | 68.6 [69.1, 69.1] | 71.4 [71.9, 72.0] | -5.3 (-7%) [-5.3, -5.3] | -5.3 (-7%) [-5.3, -5.3] | 1000 |

### broadband (30 ms RTT, 100 Mbit/s down, 20 Mbit/s up), 35KB response, padded (amplification factor 6, initial window 30 packets, client first flight padded per suite)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 31.6 | 62.7 [62.7, 62.8] | 65.5 [65.6, 65.7] |  |  | 1000 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 32.3 | 63.3 [63.4, 63.4] | 66.2 [66.3, 66.3] | +0.7 (+1%) [+0.7, +0.7] | +0.6 (+1%) [+0.6, +0.7] | 1000 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 34.0 | 64.6 [64.7, 64.9] | 67.4 [67.6, 67.8] | +1.9 (+3%) [+1.9, +1.9] | +1.9 (+3%) [+1.9, +1.9] | 1000 |
| L3-classical | P-384 | ecdsa-p384 | 1816 | 35.8 | 66.8 [66.9, 67.0] | 69.7 [69.8, 69.9] |  |  | 1000 |
| L3-pq | X25519MLKEM768 | mldsa65 | 18398 | 34.9 | 65.5 [65.8, 66.1] | 68.4 [68.7, 69.0] | -1.3 (-2%) [-1.4, -1.3] | -1.3 (-2%) [-1.4, -1.3] | 1000 |
| L5-classical | P-521 | ecdsa-p521 | 1963 | 42.8 | 73.9 [74.0, 74.2] | 76.8 [76.8, 77.0] |  |  | 1000 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 36.2 | 66.7 [67.0, 67.3] | 69.6 [69.9, 70.2] | -7.2 (-10%) [-7.2, -7.1] | -7.2 (-9%) [-7.2, -7.1] | 1000 |
| L3-pq-kex | X25519MLKEM768 | ecdsa-p384 | 1816 | 34.4 | 65.5 [65.5, 65.6] | 68.3 [68.4, 68.5] | -1.4 (-2%) [-1.4, -1.4] | -1.4 (-2%) [-1.4, -1.4] | 1000 |
| L5-pq-kex | MLKEM1024 | ecdsa-p521 | 1963 | 38.0 | 68.6 [69.0, 69.1] | 71.4 [71.9, 72.0] | -5.3 (-7%) [-5.3, -5.3] | -5.3 (-7%) [-5.3, -5.3] | 1000 |

### broadband (30 ms RTT, 100 Mbit/s down, 20 Mbit/s up), 35KB response, token (address validated by a token (emulated: amplification factor 1000), initial window 10 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 31.6 | 62.7 [62.7, 62.8] | 94.7 [94.8, 94.9] |  |  | 1000 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 32.3 | 63.3 [63.4, 63.4] | 95.4 [95.4, 95.5] | +0.7 (+1%) [+0.7, +0.7] | +0.7 (+1%) [+0.7, +0.7] | 1000 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 64.1 | 94.6 [94.8, 95.1] | 126.4 [126.6, 126.8] | +32.0 (+51%) [+31.9, +32.0] | +31.7 (+33%) [+31.7, +31.7] | 1000 |
| L3-classical | P-384 | ecdsa-p384 | 1816 | 35.8 | 66.8 [66.9, 67.0] | 98.9 [99.0, 99.2] |  |  | 1000 |
| L3-pq | X25519MLKEM768 | mldsa65 | 18398 | 64.9 | 95.5 [95.7, 96.1] | 127.0 [127.3, 127.7] | +28.6 (+43%) [+28.6, +28.7] | +28.1 (+28%) [+28.1, +28.2] | 1000 |
| L5-classical | P-521 | ecdsa-p521 | 1963 | 42.8 | 73.9 [74.0, 74.2] | 105.9 [106.0, 106.3] |  |  | 1000 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 66.2 | 96.8 [97.0, 97.4] | 127.9 [128.2, 128.5] | +22.9 (+31%) [+22.9, +22.9] | +22.0 (+21%) [+22.0, +22.0] | 1000 |
| L3-pq-kex | X25519MLKEM768 | ecdsa-p384 | 1816 | 34.4 | 65.5 [65.5, 65.6] | 97.5 [97.5, 97.7] | -1.4 (-2%) [-1.4, -1.4] | -1.4 (-1%) [-1.4, -1.4] | 1000 |
| L5-pq-kex | MLKEM1024 | ecdsa-p521 | 1963 | 38.0 | 68.6 [69.1, 69.1] | 100.6 [101.1, 101.2] | -5.3 (-7%) [-5.3, -5.3] | -5.3 (-5%) [-5.3, -5.3] | 1000 |

### broadband (30 ms RTT, 100 Mbit/s down, 20 Mbit/s up), 35KB response, retry (address validated by a Retry, initial window 30 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 62.3 | 93.4 [93.4, 93.5] | 96.2 [96.3, 96.4] |  |  | 1000 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 63.1 | 94.1 [94.2, 94.2] | 97.0 [97.0, 97.1] | +0.8 (+1%) [+0.8, +0.8] | +0.8 (+1%) [+0.7, +0.8] | 1000 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 64.8 | 95.3 [95.5, 95.8] | 98.2 [98.4, 98.6] | +2.0 (+2%) [+2.0, +2.0] | +2.0 (+2%) [+2.0, +2.0] | 1000 |
| L3-classical | P-384 | ecdsa-p384 | 1816 | 67.0 | 98.1 [98.1, 98.3] | 100.9 [101.0, 101.2] |  |  | 1000 |
| L3-pq | X25519MLKEM768 | mldsa65 | 18398 | 65.7 | 96.2 [96.5, 96.9] | 99.1 [99.4, 99.7] | -1.8 (-2%) [-1.8, -1.8] | -1.8 (-2%) [-1.8, -1.8] | 1000 |
| L5-classical | P-521 | ecdsa-p521 | 1963 | 74.9 | 105.9 [106.1, 106.3] | 108.8 [108.9, 109.2] |  |  | 1000 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 66.9 | 97.5 [97.8, 98.1] | 100.4 [100.7, 101.0] | -8.5 (-8%) [-8.5, -8.4] | -8.5 (-8%) [-8.5, -8.4] | 1000 |
| L3-pq-kex | X25519MLKEM768 | ecdsa-p384 | 1816 | 65.2 | 96.2 [96.3, 96.4] | 99.1 [99.2, 99.2] | -1.8 (-2%) [-1.8, -1.8] | -1.8 (-2%) [-1.8, -1.8] | 1000 |
| L5-pq-kex | MLKEM1024 | ecdsa-p521 | 1963 | 68.8 | 99.4 [99.8, 99.9] | 102.2 [102.7, 102.8] | -6.6 (-6%) [-6.6, -6.6] | -6.6 (-6%) [-6.6, -6.6] | 1000 |

### broadband (30 ms RTT, 100 Mbit/s down, 20 Mbit/s up), 100KB response, strict (amplification factor 3, initial window 10 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 31.6 | 62.7 [62.7, 62.8] | 154.1 [154.2, 154.4] |  |  | 200 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 32.3 | 63.4 [63.4, 63.4] | 154.8 [154.8, 155.0] | +0.7 (+1%) [+0.7, +0.7] | +0.7 (+0%) [+0.7, +0.7] | 200 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 64.4 | 95.0 [95.1, 95.3] | 185.7 [185.9, 186.4] | +32.3 (+51%) [+32.2, +32.3] | +31.6 (+20%) [+31.5, +31.7] | 200 |
| L3-classical | P-384 | ecdsa-p384 | 1816 | 35.8 | 66.8 [66.9, 67.0] | 158.3 [158.4, 158.5] |  |  | 200 |
| L3-pq | X25519MLKEM768 | mldsa65 | 18398 | 94.1 | 124.7 [125.0, 125.3] | 189.3 [189.6, 190.0] | +57.8 (+87%) [+57.8, +57.9] | +31.0 (+20%) [+31.0, +31.1] | 200 |
| L5-classical | P-521 | ecdsa-p521 | 1963 | 42.8 | 73.9 [74.0, 74.3] | 165.3 [165.5, 165.8] |  |  | 200 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 95.4 | 125.9 [126.2, 126.5] | 189.2 [189.5, 189.9] | +52.0 (+70%) [+52.0, +52.1] | +23.9 (+14%) [+23.8, +23.9] | 200 |
| L3-pq-kex | X25519MLKEM768 | ecdsa-p384 | 1816 | 34.4 | 65.5 [65.5, 65.6] | 156.9 [156.9, 157.2] | -1.4 (-2%) [-1.4, -1.4] | -1.4 (-1%) [-1.4, -1.4] | 200 |
| L5-pq-kex | MLKEM1024 | ecdsa-p521 | 1963 | 38.0 | 68.6 [69.1, 69.2] | 160.0 [160.5, 160.6] | -5.3 (-7%) [-5.3, -5.3] | -5.3 (-3%) [-5.4, -5.2] | 200 |

### broadband (30 ms RTT, 100 Mbit/s down, 20 Mbit/s up), 100KB response, lax (amplification factor 20, initial window 30 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 31.6 | 62.7 [62.7, 62.9] | 98.1 [98.1, 98.3] |  |  | 200 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 32.3 | 63.4 [63.4, 63.4] | 98.7 [98.8, 98.8] | +0.7 (+1%) [+0.7, +0.7] | +0.7 (+1%) [+0.6, +0.7] | 200 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 34.0 | 64.6 [64.7, 65.0] | 99.9 [100.1, 100.4] | +1.9 (+3%) [+1.8, +1.9] | +1.9 (+2%) [+1.8, +1.9] | 200 |
| L3-classical | P-384 | ecdsa-p384 | 1816 | 35.8 | 66.9 [66.9, 67.1] | 102.3 [102.3, 102.6] |  |  | 200 |
| L3-pq | X25519MLKEM768 | mldsa65 | 18398 | 34.9 | 65.5 [65.8, 66.2] | 100.9 [101.2, 101.5] | -1.4 (-2%) [-1.4, -1.3] | -1.4 (-1%) [-1.4, -1.3] | 200 |
| L5-classical | P-521 | ecdsa-p521 | 1963 | 42.8 | 73.9 [74.0, 74.2] | 109.3 [109.4, 109.6] |  |  | 200 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 36.2 | 66.7 [67.0, 67.4] | 102.1 [102.4, 102.7] | -7.2 (-10%) [-7.2, -7.1] | -7.2 (-7%) [-7.2, -7.1] | 200 |
| L3-pq-kex | X25519MLKEM768 | ecdsa-p384 | 1816 | 34.4 | 65.5 [65.5, 65.6] | 100.9 [100.9, 101.0] | -1.4 (-2%) [-1.4, -1.4] | -1.4 (-1%) [-1.4, -1.4] | 200 |
| L5-pq-kex | MLKEM1024 | ecdsa-p521 | 1963 | 38.0 | 68.6 [69.1, 69.2] | 104.0 [104.5, 104.6] | -5.3 (-7%) [-5.3, -5.2] | -5.3 (-5%) [-5.3, -5.2] | 200 |

### broadband (30 ms RTT, 100 Mbit/s down, 20 Mbit/s up), 100KB response, padded (amplification factor 6, initial window 30 packets, client first flight padded per suite)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 31.6 | 62.7 [62.7, 62.9] | 98.1 [98.1, 98.4] |  |  | 200 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 32.3 | 63.4 [63.4, 63.4] | 98.7 [98.8, 98.9] | +0.7 (+1%) [+0.7, +0.7] | +0.7 (+1%) [+0.6, +0.7] | 200 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 34.0 | 64.6 [64.7, 64.9] | 100.0 [100.1, 100.3] | +1.9 (+3%) [+1.9, +1.9] | +1.9 (+2%) [+1.9, +1.9] | 200 |
| L3-classical | P-384 | ecdsa-p384 | 1816 | 35.8 | 66.9 [66.9, 67.1] | 102.3 [102.3, 102.5] |  |  | 200 |
| L3-pq | X25519MLKEM768 | mldsa65 | 18398 | 34.9 | 65.5 [65.8, 66.2] | 100.9 [101.2, 101.6] | -1.3 (-2%) [-1.4, -1.3] | -1.3 (-1%) [-1.4, -1.3] | 200 |
| L5-classical | P-521 | ecdsa-p521 | 1963 | 42.8 | 73.9 [74.0, 74.2] | 109.3 [109.4, 109.7] |  |  | 200 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 36.2 | 66.8 [67.0, 67.5] | 102.1 [102.4, 102.9] | -7.1 (-10%) [-7.2, -7.1] | -7.2 (-7%) [-7.2, -7.1] | 200 |
| L3-pq-kex | X25519MLKEM768 | ecdsa-p384 | 1816 | 34.4 | 65.5 [65.5, 65.6] | 100.9 [100.9, 101.0] | -1.4 (-2%) [-1.4, -1.4] | -1.4 (-1%) [-1.4, -1.4] | 200 |
| L5-pq-kex | MLKEM1024 | ecdsa-p521 | 1963 | 38.0 | 68.6 [69.1, 69.2] | 104.0 [104.5, 104.6] | -5.3 (-7%) [-5.3, -5.2] | -5.3 (-5%) [-5.3, -5.2] | 200 |

### broadband (30 ms RTT, 100 Mbit/s down, 20 Mbit/s up), 100KB response, token (address validated by a token (emulated: amplification factor 1000), initial window 10 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 31.6 | 62.7 [62.7, 62.8] | 154.1 [154.2, 154.3] |  |  | 200 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 32.3 | 63.4 [63.4, 63.5] | 154.8 [154.8, 155.0] | +0.7 (+1%) [+0.7, +0.7] | +0.7 (+0%) [+0.6, +0.7] | 200 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 64.0 | 94.6 [94.7, 95.0] | 159.5 [159.7, 159.9] | +31.9 (+51%) [+31.9, +32.0] | +5.4 (+3%) [+5.3, +5.4] | 200 |
| L3-classical | P-384 | ecdsa-p384 | 1816 | 35.8 | 66.9 [66.9, 67.1] | 158.3 [158.4, 158.7] |  |  | 200 |
| L3-pq | X25519MLKEM768 | mldsa65 | 18398 | 64.9 | 95.5 [95.7, 96.1] | 159.7 [159.9, 160.4] | +28.6 (+43%) [+28.6, +28.7] | +1.4 (+1%) [+1.3, +1.5] | 200 |
| L5-classical | P-521 | ecdsa-p521 | 1963 | 42.8 | 73.9 [74.0, 74.3] | 165.3 [165.5, 165.9] |  |  | 200 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 66.2 | 96.8 [97.1, 97.4] | 159.7 [160.0, 160.4] | +22.9 (+31%) [+22.8, +22.9] | -5.6 (-3%) [-5.6, -5.5] | 200 |
| L3-pq-kex | X25519MLKEM768 | ecdsa-p384 | 1816 | 34.4 | 65.5 [65.5, 65.6] | 156.9 [157.0, 157.3] | -1.4 (-2%) [-1.4, -1.4] | -1.4 (-1%) [-1.4, -1.4] | 200 |
| L5-pq-kex | MLKEM1024 | ecdsa-p521 | 1963 | 38.0 | 68.6 [69.1, 69.1] | 160.0 [160.5, 160.6] | -5.3 (-7%) [-5.3, -5.1] | -5.3 (-3%) [-5.4, -5.0] | 200 |

### broadband (30 ms RTT, 100 Mbit/s down, 20 Mbit/s up), 100KB response, retry (address validated by a Retry, initial window 30 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 62.3 | 93.4 [93.4, 93.6] | 128.8 [128.8, 129.0] |  |  | 200 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 63.1 | 94.1 [94.2, 94.2] | 129.5 [129.6, 129.7] | +0.7 (+1%) [+0.7, +0.8] | +0.7 (+1%) [+0.7, +0.8] | 200 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 64.8 | 95.4 [95.6, 95.8] | 130.7 [130.9, 131.2] | +2.0 (+2%) [+2.0, +2.0] | +2.0 (+2%) [+1.9, +2.0] | 200 |
| L3-classical | P-384 | ecdsa-p384 | 1816 | 67.0 | 98.1 [98.2, 98.4] | 133.5 [133.6, 133.9] |  |  | 200 |
| L3-pq | X25519MLKEM768 | mldsa65 | 18398 | 65.7 | 96.3 [96.5, 96.8] | 131.7 [131.9, 132.2] | -1.8 (-2%) [-1.9, -1.8] | -1.8 (-1%) [-1.9, -1.8] | 200 |
| L5-classical | P-521 | ecdsa-p521 | 1963 | 74.9 | 106.0 [106.1, 106.2] | 141.4 [141.5, 141.7] |  |  | 200 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 67.0 | 97.6 [97.8, 98.1] | 132.9 [133.2, 133.5] | -8.4 (-8%) [-8.5, -8.3] | -8.4 (-6%) [-8.5, -8.3] | 200 |
| L3-pq-kex | X25519MLKEM768 | ecdsa-p384 | 1816 | 65.2 | 96.3 [96.3, 96.4] | 131.6 [131.7, 131.8] | -1.8 (-2%) [-1.9, -1.8] | -1.9 (-1%) [-1.9, -1.8] | 200 |
| L5-pq-kex | MLKEM1024 | ecdsa-p521 | 1963 | 68.8 | 99.4 [99.8, 99.9] | 134.7 [135.2, 135.3] | -6.6 (-6%) [-6.6, -6.6] | -6.6 (-5%) [-6.6, -6.6] | 200 |

### broadband (30 ms RTT, 100 Mbit/s down, 20 Mbit/s up), 1MB response, strict (amplification factor 3, initial window 10 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 31.6 | 62.8 [62.9, 63.0] | 265.1 [265.3, 265.7] |  |  | 200 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 32.3 | 63.5 [63.5, 63.6] | 265.8 [265.9, 266.4] | +0.7 (+1%) [+0.7, +0.7] | +0.6 (+0%) [+0.6, +0.7] | 200 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 64.4 | 95.1 [95.3, 95.5] | 293.9 [294.2, 294.8] | +32.3 (+51%) [+32.2, +32.3] | +28.8 (+11%) [+28.7, +28.9] | 200 |
| L3-classical | P-384 | ecdsa-p384 | 1816 | 35.8 | 67.0 [67.1, 67.2] | 269.3 [269.5, 269.9] |  |  | 200 |
| L3-pq | X25519MLKEM768 | mldsa65 | 18398 | 94.1 | 124.8 [125.1, 125.4] | 316.7 [317.1, 317.6] | +57.8 (+86%) [+57.7, +57.8] | +47.4 (+18%) [+47.3, +47.5] | 200 |
| L5-classical | P-521 | ecdsa-p521 | 1963 | 42.8 | 74.1 [74.2, 74.4] | 276.4 [276.6, 277.0] |  |  | 200 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 95.3 | 126.1 [126.3, 126.7] | 304.3 [304.7, 307.7] | +52.0 (+70%) [+52.0, +52.1] | +27.9 (+10%) [+27.8, +28.0] | 200 |
| L3-pq-kex | X25519MLKEM768 | ecdsa-p384 | 1816 | 34.4 | 65.6 [65.7, 65.7] | 267.9 [268.0, 268.4] | -1.4 (-2%) [-1.4, -1.4] | -1.4 (-1%) [-1.4, -1.4] | 200 |
| L5-pq-kex | MLKEM1024 | ecdsa-p521 | 1963 | 38.0 | 68.8 [69.2, 69.3] | 271.1 [271.5, 271.8] | -5.3 (-7%) [-5.3, -5.2] | -5.3 (-2%) [-5.3, -5.1] | 200 |

### broadband (30 ms RTT, 100 Mbit/s down, 20 Mbit/s up), 1MB response, lax (amplification factor 20, initial window 30 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 31.6 | 62.9 [62.9, 63.0] | 219.3 [219.4, 219.6] |  |  | 200 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 32.3 | 63.5 [63.6, 63.6] | 220.0 [220.0, 220.2] | +0.7 (+1%) [+0.6, +0.7] | +0.7 (+0%) [+0.6, +0.7] | 200 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 34.0 | 64.7 [64.9, 65.1] | 221.1 [221.3, 221.5] | +1.8 (+3%) [+1.8, +1.9] | +1.8 (+1%) [+1.8, +1.9] | 200 |
| L3-classical | P-384 | ecdsa-p384 | 1816 | 35.8 | 67.0 [67.1, 67.2] | 223.4 [223.5, 223.7] |  |  | 200 |
| L3-pq | X25519MLKEM768 | mldsa65 | 18398 | 34.9 | 65.7 [66.0, 66.3] | 222.1 [222.4, 222.8] | -1.3 (-2%) [-1.4, -1.3] | -1.3 (-1%) [-1.4, -1.2] | 200 |
| L5-classical | P-521 | ecdsa-p521 | 1963 | 42.8 | 74.1 [74.1, 74.3] | 230.5 [230.7, 231.0] |  |  | 200 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 36.2 | 66.9 [67.1, 67.5] | 223.3 [223.7, 223.9] | -7.2 (-10%) [-7.2, -7.1] | -7.2 (-3%) [-7.2, -7.1] | 200 |
| L3-pq-kex | X25519MLKEM768 | ecdsa-p384 | 1816 | 34.4 | 65.6 [65.7, 65.7] | 222.0 [222.1, 222.3] | -1.4 (-2%) [-1.4, -1.4] | -1.4 (-1%) [-1.5, -1.4] | 200 |
| L5-pq-kex | MLKEM1024 | ecdsa-p521 | 1963 | 38.0 | 68.8 [69.2, 69.4] | 225.2 [225.6, 225.9] | -5.3 (-7%) [-5.3, -5.2] | -5.3 (-2%) [-5.3, -5.2] | 200 |

### broadband (30 ms RTT, 100 Mbit/s down, 20 Mbit/s up), 1MB response, padded (amplification factor 6, initial window 30 packets, client first flight padded per suite)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 31.6 | 62.8 [62.9, 63.0] | 219.2 [219.3, 219.6] |  |  | 200 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 32.3 | 63.5 [63.5, 63.6] | 219.9 [220.0, 220.0] | +0.7 (+1%) [+0.6, +0.7] | +0.7 (+0%) [+0.7, +0.7] | 200 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 34.0 | 64.8 [64.9, 65.1] | 221.2 [221.3, 221.6] | +1.9 (+3%) [+1.9, +2.0] | +1.9 (+1%) [+1.9, +2.0] | 200 |
| L3-classical | P-384 | ecdsa-p384 | 1816 | 35.8 | 67.0 [67.1, 67.2] | 223.5 [223.6, 223.8] |  |  | 200 |
| L3-pq | X25519MLKEM768 | mldsa65 | 18398 | 34.9 | 65.6 [65.9, 66.2] | 222.1 [222.3, 222.6] | -1.4 (-2%) [-1.5, -1.4] | -1.4 (-1%) [-1.5, -1.3] | 200 |
| L5-classical | P-521 | ecdsa-p521 | 1963 | 42.8 | 74.1 [74.2, 74.4] | 230.5 [230.7, 231.0] |  |  | 200 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 36.2 | 66.9 [67.2, 67.6] | 223.4 [223.6, 224.0] | -7.1 (-10%) [-7.2, -7.1] | -7.1 (-3%) [-7.2, -7.1] | 200 |
| L3-pq-kex | X25519MLKEM768 | ecdsa-p384 | 1816 | 34.4 | 65.6 [65.7, 65.8] | 222.0 [222.1, 222.4] | -1.4 (-2%) [-1.4, -1.4] | -1.4 (-1%) [-1.4, -1.4] | 200 |
| L5-pq-kex | MLKEM1024 | ecdsa-p521 | 1963 | 38.0 | 68.8 [69.2, 69.3] | 225.3 [225.7, 225.9] | -5.3 (-7%) [-5.3, -5.1] | -5.2 (-2%) [-5.3, -5.0] | 200 |

### broadband (30 ms RTT, 100 Mbit/s down, 20 Mbit/s up), 1MB response, token (address validated by a token (emulated: amplification factor 1000), initial window 10 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 31.6 | 62.8 [62.9, 63.0] | 265.1 [265.2, 265.4] |  |  | 200 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 32.3 | 63.5 [63.6, 63.6] | 265.8 [265.9, 266.1] | +0.7 (+1%) [+0.7, +0.7] | +0.7 (+0%) [+0.7, +0.7] | 200 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 64.1 | 94.8 [95.0, 95.2] | 289.9 [290.2, 290.5] | +32.0 (+51%) [+32.0, +32.0] | +24.8 (+9%) [+24.8, +24.9] | 200 |
| L3-classical | P-384 | ecdsa-p384 | 1816 | 35.8 | 67.0 [67.1, 67.2] | 269.3 [269.5, 269.7] |  |  | 200 |
| L3-pq | X25519MLKEM768 | mldsa65 | 18398 | 64.9 | 95.7 [95.9, 96.2] | 284.0 [284.3, 284.5] | +28.6 (+43%) [+28.6, +28.7] | +14.7 (+5%) [+14.6, +14.8] | 200 |
| L5-classical | P-521 | ecdsa-p521 | 1963 | 42.8 | 74.1 [74.2, 74.4] | 276.4 [276.6, 277.0] |  |  | 200 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 66.2 | 97.0 [97.2, 97.8] | 273.5 [273.7, 274.3] | +22.9 (+31%) [+22.8, +23.0] | -2.9 (-1%) [-3.0, -2.8] | 200 |
| L3-pq-kex | X25519MLKEM768 | ecdsa-p384 | 1816 | 34.4 | 65.6 [65.7, 65.7] | 267.9 [268.0, 268.1] | -1.4 (-2%) [-1.4, -1.4] | -1.4 (-1%) [-1.4, -1.4] | 200 |
| L5-pq-kex | MLKEM1024 | ecdsa-p521 | 1963 | 38.0 | 68.7 [69.2, 69.3] | 271.0 [271.5, 271.6] | -5.3 (-7%) [-5.4, -5.3] | -5.3 (-2%) [-5.4, -5.3] | 200 |

### broadband (30 ms RTT, 100 Mbit/s down, 20 Mbit/s up), 1MB response, retry (address validated by a Retry, initial window 30 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 62.3 | 93.6 [93.6, 93.7] | 250.0 [250.1, 250.4] |  |  | 200 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 63.1 | 94.3 [94.4, 94.5] | 250.7 [250.8, 251.1] | +0.8 (+1%) [+0.7, +0.8] | +0.7 (+0%) [+0.7, +0.8] | 200 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 64.8 | 95.5 [95.7, 95.9] | 251.9 [252.2, 252.3] | +1.9 (+2%) [+1.9, +2.0] | +2.0 (+1%) [+1.9, +2.0] | 200 |
| L3-classical | P-384 | ecdsa-p384 | 1816 | 67.0 | 98.3 [98.3, 98.5] | 254.7 [254.8, 255.1] |  |  | 200 |
| L3-pq | X25519MLKEM768 | mldsa65 | 18398 | 65.7 | 96.5 [96.7, 97.0] | 252.9 [253.1, 253.5] | -1.8 (-2%) [-1.8, -1.7] | -1.8 (-1%) [-1.9, -1.7] | 200 |
| L5-classical | P-521 | ecdsa-p521 | 1963 | 74.9 | 106.1 [106.2, 106.5] | 262.6 [262.7, 263.1] |  |  | 200 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 66.9 | 97.6 [97.9, 98.3] | 254.1 [254.4, 254.8] | -8.5 (-8%) [-8.6, -8.5] | -8.5 (-3%) [-8.6, -8.4] | 200 |
| L3-pq-kex | X25519MLKEM768 | ecdsa-p384 | 1816 | 65.2 | 96.4 [96.4, 96.5] | 252.8 [252.9, 253.2] | -1.9 (-2%) [-1.9, -1.8] | -1.9 (-1%) [-1.9, -1.9] | 200 |
| L5-pq-kex | MLKEM1024 | ecdsa-p521 | 1963 | 68.8 | 99.5 [99.9, 100.0] | 255.9 [256.4, 256.5] | -6.6 (-6%) [-6.6, -6.6] | -6.6 (-3%) [-6.7, -6.6] | 200 |

### lte (70 ms RTT, 12 Mbit/s down, 12 Mbit/s up), 1KB response, strict (amplification factor 3, initial window 10 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 73.2 | 144.9 [144.9, 144.9] | 144.9 [144.9, 145.0] |  |  | 1000 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 74.9 | 146.6 [146.6, 146.6] | 146.6 [146.6, 146.6] | +1.7 (+1%) [+1.7, +1.7] | +1.7 (+1%) [+1.7, +1.7] | 1000 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 152.9 | 224.6 [224.8, 225.0] | 224.6 [224.8, 225.0] | +79.8 (+55%) [+79.7, +79.8] | +79.8 (+55%) [+79.7, +79.8] | 1000 |
| L3-classical | P-384 | ecdsa-p384 | 1816 | 77.1 | 148.8 [148.8, 148.9] | 148.8 [148.8, 148.9] |  |  | 1000 |
| L3-pq | X25519MLKEM768 | mldsa65 | 18398 | 216.7 | 288.4 [288.7, 289.0] | 288.4 [288.7, 289.0] | +139.6 (+94%) [+139.6, +139.6] | +139.6 (+94%) [+139.6, +139.6] | 1000 |
| L5-classical | P-521 | ecdsa-p521 | 1963 | 83.9 | 156.4 [156.5, 156.7] | 156.4 [156.5, 156.7] |  |  | 1000 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 223.5 | 295.2 [295.5, 295.9] | 295.2 [295.5, 295.9] | +138.8 (+89%) [+138.8, +138.8] | +138.8 (+89%) [+138.8, +138.8] | 1000 |
| L3-pq-kex | X25519MLKEM768 | ecdsa-p384 | 1816 | 77.2 | 148.9 [148.9, 149.0] | 148.9 [148.9, 149.0] | +0.1 (+0%) [+0.1, +0.1] | +0.1 (+0%) [+0.1, +0.1] | 1000 |
| L5-pq-kex | MLKEM1024 | ecdsa-p521 | 1963 | 81.3 | 153.0 [153.0, 153.1] | 153.0 [153.0, 153.1] | -3.4 (-2%) [-3.4, -3.4] | -3.4 (-2%) [-3.4, -3.4] | 1000 |

### lte (70 ms RTT, 12 Mbit/s down, 12 Mbit/s up), 1KB response, lax (amplification factor 20, initial window 30 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 73.2 | 144.9 [144.9, 144.9] | 144.9 [144.9, 145.0] |  |  | 1000 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 74.9 | 146.6 [146.6, 146.7] | 146.6 [146.6, 146.7] | +1.7 (+1%) [+1.7, +1.7] | +1.7 (+1%) [+1.7, +1.7] | 1000 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 86.0 | 157.7 [157.8, 158.0] | 157.7 [157.8, 158.0] | +12.8 (+9%) [+12.8, +12.8] | +12.8 (+9%) [+12.8, +12.8] | 1000 |
| L3-classical | P-384 | ecdsa-p384 | 1816 | 77.1 | 148.8 [148.8, 148.9] | 148.8 [148.8, 148.9] |  |  | 1000 |
| L3-pq | X25519MLKEM768 | mldsa65 | 18398 | 90.6 | 162.3 [162.5, 162.9] | 162.3 [162.5, 162.9] | +13.5 (+9%) [+13.4, +13.5] | +13.5 (+9%) [+13.4, +13.5] | 1000 |
| L5-classical | P-521 | ecdsa-p521 | 1963 | 83.9 | 156.4 [156.5, 156.7] | 156.4 [156.5, 156.7] |  |  | 1000 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 97.2 | 168.9 [169.1, 169.4] | 168.9 [169.1, 169.4] | +12.5 (+8%) [+12.5, +12.5] | +12.5 (+8%) [+12.5, +12.5] | 1000 |
| L3-pq-kex | X25519MLKEM768 | ecdsa-p384 | 1816 | 77.2 | 148.9 [148.9, 149.0] | 148.9 [148.9, 149.0] | +0.1 (+0%) [+0.1, +0.1] | +0.1 (+0%) [+0.1, +0.1] | 1000 |
| L5-pq-kex | MLKEM1024 | ecdsa-p521 | 1963 | 81.3 | 153.0 [153.0, 153.1] | 153.0 [153.0, 153.1] | -3.4 (-2%) [-3.4, -3.4] | -3.4 (-2%) [-3.4, -3.4] | 1000 |

### lte (70 ms RTT, 12 Mbit/s down, 12 Mbit/s up), 1KB response, padded (amplification factor 6, initial window 30 packets, client first flight padded per suite)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 73.2 | 144.9 [144.9, 145.0] | 144.9 [144.9, 145.0] |  |  | 1000 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 74.9 | 146.6 [146.6, 146.6] | 146.6 [146.6, 146.6] | +1.7 (+1%) [+1.7, +1.7] | +1.7 (+1%) [+1.7, +1.7] | 1000 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 86.0 | 157.7 [157.8, 158.1] | 157.7 [157.8, 158.1] | +12.8 (+9%) [+12.8, +12.8] | +12.8 (+9%) [+12.8, +12.8] | 1000 |
| L3-classical | P-384 | ecdsa-p384 | 1816 | 77.1 | 148.8 [148.8, 148.9] | 148.8 [148.8, 148.9] |  |  | 1000 |
| L3-pq | X25519MLKEM768 | mldsa65 | 18398 | 90.6 | 162.3 [162.5, 162.9] | 162.3 [162.6, 162.9] | +13.5 (+9%) [+13.4, +13.5] | +13.5 (+9%) [+13.5, +13.5] | 1000 |
| L5-classical | P-521 | ecdsa-p521 | 1963 | 83.9 | 156.4 [156.5, 156.7] | 156.4 [156.5, 156.7] |  |  | 1000 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 97.2 | 168.9 [169.2, 169.5] | 168.9 [169.2, 169.5] | +12.5 (+8%) [+12.5, +12.5] | +12.5 (+8%) [+12.5, +12.5] | 1000 |
| L3-pq-kex | X25519MLKEM768 | ecdsa-p384 | 1816 | 77.2 | 148.9 [148.9, 149.0] | 148.9 [148.9, 149.0] | +0.1 (+0%) [+0.1, +0.1] | +0.1 (+0%) [+0.1, +0.1] | 1000 |
| L5-pq-kex | MLKEM1024 | ecdsa-p521 | 1963 | 81.3 | 153.0 [153.0, 153.1] | 153.0 [153.0, 153.1] | -3.4 (-2%) [-3.4, -3.4] | -3.4 (-2%) [-3.4, -3.4] | 1000 |

### lte (70 ms RTT, 12 Mbit/s down, 12 Mbit/s up), 1KB response, token (address validated by a token (emulated: amplification factor 1000), initial window 10 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 73.1 | 144.9 [144.9, 144.9] | 144.9 [144.9, 145.0] |  |  | 1000 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 74.9 | 146.6 [146.6, 146.6] | 146.6 [146.6, 146.6] | +1.7 (+1%) [+1.7, +1.7] | +1.7 (+1%) [+1.7, +1.7] | 1000 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 148.7 | 220.4 [220.6, 220.8] | 220.4 [220.6, 220.8] | +75.5 (+52%) [+75.5, +75.5] | +75.5 (+52%) [+75.5, +75.5] | 1000 |
| L3-classical | P-384 | ecdsa-p384 | 1816 | 77.1 | 148.8 [148.8, 148.9] | 148.8 [148.8, 148.9] |  |  | 1000 |
| L3-pq | X25519MLKEM768 | mldsa65 | 18398 | 153.4 | 225.2 [225.4, 225.8] | 225.2 [225.4, 225.8] | +76.4 (+51%) [+76.3, +76.4] | +76.4 (+51%) [+76.3, +76.4] | 1000 |
| L5-classical | P-521 | ecdsa-p521 | 1963 | 83.9 | 156.4 [156.5, 156.7] | 156.4 [156.5, 156.7] |  |  | 1000 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 160.4 | 232.1 [232.4, 232.7] | 232.1 [232.4, 232.7] | +75.7 (+48%) [+75.7, +75.7] | +75.7 (+48%) [+75.7, +75.7] | 1000 |
| L3-pq-kex | X25519MLKEM768 | ecdsa-p384 | 1816 | 77.2 | 148.9 [148.9, 149.0] | 148.9 [148.9, 149.0] | +0.1 (+0%) [+0.1, +0.1] | +0.1 (+0%) [+0.1, +0.1] | 1000 |
| L5-pq-kex | MLKEM1024 | ecdsa-p521 | 1963 | 81.3 | 153.0 [153.0, 153.1] | 153.0 [153.0, 153.1] | -3.4 (-2%) [-3.4, -3.4] | -3.4 (-2%) [-3.4, -3.4] | 1000 |

### lte (70 ms RTT, 12 Mbit/s down, 12 Mbit/s up), 1KB response, retry (address validated by a Retry, initial window 30 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 144.3 | 216.0 [216.1, 216.1] | 216.0 [216.1, 216.1] |  |  | 1000 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 146.1 | 217.8 [217.8, 217.9] | 217.8 [217.8, 217.9] | +1.8 (+1%) [+1.8, +1.8] | +1.8 (+1%) [+1.8, +1.8] | 1000 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 157.2 | 228.9 [229.1, 229.3] | 228.9 [229.1, 229.3] | +12.9 (+6%) [+12.9, +12.9] | +12.9 (+6%) [+12.9, +12.9] | 1000 |
| L3-classical | P-384 | ecdsa-p384 | 1816 | 148.8 | 220.5 [220.6, 220.7] | 220.5 [220.6, 220.7] |  |  | 1000 |
| L3-pq | X25519MLKEM768 | mldsa65 | 18398 | 161.8 | 233.5 [233.8, 234.1] | 233.5 [233.8, 234.1] | +13.0 (+6%) [+13.0, +13.1] | +13.0 (+6%) [+13.0, +13.1] | 1000 |
| L5-classical | P-521 | ecdsa-p521 | 1963 | 156.4 | 228.9 [229.0, 229.3] | 228.9 [229.0, 229.3] |  |  | 1000 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 168.4 | 240.1 [240.4, 240.7] | 240.1 [240.4, 240.7] | +11.2 (+5%) [+11.2, +11.2] | +11.2 (+5%) [+11.2, +11.2] | 1000 |
| L3-pq-kex | X25519MLKEM768 | ecdsa-p384 | 1816 | 148.4 | 220.1 [220.2, 220.3] | 220.1 [220.2, 220.3] | -0.4 (-0%) [-0.4, -0.4] | -0.4 (-0%) [-0.4, -0.4] | 1000 |
| L5-pq-kex | MLKEM1024 | ecdsa-p521 | 1963 | 152.5 | 224.2 [224.3, 224.4] | 224.2 [224.3, 224.4] | -4.7 (-2%) [-4.7, -4.7] | -4.7 (-2%) [-4.7, -4.7] | 1000 |

### lte (70 ms RTT, 12 Mbit/s down, 12 Mbit/s up), 8KB response, strict (amplification factor 3, initial window 10 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 73.2 | 145.0 [145.1, 145.1] | 149.9 [149.9, 149.9] |  |  | 1000 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 74.8 | 146.8 [146.8, 146.8] | 151.6 [151.6, 151.6] | +1.7 (+1%) [+1.7, +1.7] | +1.7 (+1%) [+1.7, +1.7] | 1000 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 152.9 | 224.8 [225.0, 225.2] | 229.6 [229.8, 230.0] | +79.8 (+55%) [+79.7, +79.8] | +79.8 (+53%) [+79.7, +79.8] | 1000 |
| L3-classical | P-384 | ecdsa-p384 | 1816 | 77.1 | 149.0 [149.0, 149.1] | 153.8 [153.8, 153.9] |  |  | 1000 |
| L3-pq | X25519MLKEM768 | mldsa65 | 18398 | 216.7 | 288.6 [288.8, 289.2] | 293.4 [293.7, 294.0] | +139.6 (+94%) [+139.6, +139.6] | +139.6 (+91%) [+139.6, +139.6] | 1000 |
| L5-classical | P-521 | ecdsa-p521 | 1963 | 83.9 | 156.6 [156.7, 156.9] | 161.4 [161.5, 161.7] |  |  | 1000 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 223.5 | 295.4 [295.7, 296.0] | 300.2 [300.5, 300.8] | +138.8 (+89%) [+138.8, +138.8] | +138.8 (+86%) [+138.8, +138.8] | 1000 |
| L3-pq-kex | X25519MLKEM768 | ecdsa-p384 | 1816 | 77.2 | 149.1 [149.1, 149.1] | 153.9 [153.9, 154.0] | +0.1 (+0%) [+0.1, +0.1] | +0.1 (+0%) [+0.1, +0.1] | 1000 |
| L5-pq-kex | MLKEM1024 | ecdsa-p521 | 1963 | 81.3 | 153.2 [153.2, 153.3] | 158.0 [158.0, 158.1] | -3.4 (-2%) [-3.4, -3.4] | -3.4 (-2%) [-3.4, -3.4] | 1000 |

### lte (70 ms RTT, 12 Mbit/s down, 12 Mbit/s up), 8KB response, lax (amplification factor 20, initial window 30 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 73.2 | 145.0 [145.1, 145.1] | 149.9 [149.9, 150.0] |  |  | 1000 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 74.9 | 146.8 [146.8, 146.8] | 151.6 [151.6, 151.6] | +1.7 (+1%) [+1.7, +1.7] | +1.7 (+1%) [+1.7, +1.7] | 1000 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 85.9 | 157.8 [158.0, 158.2] | 162.7 [162.8, 163.1] | +12.8 (+9%) [+12.8, +12.8] | +12.8 (+9%) [+12.8, +12.8] | 1000 |
| L3-classical | P-384 | ecdsa-p384 | 1816 | 77.1 | 149.0 [149.0, 149.1] | 153.8 [153.8, 153.9] |  |  | 1000 |
| L3-pq | X25519MLKEM768 | mldsa65 | 18398 | 90.6 | 162.4 [162.6, 163.0] | 167.3 [167.5, 167.8] | +13.5 (+9%) [+13.4, +13.5] | +13.5 (+9%) [+13.4, +13.5] | 1000 |
| L5-classical | P-521 | ecdsa-p521 | 1963 | 83.9 | 156.6 [156.7, 156.9] | 161.4 [161.5, 161.7] |  |  | 1000 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 97.2 | 169.1 [169.3, 169.7] | 173.9 [174.2, 174.5] | +12.5 (+8%) [+12.5, +12.5] | +12.5 (+8%) [+12.5, +12.5] | 1000 |
| L3-pq-kex | X25519MLKEM768 | ecdsa-p384 | 1816 | 77.2 | 149.1 [149.1, 149.2] | 153.9 [153.9, 154.0] | +0.1 (+0%) [+0.1, +0.1] | +0.1 (+0%) [+0.1, +0.1] | 1000 |
| L5-pq-kex | MLKEM1024 | ecdsa-p521 | 1963 | 81.3 | 153.2 [153.2, 153.3] | 158.0 [158.0, 158.1] | -3.4 (-2%) [-3.4, -3.4] | -3.4 (-2%) [-3.4, -3.4] | 1000 |

### lte (70 ms RTT, 12 Mbit/s down, 12 Mbit/s up), 8KB response, padded (amplification factor 6, initial window 30 packets, client first flight padded per suite)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 73.2 | 145.0 [145.1, 145.1] | 149.9 [149.9, 150.0] |  |  | 1000 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 74.9 | 146.8 [146.8, 146.8] | 151.6 [151.6, 151.6] | +1.7 (+1%) [+1.7, +1.7] | +1.7 (+1%) [+1.7, +1.7] | 1000 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 85.9 | 157.8 [158.0, 158.2] | 162.7 [162.8, 163.0] | +12.8 (+9%) [+12.8, +12.8] | +12.8 (+9%) [+12.8, +12.8] | 1000 |
| L3-classical | P-384 | ecdsa-p384 | 1816 | 77.1 | 149.0 [149.0, 149.1] | 153.8 [153.8, 153.9] |  |  | 1000 |
| L3-pq | X25519MLKEM768 | mldsa65 | 18398 | 90.6 | 162.5 [162.7, 163.1] | 167.3 [167.6, 167.9] | +13.5 (+9%) [+13.5, +13.5] | +13.5 (+9%) [+13.5, +13.5] | 1000 |
| L5-classical | P-521 | ecdsa-p521 | 1963 | 83.9 | 156.6 [156.7, 156.9] | 161.4 [161.5, 161.7] |  |  | 1000 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 97.2 | 169.1 [169.4, 169.7] | 173.9 [174.2, 174.6] | +12.5 (+8%) [+12.5, +12.5] | +12.5 (+8%) [+12.5, +12.5] | 1000 |
| L3-pq-kex | X25519MLKEM768 | ecdsa-p384 | 1816 | 77.2 | 149.1 [149.1, 149.2] | 153.9 [153.9, 154.0] | +0.1 (+0%) [+0.1, +0.1] | +0.1 (+0%) [+0.1, +0.1] | 1000 |
| L5-pq-kex | MLKEM1024 | ecdsa-p521 | 1963 | 81.3 | 153.2 [153.2, 153.3] | 158.0 [158.0, 158.1] | -3.4 (-2%) [-3.4, -3.4] | -3.4 (-2%) [-3.4, -3.4] | 1000 |

### lte (70 ms RTT, 12 Mbit/s down, 12 Mbit/s up), 8KB response, token (address validated by a token (emulated: amplification factor 1000), initial window 10 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 73.2 | 145.0 [145.1, 145.1] | 149.9 [149.9, 149.9] |  |  | 1000 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 74.9 | 146.7 [146.8, 146.8] | 151.6 [151.6, 151.6] | +1.7 (+1%) [+1.7, +1.7] | +1.7 (+1%) [+1.7, +1.7] | 1000 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 148.7 | 220.6 [220.7, 221.0] | 225.4 [225.6, 225.8] | +75.5 (+52%) [+75.5, +75.6] | +75.5 (+50%) [+75.5, +75.6] | 1000 |
| L3-classical | P-384 | ecdsa-p384 | 1816 | 77.1 | 149.0 [149.0, 149.1] | 153.8 [153.8, 153.9] |  |  | 1000 |
| L3-pq | X25519MLKEM768 | mldsa65 | 18398 | 153.5 | 225.3 [225.6, 226.0] | 230.2 [230.4, 230.8] | +76.4 (+51%) [+76.4, +76.4] | +76.4 (+50%) [+76.3, +76.4] | 1000 |
| L5-classical | P-521 | ecdsa-p521 | 1963 | 83.9 | 156.6 [156.7, 156.9] | 161.4 [161.5, 161.7] |  |  | 1000 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 160.4 | 232.2 [232.5, 232.8] | 237.1 [237.3, 237.7] | +75.7 (+48%) [+75.6, +75.7] | +75.7 (+47%) [+75.7, +75.7] | 1000 |
| L3-pq-kex | X25519MLKEM768 | ecdsa-p384 | 1816 | 77.2 | 149.1 [149.1, 149.1] | 153.9 [153.9, 154.0] | +0.1 (+0%) [+0.1, +0.1] | +0.1 (+0%) [+0.1, +0.1] | 1000 |
| L5-pq-kex | MLKEM1024 | ecdsa-p521 | 1963 | 81.3 | 153.2 [153.2, 153.3] | 158.0 [158.0, 158.1] | -3.4 (-2%) [-3.4, -3.4] | -3.4 (-2%) [-3.4, -3.4] | 1000 |

### lte (70 ms RTT, 12 Mbit/s down, 12 Mbit/s up), 8KB response, retry (address validated by a Retry, initial window 30 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 144.3 | 216.2 [216.2, 216.3] | 221.0 [221.1, 221.1] |  |  | 1000 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 146.1 | 218.0 [218.0, 218.0] | 222.8 [222.8, 222.9] | +1.8 (+1%) [+1.8, +1.8] | +1.8 (+1%) [+1.8, +1.8] | 1000 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 157.2 | 229.1 [229.2, 229.5] | 233.9 [234.1, 234.3] | +12.9 (+6%) [+12.9, +12.9] | +12.9 (+6%) [+12.9, +12.9] | 1000 |
| L3-classical | P-384 | ecdsa-p384 | 1816 | 148.8 | 220.6 [220.7, 220.8] | 225.5 [225.5, 225.7] |  |  | 1000 |
| L3-pq | X25519MLKEM768 | mldsa65 | 18398 | 161.8 | 233.6 [233.9, 234.3] | 238.5 [238.7, 239.1] | +13.0 (+6%) [+13.0, +13.0] | +13.0 (+6%) [+13.0, +13.0] | 1000 |
| L5-classical | P-521 | ecdsa-p521 | 1963 | 156.4 | 229.1 [229.2, 229.4] | 233.9 [234.1, 234.3] |  |  | 1000 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 168.4 | 240.3 [240.6, 240.9] | 245.1 [245.4, 245.8] | +11.2 (+5%) [+11.2, +11.2] | +11.2 (+5%) [+11.2, +11.2] | 1000 |
| L3-pq-kex | X25519MLKEM768 | ecdsa-p384 | 1816 | 148.4 | 220.3 [220.3, 220.4] | 225.1 [225.2, 225.2] | -0.4 (-0%) [-0.4, -0.4] | -0.4 (-0%) [-0.4, -0.4] | 1000 |
| L5-pq-kex | MLKEM1024 | ecdsa-p521 | 1963 | 152.5 | 224.4 [224.4, 224.5] | 229.2 [229.3, 229.4] | -4.7 (-2%) [-4.7, -4.7] | -4.7 (-2%) [-4.7, -4.7] | 1000 |

### lte (70 ms RTT, 12 Mbit/s down, 12 Mbit/s up), 35KB response, strict (amplification factor 3, initial window 10 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 73.2 | 145.0 [145.1, 145.1] | 230.9 [231.0, 231.0] |  |  | 1000 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 74.9 | 146.8 [146.8, 146.8] | 232.7 [232.7, 232.7] | +1.7 (+1%) [+1.7, +1.7] | +1.7 (+1%) [+1.7, +1.7] | 1000 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 152.9 | 224.8 [225.0, 225.2] | 309.2 [309.4, 309.6] | +79.8 (+55%) [+79.7, +79.8] | +78.3 (+34%) [+78.2, +78.3] | 1000 |
| L3-classical | P-384 | ecdsa-p384 | 1816 | 77.1 | 149.0 [149.0, 149.1] | 234.9 [234.9, 235.0] |  |  | 1000 |
| L3-pq | X25519MLKEM768 | mldsa65 | 18398 | 216.7 | 288.6 [288.9, 289.2] | 370.8 [371.1, 371.4] | +139.6 (+94%) [+139.6, +139.6] | +135.9 (+58%) [+135.9, +135.9] | 1000 |
| L5-classical | P-521 | ecdsa-p521 | 1963 | 83.9 | 156.6 [156.7, 156.9] | 242.5 [242.6, 242.8] |  |  | 1000 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 223.5 | 295.4 [295.7, 296.0] | 374.8 [375.1, 375.4] | +138.8 (+89%) [+138.8, +138.8] | +132.3 (+55%) [+132.3, +132.3] | 1000 |
| L3-pq-kex | X25519MLKEM768 | ecdsa-p384 | 1816 | 77.2 | 149.1 [149.1, 149.1] | 235.0 [235.0, 235.0] | +0.1 (+0%) [+0.1, +0.1] | +0.1 (+0%) [+0.1, +0.1] | 1000 |
| L5-pq-kex | MLKEM1024 | ecdsa-p521 | 1963 | 81.3 | 153.2 [153.2, 153.3] | 239.1 [239.1, 239.2] | -3.4 (-2%) [-3.4, -3.4] | -3.4 (-1%) [-3.4, -3.4] | 1000 |

### lte (70 ms RTT, 12 Mbit/s down, 12 Mbit/s up), 35KB response, lax (amplification factor 20, initial window 30 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 73.2 | 145.0 [145.1, 145.1] | 169.0 [169.1, 169.1] |  |  | 1000 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 74.9 | 146.8 [146.8, 146.8] | 170.8 [170.8, 170.8] | +1.7 (+1%) [+1.7, +1.7] | +1.7 (+1%) [+1.7, +1.7] | 1000 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 85.9 | 157.8 [158.0, 158.2] | 181.8 [182.0, 182.2] | +12.8 (+9%) [+12.8, +12.8] | +12.8 (+8%) [+12.8, +12.8] | 1000 |
| L3-classical | P-384 | ecdsa-p384 | 1816 | 77.1 | 149.0 [149.0, 149.1] | 173.0 [173.0, 173.1] |  |  | 1000 |
| L3-pq | X25519MLKEM768 | mldsa65 | 18398 | 90.6 | 162.4 [162.7, 163.1] | 186.5 [186.7, 187.1] | +13.5 (+9%) [+13.5, +13.5] | +13.5 (+8%) [+13.5, +13.5] | 1000 |
| L5-classical | P-521 | ecdsa-p521 | 1963 | 83.9 | 156.6 [156.7, 156.9] | 180.6 [180.7, 180.9] |  |  | 1000 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 97.2 | 169.1 [169.4, 169.7] | 193.1 [193.4, 193.7] | +12.5 (+8%) [+12.5, +12.5] | +12.5 (+7%) [+12.5, +12.5] | 1000 |
| L3-pq-kex | X25519MLKEM768 | ecdsa-p384 | 1816 | 77.2 | 149.1 [149.1, 149.1] | 173.1 [173.1, 173.1] | +0.1 (+0%) [+0.1, +0.1] | +0.1 (+0%) [+0.1, +0.1] | 1000 |
| L5-pq-kex | MLKEM1024 | ecdsa-p521 | 1963 | 81.3 | 153.2 [153.2, 153.3] | 177.2 [177.2, 177.3] | -3.4 (-2%) [-3.4, -3.4] | -3.4 (-2%) [-3.4, -3.4] | 1000 |

### lte (70 ms RTT, 12 Mbit/s down, 12 Mbit/s up), 35KB response, padded (amplification factor 6, initial window 30 packets, client first flight padded per suite)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 73.2 | 145.0 [145.1, 145.1] | 169.0 [169.1, 169.1] |  |  | 1000 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 74.9 | 146.8 [146.8, 146.8] | 170.8 [170.8, 170.8] | +1.7 (+1%) [+1.7, +1.7] | +1.7 (+1%) [+1.7, +1.7] | 1000 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 86.0 | 157.8 [158.0, 158.3] | 181.8 [182.0, 182.3] | +12.8 (+9%) [+12.8, +12.8] | +12.8 (+8%) [+12.8, +12.8] | 1000 |
| L3-classical | P-384 | ecdsa-p384 | 1816 | 77.1 | 149.0 [149.0, 149.1] | 173.0 [173.0, 173.1] |  |  | 1000 |
| L3-pq | X25519MLKEM768 | mldsa65 | 18398 | 90.6 | 162.5 [162.7, 163.0] | 186.5 [186.7, 187.0] | +13.5 (+9%) [+13.5, +13.5] | +13.5 (+8%) [+13.5, +13.5] | 1000 |
| L5-classical | P-521 | ecdsa-p521 | 1963 | 83.9 | 156.6 [156.7, 156.9] | 180.6 [180.7, 180.9] |  |  | 1000 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 97.2 | 169.1 [169.4, 169.8] | 193.1 [193.4, 193.8] | +12.5 (+8%) [+12.5, +12.5] | +12.5 (+7%) [+12.5, +12.5] | 1000 |
| L3-pq-kex | X25519MLKEM768 | ecdsa-p384 | 1816 | 77.2 | 149.1 [149.1, 149.1] | 173.1 [173.1, 173.1] | +0.1 (+0%) [+0.1, +0.1] | +0.1 (+0%) [+0.1, +0.1] | 1000 |
| L5-pq-kex | MLKEM1024 | ecdsa-p521 | 1963 | 81.3 | 153.2 [153.2, 153.3] | 177.2 [177.2, 177.3] | -3.4 (-2%) [-3.4, -3.4] | -3.4 (-2%) [-3.4, -3.4] | 1000 |

### lte (70 ms RTT, 12 Mbit/s down, 12 Mbit/s up), 35KB response, token (address validated by a token (emulated: amplification factor 1000), initial window 10 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 73.2 | 145.0 [145.1, 145.1] | 230.9 [231.0, 231.0] |  |  | 1000 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 74.9 | 146.8 [146.8, 146.8] | 232.7 [232.7, 232.7] | +1.7 (+1%) [+1.7, +1.7] | +1.7 (+1%) [+1.7, +1.7] | 1000 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 148.7 | 220.6 [220.7, 220.9] | 304.0 [304.2, 304.4] | +75.5 (+52%) [+75.5, +75.5] | +73.1 (+32%) [+73.1, +73.1] | 1000 |
| L3-classical | P-384 | ecdsa-p384 | 1816 | 77.1 | 149.0 [149.0, 149.1] | 234.9 [234.9, 235.0] |  |  | 1000 |
| L3-pq | X25519MLKEM768 | mldsa65 | 18398 | 153.4 | 225.3 [225.6, 226.0] | 306.6 [306.9, 307.3] | +76.4 (+51%) [+76.3, +76.4] | +71.7 (+31%) [+71.7, +71.7] | 1000 |
| L5-classical | P-521 | ecdsa-p521 | 1963 | 83.9 | 156.6 [156.7, 156.9] | 242.5 [242.6, 242.8] |  |  | 1000 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 160.4 | 232.2 [232.5, 232.9] | 310.7 [311.0, 311.3] | +75.7 (+48%) [+75.7, +75.7] | +68.2 (+28%) [+68.2, +68.3] | 1000 |
| L3-pq-kex | X25519MLKEM768 | ecdsa-p384 | 1816 | 77.2 | 149.1 [149.1, 149.1] | 235.0 [235.0, 235.0] | +0.1 (+0%) [+0.1, +0.1] | +0.1 (+0%) [+0.1, +0.1] | 1000 |
| L5-pq-kex | MLKEM1024 | ecdsa-p521 | 1963 | 81.3 | 153.2 [153.2, 153.3] | 239.1 [239.1, 239.2] | -3.4 (-2%) [-3.4, -3.4] | -3.4 (-1%) [-3.4, -3.4] | 1000 |

### lte (70 ms RTT, 12 Mbit/s down, 12 Mbit/s up), 35KB response, retry (address validated by a Retry, initial window 30 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 144.3 | 216.2 [216.2, 216.3] | 240.2 [240.2, 240.3] |  |  | 1000 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 146.1 | 218.0 [218.0, 218.0] | 242.0 [242.0, 242.1] | +1.8 (+1%) [+1.8, +1.8] | +1.8 (+1%) [+1.8, +1.8] | 1000 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 157.2 | 229.1 [229.3, 229.5] | 253.1 [253.3, 253.5] | +12.9 (+6%) [+12.9, +12.9] | +12.9 (+5%) [+12.9, +12.9] | 1000 |
| L3-classical | P-384 | ecdsa-p384 | 1816 | 148.8 | 220.6 [220.7, 220.8] | 244.6 [244.7, 244.8] |  |  | 1000 |
| L3-pq | X25519MLKEM768 | mldsa65 | 18398 | 161.8 | 233.7 [233.9, 234.3] | 257.7 [258.0, 258.3] | +13.0 (+6%) [+13.0, +13.0] | +13.0 (+5%) [+13.0, +13.0] | 1000 |
| L5-classical | P-521 | ecdsa-p521 | 1963 | 156.4 | 229.1 [229.2, 229.4] | 253.1 [253.2, 253.4] |  |  | 1000 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 168.4 | 240.3 [240.5, 240.8] | 264.3 [264.5, 264.9] | +11.2 (+5%) [+11.2, +11.2] | +11.2 (+4%) [+11.2, +11.2] | 1000 |
| L3-pq-kex | X25519MLKEM768 | ecdsa-p384 | 1816 | 148.4 | 220.3 [220.3, 220.4] | 244.3 [244.3, 244.4] | -0.4 (-0%) [-0.4, -0.4] | -0.4 (-0%) [-0.4, -0.4] | 1000 |
| L5-pq-kex | MLKEM1024 | ecdsa-p521 | 1963 | 152.5 | 224.4 [224.4, 224.6] | 248.4 [248.4, 248.6] | -4.7 (-2%) [-4.7, -4.7] | -4.7 (-2%) [-4.7, -4.7] | 1000 |

### lte (70 ms RTT, 12 Mbit/s down, 12 Mbit/s up), 100KB response, strict (amplification factor 3, initial window 10 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 73.2 | 145.0 [145.1, 145.1] | 363.9 [364.0, 364.0] |  |  | 200 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 74.8 | 146.7 [146.8, 146.8] | 365.6 [365.7, 365.7] | +1.7 (+1%) [+1.7, +1.7] | +1.7 (+0%) [+1.7, +1.7] | 200 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 152.9 | 224.8 [225.0, 225.2] | 436.6 [436.8, 437.0] | +79.7 (+55%) [+79.7, +79.8] | +72.6 (+20%) [+72.6, +72.7] | 200 |
| L3-classical | P-384 | ecdsa-p384 | 1816 | 77.1 | 149.0 [149.0, 149.1] | 367.9 [367.9, 368.0] |  |  | 200 |
| L3-pq | X25519MLKEM768 | mldsa65 | 18398 | 216.7 | 288.6 [288.8, 289.2] | 462.2 [462.5, 462.9] | +139.6 (+94%) [+139.5, +139.7] | +94.4 (+26%) [+94.3, +94.4] | 200 |
| L5-classical | P-521 | ecdsa-p521 | 1963 | 83.9 | 156.6 [156.7, 156.9] | 375.5 [375.6, 375.8] |  |  | 200 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 223.5 | 295.4 [295.6, 296.0] | 460.7 [460.9, 461.3] | +138.8 (+89%) [+138.8, +138.9] | +85.2 (+23%) [+85.2, +85.3] | 200 |
| L3-pq-kex | X25519MLKEM768 | ecdsa-p384 | 1816 | 77.2 | 149.1 [149.1, 149.1] | 368.0 [368.0, 368.0] | +0.1 (+0%) [+0.1, +0.1] | +0.1 (+0%) [+0.1, +0.1] | 200 |
| L5-pq-kex | MLKEM1024 | ecdsa-p521 | 1963 | 81.3 | 153.2 [153.2, 153.3] | 372.1 [372.1, 372.2] | -3.4 (-2%) [-3.4, -3.4] | -3.4 (-1%) [-3.4, -3.4] | 200 |

### lte (70 ms RTT, 12 Mbit/s down, 12 Mbit/s up), 100KB response, lax (amplification factor 20, initial window 30 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 73.2 | 145.0 [145.1, 145.1] | 258.7 [258.7, 258.8] |  |  | 200 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 74.9 | 146.7 [146.8, 146.8] | 260.4 [260.4, 260.4] | +1.7 (+1%) [+1.7, +1.7] | +1.7 (+1%) [+1.7, +1.7] | 200 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 86.0 | 157.9 [158.1, 158.3] | 271.5 [271.7, 271.9] | +12.8 (+9%) [+12.8, +12.9] | +12.8 (+5%) [+12.8, +12.9] | 200 |
| L3-classical | P-384 | ecdsa-p384 | 1816 | 77.1 | 149.0 [149.0, 149.1] | 262.6 [262.6, 262.7] |  |  | 200 |
| L3-pq | X25519MLKEM768 | mldsa65 | 18398 | 90.5 | 162.4 [162.7, 163.1] | 276.1 [276.4, 276.7] | +13.5 (+9%) [+13.4, +13.5] | +13.5 (+5%) [+13.4, +13.5] | 200 |
| L5-classical | P-521 | ecdsa-p521 | 1963 | 83.9 | 156.6 [156.7, 156.9] | 270.2 [270.3, 270.5] |  |  | 200 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 97.2 | 169.1 [169.5, 169.7] | 282.7 [283.1, 283.4] | +12.5 (+8%) [+12.5, +12.6] | +12.5 (+5%) [+12.5, +12.6] | 200 |
| L3-pq-kex | X25519MLKEM768 | ecdsa-p384 | 1816 | 77.2 | 149.1 [149.1, 149.2] | 262.7 [262.7, 262.8] | +0.1 (+0%) [+0.1, +0.1] | +0.1 (+0%) [+0.1, +0.1] | 200 |
| L5-pq-kex | MLKEM1024 | ecdsa-p521 | 1963 | 81.3 | 153.2 [153.2, 153.3] | 266.8 [266.8, 266.9] | -3.4 (-2%) [-3.4, -3.4] | -3.4 (-1%) [-3.4, -3.4] | 200 |

### lte (70 ms RTT, 12 Mbit/s down, 12 Mbit/s up), 100KB response, padded (amplification factor 6, initial window 30 packets, client first flight padded per suite)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 73.2 | 145.0 [145.1, 145.1] | 258.7 [258.7, 258.7] |  |  | 200 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 74.9 | 146.8 [146.8, 146.8] | 260.4 [260.4, 260.4] | +1.7 (+1%) [+1.7, +1.7] | +1.7 (+1%) [+1.7, +1.7] | 200 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 86.0 | 157.8 [158.0, 158.3] | 271.5 [271.6, 271.9] | +12.8 (+9%) [+12.8, +12.8] | +12.8 (+5%) [+12.8, +12.8] | 200 |
| L3-classical | P-384 | ecdsa-p384 | 1816 | 77.1 | 149.0 [149.0, 149.1] | 262.6 [262.7, 262.7] |  |  | 200 |
| L3-pq | X25519MLKEM768 | mldsa65 | 18398 | 90.6 | 162.5 [162.8, 163.0] | 276.1 [276.4, 276.6] | +13.5 (+9%) [+13.5, +13.6] | +13.5 (+5%) [+13.4, +13.6] | 200 |
| L5-classical | P-521 | ecdsa-p521 | 1963 | 83.9 | 156.6 [156.7, 156.9] | 270.2 [270.3, 270.5] |  |  | 200 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 97.2 | 169.1 [169.3, 169.7] | 282.7 [282.9, 283.3] | +12.5 (+8%) [+12.4, +12.5] | +12.5 (+5%) [+12.4, +12.5] | 200 |
| L3-pq-kex | X25519MLKEM768 | ecdsa-p384 | 1816 | 77.2 | 149.1 [149.1, 149.2] | 262.7 [262.7, 262.8] | +0.1 (+0%) [+0.1, +0.1] | +0.1 (+0%) [+0.1, +0.1] | 200 |
| L5-pq-kex | MLKEM1024 | ecdsa-p521 | 1963 | 81.3 | 153.2 [153.2, 153.3] | 266.8 [266.8, 266.9] | -3.4 (-2%) [-3.4, -3.4] | -3.4 (-1%) [-3.5, -3.4] | 200 |

### lte (70 ms RTT, 12 Mbit/s down, 12 Mbit/s up), 100KB response, token (address validated by a token (emulated: amplification factor 1000), initial window 10 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 73.2 | 145.0 [145.1, 145.1] | 363.9 [364.0, 364.0] |  |  | 200 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 74.9 | 146.7 [146.8, 146.8] | 365.6 [365.7, 365.7] | +1.7 (+1%) [+1.7, +1.7] | +1.7 (+0%) [+1.7, +1.7] | 200 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 148.7 | 220.5 [220.7, 221.0] | 399.2 [399.4, 399.7] | +75.5 (+52%) [+75.5, +75.6] | +35.3 (+10%) [+35.3, +35.4] | 200 |
| L3-classical | P-384 | ecdsa-p384 | 1816 | 77.1 | 149.0 [149.0, 149.1] | 367.9 [367.9, 368.0] |  |  | 200 |
| L3-pq | X25519MLKEM768 | mldsa65 | 18398 | 153.5 | 225.4 [225.6, 226.0] | 396.2 [396.5, 396.8] | +76.4 (+51%) [+76.3, +76.4] | +28.4 (+8%) [+28.3, +28.4] | 200 |
| L5-classical | P-521 | ecdsa-p521 | 1963 | 83.9 | 156.6 [156.7, 156.9] | 375.5 [375.6, 375.8] |  |  | 200 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 160.4 | 232.2 [232.5, 232.9] | 394.8 [395.1, 395.4] | +75.7 (+48%) [+75.6, +75.7] | +19.3 (+5%) [+19.3, +19.4] | 200 |
| L3-pq-kex | X25519MLKEM768 | ecdsa-p384 | 1816 | 77.2 | 149.1 [149.1, 149.2] | 368.0 [368.0, 368.1] | +0.1 (+0%) [+0.1, +0.1] | +0.1 (+0%) [+0.1, +0.1] | 200 |
| L5-pq-kex | MLKEM1024 | ecdsa-p521 | 1963 | 81.3 | 153.2 [153.2, 153.3] | 372.1 [372.1, 372.2] | -3.4 (-2%) [-3.4, -3.4] | -3.4 (-1%) [-3.4, -3.4] | 200 |

### lte (70 ms RTT, 12 Mbit/s down, 12 Mbit/s up), 100KB response, retry (address validated by a Retry, initial window 30 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 144.3 | 216.2 [216.2, 216.3] | 329.8 [329.9, 329.9] |  |  | 200 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 146.1 | 218.0 [218.0, 218.0] | 331.6 [331.6, 331.7] | +1.8 (+1%) [+1.8, +1.8] | +1.8 (+1%) [+1.8, +1.8] | 200 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 157.2 | 229.1 [229.3, 229.4] | 342.7 [342.9, 343.1] | +12.9 (+6%) [+12.9, +12.9] | +12.9 (+4%) [+12.9, +12.9] | 200 |
| L3-classical | P-384 | ecdsa-p384 | 1816 | 148.8 | 220.6 [220.7, 220.8] | 334.3 [334.3, 334.4] |  |  | 200 |
| L3-pq | X25519MLKEM768 | mldsa65 | 18398 | 161.8 | 233.7 [233.9, 234.2] | 347.3 [347.5, 347.9] | +13.0 (+6%) [+12.9, +13.1] | +13.0 (+4%) [+13.0, +13.1] | 200 |
| L5-classical | P-521 | ecdsa-p521 | 1963 | 156.4 | 229.1 [229.2, 229.4] | 342.7 [342.8, 343.0] |  |  | 200 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 168.4 | 240.2 [240.5, 240.9] | 353.9 [354.1, 354.5] | +11.2 (+5%) [+11.1, +11.2] | +11.2 (+3%) [+11.1, +11.2] | 200 |
| L3-pq-kex | X25519MLKEM768 | ecdsa-p384 | 1816 | 148.4 | 220.3 [220.3, 220.4] | 333.9 [334.0, 334.0] | -0.4 (-0%) [-0.4, -0.4] | -0.4 (-0%) [-0.4, -0.3] | 200 |
| L5-pq-kex | MLKEM1024 | ecdsa-p521 | 1963 | 152.5 | 224.4 [224.5, 224.6] | 338.0 [338.1, 338.2] | -4.7 (-2%) [-4.7, -4.7] | -4.7 (-1%) [-4.7, -4.7] | 200 |

### lte (70 ms RTT, 12 Mbit/s down, 12 Mbit/s up), 1MB response, strict (amplification factor 3, initial window 10 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 73.2 | 145.0 [145.1, 145.1] | 1010.7 [1010.8, 1010.8] |  |  | 200 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 74.8 | 146.7 [146.8, 146.8] | 1012.5 [1012.5, 1012.5] | +1.7 (+1%) [+1.7, +1.7] | +1.7 (+0%) [+1.7, +1.7] | 200 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 152.9 | 224.8 [225.0, 225.2] | 1098.3 [1098.5, 1098.7] | +79.8 (+55%) [+79.7, +79.8] | +87.6 (+9%) [+87.5, +87.6] | 200 |
| L3-classical | P-384 | ecdsa-p384 | 1816 | 77.1 | 149.0 [149.0, 149.1] | 1014.7 [1014.7, 1014.8] |  |  | 200 |
| L3-pq | X25519MLKEM768 | mldsa65 | 18398 | 216.6 | 288.6 [288.8, 289.1] | 1136.4 [1136.7, 1137.0] | +139.6 (+94%) [+139.5, +139.7] | +121.8 (+12%) [+121.7, +121.8] | 200 |
| L5-classical | P-521 | ecdsa-p521 | 1963 | 83.9 | 156.6 [156.7, 156.9] | 1022.3 [1022.4, 1022.5] |  |  | 200 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 223.5 | 295.4 [295.6, 295.9] | 1119.4 [1119.6, 1120.0] | +138.8 (+89%) [+138.7, +138.8] | +97.1 (+10%) [+97.1, +97.2] | 200 |
| L3-pq-kex | X25519MLKEM768 | ecdsa-p384 | 1816 | 77.2 | 149.1 [149.1, 149.2] | 1014.8 [1014.8, 1014.9] | +0.1 (+0%) [+0.1, +0.1] | +0.1 (+0%) [+0.1, +0.1] | 200 |
| L5-pq-kex | MLKEM1024 | ecdsa-p521 | 1963 | 81.3 | 153.2 [153.2, 153.3] | 1018.9 [1018.9, 1019.0] | -3.4 (-2%) [-3.4, -3.4] | -3.4 (-0%) [-3.4, -3.4] | 200 |

### lte (70 ms RTT, 12 Mbit/s down, 12 Mbit/s up), 1MB response, lax (amplification factor 20, initial window 30 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 73.2 | 145.0 [145.1, 145.1] | 927.9 [927.9, 927.9] |  |  | 200 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 74.9 | 146.7 [146.8, 146.8] | 929.6 [929.6, 929.7] | +1.7 (+1%) [+1.7, +1.7] | +1.7 (+0%) [+1.7, +1.7] | 200 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 85.9 | 157.8 [158.0, 158.1] | 940.6 [940.8, 941.0] | +12.8 (+9%) [+12.7, +12.8] | +12.7 (+1%) [+12.7, +12.8] | 200 |
| L3-classical | P-384 | ecdsa-p384 | 1816 | 77.1 | 149.0 [149.0, 149.1] | 931.8 [931.9, 931.9] |  |  | 200 |
| L3-pq | X25519MLKEM768 | mldsa65 | 18398 | 90.6 | 162.4 [162.8, 163.0] | 945.3 [945.6, 945.9] | +13.5 (+9%) [+13.4, +13.6] | +13.4 (+1%) [+13.4, +13.5] | 200 |
| L5-classical | P-521 | ecdsa-p521 | 1963 | 83.9 | 156.6 [156.7, 157.0] | 939.4 [939.5, 939.8] |  |  | 200 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 97.2 | 169.1 [169.3, 169.7] | 951.9 [952.2, 952.5] | +12.5 (+8%) [+12.4, +12.5] | +12.5 (+1%) [+12.4, +12.5] | 200 |
| L3-pq-kex | X25519MLKEM768 | ecdsa-p384 | 1816 | 77.2 | 149.1 [149.1, 149.2] | 931.9 [931.9, 932.0] | +0.1 (+0%) [+0.1, +0.1] | +0.1 (+0%) [+0.1, +0.1] | 200 |
| L5-pq-kex | MLKEM1024 | ecdsa-p521 | 1963 | 81.3 | 153.2 [153.2, 153.3] | 936.0 [936.0, 936.1] | -3.4 (-2%) [-3.5, -3.4] | -3.4 (-0%) [-3.4, -3.4] | 200 |

### lte (70 ms RTT, 12 Mbit/s down, 12 Mbit/s up), 1MB response, padded (amplification factor 6, initial window 30 packets, client first flight padded per suite)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 73.2 | 145.0 [145.1, 145.1] | 927.9 [927.9, 928.0] |  |  | 200 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 74.9 | 146.8 [146.8, 146.8] | 929.6 [929.6, 929.7] | +1.7 (+1%) [+1.7, +1.7] | +1.7 (+0%) [+1.7, +1.7] | 200 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 85.9 | 157.8 [158.0, 158.3] | 940.6 [940.8, 941.1] | +12.8 (+9%) [+12.7, +12.8] | +12.8 (+1%) [+12.7, +12.8] | 200 |
| L3-classical | P-384 | ecdsa-p384 | 1816 | 77.1 | 149.0 [149.0, 149.1] | 931.8 [931.9, 931.9] |  |  | 200 |
| L3-pq | X25519MLKEM768 | mldsa65 | 18398 | 90.6 | 162.5 [162.7, 162.9] | 945.3 [945.5, 945.8] | +13.5 (+9%) [+13.4, +13.6] | +13.4 (+1%) [+13.4, +13.5] | 200 |
| L5-classical | P-521 | ecdsa-p521 | 1963 | 83.9 | 156.6 [156.7, 156.9] | 939.4 [939.5, 939.7] |  |  | 200 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 97.2 | 169.1 [169.3, 169.6] | 951.9 [952.1, 952.4] | +12.5 (+8%) [+12.4, +12.5] | +12.5 (+1%) [+12.4, +12.5] | 200 |
| L3-pq-kex | X25519MLKEM768 | ecdsa-p384 | 1816 | 77.2 | 149.1 [149.1, 149.1] | 931.9 [931.9, 932.0] | +0.1 (+0%) [+0.1, +0.1] | +0.1 (+0%) [+0.1, +0.1] | 200 |
| L5-pq-kex | MLKEM1024 | ecdsa-p521 | 1963 | 81.3 | 153.2 [153.2, 153.3] | 936.0 [936.0, 936.1] | -3.4 (-2%) [-3.4, -3.4] | -3.4 (-0%) [-3.4, -3.4] | 200 |

### lte (70 ms RTT, 12 Mbit/s down, 12 Mbit/s up), 1MB response, token (address validated by a token (emulated: amplification factor 1000), initial window 10 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 73.2 | 145.0 [145.1, 145.1] | 1010.7 [1010.8, 1010.8] |  |  | 200 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 74.9 | 146.8 [146.8, 146.8] | 1012.5 [1012.5, 1012.5] | +1.7 (+1%) [+1.7, +1.7] | +1.7 (+0%) [+1.7, +1.7] | 200 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 148.7 | 220.6 [220.8, 221.0] | 1085.3 [1085.5, 1085.7] | +75.6 (+52%) [+75.5, +75.6] | +74.5 (+7%) [+74.5, +74.6] | 200 |
| L3-classical | P-384 | ecdsa-p384 | 1816 | 77.1 | 149.0 [149.0, 149.1] | 1014.7 [1014.7, 1014.8] |  |  | 200 |
| L3-pq | X25519MLKEM768 | mldsa65 | 18398 | 153.4 | 225.3 [225.6, 225.8] | 1064.8 [1065.1, 1065.3] | +76.3 (+51%) [+76.3, +76.4] | +50.1 (+5%) [+50.0, +50.1] | 200 |
| L5-classical | P-521 | ecdsa-p521 | 1963 | 83.9 | 156.6 [156.8, 157.0] | 1022.3 [1022.4, 1022.6] |  |  | 200 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 160.4 | 232.3 [232.5, 232.9] | 1048.6 [1048.8, 1049.2] | +75.7 (+48%) [+75.6, +75.7] | +26.3 (+3%) [+26.2, +26.3] | 200 |
| L3-pq-kex | X25519MLKEM768 | ecdsa-p384 | 1816 | 77.2 | 149.1 [149.1, 149.1] | 1014.8 [1014.8, 1014.9] | +0.1 (+0%) [+0.1, +0.1] | +0.1 (+0%) [+0.1, +0.1] | 200 |
| L5-pq-kex | MLKEM1024 | ecdsa-p521 | 1963 | 81.3 | 153.2 [153.2, 153.3] | 1018.9 [1018.9, 1019.0] | -3.4 (-2%) [-3.5, -3.4] | -3.4 (-0%) [-3.4, -3.4] | 200 |

### lte (70 ms RTT, 12 Mbit/s down, 12 Mbit/s up), 1MB response, retry (address validated by a Retry, initial window 30 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 144.3 | 216.2 [216.2, 216.3] | 999.0 [999.1, 999.1] |  |  | 200 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 146.1 | 218.0 [218.0, 218.0] | 1000.8 [1000.8, 1000.9] | +1.8 (+1%) [+1.8, +1.8] | +1.8 (+0%) [+1.8, +1.8] | 200 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 157.2 | 229.1 [229.3, 229.5] | 1011.9 [1012.1, 1012.3] | +12.9 (+6%) [+12.9, +13.0] | +12.9 (+1%) [+12.9, +12.9] | 200 |
| L3-classical | P-384 | ecdsa-p384 | 1816 | 148.8 | 220.7 [220.7, 220.8] | 1003.5 [1003.6, 1003.7] |  |  | 200 |
| L3-pq | X25519MLKEM768 | mldsa65 | 18398 | 161.8 | 233.7 [234.0, 234.3] | 1016.5 [1016.8, 1017.1] | +13.1 (+6%) [+13.0, +13.1] | +13.0 (+1%) [+13.0, +13.1] | 200 |
| L5-classical | P-521 | ecdsa-p521 | 1963 | 156.4 | 229.1 [229.3, 229.5] | 1011.9 [1012.0, 1012.2] |  |  | 200 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 168.4 | 240.3 [240.6, 240.9] | 1023.1 [1023.4, 1023.7] | +11.2 (+5%) [+11.1, +11.3] | +11.2 (+1%) [+11.1, +11.3] | 200 |
| L3-pq-kex | X25519MLKEM768 | ecdsa-p384 | 1816 | 148.4 | 220.3 [220.3, 220.4] | 1003.1 [1003.2, 1003.2] | -0.4 (-0%) [-0.4, -0.4] | -0.4 (-0%) [-0.4, -0.3] | 200 |
| L5-pq-kex | MLKEM1024 | ecdsa-p521 | 1963 | 152.5 | 224.4 [224.4, 224.5] | 1007.2 [1007.3, 1007.3] | -4.7 (-2%) [-4.8, -4.7] | -4.7 (-0%) [-4.7, -4.7] | 200 |

### slow4g (150 ms RTT, 1.6 Mbit/s down, 750 kbit/s up), 1KB response, strict (amplification factor 3, initial window 10 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 175.0 | 346.5 [346.6, 346.6] | 346.5 [346.6, 346.6] |  |  | 1000 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 194.3 | 373.0 [373.0, 373.1] | 373.0 [373.0, 373.1] | +26.4 (+8%) [+26.4, +26.4] | +26.4 (+8%) [+26.4, +26.4] | 1000 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 407.4 | 570.6 [570.8, 571.1] | 570.6 [570.8, 571.1] | +224.1 (+65%) [+224.0, +224.1] | +224.1 (+65%) [+224.0, +224.1] | 1000 |
| L3-classical | P-384 | ecdsa-p384 | 1816 | 181.1 | 350.4 [350.4, 350.5] | 350.4 [350.4, 350.5] |  |  | 1000 |
| L3-pq | X25519MLKEM768 | mldsa65 | 18398 | 507.1 | 670.3 [670.6, 671.0] | 670.3 [670.6, 671.0] | +319.9 (+91%) [+319.9, +320.0] | +319.9 (+91%) [+319.9, +320.0] | 1000 |
| L5-classical | P-521 | ecdsa-p521 | 1963 | 188.4 | 354.7 [354.7, 354.9] | 354.7 [354.7, 354.9] |  |  | 1000 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 555.0 | 718.2 [718.4, 718.8] | 718.2 [718.5, 718.8] | +363.5 (+102%) [+363.5, +363.5] | +363.5 (+102%) [+363.5, +363.5] | 1000 |
| L3-pq-kex | X25519MLKEM768 | ecdsa-p384 | 1816 | 198.0 | 373.6 [373.6, 373.7] | 373.6 [373.6, 373.7] | +23.2 (+7%) [+23.2, +23.2] | +23.2 (+7%) [+23.2, +23.2] | 1000 |
| L5-pq-kex | MLKEM1024 | ecdsa-p521 | 1963 | 205.3 | 375.6 [375.6, 375.7] | 375.6 [375.7, 375.7] | +20.9 (+6%) [+20.9, +21.0] | +20.9 (+6%) [+20.9, +21.0] | 1000 |

### slow4g (150 ms RTT, 1.6 Mbit/s down, 750 kbit/s up), 1KB response, lax (amplification factor 20, initial window 30 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 175.0 | 346.6 [346.6, 346.6] | 346.6 [346.6, 346.6] |  |  | 1000 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 194.3 | 373.0 [373.0, 373.1] | 373.0 [373.0, 373.1] | +26.4 (+8%) [+26.4, +26.4] | +26.4 (+8%) [+26.4, +26.4] | 1000 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 274.1 | 437.3 [437.5, 437.7] | 437.3 [437.5, 437.7] | +90.7 (+26%) [+90.7, +90.7] | +90.7 (+26%) [+90.7, +90.7] | 1000 |
| L3-classical | P-384 | ecdsa-p384 | 1816 | 181.1 | 350.4 [350.4, 350.5] | 350.4 [350.4, 350.5] |  |  | 1000 |
| L3-pq | X25519MLKEM768 | mldsa65 | 18398 | 306.0 | 469.2 [469.5, 469.8] | 469.2 [469.5, 469.8] | +118.8 (+34%) [+118.8, +118.8] | +118.8 (+34%) [+118.8, +118.8] | 1000 |
| L5-classical | P-521 | ecdsa-p521 | 1963 | 188.4 | 354.7 [354.7, 354.9] | 354.7 [354.7, 354.9] |  |  | 1000 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 352.2 | 515.4 [515.7, 516.1] | 515.4 [515.7, 516.1] | +160.7 (+45%) [+160.7, +160.7] | +160.7 (+45%) [+160.7, +160.7] | 1000 |
| L3-pq-kex | X25519MLKEM768 | ecdsa-p384 | 1816 | 198.0 | 373.6 [373.6, 373.7] | 373.6 [373.6, 373.7] | +23.2 (+7%) [+23.2, +23.2] | +23.2 (+7%) [+23.2, +23.2] | 1000 |
| L5-pq-kex | MLKEM1024 | ecdsa-p521 | 1963 | 205.3 | 375.6 [375.7, 375.7] | 375.6 [375.7, 375.7] | +21.0 (+6%) [+20.9, +21.0] | +21.0 (+6%) [+20.9, +21.0] | 1000 |

### slow4g (150 ms RTT, 1.6 Mbit/s down, 750 kbit/s up), 1KB response, padded (amplification factor 6, initial window 30 packets, client first flight padded per suite)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 175.0 | 346.6 [346.6, 346.7] | 346.6 [346.6, 346.7] |  |  | 1000 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 194.3 | 373.0 [373.0, 373.1] | 373.0 [373.0, 373.1] | +26.4 (+8%) [+26.4, +26.4] | +26.4 (+8%) [+26.4, +26.4] | 1000 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 274.1 | 437.3 [437.5, 437.7] | 437.3 [437.5, 437.7] | +90.7 (+26%) [+90.7, +90.7] | +90.7 (+26%) [+90.7, +90.7] | 1000 |
| L3-classical | P-384 | ecdsa-p384 | 1816 | 181.1 | 350.4 [350.4, 350.5] | 350.4 [350.4, 350.5] |  |  | 1000 |
| L3-pq | X25519MLKEM768 | mldsa65 | 18398 | 306.0 | 469.2 [469.5, 469.8] | 469.2 [469.5, 469.8] | +118.8 (+34%) [+118.8, +118.8] | +118.8 (+34%) [+118.8, +118.8] | 1000 |
| L5-classical | P-521 | ecdsa-p521 | 1963 | 188.4 | 354.7 [354.7, 354.9] | 354.7 [354.7, 354.9] |  |  | 1000 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 352.2 | 515.3 [515.6, 516.0] | 515.3 [515.6, 516.0] | +160.7 (+45%) [+160.7, +160.7] | +160.7 (+45%) [+160.7, +160.7] | 1000 |
| L3-pq-kex | X25519MLKEM768 | ecdsa-p384 | 1816 | 198.0 | 373.6 [373.6, 373.6] | 373.6 [373.6, 373.7] | +23.2 (+7%) [+23.2, +23.2] | +23.2 (+7%) [+23.2, +23.2] | 1000 |
| L5-pq-kex | MLKEM1024 | ecdsa-p521 | 1963 | 205.3 | 375.6 [375.7, 375.7] | 375.6 [375.7, 375.7] | +21.0 (+6%) [+21.0, +21.0] | +21.0 (+6%) [+21.0, +21.0] | 1000 |

### slow4g (150 ms RTT, 1.6 Mbit/s down, 750 kbit/s up), 1KB response, token (address validated by a token (emulated: amplification factor 1000), initial window 10 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 175.0 | 346.5 [346.6, 346.6] | 346.5 [346.6, 346.6] |  |  | 1000 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 194.3 | 373.0 [373.0, 373.1] | 373.0 [373.0, 373.1] | +26.4 (+8%) [+26.4, +26.4] | +26.4 (+8%) [+26.4, +26.4] | 1000 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 381.9 | 545.0 [545.2, 545.5] | 545.0 [545.2, 545.5] | +198.5 (+57%) [+198.5, +198.5] | +198.5 (+57%) [+198.5, +198.5] | 1000 |
| L3-classical | P-384 | ecdsa-p384 | 1816 | 181.1 | 350.4 [350.4, 350.5] | 350.4 [350.4, 350.5] |  |  | 1000 |
| L3-pq | X25519MLKEM768 | mldsa65 | 18398 | 414.8 | 578.0 [578.3, 578.6] | 578.0 [578.3, 578.6] | +227.6 (+65%) [+227.6, +227.6] | +227.6 (+65%) [+227.6, +227.6] | 1000 |
| L5-classical | P-521 | ecdsa-p521 | 1963 | 188.4 | 354.7 [354.7, 354.9] | 354.7 [354.7, 354.9] |  |  | 1000 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 463.5 | 626.6 [626.9, 627.3] | 626.6 [626.9, 627.3] | +272.0 (+77%) [+271.9, +272.0] | +272.0 (+77%) [+271.9, +272.0] | 1000 |
| L3-pq-kex | X25519MLKEM768 | ecdsa-p384 | 1816 | 198.0 | 373.6 [373.6, 373.7] | 373.6 [373.6, 373.7] | +23.2 (+7%) [+23.2, +23.2] | +23.2 (+7%) [+23.2, +23.2] | 1000 |
| L5-pq-kex | MLKEM1024 | ecdsa-p521 | 1963 | 205.3 | 375.6 [375.7, 375.7] | 375.6 [375.7, 375.7] | +20.9 (+6%) [+20.9, +20.9] | +20.9 (+6%) [+20.9, +20.9] | 1000 |

### slow4g (150 ms RTT, 1.6 Mbit/s down, 750 kbit/s up), 1KB response, retry (address validated by a Retry, initial window 30 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 339.2 | 510.7 [510.7, 510.8] | 510.7 [510.7, 510.8] |  |  | 1000 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 358.6 | 537.2 [537.2, 537.3] | 537.2 [537.2, 537.3] | +26.5 (+5%) [+26.5, +26.5] | +26.5 (+5%) [+26.5, +26.5] | 1000 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 438.4 | 601.6 [601.8, 602.0] | 601.6 [601.8, 602.0] | +90.9 (+18%) [+90.9, +90.9] | +90.9 (+18%) [+90.9, +90.9] | 1000 |
| L3-classical | P-384 | ecdsa-p384 | 1816 | 345.8 | 515.0 [515.1, 515.2] | 515.0 [515.1, 515.2] |  |  | 1000 |
| L3-pq | X25519MLKEM768 | mldsa65 | 18398 | 470.3 | 633.5 [633.8, 634.2] | 633.5 [633.8, 634.2] | +118.5 (+23%) [+118.5, +118.5] | +118.5 (+23%) [+118.5, +118.5] | 1000 |
| L5-classical | P-521 | ecdsa-p521 | 1963 | 354.0 | 520.2 [520.3, 520.4] | 520.2 [520.3, 520.4] |  |  | 1000 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 516.5 | 679.7 [679.9, 680.3] | 679.7 [680.0, 680.3] | +159.5 (+31%) [+159.5, +159.5] | +159.5 (+31%) [+159.5, +159.5] | 1000 |
| L3-pq-kex | X25519MLKEM768 | ecdsa-p384 | 1816 | 362.3 | 537.8 [537.8, 537.9] | 537.8 [537.8, 537.9] | +22.7 (+4%) [+22.7, +22.7] | +22.7 (+4%) [+22.7, +22.7] | 1000 |
| L5-pq-kex | MLKEM1024 | ecdsa-p521 | 1963 | 369.6 | 539.8 [539.9, 539.9] | 539.8 [539.9, 540.0] | +19.6 (+4%) [+19.6, +19.6] | +19.6 (+4%) [+19.6, +19.6] | 1000 |

### slow4g (150 ms RTT, 1.6 Mbit/s down, 750 kbit/s up), 8KB response, strict (amplification factor 3, initial window 10 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 175.0 | 347.8 [347.8, 347.9] | 384.1 [384.2, 384.2] |  |  | 1000 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 194.3 | 374.2 [374.2, 374.3] | 410.6 [410.6, 410.6] | +26.4 (+8%) [+26.4, +26.4] | +26.4 (+7%) [+26.4, +26.4] | 1000 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 407.4 | 571.8 [572.0, 572.3] | 608.2 [608.4, 608.6] | +224.0 (+64%) [+224.0, +224.1] | +224.0 (+58%) [+224.0, +224.1] | 1000 |
| L3-classical | P-384 | ecdsa-p384 | 1816 | 181.1 | 351.6 [351.7, 351.8] | 388.0 [388.0, 388.1] |  |  | 1000 |
| L3-pq | X25519MLKEM768 | mldsa65 | 18398 | 507.1 | 671.6 [671.9, 672.2] | 707.9 [708.2, 708.5] | +320.0 (+91%) [+319.9, +320.0] | +319.9 (+82%) [+319.9, +320.0] | 1000 |
| L5-classical | P-521 | ecdsa-p521 | 1963 | 188.4 | 355.9 [356.0, 356.1] | 392.2 [392.3, 392.4] |  |  | 1000 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 555.0 | 719.4 [719.7, 720.1] | 755.8 [756.0, 756.4] | +363.5 (+102%) [+363.5, +363.5] | +363.5 (+93%) [+363.5, +363.5] | 1000 |
| L3-pq-kex | X25519MLKEM768 | ecdsa-p384 | 1816 | 198.0 | 374.8 [374.8, 374.9] | 411.1 [411.2, 411.2] | +23.2 (+7%) [+23.2, +23.2] | +23.2 (+6%) [+23.2, +23.2] | 1000 |
| L5-pq-kex | MLKEM1024 | ecdsa-p521 | 1963 | 205.3 | 376.8 [376.9, 376.9] | 413.2 [413.2, 413.3] | +20.9 (+6%) [+20.9, +21.0] | +20.9 (+5%) [+20.9, +21.0] | 1000 |

### slow4g (150 ms RTT, 1.6 Mbit/s down, 750 kbit/s up), 8KB response, lax (amplification factor 20, initial window 30 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 175.0 | 347.8 [347.8, 347.9] | 384.1 [384.2, 384.2] |  |  | 1000 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 194.3 | 374.2 [374.2, 374.3] | 410.6 [410.6, 410.6] | +26.4 (+8%) [+26.4, +26.4] | +26.4 (+7%) [+26.4, +26.4] | 1000 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 274.1 | 438.5 [438.7, 438.9] | 474.9 [475.0, 475.3] | +90.7 (+26%) [+90.7, +90.7] | +90.7 (+24%) [+90.7, +90.7] | 1000 |
| L3-classical | P-384 | ecdsa-p384 | 1816 | 181.1 | 351.6 [351.7, 351.7] | 388.0 [388.0, 388.1] |  |  | 1000 |
| L3-pq | X25519MLKEM768 | mldsa65 | 18398 | 306.0 | 470.4 [470.7, 471.0] | 506.8 [507.0, 507.4] | +118.8 (+34%) [+118.8, +118.8] | +118.8 (+31%) [+118.8, +118.8] | 1000 |
| L5-classical | P-521 | ecdsa-p521 | 1963 | 188.4 | 355.9 [356.0, 356.1] | 392.2 [392.3, 392.4] |  |  | 1000 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 352.2 | 516.6 [516.9, 517.2] | 552.9 [553.2, 553.5] | +160.7 (+45%) [+160.7, +160.7] | +160.7 (+41%) [+160.7, +160.7] | 1000 |
| L3-pq-kex | X25519MLKEM768 | ecdsa-p384 | 1816 | 198.0 | 374.8 [374.8, 374.9] | 411.1 [411.2, 411.2] | +23.2 (+7%) [+23.2, +23.2] | +23.2 (+6%) [+23.2, +23.2] | 1000 |
| L5-pq-kex | MLKEM1024 | ecdsa-p521 | 1963 | 205.3 | 376.8 [376.9, 377.0] | 413.2 [413.2, 413.3] | +21.0 (+6%) [+21.0, +21.0] | +21.0 (+5%) [+21.0, +21.0] | 1000 |

### slow4g (150 ms RTT, 1.6 Mbit/s down, 750 kbit/s up), 8KB response, padded (amplification factor 6, initial window 30 packets, client first flight padded per suite)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 175.0 | 347.8 [347.8, 347.9] | 384.1 [384.2, 384.2] |  |  | 1000 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 194.3 | 374.2 [374.2, 374.3] | 410.6 [410.6, 410.6] | +26.4 (+8%) [+26.4, +26.4] | +26.4 (+7%) [+26.4, +26.4] | 1000 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 274.1 | 438.5 [438.7, 438.9] | 474.9 [475.0, 475.3] | +90.7 (+26%) [+90.7, +90.7] | +90.7 (+24%) [+90.7, +90.7] | 1000 |
| L3-classical | P-384 | ecdsa-p384 | 1816 | 181.1 | 351.6 [351.7, 351.7] | 388.0 [388.0, 388.1] |  |  | 1000 |
| L3-pq | X25519MLKEM768 | mldsa65 | 18398 | 306.0 | 470.4 [470.8, 471.2] | 506.8 [507.1, 507.5] | +118.8 (+34%) [+118.8, +118.9] | +118.8 (+31%) [+118.8, +118.9] | 1000 |
| L5-classical | P-521 | ecdsa-p521 | 1963 | 188.4 | 355.9 [356.0, 356.1] | 392.2 [392.3, 392.5] |  |  | 1000 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 352.2 | 516.6 [516.9, 517.2] | 552.9 [553.2, 553.6] | +160.7 (+45%) [+160.7, +160.7] | +160.7 (+41%) [+160.7, +160.7] | 1000 |
| L3-pq-kex | X25519MLKEM768 | ecdsa-p384 | 1816 | 198.0 | 374.8 [374.8, 374.9] | 411.1 [411.2, 411.2] | +23.2 (+7%) [+23.2, +23.2] | +23.2 (+6%) [+23.2, +23.2] | 1000 |
| L5-pq-kex | MLKEM1024 | ecdsa-p521 | 1963 | 205.3 | 376.9 [376.9, 377.0] | 413.2 [413.2, 413.3] | +21.0 (+6%) [+21.0, +21.0] | +21.0 (+5%) [+21.0, +21.0] | 1000 |

### slow4g (150 ms RTT, 1.6 Mbit/s down, 750 kbit/s up), 8KB response, token (address validated by a token (emulated: amplification factor 1000), initial window 10 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 175.0 | 347.8 [347.8, 347.9] | 384.1 [384.1, 384.2] |  |  | 1000 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 194.3 | 374.2 [374.2, 374.3] | 410.6 [410.6, 410.6] | +26.4 (+8%) [+26.4, +26.4] | +26.4 (+7%) [+26.4, +26.4] | 1000 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 381.9 | 546.3 [546.4, 546.7] | 582.6 [582.8, 583.1] | +198.5 (+57%) [+198.5, +198.5] | +198.5 (+52%) [+198.5, +198.5] | 1000 |
| L3-classical | P-384 | ecdsa-p384 | 1816 | 181.1 | 351.6 [351.7, 351.7] | 388.0 [388.0, 388.1] |  |  | 1000 |
| L3-pq | X25519MLKEM768 | mldsa65 | 18398 | 414.8 | 579.2 [579.5, 579.9] | 615.6 [615.8, 616.2] | +227.6 (+65%) [+227.6, +227.6] | +227.6 (+59%) [+227.6, +227.6] | 1000 |
| L5-classical | P-521 | ecdsa-p521 | 1963 | 188.4 | 355.9 [356.0, 356.1] | 392.2 [392.3, 392.4] |  |  | 1000 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 463.4 | 627.8 [628.1, 628.4] | 664.2 [664.4, 664.8] | +271.9 (+76%) [+271.9, +272.0] | +271.9 (+69%) [+271.9, +272.0] | 1000 |
| L3-pq-kex | X25519MLKEM768 | ecdsa-p384 | 1816 | 198.0 | 374.8 [374.8, 374.9] | 411.1 [411.2, 411.2] | +23.2 (+7%) [+23.2, +23.2] | +23.2 (+6%) [+23.2, +23.2] | 1000 |
| L5-pq-kex | MLKEM1024 | ecdsa-p521 | 1963 | 205.3 | 376.8 [376.9, 377.0] | 413.2 [413.2, 413.3] | +21.0 (+6%) [+20.9, +21.0] | +21.0 (+5%) [+20.9, +21.0] | 1000 |

### slow4g (150 ms RTT, 1.6 Mbit/s down, 750 kbit/s up), 8KB response, retry (address validated by a Retry, initial window 30 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 339.2 | 511.9 [512.0, 512.0] | 548.2 [548.3, 548.4] |  |  | 1000 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 358.6 | 538.4 [538.5, 538.5] | 574.8 [574.8, 574.9] | +26.5 (+5%) [+26.5, +26.5] | +26.5 (+5%) [+26.5, +26.5] | 1000 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 438.4 | 602.8 [603.0, 603.3] | 639.2 [639.4, 639.6] | +90.9 (+18%) [+90.9, +90.9] | +90.9 (+17%) [+90.9, +90.9] | 1000 |
| L3-classical | P-384 | ecdsa-p384 | 1816 | 345.8 | 516.3 [516.3, 516.5] | 552.6 [552.7, 552.8] |  |  | 1000 |
| L3-pq | X25519MLKEM768 | mldsa65 | 18398 | 470.3 | 634.7 [635.0, 635.4] | 671.1 [671.3, 671.7] | +118.5 (+23%) [+118.4, +118.5] | +118.5 (+21%) [+118.4, +118.5] | 1000 |
| L5-classical | P-521 | ecdsa-p521 | 1963 | 354.0 | 521.4 [521.5, 521.6] | 557.7 [557.8, 558.0] |  |  | 1000 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 516.5 | 680.9 [681.2, 681.5] | 717.2 [717.5, 717.9] | +159.5 (+31%) [+159.5, +159.5] | +159.5 (+29%) [+159.5, +159.5] | 1000 |
| L3-pq-kex | X25519MLKEM768 | ecdsa-p384 | 1816 | 362.3 | 539.0 [539.0, 539.1] | 575.3 [575.4, 575.5] | +22.7 (+4%) [+22.7, +22.7] | +22.7 (+4%) [+22.7, +22.7] | 1000 |
| L5-pq-kex | MLKEM1024 | ecdsa-p521 | 1963 | 369.6 | 541.0 [541.1, 541.2] | 577.4 [577.4, 577.5] | +19.6 (+4%) [+19.6, +19.6] | +19.6 (+4%) [+19.6, +19.6] | 1000 |

### slow4g (150 ms RTT, 1.6 Mbit/s down, 750 kbit/s up), 35KB response, strict (amplification factor 3, initial window 10 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 175.0 | 347.8 [347.8, 347.9] | 617.1 [617.1, 617.2] |  |  | 1000 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 194.3 | 374.2 [374.2, 374.3] | 643.5 [643.6, 643.6] | +26.4 (+8%) [+26.4, +26.4] | +26.4 (+4%) [+26.4, +26.4] | 1000 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 407.4 | 571.8 [572.0, 572.2] | 828.8 [829.0, 829.2] | +224.0 (+64%) [+224.0, +224.1] | +211.7 (+34%) [+211.7, +211.7] | 1000 |
| L3-classical | P-384 | ecdsa-p384 | 1816 | 181.1 | 351.6 [351.7, 351.7] | 620.9 [621.0, 621.1] |  |  | 1000 |
| L3-pq | X25519MLKEM768 | mldsa65 | 18398 | 507.2 | 671.6 [671.9, 672.2] | 913.1 [913.4, 913.7] | +320.0 (+91%) [+320.0, +320.0] | +292.1 (+47%) [+292.1, +292.2] | 1000 |
| L5-classical | P-521 | ecdsa-p521 | 1963 | 188.4 | 355.9 [356.0, 356.1] | 625.2 [625.3, 625.4] |  |  | 1000 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 555.0 | 719.4 [719.7, 720.1] | 940.0 [940.3, 940.7] | +363.5 (+102%) [+363.5, +363.5] | +314.8 (+50%) [+314.8, +314.8] | 1000 |
| L3-pq-kex | X25519MLKEM768 | ecdsa-p384 | 1816 | 198.0 | 374.8 [374.8, 374.9] | 644.1 [644.1, 644.2] | +23.2 (+7%) [+23.2, +23.2] | +23.2 (+4%) [+23.2, +23.2] | 1000 |
| L5-pq-kex | MLKEM1024 | ecdsa-p521 | 1963 | 205.3 | 376.8 [376.9, 377.0] | 646.2 [646.2, 646.3] | +20.9 (+6%) [+20.9, +20.9] | +20.9 (+3%) [+20.9, +21.0] | 1000 |

### slow4g (150 ms RTT, 1.6 Mbit/s down, 750 kbit/s up), 35KB response, lax (amplification factor 20, initial window 30 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 175.0 | 347.8 [347.8, 347.9] | 527.9 [527.9, 528.0] |  |  | 1000 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 194.3 | 374.2 [374.2, 374.3] | 554.3 [554.3, 554.4] | +26.4 (+8%) [+26.4, +26.4] | +26.4 (+5%) [+26.4, +26.4] | 1000 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 274.1 | 438.5 [438.7, 438.9] | 618.6 [618.8, 619.0] | +90.7 (+26%) [+90.7, +90.7] | +90.7 (+17%) [+90.7, +90.7] | 1000 |
| L3-classical | P-384 | ecdsa-p384 | 1816 | 181.1 | 351.6 [351.7, 351.7] | 531.7 [531.8, 531.8] |  |  | 1000 |
| L3-pq | X25519MLKEM768 | mldsa65 | 18398 | 306.0 | 470.4 [470.7, 471.1] | 650.5 [650.8, 651.2] | +118.8 (+34%) [+118.8, +118.9] | +118.8 (+22%) [+118.8, +118.8] | 1000 |
| L5-classical | P-521 | ecdsa-p521 | 1963 | 188.4 | 355.9 [355.9, 356.1] | 536.0 [536.0, 536.2] |  |  | 1000 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 352.2 | 516.6 [516.8, 517.2] | 696.7 [696.9, 697.3] | +160.7 (+45%) [+160.7, +160.7] | +160.7 (+30%) [+160.7, +160.7] | 1000 |
| L3-pq-kex | X25519MLKEM768 | ecdsa-p384 | 1816 | 198.0 | 374.8 [374.8, 374.9] | 554.9 [554.9, 555.0] | +23.2 (+7%) [+23.2, +23.2] | +23.2 (+4%) [+23.2, +23.2] | 1000 |
| L5-pq-kex | MLKEM1024 | ecdsa-p521 | 1963 | 205.3 | 376.8 [376.9, 377.0] | 556.9 [557.0, 557.1] | +21.0 (+6%) [+21.0, +21.0] | +21.0 (+4%) [+21.0, +21.0] | 1000 |

### slow4g (150 ms RTT, 1.6 Mbit/s down, 750 kbit/s up), 35KB response, padded (amplification factor 6, initial window 30 packets, client first flight padded per suite)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 175.0 | 347.8 [347.8, 347.9] | 527.9 [527.9, 528.0] |  |  | 1000 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 194.3 | 374.2 [374.2, 374.3] | 554.3 [554.3, 554.4] | +26.4 (+8%) [+26.4, +26.4] | +26.4 (+5%) [+26.4, +26.4] | 1000 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 274.1 | 438.5 [438.7, 439.0] | 618.6 [618.8, 619.1] | +90.7 (+26%) [+90.7, +90.8] | +90.7 (+17%) [+90.7, +90.8] | 1000 |
| L3-classical | P-384 | ecdsa-p384 | 1816 | 181.1 | 351.6 [351.7, 351.7] | 531.7 [531.8, 531.8] |  |  | 1000 |
| L3-pq | X25519MLKEM768 | mldsa65 | 18398 | 306.0 | 470.4 [470.7, 471.0] | 650.5 [650.8, 651.1] | +118.8 (+34%) [+118.8, +118.8] | +118.8 (+22%) [+118.8, +118.8] | 1000 |
| L5-classical | P-521 | ecdsa-p521 | 1963 | 188.4 | 355.9 [356.0, 356.1] | 536.0 [536.1, 536.2] |  |  | 1000 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 352.2 | 516.6 [516.9, 517.3] | 696.7 [697.0, 697.4] | +160.7 (+45%) [+160.7, +160.7] | +160.7 (+30%) [+160.7, +160.7] | 1000 |
| L3-pq-kex | X25519MLKEM768 | ecdsa-p384 | 1816 | 198.0 | 374.8 [374.8, 374.9] | 554.9 [554.9, 555.0] | +23.2 (+7%) [+23.2, +23.2] | +23.2 (+4%) [+23.2, +23.2] | 1000 |
| L5-pq-kex | MLKEM1024 | ecdsa-p521 | 1963 | 205.3 | 376.9 [376.9, 377.0] | 557.0 [557.0, 557.1] | +21.0 (+6%) [+21.0, +21.0] | +21.0 (+4%) [+21.0, +21.0] | 1000 |

### slow4g (150 ms RTT, 1.6 Mbit/s down, 750 kbit/s up), 35KB response, token (address validated by a token (emulated: amplification factor 1000), initial window 10 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 175.0 | 347.8 [347.8, 347.9] | 617.1 [617.1, 617.2] |  |  | 1000 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 194.3 | 374.2 [374.2, 374.3] | 643.5 [643.6, 643.6] | +26.4 (+8%) [+26.4, +26.4] | +26.4 (+4%) [+26.4, +26.4] | 1000 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 381.9 | 546.3 [546.4, 546.7] | 796.3 [796.5, 796.7] | +198.5 (+57%) [+198.5, +198.5] | +179.2 (+29%) [+179.2, +179.3] | 1000 |
| L3-classical | P-384 | ecdsa-p384 | 1816 | 181.1 | 351.6 [351.7, 351.7] | 620.9 [621.0, 621.1] |  |  | 1000 |
| L3-pq | X25519MLKEM768 | mldsa65 | 18398 | 414.8 | 579.2 [579.5, 579.8] | 813.8 [814.0, 814.4] | +227.6 (+65%) [+227.6, +227.6] | +192.8 (+31%) [+192.8, +192.9] | 1000 |
| L5-classical | P-521 | ecdsa-p521 | 1963 | 188.4 | 355.9 [356.0, 356.1] | 625.2 [625.3, 625.4] |  |  | 1000 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 463.4 | 627.8 [628.1, 628.4] | 841.5 [841.7, 842.1] | +271.9 (+76%) [+271.9, +272.0] | +216.2 (+35%) [+216.2, +216.3] | 1000 |
| L3-pq-kex | X25519MLKEM768 | ecdsa-p384 | 1816 | 198.0 | 374.8 [374.8, 374.9] | 644.1 [644.1, 644.2] | +23.2 (+7%) [+23.2, +23.2] | +23.2 (+4%) [+23.2, +23.2] | 1000 |
| L5-pq-kex | MLKEM1024 | ecdsa-p521 | 1963 | 205.3 | 376.8 [376.9, 377.0] | 646.2 [646.2, 646.3] | +21.0 (+6%) [+20.9, +21.0] | +21.0 (+3%) [+20.9, +21.0] | 1000 |

### slow4g (150 ms RTT, 1.6 Mbit/s down, 750 kbit/s up), 35KB response, retry (address validated by a Retry, initial window 30 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 339.2 | 511.9 [512.0, 512.0] | 692.0 [692.1, 692.1] |  |  | 1000 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 358.6 | 538.4 [538.5, 538.5] | 718.5 [718.6, 718.6] | +26.5 (+5%) [+26.5, +26.5] | +26.5 (+4%) [+26.5, +26.5] | 1000 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 438.5 | 602.9 [603.0, 603.3] | 783.0 [783.1, 783.4] | +91.0 (+18%) [+90.9, +91.0] | +91.0 (+13%) [+90.9, +91.0] | 1000 |
| L3-classical | P-384 | ecdsa-p384 | 1816 | 345.8 | 516.3 [516.3, 516.4] | 696.4 [696.4, 696.5] |  |  | 1000 |
| L3-pq | X25519MLKEM768 | mldsa65 | 18398 | 470.4 | 634.8 [635.0, 635.4] | 814.9 [815.1, 815.5] | +118.5 (+23%) [+118.4, +118.5] | +118.5 (+17%) [+118.4, +118.5] | 1000 |
| L5-classical | P-521 | ecdsa-p521 | 1963 | 354.0 | 521.4 [521.5, 521.7] | 701.5 [701.6, 701.8] |  |  | 1000 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 516.5 | 680.9 [681.1, 681.5] | 861.0 [861.2, 861.6] | +159.5 (+31%) [+159.4, +159.5] | +159.5 (+23%) [+159.4, +159.5] | 1000 |
| L3-pq-kex | X25519MLKEM768 | ecdsa-p384 | 1816 | 362.3 | 539.0 [539.0, 539.1] | 719.1 [719.1, 719.2] | +22.7 (+4%) [+22.7, +22.7] | +22.7 (+3%) [+22.7, +22.7] | 1000 |
| L5-pq-kex | MLKEM1024 | ecdsa-p521 | 1963 | 369.6 | 541.0 [541.1, 541.2] | 721.1 [721.2, 721.3] | +19.6 (+4%) [+19.6, +19.6] | +19.6 (+3%) [+19.6, +19.6] | 1000 |

### slow4g (150 ms RTT, 1.6 Mbit/s down, 750 kbit/s up), 100KB response, strict (amplification factor 3, initial window 10 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 175.0 | 347.8 [347.8, 347.9] | 985.8 [985.9, 986.0] |  |  | 200 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 194.3 | 374.2 [374.3, 374.3] | 1012.3 [1012.3, 1012.4] | +26.4 (+8%) [+26.4, +26.4] | +26.4 (+3%) [+26.4, +26.4] | 200 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 407.5 | 571.9 [572.1, 572.3] | 1182.3 [1182.5, 1182.8] | +224.1 (+64%) [+224.0, +224.1] | +196.5 (+20%) [+196.4, +196.6] | 200 |
| L3-classical | P-384 | ecdsa-p384 | 1816 | 181.1 | 351.6 [351.7, 351.8] | 989.7 [989.8, 989.9] |  |  | 200 |
| L3-pq | X25519MLKEM768 | mldsa65 | 18398 | 507.1 | 671.5 [671.8, 672.2] | 1262.2 [1262.5, 1262.9] | +319.9 (+91%) [+319.9, +320.0] | +272.6 (+28%) [+272.5, +272.6] | 200 |
| L5-classical | P-521 | ecdsa-p521 | 1963 | 188.4 | 355.9 [356.0, 356.1] | 994.0 [994.1, 994.2] |  |  | 200 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 555.1 | 719.5 [719.8, 720.1] | 1289.3 [1289.6, 1289.9] | +363.6 (+102%) [+363.5, +363.6] | +295.3 (+30%) [+295.2, +295.4] | 200 |
| L3-pq-kex | X25519MLKEM768 | ecdsa-p384 | 1816 | 198.0 | 374.8 [374.8, 374.9] | 1012.8 [1012.9, 1013.0] | +23.2 (+7%) [+23.1, +23.2] | +23.2 (+2%) [+23.1, +23.2] | 200 |
| L5-pq-kex | MLKEM1024 | ecdsa-p521 | 1963 | 205.3 | 376.8 [376.9, 377.0] | 1014.9 [1015.0, 1015.1] | +20.9 (+6%) [+20.9, +21.0] | +20.9 (+2%) [+20.9, +21.0] | 200 |

### slow4g (150 ms RTT, 1.6 Mbit/s down, 750 kbit/s up), 100KB response, lax (amplification factor 20, initial window 30 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 175.0 | 347.8 [347.8, 347.9] | 877.1 [877.1, 877.2] |  |  | 200 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 194.3 | 374.2 [374.3, 374.3] | 903.9 [903.9, 904.0] | +26.4 (+8%) [+26.4, +26.4] | +26.8 (+3%) [+26.8, +26.8] | 200 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 274.1 | 438.5 [438.7, 439.0] | 968.2 [968.4, 968.6] | +90.7 (+26%) [+90.7, +90.8] | +91.1 (+10%) [+91.1, +91.2] | 200 |
| L3-classical | P-384 | ecdsa-p384 | 1816 | 181.1 | 351.6 [351.7, 351.8] | 880.9 [881.0, 881.1] |  |  | 200 |
| L3-pq | X25519MLKEM768 | mldsa65 | 18398 | 306.0 | 470.4 [470.7, 471.2] | 1000.1 [1000.4, 1000.8] | +118.8 (+34%) [+118.7, +118.9] | +119.2 (+14%) [+119.1, +119.2] | 200 |
| L5-classical | P-521 | ecdsa-p521 | 1963 | 188.4 | 355.9 [356.0, 356.1] | 885.2 [885.3, 885.4] |  |  | 200 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 352.2 | 516.6 [516.8, 517.2] | 1046.2 [1046.5, 1046.9] | +160.7 (+45%) [+160.6, +160.7] | +161.1 (+18%) [+161.0, +161.1] | 200 |
| L3-pq-kex | X25519MLKEM768 | ecdsa-p384 | 1816 | 198.0 | 374.8 [374.8, 374.9] | 904.5 [904.5, 904.6] | +23.2 (+7%) [+23.1, +23.2] | +23.5 (+3%) [+23.5, +23.6] | 200 |
| L5-pq-kex | MLKEM1024 | ecdsa-p521 | 1963 | 205.3 | 376.8 [376.9, 377.0] | 906.5 [906.6, 906.7] | +20.9 (+6%) [+20.9, +21.0] | +21.4 (+2%) [+21.3, +21.4] | 200 |

### slow4g (150 ms RTT, 1.6 Mbit/s down, 750 kbit/s up), 100KB response, padded (amplification factor 6, initial window 30 packets, client first flight padded per suite)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 175.0 | 347.8 [347.8, 347.9] | 877.1 [877.1, 877.2] |  |  | 200 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 194.3 | 374.2 [374.3, 374.3] | 903.9 [903.9, 904.0] | +26.4 (+8%) [+26.4, +26.4] | +26.8 (+3%) [+26.8, +26.8] | 200 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 274.1 | 438.5 [438.7, 439.0] | 968.2 [968.4, 968.7] | +90.8 (+26%) [+90.7, +90.8] | +91.2 (+10%) [+91.1, +91.2] | 200 |
| L3-classical | P-384 | ecdsa-p384 | 1816 | 181.1 | 351.6 [351.7, 351.8] | 880.9 [880.9, 881.0] |  |  | 200 |
| L3-pq | X25519MLKEM768 | mldsa65 | 18398 | 306.0 | 470.4 [470.7, 471.0] | 1000.1 [1000.3, 1000.7] | +118.8 (+34%) [+118.8, +118.8] | +119.2 (+14%) [+119.1, +119.2] | 200 |
| L5-classical | P-521 | ecdsa-p521 | 1963 | 188.4 | 355.9 [356.0, 356.1] | 885.2 [885.2, 885.3] |  |  | 200 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 352.2 | 516.6 [516.9, 517.2] | 1046.3 [1046.6, 1046.9] | +160.7 (+45%) [+160.6, +160.8] | +161.1 (+18%) [+161.0, +161.2] | 200 |
| L3-pq-kex | X25519MLKEM768 | ecdsa-p384 | 1816 | 198.0 | 374.8 [374.8, 374.9] | 904.5 [904.5, 904.6] | +23.2 (+7%) [+23.1, +23.2] | +23.6 (+3%) [+23.6, +23.6] | 200 |
| L5-pq-kex | MLKEM1024 | ecdsa-p521 | 1963 | 205.3 | 376.9 [376.9, 377.0] | 906.5 [906.6, 906.7] | +21.0 (+6%) [+20.9, +21.0] | +21.4 (+2%) [+21.3, +21.4] | 200 |

### slow4g (150 ms RTT, 1.6 Mbit/s down, 750 kbit/s up), 100KB response, token (address validated by a token (emulated: amplification factor 1000), initial window 10 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 175.0 | 347.8 [347.8, 347.9] | 985.8 [985.9, 986.0] |  |  | 200 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 194.3 | 374.2 [374.3, 374.3] | 1012.3 [1012.3, 1012.4] | +26.4 (+8%) [+26.4, +26.5] | +26.4 (+3%) [+26.4, +26.5] | 200 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 381.9 | 546.3 [546.5, 546.7] | 1145.5 [1145.7, 1146.0] | +198.5 (+57%) [+198.5, +198.5] | +159.7 (+16%) [+159.7, +159.7] | 200 |
| L3-classical | P-384 | ecdsa-p384 | 1816 | 181.1 | 351.6 [351.7, 351.8] | 989.7 [989.8, 989.9] |  |  | 200 |
| L3-pq | X25519MLKEM768 | mldsa65 | 18398 | 414.8 | 579.2 [579.5, 579.8] | 1162.9 [1163.2, 1163.5] | +227.6 (+65%) [+227.6, +227.7] | +173.3 (+18%) [+173.2, +173.3] | 200 |
| L5-classical | P-521 | ecdsa-p521 | 1963 | 188.4 | 355.9 [356.0, 356.1] | 994.0 [994.1, 994.2] |  |  | 200 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 463.4 | 627.8 [628.1, 628.5] | 1191.1 [1191.3, 1191.8] | +271.9 (+76%) [+271.9, +272.0] | +197.1 (+20%) [+197.1, +197.2] | 200 |
| L3-pq-kex | X25519MLKEM768 | ecdsa-p384 | 1816 | 198.0 | 374.8 [374.8, 375.0] | 1012.9 [1012.9, 1013.0] | +23.2 (+7%) [+23.1, +23.2] | +23.2 (+2%) [+23.1, +23.2] | 200 |
| L5-pq-kex | MLKEM1024 | ecdsa-p521 | 1963 | 205.3 | 376.9 [376.9, 377.0] | 1014.9 [1015.0, 1015.1] | +21.0 (+6%) [+20.9, +21.0] | +21.0 (+2%) [+20.9, +21.0] | 200 |

### slow4g (150 ms RTT, 1.6 Mbit/s down, 750 kbit/s up), 100KB response, retry (address validated by a Retry, initial window 30 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 339.2 | 511.9 [512.0, 512.0] | 1041.2 [1041.2, 1041.3] |  |  | 200 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 358.7 | 538.4 [538.5, 538.6] | 1068.1 [1068.2, 1068.2] | +26.5 (+5%) [+26.5, +26.5] | +26.9 (+3%) [+26.9, +26.9] | 200 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 438.4 | 602.8 [603.0, 603.3] | 1132.5 [1132.7, 1132.9] | +90.9 (+18%) [+90.9, +91.0] | +91.3 (+9%) [+91.3, +91.4] | 200 |
| L3-classical | P-384 | ecdsa-p384 | 1816 | 345.9 | 516.3 [516.4, 516.4] | 1045.6 [1045.6, 1045.7] |  |  | 200 |
| L3-pq | X25519MLKEM768 | mldsa65 | 18398 | 470.4 | 634.8 [635.0, 635.4] | 1164.4 [1164.7, 1165.0] | +118.5 (+23%) [+118.4, +118.5] | +118.9 (+11%) [+118.8, +118.9] | 200 |
| L5-classical | P-521 | ecdsa-p521 | 1963 | 354.1 | 521.4 [521.5, 521.7] | 1050.7 [1050.8, 1051.0] |  |  | 200 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 516.5 | 680.9 [681.1, 681.4] | 1210.5 [1210.8, 1211.1] | +159.5 (+31%) [+159.4, +159.5] | +159.9 (+15%) [+159.8, +159.9] | 200 |
| L3-pq-kex | X25519MLKEM768 | ecdsa-p384 | 1816 | 362.4 | 539.0 [539.1, 539.2] | 1068.7 [1068.8, 1068.9] | +22.7 (+4%) [+22.7, +22.8] | +23.1 (+2%) [+23.1, +23.1] | 200 |
| L5-pq-kex | MLKEM1024 | ecdsa-p521 | 1963 | 369.6 | 541.0 [541.1, 541.2] | 1070.7 [1070.8, 1070.9] | +19.6 (+4%) [+19.6, +19.6] | +20.0 (+2%) [+20.0, +20.0] | 200 |

### slow4g (150 ms RTT, 1.6 Mbit/s down, 750 kbit/s up), 1MB response, strict (amplification factor 3, initial window 10 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 175.0 | 347.8 [347.8, 347.9] | 6085.1 [6085.1, 6085.2] |  |  | 200 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 194.3 | 374.2 [374.2, 374.3] | 6111.5 [6111.6, 6111.7] | +26.4 (+8%) [+26.4, +26.4] | +26.4 (+0%) [+26.4, +26.4] | 200 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 407.4 | 571.8 [572.0, 572.2] | 6270.3 [6270.5, 6270.8] | +224.1 (+64%) [+224.0, +224.1] | +185.2 (+3%) [+185.2, +185.3] | 200 |
| L3-classical | P-384 | ecdsa-p384 | 1816 | 181.1 | 351.6 [351.7, 351.8] | 6088.9 [6089.0, 6089.1] |  |  | 200 |
| L3-pq | X25519MLKEM768 | mldsa65 | 18398 | 507.1 | 671.5 [671.8, 672.2] | 6387.3 [6387.6, 6388.0] | +319.9 (+91%) [+319.9, +320.0] | +298.4 (+5%) [+298.4, +298.5] | 200 |
| L5-classical | P-521 | ecdsa-p521 | 1963 | 188.4 | 355.9 [356.0, 356.1] | 6093.2 [6093.3, 6093.4] |  |  | 200 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 555.1 | 719.5 [719.8, 720.2] | 6406.9 [6407.2, 6407.6] | +363.6 (+102%) [+363.5, +363.6] | +313.7 (+5%) [+313.6, +313.8] | 200 |
| L3-pq-kex | X25519MLKEM768 | ecdsa-p384 | 1816 | 198.0 | 374.8 [374.8, 374.9] | 6112.1 [6112.1, 6112.2] | +23.1 (+7%) [+23.1, +23.2] | +23.2 (+0%) [+23.1, +23.2] | 200 |
| L5-pq-kex | MLKEM1024 | ecdsa-p521 | 1963 | 205.3 | 376.9 [376.9, 377.0] | 6114.2 [6114.2, 6114.3] | +20.9 (+6%) [+20.9, +21.0] | +21.0 (+0%) [+20.9, +21.0] | 200 |

### slow4g (150 ms RTT, 1.6 Mbit/s down, 750 kbit/s up), 1MB response, lax (amplification factor 20, initial window 30 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 175.0 | 347.8 [347.8, 347.9] | 6008.4 [6008.5, 6008.5] |  |  | 200 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 194.3 | 374.2 [374.2, 374.3] | 6035.3 [6035.3, 6035.3] | +26.4 (+8%) [+26.4, +26.4] | +26.8 (+0%) [+26.8, +26.8] | 200 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 274.1 | 438.5 [438.8, 439.0] | 6099.6 [6099.8, 6100.0] | +90.7 (+26%) [+90.7, +90.8] | +91.2 (+2%) [+91.1, +91.2] | 200 |
| L3-classical | P-384 | ecdsa-p384 | 1816 | 181.1 | 351.6 [351.7, 351.8] | 6012.3 [6012.3, 6012.4] |  |  | 200 |
| L3-pq | X25519MLKEM768 | mldsa65 | 18398 | 306.1 | 470.5 [470.8, 471.2] | 6131.5 [6131.8, 6132.2] | +118.8 (+34%) [+118.8, +118.9] | +119.2 (+2%) [+119.2, +119.3] | 200 |
| L5-classical | P-521 | ecdsa-p521 | 1963 | 188.4 | 355.9 [356.0, 356.2] | 6016.5 [6016.6, 6016.9] |  |  | 200 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 352.1 | 516.5 [516.9, 517.1] | 6177.6 [6177.9, 6178.2] | +160.6 (+45%) [+160.6, +160.7] | +161.0 (+3%) [+161.0, +161.1] | 200 |
| L3-pq-kex | X25519MLKEM768 | ecdsa-p384 | 1816 | 198.0 | 374.8 [374.8, 374.9] | 6035.8 [6035.9, 6035.9] | +23.2 (+7%) [+23.1, +23.2] | +23.6 (+0%) [+23.5, +23.6] | 200 |
| L5-pq-kex | MLKEM1024 | ecdsa-p521 | 1963 | 205.3 | 376.8 [376.9, 377.0] | 6037.9 [6037.9, 6038.0] | +20.9 (+6%) [+20.9, +21.0] | +21.4 (+0%) [+21.3, +21.4] | 200 |

### slow4g (150 ms RTT, 1.6 Mbit/s down, 750 kbit/s up), 1MB response, padded (amplification factor 6, initial window 30 packets, client first flight padded per suite)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 175.0 | 347.8 [347.8, 347.9] | 6008.4 [6008.5, 6008.5] |  |  | 200 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 194.3 | 374.2 [374.2, 374.3] | 6035.3 [6035.3, 6035.4] | +26.4 (+8%) [+26.4, +26.4] | +26.8 (+0%) [+26.8, +26.8] | 200 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 274.1 | 438.5 [438.8, 439.1] | 6099.6 [6099.8, 6100.1] | +90.7 (+26%) [+90.7, +90.8] | +91.2 (+2%) [+91.1, +91.2] | 200 |
| L3-classical | P-384 | ecdsa-p384 | 1816 | 181.1 | 351.6 [351.7, 351.8] | 6012.3 [6012.3, 6012.4] |  |  | 200 |
| L3-pq | X25519MLKEM768 | mldsa65 | 18398 | 306.0 | 470.4 [470.7, 471.0] | 6131.5 [6131.7, 6132.1] | +118.8 (+34%) [+118.8, +118.8] | +119.2 (+2%) [+119.2, +119.2] | 200 |
| L5-classical | P-521 | ecdsa-p521 | 1963 | 188.4 | 355.9 [356.0, 356.1] | 6016.5 [6016.6, 6016.8] |  |  | 200 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 352.1 | 516.6 [516.8, 517.2] | 6177.6 [6177.9, 6178.2] | +160.7 (+45%) [+160.6, +160.7] | +161.0 (+3%) [+161.0, +161.1] | 200 |
| L3-pq-kex | X25519MLKEM768 | ecdsa-p384 | 1816 | 198.0 | 374.8 [374.8, 374.9] | 6035.8 [6035.9, 6035.9] | +23.2 (+7%) [+23.1, +23.2] | +23.6 (+0%) [+23.5, +23.6] | 200 |
| L5-pq-kex | MLKEM1024 | ecdsa-p521 | 1963 | 205.4 | 376.9 [376.9, 377.0] | 6037.9 [6037.9, 6038.1] | +21.0 (+6%) [+20.9, +21.0] | +21.4 (+0%) [+21.3, +21.4] | 200 |

### slow4g (150 ms RTT, 1.6 Mbit/s down, 750 kbit/s up), 1MB response, token (address validated by a token (emulated: amplification factor 1000), initial window 10 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 175.0 | 347.8 [347.8, 347.9] | 6085.1 [6085.1, 6085.2] |  |  | 200 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 194.3 | 374.2 [374.2, 374.3] | 6111.5 [6111.6, 6111.7] | +26.4 (+8%) [+26.4, +26.4] | +26.4 (+0%) [+26.4, +26.4] | 200 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 381.9 | 546.3 [546.5, 546.7] | 6221.9 [6222.1, 6222.3] | +198.5 (+57%) [+198.5, +198.6] | +136.8 (+2%) [+136.8, +136.9] | 200 |
| L3-classical | P-384 | ecdsa-p384 | 1816 | 181.1 | 351.6 [351.7, 351.8] | 6088.9 [6089.0, 6089.1] |  |  | 200 |
| L3-pq | X25519MLKEM768 | mldsa65 | 18398 | 414.9 | 579.2 [579.5, 579.8] | 6285.6 [6285.8, 6286.1] | +227.6 (+65%) [+227.5, +227.7] | +196.6 (+3%) [+196.5, +196.7] | 200 |
| L5-classical | P-521 | ecdsa-p521 | 1963 | 188.4 | 355.9 [356.0, 356.1] | 6093.2 [6093.3, 6093.4] |  |  | 200 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 463.4 | 627.8 [628.1, 628.5] | 6304.9 [6305.2, 6305.6] | +271.9 (+76%) [+271.9, +272.0] | +211.7 (+3%) [+211.6, +211.8] | 200 |
| L3-pq-kex | X25519MLKEM768 | ecdsa-p384 | 1816 | 198.0 | 374.8 [374.8, 374.9] | 6112.1 [6112.2, 6112.3] | +23.2 (+7%) [+23.2, +23.2] | +23.2 (+0%) [+23.2, +23.2] | 200 |
| L5-pq-kex | MLKEM1024 | ecdsa-p521 | 1963 | 205.3 | 376.9 [376.9, 377.0] | 6114.1 [6114.2, 6114.3] | +20.9 (+6%) [+20.9, +21.0] | +20.9 (+0%) [+20.9, +21.0] | 200 |

### slow4g (150 ms RTT, 1.6 Mbit/s down, 750 kbit/s up), 1MB response, retry (address validated by a Retry, initial window 30 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 339.2 | 511.9 [512.0, 512.0] | 6172.5 [6172.6, 6172.7] |  |  | 200 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 358.6 | 538.4 [538.5, 538.6] | 6199.5 [6199.5, 6199.6] | +26.5 (+5%) [+26.5, +26.5] | +26.9 (+0%) [+26.9, +26.9] | 200 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 438.5 | 602.9 [603.1, 603.4] | 6263.9 [6264.1, 6264.4] | +91.0 (+18%) [+90.9, +91.0] | +91.4 (+1%) [+91.3, +91.4] | 200 |
| L3-classical | P-384 | ecdsa-p384 | 1816 | 345.9 | 516.3 [516.4, 516.5] | 6176.9 [6177.0, 6177.1] |  |  | 200 |
| L3-pq | X25519MLKEM768 | mldsa65 | 18398 | 470.3 | 634.7 [635.0, 635.3] | 6295.8 [6296.1, 6296.4] | +118.5 (+23%) [+118.4, +118.5] | +118.9 (+2%) [+118.8, +118.9] | 200 |
| L5-classical | P-521 | ecdsa-p521 | 1963 | 354.0 | 521.4 [521.5, 521.7] | 6182.1 [6182.1, 6182.3] |  |  | 200 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 516.5 | 680.9 [681.2, 681.5] | 6341.9 [6342.2, 6342.6] | +159.5 (+31%) [+159.4, +159.5] | +159.9 (+3%) [+159.8, +159.9] | 200 |
| L3-pq-kex | X25519MLKEM768 | ecdsa-p384 | 1816 | 362.4 | 539.0 [539.1, 539.1] | 6200.0 [6200.1, 6200.2] | +22.7 (+4%) [+22.7, +22.7] | +23.1 (+0%) [+23.1, +23.1] | 200 |
| L5-pq-kex | MLKEM1024 | ecdsa-p521 | 1963 | 369.7 | 541.1 [541.1, 541.2] | 6202.1 [6202.1, 6202.2] | +19.6 (+4%) [+19.6, +19.7] | +20.0 (+0%) [+20.0, +20.1] | 200 |

### longhaul (200 ms RTT, 100 Mbit/s down, 100 Mbit/s up), 1KB response, strict (amplification factor 3, initial window 10 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 201.3 | 401.9 [402.0, 402.0] | 401.9 [402.0, 402.0] |  |  | 1000 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 201.5 | 402.1 [402.2, 402.3] | 402.2 [402.2, 402.3] | +0.2 (+0%) [+0.2, +0.2] | +0.2 (+0%) [+0.2, +0.2] | 1000 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 403.1 | 603.6 [603.8, 604.1] | 603.6 [603.8, 604.1] | +201.7 (+50%) [+201.7, +201.7] | +201.7 (+50%) [+201.7, +201.7] | 1000 |
| L3-classical | P-384 | ecdsa-p384 | 1816 | 205.4 | 406.1 [406.2, 406.3] | 406.1 [406.2, 406.3] |  |  | 1000 |
| L3-pq | X25519MLKEM768 | mldsa65 | 18398 | 603.2 | 803.7 [804.0, 804.4] | 803.7 [804.1, 804.4] | +397.6 (+98%) [+397.6, +397.7] | +397.6 (+98%) [+397.6, +397.7] | 1000 |
| L5-classical | P-521 | ecdsa-p521 | 1963 | 212.5 | 413.1 [413.2, 413.4] | 413.1 [413.2, 413.4] |  |  | 1000 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 604.4 | 804.9 [805.2, 805.6] | 804.9 [805.2, 805.6] | +391.8 (+95%) [+391.7, +391.8] | +391.8 (+95%) [+391.7, +391.8] | 1000 |
| L3-pq-kex | X25519MLKEM768 | ecdsa-p384 | 1816 | 203.7 | 404.3 [404.3, 404.4] | 404.3 [404.3, 404.4] | -1.8 (-0%) [-1.8, -1.8] | -1.8 (-0%) [-1.8, -1.8] | 1000 |
| L5-pq-kex | MLKEM1024 | ecdsa-p521 | 1963 | 207.2 | 407.8 [407.9, 408.0] | 407.8 [407.9, 408.0] | -5.3 (-1%) [-5.3, -5.3] | -5.3 (-1%) [-5.3, -5.3] | 1000 |

### longhaul (200 ms RTT, 100 Mbit/s down, 100 Mbit/s up), 1KB response, lax (amplification factor 20, initial window 30 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 201.2 | 401.9 [402.0, 402.0] | 401.9 [402.0, 402.0] |  |  | 1000 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 201.5 | 402.1 [402.2, 402.3] | 402.2 [402.2, 402.3] | +0.2 (+0%) [+0.2, +0.2] | +0.2 (+0%) [+0.2, +0.2] | 1000 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 203.3 | 403.7 [403.9, 404.2] | 403.7 [404.0, 404.2] | +1.8 (+0%) [+1.8, +1.9] | +1.8 (+0%) [+1.8, +1.9] | 1000 |
| L3-classical | P-384 | ecdsa-p384 | 1816 | 205.4 | 406.1 [406.2, 406.3] | 406.1 [406.2, 406.3] |  |  | 1000 |
| L3-pq | X25519MLKEM768 | mldsa65 | 18398 | 204.2 | 404.7 [405.0, 405.3] | 404.7 [405.0, 405.3] | -1.4 (-0%) [-1.4, -1.4] | -1.4 (-0%) [-1.4, -1.4] | 1000 |
| L5-classical | P-521 | ecdsa-p521 | 1963 | 212.5 | 413.1 [413.2, 413.4] | 413.1 [413.2, 413.4] |  |  | 1000 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 205.4 | 405.9 [406.2, 406.5] | 405.9 [406.2, 406.5] | -7.2 (-2%) [-7.3, -7.2] | -7.2 (-2%) [-7.3, -7.2] | 1000 |
| L3-pq-kex | X25519MLKEM768 | ecdsa-p384 | 1816 | 203.7 | 404.3 [404.3, 404.4] | 404.3 [404.3, 404.4] | -1.8 (-0%) [-1.8, -1.8] | -1.8 (-0%) [-1.8, -1.8] | 1000 |
| L5-pq-kex | MLKEM1024 | ecdsa-p521 | 1963 | 207.2 | 407.8 [407.9, 408.0] | 407.8 [407.9, 408.0] | -5.3 (-1%) [-5.3, -5.3] | -5.3 (-1%) [-5.3, -5.3] | 1000 |

### longhaul (200 ms RTT, 100 Mbit/s down, 100 Mbit/s up), 1KB response, padded (amplification factor 6, initial window 30 packets, client first flight padded per suite)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 201.2 | 401.9 [402.0, 402.0] | 401.9 [402.0, 402.0] |  |  | 1000 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 201.5 | 402.1 [402.2, 402.2] | 402.1 [402.2, 402.2] | +0.2 (+0%) [+0.2, +0.2] | +0.2 (+0%) [+0.2, +0.2] | 1000 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 203.3 | 403.8 [403.9, 404.2] | 403.8 [403.9, 404.2] | +1.8 (+0%) [+1.8, +1.9] | +1.8 (+0%) [+1.8, +1.9] | 1000 |
| L3-classical | P-384 | ecdsa-p384 | 1816 | 205.4 | 406.1 [406.2, 406.3] | 406.1 [406.2, 406.3] |  |  | 1000 |
| L3-pq | X25519MLKEM768 | mldsa65 | 18398 | 204.2 | 404.7 [404.9, 405.2] | 404.7 [404.9, 405.2] | -1.4 (-0%) [-1.5, -1.4] | -1.4 (-0%) [-1.5, -1.4] | 1000 |
| L5-classical | P-521 | ecdsa-p521 | 1963 | 212.5 | 413.1 [413.2, 413.5] | 413.1 [413.2, 413.5] |  |  | 1000 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 205.5 | 405.9 [406.2, 406.5] | 405.9 [406.2, 406.5] | -7.2 (-2%) [-7.2, -7.2] | -7.2 (-2%) [-7.2, -7.2] | 1000 |
| L3-pq-kex | X25519MLKEM768 | ecdsa-p384 | 1816 | 203.6 | 404.3 [404.3, 404.4] | 404.3 [404.3, 404.4] | -1.8 (-0%) [-1.8, -1.8] | -1.8 (-0%) [-1.8, -1.8] | 1000 |
| L5-pq-kex | MLKEM1024 | ecdsa-p521 | 1963 | 207.2 | 407.8 [407.9, 408.0] | 407.8 [407.9, 408.0] | -5.3 (-1%) [-5.3, -5.3] | -5.3 (-1%) [-5.3, -5.3] | 1000 |

### longhaul (200 ms RTT, 100 Mbit/s down, 100 Mbit/s up), 1KB response, token (address validated by a token (emulated: amplification factor 1000), initial window 10 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 201.3 | 401.9 [402.0, 402.0] | 401.9 [402.0, 402.0] |  |  | 1000 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 201.5 | 402.1 [402.2, 402.2] | 402.1 [402.2, 402.2] | +0.2 (+0%) [+0.2, +0.2] | +0.2 (+0%) [+0.2, +0.2] | 1000 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 402.7 | 603.2 [603.4, 603.6] | 603.2 [603.4, 603.6] | +201.3 (+50%) [+201.3, +201.3] | +201.3 (+50%) [+201.3, +201.3] | 1000 |
| L3-classical | P-384 | ecdsa-p384 | 1816 | 205.4 | 406.1 [406.2, 406.3] | 406.1 [406.2, 406.3] |  |  | 1000 |
| L3-pq | X25519MLKEM768 | mldsa65 | 18398 | 403.6 | 604.1 [604.3, 604.7] | 604.1 [604.3, 604.7] | +198.0 (+49%) [+197.9, +198.0] | +198.0 (+49%) [+197.9, +198.0] | 1000 |
| L5-classical | P-521 | ecdsa-p521 | 1963 | 212.5 | 413.1 [413.2, 413.4] | 413.1 [413.2, 413.4] |  |  | 1000 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 404.8 | 605.3 [605.6, 606.0] | 605.3 [605.6, 606.0] | +192.2 (+47%) [+192.2, +192.2] | +192.2 (+47%) [+192.2, +192.2] | 1000 |
| L3-pq-kex | X25519MLKEM768 | ecdsa-p384 | 1816 | 203.7 | 404.3 [404.3, 404.4] | 404.3 [404.3, 404.4] | -1.8 (-0%) [-1.8, -1.8] | -1.8 (-0%) [-1.8, -1.8] | 1000 |
| L5-pq-kex | MLKEM1024 | ecdsa-p521 | 1963 | 207.2 | 407.8 [407.9, 408.0] | 407.8 [407.9, 408.1] | -5.3 (-1%) [-5.3, -5.3] | -5.3 (-1%) [-5.3, -5.3] | 1000 |

### longhaul (200 ms RTT, 100 Mbit/s down, 100 Mbit/s up), 1KB response, retry (address validated by a Retry, initial window 30 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 401.6 | 602.3 [602.3, 602.4] | 602.3 [602.3, 602.4] |  |  | 1000 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 402.0 | 602.6 [602.6, 602.7] | 602.6 [602.6, 602.7] | +0.3 (+0%) [+0.3, +0.3] | +0.3 (+0%) [+0.3, +0.3] | 1000 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 403.7 | 604.2 [604.4, 604.6] | 604.2 [604.4, 604.6] | +1.9 (+0%) [+1.9, +1.9] | +1.9 (+0%) [+1.9, +1.9] | 1000 |
| L3-classical | P-384 | ecdsa-p384 | 1816 | 406.3 | 607.0 [607.1, 607.2] | 607.0 [607.1, 607.2] |  |  | 1000 |
| L3-pq | X25519MLKEM768 | mldsa65 | 18398 | 404.6 | 605.1 [605.4, 605.8] | 605.1 [605.4, 605.8] | -1.9 (-0%) [-1.9, -1.8] | -1.9 (-0%) [-1.9, -1.8] | 1000 |
| L5-classical | P-521 | ecdsa-p521 | 1963 | 414.2 | 614.9 [615.0, 615.2] | 614.9 [615.0, 615.2] |  |  | 1000 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 405.9 | 606.3 [606.6, 607.0] | 606.3 [606.6, 607.0] | -8.5 (-1%) [-8.6, -8.5] | -8.5 (-1%) [-8.6, -8.5] | 1000 |
| L3-pq-kex | X25519MLKEM768 | ecdsa-p384 | 1816 | 404.1 | 604.7 [604.8, 604.9] | 604.7 [604.8, 604.9] | -2.3 (-0%) [-2.3, -2.3] | -2.3 (-0%) [-2.3, -2.3] | 1000 |
| L5-pq-kex | MLKEM1024 | ecdsa-p521 | 1963 | 407.7 | 608.2 [608.3, 608.5] | 608.2 [608.3, 608.5] | -6.6 (-1%) [-6.7, -6.6] | -6.6 (-1%) [-6.7, -6.6] | 1000 |

### longhaul (200 ms RTT, 100 Mbit/s down, 100 Mbit/s up), 8KB response, strict (amplification factor 3, initial window 10 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 201.3 | 401.9 [402.0, 402.0] | 402.5 [402.5, 402.6] |  |  | 1000 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 201.5 | 402.2 [402.2, 402.3] | 402.7 [402.8, 402.8] | +0.2 (+0%) [+0.2, +0.2] | +0.2 (+0%) [+0.2, +0.2] | 1000 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 403.1 | 603.6 [603.9, 604.1] | 604.2 [604.4, 604.6] | +201.7 (+50%) [+201.7, +201.7] | +201.7 (+50%) [+201.7, +201.7] | 1000 |
| L3-classical | P-384 | ecdsa-p384 | 1816 | 205.4 | 406.1 [406.2, 406.3] | 406.7 [406.7, 406.8] |  |  | 1000 |
| L3-pq | X25519MLKEM768 | mldsa65 | 18398 | 603.2 | 803.8 [804.1, 804.4] | 804.3 [804.6, 805.0] | +397.7 (+98%) [+397.6, +397.7] | +397.6 (+98%) [+397.6, +397.7] | 1000 |
| L5-classical | P-521 | ecdsa-p521 | 1963 | 212.5 | 413.1 [413.2, 413.4] | 413.7 [413.8, 414.0] |  |  | 1000 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 604.4 | 804.9 [805.2, 805.6] | 805.5 [805.8, 806.2] | +391.8 (+95%) [+391.7, +391.8] | +391.8 (+95%) [+391.7, +391.8] | 1000 |
| L3-pq-kex | X25519MLKEM768 | ecdsa-p384 | 1816 | 203.7 | 404.3 [404.3, 404.4] | 404.9 [404.9, 405.0] | -1.8 (-0%) [-1.8, -1.8] | -1.8 (-0%) [-1.8, -1.8] | 1000 |
| L5-pq-kex | MLKEM1024 | ecdsa-p521 | 1963 | 207.2 | 407.8 [407.9, 408.0] | 408.4 [408.5, 408.6] | -5.3 (-1%) [-5.3, -5.3] | -5.3 (-1%) [-5.3, -5.3] | 1000 |

### longhaul (200 ms RTT, 100 Mbit/s down, 100 Mbit/s up), 8KB response, lax (amplification factor 20, initial window 30 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 201.2 | 401.9 [402.0, 402.0] | 402.5 [402.5, 402.6] |  |  | 1000 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 201.5 | 402.2 [402.2, 402.3] | 402.7 [402.8, 402.8] | +0.2 (+0%) [+0.2, +0.3] | +0.2 (+0%) [+0.2, +0.2] | 1000 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 203.3 | 403.8 [403.9, 404.2] | 404.3 [404.5, 404.7] | +1.9 (+0%) [+1.8, +1.9] | +1.8 (+0%) [+1.8, +1.9] | 1000 |
| L3-classical | P-384 | ecdsa-p384 | 1816 | 205.4 | 406.1 [406.2, 406.3] | 406.7 [406.7, 406.8] |  |  | 1000 |
| L3-pq | X25519MLKEM768 | mldsa65 | 18398 | 204.2 | 404.7 [404.9, 405.3] | 405.2 [405.5, 405.9] | -1.4 (-0%) [-1.5, -1.4] | -1.4 (-0%) [-1.5, -1.4] | 1000 |
| L5-classical | P-521 | ecdsa-p521 | 1963 | 212.5 | 413.1 [413.2, 413.4] | 413.7 [413.8, 414.0] |  |  | 1000 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 205.4 | 405.9 [406.2, 406.6] | 406.5 [406.8, 407.1] | -7.2 (-2%) [-7.3, -7.2] | -7.2 (-2%) [-7.3, -7.2] | 1000 |
| L3-pq-kex | X25519MLKEM768 | ecdsa-p384 | 1816 | 203.7 | 404.3 [404.3, 404.4] | 404.9 [404.9, 405.0] | -1.8 (-0%) [-1.8, -1.8] | -1.8 (-0%) [-1.8, -1.8] | 1000 |
| L5-pq-kex | MLKEM1024 | ecdsa-p521 | 1963 | 207.2 | 407.8 [407.9, 408.0] | 408.4 [408.5, 408.6] | -5.3 (-1%) [-5.3, -5.3] | -5.3 (-1%) [-5.3, -5.3] | 1000 |

### longhaul (200 ms RTT, 100 Mbit/s down, 100 Mbit/s up), 8KB response, padded (amplification factor 6, initial window 30 packets, client first flight padded per suite)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 201.3 | 401.9 [402.0, 402.0] | 402.5 [402.5, 402.6] |  |  | 1000 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 201.5 | 402.2 [402.2, 402.3] | 402.7 [402.8, 402.8] | +0.2 (+0%) [+0.2, +0.2] | +0.2 (+0%) [+0.2, +0.2] | 1000 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 203.3 | 403.8 [403.9, 404.2] | 404.3 [404.5, 404.7] | +1.8 (+0%) [+1.8, +1.9] | +1.8 (+0%) [+1.8, +1.9] | 1000 |
| L3-classical | P-384 | ecdsa-p384 | 1816 | 205.4 | 406.1 [406.2, 406.3] | 406.7 [406.7, 406.9] |  |  | 1000 |
| L3-pq | X25519MLKEM768 | mldsa65 | 18398 | 204.2 | 404.7 [404.9, 405.3] | 405.2 [405.5, 405.9] | -1.4 (-0%) [-1.4, -1.4] | -1.4 (-0%) [-1.4, -1.4] | 1000 |
| L5-classical | P-521 | ecdsa-p521 | 1963 | 212.5 | 413.1 [413.2, 413.5] | 413.7 [413.8, 414.0] |  |  | 1000 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 205.5 | 406.0 [406.2, 406.6] | 406.5 [406.8, 407.2] | -7.2 (-2%) [-7.2, -7.1] | -7.2 (-2%) [-7.2, -7.1] | 1000 |
| L3-pq-kex | X25519MLKEM768 | ecdsa-p384 | 1816 | 203.7 | 404.3 [404.3, 404.4] | 404.9 [404.9, 405.0] | -1.8 (-0%) [-1.8, -1.8] | -1.8 (-0%) [-1.8, -1.8] | 1000 |
| L5-pq-kex | MLKEM1024 | ecdsa-p521 | 1963 | 207.2 | 407.8 [407.9, 408.0] | 408.4 [408.5, 408.6] | -5.3 (-1%) [-5.3, -5.3] | -5.3 (-1%) [-5.3, -5.3] | 1000 |

### longhaul (200 ms RTT, 100 Mbit/s down, 100 Mbit/s up), 8KB response, token (address validated by a token (emulated: amplification factor 1000), initial window 10 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 201.3 | 401.9 [402.0, 402.0] | 402.5 [402.5, 402.6] |  |  | 1000 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 201.5 | 402.2 [402.2, 402.2] | 402.7 [402.8, 402.8] | +0.2 (+0%) [+0.2, +0.2] | +0.2 (+0%) [+0.2, +0.2] | 1000 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 402.7 | 603.2 [603.4, 603.7] | 603.8 [604.0, 604.3] | +201.3 (+50%) [+201.3, +201.3] | +201.3 (+50%) [+201.3, +201.3] | 1000 |
| L3-classical | P-384 | ecdsa-p384 | 1816 | 205.4 | 406.1 [406.2, 406.3] | 406.7 [406.7, 406.8] |  |  | 1000 |
| L3-pq | X25519MLKEM768 | mldsa65 | 18398 | 403.6 | 604.1 [604.4, 604.8] | 604.7 [604.9, 605.3] | +198.0 (+49%) [+198.0, +198.0] | +198.0 (+49%) [+198.0, +198.0] | 1000 |
| L5-classical | P-521 | ecdsa-p521 | 1963 | 212.5 | 413.1 [413.2, 413.4] | 413.7 [413.8, 414.0] |  |  | 1000 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 404.8 | 605.3 [605.6, 606.0] | 605.9 [606.2, 606.6] | +192.2 (+47%) [+192.2, +192.2] | +192.2 (+46%) [+192.2, +192.2] | 1000 |
| L3-pq-kex | X25519MLKEM768 | ecdsa-p384 | 1816 | 203.7 | 404.3 [404.3, 404.4] | 404.9 [404.9, 405.0] | -1.8 (-0%) [-1.8, -1.8] | -1.8 (-0%) [-1.8, -1.8] | 1000 |
| L5-pq-kex | MLKEM1024 | ecdsa-p521 | 1963 | 207.2 | 407.8 [407.9, 408.0] | 408.4 [408.5, 408.6] | -5.3 (-1%) [-5.3, -5.3] | -5.3 (-1%) [-5.3, -5.3] | 1000 |

### longhaul (200 ms RTT, 100 Mbit/s down, 100 Mbit/s up), 8KB response, retry (address validated by a Retry, initial window 30 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 401.6 | 602.3 [602.3, 602.4] | 602.8 [602.9, 603.0] |  |  | 1000 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 402.0 | 602.6 [602.6, 602.7] | 603.2 [603.2, 603.3] | +0.3 (+0%) [+0.3, +0.3] | +0.3 (+0%) [+0.3, +0.3] | 1000 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 403.7 | 604.2 [604.4, 604.6] | 604.8 [604.9, 605.2] | +1.9 (+0%) [+1.9, +1.9] | +1.9 (+0%) [+1.9, +1.9] | 1000 |
| L3-classical | P-384 | ecdsa-p384 | 1816 | 406.3 | 607.0 [607.0, 607.2] | 607.6 [607.6, 607.7] |  |  | 1000 |
| L3-pq | X25519MLKEM768 | mldsa65 | 18398 | 404.6 | 605.1 [605.3, 605.7] | 605.6 [605.9, 606.2] | -1.9 (-0%) [-1.9, -1.9] | -1.9 (-0%) [-1.9, -1.9] | 1000 |
| L5-classical | P-521 | ecdsa-p521 | 1963 | 414.2 | 614.9 [615.0, 615.2] | 615.5 [615.6, 615.8] |  |  | 1000 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 405.9 | 606.4 [606.6, 607.0] | 606.9 [607.2, 607.6] | -8.5 (-1%) [-8.5, -8.5] | -8.5 (-1%) [-8.5, -8.5] | 1000 |
| L3-pq-kex | X25519MLKEM768 | ecdsa-p384 | 1816 | 404.1 | 604.7 [604.8, 604.9] | 605.3 [605.3, 605.4] | -2.3 (-0%) [-2.3, -2.3] | -2.3 (-0%) [-2.3, -2.3] | 1000 |
| L5-pq-kex | MLKEM1024 | ecdsa-p521 | 1963 | 407.7 | 608.2 [608.3, 608.5] | 608.8 [608.9, 609.0] | -6.7 (-1%) [-6.7, -6.6] | -6.6 (-1%) [-6.7, -6.6] | 1000 |

### longhaul (200 ms RTT, 100 Mbit/s down, 100 Mbit/s up), 35KB response, strict (amplification factor 3, initial window 10 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 201.3 | 401.9 [402.0, 402.0] | 604.0 [604.1, 604.2] |  |  | 1000 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 201.5 | 402.2 [402.2, 402.3] | 604.3 [604.3, 604.4] | +0.2 (+0%) [+0.2, +0.2] | +0.2 (+0%) [+0.2, +0.2] | 1000 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 403.1 | 603.6 [603.8, 604.1] | 805.7 [806.0, 806.2] | +201.7 (+50%) [+201.7, +201.7] | +201.7 (+33%) [+201.7, +201.7] | 1000 |
| L3-classical | P-384 | ecdsa-p384 | 1816 | 205.4 | 406.1 [406.2, 406.3] | 608.2 [608.3, 608.4] |  |  | 1000 |
| L3-pq | X25519MLKEM768 | mldsa65 | 18398 | 603.2 | 803.7 [804.0, 804.4] | 1005.6 [1005.9, 1006.2] | +397.6 (+98%) [+397.6, +397.7] | +397.4 (+65%) [+397.3, +397.4] | 1000 |
| L5-classical | P-521 | ecdsa-p521 | 1963 | 212.5 | 413.2 [413.3, 413.5] | 615.3 [615.4, 615.6] |  |  | 1000 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 604.4 | 804.9 [805.2, 805.6] | 1006.3 [1006.6, 1007.0] | +391.8 (+95%) [+391.7, +391.8] | +391.0 (+64%) [+391.0, +391.1] | 1000 |
| L3-pq-kex | X25519MLKEM768 | ecdsa-p384 | 1816 | 203.7 | 404.3 [404.4, 404.4] | 606.4 [606.5, 606.6] | -1.8 (-0%) [-1.8, -1.8] | -1.8 (-0%) [-1.8, -1.8] | 1000 |
| L5-pq-kex | MLKEM1024 | ecdsa-p521 | 1963 | 207.2 | 407.8 [407.9, 408.0] | 609.9 [610.0, 610.1] | -5.3 (-1%) [-5.3, -5.3] | -5.3 (-1%) [-5.3, -5.3] | 1000 |

### longhaul (200 ms RTT, 100 Mbit/s down, 100 Mbit/s up), 35KB response, lax (amplification factor 20, initial window 30 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 201.2 | 401.9 [402.0, 402.0] | 404.8 [404.9, 404.9] |  |  | 1000 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 201.5 | 402.2 [402.2, 402.3] | 405.1 [405.1, 405.1] | +0.2 (+0%) [+0.2, +0.2] | +0.2 (+0%) [+0.2, +0.2] | 1000 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 203.3 | 403.8 [403.9, 404.2] | 406.7 [406.8, 407.1] | +1.9 (+0%) [+1.8, +1.9] | +1.8 (+0%) [+1.8, +1.9] | 1000 |
| L3-classical | P-384 | ecdsa-p384 | 1816 | 205.4 | 406.1 [406.2, 406.3] | 409.0 [409.1, 409.2] |  |  | 1000 |
| L3-pq | X25519MLKEM768 | mldsa65 | 18398 | 204.2 | 404.7 [404.9, 405.3] | 407.5 [407.8, 408.1] | -1.4 (-0%) [-1.5, -1.4] | -1.4 (-0%) [-1.5, -1.4] | 1000 |
| L5-classical | P-521 | ecdsa-p521 | 1963 | 212.5 | 413.2 [413.2, 413.4] | 416.0 [416.1, 416.3] |  |  | 1000 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 205.4 | 405.9 [406.2, 406.6] | 408.8 [409.1, 409.4] | -7.2 (-2%) [-7.3, -7.2] | -7.2 (-2%) [-7.3, -7.2] | 1000 |
| L3-pq-kex | X25519MLKEM768 | ecdsa-p384 | 1816 | 203.7 | 404.3 [404.3, 404.4] | 407.2 [407.2, 407.3] | -1.8 (-0%) [-1.8, -1.8] | -1.8 (-0%) [-1.8, -1.8] | 1000 |
| L5-pq-kex | MLKEM1024 | ecdsa-p521 | 1963 | 207.2 | 407.8 [407.9, 408.1] | 410.7 [410.8, 410.9] | -5.3 (-1%) [-5.3, -5.3] | -5.3 (-1%) [-5.3, -5.3] | 1000 |

### longhaul (200 ms RTT, 100 Mbit/s down, 100 Mbit/s up), 35KB response, padded (amplification factor 6, initial window 30 packets, client first flight padded per suite)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 201.3 | 401.9 [402.0, 402.0] | 404.8 [404.9, 404.9] |  |  | 1000 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 201.5 | 402.2 [402.2, 402.3] | 405.0 [405.1, 405.1] | +0.2 (+0%) [+0.2, +0.2] | +0.2 (+0%) [+0.2, +0.2] | 1000 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 203.3 | 403.8 [403.9, 404.2] | 406.6 [406.8, 407.0] | +1.8 (+0%) [+1.8, +1.9] | +1.8 (+0%) [+1.8, +1.8] | 1000 |
| L3-classical | P-384 | ecdsa-p384 | 1816 | 205.4 | 406.1 [406.2, 406.3] | 409.0 [409.1, 409.2] |  |  | 1000 |
| L3-pq | X25519MLKEM768 | mldsa65 | 18398 | 204.2 | 404.7 [405.0, 405.4] | 407.6 [407.8, 408.2] | -1.4 (-0%) [-1.4, -1.4] | -1.4 (-0%) [-1.5, -1.4] | 1000 |
| L5-classical | P-521 | ecdsa-p521 | 1963 | 212.5 | 413.2 [413.3, 413.5] | 416.0 [416.1, 416.3] |  |  | 1000 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 205.4 | 406.0 [406.2, 406.6] | 408.8 [409.1, 409.5] | -7.2 (-2%) [-7.2, -7.2] | -7.2 (-2%) [-7.2, -7.2] | 1000 |
| L3-pq-kex | X25519MLKEM768 | ecdsa-p384 | 1816 | 203.6 | 404.3 [404.3, 404.4] | 407.2 [407.2, 407.3] | -1.8 (-0%) [-1.8, -1.8] | -1.8 (-0%) [-1.8, -1.8] | 1000 |
| L5-pq-kex | MLKEM1024 | ecdsa-p521 | 1963 | 207.2 | 407.8 [407.9, 408.0] | 410.7 [410.8, 410.9] | -5.3 (-1%) [-5.3, -5.3] | -5.3 (-1%) [-5.3, -5.3] | 1000 |

### longhaul (200 ms RTT, 100 Mbit/s down, 100 Mbit/s up), 35KB response, token (address validated by a token (emulated: amplification factor 1000), initial window 10 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 201.3 | 401.9 [402.0, 402.0] | 604.0 [604.1, 604.2] |  |  | 1000 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 201.5 | 402.2 [402.2, 402.3] | 604.3 [604.3, 604.4] | +0.2 (+0%) [+0.2, +0.2] | +0.2 (+0%) [+0.2, +0.2] | 1000 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 402.7 | 603.2 [603.4, 603.7] | 804.9 [805.1, 805.3] | +201.3 (+50%) [+201.3, +201.3] | +200.9 (+33%) [+200.9, +200.9] | 1000 |
| L3-classical | P-384 | ecdsa-p384 | 1816 | 205.4 | 406.1 [406.2, 406.3] | 608.2 [608.3, 608.4] |  |  | 1000 |
| L3-pq | X25519MLKEM768 | mldsa65 | 18398 | 403.6 | 604.1 [604.4, 604.8] | 805.8 [806.0, 806.4] | +198.0 (+49%) [+198.0, +198.0] | +197.5 (+32%) [+197.5, +197.6] | 1000 |
| L5-classical | P-521 | ecdsa-p521 | 1963 | 212.5 | 413.2 [413.2, 413.5] | 615.3 [615.4, 615.6] |  |  | 1000 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 404.9 | 605.4 [605.6, 606.0] | 806.5 [806.8, 807.2] | +192.2 (+47%) [+192.2, +192.2] | +191.3 (+31%) [+191.3, +191.3] | 1000 |
| L3-pq-kex | X25519MLKEM768 | ecdsa-p384 | 1816 | 203.7 | 404.3 [404.3, 404.4] | 606.4 [606.5, 606.6] | -1.8 (-0%) [-1.8, -1.8] | -1.8 (-0%) [-1.8, -1.8] | 1000 |
| L5-pq-kex | MLKEM1024 | ecdsa-p521 | 1963 | 207.2 | 407.8 [407.9, 408.0] | 609.9 [610.0, 610.2] | -5.3 (-1%) [-5.3, -5.3] | -5.3 (-1%) [-5.3, -5.3] | 1000 |

### longhaul (200 ms RTT, 100 Mbit/s down, 100 Mbit/s up), 35KB response, retry (address validated by a Retry, initial window 30 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 401.6 | 602.3 [602.3, 602.4] | 605.2 [605.2, 605.3] |  |  | 1000 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 402.0 | 602.6 [602.7, 602.7] | 605.5 [605.5, 605.6] | +0.3 (+0%) [+0.3, +0.3] | +0.3 (+0%) [+0.3, +0.3] | 1000 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 403.7 | 604.2 [604.4, 604.6] | 607.1 [607.2, 607.5] | +1.9 (+0%) [+1.9, +1.9] | +1.9 (+0%) [+1.9, +1.9] | 1000 |
| L3-classical | P-384 | ecdsa-p384 | 1816 | 406.3 | 607.0 [607.1, 607.2] | 609.9 [610.0, 610.1] |  |  | 1000 |
| L3-pq | X25519MLKEM768 | mldsa65 | 18398 | 404.6 | 605.1 [605.4, 605.7] | 608.0 [608.3, 608.6] | -1.9 (-0%) [-1.9, -1.8] | -1.9 (-0%) [-1.9, -1.8] | 1000 |
| L5-classical | P-521 | ecdsa-p521 | 1963 | 414.2 | 614.9 [615.0, 615.2] | 617.8 [617.9, 618.1] |  |  | 1000 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 405.9 | 606.4 [606.7, 607.1] | 609.3 [609.6, 609.9] | -8.5 (-1%) [-8.5, -8.5] | -8.5 (-1%) [-8.5, -8.5] | 1000 |
| L3-pq-kex | X25519MLKEM768 | ecdsa-p384 | 1816 | 404.1 | 604.7 [604.8, 604.9] | 607.6 [607.7, 607.8] | -2.3 (-0%) [-2.3, -2.3] | -2.3 (-0%) [-2.3, -2.3] | 1000 |
| L5-pq-kex | MLKEM1024 | ecdsa-p521 | 1963 | 407.7 | 608.2 [608.3, 608.5] | 611.1 [611.2, 611.4] | -6.6 (-1%) [-6.7, -6.6] | -6.7 (-1%) [-6.7, -6.6] | 1000 |

### longhaul (200 ms RTT, 100 Mbit/s down, 100 Mbit/s up), 100KB response, strict (amplification factor 3, initial window 10 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 201.3 | 402.0 [402.0, 402.1] | 1003.6 [1003.7, 1003.8] |  |  | 200 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 201.5 | 402.2 [402.2, 402.3] | 1003.8 [1003.9, 1004.0] | +0.2 (+0%) [+0.2, +0.2] | +0.2 (+0%) [+0.2, +0.3] | 200 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 403.1 | 603.7 [603.8, 604.1] | 1205.3 [1205.4, 1205.8] | +201.7 (+50%) [+201.6, +201.7] | +201.7 (+20%) [+201.6, +201.7] | 200 |
| L3-classical | P-384 | ecdsa-p384 | 1816 | 205.4 | 406.1 [406.2, 406.3] | 1007.7 [1007.9, 1008.1] |  |  | 200 |
| L3-pq | X25519MLKEM768 | mldsa65 | 18398 | 603.2 | 803.8 [804.1, 804.6] | 1208.8 [1209.1, 1209.6] | +397.7 (+98%) [+397.6, +397.7] | +201.1 (+20%) [+201.0, +201.1] | 200 |
| L5-classical | P-521 | ecdsa-p521 | 1963 | 212.5 | 413.1 [413.3, 413.4] | 1014.8 [1014.9, 1015.2] |  |  | 200 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 604.4 | 804.9 [805.2, 805.6] | 1208.6 [1208.9, 1209.3] | +391.8 (+95%) [+391.7, +391.8] | +193.8 (+19%) [+193.7, +193.8] | 200 |
| L3-pq-kex | X25519MLKEM768 | ecdsa-p384 | 1816 | 203.7 | 404.3 [404.4, 404.4] | 1005.9 [1006.0, 1006.2] | -1.8 (-0%) [-1.8, -1.8] | -1.8 (-0%) [-1.8, -1.8] | 200 |
| L5-pq-kex | MLKEM1024 | ecdsa-p521 | 1963 | 207.2 | 407.8 [407.9, 408.0] | 1009.5 [1009.6, 1009.6] | -5.3 (-1%) [-5.4, -5.3] | -5.3 (-1%) [-5.4, -5.3] | 200 |

### longhaul (200 ms RTT, 100 Mbit/s down, 100 Mbit/s up), 100KB response, lax (amplification factor 20, initial window 30 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 201.2 | 402.0 [402.0, 402.1] | 607.4 [607.5, 607.5] |  |  | 200 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 201.5 | 402.2 [402.2, 402.3] | 607.6 [607.7, 607.8] | +0.2 (+0%) [+0.2, +0.2] | +0.2 (+0%) [+0.2, +0.3] | 200 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 203.3 | 403.8 [404.0, 404.2] | 609.3 [609.4, 609.7] | +1.8 (+0%) [+1.8, +1.9] | +1.9 (+0%) [+1.8, +1.9] | 200 |
| L3-classical | P-384 | ecdsa-p384 | 1816 | 205.4 | 406.1 [406.2, 406.3] | 611.6 [611.7, 611.8] |  |  | 200 |
| L3-pq | X25519MLKEM768 | mldsa65 | 18398 | 204.2 | 404.7 [405.0, 405.4] | 610.1 [610.4, 610.8] | -1.4 (-0%) [-1.5, -1.4] | -1.4 (-0%) [-1.5, -1.4] | 200 |
| L5-classical | P-521 | ecdsa-p521 | 1963 | 212.5 | 413.2 [413.4, 413.6] | 618.7 [618.8, 619.0] |  |  | 200 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 205.4 | 405.9 [406.2, 406.6] | 611.3 [611.6, 612.0] | -7.3 (-2%) [-7.3, -7.2] | -7.3 (-1%) [-7.4, -7.3] | 200 |
| L3-pq-kex | X25519MLKEM768 | ecdsa-p384 | 1816 | 203.7 | 404.3 [404.4, 404.5] | 609.8 [609.8, 610.0] | -1.8 (-0%) [-1.8, -1.8] | -1.8 (-0%) [-1.8, -1.8] | 200 |
| L5-pq-kex | MLKEM1024 | ecdsa-p521 | 1963 | 207.2 | 407.8 [407.9, 408.1] | 613.3 [613.4, 613.5] | -5.4 (-1%) [-5.4, -5.3] | -5.4 (-1%) [-5.4, -5.3] | 200 |

### longhaul (200 ms RTT, 100 Mbit/s down, 100 Mbit/s up), 100KB response, padded (amplification factor 6, initial window 30 packets, client first flight padded per suite)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 201.2 | 401.9 [402.0, 402.1] | 607.4 [607.5, 607.5] |  |  | 200 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 201.5 | 402.2 [402.2, 402.3] | 607.6 [607.7, 607.8] | +0.2 (+0%) [+0.2, +0.3] | +0.2 (+0%) [+0.2, +0.3] | 200 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 203.3 | 403.8 [404.0, 404.3] | 609.3 [609.5, 609.8] | +1.9 (+0%) [+1.8, +1.9] | +1.9 (+0%) [+1.8, +1.9] | 200 |
| L3-classical | P-384 | ecdsa-p384 | 1816 | 205.4 | 406.1 [406.2, 406.3] | 611.6 [611.7, 611.8] |  |  | 200 |
| L3-pq | X25519MLKEM768 | mldsa65 | 18398 | 204.2 | 404.7 [405.0, 405.3] | 610.2 [610.5, 610.7] | -1.4 (-0%) [-1.5, -1.3] | -1.4 (-0%) [-1.5, -1.4] | 200 |
| L5-classical | P-521 | ecdsa-p521 | 1963 | 212.5 | 413.2 [413.3, 413.5] | 618.6 [618.8, 619.0] |  |  | 200 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 205.5 | 406.0 [406.4, 406.7] | 611.5 [611.8, 612.1] | -7.2 (-2%) [-7.2, -7.1] | -7.2 (-1%) [-7.2, -7.1] | 200 |
| L3-pq-kex | X25519MLKEM768 | ecdsa-p384 | 1816 | 203.6 | 404.3 [404.4, 404.5] | 609.8 [609.8, 609.9] | -1.8 (-0%) [-1.8, -1.8] | -1.8 (-0%) [-1.8, -1.8] | 200 |
| L5-pq-kex | MLKEM1024 | ecdsa-p521 | 1963 | 207.2 | 407.9 [407.9, 408.1] | 613.3 [613.4, 613.5] | -5.3 (-1%) [-5.3, -5.3] | -5.3 (-1%) [-5.3, -5.3] | 200 |

### longhaul (200 ms RTT, 100 Mbit/s down, 100 Mbit/s up), 100KB response, token (address validated by a token (emulated: amplification factor 1000), initial window 10 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 201.3 | 402.0 [402.0, 402.1] | 1003.6 [1003.7, 1003.8] |  |  | 200 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 201.5 | 402.2 [402.2, 402.3] | 1003.8 [1003.9, 1004.0] | +0.2 (+0%) [+0.2, +0.2] | +0.2 (+0%) [+0.2, +0.3] | 200 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 402.7 | 603.2 [603.5, 603.7] | 1007.8 [1008.0, 1008.3] | +201.3 (+50%) [+201.3, +201.3] | +4.2 (+0%) [+4.2, +4.3] | 200 |
| L3-classical | P-384 | ecdsa-p384 | 1816 | 205.4 | 406.1 [406.2, 406.3] | 1007.8 [1007.9, 1008.1] |  |  | 200 |
| L3-pq | X25519MLKEM768 | mldsa65 | 18398 | 403.6 | 604.1 [604.4, 604.7] | 1008.5 [1008.8, 1009.0] | +198.0 (+49%) [+197.9, +198.0] | +0.8 (+0%) [+0.7, +0.8] | 200 |
| L5-classical | P-521 | ecdsa-p521 | 1963 | 212.5 | 413.2 [413.3, 413.6] | 1014.8 [1015.0, 1015.5] |  |  | 200 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 404.9 | 605.4 [605.6, 606.0] | 1008.4 [1008.7, 1009.1] | +192.2 (+47%) [+192.2, +192.3] | -6.3 (-1%) [-6.4, -6.3] | 200 |
| L3-pq-kex | X25519MLKEM768 | ecdsa-p384 | 1816 | 203.7 | 404.3 [404.4, 404.5] | 1005.9 [1006.1, 1006.2] | -1.8 (-0%) [-1.8, -1.8] | -1.8 (-0%) [-1.8, -1.8] | 200 |
| L5-pq-kex | MLKEM1024 | ecdsa-p521 | 1963 | 207.2 | 407.9 [407.9, 408.0] | 1009.5 [1009.6, 1009.7] | -5.3 (-1%) [-5.3, -5.3] | -5.3 (-1%) [-5.4, -5.3] | 200 |

### longhaul (200 ms RTT, 100 Mbit/s down, 100 Mbit/s up), 100KB response, retry (address validated by a Retry, initial window 30 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 401.6 | 602.3 [602.3, 602.4] | 807.7 [807.8, 807.9] |  |  | 200 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 401.9 | 602.6 [602.7, 602.8] | 808.1 [808.2, 808.3] | +0.3 (+0%) [+0.3, +0.3] | +0.3 (+0%) [+0.3, +0.4] | 200 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 403.7 | 604.2 [604.4, 604.6] | 809.7 [809.8, 810.1] | +1.9 (+0%) [+1.9, +2.0] | +1.9 (+0%) [+1.9, +2.0] | 200 |
| L3-classical | P-384 | ecdsa-p384 | 1816 | 406.3 | 607.0 [607.1, 607.2] | 812.5 [812.6, 812.7] |  |  | 200 |
| L3-pq | X25519MLKEM768 | mldsa65 | 18398 | 404.6 | 605.1 [605.4, 605.7] | 810.6 [810.8, 811.1] | -1.9 (-0%) [-2.0, -1.8] | -1.9 (-0%) [-2.0, -1.8] | 200 |
| L5-classical | P-521 | ecdsa-p521 | 1963 | 414.2 | 614.9 [615.0, 615.2] | 820.4 [820.5, 820.7] |  |  | 200 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 405.9 | 606.4 [606.8, 607.1] | 811.8 [812.2, 812.5] | -8.6 (-1%) [-8.6, -8.5] | -8.6 (-1%) [-8.6, -8.5] | 200 |
| L3-pq-kex | X25519MLKEM768 | ecdsa-p384 | 1816 | 404.1 | 604.7 [604.8, 604.9] | 810.2 [810.3, 810.4] | -2.3 (-0%) [-2.3, -2.3] | -2.3 (-0%) [-2.3, -2.3] | 200 |
| L5-pq-kex | MLKEM1024 | ecdsa-p521 | 1963 | 407.6 | 608.3 [608.3, 608.5] | 813.7 [813.8, 813.9] | -6.7 (-1%) [-6.7, -6.7] | -6.7 (-1%) [-6.7, -6.7] | 200 |

### longhaul (200 ms RTT, 100 Mbit/s down, 100 Mbit/s up), 1MB response, strict (amplification factor 3, initial window 10 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 201.3 | 402.1 [402.1, 402.2] | 1619.4 [1619.5, 1619.7] |  |  | 200 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 201.5 | 402.3 [402.4, 402.4] | 1619.6 [1619.8, 1619.9] | +0.2 (+0%) [+0.2, +0.3] | +0.2 (+0%) [+0.2, +0.3] | 200 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 403.1 | 603.8 [604.0, 604.3] | 1821.1 [1821.3, 1821.7] | +201.7 (+50%) [+201.7, +201.8] | +201.7 (+12%) [+201.7, +201.8] | 200 |
| L3-classical | P-384 | ecdsa-p384 | 1816 | 205.4 | 406.3 [406.4, 406.5] | 1623.6 [1623.7, 1623.9] |  |  | 200 |
| L3-pq | X25519MLKEM768 | mldsa65 | 18398 | 603.2 | 803.9 [804.2, 804.5] | 2006.8 [2007.3, 2007.6] | +397.6 (+98%) [+397.6, +397.7] | +383.3 (+24%) [+383.2, +383.4] | 200 |
| L5-classical | P-521 | ecdsa-p521 | 1963 | 212.5 | 413.3 [413.4, 413.5] | 1630.6 [1630.8, 1631.0] |  |  | 200 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 604.4 | 805.0 [805.3, 805.8] | 1836.8 [1837.1, 1837.6] | +391.7 (+95%) [+391.7, +391.8] | +206.2 (+13%) [+206.1, +206.3] | 200 |
| L3-pq-kex | X25519MLKEM768 | ecdsa-p384 | 1816 | 203.7 | 404.5 [404.5, 404.6] | 1621.8 [1621.9, 1622.1] | -1.8 (-0%) [-1.8, -1.8] | -1.8 (-0%) [-1.8, -1.8] | 200 |
| L5-pq-kex | MLKEM1024 | ecdsa-p521 | 1963 | 207.2 | 408.0 [408.1, 408.2] | 1625.3 [1625.4, 1625.7] | -5.3 (-1%) [-5.4, -5.3] | -5.4 (-0%) [-5.4, -5.3] | 200 |

### longhaul (200 ms RTT, 100 Mbit/s down, 100 Mbit/s up), 1MB response, lax (amplification factor 20, initial window 30 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 201.2 | 402.1 [402.2, 402.3] | 1238.8 [1238.9, 1239.1] |  |  | 200 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 201.5 | 402.3 [402.4, 402.4] | 1239.0 [1239.1, 1239.2] | +0.2 (+0%) [+0.2, +0.2] | +0.2 (+0%) [+0.2, +0.2] | 200 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 203.3 | 404.0 [404.1, 404.4] | 1240.6 [1240.8, 1241.1] | +1.8 (+0%) [+1.8, +1.9] | +1.8 (+0%) [+1.8, +1.9] | 200 |
| L3-classical | P-384 | ecdsa-p384 | 1816 | 205.4 | 406.3 [406.4, 406.5] | 1242.9 [1243.1, 1243.3] |  |  | 200 |
| L3-pq | X25519MLKEM768 | mldsa65 | 18398 | 204.2 | 404.9 [405.2, 405.6] | 1241.6 [1241.9, 1242.3] | -1.4 (-0%) [-1.5, -1.3] | -1.4 (-0%) [-1.4, -1.3] | 200 |
| L5-classical | P-521 | ecdsa-p521 | 1963 | 212.5 | 413.3 [413.4, 413.6] | 1250.0 [1250.2, 1250.4] |  |  | 200 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 205.3 | 406.0 [406.3, 406.6] | 1242.7 [1243.0, 1243.3] | -7.3 (-2%) [-7.3, -7.2] | -7.3 (-1%) [-7.4, -7.2] | 200 |
| L3-pq-kex | X25519MLKEM768 | ecdsa-p384 | 1816 | 203.7 | 404.5 [404.5, 404.6] | 1241.1 [1241.3, 1241.4] | -1.8 (-0%) [-1.8, -1.8] | -1.8 (-0%) [-1.9, -1.8] | 200 |
| L5-pq-kex | MLKEM1024 | ecdsa-p521 | 1963 | 207.2 | 408.0 [408.1, 408.2] | 1244.6 [1244.8, 1245.0] | -5.3 (-1%) [-5.4, -5.3] | -5.4 (-0%) [-5.4, -5.3] | 200 |

### longhaul (200 ms RTT, 100 Mbit/s down, 100 Mbit/s up), 1MB response, padded (amplification factor 6, initial window 30 packets, client first flight padded per suite)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 201.2 | 402.1 [402.1, 402.2] | 1238.7 [1238.8, 1239.0] |  |  | 200 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 201.5 | 402.3 [402.4, 402.4] | 1239.0 [1239.1, 1239.2] | +0.2 (+0%) [+0.2, +0.3] | +0.2 (+0%) [+0.2, +0.3] | 200 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 203.3 | 404.0 [404.1, 404.4] | 1240.6 [1240.9, 1241.1] | +1.9 (+0%) [+1.8, +1.9] | +1.9 (+0%) [+1.8, +1.9] | 200 |
| L3-classical | P-384 | ecdsa-p384 | 1816 | 205.4 | 406.3 [406.3, 406.4] | 1242.9 [1243.1, 1243.3] |  |  | 200 |
| L3-pq | X25519MLKEM768 | mldsa65 | 18398 | 204.2 | 404.8 [405.1, 405.5] | 1241.5 [1241.8, 1242.3] | -1.5 (-0%) [-1.5, -1.4] | -1.4 (-0%) [-1.4, -1.3] | 200 |
| L5-classical | P-521 | ecdsa-p521 | 1963 | 212.5 | 413.3 [413.4, 413.7] | 1250.0 [1250.2, 1250.5] |  |  | 200 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 205.5 | 406.1 [406.4, 406.8] | 1242.8 [1243.1, 1243.6] | -7.2 (-2%) [-7.2, -7.1] | -7.2 (-1%) [-7.2, -7.1] | 200 |
| L3-pq-kex | X25519MLKEM768 | ecdsa-p384 | 1816 | 203.7 | 404.5 [404.5, 404.6] | 1241.1 [1241.2, 1241.4] | -1.8 (-0%) [-1.8, -1.8] | -1.8 (-0%) [-1.9, -1.8] | 200 |
| L5-pq-kex | MLKEM1024 | ecdsa-p521 | 1963 | 207.2 | 408.0 [408.1, 408.3] | 1244.7 [1244.8, 1245.0] | -5.3 (-1%) [-5.3, -5.3] | -5.3 (-0%) [-5.4, -5.3] | 200 |

### longhaul (200 ms RTT, 100 Mbit/s down, 100 Mbit/s up), 1MB response, token (address validated by a token (emulated: amplification factor 1000), initial window 10 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 201.3 | 402.1 [402.2, 402.2] | 1619.4 [1619.5, 1619.6] |  |  | 200 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 201.5 | 402.3 [402.4, 402.4] | 1619.6 [1619.7, 1619.9] | +0.2 (+0%) [+0.2, +0.3] | +0.2 (+0%) [+0.2, +0.2] | 200 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 402.7 | 603.4 [603.5, 603.8] | 1642.7 [1645.5, 1645.7] | +201.3 (+50%) [+201.2, +201.3] | +23.3 (+1%) [+23.1, +25.9] | 200 |
| L3-classical | P-384 | ecdsa-p384 | 1816 | 205.4 | 406.3 [406.3, 406.5] | 1623.5 [1623.7, 1623.8] |  |  | 200 |
| L3-pq | X25519MLKEM768 | mldsa65 | 18398 | 403.5 | 604.2 [604.5, 604.9] | 1643.0 [1643.3, 1643.7] | +197.9 (+49%) [+197.9, +198.0] | +19.4 (+1%) [+19.4, +19.5] | 200 |
| L5-classical | P-521 | ecdsa-p521 | 1963 | 212.5 | 413.3 [413.4, 413.7] | 1630.6 [1630.8, 1631.0] |  |  | 200 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 404.9 | 605.5 [605.9, 606.2] | 1630.4 [1630.8, 1631.2] | +192.2 (+47%) [+192.2, +192.3] | -0.2 (-0%) [-0.3, -0.1] | 200 |
| L3-pq-kex | X25519MLKEM768 | ecdsa-p384 | 1816 | 203.6 | 404.5 [404.5, 404.6] | 1621.7 [1621.9, 1622.1] | -1.8 (-0%) [-1.8, -1.8] | -1.8 (-0%) [-1.9, -1.8] | 200 |
| L5-pq-kex | MLKEM1024 | ecdsa-p521 | 1963 | 207.2 | 408.0 [408.1, 408.2] | 1625.2 [1625.4, 1625.5] | -5.3 (-1%) [-5.4, -5.3] | -5.4 (-0%) [-5.4, -5.3] | 200 |

### longhaul (200 ms RTT, 100 Mbit/s down, 100 Mbit/s up), 1MB response, retry (address validated by a Retry, initial window 30 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 401.6 | 602.4 [602.5, 602.5] | 1439.1 [1439.2, 1439.3] |  |  | 200 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 402.0 | 602.8 [602.8, 602.9] | 1439.4 [1439.5, 1439.7] | +0.4 (+0%) [+0.3, +0.4] | +0.4 (+0%) [+0.3, +0.4] | 200 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 403.7 | 604.4 [604.5, 604.7] | 1441.0 [1441.2, 1441.5] | +2.0 (+0%) [+1.9, +2.0] | +2.0 (+0%) [+2.0, +2.1] | 200 |
| L3-classical | P-384 | ecdsa-p384 | 1816 | 406.3 | 607.2 [607.3, 607.4] | 1443.9 [1444.0, 1444.2] |  |  | 200 |
| L3-pq | X25519MLKEM768 | mldsa65 | 18398 | 404.6 | 605.3 [605.5, 605.9] | 1441.9 [1442.2, 1442.6] | -1.9 (-0%) [-2.0, -1.9] | -1.9 (-0%) [-2.0, -1.9] | 200 |
| L5-classical | P-521 | ecdsa-p521 | 1963 | 414.2 | 615.1 [615.2, 615.4] | 1451.7 [1451.9, 1452.2] |  |  | 200 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 405.9 | 606.5 [606.8, 607.1] | 1443.2 [1443.4, 1443.8] | -8.5 (-1%) [-8.6, -8.5] | -8.5 (-1%) [-8.6, -8.5] | 200 |
| L3-pq-kex | X25519MLKEM768 | ecdsa-p384 | 1816 | 404.1 | 604.9 [604.9, 605.0] | 1441.5 [1441.7, 1441.8] | -2.3 (-0%) [-2.3, -2.3] | -2.3 (-0%) [-2.4, -2.3] | 200 |
| L5-pq-kex | MLKEM1024 | ecdsa-p521 | 1963 | 407.6 | 608.4 [608.4, 608.6] | 1445.0 [1445.2, 1445.5] | -6.7 (-1%) [-6.7, -6.7] | -6.7 (-0%) [-6.8, -6.7] | 200 |

## Experiment "webpki": transport strategies

Everything else the same and interleaved in the same rounds:

- **strict**: amplification factor 3, initial window 10 packets
- **lax**: amplification factor 20, initial window 30 packets
- **padded**: amplification factor 6, initial window 30 packets, client first flight padded per suite to L1-pq 3, L3-pq 4, L5-pq 5 datagrams, the others not
- **token**: address validated by a token (emulated: amplification factor 1000), initial window 10 packets
- **retry**: address validated by a Retry, initial window 30 packets


Handshake: p50 in round trips of the path, per strategy (strict / lax / padded / token / retry). TTFB and TTLB: the strict median in milliseconds, and each other strategy's difference to it with a bootstrap 95% confidence interval.

### lan (0 ms RTT, no bandwidth limit)

| Size | Suite | Handshake (RTTs) | TTFB strict | Δ TTFB lax | Δ TTFB padded | Δ TTFB token | Δ TTFB retry | TTLB strict | Δ TTLB lax | Δ TTLB padded | Δ TTLB token | Δ TTLB retry |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| 1KB | L1-classical | 1.0 ms / 1.0 ms / 1.0 ms / 1.0 ms / 1.1 ms | 1.3 | +0.0 (+0%) [-0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | +0.0 (+0%) [+0.0, +0.0] | +0.1 (+10%) [+0.1, +0.1] | 1.3 | +0.0 (+0%) [-0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | +0.0 (+0%) [+0.0, +0.0] | +0.1 (+10%) [+0.1, +0.1] |
| 1KB | L1-pq-kex | 1.2 ms / 1.2 ms / 1.2 ms / 1.2 ms / 1.4 ms | 1.5 | +0.0 (+0%) [-0.0, +0.0] | +0.0 (+0%) [+0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | +0.2 (+13%) [+0.2, +0.2] | 1.5 | +0.0 (+0%) [-0.0, +0.0] | +0.0 (+0%) [+0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | +0.2 (+13%) [+0.2, +0.2] |
| 1KB | L1-pq | 2.1 ms / 2.0 ms / 2.0 ms / 2.1 ms / 2.2 ms | 2.4 | -0.1 (-3%) [-0.1, -0.1] | -0.1 (-4%) [-0.1, -0.1] | -0.0 (-1%) [-0.1, -0.0] | +0.1 (+5%) [+0.1, +0.1] | 2.4 | -0.1 (-3%) [-0.1, -0.1] | -0.1 (-4%) [-0.1, -0.1] | -0.0 (-1%) [-0.1, -0.0] | +0.1 (+5%) [+0.1, +0.1] |
| 1KB | L3-classical | 5.2 ms / 5.2 ms / 5.2 ms / 5.2 ms / 5.8 ms | 5.5 | +0.0 (+0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | +0.7 (+12%) [+0.6, +0.7] | 5.5 | +0.0 (+0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | +0.7 (+12%) [+0.6, +0.7] |
| 1KB | L3-pq | 2.6 ms / 2.4 ms / 2.5 ms / 2.6 ms / 2.6 ms | 2.9 | -0.1 (-4%) [-0.1, -0.1] | -0.1 (-3%) [-0.1, -0.1] | -0.0 (-1%) [-0.1, +0.0] | +0.1 (+3%) [+0.1, +0.1] | 2.9 | -0.1 (-4%) [-0.1, -0.1] | -0.1 (-3%) [-0.1, -0.1] | -0.0 (-1%) [-0.1, +0.0] | +0.1 (+3%) [+0.1, +0.1] |
| 1KB | L5-classical | 12.2 ms / 12.2 ms / 12.2 ms / 12.2 ms / 13.7 ms | 12.6 | -0.0 (-0%) [-0.0, -0.0] | -0.0 (-0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | +1.5 (+12%) [+1.5, +1.5] | 12.6 | -0.0 (-0%) [-0.0, -0.0] | -0.0 (-0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | +1.5 (+12%) [+1.5, +1.5] |
| 1KB | L5-pq | 3.2 ms / 3.0 ms / 3.0 ms / 3.2 ms / 3.2 ms | 3.5 | -0.1 (-4%) [-0.2, -0.1] | -0.1 (-3%) [-0.1, -0.1] | -0.0 (-1%) [-0.1, +0.0] | +0.1 (+2%) [+0.0, +0.1] | 3.5 | -0.1 (-4%) [-0.2, -0.1] | -0.1 (-3%) [-0.1, -0.1] | -0.0 (-1%) [-0.1, +0.0] | +0.1 (+2%) [+0.0, +0.1] |
| 1KB | L3-pq-kex | 3.3 ms / 3.3 ms / 3.3 ms / 3.3 ms / 3.5 ms | 3.7 | +0.0 (+0%) [-0.0, +0.0] | +0.0 (+0%) [+0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | +0.2 (+5%) [+0.2, +0.2] | 3.7 | +0.0 (+0%) [-0.0, +0.0] | +0.0 (+0%) [+0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | +0.2 (+5%) [+0.2, +0.2] |
| 1KB | L5-pq-kex | 6.9 ms / 6.9 ms / 6.9 ms / 6.9 ms / 7.1 ms | 7.3 | +0.0 (+0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | +0.2 (+3%) [+0.2, +0.2] | 7.3 | +0.0 (+0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | +0.2 (+3%) [+0.2, +0.2] |
| 8KB | L1-classical | 1.0 ms / 1.0 ms / 1.0 ms / 1.0 ms / 1.1 ms | 1.3 | -0.0 (-0%) [-0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | +0.0 (+0%) [+0.0, +0.0] | +0.1 (+10%) [+0.1, +0.1] | 1.4 | +0.0 (+0%) [-0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | +0.0 (+0%) [+0.0, +0.0] | +0.1 (+10%) [+0.1, +0.1] |
| 8KB | L1-pq-kex | 1.2 ms / 1.2 ms / 1.2 ms / 1.2 ms / 1.4 ms | 1.6 | +0.0 (+0%) [+0.0, +0.0] | +0.0 (+0%) [+0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | +0.2 (+13%) [+0.2, +0.2] | 1.6 | +0.0 (+0%) [+0.0, +0.0] | +0.0 (+0%) [+0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | +0.2 (+13%) [+0.2, +0.2] |
| 8KB | L1-pq | 2.1 ms / 2.0 ms / 2.0 ms / 2.1 ms / 2.1 ms | 2.4 | -0.1 (-3%) [-0.1, -0.1] | -0.1 (-3%) [-0.1, -0.0] | -0.0 (-1%) [-0.0, +0.0] | +0.1 (+4%) [+0.1, +0.1] | 2.4 | -0.1 (-3%) [-0.1, -0.1] | -0.1 (-3%) [-0.1, -0.0] | -0.0 (-0%) [-0.0, +0.0] | +0.1 (+4%) [+0.1, +0.1] |
| 8KB | L3-classical | 5.2 ms / 5.2 ms / 5.2 ms / 5.2 ms / 5.8 ms | 5.5 | +0.0 (+0%) [-0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | +0.7 (+12%) [+0.6, +0.7] | 5.5 | +0.0 (+0%) [-0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | +0.7 (+12%) [+0.6, +0.7] |
| 8KB | L3-pq | 2.6 ms / 2.5 ms / 2.5 ms / 2.5 ms / 2.6 ms | 3.0 | -0.1 (-4%) [-0.2, -0.1] | -0.1 (-4%) [-0.1, -0.1] | -0.1 (-3%) [-0.1, -0.0] | +0.1 (+2%) [+0.0, +0.1] | 3.0 | -0.1 (-5%) [-0.2, -0.1] | -0.1 (-4%) [-0.2, -0.1] | -0.1 (-3%) [-0.1, -0.1] | +0.0 (+1%) [+0.0, +0.1] |
| 8KB | L5-classical | 12.2 ms / 12.2 ms / 12.2 ms / 12.2 ms / 13.7 ms | 12.6 | -0.0 (-0%) [-0.0, -0.0] | -0.0 (-0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | +1.5 (+12%) [+1.5, +1.5] | 12.6 | -0.0 (-0%) [-0.0, -0.0] | -0.0 (-0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | +1.5 (+12%) [+1.5, +1.5] |
| 8KB | L5-pq | 3.2 ms / 3.0 ms / 3.0 ms / 3.2 ms / 3.2 ms | 3.5 | -0.1 (-3%) [-0.1, -0.1] | -0.1 (-3%) [-0.1, -0.1] | -0.0 (-1%) [-0.1, -0.0] | +0.1 (+2%) [+0.0, +0.1] | 3.5 | -0.1 (-3%) [-0.1, -0.1] | -0.1 (-3%) [-0.1, -0.1] | -0.0 (-1%) [-0.1, -0.0] | +0.1 (+2%) [+0.0, +0.1] |
| 8KB | L3-pq-kex | 3.3 ms / 3.3 ms / 3.3 ms / 3.3 ms / 3.5 ms | 3.7 | -0.0 (-0%) [-0.0, +0.0] | +0.0 (+0%) [+0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | +0.2 (+5%) [+0.2, +0.2] | 3.7 | -0.0 (-0%) [-0.0, +0.0] | +0.0 (+0%) [+0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | +0.2 (+5%) [+0.2, +0.2] |
| 8KB | L5-pq-kex | 6.9 ms / 6.9 ms / 6.9 ms / 6.9 ms / 7.1 ms | 7.3 | +0.0 (+0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, -0.0] | +0.0 (+0%) [-0.0, +0.0] | +0.2 (+3%) [+0.2, +0.2] | 7.3 | +0.0 (+0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, -0.0] | +0.0 (+0%) [-0.0, +0.0] | +0.2 (+3%) [+0.2, +0.2] |
| 35KB | L1-classical | 1.0 ms / 1.0 ms / 1.0 ms / 1.0 ms / 1.1 ms | 1.4 | -0.0 (-0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | +0.0 (+0%) [+0.0, +0.0] | +0.1 (+10%) [+0.1, +0.1] | 1.6 | -0.1 (-5%) [-0.1, -0.1] | -0.1 (-6%) [-0.1, -0.1] | -0.0 (-0%) [-0.0, -0.0] | +0.0 (+2%) [+0.0, +0.0] |
| 35KB | L1-pq-kex | 1.2 ms / 1.2 ms / 1.2 ms / 1.2 ms / 1.4 ms | 1.6 | +0.0 (+0%) [+0.0, +0.0] | +0.0 (+0%) [+0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | +0.2 (+12%) [+0.2, +0.2] | 1.8 | -0.1 (-5%) [-0.1, -0.1] | -0.1 (-4%) [-0.1, -0.1] | +0.0 (+1%) [+0.0, +0.0] | +0.1 (+6%) [+0.1, +0.1] |
| 35KB | L1-pq | 2.1 ms / 2.0 ms / 2.0 ms / 2.1 ms / 2.2 ms | 2.4 | -0.1 (-3%) [-0.1, -0.1] | -0.1 (-3%) [-0.1, -0.1] | -0.0 (-2%) [-0.1, -0.0] | +0.1 (+4%) [+0.1, +0.1] | 2.7 | -0.2 (-6%) [-0.2, -0.1] | -0.2 (-6%) [-0.2, -0.1] | -0.1 (-2%) [-0.1, -0.0] | +0.0 (+1%) [-0.0, +0.0] |
| 35KB | L3-classical | 5.2 ms / 5.2 ms / 5.2 ms / 5.2 ms / 5.8 ms | 5.5 | -0.0 (-0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | +0.7 (+12%) [+0.6, +0.7] | 5.8 | -0.1 (-2%) [-0.1, -0.1] | -0.1 (-2%) [-0.1, -0.1] | -0.0 (-0%) [-0.0, -0.0] | +0.6 (+10%) [+0.6, +0.6] |
| 35KB | L3-pq | 2.6 ms / 2.4 ms / 2.5 ms / 2.6 ms / 2.6 ms | 2.9 | -0.1 (-4%) [-0.2, -0.1] | -0.1 (-3%) [-0.1, -0.1] | -0.0 (-2%) [-0.1, -0.0] | +0.1 (+3%) [+0.0, +0.1] | 3.2 | -0.2 (-7%) [-0.2, -0.2] | -0.2 (-6%) [-0.2, -0.2] | -0.1 (-2%) [-0.1, -0.0] | +0.0 (+0%) [-0.0, +0.0] |
| 35KB | L5-classical | 12.2 ms / 12.2 ms / 12.2 ms / 12.2 ms / 13.7 ms | 12.6 | -0.0 (-0%) [-0.0, -0.0] | -0.0 (-0%) [-0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | +1.5 (+12%) [+1.5, +1.5] | 12.9 | -0.1 (-1%) [-0.1, -0.1] | -0.1 (-1%) [-0.1, -0.1] | +0.0 (+0%) [+0.0, +0.0] | +1.4 (+11%) [+1.4, +1.4] |
| 35KB | L5-pq | 3.2 ms / 3.0 ms / 3.0 ms / 3.2 ms / 3.2 ms | 3.5 | -0.1 (-4%) [-0.2, -0.1] | -0.1 (-3%) [-0.1, -0.1] | -0.0 (-1%) [-0.1, -0.0] | +0.1 (+2%) [+0.0, +0.1] | 3.8 | -0.2 (-5%) [-0.2, -0.1] | -0.2 (-4%) [-0.2, -0.1] | -0.0 (-0%) [-0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] |
| 35KB | L3-pq-kex | 3.3 ms / 3.3 ms / 3.3 ms / 3.3 ms / 3.5 ms | 3.7 | -0.0 (-0%) [-0.0, -0.0] | -0.0 (-0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | +0.2 (+5%) [+0.2, +0.2] | 4.0 | -0.1 (-2%) [-0.1, -0.1] | -0.1 (-2%) [-0.1, -0.1] | +0.0 (+0%) [+0.0, +0.0] | +0.1 (+3%) [+0.1, +0.1] |
| 35KB | L5-pq-kex | 6.9 ms / 6.9 ms / 6.9 ms / 6.9 ms / 7.1 ms | 7.3 | +0.0 (+0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, -0.0] | +0.0 (+0%) [-0.0, +0.0] | +0.2 (+3%) [+0.2, +0.2] | 7.6 | -0.1 (-1%) [-0.1, -0.1] | -0.1 (-1%) [-0.1, -0.1] | -0.0 (-0%) [-0.0, +0.0] | +0.1 (+1%) [+0.1, +0.1] |
| 100KB | L1-classical | 1.0 ms / 1.0 ms / 1.0 ms / 1.0 ms / 1.1 ms | 1.4 | +0.0 (+0%) [-0.0, +0.0] | +0.0 (+0%) [+0.0, +0.0] | +0.0 (+0%) [+0.0, +0.0] | +0.1 (+9%) [+0.1, +0.1] | 2.3 | -0.1 (-6%) [-0.1, -0.1] | -0.2 (-7%) [-0.2, -0.2] | +0.0 (+0%) [-0.0, +0.0] | -0.0 (-2%) [-0.1, -0.0] |
| 100KB | L1-pq-kex | 1.2 ms / 1.2 ms / 1.2 ms / 1.2 ms / 1.4 ms | 1.6 | +0.0 (+1%) [+0.0, +0.0] | +0.0 (+0%) [+0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | +0.2 (+13%) [+0.2, +0.2] | 2.5 | -0.2 (-7%) [-0.2, -0.2] | -0.1 (-5%) [-0.1, -0.1] | +0.0 (+1%) [+0.0, +0.0] | +0.0 (+2%) [+0.0, +0.1] |
| 100KB | L1-pq | 2.1 ms / 1.9 ms / 2.0 ms / 2.1 ms / 2.2 ms | 2.4 | -0.1 (-3%) [-0.1, -0.0] | -0.0 (-2%) [-0.1, -0.0] | -0.0 (-1%) [-0.1, +0.0] | +0.2 (+6%) [+0.1, +0.2] | 3.3 | -0.2 (-7%) [-0.3, -0.2] | -0.2 (-7%) [-0.3, -0.2] | -0.1 (-3%) [-0.2, -0.1] | -0.0 (-0%) [-0.1, +0.1] |
| 100KB | L3-classical | 5.2 ms / 5.2 ms / 5.2 ms / 5.2 ms / 5.8 ms | 5.6 | +0.0 (+0%) [+0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | +0.7 (+12%) [+0.7, +0.7] | 6.5 | -0.2 (-2%) [-0.2, -0.1] | -0.2 (-3%) [-0.2, -0.2] | -0.0 (-0%) [-0.0, -0.0] | +0.5 (+8%) [+0.5, +0.5] |
| 100KB | L3-pq | 2.6 ms / 2.5 ms / 2.5 ms / 2.6 ms / 2.7 ms | 2.9 | -0.0 (-0%) [-0.1, +0.1] | -0.0 (-1%) [-0.1, +0.1] | -0.0 (-1%) [-0.1, +0.1] | +0.1 (+4%) [+0.0, +0.2] | 3.8 | -0.2 (-4%) [-0.2, -0.1] | -0.1 (-4%) [-0.3, -0.1] | -0.1 (-2%) [-0.1, +0.0] | +0.0 (+0%) [-0.1, +0.1] |
| 100KB | L5-classical | 12.2 ms / 12.2 ms / 12.2 ms / 12.2 ms / 13.7 ms | 12.6 | -0.0 (-0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | +1.5 (+12%) [+1.5, +1.5] | 13.5 | -0.2 (-1%) [-0.2, -0.2] | -0.2 (-1%) [-0.2, -0.2] | +0.0 (+0%) [+0.0, +0.0] | +1.3 (+10%) [+1.3, +1.3] |
| 100KB | L5-pq | 3.2 ms / 3.0 ms / 3.0 ms / 3.2 ms / 3.3 ms | 3.5 | -0.1 (-3%) [-0.1, -0.0] | -0.1 (-2%) [-0.1, +0.0] | -0.0 (-0%) [-0.0, +0.1] | +0.2 (+5%) [+0.1, +0.2] | 4.3 | -0.1 (-3%) [-0.2, -0.1] | -0.2 (-4%) [-0.2, -0.1] | +0.1 (+2%) [+0.0, +0.1] | +0.1 (+3%) [+0.0, +0.2] |
| 100KB | L3-pq-kex | 3.3 ms / 3.3 ms / 3.3 ms / 3.3 ms / 3.5 ms | 3.7 | +0.0 (+0%) [-0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | +0.2 (+6%) [+0.2, +0.2] | 4.6 | -0.1 (-3%) [-0.1, -0.1] | -0.1 (-3%) [-0.1, -0.1] | +0.0 (+0%) [+0.0, +0.0] | +0.1 (+2%) [+0.1, +0.1] |
| 100KB | L5-pq-kex | 6.9 ms / 6.9 ms / 6.9 ms / 6.9 ms / 7.1 ms | 7.3 | +0.0 (+0%) [-0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | +0.2 (+3%) [+0.2, +0.2] | 8.2 | -0.1 (-2%) [-0.1, -0.1] | -0.1 (-2%) [-0.1, -0.1] | +0.0 (+0%) [-0.0, +0.0] | +0.0 (+0%) [+0.0, +0.0] |
| 1MB | L1-classical | 1.0 ms / 1.0 ms / 1.0 ms / 1.0 ms / 1.1 ms | 1.5 | +0.0 (+1%) [+0.0, +0.0] | +0.0 (+1%) [+0.0, +0.0] | +0.0 (+1%) [+0.0, +0.0] | +0.2 (+10%) [+0.1, +0.2] | 10.0 | -0.2 (-2%) [-0.2, -0.2] | -0.5 (-5%) [-0.5, -0.4] | -0.0 (-0%) [-0.1, -0.0] | -0.4 (-4%) [-0.5, -0.4] |
| 1MB | L1-pq-kex | 1.2 ms / 1.2 ms / 1.2 ms / 1.2 ms / 1.4 ms | 1.7 | +0.0 (+1%) [+0.0, +0.0] | +0.0 (+1%) [+0.0, +0.0] | -0.0 (-1%) [-0.0, -0.0] | +0.2 (+12%) [+0.2, +0.2] | 10.2 | -0.5 (-5%) [-0.6, -0.5] | -0.2 (-2%) [-0.2, -0.2] | +0.2 (+2%) [+0.1, +0.2] | -0.1 (-1%) [-0.1, -0.0] |
| 1MB | L1-pq | 2.1 ms / 2.0 ms / 1.9 ms / 2.1 ms / 2.2 ms | 2.6 | -0.0 (-2%) [-0.1, +0.0] | -0.1 (-3%) [-0.1, -0.0] | -0.0 (-0%) [-0.0, +0.0] | +0.1 (+6%) [+0.1, +0.2] | 11.2 | -0.5 (-4%) [-0.5, -0.4] | -0.5 (-4%) [-0.5, -0.4] | -0.1 (-1%) [-0.2, -0.1] | -0.2 (-2%) [-0.2, -0.1] |
| 1MB | L3-classical | 5.2 ms / 5.2 ms / 5.2 ms / 5.2 ms / 5.8 ms | 5.7 | +0.0 (+0%) [-0.0, +0.1] | +0.0 (+0%) [-0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | +0.6 (+11%) [+0.6, +0.7] | 14.3 | -0.4 (-3%) [-0.5, -0.4] | -0.7 (-5%) [-0.7, -0.7] | -0.3 (-2%) [-0.4, -0.3] | +0.2 (+2%) [+0.2, +0.3] |
| 1MB | L3-pq | 2.7 ms / 2.4 ms / 2.5 ms / 2.6 ms / 2.7 ms | 3.1 | -0.2 (-7%) [-0.3, -0.1] | -0.1 (-3%) [-0.2, -0.0] | -0.1 (-2%) [-0.2, +0.0] | +0.1 (+2%) [-0.0, +0.1] | 11.8 | -0.9 (-8%) [-1.0, -0.8] | -0.7 (-6%) [-0.9, -0.6] | -0.2 (-2%) [-0.3, -0.1] | -0.3 (-2%) [-0.4, -0.2] |
| 1MB | L5-classical | 12.2 ms / 12.2 ms / 12.2 ms / 12.2 ms / 13.7 ms | 12.7 | -0.0 (-0%) [-0.0, -0.0] | -0.0 (-0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | +1.5 (+12%) [+1.5, +1.5] | 21.3 | -0.8 (-4%) [-0.8, -0.8] | -0.5 (-2%) [-0.5, -0.4] | +0.2 (+1%) [+0.2, +0.3] | +1.0 (+5%) [+1.0, +1.0] |
| 1MB | L5-pq | 3.2 ms / 3.0 ms / 3.1 ms / 3.2 ms / 3.2 ms | 3.7 | -0.1 (-3%) [-0.2, -0.0] | -0.1 (-3%) [-0.2, -0.0] | -0.1 (-3%) [-0.1, -0.0] | +0.1 (+1%) [-0.0, +0.1] | 11.9 | -0.1 (-1%) [-0.2, -0.0] | -0.4 (-3%) [-0.5, -0.3] | +0.5 (+4%) [+0.4, +0.6] | -0.1 (-1%) [-0.2, -0.0] |
| 1MB | L3-pq-kex | 3.3 ms / 3.3 ms / 3.3 ms / 3.3 ms / 3.5 ms | 3.8 | +0.0 (+0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, -0.0] | +0.0 (+0%) [-0.0, +0.0] | +0.2 (+5%) [+0.2, +0.2] | 12.1 | -0.1 (-1%) [-0.1, -0.0] | -0.2 (-1%) [-0.2, -0.1] | +0.3 (+2%) [+0.2, +0.3] | +0.2 (+2%) [+0.2, +0.3] |
| 1MB | L5-pq-kex | 6.9 ms / 6.9 ms / 6.9 ms / 6.9 ms / 7.1 ms | 7.4 | +0.0 (+0%) [+0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | +0.2 (+3%) [+0.2, +0.2] | 15.7 | -0.1 (-0%) [-0.1, -0.0] | -0.1 (-1%) [-0.1, -0.1] | +0.1 (+0%) [+0.0, +0.1] | -0.2 (-1%) [-0.2, -0.1] |

### broadband (30 ms RTT, 100 Mbit/s down, 20 Mbit/s up)

| Size | Suite | Handshake (RTTs) | TTFB strict | Δ TTFB lax | Δ TTFB padded | Δ TTFB token | Δ TTFB retry | TTLB strict | Δ TTLB lax | Δ TTLB padded | Δ TTLB token | Δ TTLB retry |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| 1KB | L1-classical | 1.05 / 1.05 / 1.05 / 1.05 / 2.08 | 62.6 | +0.0 (+0%) [-0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | +30.7 (+49%) [+30.7, +30.7] | 62.6 | +0.0 (+0%) [-0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | +30.7 (+49%) [+30.7, +30.7] |
| 1KB | L1-pq-kex | 1.08 / 1.08 / 1.08 / 1.08 / 2.10 | 63.3 | +0.0 (+0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | +30.8 (+49%) [+30.8, +30.8] | 63.3 | +0.0 (+0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | +30.8 (+49%) [+30.8, +30.8] |
| 1KB | L1-pq | 2.15 / 1.13 / 1.13 / 2.13 / 2.16 | 94.9 | -30.4 (-32%) [-30.4, -30.3] | -30.3 (-32%) [-30.4, -30.3] | -0.3 (-0%) [-0.3, -0.3] | +0.4 (+0%) [+0.4, +0.5] | 94.9 | -30.4 (-32%) [-30.4, -30.3] | -30.3 (-32%) [-30.4, -30.3] | -0.3 (-0%) [-0.3, -0.3] | +0.4 (+0%) [+0.4, +0.5] |
| 1KB | L3-classical | 1.19 / 1.19 / 1.19 / 1.19 / 2.23 | 66.8 | +0.0 (+0%) [-0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | +31.2 (+47%) [+31.2, +31.2] | 66.8 | +0.0 (+0%) [-0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | +31.2 (+47%) [+31.2, +31.2] |
| 1KB | L3-pq | 3.14 / 1.16 / 1.16 / 2.16 / 2.19 | 124.6 | -59.2 (-47%) [-59.2, -59.2] | -59.2 (-47%) [-59.2, -59.2] | -29.2 (-23%) [-29.2, -29.1] | -28.4 (-23%) [-28.5, -28.4] | 124.6 | -59.2 (-47%) [-59.2, -59.2] | -59.2 (-47%) [-59.2, -59.2] | -29.2 (-23%) [-29.2, -29.1] | -28.4 (-23%) [-28.5, -28.4] |
| 1KB | L5-classical | 1.43 / 1.43 / 1.43 / 1.43 / 2.50 | 73.9 | -0.0 (-0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | +32.1 (+43%) [+32.0, +32.1] | 73.9 | -0.0 (-0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | +32.1 (+43%) [+32.0, +32.1] |
| 1KB | L5-pq | 3.18 / 1.21 / 1.21 / 2.21 / 2.23 | 125.9 | -59.2 (-47%) [-59.2, -59.2] | -59.2 (-47%) [-59.3, -59.2] | -29.2 (-23%) [-29.2, -29.1] | -28.4 (-23%) [-28.5, -28.4] | 125.9 | -59.2 (-47%) [-59.2, -59.2] | -59.2 (-47%) [-59.3, -59.2] | -29.2 (-23%) [-29.2, -29.1] | -28.4 (-23%) [-28.5, -28.4] |
| 1KB | L3-pq-kex | 1.15 / 1.15 / 1.15 / 1.15 / 2.17 | 65.4 | +0.0 (+0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | +30.8 (+47%) [+30.8, +30.8] | 65.4 | +0.0 (+0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | +30.8 (+47%) [+30.8, +30.8] |
| 1KB | L5-pq-kex | 1.27 / 1.27 / 1.27 / 1.27 / 2.29 | 68.5 | -0.0 (-0%) [-0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | +0.0 (+0%) [-0.0, +0.1] | +30.8 (+45%) [+30.8, +30.8] | 68.5 | -0.0 (-0%) [-0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | +0.0 (+0%) [-0.0, +0.1] | +30.8 (+45%) [+30.8, +30.8] |
| 8KB | L1-classical | 1.05 / 1.05 / 1.05 / 1.05 / 2.08 | 62.7 | +0.0 (+0%) [-0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | +30.7 (+49%) [+30.7, +30.7] | 63.2 | +0.0 (+0%) [-0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | +30.7 (+49%) [+30.7, +30.7] |
| 8KB | L1-pq-kex | 1.08 / 1.08 / 1.08 / 1.08 / 2.10 | 63.3 | +0.0 (+0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, -0.0] | +0.0 (+0%) [-0.0, +0.0] | +30.8 (+49%) [+30.8, +30.8] | 63.9 | +0.0 (+0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | +30.8 (+48%) [+30.8, +30.8] |
| 8KB | L1-pq | 2.15 / 1.13 / 1.13 / 2.14 / 2.16 | 94.9 | -30.3 (-32%) [-30.4, -30.3] | -30.3 (-32%) [-30.4, -30.3] | -0.3 (-0%) [-0.3, -0.3] | +0.4 (+0%) [+0.4, +0.5] | 95.5 | -30.3 (-32%) [-30.4, -30.3] | -30.3 (-32%) [-30.4, -30.3] | -0.3 (-0%) [-0.3, -0.3] | +0.4 (+0%) [+0.4, +0.5] |
| 8KB | L3-classical | 1.19 / 1.19 / 1.19 / 1.19 / 2.23 | 66.8 | +0.0 (+0%) [+0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | +0.0 (+0%) [+0.0, +0.0] | +31.2 (+47%) [+31.2, +31.2] | 67.4 | +0.0 (+0%) [-0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | +0.0 (+0%) [+0.0, +0.0] | +31.2 (+46%) [+31.2, +31.2] |
| 8KB | L3-pq | 3.14 / 1.16 / 1.16 / 2.17 / 2.19 | 124.7 | -59.2 (-47%) [-59.2, -59.2] | -59.2 (-47%) [-59.2, -59.2] | -29.2 (-23%) [-29.2, -29.1] | -28.4 (-23%) [-28.5, -28.4] | 125.2 | -59.2 (-47%) [-59.2, -59.2] | -59.2 (-47%) [-59.3, -59.2] | -29.2 (-23%) [-29.2, -29.1] | -28.4 (-23%) [-28.5, -28.4] |
| 8KB | L5-classical | 1.43 / 1.43 / 1.43 / 1.43 / 2.50 | 73.9 | -0.0 (-0%) [-0.0, -0.0] | -0.0 (-0%) [-0.0, -0.0] | -0.0 (-0%) [-0.0, -0.0] | +32.1 (+43%) [+32.0, +32.1] | 74.5 | -0.0 (-0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, -0.0] | -0.0 (-0%) [-0.0, -0.0] | +32.0 (+43%) [+32.0, +32.1] |
| 8KB | L5-pq | 3.18 / 1.21 / 1.21 / 2.21 / 2.23 | 125.9 | -59.2 (-47%) [-59.2, -59.2] | -59.2 (-47%) [-59.2, -59.1] | -29.1 (-23%) [-29.1, -29.1] | -28.4 (-23%) [-28.4, -28.4] | 126.5 | -59.2 (-47%) [-59.2, -59.2] | -59.2 (-47%) [-59.2, -59.1] | -29.1 (-23%) [-29.1, -29.1] | -28.4 (-22%) [-28.4, -28.4] |
| 8KB | L3-pq-kex | 1.15 / 1.15 / 1.15 / 1.15 / 2.17 | 65.5 | +0.0 (+0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | +30.8 (+47%) [+30.8, +30.8] | 66.0 | +0.0 (+0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | +30.8 (+47%) [+30.8, +30.8] |
| 8KB | L5-pq-kex | 1.27 / 1.27 / 1.27 / 1.27 / 2.29 | 68.6 | +0.0 (+0%) [+0.0, +0.1] | +0.0 (+0%) [-0.0, +0.1] | +0.0 (+0%) [-0.0, +0.0] | +30.8 (+45%) [+30.8, +30.8] | 69.1 | +0.0 (+0%) [+0.0, +0.1] | +0.0 (+0%) [-0.0, +0.1] | +0.0 (+0%) [-0.0, +0.0] | +30.8 (+45%) [+30.8, +30.8] |
| 35KB | L1-classical | 1.05 / 1.05 / 1.05 / 1.05 / 2.08 | 62.7 | +0.0 (+0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | +30.7 (+49%) [+30.7, +30.7] | 94.7 | -29.1 (-31%) [-29.2, -29.1] | -29.2 (-31%) [-29.2, -29.1] | +0.0 (+0%) [-0.0, +0.0] | +1.5 (+2%) [+1.5, +1.5] |
| 35KB | L1-pq-kex | 1.08 / 1.08 / 1.08 / 1.08 / 2.10 | 63.3 | -0.0 (-0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | +0.0 (+0%) [+0.0, +0.0] | +30.8 (+49%) [+30.8, +30.8] | 95.4 | -29.2 (-31%) [-29.2, -29.2] | -29.2 (-31%) [-29.2, -29.2] | +0.0 (+0%) [-0.0, +0.0] | +1.6 (+2%) [+1.6, +1.6] |
| 35KB | L1-pq | 2.15 / 1.13 / 1.13 / 2.14 / 2.16 | 94.9 | -30.4 (-32%) [-30.4, -30.3] | -30.3 (-32%) [-30.4, -30.3] | -0.3 (-0%) [-0.3, -0.3] | +0.4 (+0%) [+0.4, +0.4] | 126.8 | -59.4 (-47%) [-59.4, -59.4] | -59.4 (-47%) [-59.4, -59.4] | -0.5 (-0%) [-0.5, -0.4] | -28.6 (-23%) [-28.6, -28.6] |
| 35KB | L3-classical | 1.19 / 1.19 / 1.19 / 1.19 / 2.23 | 66.8 | +0.0 (+0%) [+0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | +0.0 (+0%) [+0.0, +0.0] | +31.2 (+47%) [+31.2, +31.2] | 98.9 | -29.1 (-29%) [-29.2, -29.1] | -29.1 (-29%) [-29.2, -29.1] | +0.0 (+0%) [+0.0, +0.0] | +2.1 (+2%) [+2.1, +2.1] |
| 35KB | L3-pq | 3.14 / 1.16 / 1.16 / 2.16 / 2.19 | 124.7 | -59.2 (-47%) [-59.2, -59.2] | -59.2 (-47%) [-59.2, -59.1] | -29.2 (-23%) [-29.2, -29.1] | -28.4 (-23%) [-28.4, -28.4] | 156.4 | -88.0 (-56%) [-88.1, -88.0] | -88.0 (-56%) [-88.0, -87.9] | -29.4 (-19%) [-29.4, -29.3] | -57.3 (-37%) [-57.3, -57.2] |
| 35KB | L5-classical | 1.43 / 1.43 / 1.43 / 1.43 / 2.50 | 73.9 | -0.0 (-0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | +32.1 (+43%) [+32.0, +32.1] | 105.9 | -29.2 (-28%) [-29.2, -29.2] | -29.2 (-28%) [-29.2, -29.2] | -0.0 (-0%) [-0.0, +0.0] | +2.9 (+3%) [+2.9, +2.9] |
| 35KB | L5-pq | 3.18 / 1.21 / 1.21 / 2.21 / 2.23 | 125.9 | -59.2 (-47%) [-59.2, -59.1] | -59.2 (-47%) [-59.2, -59.1] | -29.1 (-23%) [-29.2, -29.1] | -28.4 (-23%) [-28.5, -28.4] | 157.2 | -87.6 (-56%) [-87.6, -87.5] | -87.6 (-56%) [-87.6, -87.5] | -29.3 (-19%) [-29.3, -29.2] | -56.8 (-36%) [-56.9, -56.8] |
| 35KB | L3-pq-kex | 1.15 / 1.15 / 1.15 / 1.15 / 2.17 | 65.5 | +0.0 (+0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | +30.8 (+47%) [+30.8, +30.8] | 97.5 | -29.2 (-30%) [-29.2, -29.1] | -29.2 (-30%) [-29.2, -29.1] | -0.0 (-0%) [-0.0, +0.0] | +1.6 (+2%) [+1.6, +1.6] |
| 35KB | L5-pq-kex | 1.27 / 1.27 / 1.27 / 1.27 / 2.29 | 68.6 | +0.0 (+0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | +30.8 (+45%) [+30.8, +30.8] | 100.6 | -29.2 (-29%) [-29.2, -29.1] | -29.2 (-29%) [-29.2, -29.1] | -0.0 (-0%) [-0.0, +0.0] | +1.6 (+2%) [+1.6, +1.7] |
| 100KB | L1-classical | 1.05 / 1.05 / 1.05 / 1.05 / 2.08 | 62.7 | +0.0 (+0%) [+0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | +30.7 (+49%) [+30.7, +30.7] | 154.1 | -56.0 (-36%) [-56.0, -56.0] | -56.0 (-36%) [-56.0, -56.0] | +0.0 (+0%) [-0.0, +0.0] | -25.3 (-16%) [-25.3, -25.3] |
| 100KB | L1-pq-kex | 1.08 / 1.08 / 1.08 / 1.08 / 2.10 | 63.4 | +0.0 (+0%) [+0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | +30.8 (+49%) [+30.8, +30.8] | 154.8 | -56.0 (-36%) [-56.0, -56.0] | -56.0 (-36%) [-56.1, -56.0] | +0.0 (+0%) [-0.0, +0.0] | -25.3 (-16%) [-25.3, -25.2] |
| 100KB | L1-pq | 2.15 / 1.13 / 1.13 / 2.13 / 2.16 | 95.0 | -30.4 (-32%) [-30.4, -30.3] | -30.4 (-32%) [-30.4, -30.3] | -0.3 (-0%) [-0.4, -0.3] | +0.4 (+0%) [+0.4, +0.5] | 185.7 | -85.7 (-46%) [-85.8, -85.7] | -85.7 (-46%) [-85.8, -85.7] | -26.2 (-14%) [-26.3, -26.1] | -54.9 (-30%) [-55.0, -54.9] |
| 100KB | L3-classical | 1.19 / 1.19 / 1.19 / 1.19 / 2.23 | 66.8 | +0.0 (+0%) [+0.0, +0.1] | +0.0 (+0%) [+0.0, +0.0] | +0.0 (+0%) [+0.0, +0.0] | +31.3 (+47%) [+31.2, +31.3] | 158.3 | -56.0 (-35%) [-56.0, -56.0] | -56.0 (-35%) [-56.0, -56.0] | +0.0 (+0%) [-0.0, +0.1] | -24.8 (-16%) [-24.8, -24.8] |
| 100KB | L3-pq | 3.14 / 1.16 / 1.16 / 2.16 / 2.19 | 124.7 | -59.2 (-47%) [-59.3, -59.1] | -59.2 (-47%) [-59.2, -59.1] | -29.2 (-23%) [-29.3, -29.1] | -28.4 (-23%) [-28.5, -28.3] | 189.3 | -88.4 (-47%) [-88.5, -88.3] | -88.4 (-47%) [-88.5, -88.3] | -29.6 (-16%) [-29.7, -29.5] | -57.6 (-30%) [-57.7, -57.6] |
| 100KB | L5-classical | 1.43 / 1.43 / 1.43 / 1.43 / 2.50 | 73.9 | +0.0 (+0%) [-0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | +32.1 (+43%) [+32.1, +32.1] | 165.3 | -56.0 (-34%) [-56.1, -56.0] | -56.0 (-34%) [-56.1, -56.0] | +0.0 (+0%) [-0.0, +0.0] | -24.0 (-14%) [-24.0, -23.9] |
| 100KB | L5-pq | 3.18 / 1.21 / 1.21 / 2.21 / 2.23 | 125.9 | -59.2 (-47%) [-59.3, -59.1] | -59.1 (-47%) [-59.2, -59.1] | -29.1 (-23%) [-29.2, -29.0] | -28.3 (-23%) [-28.4, -28.2] | 189.2 | -87.1 (-46%) [-87.2, -87.0] | -87.1 (-46%) [-87.1, -87.0] | -29.5 (-16%) [-29.5, -29.4] | -56.3 (-30%) [-56.4, -56.1] |
| 100KB | L3-pq-kex | 1.15 / 1.15 / 1.15 / 1.15 / 2.17 | 65.5 | +0.0 (+0%) [+0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | +30.8 (+47%) [+30.8, +30.8] | 156.9 | -56.0 (-36%) [-56.0, -56.0] | -56.0 (-36%) [-56.0, -56.0] | +0.0 (+0%) [-0.0, +0.0] | -25.2 (-16%) [-25.3, -25.2] |
| 100KB | L5-pq-kex | 1.27 / 1.27 / 1.27 / 1.27 / 2.29 | 68.6 | +0.0 (+0%) [-0.0, +0.1] | +0.0 (+0%) [-0.0, +0.1] | +0.0 (+0%) [-0.0, +0.2] | +30.8 (+45%) [+30.8, +30.8] | 160.0 | -56.0 (-35%) [-56.1, -55.9] | -56.0 (-35%) [-56.1, -55.9] | +0.0 (+0%) [-0.1, +0.3] | -25.2 (-16%) [-25.3, -25.2] |
| 1MB | L1-classical | 1.05 / 1.05 / 1.05 / 1.05 / 2.08 | 62.8 | +0.0 (+0%) [+0.0, +0.1] | -0.0 (-0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, -0.0] | +30.7 (+49%) [+30.7, +30.7] | 265.1 | -45.9 (-17%) [-45.9, -45.8] | -45.9 (-17%) [-45.9, -45.9] | -0.0 (-0%) [-0.1, -0.0] | -15.2 (-6%) [-15.2, -15.1] |
| 1MB | L1-pq-kex | 1.08 / 1.08 / 1.08 / 1.08 / 2.10 | 63.5 | +0.0 (+0%) [+0.0, +0.1] | -0.0 (-0%) [-0.0, -0.0] | +0.0 (+0%) [+0.0, +0.0] | +30.8 (+49%) [+30.8, +30.8] | 265.8 | -45.8 (-17%) [-45.8, -45.8] | -45.9 (-17%) [-45.9, -45.9] | +0.0 (+0%) [+0.0, +0.0] | -15.1 (-6%) [-15.1, -15.0] |
| 1MB | L1-pq | 2.15 / 1.13 / 1.13 / 2.14 / 2.16 | 95.1 | -30.4 (-32%) [-30.4, -30.3] | -30.4 (-32%) [-30.4, -30.3] | -0.3 (-0%) [-0.4, -0.2] | +0.4 (+0%) [+0.3, +0.5] | 293.9 | -72.8 (-25%) [-72.9, -72.7] | -72.8 (-25%) [-72.8, -72.7] | -4.0 (-1%) [-4.1, -3.9] | -42.0 (-14%) [-42.1, -41.9] |
| 1MB | L3-classical | 1.19 / 1.19 / 1.19 / 1.19 / 2.23 | 67.0 | -0.0 (-0%) [-0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | +31.2 (+47%) [+31.2, +31.2] | 269.3 | -45.9 (-17%) [-45.9, -45.8] | -45.9 (-17%) [-45.9, -45.8] | +0.0 (+0%) [-0.0, +0.0] | -14.6 (-5%) [-14.7, -14.6] |
| 1MB | L3-pq | 3.14 / 1.16 / 1.16 / 2.16 / 2.19 | 124.8 | -59.1 (-47%) [-59.2, -59.0] | -59.2 (-47%) [-59.2, -59.1] | -29.1 (-23%) [-29.2, -29.1] | -28.3 (-23%) [-28.4, -28.3] | 316.7 | -94.6 (-30%) [-94.7, -94.5] | -94.6 (-30%) [-94.7, -94.5] | -32.7 (-10%) [-32.8, -32.6] | -63.8 (-20%) [-63.9, -63.7] |
| 1MB | L5-classical | 1.43 / 1.43 / 1.43 / 1.43 / 2.50 | 74.1 | +0.0 (+0%) [-0.0, +0.0] | +0.0 (+0%) [+0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | +32.1 (+43%) [+32.1, +32.1] | 276.4 | -45.9 (-17%) [-45.9, -45.8] | -45.9 (-17%) [-45.9, -45.8] | +0.0 (+0%) [-0.0, +0.0] | -13.8 (-5%) [-13.8, -13.8] |
| 1MB | L5-pq | 3.18 / 1.21 / 1.21 / 2.21 / 2.23 | 126.1 | -59.2 (-47%) [-59.3, -59.1] | -59.2 (-47%) [-59.3, -59.1] | -29.1 (-23%) [-29.2, -29.0] | -28.5 (-23%) [-28.6, -28.4] | 304.3 | -80.9 (-27%) [-81.0, -80.8] | -80.9 (-27%) [-81.0, -80.8] | -30.8 (-10%) [-30.9, -30.7] | -50.2 (-17%) [-50.3, -50.1] |
| 1MB | L3-pq-kex | 1.15 / 1.15 / 1.15 / 1.15 / 2.17 | 65.6 | -0.0 (-0%) [-0.0, -0.0] | -0.0 (-0%) [-0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | +30.8 (+47%) [+30.8, +30.8] | 267.9 | -45.9 (-17%) [-45.9, -45.9] | -45.9 (-17%) [-45.9, -45.8] | +0.0 (+0%) [-0.0, +0.0] | -15.1 (-6%) [-15.1, -15.1] |
| 1MB | L5-pq-kex | 1.27 / 1.27 / 1.27 / 1.27 / 2.29 | 68.8 | -0.0 (-0%) [-0.1, +0.1] | +0.0 (+0%) [-0.1, +0.2] | -0.0 (-0%) [-0.1, +0.0] | +30.7 (+45%) [+30.7, +30.8] | 271.1 | -45.9 (-17%) [-46.1, -45.7] | -45.8 (-17%) [-46.0, -45.6] | -0.0 (-0%) [-0.2, -0.0] | -15.1 (-6%) [-15.3, -15.1] |

### lte (70 ms RTT, 12 Mbit/s down, 12 Mbit/s up)

| Size | Suite | Handshake (RTTs) | TTFB strict | Δ TTFB lax | Δ TTFB padded | Δ TTFB token | Δ TTFB retry | TTLB strict | Δ TTLB lax | Δ TTLB padded | Δ TTLB token | Δ TTLB retry |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| 1KB | L1-classical | 1.05 / 1.05 / 1.05 / 1.04 / 2.06 | 144.9 | +0.0 (+0%) [+0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | +71.1 (+49%) [+71.1, +71.1] | 144.9 | +0.0 (+0%) [+0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | +71.1 (+49%) [+71.1, +71.1] |
| 1KB | L1-pq-kex | 1.07 / 1.07 / 1.07 / 1.07 / 2.09 | 146.6 | +0.0 (+0%) [-0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | +71.2 (+49%) [+71.2, +71.2] | 146.6 | +0.0 (+0%) [-0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | +71.2 (+49%) [+71.2, +71.2] |
| 1KB | L1-pq | 2.18 / 1.23 / 1.23 / 2.12 / 2.25 | 224.6 | -67.0 (-30%) [-67.0, -66.9] | -67.0 (-30%) [-67.0, -66.9] | -4.2 (-2%) [-4.2, -4.2] | +4.3 (+2%) [+4.3, +4.3] | 224.6 | -67.0 (-30%) [-67.0, -66.9] | -67.0 (-30%) [-67.0, -66.9] | -4.2 (-2%) [-4.2, -4.2] | +4.3 (+2%) [+4.3, +4.3] |
| 1KB | L3-classical | 1.10 / 1.10 / 1.10 / 1.10 / 2.13 | 148.8 | -0.0 (-0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, -0.0] | +71.7 (+48%) [+71.7, +71.7] | 148.8 | -0.0 (-0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, -0.0] | +71.7 (+48%) [+71.7, +71.7] |
| 1KB | L3-pq | 3.10 / 1.29 / 1.29 / 2.19 / 2.31 | 288.4 | -126.1 (-44%) [-126.2, -126.1] | -126.1 (-44%) [-126.2, -126.1] | -63.2 (-22%) [-63.3, -63.2] | -54.9 (-19%) [-54.9, -54.8] | 288.4 | -126.1 (-44%) [-126.2, -126.1] | -126.1 (-44%) [-126.2, -126.1] | -63.2 (-22%) [-63.3, -63.2] | -54.9 (-19%) [-54.9, -54.8] |
| 1KB | L5-classical | 1.20 / 1.20 / 1.20 / 1.20 / 2.23 | 156.4 | +0.0 (+0%) [+0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | +72.5 (+46%) [+72.5, +72.5] | 156.4 | +0.0 (+0%) [+0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | +72.5 (+46%) [+72.5, +72.5] |
| 1KB | L5-pq | 3.19 / 1.39 / 1.39 / 2.29 / 2.41 | 295.2 | -126.3 (-43%) [-126.3, -126.3] | -126.3 (-43%) [-126.3, -126.3] | -63.1 (-21%) [-63.1, -63.1] | -55.1 (-19%) [-55.1, -55.0] | 295.2 | -126.3 (-43%) [-126.3, -126.3] | -126.3 (-43%) [-126.3, -126.3] | -63.1 (-21%) [-63.1, -63.1] | -55.1 (-19%) [-55.1, -55.0] |
| 1KB | L3-pq-kex | 1.10 / 1.10 / 1.10 / 1.10 / 2.12 | 148.9 | +0.0 (+0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | +71.2 (+48%) [+71.2, +71.2] | 148.9 | +0.0 (+0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | +71.2 (+48%) [+71.2, +71.2] |
| 1KB | L5-pq-kex | 1.16 / 1.16 / 1.16 / 1.16 / 2.18 | 153.0 | -0.0 (-0%) [-0.0, -0.0] | +0.0 (+0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, -0.0] | +71.2 (+47%) [+71.2, +71.2] | 153.0 | -0.0 (-0%) [-0.0, -0.0] | +0.0 (+0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, -0.0] | +71.2 (+47%) [+71.2, +71.2] |
| 8KB | L1-classical | 1.05 / 1.05 / 1.05 / 1.05 / 2.06 | 145.0 | -0.0 (-0%) [-0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | +71.1 (+49%) [+71.1, +71.1] | 149.9 | -0.0 (-0%) [-0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, -0.0] | +71.1 (+47%) [+71.1, +71.1] |
| 8KB | L1-pq-kex | 1.07 / 1.07 / 1.07 / 1.07 / 2.09 | 146.8 | -0.0 (-0%) [-0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | +71.2 (+49%) [+71.2, +71.2] | 151.6 | -0.0 (-0%) [-0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | +71.2 (+47%) [+71.2, +71.2] |
| 8KB | L1-pq | 2.18 / 1.23 / 1.23 / 2.12 / 2.25 | 224.8 | -67.0 (-30%) [-67.0, -67.0] | -67.0 (-30%) [-67.0, -67.0] | -4.2 (-2%) [-4.2, -4.2] | +4.3 (+2%) [+4.2, +4.3] | 229.6 | -67.0 (-29%) [-67.0, -67.0] | -67.0 (-29%) [-67.0, -67.0] | -4.2 (-2%) [-4.2, -4.2] | +4.3 (+2%) [+4.2, +4.3] |
| 8KB | L3-classical | 1.10 / 1.10 / 1.10 / 1.10 / 2.13 | 149.0 | +0.0 (+0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | +71.7 (+48%) [+71.7, +71.7] | 153.8 | +0.0 (+0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | +71.7 (+47%) [+71.7, +71.7] |
| 8KB | L3-pq | 3.10 / 1.29 / 1.29 / 2.19 / 2.31 | 288.6 | -126.1 (-44%) [-126.2, -126.1] | -126.1 (-44%) [-126.1, -126.1] | -63.2 (-22%) [-63.3, -63.2] | -54.9 (-19%) [-55.0, -54.9] | 293.4 | -126.1 (-43%) [-126.2, -126.1] | -126.1 (-43%) [-126.1, -126.1] | -63.2 (-22%) [-63.3, -63.2] | -54.9 (-19%) [-55.0, -54.9] |
| 8KB | L5-classical | 1.20 / 1.20 / 1.20 / 1.20 / 2.23 | 156.6 | +0.0 (+0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | +72.5 (+46%) [+72.5, +72.5] | 161.4 | +0.0 (+0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | +72.5 (+45%) [+72.5, +72.5] |
| 8KB | L5-pq | 3.19 / 1.39 / 1.39 / 2.29 / 2.41 | 295.4 | -126.3 (-43%) [-126.4, -126.3] | -126.3 (-43%) [-126.3, -126.2] | -63.1 (-21%) [-63.2, -63.1] | -55.1 (-19%) [-55.1, -55.1] | 300.2 | -126.3 (-42%) [-126.3, -126.3] | -126.3 (-42%) [-126.3, -126.2] | -63.1 (-21%) [-63.2, -63.1] | -55.1 (-18%) [-55.1, -55.1] |
| 8KB | L3-pq-kex | 1.10 / 1.10 / 1.10 / 1.10 / 2.12 | 149.1 | +0.0 (+0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | +71.2 (+48%) [+71.2, +71.2] | 153.9 | +0.0 (+0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | +71.2 (+46%) [+71.2, +71.2] |
| 8KB | L5-pq-kex | 1.16 / 1.16 / 1.16 / 1.16 / 2.18 | 153.2 | +0.0 (+0%) [-0.0, +0.0] | +0.0 (+0%) [+0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | +71.2 (+46%) [+71.2, +71.2] | 158.0 | +0.0 (+0%) [-0.0, +0.0] | +0.0 (+0%) [+0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | +71.2 (+45%) [+71.2, +71.2] |
| 35KB | L1-classical | 1.05 / 1.05 / 1.05 / 1.05 / 2.06 | 145.0 | +0.0 (+0%) [-0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | +71.1 (+49%) [+71.1, +71.1] | 230.9 | -61.9 (-27%) [-61.9, -61.9] | -61.9 (-27%) [-61.9, -61.9] | -0.0 (-0%) [-0.0, +0.0] | +9.2 (+4%) [+9.2, +9.2] |
| 35KB | L1-pq-kex | 1.07 / 1.07 / 1.07 / 1.07 / 2.09 | 146.8 | +0.0 (+0%) [-0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | +71.2 (+49%) [+71.2, +71.2] | 232.7 | -61.9 (-27%) [-61.9, -61.9] | -61.9 (-27%) [-61.9, -61.9] | -0.0 (-0%) [-0.0, +0.0] | +9.3 (+4%) [+9.3, +9.3] |
| 35KB | L1-pq | 2.18 / 1.23 / 1.23 / 2.12 / 2.25 | 224.8 | -67.0 (-30%) [-67.0, -66.9] | -67.0 (-30%) [-67.0, -66.9] | -4.2 (-2%) [-4.3, -4.2] | +4.3 (+2%) [+4.3, +4.3] | 309.2 | -127.4 (-41%) [-127.4, -127.3] | -127.3 (-41%) [-127.4, -127.3] | -5.2 (-2%) [-5.2, -5.1] | -56.1 (-18%) [-56.1, -56.1] |
| 35KB | L3-classical | 1.10 / 1.10 / 1.10 / 1.10 / 2.13 | 149.0 | -0.0 (-0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | +71.7 (+48%) [+71.7, +71.7] | 234.9 | -61.9 (-26%) [-61.9, -61.9] | -61.9 (-26%) [-61.9, -61.9] | -0.0 (-0%) [-0.0, +0.0] | +9.8 (+4%) [+9.8, +9.8] |
| 35KB | L3-pq | 3.10 / 1.29 / 1.29 / 2.19 / 2.31 | 288.6 | -126.1 (-44%) [-126.2, -126.1] | -126.1 (-44%) [-126.2, -126.1] | -63.3 (-22%) [-63.3, -63.2] | -54.9 (-19%) [-55.0, -54.9] | 370.8 | -184.3 (-50%) [-184.3, -184.3] | -184.3 (-50%) [-184.3, -184.3] | -64.2 (-17%) [-64.2, -64.2] | -113.1 (-31%) [-113.1, -113.1] |
| 35KB | L5-classical | 1.20 / 1.20 / 1.20 / 1.20 / 2.23 | 156.6 | +0.0 (+0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | +72.5 (+46%) [+72.5, +72.5] | 242.5 | -61.9 (-26%) [-61.9, -61.9] | -61.9 (-26%) [-61.9, -61.9] | -0.0 (-0%) [-0.0, +0.0] | +10.6 (+4%) [+10.6, +10.6] |
| 35KB | L5-pq | 3.19 / 1.39 / 1.39 / 2.29 / 2.41 | 295.4 | -126.3 (-43%) [-126.3, -126.3] | -126.3 (-43%) [-126.4, -126.3] | -63.1 (-21%) [-63.2, -63.1] | -55.1 (-19%) [-55.2, -55.1] | 374.8 | -181.7 (-48%) [-181.7, -181.7] | -181.7 (-48%) [-181.7, -181.7] | -64.1 (-17%) [-64.1, -64.0] | -110.5 (-29%) [-110.6, -110.5] |
| 35KB | L3-pq-kex | 1.10 / 1.10 / 1.10 / 1.10 / 2.12 | 149.1 | +0.0 (+0%) [+0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | +0.0 (+0%) [+0.0, +0.0] | +71.2 (+48%) [+71.2, +71.2] | 235.0 | -61.9 (-26%) [-61.9, -61.9] | -61.9 (-26%) [-61.9, -61.9] | +0.0 (+0%) [+0.0, +0.0] | +9.3 (+4%) [+9.3, +9.3] |
| 35KB | L5-pq-kex | 1.16 / 1.16 / 1.16 / 1.16 / 2.18 | 153.2 | -0.0 (-0%) [-0.0, +0.0] | +0.0 (+0%) [+0.0, +0.0] | -0.0 (-0%) [-0.0, -0.0] | +71.2 (+46%) [+71.2, +71.2] | 239.1 | -61.9 (-26%) [-61.9, -61.9] | -61.9 (-26%) [-61.9, -61.9] | -0.0 (-0%) [-0.0, +0.0] | +9.3 (+4%) [+9.3, +9.3] |
| 100KB | L1-classical | 1.05 / 1.05 / 1.05 / 1.05 / 2.06 | 145.0 | +0.0 (+0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | +71.1 (+49%) [+71.1, +71.2] | 363.9 | -105.3 (-29%) [-105.3, -105.2] | -105.3 (-29%) [-105.3, -105.3] | +0.0 (+0%) [-0.0, +0.0] | -34.1 (-9%) [-34.1, -34.1] |
| 100KB | L1-pq-kex | 1.07 / 1.07 / 1.07 / 1.07 / 2.09 | 146.7 | +0.0 (+0%) [-0.0, +0.0] | +0.0 (+0%) [+0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | +71.2 (+49%) [+71.2, +71.2] | 365.6 | -105.3 (-29%) [-105.3, -105.3] | -105.3 (-29%) [-105.3, -105.2] | +0.0 (+0%) [-0.0, +0.0] | -34.1 (-9%) [-34.1, -34.0] |
| 100KB | L1-pq | 2.18 / 1.23 / 1.23 / 2.12 / 2.25 | 224.8 | -66.9 (-30%) [-66.9, -66.8] | -66.9 (-30%) [-67.0, -66.9] | -4.2 (-2%) [-4.3, -4.2] | +4.3 (+2%) [+4.3, +4.3] | 436.6 | -165.1 (-38%) [-165.1, -165.0] | -165.1 (-38%) [-165.2, -165.1] | -37.3 (-9%) [-37.4, -37.3] | -93.9 (-22%) [-93.9, -93.8] |
| 100KB | L3-classical | 1.10 / 1.10 / 1.10 / 1.10 / 2.13 | 149.0 | -0.0 (-0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | +71.7 (+48%) [+71.7, +71.7] | 367.9 | -105.3 (-29%) [-105.3, -105.3] | -105.3 (-29%) [-105.3, -105.3] | -0.0 (-0%) [-0.0, +0.0] | -33.6 (-9%) [-33.6, -33.6] |
| 100KB | L3-pq | 3.10 / 1.29 / 1.29 / 2.19 / 2.31 | 288.6 | -126.1 (-44%) [-126.2, -126.1] | -126.1 (-44%) [-126.2, -126.0] | -63.2 (-22%) [-63.3, -63.2] | -54.9 (-19%) [-55.0, -54.8] | 462.2 | -186.2 (-40%) [-186.3, -186.1] | -186.1 (-40%) [-186.2, -186.0] | -66.0 (-14%) [-66.1, -65.9] | -115.0 (-25%) [-115.0, -114.9] |
| 100KB | L5-classical | 1.20 / 1.20 / 1.20 / 1.20 / 2.23 | 156.6 | +0.0 (+0%) [-0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | +72.5 (+46%) [+72.5, +72.5] | 375.5 | -105.3 (-28%) [-105.3, -105.2] | -105.3 (-28%) [-105.3, -105.2] | -0.0 (-0%) [-0.0, +0.0] | -32.8 (-9%) [-32.8, -32.8] |
| 100KB | L5-pq | 3.19 / 1.39 / 1.39 / 2.29 / 2.41 | 295.4 | -126.3 (-43%) [-126.3, -126.2] | -126.3 (-43%) [-126.4, -126.2] | -63.1 (-21%) [-63.2, -63.1] | -55.1 (-19%) [-55.2, -55.1] | 460.7 | -178.0 (-39%) [-178.0, -177.9] | -178.0 (-39%) [-178.1, -177.9] | -65.9 (-14%) [-66.0, -65.9] | -106.8 (-23%) [-106.9, -106.8] |
| 100KB | L3-pq-kex | 1.10 / 1.10 / 1.10 / 1.10 / 2.12 | 149.1 | +0.0 (+0%) [+0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | +0.0 (+0%) [+0.0, +0.0] | +71.2 (+48%) [+71.2, +71.2] | 368.0 | -105.3 (-29%) [-105.3, -105.2] | -105.3 (-29%) [-105.3, -105.2] | +0.0 (+0%) [-0.0, +0.0] | -34.1 (-9%) [-34.1, -34.0] |
| 100KB | L5-pq-kex | 1.16 / 1.16 / 1.16 / 1.16 / 2.18 | 153.2 | -0.0 (-0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | +71.2 (+46%) [+71.2, +71.2] | 372.1 | -105.3 (-28%) [-105.3, -105.3] | -105.3 (-28%) [-105.3, -105.3] | -0.0 (-0%) [-0.0, +0.0] | -34.1 (-9%) [-34.1, -34.1] |
| 1MB | L1-classical | 1.05 / 1.05 / 1.05 / 1.05 / 2.06 | 145.0 | +0.0 (+0%) [-0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | +71.1 (+49%) [+71.1, +71.1] | 1010.7 | -82.9 (-8%) [-82.9, -82.8] | -82.9 (-8%) [-82.9, -82.8] | -0.0 (-0%) [-0.0, +0.0] | -11.7 (-1%) [-11.8, -11.7] |
| 1MB | L1-pq-kex | 1.07 / 1.07 / 1.07 / 1.07 / 2.09 | 146.7 | +0.0 (+0%) [-0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | +71.2 (+49%) [+71.2, +71.2] | 1012.5 | -82.9 (-8%) [-82.9, -82.8] | -82.9 (-8%) [-82.9, -82.8] | +0.0 (+0%) [-0.0, +0.0] | -11.7 (-1%) [-11.7, -11.6] |
| 1MB | L1-pq | 2.18 / 1.23 / 1.23 / 2.12 / 2.25 | 224.8 | -67.0 (-30%) [-67.0, -66.9] | -67.0 (-30%) [-67.0, -66.9] | -4.2 (-2%) [-4.3, -4.1] | +4.3 (+2%) [+4.2, +4.3] | 1098.3 | -157.7 (-14%) [-157.7, -157.6] | -157.7 (-14%) [-157.7, -157.6] | -13.0 (-1%) [-13.1, -13.0] | -86.4 (-8%) [-86.5, -86.4] |
| 1MB | L3-classical | 1.10 / 1.10 / 1.10 / 1.10 / 2.13 | 149.0 | +0.0 (+0%) [-0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | +71.7 (+48%) [+71.7, +71.7] | 1014.7 | -82.9 (-8%) [-82.9, -82.8] | -82.9 (-8%) [-82.9, -82.9] | +0.0 (+0%) [-0.0, +0.0] | -11.2 (-1%) [-11.2, -11.2] |
| 1MB | L3-pq | 3.09 / 1.29 / 1.29 / 2.19 / 2.31 | 288.6 | -126.1 (-44%) [-126.2, -126.0] | -126.1 (-44%) [-126.2, -126.0] | -63.3 (-22%) [-63.3, -63.2] | -54.8 (-19%) [-54.9, -54.8] | 1136.4 | -191.2 (-17%) [-191.2, -191.1] | -191.2 (-17%) [-191.3, -191.1] | -71.7 (-6%) [-71.8, -71.6] | -119.9 (-11%) [-120.0, -119.8] |
| 1MB | L5-classical | 1.20 / 1.20 / 1.20 / 1.20 / 2.23 | 156.6 | +0.0 (+0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | +72.5 (+46%) [+72.5, +72.5] | 1022.3 | -82.8 (-8%) [-82.9, -82.8] | -82.8 (-8%) [-82.9, -82.8] | +0.0 (+0%) [-0.0, +0.0] | -10.4 (-1%) [-10.4, -10.3] |
| 1MB | L5-pq | 3.19 / 1.39 / 1.39 / 2.29 / 2.41 | 295.4 | -126.3 (-43%) [-126.3, -126.2] | -126.3 (-43%) [-126.3, -126.2] | -63.1 (-21%) [-63.1, -63.0] | -55.0 (-19%) [-55.1, -55.0] | 1119.4 | -167.5 (-15%) [-167.6, -167.4] | -167.5 (-15%) [-167.6, -167.4] | -70.8 (-6%) [-70.9, -70.8] | -96.3 (-9%) [-96.3, -96.2] |
| 1MB | L3-pq-kex | 1.10 / 1.10 / 1.10 / 1.10 / 2.12 | 149.1 | +0.0 (+0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | +71.2 (+48%) [+71.2, +71.2] | 1014.8 | -82.9 (-8%) [-82.9, -82.8] | -82.9 (-8%) [-82.9, -82.8] | +0.0 (+0%) [-0.0, +0.0] | -11.6 (-1%) [-11.7, -11.6] |
| 1MB | L5-pq-kex | 1.16 / 1.16 / 1.16 / 1.16 / 2.18 | 153.2 | -0.0 (-0%) [-0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | +71.2 (+46%) [+71.2, +71.2] | 1018.9 | -82.9 (-8%) [-82.9, -82.9] | -82.9 (-8%) [-82.9, -82.8] | -0.0 (-0%) [-0.0, +0.0] | -11.7 (-1%) [-11.7, -11.7] |

### slow4g (150 ms RTT, 1.6 Mbit/s down, 750 kbit/s up)

| Size | Suite | Handshake (RTTs) | TTFB strict | Δ TTFB lax | Δ TTFB padded | Δ TTFB token | Δ TTFB retry | TTLB strict | Δ TTLB lax | Δ TTLB padded | Δ TTLB token | Δ TTLB retry |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| 1KB | L1-classical | 1.17 / 1.17 / 1.17 / 1.17 / 2.26 | 346.5 | +0.0 (+0%) [+0.0, +0.0] | +0.0 (+0%) [+0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | +164.1 (+47%) [+164.1, +164.1] | 346.5 | +0.0 (+0%) [+0.0, +0.0] | +0.0 (+0%) [+0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | +164.1 (+47%) [+164.1, +164.1] |
| 1KB | L1-pq-kex | 1.30 / 1.30 / 1.30 / 1.30 / 2.39 | 373.0 | +0.0 (+0%) [+0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | +164.2 (+44%) [+164.2, +164.2] | 373.0 | +0.0 (+0%) [+0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | +164.2 (+44%) [+164.2, +164.2] |
| 1KB | L1-pq | 2.72 / 1.83 / 1.83 / 2.55 / 2.92 | 570.6 | -133.3 (-23%) [-133.3, -133.3] | -133.3 (-23%) [-133.3, -133.3] | -25.6 (-4%) [-25.6, -25.5] | +31.0 (+5%) [+31.0, +31.0] | 570.6 | -133.3 (-23%) [-133.3, -133.3] | -133.3 (-23%) [-133.3, -133.3] | -25.6 (-4%) [-25.6, -25.5] | +31.0 (+5%) [+31.0, +31.0] |
| 1KB | L3-classical | 1.21 / 1.21 / 1.21 / 1.21 / 2.31 | 350.4 | -0.0 (-0%) [-0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | +164.7 (+47%) [+164.6, +164.7] | 350.4 | -0.0 (-0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | +164.7 (+47%) [+164.6, +164.7] |
| 1KB | L3-pq | 3.38 / 2.04 / 2.04 / 2.77 / 3.14 | 670.3 | -201.2 (-30%) [-201.2, -201.1] | -201.1 (-30%) [-201.2, -201.1] | -92.3 (-14%) [-92.4, -92.3] | -36.8 (-5%) [-36.9, -36.8] | 670.3 | -201.2 (-30%) [-201.2, -201.1] | -201.1 (-30%) [-201.2, -201.1] | -92.3 (-14%) [-92.4, -92.3] | -36.8 (-5%) [-36.9, -36.8] |
| 1KB | L5-classical | 1.26 / 1.26 / 1.26 / 1.26 / 2.36 | 354.7 | -0.0 (-0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | +165.5 (+47%) [+165.5, +165.5] | 354.7 | -0.0 (-0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | +165.5 (+47%) [+165.5, +165.5] |
| 1KB | L5-pq | 3.70 / 2.35 / 2.35 / 3.09 / 3.44 | 718.2 | -202.8 (-28%) [-202.8, -202.8] | -202.8 (-28%) [-202.9, -202.8] | -91.5 (-13%) [-91.6, -91.5] | -38.5 (-5%) [-38.5, -38.5] | 718.2 | -202.8 (-28%) [-202.8, -202.8] | -202.8 (-28%) [-202.9, -202.8] | -91.5 (-13%) [-91.6, -91.5] | -38.5 (-5%) [-38.5, -38.5] |
| 1KB | L3-pq-kex | 1.32 / 1.32 / 1.32 / 1.32 / 2.42 | 373.6 | -0.0 (-0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | +164.2 (+44%) [+164.2, +164.2] | 373.6 | -0.0 (-0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | +164.2 (+44%) [+164.2, +164.2] |
| 1KB | L5-pq-kex | 1.37 / 1.37 / 1.37 / 1.37 / 2.46 | 375.6 | +0.0 (+0%) [-0.0, +0.0] | +0.0 (+0%) [+0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | +164.2 (+44%) [+164.2, +164.2] | 375.6 | +0.0 (+0%) [-0.0, +0.0] | +0.0 (+0%) [+0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | +164.2 (+44%) [+164.2, +164.2] |
| 8KB | L1-classical | 1.17 / 1.17 / 1.17 / 1.17 / 2.26 | 347.8 | +0.0 (+0%) [+0.0, +0.0] | +0.0 (+0%) [+0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | +164.1 (+47%) [+164.1, +164.1] | 384.1 | +0.0 (+0%) [+0.0, +0.0] | +0.0 (+0%) [+0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | +164.1 (+43%) [+164.1, +164.1] |
| 8KB | L1-pq-kex | 1.30 / 1.30 / 1.30 / 1.30 / 2.39 | 374.2 | +0.0 (+0%) [+0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | +164.2 (+44%) [+164.2, +164.2] | 410.6 | +0.0 (+0%) [+0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | +164.2 (+40%) [+164.2, +164.2] |
| 8KB | L1-pq | 2.72 / 1.83 / 1.83 / 2.55 / 2.92 | 571.8 | -133.3 (-23%) [-133.3, -133.3] | -133.3 (-23%) [-133.3, -133.3] | -25.5 (-4%) [-25.6, -25.5] | +31.0 (+5%) [+31.0, +31.1] | 608.2 | -133.3 (-22%) [-133.3, -133.3] | -133.3 (-22%) [-133.3, -133.3] | -25.5 (-4%) [-25.6, -25.5] | +31.0 (+5%) [+31.0, +31.0] |
| 8KB | L3-classical | 1.21 / 1.21 / 1.21 / 1.21 / 2.31 | 351.6 | -0.0 (-0%) [-0.0, -0.0] | -0.0 (-0%) [-0.0, -0.0] | -0.0 (-0%) [-0.0, -0.0] | +164.7 (+47%) [+164.7, +164.7] | 388.0 | -0.0 (-0%) [-0.0, -0.0] | -0.0 (-0%) [-0.0, -0.0] | -0.0 (-0%) [-0.0, -0.0] | +164.7 (+42%) [+164.6, +164.7] |
| 8KB | L3-pq | 3.38 / 2.04 / 2.04 / 2.77 / 3.14 | 671.6 | -201.1 (-30%) [-201.2, -201.1] | -201.1 (-30%) [-201.2, -201.1] | -92.4 (-14%) [-92.4, -92.3] | -36.8 (-5%) [-36.9, -36.8] | 707.9 | -201.1 (-28%) [-201.2, -201.1] | -201.1 (-28%) [-201.2, -201.1] | -92.4 (-13%) [-92.4, -92.3] | -36.8 (-5%) [-36.9, -36.8] |
| 8KB | L5-classical | 1.26 / 1.26 / 1.26 / 1.26 / 2.36 | 355.9 | -0.0 (-0%) [-0.0, -0.0] | -0.0 (-0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | +165.5 (+47%) [+165.5, +165.5] | 392.2 | -0.0 (-0%) [-0.0, -0.0] | -0.0 (-0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | +165.5 (+42%) [+165.5, +165.5] |
| 8KB | L5-pq | 3.70 / 2.35 / 2.35 / 3.09 / 3.44 | 719.4 | -202.8 (-28%) [-202.9, -202.8] | -202.8 (-28%) [-202.9, -202.8] | -91.6 (-13%) [-91.6, -91.5] | -38.5 (-5%) [-38.6, -38.5] | 755.8 | -202.8 (-27%) [-202.9, -202.8] | -202.8 (-27%) [-202.9, -202.8] | -91.6 (-12%) [-91.6, -91.5] | -38.5 (-5%) [-38.6, -38.5] |
| 8KB | L3-pq-kex | 1.32 / 1.32 / 1.32 / 1.32 / 2.42 | 374.8 | -0.0 (-0%) [-0.0, -0.0] | -0.0 (-0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | +164.2 (+44%) [+164.2, +164.2] | 411.1 | -0.0 (-0%) [-0.0, -0.0] | -0.0 (-0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | +164.2 (+40%) [+164.2, +164.2] |
| 8KB | L5-pq-kex | 1.37 / 1.37 / 1.37 / 1.37 / 2.46 | 376.8 | +0.0 (+0%) [+0.0, +0.0] | +0.0 (+0%) [+0.0, +0.0] | +0.0 (+0%) [+0.0, +0.0] | +164.2 (+44%) [+164.2, +164.2] | 413.2 | +0.0 (+0%) [+0.0, +0.0] | +0.0 (+0%) [+0.0, +0.0] | +0.0 (+0%) [+0.0, +0.0] | +164.2 (+40%) [+164.2, +164.2] |
| 35KB | L1-classical | 1.17 / 1.17 / 1.17 / 1.17 / 2.26 | 347.8 | +0.0 (+0%) [+0.0, +0.0] | +0.0 (+0%) [+0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | +164.1 (+47%) [+164.1, +164.1] | 617.1 | -89.2 (-14%) [-89.2, -89.2] | -89.2 (-14%) [-89.2, -89.2] | +0.0 (+0%) [-0.0, +0.0] | +74.9 (+12%) [+74.9, +74.9] |
| 35KB | L1-pq-kex | 1.30 / 1.30 / 1.30 / 1.30 / 2.39 | 374.2 | +0.0 (+0%) [+0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | +164.2 (+44%) [+164.2, +164.2] | 643.5 | -89.2 (-14%) [-89.2, -89.2] | -89.2 (-14%) [-89.2, -89.2] | +0.0 (+0%) [-0.0, +0.0] | +75.0 (+12%) [+75.0, +75.0] |
| 35KB | L1-pq | 2.72 / 1.83 / 1.83 / 2.55 / 2.92 | 571.8 | -133.3 (-23%) [-133.3, -133.3] | -133.3 (-23%) [-133.3, -133.3] | -25.5 (-4%) [-25.6, -25.5] | +31.0 (+5%) [+31.0, +31.1] | 828.8 | -210.2 (-25%) [-210.2, -210.2] | -210.2 (-25%) [-210.2, -210.2] | -32.5 (-4%) [-32.5, -32.4] | -45.9 (-6%) [-45.9, -45.8] |
| 35KB | L3-classical | 1.21 / 1.21 / 1.21 / 1.21 / 2.31 | 351.6 | -0.0 (-0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, -0.0] | +164.7 (+47%) [+164.7, +164.7] | 620.9 | -89.2 (-14%) [-89.2, -89.2] | -89.2 (-14%) [-89.2, -89.2] | -0.0 (-0%) [-0.0, -0.0] | +75.4 (+12%) [+75.4, +75.5] |
| 35KB | L3-pq | 3.38 / 2.04 / 2.04 / 2.77 / 3.14 | 671.6 | -201.1 (-30%) [-201.2, -201.1] | -201.2 (-30%) [-201.2, -201.2] | -92.4 (-14%) [-92.4, -92.3] | -36.8 (-5%) [-36.9, -36.8] | 913.1 | -262.5 (-29%) [-262.6, -262.5] | -262.6 (-29%) [-262.6, -262.5] | -99.3 (-11%) [-99.4, -99.3] | -98.2 (-11%) [-98.3, -98.2] |
| 35KB | L5-classical | 1.26 / 1.26 / 1.26 / 1.26 / 2.36 | 355.9 | -0.0 (-0%) [-0.0, -0.0] | -0.0 (-0%) [-0.0, -0.0] | -0.0 (-0%) [-0.0, +0.0] | +165.5 (+47%) [+165.5, +165.5] | 625.2 | -89.2 (-14%) [-89.2, -89.2] | -89.2 (-14%) [-89.2, -89.2] | -0.0 (-0%) [-0.0, +0.0] | +76.3 (+12%) [+76.3, +76.3] |
| 35KB | L5-pq | 3.70 / 2.35 / 2.35 / 3.09 / 3.44 | 719.4 | -202.8 (-28%) [-202.9, -202.8] | -202.8 (-28%) [-202.9, -202.8] | -91.6 (-13%) [-91.6, -91.6] | -38.5 (-5%) [-38.6, -38.5] | 940.0 | -243.3 (-26%) [-243.4, -243.3] | -243.3 (-26%) [-243.4, -243.3] | -98.6 (-10%) [-98.6, -98.5] | -79.0 (-8%) [-79.1, -79.0] |
| 35KB | L3-pq-kex | 1.32 / 1.32 / 1.32 / 1.32 / 2.42 | 374.8 | -0.0 (-0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | +164.2 (+44%) [+164.2, +164.2] | 644.1 | -89.2 (-14%) [-89.2, -89.2] | -89.2 (-14%) [-89.2, -89.2] | +0.0 (+0%) [-0.0, +0.0] | +75.0 (+12%) [+75.0, +75.0] |
| 35KB | L5-pq-kex | 1.37 / 1.37 / 1.37 / 1.37 / 2.46 | 376.8 | +0.0 (+0%) [-0.0, +0.0] | +0.0 (+0%) [+0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | +164.2 (+44%) [+164.2, +164.2] | 646.2 | -89.2 (-14%) [-89.2, -89.2] | -89.2 (-14%) [-89.2, -89.2] | +0.0 (+0%) [-0.0, +0.0] | +75.0 (+12%) [+75.0, +75.0] |
| 100KB | L1-classical | 1.17 / 1.17 / 1.17 / 1.17 / 2.26 | 347.8 | +0.0 (+0%) [+0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | +164.1 (+47%) [+164.1, +164.1] | 985.8 | -108.8 (-11%) [-108.8, -108.8] | -108.8 (-11%) [-108.8, -108.8] | -0.0 (-0%) [-0.0, +0.0] | +55.3 (+6%) [+55.3, +55.4] |
| 100KB | L1-pq-kex | 1.30 / 1.30 / 1.30 / 1.30 / 2.39 | 374.2 | +0.0 (+0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | +164.2 (+44%) [+164.2, +164.2] | 1012.3 | -108.4 (-11%) [-108.4, -108.4] | -108.4 (-11%) [-108.4, -108.4] | +0.0 (+0%) [-0.0, +0.0] | +55.8 (+6%) [+55.8, +55.8] |
| 100KB | L1-pq | 2.72 / 1.83 / 1.83 / 2.55 / 2.92 | 571.9 | -133.3 (-23%) [-133.4, -133.3] | -133.3 (-23%) [-133.4, -133.3] | -25.6 (-4%) [-25.6, -25.5] | +31.0 (+5%) [+30.9, +31.0] | 1182.3 | -214.2 (-18%) [-214.2, -214.1] | -214.1 (-18%) [-214.2, -214.1] | -36.8 (-3%) [-36.9, -36.7] | -49.8 (-4%) [-49.9, -49.8] |
| 100KB | L3-classical | 1.21 / 1.21 / 1.21 / 1.21 / 2.31 | 351.6 | -0.0 (-0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | +164.7 (+47%) [+164.6, +164.7] | 989.7 | -108.8 (-11%) [-108.8, -108.8] | -108.8 (-11%) [-108.8, -108.8] | -0.0 (-0%) [-0.0, +0.0] | +55.9 (+6%) [+55.9, +55.9] |
| 100KB | L3-pq | 3.38 / 2.04 / 2.04 / 2.77 / 3.14 | 671.5 | -201.1 (-30%) [-201.2, -201.1] | -201.1 (-30%) [-201.2, -201.1] | -92.3 (-14%) [-92.4, -92.3] | -36.8 (-5%) [-36.9, -36.7] | 1262.2 | -262.2 (-21%) [-262.2, -262.1] | -262.2 (-21%) [-262.2, -262.1] | -99.3 (-8%) [-99.4, -99.2] | -97.8 (-8%) [-97.9, -97.7] |
| 100KB | L5-classical | 1.26 / 1.26 / 1.26 / 1.26 / 2.36 | 355.9 | -0.0 (-0%) [-0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | +165.5 (+47%) [+165.5, +165.5] | 994.0 | -108.8 (-11%) [-108.8, -108.8] | -108.8 (-11%) [-108.8, -108.8] | -0.0 (-0%) [-0.0, +0.0] | +56.7 (+6%) [+56.7, +56.8] |
| 100KB | L5-pq | 3.70 / 2.35 / 2.35 / 3.09 / 3.44 | 719.5 | -202.9 (-28%) [-203.0, -202.8] | -202.9 (-28%) [-203.0, -202.8] | -91.6 (-13%) [-91.7, -91.5] | -38.6 (-5%) [-38.7, -38.5] | 1289.3 | -243.0 (-19%) [-243.1, -242.9] | -243.0 (-19%) [-243.1, -242.9] | -98.2 (-8%) [-98.3, -98.1] | -78.7 (-6%) [-78.8, -78.6] |
| 100KB | L3-pq-kex | 1.32 / 1.32 / 1.32 / 1.32 / 2.42 | 374.8 | -0.0 (-0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | +164.2 (+44%) [+164.2, +164.3] | 1012.8 | -108.4 (-11%) [-108.4, -108.4] | -108.4 (-11%) [-108.4, -108.4] | +0.0 (+0%) [-0.0, +0.0] | +55.9 (+6%) [+55.8, +55.9] |
| 100KB | L5-pq-kex | 1.37 / 1.37 / 1.37 / 1.37 / 2.46 | 376.8 | +0.0 (+0%) [-0.0, +0.0] | +0.0 (+0%) [+0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | +164.2 (+44%) [+164.2, +164.2] | 1014.9 | -108.4 (-11%) [-108.4, -108.4] | -108.4 (-11%) [-108.4, -108.4] | +0.0 (+0%) [-0.0, +0.0] | +55.8 (+5%) [+55.8, +55.8] |
| 1MB | L1-classical | 1.17 / 1.17 / 1.17 / 1.17 / 2.26 | 347.8 | +0.0 (+0%) [+0.0, +0.0] | +0.0 (+0%) [+0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | +164.1 (+47%) [+164.1, +164.1] | 6085.1 | -76.6 (-1%) [-76.7, -76.6] | -76.6 (-1%) [-76.7, -76.6] | +0.0 (+0%) [-0.0, +0.0] | +87.5 (+1%) [+87.4, +87.5] |
| 1MB | L1-pq-kex | 1.30 / 1.30 / 1.30 / 1.30 / 2.39 | 374.2 | +0.0 (+0%) [-0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | +164.2 (+44%) [+164.2, +164.2] | 6111.5 | -76.3 (-1%) [-76.3, -76.2] | -76.3 (-1%) [-76.3, -76.2] | +0.0 (+0%) [-0.0, +0.0] | +88.0 (+1%) [+88.0, +88.0] |
| 1MB | L1-pq | 2.72 / 1.83 / 1.83 / 2.55 / 2.92 | 571.8 | -133.3 (-23%) [-133.3, -133.2] | -133.3 (-23%) [-133.3, -133.2] | -25.5 (-4%) [-25.6, -25.5] | +31.0 (+5%) [+31.0, +31.1] | 6270.3 | -170.7 (-3%) [-170.8, -170.7] | -170.7 (-3%) [-170.8, -170.7] | -48.4 (-1%) [-48.5, -48.3] | -6.4 (-0%) [-6.5, -6.3] |
| 1MB | L3-classical | 1.21 / 1.21 / 1.21 / 1.21 / 2.31 | 351.6 | -0.0 (-0%) [-0.0, -0.0] | -0.0 (-0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | +164.7 (+47%) [+164.6, +164.7] | 6088.9 | -76.7 (-1%) [-76.7, -76.7] | -76.7 (-1%) [-76.7, -76.7] | -0.0 (-0%) [-0.0, +0.0] | +88.0 (+1%) [+88.0, +88.0] |
| 1MB | L3-pq | 3.38 / 2.04 / 2.04 / 2.77 / 3.14 | 671.5 | -201.1 (-30%) [-201.2, -201.0] | -201.1 (-30%) [-201.2, -201.1] | -92.3 (-14%) [-92.4, -92.2] | -36.8 (-5%) [-36.9, -36.7] | 6387.3 | -255.9 (-4%) [-255.9, -255.8] | -255.9 (-4%) [-255.9, -255.8] | -101.8 (-2%) [-101.9, -101.7] | -91.6 (-1%) [-91.6, -91.5] |
| 1MB | L5-classical | 1.26 / 1.26 / 1.26 / 1.26 / 2.36 | 355.9 | -0.0 (-0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | +165.5 (+47%) [+165.5, +165.5] | 6093.2 | -76.7 (-1%) [-76.7, -76.6] | -76.7 (-1%) [-76.7, -76.6] | +0.0 (+0%) [-0.0, +0.0] | +88.9 (+1%) [+88.8, +88.9] |
| 1MB | L5-pq | 3.70 / 2.35 / 2.35 / 3.09 / 3.44 | 719.5 | -202.9 (-28%) [-203.0, -202.9] | -202.9 (-28%) [-203.0, -202.8] | -91.7 (-13%) [-91.7, -91.6] | -38.6 (-5%) [-38.7, -38.5] | 6406.9 | -229.3 (-4%) [-229.4, -229.3] | -229.3 (-4%) [-229.4, -229.2] | -102.0 (-2%) [-102.1, -101.9] | -65.0 (-1%) [-65.1, -64.9] |
| 1MB | L3-pq-kex | 1.32 / 1.32 / 1.32 / 1.32 / 2.42 | 374.8 | -0.0 (-0%) [-0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | +0.0 (+0%) [+0.0, +0.0] | +164.2 (+44%) [+164.2, +164.2] | 6112.1 | -76.3 (-1%) [-76.3, -76.3] | -76.3 (-1%) [-76.3, -76.2] | +0.0 (+0%) [+0.0, +0.0] | +88.0 (+1%) [+87.9, +88.0] |
| 1MB | L5-pq-kex | 1.37 / 1.37 / 1.37 / 1.37 / 2.46 | 376.9 | -0.0 (-0%) [-0.0, -0.0] | +0.0 (+0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | +164.2 (+44%) [+164.2, +164.2] | 6114.2 | -76.3 (-1%) [-76.3, -76.3] | -76.3 (-1%) [-76.3, -76.2] | -0.0 (-0%) [-0.0, +0.0] | +87.9 (+1%) [+87.9, +88.0] |

### longhaul (200 ms RTT, 100 Mbit/s down, 100 Mbit/s up)

| Size | Suite | Handshake (RTTs) | TTFB strict | Δ TTFB lax | Δ TTFB padded | Δ TTFB token | Δ TTFB retry | TTLB strict | Δ TTLB lax | Δ TTLB padded | Δ TTLB token | Δ TTLB retry |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| 1KB | L1-classical | 1.01 / 1.01 / 1.01 / 1.01 / 2.01 | 401.9 | -0.0 (-0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | +200.3 (+50%) [+200.3, +200.4] | 401.9 | -0.0 (-0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | +200.3 (+50%) [+200.3, +200.4] |
| 1KB | L1-pq-kex | 1.01 / 1.01 / 1.01 / 1.01 / 2.01 | 402.1 | +0.0 (+0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, -0.0] | +200.4 (+50%) [+200.4, +200.4] | 402.2 | +0.0 (+0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, -0.0] | +200.4 (+50%) [+200.4, +200.4] |
| 1KB | L1-pq | 2.02 / 1.02 / 1.02 / 2.01 / 2.02 | 603.6 | -199.9 (-33%) [-199.9, -199.8] | -199.9 (-33%) [-199.9, -199.8] | -0.4 (-0%) [-0.4, -0.4] | +0.6 (+0%) [+0.5, +0.6] | 603.6 | -199.9 (-33%) [-199.9, -199.8] | -199.9 (-33%) [-199.9, -199.8] | -0.4 (-0%) [-0.4, -0.4] | +0.6 (+0%) [+0.5, +0.6] |
| 1KB | L3-classical | 1.03 / 1.03 / 1.03 / 1.03 / 2.03 | 406.1 | -0.0 (-0%) [-0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | +200.9 (+49%) [+200.9, +200.9] | 406.1 | -0.0 (-0%) [-0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | +200.9 (+49%) [+200.9, +200.9] |
| 1KB | L3-pq | 3.02 / 1.02 / 1.02 / 2.02 / 2.02 | 803.7 | -399.0 (-50%) [-399.1, -399.0] | -399.1 (-50%) [-399.1, -399.0] | -199.7 (-25%) [-199.7, -199.6] | -198.6 (-25%) [-198.7, -198.6] | 803.7 | -399.0 (-50%) [-399.1, -399.0] | -399.1 (-50%) [-399.1, -399.0] | -199.7 (-25%) [-199.7, -199.6] | -198.6 (-25%) [-198.7, -198.6] |
| 1KB | L5-classical | 1.06 / 1.06 / 1.06 / 1.06 / 2.07 | 413.1 | +0.0 (+0%) [-0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | +0.0 (+0%) [+0.0, +0.0] | +201.8 (+49%) [+201.7, +201.8] | 413.1 | +0.0 (+0%) [-0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | +0.0 (+0%) [+0.0, +0.0] | +201.8 (+49%) [+201.7, +201.8] |
| 1KB | L5-pq | 3.02 / 1.03 / 1.03 / 2.02 / 2.03 | 804.9 | -399.0 (-50%) [-399.0, -399.0] | -399.0 (-50%) [-399.0, -398.9] | -199.6 (-25%) [-199.6, -199.5] | -198.6 (-25%) [-198.6, -198.5] | 804.9 | -399.0 (-50%) [-399.0, -399.0] | -399.0 (-50%) [-399.0, -398.9] | -199.6 (-25%) [-199.6, -199.5] | -198.6 (-25%) [-198.6, -198.5] |
| 1KB | L3-pq-kex | 1.02 / 1.02 / 1.02 / 1.02 / 2.02 | 404.3 | +0.0 (+0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, -0.0] | -0.0 (-0%) [-0.0, +0.0] | +200.4 (+50%) [+200.4, +200.4] | 404.3 | +0.0 (+0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, -0.0] | -0.0 (-0%) [-0.0, +0.0] | +200.4 (+50%) [+200.4, +200.4] |
| 1KB | L5-pq-kex | 1.04 / 1.04 / 1.04 / 1.04 / 2.04 | 407.8 | -0.0 (-0%) [-0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | +200.4 (+49%) [+200.4, +200.4] | 407.8 | -0.0 (-0%) [-0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | +200.4 (+49%) [+200.4, +200.4] |
| 8KB | L1-classical | 1.01 / 1.01 / 1.01 / 1.01 / 2.01 | 401.9 | -0.0 (-0%) [-0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | +200.3 (+50%) [+200.3, +200.3] | 402.5 | -0.0 (-0%) [-0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | +200.3 (+50%) [+200.3, +200.3] |
| 8KB | L1-pq-kex | 1.01 / 1.01 / 1.01 / 1.01 / 2.01 | 402.2 | +0.0 (+0%) [-0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | +200.4 (+50%) [+200.4, +200.4] | 402.7 | +0.0 (+0%) [-0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | +200.4 (+50%) [+200.4, +200.4] |
| 8KB | L1-pq | 2.02 / 1.02 / 1.02 / 2.01 / 2.02 | 603.6 | -199.8 (-33%) [-199.9, -199.8] | -199.8 (-33%) [-199.9, -199.8] | -0.4 (-0%) [-0.4, -0.4] | +0.6 (+0%) [+0.5, +0.6] | 604.2 | -199.9 (-33%) [-199.9, -199.8] | -199.8 (-33%) [-199.9, -199.8] | -0.4 (-0%) [-0.4, -0.4] | +0.6 (+0%) [+0.5, +0.6] |
| 8KB | L3-classical | 1.03 / 1.03 / 1.03 / 1.03 / 2.03 | 406.1 | +0.0 (+0%) [-0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | +200.9 (+49%) [+200.9, +200.9] | 406.7 | -0.0 (-0%) [-0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | +200.9 (+49%) [+200.9, +200.9] |
| 8KB | L3-pq | 3.02 / 1.02 / 1.02 / 2.02 / 2.02 | 803.8 | -399.1 (-50%) [-399.1, -399.0] | -399.1 (-50%) [-399.1, -399.0] | -199.7 (-25%) [-199.7, -199.6] | -198.7 (-25%) [-198.7, -198.7] | 804.3 | -399.1 (-50%) [-399.1, -399.0] | -399.1 (-50%) [-399.1, -399.0] | -199.7 (-25%) [-199.7, -199.6] | -198.7 (-25%) [-198.7, -198.7] |
| 8KB | L5-classical | 1.06 / 1.06 / 1.06 / 1.06 / 2.07 | 413.1 | +0.0 (+0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | +201.7 (+49%) [+201.7, +201.8] | 413.7 | +0.0 (+0%) [-0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | +201.7 (+49%) [+201.7, +201.8] |
| 8KB | L5-pq | 3.02 / 1.03 / 1.03 / 2.02 / 2.03 | 804.9 | -399.0 (-50%) [-399.0, -399.0] | -398.9 (-50%) [-399.0, -398.9] | -199.6 (-25%) [-199.6, -199.5] | -198.5 (-25%) [-198.6, -198.5] | 805.5 | -399.0 (-50%) [-399.0, -399.0] | -398.9 (-50%) [-399.0, -398.9] | -199.6 (-25%) [-199.6, -199.5] | -198.5 (-25%) [-198.6, -198.5] |
| 8KB | L3-pq-kex | 1.02 / 1.02 / 1.02 / 1.02 / 2.02 | 404.3 | +0.0 (+0%) [+0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | +200.4 (+50%) [+200.4, +200.4] | 404.9 | +0.0 (+0%) [+0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | +200.4 (+50%) [+200.4, +200.4] |
| 8KB | L5-pq-kex | 1.04 / 1.04 / 1.04 / 1.04 / 2.04 | 407.8 | -0.0 (-0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | +200.4 (+49%) [+200.4, +200.4] | 408.4 | -0.0 (-0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | +200.4 (+49%) [+200.4, +200.4] |
| 35KB | L1-classical | 1.01 / 1.01 / 1.01 / 1.01 / 2.01 | 401.9 | -0.0 (-0%) [-0.0, -0.0] | -0.0 (-0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, -0.0] | +200.3 (+50%) [+200.3, +200.3] | 604.0 | -199.2 (-33%) [-199.2, -199.2] | -199.2 (-33%) [-199.2, -199.2] | -0.0 (-0%) [-0.0, -0.0] | +1.1 (+0%) [+1.1, +1.1] |
| 35KB | L1-pq-kex | 1.01 / 1.01 / 1.01 / 1.01 / 2.01 | 402.2 | -0.0 (-0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, -0.0] | +200.4 (+50%) [+200.4, +200.4] | 604.3 | -199.2 (-33%) [-199.2, -199.2] | -199.2 (-33%) [-199.2, -199.2] | -0.0 (-0%) [-0.0, +0.0] | +1.2 (+0%) [+1.2, +1.2] |
| 35KB | L1-pq | 2.02 / 1.02 / 1.02 / 2.01 / 2.02 | 603.6 | -199.9 (-33%) [-199.9, -199.8] | -199.9 (-33%) [-199.9, -199.8] | -0.4 (-0%) [-0.4, -0.4] | +0.6 (+0%) [+0.5, +0.6] | 805.7 | -399.1 (-50%) [-399.1, -399.1] | -399.1 (-50%) [-399.1, -399.1] | -0.8 (-0%) [-0.9, -0.8] | -198.7 (-25%) [-198.7, -198.6] |
| 35KB | L3-classical | 1.03 / 1.03 / 1.03 / 1.03 / 2.03 | 406.1 | +0.0 (+0%) [-0.0, +0.0] | +0.0 (+0%) [+0.0, +0.0] | +0.0 (+0%) [+0.0, +0.0] | +200.9 (+49%) [+200.9, +200.9] | 608.2 | -199.2 (-33%) [-199.2, -199.2] | -199.2 (-33%) [-199.2, -199.2] | +0.0 (+0%) [-0.0, +0.0] | +1.7 (+0%) [+1.6, +1.7] |
| 35KB | L3-pq | 3.02 / 1.02 / 1.02 / 2.02 / 2.02 | 803.7 | -399.1 (-50%) [-399.1, -399.0] | -399.0 (-50%) [-399.1, -399.0] | -199.6 (-25%) [-199.7, -199.6] | -198.6 (-25%) [-198.7, -198.6] | 1005.6 | -598.1 (-59%) [-598.1, -598.0] | -598.0 (-59%) [-598.1, -598.0] | -199.8 (-20%) [-199.9, -199.8] | -397.6 (-40%) [-397.6, -397.6] |
| 35KB | L5-classical | 1.06 / 1.06 / 1.06 / 1.06 / 2.07 | 413.2 | +0.0 (+0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | +201.7 (+49%) [+201.7, +201.7] | 615.3 | -199.2 (-32%) [-199.2, -199.2] | -199.2 (-32%) [-199.2, -199.2] | +0.0 (+0%) [-0.0, +0.0] | +2.5 (+0%) [+2.5, +2.5] |
| 35KB | L5-pq | 3.02 / 1.03 / 1.03 / 2.02 / 2.03 | 804.9 | -399.0 (-50%) [-399.0, -398.9] | -399.0 (-50%) [-399.0, -398.9] | -199.5 (-25%) [-199.6, -199.5] | -198.5 (-25%) [-198.6, -198.5] | 1006.3 | -597.5 (-59%) [-597.5, -597.4] | -597.4 (-59%) [-597.5, -597.4] | -199.7 (-20%) [-199.8, -199.7] | -397.0 (-39%) [-397.1, -397.0] |
| 35KB | L3-pq-kex | 1.02 / 1.02 / 1.02 / 1.02 / 2.02 | 404.3 | -0.0 (-0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, -0.0] | +0.0 (+0%) [-0.0, +0.0] | +200.4 (+50%) [+200.4, +200.4] | 606.4 | -199.2 (-33%) [-199.2, -199.2] | -199.2 (-33%) [-199.2, -199.2] | -0.0 (-0%) [-0.0, +0.0] | +1.2 (+0%) [+1.2, +1.2] |
| 35KB | L5-pq-kex | 1.04 / 1.04 / 1.04 / 1.04 / 2.04 | 407.8 | +0.0 (+0%) [-0.0, +0.0] | +0.0 (+0%) [+0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | +200.4 (+49%) [+200.4, +200.4] | 609.9 | -199.2 (-33%) [-199.2, -199.2] | -199.2 (-33%) [-199.2, -199.2] | +0.0 (+0%) [-0.0, +0.0] | +1.2 (+0%) [+1.2, +1.2] |
| 100KB | L1-classical | 1.01 / 1.01 / 1.01 / 1.01 / 2.01 | 402.0 | -0.0 (-0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | +200.3 (+50%) [+200.3, +200.4] | 1003.6 | -396.2 (-39%) [-396.2, -396.2] | -396.2 (-39%) [-396.2, -396.2] | -0.0 (-0%) [-0.0, +0.0] | -195.8 (-20%) [-195.9, -195.8] |
| 100KB | L1-pq-kex | 1.01 / 1.01 / 1.01 / 1.01 / 2.01 | 402.2 | -0.0 (-0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | +200.4 (+50%) [+200.4, +200.4] | 1003.8 | -396.2 (-39%) [-396.2, -396.2] | -396.2 (-39%) [-396.2, -396.2] | +0.0 (+0%) [-0.0, +0.0] | -195.7 (-19%) [-195.8, -195.7] |
| 100KB | L1-pq | 2.02 / 1.02 / 1.02 / 2.01 / 2.02 | 603.7 | -199.9 (-33%) [-199.9, -199.8] | -199.8 (-33%) [-199.9, -199.8] | -0.4 (-0%) [-0.5, -0.3] | +0.6 (+0%) [+0.5, +0.6] | 1205.3 | -596.0 (-49%) [-596.1, -595.9] | -596.0 (-49%) [-596.1, -595.9] | -197.5 (-16%) [-197.5, -197.4] | -395.6 (-33%) [-395.7, -395.5] |
| 100KB | L3-classical | 1.03 / 1.03 / 1.03 / 1.03 / 2.03 | 406.1 | +0.0 (+0%) [-0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | +200.9 (+49%) [+200.9, +200.9] | 1007.7 | -396.2 (-39%) [-396.2, -396.1] | -396.2 (-39%) [-396.2, -396.1] | +0.0 (+0%) [-0.0, +0.0] | -195.3 (-19%) [-195.3, -195.2] |
| 100KB | L3-pq | 3.02 / 1.02 / 1.02 / 2.02 / 2.02 | 803.8 | -399.1 (-50%) [-399.2, -399.0] | -399.1 (-50%) [-399.2, -399.0] | -199.7 (-25%) [-199.8, -199.6] | -198.7 (-25%) [-198.8, -198.6] | 1208.8 | -598.7 (-50%) [-598.7, -598.6] | -598.6 (-50%) [-598.7, -598.6] | -200.3 (-17%) [-200.4, -200.2] | -398.2 (-33%) [-398.3, -398.1] |
| 100KB | L5-classical | 1.06 / 1.06 / 1.06 / 1.06 / 2.07 | 413.1 | +0.0 (+0%) [+0.0, +0.1] | +0.0 (+0%) [-0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | +201.8 (+49%) [+201.8, +201.8] | 1014.8 | -396.1 (-39%) [-396.2, -396.1] | -396.2 (-39%) [-396.2, -396.1] | -0.0 (-0%) [-0.0, +0.0] | -194.4 (-19%) [-194.5, -194.4] |
| 100KB | L5-pq | 3.02 / 1.03 / 1.03 / 2.02 / 2.03 | 804.9 | -399.0 (-50%) [-399.1, -398.9] | -398.9 (-50%) [-399.0, -398.8] | -199.5 (-25%) [-199.6, -199.4] | -198.5 (-25%) [-198.6, -198.4] | 1208.6 | -597.2 (-49%) [-597.3, -597.2] | -597.1 (-49%) [-597.2, -597.0] | -200.1 (-17%) [-200.2, -200.0] | -396.7 (-33%) [-396.8, -396.6] |
| 100KB | L3-pq-kex | 1.02 / 1.02 / 1.02 / 1.02 / 2.02 | 404.3 | +0.0 (+0%) [+0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | +0.0 (+0%) [+0.0, +0.0] | +200.4 (+50%) [+200.4, +200.5] | 1005.9 | -396.2 (-39%) [-396.2, -396.1] | -396.2 (-39%) [-396.2, -396.2] | +0.0 (+0%) [-0.0, +0.0] | -195.8 (-19%) [-195.8, -195.7] |
| 100KB | L5-pq-kex | 1.04 / 1.04 / 1.04 / 1.04 / 2.04 | 407.8 | +0.0 (+0%) [-0.0, +0.0] | +0.1 (+0%) [+0.0, +0.1] | +0.0 (+0%) [-0.0, +0.1] | +200.4 (+49%) [+200.4, +200.5] | 1009.5 | -396.2 (-39%) [-396.2, -396.2] | -396.2 (-39%) [-396.2, -396.1] | -0.0 (-0%) [-0.0, +0.0] | -195.8 (-19%) [-195.8, -195.7] |
| 1MB | L1-classical | 1.01 / 1.01 / 1.01 / 1.01 / 2.01 | 402.1 | +0.0 (+0%) [+0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | +200.3 (+50%) [+200.3, +200.3] | 1619.4 | -380.6 (-24%) [-380.6, -380.6] | -380.6 (-24%) [-380.7, -380.6] | -0.0 (-0%) [-0.0, +0.0] | -180.3 (-11%) [-180.4, -180.3] |
| 1MB | L1-pq-kex | 1.01 / 1.01 / 1.01 / 1.01 / 2.01 | 402.3 | +0.0 (+0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | +200.4 (+50%) [+200.4, +200.5] | 1619.6 | -380.6 (-24%) [-380.6, -380.6] | -380.6 (-24%) [-380.6, -380.6] | -0.0 (-0%) [-0.1, +0.0] | -180.2 (-11%) [-180.2, -180.1] |
| 1MB | L1-pq | 2.02 / 1.02 / 1.02 / 2.01 / 2.02 | 603.8 | -199.9 (-33%) [-199.9, -199.8] | -199.8 (-33%) [-199.9, -199.8] | -0.4 (-0%) [-0.5, -0.4] | +0.5 (+0%) [+0.5, +0.6] | 1821.1 | -580.5 (-32%) [-580.5, -580.4] | -580.4 (-32%) [-580.5, -580.4] | -178.4 (-10%) [-178.7, -175.9] | -380.0 (-21%) [-380.1, -380.0] |
| 1MB | L3-classical | 1.03 / 1.03 / 1.03 / 1.03 / 2.03 | 406.3 | +0.0 (+0%) [-0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | +200.9 (+49%) [+200.9, +200.9] | 1623.6 | -380.6 (-23%) [-380.6, -380.6] | -380.6 (-23%) [-380.7, -380.6] | -0.0 (-0%) [-0.1, +0.0] | -179.7 (-11%) [-179.7, -179.6] |
| 1MB | L3-pq | 3.02 / 1.02 / 1.02 / 2.02 / 2.02 | 803.9 | -399.0 (-50%) [-399.1, -398.9] | -399.1 (-50%) [-399.2, -399.0] | -199.7 (-25%) [-199.8, -199.6] | -198.6 (-25%) [-198.7, -198.6] | 2006.8 | -765.3 (-38%) [-765.4, -765.1] | -765.3 (-38%) [-765.4, -765.2] | -363.9 (-18%) [-364.0, -363.7] | -564.9 (-28%) [-565.1, -564.8] |
| 1MB | L5-classical | 1.06 / 1.06 / 1.06 / 1.06 / 2.07 | 413.3 | -0.0 (-0%) [-0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | +201.8 (+49%) [+201.7, +201.8] | 1630.6 | -380.6 (-23%) [-380.7, -380.6] | -380.6 (-23%) [-380.7, -380.6] | +0.0 (+0%) [-0.0, +0.1] | -178.9 (-11%) [-178.9, -178.8] |
| 1MB | L5-pq | 3.02 / 1.03 / 1.03 / 2.02 / 2.03 | 805.0 | -399.0 (-50%) [-399.1, -398.9] | -398.9 (-50%) [-399.0, -398.8] | -199.5 (-25%) [-199.6, -199.4] | -198.5 (-25%) [-198.6, -198.4] | 1836.8 | -594.1 (-32%) [-594.2, -594.0] | -594.0 (-32%) [-594.1, -593.9] | -206.4 (-11%) [-206.5, -206.2] | -393.6 (-21%) [-393.7, -393.5] |
| 1MB | L3-pq-kex | 1.02 / 1.02 / 1.02 / 1.02 / 2.02 | 404.5 | +0.0 (+0%) [-0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | +200.4 (+50%) [+200.4, +200.4] | 1621.8 | -380.6 (-23%) [-380.7, -380.6] | -380.6 (-23%) [-380.7, -380.6] | -0.1 (-0%) [-0.1, -0.0] | -180.2 (-11%) [-180.3, -180.2] |
| 1MB | L5-pq-kex | 1.04 / 1.04 / 1.04 / 1.04 / 2.04 | 408.0 | -0.0 (-0%) [-0.0, +0.0] | +0.0 (+0%) [-0.0, +0.1] | -0.0 (-0%) [-0.0, +0.0] | +200.4 (+49%) [+200.3, +200.4] | 1625.3 | -380.6 (-23%) [-380.7, -380.6] | -380.6 (-23%) [-380.6, -380.6] | -0.0 (-0%) [-0.1, +0.0] | -180.3 (-11%) [-180.3, -180.2] |

## Experiment "webpki-baselines"

p50 [p75, p90] in milliseconds. Δ is the difference of medians to the classical suite of the same level, with a bootstrap 95% confidence interval.

### broadband (30 ms RTT, 100 Mbit/s down, 20 Mbit/s up), 1KB response, strict (amplification factor 3, initial window 10 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 31.6 | 62.6 [62.7, 62.8] | 62.6 [62.7, 62.8] |  |  | 300 |
| L1-classical-ecdsa | X25519 | ecdsa-p256 | 1691 | 31.7 | 62.7 [62.8, 62.9] | 62.7 [62.8, 62.9] | +0.1 (+0%) [+0.1, +0.1] | +0.1 (+0%) [+0.1, +0.1] | 300 |
| L1-classical-rsa2048 | X25519 | rsa-2048 | 2469 | 32.5 | 63.5 [63.5, 63.6] | 63.5 [63.6, 63.6] | +0.8 (+1%) [+0.5, +0.9] | +0.8 (+1%) [+0.5, +0.9] | 300 |
| L1-classical-rsa | X25519 | rsa-3072 | 2981 | 65.2 | 95.7 [95.8, 96.0] | 95.7 [95.8, 96.0] | +33.1 (+53%) [+33.1, +33.1] | +33.1 (+53%) [+33.1, +33.1] | 300 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 64.4 | 94.9 [95.1, 95.3] | 94.9 [95.1, 95.3] | +32.2 (+51%) [+32.2, +32.3] | +32.3 (+51%) [+32.2, +32.3] | 300 |

### broadband (30 ms RTT, 100 Mbit/s down, 20 Mbit/s up), 1KB response, lax (amplification factor 20, initial window 30 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 31.6 | 62.6 [62.7, 62.8] | 62.6 [62.7, 62.8] |  |  | 300 |
| L1-classical-ecdsa | X25519 | ecdsa-p256 | 1691 | 31.7 | 62.7 [62.8, 62.9] | 62.7 [62.8, 62.9] | +0.1 (+0%) [+0.1, +0.1] | +0.1 (+0%) [+0.1, +0.1] | 300 |
| L1-classical-rsa2048 | X25519 | rsa-2048 | 2469 | 32.5 | 63.2 [63.5, 63.7] | 63.2 [63.5, 63.7] | +0.5 (+1%) [+0.5, +0.7] | +0.5 (+1%) [+0.5, +0.7] | 300 |
| L1-classical-rsa | X25519 | rsa-3072 | 2981 | 34.7 | 65.2 [65.3, 65.7] | 65.2 [65.3, 65.7] | +2.6 (+4%) [+2.6, +2.6] | +2.6 (+4%) [+2.6, +2.6] | 300 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 34.0 | 64.5 [64.7, 64.9] | 64.5 [64.7, 64.9] | +1.9 (+3%) [+1.9, +1.9] | +1.9 (+3%) [+1.9, +1.9] | 300 |

### broadband (30 ms RTT, 100 Mbit/s down, 20 Mbit/s up), 1KB response, padded (amplification factor 6, initial window 30 packets, client first flight padded per suite)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 31.6 | 62.6 [62.7, 62.8] | 62.6 [62.7, 62.8] |  |  | 300 |
| L1-classical-ecdsa | X25519 | ecdsa-p256 | 1691 | 31.7 | 62.7 [62.8, 62.9] | 62.7 [62.8, 62.9] | +0.1 (+0%) [+0.1, +0.1] | +0.1 (+0%) [+0.1, +0.1] | 300 |
| L1-classical-rsa2048 | X25519 | rsa-2048 | 2469 | 32.5 | 63.5 [63.6, 63.7] | 63.5 [63.6, 63.7] | +0.8 (+1%) [+0.8, +0.9] | +0.8 (+1%) [+0.8, +0.9] | 300 |
| L1-classical-rsa | X25519 | rsa-3072 | 2981 | 34.6 | 65.2 [65.3, 65.8] | 65.2 [65.3, 65.8] | +2.6 (+4%) [+2.5, +2.6] | +2.6 (+4%) [+2.5, +2.6] | 300 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 34.0 | 64.5 [64.7, 64.9] | 64.5 [64.7, 64.9] | +1.9 (+3%) [+1.9, +1.9] | +1.9 (+3%) [+1.9, +1.9] | 300 |

### broadband (30 ms RTT, 100 Mbit/s down, 20 Mbit/s up), 1KB response, token (address validated by a token (emulated: amplification factor 1000), initial window 10 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 31.6 | 62.6 [62.7, 62.8] | 62.6 [62.7, 62.8] |  |  | 300 |
| L1-classical-ecdsa | X25519 | ecdsa-p256 | 1691 | 31.7 | 62.7 [62.8, 62.8] | 62.7 [62.8, 62.8] | +0.1 (+0%) [+0.1, +0.1] | +0.1 (+0%) [+0.1, +0.1] | 300 |
| L1-classical-rsa2048 | X25519 | rsa-2048 | 2469 | 32.5 | 63.2 [63.5, 63.7] | 63.2 [63.5, 63.7] | +0.6 (+1%) [+0.5, +0.8] | +0.6 (+1%) [+0.5, +0.8] | 300 |
| L1-classical-rsa | X25519 | rsa-3072 | 2981 | 34.6 | 65.2 [65.2, 65.7] | 65.2 [65.2, 65.7] | +2.6 (+4%) [+2.5, +2.6] | +2.6 (+4%) [+2.5, +2.6] | 300 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 64.0 | 94.6 [94.7, 95.0] | 94.6 [94.7, 95.0] | +31.9 (+51%) [+31.9, +32.0] | +31.9 (+51%) [+31.9, +32.0] | 300 |

### broadband (30 ms RTT, 100 Mbit/s down, 20 Mbit/s up), 1KB response, retry (address validated by a Retry, initial window 30 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 62.3 | 93.3 [93.4, 93.5] | 93.3 [93.4, 93.5] |  |  | 300 |
| L1-classical-ecdsa | X25519 | ecdsa-p256 | 1691 | 62.4 | 93.4 [93.5, 93.7] | 93.4 [93.5, 93.7] | +0.1 (+0%) [+0.1, +0.1] | +0.1 (+0%) [+0.1, +0.1] | 300 |
| L1-classical-rsa2048 | X25519 | rsa-2048 | 2469 | 63.2 | 93.9 [94.2, 94.3] | 93.9 [94.2, 94.3] | +0.5 (+1%) [+0.5, +0.6] | +0.5 (+1%) [+0.5, +0.6] | 300 |
| L1-classical-rsa | X25519 | rsa-3072 | 2981 | 65.3 | 95.9 [95.9, 96.1] | 95.9 [95.9, 96.1] | +2.5 (+3%) [+2.5, +2.6] | +2.5 (+3%) [+2.5, +2.6] | 300 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 64.8 | 95.3 [95.5, 95.7] | 95.3 [95.5, 95.7] | +2.0 (+2%) [+2.0, +2.0] | +2.0 (+2%) [+2.0, +2.0] | 300 |

### broadband (30 ms RTT, 100 Mbit/s down, 20 Mbit/s up), 35KB response, strict (amplification factor 3, initial window 10 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 31.6 | 62.7 [62.7, 62.8] | 94.7 [94.7, 94.9] |  |  | 300 |
| L1-classical-ecdsa | X25519 | ecdsa-p256 | 1691 | 31.7 | 62.7 [62.8, 62.9] | 94.8 [94.8, 95.0] | +0.1 (+0%) [+0.1, +0.1] | +0.1 (+0%) [+0.1, +0.1] | 300 |
| L1-classical-rsa2048 | X25519 | rsa-2048 | 2469 | 32.5 | 63.3 [63.6, 63.7] | 95.3 [95.6, 95.8] | +0.6 (+1%) [+0.5, +0.9] | +0.6 (+1%) [+0.5, +0.8] | 300 |
| L1-classical-rsa | X25519 | rsa-3072 | 2981 | 65.2 | 95.8 [95.8, 96.1] | 127.8 [127.9, 128.1] | +33.1 (+53%) [+33.1, +33.1] | +33.1 (+35%) [+33.1, +33.1] | 300 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 64.4 | 94.9 [95.1, 95.3] | 126.9 [127.1, 127.3] | +32.3 (+51%) [+32.2, +32.3] | +32.2 (+34%) [+32.1, +32.2] | 300 |

### broadband (30 ms RTT, 100 Mbit/s down, 20 Mbit/s up), 35KB response, lax (amplification factor 20, initial window 30 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 31.6 | 62.7 [62.7, 62.8] | 65.5 [65.6, 65.7] |  |  | 300 |
| L1-classical-ecdsa | X25519 | ecdsa-p256 | 1691 | 31.7 | 62.7 [62.8, 62.8] | 65.6 [65.7, 65.7] | +0.1 (+0%) [+0.1, +0.1] | +0.1 (+0%) [+0.1, +0.1] | 300 |
| L1-classical-rsa2048 | X25519 | rsa-2048 | 2469 | 32.5 | 63.2 [63.6, 63.6] | 66.1 [66.4, 66.5] | +0.6 (+1%) [+0.5, +0.8] | +0.5 (+1%) [+0.5, +0.8] | 300 |
| L1-classical-rsa | X25519 | rsa-3072 | 2981 | 34.7 | 65.2 [65.3, 65.8] | 68.1 [68.2, 68.7] | +2.6 (+4%) [+2.6, +2.6] | +2.6 (+4%) [+2.6, +2.6] | 300 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 34.0 | 64.6 [64.7, 65.0] | 67.4 [67.6, 67.8] | +1.9 (+3%) [+1.9, +1.9] | +1.9 (+3%) [+1.9, +1.9] | 300 |

### broadband (30 ms RTT, 100 Mbit/s down, 20 Mbit/s up), 35KB response, padded (amplification factor 6, initial window 30 packets, client first flight padded per suite)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 31.6 | 62.7 [62.7, 62.8] | 65.5 [65.6, 65.7] |  |  | 300 |
| L1-classical-ecdsa | X25519 | ecdsa-p256 | 1691 | 31.7 | 62.7 [62.8, 62.9] | 65.6 [65.7, 65.8] | +0.1 (+0%) [+0.1, +0.1] | +0.1 (+0%) [+0.1, +0.1] | 300 |
| L1-classical-rsa2048 | X25519 | rsa-2048 | 2469 | 32.5 | 63.2 [63.6, 63.6] | 66.1 [66.4, 66.5] | +0.5 (+1%) [+0.5, +0.6] | +0.5 (+1%) [+0.5, +0.6] | 300 |
| L1-classical-rsa | X25519 | rsa-3072 | 2981 | 34.6 | 65.2 [65.3, 65.7] | 68.1 [68.2, 68.6] | +2.5 (+4%) [+2.5, +2.6] | +2.5 (+4%) [+2.5, +2.6] | 300 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 34.0 | 64.6 [64.8, 65.0] | 67.5 [67.6, 67.9] | +1.9 (+3%) [+1.9, +2.0] | +1.9 (+3%) [+1.9, +2.0] | 300 |

### broadband (30 ms RTT, 100 Mbit/s down, 20 Mbit/s up), 35KB response, token (address validated by a token (emulated: amplification factor 1000), initial window 10 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 31.6 | 62.7 [62.7, 62.8] | 94.7 [94.8, 94.9] |  |  | 300 |
| L1-classical-ecdsa | X25519 | ecdsa-p256 | 1691 | 31.7 | 62.7 [62.8, 62.8] | 94.8 [94.8, 94.9] | +0.1 (+0%) [+0.1, +0.1] | +0.1 (+0%) [+0.1, +0.1] | 300 |
| L1-classical-rsa2048 | X25519 | rsa-2048 | 2469 | 32.5 | 63.2 [63.6, 63.6] | 95.2 [95.6, 95.7] | +0.5 (+1%) [+0.5, +0.6] | +0.5 (+1%) [+0.5, +0.5] | 300 |
| L1-classical-rsa | X25519 | rsa-3072 | 2981 | 34.6 | 65.2 [65.3, 65.4] | 97.2 [97.3, 97.5] | +2.6 (+4%) [+2.5, +2.6] | +2.6 (+3%) [+2.5, +2.6] | 300 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 64.1 | 94.6 [94.8, 95.0] | 126.4 [126.6, 126.8] | +32.0 (+51%) [+31.9, +32.0] | +31.7 (+33%) [+31.6, +31.7] | 300 |

### broadband (30 ms RTT, 100 Mbit/s down, 20 Mbit/s up), 35KB response, retry (address validated by a Retry, initial window 30 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 62.3 | 93.4 [93.4, 93.5] | 96.2 [96.3, 96.4] |  |  | 300 |
| L1-classical-ecdsa | X25519 | ecdsa-p256 | 1691 | 62.4 | 93.4 [93.5, 93.6] | 96.3 [96.4, 96.5] | +0.1 (+0%) [+0.1, +0.1] | +0.1 (+0%) [+0.1, +0.1] | 300 |
| L1-classical-rsa2048 | X25519 | rsa-2048 | 2469 | 63.2 | 93.9 [94.2, 94.3] | 96.8 [97.1, 97.2] | +0.5 (+1%) [+0.5, +0.6] | +0.5 (+1%) [+0.5, +0.5] | 300 |
| L1-classical-rsa | X25519 | rsa-3072 | 2981 | 65.3 | 95.9 [96.0, 96.5] | 98.8 [98.8, 99.4] | +2.5 (+3%) [+2.5, +2.6] | +2.5 (+3%) [+2.5, +2.6] | 300 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 64.8 | 95.4 [95.5, 95.8] | 98.2 [98.4, 98.7] | +2.0 (+2%) [+2.0, +2.0] | +2.0 (+2%) [+2.0, +2.0] | 300 |

### lte (70 ms RTT, 12 Mbit/s down, 12 Mbit/s up), 1KB response, strict (amplification factor 3, initial window 10 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 73.2 | 144.9 [144.9, 144.9] | 144.9 [144.9, 144.9] |  |  | 300 |
| L1-classical-ecdsa | X25519 | ecdsa-p256 | 1691 | 73.3 | 145.0 [145.1, 145.1] | 145.0 [145.1, 145.1] | +0.2 (+0%) [+0.2, +0.2] | +0.2 (+0%) [+0.2, +0.2] | 300 |
| L1-classical-rsa2048 | X25519 | rsa-2048 | 2469 | 74.8 | 146.5 [146.6, 146.6] | 146.5 [146.6, 146.6] | +1.7 (+1%) [+1.7, +1.7] | +1.7 (+1%) [+1.7, +1.7] | 300 |
| L1-classical-rsa | X25519 | rsa-3072 | 2981 | 146.9 | 218.6 [218.7, 218.8] | 218.6 [218.7, 218.8] | +73.7 (+51%) [+73.7, +73.8] | +73.7 (+51%) [+73.7, +73.8] | 300 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 152.9 | 224.6 [224.8, 225.0] | 224.6 [224.8, 225.0] | +79.8 (+55%) [+79.7, +79.8] | +79.8 (+55%) [+79.7, +79.8] | 300 |

### lte (70 ms RTT, 12 Mbit/s down, 12 Mbit/s up), 1KB response, lax (amplification factor 20, initial window 30 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 73.1 | 144.9 [144.9, 144.9] | 144.9 [144.9, 144.9] |  |  | 300 |
| L1-classical-ecdsa | X25519 | ecdsa-p256 | 1691 | 73.3 | 145.0 [145.1, 145.1] | 145.0 [145.1, 145.1] | +0.2 (+0%) [+0.2, +0.2] | +0.2 (+0%) [+0.2, +0.2] | 300 |
| L1-classical-rsa2048 | X25519 | rsa-2048 | 2469 | 74.8 | 146.5 [146.6, 146.6] | 146.5 [146.6, 146.6] | +1.7 (+1%) [+1.7, +1.7] | +1.7 (+1%) [+1.7, +1.7] | 300 |
| L1-classical-rsa | X25519 | rsa-3072 | 2981 | 77.4 | 149.1 [149.1, 149.2] | 149.1 [149.1, 149.2] | +4.2 (+3%) [+4.2, +4.2] | +4.2 (+3%) [+4.2, +4.2] | 300 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 86.0 | 157.7 [157.8, 158.0] | 157.7 [157.8, 158.0] | +12.8 (+9%) [+12.8, +12.8] | +12.8 (+9%) [+12.8, +12.8] | 300 |

### lte (70 ms RTT, 12 Mbit/s down, 12 Mbit/s up), 1KB response, padded (amplification factor 6, initial window 30 packets, client first flight padded per suite)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 73.1 | 144.9 [144.9, 144.9] | 144.9 [144.9, 144.9] |  |  | 300 |
| L1-classical-ecdsa | X25519 | ecdsa-p256 | 1691 | 73.3 | 145.0 [145.1, 145.1] | 145.0 [145.1, 145.1] | +0.2 (+0%) [+0.2, +0.2] | +0.2 (+0%) [+0.2, +0.2] | 300 |
| L1-classical-rsa2048 | X25519 | rsa-2048 | 2469 | 74.8 | 146.5 [146.6, 146.6] | 146.5 [146.6, 146.6] | +1.7 (+1%) [+1.7, +1.7] | +1.7 (+1%) [+1.7, +1.7] | 300 |
| L1-classical-rsa | X25519 | rsa-3072 | 2981 | 77.4 | 149.1 [149.2, 149.2] | 149.1 [149.2, 149.2] | +4.2 (+3%) [+4.2, +4.3] | +4.2 (+3%) [+4.2, +4.3] | 300 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 85.9 | 157.7 [157.8, 158.0] | 157.7 [157.8, 158.0] | +12.8 (+9%) [+12.8, +12.8] | +12.8 (+9%) [+12.8, +12.8] | 300 |

### lte (70 ms RTT, 12 Mbit/s down, 12 Mbit/s up), 1KB response, token (address validated by a token (emulated: amplification factor 1000), initial window 10 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 73.1 | 144.9 [144.9, 144.9] | 144.9 [144.9, 144.9] |  |  | 300 |
| L1-classical-ecdsa | X25519 | ecdsa-p256 | 1691 | 73.3 | 145.0 [145.1, 145.1] | 145.0 [145.1, 145.1] | +0.2 (+0%) [+0.2, +0.2] | +0.2 (+0%) [+0.2, +0.2] | 300 |
| L1-classical-rsa2048 | X25519 | rsa-2048 | 2469 | 74.8 | 146.5 [146.6, 146.6] | 146.5 [146.6, 146.6] | +1.7 (+1%) [+1.7, +1.7] | +1.7 (+1%) [+1.7, +1.7] | 300 |
| L1-classical-rsa | X25519 | rsa-3072 | 2981 | 77.4 | 149.1 [149.2, 149.2] | 149.2 [149.2, 149.2] | +4.3 (+3%) [+4.3, +4.3] | +4.3 (+3%) [+4.3, +4.3] | 300 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 148.7 | 220.4 [220.6, 220.8] | 220.4 [220.6, 220.8] | +75.6 (+52%) [+75.5, +75.6] | +75.6 (+52%) [+75.5, +75.6] | 300 |

### lte (70 ms RTT, 12 Mbit/s down, 12 Mbit/s up), 1KB response, retry (address validated by a Retry, initial window 30 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 144.3 | 216.0 [216.0, 216.1] | 216.0 [216.0, 216.1] |  |  | 300 |
| L1-classical-ecdsa | X25519 | ecdsa-p256 | 1691 | 144.5 | 216.2 [216.2, 216.3] | 216.2 [216.2, 216.3] | +0.2 (+0%) [+0.2, +0.2] | +0.2 (+0%) [+0.2, +0.2] | 300 |
| L1-classical-rsa2048 | X25519 | rsa-2048 | 2469 | 146.0 | 217.7 [217.7, 217.8] | 217.7 [217.7, 217.8] | +1.7 (+1%) [+1.7, +1.7] | +1.7 (+1%) [+1.7, +1.7] | 300 |
| L1-classical-rsa | X25519 | rsa-3072 | 2981 | 148.5 | 220.2 [220.3, 220.4] | 220.2 [220.3, 220.4] | +4.2 (+2%) [+4.2, +4.2] | +4.2 (+2%) [+4.2, +4.2] | 300 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 157.2 | 228.9 [229.1, 229.3] | 228.9 [229.1, 229.3] | +12.9 (+6%) [+12.9, +12.9] | +12.9 (+6%) [+12.9, +12.9] | 300 |

### lte (70 ms RTT, 12 Mbit/s down, 12 Mbit/s up), 35KB response, strict (amplification factor 3, initial window 10 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 73.2 | 145.0 [145.1, 145.1] | 230.9 [231.0, 231.0] |  |  | 300 |
| L1-classical-ecdsa | X25519 | ecdsa-p256 | 1691 | 73.3 | 145.2 [145.2, 145.3] | 231.1 [231.1, 231.2] | +0.2 (+0%) [+0.2, +0.2] | +0.2 (+0%) [+0.2, +0.2] | 300 |
| L1-classical-rsa2048 | X25519 | rsa-2048 | 2469 | 74.8 | 146.7 [146.7, 146.8] | 232.6 [232.6, 232.7] | +1.7 (+1%) [+1.7, +1.7] | +1.7 (+1%) [+1.7, +1.7] | 300 |
| L1-classical-rsa | X25519 | rsa-3072 | 2981 | 146.9 | 218.8 [218.9, 219.0] | 304.7 [304.8, 304.9] | +73.8 (+51%) [+73.7, +73.8] | +73.8 (+32%) [+73.7, +73.8] | 300 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 152.9 | 224.8 [224.9, 225.2] | 309.2 [309.3, 309.6] | +79.8 (+55%) [+79.7, +79.8] | +78.2 (+34%) [+78.2, +78.3] | 300 |

### lte (70 ms RTT, 12 Mbit/s down, 12 Mbit/s up), 35KB response, lax (amplification factor 20, initial window 30 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 73.2 | 145.0 [145.1, 145.1] | 169.0 [169.1, 169.1] |  |  | 300 |
| L1-classical-ecdsa | X25519 | ecdsa-p256 | 1691 | 73.3 | 145.2 [145.2, 145.3] | 169.2 [169.2, 169.3] | +0.2 (+0%) [+0.2, +0.2] | +0.2 (+0%) [+0.2, +0.2] | 300 |
| L1-classical-rsa2048 | X25519 | rsa-2048 | 2469 | 74.8 | 146.7 [146.7, 146.8] | 170.7 [170.7, 170.8] | +1.7 (+1%) [+1.7, +1.7] | +1.7 (+1%) [+1.7, +1.7] | 300 |
| L1-classical-rsa | X25519 | rsa-3072 | 2981 | 77.4 | 149.3 [149.3, 149.4] | 173.3 [173.3, 173.4] | +4.2 (+3%) [+4.2, +4.2] | +4.2 (+3%) [+4.2, +4.2] | 300 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 86.0 | 157.8 [158.0, 158.2] | 181.8 [182.0, 182.2] | +12.8 (+9%) [+12.8, +12.8] | +12.8 (+8%) [+12.8, +12.8] | 300 |

### lte (70 ms RTT, 12 Mbit/s down, 12 Mbit/s up), 35KB response, padded (amplification factor 6, initial window 30 packets, client first flight padded per suite)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 73.1 | 145.0 [145.1, 145.1] | 169.0 [169.1, 169.1] |  |  | 300 |
| L1-classical-ecdsa | X25519 | ecdsa-p256 | 1691 | 73.3 | 145.2 [145.2, 145.3] | 169.2 [169.3, 169.3] | +0.2 (+0%) [+0.2, +0.2] | +0.2 (+0%) [+0.2, +0.2] | 300 |
| L1-classical-rsa2048 | X25519 | rsa-2048 | 2469 | 74.8 | 146.7 [146.7, 146.8] | 170.7 [170.7, 170.8] | +1.7 (+1%) [+1.7, +1.7] | +1.7 (+1%) [+1.7, +1.7] | 300 |
| L1-classical-rsa | X25519 | rsa-3072 | 2981 | 77.4 | 149.3 [149.3, 149.4] | 173.3 [173.3, 173.4] | +4.2 (+3%) [+4.2, +4.2] | +4.2 (+3%) [+4.2, +4.2] | 300 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 86.0 | 157.9 [158.0, 158.3] | 181.9 [182.0, 182.3] | +12.8 (+9%) [+12.8, +12.9] | +12.8 (+8%) [+12.8, +12.9] | 300 |

### lte (70 ms RTT, 12 Mbit/s down, 12 Mbit/s up), 35KB response, token (address validated by a token (emulated: amplification factor 1000), initial window 10 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 73.1 | 145.0 [145.1, 145.1] | 230.9 [231.0, 231.0] |  |  | 300 |
| L1-classical-ecdsa | X25519 | ecdsa-p256 | 1691 | 73.3 | 145.2 [145.2, 145.3] | 231.1 [231.1, 231.2] | +0.2 (+0%) [+0.2, +0.2] | +0.2 (+0%) [+0.2, +0.2] | 300 |
| L1-classical-rsa2048 | X25519 | rsa-2048 | 2469 | 74.8 | 146.7 [146.7, 146.8] | 232.6 [232.6, 232.7] | +1.7 (+1%) [+1.7, +1.7] | +1.7 (+1%) [+1.7, +1.7] | 300 |
| L1-classical-rsa | X25519 | rsa-3072 | 2981 | 77.4 | 149.3 [149.4, 149.4] | 235.2 [235.3, 235.3] | +4.3 (+3%) [+4.3, +4.3] | +4.3 (+2%) [+4.3, +4.3] | 300 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 148.7 | 220.6 [220.7, 221.0] | 304.0 [304.2, 304.4] | +75.6 (+52%) [+75.5, +75.6] | +73.1 (+32%) [+73.1, +73.1] | 300 |

### lte (70 ms RTT, 12 Mbit/s down, 12 Mbit/s up), 35KB response, retry (address validated by a Retry, initial window 30 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 144.3 | 216.2 [216.2, 216.3] | 240.2 [240.2, 240.3] |  |  | 300 |
| L1-classical-ecdsa | X25519 | ecdsa-p256 | 1691 | 144.5 | 216.3 [216.4, 216.5] | 240.3 [240.4, 240.5] | +0.2 (+0%) [+0.2, +0.2] | +0.2 (+0%) [+0.2, +0.2] | 300 |
| L1-classical-rsa2048 | X25519 | rsa-2048 | 2469 | 146.0 | 217.8 [217.9, 218.0] | 241.9 [241.9, 242.0] | +1.7 (+1%) [+1.7, +1.7] | +1.7 (+1%) [+1.7, +1.7] | 300 |
| L1-classical-rsa | X25519 | rsa-3072 | 2981 | 148.5 | 220.4 [220.4, 220.6] | 244.4 [244.5, 244.6] | +4.2 (+2%) [+4.2, +4.2] | +4.2 (+2%) [+4.2, +4.2] | 300 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 157.2 | 229.0 [229.2, 229.5] | 253.0 [253.2, 253.5] | +12.9 (+6%) [+12.8, +12.9] | +12.9 (+5%) [+12.8, +12.9] | 300 |

## Experiment "webpki-baselines": transport strategies

Everything else the same and interleaved in the same rounds:

- **strict**: amplification factor 3, initial window 10 packets
- **lax**: amplification factor 20, initial window 30 packets
- **padded**: amplification factor 6, initial window 30 packets, client first flight padded per suite to L1-pq 3 datagrams, the others not
- **token**: address validated by a token (emulated: amplification factor 1000), initial window 10 packets
- **retry**: address validated by a Retry, initial window 30 packets


Handshake: p50 in round trips of the path, per strategy (strict / lax / padded / token / retry). TTFB and TTLB: the strict median in milliseconds, and each other strategy's difference to it with a bootstrap 95% confidence interval.

### broadband (30 ms RTT, 100 Mbit/s down, 20 Mbit/s up)

| Size | Suite | Handshake (RTTs) | TTFB strict | Δ TTFB lax | Δ TTFB padded | Δ TTFB token | Δ TTFB retry | TTLB strict | Δ TTLB lax | Δ TTLB padded | Δ TTLB token | Δ TTLB retry |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| 1KB | L1-classical | 1.05 / 1.05 / 1.05 / 1.05 / 2.08 | 62.6 | -0.0 (-0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | +30.7 (+49%) [+30.7, +30.7] | 62.6 | -0.0 (-0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | +30.7 (+49%) [+30.7, +30.7] |
| 1KB | L1-classical-ecdsa | 1.06 / 1.06 / 1.06 / 1.06 / 2.08 | 62.7 | +0.0 (+0%) [-0.0, +0.0] | +0.0 (+0%) [+0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | +30.7 (+49%) [+30.7, +30.7] | 62.7 | +0.0 (+0%) [-0.0, +0.0] | +0.0 (+0%) [+0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | +30.7 (+49%) [+30.7, +30.7] |
| 1KB | L1-classical-rsa2048 | 1.08 / 1.08 / 1.08 / 1.08 / 2.11 | 63.5 | -0.3 (-0%) [-0.3, +0.0] | +0.0 (+0%) [-0.0, +0.3] | -0.3 (-0%) [-0.3, +0.1] | +30.4 (+48%) [+30.4, +30.7] | 63.5 | -0.3 (-0%) [-0.3, +0.0] | +0.0 (+0%) [-0.0, +0.3] | -0.3 (-0%) [-0.3, +0.1] | +30.4 (+48%) [+30.4, +30.7] |
| 1KB | L1-classical-rsa | 2.17 / 1.16 / 1.15 / 1.15 / 2.18 | 95.7 | -30.5 (-32%) [-30.5, -30.5] | -30.5 (-32%) [-30.6, -30.5] | -30.5 (-32%) [-30.6, -30.5] | +0.1 (+0%) [+0.1, +0.1] | 95.7 | -30.5 (-32%) [-30.5, -30.5] | -30.5 (-32%) [-30.6, -30.5] | -30.5 (-32%) [-30.6, -30.5] | +0.1 (+0%) [+0.1, +0.1] |
| 1KB | L1-pq | 2.15 / 1.13 / 1.13 / 2.13 / 2.16 | 94.9 | -30.4 (-32%) [-30.4, -30.3] | -30.4 (-32%) [-30.4, -30.3] | -0.3 (-0%) [-0.4, -0.3] | +0.4 (+0%) [+0.4, +0.5] | 94.9 | -30.4 (-32%) [-30.4, -30.3] | -30.4 (-32%) [-30.4, -30.3] | -0.3 (-0%) [-0.4, -0.3] | +0.4 (+0%) [+0.4, +0.5] |
| 35KB | L1-classical | 1.05 / 1.05 / 1.05 / 1.05 / 2.08 | 62.7 | -0.0 (-0%) [-0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | +30.7 (+49%) [+30.7, +30.7] | 94.7 | -29.2 (-31%) [-29.2, -29.2] | -29.1 (-31%) [-29.2, -29.1] | -0.0 (-0%) [-0.0, +0.0] | +1.5 (+2%) [+1.5, +1.5] |
| 35KB | L1-classical-ecdsa | 1.06 / 1.06 / 1.06 / 1.06 / 2.08 | 62.7 | -0.0 (-0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | +30.7 (+49%) [+30.7, +30.7] | 94.8 | -29.2 (-31%) [-29.2, -29.1] | -29.2 (-31%) [-29.2, -29.1] | -0.0 (-0%) [-0.0, +0.0] | +1.5 (+2%) [+1.5, +1.5] |
| 35KB | L1-classical-rsa2048 | 1.08 / 1.08 / 1.08 / 1.08 / 2.11 | 63.3 | -0.1 (-0%) [-0.3, +0.1] | -0.1 (-0%) [-0.3, +0.1] | -0.1 (-0%) [-0.3, +0.0] | +30.6 (+48%) [+30.4, +30.7] | 95.3 | -29.2 (-31%) [-29.5, -29.1] | -29.2 (-31%) [-29.5, -29.1] | -0.1 (-0%) [-0.3, -0.0] | +1.4 (+2%) [+1.2, +1.5] |
| 35KB | L1-classical-rsa | 2.17 / 1.16 / 1.15 / 1.15 / 2.18 | 95.8 | -30.5 (-32%) [-30.6, -30.5] | -30.6 (-32%) [-30.6, -30.5] | -30.6 (-32%) [-30.6, -30.5] | +0.1 (+0%) [+0.1, +0.1] | 127.8 | -59.7 (-47%) [-59.7, -59.7] | -59.7 (-47%) [-59.7, -59.7] | -30.6 (-24%) [-30.6, -30.5] | -29.0 (-23%) [-29.1, -29.0] |
| 35KB | L1-pq | 2.15 / 1.13 / 1.13 / 2.14 / 2.16 | 94.9 | -30.4 (-32%) [-30.4, -30.3] | -30.3 (-32%) [-30.4, -30.3] | -0.3 (-0%) [-0.4, -0.3] | +0.4 (+0%) [+0.4, +0.5] | 126.9 | -59.4 (-47%) [-59.5, -59.4] | -59.4 (-47%) [-59.5, -59.3] | -0.5 (-0%) [-0.5, -0.4] | -28.6 (-23%) [-28.7, -28.6] |

### lte (70 ms RTT, 12 Mbit/s down, 12 Mbit/s up)

| Size | Suite | Handshake (RTTs) | TTFB strict | Δ TTFB lax | Δ TTFB padded | Δ TTFB token | Δ TTFB retry | TTLB strict | Δ TTLB lax | Δ TTLB padded | Δ TTLB token | Δ TTLB retry |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| 1KB | L1-classical | 1.05 / 1.04 / 1.04 / 1.04 / 2.06 | 144.9 | -0.0 (-0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, -0.0] | -0.0 (-0%) [-0.0, +0.0] | +71.1 (+49%) [+71.1, +71.1] | 144.9 | -0.0 (-0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, -0.0] | -0.0 (-0%) [-0.0, +0.0] | +71.1 (+49%) [+71.1, +71.1] |
| 1KB | L1-classical-ecdsa | 1.05 / 1.05 / 1.05 / 1.05 / 2.06 | 145.0 | +0.0 (+0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | +71.1 (+49%) [+71.1, +71.1] | 145.0 | +0.0 (+0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | +71.1 (+49%) [+71.1, +71.1] |
| 1KB | L1-classical-rsa2048 | 1.07 / 1.07 / 1.07 / 1.07 / 2.09 | 146.5 | -0.0 (-0%) [-0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | +71.1 (+49%) [+71.1, +71.2] | 146.5 | -0.0 (-0%) [-0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | +71.1 (+49%) [+71.1, +71.2] |
| 1KB | L1-classical-rsa | 2.10 / 1.11 / 1.11 / 1.11 / 2.12 | 218.6 | -69.5 (-32%) [-69.5, -69.5] | -69.5 (-32%) [-69.5, -69.5] | -69.5 (-32%) [-69.5, -69.5] | +1.6 (+1%) [+1.6, +1.6] | 218.6 | -69.5 (-32%) [-69.5, -69.5] | -69.5 (-32%) [-69.5, -69.5] | -69.5 (-32%) [-69.5, -69.5] | +1.6 (+1%) [+1.6, +1.6] |
| 1KB | L1-pq | 2.18 / 1.23 / 1.23 / 2.12 / 2.25 | 224.6 | -67.0 (-30%) [-67.0, -66.9] | -67.0 (-30%) [-67.0, -66.9] | -4.2 (-2%) [-4.3, -4.2] | +4.3 (+2%) [+4.2, +4.3] | 224.6 | -67.0 (-30%) [-67.0, -66.9] | -67.0 (-30%) [-67.0, -66.9] | -4.2 (-2%) [-4.3, -4.2] | +4.3 (+2%) [+4.2, +4.3] |
| 35KB | L1-classical | 1.05 / 1.05 / 1.04 / 1.04 / 2.06 | 145.0 | +0.0 (+0%) [-0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | +71.1 (+49%) [+71.1, +71.1] | 230.9 | -61.9 (-27%) [-61.9, -61.9] | -61.9 (-27%) [-61.9, -61.9] | -0.0 (-0%) [-0.0, +0.0] | +9.2 (+4%) [+9.2, +9.3] |
| 35KB | L1-classical-ecdsa | 1.05 / 1.05 / 1.05 / 1.05 / 2.06 | 145.2 | +0.0 (+0%) [-0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | +71.1 (+49%) [+71.1, +71.1] | 231.1 | -61.9 (-27%) [-61.9, -61.9] | -61.9 (-27%) [-61.9, -61.9] | +0.0 (+0%) [-0.0, +0.0] | +9.2 (+4%) [+9.2, +9.2] |
| 35KB | L1-classical-rsa2048 | 1.07 / 1.07 / 1.07 / 1.07 / 2.09 | 146.7 | +0.0 (+0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | +71.1 (+48%) [+71.1, +71.2] | 232.6 | -61.9 (-27%) [-61.9, -61.9] | -61.9 (-27%) [-61.9, -61.9] | -0.0 (-0%) [-0.0, +0.0] | +9.2 (+4%) [+9.2, +9.3] |
| 35KB | L1-classical-rsa | 2.10 / 1.11 / 1.11 / 1.11 / 2.12 | 218.8 | -69.5 (-32%) [-69.5, -69.5] | -69.5 (-32%) [-69.5, -69.5] | -69.5 (-32%) [-69.5, -69.5] | +1.6 (+1%) [+1.6, +1.6] | 304.7 | -131.4 (-43%) [-131.4, -131.4] | -131.4 (-43%) [-131.4, -131.4] | -69.5 (-23%) [-69.5, -69.5] | -60.3 (-20%) [-60.3, -60.3] |
| 35KB | L1-pq | 2.18 / 1.23 / 1.23 / 2.12 / 2.25 | 224.8 | -66.9 (-30%) [-67.0, -66.9] | -66.9 (-30%) [-67.0, -66.9] | -4.2 (-2%) [-4.2, -4.2] | +4.3 (+2%) [+4.2, +4.3] | 309.2 | -127.3 (-41%) [-127.4, -127.3] | -127.3 (-41%) [-127.4, -127.3] | -5.1 (-2%) [-5.2, -5.1] | -56.1 (-18%) [-56.2, -56.1] |

## Experiment "webpki-loss"

p50 [p75, p90] in milliseconds. Δ is the difference of medians to the classical suite of the same level, with a bootstrap 95% confidence interval.

### broadband (30 ms RTT, 100 Mbit/s down, 20 Mbit/s up, 1% random loss each way), 35KB response, strict (amplification factor 3, initial window 10 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 31.6 | 62.7 [62.7, 62.9] | 94.8 [123.5, 153.1] |  |  | 500 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 32.3 | 63.3 [63.4, 63.5] | 95.4 [124.5, 154.3] | +0.7 (+1%) [+0.7, +0.7] | +0.6 (+1%) [+0.6, +0.7] | 500 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 64.4 | 95.0 [96.0, 128.1] | 127.3 [186.0, 219.3] | +32.3 (+52%) [+32.3, +32.4] | +32.5 (+34%) [+32.3, +33.0] | 499 (1 failed) |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 95.6 | 126.2 [127.6, 157.9] | 157.8 [192.2, 246.9] |  |  | 500 |

### broadband (30 ms RTT, 100 Mbit/s down, 20 Mbit/s up, 1% random loss each way), 35KB response, lax (amplification factor 20, initial window 30 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 31.6 | 62.7 [62.7, 62.9] | 65.6 [93.5, 95.6] |  |  | 500 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 32.3 | 63.3 [63.4, 63.7] | 66.2 [94.0, 96.2] | +0.7 (+1%) [+0.7, +0.7] | +0.7 (+1%) [+0.7, +0.7] | 500 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 34.0 | 64.6 [65.0, 95.5] | 67.6 [97.2, 127.0] | +1.9 (+3%) [+1.9, +2.0] | +2.1 (+3%) [+2.0, +2.2] | 500 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 36.3 | 66.9 [95.8, 97.2] | 70.2 [126.6, 130.1] |  |  | 500 |

### broadband (30 ms RTT, 100 Mbit/s down, 20 Mbit/s up, 1% random loss each way), 35KB response, padded (amplification factor 6, initial window 30 packets, client first flight padded per suite)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 31.6 | 62.7 [62.7, 62.9] | 65.6 [93.5, 95.5] |  |  | 500 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 32.3 | 63.3 [63.4, 63.5] | 66.2 [94.4, 96.2] | +0.7 (+1%) [+0.7, +0.7] | +0.7 (+1%) [+0.7, +0.7] | 500 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 34.1 | 64.6 [65.1, 95.1] | 67.7 [97.1, 127.3] | +2.0 (+3%) [+1.9, +2.0] | +2.1 (+3%) [+2.0, +2.3] | 500 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 36.4 | 67.0 [95.9, 97.2] | 70.4 [126.7, 128.6] |  |  | 500 |

### broadband (30 ms RTT, 100 Mbit/s down, 20 Mbit/s up, 1% random loss each way), 35KB response, token (address validated by a token (emulated: amplification factor 1000), initial window 10 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 31.6 | 62.7 [62.7, 62.9] | 94.8 [123.5, 128.8] |  |  | 500 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 32.3 | 63.3 [63.4, 63.5] | 95.4 [124.4, 153.9] | +0.7 (+1%) [+0.7, +0.7] | +0.7 (+1%) [+0.6, +0.7] | 500 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 64.1 | 94.7 [95.0, 124.9] | 126.6 [156.0, 214.8] | +32.0 (+51%) [+32.0, +32.0] | +31.8 (+34%) [+31.7, +31.9] | 500 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 66.5 | 97.1 [126.1, 127.8] | 128.7 [186.9, 189.5] |  |  | 500 |

### broadband (30 ms RTT, 100 Mbit/s down, 20 Mbit/s up, 1% random loss each way), 35KB response, retry (address validated by a Retry, initial window 30 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 62.3 | 93.4 [93.4, 93.7] | 96.3 [124.5, 126.4] |  |  | 500 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 63.1 | 94.1 [94.2, 94.4] | 97.0 [124.9, 127.1] | +0.7 (+1%) [+0.7, +0.8] | +0.7 (+1%) [+0.7, +0.8] | 500 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 64.9 | 95.4 [95.8, 126.0] | 98.4 [127.9, 159.5] | +2.1 (+2%) [+2.0, +2.1] | +2.2 (+2%) [+2.1, +2.3] | 500 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 67.2 | 97.7 [126.6, 128.4] | 101.0 [157.2, 159.7] |  |  | 500 |

### broadband (30 ms RTT, 100 Mbit/s down, 20 Mbit/s up, 3% random loss each way), 35KB response, strict (amplification factor 3, initial window 10 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 31.6 | 62.7 [62.8, 328.9] | 124.2 [154.0, 361.0] |  |  | 500 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 32.3 | 63.4 [63.5, 166.0] | 124.7 [154.6, 254.9] | +0.7 (+1%) [+0.7, +0.7] | +0.6 (+0%) [+0.1, +0.8] | 500 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 64.7 | 95.6 [126.1, 188.4] | 185.9 [220.8, 306.4] | +33.0 (+53%) [+32.5, +61.6] | +61.7 (+50%) [+37.1, +67.5] | 488 (12 failed) |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 125.1 | 155.8 [158.3, 252.5] | 217.2 [249.9, 348.9] |  |  | 500 |

### broadband (30 ms RTT, 100 Mbit/s down, 20 Mbit/s up, 3% random loss each way), 35KB response, lax (amplification factor 20, initial window 30 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 31.6 | 62.7 [62.7, 140.0] | 93.8 [95.5, 170.8] |  |  | 500 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 32.3 | 63.4 [63.5, 187.0] | 94.9 [101.1, 220.2] | +0.7 (+1%) [+0.7, +0.7] | +1.1 (+1%) [+0.6, +1.6] | 500 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 34.3 | 65.1 [97.9, 159.9] | 102.6 [132.3, 216.1] | +2.5 (+4%) [+2.2, +31.8] | +8.8 (+9%) [+3.7, +31.8] | 500 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 65.3 | 96.1 [100.0, 190.1] | 127.4 [158.0, 250.4] |  |  | 500 |

### broadband (30 ms RTT, 100 Mbit/s down, 20 Mbit/s up, 3% random loss each way), 35KB response, padded (amplification factor 6, initial window 30 packets, client first flight padded per suite)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 31.6 | 62.7 [62.8, 140.0] | 94.3 [95.7, 172.7] |  |  | 500 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 32.3 | 63.4 [63.5, 216.6] | 95.1 [101.3, 247.7] | +0.7 (+1%) [+0.7, +0.7] | +0.8 (+1%) [+0.4, +1.2] | 500 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 34.4 | 65.4 [95.5, 187.8] | 102.6 [155.1, 221.8] | +2.7 (+4%) [+2.3, +31.8] | +8.3 (+9%) [+3.1, +31.2] | 500 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 65.5 | 96.3 [102.0, 248.5] | 127.8 [158.3, 280.1] |  |  | 500 |

### broadband (30 ms RTT, 100 Mbit/s down, 20 Mbit/s up, 3% random loss each way), 35KB response, token (address validated by a token (emulated: amplification factor 1000), initial window 10 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 31.6 | 62.7 [62.8, 190.6] | 124.1 [153.8, 322.9] |  |  | 500 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 32.3 | 63.4 [63.6, 216.5] | 124.9 [154.8, 294.3] | +0.7 (+1%) [+0.7, +0.7] | +0.9 (+1%) [+0.5, +1.2] | 500 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 64.3 | 94.9 [125.7, 188.0] | 160.9 [216.6, 279.8] | +32.2 (+51%) [+32.2, +32.3] | +36.9 (+30%) [+32.4, +61.4] | 498 (2 failed) |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 95.6 | 126.4 [156.3, 239.9] | 187.7 [221.3, 310.0] |  |  | 500 |

### broadband (30 ms RTT, 100 Mbit/s down, 20 Mbit/s up, 3% random loss each way), 35KB response, retry (address validated by a Retry, initial window 30 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 62.3 | 93.4 [93.6, 361.8] | 124.8 [131.3, 435.9] |  |  | 500 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 63.1 | 94.1 [94.6, 187.2] | 125.8 [132.0, 220.1] | +0.8 (+1%) [+0.8, +0.8] | +1.0 (+1%) [+0.5, +1.4] | 500 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 65.1 | 95.8 [126.1, 218.1] | 133.3 [185.9, 258.2] | +2.4 (+3%) [+2.3, +31.8] | +8.5 (+7%) [+3.3, +31.2] | 500 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 96.2 | 127.0 [129.8, 222.4] | 158.4 [188.8, 255.6] |  |  | 500 |

### broadband (30 ms RTT, 100 Mbit/s down, 20 Mbit/s up, 5% random loss each way), 35KB response, strict (amplification factor 3, initial window 10 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 31.6 | 62.7 [93.3, 1062.8] | 128.9 [184.2, 1154.0] |  |  | 500 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 32.3 | 63.4 [155.8, 298.5] | 154.4 [222.2, 359.5] | +0.7 (+1%) [+0.7, +0.7] | +25.5 (+20%) [+0.9, +29.6] | 500 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 94.3 | 125.1 [160.8, 268.1] | 220.8 [285.0, 385.9] | +62.4 (+100%) [+62.3, +62.7] | +91.9 (+71%) [+66.0, +117.4] | 480 (20 failed) |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 125.8 | 157.0 [216.4, 363.9] | 248.1 [311.4, 479.2] |  |  | 498 (2 failed) |

### broadband (30 ms RTT, 100 Mbit/s down, 20 Mbit/s up, 5% random loss each way), 35KB response, lax (amplification factor 20, initial window 30 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 31.6 | 62.7 [64.1, 832.0] | 95.2 [130.5, 860.1] |  |  | 500 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 32.3 | 63.4 [104.3, 223.5] | 95.9 [157.3, 280.2] | +0.7 (+1%) [+0.7, +0.7] | +0.7 (+1%) [+0.4, +1.0] | 500 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 64.2 | 94.9 [129.9, 248.8] | 127.0 [188.5, 308.4] | +32.2 (+51%) [+32.1, +32.3] | +31.8 (+33%) [+31.0, +35.0] | 500 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 66.2 | 97.2 [162.3, 284.5] | 157.4 [219.3, 343.7] |  |  | 500 |

### broadband (30 ms RTT, 100 Mbit/s down, 20 Mbit/s up, 5% random loss each way), 35KB response, padded (amplification factor 6, initial window 30 packets, client first flight padded per suite)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 31.6 | 62.7 [93.1, 411.9] | 95.1 [129.4, 511.3] |  |  | 500 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 32.3 | 63.4 [155.8, 252.9] | 96.2 [160.5, 290.5] | +0.7 (+1%) [+0.7, +0.7] | +1.0 (+1%) [+0.7, +1.3] | 500 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 64.2 | 94.9 [155.8, 248.3] | 130.5 [190.5, 289.9] | +32.2 (+51%) [+32.1, +32.3] | +35.3 (+37%) [+31.8, +48.5] | 500 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 66.1 | 96.8 [132.2, 250.1] | 157.0 [191.0, 310.6] |  |  | 499 (1 failed) |

### broadband (30 ms RTT, 100 Mbit/s down, 20 Mbit/s up, 5% random loss each way), 35KB response, token (address validated by a token (emulated: amplification factor 1000), initial window 10 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 31.6 | 62.7 [93.4, 802.5] | 152.2 [188.6, 874.9] |  |  | 500 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 32.3 | 63.4 [144.4, 247.0] | 154.3 [218.1, 343.4] | +0.7 (+1%) [+0.7, +0.7] | +2.1 (+1%) [-21.0, +25.6] | 500 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 64.8 | 124.6 [185.5, 277.9] | 215.9 [278.5, 399.3] | +61.9 (+99%) [+61.5, +62.3] | +63.7 (+42%) [+61.9, +87.7] | 491 (9 failed) |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 96.5 | 128.0 [218.4, 340.1] | 220.8 [291.6, 461.5] |  |  | 500 |

### broadband (30 ms RTT, 100 Mbit/s down, 20 Mbit/s up, 5% random loss each way), 35KB response, retry (address validated by a Retry, initial window 30 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 62.3 | 93.4 [128.3, 1093.5] | 126.0 [201.5, 1125.9] |  |  | 500 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 63.1 | 94.2 [186.5, 298.7] | 126.8 [218.2, 333.8] | +0.8 (+1%) [+0.7, +0.8] | +0.8 (+1%) [+0.5, +1.2] | 500 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 94.9 | 125.7 [186.7, 280.1] | 161.1 [220.6, 340.2] | +32.3 (+35%) [+32.2, +32.5] | +35.0 (+28%) [+31.5, +39.6] | 500 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 96.9 | 127.9 [188.3, 311.8] | 188.0 [247.6, 370.8] |  |  | 500 |

### broadband (30 ms RTT, 100 Mbit/s down, 20 Mbit/s up, 10% random loss each way), 35KB response, strict (amplification factor 3, initial window 10 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 31.6 | 62.8 [140.2, 1095.0] | 184.3 [341.9, 1214.4] |  |  | 500 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 32.3 | 140.7 [278.8, 426.8] | 245.8 [407.6, 626.8] | +77.9 (+124%) [+34.9, +93.5] | +61.5 (+33%) [+33.1, +77.8] | 500 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 124.5 | 185.1 [268.0, 479.2] | 339.1 [463.9, 672.8] | +122.3 (+195%) [+95.5, +125.9] | +154.7 (+84%) [+133.9, +159.6] | 469 (31 failed) |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 157.1 | 217.3 [328.8, 719.9] | 364.8 [521.7, 918.8] |  |  | 495 (5 failed) |

### broadband (30 ms RTT, 100 Mbit/s down, 20 Mbit/s up, 10% random loss each way), 35KB response, lax (amplification factor 20, initial window 30 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 31.6 | 62.8 [326.2, 1123.4] | 127.2 [360.1, 1188.7] |  |  | 500 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 32.3 | 98.8 [217.4, 382.3] | 159.9 [290.8, 459.1] | +36.0 (+57%) [+31.2, +66.2] | +32.8 (+26%) [+5.7, +63.5] | 500 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 94.2 | 131.2 [248.7, 405.4] | 216.3 [334.1, 493.0] | +68.4 (+109%) [+62.7, +97.8] | +89.2 (+70%) [+62.7, +106.6] | 500 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 96.7 | 159.8 [284.9, 459.2] | 223.9 [373.1, 588.5] |  |  | 500 |

### broadband (30 ms RTT, 100 Mbit/s down, 20 Mbit/s up, 10% random loss each way), 35KB response, padded (amplification factor 6, initial window 30 packets, client first flight padded per suite)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 31.6 | 93.1 [364.2, 1123.3] | 130.9 [445.6, 1189.5] |  |  | 500 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 32.3 | 97.7 [247.0, 415.4] | 163.0 [293.0, 483.4] | +4.6 (+5%) [+0.5, +65.1] | +32.1 (+25%) [+2.1, +56.9] | 500 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 94.4 | 130.4 [272.0, 461.5] | 214.6 [340.6, 534.6] | +37.4 (+40%) [+32.9, +93.6] | +83.7 (+64%) [+41.4, +90.4] | 500 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 96.5 | 160.2 [309.9, 431.4] | 224.5 [374.4, 529.8] |  |  | 499 (1 failed) |

### broadband (30 ms RTT, 100 Mbit/s down, 20 Mbit/s up, 10% random loss each way), 35KB response, token (address validated by a token (emulated: amplification factor 1000), initial window 10 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 31.6 | 62.9 [330.1, 1123.2] | 184.6 [455.3, 1293.0] |  |  | 500 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 32.3 | 124.3 [232.3, 418.2] | 223.1 [396.6, 578.5] | +61.4 (+98%) [+4.6, +78.0] | +38.4 (+21%) [+18.5, +63.2] | 500 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 99.1 | 159.4 [271.4, 444.3] | 307.2 [426.8, 605.9] | +96.5 (+153%) [+62.6, +103.9] | +122.5 (+66%) [+94.6, +126.8] | 487 (13 failed) |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 127.0 | 186.8 [309.2, 524.2] | 310.9 [452.4, 735.9] |  |  | 500 |

### broadband (30 ms RTT, 100 Mbit/s down, 20 Mbit/s up, 10% random loss each way), 35KB response, retry (address validated by a Retry, initial window 30 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 62.4 | 153.8 [1123.9, 1422.1] | 206.9 [1162.0, 1492.3] |  |  | 499 (1 failed) |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 63.3 | 159.5 [305.7, 618.4] | 212.0 [364.1, 670.3] | +5.7 (+4%) [-42.1, +57.8] | +5.2 (+2%) [-40.4, +29.3] | 500 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 130.0 | 191.3 [361.5, 744.9] | 252.7 [433.4, 812.2] | +37.5 (+24%) [+15.4, +79.8] | +45.8 (+22%) [+18.1, +84.1] | 500 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 127.1 | 188.6 [321.4, 867.7] | 254.5 [401.5, 963.0] |  |  | 500 |

### broadband (30 ms RTT, 100 Mbit/s down, 20 Mbit/s up, 1% bursty loss each way), 35KB response, strict (amplification factor 3, initial window 10 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 31.6 | 62.7 [62.7, 62.9] | 94.7 [94.9, 124.0] |  |  | 500 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 32.3 | 63.3 [63.4, 63.5] | 95.4 [95.5, 124.8] | +0.7 (+1%) [+0.7, +0.7] | +0.7 (+1%) [+0.6, +0.7] | 500 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 64.4 | 94.9 [95.2, 124.6] | 126.9 [127.3, 186.8] | +32.3 (+51%) [+32.2, +32.3] | +32.2 (+34%) [+32.2, +32.3] | 496 (4 failed) |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 95.4 | 126.0 [126.5, 155.7] | 157.3 [158.0, 216.4] |  |  | 499 (1 failed) |

### broadband (30 ms RTT, 100 Mbit/s down, 20 Mbit/s up, 1% bursty loss each way), 35KB response, lax (amplification factor 20, initial window 30 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 31.6 | 62.7 [62.7, 62.8] | 65.6 [65.6, 94.0] |  |  | 500 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 32.3 | 63.3 [63.4, 63.5] | 66.2 [66.3, 95.5] | +0.7 (+1%) [+0.7, +0.7] | +0.7 (+1%) [+0.6, +0.7] | 500 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 34.0 | 64.6 [64.8, 65.6] | 67.5 [67.8, 97.2] | +1.9 (+3%) [+1.9, +2.0] | +2.0 (+3%) [+1.9, +2.0] | 500 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 36.3 | 66.8 [67.2, 96.4] | 69.8 [70.4, 126.9] |  |  | 500 |

### broadband (30 ms RTT, 100 Mbit/s down, 20 Mbit/s up, 1% bursty loss each way), 35KB response, padded (amplification factor 6, initial window 30 packets, client first flight padded per suite)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 31.6 | 62.7 [62.7, 62.8] | 65.6 [65.6, 93.6] |  |  | 499 (1 failed) |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 32.3 | 63.3 [63.4, 63.5] | 66.2 [66.3, 95.8] | +0.7 (+1%) [+0.7, +0.7] | +0.7 (+1%) [+0.7, +0.7] | 500 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 34.0 | 64.6 [64.9, 94.7] | 67.5 [67.9, 125.2] | +1.9 (+3%) [+1.9, +2.0] | +2.0 (+3%) [+1.9, +2.0] | 500 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 36.3 | 66.8 [67.3, 96.2] | 69.8 [70.5, 127.0] |  |  | 500 |

### broadband (30 ms RTT, 100 Mbit/s down, 20 Mbit/s up, 1% bursty loss each way), 35KB response, token (address validated by a token (emulated: amplification factor 1000), initial window 10 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 31.6 | 62.7 [62.7, 62.9] | 94.7 [94.8, 123.7] |  |  | 500 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 32.3 | 63.3 [63.4, 63.4] | 95.4 [95.5, 125.3] | +0.7 (+1%) [+0.7, +0.7] | +0.7 (+1%) [+0.7, +0.7] | 500 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 64.1 | 94.7 [94.9, 95.5] | 126.4 [126.8, 160.3] | +32.0 (+51%) [+32.0, +32.0] | +31.7 (+34%) [+31.7, +31.8] | 499 (1 failed) |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 66.3 | 96.9 [97.5, 126.7] | 128.1 [128.9, 187.2] |  |  | 500 |

### broadband (30 ms RTT, 100 Mbit/s down, 20 Mbit/s up, 1% bursty loss each way), 35KB response, retry (address validated by a Retry, initial window 30 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 62.3 | 93.3 [93.4, 93.6] | 96.2 [96.3, 124.3] |  |  | 499 (1 failed) |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 63.1 | 94.1 [94.1, 94.3] | 97.0 [97.1, 125.5] | +0.8 (+1%) [+0.7, +0.8] | +0.8 (+1%) [+0.7, +0.8] | 500 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 64.8 | 95.4 [95.6, 96.4] | 98.3 [98.6, 128.1] | +2.0 (+2%) [+2.0, +2.1] | +2.1 (+2%) [+2.0, +2.1] | 499 (1 failed) |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 67.1 | 97.6 [98.1, 127.0] | 100.6 [101.4, 157.7] |  |  | 498 (2 failed) |

### broadband (30 ms RTT, 100 Mbit/s down, 20 Mbit/s up, 3% bursty loss each way), 35KB response, strict (amplification factor 3, initial window 10 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 31.6 | 62.7 [62.7, 63.9] | 94.7 [123.9, 158.4] |  |  | 500 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 32.3 | 63.3 [63.4, 216.5] | 95.5 [153.8, 308.6] | +0.7 (+1%) [+0.7, +0.7] | +0.7 (+1%) [+0.7, +0.8] | 500 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 64.4 | 95.0 [124.1, 187.6] | 127.6 [190.6, 324.2] | +32.4 (+52%) [+32.3, +32.4] | +32.9 (+35%) [+32.5, +60.9] | 489 (11 failed) |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 95.6 | 126.3 [156.1, 339.9] | 159.4 [217.1, 373.4] |  |  | 500 |

### broadband (30 ms RTT, 100 Mbit/s down, 20 Mbit/s up, 3% bursty loss each way), 35KB response, lax (amplification factor 20, initial window 30 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 31.6 | 62.7 [62.7, 92.9] | 65.6 [94.0, 129.9] |  |  | 500 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 32.3 | 63.3 [63.4, 93.8] | 66.3 [94.8, 160.2] | +0.7 (+1%) [+0.7, +0.7] | +0.7 (+1%) [+0.6, +0.7] | 498 (2 failed) |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 34.1 | 64.7 [94.8, 218.4] | 67.8 [125.7, 303.9] | +2.0 (+3%) [+2.0, +2.1] | +2.2 (+3%) [+2.1, +2.8] | 500 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 36.3 | 67.0 [96.4, 160.5] | 70.6 [127.4, 221.8] |  |  | 499 (1 failed) |

### broadband (30 ms RTT, 100 Mbit/s down, 20 Mbit/s up, 3% bursty loss each way), 35KB response, padded (amplification factor 6, initial window 30 packets, client first flight padded per suite)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 31.6 | 62.7 [62.7, 92.9] | 65.6 [94.0, 124.0] |  |  | 499 (1 failed) |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 32.3 | 63.3 [63.4, 134.1] | 66.2 [94.8, 185.9] | +0.7 (+1%) [+0.7, +0.7] | +0.7 (+1%) [+0.6, +0.7] | 499 (1 failed) |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 34.1 | 64.7 [65.5, 157.3] | 67.8 [102.8, 219.7] | +2.0 (+3%) [+2.0, +2.0] | +2.2 (+3%) [+2.1, +2.4] | 500 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 36.5 | 67.1 [96.6, 198.0] | 97.8 [128.0, 279.3] |  |  | 499 (1 failed) |

### broadband (30 ms RTT, 100 Mbit/s down, 20 Mbit/s up, 3% bursty loss each way), 35KB response, token (address validated by a token (emulated: amplification factor 1000), initial window 10 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 31.6 | 62.7 [62.7, 93.0] | 94.8 [124.2, 184.3] |  |  | 499 (1 failed) |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 32.3 | 63.3 [63.4, 155.9] | 95.4 [124.9, 215.9] | +0.7 (+1%) [+0.7, +0.7] | +0.7 (+1%) [+0.6, +0.7] | 500 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 64.2 | 94.7 [95.5, 217.2] | 126.9 [186.1, 332.0] | +32.1 (+51%) [+32.0, +32.1] | +32.2 (+34%) [+31.9, +32.7] | 493 (7 failed) |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 66.5 | 97.2 [127.2, 309.5] | 129.0 [188.7, 364.2] |  |  | 499 (1 failed) |

### broadband (30 ms RTT, 100 Mbit/s down, 20 Mbit/s up, 3% bursty loss each way), 35KB response, retry (address validated by a Retry, initial window 30 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 62.3 | 93.4 [93.5, 170.7] | 96.3 [125.4, 209.9] |  |  | 498 (2 failed) |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 63.1 | 94.1 [94.3, 292.2] | 97.1 [126.8, 332.4] | +0.8 (+1%) [+0.7, +0.8] | +0.8 (+1%) [+0.7, +0.9] | 498 (2 failed) |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 64.9 | 95.4 [96.7, 331.5] | 98.6 [156.2, 336.1] | +2.1 (+2%) [+2.0, +2.1] | +2.3 (+2%) [+2.1, +2.5] | 496 (4 failed) |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 67.2 | 97.8 [127.1, 279.2] | 101.7 [158.2, 318.7] |  |  | 499 (1 failed) |

### lte (70 ms RTT, 12 Mbit/s down, 12 Mbit/s up, 1% random loss each way), 35KB response, strict (amplification factor 3, initial window 10 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 73.1 | 145.0 [145.1, 145.2] | 231.0 [290.1, 357.7] |  |  | 500 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 74.9 | 146.8 [146.8, 146.8] | 232.7 [290.9, 315.5] | +1.7 (+1%) [+1.7, +1.7] | +1.7 (+1%) [+1.7, +1.7] | 500 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 153.0 | 224.8 [225.3, 294.8] | 309.5 [377.5, 509.2] | +79.8 (+55%) [+79.8, +79.8] | +78.5 (+34%) [+78.4, +78.7] | 495 (5 failed) |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 223.8 | 295.7 [299.7, 370.1] | 375.9 [454.0, 573.4] |  |  | 499 (1 failed) |

### lte (70 ms RTT, 12 Mbit/s down, 12 Mbit/s up, 1% random loss each way), 35KB response, lax (amplification factor 20, initial window 30 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 73.2 | 145.0 [145.1, 145.1] | 169.1 [169.2, 237.6] |  |  | 500 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 74.9 | 146.8 [146.8, 146.8] | 170.8 [222.5, 239.3] | +1.7 (+1%) [+1.7, +1.7] | +1.7 (+1%) [+1.7, +1.7] | 500 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 86.0 | 157.9 [158.4, 244.1] | 182.1 [248.6, 319.9] | +12.9 (+9%) [+12.8, +12.9] | +13.1 (+8%) [+13.0, +13.2] | 500 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 97.4 | 169.3 [224.6, 239.1] | 193.7 [300.2, 333.4] |  |  | 500 |

### lte (70 ms RTT, 12 Mbit/s down, 12 Mbit/s up, 1% random loss each way), 35KB response, padded (amplification factor 6, initial window 30 packets, client first flight padded per suite)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 73.2 | 145.0 [145.1, 145.1] | 169.1 [220.8, 236.5] |  |  | 500 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 74.8 | 146.7 [146.8, 146.9] | 170.8 [225.3, 240.2] | +1.7 (+1%) [+1.7, +1.7] | +1.7 (+1%) [+1.7, +1.7] | 500 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 86.0 | 157.9 [158.4, 230.8] | 182.1 [248.4, 312.1] | +12.9 (+9%) [+12.8, +12.9] | +13.1 (+8%) [+13.0, +13.2] | 500 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 97.4 | 169.3 [225.0, 241.8] | 194.2 [301.7, 331.9] |  |  | 500 |

### lte (70 ms RTT, 12 Mbit/s down, 12 Mbit/s up, 1% random loss each way), 35KB response, token (address validated by a token (emulated: amplification factor 1000), initial window 10 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 73.2 | 145.0 [145.1, 145.2] | 231.0 [290.1, 357.8] |  |  | 500 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 74.9 | 146.8 [146.8, 147.2] | 232.7 [295.6, 362.1] | +1.7 (+1%) [+1.7, +1.7] | +1.7 (+1%) [+1.7, +1.7] | 500 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 148.8 | 220.6 [221.2, 296.6] | 304.5 [372.9, 506.6] | +75.6 (+52%) [+75.6, +75.7] | +73.6 (+32%) [+73.4, +73.9] | 497 (3 failed) |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 160.6 | 232.5 [293.3, 307.7] | 312.1 [435.7, 450.8] |  |  | 500 |

### lte (70 ms RTT, 12 Mbit/s down, 12 Mbit/s up, 1% random loss each way), 35KB response, retry (address validated by a Retry, initial window 30 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 144.3 | 216.2 [216.2, 217.3] | 240.2 [297.6, 322.4] |  |  | 500 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 146.1 | 218.0 [218.0, 218.1] | 242.0 [296.5, 312.1] | +1.8 (+1%) [+1.8, +1.8] | +1.8 (+1%) [+1.7, +1.8] | 500 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 157.2 | 229.1 [229.5, 298.8] | 253.3 [319.5, 374.3] | +12.9 (+6%) [+12.9, +13.0] | +13.1 (+5%) [+13.0, +13.2] | 500 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 168.6 | 240.5 [297.9, 330.4] | 264.9 [373.4, 407.7] |  |  | 500 |

### lte (70 ms RTT, 12 Mbit/s down, 12 Mbit/s up, 3% random loss each way), 35KB response, strict (amplification factor 3, initial window 10 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 73.2 | 145.0 [145.1, 374.4] | 295.8 [363.0, 645.6] |  |  | 500 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 74.9 | 146.8 [146.9, 372.5] | 296.2 [373.9, 624.0] | +1.7 (+1%) [+1.7, +1.7] | +0.3 (+0%) [-2.8, +2.6] | 500 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 154.0 | 289.0 [303.4, 544.5] | 504.8 [582.3, 791.2] | +144.0 (+99%) [+80.7, +145.5] | +209.0 (+71%) [+150.3, +212.4] | 491 (9 failed) |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 227.9 | 360.4 [370.1, 579.9] | 506.4 [582.4, 795.3] |  |  | 498 (2 failed) |

### lte (70 ms RTT, 12 Mbit/s down, 12 Mbit/s up, 3% random loss each way), 35KB response, lax (amplification factor 20, initial window 30 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 73.2 | 145.0 [145.1, 324.3] | 224.1 [237.7, 401.2] |  |  | 500 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 74.9 | 146.8 [166.8, 363.4] | 228.1 [290.4, 461.4] | +1.7 (+1%) [+1.7, +1.7] | +4.0 (+2%) [+0.9, +8.2] | 500 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 86.3 | 158.5 [244.3, 516.1] | 252.5 [373.4, 656.7] | +13.4 (+9%) [+13.2, +76.1] | +28.4 (+13%) [+24.3, +76.1] | 500 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 153.5 | 227.1 [249.8, 455.2] | 308.9 [386.3, 557.0] |  |  | 500 |

### lte (70 ms RTT, 12 Mbit/s down, 12 Mbit/s up, 3% random loss each way), 35KB response, padded (amplification factor 6, initial window 30 packets, client first flight padded per suite)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 73.2 | 145.0 [145.1, 577.0] | 229.1 [250.4, 652.6] |  |  | 500 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 74.9 | 146.8 [146.8, 372.5] | 229.0 [243.5, 474.5] | +1.7 (+1%) [+1.7, +1.7] | -0.2 (-0%) [-4.3, +4.6] | 500 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 86.3 | 158.4 [231.2, 437.5] | 257.2 [343.1, 480.1] | +13.4 (+9%) [+13.1, +75.0] | +28.0 (+12%) [+18.9, +67.9] | 500 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 156.1 | 230.6 [258.0, 510.1] | 312.4 [382.2, 621.2] |  |  | 500 |

### lte (70 ms RTT, 12 Mbit/s down, 12 Mbit/s up, 3% random loss each way), 35KB response, token (address validated by a token (emulated: amplification factor 1000), initial window 10 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 73.2 | 145.0 [145.1, 225.6] | 293.8 [359.2, 503.6] |  |  | 500 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 74.9 | 146.8 [146.8, 504.0] | 300.2 [372.2, 714.7] | +1.7 (+1%) [+1.7, +1.7] | +6.4 (+2%) [+3.6, +16.3] | 500 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 149.1 | 221.4 [297.2, 438.1] | 433.2 [518.9, 657.8] | +76.4 (+53%) [+76.0, +77.1] | +139.4 (+47%) [+88.8, +143.1] | 493 (7 failed) |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 224.2 | 297.2 [314.2, 458.4] | 444.4 [515.6, 652.1] |  |  | 500 |

### lte (70 ms RTT, 12 Mbit/s down, 12 Mbit/s up, 3% random loss each way), 35KB response, retry (address validated by a Retry, initial window 30 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 144.3 | 216.2 [216.4, 1216.3] | 298.4 [321.5, 1240.3] |  |  | 500 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 146.1 | 218.0 [218.4, 434.2] | 299.6 [322.4, 529.8] | +1.8 (+1%) [+1.8, +1.8] | +1.2 (+0%) [-2.4, +5.6] | 500 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 157.5 | 229.8 [310.1, 516.0] | 335.3 [442.2, 619.2] | +13.6 (+6%) [+13.2, +76.2] | +36.9 (+12%) [+23.9, +74.2] | 500 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 225.5 | 300.8 [321.0, 521.8] | 381.4 [455.1, 647.1] |  |  | 500 |

### lte (70 ms RTT, 12 Mbit/s down, 12 Mbit/s up, 5% random loss each way), 35KB response, strict (amplification factor 3, initial window 10 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 73.2 | 145.1 [221.8, 1145.2] | 358.9 [443.5, 1427.5] |  |  | 500 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 74.9 | 146.8 [300.0, 586.9] | 363.5 [516.2, 800.7] | +1.7 (+1%) [+1.7, +1.7] | +4.6 (+1%) [+1.2, +49.8] | 500 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 220.1 | 293.3 [376.2, 577.1] | 577.2 [663.1, 858.7] | +148.3 (+102%) [+147.6, +149.6] | +218.3 (+61%) [+170.2, +241.9] | 484 (16 failed) |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 292.5 | 365.5 [440.9, 695.9] | 579.7 [717.0, 941.6] |  |  | 497 (3 failed) |

### lte (70 ms RTT, 12 Mbit/s down, 12 Mbit/s up, 5% random loss each way), 35KB response, lax (amplification factor 20, initial window 30 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 73.2 | 145.1 [217.9, 904.3] | 235.7 [318.3, 1052.8] |  |  | 500 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 74.9 | 146.8 [363.0, 588.0] | 240.0 [447.2, 665.5] | +1.7 (+1%) [+1.7, +1.7] | +4.3 (+2%) [+1.9, +14.7] | 500 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 151.6 | 226.7 [370.7, 639.6] | 340.2 [467.1, 728.5] | +81.7 (+56%) [+80.2, +83.2] | +104.5 (+44%) [+86.5, +133.3] | 500 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 162.6 | 236.6 [344.5, 593.8] | 374.1 [475.9, 737.7] |  |  | 499 (1 failed) |

### lte (70 ms RTT, 12 Mbit/s down, 12 Mbit/s up, 5% random loss each way), 35KB response, padded (amplification factor 6, initial window 30 packets, client first flight padded per suite)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 73.2 | 145.1 [145.3, 778.5] | 234.6 [311.6, 879.2] |  |  | 499 (1 failed) |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 74.9 | 146.8 [300.0, 505.3] | 237.4 [387.1, 644.8] | +1.7 (+1%) [+1.7, +1.7] | +2.8 (+1%) [-0.1, +6.3] | 500 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 151.2 | 225.9 [325.6, 585.2] | 324.2 [454.8, 687.0] | +80.9 (+56%) [+78.8, +82.4] | +89.5 (+38%) [+79.3, +131.2] | 500 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 162.2 | 236.5 [355.6, 651.7] | 374.6 [497.3, 749.1] |  |  | 500 |

### lte (70 ms RTT, 12 Mbit/s down, 12 Mbit/s up, 5% random loss each way), 35KB response, token (address validated by a token (emulated: amplification factor 1000), initial window 10 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 73.2 | 145.1 [146.5, 700.0] | 357.5 [431.4, 982.0] |  |  | 500 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 74.9 | 146.8 [362.8, 610.6] | 362.7 [517.3, 802.2] | +1.7 (+1%) [+1.7, +1.7] | +5.2 (+1%) [+1.8, +54.9] | 500 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 152.7 | 289.3 [386.2, 648.2] | 507.5 [645.6, 926.8] | +144.3 (+99%) [+143.1, +145.8] | +150.0 (+42%) [+144.9, +200.3] | 488 (12 failed) |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 227.9 | 301.7 [438.9, 726.7] | 515.9 [653.3, 1007.7] |  |  | 500 |

### lte (70 ms RTT, 12 Mbit/s down, 12 Mbit/s up, 5% random loss each way), 35KB response, retry (address validated by a Retry, initial window 30 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 144.3 | 216.2 [395.5, 1217.1] | 308.6 [512.9, 1326.6] |  |  | 500 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 146.1 | 218.0 [408.6, 699.1] | 309.5 [493.9, 773.5] | +1.8 (+1%) [+1.7, +1.8] | +0.9 (+0%) [-11.1, +3.5] | 500 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 224.1 | 298.1 [445.6, 711.1] | 403.3 [586.7, 853.7] | +81.9 (+38%) [+81.0, +83.1] | +94.6 (+31%) [+78.3, +134.3] | 500 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 235.4 | 309.0 [456.5, 718.1] | 446.5 [575.8, 872.2] |  |  | 499 (1 failed) |

### lte (70 ms RTT, 12 Mbit/s down, 12 Mbit/s up, 10% random loss each way), 35KB response, strict (amplification factor 3, initial window 10 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 73.2 | 145.1 [698.2, 1288.1] | 446.2 [933.8, 1715.4] |  |  | 499 (1 failed) |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 74.9 | 317.4 [627.9, 921.0] | 590.6 [940.5, 1349.6] | +172.3 (+119%) [+88.7, +217.9] | +144.4 (+32%) [+88.4, +209.5] | 500 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 232.1 | 372.5 [587.0, 1073.7] | 767.9 [1009.7, 1454.7] | +227.4 (+157%) [+154.5, +232.6] | +321.7 (+72%) [+258.2, +355.0] | 472 (28 failed) |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 363.1 | 502.5 [756.4, 1549.1] | 801.2 [1196.7, 2105.5] |  |  | 498 (2 failed) |

### lte (70 ms RTT, 12 Mbit/s down, 12 Mbit/s up, 10% random loss each way), 35KB response, lax (amplification factor 20, initial window 30 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 73.2 | 145.1 [698.1, 1329.0] | 318.1 [790.8, 1516.2] |  |  | 500 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 74.9 | 300.0 [577.4, 982.3] | 442.5 [712.2, 1138.9] | +154.9 (+107%) [+82.0, +217.6] | +124.4 (+39%) [+64.1, +148.2] | 500 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 219.5 | 307.5 [583.3, 945.1] | 473.2 [744.0, 1161.5] | +162.4 (+112%) [+150.3, +179.5] | +155.2 (+49%) [+135.6, +197.8] | 500 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 230.8 | 380.4 [659.4, 1007.0] | 550.2 [811.8, 1149.8] |  |  | 498 (2 failed) |

### lte (70 ms RTT, 12 Mbit/s down, 12 Mbit/s up, 10% random loss each way), 35KB response, padded (amplification factor 6, initial window 30 packets, client first flight padded per suite)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 73.2 | 216.9 [698.3, 1324.7] | 325.9 [788.1, 1477.4] |  |  | 500 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 74.9 | 227.6 [532.6, 845.9] | 389.3 [680.7, 1023.5] | +10.6 (+5%) [+1.7, +154.8] | +63.4 (+19%) [+3.1, +126.5] | 500 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 222.3 | 362.6 [583.3, 999.4] | 509.4 [745.3, 1202.6] | +145.6 (+67%) [+103.4, +229.1] | +183.5 (+56%) [+114.9, +211.4] | 500 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 235.2 | 362.8 [650.9, 1046.1] | 526.3 [868.1, 1284.5] |  |  | 500 |

### lte (70 ms RTT, 12 Mbit/s down, 12 Mbit/s up, 10% random loss each way), 35KB response, token (address validated by a token (emulated: amplification factor 1000), initial window 10 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 73.2 | 145.2 [698.3, 1328.4] | 498.1 [995.7, 1722.8] |  |  | 500 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 74.9 | 300.0 [577.6, 875.0] | 591.8 [906.7, 1244.1] | +154.8 (+107%) [+42.6, +211.9] | +93.8 (+19%) [+48.7, +174.4] | 500 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 232.5 | 364.3 [648.2, 944.2] | 712.4 [1007.0, 1412.9] | +219.1 (+151%) [+143.9, +232.7] | +214.3 (+43%) [+158.7, +271.5] | 479 (21 failed) |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 311.2 | 446.9 [790.4, 1387.0] | 751.1 [1152.4, 1722.4] |  |  | 496 (4 failed) |

### lte (70 ms RTT, 12 Mbit/s down, 12 Mbit/s up, 10% random loss each way), 35KB response, retry (address validated by a Retry, initial window 30 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 144.4 | 296.5 [1216.3, 2258.2] | 448.7 [1348.9, 2436.8] |  |  | 498 (2 failed) |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 146.3 | 374.8 [700.0, 1082.1] | 517.3 [803.9, 1261.0] | +78.3 (+26%) [-24.2, +144.9] | +68.6 (+15%) [-38.3, +129.1] | 500 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 293.6 | 393.8 [725.3, 1101.7] | 541.9 [877.8, 1295.6] | +97.2 (+33%) [-2.3, +165.0] | +93.2 (+21%) [+21.6, +179.3] | 499 (1 failed) |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 306.5 | 452.7 [727.8, 1229.3] | 633.6 [885.3, 1396.0] |  |  | 498 (2 failed) |

### lte (70 ms RTT, 12 Mbit/s down, 12 Mbit/s up, 1% bursty loss each way), 35KB response, strict (amplification factor 3, initial window 10 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 73.1 | 145.0 [145.1, 145.1] | 230.9 [231.0, 294.2] |  |  | 499 (1 failed) |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 74.9 | 146.8 [146.8, 146.8] | 232.7 [232.7, 302.8] | +1.7 (+1%) [+1.7, +1.7] | +1.7 (+1%) [+1.7, +1.7] | 500 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 153.0 | 224.8 [225.1, 225.8] | 309.3 [309.8, 436.2] | +79.8 (+55%) [+79.8, +79.8] | +78.4 (+34%) [+78.3, +78.4] | 497 (3 failed) |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 223.6 | 295.5 [296.0, 300.5] | 375.0 [377.3, 504.6] |  |  | 499 (1 failed) |

### lte (70 ms RTT, 12 Mbit/s down, 12 Mbit/s up, 1% bursty loss each way), 35KB response, lax (amplification factor 20, initial window 30 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 73.2 | 145.0 [145.1, 145.1] | 169.0 [169.1, 223.7] |  |  | 500 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 74.9 | 146.8 [146.8, 146.8] | 170.8 [170.8, 234.6] | +1.7 (+1%) [+1.7, +1.7] | +1.7 (+1%) [+1.7, +1.7] | 499 (1 failed) |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 86.0 | 157.9 [158.1, 159.1] | 181.9 [182.2, 263.3] | +12.8 (+9%) [+12.8, +12.9] | +12.9 (+8%) [+12.8, +12.9] | 500 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 97.2 | 169.1 [169.6, 226.2] | 193.2 [194.0, 301.6] |  |  | 500 |

### lte (70 ms RTT, 12 Mbit/s down, 12 Mbit/s up, 1% bursty loss each way), 35KB response, padded (amplification factor 6, initial window 30 packets, client first flight padded per suite)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 73.1 | 145.0 [145.1, 145.1] | 169.0 [169.1, 224.6] |  |  | 500 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 74.9 | 146.8 [146.8, 146.8] | 170.8 [170.8, 233.6] | +1.7 (+1%) [+1.7, +1.7] | +1.7 (+1%) [+1.7, +1.7] | 500 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 86.0 | 157.9 [158.2, 221.9] | 181.9 [182.3, 297.6] | +12.8 (+9%) [+12.8, +12.9] | +12.8 (+8%) [+12.8, +12.9] | 500 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 97.3 | 169.2 [169.6, 233.7] | 193.2 [194.1, 309.2] |  |  | 500 |

### lte (70 ms RTT, 12 Mbit/s down, 12 Mbit/s up, 1% bursty loss each way), 35KB response, token (address validated by a token (emulated: amplification factor 1000), initial window 10 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 73.1 | 145.0 [145.1, 145.2] | 230.9 [231.0, 297.4] |  |  | 500 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 74.8 | 146.7 [146.8, 146.8] | 232.7 [232.7, 296.5] | +1.7 (+1%) [+1.7, +1.7] | +1.7 (+1%) [+1.7, +1.7] | 500 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 148.7 | 220.6 [220.8, 221.2] | 304.1 [304.4, 370.4] | +75.6 (+52%) [+75.5, +75.6] | +73.1 (+32%) [+73.1, +73.2] | 498 (2 failed) |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 160.5 | 232.4 [232.8, 294.9] | 310.9 [311.8, 438.3] |  |  | 500 |

### lte (70 ms RTT, 12 Mbit/s down, 12 Mbit/s up, 1% bursty loss each way), 35KB response, retry (address validated by a Retry, initial window 30 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 144.3 | 216.2 [216.2, 216.4] | 240.2 [240.3, 299.1] |  |  | 498 (2 failed) |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 146.1 | 217.9 [218.0, 218.1] | 242.0 [242.0, 296.6] | +1.8 (+1%) [+1.8, +1.8] | +1.8 (+1%) [+1.8, +1.8] | 500 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 157.2 | 229.1 [229.3, 229.9] | 253.1 [253.6, 321.6] | +12.9 (+6%) [+12.9, +12.9] | +12.9 (+5%) [+12.9, +13.0] | 499 (1 failed) |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 168.5 | 240.4 [240.9, 305.2] | 264.5 [265.4, 381.6] |  |  | 500 |

### lte (70 ms RTT, 12 Mbit/s down, 12 Mbit/s up, 3% bursty loss each way), 35KB response, strict (amplification factor 3, initial window 10 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 73.2 | 145.0 [145.1, 145.9] | 231.0 [296.3, 406.8] |  |  | 500 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 74.9 | 146.8 [146.8, 310.2] | 232.7 [296.1, 449.3] | +1.7 (+1%) [+1.7, +1.7] | +1.7 (+1%) [+1.7, +1.7] | 499 (1 failed) |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 153.0 | 224.9 [289.7, 377.6] | 309.9 [503.2, 717.0] | +79.9 (+55%) [+79.8, +80.0] | +78.9 (+34%) [+78.6, +135.2] | 488 (12 failed) |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 224.1 | 296.4 [365.5, 587.5] | 437.5 [514.3, 805.2] |  |  | 499 (1 failed) |

### lte (70 ms RTT, 12 Mbit/s down, 12 Mbit/s up, 3% bursty loss each way), 35KB response, lax (amplification factor 20, initial window 30 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 73.2 | 145.0 [145.1, 433.4] | 169.1 [226.3, 661.1] |  |  | 498 (2 failed) |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 74.9 | 146.8 [146.8, 504.4] | 170.8 [229.9, 580.5] | +1.7 (+1%) [+1.7, +1.7] | +1.7 (+1%) [+1.7, +1.7] | 499 (1 failed) |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 86.0 | 157.9 [158.4, 315.3] | 182.2 [256.2, 518.6] | +12.9 (+9%) [+12.9, +12.9] | +13.1 (+8%) [+13.0, +13.2] | 499 (1 failed) |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 97.4 | 169.4 [231.6, 415.9] | 194.5 [309.3, 581.5] |  |  | 499 (1 failed) |

### lte (70 ms RTT, 12 Mbit/s down, 12 Mbit/s up, 3% bursty loss each way), 35KB response, padded (amplification factor 6, initial window 30 packets, client first flight padded per suite)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 73.1 | 145.0 [145.1, 226.4] | 169.1 [229.5, 440.8] |  |  | 498 (2 failed) |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 74.9 | 146.8 [146.8, 363.3] | 170.8 [234.5, 579.7] | +1.7 (+1%) [+1.7, +1.7] | +1.7 (+1%) [+1.7, +1.7] | 498 (2 failed) |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 86.1 | 158.0 [220.4, 436.0] | 182.2 [297.6, 543.5] | +12.9 (+9%) [+12.9, +13.0] | +13.1 (+8%) [+13.0, +13.4] | 500 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 97.4 | 169.5 [233.7, 471.9] | 247.0 [310.4, 610.7] |  |  | 499 (1 failed) |

### lte (70 ms RTT, 12 Mbit/s down, 12 Mbit/s up, 3% bursty loss each way), 35KB response, token (address validated by a token (emulated: amplification factor 1000), initial window 10 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 73.2 | 145.0 [145.1, 218.5] | 231.0 [297.0, 508.8] |  |  | 499 (1 failed) |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 74.9 | 146.8 [146.8, 363.3] | 232.7 [299.8, 622.1] | +1.7 (+1%) [+1.7, +1.7] | +1.7 (+1%) [+1.7, +1.7] | 499 (1 failed) |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 148.8 | 220.7 [221.6, 360.7] | 304.8 [432.9, 570.9] | +75.7 (+52%) [+75.6, +75.7] | +73.8 (+32%) [+73.5, +75.5] | 496 (4 failed) |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 160.8 | 232.8 [300.4, 570.0] | 317.0 [450.3, 757.5] |  |  | 497 (3 failed) |

### lte (70 ms RTT, 12 Mbit/s down, 12 Mbit/s up, 3% bursty loss each way), 35KB response, retry (address validated by a Retry, initial window 30 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 144.3 | 216.2 [216.3, 346.1] | 240.2 [298.4, 525.4] |  |  | 496 (4 failed) |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 146.1 | 218.0 [218.0, 700.0] | 242.0 [305.7, 779.2] | +1.8 (+1%) [+1.8, +1.8] | +1.8 (+1%) [+1.8, +1.8] | 494 (6 failed) |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 157.2 | 229.1 [291.5, 607.6] | 253.3 [367.8, 734.7] | +13.0 (+6%) [+12.9, +13.0] | +13.1 (+5%) [+13.0, +13.4] | 498 (2 failed) |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 168.6 | 240.6 [301.9, 456.2] | 265.5 [380.9, 645.6] |  |  | 499 (1 failed) |

### slow4g (150 ms RTT, 1.6 Mbit/s down, 750 kbit/s up, 1% random loss each way), 35KB response, strict (amplification factor 3, initial window 10 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 175.0 | 347.8 [347.8, 347.9] | 617.1 [685.1, 787.2] |  |  | 500 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 194.3 | 374.2 [374.2, 374.4] | 643.6 [732.0, 856.2] | +26.5 (+8%) [+26.4, +26.5] | +26.4 (+4%) [+26.4, +26.5] | 500 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 407.4 | 571.8 [572.2, 712.9] | 829.2 [962.6, 1184.7] | +224.1 (+64%) [+224.0, +224.1] | +212.1 (+34%) [+211.9, +212.5] | 495 (5 failed) |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 555.4 | 719.8 [742.3, 898.7] | 950.9 [1090.1, 1228.8] |  |  | 500 |

### slow4g (150 ms RTT, 1.6 Mbit/s down, 750 kbit/s up, 1% random loss each way), 35KB response, lax (amplification factor 20, initial window 30 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 175.0 | 347.8 [347.8, 347.9] | 527.9 [530.1, 672.8] |  |  | 500 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 194.3 | 374.2 [374.2, 374.5] | 554.3 [567.0, 705.4] | +26.4 (+8%) [+26.4, +26.4] | +26.4 (+5%) [+26.4, +26.5] | 500 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 274.1 | 438.6 [439.0, 589.9] | 618.8 [700.9, 811.8] | +90.8 (+26%) [+90.8, +90.8] | +90.9 (+17%) [+90.8, +91.0] | 500 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 352.4 | 516.8 [565.0, 697.0] | 697.3 [815.4, 942.1] |  |  | 500 |

### slow4g (150 ms RTT, 1.6 Mbit/s down, 750 kbit/s up, 1% random loss each way), 35KB response, padded (amplification factor 6, initial window 30 packets, client first flight padded per suite)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 175.0 | 347.8 [347.8, 347.9] | 527.9 [528.7, 665.9] |  |  | 500 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 194.3 | 374.2 [374.2, 374.4] | 554.3 [567.0, 685.4] | +26.4 (+8%) [+26.4, +26.5] | +26.4 (+5%) [+26.4, +26.5] | 500 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 274.2 | 438.6 [439.0, 590.4] | 618.8 [742.4, 864.2] | +90.8 (+26%) [+90.8, +90.9] | +91.0 (+17%) [+90.9, +91.1] | 500 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 352.4 | 516.8 [552.9, 699.4] | 697.4 [810.7, 956.4] |  |  | 500 |

### slow4g (150 ms RTT, 1.6 Mbit/s down, 750 kbit/s up, 1% random loss each way), 35KB response, token (address validated by a token (emulated: amplification factor 1000), initial window 10 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 175.0 | 347.8 [347.8, 347.9] | 617.1 [684.7, 791.7] |  |  | 500 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 194.3 | 374.2 [374.2, 374.4] | 643.6 [698.0, 842.9] | +26.5 (+8%) [+26.4, +26.5] | +26.4 (+4%) [+26.4, +26.5] | 500 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 381.9 | 546.3 [546.9, 696.2] | 796.8 [919.7, 1063.5] | +198.6 (+57%) [+198.5, +198.6] | +179.6 (+29%) [+179.5, +180.2] | 498 (2 failed) |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 463.6 | 628.1 [719.6, 828.6] | 849.8 [1035.4, 1153.9] |  |  | 500 |

### slow4g (150 ms RTT, 1.6 Mbit/s down, 750 kbit/s up, 1% random loss each way), 35KB response, retry (address validated by a Retry, initial window 30 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 339.2 | 511.9 [512.0, 513.2] | 692.0 [739.5, 885.1] |  |  | 500 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 358.6 | 538.4 [538.5, 538.6] | 718.5 [731.3, 850.2] | +26.5 (+5%) [+26.5, +26.5] | +26.5 (+4%) [+26.5, +26.5] | 500 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 438.5 | 602.9 [603.8, 784.4] | 783.3 [915.0, 1049.5] | +91.0 (+18%) [+91.0, +91.1] | +91.2 (+13%) [+91.1, +91.5] | 500 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 516.7 | 681.1 [721.2, 825.9] | 861.8 [970.0, 1072.3] |  |  | 500 |

### slow4g (150 ms RTT, 1.6 Mbit/s down, 750 kbit/s up, 3% random loss each way), 35KB response, strict (amplification factor 3, initial window 10 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 175.0 | 347.8 [347.8, 758.3] | 726.5 [855.7, 1275.3] |  |  | 500 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 194.3 | 374.2 [544.2, 1182.3] | 767.2 [920.4, 1663.1] | +26.4 (+8%) [+26.4, +26.5] | +40.7 (+6%) [+19.5, +70.7] | 500 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 413.8 | 676.8 [762.3, 1213.8] | 1145.2 [1337.9, 1696.9] | +329.1 (+95%) [+230.2, +341.6] | +418.7 (+58%) [+351.0, +448.4] | 495 (5 failed) |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 665.2 | 839.7 [908.5, 1390.4] | 1195.1 [1366.8, 1840.1] |  |  | 497 (3 failed) |

### slow4g (150 ms RTT, 1.6 Mbit/s down, 750 kbit/s up, 3% random loss each way), 35KB response, lax (amplification factor 20, initial window 30 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 175.0 | 347.8 [347.8, 549.3] | 568.2 [665.9, 968.8] |  |  | 500 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 194.3 | 374.2 [374.3, 1053.2] | 608.8 [705.7, 1266.5] | +26.4 (+8%) [+26.4, +26.5] | +40.6 (+7%) [+12.3, +75.1] | 500 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 274.4 | 438.9 [605.4, 1099.7] | 749.3 [905.9, 1396.7] | +91.2 (+26%) [+91.0, +91.6] | +181.1 (+32%) [+149.7, +208.9] | 500 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 417.3 | 612.9 [795.1, 1354.9] | 854.7 [1013.8, 1555.0] |  |  | 500 |

### slow4g (150 ms RTT, 1.6 Mbit/s down, 750 kbit/s up, 3% random loss each way), 35KB response, padded (amplification factor 6, initial window 30 packets, client first flight padded per suite)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 175.0 | 347.8 [347.8, 1347.0] | 589.3 [672.6, 1527.9] |  |  | 500 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 194.3 | 374.2 [374.8, 1183.0] | 622.8 [739.5, 1389.2] | +26.4 (+8%) [+26.4, +26.5] | +33.5 (+6%) [+5.8, +61.2] | 500 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 274.4 | 439.2 [618.4, 1049.0] | 752.6 [899.9, 1301.5] | +91.4 (+26%) [+91.1, +187.6] | +163.3 (+28%) [+139.7, +187.4] | 500 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 429.5 | 606.6 [763.9, 1319.3] | 851.4 [1025.5, 1572.5] |  |  | 500 |

### slow4g (150 ms RTT, 1.6 Mbit/s down, 750 kbit/s up, 3% random loss each way), 35KB response, token (address validated by a token (emulated: amplification factor 1000), initial window 10 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 175.0 | 347.8 [347.8, 758.3] | 719.7 [847.1, 1255.2] |  |  | 500 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 194.3 | 374.2 [374.4, 1053.1] | 753.3 [902.7, 1547.4] | +26.5 (+8%) [+26.4, +26.5] | +33.6 (+5%) [+20.9, +62.3] | 500 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 382.3 | 546.9 [730.8, 1194.2] | 970.2 [1216.4, 1680.7] | +199.1 (+57%) [+198.8, +205.0] | +250.6 (+35%) [+219.7, +319.8] | 494 (6 failed) |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 553.9 | 725.8 [841.9, 1552.2] | 1073.1 [1229.4, 1918.1] |  |  | 500 |

### slow4g (150 ms RTT, 1.6 Mbit/s down, 750 kbit/s up, 3% random loss each way), 35KB response, retry (address validated by a Retry, initial window 30 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 339.3 | 511.9 [512.2, 1512.0] | 763.8 [852.8, 1692.2] |  |  | 500 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 358.6 | 538.4 [538.8, 1227.3] | 792.9 [904.7, 1561.1] | +26.5 (+5%) [+26.5, +26.5] | +29.1 (+4%) [+5.6, +51.0] | 500 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 438.8 | 603.6 [782.5, 1427.1] | 921.0 [1101.4, 1625.9] | +91.7 (+18%) [+91.2, +189.9] | +157.3 (+21%) [+143.2, +181.5] | 500 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 588.0 | 776.9 [942.0, 1387.5] | 1015.2 [1196.8, 1637.7] |  |  | 500 |

### slow4g (150 ms RTT, 1.6 Mbit/s down, 750 kbit/s up, 5% random loss each way), 35KB response, strict (amplification factor 3, initial window 10 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 175.0 | 347.8 [523.3, 1558.0] | 822.8 [1043.8, 1931.0] |  |  | 500 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 194.3 | 374.2 [869.1, 1436.2] | 893.9 [1267.4, 1925.5] | +26.5 (+8%) [+26.4, +26.5] | +71.1 (+9%) [+45.6, +116.3] | 500 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 530.4 | 707.6 [910.5, 1434.8] | 1244.4 [1529.8, 2019.2] | +359.9 (+103%) [+353.8, +367.7] | +421.6 (+51%) [+383.7, +479.1] | 484 (16 failed) |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 697.6 | 871.9 [1104.7, 1716.6] | 1346.0 [1668.2, 2322.7] |  |  | 498 (2 failed) |

### slow4g (150 ms RTT, 1.6 Mbit/s down, 750 kbit/s up, 5% random loss each way), 35KB response, lax (amplification factor 20, initial window 30 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 175.0 | 347.8 [523.2, 1558.2] | 652.0 [897.7, 1849.1] |  |  | 500 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 194.3 | 374.2 [801.9, 1420.7] | 692.3 [1077.6, 1696.4] | +26.5 (+8%) [+26.4, +26.5] | +40.3 (+6%) [+25.2, +58.2] | 500 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 391.5 | 562.0 [793.9, 1365.0] | 851.7 [1121.5, 1644.5] | +214.3 (+62%) [+207.5, +220.6] | +199.8 (+31%) [+157.9, +234.9] | 500 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 467.3 | 650.7 [981.9, 1448.7] | 972.5 [1331.5, 1775.0] |  |  | 500 |

### slow4g (150 ms RTT, 1.6 Mbit/s down, 750 kbit/s up, 5% random loss each way), 35KB response, padded (amplification factor 6, initial window 30 packets, client first flight padded per suite)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 175.0 | 347.8 [519.6, 1558.1] | 645.5 [824.2, 1757.6] |  |  | 500 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 194.3 | 374.2 [732.3, 1231.3] | 678.0 [1066.2, 1579.6] | +26.4 (+8%) [+26.4, +26.5] | +32.6 (+5%) [+12.6, +47.1] | 500 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 392.1 | 580.6 [939.3, 1553.9] | 883.3 [1268.6, 1859.6] | +232.9 (+67%) [+220.2, +240.7] | +237.8 (+37%) [+204.2, +262.3] | 500 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 460.6 | 637.9 [802.2, 1390.8] | 939.8 [1203.8, 1698.4] |  |  | 500 |

### slow4g (150 ms RTT, 1.6 Mbit/s down, 750 kbit/s up, 5% random loss each way), 35KB response, token (address validated by a token (emulated: amplification factor 1000), initial window 10 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 175.0 | 347.8 [523.1, 1365.9] | 834.0 [1004.0, 1877.1] |  |  | 500 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 194.3 | 374.2 [758.3, 1353.1] | 869.0 [1257.4, 1828.3] | +26.5 (+8%) [+26.4, +26.5] | +35.0 (+4%) [+8.1, +62.1] | 500 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 391.6 | 565.9 [875.0, 1531.1] | 1162.3 [1470.7, 2037.1] | +218.1 (+63%) [+214.2, +328.5] | +328.3 (+39%) [+260.5, +360.2] | 490 (10 failed) |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 592.8 | 770.8 [1040.0, 1713.4] | 1224.9 [1537.7, 2292.7] |  |  | 499 (1 failed) |

### slow4g (150 ms RTT, 1.6 Mbit/s down, 750 kbit/s up, 5% random loss each way), 35KB response, retry (address validated by a Retry, initial window 30 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 339.3 | 511.9 [997.7, 1722.5] | 830.0 [1485.5, 2029.2] |  |  | 500 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 358.7 | 538.4 [896.8, 1361.4] | 848.8 [1223.4, 1759.6] | +26.5 (+5%) [+26.5, +26.6] | +18.8 (+2%) [-1.3, +34.0] | 500 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 568.1 | 745.0 [1088.2, 1680.6] | 1071.6 [1427.9, 1999.7] | +233.1 (+46%) [+221.5, +239.8] | +241.6 (+29%) [+214.9, +269.1] | 500 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 637.4 | 814.7 [1216.3, 1624.0] | 1120.5 [1514.1, 1954.9] |  |  | 499 (1 failed) |

### slow4g (150 ms RTT, 1.6 Mbit/s down, 750 kbit/s up, 10% random loss each way), 35KB response, strict (amplification factor 3, initial window 10 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 175.0 | 348.2 [1347.9, 2180.8] | 1103.8 [1923.5, 2976.9] |  |  | 500 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 194.4 | 615.0 [1197.1, 1891.6] | 1302.8 [2030.0, 2791.8] | +266.7 (+77%) [+31.2, +384.3] | +199.1 (+18%) [+62.4, +327.9] | 500 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 695.1 | 1060.7 [1537.0, 2355.8] | 1849.9 [2427.5, 3290.9] | +712.5 (+205%) [+464.9, +745.6] | +746.1 (+68%) [+664.0, +839.5] | 472 (28 failed) |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 869.4 | 1206.5 [1831.1, 2840.8] | 1933.2 [2592.5, 3760.9] |  |  | 497 (3 failed) |

### slow4g (150 ms RTT, 1.6 Mbit/s down, 750 kbit/s up, 10% random loss each way), 35KB response, lax (amplification factor 20, initial window 30 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 175.0 | 347.9 [1347.9, 2192.7] | 809.2 [1771.3, 2621.2] |  |  | 500 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 194.4 | 546.2 [1196.6, 1899.5] | 925.4 [1611.2, 2333.1] | +198.3 (+57%) [+26.5, +208.5] | +116.2 (+14%) [-6.1, +247.7] | 500 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 552.3 | 933.5 [1525.5, 2165.5] | 1334.1 [1930.5, 2602.1] | +585.6 (+168%) [+383.3, +699.8] | +524.9 (+65%) [+419.9, +621.5] | 500 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 637.8 | 1017.8 [1577.3, 2832.0] | 1435.0 [2023.4, 3229.2] |  |  | 496 (4 failed) |

### slow4g (150 ms RTT, 1.6 Mbit/s down, 750 kbit/s up, 10% random loss each way), 35KB response, padded (amplification factor 6, initial window 30 packets, client first flight padded per suite)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 175.0 | 347.8 [1022.5, 1679.8] | 797.2 [1598.0, 2340.6] |  |  | 500 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 194.4 | 548.6 [1370.9, 1899.9] | 1109.9 [1732.7, 2394.0] | +200.8 (+58%) [+193.3, +384.8] | +312.7 (+39%) [+215.0, +393.2] | 499 (1 failed) |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 532.2 | 862.2 [1515.5, 2146.5] | 1283.7 [1950.2, 2519.0] | +514.4 (+148%) [+457.1, +586.8] | +486.4 (+61%) [+423.0, +606.8] | 500 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 599.5 | 893.1 [1550.8, 2310.1] | 1339.8 [1933.0, 2768.4] |  |  | 498 (2 failed) |

### slow4g (150 ms RTT, 1.6 Mbit/s down, 750 kbit/s up, 10% random loss each way), 35KB response, token (address validated by a token (emulated: amplification factor 1000), initial window 10 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 175.0 | 347.9 [1347.9, 1837.3] | 1112.7 [1942.1, 2751.8] |  |  | 499 (1 failed) |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 194.4 | 712.6 [1361.1, 1880.9] | 1249.5 [2035.1, 2680.6] | +364.8 (+105%) [+196.4, +411.9] | +136.8 (+12%) [+36.3, +300.5] | 500 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 553.6 | 860.7 [1436.6, 2147.0] | 1565.4 [2251.5, 3077.4] | +512.9 (+147%) [+350.9, +605.2] | +452.8 (+41%) [+358.5, +592.1] | 472 (28 failed) |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 771.1 | 1084.3 [1835.8, 2657.4] | 1770.4 [2556.4, 3936.4] |  |  | 495 (5 failed) |

### slow4g (150 ms RTT, 1.6 Mbit/s down, 750 kbit/s up, 10% random loss each way), 35KB response, retry (address validated by a Retry, initial window 30 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 339.3 | 687.3 [1687.6, 2722.6] | 1129.1 [1998.6, 3140.7] |  |  | 500 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 359.1 | 896.8 [1537.1, 2131.1] | 1311.6 [1861.7, 2619.4] | +209.5 (+30%) [-79.7, +351.2] | +182.5 (+16%) [-42.5, +284.4] | 499 (1 failed) |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 703.9 | 1090.8 [1720.4, 2375.9] | 1477.9 [2107.3, 2772.6] | +403.5 (+59%) [+177.0, +525.7] | +348.7 (+31%) [+127.9, +492.4] | 500 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 866.0 | 1276.3 [1786.7, 2435.6] | 1630.5 [2211.1, 2979.6] |  |  | 500 |

### slow4g (150 ms RTT, 1.6 Mbit/s down, 750 kbit/s up, 1% bursty loss each way), 35KB response, strict (amplification factor 3, initial window 10 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 175.0 | 347.8 [347.8, 347.9] | 617.1 [617.2, 684.6] |  |  | 500 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 194.3 | 374.2 [374.2, 374.3] | 643.5 [643.6, 752.8] | +26.4 (+8%) [+26.4, +26.4] | +26.4 (+4%) [+26.4, +26.4] | 500 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 407.4 | 571.8 [572.1, 572.7] | 828.9 [829.4, 972.8] | +224.0 (+64%) [+224.0, +224.1] | +211.8 (+34%) [+211.7, +211.8] | 498 (2 failed) |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 555.0 | 719.4 [720.0, 847.1] | 940.1 [941.5, 1161.8] |  |  | 500 |

### slow4g (150 ms RTT, 1.6 Mbit/s down, 750 kbit/s up, 1% bursty loss each way), 35KB response, lax (amplification factor 20, initial window 30 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 175.0 | 347.8 [347.8, 347.9] | 527.9 [527.9, 529.3] |  |  | 500 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 194.3 | 374.2 [374.2, 374.3] | 554.3 [554.4, 645.8] | +26.4 (+8%) [+26.4, +26.5] | +26.4 (+5%) [+26.4, +26.5] | 498 (2 failed) |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 274.2 | 438.6 [438.9, 553.1] | 618.7 [619.2, 765.4] | +90.8 (+26%) [+90.8, +90.8] | +90.9 (+17%) [+90.8, +90.9] | 500 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 352.2 | 516.6 [517.2, 601.8] | 696.8 [697.8, 821.1] |  |  | 500 |

### slow4g (150 ms RTT, 1.6 Mbit/s down, 750 kbit/s up, 1% bursty loss each way), 35KB response, padded (amplification factor 6, initial window 30 packets, client first flight padded per suite)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 175.0 | 347.8 [347.8, 347.9] | 527.9 [527.9, 528.8] |  |  | 499 (1 failed) |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 194.3 | 374.2 [374.2, 374.3] | 554.3 [554.4, 630.4] | +26.4 (+8%) [+26.4, +26.4] | +26.4 (+5%) [+26.4, +26.4] | 500 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 274.1 | 438.5 [438.8, 439.8] | 618.6 [618.9, 742.6] | +90.8 (+26%) [+90.7, +90.8] | +90.8 (+17%) [+90.7, +90.8] | 500 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 352.2 | 516.7 [517.2, 600.2] | 696.8 [697.5, 811.7] |  |  | 500 |

### slow4g (150 ms RTT, 1.6 Mbit/s down, 750 kbit/s up, 1% bursty loss each way), 35KB response, token (address validated by a token (emulated: amplification factor 1000), initial window 10 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 175.0 | 347.8 [347.8, 347.9] | 617.1 [617.2, 708.4] |  |  | 500 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 194.3 | 374.2 [374.2, 374.3] | 643.5 [643.7, 774.9] | +26.4 (+8%) [+26.4, +26.5] | +26.4 (+4%) [+26.4, +26.5] | 500 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 381.9 | 546.3 [546.6, 547.2] | 796.4 [797.0, 936.8] | +198.5 (+57%) [+198.5, +198.6] | +179.3 (+29%) [+179.3, +179.4] | 496 (4 failed) |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 463.5 | 627.9 [628.2, 704.0] | 841.6 [842.3, 1007.6] |  |  | 499 (1 failed) |

### slow4g (150 ms RTT, 1.6 Mbit/s down, 750 kbit/s up, 1% bursty loss each way), 35KB response, retry (address validated by a Retry, initial window 30 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 339.2 | 511.9 [512.0, 512.1] | 692.0 [692.1, 760.4] |  |  | 497 (3 failed) |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 358.6 | 538.4 [538.5, 538.6] | 718.5 [718.6, 766.7] | +26.5 (+5%) [+26.5, +26.5] | +26.5 (+4%) [+26.5, +26.5] | 500 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 438.5 | 602.9 [603.1, 730.7] | 783.0 [783.5, 939.2] | +91.0 (+18%) [+90.9, +91.0] | +91.0 (+13%) [+91.0, +91.0] | 499 (1 failed) |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 516.6 | 681.0 [681.4, 826.6] | 861.1 [862.1, 1022.0] |  |  | 499 (1 failed) |

### slow4g (150 ms RTT, 1.6 Mbit/s down, 750 kbit/s up, 3% bursty loss each way), 35KB response, strict (amplification factor 3, initial window 10 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 175.0 | 347.8 [347.8, 516.3] | 617.1 [721.4, 1007.1] |  |  | 500 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 194.3 | 374.2 [374.3, 557.6] | 643.6 [822.7, 1164.8] | +26.4 (+8%) [+26.4, +26.4] | +26.5 (+4%) [+26.4, +27.1] | 500 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 407.5 | 572.0 [702.1, 1233.3] | 879.7 [1184.0, 1817.2] | +224.2 (+64%) [+224.1, +224.3] | +262.5 (+43%) [+213.3, +290.4] | 490 (10 failed) |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 555.4 | 720.0 [859.8, 1470.3] | 974.4 [1207.7, 1922.0] |  |  | 498 (2 failed) |

### slow4g (150 ms RTT, 1.6 Mbit/s down, 750 kbit/s up, 3% bursty loss each way), 35KB response, lax (amplification factor 20, initial window 30 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 175.0 | 347.8 [347.8, 524.6] | 527.9 [575.4, 1060.1] |  |  | 498 (2 failed) |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 194.3 | 374.2 [374.3, 1225.5] | 554.3 [651.0, 1615.6] | +26.4 (+8%) [+26.4, +26.5] | +26.5 (+5%) [+26.4, +26.5] | 498 (2 failed) |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 274.2 | 438.6 [439.1, 938.0] | 618.9 [749.9, 1455.7] | +90.8 (+26%) [+90.8, +90.8] | +91.0 (+17%) [+90.9, +91.1] | 499 (1 failed) |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 352.5 | 516.9 [632.1, 1298.8] | 702.8 [854.9, 1539.5] |  |  | 495 (5 failed) |

### slow4g (150 ms RTT, 1.6 Mbit/s down, 750 kbit/s up, 3% bursty loss each way), 35KB response, padded (amplification factor 6, initial window 30 packets, client first flight padded per suite)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 175.0 | 347.8 [347.8, 504.5] | 527.9 [557.3, 843.7] |  |  | 500 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 194.3 | 374.2 [374.3, 554.9] | 554.3 [615.7, 1093.6] | +26.4 (+8%) [+26.4, +26.5] | +26.4 (+5%) [+26.4, +26.5] | 498 (2 failed) |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 274.2 | 438.6 [535.8, 1103.0] | 618.8 [740.8, 1463.4] | +90.8 (+26%) [+90.8, +90.9] | +90.9 (+17%) [+90.9, +91.0] | 500 |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 352.5 | 517.0 [631.4, 1319.7] | 720.5 [848.8, 1553.5] |  |  | 500 |

### slow4g (150 ms RTT, 1.6 Mbit/s down, 750 kbit/s up, 3% bursty loss each way), 35KB response, token (address validated by a token (emulated: amplification factor 1000), initial window 10 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 175.0 | 347.8 [347.8, 561.4] | 617.1 [730.2, 1097.5] |  |  | 499 (1 failed) |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 194.3 | 374.2 [374.2, 548.6] | 643.6 [771.2, 1056.8] | +26.4 (+8%) [+26.4, +26.4] | +26.4 (+4%) [+26.4, +26.5] | 500 |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 381.9 | 546.4 [562.2, 1372.0] | 803.7 [1022.5, 1841.1] | +198.6 (+57%) [+198.6, +198.7] | +186.5 (+30%) [+179.8, +246.6] | 490 (10 failed) |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 463.7 | 628.2 [751.5, 1594.5] | 877.4 [1097.6, 1851.2] |  |  | 494 (6 failed) |

### slow4g (150 ms RTT, 1.6 Mbit/s down, 750 kbit/s up, 3% bursty loss each way), 35KB response, retry (address validated by a Retry, initial window 30 packets)

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 1541 | 339.2 | 511.9 [512.0, 688.7] | 692.0 [752.4, 1197.3] |  |  | 496 (4 failed) |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 1541 | 358.6 | 538.4 [538.5, 1347.4] | 718.6 [828.6, 1718.3] | +26.5 (+5%) [+26.5, +26.5] | +26.5 (+4%) [+26.5, +26.6] | 496 (4 failed) |
| L1-pq | X25519MLKEM768 | mldsa44 | 13562 | 438.5 | 603.0 [720.7, 1603.5] | 783.6 [996.9, 1861.4] | +91.1 (+18%) [+91.0, +91.1] | +91.6 (+13%) [+91.2, +94.0] | 496 (4 failed) |
| L5-pq | MLKEM1024 | mldsa87 | 24950 | 516.7 | 681.2 [784.6, 1584.2] | 875.1 [1017.2, 1860.9] |  |  | 499 (1 failed) |

## Experiment "webpki-loss": handshakes that never complete

A stall is a run that never completed the handshake and whose client sent at least 20 probes before its deadline. Rates with a 95% Wilson interval; "other" counts the remaining failures; the handshake median is over completed runs, in round trips.

### broadband (30 ms RTT, 100 Mbit/s down, 20 Mbit/s up, 1% random loss each way)

| Suite | Setting | amp | cwnd | Runs | Stalls | Stall rate | Other failures | Handshake (RTTs) |
|---|---|---|---|---|---|---|---|---|
| L1-classical | strict | 3 | 10 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.05 |
| L1-classical | lax | 20 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.05 |
| L1-classical | padded | 6 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.05 |
| L1-classical | token | 1000 | 10 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.05 |
| L1-classical | retry | 3 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 2.08 |
| L1-pq-kex | strict | 3 | 10 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.08 |
| L1-pq-kex | lax | 20 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.08 |
| L1-pq-kex | padded | 6 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.08 |
| L1-pq-kex | token | 1000 | 10 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.08 |
| L1-pq-kex | retry | 3 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 2.10 |
| L1-pq | strict | 3 | 10 | 500 | 1 | 0.20% [0.04, 1.12] | 0 | 2.15 |
| L1-pq | lax | 20 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.13 |
| L1-pq | padded | 6 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.14 |
| L1-pq | token | 1000 | 10 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 2.14 |
| L1-pq | retry | 3 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 2.16 |
| L5-pq | strict | 3 | 10 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 3.19 |
| L5-pq | lax | 20 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.21 |
| L5-pq | padded | 6 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.21 |
| L5-pq | token | 1000 | 10 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 2.22 |
| L5-pq | retry | 3 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 2.24 |

### broadband (30 ms RTT, 100 Mbit/s down, 20 Mbit/s up, 3% random loss each way)

| Suite | Setting | amp | cwnd | Runs | Stalls | Stall rate | Other failures | Handshake (RTTs) |
|---|---|---|---|---|---|---|---|---|
| L1-classical | strict | 3 | 10 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.05 |
| L1-classical | lax | 20 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.05 |
| L1-classical | padded | 6 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.05 |
| L1-classical | token | 1000 | 10 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.05 |
| L1-classical | retry | 3 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 2.08 |
| L1-pq-kex | strict | 3 | 10 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.08 |
| L1-pq-kex | lax | 20 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.08 |
| L1-pq-kex | padded | 6 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.08 |
| L1-pq-kex | token | 1000 | 10 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.08 |
| L1-pq-kex | retry | 3 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 2.10 |
| L1-pq | strict | 3 | 10 | 500 | 12 | 2.40% [1.38, 4.15] | 0 | 2.16 |
| L1-pq | lax | 20 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.14 |
| L1-pq | padded | 6 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.15 |
| L1-pq | token | 1000 | 10 | 500 | 2 | 0.40% [0.11, 1.45] | 0 | 2.14 |
| L1-pq | retry | 3 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 2.17 |
| L5-pq | strict | 3 | 10 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 4.17 |
| L5-pq | lax | 20 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 2.18 |
| L5-pq | padded | 6 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 2.18 |
| L5-pq | token | 1000 | 10 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 3.19 |
| L5-pq | retry | 3 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 3.21 |

### broadband (30 ms RTT, 100 Mbit/s down, 20 Mbit/s up, 5% random loss each way)

| Suite | Setting | amp | cwnd | Runs | Stalls | Stall rate | Other failures | Handshake (RTTs) |
|---|---|---|---|---|---|---|---|---|
| L1-classical | strict | 3 | 10 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.05 |
| L1-classical | lax | 20 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.05 |
| L1-classical | padded | 6 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.05 |
| L1-classical | token | 1000 | 10 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.05 |
| L1-classical | retry | 3 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 2.08 |
| L1-pq-kex | strict | 3 | 10 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.08 |
| L1-pq-kex | lax | 20 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.08 |
| L1-pq-kex | padded | 6 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.08 |
| L1-pq-kex | token | 1000 | 10 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.08 |
| L1-pq-kex | retry | 3 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 2.10 |
| L1-pq | strict | 3 | 10 | 500 | 20 | 4.00% [2.60, 6.10] | 0 | 3.14 |
| L1-pq | lax | 20 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 2.14 |
| L1-pq | padded | 6 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 2.14 |
| L1-pq | token | 1000 | 10 | 500 | 9 | 1.80% [0.95, 3.39] | 0 | 2.16 |
| L1-pq | retry | 3 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 3.16 |
| L5-pq | strict | 3 | 10 | 500 | 2 | 0.40% [0.11, 1.45] | 0 | 4.19 |
| L5-pq | lax | 20 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 2.21 |
| L5-pq | padded | 6 | 30 | 500 | 1 | 0.20% [0.04, 1.12] | 0 | 2.20 |
| L5-pq | token | 1000 | 10 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 3.22 |
| L5-pq | retry | 3 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 3.23 |

### broadband (30 ms RTT, 100 Mbit/s down, 20 Mbit/s up, 10% random loss each way)

| Suite | Setting | amp | cwnd | Runs | Stalls | Stall rate | Other failures | Handshake (RTTs) |
|---|---|---|---|---|---|---|---|---|
| L1-classical | strict | 3 | 10 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.05 |
| L1-classical | lax | 20 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.05 |
| L1-classical | padded | 6 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.05 |
| L1-classical | token | 1000 | 10 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.05 |
| L1-classical | retry | 3 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 1 | 2.08 |
| L1-pq-kex | strict | 3 | 10 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.08 |
| L1-pq-kex | lax | 20 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.08 |
| L1-pq-kex | padded | 6 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.08 |
| L1-pq-kex | token | 1000 | 10 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.08 |
| L1-pq-kex | retry | 3 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 2.11 |
| L1-pq | strict | 3 | 10 | 500 | 31 | 6.20% [4.40, 8.67] | 0 | 4.15 |
| L1-pq | lax | 20 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 3.14 |
| L1-pq | padded | 6 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 3.15 |
| L1-pq | token | 1000 | 10 | 500 | 13 | 2.60% [1.53, 4.40] | 0 | 3.30 |
| L1-pq | retry | 3 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 4.33 |
| L5-pq | strict | 3 | 10 | 500 | 5 | 1.00% [0.43, 2.32] | 0 | 5.24 |
| L5-pq | lax | 20 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 3.22 |
| L5-pq | padded | 6 | 30 | 500 | 1 | 0.20% [0.04, 1.12] | 0 | 3.22 |
| L5-pq | token | 1000 | 10 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 4.23 |
| L5-pq | retry | 3 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 4.24 |

### broadband (30 ms RTT, 100 Mbit/s down, 20 Mbit/s up, 1% bursty loss each way)

| Suite | Setting | amp | cwnd | Runs | Stalls | Stall rate | Other failures | Handshake (RTTs) |
|---|---|---|---|---|---|---|---|---|
| L1-classical | strict | 3 | 10 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.05 |
| L1-classical | lax | 20 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.05 |
| L1-classical | padded | 6 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 1 | 1.05 |
| L1-classical | token | 1000 | 10 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.05 |
| L1-classical | retry | 3 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 1 | 2.08 |
| L1-pq-kex | strict | 3 | 10 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.08 |
| L1-pq-kex | lax | 20 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.08 |
| L1-pq-kex | padded | 6 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.08 |
| L1-pq-kex | token | 1000 | 10 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.08 |
| L1-pq-kex | retry | 3 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 2.10 |
| L1-pq | strict | 3 | 10 | 500 | 4 | 0.80% [0.31, 2.04] | 0 | 2.15 |
| L1-pq | lax | 20 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.13 |
| L1-pq | padded | 6 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.13 |
| L1-pq | token | 1000 | 10 | 500 | 1 | 0.20% [0.04, 1.12] | 0 | 2.14 |
| L1-pq | retry | 3 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 1 | 2.16 |
| L5-pq | strict | 3 | 10 | 500 | 0 | 0.00% [0.00, 0.76] | 1 | 3.18 |
| L5-pq | lax | 20 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.21 |
| L5-pq | padded | 6 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.21 |
| L5-pq | token | 1000 | 10 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 2.21 |
| L5-pq | retry | 3 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 2 | 2.24 |

### broadband (30 ms RTT, 100 Mbit/s down, 20 Mbit/s up, 3% bursty loss each way)

| Suite | Setting | amp | cwnd | Runs | Stalls | Stall rate | Other failures | Handshake (RTTs) |
|---|---|---|---|---|---|---|---|---|
| L1-classical | strict | 3 | 10 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.05 |
| L1-classical | lax | 20 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.05 |
| L1-classical | padded | 6 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 1 | 1.05 |
| L1-classical | token | 1000 | 10 | 500 | 0 | 0.00% [0.00, 0.76] | 1 | 1.05 |
| L1-classical | retry | 3 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 2 | 2.08 |
| L1-pq-kex | strict | 3 | 10 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.08 |
| L1-pq-kex | lax | 20 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 2 | 1.08 |
| L1-pq-kex | padded | 6 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 1 | 1.08 |
| L1-pq-kex | token | 1000 | 10 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.08 |
| L1-pq-kex | retry | 3 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 2 | 2.10 |
| L1-pq | strict | 3 | 10 | 500 | 11 | 2.20% [1.23, 3.90] | 0 | 2.15 |
| L1-pq | lax | 20 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.14 |
| L1-pq | padded | 6 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.14 |
| L1-pq | token | 1000 | 10 | 500 | 5 | 1.00% [0.43, 2.32] | 2 | 2.14 |
| L1-pq | retry | 3 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 4 | 2.16 |
| L5-pq | strict | 3 | 10 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 3.19 |
| L5-pq | lax | 20 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 1 | 1.21 |
| L5-pq | padded | 6 | 30 | 500 | 1 | 0.20% [0.04, 1.12] | 0 | 1.22 |
| L5-pq | token | 1000 | 10 | 500 | 1 | 0.20% [0.04, 1.12] | 0 | 2.22 |
| L5-pq | retry | 3 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 1 | 2.24 |

### lte (70 ms RTT, 12 Mbit/s down, 12 Mbit/s up, 1% random loss each way)

| Suite | Setting | amp | cwnd | Runs | Stalls | Stall rate | Other failures | Handshake (RTTs) |
|---|---|---|---|---|---|---|---|---|
| L1-classical | strict | 3 | 10 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.04 |
| L1-classical | lax | 20 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.05 |
| L1-classical | padded | 6 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.05 |
| L1-classical | token | 1000 | 10 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.05 |
| L1-classical | retry | 3 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 2.06 |
| L1-pq-kex | strict | 3 | 10 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.07 |
| L1-pq-kex | lax | 20 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.07 |
| L1-pq-kex | padded | 6 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.07 |
| L1-pq-kex | token | 1000 | 10 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.07 |
| L1-pq-kex | retry | 3 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 2.09 |
| L1-pq | strict | 3 | 10 | 500 | 5 | 1.00% [0.43, 2.32] | 0 | 2.19 |
| L1-pq | lax | 20 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.23 |
| L1-pq | padded | 6 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.23 |
| L1-pq | token | 1000 | 10 | 500 | 3 | 0.60% [0.20, 1.75] | 0 | 2.13 |
| L1-pq | retry | 3 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 2.25 |
| L5-pq | strict | 3 | 10 | 500 | 1 | 0.20% [0.04, 1.12] | 0 | 3.20 |
| L5-pq | lax | 20 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.39 |
| L5-pq | padded | 6 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.39 |
| L5-pq | token | 1000 | 10 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 2.29 |
| L5-pq | retry | 3 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 2.41 |

### lte (70 ms RTT, 12 Mbit/s down, 12 Mbit/s up, 3% random loss each way)

| Suite | Setting | amp | cwnd | Runs | Stalls | Stall rate | Other failures | Handshake (RTTs) |
|---|---|---|---|---|---|---|---|---|
| L1-classical | strict | 3 | 10 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.05 |
| L1-classical | lax | 20 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.05 |
| L1-classical | padded | 6 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.05 |
| L1-classical | token | 1000 | 10 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.05 |
| L1-classical | retry | 3 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 2.06 |
| L1-pq-kex | strict | 3 | 10 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.07 |
| L1-pq-kex | lax | 20 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.07 |
| L1-pq-kex | padded | 6 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.07 |
| L1-pq-kex | token | 1000 | 10 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.07 |
| L1-pq-kex | retry | 3 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 2.09 |
| L1-pq | strict | 3 | 10 | 500 | 9 | 1.80% [0.95, 3.39] | 0 | 2.20 |
| L1-pq | lax | 20 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.23 |
| L1-pq | padded | 6 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.23 |
| L1-pq | token | 1000 | 10 | 500 | 7 | 1.40% [0.68, 2.86] | 0 | 2.13 |
| L1-pq | retry | 3 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 2.25 |
| L5-pq | strict | 3 | 10 | 500 | 2 | 0.40% [0.11, 1.45] | 0 | 3.26 |
| L5-pq | lax | 20 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 2.19 |
| L5-pq | padded | 6 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 2.23 |
| L5-pq | token | 1000 | 10 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 3.20 |
| L5-pq | retry | 3 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 3.22 |

### lte (70 ms RTT, 12 Mbit/s down, 12 Mbit/s up, 5% random loss each way)

| Suite | Setting | amp | cwnd | Runs | Stalls | Stall rate | Other failures | Handshake (RTTs) |
|---|---|---|---|---|---|---|---|---|
| L1-classical | strict | 3 | 10 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.05 |
| L1-classical | lax | 20 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.05 |
| L1-classical | padded | 6 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 1 | 1.05 |
| L1-classical | token | 1000 | 10 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.05 |
| L1-classical | retry | 3 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 2.06 |
| L1-pq-kex | strict | 3 | 10 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.07 |
| L1-pq-kex | lax | 20 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.07 |
| L1-pq-kex | padded | 6 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.07 |
| L1-pq-kex | token | 1000 | 10 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.07 |
| L1-pq-kex | retry | 3 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 2.09 |
| L1-pq | strict | 3 | 10 | 500 | 16 | 3.20% [1.98, 5.13] | 0 | 3.14 |
| L1-pq | lax | 20 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 2.17 |
| L1-pq | padded | 6 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 2.16 |
| L1-pq | token | 1000 | 10 | 500 | 12 | 2.40% [1.38, 4.15] | 0 | 2.18 |
| L1-pq | retry | 3 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 3.20 |
| L5-pq | strict | 3 | 10 | 500 | 3 | 0.60% [0.20, 1.75] | 0 | 4.18 |
| L5-pq | lax | 20 | 30 | 500 | 1 | 0.20% [0.04, 1.12] | 0 | 2.32 |
| L5-pq | padded | 6 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 2.32 |
| L5-pq | token | 1000 | 10 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 3.26 |
| L5-pq | retry | 3 | 30 | 500 | 1 | 0.20% [0.04, 1.12] | 0 | 3.36 |

### lte (70 ms RTT, 12 Mbit/s down, 12 Mbit/s up, 10% random loss each way)

| Suite | Setting | amp | cwnd | Runs | Stalls | Stall rate | Other failures | Handshake (RTTs) |
|---|---|---|---|---|---|---|---|---|
| L1-classical | strict | 3 | 10 | 500 | 0 | 0.00% [0.00, 0.76] | 1 | 1.05 |
| L1-classical | lax | 20 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.05 |
| L1-classical | padded | 6 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.05 |
| L1-classical | token | 1000 | 10 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.05 |
| L1-classical | retry | 3 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 2 | 2.06 |
| L1-pq-kex | strict | 3 | 10 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.07 |
| L1-pq-kex | lax | 20 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.07 |
| L1-pq-kex | padded | 6 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.07 |
| L1-pq-kex | token | 1000 | 10 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.07 |
| L1-pq-kex | retry | 3 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 2.09 |
| L1-pq | strict | 3 | 10 | 500 | 28 | 5.60% [3.90, 7.97] | 0 | 3.32 |
| L1-pq | lax | 20 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 3.14 |
| L1-pq | padded | 6 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 3.18 |
| L1-pq | token | 1000 | 10 | 500 | 21 | 4.20% [2.76, 6.34] | 0 | 3.32 |
| L1-pq | retry | 3 | 30 | 500 | 1 | 0.20% [0.04, 1.12] | 0 | 4.19 |
| L5-pq | strict | 3 | 10 | 500 | 2 | 0.40% [0.11, 1.45] | 0 | 5.19 |
| L5-pq | lax | 20 | 30 | 500 | 1 | 0.20% [0.04, 1.12] | 1 | 3.30 |
| L5-pq | padded | 6 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 3.36 |
| L5-pq | token | 1000 | 10 | 500 | 4 | 0.80% [0.31, 2.04] | 0 | 4.45 |
| L5-pq | retry | 3 | 30 | 500 | 2 | 0.40% [0.11, 1.45] | 0 | 4.38 |

### lte (70 ms RTT, 12 Mbit/s down, 12 Mbit/s up, 1% bursty loss each way)

| Suite | Setting | amp | cwnd | Runs | Stalls | Stall rate | Other failures | Handshake (RTTs) |
|---|---|---|---|---|---|---|---|---|
| L1-classical | strict | 3 | 10 | 500 | 0 | 0.00% [0.00, 0.76] | 1 | 1.04 |
| L1-classical | lax | 20 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.05 |
| L1-classical | padded | 6 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.04 |
| L1-classical | token | 1000 | 10 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.04 |
| L1-classical | retry | 3 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 2 | 2.06 |
| L1-pq-kex | strict | 3 | 10 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.07 |
| L1-pq-kex | lax | 20 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 1 | 1.07 |
| L1-pq-kex | padded | 6 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.07 |
| L1-pq-kex | token | 1000 | 10 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.07 |
| L1-pq-kex | retry | 3 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 2.09 |
| L1-pq | strict | 3 | 10 | 500 | 3 | 0.60% [0.20, 1.75] | 0 | 2.19 |
| L1-pq | lax | 20 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.23 |
| L1-pq | padded | 6 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.23 |
| L1-pq | token | 1000 | 10 | 500 | 2 | 0.40% [0.11, 1.45] | 0 | 2.12 |
| L1-pq | retry | 3 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 1 | 2.25 |
| L5-pq | strict | 3 | 10 | 500 | 0 | 0.00% [0.00, 0.76] | 1 | 3.19 |
| L5-pq | lax | 20 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.39 |
| L5-pq | padded | 6 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.39 |
| L5-pq | token | 1000 | 10 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 2.29 |
| L5-pq | retry | 3 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 2.41 |

### lte (70 ms RTT, 12 Mbit/s down, 12 Mbit/s up, 3% bursty loss each way)

| Suite | Setting | amp | cwnd | Runs | Stalls | Stall rate | Other failures | Handshake (RTTs) |
|---|---|---|---|---|---|---|---|---|
| L1-classical | strict | 3 | 10 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.05 |
| L1-classical | lax | 20 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 2 | 1.05 |
| L1-classical | padded | 6 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 2 | 1.04 |
| L1-classical | token | 1000 | 10 | 500 | 0 | 0.00% [0.00, 0.76] | 1 | 1.05 |
| L1-classical | retry | 3 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 4 | 2.06 |
| L1-pq-kex | strict | 3 | 10 | 500 | 0 | 0.00% [0.00, 0.76] | 1 | 1.07 |
| L1-pq-kex | lax | 20 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 1 | 1.07 |
| L1-pq-kex | padded | 6 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 2 | 1.07 |
| L1-pq-kex | token | 1000 | 10 | 500 | 0 | 0.00% [0.00, 0.76] | 1 | 1.07 |
| L1-pq-kex | retry | 3 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 6 | 2.09 |
| L1-pq | strict | 3 | 10 | 500 | 11 | 2.20% [1.23, 3.90] | 1 | 2.19 |
| L1-pq | lax | 20 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 1 | 1.23 |
| L1-pq | padded | 6 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.23 |
| L1-pq | token | 1000 | 10 | 500 | 2 | 0.40% [0.11, 1.45] | 2 | 2.13 |
| L1-pq | retry | 3 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 2 | 2.25 |
| L5-pq | strict | 3 | 10 | 500 | 0 | 0.00% [0.00, 0.76] | 1 | 3.20 |
| L5-pq | lax | 20 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 1 | 1.39 |
| L5-pq | padded | 6 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 1 | 1.39 |
| L5-pq | token | 1000 | 10 | 500 | 2 | 0.40% [0.11, 1.45] | 1 | 2.30 |
| L5-pq | retry | 3 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 1 | 2.41 |

### slow4g (150 ms RTT, 1.6 Mbit/s down, 750 kbit/s up, 1% random loss each way)

| Suite | Setting | amp | cwnd | Runs | Stalls | Stall rate | Other failures | Handshake (RTTs) |
|---|---|---|---|---|---|---|---|---|
| L1-classical | strict | 3 | 10 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.17 |
| L1-classical | lax | 20 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.17 |
| L1-classical | padded | 6 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.17 |
| L1-classical | token | 1000 | 10 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.17 |
| L1-classical | retry | 3 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 2.26 |
| L1-pq-kex | strict | 3 | 10 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.30 |
| L1-pq-kex | lax | 20 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.30 |
| L1-pq-kex | padded | 6 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.30 |
| L1-pq-kex | token | 1000 | 10 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.30 |
| L1-pq-kex | retry | 3 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 2.39 |
| L1-pq | strict | 3 | 10 | 500 | 5 | 1.00% [0.43, 2.32] | 0 | 2.72 |
| L1-pq | lax | 20 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.83 |
| L1-pq | padded | 6 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.83 |
| L1-pq | token | 1000 | 10 | 500 | 2 | 0.40% [0.11, 1.45] | 0 | 2.55 |
| L1-pq | retry | 3 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 2.92 |
| L5-pq | strict | 3 | 10 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 3.70 |
| L5-pq | lax | 20 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 2.35 |
| L5-pq | padded | 6 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 2.35 |
| L5-pq | token | 1000 | 10 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 3.09 |
| L5-pq | retry | 3 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 3.44 |

### slow4g (150 ms RTT, 1.6 Mbit/s down, 750 kbit/s up, 3% random loss each way)

| Suite | Setting | amp | cwnd | Runs | Stalls | Stall rate | Other failures | Handshake (RTTs) |
|---|---|---|---|---|---|---|---|---|
| L1-classical | strict | 3 | 10 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.17 |
| L1-classical | lax | 20 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.17 |
| L1-classical | padded | 6 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.17 |
| L1-classical | token | 1000 | 10 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.17 |
| L1-classical | retry | 3 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 2.26 |
| L1-pq-kex | strict | 3 | 10 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.30 |
| L1-pq-kex | lax | 20 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.30 |
| L1-pq-kex | padded | 6 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.30 |
| L1-pq-kex | token | 1000 | 10 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.30 |
| L1-pq-kex | retry | 3 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 2.39 |
| L1-pq | strict | 3 | 10 | 500 | 5 | 1.00% [0.43, 2.32] | 0 | 2.76 |
| L1-pq | lax | 20 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.83 |
| L1-pq | padded | 6 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.83 |
| L1-pq | token | 1000 | 10 | 500 | 6 | 1.20% [0.55, 2.59] | 0 | 2.55 |
| L1-pq | retry | 3 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 2.93 |
| L5-pq | strict | 3 | 10 | 500 | 3 | 0.60% [0.20, 1.75] | 0 | 4.43 |
| L5-pq | lax | 20 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 2.78 |
| L5-pq | padded | 6 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 2.86 |
| L5-pq | token | 1000 | 10 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 3.69 |
| L5-pq | retry | 3 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 3.92 |

### slow4g (150 ms RTT, 1.6 Mbit/s down, 750 kbit/s up, 5% random loss each way)

| Suite | Setting | amp | cwnd | Runs | Stalls | Stall rate | Other failures | Handshake (RTTs) |
|---|---|---|---|---|---|---|---|---|
| L1-classical | strict | 3 | 10 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.17 |
| L1-classical | lax | 20 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.17 |
| L1-classical | padded | 6 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.17 |
| L1-classical | token | 1000 | 10 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.17 |
| L1-classical | retry | 3 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 2.26 |
| L1-pq-kex | strict | 3 | 10 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.30 |
| L1-pq-kex | lax | 20 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.30 |
| L1-pq-kex | padded | 6 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.30 |
| L1-pq-kex | token | 1000 | 10 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.30 |
| L1-pq-kex | retry | 3 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 2.39 |
| L1-pq | strict | 3 | 10 | 500 | 16 | 3.20% [1.98, 5.13] | 0 | 3.54 |
| L1-pq | lax | 20 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 2.61 |
| L1-pq | padded | 6 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 2.61 |
| L1-pq | token | 1000 | 10 | 500 | 10 | 2.00% [1.09, 3.64] | 0 | 2.61 |
| L1-pq | retry | 3 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 3.79 |
| L5-pq | strict | 3 | 10 | 500 | 2 | 0.40% [0.11, 1.45] | 0 | 4.65 |
| L5-pq | lax | 20 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 3.12 |
| L5-pq | padded | 6 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 3.07 |
| L5-pq | token | 1000 | 10 | 500 | 1 | 0.20% [0.04, 1.12] | 0 | 3.95 |
| L5-pq | retry | 3 | 30 | 500 | 1 | 0.20% [0.04, 1.12] | 0 | 4.25 |

### slow4g (150 ms RTT, 1.6 Mbit/s down, 750 kbit/s up, 10% random loss each way)

| Suite | Setting | amp | cwnd | Runs | Stalls | Stall rate | Other failures | Handshake (RTTs) |
|---|---|---|---|---|---|---|---|---|
| L1-classical | strict | 3 | 10 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.17 |
| L1-classical | lax | 20 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.17 |
| L1-classical | padded | 6 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.17 |
| L1-classical | token | 1000 | 10 | 500 | 0 | 0.00% [0.00, 0.76] | 1 | 1.17 |
| L1-classical | retry | 3 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 2.26 |
| L1-pq-kex | strict | 3 | 10 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.30 |
| L1-pq-kex | lax | 20 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.30 |
| L1-pq-kex | padded | 6 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 1 | 1.30 |
| L1-pq-kex | token | 1000 | 10 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.30 |
| L1-pq-kex | retry | 3 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 1 | 2.39 |
| L1-pq | strict | 3 | 10 | 500 | 28 | 5.60% [3.90, 7.97] | 0 | 4.63 |
| L1-pq | lax | 20 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 3.68 |
| L1-pq | padded | 6 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 3.55 |
| L1-pq | token | 1000 | 10 | 500 | 28 | 5.60% [3.90, 7.97] | 0 | 3.69 |
| L1-pq | retry | 3 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 4.69 |
| L5-pq | strict | 3 | 10 | 500 | 3 | 0.60% [0.20, 1.75] | 0 | 5.80 |
| L5-pq | lax | 20 | 30 | 500 | 4 | 0.80% [0.31, 2.04] | 0 | 4.25 |
| L5-pq | padded | 6 | 30 | 500 | 2 | 0.40% [0.11, 1.45] | 0 | 4.00 |
| L5-pq | token | 1000 | 10 | 500 | 5 | 1.00% [0.43, 2.32] | 0 | 5.14 |
| L5-pq | retry | 3 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 5.77 |

### slow4g (150 ms RTT, 1.6 Mbit/s down, 750 kbit/s up, 1% bursty loss each way)

| Suite | Setting | amp | cwnd | Runs | Stalls | Stall rate | Other failures | Handshake (RTTs) |
|---|---|---|---|---|---|---|---|---|
| L1-classical | strict | 3 | 10 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.17 |
| L1-classical | lax | 20 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.17 |
| L1-classical | padded | 6 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 1 | 1.17 |
| L1-classical | token | 1000 | 10 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.17 |
| L1-classical | retry | 3 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 3 | 2.26 |
| L1-pq-kex | strict | 3 | 10 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.30 |
| L1-pq-kex | lax | 20 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 2 | 1.30 |
| L1-pq-kex | padded | 6 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.30 |
| L1-pq-kex | token | 1000 | 10 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.30 |
| L1-pq-kex | retry | 3 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 2.39 |
| L1-pq | strict | 3 | 10 | 500 | 2 | 0.40% [0.11, 1.45] | 0 | 2.72 |
| L1-pq | lax | 20 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.83 |
| L1-pq | padded | 6 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.83 |
| L1-pq | token | 1000 | 10 | 500 | 4 | 0.80% [0.31, 2.04] | 0 | 2.55 |
| L1-pq | retry | 3 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 1 | 2.92 |
| L5-pq | strict | 3 | 10 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 3.70 |
| L5-pq | lax | 20 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 2.35 |
| L5-pq | padded | 6 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 2.35 |
| L5-pq | token | 1000 | 10 | 500 | 0 | 0.00% [0.00, 0.76] | 1 | 3.09 |
| L5-pq | retry | 3 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 1 | 3.44 |

### slow4g (150 ms RTT, 1.6 Mbit/s down, 750 kbit/s up, 3% bursty loss each way)

| Suite | Setting | amp | cwnd | Runs | Stalls | Stall rate | Other failures | Handshake (RTTs) |
|---|---|---|---|---|---|---|---|---|
| L1-classical | strict | 3 | 10 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.17 |
| L1-classical | lax | 20 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 2 | 1.17 |
| L1-classical | padded | 6 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.17 |
| L1-classical | token | 1000 | 10 | 500 | 0 | 0.00% [0.00, 0.76] | 1 | 1.17 |
| L1-classical | retry | 3 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 4 | 2.26 |
| L1-pq-kex | strict | 3 | 10 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.30 |
| L1-pq-kex | lax | 20 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 2 | 1.30 |
| L1-pq-kex | padded | 6 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 2 | 1.30 |
| L1-pq-kex | token | 1000 | 10 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.30 |
| L1-pq-kex | retry | 3 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 4 | 2.39 |
| L1-pq | strict | 3 | 10 | 500 | 6 | 1.20% [0.55, 2.59] | 4 | 2.72 |
| L1-pq | lax | 20 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 1 | 1.83 |
| L1-pq | padded | 6 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.83 |
| L1-pq | token | 1000 | 10 | 500 | 10 | 2.00% [1.09, 3.64] | 0 | 2.55 |
| L1-pq | retry | 3 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 4 | 2.92 |
| L5-pq | strict | 3 | 10 | 500 | 1 | 0.20% [0.04, 1.12] | 1 | 3.70 |
| L5-pq | lax | 20 | 30 | 500 | 2 | 0.40% [0.11, 1.45] | 3 | 2.35 |
| L5-pq | padded | 6 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 2.35 |
| L5-pq | token | 1000 | 10 | 500 | 4 | 0.80% [0.31, 2.04] | 2 | 3.09 |
| L5-pq | retry | 3 | 30 | 500 | 0 | 0.00% [0.00, 0.76] | 1 | 3.44 |

## Experiment "webpki-loss": transport strategies

Everything else the same and interleaved in the same rounds:

- **strict**: amplification factor 3, initial window 10 packets
- **lax**: amplification factor 20, initial window 30 packets
- **padded**: amplification factor 6, initial window 30 packets, client first flight padded per suite to L1-pq 3, L5-pq 5 datagrams, the others not
- **token**: address validated by a token (emulated: amplification factor 1000), initial window 10 packets
- **retry**: address validated by a Retry, initial window 30 packets


Handshake: p50 in round trips of the path, per strategy (strict / lax / padded / token / retry). TTFB and TTLB: the strict median in milliseconds, and each other strategy's difference to it with a bootstrap 95% confidence interval.

### broadband (30 ms RTT, 100 Mbit/s down, 20 Mbit/s up, 1% random loss each way)

| Size | Suite | Handshake (RTTs) | TTFB strict | Δ TTFB lax | Δ TTFB padded | Δ TTFB token | Δ TTFB retry | TTLB strict | Δ TTLB lax | Δ TTLB padded | Δ TTLB token | Δ TTLB retry | Failed (strict / lax / padded / token / retry) |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| 35KB | L1-classical | 1.05 / 1.05 / 1.05 / 1.05 / 2.08 | 62.7 | -0.0 (-0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | +30.7 (+49%) [+30.7, +30.7] | 94.8 | -29.2 (-31%) [-29.2, -29.2] | -29.2 (-31%) [-29.2, -29.2] | -0.0 (-0%) [-0.0, +0.0] | +1.5 (+2%) [+1.5, +1.5] | 0 / 0 / 0 / 0 / 0 |
| 35KB | L1-pq-kex | 1.08 / 1.08 / 1.08 / 1.08 / 2.10 | 63.3 | -0.0 (-0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | +30.8 (+49%) [+30.7, +30.8] | 95.4 | -29.2 (-31%) [-29.2, -29.1] | -29.2 (-31%) [-29.2, -29.1] | +0.0 (+0%) [-0.0, +0.0] | +1.6 (+2%) [+1.6, +1.6] | 0 / 0 / 0 / 0 / 0 |
| 35KB | L1-pq | 2.15 / 1.13 / 1.14 / 2.14 / 2.16 | 95.0 | -30.4 (-32%) [-30.5, -30.4] | -30.4 (-32%) [-30.4, -30.3] | -0.3 (-0%) [-0.4, -0.3] | +0.4 (+0%) [+0.3, +0.5] | 127.3 | -59.7 (-47%) [-60.1, -59.4] | -59.6 (-47%) [-60.1, -59.3] | -0.7 (-1%) [-1.2, -0.5] | -28.8 (-23%) [-29.3, -28.6] | 1 (1 stalled) / 0 / 0 / 0 / 0 |
| 35KB | L5-pq | 3.19 / 1.21 / 1.21 / 2.22 / 2.24 | 126.2 | -59.2 (-47%) [-59.4, -59.1] | -59.2 (-47%) [-59.3, -59.1] | -29.1 (-23%) [-29.2, -29.0] | -28.4 (-23%) [-28.5, -28.3] | 157.8 | -87.6 (-56%) [-88.0, -87.2] | -87.4 (-55%) [-87.9, -60.6] | -29.1 (-18%) [-29.5, -28.5] | -56.8 (-36%) [-57.2, -56.4] | 0 / 0 / 0 / 0 / 0 |

### broadband (30 ms RTT, 100 Mbit/s down, 20 Mbit/s up, 3% random loss each way)

| Size | Suite | Handshake (RTTs) | TTFB strict | Δ TTFB lax | Δ TTFB padded | Δ TTFB token | Δ TTFB retry | TTLB strict | Δ TTLB lax | Δ TTLB padded | Δ TTLB token | Δ TTLB retry | Failed (strict / lax / padded / token / retry) |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| 35KB | L1-classical | 1.05 / 1.05 / 1.05 / 1.05 / 2.08 | 62.7 | -0.0 (-0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | +30.7 (+49%) [+30.7, +30.7] | 124.2 | -30.4 (-24%) [-30.9, -29.9] | -29.9 (-24%) [-30.3, -29.6] | -0.1 (-0%) [-0.5, +0.2] | +0.6 (+0%) [+0.1, +1.1] | 0 / 0 / 0 / 0 / 0 |
| 35KB | L1-pq-kex | 1.08 / 1.08 / 1.08 / 1.08 / 2.10 | 63.4 | -0.0 (-0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | +30.8 (+49%) [+30.8, +30.8] | 124.7 | -29.9 (-24%) [-30.2, -29.5] | -29.6 (-24%) [-30.0, -29.3] | +0.2 (+0%) [-0.1, +0.5] | +1.1 (+1%) [+0.8, +1.3] | 0 / 0 / 0 / 0 / 0 |
| 35KB | L1-pq | 2.16 / 1.14 / 1.15 / 2.14 / 2.17 | 95.6 | -30.5 (-32%) [-59.3, -1.0] | -30.2 (-32%) [-59.1, -1.0] | -0.7 (-1%) [-29.4, -0.3] | +0.2 (+0%) [-28.5, +15.6] | 185.9 | -83.3 (-45%) [-93.4, -57.8] | -83.3 (-45%) [-93.3, -57.9] | -25.0 (-13%) [-34.4, +23.0] | -52.6 (-28%) [-62.9, -27.8] | 12 (12 stalled) / 0 / 0 / 2 (2 stalled) / 0 |
| 35KB | L5-pq | 4.17 / 2.18 / 2.18 / 3.19 / 3.21 | 155.8 | -59.7 (-38%) [-60.0, -59.4] | -59.5 (-38%) [-59.7, -59.2] | -29.4 (-19%) [-29.7, -29.1] | -28.8 (-19%) [-29.0, -28.6] | 217.2 | -89.8 (-41%) [-90.2, -89.3] | -89.3 (-41%) [-89.9, -88.8] | -29.5 (-14%) [-30.0, -28.9] | -58.8 (-27%) [-59.3, -58.2] | 0 / 0 / 0 / 0 / 0 |

### broadband (30 ms RTT, 100 Mbit/s down, 20 Mbit/s up, 5% random loss each way)

| Size | Suite | Handshake (RTTs) | TTFB strict | Δ TTFB lax | Δ TTFB padded | Δ TTFB token | Δ TTFB retry | TTLB strict | Δ TTLB lax | Δ TTLB padded | Δ TTLB token | Δ TTLB retry | Failed (strict / lax / padded / token / retry) |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| 35KB | L1-classical | 1.05 / 1.05 / 1.05 / 1.05 / 2.08 | 62.7 | -0.0 (-0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | +30.7 (+49%) [+30.7, +30.7] | 128.9 | -33.7 (-26%) [-58.1, -29.6] | -33.8 (-26%) [-58.2, -29.7] | +23.3 (+18%) [-24.1, +28.3] | -2.9 (-2%) [-27.4, +1.2] | 0 / 0 / 0 / 0 / 0 |
| 35KB | L1-pq-kex | 1.08 / 1.08 / 1.08 / 1.08 / 2.10 | 63.4 | -0.0 (-0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | +30.8 (+49%) [+30.8, +30.9] | 154.4 | -58.6 (-38%) [-59.1, -58.0] | -58.3 (-38%) [-58.8, -57.8] | -0.1 (-0%) [-24.6, +0.4] | -27.6 (-18%) [-28.1, -27.1] | 0 / 0 / 0 / 0 / 0 |
| 35KB | L1-pq | 3.14 / 2.14 / 2.14 / 2.16 / 3.16 | 125.1 | -30.3 (-24%) [-30.5, -30.1] | -30.2 (-24%) [-30.5, -30.0] | -0.5 (-0%) [-1.0, -0.2] | +0.6 (+0%) [+0.3, +0.8] | 220.8 | -93.8 (-42%) [-119.3, -88.7] | -90.4 (-41%) [-118.5, -84.1] | -4.9 (-2%) [-30.4, -0.3] | -59.7 (-27%) [-87.6, -52.9] | 20 (20 stalled) / 0 / 0 / 9 (9 stalled) / 0 |
| 35KB | L5-pq | 4.19 / 2.21 / 2.20 / 3.22 / 3.23 | 157.0 | -59.8 (-38%) [-61.2, -59.0] | -60.2 (-38%) [-61.5, -59.7] | -29.0 (-18%) [-30.7, -1.7] | -29.1 (-19%) [-30.5, -28.2] | 248.1 | -90.7 (-37%) [-93.6, -89.6] | -91.0 (-37%) [-94.9, -90.0] | -27.3 (-11%) [-31.2, -25.5] | -60.1 (-24%) [-63.2, -59.1] | 2 (2 stalled) / 0 / 1 (1 stalled) / 0 / 0 |

### broadband (30 ms RTT, 100 Mbit/s down, 20 Mbit/s up, 10% random loss each way)

| Size | Suite | Handshake (RTTs) | TTFB strict | Δ TTFB lax | Δ TTFB padded | Δ TTFB token | Δ TTFB retry | TTLB strict | Δ TTLB lax | Δ TTLB padded | Δ TTLB token | Δ TTLB retry | Failed (strict / lax / padded / token / retry) |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| 35KB | L1-classical | 1.05 / 1.05 / 1.05 / 1.05 / 2.08 | 62.8 | +0.0 (+0%) [-0.1, +0.1] | +30.3 (+48%) [+0.1, +34.3] | +0.1 (+0%) [-0.0, +30.5] | +91.1 (+145%) [+61.3, +108.0] | 184.3 | -57.2 (-31%) [-83.4, -54.1] | -53.4 (-29%) [-57.4, -29.1] | +0.3 (+0%) [-3.5, +27.7] | +22.5 (+12%) [+3.9, +47.7] | 0 / 0 / 0 / 0 / 1 |
| 35KB | L1-pq-kex | 1.08 / 1.08 / 1.08 / 1.08 / 2.11 | 140.7 | -41.9 (-30%) [-58.3, +30.8] | -43.0 (-31%) [-61.6, +25.8] | -16.4 (-12%) [-58.7, +31.2] | +18.9 (+13%) [-27.3, +62.5] | 245.8 | -85.9 (-35%) [-114.6, -34.9] | -82.8 (-34%) [-99.6, -33.0] | -22.7 (-9%) [-33.3, +26.6] | -33.8 (-14%) [-60.9, +0.2] | 0 / 0 / 0 / 0 / 0 |
| 35KB | L1-pq | 4.15 / 3.14 / 3.15 / 3.30 / 4.33 | 185.1 | -53.9 (-29%) [-59.5, +0.1] | -54.7 (-30%) [-58.7, -2.8] | -25.7 (-14%) [-33.1, +2.2] | +6.2 (+3%) [-1.4, +46.7] | 339.1 | -122.7 (-36%) [-148.9, -101.9] | -124.4 (-37%) [-147.5, -113.6] | -31.9 (-9%) [-55.0, -10.6] | -86.4 (-25%) [-98.3, -57.0] | 31 (31 stalled) / 0 / 0 / 13 (13 stalled) / 0 |
| 35KB | L5-pq | 5.24 / 3.22 / 3.22 / 4.23 / 4.24 | 217.3 | -57.5 (-26%) [-62.7, -41.7] | -57.1 (-26%) [-71.2, -28.1] | -30.5 (-14%) [-32.9, -15.7] | -28.7 (-13%) [-53.4, -13.4] | 364.8 | -140.9 (-39%) [-147.7, -93.4] | -140.4 (-38%) [-147.4, -94.6] | -53.9 (-15%) [-60.6, -4.2] | -110.3 (-30%) [-118.7, -62.9] | 5 (5 stalled) / 0 / 1 (1 stalled) / 0 / 0 |

### broadband (30 ms RTT, 100 Mbit/s down, 20 Mbit/s up, 1% bursty loss each way)

| Size | Suite | Handshake (RTTs) | TTFB strict | Δ TTFB lax | Δ TTFB padded | Δ TTFB token | Δ TTFB retry | TTLB strict | Δ TTLB lax | Δ TTLB padded | Δ TTLB token | Δ TTLB retry | Failed (strict / lax / padded / token / retry) |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| 35KB | L1-classical | 1.05 / 1.05 / 1.05 / 1.05 / 2.08 | 62.7 | -0.0 (-0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | +30.7 (+49%) [+30.7, +30.7] | 94.7 | -29.2 (-31%) [-29.2, -29.1] | -29.2 (-31%) [-29.2, -29.1] | -0.0 (-0%) [-0.0, +0.0] | +1.5 (+2%) [+1.5, +1.5] | 0 / 0 / 1 / 0 / 1 |
| 35KB | L1-pq-kex | 1.08 / 1.08 / 1.08 / 1.08 / 2.10 | 63.3 | -0.0 (-0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | +30.8 (+49%) [+30.8, +30.8] | 95.4 | -29.2 (-31%) [-29.2, -29.1] | -29.2 (-31%) [-29.2, -29.1] | +0.0 (+0%) [-0.0, +0.0] | +1.6 (+2%) [+1.6, +1.6] | 0 / 0 / 0 / 0 / 0 |
| 35KB | L1-pq | 2.15 / 1.13 / 1.13 / 2.14 / 2.16 | 94.9 | -30.3 (-32%) [-30.4, -30.3] | -30.3 (-32%) [-30.4, -30.3] | -0.3 (-0%) [-0.3, -0.3] | +0.4 (+0%) [+0.4, +0.5] | 126.9 | -59.4 (-47%) [-59.5, -59.4] | -59.4 (-47%) [-59.5, -59.3] | -0.5 (-0%) [-0.6, -0.4] | -28.6 (-23%) [-28.7, -28.6] | 4 (4 stalled) / 0 / 0 / 1 (1 stalled) / 1 |
| 35KB | L5-pq | 3.18 / 1.21 / 1.21 / 2.21 / 2.24 | 126.0 | -59.2 (-47%) [-59.2, -59.1] | -59.1 (-47%) [-59.2, -59.1] | -29.1 (-23%) [-29.2, -29.1] | -28.4 (-23%) [-28.4, -28.3] | 157.3 | -87.6 (-56%) [-87.7, -87.5] | -87.5 (-56%) [-87.6, -87.5] | -29.3 (-19%) [-29.4, -29.1] | -56.8 (-36%) [-56.9, -56.7] | 1 / 0 / 0 / 0 / 2 |

### broadband (30 ms RTT, 100 Mbit/s down, 20 Mbit/s up, 3% bursty loss each way)

| Size | Suite | Handshake (RTTs) | TTFB strict | Δ TTFB lax | Δ TTFB padded | Δ TTFB token | Δ TTFB retry | TTLB strict | Δ TTLB lax | Δ TTLB padded | Δ TTLB token | Δ TTLB retry | Failed (strict / lax / padded / token / retry) |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| 35KB | L1-classical | 1.05 / 1.05 / 1.05 / 1.05 / 2.08 | 62.7 | +0.0 (+0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | +30.7 (+49%) [+30.7, +30.7] | 94.7 | -29.2 (-31%) [-29.2, -29.1] | -29.2 (-31%) [-29.2, -29.1] | +0.0 (+0%) [-0.0, +0.1] | +1.6 (+2%) [+1.5, +1.6] | 0 / 0 / 1 / 1 / 2 |
| 35KB | L1-pq-kex | 1.08 / 1.08 / 1.08 / 1.08 / 2.10 | 63.3 | -0.0 (-0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | +30.8 (+49%) [+30.8, +30.8] | 95.5 | -29.2 (-31%) [-29.3, -29.2] | -29.2 (-31%) [-29.3, -29.2] | -0.0 (-0%) [-0.1, +0.0] | +1.6 (+2%) [+1.5, +1.7] | 0 / 2 / 1 / 0 / 2 |
| 35KB | L1-pq | 2.15 / 1.14 / 1.14 / 2.14 / 2.16 | 95.0 | -30.3 (-32%) [-30.4, -30.3] | -30.4 (-32%) [-30.4, -30.3] | -0.3 (-0%) [-0.3, -0.2] | +0.4 (+0%) [+0.4, +0.5] | 127.6 | -59.8 (-47%) [-87.8, -59.2] | -59.9 (-47%) [-87.9, -59.4] | -0.7 (-1%) [-28.8, -0.1] | -29.1 (-23%) [-57.1, -28.6] | 11 (11 stalled) / 0 / 0 / 7 (5 stalled) / 4 |
| 35KB | L5-pq | 3.19 / 1.21 / 1.22 / 2.22 / 2.24 | 126.3 | -59.4 (-47%) [-59.5, -59.2] | -59.2 (-47%) [-59.4, -59.0] | -29.1 (-23%) [-29.3, -28.9] | -28.5 (-23%) [-28.7, -28.3] | 159.4 | -88.8 (-56%) [-116.1, -61.1] | -61.6 (-39%) [-91.2, -59.9] | -30.4 (-19%) [-57.8, -2.6] | -57.6 (-36%) [-85.3, -29.8] | 0 / 1 / 1 (1 stalled) / 1 (1 stalled) / 1 |

### lte (70 ms RTT, 12 Mbit/s down, 12 Mbit/s up, 1% random loss each way)

| Size | Suite | Handshake (RTTs) | TTFB strict | Δ TTFB lax | Δ TTFB padded | Δ TTFB token | Δ TTFB retry | TTLB strict | Δ TTLB lax | Δ TTLB padded | Δ TTLB token | Δ TTLB retry | Failed (strict / lax / padded / token / retry) |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| 35KB | L1-classical | 1.04 / 1.05 / 1.05 / 1.05 / 2.06 | 145.0 | +0.0 (+0%) [-0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | +71.1 (+49%) [+71.1, +71.2] | 231.0 | -61.9 (-27%) [-61.9, -61.9] | -61.9 (-27%) [-61.9, -61.9] | -0.0 (-0%) [-0.0, +0.0] | +9.3 (+4%) [+9.2, +9.3] | 0 / 0 / 0 / 0 / 0 |
| 35KB | L1-pq-kex | 1.07 / 1.07 / 1.07 / 1.07 / 2.09 | 146.8 | -0.0 (-0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, -0.0] | -0.0 (-0%) [-0.0, +0.0] | +71.2 (+49%) [+71.2, +71.2] | 232.7 | -61.9 (-27%) [-61.9, -61.9] | -61.9 (-27%) [-61.9, -61.9] | +0.0 (+0%) [-0.0, +0.0] | +9.3 (+4%) [+9.3, +9.3] | 0 / 0 / 0 / 0 / 0 |
| 35KB | L1-pq | 2.19 / 1.23 / 1.23 / 2.13 / 2.25 | 224.8 | -66.9 (-30%) [-67.0, -66.9] | -66.9 (-30%) [-67.0, -66.9] | -4.2 (-2%) [-4.2, -4.1] | +4.3 (+2%) [+4.2, +4.3] | 309.5 | -127.4 (-41%) [-127.5, -127.2] | -127.4 (-41%) [-127.6, -127.2] | -4.9 (-2%) [-5.2, -4.6] | -56.2 (-18%) [-56.4, -56.0] | 5 (5 stalled) / 0 / 0 / 3 (3 stalled) / 0 |
| 35KB | L5-pq | 3.20 / 1.39 / 1.39 / 2.29 / 2.41 | 295.7 | -126.4 (-43%) [-126.6, -126.3] | -126.4 (-43%) [-126.6, -126.3] | -63.2 (-21%) [-63.4, -63.0] | -55.2 (-19%) [-55.4, -55.1] | 375.9 | -182.3 (-48%) [-183.7, -181.7] | -181.8 (-48%) [-183.3, -132.6] | -63.9 (-17%) [-65.3, -61.1] | -111.1 (-30%) [-112.6, -110.5] | 1 (1 stalled) / 0 / 0 / 0 / 0 |

### lte (70 ms RTT, 12 Mbit/s down, 12 Mbit/s up, 3% random loss each way)

| Size | Suite | Handshake (RTTs) | TTFB strict | Δ TTFB lax | Δ TTFB padded | Δ TTFB token | Δ TTFB retry | TTLB strict | Δ TTLB lax | Δ TTLB padded | Δ TTLB token | Δ TTLB retry | Failed (strict / lax / padded / token / retry) |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| 35KB | L1-classical | 1.05 / 1.05 / 1.05 / 1.05 / 2.06 | 145.0 | +0.0 (+0%) [-0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | +71.2 (+49%) [+71.1, +71.2] | 295.8 | -71.8 (-24%) [-75.4, -68.5] | -66.7 (-23%) [-71.2, -63.9] | -2.1 (-1%) [-4.8, -0.2] | +2.5 (+1%) [-1.3, +5.9] | 0 / 0 / 0 / 0 / 0 |
| 35KB | L1-pq-kex | 1.07 / 1.07 / 1.07 / 1.07 / 2.09 | 146.8 | -0.0 (-0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, -0.0] | -0.0 (-0%) [-0.0, -0.0] | +71.2 (+49%) [+71.2, +71.2] | 296.2 | -68.1 (-23%) [-70.4, -64.0] | -67.2 (-23%) [-71.3, -63.9] | +4.0 (+1%) [+0.9, +13.8] | +3.4 (+1%) [+0.8, +7.5] | 0 / 0 / 0 / 0 / 0 |
| 35KB | L1-pq | 2.20 / 1.23 / 1.23 / 2.13 / 2.25 | 289.0 | -130.6 (-45%) [-132.1, -67.2] | -130.7 (-45%) [-132.2, -67.3] | -67.7 (-23%) [-69.3, -4.4] | -59.3 (-21%) [-61.0, +4.1] | 504.8 | -252.3 (-50%) [-256.9, -184.6] | -247.6 (-49%) [-257.3, -189.2] | -71.6 (-14%) [-122.3, -19.0] | -169.5 (-34%) [-183.1, -86.3] | 9 (9 stalled) / 0 / 0 / 7 (7 stalled) / 0 |
| 35KB | L5-pq | 3.26 / 2.19 / 2.23 / 3.20 / 3.22 | 360.4 | -133.3 (-37%) [-135.8, -71.4] | -129.8 (-36%) [-132.6, -67.9] | -63.2 (-18%) [-65.5, -1.9] | -59.6 (-17%) [-63.8, +2.1] | 506.4 | -197.5 (-39%) [-202.4, -147.6] | -194.0 (-38%) [-199.1, -144.3] | -62.0 (-12%) [-66.5, -11.8] | -125.0 (-25%) [-131.2, -74.7] | 2 (2 stalled) / 0 / 0 / 0 / 0 |

### lte (70 ms RTT, 12 Mbit/s down, 12 Mbit/s up, 5% random loss each way)

| Size | Suite | Handshake (RTTs) | TTFB strict | Δ TTFB lax | Δ TTFB padded | Δ TTFB token | Δ TTFB retry | TTLB strict | Δ TTLB lax | Δ TTLB padded | Δ TTLB token | Δ TTLB retry | Failed (strict / lax / padded / token / retry) |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| 35KB | L1-classical | 1.05 / 1.05 / 1.05 / 1.05 / 2.06 | 145.1 | -0.0 (-0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | +71.2 (+49%) [+71.1, +71.2] | 358.9 | -123.3 (-34%) [-126.2, -77.4] | -124.3 (-35%) [-127.7, -89.7] | -1.5 (-0%) [-50.8, +24.6] | -50.3 (-14%) [-53.0, -3.9] | 0 / 0 / 1 / 0 / 0 |
| 35KB | L1-pq-kex | 1.07 / 1.07 / 1.07 / 1.07 / 2.09 | 146.8 | +0.0 (+0%) [-0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | +71.2 (+49%) [+71.2, +71.3] | 363.5 | -123.6 (-34%) [-127.0, -113.5] | -126.1 (-35%) [-129.8, -122.2] | -0.9 (-0%) [-4.6, +3.3] | -54.0 (-15%) [-57.1, -50.7] | 0 / 0 / 0 / 0 / 0 |
| 35KB | L1-pq | 3.14 / 2.17 / 2.16 / 2.18 / 3.20 | 293.3 | -66.6 (-23%) [-68.3, -64.9] | -67.4 (-23%) [-70.0, -65.8] | -4.0 (-1%) [-5.8, -2.3] | +4.8 (+2%) [+3.2, +6.2] | 577.2 | -237.0 (-41%) [-255.2, -190.0] | -253.0 (-44%) [-262.5, -203.9] | -69.7 (-12%) [-75.8, -20.2] | -173.9 (-30%) [-185.2, -123.6] | 16 (16 stalled) / 0 / 0 / 12 (12 stalled) / 0 |
| 35KB | L5-pq | 4.18 / 2.32 / 2.32 / 3.26 / 3.36 | 365.5 | -128.9 (-35%) [-131.1, -127.3] | -129.0 (-35%) [-131.3, -127.0] | -63.8 (-17%) [-65.4, -55.2] | -56.5 (-15%) [-58.0, -54.7] | 579.7 | -205.6 (-35%) [-211.5, -198.0] | -205.1 (-35%) [-211.7, -195.1] | -63.7 (-11%) [-68.8, -57.6] | -133.1 (-23%) [-143.0, -124.7] | 3 (3 stalled) / 1 (1 stalled) / 0 / 0 / 1 (1 stalled) |

### lte (70 ms RTT, 12 Mbit/s down, 12 Mbit/s up, 10% random loss each way)

| Size | Suite | Handshake (RTTs) | TTFB strict | Δ TTFB lax | Δ TTFB padded | Δ TTFB token | Δ TTFB retry | TTLB strict | Δ TTLB lax | Δ TTLB padded | Δ TTLB token | Δ TTLB retry | Failed (strict / lax / padded / token / retry) |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| 35KB | L1-classical | 1.05 / 1.05 / 1.05 / 1.05 / 2.06 | 145.1 | -0.0 (-0%) [-72.5, +0.3] | +71.8 (+49%) [-0.9, +80.2] | +0.1 (+0%) [-71.8, +72.7] | +151.4 (+104%) [+72.7, +250.1] | 446.2 | -128.1 (-29%) [-179.3, -117.9] | -120.3 (-27%) [-172.2, -67.3] | +51.9 (+12%) [-15.0, +69.1] | +2.5 (+1%) [-75.1, +66.9] | 1 / 0 / 0 / 0 / 2 |
| 35KB | L1-pq-kex | 1.07 / 1.07 / 1.07 / 1.07 / 2.09 | 317.4 | -17.4 (-5%) [-135.6, +56.5] | -89.9 (-28%) [-143.1, -0.0] | -17.4 (-5%) [-135.3, +44.5] | +57.4 (+18%) [-64.6, +133.9] | 590.6 | -148.1 (-25%) [-259.9, -129.2] | -201.2 (-34%) [-272.8, -133.2] | +1.3 (+0%) [-73.4, +65.1] | -73.3 (-12%) [-185.3, -52.3] | 0 / 0 / 0 / 0 / 0 |
| 35KB | L1-pq | 3.32 / 3.14 / 3.18 / 3.32 / 4.19 | 372.5 | -65.0 (-17%) [-78.4, -44.7] | -10.0 (-3%) [-52.2, +11.4] | -8.2 (-2%) [-14.5, +9.0] | +21.2 (+6%) [+4.8, +73.1] | 767.9 | -294.6 (-38%) [-333.9, -245.2] | -258.5 (-34%) [-318.0, -206.8] | -55.5 (-7%) [-128.4, -8.1] | -226.0 (-29%) [-261.4, -163.3] | 28 (28 stalled) / 0 / 0 / 21 (21 stalled) / 1 (1 stalled) |
| 35KB | L5-pq | 5.19 / 3.30 / 3.36 / 4.45 / 4.38 | 502.5 | -122.0 (-24%) [-145.0, -30.7] | -139.7 (-28%) [-165.4, -59.7] | -55.5 (-11%) [-72.8, +31.2] | -49.7 (-10%) [-73.1, +40.0] | 801.2 | -251.0 (-31%) [-321.9, -207.5] | -274.9 (-34%) [-341.2, -241.8] | -50.1 (-6%) [-111.3, +2.8] | -167.6 (-21%) [-244.6, -135.6] | 2 (2 stalled) / 2 (1 stalled) / 0 / 4 (4 stalled) / 2 (2 stalled) |

### lte (70 ms RTT, 12 Mbit/s down, 12 Mbit/s up, 1% bursty loss each way)

| Size | Suite | Handshake (RTTs) | TTFB strict | Δ TTFB lax | Δ TTFB padded | Δ TTFB token | Δ TTFB retry | TTLB strict | Δ TTLB lax | Δ TTLB padded | Δ TTLB token | Δ TTLB retry | Failed (strict / lax / padded / token / retry) |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| 35KB | L1-classical | 1.04 / 1.05 / 1.04 / 1.04 / 2.06 | 145.0 | +0.0 (+0%) [-0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | +71.1 (+49%) [+71.1, +71.1] | 230.9 | -61.9 (-27%) [-61.9, -61.9] | -61.9 (-27%) [-61.9, -61.9] | +0.0 (+0%) [-0.0, +0.0] | +9.2 (+4%) [+9.2, +9.3] | 1 / 0 / 0 / 0 / 2 |
| 35KB | L1-pq-kex | 1.07 / 1.07 / 1.07 / 1.07 / 2.09 | 146.8 | -0.0 (-0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | +71.2 (+49%) [+71.2, +71.2] | 232.7 | -61.9 (-27%) [-61.9, -61.9] | -61.9 (-27%) [-61.9, -61.9] | -0.0 (-0%) [-0.0, +0.0] | +9.3 (+4%) [+9.3, +9.3] | 0 / 1 / 0 / 0 / 0 |
| 35KB | L1-pq | 2.19 / 1.23 / 1.23 / 2.12 / 2.25 | 224.8 | -67.0 (-30%) [-67.0, -66.9] | -67.0 (-30%) [-67.0, -66.9] | -4.2 (-2%) [-4.3, -4.2] | +4.2 (+2%) [+4.2, +4.3] | 309.3 | -127.4 (-41%) [-127.5, -127.4] | -127.4 (-41%) [-127.5, -127.3] | -5.2 (-2%) [-5.3, -5.2] | -56.2 (-18%) [-56.2, -56.1] | 3 (3 stalled) / 0 / 0 / 2 (2 stalled) / 1 |
| 35KB | L5-pq | 3.19 / 1.39 / 1.39 / 2.29 / 2.41 | 295.5 | -126.3 (-43%) [-126.4, -126.3] | -126.3 (-43%) [-126.4, -126.2] | -63.1 (-21%) [-63.2, -63.0] | -55.1 (-19%) [-55.1, -55.0] | 375.0 | -181.8 (-48%) [-181.8, -181.7] | -181.7 (-48%) [-181.8, -181.6] | -64.0 (-17%) [-64.1, -63.9] | -110.5 (-29%) [-110.6, -110.4] | 1 / 0 / 0 / 0 / 0 |

### lte (70 ms RTT, 12 Mbit/s down, 12 Mbit/s up, 3% bursty loss each way)

| Size | Suite | Handshake (RTTs) | TTFB strict | Δ TTFB lax | Δ TTFB padded | Δ TTFB token | Δ TTFB retry | TTLB strict | Δ TTLB lax | Δ TTLB padded | Δ TTLB token | Δ TTLB retry | Failed (strict / lax / padded / token / retry) |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| 35KB | L1-classical | 1.05 / 1.05 / 1.04 / 1.05 / 2.06 | 145.0 | +0.0 (+0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | +71.1 (+49%) [+71.1, +71.1] | 231.0 | -61.9 (-27%) [-61.9, -61.9] | -61.9 (-27%) [-61.9, -61.9] | +0.0 (+0%) [-0.0, +0.0] | +9.2 (+4%) [+9.2, +9.3] | 0 / 2 / 2 / 1 / 4 |
| 35KB | L1-pq-kex | 1.07 / 1.07 / 1.07 / 1.07 / 2.09 | 146.8 | +0.0 (+0%) [-0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | +71.2 (+49%) [+71.2, +71.2] | 232.7 | -61.9 (-27%) [-61.9, -61.9] | -61.9 (-27%) [-61.9, -61.9] | +0.0 (+0%) [-0.0, +0.0] | +9.3 (+4%) [+9.3, +9.3] | 1 / 1 / 2 / 1 / 6 |
| 35KB | L1-pq | 2.19 / 1.23 / 1.23 / 2.13 / 2.25 | 224.9 | -67.0 (-30%) [-67.1, -66.9] | -67.0 (-30%) [-67.1, -66.9] | -4.2 (-2%) [-4.3, -4.2] | +4.2 (+2%) [+4.1, +4.3] | 309.9 | -127.8 (-41%) [-184.0, -127.4] | -127.7 (-41%) [-183.9, -127.3] | -5.2 (-2%) [-61.3, -3.4] | -56.6 (-18%) [-112.8, -56.2] | 12 (11 stalled) / 1 / 0 / 4 (2 stalled) / 2 |
| 35KB | L5-pq | 3.20 / 1.39 / 1.39 / 2.30 / 2.41 | 296.4 | -127.0 (-43%) [-127.8, -126.6] | -126.9 (-43%) [-127.7, -126.5] | -63.6 (-21%) [-64.4, -62.9] | -55.8 (-19%) [-56.6, -55.4] | 437.5 | -243.0 (-56%) [-247.7, -133.8] | -190.5 (-44%) [-243.9, -131.5] | -120.5 (-28%) [-126.3, -7.4] | -172.0 (-39%) [-176.7, -68.5] | 1 / 1 / 1 / 3 (2 stalled) / 1 |

### slow4g (150 ms RTT, 1.6 Mbit/s down, 750 kbit/s up, 1% random loss each way)

| Size | Suite | Handshake (RTTs) | TTFB strict | Δ TTFB lax | Δ TTFB padded | Δ TTFB token | Δ TTFB retry | TTLB strict | Δ TTLB lax | Δ TTLB padded | Δ TTLB token | Δ TTLB retry | Failed (strict / lax / padded / token / retry) |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| 35KB | L1-classical | 1.17 / 1.17 / 1.17 / 1.17 / 2.26 | 347.8 | +0.0 (+0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | +164.1 (+47%) [+164.1, +164.1] | 617.1 | -89.2 (-14%) [-89.3, -89.2] | -89.3 (-14%) [-89.3, -89.2] | -0.0 (-0%) [-0.0, +0.0] | +74.9 (+12%) [+74.9, +74.9] | 0 / 0 / 0 / 0 / 0 |
| 35KB | L1-pq-kex | 1.30 / 1.30 / 1.30 / 1.30 / 2.39 | 374.2 | -0.0 (-0%) [-0.0, -0.0] | -0.0 (-0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | +164.2 (+44%) [+164.2, +164.2] | 643.6 | -89.2 (-14%) [-89.3, -89.2] | -89.2 (-14%) [-89.3, -89.2] | -0.0 (-0%) [-0.0, +0.0] | +75.0 (+12%) [+74.9, +75.0] | 0 / 0 / 0 / 0 / 0 |
| 35KB | L1-pq | 2.72 / 1.83 / 1.83 / 2.55 / 2.92 | 571.8 | -133.3 (-23%) [-133.3, -133.2] | -133.3 (-23%) [-133.3, -133.2] | -25.5 (-4%) [-25.6, -25.4] | +31.1 (+5%) [+31.0, +31.1] | 829.2 | -210.4 (-25%) [-210.9, -210.2] | -210.4 (-25%) [-210.8, -210.1] | -32.5 (-4%) [-33.0, -31.8] | -45.9 (-6%) [-46.4, -45.6] | 5 (5 stalled) / 0 / 0 / 2 (2 stalled) / 0 |
| 35KB | L5-pq | 3.70 / 2.35 / 2.35 / 3.09 / 3.44 | 719.8 | -203.0 (-28%) [-203.2, -202.9] | -203.0 (-28%) [-203.2, -202.8] | -91.7 (-13%) [-91.9, -91.5] | -38.7 (-5%) [-38.8, -38.5] | 950.9 | -253.6 (-27%) [-273.1, -249.5] | -253.4 (-27%) [-272.9, -249.0] | -101.1 (-11%) [-121.1, -75.5] | -89.1 (-9%) [-108.6, -84.9] | 0 / 0 / 0 / 0 / 0 |

### slow4g (150 ms RTT, 1.6 Mbit/s down, 750 kbit/s up, 3% random loss each way)

| Size | Suite | Handshake (RTTs) | TTFB strict | Δ TTFB lax | Δ TTFB padded | Δ TTFB token | Δ TTFB retry | TTLB strict | Δ TTLB lax | Δ TTLB padded | Δ TTLB token | Δ TTLB retry | Failed (strict / lax / padded / token / retry) |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| 35KB | L1-classical | 1.17 / 1.17 / 1.17 / 1.17 / 2.26 | 347.8 | -0.0 (-0%) [-0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | +164.1 (+47%) [+164.1, +164.2] | 726.5 | -158.3 (-22%) [-190.5, -128.4] | -137.2 (-19%) [-163.6, -113.8] | -6.8 (-1%) [-27.8, +12.8] | +37.3 (+5%) [+13.1, +55.0] | 0 / 0 / 0 / 0 / 0 |
| 35KB | L1-pq-kex | 1.30 / 1.30 / 1.30 / 1.30 / 2.39 | 374.2 | -0.0 (-0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | +164.2 (+44%) [+164.2, +164.2] | 767.2 | -158.3 (-21%) [-190.3, -130.6] | -144.4 (-19%) [-180.2, -116.3] | -13.9 (-2%) [-42.1, +13.3] | +25.8 (+3%) [-14.1, +47.6] | 0 / 0 / 0 / 0 / 0 |
| 35KB | L1-pq | 2.76 / 1.83 / 1.83 / 2.55 / 2.93 | 676.8 | -237.9 (-35%) [-250.5, -138.8] | -237.7 (-35%) [-250.3, -135.5] | -129.9 (-19%) [-142.5, -27.5] | -73.2 (-11%) [-85.9, +38.1] | 1145.2 | -395.9 (-35%) [-428.9, -332.0] | -392.6 (-34%) [-424.2, -329.0] | -175.0 (-15%) [-212.8, -84.1] | -224.2 (-20%) [-251.0, -154.7] | 5 (5 stalled) / 0 / 0 / 6 (6 stalled) / 0 |
| 35KB | L5-pq | 4.43 / 2.78 / 2.86 / 3.69 / 3.92 | 839.7 | -226.8 (-27%) [-247.3, -204.1] | -233.1 (-28%) [-247.9, -215.8] | -113.9 (-14%) [-124.1, -99.2] | -62.8 (-7%) [-83.7, -45.7] | 1195.1 | -340.3 (-28%) [-360.7, -315.5] | -343.6 (-29%) [-368.9, -315.3] | -122.0 (-10%) [-150.5, -95.4] | -179.8 (-15%) [-200.1, -152.2] | 3 (3 stalled) / 0 / 0 / 0 / 0 |

### slow4g (150 ms RTT, 1.6 Mbit/s down, 750 kbit/s up, 5% random loss each way)

| Size | Suite | Handshake (RTTs) | TTFB strict | Δ TTFB lax | Δ TTFB padded | Δ TTFB token | Δ TTFB retry | TTLB strict | Δ TTLB lax | Δ TTLB padded | Δ TTLB token | Δ TTLB retry | Failed (strict / lax / padded / token / retry) |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| 35KB | L1-classical | 1.17 / 1.17 / 1.17 / 1.17 / 2.26 | 347.8 | -0.0 (-0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | +164.2 (+47%) [+164.1, +164.2] | 822.8 | -170.9 (-21%) [-197.6, -129.6] | -177.4 (-22%) [-201.6, -136.0] | +11.1 (+1%) [-16.5, +52.2] | +7.2 (+1%) [-16.3, +47.6] | 0 / 0 / 0 / 0 / 0 |
| 35KB | L1-pq-kex | 1.30 / 1.30 / 1.30 / 1.30 / 2.39 | 374.2 | -0.0 (-0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, -0.0] | -0.0 (-0%) [-0.0, +0.0] | +164.2 (+44%) [+164.2, +164.2] | 893.9 | -201.7 (-23%) [-218.8, -185.0] | -215.9 (-24%) [-237.6, -197.3] | -24.9 (-3%) [-50.8, -3.5] | -45.2 (-5%) [-67.3, -26.4] | 0 / 0 / 0 / 0 / 0 |
| 35KB | L1-pq | 3.54 / 2.61 / 2.61 / 2.61 / 3.79 | 707.6 | -145.6 (-21%) [-159.2, -133.6] | -127.0 (-18%) [-141.2, -114.9] | -141.7 (-20%) [-152.4, -25.6] | +37.4 (+5%) [+24.1, +48.3] | 1244.4 | -392.6 (-32%) [-449.7, -347.4] | -361.1 (-29%) [-410.1, -323.9] | -82.1 (-7%) [-152.0, -44.3] | -172.8 (-14%) [-216.5, -132.5] | 16 (16 stalled) / 0 / 0 / 10 (10 stalled) / 0 |
| 35KB | L5-pq | 4.65 / 3.12 / 3.07 / 3.95 / 4.25 | 871.9 | -221.2 (-25%) [-236.9, -207.7] | -234.1 (-27%) [-246.8, -217.7] | -101.1 (-12%) [-112.7, -87.8] | -57.2 (-7%) [-72.4, -45.2] | 1346.0 | -373.5 (-28%) [-406.8, -342.8] | -406.2 (-30%) [-433.0, -375.9] | -121.2 (-9%) [-153.2, -83.3] | -225.5 (-17%) [-254.5, -187.4] | 2 (2 stalled) / 0 / 0 / 1 (1 stalled) / 1 (1 stalled) |

### slow4g (150 ms RTT, 1.6 Mbit/s down, 750 kbit/s up, 10% random loss each way)

| Size | Suite | Handshake (RTTs) | TTFB strict | Δ TTFB lax | Δ TTFB padded | Δ TTFB token | Δ TTFB retry | TTLB strict | Δ TTLB lax | Δ TTLB padded | Δ TTLB token | Δ TTLB retry | Failed (strict / lax / padded / token / retry) |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| 35KB | L1-classical | 1.17 / 1.17 / 1.17 / 1.17 / 2.26 | 348.2 | -0.3 (-0%) [-172.2, +170.5] | -0.4 (-0%) [-172.4, +0.2] | -0.4 (-0%) [-171.6, +162.9] | +339.1 (+97%) [+163.3, +508.6] | 1103.8 | -294.5 (-27%) [-378.9, -186.6] | -306.6 (-28%) [-392.7, -233.0] | +8.9 (+1%) [-101.9, +111.4] | +25.3 (+2%) [-90.8, +238.3] | 0 / 0 / 0 / 1 / 0 |
| 35KB | L1-pq-kex | 1.30 / 1.30 / 1.30 / 1.30 / 2.39 | 615.0 | -68.8 (-11%) [-207.6, +4.3] | -66.4 (-11%) [-187.0, +183.9] | +97.7 (+16%) [-184.5, +187.1] | +281.8 (+46%) [-11.5, +479.7] | 1302.8 | -377.4 (-29%) [-524.6, -205.9] | -193.0 (-15%) [-329.8, -75.8] | -53.3 (-4%) [-178.3, +136.3] | +8.8 (+1%) [-127.9, +127.4] | 0 / 0 / 1 / 0 / 1 |
| 35KB | L1-pq | 4.63 / 3.68 / 3.55 / 3.69 / 4.69 | 1060.7 | -127.2 (-12%) [-219.4, +9.8] | -198.5 (-19%) [-255.9, -70.1] | -200.0 (-19%) [-241.9, -75.6] | +30.1 (+3%) [-91.4, +157.2] | 1849.9 | -515.8 (-28%) [-607.7, -407.5] | -566.3 (-31%) [-642.2, -449.6] | -284.5 (-15%) [-378.6, -176.7] | -372.1 (-20%) [-484.5, -259.3] | 28 (28 stalled) / 0 / 0 / 28 (28 stalled) / 0 |
| 35KB | L5-pq | 5.80 / 4.25 / 4.00 / 5.14 / 5.77 | 1206.5 | -188.7 (-16%) [-346.6, -53.8] | -313.4 (-26%) [-423.1, -185.9] | -122.2 (-10%) [-203.9, -29.3] | +69.8 (+6%) [-90.1, +154.4] | 1933.2 | -498.2 (-26%) [-670.8, -407.4] | -593.4 (-31%) [-747.8, -484.9] | -162.9 (-8%) [-290.7, -44.0] | -302.7 (-16%) [-444.3, -216.3] | 3 (3 stalled) / 4 (4 stalled) / 2 (2 stalled) / 5 (5 stalled) / 0 |

### slow4g (150 ms RTT, 1.6 Mbit/s down, 750 kbit/s up, 1% bursty loss each way)

| Size | Suite | Handshake (RTTs) | TTFB strict | Δ TTFB lax | Δ TTFB padded | Δ TTFB token | Δ TTFB retry | TTLB strict | Δ TTLB lax | Δ TTLB padded | Δ TTLB token | Δ TTLB retry | Failed (strict / lax / padded / token / retry) |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| 35KB | L1-classical | 1.17 / 1.17 / 1.17 / 1.17 / 2.26 | 347.8 | -0.0 (-0%) [-0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, -0.0] | +164.1 (+47%) [+164.1, +164.1] | 617.1 | -89.2 (-14%) [-89.2, -89.2] | -89.2 (-14%) [-89.2, -89.2] | -0.0 (-0%) [-0.0, +0.0] | +74.9 (+12%) [+74.9, +74.9] | 0 / 0 / 1 / 0 / 3 |
| 35KB | L1-pq-kex | 1.30 / 1.30 / 1.30 / 1.30 / 2.39 | 374.2 | +0.0 (+0%) [-0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | +0.0 (+0%) [-0.0, +0.0] | +164.2 (+44%) [+164.2, +164.2] | 643.5 | -89.2 (-14%) [-89.2, -89.2] | -89.2 (-14%) [-89.2, -89.2] | +0.0 (+0%) [-0.0, +0.0] | +75.0 (+12%) [+75.0, +75.0] | 0 / 2 / 0 / 0 / 0 |
| 35KB | L1-pq | 2.72 / 1.83 / 1.83 / 2.55 / 2.92 | 571.8 | -133.2 (-23%) [-133.3, -133.2] | -133.3 (-23%) [-133.3, -133.2] | -25.5 (-4%) [-25.6, -25.5] | +31.1 (+5%) [+31.0, +31.1] | 828.9 | -210.1 (-25%) [-210.2, -210.1] | -210.2 (-25%) [-210.3, -210.2] | -32.4 (-4%) [-32.5, -32.4] | -45.8 (-6%) [-45.9, -45.8] | 2 (2 stalled) / 0 / 0 / 4 (4 stalled) / 1 |
| 35KB | L5-pq | 3.70 / 2.35 / 2.35 / 3.09 / 3.44 | 719.4 | -202.8 (-28%) [-202.9, -202.7] | -202.8 (-28%) [-202.8, -202.7] | -91.6 (-13%) [-91.6, -91.5] | -38.5 (-5%) [-38.5, -38.4] | 940.1 | -243.3 (-26%) [-243.4, -243.2] | -243.3 (-26%) [-243.4, -243.2] | -98.5 (-10%) [-98.6, -98.5] | -79.0 (-8%) [-79.1, -78.9] | 0 / 0 / 0 / 1 / 1 |

### slow4g (150 ms RTT, 1.6 Mbit/s down, 750 kbit/s up, 3% bursty loss each way)

| Size | Suite | Handshake (RTTs) | TTFB strict | Δ TTFB lax | Δ TTFB padded | Δ TTFB token | Δ TTFB retry | TTLB strict | Δ TTLB lax | Δ TTLB padded | Δ TTLB token | Δ TTLB retry | Failed (strict / lax / padded / token / retry) |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| 35KB | L1-classical | 1.17 / 1.17 / 1.17 / 1.17 / 2.26 | 347.8 | -0.0 (-0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | +164.1 (+47%) [+164.1, +164.1] | 617.1 | -89.3 (-14%) [-89.3, -89.2] | -89.3 (-14%) [-89.3, -89.2] | -0.0 (-0%) [-0.1, +0.0] | +74.9 (+12%) [+74.8, +74.9] | 0 / 2 / 0 / 1 / 4 |
| 35KB | L1-pq-kex | 1.30 / 1.30 / 1.30 / 1.30 / 2.39 | 374.2 | +0.0 (+0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | -0.0 (-0%) [-0.0, +0.0] | +164.2 (+44%) [+164.2, +164.2] | 643.6 | -89.3 (-14%) [-89.9, -89.3] | -89.3 (-14%) [-89.9, -89.3] | -0.1 (-0%) [-0.7, +0.0] | +74.9 (+12%) [+74.3, +75.0] | 0 / 2 / 2 / 0 / 4 |
| 35KB | L1-pq | 2.72 / 1.83 / 1.83 / 2.55 / 2.92 | 572.0 | -133.4 (-23%) [-133.5, -133.3] | -133.4 (-23%) [-133.4, -133.3] | -25.6 (-4%) [-25.7, -25.5] | +31.0 (+5%) [+30.9, +31.1] | 879.7 | -260.8 (-30%) [-290.9, -211.6] | -260.8 (-30%) [-291.1, -211.6] | -76.0 (-9%) [-104.5, +17.9] | -96.1 (-11%) [-124.3, -46.7] | 10 (6 stalled) / 1 / 0 / 10 (10 stalled) / 4 |
| 35KB | L5-pq | 3.70 / 2.35 / 2.35 / 3.09 / 3.44 | 720.0 | -203.1 (-28%) [-203.5, -202.7] | -202.9 (-28%) [-203.4, -202.5] | -91.8 (-13%) [-92.2, -91.4] | -38.8 (-5%) [-39.2, -38.4] | 974.4 | -271.6 (-28%) [-334.2, -230.4] | -253.8 (-26%) [-321.8, -219.5] | -97.0 (-10%) [-158.2, -32.1] | -99.3 (-10%) [-157.2, -63.3] | 2 (1 stalled) / 5 (2 stalled) / 0 / 6 (4 stalled) / 1 |

## Experiment "suites"

p50 [p75, p90] in milliseconds. Δ is the difference of medians to the classical suite of the same level, with a bootstrap 95% confidence interval.

### lan (0 ms RTT, no bandwidth limit), 1KB response

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 769 | 0.9 | 1.3 [1.3, 1.4] | 1.3 [1.3, 1.4] |  |  | 1000 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 769 | 1.2 | 1.5 [1.5, 1.6] | 1.5 [1.5, 1.6] | +0.2 (+16%) [+0.2, +0.2] | +0.2 (+16%) [+0.2, +0.2] | 1000 |
| L1-pq-sig | X25519 | mldsa44 | 8089 | 1.7 | 2.0 [2.2, 2.5] | 2.0 [2.2, 2.5] | +0.7 (+57%) [+0.7, +0.7] | +0.7 (+56%) [+0.7, +0.7] | 1000 |
| L1-pq | X25519MLKEM768 | mldsa44 | 8089 | 1.9 | 2.2 [2.4, 2.7] | 2.2 [2.4, 2.7] | +1.0 (+73%) [+0.9, +1.0] | +0.9 (+73%) [+0.9, +1.0] | 1000 |
| L3-classical | P-384 | ecdsa-p384 | 1026 | 5.1 | 5.5 [5.5, 5.7] | 5.5 [5.5, 5.7] |  |  | 1000 |
| L3-pq | X25519MLKEM768 | mldsa65 | 11147 | 2.4 | 2.7 [2.9, 3.3] | 2.7 [2.9, 3.3] | -2.8 (-51%) [-2.8, -2.8] | -2.8 (-51%) [-2.8, -2.8] | 1000 |
| L5-classical | P-521 | ecdsa-p521 | 1176 | 12.2 | 12.5 [12.6, 12.9] | 12.5 [12.6, 12.9] |  |  | 1000 |
| L5-pq | MLKEM1024 | mldsa87 | 15063 | 3.0 | 3.3 [3.6, 3.9] | 3.3 [3.6, 3.9] | -9.2 (-74%) [-9.2, -9.2] | -9.2 (-74%) [-9.2, -9.2] | 1000 |

### lan (0 ms RTT, no bandwidth limit), 8KB response

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 769 | 0.9 | 1.3 [1.3, 1.4] | 1.3 [1.4, 1.4] |  |  | 1000 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 769 | 1.2 | 1.5 [1.6, 1.6] | 1.5 [1.6, 1.6] | +0.2 (+16%) [+0.2, +0.2] | +0.2 (+16%) [+0.2, +0.2] | 1000 |
| L1-pq-sig | X25519 | mldsa44 | 8089 | 1.7 | 2.1 [2.2, 2.5] | 2.1 [2.2, 2.5] | +0.7 (+56%) [+0.7, +0.7] | +0.7 (+55%) [+0.7, +0.7] | 1000 |
| L1-pq | X25519MLKEM768 | mldsa44 | 8089 | 1.9 | 2.3 [2.5, 2.7] | 2.3 [2.5, 2.7] | +1.0 (+73%) [+0.9, +1.0] | +1.0 (+72%) [+0.9, +1.0] | 1000 |
| L3-classical | P-384 | ecdsa-p384 | 1026 | 5.1 | 5.5 [5.5, 5.6] | 5.5 [5.6, 5.7] |  |  | 1000 |
| L3-pq | X25519MLKEM768 | mldsa65 | 11147 | 2.4 | 2.7 [3.0, 3.4] | 2.7 [3.0, 3.4] | -2.8 (-50%) [-2.8, -2.7] | -2.8 (-50%) [-2.8, -2.7] | 1000 |
| L5-classical | P-521 | ecdsa-p521 | 1176 | 12.2 | 12.5 [12.6, 13.0] | 12.5 [12.7, 13.0] |  |  | 1000 |
| L5-pq | MLKEM1024 | mldsa87 | 15063 | 3.0 | 3.3 [3.6, 4.0] | 3.3 [3.6, 4.0] | -9.2 (-74%) [-9.3, -9.2] | -9.2 (-74%) [-9.3, -9.2] | 1000 |

### lan (0 ms RTT, no bandwidth limit), 35KB response

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 769 | 0.9 | 1.3 [1.4, 1.4] | 1.6 [1.6, 1.7] |  |  | 1000 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 769 | 1.2 | 1.6 [1.6, 1.6] | 1.8 [1.8, 1.9] | +0.2 (+15%) [+0.2, +0.2] | +0.2 (+13%) [+0.2, +0.2] | 1000 |
| L1-pq-sig | X25519 | mldsa44 | 8089 | 1.7 | 2.1 [2.3, 2.5] | 2.3 [2.5, 2.7] | +0.7 (+55%) [+0.7, +0.8] | +0.7 (+46%) [+0.7, +0.7] | 1000 |
| L1-pq | X25519MLKEM768 | mldsa44 | 8089 | 1.9 | 2.3 [2.5, 2.7] | 2.6 [2.7, 3.0] | +1.0 (+71%) [+0.9, +1.0] | +1.0 (+60%) [+0.9, +1.0] | 1000 |
| L3-classical | P-384 | ecdsa-p384 | 1026 | 5.1 | 5.5 [5.6, 5.7] | 5.8 [5.8, 6.0] |  |  | 1000 |
| L3-pq | X25519MLKEM768 | mldsa65 | 11147 | 2.4 | 2.7 [3.0, 3.4] | 3.0 [3.3, 3.7] | -2.8 (-50%) [-2.8, -2.7] | -2.8 (-48%) [-2.8, -2.7] | 1000 |
| L5-classical | P-521 | ecdsa-p521 | 1176 | 12.2 | 12.6 [12.7, 13.0] | 12.8 [12.9, 13.2] |  |  | 1000 |
| L5-pq | MLKEM1024 | mldsa87 | 15063 | 3.0 | 3.3 [3.6, 4.0] | 3.5 [3.8, 4.2] | -9.2 (-74%) [-9.3, -9.2] | -9.3 (-73%) [-9.3, -9.3] | 1000 |

### lan (0 ms RTT, no bandwidth limit), 100KB response

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 769 | 0.9 | 1.4 [1.4, 1.4] | 2.2 [2.2, 2.3] |  |  | 200 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 769 | 1.2 | 1.6 [1.6, 1.6] | 2.4 [2.4, 2.5] | +0.2 (+15%) [+0.2, +0.2] | +0.2 (+9%) [+0.2, +0.2] | 200 |
| L1-pq-sig | X25519 | mldsa44 | 8089 | 1.7 | 2.1 [2.3, 2.5] | 2.9 [3.1, 3.4] | +0.7 (+55%) [+0.7, +0.8] | +0.7 (+34%) [+0.7, +0.8] | 200 |
| L1-pq | X25519MLKEM768 | mldsa44 | 8089 | 1.9 | 2.3 [2.5, 2.7] | 3.1 [3.3, 3.5] | +0.9 (+69%) [+0.9, +1.0] | +0.9 (+42%) [+0.9, +1.0] | 200 |
| L3-classical | P-384 | ecdsa-p384 | 1026 | 5.1 | 5.5 [5.6, 5.6] | 6.4 [6.4, 6.5] |  |  | 200 |
| L3-pq | X25519MLKEM768 | mldsa65 | 11147 | 2.4 | 2.7 [3.0, 3.3] | 3.5 [3.8, 4.1] | -2.8 (-51%) [-2.8, -2.7] | -2.8 (-44%) [-2.9, -2.8] | 200 |
| L5-classical | P-521 | ecdsa-p521 | 1176 | 12.2 | 12.6 [12.7, 12.9] | 13.4 [13.5, 13.8] |  |  | 200 |
| L5-pq | MLKEM1024 | mldsa87 | 15063 | 3.0 | 3.3 [3.6, 4.0] | 4.1 [4.3, 4.7] | -9.2 (-74%) [-9.3, -9.2] | -9.3 (-70%) [-9.4, -9.2] | 200 |

### lan (0 ms RTT, no bandwidth limit), 1MB response

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 769 | 0.9 | 1.5 [1.5, 1.6] | 9.3 [9.5, 9.8] |  |  | 200 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 769 | 1.2 | 1.7 [1.7, 1.8] | 9.6 [9.7, 10.0] | +0.2 (+14%) [+0.2, +0.2] | +0.2 (+3%) [+0.2, +0.3] | 200 |
| L1-pq-sig | X25519 | mldsa44 | 8089 | 1.7 | 2.2 [2.4, 2.7] | 10.1 [10.3, 10.7] | +0.7 (+51%) [+0.7, +0.8] | +0.8 (+8%) [+0.7, +0.8] | 200 |
| L1-pq | X25519MLKEM768 | mldsa44 | 8089 | 1.9 | 2.4 [2.6, 2.9] | 10.3 [10.6, 11.0] | +1.0 (+65%) [+0.9, +1.0] | +1.0 (+11%) [+0.9, +1.1] | 200 |
| L3-classical | P-384 | ecdsa-p384 | 1026 | 5.1 | 5.6 [5.7, 5.9] | 13.7 [13.8, 14.3] |  |  | 200 |
| L3-pq | X25519MLKEM768 | mldsa65 | 11147 | 2.4 | 2.8 [3.1, 3.4] | 10.6 [10.9, 11.4] | -2.8 (-50%) [-2.9, -2.7] | -3.1 (-23%) [-3.2, -3.0] | 200 |
| L5-classical | P-521 | ecdsa-p521 | 1176 | 12.2 | 12.7 [12.8, 13.1] | 20.6 [20.8, 21.2] |  |  | 200 |
| L5-pq | MLKEM1024 | mldsa87 | 15063 | 3.0 | 3.4 [3.7, 4.1] | 11.2 [11.6, 12.0] | -9.3 (-73%) [-9.3, -9.2] | -9.3 (-45%) [-9.4, -9.3] | 200 |

### broadband (30 ms RTT, 100 Mbit/s down, 20 Mbit/s up), 1KB response

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 769 | 31.6 | 62.6 [62.7, 62.8] | 62.6 [62.7, 62.8] |  |  | 1000 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 769 | 32.3 | 63.3 [63.3, 63.4] | 63.3 [63.3, 63.4] | +0.7 (+1%) [+0.6, +0.7] | +0.7 (+1%) [+0.6, +0.7] | 1000 |
| L1-pq-sig | X25519 | mldsa44 | 8089 | 63.4 | 93.9 [94.1, 94.4] | 93.9 [94.1, 94.4] | +31.3 (+50%) [+31.3, +31.3] | +31.3 (+50%) [+31.3, +31.3] | 1000 |
| L1-pq | X25519MLKEM768 | mldsa44 | 8089 | 63.8 | 94.3 [94.5, 94.7] | 94.3 [94.5, 94.7] | +31.7 (+51%) [+31.7, +31.7] | +31.7 (+51%) [+31.7, +31.7] | 1000 |
| L3-classical | P-384 | ecdsa-p384 | 1026 | 35.7 | 66.8 [66.9, 67.0] | 66.8 [66.9, 67.0] |  |  | 1000 |
| L3-pq | X25519MLKEM768 | mldsa65 | 11147 | 64.5 | 95.0 [95.3, 95.7] | 95.0 [95.3, 95.7] | +28.2 (+42%) [+28.2, +28.3] | +28.2 (+42%) [+28.2, +28.3] | 1000 |
| L5-classical | P-521 | ecdsa-p521 | 1176 | 42.8 | 73.8 [73.9, 74.2] | 73.8 [73.9, 74.2] |  |  | 1000 |
| L5-pq | MLKEM1024 | mldsa87 | 15063 | 65.6 | 96.1 [96.5, 124.7] | 96.1 [96.5, 124.7] | +22.3 (+30%) [+22.3, +22.3] | +22.3 (+30%) [+22.3, +22.3] | 1000 |

### broadband (30 ms RTT, 100 Mbit/s down, 20 Mbit/s up), 8KB response

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 769 | 31.6 | 62.6 [62.7, 62.8] | 63.2 [63.3, 63.4] |  |  | 1000 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 769 | 32.2 | 63.3 [63.3, 63.4] | 63.8 [63.9, 63.9] | +0.7 (+1%) [+0.6, +0.7] | +0.6 (+1%) [+0.6, +0.6] | 1000 |
| L1-pq-sig | X25519 | mldsa44 | 8089 | 63.4 | 93.9 [94.1, 94.4] | 94.5 [94.7, 95.0] | +31.3 (+50%) [+31.3, +31.3] | +31.3 (+50%) [+31.3, +31.3] | 1000 |
| L1-pq | X25519MLKEM768 | mldsa44 | 8089 | 63.8 | 94.3 [94.5, 94.7] | 94.9 [95.1, 95.3] | +31.7 (+51%) [+31.7, +31.7] | +31.7 (+50%) [+31.7, +31.7] | 1000 |
| L3-classical | P-384 | ecdsa-p384 | 1026 | 35.7 | 66.8 [66.9, 67.0] | 67.4 [67.5, 67.6] |  |  | 1000 |
| L3-pq | X25519MLKEM768 | mldsa65 | 11147 | 64.5 | 95.1 [95.4, 95.7] | 95.6 [95.9, 96.3] | +28.3 (+42%) [+28.2, +28.3] | +28.3 (+42%) [+28.2, +28.3] | 1000 |
| L5-classical | P-521 | ecdsa-p521 | 1176 | 42.8 | 73.8 [74.0, 74.2] | 74.4 [74.5, 74.8] |  |  | 1000 |
| L5-pq | MLKEM1024 | mldsa87 | 15063 | 65.6 | 96.1 [96.6, 124.9] | 96.7 [97.1, 125.5] | +22.3 (+30%) [+22.3, +22.3] | +22.3 (+30%) [+22.3, +22.3] | 1000 |

### broadband (30 ms RTT, 100 Mbit/s down, 20 Mbit/s up), 35KB response

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 769 | 31.6 | 62.6 [62.7, 62.8] | 94.7 [94.8, 95.0] |  |  | 1000 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 769 | 32.2 | 63.3 [63.3, 63.4] | 95.3 [95.4, 95.5] | +0.7 (+1%) [+0.6, +0.7] | +0.6 (+1%) [+0.6, +0.7] | 1000 |
| L1-pq-sig | X25519 | mldsa44 | 8089 | 63.4 | 93.9 [94.1, 94.4] | 126.0 [126.2, 126.5] | +31.3 (+50%) [+31.3, +31.3] | +31.3 (+33%) [+31.3, +31.3] | 1000 |
| L1-pq | X25519MLKEM768 | mldsa44 | 8089 | 63.8 | 94.3 [94.5, 94.8] | 126.4 [126.6, 126.9] | +31.7 (+51%) [+31.7, +31.7] | +31.7 (+34%) [+31.7, +31.7] | 1000 |
| L3-classical | P-384 | ecdsa-p384 | 1026 | 35.7 | 66.8 [66.9, 67.0] | 98.8 [99.0, 99.2] |  |  | 1000 |
| L3-pq | X25519MLKEM768 | mldsa65 | 11147 | 64.5 | 95.1 [95.3, 95.7] | 127.1 [127.4, 127.7] | +28.3 (+42%) [+28.2, +28.3] | +28.3 (+29%) [+28.2, +28.3] | 1000 |
| L5-classical | P-521 | ecdsa-p521 | 1176 | 42.8 | 73.8 [74.0, 74.2] | 105.9 [106.1, 106.3] |  |  | 1000 |
| L5-pq | MLKEM1024 | mldsa87 | 15063 | 65.5 | 96.1 [96.5, 98.0] | 127.9 [128.3, 129.8] | +22.2 (+30%) [+22.2, +22.3] | +22.0 (+21%) [+22.0, +22.0] | 1000 |

### broadband (30 ms RTT, 100 Mbit/s down, 20 Mbit/s up), 100KB response

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 769 | 31.6 | 62.6 [62.7, 62.8] | 154.1 [154.3, 154.6] |  |  | 200 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 769 | 32.3 | 63.3 [63.3, 63.4] | 154.7 [154.8, 155.1] | +0.6 (+1%) [+0.6, +0.7] | +0.6 (+0%) [+0.6, +0.7] | 200 |
| L1-pq-sig | X25519 | mldsa44 | 8089 | 63.4 | 94.0 [94.2, 94.4] | 185.4 [185.7, 186.0] | +31.3 (+50%) [+31.3, +31.4] | +31.3 (+20%) [+31.3, +31.4] | 200 |
| L1-pq | X25519MLKEM768 | mldsa44 | 8089 | 63.8 | 94.3 [94.5, 94.7] | 185.8 [186.0, 186.3] | +31.7 (+51%) [+31.7, +31.7] | +31.7 (+21%) [+31.7, +31.8] | 200 |
| L3-classical | P-384 | ecdsa-p384 | 1026 | 35.7 | 66.8 [66.9, 67.1] | 158.2 [158.5, 158.8] |  |  | 200 |
| L3-pq | X25519MLKEM768 | mldsa65 | 11147 | 64.5 | 95.0 [95.3, 95.6] | 186.5 [186.8, 187.1] | +28.2 (+42%) [+28.2, +28.3] | +28.2 (+18%) [+28.2, +28.3] | 200 |
| L5-classical | P-521 | ecdsa-p521 | 1176 | 42.8 | 73.8 [74.0, 74.1] | 165.3 [165.5, 165.8] |  |  | 200 |
| L5-pq | MLKEM1024 | mldsa87 | 15063 | 65.6 | 96.1 [96.5, 124.9] | 161.1 [161.5, 189.9] | +22.3 (+30%) [+22.2, +22.3] | -4.2 (-3%) [-4.2, -4.1] | 200 |

### broadband (30 ms RTT, 100 Mbit/s down, 20 Mbit/s up), 1MB response

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 769 | 31.6 | 62.8 [62.9, 63.0] | 265.1 [265.3, 265.6] |  |  | 200 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 769 | 32.2 | 63.4 [63.5, 63.6] | 265.7 [265.8, 266.1] | +0.7 (+1%) [+0.6, +0.7] | +0.6 (+0%) [+0.6, +0.7] | 200 |
| L1-pq-sig | X25519 | mldsa44 | 8089 | 63.4 | 94.1 [94.3, 94.5] | 296.4 [296.8, 297.0] | +31.3 (+50%) [+31.3, +31.4] | +31.3 (+12%) [+31.3, +31.5] | 200 |
| L1-pq | X25519MLKEM768 | mldsa44 | 8089 | 63.8 | 94.5 [94.7, 95.0] | 296.9 [297.1, 297.4] | +31.8 (+51%) [+31.7, +31.8] | +31.8 (+12%) [+31.7, +31.9] | 200 |
| L3-classical | P-384 | ecdsa-p384 | 1026 | 35.7 | 67.0 [67.1, 67.2] | 269.3 [269.5, 269.9] |  |  | 200 |
| L3-pq | X25519MLKEM768 | mldsa65 | 11147 | 64.5 | 95.2 [95.5, 95.8] | 297.5 [297.9, 298.2] | +28.2 (+42%) [+28.2, +28.3] | +28.2 (+10%) [+28.2, +28.3] | 200 |
| L5-classical | P-521 | ecdsa-p521 | 1176 | 42.8 | 74.0 [74.2, 74.4] | 276.3 [276.6, 277.1] |  |  | 200 |
| L5-pq | MLKEM1024 | mldsa87 | 15063 | 65.6 | 96.3 [96.8, 124.8] | 291.8 [292.3, 317.7] | +22.4 (+30%) [+22.3, +22.5] | +15.5 (+6%) [+15.3, +15.6] | 200 |

### lte (70 ms RTT, 12 Mbit/s down, 12 Mbit/s up), 1KB response

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 769 | 72.6 | 145.2 [145.2, 145.3] | 145.2 [145.2, 145.3] |  |  | 1000 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 769 | 74.4 | 146.9 [146.9, 147.0] | 146.9 [146.9, 147.0] | +1.7 (+1%) [+1.7, +1.7] | +1.7 (+1%) [+1.7, +1.7] | 1000 |
| L1-pq-sig | X25519 | mldsa44 | 8089 | 149.6 | 221.3 [221.5, 221.8] | 221.3 [221.5, 221.8] | +76.2 (+52%) [+76.2, +76.2] | +76.2 (+52%) [+76.2, +76.2] | 1000 |
| L1-pq | X25519MLKEM768 | mldsa44 | 8089 | 148.7 | 220.5 [220.6, 220.9] | 220.5 [220.6, 220.9] | +75.3 (+52%) [+75.3, +75.3] | +75.3 (+52%) [+75.3, +75.3] | 1000 |
| L3-classical | P-384 | ecdsa-p384 | 1026 | 76.8 | 149.3 [149.4, 149.5] | 149.3 [149.4, 149.5] |  |  | 1000 |
| L3-pq | X25519MLKEM768 | mldsa65 | 11147 | 152.1 | 223.8 [224.1, 224.5] | 223.8 [224.1, 224.5] | +74.5 (+50%) [+74.4, +74.5] | +74.5 (+50%) [+74.4, +74.5] | 1000 |
| L5-classical | P-521 | ecdsa-p521 | 1176 | 83.8 | 156.4 [156.5, 156.7] | 156.4 [156.5, 156.7] |  |  | 1000 |
| L5-pq | MLKEM1024 | mldsa87 | 15063 | 156.8 | 228.6 [228.8, 229.2] | 228.6 [228.8, 229.2] | +72.2 (+46%) [+72.2, +72.2] | +72.2 (+46%) [+72.2, +72.2] | 1000 |

### lte (70 ms RTT, 12 Mbit/s down, 12 Mbit/s up), 8KB response

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 769 | 72.6 | 145.3 [145.4, 145.5] | 150.2 [150.2, 150.3] |  |  | 1000 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 769 | 74.4 | 147.1 [147.1, 147.1] | 151.9 [151.9, 152.0] | +1.7 (+1%) [+1.7, +1.7] | +1.7 (+1%) [+1.7, +1.7] | 1000 |
| L1-pq-sig | X25519 | mldsa44 | 8089 | 149.6 | 221.5 [221.7, 221.9] | 226.3 [226.5, 226.7] | +76.2 (+52%) [+76.2, +76.2] | +76.2 (+51%) [+76.2, +76.2] | 1000 |
| L1-pq | X25519MLKEM768 | mldsa44 | 8089 | 148.8 | 220.6 [220.8, 221.0] | 225.5 [225.6, 225.9] | +75.3 (+52%) [+75.3, +75.3] | +75.3 (+50%) [+75.3, +75.3] | 1000 |
| L3-classical | P-384 | ecdsa-p384 | 1026 | 76.8 | 149.5 [149.6, 149.7] | 154.3 [154.4, 154.5] |  |  | 1000 |
| L3-pq | X25519MLKEM768 | mldsa65 | 11147 | 152.1 | 224.0 [224.2, 224.6] | 228.8 [229.1, 229.4] | +74.5 (+50%) [+74.4, +74.5] | +74.5 (+48%) [+74.4, +74.5] | 1000 |
| L5-classical | P-521 | ecdsa-p521 | 1176 | 83.8 | 156.5 [156.6, 156.8] | 161.4 [161.5, 161.7] |  |  | 1000 |
| L5-pq | MLKEM1024 | mldsa87 | 15063 | 156.8 | 228.7 [229.0, 229.3] | 233.6 [233.8, 234.1] | +72.2 (+46%) [+72.2, +72.2] | +72.2 (+45%) [+72.2, +72.2] | 1000 |

### lte (70 ms RTT, 12 Mbit/s down, 12 Mbit/s up), 35KB response

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 769 | 72.6 | 145.3 [145.4, 145.5] | 231.2 [231.3, 231.4] |  |  | 1000 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 769 | 74.4 | 147.1 [147.1, 147.1] | 233.0 [233.0, 233.0] | +1.7 (+1%) [+1.7, +1.7] | +1.7 (+1%) [+1.7, +1.7] | 1000 |
| L1-pq-sig | X25519 | mldsa44 | 8089 | 149.6 | 221.5 [221.7, 221.9] | 307.4 [307.6, 307.8] | +76.2 (+52%) [+76.2, +76.2] | +76.2 (+33%) [+76.2, +76.2] | 1000 |
| L1-pq | X25519MLKEM768 | mldsa44 | 8089 | 148.8 | 220.6 [220.8, 221.0] | 306.5 [306.7, 306.9] | +75.3 (+52%) [+75.3, +75.3] | +75.3 (+33%) [+75.3, +75.3] | 1000 |
| L3-classical | P-384 | ecdsa-p384 | 1026 | 76.8 | 149.5 [149.6, 149.7] | 235.4 [235.5, 235.6] |  |  | 1000 |
| L3-pq | X25519MLKEM768 | mldsa65 | 11147 | 152.1 | 223.9 [224.2, 224.6] | 309.3 [309.6, 309.9] | +74.4 (+50%) [+74.4, +74.5] | +73.9 (+31%) [+73.8, +73.9] | 1000 |
| L5-classical | P-521 | ecdsa-p521 | 1176 | 83.8 | 156.5 [156.6, 156.9] | 242.4 [242.5, 242.8] |  |  | 1000 |
| L5-pq | MLKEM1024 | mldsa87 | 15063 | 156.9 | 228.7 [229.0, 229.4] | 311.9 [312.2, 312.5] | +72.2 (+46%) [+72.2, +72.3] | +69.4 (+29%) [+69.4, +69.5] | 1000 |

### lte (70 ms RTT, 12 Mbit/s down, 12 Mbit/s up), 100KB response

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 769 | 72.6 | 145.3 [145.4, 145.5] | 364.2 [364.3, 364.3] |  |  | 200 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 769 | 74.4 | 147.1 [147.1, 147.1] | 366.0 [366.0, 366.0] | +1.7 (+1%) [+1.7, +1.7] | +1.7 (+0%) [+1.7, +1.8] | 200 |
| L1-pq-sig | X25519 | mldsa44 | 8089 | 149.6 | 221.5 [221.7, 221.9] | 440.4 [440.6, 440.7] | +76.1 (+52%) [+76.1, +76.2] | +76.1 (+21%) [+76.1, +76.2] | 200 |
| L1-pq | X25519MLKEM768 | mldsa44 | 8089 | 148.7 | 220.6 [220.8, 221.1] | 439.5 [439.7, 440.0] | +75.3 (+52%) [+75.2, +75.3] | +75.3 (+21%) [+75.2, +75.3] | 200 |
| L3-classical | P-384 | ecdsa-p384 | 1026 | 76.8 | 149.5 [149.6, 149.7] | 368.4 [368.5, 368.6] |  |  | 200 |
| L3-pq | X25519MLKEM768 | mldsa65 | 11147 | 152.1 | 224.0 [224.2, 224.7] | 442.4 [442.7, 443.1] | +74.5 (+50%) [+74.5, +74.6] | +74.0 (+20%) [+73.9, +74.1] | 200 |
| L5-classical | P-521 | ecdsa-p521 | 1176 | 83.8 | 156.5 [156.7, 156.9] | 375.4 [375.6, 375.8] |  |  | 200 |
| L5-pq | MLKEM1024 | mldsa87 | 15063 | 156.9 | 228.8 [229.0, 229.4] | 405.2 [405.5, 405.9] | +72.2 (+46%) [+72.2, +72.3] | +29.8 (+8%) [+29.8, +29.9] | 200 |

### lte (70 ms RTT, 12 Mbit/s down, 12 Mbit/s up), 1MB response

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 769 | 72.6 | 145.3 [145.4, 145.5] | 1011.0 [1011.1, 1011.2] |  |  | 200 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 769 | 74.4 | 147.1 [147.1, 147.1] | 1012.8 [1012.8, 1012.8] | +1.7 (+1%) [+1.7, +1.7] | +1.7 (+0%) [+1.7, +1.7] | 200 |
| L1-pq-sig | X25519 | mldsa44 | 8089 | 149.6 | 221.5 [221.7, 222.0] | 1087.1 [1087.4, 1087.6] | +76.1 (+52%) [+76.1, +76.2] | +76.1 (+8%) [+76.1, +76.1] | 200 |
| L1-pq | X25519MLKEM768 | mldsa44 | 8089 | 148.7 | 220.6 [220.8, 221.1] | 1086.3 [1086.5, 1086.8] | +75.3 (+52%) [+75.2, +75.3] | +75.2 (+7%) [+75.2, +75.3] | 200 |
| L3-classical | P-384 | ecdsa-p384 | 1026 | 76.8 | 149.5 [149.6, 149.7] | 1015.2 [1015.3, 1015.4] |  |  | 200 |
| L3-pq | X25519MLKEM768 | mldsa65 | 11147 | 152.1 | 223.9 [224.3, 224.5] | 1088.9 [1089.2, 1089.6] | +74.4 (+50%) [+74.4, +74.5] | +73.7 (+7%) [+73.6, +73.8] | 200 |
| L5-classical | P-521 | ecdsa-p521 | 1176 | 83.8 | 156.5 [156.7, 156.8] | 1022.2 [1022.3, 1022.5] |  |  | 200 |
| L5-pq | MLKEM1024 | mldsa87 | 15063 | 156.9 | 228.8 [229.0, 229.3] | 1085.5 [1085.7, 1086.1] | +72.2 (+46%) [+72.2, +72.3] | +63.3 (+6%) [+63.2, +63.3] | 200 |

### slow4g (150 ms RTT, 1.6 Mbit/s down, 750 kbit/s up), 1KB response

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 769 | 171.0 | 346.6 [346.6, 346.7] | 346.6 [346.6, 346.7] |  |  | 1000 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 769 | 190.0 | 372.3 [372.3, 372.4] | 372.3 [372.3, 372.4] | +25.7 (+7%) [+25.7, +25.7] | +25.7 (+7%) [+25.7, +25.7] | 1000 |
| L1-pq-sig | X25519 | mldsa44 | 8089 | 375.7 | 538.8 [539.0, 539.3] | 538.8 [539.0, 539.3] | +192.3 (+55%) [+192.2, +192.3] | +192.3 (+55%) [+192.2, +192.3] | 1000 |
| L1-pq | X25519MLKEM768 | mldsa44 | 8089 | 376.6 | 539.8 [540.0, 540.2] | 539.8 [540.0, 540.2] | +193.2 (+56%) [+193.2, +193.2] | +193.2 (+56%) [+193.2, +193.2] | 1000 |
| L3-classical | P-384 | ecdsa-p384 | 1026 | 176.6 | 349.2 [349.2, 349.3] | 349.2 [349.2, 349.3] |  |  | 1000 |
| L3-pq | X25519MLKEM768 | mldsa65 | 11147 | 399.0 | 562.1 [562.4, 562.8] | 562.1 [562.4, 562.8] | +213.0 (+61%) [+213.0, +213.0] | +213.0 (+61%) [+213.0, +213.0] | 1000 |
| L5-classical | P-521 | ecdsa-p521 | 1176 | 183.8 | 353.5 [353.6, 353.7] | 353.5 [353.6, 353.7] |  |  | 1000 |
| L5-pq | MLKEM1024 | mldsa87 | 15063 | 431.9 | 595.0 [595.3, 595.8] | 595.0 [595.3, 595.8] | +241.6 (+68%) [+241.5, +241.6] | +241.6 (+68%) [+241.5, +241.6] | 1000 |

### slow4g (150 ms RTT, 1.6 Mbit/s down, 750 kbit/s up), 8KB response

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 769 | 171.0 | 347.8 [347.9, 347.9] | 384.2 [384.2, 384.3] |  |  | 1000 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 769 | 190.0 | 373.5 [373.5, 373.6] | 409.8 [409.9, 410.0] | +25.7 (+7%) [+25.7, +25.7] | +25.7 (+7%) [+25.7, +25.7] | 1000 |
| L1-pq-sig | X25519 | mldsa44 | 8089 | 375.7 | 540.1 [540.3, 540.6] | 576.4 [576.6, 576.9] | +192.3 (+55%) [+192.3, +192.3] | +192.3 (+50%) [+192.3, +192.3] | 1000 |
| L1-pq | X25519MLKEM768 | mldsa44 | 8089 | 376.6 | 541.0 [541.2, 541.4] | 577.3 [577.5, 577.8] | +193.2 (+56%) [+193.2, +193.2] | +193.2 (+50%) [+193.2, +193.2] | 1000 |
| L3-classical | P-384 | ecdsa-p384 | 1026 | 176.6 | 350.4 [350.5, 350.6] | 386.7 [386.8, 386.9] |  |  | 1000 |
| L3-pq | X25519MLKEM768 | mldsa65 | 11147 | 399.0 | 563.4 [563.7, 564.0] | 599.7 [600.0, 600.4] | +213.0 (+61%) [+213.0, +213.0] | +213.0 (+55%) [+213.0, +213.0] | 1000 |
| L5-classical | P-521 | ecdsa-p521 | 1176 | 183.8 | 354.7 [354.8, 354.9] | 391.0 [391.1, 391.3] |  |  | 1000 |
| L5-pq | MLKEM1024 | mldsa87 | 15063 | 431.9 | 596.3 [596.6, 596.9] | 632.6 [632.9, 633.2] | +241.6 (+68%) [+241.6, +241.6] | +241.6 (+62%) [+241.6, +241.6] | 1000 |

### slow4g (150 ms RTT, 1.6 Mbit/s down, 750 kbit/s up), 35KB response

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 769 | 171.0 | 347.8 [347.9, 347.9] | 617.1 [617.2, 617.3] |  |  | 1000 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 769 | 190.0 | 373.5 [373.5, 373.6] | 642.8 [642.9, 643.0] | +25.7 (+7%) [+25.7, +25.7] | +25.7 (+4%) [+25.7, +25.7] | 1000 |
| L1-pq-sig | X25519 | mldsa44 | 8089 | 375.7 | 540.1 [540.3, 540.5] | 809.4 [809.6, 809.9] | +192.3 (+55%) [+192.2, +192.3] | +192.3 (+31%) [+192.2, +192.3] | 1000 |
| L1-pq | X25519MLKEM768 | mldsa44 | 8089 | 376.6 | 541.0 [541.2, 541.4] | 810.3 [810.5, 810.7] | +193.2 (+56%) [+193.2, +193.2] | +193.2 (+31%) [+193.2, +193.2] | 1000 |
| L3-classical | P-384 | ecdsa-p384 | 1026 | 176.6 | 350.4 [350.5, 350.6] | 619.7 [619.8, 619.9] |  |  | 1000 |
| L3-pq | X25519MLKEM768 | mldsa65 | 11147 | 399.0 | 563.4 [563.6, 564.0] | 827.4 [827.6, 828.0] | +213.0 (+61%) [+213.0, +213.0] | +207.6 (+34%) [+207.6, +207.7] | 1000 |
| L5-classical | P-521 | ecdsa-p521 | 1176 | 183.8 | 354.7 [354.8, 354.9] | 624.0 [624.1, 624.3] |  |  | 1000 |
| L5-pq | MLKEM1024 | mldsa87 | 15063 | 431.9 | 596.3 [596.6, 596.9] | 844.8 [845.0, 845.4] | +241.6 (+68%) [+241.6, +241.6] | +220.7 (+35%) [+220.7, +220.8] | 1000 |

### slow4g (150 ms RTT, 1.6 Mbit/s down, 750 kbit/s up), 100KB response

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 769 | 171.0 | 347.8 [347.9, 348.0] | 985.9 [985.9, 986.1] |  |  | 200 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 769 | 190.0 | 373.5 [373.5, 373.6] | 1011.6 [1011.6, 1011.8] | +25.7 (+7%) [+25.7, +25.7] | +25.7 (+3%) [+25.7, +25.7] | 200 |
| L1-pq-sig | X25519 | mldsa44 | 8089 | 375.7 | 540.1 [540.3, 540.5] | 1178.1 [1178.4, 1178.6] | +192.3 (+55%) [+192.2, +192.3] | +192.3 (+20%) [+192.2, +192.3] | 200 |
| L1-pq | X25519MLKEM768 | mldsa44 | 8089 | 376.6 | 541.0 [541.2, 541.4] | 1179.0 [1179.2, 1179.5] | +193.2 (+56%) [+193.1, +193.2] | +193.2 (+20%) [+193.1, +193.2] | 200 |
| L3-classical | P-384 | ecdsa-p384 | 1026 | 176.6 | 350.4 [350.5, 350.6] | 988.5 [988.5, 988.7] |  |  | 200 |
| L3-pq | X25519MLKEM768 | mldsa65 | 11147 | 399.0 | 563.4 [563.7, 564.1] | 1196.1 [1196.4, 1196.9] | +213.0 (+61%) [+212.9, +213.2] | +207.7 (+21%) [+207.6, +207.8] | 200 |
| L5-classical | P-521 | ecdsa-p521 | 1176 | 183.8 | 354.7 [354.8, 354.9] | 992.8 [992.8, 993.0] |  |  | 200 |
| L5-pq | MLKEM1024 | mldsa87 | 15063 | 431.9 | 596.3 [596.6, 597.1] | 1193.9 [1194.2, 1194.7] | +241.6 (+68%) [+241.5, +241.6] | +201.2 (+20%) [+201.1, +201.2] | 200 |

### slow4g (150 ms RTT, 1.6 Mbit/s down, 750 kbit/s up), 1MB response

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 769 | 171.0 | 347.8 [347.9, 347.9] | 6085.1 [6085.2, 6085.3] |  |  | 200 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 769 | 190.0 | 373.5 [373.6, 373.6] | 6110.8 [6110.9, 6110.9] | +25.7 (+7%) [+25.7, +25.7] | +25.7 (+0%) [+25.7, +25.7] | 200 |
| L1-pq-sig | X25519 | mldsa44 | 8089 | 375.7 | 540.1 [540.3, 540.5] | 6277.4 [6277.6, 6277.8] | +192.3 (+55%) [+192.3, +192.3] | +192.3 (+3%) [+192.2, +192.4] | 200 |
| L1-pq | X25519MLKEM768 | mldsa44 | 8089 | 376.6 | 541.0 [541.2, 541.5] | 6278.3 [6278.5, 6278.8] | +193.2 (+56%) [+193.2, +193.3] | +193.2 (+3%) [+193.2, +193.3] | 200 |
| L3-classical | P-384 | ecdsa-p384 | 1026 | 176.6 | 350.4 [350.5, 350.6] | 6087.7 [6087.8, 6087.9] |  |  | 200 |
| L3-pq | X25519MLKEM768 | mldsa65 | 11147 | 398.9 | 563.3 [563.6, 563.9] | 6293.0 [6293.2, 6293.6] | +212.9 (+61%) [+212.9, +213.0] | +205.3 (+3%) [+205.3, +205.4] | 200 |
| L5-classical | P-521 | ecdsa-p521 | 1176 | 183.8 | 354.7 [354.8, 355.0] | 6092.0 [6092.1, 6092.4] |  |  | 200 |
| L5-pq | MLKEM1024 | mldsa87 | 15063 | 431.8 | 596.3 [596.6, 596.9] | 6321.6 [6321.9, 6322.2] | +241.6 (+68%) [+241.5, +241.6] | +229.6 (+4%) [+229.5, +229.7] | 200 |

### longhaul (200 ms RTT, 100 Mbit/s down, 100 Mbit/s up), 1KB response

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 769 | 201.2 | 401.9 [402.0, 402.1] | 401.9 [402.0, 402.1] |  |  | 1000 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 769 | 201.5 | 402.1 [402.2, 402.3] | 402.1 [402.2, 402.3] | +0.2 (+0%) [+0.2, +0.2] | +0.2 (+0%) [+0.2, +0.2] | 1000 |
| L1-pq-sig | X25519 | mldsa44 | 8089 | 402.7 | 603.2 [603.4, 603.6] | 603.2 [603.4, 603.6] | +201.3 (+50%) [+201.3, +201.3] | +201.3 (+50%) [+201.3, +201.3] | 1000 |
| L1-pq | X25519MLKEM768 | mldsa44 | 8089 | 402.5 | 603.0 [603.3, 603.5] | 603.0 [603.3, 603.5] | +201.1 (+50%) [+201.1, +201.2] | +201.1 (+50%) [+201.1, +201.2] | 1000 |
| L3-classical | P-384 | ecdsa-p384 | 1026 | 205.4 | 406.1 [406.1, 406.2] | 406.1 [406.1, 406.3] |  |  | 1000 |
| L3-pq | X25519MLKEM768 | mldsa65 | 11147 | 403.2 | 603.7 [604.0, 604.4] | 603.7 [604.1, 604.4] | +197.7 (+49%) [+197.7, +197.7] | +197.7 (+49%) [+197.7, +197.7] | 1000 |
| L5-classical | P-521 | ecdsa-p521 | 1176 | 212.4 | 413.1 [413.2, 413.4] | 413.1 [413.2, 413.4] |  |  | 1000 |
| L5-pq | MLKEM1024 | mldsa87 | 15063 | 603.4 | 804.0 [804.3, 804.7] | 804.0 [804.3, 804.7] | +390.9 (+95%) [+390.8, +390.9] | +390.9 (+95%) [+390.9, +390.9] | 1000 |

### longhaul (200 ms RTT, 100 Mbit/s down, 100 Mbit/s up), 8KB response

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 769 | 201.2 | 401.9 [401.9, 402.0] | 402.5 [402.5, 402.6] |  |  | 1000 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 769 | 201.5 | 402.1 [402.1, 402.2] | 402.7 [402.7, 402.8] | +0.2 (+0%) [+0.2, +0.2] | +0.2 (+0%) [+0.2, +0.2] | 1000 |
| L1-pq-sig | X25519 | mldsa44 | 8089 | 402.7 | 603.2 [603.4, 603.6] | 603.7 [603.9, 604.2] | +201.3 (+50%) [+201.3, +201.3] | +201.3 (+50%) [+201.3, +201.3] | 1000 |
| L1-pq | X25519MLKEM768 | mldsa44 | 8089 | 402.5 | 603.0 [603.3, 603.5] | 603.6 [603.8, 604.0] | +201.1 (+50%) [+201.1, +201.1] | +201.1 (+50%) [+201.1, +201.1] | 1000 |
| L3-classical | P-384 | ecdsa-p384 | 1026 | 205.4 | 406.1 [406.2, 406.3] | 406.6 [406.7, 406.8] |  |  | 1000 |
| L3-pq | X25519MLKEM768 | mldsa65 | 11147 | 403.2 | 603.7 [604.0, 604.4] | 604.3 [604.6, 605.0] | +197.7 (+49%) [+197.6, +197.7] | +197.7 (+49%) [+197.6, +197.7] | 1000 |
| L5-classical | P-521 | ecdsa-p521 | 1176 | 212.4 | 413.1 [413.2, 413.4] | 413.6 [413.8, 414.0] |  |  | 1000 |
| L5-pq | MLKEM1024 | mldsa87 | 15063 | 603.4 | 803.9 [804.3, 804.7] | 804.5 [804.9, 805.3] | +390.9 (+95%) [+390.8, +390.9] | +390.9 (+94%) [+390.8, +390.9] | 1000 |

### longhaul (200 ms RTT, 100 Mbit/s down, 100 Mbit/s up), 35KB response

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 769 | 201.2 | 401.9 [402.0, 402.1] | 604.0 [604.1, 604.2] |  |  | 1000 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 769 | 201.5 | 402.1 [402.2, 402.2] | 604.2 [604.3, 604.4] | +0.2 (+0%) [+0.2, +0.2] | +0.2 (+0%) [+0.2, +0.2] | 1000 |
| L1-pq-sig | X25519 | mldsa44 | 8089 | 402.7 | 603.2 [603.4, 603.6] | 805.3 [805.5, 805.7] | +201.3 (+50%) [+201.3, +201.3] | +201.3 (+33%) [+201.3, +201.3] | 1000 |
| L1-pq | X25519MLKEM768 | mldsa44 | 8089 | 402.5 | 603.0 [603.2, 603.5] | 805.1 [805.3, 805.6] | +201.1 (+50%) [+201.1, +201.1] | +201.1 (+33%) [+201.1, +201.1] | 1000 |
| L3-classical | P-384 | ecdsa-p384 | 1026 | 205.4 | 406.1 [406.1, 406.2] | 608.2 [608.3, 608.4] |  |  | 1000 |
| L3-pq | X25519MLKEM768 | mldsa65 | 11147 | 403.2 | 603.7 [604.1, 604.5] | 805.9 [806.1, 806.6] | +197.7 (+49%) [+197.7, +197.7] | +197.7 (+33%) [+197.6, +197.7] | 1000 |
| L5-classical | P-521 | ecdsa-p521 | 1176 | 212.4 | 413.1 [413.2, 413.4] | 615.2 [615.3, 615.6] |  |  | 1000 |
| L5-pq | MLKEM1024 | mldsa87 | 15063 | 603.4 | 804.0 [804.3, 804.7] | 1005.8 [1006.1, 1006.5] | +390.9 (+95%) [+390.8, +390.9] | +390.6 (+63%) [+390.5, +390.6] | 1000 |

### longhaul (200 ms RTT, 100 Mbit/s down, 100 Mbit/s up), 100KB response

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 769 | 201.2 | 401.9 [402.0, 402.1] | 1003.6 [1003.7, 1003.9] |  |  | 200 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 769 | 201.5 | 402.1 [402.2, 402.2] | 1003.8 [1003.9, 1004.1] | +0.2 (+0%) [+0.2, +0.2] | +0.2 (+0%) [+0.2, +0.2] | 200 |
| L1-pq-sig | X25519 | mldsa44 | 8089 | 402.7 | 603.2 [603.4, 603.6] | 1204.9 [1205.1, 1205.3] | +201.3 (+50%) [+201.3, +201.4] | +201.3 (+20%) [+201.2, +201.4] | 200 |
| L1-pq | X25519MLKEM768 | mldsa44 | 8089 | 402.5 | 603.0 [603.3, 603.5] | 1204.7 [1205.0, 1205.3] | +201.1 (+50%) [+201.1, +201.2] | +201.2 (+20%) [+201.1, +201.2] | 200 |
| L3-classical | P-384 | ecdsa-p384 | 1026 | 205.4 | 406.1 [406.2, 406.3] | 1007.7 [1007.9, 1008.0] |  |  | 200 |
| L3-pq | X25519MLKEM768 | mldsa65 | 11147 | 403.2 | 603.8 [604.0, 604.4] | 1205.4 [1205.7, 1206.1] | +197.7 (+49%) [+197.6, +197.8] | +197.7 (+20%) [+197.6, +197.8] | 200 |
| L5-classical | P-521 | ecdsa-p521 | 1176 | 212.4 | 413.1 [413.2, 413.4] | 1014.8 [1014.9, 1015.1] |  |  | 200 |
| L5-pq | MLKEM1024 | mldsa87 | 15063 | 603.4 | 804.0 [804.3, 804.8] | 1208.9 [1209.5, 1210.4] | +390.9 (+95%) [+390.8, +391.0] | +194.1 (+19%) [+194.0, +194.2] | 200 |

### longhaul (200 ms RTT, 100 Mbit/s down, 100 Mbit/s up), 1MB response

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 769 | 201.2 | 402.1 [402.2, 402.3] | 1619.4 [1619.6, 1619.8] |  |  | 200 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 769 | 201.5 | 402.3 [402.4, 402.5] | 1619.6 [1619.9, 1620.1] | +0.2 (+0%) [+0.2, +0.2] | +0.2 (+0%) [+0.2, +0.3] | 200 |
| L1-pq-sig | X25519 | mldsa44 | 8089 | 402.7 | 603.4 [603.6, 603.9] | 1820.7 [1821.0, 1821.4] | +201.3 (+50%) [+201.3, +201.3] | +201.3 (+12%) [+201.2, +201.4] | 200 |
| L1-pq | X25519MLKEM768 | mldsa44 | 8089 | 402.5 | 603.2 [603.5, 603.8] | 1820.6 [1820.8, 1821.1] | +201.1 (+50%) [+201.1, +201.2] | +201.1 (+12%) [+201.1, +201.2] | 200 |
| L3-classical | P-384 | ecdsa-p384 | 1026 | 205.4 | 406.3 [406.4, 406.5] | 1623.6 [1623.8, 1624.0] |  |  | 200 |
| L3-pq | X25519MLKEM768 | mldsa65 | 11147 | 403.2 | 603.9 [604.3, 604.6] | 1821.2 [1821.6, 1821.9] | +197.7 (+49%) [+197.6, +197.7] | +197.6 (+12%) [+197.5, +197.7] | 200 |
| L5-classical | P-521 | ecdsa-p521 | 1176 | 212.4 | 413.3 [413.4, 413.6] | 1630.6 [1630.8, 1631.0] |  |  | 200 |
| L5-pq | MLKEM1024 | mldsa87 | 15063 | 603.4 | 804.2 [804.6, 804.9] | 1847.1 [2007.3, 2008.3] | +390.9 (+95%) [+390.8, +391.0] | +216.5 (+13%) [+216.2, +217.2] | 200 |

## Experiment "baselines"

p50 [p75, p90] in milliseconds. Δ is the difference of medians to the classical suite of the same level, with a bootstrap 95% confidence interval.

### broadband (30 ms RTT, 100 Mbit/s down, 20 Mbit/s up), 1KB response

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 769 | 31.6 | 62.6 [62.7, 62.9] | 62.6 [62.7, 62.9] |  |  | 300 |
| L1-classical-ecdsa | X25519 | ecdsa-p256 | 906 | 31.7 | 62.7 [62.8, 62.9] | 62.7 [62.8, 62.9] | +0.1 (+0%) [+0.1, +0.1] | +0.1 (+0%) [+0.1, +0.1] | 300 |
| L1-classical-rsa2048 | X25519 | rsa-2048 | 1692 | 32.5 | 63.5 [63.6, 63.7] | 63.5 [63.6, 63.7] | +0.9 (+1%) [+0.8, +0.9] | +0.9 (+1%) [+0.8, +0.9] | 300 |
| L1-classical-rsa | X25519 | rsa-3072 | 2204 | 34.6 | 65.6 [65.7, 65.9] | 65.6 [65.7, 65.9] | +3.0 (+5%) [+3.0, +3.0] | +3.0 (+5%) [+3.0, +3.0] | 300 |
| L1-pq | X25519MLKEM768 | mldsa44 | 8089 | 63.8 | 94.3 [94.5, 94.8] | 94.3 [94.5, 94.8] | +31.7 (+51%) [+31.7, +31.7] | +31.7 (+51%) [+31.6, +31.7] | 300 |

### broadband (30 ms RTT, 100 Mbit/s down, 20 Mbit/s up), 35KB response

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 769 | 31.6 | 62.7 [62.7, 62.8] | 94.7 [94.8, 95.0] |  |  | 300 |
| L1-classical-ecdsa | X25519 | ecdsa-p256 | 906 | 31.7 | 62.7 [62.8, 62.9] | 94.8 [94.9, 95.1] | +0.1 (+0%) [+0.1, +0.1] | +0.1 (+0%) [+0.0, +0.1] | 300 |
| L1-classical-rsa2048 | X25519 | rsa-2048 | 1692 | 32.5 | 63.5 [63.6, 63.7] | 95.6 [95.7, 95.9] | +0.9 (+1%) [+0.8, +0.9] | +0.9 (+1%) [+0.8, +0.9] | 300 |
| L1-classical-rsa | X25519 | rsa-3072 | 2204 | 34.6 | 65.7 [65.8, 65.9] | 97.7 [97.9, 98.1] | +3.0 (+5%) [+3.0, +3.0] | +3.0 (+3%) [+3.0, +3.0] | 300 |
| L1-pq | X25519MLKEM768 | mldsa44 | 8089 | 63.8 | 94.4 [94.5, 94.8] | 126.4 [126.6, 126.8] | +31.7 (+51%) [+31.7, +31.7] | +31.7 (+33%) [+31.7, +31.7] | 300 |

### lte (70 ms RTT, 12 Mbit/s down, 12 Mbit/s up), 1KB response

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 769 | 72.7 | 145.2 [145.3, 145.4] | 145.2 [145.3, 145.4] |  |  | 300 |
| L1-classical-ecdsa | X25519 | ecdsa-p256 | 906 | 72.8 | 144.9 [145.3, 145.4] | 144.9 [145.3, 145.4] | -0.3 (-0%) [-0.4, -0.3] | -0.3 (-0%) [-0.4, -0.3] | 300 |
| L1-classical-rsa2048 | X25519 | rsa-2048 | 1692 | 74.2 | 145.9 [146.0, 146.0] | 145.9 [146.0, 146.1] | +0.7 (+0%) [+0.7, +0.7] | +0.7 (+0%) [+0.7, +0.7] | 300 |
| L1-classical-rsa | X25519 | rsa-3072 | 2204 | 76.8 | 148.6 [148.6, 148.7] | 148.6 [148.6, 148.7] | +3.3 (+2%) [+3.3, +3.3] | +3.3 (+2%) [+3.3, +3.3] | 300 |
| L1-pq | X25519MLKEM768 | mldsa44 | 8089 | 148.8 | 220.5 [220.7, 220.9] | 220.5 [220.7, 220.9] | +75.3 (+52%) [+75.2, +75.3] | +75.3 (+52%) [+75.3, +75.3] | 300 |

### lte (70 ms RTT, 12 Mbit/s down, 12 Mbit/s up), 35KB response

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 769 | 72.7 | 145.4 [145.5, 145.5] | 231.3 [231.3, 231.5] |  |  | 300 |
| L1-classical-ecdsa | X25519 | ecdsa-p256 | 906 | 72.8 | 145.1 [145.5, 145.6] | 230.9 [231.4, 231.5] | -0.3 (-0%) [-0.4, -0.3] | -0.3 (-0%) [-0.3, -0.3] | 300 |
| L1-classical-rsa2048 | X25519 | rsa-2048 | 1692 | 74.2 | 146.1 [146.2, 146.2] | 232.0 [232.0, 232.1] | +0.7 (+0%) [+0.7, +0.7] | +0.7 (+0%) [+0.7, +0.7] | 300 |
| L1-classical-rsa | X25519 | rsa-3072 | 2204 | 76.8 | 148.7 [148.8, 148.9] | 234.6 [234.7, 234.8] | +3.3 (+2%) [+3.3, +3.3] | +3.3 (+1%) [+3.3, +3.3] | 300 |
| L1-pq | X25519MLKEM768 | mldsa44 | 8089 | 148.8 | 220.7 [220.9, 221.1] | 306.6 [306.8, 307.0] | +75.3 (+52%) [+75.3, +75.4] | +75.3 (+33%) [+75.3, +75.4] | 300 |

## Experiment "loss"

p50 [p75, p90] in milliseconds. Δ is the difference of medians to the classical suite of the same level, with a bootstrap 95% confidence interval.

### broadband (30 ms RTT, 100 Mbit/s down, 20 Mbit/s up, 1% random loss each way), 35KB response

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 769 | 31.6 | 62.6 [62.7, 62.9] | 94.7 [123.7, 129.0] |  |  | 500 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 769 | 32.2 | 63.3 [63.3, 63.4] | 95.3 [124.4, 129.6] | +0.7 (+1%) [+0.7, +0.7] | +0.6 (+1%) [+0.6, +0.7] | 500 |
| L1-pq | X25519MLKEM768 | mldsa44 | 8089 | 63.8 | 94.4 [94.7, 124.6] | 126.7 [156.1, 215.7] | +31.8 (+51%) [+31.7, +31.8] | +32.0 (+34%) [+31.9, +32.1] | 500 |
| L3-pq | X25519MLKEM768 | mldsa65 | 11147 | 64.5 | 95.1 [95.6, 125.7] | 127.4 [157.1, 216.6] |  |  | 497 (3 failed) |

### broadband (30 ms RTT, 100 Mbit/s down, 20 Mbit/s up, 3% random loss each way), 35KB response

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 769 | 31.6 | 62.6 [62.8, 140.3] | 123.9 [153.6, 318.3] |  |  | 500 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 769 | 32.3 | 63.3 [63.4, 186.3] | 124.7 [154.9, 277.4] | +0.7 (+1%) [+0.7, +0.7] | +0.8 (+1%) [+0.5, +1.3] | 500 |
| L1-pq | X25519MLKEM768 | mldsa44 | 8089 | 64.0 | 94.6 [126.1, 187.1] | 158.6 [225.0, 294.8] | +31.9 (+51%) [+31.9, +32.0] | +34.7 (+28%) [+32.2, +61.3] | 498 (2 failed) |
| L3-pq | X25519MLKEM768 | mldsa65 | 11147 | 64.8 | 95.5 [125.8, 192.7] | 186.2 [246.3, 308.7] |  |  | 492 (8 failed) |

### broadband (30 ms RTT, 100 Mbit/s down, 20 Mbit/s up, 5% random loss each way), 35KB response

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 769 | 31.6 | 62.6 [63.0, 329.1] | 153.1 [182.4, 421.6] |  |  | 500 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 769 | 32.3 | 63.3 [155.7, 216.8] | 154.2 [215.6, 337.7] | +0.7 (+1%) [+0.7, +0.7] | +1.1 (+1%) [-1.7, +28.8] | 500 |
| L1-pq | X25519MLKEM768 | mldsa44 | 8089 | 64.5 | 124.3 [159.7, 293.3] | 216.4 [283.0, 405.0] | +61.6 (+98%) [+32.5, +61.9] | +63.4 (+41%) [+62.3, +94.1] | 500 |
| L3-pq | X25519MLKEM768 | mldsa65 | 11147 | 94.2 | 125.3 [155.9, 248.6] | 223.9 [282.4, 369.5] |  |  | 489 (11 failed) |

### broadband (30 ms RTT, 100 Mbit/s down, 20 Mbit/s up, 10% random loss each way), 35KB response

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 769 | 31.6 | 63.5 [329.2, 1163.2] | 189.5 [464.5, 1353.4] |  |  | 499 (1 failed) |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 769 | 32.3 | 93.9 [190.0, 349.6] | 211.3 [368.2, 514.4] | +30.3 (+48%) [-29.5, +34.7] | +21.8 (+11%) [-25.6, +29.1] | 500 |
| L1-pq | X25519MLKEM768 | mldsa44 | 8089 | 103.5 | 165.7 [301.8, 481.6] | 336.6 [475.8, 681.8] | +102.2 (+161%) [+66.5, +124.7] | +147.1 (+78%) [+101.8, +155.6] | 490 (10 failed) |
| L3-pq | X25519MLKEM768 | mldsa65 | 11147 | 124.2 | 161.4 [264.4, 482.7] | 340.4 [455.0, 716.5] |  |  | 467 (33 failed) |

### broadband (30 ms RTT, 100 Mbit/s down, 20 Mbit/s up, 1% bursty loss each way), 35KB response

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 769 | 31.6 | 62.6 [62.7, 62.8] | 94.7 [94.8, 124.0] |  |  | 500 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 769 | 32.2 | 63.3 [63.3, 63.4] | 95.3 [95.4, 124.6] | +0.7 (+1%) [+0.7, +0.7] | +0.6 (+1%) [+0.6, +0.7] | 500 |
| L1-pq | X25519MLKEM768 | mldsa44 | 8089 | 63.8 | 94.3 [94.6, 95.5] | 126.4 [126.8, 185.4] | +31.7 (+51%) [+31.7, +31.8] | +31.8 (+34%) [+31.7, +31.8] | 498 (2 failed) |
| L3-pq | X25519MLKEM768 | mldsa65 | 11147 | 64.5 | 95.1 [95.4, 96.4] | 127.2 [127.7, 161.1] |  |  | 498 (2 failed) |

### broadband (30 ms RTT, 100 Mbit/s down, 20 Mbit/s up, 3% bursty loss each way), 35KB response

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 769 | 31.6 | 62.6 [62.7, 63.0] | 94.8 [124.2, 183.6] |  |  | 500 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 769 | 32.3 | 63.3 [63.4, 94.0] | 95.4 [125.2, 188.4] | +0.7 (+1%) [+0.7, +0.7] | +0.6 (+1%) [+0.6, +0.7] | 500 |
| L1-pq | X25519MLKEM768 | mldsa44 | 8089 | 63.8 | 94.4 [94.9, 208.4] | 126.7 [185.3, 314.7] | +31.8 (+51%) [+31.8, +31.8] | +31.9 (+34%) [+31.8, +32.1] | 497 (3 failed) |
| L3-pq | X25519MLKEM768 | mldsa65 | 11147 | 64.5 | 95.2 [96.2, 160.5] | 127.5 [186.3, 281.4] |  |  | 491 (9 failed) |

### lte (70 ms RTT, 12 Mbit/s down, 12 Mbit/s up, 1% random loss each way), 35KB response

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 769 | 72.6 | 145.3 [145.4, 145.6] | 231.3 [294.2, 358.1] |  |  | 500 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 769 | 74.4 | 147.1 [147.1, 147.2] | 233.0 [294.0, 361.3] | +1.7 (+1%) [+1.7, +1.7] | +1.7 (+1%) [+1.7, +1.7] | 500 |
| L1-pq | X25519MLKEM768 | mldsa44 | 8089 | 148.8 | 220.7 [221.0, 295.1] | 306.8 [372.5, 506.0] | +75.3 (+52%) [+75.3, +75.4] | +75.5 (+33%) [+75.4, +75.6] | 500 |
| L3-pq | X25519MLKEM768 | mldsa65 | 11147 | 152.2 | 224.1 [224.8, 301.1] | 309.9 [390.0, 518.3] |  |  | 493 (7 failed) |

### lte (70 ms RTT, 12 Mbit/s down, 12 Mbit/s up, 3% random loss each way), 35KB response

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 769 | 72.7 | 145.3 [145.5, 434.2] | 295.1 [361.3, 702.2] |  |  | 500 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 769 | 74.4 | 147.1 [147.1, 363.5] | 296.7 [364.5, 576.8] | +1.7 (+1%) [+1.7, +1.7] | +1.7 (+1%) [-1.0, +4.4] | 500 |
| L1-pq | X25519MLKEM768 | mldsa44 | 8089 | 148.9 | 220.8 [290.9, 476.9] | 386.6 [521.6, 729.1] | +75.5 (+52%) [+75.4, +75.6] | +91.6 (+31%) [+81.0, +140.2] | 498 (2 failed) |
| L3-pq | X25519MLKEM768 | mldsa65 | 11147 | 152.5 | 224.7 [299.0, 526.3] | 441.3 [577.5, 767.7] |  |  | 488 (12 failed) |

### lte (70 ms RTT, 12 Mbit/s down, 12 Mbit/s up, 5% random loss each way), 35KB response

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 769 | 72.7 | 145.4 [218.4, 697.9] | 355.9 [436.0, 930.7] |  |  | 500 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 769 | 74.4 | 147.1 [227.5, 434.8] | 361.7 [449.2, 720.7] | +1.7 (+1%) [+1.7, +1.7] | +5.8 (+2%) [-1.3, +54.9] | 500 |
| L1-pq | X25519MLKEM768 | mldsa44 | 8089 | 149.3 | 288.6 [372.1, 683.9] | 507.0 [657.4, 901.5] | +143.3 (+99%) [+76.1, +144.3] | +151.1 (+42%) [+109.0, +201.7] | 497 (3 failed) |
| L3-pq | X25519MLKEM768 | mldsa65 | 11147 | 217.9 | 292.1 [374.8, 614.0] | 575.6 [662.1, 890.5] |  |  | 484 (16 failed) |

### lte (70 ms RTT, 12 Mbit/s down, 12 Mbit/s up, 10% random loss each way), 35KB response

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 769 | 72.7 | 146.7 [697.8, 1359.8] | 492.5 [1043.9, 1720.9] |  |  | 500 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 769 | 74.4 | 221.3 [444.0, 861.6] | 514.4 [861.7, 1222.4] | +74.6 (+51%) [+0.5, +81.7] | +21.8 (+4%) [-0.8, +76.1] | 500 |
| L1-pq | X25519MLKEM768 | mldsa44 | 8089 | 287.7 | 377.3 [614.6, 1044.1] | 785.3 [1027.4, 1476.6] | +230.6 (+157%) [+144.5, +243.0] | +292.7 (+59%) [+231.5, +358.3] | 488 (12 failed) |
| L3-pq | X25519MLKEM768 | mldsa65 | 11147 | 232.2 | 373.6 [630.7, 1098.3] | 793.7 [1052.7, 1524.1] |  |  | 469 (31 failed) |

### lte (70 ms RTT, 12 Mbit/s down, 12 Mbit/s up, 1% bursty loss each way), 35KB response

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 769 | 72.6 | 145.3 [145.4, 145.5] | 231.2 [231.3, 294.6] |  |  | 500 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 769 | 74.4 | 147.1 [147.1, 147.2] | 233.0 [233.0, 295.4] | +1.7 (+1%) [+1.7, +1.7] | +1.7 (+1%) [+1.7, +1.7] | 500 |
| L1-pq | X25519MLKEM768 | mldsa44 | 8089 | 148.8 | 220.6 [220.8, 221.4] | 306.6 [307.0, 384.7] | +75.3 (+52%) [+75.3, +75.3] | +75.3 (+33%) [+75.3, +75.4] | 498 (2 failed) |
| L3-pq | X25519MLKEM768 | mldsa65 | 11147 | 152.1 | 224.0 [224.4, 225.7] | 309.4 [310.1, 439.5] |  |  | 499 (1 failed) |

### lte (70 ms RTT, 12 Mbit/s down, 12 Mbit/s up, 3% bursty loss each way), 35KB response

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 769 | 72.6 | 145.3 [145.4, 219.9] | 231.3 [297.8, 507.4] |  |  | 499 (1 failed) |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 769 | 74.4 | 147.1 [147.1, 147.8] | 233.0 [296.7, 447.2] | +1.7 (+1%) [+1.7, +1.7] | +1.7 (+1%) [+1.6, +1.7] | 500 |
| L1-pq | X25519MLKEM768 | mldsa44 | 8089 | 148.8 | 220.7 [221.3, 471.2] | 307.0 [434.9, 756.2] | +75.4 (+52%) [+75.3, +75.4] | +75.7 (+33%) [+75.5, +76.1] | 490 (10 failed) |
| L3-pq | X25519MLKEM768 | mldsa65 | 11147 | 152.2 | 224.1 [226.0, 411.8] | 310.2 [505.2, 692.4] |  |  | 491 (9 failed) |

### slow4g (150 ms RTT, 1.6 Mbit/s down, 750 kbit/s up, 1% random loss each way), 35KB response

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 769 | 171.0 | 347.8 [347.8, 347.9] | 617.2 [687.5, 790.8] |  |  | 500 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 769 | 190.0 | 373.5 [373.5, 373.6] | 642.9 [724.3, 858.8] | +25.7 (+7%) [+25.7, +25.7] | +25.7 (+4%) [+25.7, +25.7] | 500 |
| L1-pq | X25519MLKEM768 | mldsa44 | 8089 | 376.6 | 541.0 [541.4, 722.1] | 810.6 [938.9, 1178.7] | +193.2 (+56%) [+193.2, +193.2] | +193.4 (+31%) [+193.3, +193.5] | 498 (2 failed) |
| L3-pq | X25519MLKEM768 | mldsa65 | 11147 | 399.1 | 563.5 [564.2, 714.8] | 827.9 [936.6, 1235.8] |  |  | 496 (4 failed) |

### slow4g (150 ms RTT, 1.6 Mbit/s down, 750 kbit/s up, 3% random loss each way), 35KB response

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 769 | 171.0 | 347.8 [347.9, 754.5] | 720.1 [845.8, 1263.9] |  |  | 500 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 769 | 190.0 | 373.5 [373.8, 1027.3] | 760.4 [905.4, 1529.6] | +25.7 (+7%) [+25.7, +25.7] | +40.3 (+6%) [+18.8, +63.8] | 500 |
| L1-pq | X25519MLKEM768 | mldsa44 | 8089 | 376.8 | 541.2 [710.4, 1267.7] | 990.7 [1241.7, 1781.1] | +193.4 (+56%) [+193.3, +193.6] | +270.6 (+38%) [+223.8, +310.9] | 493 (7 failed) |
| L3-pq | X25519MLKEM768 | mldsa65 | 11147 | 399.5 | 564.0 [715.1, 947.1] | 1031.2 [1263.0, 1515.3] |  |  | 488 (12 failed) |

### slow4g (150 ms RTT, 1.6 Mbit/s down, 750 kbit/s up, 5% random loss each way), 35KB response

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 769 | 171.1 | 347.8 [349.5, 1348.2] | 833.2 [1012.9, 1822.8] |  |  | 500 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 769 | 190.0 | 373.5 [548.8, 1040.6] | 864.9 [1074.1, 1680.4] | +25.7 (+7%) [+25.7, +25.7] | +31.7 (+4%) [-14.2, +65.1] | 500 |
| L1-pq | X25519MLKEM768 | mldsa44 | 8089 | 383.0 | 675.9 [863.6, 1437.4] | 1212.5 [1546.8, 2121.3] | +328.1 (+94%) [+200.1, +334.2] | +379.3 (+46%) [+352.0, +448.0] | 495 (5 failed) |
| L3-pq | X25519MLKEM768 | mldsa65 | 11147 | 513.4 | 701.8 [914.0, 1356.2] | 1279.4 [1552.9, 2020.3] |  |  | 482 (18 failed) |

### slow4g (150 ms RTT, 1.6 Mbit/s down, 750 kbit/s up, 10% random loss each way), 35KB response

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 769 | 171.1 | 347.9 [1346.7, 1736.9] | 1031.2 [1891.7, 2609.3] |  |  | 500 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 769 | 190.1 | 546.5 [1043.2, 1814.5] | 1190.9 [1918.8, 2490.3] | +198.6 (+57%) [+25.8, +209.4] | +159.7 (+15%) [+60.1, +226.0] | 500 |
| L1-pq | X25519MLKEM768 | mldsa44 | 8089 | 531.1 | 847.4 [1583.5, 2219.5] | 1647.9 [2445.0, 3176.5] | +499.6 (+144%) [+419.7, +563.8] | +616.7 (+60%) [+509.2, +725.7] | 485 (15 failed) |
| L3-pq | X25519MLKEM768 | mldsa65 | 11147 | 589.2 | 884.2 [1462.1, 2202.7] | 1761.7 [2387.6, 3246.9] |  |  | 465 (35 failed) |

### slow4g (150 ms RTT, 1.6 Mbit/s down, 750 kbit/s up, 1% bursty loss each way), 35KB response

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 769 | 171.0 | 347.8 [347.8, 347.9] | 617.1 [617.2, 720.8] |  |  | 500 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 769 | 190.0 | 373.5 [373.5, 373.6] | 642.8 [643.0, 749.3] | +25.7 (+7%) [+25.7, +25.7] | +25.7 (+4%) [+25.7, +25.7] | 499 (1 failed) |
| L1-pq | X25519MLKEM768 | mldsa44 | 8089 | 376.6 | 541.0 [541.3, 541.8] | 810.4 [810.9, 1019.5] | +193.2 (+56%) [+193.2, +193.2] | +193.3 (+31%) [+193.2, +193.3] | 498 (2 failed) |
| L3-pq | X25519MLKEM768 | mldsa65 | 11147 | 399.0 | 563.4 [563.8, 565.2] | 827.5 [828.2, 1011.3] |  |  | 498 (2 failed) |

### slow4g (150 ms RTT, 1.6 Mbit/s down, 750 kbit/s up, 3% bursty loss each way), 35KB response

| Suite | Key exchange | Certificate | Chain bytes | Handshake p50 | TTFB | TTLB | Δ TTFB | Δ TTLB | Runs |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 769 | 171.0 | 347.8 [347.9, 504.5] | 617.3 [746.4, 1008.7] |  |  | 498 (2 failed) |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 769 | 190.0 | 373.5 [373.6, 669.6] | 642.9 [760.1, 1169.2] | +25.7 (+7%) [+25.7, +25.7] | +25.6 (+4%) [+25.4, +25.7] | 499 (1 failed) |
| L1-pq | X25519MLKEM768 | mldsa44 | 8089 | 376.6 | 541.0 [541.5, 849.8] | 810.8 [980.5, 1543.5] | +193.2 (+56%) [+193.2, +193.3] | +193.5 (+31%) [+193.3, +194.0] | 494 (6 failed) |
| L3-pq | X25519MLKEM768 | mldsa65 | 11147 | 399.1 | 563.5 [569.5, 1088.6] | 833.9 [1105.2, 1667.5] |  |  | 489 (11 failed) |

## Experiment "loss": handshakes that never complete

A stall is a run that never completed the handshake and whose client sent at least 20 probes before its deadline. Rates with a 95% Wilson interval; "other" counts the remaining failures; the handshake median is over completed runs, in round trips.

### broadband (30 ms RTT, 100 Mbit/s down, 20 Mbit/s up, 1% random loss each way)

| Suite | Setting | amp | cwnd | Runs | Stalls | Stall rate | Other failures | Handshake (RTTs) |
|---|---|---|---|---|---|---|---|---|
| L1-classical | default | 3 | 10 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.05 |
| L1-pq-kex | default | 3 | 10 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.07 |
| L1-pq | default | 3 | 10 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 2.13 |
| L3-pq | default | 3 | 10 | 500 | 3 | 0.60% [0.20, 1.75] | 0 | 2.15 |

### broadband (30 ms RTT, 100 Mbit/s down, 20 Mbit/s up, 3% random loss each way)

| Suite | Setting | amp | cwnd | Runs | Stalls | Stall rate | Other failures | Handshake (RTTs) |
|---|---|---|---|---|---|---|---|---|
| L1-classical | default | 3 | 10 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.05 |
| L1-pq-kex | default | 3 | 10 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.08 |
| L1-pq | default | 3 | 10 | 500 | 2 | 0.40% [0.11, 1.45] | 0 | 2.13 |
| L3-pq | default | 3 | 10 | 500 | 8 | 1.60% [0.81, 3.13] | 0 | 2.16 |

### broadband (30 ms RTT, 100 Mbit/s down, 20 Mbit/s up, 5% random loss each way)

| Suite | Setting | amp | cwnd | Runs | Stalls | Stall rate | Other failures | Handshake (RTTs) |
|---|---|---|---|---|---|---|---|---|
| L1-classical | default | 3 | 10 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.05 |
| L1-pq-kex | default | 3 | 10 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.08 |
| L1-pq | default | 3 | 10 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 2.15 |
| L3-pq | default | 3 | 10 | 500 | 11 | 2.20% [1.23, 3.90] | 0 | 3.14 |

### broadband (30 ms RTT, 100 Mbit/s down, 20 Mbit/s up, 10% random loss each way)

| Suite | Setting | amp | cwnd | Runs | Stalls | Stall rate | Other failures | Handshake (RTTs) |
|---|---|---|---|---|---|---|---|---|
| L1-classical | default | 3 | 10 | 500 | 0 | 0.00% [0.00, 0.76] | 1 | 1.05 |
| L1-pq-kex | default | 3 | 10 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.08 |
| L1-pq | default | 3 | 10 | 500 | 10 | 2.00% [1.09, 3.64] | 0 | 3.45 |
| L3-pq | default | 3 | 10 | 500 | 33 | 6.60% [4.74, 9.12] | 0 | 4.14 |

### broadband (30 ms RTT, 100 Mbit/s down, 20 Mbit/s up, 1% bursty loss each way)

| Suite | Setting | amp | cwnd | Runs | Stalls | Stall rate | Other failures | Handshake (RTTs) |
|---|---|---|---|---|---|---|---|---|
| L1-classical | default | 3 | 10 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.05 |
| L1-pq-kex | default | 3 | 10 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.07 |
| L1-pq | default | 3 | 10 | 500 | 2 | 0.40% [0.11, 1.45] | 0 | 2.13 |
| L3-pq | default | 3 | 10 | 500 | 2 | 0.40% [0.11, 1.45] | 0 | 2.15 |

### broadband (30 ms RTT, 100 Mbit/s down, 20 Mbit/s up, 3% bursty loss each way)

| Suite | Setting | amp | cwnd | Runs | Stalls | Stall rate | Other failures | Handshake (RTTs) |
|---|---|---|---|---|---|---|---|---|
| L1-classical | default | 3 | 10 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.05 |
| L1-pq-kex | default | 3 | 10 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.08 |
| L1-pq | default | 3 | 10 | 500 | 3 | 0.60% [0.20, 1.75] | 0 | 2.13 |
| L3-pq | default | 3 | 10 | 500 | 9 | 1.80% [0.95, 3.39] | 0 | 2.15 |

### lte (70 ms RTT, 12 Mbit/s down, 12 Mbit/s up, 1% random loss each way)

| Suite | Setting | amp | cwnd | Runs | Stalls | Stall rate | Other failures | Handshake (RTTs) |
|---|---|---|---|---|---|---|---|---|
| L1-classical | default | 3 | 10 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.04 |
| L1-pq-kex | default | 3 | 10 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.06 |
| L1-pq | default | 3 | 10 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 2.13 |
| L3-pq | default | 3 | 10 | 500 | 7 | 1.40% [0.68, 2.86] | 0 | 2.17 |

### lte (70 ms RTT, 12 Mbit/s down, 12 Mbit/s up, 3% random loss each way)

| Suite | Setting | amp | cwnd | Runs | Stalls | Stall rate | Other failures | Handshake (RTTs) |
|---|---|---|---|---|---|---|---|---|
| L1-classical | default | 3 | 10 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.04 |
| L1-pq-kex | default | 3 | 10 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.06 |
| L1-pq | default | 3 | 10 | 500 | 2 | 0.40% [0.11, 1.45] | 0 | 2.13 |
| L3-pq | default | 3 | 10 | 500 | 12 | 2.40% [1.38, 4.15] | 0 | 2.18 |

### lte (70 ms RTT, 12 Mbit/s down, 12 Mbit/s up, 5% random loss each way)

| Suite | Setting | amp | cwnd | Runs | Stalls | Stall rate | Other failures | Handshake (RTTs) |
|---|---|---|---|---|---|---|---|---|
| L1-classical | default | 3 | 10 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.04 |
| L1-pq-kex | default | 3 | 10 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.06 |
| L1-pq | default | 3 | 10 | 500 | 3 | 0.60% [0.20, 1.75] | 0 | 2.13 |
| L3-pq | default | 3 | 10 | 500 | 16 | 3.20% [1.98, 5.13] | 0 | 3.11 |

### lte (70 ms RTT, 12 Mbit/s down, 12 Mbit/s up, 10% random loss each way)

| Suite | Setting | amp | cwnd | Runs | Stalls | Stall rate | Other failures | Handshake (RTTs) |
|---|---|---|---|---|---|---|---|---|
| L1-classical | default | 3 | 10 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.04 |
| L1-pq-kex | default | 3 | 10 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.06 |
| L1-pq | default | 3 | 10 | 500 | 12 | 2.40% [1.38, 4.15] | 0 | 4.11 |
| L3-pq | default | 3 | 10 | 500 | 31 | 6.20% [4.40, 8.67] | 0 | 3.32 |

### lte (70 ms RTT, 12 Mbit/s down, 12 Mbit/s up, 1% bursty loss each way)

| Suite | Setting | amp | cwnd | Runs | Stalls | Stall rate | Other failures | Handshake (RTTs) |
|---|---|---|---|---|---|---|---|---|
| L1-classical | default | 3 | 10 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.04 |
| L1-pq-kex | default | 3 | 10 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.06 |
| L1-pq | default | 3 | 10 | 500 | 2 | 0.40% [0.11, 1.45] | 0 | 2.13 |
| L3-pq | default | 3 | 10 | 500 | 1 | 0.20% [0.04, 1.12] | 0 | 2.17 |

### lte (70 ms RTT, 12 Mbit/s down, 12 Mbit/s up, 3% bursty loss each way)

| Suite | Setting | amp | cwnd | Runs | Stalls | Stall rate | Other failures | Handshake (RTTs) |
|---|---|---|---|---|---|---|---|---|
| L1-classical | default | 3 | 10 | 500 | 0 | 0.00% [0.00, 0.76] | 1 | 1.04 |
| L1-pq-kex | default | 3 | 10 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.06 |
| L1-pq | default | 3 | 10 | 500 | 10 | 2.00% [1.09, 3.64] | 0 | 2.13 |
| L3-pq | default | 3 | 10 | 500 | 9 | 1.80% [0.95, 3.39] | 0 | 2.17 |

### slow4g (150 ms RTT, 1.6 Mbit/s down, 750 kbit/s up, 1% random loss each way)

| Suite | Setting | amp | cwnd | Runs | Stalls | Stall rate | Other failures | Handshake (RTTs) |
|---|---|---|---|---|---|---|---|---|
| L1-classical | default | 3 | 10 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.14 |
| L1-pq-kex | default | 3 | 10 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.27 |
| L1-pq | default | 3 | 10 | 500 | 2 | 0.40% [0.11, 1.45] | 0 | 2.51 |
| L3-pq | default | 3 | 10 | 500 | 4 | 0.80% [0.31, 2.04] | 0 | 2.66 |

### slow4g (150 ms RTT, 1.6 Mbit/s down, 750 kbit/s up, 3% random loss each way)

| Suite | Setting | amp | cwnd | Runs | Stalls | Stall rate | Other failures | Handshake (RTTs) |
|---|---|---|---|---|---|---|---|---|
| L1-classical | default | 3 | 10 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.14 |
| L1-pq-kex | default | 3 | 10 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.27 |
| L1-pq | default | 3 | 10 | 500 | 7 | 1.40% [0.68, 2.86] | 0 | 2.51 |
| L3-pq | default | 3 | 10 | 500 | 12 | 2.40% [1.38, 4.15] | 0 | 2.66 |

### slow4g (150 ms RTT, 1.6 Mbit/s down, 750 kbit/s up, 5% random loss each way)

| Suite | Setting | amp | cwnd | Runs | Stalls | Stall rate | Other failures | Handshake (RTTs) |
|---|---|---|---|---|---|---|---|---|
| L1-classical | default | 3 | 10 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.14 |
| L1-pq-kex | default | 3 | 10 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.27 |
| L1-pq | default | 3 | 10 | 500 | 5 | 1.00% [0.43, 2.32] | 0 | 2.55 |
| L3-pq | default | 3 | 10 | 500 | 18 | 3.60% [2.29, 5.62] | 0 | 3.42 |

### slow4g (150 ms RTT, 1.6 Mbit/s down, 750 kbit/s up, 10% random loss each way)

| Suite | Setting | amp | cwnd | Runs | Stalls | Stall rate | Other failures | Handshake (RTTs) |
|---|---|---|---|---|---|---|---|---|
| L1-classical | default | 3 | 10 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.14 |
| L1-pq-kex | default | 3 | 10 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.27 |
| L1-pq | default | 3 | 10 | 500 | 15 | 3.00% [1.83, 4.89] | 0 | 3.54 |
| L3-pq | default | 3 | 10 | 500 | 35 | 7.00% [5.08, 9.58] | 0 | 3.93 |

### slow4g (150 ms RTT, 1.6 Mbit/s down, 750 kbit/s up, 1% bursty loss each way)

| Suite | Setting | amp | cwnd | Runs | Stalls | Stall rate | Other failures | Handshake (RTTs) |
|---|---|---|---|---|---|---|---|---|
| L1-classical | default | 3 | 10 | 500 | 0 | 0.00% [0.00, 0.76] | 0 | 1.14 |
| L1-pq-kex | default | 3 | 10 | 500 | 0 | 0.00% [0.00, 0.76] | 1 | 1.27 |
| L1-pq | default | 3 | 10 | 500 | 2 | 0.40% [0.11, 1.45] | 0 | 2.51 |
| L3-pq | default | 3 | 10 | 500 | 2 | 0.40% [0.11, 1.45] | 0 | 2.66 |

### slow4g (150 ms RTT, 1.6 Mbit/s down, 750 kbit/s up, 3% bursty loss each way)

| Suite | Setting | amp | cwnd | Runs | Stalls | Stall rate | Other failures | Handshake (RTTs) |
|---|---|---|---|---|---|---|---|---|
| L1-classical | default | 3 | 10 | 500 | 0 | 0.00% [0.00, 0.76] | 2 | 1.14 |
| L1-pq-kex | default | 3 | 10 | 500 | 0 | 0.00% [0.00, 0.76] | 1 | 1.27 |
| L1-pq | default | 3 | 10 | 500 | 4 | 0.80% [0.31, 2.04] | 2 | 2.51 |
| L3-pq | default | 3 | 10 | 500 | 9 | 1.80% [0.95, 3.39] | 2 | 2.66 |

## Experiment "knobs": transport limits

### wan-50ms (50 ms RTT, no bandwidth limit)

**Handshake, median, in round trips**

| Suite | default | relax-amp | relax-cwnd | relax-payload | relax-irtt | relax-pacing | all-relaxed | only-amp | only-cwnd | only-payload | only-irtt | only-pacing | payload-1200 | irtt-100 |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| L1-classical | 1.02 | 1.02 | 1.02 | 1.02 | 1.02 | 1.02 | 1.02 | 1.02 | 1.02 | 1.02 | 1.02 | 1.02 | 1.02 | 1.02 |
| L1-pq-kex | 1.02 | 1.02 | 1.02 | 1.02 | 1.02 | 1.02 | 1.02 | 1.02 | 1.02 | 1.02 | 1.02 | 1.02 | 1.02 | 1.02 |
| L1-pq | 2.04 | 1.04 | 2.04 | 2.04 | 2.04 | 2.04 | 1.04 | 2.04 | 1.04 | 1.04 | 1.04 | 1.04 | 2.04 | 2.04 |
| L3-pq | 2.05 | 2.05 | 2.05 | 2.05 | 2.05 | 2.05 | 1.05 | 2.05 | 2.05 | 1.05 | 1.05 | 1.05 | 2.05 | 2.05 |
| L5-pq | 3.07 | 2.06 | 2.06 | 3.07 | 3.07 | 3.07 | 1.06 | 2.06 | 2.06 | 1.06 | 1.06 | 1.06 | 3.07 | 3.07 |

**TTFB, median, in round trips**

| Suite | default | relax-amp | relax-cwnd | relax-payload | relax-irtt | relax-pacing | all-relaxed | only-amp | only-cwnd | only-payload | only-irtt | only-pacing | payload-1200 | irtt-100 |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| L1-classical | 2.03 | 2.03 | 2.03 | 2.03 | 2.03 | 2.03 | 2.03 | 2.03 | 2.03 | 2.03 | 2.03 | 2.03 | 2.03 | 2.03 |
| L1-pq-kex | 2.03 | 2.03 | 2.03 | 2.03 | 2.03 | 2.03 | 2.03 | 2.03 | 2.03 | 2.03 | 2.03 | 2.03 | 2.03 | 2.03 |
| L1-pq | 3.05 | 2.05 | 3.05 | 3.05 | 3.05 | 3.05 | 2.05 | 3.05 | 2.05 | 2.05 | 2.05 | 2.05 | 3.05 | 3.05 |
| L3-pq | 3.06 | 3.06 | 3.06 | 3.06 | 3.06 | 3.06 | 2.06 | 3.06 | 3.06 | 2.06 | 2.06 | 2.06 | 3.06 | 3.06 |
| L5-pq | 4.08 | 3.07 | 3.07 | 4.08 | 4.08 | 4.07 | 2.07 | 3.07 | 3.07 | 2.07 | 2.07 | 2.07 | 4.08 | 4.07 |

**Settings, and traffic until the client completed the handshake (medians; PTOs: mean)**

Datagrams and UDP payload bytes each way, counted by the client, padding included (as the anti-amplification limit counts them).

| Setting | Suite | amp | cwnd | payload | irtt ms | pacing | Handshake ms | Client datagrams | Client bytes | Server datagrams | Server bytes | PTOs | Runs |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| default | L1-classical | 3 | 10 | 1350 | 333 | on | 51.0 | 1 | 1200 | 2 | 1311 | 0.00 | 200 |
| default | L1-pq-kex | 3 | 10 | 1350 | 333 | on | 51.2 | 2 | 2400 | 2 | 2400 | 0.00 | 200 |
| default | L1-pq | 3 | 10 | 1350 | 333 | on | 102.1 | 3 | 3600 | 11 | 12716 | 0.00 | 200 |
| default | L3-pq | 3 | 10 | 1350 | 333 | on | 102.6 | 3 | 3600 | 15 | 16947 | 0.00 | 200 |
| default | L5-pq | 3 | 10 | 1350 | 333 | on | 153.4 | 4 | 3671 | 20 | 22990 | 0.00 | 200 |
| relax-amp | L1-classical | 1000 | 10 | 1350 | 333 | on | 51.0 | 1 | 1200 | 2 | 1311 | 0.00 | 200 |
| relax-amp | L1-pq-kex | 1000 | 10 | 1350 | 333 | on | 51.2 | 2 | 2400 | 2 | 2400 | 0.00 | 200 |
| relax-amp | L1-pq | 1000 | 10 | 1350 | 333 | on | 51.9 | 2 | 2400 | 11 | 12716 | 0.00 | 200 |
| relax-amp | L3-pq | 1000 | 10 | 1350 | 333 | on | 102.6 | 3 | 3600 | 15 | 16947 | 0.00 | 200 |
| relax-amp | L5-pq | 1000 | 10 | 1350 | 333 | on | 103.2 | 3 | 3600 | 20 | 22990 | 0.00 | 200 |
| relax-cwnd | L1-classical | 3 | 1000 | 1350 | 333 | on | 51.0 | 1 | 1200 | 2 | 1311 | 0.00 | 200 |
| relax-cwnd | L1-pq-kex | 3 | 1000 | 1350 | 333 | on | 51.2 | 2 | 2400 | 2 | 2400 | 0.00 | 200 |
| relax-cwnd | L1-pq | 3 | 1000 | 1350 | 333 | on | 102.1 | 3 | 3600 | 11 | 12716 | 0.00 | 200 |
| relax-cwnd | L3-pq | 3 | 1000 | 1350 | 333 | on | 102.6 | 3 | 3600 | 15 | 16947 | 0.00 | 200 |
| relax-cwnd | L5-pq | 3 | 1000 | 1350 | 333 | on | 103.2 | 3 | 3600 | 20 | 22990 | 0.00 | 200 |
| relax-payload | L1-classical | 3 | 10 | 1472 | 333 | on | 51.0 | 1 | 1200 | 2 | 1311 | 0.00 | 200 |
| relax-payload | L1-pq-kex | 3 | 10 | 1472 | 333 | on | 51.2 | 2 | 2400 | 2 | 2400 | 0.00 | 200 |
| relax-payload | L1-pq | 3 | 10 | 1472 | 333 | on | 102.1 | 3 | 3600 | 11 | 12716 | 0.00 | 200 |
| relax-payload | L3-pq | 3 | 10 | 1472 | 333 | on | 102.6 | 3 | 3600 | 15 | 16947 | 0.00 | 200 |
| relax-payload | L5-pq | 3 | 10 | 1472 | 333 | on | 153.4 | 4 | 3671 | 20 | 22990 | 0.00 | 200 |
| relax-irtt | L1-classical | 3 | 10 | 1350 | 50 | on | 51.0 | 1 | 1200 | 2 | 1311 | 0.00 | 200 |
| relax-irtt | L1-pq-kex | 3 | 10 | 1350 | 50 | on | 51.2 | 2 | 2400 | 2 | 2400 | 0.00 | 200 |
| relax-irtt | L1-pq | 3 | 10 | 1350 | 50 | on | 102.1 | 3 | 3600 | 11 | 12716 | 0.00 | 200 |
| relax-irtt | L3-pq | 3 | 10 | 1350 | 50 | on | 102.6 | 3 | 3600 | 15 | 16947 | 0.00 | 200 |
| relax-irtt | L5-pq | 3 | 10 | 1350 | 50 | on | 153.3 | 4 | 3671 | 20 | 22990 | 0.00 | 200 |
| relax-pacing | L1-classical | 3 | 10 | 1350 | 333 | off | 51.0 | 1 | 1200 | 2 | 1311 | 0.00 | 200 |
| relax-pacing | L1-pq-kex | 3 | 10 | 1350 | 333 | off | 51.2 | 2 | 2400 | 2 | 2400 | 0.00 | 200 |
| relax-pacing | L1-pq | 3 | 10 | 1350 | 333 | off | 102.1 | 3 | 3600 | 11 | 12716 | 0.00 | 200 |
| relax-pacing | L3-pq | 3 | 10 | 1350 | 333 | off | 102.6 | 3 | 3600 | 15 | 16947 | 0.00 | 200 |
| relax-pacing | L5-pq | 3 | 10 | 1350 | 333 | off | 153.3 | 4 | 3671 | 20 | 22990 | 0.00 | 200 |
| all-relaxed | L1-classical | 1000 | 1000 | 1472 | 50 | off | 51.0 | 1 | 1200 | 2 | 1311 | 0.00 | 200 |
| all-relaxed | L1-pq-kex | 1000 | 1000 | 1472 | 50 | off | 51.2 | 2 | 2400 | 2 | 2400 | 0.00 | 200 |
| all-relaxed | L1-pq | 1000 | 1000 | 1472 | 50 | off | 51.9 | 2 | 2400 | 11 | 12716 | 0.00 | 200 |
| all-relaxed | L3-pq | 1000 | 1000 | 1472 | 50 | off | 52.4 | 2 | 2400 | 15 | 16947 | 0.00 | 200 |
| all-relaxed | L5-pq | 1000 | 1000 | 1472 | 50 | off | 52.9 | 2 | 2400 | 20 | 22990 | 0.00 | 200 |
| only-amp | L1-classical | 3 | 1000 | 1472 | 50 | off | 51.0 | 1 | 1200 | 2 | 1311 | 0.00 | 200 |
| only-amp | L1-pq-kex | 3 | 1000 | 1472 | 50 | off | 51.2 | 2 | 2400 | 2 | 2400 | 0.00 | 200 |
| only-amp | L1-pq | 3 | 1000 | 1472 | 50 | off | 102.1 | 3 | 3600 | 11 | 12716 | 0.00 | 200 |
| only-amp | L3-pq | 3 | 1000 | 1472 | 50 | off | 102.6 | 3 | 3600 | 15 | 16947 | 0.00 | 200 |
| only-amp | L5-pq | 3 | 1000 | 1472 | 50 | off | 103.2 | 3 | 3600 | 20 | 22990 | 0.00 | 200 |
| only-cwnd | L1-classical | 1000 | 10 | 1472 | 50 | off | 51.0 | 1 | 1200 | 2 | 1311 | 0.00 | 200 |
| only-cwnd | L1-pq-kex | 1000 | 10 | 1472 | 50 | off | 51.2 | 2 | 2400 | 2 | 2400 | 0.00 | 200 |
| only-cwnd | L1-pq | 1000 | 10 | 1472 | 50 | off | 51.9 | 2 | 2400 | 11 | 12716 | 0.00 | 200 |
| only-cwnd | L3-pq | 1000 | 10 | 1472 | 50 | off | 102.7 | 3 | 3600 | 15 | 16947 | 0.00 | 200 |
| only-cwnd | L5-pq | 1000 | 10 | 1472 | 50 | off | 103.2 | 3 | 3600 | 20 | 22990 | 0.00 | 200 |
| only-payload | L1-classical | 1000 | 1000 | 1350 | 50 | off | 51.0 | 1 | 1200 | 2 | 1311 | 0.00 | 200 |
| only-payload | L1-pq-kex | 1000 | 1000 | 1350 | 50 | off | 51.2 | 2 | 2400 | 2 | 2400 | 0.00 | 200 |
| only-payload | L1-pq | 1000 | 1000 | 1350 | 50 | off | 51.9 | 2 | 2400 | 11 | 12716 | 0.00 | 200 |
| only-payload | L3-pq | 1000 | 1000 | 1350 | 50 | off | 52.4 | 2 | 2400 | 15 | 16947 | 0.00 | 200 |
| only-payload | L5-pq | 1000 | 1000 | 1350 | 50 | off | 52.9 | 2 | 2400 | 20 | 22990 | 0.00 | 200 |
| only-irtt | L1-classical | 1000 | 1000 | 1472 | 333 | off | 51.0 | 1 | 1200 | 2 | 1311 | 0.00 | 200 |
| only-irtt | L1-pq-kex | 1000 | 1000 | 1472 | 333 | off | 51.2 | 2 | 2400 | 2 | 2400 | 0.00 | 200 |
| only-irtt | L1-pq | 1000 | 1000 | 1472 | 333 | off | 52.0 | 2 | 2400 | 11 | 12716 | 0.00 | 200 |
| only-irtt | L3-pq | 1000 | 1000 | 1472 | 333 | off | 52.4 | 2 | 2400 | 15 | 16947 | 0.00 | 200 |
| only-irtt | L5-pq | 1000 | 1000 | 1472 | 333 | off | 52.9 | 2 | 2400 | 20 | 22990 | 0.00 | 200 |
| only-pacing | L1-classical | 1000 | 1000 | 1472 | 50 | on | 51.0 | 1 | 1200 | 2 | 1311 | 0.00 | 200 |
| only-pacing | L1-pq-kex | 1000 | 1000 | 1472 | 50 | on | 51.2 | 2 | 2400 | 2 | 2400 | 0.00 | 200 |
| only-pacing | L1-pq | 1000 | 1000 | 1472 | 50 | on | 51.9 | 2 | 2400 | 11 | 12716 | 0.00 | 200 |
| only-pacing | L3-pq | 1000 | 1000 | 1472 | 50 | on | 52.4 | 2 | 2400 | 15 | 16947 | 0.00 | 200 |
| only-pacing | L5-pq | 1000 | 1000 | 1472 | 50 | on | 53.0 | 2 | 2400 | 20 | 22990 | 0.00 | 200 |
| payload-1200 | L1-classical | 3 | 10 | 1200 | 333 | on | 51.0 | 1 | 1200 | 2 | 1311 | 0.00 | 200 |
| payload-1200 | L1-pq-kex | 3 | 10 | 1200 | 333 | on | 51.2 | 2 | 2400 | 2 | 2400 | 0.00 | 200 |
| payload-1200 | L1-pq | 3 | 10 | 1200 | 333 | on | 102.1 | 3 | 3600 | 11 | 12716 | 0.00 | 200 |
| payload-1200 | L3-pq | 3 | 10 | 1200 | 333 | on | 102.5 | 3 | 3600 | 15 | 16947 | 0.00 | 200 |
| payload-1200 | L5-pq | 3 | 10 | 1200 | 333 | on | 153.4 | 4 | 3671 | 20 | 22990 | 0.00 | 200 |
| irtt-100 | L1-classical | 3 | 10 | 1350 | 100 | on | 51.0 | 1 | 1200 | 2 | 1311 | 0.00 | 200 |
| irtt-100 | L1-pq-kex | 3 | 10 | 1350 | 100 | on | 51.2 | 2 | 2400 | 2 | 2400 | 0.00 | 200 |
| irtt-100 | L1-pq | 3 | 10 | 1350 | 100 | on | 102.1 | 3 | 3600 | 11 | 12716 | 0.00 | 200 |
| irtt-100 | L3-pq | 3 | 10 | 1350 | 100 | on | 102.6 | 3 | 3600 | 15 | 16947 | 0.00 | 200 |
| irtt-100 | L5-pq | 3 | 10 | 1350 | 100 | on | 153.3 | 4 | 3671 | 20 | 22990 | 0.00 | 200 |

**Extra handshake round trips, and the limits behind them (medians)**

"Extra" compares the suite with L1-classical. "Saved" compares the defaults with relax-X (X relaxed alone); "caused" compares only-X (everything but X relaxed) with all-relaxed.

| Suite | Extra at defaults | anti-amplification limit: saved / caused | initial congestion window: saved / caused | UDP payload size: saved / caused | initial RTT: saved / caused | pacing: saved / caused | Extra, all relaxed |
|---|---|---|---|---|---|---|---|
| L1-classical | 0.00 | 0.00 / 0.00 | 0.00 / 0.00 | 0.00 / 0.00 | -0.00 / 0.00 | -0.00 / -0.00 | 0.00 |
| L1-pq-kex | 0.00 | -0.00 / 0.00 | -0.00 / 0.00 | -0.00 / -0.00 | -0.00 / -0.00 | -0.00 / 0.00 | 0.00 |
| L1-pq | 1.02 | 1.00 / 1.00 | 0.00 / 0.00 | 0.00 / 0.00 | 0.00 / 0.00 | 0.00 / 0.00 | 0.02 |
| L3-pq | 1.03 | 0.00 / 1.00 | 0.00 / 1.01 | 0.00 / -0.00 | 0.00 / -0.00 | 0.00 / -0.00 | 0.03 |
| L5-pq | 2.05 | 1.00 / 1.00 | 1.00 / 1.01 | 0.00 / 0.00 | 0.00 / -0.00 | 0.00 / 0.00 | 0.04 |

## Experiment "loss-irtt": transport limits

### wan-50ms (50 ms RTT, no bandwidth limit, 5% random loss each way)

**Handshake, median, in round trips**

| Suite | default | relax-irtt | relax-pacing | all-relaxed | only-irtt | only-pacing | irtt-100 |
|---|---|---|---|---|---|---|---|
| L1-classical | 1.02 | 1.02 | 1.02 | 1.02 | 1.02 | 1.02 | 1.02 |
| L1-pq-kex | 1.02 | 1.02 | 1.02 | 1.02 | 1.02 | 1.02 | 1.02 |
| L3-pq | 3.05 | 3.05 | 3.06 | 2.05 | 2.05 | 2.05 | 3.05 |

**Handshake, 90th percentile, in round trips**

| Suite | default | relax-irtt | relax-pacing | all-relaxed | only-irtt | only-pacing | irtt-100 |
|---|---|---|---|---|---|---|---|
| L1-classical | 21.02 | 3.55 | 3.55 | 4.02 | 3.55 | 3.55 | 3.55 |
| L1-pq-kex | 4.05 | 5.04 | 5.05 | 5.03 | 5.05 | 5.03 | 4.08 |
| L3-pq | 7.23 | 7.10 | 7.18 | 6.08 | 6.12 | 6.08 | 8.13 |

**Handshake, mean, in round trips**

| Suite | default | relax-irtt | relax-pacing | all-relaxed | only-irtt | only-pacing | irtt-100 |
|---|---|---|---|---|---|---|---|
| L1-classical | 3.69 | 1.57 | 3.28 | 1.64 | 3.30 | 1.58 | 1.85 |
| L1-pq-kex | 2.24 | 1.80 | 2.58 | 1.76 | 1.97 | 1.80 | 1.81 |
| L3-pq | 4.95 | 4.08 | 4.79 | 2.69 | 3.15 | 2.77 | 4.15 |

**TTFB, median, in round trips**

| Suite | default | relax-irtt | relax-pacing | all-relaxed | only-irtt | only-pacing | irtt-100 |
|---|---|---|---|---|---|---|---|
| L1-classical | 2.03 | 2.03 | 2.03 | 2.03 | 2.03 | 2.03 | 2.03 |
| L1-pq-kex | 2.03 | 2.03 | 2.03 | 2.03 | 2.03 | 2.03 | 2.03 |
| L3-pq | 4.07 | 4.07 | 4.07 | 3.06 | 3.06 | 3.06 | 4.08 |

**TTFB, 90th percentile, in round trips**

| Suite | default | relax-irtt | relax-pacing | all-relaxed | only-irtt | only-pacing | irtt-100 |
|---|---|---|---|---|---|---|---|
| L1-classical | 22.03 | 7.04 | 11.46 | 7.04 | 13.79 | 7.04 | 9.18 |
| L1-pq-kex | 6.07 | 6.07 | 9.09 | 6.07 | 7.22 | 7.19 | 8.06 |
| L3-pq | 11.20 | 10.09 | 11.18 | 8.25 | 10.17 | 8.74 | 11.07 |

**TTFB, mean, in round trips**

| Suite | default | relax-irtt | relax-pacing | all-relaxed | only-irtt | only-pacing | irtt-100 |
|---|---|---|---|---|---|---|---|
| L1-classical | 6.20 | 3.22 | 5.49 | 3.30 | 5.08 | 3.66 | 3.62 |
| L1-pq-kex | 4.00 | 3.53 | 4.44 | 3.37 | 3.94 | 3.59 | 3.67 |
| L3-pq | 6.45 | 5.78 | 6.43 | 4.45 | 4.93 | 4.45 | 5.98 |

**Settings, and traffic until the client completed the handshake (medians; PTOs: mean)**

Datagrams and UDP payload bytes each way, counted by the client, padding included (as the anti-amplification limit counts them).

| Setting | Suite | amp | cwnd | payload | irtt ms | pacing | Handshake ms | Client datagrams | Client bytes | Server datagrams | Server bytes | PTOs | Runs |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| default | L1-classical | 3 | 10 | 1350 | 333 | on | 51.0 | 1 | 1200 | 2 | 1311 | 0.12 | 1000 |
| default | L1-pq-kex | 3 | 10 | 1350 | 333 | on | 51.2 | 2 | 2400 | 2 | 2400 | 0.09 | 999 (1 failed) |
| default | L3-pq | 3 | 10 | 1350 | 333 | on | 152.7 | 4 | 3673 | 15 | 16947 | 0.43 | 997 (3 failed) |
| relax-irtt | L1-classical | 3 | 10 | 1350 | 50 | on | 51.0 | 1 | 1200 | 2 | 1311 | 0.09 | 1000 |
| relax-irtt | L1-pq-kex | 3 | 10 | 1350 | 50 | on | 51.2 | 2 | 2400 | 2 | 2400 | 0.15 | 1000 |
| relax-irtt | L3-pq | 3 | 10 | 1350 | 50 | on | 152.7 | 4 | 3673 | 15 | 16947 | 0.45 | 991 (9 failed) |
| relax-pacing | L1-classical | 3 | 10 | 1350 | 333 | off | 51.0 | 1 | 1200 | 2 | 1311 | 0.10 | 999 (1 failed) |
| relax-pacing | L1-pq-kex | 3 | 10 | 1350 | 333 | off | 51.2 | 2 | 2400 | 2 | 2400 | 0.14 | 1000 |
| relax-pacing | L3-pq | 3 | 10 | 1350 | 333 | off | 152.8 | 4 | 3673 | 15 | 16947 | 0.43 | 998 (2 failed) |
| all-relaxed | L1-classical | 1000 | 1000 | 1472 | 50 | off | 51.0 | 1 | 1200 | 2 | 1311 | 0.11 | 1000 |
| all-relaxed | L1-pq-kex | 1000 | 1000 | 1472 | 50 | off | 51.2 | 2 | 2400 | 2 | 2400 | 0.16 | 1000 |
| all-relaxed | L3-pq | 1000 | 1000 | 1472 | 50 | off | 102.4 | 3 | 3600 | 15 | 16947 | 0.22 | 1000 |
| only-irtt | L1-classical | 1000 | 1000 | 1472 | 333 | off | 51.0 | 1 | 1200 | 2 | 1311 | 0.11 | 999 (1 failed) |
| only-irtt | L1-pq-kex | 1000 | 1000 | 1472 | 333 | off | 51.2 | 2 | 2400 | 2 | 2400 | 0.13 | 1000 |
| only-irtt | L3-pq | 1000 | 1000 | 1472 | 333 | off | 102.4 | 3 | 3600 | 15 | 16947 | 0.18 | 1000 |
| only-pacing | L1-classical | 1000 | 1000 | 1472 | 50 | on | 51.0 | 1 | 1200 | 2 | 1311 | 0.10 | 1000 |
| only-pacing | L1-pq-kex | 1000 | 1000 | 1472 | 50 | on | 51.2 | 2 | 2400 | 2 | 2400 | 0.17 | 1000 |
| only-pacing | L3-pq | 1000 | 1000 | 1472 | 50 | on | 102.4 | 3 | 3600 | 15 | 16947 | 0.23 | 1000 |
| irtt-100 | L1-classical | 3 | 10 | 1350 | 100 | on | 51.0 | 1 | 1200 | 2 | 1311 | 0.10 | 1000 |
| irtt-100 | L1-pq-kex | 3 | 10 | 1350 | 100 | on | 51.2 | 2 | 2400 | 2 | 2400 | 0.12 | 1000 |
| irtt-100 | L3-pq | 3 | 10 | 1350 | 100 | on | 152.7 | 4 | 3673 | 15 | 16947 | 0.46 | 998 (2 failed) |

**Extra handshake round trips, and the limits behind them (medians)**

"Extra" compares the suite with L1-classical. "Saved" compares the defaults with relax-X (X relaxed alone); "caused" compares only-X (everything but X relaxed) with all-relaxed.

| Suite | Extra at defaults | initial RTT: saved / caused | pacing: saved / caused | Extra, all relaxed |
|---|---|---|---|---|
| L1-classical | 0.00 | 0.00 / 0.00 | 0.00 / -0.00 | 0.00 |
| L1-pq-kex | 0.00 | 0.00 / -0.00 | -0.00 / 0.00 | 0.00 |
| L3-pq | 2.03 | -0.00 / -0.00 | -0.00 / 0.00 | 1.03 |

## Experiment "loss-irtt": handshakes that never complete

A stall is a run that never completed the handshake and whose client sent at least 20 probes before its deadline. Rates with a 95% Wilson interval; "other" counts the remaining failures; the handshake median is over completed runs, in round trips.

### wan-50ms (50 ms RTT, no bandwidth limit, 5% random loss each way)

| Suite | Setting | amp | cwnd | Runs | Stalls | Stall rate | Other failures | Handshake (RTTs) |
|---|---|---|---|---|---|---|---|---|
| L1-classical | default | 3 | 10 | 1000 | 0 | 0.00% [0.00, 0.38] | 0 | 1.02 |
| L1-classical | relax-irtt | 3 | 10 | 1000 | 0 | 0.00% [0.00, 0.38] | 0 | 1.02 |
| L1-classical | relax-pacing | 3 | 10 | 1000 | 0 | 0.00% [0.00, 0.38] | 1 | 1.02 |
| L1-classical | all-relaxed | 1000 | 1000 | 1000 | 0 | 0.00% [0.00, 0.38] | 0 | 1.02 |
| L1-classical | only-irtt | 1000 | 1000 | 1000 | 0 | 0.00% [0.00, 0.38] | 1 | 1.02 |
| L1-classical | only-pacing | 1000 | 1000 | 1000 | 0 | 0.00% [0.00, 0.38] | 0 | 1.02 |
| L1-classical | irtt-100 | 3 | 10 | 1000 | 0 | 0.00% [0.00, 0.38] | 0 | 1.02 |
| L1-pq-kex | default | 3 | 10 | 1000 | 0 | 0.00% [0.00, 0.38] | 1 | 1.02 |
| L1-pq-kex | relax-irtt | 3 | 10 | 1000 | 0 | 0.00% [0.00, 0.38] | 0 | 1.02 |
| L1-pq-kex | relax-pacing | 3 | 10 | 1000 | 0 | 0.00% [0.00, 0.38] | 0 | 1.02 |
| L1-pq-kex | all-relaxed | 1000 | 1000 | 1000 | 0 | 0.00% [0.00, 0.38] | 0 | 1.02 |
| L1-pq-kex | only-irtt | 1000 | 1000 | 1000 | 0 | 0.00% [0.00, 0.38] | 0 | 1.02 |
| L1-pq-kex | only-pacing | 1000 | 1000 | 1000 | 0 | 0.00% [0.00, 0.38] | 0 | 1.02 |
| L1-pq-kex | irtt-100 | 3 | 10 | 1000 | 0 | 0.00% [0.00, 0.38] | 0 | 1.02 |
| L3-pq | default | 3 | 10 | 1000 | 3 | 0.30% [0.10, 0.88] | 0 | 3.05 |
| L3-pq | relax-irtt | 3 | 10 | 1000 | 9 | 0.90% [0.47, 1.70] | 0 | 3.05 |
| L3-pq | relax-pacing | 3 | 10 | 1000 | 2 | 0.20% [0.05, 0.73] | 0 | 3.06 |
| L3-pq | all-relaxed | 1000 | 1000 | 1000 | 0 | 0.00% [0.00, 0.38] | 0 | 2.05 |
| L3-pq | only-irtt | 1000 | 1000 | 1000 | 0 | 0.00% [0.00, 0.38] | 0 | 2.05 |
| L3-pq | only-pacing | 1000 | 1000 | 1000 | 0 | 0.00% [0.00, 0.38] | 0 | 2.05 |
| L3-pq | irtt-100 | 3 | 10 | 1000 | 2 | 0.20% [0.05, 0.73] | 0 | 3.05 |

## Experiment "stall": handshakes that never complete

A stall is a run that never completed the handshake and whose client sent at least 20 probes before its deadline. Rates with a 95% Wilson interval; "other" counts the remaining failures; the handshake median is over completed runs, in round trips.

### wan-50ms (50 ms RTT, no bandwidth limit, 5% random loss each way)

| Suite | Setting | amp | cwnd | Runs | Stalls | Stall rate | Other failures | Handshake (RTTs) |
|---|---|---|---|---|---|---|---|---|
| L1-pq | default | 3 | 10 | 2000 | 4 | 0.20% [0.08, 0.51] | 0 | 2.07 |
| L1-pq | relax-amp | 1000 | 10 | 2000 | 37 | 1.85% [1.35, 2.54] | 7 | 1.06 |
| L1-pq | relax-cwnd | 3 | 1000 | 2000 | 0 | 0.00% [0.00, 0.19] | 0 | 2.08 |
| L1-pq | relax-amp-cwnd | 1000 | 1000 | 2000 | 0 | 0.00% [0.00, 0.19] | 0 | 1.05 |
| L3-pq | default | 3 | 10 | 2000 | 10 | 0.50% [0.27, 0.92] | 0 | 3.05 |
| L3-pq | relax-amp | 1000 | 10 | 2000 | 14 | 0.70% [0.42, 1.17] | 1 | 2.06 |
| L3-pq | relax-cwnd | 3 | 1000 | 2000 | 0 | 0.00% [0.00, 0.19] | 0 | 3.05 |
| L3-pq | relax-amp-cwnd | 1000 | 1000 | 2000 | 0 | 0.00% [0.00, 0.19] | 0 | 2.05 |
| L5-pq | default | 3 | 10 | 2000 | 5 | 0.25% [0.11, 0.58] | 0 | 3.08 |
| L5-pq | relax-amp | 1000 | 10 | 2000 | 1 | 0.05% [0.01, 0.28] | 4 | 3.07 |
| L5-pq | relax-cwnd | 3 | 1000 | 2000 | 0 | 0.00% [0.00, 0.19] | 0 | 3.07 |
| L5-pq | relax-amp-cwnd | 1000 | 1000 | 2000 | 0 | 0.00% [0.00, 0.19] | 0 | 2.06 |

### wan-50ms (50 ms RTT, no bandwidth limit, 10% random loss each way)

| Suite | Setting | amp | cwnd | Runs | Stalls | Stall rate | Other failures | Handshake (RTTs) |
|---|---|---|---|---|---|---|---|---|
| L1-pq | default | 3 | 10 | 2000 | 22 | 1.10% [0.73, 1.66] | 2 | 5.06 |
| L1-pq | relax-amp | 1000 | 10 | 2000 | 55 | 2.75% [2.12, 3.56] | 17 | 3.05 |
| L1-pq | relax-cwnd | 3 | 1000 | 2000 | 0 | 0.00% [0.00, 0.19] | 1 | 5.07 |
| L1-pq | relax-amp-cwnd | 1000 | 1000 | 2000 | 0 | 0.00% [0.00, 0.19] | 3 | 3.56 |
| L3-pq | default | 3 | 10 | 2000 | 26 | 1.30% [0.89, 1.90] | 0 | 5.07 |
| L3-pq | relax-amp | 1000 | 10 | 2000 | 28 | 1.40% [0.97, 2.02] | 12 | 4.21 |
| L3-pq | relax-cwnd | 3 | 1000 | 2000 | 0 | 0.00% [0.00, 0.19] | 0 | 4.92 |
| L3-pq | relax-amp-cwnd | 1000 | 1000 | 2000 | 0 | 0.00% [0.00, 0.19] | 3 | 3.60 |
| L5-pq | default | 3 | 10 | 2000 | 19 | 0.95% [0.61, 1.48] | 0 | 5.15 |
| L5-pq | relax-amp | 1000 | 10 | 2000 | 9 | 0.45% [0.24, 0.85] | 3 | 5.09 |
| L5-pq | relax-cwnd | 3 | 1000 | 2000 | 0 | 0.00% [0.00, 0.19] | 0 | 5.09 |
| L5-pq | relax-amp-cwnd | 1000 | 1000 | 2000 | 0 | 0.00% [0.00, 0.19] | 0 | 4.22 |
