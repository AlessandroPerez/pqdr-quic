# Draft: Amplification and the first-flight strategies (README section)

<!-- Data: results/amplification.csv (2026-12-04, kernel 7.3.6, quiche
ac43c0d2 unmodified). 5 runs per cell; every cell's 5 runs were identical
to the byte. -->

## Threat

An attacker who spoofs a victim's source address sends ClientHellos to a
QUIC server; everything the server sends goes to the victim. RFC 9000
(section 8) caps this before the address is validated: the server "MUST NOT
send more than three times as many bytes as the number of bytes" it has
received. The factor that matters is the reflection factor, bytes received
by the victim over bytes the attacker sent: it multiplies the attacker's
bandwidth. Every first-flight strategy in this benchmark changes either the
factor the server allows or the bytes the client sends, so each must be
checked against it.

## Measurement

`amplification`: the client sends its first flight (with whatever padding
the strategy adds) and then stays silent for 11 s, counting what arrives,
as a victim would. The server keeps sending probes until its budget or its
idle timeout runs out. Path without delay (`lan`), WebPKI chains.

| Strategy | L1-classical | L1-pq | L3-pq | L5-pq |
|---|---|---|---|---|
| strict (factor 3, window 10) | 3.86x | 3.00x | 3.00x | 3.00x |
| padded-3 (pad to the table, factor 3) | 3.86x | 3.16x | 3.00x | 3.09x |
| copies-3 (pad with ClientHello copies) | 3.96x | 3.16x | 3.00x | 3.09x |
| keyshares-3 (extra key shares, copies) | 2.64x | 3.16x | 3.00x | 3.09x |
| padded (factor 6) | 7.93x | 6.31x | 6.23x | 6.18x |
| copies (factor 6) | 3.96x | 5.81x | 6.23x | 6.18x |
| token (no limit: NEW_TOKEN emulated) | 7.93x | 9.02x | 9.02x | 8.65x |
| lax (factor 20, window 30) | 7.93x | 11.62x | 14.16x | 17.46x |
| retry (stateless Retry) | 0.07x | 0.07x | 0.07x | 0.07x |

In bytes, for L5-pq: strict 2,400 in, 7,200 out; padded-3 12,000 in,
37,059 out; lax 2,400 in, 41,909 out; retry 2,400 in, 180 out.

## What it shows

- **Padding keeps the limit.** The strategies that pad the first flight
  at factor 3 (padded-3, copies-3, keyshares-3) reflect 3.0-3.2x: the
  server's budget grows with the padding, and the attacker has to send
  the padding too. RFC 9000 (section 8.1) counts "all of the payload bytes
  received in datagrams that are uniquely attributed to a single
  connection", including datagrams whose packets are all discarded, so
  undecryptable padding datagrams and duplicate ClientHellos count. A
  padded first flight reflects more bytes per attempt (37 KB for L5-pq),
  but not more per byte the attacker sends.
- **Raising the factor raises the reflection one for one.** Factor 6
  reflects about 6x, factor 20 up to 17x (the window, 30 packets, and the
  flight's size cap it below 20). An attacker gains nothing from padding
  under factor 3 that it doesn't pay for; under factor 6 it doubles its
  bandwidth.
- **Address validation removes reflection.** A Retry costs the attacker a
  round trip it cannot complete (0.07x: the 90-byte Retry is all it gets).
  A NEW_TOKEN token is bound to the address it was issued to, so a spoofer
  cannot present one for the victim's address unless it obtained one; the
  "token" row is what a server would send if it accepted a token without
  that check (8.7-9x: the window and probes, not the limit, cap it).
- **quiche exceeds its own limit by up to 0.86x.** The classical rows
  (3.86x strict) and the 3.09-3.16x rows are a quiche accounting bug: the
  server pads datagrams that carry Initial packets to 1,200 bytes after
  charging only the packets against its budget, so padded probes spend
  budget twice. The PQ strict flights spend the whole budget in their first
  burst and stay at exactly 3.00x. (Upstream issue draft:
  `work/drafts/upstream-issue-initial-padding.md`.)

## Server CPU

<!-- Data: results/cpu.csv (2026-12-05, lan, WebPKI chains, client and
server pinned to their own vCPU, 500 runs per suite). -->

A spoofed ClientHello also costs the server the handshake's CPU before it
can tell: a key encapsulation (or key agreement) and a signature.
Measured (`cpu`), median server CPU per handshake:

| Suite | Server CPU | Handshakes per core per second | ClientHello | Attack traffic to keep one core busy |
|---|---|---|---|---|
| L1-classical (X25519, Ed25519) | 346 µs | 2,890 | 1 datagram | 28 Mbit/s |
| L1-pq (X25519MLKEM768, ML-DSA-44) | 850 µs | 1,177 | 2 datagrams | 23 Mbit/s |
| L1-pq-sig (X25519, ML-DSA-44) | 763 µs | 1,311 | 1 datagram | 13 Mbit/s |
| L1-classical-rsa (X25519, RSA-3072) | 3,277 µs | 305 | 1 datagram | 2.9 Mbit/s |
| L5-pq (ML-KEM-1024, ML-DSA-87) | 1,267 µs | 789 | 2 datagrams | 15 Mbit/s |

- **Per handshake, L1-pq costs the server 2.5 times the CPU of
  classical; per byte the attacker sends, 1.2 times.** The hybrid
  ClientHello is twice as large, so the attacker pays for part of the
  difference.
- **A server that accepts a classical key share with its ML-DSA
  certificate** lets the attacker send one-datagram ClientHellos: 2.2
  times cheaper than against classical. A server that requires the
  hybrid group answers a classical-only ClientHello with a
  HelloRetryRequest or an alert, before any signature.
- **ML-DSA's signing time varies** (p90 1.4-1.6 times the median, from
  its rejection sampling); capacity planning should use the tail.
- **Upper bounds.** The VM lacks AVX2 and the other extensions BoringSSL's
  fast paths use, and the benchmark's BoringSSL is built at -O2; an -O3
  build signs with ML-DSA-44 in 262 µs instead of 341.

A Retry costs the server an HMAC (or AEAD) of the token and no
public-key operation, so under attack a server can switch to Retry, at
one round trip for legitimate clients. The padding strategies don't
change the CPU cost: the server signs once it has the ClientHello,
whether or not padding follows.
