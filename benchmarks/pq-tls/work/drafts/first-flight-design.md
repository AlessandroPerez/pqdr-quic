# Draft: How large should the client's first flight be, and with what? (README section)

<!-- B2 (who sizes the first flight) and D1 (what fills it). Measured:
`first-flight`, `first-flight-loss`, `certs`, `hint`, `burst`, `cc`,
`first-flight-parity`. -->

## The condition

`model.py` (validated on every no-loss cell; see "A model of the round
trips") gives the condition for a one-round-trip handshake:

    S <= min(a x C, W)

S is the server's flight (UDP bytes), C the client's first flight, a the
amplification factor (3 in RFC 9000), W the server's initial window. With a
fixed at 3, the client controls C and the server controls W. A server that
wants one round trip sets W >= S (30 packets covers every chain measured
here) and, if it paces, a rate that sends S within the round trip (quiche's
BBRv2 paces from a 333 ms default RTT: +25 ms for L1-pq's flight, +82 ms
for L5-pq's on longhaul, `cc`). The client then needs C >= S / 3:

| Suite (WebPKI chain) | S | ClientHello | First flight for 1 RTT at a = 3 |
|---|---|---|---|
| L1-classical | 2.1 KB | 1 datagram | 1 datagram (no padding) |
| L1-pq (ML-DSA-44) | 18.5 KB | 2 | 6 datagrams |
| L3-pq (ML-DSA-65) | 24.6 KB | 2 | 7 |
| L5-pq (ML-DSA-87) | 33.5 KB | 2 | 10 |
| L1-pq with an MTC (landmark-relative) | 6.7 KB | 2 | 2 (no padding) |
| L5-pq with an MTC | 10.9 KB | 2 | 4 |

(S from the one-round-trip runs, `./model.py requirements`. `first-flight`
confirmed the last column for the WebPKI chains on broadband, lte, slow4g
and longhaul: with a 30-packet window, 6, 7 and 10 datagrams gave one round
trip, within 1 ms of the TTFB at factor 20. `certs` confirmed the MTC
rows under strict: L1 with an MTC took one round trip with no padding,
L5 two.)

The client does not know S. It depends on the server's chain (algorithms,
intermediates, SCTs), on compression, on what the client already has
(suppressed intermediates, trust anchors it can name), and on the server's
transport (datagram size). A table keyed by the signature algorithm the
client offers, as `auto_pad` is, gets it wrong whenever the chain is not the
one it assumed:

- **Too little:** an ML-DSA-44 leaf under ML-DSA-65 and -87 CAs
  (L1-pq-mixed, 22.5 KB, needs 7) gets the ML-DSA-44 entry, 6 datagrams,
  and takes two round trips (`hint`: 403 ms on `longhaul` against 204 ms
  hinted; 146 against 89 ms on lte).
- **Too much:** with an MTC, a suppressed intermediate or a compressed chain
  the client pads for a flight that is not coming (`hint`: 6 datagrams for
  an L1 MTC flight that needs none, 10 for L5's that needs 4, 10 for a
  suppressed L5-pq chain that needs 7). It costs no time, only uplink:
  10.2 against 5.5 KB per connection (L1 MTC), 15.2 against 8.0 KB (L5).

That is the inflexibility of padding by table: it ties every client to an
estimate of every server's chain, per signature algorithm, and the estimate
moves whenever chains change.

## Who knows S: the server

The server knows its flight exactly. It has to tell the client before the
first packet, which leaves:

1. **DNS (HTTPS/SVCB records, RFC 9460).** Browsers already query HTTPS
   records before connecting (for ALPN, ECH, and the h3 upgrade), so a
   parameter costs no round trip. The server operator publishes the
   flight's size (or the first-flight size it needs, which also covers its
   factor). The Trust Anchor IDs draft (draft-ietf-tls-trust-anchor-ids)
   already proposes publishing the server's available trust anchors in the
   same record, so the size could sit next to them, per anchor.

   A forged hint cannot raise the reflection factor: the server still
   applies a = 3 to whatever arrives, so a larger first flight buys a
   proportionally larger, never relatively larger, response. A hint that
   is too large wastes the client's uplink; one too small costs the round
   trip it would have cost anyway. So the client can use the hint without
   authenticating it (DNSSEC, DoH) and lose nothing it has today.

2. **The previous connection.** A client that has talked to the origin
   before can remember the flight's size. But such a client can also
   resume (no certificate in the flight: S is 3.6 KB for every PQ suite,
   one round trip on every path under strict; `resume`) and, if the
   server sent one, present a NEW_TOKEN token (no amplification limit). A
   remembered size helps only when the ticket has expired and the size
   has not changed: a narrow case.

3. **Shrinking S instead.** Every byte the server does not send is one the
   client does not have to send. Measured (`certs`, WebPKI chains,
   longhaul): intermediate suppression 18.6 -> 13.9 KB (L1-pq), 24.8 ->
   18.5 KB (L3-pq) and 33.8 -> 25.3 KB (L5-pq), so 6 -> 4, 7 -> 6 and 10
   -> 8 datagrams; RFC 8879 brotli only 0.7-0.8 KB of any PQ flight
   (ML-DSA keys and signatures don't compress); an MTC 18.6 -> 6.7 KB,
   which fits the 3x budget of a two-datagram ClientHello (7.2 KB) with no
   padding at all: one round trip under strict, 202 ms on longhaul against
   201 ms for classical. Without padding, suppression saves a round trip
   only where it crosses the window's reach (L3-pq and the mixed chain, 3
   -> 2 round trips); L1-pq stays at 2 and L5-pq at 3.

`hint` measured option 1 against the table: `hinted-3` pads to exactly
ceil(S / 3,600) datagrams, S measured from the server itself before the
runs, as the operator would publish it. It gave one round trip for every
chain on lte and longhaul (201-206 ms on longhaul), with the table's
padding or less. Measured on lte, S includes the server's padded
acknowledgement of the first ClientHello datagram (1,200 bytes), so the
hint there asked for one datagram more in 7 of 21 chain variants:
harmless, but an operator measuring S should count the flight's
handshake packets, not every datagram before the client's second
flight.

## What to fill the first flight with

The first flight has to carry C bytes; they don't all have to be padding.
What a client could put there:

| Content | Useful for | Bytes | Here |
|---|---|---|---|
| More key shares | Avoiding a HelloRetryRequest when the server prefers another group | ML-KEM-768 1,184; ML-KEM-1024 1,568; X25519 32 | `keyshares-3` (BoringSSL's `SSL_set1_client_key_shares`) |
| Copies of the ClientHello datagrams | Redundancy: the server needs every ClientHello datagram, and a lost one costs a PTO (1 s by default) | 1,200 per copy | `copies`, `copies-3` |
| Trust anchor IDs (draft-ietf-tls-trust-anchor-ids) | The server picks a chain the client can verify, and can leave out what the client has | a few bytes per anchor | not measured; in this BoringSSL (draft-06: client `SSL_CTX_set1_requested_trust_anchors`, server `SSL_CREDENTIAL_set1_trust_anchor_id`) |
| certificate_authorities (RFC 8446, 4.2.4) with the client's roots | The same, by DER name; the whole list costs about what L5-pq needs | 97 B per name on average; 10.9 KB for the 113 roots of this machine's bundle | not measured; in this BoringSSL (`SSL_set0_CA_names`). Lists every root: a fingerprinting surface |
| cached_info (RFC 7924) | Replace a chain the client has seen by its hash | 32 B per certificate | not in BoringSSL |
| ECH (a ClientHelloOuter around an encrypted inner one) | Privacy; ECH pads anyway | hundreds | not measured |
| PSK identity and binder | Resumption | ~100-300 | `resume` (repeat visits only) |
| A KEM ciphertext to the server's long-term key | Authenticating the server without a signature (KEMTLS-PDK) | ML-KEM-768 1,088 | not here: a protocol change, needs the server's KEM key in advance (DNS again) |

Key shares and copies are what a client can do today without any protocol
change, and both turn padding into something with a use: copies against
loss, key shares against a HelloRetryRequest. Measured (`first-flight-loss`,
PQ suites, padding against as many copies): handshakes with a probe timeout
21% -> 9% at 5% random loss and 34% -> 21% at 10%, mean TTFB 14% and 26%
lower; under 3% bursty loss 7.1% -> 4.4%, and less as the bursts grow
(`burst`: no gain at bursts of 10 packets). But
neither scales: a client that needs 10 datagrams for an L5-pq chain has at
most two or three key shares worth sending. The rest is copies or padding.

Where the bytes go matters for time (`first-flight`, no loss):

- **After the ClientHello, filler is free.** The server answers once it
  has the ClientHello; each later datagram releases 3,600 bytes of its
  flight, which take longer on the downlink than the datagram takes on the
  uplink unless the uplink is under a third of the downlink. On slow4g
  (1.6 Mbit/s down, 750 kbit/s up), L5-pq with 10 datagrams of padding or
  copies had the TTFB of 2 datagrams at factor 20 (516 ms both).
- **Inside the ClientHello, every datagram waits.** Three key shares make
  the ClientHello three datagrams, which the server needs whole: +13-14 ms
  on slow4g for the PQ suites (one datagram more), +26 ms for L1-classical
  (two more), 2 ms or less on the faster paths.

So the useful content that has to be in the ClientHello (key shares,
trust anchor IDs, certificate_authorities, ECH) costs its uplink time, and
the room the amplification budget needs is cheapest filled after it:
copies, which at least protect against loss.

The one standard extension that scales is certificate_authorities with the
client's whole root list: about 11 KB, roughly what L5-pq's 33.5 KB flight
needs at factor 3, and it tells the server which chain to send (a PQ chain
only to clients that trust a PQ root, during the transition). Its costs: it
reveals the client's trust store, and it grows with the store rather than
with the flight. Trust anchor IDs carry the same information in a few
bytes per anchor, which is the point of that draft: so they shrink S
(through chain selection and suppression) rather than fill C.

## Copies or an erasure code

Copies make the room useful against loss, but not as useful as the same
bytes could be. A systematic erasure code over the ClientHello's H
datagrams sends them first and unchanged (the server starts at once), then
parity datagrams instead of copies: from any H of the C datagrams of the
first flight, a server that decodes rebuilds the ClientHello. With a
maximum-distance-separable code (Reed-Solomon type; with 2-4 source
datagrams none can do better, and LDPC or fountain codes need more than H
at this size), it fails only when more than C - H datagrams are lost.
Copies sent in turn fail as soon as every copy of one datagram is lost.

The share of first flights from which the ClientHello cannot be completed
(computed, `analyze_issues.py`'s `unrecoverable`), copies against parity,
same C:

| ClientHello / first flight | 5% random | 10% random | 3% in bursts of 3 |
|---|---|---|---|
| 2 / 3 datagrams | 5.2% vs 0.73% | 10.9% vs 2.8% | 3.0% vs 2.7% |
| 2 / 4 (`copies`, ML-DSA-44 or -87 at factor 6) | 0.50% vs 0.048% | 2.0% vs 0.37% | 1.8% vs 1.8% |
| 2 / 6 (`copies-3`, ML-DSA-44) | 0.025% vs 0.0002% | 0.20% vs 0.0055% | 0.81% vs 0.80% |
| 3 / 6 (`keyshares-3`, ML-DSA-44) | 0.75% vs 0.0086% | 3.0% vs 0.13% | 1.5% vs 1.5% |

- The gain is largest where copies are thin: few datagrams per ClientHello
  datagram (factor 6, a three-datagram ClientHello, an MTC flight).
- Measured (`first-flight-parity`, broadband, 10% loss on the uplink
  only, 500 runs per cell): copies left the ClientHello incomplete in 27
  of 3,000 first flights (computed 32), parity in 1 (computed 3); by
  pair, 1.6% against 0 at 2 / 4 datagrams, 2.6% against 0.2% at 3 / 6.
  An incomplete ClientHello cost 3-10 round trips (the client finds the
  missing datagram lost from the server's acknowledgement of the others
  and resends it), not a probe timeout. The decoder rebuilt datagrams in
  1,036 handshakes, all of which completed. With loss in both directions
  (5%), losses of the server's flight dominate and the two are equal.
- Under bursts both fail together: a burst over back-to-back datagrams
  takes the whole flight, and no code rebuilds from nothing. Measured:
  copies and parity were equal under 3% loss in bursts of 3
  (`first-flight-parity`, ge3). Padding against copies at factor 6
  (`burst`, PQ suites, TTFB over 1 s or failed): 2.6% -> 1.2% at bursts
  of 2 packets, 6.8% -> 4.1% at 6, 7.0% -> 6.6% at 10.
- Neither changes the amplification arithmetic: a lost parity datagram
  costs the budget what a lost copy does.
- A server that does not decode sees padding. So a client should send
  parity only to servers known to decode (the HTTPS record that carries
  the size could also say so), and copies otherwise.

Wire format (emulated in `harness/src/parity.rs`; measured in
`first-flight-parity`): each parity datagram is 1,200 bytes in the form of a
long-header Handshake packet with the connection's IDs. No genuine
Handshake packet can be in a client's first flight (the client has no
Handshake keys yet), so the type marks parity for a decoder, and a server
that does not decode drops it as undecryptable after counting it. After
the Length field come one byte (a marker and H) and the parity of the
ClientHello datagrams' bytes after their Length field; the parity index is
in the first byte's low bits. The rest of a source datagram follows from
its structure and the Initial keys: the shared header, the packet number
(its index), the packet's end (zeros pad the datagram after it) and the
packet number length, which is whichever authenticates; that check also
guards the rebuilt datagram.

## Composite signatures

Composite ML-DSA certificates (ML-DSA plus a classical signature,
draft-ietf-lamps-pq-composite-sigs) can't be measured here: BoringSSL
offers ML-DSA-44/65/87 as TLS signature schemes but no composite ones.
By size, a composite ML-DSA-44 + Ed25519 key adds 32 bytes and a
signature 64 bytes (plus a few bytes of encoding) to ML-DSA-44's 1,312 and
2,420. A WebPKI handshake (2 public keys, 5 signatures, the count used in
LITERATURE.md) would grow by about 400 bytes: within a datagram, so the
round trips of the ML-DSA-44 rows apply, except where a flight sits within
400 bytes of a boundary of the model.
