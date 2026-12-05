# Draft (not filed): server exceeds the 3x anti-amplification limit with padded Initial datagrams

**quiche**: master 499e8a2882 (2026-11-27); found on ac43c0d2 (0.30.1).

## Summary

Before the client's address is validated, `send_on_path()` caps a datagram
at `max_send_bytes` (quiche/src/lib.rs:4074), but only the bytes of the
packets written are subtracted from it (lib.rs:5633, in
`send_single_for_type()`). The padding that `send_on_path()` adds afterwards
to every datagram carrying an Initial packet (lib.rs:4126-4134, up to 1200
bytes) is not. So each padded Initial datagram leaves budget that was in
fact spent, and later datagrams spend it again.

RFC 9000, section 8: "Prior to validating the client address, servers MUST
NOT send more than three times as many bytes as the number of bytes they
have received." The padding is sent, so it counts.

## Measurement

Server with quiche's defaults (factor 3); a client that sends its
ClientHello and then never answers (as a victim of a spoofed source address
would), 11 s; 5 runs each, identical:

| ClientHello | client bytes | server bytes | factor |
|---|---|---|---|
| X25519, Ed25519 chain (one datagram) | 1,200 | 4,631 | 3.86x |
| X25519MLKEM768, ML-DSA-44 chain (two datagrams) | 2,400 | 7,200 | 3.00x |
| same, client padded to 6 datagrams | 7,200 | 22,726 | 3.16x |

The classical server sends, at 0.6 ms, 1,200 + 881 bytes; at 1 s a padded
Initial probe (1,200 bytes on the wire, its packet charged); at 2 s 1,200 +
150. When the first flight alone spends the whole budget at once, the
factor stays at 3.00x, as with the two-datagram ClientHello.

## The same in ordinary handshakes

A ClientHello of two datagrams (any ML-KEM key share) whose datagrams arrive
apart: the server acknowledges the first in an Initial packet, pads that
datagram to 1,200 bytes and charges its 72-byte packet. Reproduced in
process, with no network: a quiche client's two ClientHello datagrams fed
to a quiche server (ML-DSA-44 chain, defaults), draining `send()` after
each:

| delivery | server sends | factor |
|---|---|---|
| both datagrams, then `send()` | 7,200 B (6 datagrams) | 3.00x |
| datagram 1, `send()`, datagram 2, `send()` | 1,200 + 7,128 = 8,328 B | 3.47x |

On emulated paths (netem), every handshake with a two-datagram ClientHello
received one 1,200-byte datagram more where the uplink spaces the
ClientHello's datagrams (12 Mbit/s and slower) than at 100 Mbit/s, and
classical one-datagram ClientHellos none. Because the padding is free, a
flight up to 1,128 bytes over the budget still leaves in the first round
trip: an MTC-sized ML-DSA-44 handshake (6.7 KB against a budget of 7,200)
completed in one round trip on both paths, and ML-DSA-65 behind a
7-datagram first flight (24.6 KB + 1,200 against 25,200) too.

## Fix

Charge the padding: subtract `pad_len` from the path's `max_send_bytes` in
`send_on_path()` when it pads (and make sure the cap at the start already
leaves room for it, which it does since `left` is capped before packets are
written). Or pad by adding a PADDING frame to the last packet, which
`send_single_for_type()` already charges.
