# Draft (not filed): server handshake stalls when a lost Initial packet's retransmission waits behind a congestion window full of Handshake packets

**quiche**: master ac43c0d2 (0.30.1), default features, CUBIC (legacy
recovery); boring 5.6.0.

## Summary

A server whose Handshake flight is larger than its congestion window can
stall forever if an Initial packet carrying part of the ServerHello is lost:

1. The client never receives the full ServerHello, so it has no Handshake
   keys. It can't decrypt the server's Handshake packets, so it can't
   acknowledge them.
2. The server never declares those Handshake packets lost, because nothing
   later in the Handshake space is acknowledged. They stay in
   `bytes_in_flight`.
3. The lost Initial CRYPTO data is queued for retransmission. It is
   congestion-controlled: `bypass_cwnd` is set only when the Initial space
   has PTO probes (quiche/src/lib.rs:4196). So it waits for a congestion
   window that never opens.
4. On PTO, `pto_time_and_space` skips spaces with `in_flight_count == 0`
   (quiche/src/recovery/congestion/recovery.rs:473). The Initial space has
   nothing in flight because its packet was declared lost, so every probe
   goes to the Handshake space. Each probe re-sends the start of the
   Handshake CRYPTO stream, which the client still can't decrypt, and adds
   to `bytes_in_flight`.

The client's Initial PINGs are acknowledged by the server, and each
acknowledgement resets the client's PTO backoff (recovery.rs:740). So both
ends keep each other from timing out.

RFC 9002 §6.2.4 recommends probing "other packet number spaces with
in-flight data ... because the peer might only have receive keys for one of
the two packet number spaces". Here the Initial space has data waiting but
none in flight, so the recommendation never applies. RFC 9002 §7.4 also
allows ignoring the loss of Handshake packets the peer had no keys for.

## How often

Large certificate chains make the Handshake flight larger than the initial
window of 10 packets. In our setup (X25519MLKEM768 key exchange, ML-DSA-65
chain of 11,147 bytes, so a ~16 KB server flight; 50 ms RTT; netem 5% random
loss each way; quiche's defaults otherwise):

- 16 of 4,000 connections (0.4%) never completed the handshake within 60 s.
- With an initial congestion window of 1,000 packets (and an amplification
  factor of 1,000), there were 0 stalls in 3,000 connections.

## Trace (server qlog; times in ms)

```
     3.0 SEND initial   pn=1  CRYPTO[1123+55]       (ServerHello tail; lost)
     3.0 SEND handshake pn=2..10 ...                 (cert flight)
  1208.1 RECV initial   ACK7  -> pn 0 and 1 lost; cwnd=9450 bytes_in_flight=9401
  1208.7 SEND initial   pn=11 CRYPTO[0+1123]        (ServerHello head; delivered)
  1260.4 RECV initial   ACK11; bytes_in_flight=9401 (cwnd_available=49 B; the 55 B tail is never sent)
  1260.9 SEND handshake pn=12 CRYPTO[0+1003]        (PTO probe, Handshake space)
  ... for the next 28 s: 0 Initial CRYPTO frames, 179 Handshake probes
      CRYPTO[0+1003], 264 ACK-only Initial packets; bytes_in_flight grows to
      205 KB, cwnd to 161 KB
```

The client's qlog shows no Handshake packet decrypted, and an Initial PING
every ~104 ms, each acknowledged.

## Possible fixes

- When choosing the PTO space, also consider spaces with lost data waiting to
  be retransmitted. Or let a probe carry the earlier space's pending CRYPTO
  data, coalesced in the same datagram.
- Don't let lost Initial CRYPTO data wait behind the congestion window.
- Per RFC 9002 §7.4, stop counting Handshake packets in flight while the peer
  can't have Handshake keys.

## Related observations in the same traces

- The client resets its PTO backoff on acknowledgements in Initial packets.
  RFC 9002 §6.2.1 says a client "does not reset the PTO backoff factor on
  receiving acknowledgments in Initial packets".
- After a partial acknowledgement, a lost CRYPTO range is retransmitted from
  its start, including bytes already acknowledged
  (`SendBuf::retransmit` doesn't skip acknowledged sub-ranges of a buffer).

## Deterministic reproduction and a candidate fix (added 2026-12-04)

Rechecked against master 499e8a2882 (2026-11-27): unchanged
(`bypass_cwnd` lib.rs:4196, `in_flight_count == 0` recovery.rs:473).

A unit test (branch `pq-quic-fixes`, `pto_probes_lost_initial_data`) drives
the stall with `test_utils::Pipe`, CUBIC, a post-quantum key share (so the
ServerHello spans two Initial packets) and `cert-big.crt` four times over
(a flight larger than the 10-packet window), amplification factor 100 so
that only the window limits the server:

1. The server's first flight fills its window; its first datagram (Initial,
   start of the ServerHello) is dropped.
2. Only the client's timers fire: it acknowledges the second Initial and
   probes with Initial packets, which the server acknowledges, until the
   server declares the first Initial lost (packet threshold).
3. Only the server's timers fire: 6 PTOs.

Today: 0 Initial datagrams in those 6 PTOs; the client never gets Handshake
keys.

Note for a fix: the lost CRYPTO frames don't stay "lost frames". At the
next send attempt, `send_single_for_type()` moves them back into the
Initial crypto stream (lib.rs:4229), where they wait as data, blocked by the
window. So checking `has_lost_frames(Initial)` when choosing the PTO space
isn't enough. The candidate fix (behind a Config switch on our branch):
in `Connection::on_timeout()`, after `on_loss_detection_timeout()`, if a
later space got PTO probes and an earlier space has a send key and data
waiting (`crypto_ctx[e].data_available()` or lost frames), give that space
one probe too (`inc_loss_probes`), so its data bypasses the window. With it,
the first PTO sends the ServerHello's start and the handshake completes;
the quiche lib tests pass.

The loss timer issue (RFC 9002 erratum 9169, separate draft) is related: in
the same situation, the time-threshold loss timer of the Initial space is
never armed, so the loss is found only by a later acknowledgement.

Measured with the candidate fix (benchmark experiment `stall-fix`: 50 ms
RTT, 5% and 10% random loss, X25519MLKEM768 or ML-KEM-1024 with ML-DSA-44,
-65 and -87 chains, 10-packet initial window, 20 s deadline, 1,800
handshakes per cell): stalled handshakes (20 or more client probes) went
from 0.39% to 0 at 5% loss and from 1.83% to 0.06% at 10%, and the p99
handshake at 10% loss from 15.5 s to 3.2 s. None of the 10,800 handshakes
with the fix failed the stall's way. Fixing the loss timer without this
fix raised the stall rate to 4.17% and 9.39%.
