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
