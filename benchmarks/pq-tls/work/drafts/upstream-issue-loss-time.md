# Draft (not filed): loss_time_and_space() drops an earlier space's loss time (RFC 9002 erratum 9169)

**quiche**: master 499e8a2882 (2026-11-27); found on ac43c0d2 (0.30.1).

## Summary

`loss_time_and_space()` (quiche/src/recovery/congestion/recovery.rs:437, and
the same code in recovery/gcongestion/recovery.rs:594) follows RFC 9002's
GetLossTimeAndSpace() as published:

```rust
let mut time = self.epochs[Epoch::Initial].loss_time;
for e in [Epoch::Handshake, Epoch::Application] {
    let new_time = self.epochs[e].loss_time;
    if time.is_none() || new_time < time {
        time = new_time;
        epoch = e;
    }
}
```

`Option`'s ordering puts `None` before any `Some`, so a later space with no
loss time replaces an earlier space's pending one. During the handshake,
where only one space at a time usually has a loss time, the time-threshold
loss timer of the Initial and Handshake spaces is never armed: the loss
detection timer falls back to the PTO, and packets that time-threshold loss
detection would declare lost are probed instead (or declared lost only when
a later acknowledgement happens to arrive).

RFC 9002 erratum 9169 (verified 2026-11-13) corrects the pseudocode: skip
the spaces whose loss_time is 0 (unset). "inputs of Initial=5, Handshake=0,
and ApplicationData=10 return 10 instead of 5; inputs of Initial=5,
Handshake=10, and ApplicationData=0 return zero instead of 5."

## Reproduction

A unit test (CUBIC, `cert-big.crt`): the server's first Initial packet is
lost, the client acknowledges the second one at once, so the first is not
yet lost by the time threshold and the Initial space gets a loss time. The
server's next timer is a PTO (Initial loss probe 1, nothing declared lost)
instead of the loss timer (packet declared lost, no probe). With the fix
below, the loss timer fires.

```rust
let flight = test_utils::emit_flight(&mut pipe.client).unwrap();
test_utils::process_flight(&mut pipe.server, flight).unwrap();

let mut flight = test_utils::emit_flight(&mut pipe.server).unwrap();
flight.remove(0); // the first Initial packet is lost
test_utils::process_flight(&mut pipe.client, flight).unwrap();

let flight = test_utils::emit_flight(&mut pipe.client).unwrap();
test_utils::process_flight(&mut pipe.server, flight).unwrap();
assert_eq!(pipe.server.stats().lost, 0);

std::thread::sleep(pipe.server.timeout().unwrap() + Duration::from_millis(1));
pipe.server.on_timeout();
// Today: lost == 0 and loss_probes(Initial) == 1 (a PTO fired).
// Expected: lost == 1 and loss_probes(Initial) == 0.
```

## Fix

```rust
for e in [Epoch::Handshake, Epoch::Application] {
    let new_time = self.epochs[e].loss_time;
    if new_time.is_none() {
        continue;
    }
    if time.is_none() || new_time < time {
        ...
```

in both recoveries. (Tested behind a switch on our branch: the quiche lib
tests pass with it on and off.)

## Impact

Handshake losses are recovered on the PTO (srtt + 4 rttvar, at least 1 ms,
doubling) rather than at 9/8 RTT after a later packet's acknowledgement.

**Do not ship this fix alone.** It makes the handshake stall of the
companion issue (PTOs that probe only the Handshake space while the
ServerHello's lost Initial data waits behind a full congestion window)
5-10 times more frequent. Measured (50 ms RTT, random loss, post-quantum
key shares and ML-DSA certificates, 1,800 handshakes per cell, 20 s
deadline; a stalled handshake sent 20 or more client probes):

| | stalled, 5% loss | stalled, 10% loss | median handshake, 10% loss |
|---|---|---|---|
| unmodified | 0.39% | 1.83% | 211 / 254 / 258 ms |
| this fix only | 4.17% | 9.39% | 159 / 210 / 247 ms |
| PTO fix only | 0 | 0.06% | 209 / 254 / 262 ms |
| both | 0 | 0.06% | 160 / 210 / 253 ms |
| ngtcp2 1.26.0's server, for comparison | 0 | 0.06% | 160 / 211 / 258 ms |

(Medians for ML-DSA-44, -65 and -87 chains.) The likely mechanism: today
the lost Initial packet stays in flight until a PTO, and that PTO probes
the Initial space, resending the ServerHello outside the window. With
the fix, the time threshold declares the packet lost first; it leaves
the flight, and later PTOs probe only the Handshake space. With the PTO
fix as well, the loss timer shortens the median handshake at 10% loss by
one round trip for two of the three chains, and no handshake stalls.
Both fixes together bring quiche's server to what ngtcp2's does under the
same conditions (same client, paths and chains). ngtcp2 already sends
waiting Initial CRYPTO data, lost data included, at the front of every
handshake datagram, probes included.
