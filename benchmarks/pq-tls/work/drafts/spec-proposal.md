# Draft proposal (for the author to decide on): text for a specification

Two independent pieces. The first is new protocol (a DNS parameter); the
second clarifies existing QUIC recovery text. Wire and protocol decisions
are the author's; this is a starting point, written in the style of an
Internet-Draft.

---

## Part 1: A first-flight size hint for QUIC in HTTPS/SVCB records

### 1. Introduction

A QUIC server cannot send more than three times the bytes it has received
before it validates the client's address ([RFC9000], Section 8). When the
server's handshake flight is larger than that (as with ML-DSA certificate
chains: 18 to 34 KB, against 7.2 KB for a two-datagram ClientHello), the
handshake takes extra round trips. A client can avoid them by sending more
bytes in its first flight, but it cannot know how many: that depends on
the server's certificate chain and configuration.

This document defines an SvcParam with which a server operator tells
clients how many bytes their first flight needs.

### 2. The "quic-first-flight" SvcParamKey

    SvcParamKey: quic-first-flight
    Value: the number of bytes of UDP payload the client's first flight
           needs for the server to send its whole handshake flight before
           validating the client's address, as a 16-bit unsigned integer
           in network byte order (presentation format: a decimal integer).

The value is computed by the server operator as ceil(S / F), where S is
the size of the server's handshake flight in UDP payload bytes (all the
datagrams the server sends before receiving the client's second flight)
and F is the server's anti-amplification factor (3 unless the server
validates addresses otherwise). The value is in bytes, not datagrams, so
that it does not depend on the client's datagram size; the client rounds
it up to whole datagrams.

(Measured with quiche (`hint`): a value computed this way gave one round
trip for every chain measured, on a 70 ms and a 200 ms path. Counting
every datagram also counts the padded acknowledgement that quiche sends
when the ClientHello's datagrams arrive spaced apart, 1,200 bytes, which
asked for one datagram more in 7 of 21 chains on the 70 ms path. Option,
for the author: define S over the datagrams that carry the handshake
flight's CRYPTO data.)

A service that offers several certificate chains (for example, per trust
anchor) publishes the largest value, or one record per chain alongside the
trust anchor IDs that select it [I-D.ietf-tls-trust-anchor-ids].

### 3. Client behavior

A client that has a value V for the service and does not hold a valid
address validation token for it ([RFC9000], Section 8.1.3) SHOULD send at
least V bytes in the UDP datagrams of its first flight. It SHOULD fill them
first with data useful to the handshake (additional key shares, Encrypted
Client Hello, trust anchor identifiers), then with copies of its Initial
datagrams, which also protect against the loss of one, and only then with
padding.

A client that resumes a session (and so expects no certificate) MAY ignore
the value. (Measured with quiche: a resumed handshake's flight is 3.6 KB
with ML-KEM-768 or ML-KEM-1024, within the budget of a two-datagram
ClientHello.)

(Option, for the author: a second SvcParam, or a flag in this one, by which
the server announces that it decodes parity datagrams: a client then sends,
instead of copies, parity datagrams of a systematic maximum-distance-
separable code over its Initial datagrams, from any H of which the server
rebuilds the H datagrams of the ClientHello. Format and measurements:
first-flight-design.md, "Copies or an erasure code". Measured with an
emulated decoder in front of quiche: at 10% loss on the uplink, the
ClientHello stayed incomplete after the first flight in 1 of 3,000
handshakes with parity against 27 with copies; under bursty loss the two
were equal.)

### 4. Server behavior

A server that publishes the value SHOULD also allow its initial congestion
window to cover the handshake flight (S bytes): otherwise the window, not
the amplification limit, delays the flight.

(Option, for the author: the same for pacing. Measured with quiche's BBRv2
(`cc`): before any RTT sample it paces at 2.885 x the initial window / 333
ms, the default initial RTT, after a 10-packet burst; with a 30-packet
window and no amplification limit, L5-pq's 33.5 KB flight took 82 ms
longer than with Cubic on a 200 ms path, L1-pq's 18.5 KB 25 ms longer.
Text: "A server that paces its sending SHOULD send the handshake flight
within one round trip, and SHOULD NOT derive its pacing rate for the
flight from the default initial RTT alone.")

(Option, for the author: limit that allowance to the handshake flight.
Measured with quiche (`bottleneck`): before the address is validated, the
amplification limit releases the flight as the client's datagrams arrive,
which paces it, and a 30-packet window lost nothing in the handshake even
behind a 12-packet drop-tail buffer at 1.6 Mbit/s. As the window for the
first response, the same 30 packets overflowed that buffer and its
24-packet one, for classical suites too: 35 KB took 0.4-0.7 s longer than
with 10. Text: "The server MAY send its handshake flight up to S bytes
regardless of its congestion window; the window for application data is
not raised by this allowance.")

### 5. Security considerations

The value cannot raise the amplification factor: the server applies its
limit to whatever arrives, so a client that sends more receives
proportionally more, and an attacker spoofing a victim's address gains no
reflection from it. A forged value that is too large makes a client spend
uplink bytes; one too small costs the round trip that the client would have
spent without it. Clients therefore do not need to authenticate the record
for this parameter, though they MAY prefer authenticated DNS.

Datagrams that follow the ClientHello cost the client uplink bytes but,
where the uplink is at least a third as fast as the downlink, no time: the
server starts its flight once it has the ClientHello, and each further
datagram releases more of the flight than the uplink takes to deliver the
next. (Measured with quiche at 1.6 Mbit/s down and 750 kbit/s up: ten
datagrams instead of two moved the time to the first response byte by
under 1 ms.) Data placed in the ClientHello itself, such as additional key
shares, delays the server's answer by its uplink time. On more asymmetric
or metered links, clients MAY cap the padding they add.

---

## Part 2: Probing earlier packet number spaces (clarification of RFC 9002)

### Problem

RFC 9002, Section 6.2.4, has a sender probe "other packet number spaces
with in-flight data", "because the peer might only have receive keys for
one of the two packet number spaces". A server whose Initial packet (part
of its ServerHello) was declared lost has Initial data waiting but nothing
in flight in that space. If its congestion window is full of Handshake
packets that the client cannot decrypt (without the ServerHello it has no
Handshake keys), the Initial data waits for a window that never opens, and
every PTO probes the Handshake space only. Measured with quiche
(1-10% random and bursty loss, 10-packet initial window): 2.5% of
handshakes with an ML-DSA-65 chain stalled, and 2.5-2.6% of those with
ML-DSA-44 and -87 WebPKI chains. Some never completed (ML-DSA-44: 213 of
236); the others completed only after seconds to a minute, when a probe
happened to get through (ML-DSA-87: 202 of 226).

### Proposed text (Section 6.2.4, added)

    When a PTO timer expires and a probe is sent in a packet number space,
    the sender SHOULD also send a probe in every earlier packet number
    space for which it has keys and data waiting to be sent, including
    data declared lost that has not yet been retransmitted. Such data can
    be what the peer needs before it can process the later space's
    packets at all.

(Measured with quiche (`stall-fix`): a server that probes this way never
stalled in 10,800 handshakes at 5% and 10% random loss, against 1.1% of
unmodified ones. ngtcp2's server already behaves this way: each datagram
it sends in the handshake, a probe included, begins with an Initial
packet if Initial CRYPTO data is waiting. Measured with ngtcp2 1.26.0
(`ngtcp2-loss`): none of 3,600 handshakes failed, and one stalled.)

### Proposed text (Appendix A.8), as RFC 9002 erratum 9169

GetLossTimeAndSpace() skips spaces without a loss time. (Measured with
quiche: applied without the probing rule above, it made the stall 5-10
times more frequent, because the time threshold declares the lost
Initial packet lost before a PTO would have probed the Initial space.
Option, for the author: since the erratum is already verified, add to
the Section 6.2.4 text a note that an implementation applying it also
needs the probing rule above.)

    for pn_space in [ Handshake, ApplicationData ]:
      if (loss_time[pn_space] != 0 &&
          (time == 0 || loss_time[pn_space] < time)):
        time = loss_time[pn_space];
        space = pn_space
