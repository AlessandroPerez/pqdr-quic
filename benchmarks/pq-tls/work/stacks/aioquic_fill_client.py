"""A QUIC client that fills its first flight inside its own stack.

pq-client builds the fill beside quiche, outside quiche's congestion control
and loss recovery, and hides the server's acknowledgements of it. Here the
fill is written by a QUIC stack itself: a subclass of aioquic's connection
adds the fill's Initial packets with aioquic's packet builder, so that they
take packet numbers of the connection's own sequence, count toward its bytes
in flight within its initial congestion window (which is what ends the fill:
ten 1,200-byte datagrams), are acknowledged or declared lost by its loss
recovery, and move its congestion window as RFC 9002 has them do. aioquic
itself is not modified.

With --mldsa the client also offers ML-DSA-44, -65 and -87 as signature
algorithms and verifies an ML-DSA CertificateVerify (aioquic 1.9 has no
ML-DSA scheme). The chain and the server's name are then verified by
OpenSSL alone: aioquic reads the name through cryptography's parser, which
rejects the embedded SCTs of the WebPKI-shaped ML-DSA chains.

Fills, after the ClientHello's datagrams, each packet in a datagram of its
own:

  padding              Initial packets of PADDING frames only;
  renumbered           the ClientHello's CRYPTO data again, in new packets,
                       until the flight is full;
  renumbered+padding   one such copy, then PADDING-only packets.

The client stops once its handshake completes, as pq-client --handshake-only
does, and reports on stderr, in a TIMING line, the handshake's time and
datagrams and the state of its congestion control at that moment.

    venv/bin/python aioquic_fill_client.py --connect IP:PORT --ca ROOT
        [--fill KIND] [--fill-to 10] [--alpn h3,hq-interop]
"""

import argparse
import errno
import os
import collections
import json
import select
import socket
import sys
import time

from aioquic import tls
from aioquic.buffer import Buffer
from aioquic.h3.connection import H3Connection
from aioquic.h3.events import DataReceived
from aioquic.h3.events import HeadersReceived
from aioquic.quic import events
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.connection import QuicConnection
from aioquic.quic.packet import QuicFrameType
from aioquic.quic.packet import QuicPacketType
from aioquic.quic.packet_builder import QuicDeliveryState
from aioquic.quic.packet_builder import QuicPacketBuilderStop
from aioquic.quic.rangeset import RangeSet
from cryptography.exceptions import InvalidSignature
from OpenSSL import crypto
from OpenSSL._util import ffi as _ffi
from OpenSSL._util import lib as _lib
from cryptography.hazmat.primitives.asymmetric import mldsa

# TLS 1.3 signature schemes of ML-DSA-44, -65 and -87.
MLDSA = {0x0904: mldsa.MLDSA44PublicKey, 0x0905: mldsa.MLDSA65PublicKey,
         0x0906: mldsa.MLDSA87PublicKey}


def verify_by_openssl(certificate, chain=[], server_name=None, cadata=None,
                      cafile=None, capath=None):
    """tls.verify_certificate, with validity period, chain and host name
    all checked by OpenSSL (X509_verify_cert with the host set)."""
    store = crypto.X509Store()
    store.load_locations(cafile, capath)
    if server_name is not None:
        param = _ffi.gc(_lib.X509_VERIFY_PARAM_new(),
                        _lib.X509_VERIFY_PARAM_free)
        name = server_name.encode()
        if _lib.X509_VERIFY_PARAM_set1_host(param, name, len(name)) != 1 \
                or _lib.X509_STORE_set1_param(store._store, param) != 1:
            raise tls.AlertInternalError("cannot set the host to verify")
    try:
        crypto.X509StoreContext(
            store, crypto.X509.from_cryptography(certificate),
            [crypto.X509.from_cryptography(c) for c in chain],
        ).verify_certificate()
    except crypto.X509StoreContextError as exc:
        raise tls.AlertBadCertificate(str(exc)) from exc


# --fill draft: the client's first flight of draft-seemann-quic-ppdplpmtud-00,
# section 4.1: seven probes of these sizes, largest first, that carry copies
# of the ClientHello's CRYPTO data, then the ClientHello in 1,200-byte
# datagrams; 11,888 bytes with a two-datagram ClientHello.
DRAFT_PROBES = (1472, 1433, 1394, 1355, 1317, 1278, 1239)


class FillConnection(QuicConnection):
    """aioquic's connection, with a first flight filled to `fill_to`
    datagrams or to the congestion window, whichever is less."""

    fill = None
    fill_to = 10
    probe_sizes = DRAFT_PROBES
    fill_packets = 0
    offer_mldsa = False
    _fill_done = False

    def _initialize(self, peer_cid):
        super()._initialize(peer_cid)
        if not self.offer_mldsa:
            return
        ctx = self.tls
        ctx._signature_algorithms = list(MLDSA) + ctx._signature_algorithms
        check = ctx._check_certificate_verify_signature

        def check_mldsa(verify):
            if verify.algorithm not in MLDSA:
                return check(verify)
            key = ctx._peer_certificate.public_key()
            if not isinstance(key, MLDSA[verify.algorithm]):
                raise tls.AlertDecryptError(
                    "CertificateVerify's algorithm does not match the "
                    "certificate's key")
            try:
                key.verify(verify.signature,
                           ctx.key_schedule.certificate_verify_data(
                               tls.SERVER_CONTEXT_STRING))
            except InvalidSignature:
                raise tls.AlertDecryptError

        ctx._check_certificate_verify_signature = check_mldsa

    def _write_handshake(self, builder, epoch, now):
        first = (
            self.fill is not None
            and not self._fill_done
            and self._is_client
            and epoch == tls.Epoch.INITIAL
            and self._cryptos[epoch].send.is_valid()
            and not self._crypto_streams[epoch].sender.buffer_is_empty
        )
        if first and self.fill == "draft":
            self._fill_done = True
            try:
                self._write_draft_probes(builder)
            except QuicPacketBuilderStop:
                pass
            super()._write_handshake(builder, epoch, now)
            return
        super()._write_handshake(builder, epoch, now)
        if first:
            # Once: a client that answers a Retry does not fill again.
            self._fill_done = True
            try:
                self._write_fill(builder)
            except QuicPacketBuilderStop:
                # The congestion window is full.
                pass

    def _datagrams(self, builder):
        return len(builder._datagrams) + (1 if builder._buffer.tell() else 0)

    def _close_datagram(self, builder):
        """End the current packet and its datagram, so that the next packet
        starts a datagram of its own."""
        if builder._packet is not None:
            builder._end_packet()
        builder._flush_current_datagram()

    def _write_draft_probes(self, builder):
        """Probes ahead of the ClientHello, each a datagram of its size:
        an Initial packet with the next range of the ClientHello's CRYPTO
        data (the whole of it again once it has all been copied) and
        PADDING frames."""
        epoch = tls.Epoch.INITIAL
        crypto = self._cryptos[epoch]
        stream = self._crypto_streams[epoch]
        space = self._spaces[epoch]
        length = stream.sender._buffer_stop
        first = builder.packet_number
        normal = builder._buffer_capacity
        builder._buffer = Buffer(capacity=max(self.probe_sizes))
        try:
            for size in self.probe_sizes:
                builder._buffer_capacity = size
                builder.start_packet(QuicPacketType.INITIAL, crypto)
                if stream.sender.buffer_is_empty:
                    stream.sender.on_data_delivery(
                        QuicDeliveryState.LOST, 0, length, False)
                self._write_crypto_frame(
                    builder=builder, space=space, stream=stream)
                room = builder.remaining_flight_space
                if room > 1:
                    buf = builder.start_frame(QuicFrameType.PADDING,
                                              capacity=room)
                    buf.push_bytes(bytes(room - 1))
                self._close_datagram(builder)
        finally:
            builder._buffer_capacity = normal
            # The ClientHello itself follows, whole.
            stream.sender.on_data_delivery(
                QuicDeliveryState.LOST, 0, length, False)
            self.fill_packets = builder.packet_number - first

    def _write_fill(self, builder):
        epoch = tls.Epoch.INITIAL
        crypto = self._cryptos[epoch]
        stream = self._crypto_streams[epoch]
        space = self._spaces[epoch]
        self._close_datagram(builder)
        first = builder.packet_number

        # The ClientHello's CRYPTO data again, under new packet numbers:
        # scheduled as a retransmission is, without a loss.
        copies = {"renumbered": self.fill_to, "renumbered+padding": 1}.get(
            self.fill, 0)
        length = stream.sender._buffer_stop
        try:
            for _ in range(copies):
                stream.sender.on_data_delivery(
                    QuicDeliveryState.LOST, 0, length, False)
                while not stream.sender.buffer_is_empty:
                    if self._datagrams(builder) >= self.fill_to:
                        break
                    builder.start_packet(QuicPacketType.INITIAL, crypto)
                    written = self._write_crypto_frame(
                        builder=builder, space=space, stream=stream)
                    # Without a frame, this cancels the packet, which
                    # would otherwise count as a datagram.
                    self._close_datagram(builder)
                    if not written:
                        break
                if self._datagrams(builder) >= self.fill_to:
                    break
        finally:
            # What a full flight left unsent is not owed: the original
            # packets carry it.
            stream.sender._pending = RangeSet()
            stream.sender.buffer_is_empty = True
            self.fill_packets = builder.packet_number - first

        # Initial packets of PADDING frames only: in flight, not
        # ack-eliciting.
        while (self.fill != "renumbered"
               and self._datagrams(builder) < self.fill_to):
            builder.start_packet(QuicPacketType.INITIAL, crypto)
            room = builder.remaining_flight_space
            if room < 64:
                break
            buf = builder.start_frame(QuicFrameType.PADDING, capacity=room)
            buf.push_bytes(bytes(room - 1))
            self._close_datagram(builder)
        self.fill_packets = builder.packet_number - first


def packet_types(data):
    """The QUIC packets coalesced in a datagram, as letters with their
    sizes: I(nitial), 0(-RTT), H(andshake), R(etry), S(hort header)."""
    out, pos = [], 0
    try:
        while pos < len(data):
            first = data[pos]
            if not first & 0x80:
                out.append(f"S{len(data) - pos}")
                break
            kind = "I0HR"[(first & 0x30) >> 4]
            at = pos + 5
            at += 1 + data[at]
            at += 1 + data[at]
            if kind == "R":
                out.append(f"R{len(data) - pos}")
                break

            def varint(at):
                size = 1 << (data[at] >> 6)
                value = int.from_bytes(data[at:at + size], "big") & (
                    (1 << (8 * size - 2)) - 1)
                return value, at + size
            if kind == "I":
                token, at = varint(at)
                at += token
            length, at = varint(at)
            out.append(f"{kind}{at + length - pos}")
            pos = at + length
    except IndexError:
        out.append("?")
    return "+".join(out)


# --cache: fill only where an earlier visit showed that it pays. Per server
# the client remembers the size of the server's first flight and how many
# round trips its handshakes took: LEARN visits without a fill, then, if
# those took more than one round trip and the flight exceeds three times the
# ClientHello, LEARN visits behind a fill of PADDING to the datagrams the
# flight needs at factor 3 and one to spare. It keeps the fill if the best
# filled visit was at least half a round trip shorter than the best unfilled
# one (loss only adds round trips, so the best visit is the path's), and
# stops otherwise. A Retry validates the address: no fill after one.
LEARN = 2


def cache_decide(entry):
    """(state, datagrams to fill to, or 0 for no fill)."""
    if entry is None or len(entry["unfilled"]) < LEARN:
        return "learn", 0
    if entry.get("retry"):
        return "retry", 0
    need = min(10, -(-entry["flight"] // 3600) + 1)
    if min(entry["unfilled"]) < 1.5 or need <= entry["hello"] + 1:
        return "none", 0
    if len(entry["filled"]) < LEARN:
        return "trial", need
    if min(entry["filled"]) <= min(entry["unfilled"]) - 0.5:
        return "keep", need
    return "stop", 0


def cache_record(entry, filled, out):
    entry = entry or {"unfilled": [], "filled": [], "flight": 0, "hello": 2}
    if out.get("retries"):
        entry["retry"] = True
    if not out.get("established") or not out.get("first_recv_ms"):
        return entry
    rounds = round(out["handshake_ms"] / out["first_recv_ms"], 2)
    if filled:
        entry["filled"] = (entry["filled"] + [rounds])[-8:]
    else:
        entry["unfilled"] = (entry["unfilled"] + [rounds])[-8:]
        entry["flight"] = max(entry["flight"], out["hs_recv_udp_bytes"])
        entry["hello"] = out["first_flight_datagrams"] or entry["hello"]
    return entry


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--connect", required=True)
    p.add_argument("--ca", required=True)
    p.add_argument("--server-name", default="localhost")
    p.add_argument("--alpn", default="h3,hq-interop,hq-29")
    p.add_argument("--fill", choices=["padding", "renumbered",
                                      "renumbered+padding", "draft"])
    p.add_argument("--fill-to", type=int, default=10)
    p.add_argument("--deadline", type=float, default=8.0)
    p.add_argument("--initial-rtt", type=float,
                   help="initial RTT in seconds [default: aioquic's, 0.1]")
    p.add_argument("--mldsa", action="store_true",
                   help="offer and verify ML-DSA signatures")
    p.add_argument("--order", choices=["ch-first", "between", "fill-first",
                                       "fill-only"],
                   default="ch-first",
                   help="send the fill after the ClientHello (as the stack "
                   "writes it), between its datagrams or ahead of it, as "
                   "a path that reorders would deliver it; fill-only drops "
                   "the ClientHello's datagrams of the first flight, as a "
                   "path that loses them would")
    p.add_argument("--delay", type=float, default=0.0,
                   help="hold every datagram this many seconds before it "
                   "is sent and before it is delivered to the stack: a "
                   "delay line at the client, so that round trips can be "
                   "counted on a short path")
    p.add_argument("--token-file", help="a JSON file of NEW_TOKEN tokens "
                   "per server: the client presents the one it holds for "
                   "this server and stores the one it receives")
    p.add_argument("--token-key", help="the server's key in --token-file "
                   "[default: the server name and address]")
    p.add_argument("--request", metavar="PATH",
                   help="after the handshake, GET this path over HTTP/3 "
                   "(sent with the client's Finished) and report the time "
                   "to the response's headers (ttfb_ms) and to its end "
                   "(ttlb_ms), from the start of the connection")
    p.add_argument("--probe-sizes", metavar="LIST",
                   help="with --fill draft: the probes' sizes in bytes, "
                   "comma-separated, in the order sent [default: the "
                   "draft's seven, 1472 to 1239]")
    p.add_argument("--start-at", type=float, metavar="EPOCH",
                   help="wait until this time (seconds since the epoch) "
                   "before connecting, so that several clients start "
                   "together")
    p.add_argument("--linger", type=float, default=0.0,
                   help="seconds to stay connected after the handshake, "
                   "or until a NEW_TOKEN arrives [default: 0]")
    p.add_argument("--cache", help="a JSON file of what earlier visits "
                   "found per server; with it the client decides the fill "
                   "itself (see cache_decide) and --fill is ignored")
    p.add_argument("--cache-key", help="the server's key in --cache "
                   "[default: the server name and address]")
    args = p.parse_args()
    cache, key, state = {}, None, ""
    if args.cache:
        key = args.cache_key or f"{args.server_name} {args.connect}"
        if os.path.exists(args.cache):
            with open(args.cache) as fh:
                cache = json.load(fh)
        state, fill_to = cache_decide(cache.get(key))
        args.fill = "padding" if fill_to else None
        args.fill_to = fill_to or args.fill_to
    host, port = args.connect.rsplit(":", 1)
    addr = (host, int(port))

    config = QuicConfiguration(
        is_client=True,
        alpn_protocols=args.alpn.split(","),
        server_name=args.server_name,
        idle_timeout=10.0,
        congestion_control_algorithm="cubic",
    )
    if args.initial_rtt:
        config.initial_rtt = args.initial_rtt
    config.load_verify_locations(cafile=args.ca)
    tokens, received = {}, []
    token_key = args.token_key or f"{args.server_name} {args.connect}"
    if args.token_file and os.path.exists(args.token_file):
        with open(args.token_file) as fh:
            tokens = json.load(fh)
    if tokens.get(token_key):
        config.token = bytes.fromhex(tokens[token_key])

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.connect(addr)
    sock.setblocking(False)
    if args.fill == "draft":
        # Probes above the path's MTU are to be lost on the path, not
        # refused by the kernel: set DF and ignore the route's cached MTU
        # (IP_MTU_DISCOVER = IP_PMTUDISC_PROBE).
        sock.setsockopt(socket.IPPROTO_IP, 10, 3)

    def send(data):
        try:
            sock.send(data)
        except OSError as exc:
            # EMSGSIZE, from an ICMP "fragmentation needed": a lost probe.
            if exc.errno != errno.EMSGSIZE:
                raise
            out["emsgsize"] = out.get("emsgsize", 0) + 1

    if args.start_at:
        time.sleep(max(0.0, args.start_at - time.time()))
    start = time.monotonic()
    conn = FillConnection(configuration=config,
                          token_handler=received.append)
    conn.fill = args.fill
    if args.probe_sizes:
        conn.probe_sizes = tuple(int(n) for n in args.probe_sizes.split(","))
    conn.fill_to = args.fill_to
    conn.offer_mldsa = args.mldsa
    if args.mldsa:
        tls.verify_certificate = verify_by_openssl

    # Count what the stack's recovery does with the first flight.
    stats = {"lost_packets": 0, "lost_bytes": 0, "pto_count": 0,
             "acked_packets": 0}
    cc = conn._loss._cc
    on_lost, on_acked = cc.on_packets_lost, cc.on_packet_acked
    send_probe = conn._loss._send_probe

    def lost(*, now, packets):
        packets = list(packets)
        stats["lost_packets"] += len(packets)
        stats["lost_bytes"] += sum(p.sent_bytes for p in packets)
        on_lost(now=now, packets=packets)

    def acked(*, now, packet):
        stats["acked_packets"] += 1
        on_acked(now=now, packet=packet)

    def probe():
        stats["pto_count"] += 1
        send_probe()

    cc.on_packets_lost, cc.on_packet_acked = lost, acked
    conn._loss._send_probe = probe

    out = {"established": False, "handshake_ms": None, "local_error": "",
           "peer_error": "", "hs_sent_datagrams": 0, "hs_sent_udp_bytes": 0,
           "hs_recv_datagrams": 0, "hs_recv_udp_bytes": 0}
    conn.connect(addr, now=time.monotonic())
    first_flight = None
    done_at = None
    closed_at = None
    close_by = None
    h3 = None
    record = False
    sent_at = None
    arrivals = []
    types = []
    outq, inq = collections.deque(), collections.deque()

    def deliver(data, now):
        if done_at is None:
            out["hs_recv_datagrams"] += 1
            out["hs_recv_udp_bytes"] += len(data)
            arrivals.append((now - sent_at, len(data)))
            if len(types) < 24:
                types.append(packet_types(data))
        conn.receive_datagram(data, addr, now=now)

    while True:
        now = time.monotonic()
        datagrams = [data for data, _ in conn.datagrams_to_send(now=now)]
        if first_flight is None and args.order != "ch-first" \
                and 0 < conn.fill_packets < len(datagrams):
            # Each fill packet is a datagram of its own, after the
            # ClientHello's.
            hello = datagrams[:len(datagrams) - conn.fill_packets]
            fill = datagrams[len(hello):]
            datagrams = (fill + hello if args.order == "fill-first"
                         else fill if args.order == "fill-only"
                         else hello[:1] + fill + hello[1:])
        for data in datagrams:
            if args.delay:
                outq.append((now + args.delay, data))
            else:
                send(data)
            if sent_at is None:
                sent_at = now
            if done_at is None:
                out["hs_sent_datagrams"] += 1
                out["hs_sent_udp_bytes"] += len(data)
        if first_flight is None:
            first_flight = (out["hs_sent_datagrams"],
                            conn._loss.bytes_in_flight)
        if record:
            # The stack's congestion control as a request would find it:
            # the Finished is sent and the Initial keys are discarded.
            record = False
            out.update(
                cwnd=conn._loss.congestion_window,
                bytes_in_flight=conn._loss.bytes_in_flight,
                ssthresh=cc.ssthresh,
                rtt_ms=round(conn._loss._rtt_smoothed * 1000, 3),
            )
            if h3 is None:
                close_by = now + args.linger
        if close_by is not None and closed_at is None and (
                received or now >= close_by):
            conn.close()
            closed_at = now
            continue
        if closed_at is not None and now > closed_at + 0.05:
            break
        if now - start > args.deadline:
            out["local_error"] = "deadline"
            break
        timer = conn.get_timer()
        wait = 0.05 if timer is None else max(0.0, timer - now)
        if done_at is not None:
            wait = min(wait, 0.05)
        for queue in (outq, inq):
            if queue:
                wait = min(wait, max(0.0, queue[0][0] - now))
        readable, _, _ = select.select([sock], [], [], min(wait, 0.2))
        now = time.monotonic()
        while outq and outq[0][0] <= now:
            send(outq.popleft()[1])
        got = False
        if readable:
            while True:
                try:
                    data = sock.recv(65535)
                except BlockingIOError:
                    break
                except ConnectionRefusedError:
                    out["local_error"] = "connection refused"
                    break
                except OSError as exc:
                    if exc.errno != errno.EMSGSIZE:
                        raise
                    out["emsgsize"] = out.get("emsgsize", 0) + 1
                    continue
                if args.delay:
                    inq.append((now + args.delay, data))
                else:
                    deliver(data, now)
                    got = True
        while inq and inq[0][0] <= now:
            deliver(inq.popleft()[1], now)
            got = True
        if not got:
            timer = conn.get_timer()
            if timer is not None and timer <= now:
                conn.handle_timer(now=now)
        while (event := conn.next_event()) is not None:
            if isinstance(event, events.HandshakeCompleted) and done_at is None:
                done_at = now
                out["established"] = True
                out["handshake_ms"] = round((now - start) * 1000, 3)
                record = True
                if args.request:
                    h3 = H3Connection(conn)
                    h3.send_headers(
                        conn.get_next_available_stream_id(),
                        [(b":method", b"GET"), (b":scheme", b"https"),
                         (b":authority", args.server_name.encode()),
                         (b":path", args.request.encode())],
                        end_stream=True)
                    out.update(ttfb_ms=None, first_body_ms=None,
                               ttlb_ms=None, body_bytes=0)
            elif h3 is not None and not isinstance(
                    event, events.ConnectionTerminated):
                for answer in h3.handle_event(event):
                    at = round((now - start) * 1000, 3)
                    if isinstance(answer, HeadersReceived):
                        if out["ttfb_ms"] is None:
                            out["ttfb_ms"] = at
                    elif isinstance(answer, DataReceived):
                        if answer.data and out["first_body_ms"] is None:
                            out["first_body_ms"] = at
                        out["body_bytes"] += len(answer.data)
                    else:
                        continue
                    if answer.stream_ended and out["ttlb_ms"] is None:
                        out["ttlb_ms"] = at
                        close_by = now
            elif isinstance(event, events.ConnectionTerminated):
                if done_at is None:
                    out["peer_error"] = (f"{event.error_code}: "
                                         f"{event.reason_phrase}")
                    done_at = now - 1
                    closed_at = now - 1
        if out["local_error"]:
            break

    for _, data in outq:
        send(data)
    out.update(stats)
    out.update(order=args.order, delay_ms=round(args.delay * 1000, 3))
    # The server's first round: what arrives within 0.4 of the time to its
    # first datagram (about one round trip) after that datagram.
    if arrivals:
        first = arrivals[0][0]
        wave = [n for t, n in arrivals if t <= 1.4 * first]
        out.update(first_recv_ms=round(first * 1000, 3),
                   wave1_datagrams=len(wave), wave1_bytes=sum(wave),
                   arrival_ms=" ".join(f"{t * 1000:.0f}"
                                       for t, _ in arrivals[:24]),
                   arrival_types=" ".join(types))
    out["retries"] = conn._retry_count
    out.update(fill_packets=conn.fill_packets,
               first_flight_datagrams=first_flight[0] if first_flight else 0,
               first_flight_in_flight=first_flight[1] if first_flight else 0)
    out.update(token_presented=len(config.token),
               token_received=len(received[-1]) if received else 0)
    if args.token_file and received:
        tokens[token_key] = received[-1].hex()
        tmp = args.token_file + ".tmp"
        with open(tmp, "w") as fh:
            json.dump(tokens, fh, indent=1, sort_keys=True)
        os.replace(tmp, args.token_file)
    if args.cache:
        out["policy"] = state
        cache[key] = cache_record(cache.get(key), bool(args.fill), out)
        tmp = args.cache + ".tmp"
        with open(tmp, "w") as fh:
            json.dump(cache, fh, indent=1, sort_keys=True)
        os.replace(tmp, args.cache)
    print("TIMING " + json.dumps(out), file=sys.stderr)


if __name__ == "__main__":
    main()
