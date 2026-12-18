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
import json
import select
import socket
import sys
import time

from aioquic import tls
from aioquic.quic import events
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.connection import QuicConnection
from aioquic.quic.packet import QuicFrameType
from aioquic.quic.packet import QuicPacketType
from aioquic.quic.packet_builder import QuicDeliveryState
from aioquic.quic.packet_builder import QuicPacketBuilderStop
from aioquic.quic.rangeset import RangeSet


class FillConnection(QuicConnection):
    """aioquic's connection, with a first flight filled to `fill_to`
    datagrams or to the congestion window, whichever is less."""

    fill = None
    fill_to = 10
    fill_packets = 0
    _fill_done = False

    def _write_handshake(self, builder, epoch, now):
        first = (
            self.fill is not None
            and not self._fill_done
            and self._is_client
            and epoch == tls.Epoch.INITIAL
            and self._cryptos[epoch].send.is_valid()
            and not self._crypto_streams[epoch].sender.buffer_is_empty
        )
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
                    if not self._write_crypto_frame(
                            builder=builder, space=space, stream=stream):
                        break
                    self._close_datagram(builder)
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


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--connect", required=True)
    p.add_argument("--ca", required=True)
    p.add_argument("--server-name", default="localhost")
    p.add_argument("--alpn", default="h3,hq-interop,hq-29")
    p.add_argument("--fill", choices=["padding", "renumbered",
                                      "renumbered+padding"])
    p.add_argument("--fill-to", type=int, default=10)
    p.add_argument("--deadline", type=float, default=8.0)
    p.add_argument("--initial-rtt", type=float,
                   help="initial RTT in seconds [default: aioquic's, 0.1]")
    args = p.parse_args()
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

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.connect(addr)
    sock.setblocking(False)

    start = time.monotonic()
    conn = FillConnection(configuration=config)
    conn.fill = args.fill
    conn.fill_to = args.fill_to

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
    record = False
    while True:
        now = time.monotonic()
        for data, _ in conn.datagrams_to_send(now=now):
            sock.send(data)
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
            conn.close()
            continue
        if done_at is not None and now > done_at + 0.05:
            break
        if now - start > args.deadline:
            out["local_error"] = "deadline"
            break
        timer = conn.get_timer()
        wait = 0.05 if timer is None else max(0.0, timer - now)
        if done_at is not None:
            wait = min(wait, 0.05)
        readable, _, _ = select.select([sock], [], [], min(wait, 0.2))
        now = time.monotonic()
        if readable:
            while True:
                try:
                    data = sock.recv(65535)
                except BlockingIOError:
                    break
                except ConnectionRefusedError:
                    out["local_error"] = "connection refused"
                    break
                if done_at is None:
                    out["hs_recv_datagrams"] += 1
                    out["hs_recv_udp_bytes"] += len(data)
                conn.receive_datagram(data, addr, now=now)
        else:
            timer = conn.get_timer()
            if timer is not None and timer <= now:
                conn.handle_timer(now=now)
        while (event := conn.next_event()) is not None:
            if isinstance(event, events.HandshakeCompleted) and done_at is None:
                done_at = now
                out["established"] = True
                out["handshake_ms"] = round((now - start) * 1000, 3)
                record = True
            elif isinstance(event, events.ConnectionTerminated):
                if done_at is None:
                    out["peer_error"] = (f"{event.error_code}: "
                                         f"{event.reason_phrase}")
                    done_at = now - 1
        if out["local_error"]:
            break

    out.update(stats)
    out.update(fill_packets=conn.fill_packets,
               first_flight_datagrams=first_flight[0] if first_flight else 0,
               first_flight_in_flight=first_flight[1] if first_flight else 0)
    print("TIMING " + json.dumps(out), file=sys.stderr)


if __name__ == "__main__":
    main()
