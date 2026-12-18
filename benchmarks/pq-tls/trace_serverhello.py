#!/usr/bin/env python3
"""Did the ServerHello reach the client? Decodes the Initial packets of a
packet trace taken at the client (run.py --pcap with PQTLS_SNAPLEN=0, or
tcpdump in the client's namespace) and reports, for every connection, whether
the CRYPTO bytes of the server's Initial packets arrived without a gap.

A handshake whose ServerHello never completes cannot finish: the client holds
no Handshake keys. The stalls under loss at quiche's server (README, "Why
quiche stalls behind a fill") are all of this kind: a lost part of the
ServerHello is retransmitted short of its end, or not at all, and the rest is
never sent.

Needs aioquic (for the Initial keys and header protection): run it with
work/stacks/venv/bin/python.

    work/stacks/venv/bin/python trace_serverhello.py TRACE.pcap [--flow PORT]
        [--length 1178]

--flow prints one connection's packets (by the client's UDP port).
--length is the ServerHello's length in the CRYPTO stream [default: the
largest offset seen in the trace].
"""

import argparse
import collections
import re
import struct

from aioquic.buffer import Buffer
from aioquic.quic.crypto import CryptoPair
from aioquic.quic.packet import QuicPacketType
from aioquic.quic.packet import pull_quic_header


def packets(path):
    """(time, source port, destination port, UDP payload) of a pcap."""
    with open(path, "rb") as f:
        header = f.read(24)
        nanos = struct.unpack("<I", header[:4])[0] == 0xA1B23C4D
        link = struct.unpack("<I", header[20:24])[0]
        while True:
            h = f.read(16)
            if len(h) < 16:
                break
            s, frac, incl, _ = struct.unpack("<IIII", h)
            d = f.read(incl)
            ip = d[14 if link == 1 else 16 if link == 113 else 0:]
            if len(ip) < 28 or ip[0] >> 4 != 4 or ip[9] != 17:
                continue
            ihl = (ip[0] & 15) * 4
            sp, dp, ulen = struct.unpack("!HHH", ip[ihl:ihl + 6])
            yield (s + frac / (1e9 if nanos else 1e6), sp, dp,
                   ip[ihl + 8:ihl + ulen])


def varint(b, at):
    n = 1 << (b[at] >> 6)
    v = b[at] & 0x3F
    for i in range(1, n):
        v = (v << 8) | b[at + i]
    return v, at + n


def frames(payload):
    out, at = [], 0
    while at < len(payload):
        kind = payload[at]
        at += 1
        if kind == 0:
            n = 1
            while at < len(payload) and payload[at] == 0:
                at += 1
                n += 1
            out.append(f"PADDING({n})")
        elif kind == 1:
            out.append("PING")
        elif kind in (2, 3):
            largest, at = varint(payload, at)
            _, at = varint(payload, at)
            count, at = varint(payload, at)
            first, at = varint(payload, at)
            ranges = [(largest - first, largest)]
            for _ in range(count):
                gap, at = varint(payload, at)
                length, at = varint(payload, at)
                high = ranges[-1][0] - gap - 2
                ranges.append((high - length, high))
            if kind == 3:
                for _ in range(3):
                    _, at = varint(payload, at)
            out.append("ACK" + str(ranges))
        elif kind == 6:
            offset, at = varint(payload, at)
            length, at = varint(payload, at)
            at += length
            out.append(f"CRYPTO[{offset},{offset + length})")
        elif kind == 0x1C:
            code, at = varint(payload, at)
            _, at = varint(payload, at)
            length, at = varint(payload, at)
            at += length
            out.append(f"CONNECTION_CLOSE(0x{code:x})")
        else:
            out.append(f"frame 0x{kind:x}")
            break
    return out


def describe(flow):
    """(ms, from the server?, datagram length, text) for a flow's datagrams,
    its Initial packets decrypted."""
    dcid, lines, start = None, [], flow[0][0]
    largest = {True: -1, False: -1}
    for t, from_server, data in flow:
        at, parts = 0, []
        while at < len(data):
            if not data[at] & 0x80:
                parts.append(f"1-RTT({len(data) - at})")
                break
            try:
                buf = Buffer(data=data[at:])
                header = pull_quic_header(buf, host_cid_length=16)
                encrypted = buf.tell()
            except Exception:
                parts.append("not a QUIC header")
                break
            end = at + header.packet_length
            if header.packet_type == QuicPacketType.INITIAL:
                if dcid is None and not from_server:
                    dcid = header.destination_cid
                pair = CryptoPair()
                try:
                    pair.setup_initial(cid=dcid, is_client=from_server,
                                       version=header.version)
                    _, payload, pn = pair.decrypt_packet(
                        data[at:end], encrypted, largest[from_server] + 1)[:3]
                    largest[from_server] = max(largest[from_server], pn)
                    parts.append(f"Initial pn={pn} " +
                                 " ".join(frames(payload)))
                except Exception:
                    parts.append(f"Initial({end - at}), not decrypted")
            else:
                parts.append(f"{header.packet_type.name.title()}({end - at})")
            at = end
            if at < len(data) and not any(data[at:]):
                break
        lines.append((1000 * (t - start), from_server, len(data),
                      "; ".join(parts)))
    return lines


def main():
    p = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    p.add_argument("pcap")
    p.add_argument("--flow", type=int)
    p.add_argument("--length", type=int)
    args = p.parse_args()

    flows = collections.OrderedDict()
    for t, sp, dp, data in packets(args.pcap):
        server, client = (sp, dp) if sp < dp else (dp, sp)
        flows.setdefault((server, client), []).append((t, sp == server, data))

    received = {}
    for key, flow in flows.items():
        lines = describe(flow)
        if args.flow == key[1]:
            for ms, from_server, n, text in lines:
                print(f"{ms:9.1f} {'S->C' if from_server else 'C->S'} "
                      f"{n:5} | {text}")
        ranges = []
        for ms, from_server, n, text in lines:
            if from_server:
                for m in re.finditer(r"Initial pn=\d+ ([^;]*)", text):
                    for c in re.finditer(r"CRYPTO\[(\d+),(\d+)\)",
                                         m.group(1)):
                        ranges.append([int(c.group(1)), int(c.group(2))])
        union = []
        for a, b in sorted(ranges):
            if union and a <= union[-1][1]:
                union[-1][1] = max(union[-1][1], b)
            else:
                union.append([a, b])
        first = sum(1 for ms, from_server, n, text in lines
                    if not from_server and ms < 20)
        received[key] = (union, first)
    if args.flow:
        return

    length = args.length or max(
        (u[-1][1] for u, _ in received.values() if u), default=0)
    counts = collections.Counter()
    for (server, client), (union, first) in received.items():
        if union == [[0, length]]:
            kind = "complete"
        elif not union:
            kind = "none of it arrived"
        elif len(union) == 2 and union[0][0] == 0 and union[1][1] == length:
            gap = union[1][0] - union[0][1]
            kind = ("a gap of 1-6 bytes" if gap <= 6 else
                    "a gap of over 6 bytes")
        elif union[0][0] == 0:
            kind = "its end never arrived"
        else:
            kind = "its start never arrived"
        counts[(server, first, kind)] += 1
        if kind != "complete":
            print(f"server port {server}, client port {client}, first "
                  f"flight of {first} datagrams: {kind} {union}")
    print(f"ServerHello of {length} bytes; connections by server port, "
          "datagrams of the first flight, and what arrived of it:")
    for key in sorted(counts):
        print(f"  {key[0]:5} {key[1]:2} {key[2]:24} {counts[key]}")


if __name__ == "__main__":
    main()
