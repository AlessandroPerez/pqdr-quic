// Copyright (C) 2019, Cloudflare, Inc.
// All rights reserved.
//
// Redistribution and use in source and binary forms, with or without
// modification, are permitted provided that the following conditions are
// met:
//
//     * Redistributions of source code must retain the above copyright notice,
//       this list of conditions and the following disclaimer.
//
//     * Redistributions in binary form must reproduce the above copyright
//       notice, this list of conditions and the following disclaimer in the
//       documentation and/or other materials provided with the distribution.
//
// THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS
// IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO,
// THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR
// PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR
// CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL,
// EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO,
// PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR
// PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF
// LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING
// NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
// SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

//! HTTP/3 client for the benchmark, adapted from quiche's
//! `examples/http3-client.rs`. It makes one GET request over a new
//! connection (full handshake, certificate chain verified against `--ca`)
//! and prints its timings on stderr, as one line of JSON after "TIMING ".
//!
//! Changes from the example: TLS settings from the command line (through
//! `Config::with_boring_ssl_ctx_builder`), the transport settings of the
//! benchmark, packets sent at the times quiche's pacer gives them
//! (`--pacing`), and the whole first flight is sent before waiting for the
//! server (the example sends one datagram and waits, which delays a
//! ClientHello that needs two by a round trip). With `--pad`, the first
//! flight is padded with datagrams the server counts toward its
//! anti-amplification allowance: undecryptable ones it discards, or copies
//! of the first flight's own datagrams (`--pad-with copies`).
//!
//! Other options: `--compress` offers RFC 8879 certificate compression;
//! `--session-in`/`--session-out` resume a session saved by an earlier run,
//! and `--early-data on` sends the request in 0-RTT; `--mute MS` sends the
//! first flight and then nothing, and counts what the server sends back
//! within MS milliseconds (what a spoofed address would receive).

use std::net;
use std::sync::Arc;
use std::sync::Mutex;
use std::time::Instant;

use boring::ssl::SslInfoCallbackMode;
use foreign_types::ForeignTypeRef;
use pq_tls_harness::*;
use quiche::h3::NameValue;

const USAGE: &str = "Usage: pq-client [options] URL

  --connect ADDR       Server address, if not the URL's host
  --ca FILE            Root certificate to verify the server's chain with
  --groups LIST        Key exchange groups to offer, e.g. X25519MLKEM768
  --sigalgs LIST       Signature algorithms to accept, e.g. mldsa65
  --idle-timeout MS    Idle timeout [default: 10000]
  --deadline MS        Give up after this long, and report how far it got
  --compress ALG       Offer certificate compression: none, brotli, zlib
                       [default: none]
  --session-in FILE    Resume the TLS session saved in FILE
  --session-out FILE   Save the TLS session to FILE after the response
  --early-data on|off  Send the request in 0-RTT when resuming [default: off]
  --mute MS            Send the first flight, then nothing: count what the
                       server sends within MS milliseconds, and exit
  --alpn LIST          Application protocols to offer, comma-separated
                       [default: h3]
  --handshake-only on|off
                       Close the connection once the handshake completes,
                       without a request: for servers that speak another
                       application protocol [default: off]
  --fill-type handshake|0rtt
                       Long-header type of the padding and parity datagrams
                       (not copies) [default: handshake]
  --key-shares LIST    Send key shares for exactly these groups, e.g.
                       X25519MLKEM768:MLKEM1024:X25519 (each must also be in
                       --groups) [default: BoringSSL's choice]";

/// UDP datagrams sent and received, with their payload sizes. Unlike
/// quiche's byte counts, these include the padding of Initial datagrams: the
/// anti-amplification limit counts whole datagrams.
#[derive(Clone, Copy, Default)]
struct UdpCounts {
    sent_datagrams: usize,
    sent_bytes: usize,
    recv_datagrams: usize,
    recv_bytes: usize,
}

/// Counts when the handshake completed.
#[derive(Clone, Copy, Default)]
struct HandshakeCounts {
    sent_packets: usize,
    recv_packets: usize,
    pto_count: usize,
    udp: UdpCounts,
}

/// The server's packet counts when it sent the response headers (from its
/// x-pq-server-stats header).
#[derive(Clone, Copy, Default)]
struct ServerStats {
    sent: Option<usize>,
    lost: Option<usize>,
    retrans: Option<usize>,
    lost_bytes: Option<usize>,
    hs_cpu_us: Option<usize>,
    cpu_us: Option<usize>,
    rebuilt: Option<usize>,
    rtt_us: Option<usize>,
    min_rtt_us: Option<usize>,
}

fn parse_server_stats(value: &[u8]) -> ServerStats {
    let mut stats = ServerStats::default();
    for field in String::from_utf8_lossy(value).split_whitespace() {
        let Some((k, v)) = field.split_once('=') else {
            continue;
        };
        let v = v.parse().ok();
        match k {
            "sent" => stats.sent = v,
            "lost" => stats.lost = v,
            "retrans" => stats.retrans = v,
            "lost_bytes" => stats.lost_bytes = v,
            "hs_cpu_us" => stats.hs_cpu_us = v,
            "cpu_us" => stats.cpu_us = v,
            "rebuilt" => stats.rebuilt = v,
            "rtt_us" => stats.rtt_us = v,
            "min_rtt_us" => stats.min_rtt_us = v,
            _ => (),
        }
    }
    stats
}

/// What the TLS handshake negotiated, recorded when it completes.
#[derive(Default)]
struct Negotiated {
    group: Option<String>,
    sigalg: Option<String>,
}

#[derive(Default)]
struct Times {
    established: Option<Instant>,
    first_headers: Option<Instant>,
    first_body: Option<Instant>,
    finished: Option<Instant>,
    /// CPU time (ns) when the connection is created, and when the
    /// handshake completes.
    cpu_start: u64,
    cpu_established: Option<u64>,
}

fn main() {
    let args = Args::parse(&format!("{USAGE}\n{KNOB_USAGE}"));
    let knobs = Knobs::from_args(&args);

    let url = match args.positional.first() {
        Some(url) => url::Url::parse(url).expect("invalid URL"),

        None => {
            eprintln!("{USAGE}");
            std::process::exit(2);
        },
    };

    let peer_addr: net::SocketAddr = match args.get("connect") {
        Some(addr) => addr.parse().expect("invalid --connect address"),
        None => url.socket_addrs(|| None).unwrap()[0],
    };

    let mut buf = [0; 65535];
    let mut out = vec![0; knobs.payload];

    let mut poll = mio::Poll::new().unwrap();
    let mut events = mio::Events::with_capacity(1024);

    let bind_addr = match peer_addr {
        net::SocketAddr::V4(_) => "0.0.0.0:0",
        net::SocketAddr::V6(_) => "[::]:0",
    };

    let mut socket =
        mio::net::UdpSocket::bind(bind_addr.parse().unwrap()).unwrap();
    poll.registry()
        .register(&mut socket, mio::Token(0), mio::Interest::READABLE)
        .unwrap();

    let negotiated = Arc::new(Mutex::new(Negotiated::default()));

    let mut tls = tls_context(args.required("groups"), args.required("sigalgs"));
    tls.set_ca_file(args.required("ca"))
        .expect("cannot load root certificate");
    cert_compression(&mut tls, args.get("compress").unwrap_or("none"));

    let key_shares: Vec<u16> = args
        .get("key-shares")
        .map(|list| list.split(':').map(group_id).collect())
        .unwrap_or_default();

    let recorded = Arc::clone(&negotiated);
    tls.set_info_callback(move |ssl, mode, _| {
        // quiche creates the SSL object itself, so the key shares are set
        // when its handshake starts, before the ClientHello is written.
        if mode == SslInfoCallbackMode::HANDSHAKE_START && !key_shares.is_empty()
        {
            // SAFETY: `ssl` is a live SSL object for the duration of the
            // callback, and BoringSSL copies the list.
            let ok = unsafe {
                boring_sys::SSL_set1_client_key_shares(
                    ssl.as_ptr(),
                    key_shares.as_ptr(),
                    key_shares.len(),
                )
            };
            assert_eq!(ok, 1, "SSL_set1_client_key_shares failed");
        }

        if mode == SslInfoCallbackMode::HANDSHAKE_DONE {
            let mut n = recorded.lock().unwrap();
            n.group = ssl.curve_name().map(str::to_string);
            n.sigalg = ssl
                .peer_signature_algorithm()
                .and_then(|s| s.name())
                .map(str::to_string);
        }
    });

    let mut config = quiche::Config::with_boring_ssl_ctx_builder(
        quiche::PROTOCOL_VERSION,
        tls,
    )
    .unwrap();

    // Verify the server's certificate chain, and its name.
    config.verify_peer(true);

    // Other servers' examples speak other protocols (`--alpn`); a muted
    // client never reaches the application.
    let alpn: Vec<&[u8]> = match args.get("alpn") {
        Some(list) => list.split(',').map(str::as_bytes).collect(),
        None => quiche::h3::APPLICATION_PROTOCOL.to_vec(),
    };
    config.set_application_protos(&alpn).unwrap();

    config.set_max_idle_timeout(args.number("idle-timeout", 10_000));
    // Flow control windows large enough not to limit the transfer.
    config.set_initial_max_data(100_000_000);
    config.set_initial_max_stream_data_bidi_local(100_000_000);
    config.set_initial_max_stream_data_bidi_remote(100_000_000);
    config.set_initial_max_stream_data_uni(100_000_000);
    config.set_initial_max_streams_bidi(100);
    config.set_initial_max_streams_uni(100);
    config.set_disable_active_migration(true);
    knobs.apply(&mut config);

    let early_data = match args.get("early-data").unwrap_or("off") {
        "on" => true,
        "off" => false,
        v => {
            eprintln!("--early-data: expected on or off, not {v}");
            std::process::exit(2);
        },
    };
    if early_data {
        config.enable_early_data();
    }

    let h3_config = quiche::h3::Config::new().unwrap();

    let local_addr = socket.local_addr().unwrap();
    let scid = random_cid();

    let mut udp = UdpCounts::default();
    let mut times = Times::default();
    let mut handshake = HandshakeCounts::default();
    let mut body_bytes = 0;
    let mut server_stats = ServerStats::default();

    // Timing starts before the connection is created: that is when the
    // client generates its key share and its first flight.
    times.cpu_start = cpu_ns();
    let start = Instant::now();
    let deadline = args.get("deadline").map(|_| {
        start + std::time::Duration::from_millis(args.number("deadline", 0))
    });
    let mut deadline_exceeded = false;

    let mut conn =
        quiche::connect(url.domain(), &scid, local_addr, peer_addr, &mut config)
            .unwrap();

    if let Some(path) = args.get("session-in") {
        let session = std::fs::read(path).expect("cannot read session");
        conn.set_session(&session).expect("cannot resume session");
    }

    let mut http3_conn: Option<quiche::h3::Connection> = None;
    let mut req_sent = false;
    let mut zero_rtt = false;

    // A packet waiting for its pacing time.
    let mut paced: Option<Paced> = None;

    // The datagrams of the first flight, which `--pad-with copies` repeats.
    let mut first_flight = Vec::new();

    // Send the whole first flight before waiting for the server (as far as
    // pacing allows).
    flush(
        &mut conn,
        &socket,
        &mut out,
        &mut udp,
        knobs.pacing,
        &mut paced,
        Some(&mut first_flight),
        knobs.order != Order::ChFirst,
    );

    // With a resumed session and early data, the request follows the
    // ClientHello at once, as 0-RTT (quiche writes the ClientHello on the
    // first send, and only then is in early data).
    if conn.is_in_early_data() {
        let mut h3 =
            quiche::h3::Connection::with_transport(&mut conn, &h3_config)
                .unwrap();
        h3.send_request(&mut conn, &request(&url), true).unwrap();
        http3_conn = Some(h3);
        req_sent = true;
        zero_rtt = true;

        flush(
            &mut conn,
            &socket,
            &mut out,
            &mut udp,
            knobs.pacing,
            &mut paced,
            Some(&mut first_flight),
            knobs.order != Order::ChFirst,
        );
    }

    let handshake_only = args.get("handshake-only") == Some("on");

    // Whether the fill is Initial packets with packet numbers of their own,
    // made beside quiche.
    let own_packets = knobs.pad > 0 &&
        matches!(
            knobs.pad_with,
            PadWith::Renumbered |
                PadWith::Pings |
                PadWith::Padding |
                PadWith::RenumberedPadding
        );
    let original_dcid = conn.destination_id().to_vec();
    // The largest packet number among the server's Initial packets, for
    // parity::hide_fill_acks.
    let mut server_initial_pn = None;

    let zero_rtt_fill = match args.get("fill-type").unwrap_or("handshake") {
        "handshake" => false,
        "0rtt" => true,
        v => {
            eprintln!("--fill-type: expected handshake or 0rtt, not {v}");
            std::process::exit(2);
        },
    };

    pad(
        &conn,
        &socket,
        peer_addr,
        &mut udp,
        &paced,
        &knobs,
        &first_flight,
        zero_rtt_fill,
    );

    if let Some(ms) = args.get("mute") {
        let ms: u64 = ms.parse().expect("--mute: invalid number");
        mute(
            &mut poll,
            &mut events,
            &socket,
            &mut buf,
            &mut udp,
            start,
            ms,
        );
        print_timing(
            &conn,
            start,
            &times,
            &negotiated.lock().unwrap(),
            handshake,
            udp,
            body_bytes,
            false,
            zero_rtt,
            server_stats,
        );
        return;
    }

    let mut closing = false;

    loop {
        let mut timeout = match (conn.timeout(), paced.as_ref().map(Paced::wait))
        {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };

        if let Some(deadline) = deadline {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                deadline_exceeded = true;
                break;
            }
            timeout = Some(timeout.map_or(left, |t| t.min(left)));
        }

        poll.poll(&mut events, timeout).unwrap();

        'read: loop {
            if events.is_empty() {
                conn.on_timeout();

                break 'read;
            }

            let (len, from) = match socket.recv_from(&mut buf) {
                Ok(v) => v,

                Err(e) => {
                    if e.kind() == std::io::ErrorKind::WouldBlock {
                        break 'read;
                    }

                    panic!("recv() failed: {e:?}");
                },
            };

            udp.recv_datagrams += 1;
            udp.recv_bytes += len;

            let recv_info = quiche::RecvInfo {
                to: local_addr,
                from,
            };

            // The server acknowledges the fill's Initial packets, which
            // quiche did not send: it must not see those acknowledgements.
            // It also acknowledges them late, in Initial packets that
            // arrive after quiche has discarded its Initial keys and that
            // may be coalesced with a Handshake packet. quiche drops the
            // rest of a datagram after a packet it has no keys for, where
            // RFC 9000, Section 12.2 has it process the remaining packets:
            // hand it the packets one at a time.
            if own_packets {
                parity::hide_fill_acks(
                    &mut buf[..len],
                    &original_dcid,
                    &mut server_initial_pn,
                );

                let mut off = 0;
                while off < len {
                    let end = off + parity::first_packet_len(&buf[off..len]);
                    let _ = conn.recv(&mut buf[off..end], recv_info);
                    off = end;
                }
                continue;
            }

            if conn.recv(&mut buf[..len], recv_info).is_err() {
                continue 'read;
            }
        }

        if times.established.is_none() && conn.is_established() {
            times.established = Some(Instant::now());
            times.cpu_established = Some(cpu_ns());

            let stats = conn.stats();
            handshake = HandshakeCounts {
                sent_packets: stats.sent,
                recv_packets: stats.recv,
                pto_count: conn.path_stats().map(|p| p.total_pto_count).sum(),
                udp,
            };
        }

        if conn.is_closed() {
            break;
        }

        if handshake_only {
            if conn.is_established() {
                conn.close(true, 0x100, b"done").ok();
                closing = true;
            }
        } else if conn.is_established() && http3_conn.is_none() {
            http3_conn = Some(
                quiche::h3::Connection::with_transport(&mut conn, &h3_config)
                    .unwrap(),
            );
        }

        if let Some(h3) = http3_conn.as_mut() {
            if !req_sent {
                h3.send_request(&mut conn, &request(&url), true).unwrap();
                req_sent = true;
            }

            loop {
                match h3.poll(&mut conn) {
                    Ok((_, quiche::h3::Event::Headers { list, .. })) => {
                        times.first_headers.get_or_insert_with(Instant::now);

                        for h in &list {
                            if h.name() == b"x-pq-server-stats" {
                                server_stats = parse_server_stats(h.value());
                            }
                        }
                    },

                    Ok((stream_id, quiche::h3::Event::Data)) => {
                        while let Ok(read) =
                            h3.recv_body(&mut conn, stream_id, &mut buf)
                        {
                            times.first_body.get_or_insert_with(Instant::now);
                            body_bytes += read;
                        }
                    },

                    Ok((_, quiche::h3::Event::Finished)) => {
                        times.finished = Some(Instant::now());
                        conn.close(true, 0x100, b"done").ok();
                    },

                    Ok((_, quiche::h3::Event::Reset(_))) => {
                        conn.close(true, 0x100, b"reset").ok();
                    },

                    Ok(_) => (),

                    Err(quiche::h3::Error::Done) => break,

                    Err(_) => break,
                }
            }
        }

        flush(
            &mut conn,
            &socket,
            &mut out,
            &mut udp,
            knobs.pacing,
            &mut paced,
            None,
            false,
        );

        // With --handshake-only, the close has left: no need to wait out
        // the closing period.
        if closing {
            break;
        }

        pad(
            &conn,
            &socket,
            peer_addr,
            &mut udp,
            &paced,
            &knobs,
            &first_flight,
            zero_rtt_fill,
        );

        // Once the response is complete and the CONNECTION_CLOSE is sent,
        // stop instead of waiting out the draining period, which only slows
        // the benchmark down.
        if times.finished.is_some() {
            break;
        }
    }

    if let Some(path) = args.get("session-out") {
        if times.finished.is_some() {
            let session = conn.session().expect("no session ticket received");
            std::fs::write(path, session).expect("cannot write session");
        }
    }

    let n = negotiated.lock().unwrap();
    print_timing(
        &conn,
        start,
        &times,
        &n,
        handshake,
        udp,
        body_bytes,
        deadline_exceeded,
        zero_rtt,
        server_stats,
    );

    if times.finished.is_none() {
        std::process::exit(1);
    }
}

/// The TLS group ID of a BoringSSL group name.
fn group_id(name: &str) -> u16 {
    let id = match name {
        "X25519" => boring_sys::SSL_GROUP_X25519,
        "P-256" => boring_sys::SSL_GROUP_SECP256R1,
        "P-384" => boring_sys::SSL_GROUP_SECP384R1,
        "P-521" => boring_sys::SSL_GROUP_SECP521R1,
        "X25519MLKEM768" => boring_sys::SSL_GROUP_X25519_MLKEM768,
        "MLKEM1024" => boring_sys::SSL_GROUP_MLKEM1024,
        _ => {
            eprintln!("--key-shares: unknown group {name}");
            std::process::exit(2);
        },
    };
    id as u16
}

/// The GET request for `url`.
fn request(url: &url::Url) -> Vec<quiche::h3::Header> {
    let mut path = String::from(url.path());

    if let Some(query) = url.query() {
        path.push('?');
        path.push_str(query);
    }

    vec![
        quiche::h3::Header::new(b":method", b"GET"),
        quiche::h3::Header::new(b":scheme", url.scheme().as_bytes()),
        quiche::h3::Header::new(
            b":authority",
            url.host_str().unwrap().as_bytes(),
        ),
        quiche::h3::Header::new(b":path", path.as_bytes()),
        quiche::h3::Header::new(b"user-agent", b"quiche"),
    ]
}

/// Sends everything quiche has to send, up to the first packet that must
/// wait for its pacing time. With `record`, keeps a copy of each datagram.
fn flush(
    conn: &mut quiche::Connection, socket: &mio::net::UdpSocket, out: &mut [u8],
    udp: &mut UdpCounts, pacing: bool, paced: &mut Option<Paced>,
    mut record: Option<&mut Vec<Vec<u8>>>, hold: bool,
) {
    if let Some(p) = paced.as_ref() {
        if !p.is_due() {
            return;
        }

        send(socket, &p.data, p.to, udp);
        *paced = None;
    }

    loop {
        let (write, send_info) = match conn.send(out) {
            Ok(v) => v,

            Err(quiche::Error::Done) => break,

            Err(_) => {
                conn.close(false, 0x1, b"fail").ok();
                break;
            },
        };

        if let Some(record) = record.as_mut() {
            record.push(out[..write].to_vec());

            // With --order between or fill-first, pad() sends the first
            // flight around its padding.
            if hold {
                continue;
            }
        }

        if Paced::must_wait(pacing, send_info.at) {
            *paced = Some(Paced {
                data: out[..write].to_vec(),
                to: send_info.to,
                at: send_info.at,
            });
            break;
        }

        send(socket, &out[..write], send_info.to, udp);
    }
}

/// Pads the first flight to `target` datagrams, before anything arrives
/// from the server. The server counts every datagram it can attribute to the
/// connection toward its anti-amplification allowance, "including datagrams
/// that contain packets that are all discarded" (RFC 9000, section 8.1).
/// quiche cannot send a PADDING-only Initial packet before the handshake, so
/// each padding datagram is a 1200-byte Handshake packet with the
/// connection's IDs and random contents: the server counts it, fails to
/// decrypt it and discards it. Unlike copies of the ClientHello, it gives no
/// redundancy against loss.
///
/// With `--pad-with copies`, the padding datagrams are instead copies of the
/// first flight's datagrams, in turn. The server counts each copy the same
/// way (quiche credits every datagram before processing it), discards the
/// later copies of a packet as duplicates, and processes a copy whose
/// original was lost. `--min-copies N` pads to at least N times the first
/// flight, with copies.
///
/// With `--pad-with parity`, they are parity datagrams of an erasure code
/// over the first flight's datagrams (parity.rs), from which a server that
/// decodes rebuilds the ClientHello out of any of them.
///
/// With `--order fill-first`, flush() has held the first flight's own
/// datagrams back, and they follow the padding, as if every padding datagram
/// had overtaken them on the path. With `--order between`, only the first
/// flight's first datagram precedes the padding.
#[allow(clippy::too_many_arguments)]
fn pad(
    conn: &quiche::Connection, socket: &mio::net::UdpSocket, to: net::SocketAddr,
    udp: &mut UdpCounts, paced: &Option<Paced>, knobs: &Knobs,
    first_flight: &[Vec<u8>], zero_rtt_fill: bool,
) {
    let n = first_flight.len();
    let target = knobs.pad.max(knobs.min_copies * n);
    let copies = knobs.pad_with == PadWith::Copies || knobs.min_copies > 1;

    // The j-th padding datagram. With `--fill-type 0rtt`, padding and
    // parity carry the 0-RTT long-header type instead of Handshake's (the
    // same header layout): a server routes 0-RTT packets by the client's
    // original connection ID, and may buffer them before the connection
    // exists, which some do not do for Handshake packets.
    let retype = |mut d: Vec<u8>| {
        if zero_rtt_fill {
            d[0] = (d[0] & !0x30) | 0x10;
        }
        d
    };
    let fill = |j: usize| {
        if knobs.pad_with == PadWith::Parity && n > 0 {
            retype(parity::encode(first_flight, j).unwrap_or_else(|e| {
                eprintln!("parity: {e}");
                std::process::exit(1);
            }))
        } else if n > 0 &&
            matches!(
                knobs.pad_with,
                PadWith::Renumbered |
                    PadWith::Pings |
                    PadWith::Padding |
                    PadWith::RenumberedPadding
            )
        {
            let with = match knobs.pad_with {
                PadWith::RenumberedPadding if j < n => PadWith::Renumbered,
                PadWith::RenumberedPadding => PadWith::Padding,
                with => with,
            };
            renumbered(&first_flight[j % n], j, with)
        } else if copies && n > 0 {
            first_flight[j % n].clone()
        } else {
            retype(junk_handshake_packet(
                &conn.destination_id(),
                &conn.source_id(),
            ))
        }
    };

    if knobs.order != Order::ChFirst {
        if udp.sent_datagrams == 0 && udp.recv_datagrams == 0 {
            let lead = match knobs.order {
                Order::Between => n.min(1),
                _ => 0,
            };
            for d in &first_flight[..lead] {
                send(socket, d, to, udp);
            }
            for j in 0..target.saturating_sub(n) {
                send(socket, &fill(j), to, udp);
            }
            for d in &first_flight[lead..] {
                send(socket, d, to, udp);
            }
        }
        return;
    }

    while udp.sent_datagrams < target &&
        udp.recv_datagrams == 0 &&
        paced.is_none()
    {
        send(socket, &fill(udp.sent_datagrams - n), to, udp);
    }
}

/// The j-th fill datagram as an Initial packet with a packet number of its
/// own: first-flight datagram `d` again (`--pad-with renumbered`), a PING
/// and PADDING (`pings`), or PADDING only (`padding`);
/// `renumbered+padding` is the first for each first-flight datagram once,
/// then the last.
fn renumbered(d: &[u8], j: usize, with: PadWith) -> Vec<u8> {
    let pn = parity::FILL_PACKET_NUMBER + j as u64;
    let made = match with {
        PadWith::Pings => parity::ping(d, pn),
        PadWith::Padding => parity::padding(d, pn),
        _ => parity::renumber(d, pn),
    };
    made.unwrap_or_else(|e| {
        eprintln!("fill: {e}");
        std::process::exit(1);
    })
}

/// Sends nothing more, and counts what arrives until `ms` after `start`.
fn mute(
    poll: &mut mio::Poll, events: &mut mio::Events, socket: &mio::net::UdpSocket,
    buf: &mut [u8], udp: &mut UdpCounts, start: Instant, ms: u64,
) {
    let end = start + std::time::Duration::from_millis(ms);

    loop {
        let left = end.saturating_duration_since(Instant::now());
        if left.is_zero() {
            break;
        }

        poll.poll(events, Some(left)).unwrap();

        loop {
            match socket.recv_from(buf) {
                Ok((len, _)) => {
                    udp.recv_datagrams += 1;
                    udp.recv_bytes += len;
                    // The reflection's timeline.
                    eprintln!(
                        "MUTE {:.1} ms {len} bytes type {:#04x}",
                        start.elapsed().as_secs_f64() * 1000.0,
                        buf[0]
                    );
                },

                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,

                Err(e) => panic!("recv() failed: {e:?}"),
            }
        }
    }
}

/// A 1200-byte long-header Handshake packet that no one can decrypt.
fn junk_handshake_packet(dcid: &[u8], scid: &[u8]) -> Vec<u8> {
    const LEN: usize = 1200;

    // Long header, fixed bit, Handshake, 4-byte packet number; QUIC v1.
    let mut pkt = vec![0xe3];
    pkt.extend_from_slice(&1u32.to_be_bytes());
    pkt.push(dcid.len() as u8);
    pkt.extend_from_slice(dcid);
    pkt.push(scid.len() as u8);
    pkt.extend_from_slice(scid);

    // Length of the packet number and payload, as a 2-byte varint.
    let rest = LEN - pkt.len() - 2;
    pkt.extend_from_slice(&(0x4000 | rest as u16).to_be_bytes());

    let start = pkt.len();
    pkt.resize(LEN, 0);
    boring::rand::rand_bytes(&mut pkt[start..]).expect("no randomness");
    pkt
}

fn send(
    socket: &mio::net::UdpSocket, buf: &[u8], to: net::SocketAddr,
    udp: &mut UdpCounts,
) {
    while let Err(e) = socket.send_to(buf, to) {
        if e.kind() != std::io::ErrorKind::WouldBlock {
            panic!("send() failed: {e:?}");
        }
    }

    udp.sent_datagrams += 1;
    udp.sent_bytes += buf.len();
}

#[allow(clippy::too_many_arguments)]
fn print_timing(
    conn: &quiche::Connection, start: Instant, times: &Times,
    negotiated: &Negotiated, hs: HandshakeCounts, udp: UdpCounts,
    body_bytes: usize, deadline_exceeded: bool, zero_rtt: bool,
    server: ServerStats,
) {
    let error_code = |e: Option<&quiche::ConnectionError>| match e {
        Some(e) => format!(
            "\"{}{:#x}\"",
            if e.is_app { "app " } else { "" },
            e.error_code
        ),
        None => "null".to_string(),
    };

    let ms = |t: Option<Instant>| match t {
        Some(t) => format!("{:.3}", (t - start).as_secs_f64() * 1000.0),
        None => "null".to_string(),
    };

    let string = |v: &Option<String>| match v {
        Some(v) => format!("\"{v}\""),
        None => "null".to_string(),
    };

    let opt = |v: Option<usize>| v.map_or("null".to_string(), |v| v.to_string());

    let cpu_us = |t: Option<u64>| {
        opt(t.map(|t| (t.saturating_sub(times.cpu_start) / 1000) as usize))
    };

    let stats = conn.stats();

    let (rtt, min_rtt) = match conn.path_stats().next() {
        Some(p) => (
            format!("{:.3}", p.rtt.as_secs_f64() * 1000.0),
            p.min_rtt.map_or("null".to_string(), |r| {
                format!("{:.3}", r.as_secs_f64() * 1000.0)
            }),
        ),
        None => ("null".to_string(), "null".to_string()),
    };

    let cert_chain_bytes: usize = conn
        .peer_cert_chain()
        .map_or(0, |chain| chain.iter().map(|c| c.len()).sum());

    let fields = [
        ("established", times.established.is_some().to_string()),
        ("handshake_ms", ms(times.established)),
        ("ttfb_ms", ms(times.first_headers)),
        ("first_body_ms", ms(times.first_body)),
        ("ttlb_ms", ms(times.finished)),
        ("body_bytes", body_bytes.to_string()),
        ("group", string(&negotiated.group)),
        ("sigalg", string(&negotiated.sigalg)),
        ("cert_chain_bytes", cert_chain_bytes.to_string()),
        ("sent_packets", stats.sent.to_string()),
        ("recv_packets", stats.recv.to_string()),
        ("lost_packets", stats.lost.to_string()),
        ("sent_datagrams", udp.sent_datagrams.to_string()),
        ("sent_udp_bytes", udp.sent_bytes.to_string()),
        ("recv_datagrams", udp.recv_datagrams.to_string()),
        ("recv_udp_bytes", udp.recv_bytes.to_string()),
        ("rtt_ms", rtt),
        ("min_rtt_ms", min_rtt),
        (
            "pto_count",
            conn.path_stats()
                .map(|p| p.total_pto_count)
                .sum::<usize>()
                .to_string(),
        ),
        ("hs_sent_packets", hs.sent_packets.to_string()),
        ("hs_recv_packets", hs.recv_packets.to_string()),
        ("hs_sent_datagrams", hs.udp.sent_datagrams.to_string()),
        ("hs_sent_udp_bytes", hs.udp.sent_bytes.to_string()),
        ("hs_recv_datagrams", hs.udp.recv_datagrams.to_string()),
        ("hs_recv_udp_bytes", hs.udp.recv_bytes.to_string()),
        ("hs_pto_count", hs.pto_count.to_string()),
        ("deadline_exceeded", deadline_exceeded.to_string()),
        ("resumed", conn.is_resumed().to_string()),
        ("zero_rtt", zero_rtt.to_string()),
        ("server_sent_packets", opt(server.sent)),
        ("server_lost_packets", opt(server.lost)),
        ("server_retrans_packets", opt(server.retrans)),
        ("server_lost_bytes", opt(server.lost_bytes)),
        ("server_rtt_us", opt(server.rtt_us)),
        ("server_min_rtt_us", opt(server.min_rtt_us)),
        ("server_rebuilt", opt(server.rebuilt)),
        ("client_hs_cpu_us", cpu_us(times.cpu_established)),
        ("client_cpu_us", cpu_us(Some(cpu_ns()))),
        ("server_hs_cpu_us", opt(server.hs_cpu_us)),
        ("server_cpu_us", opt(server.cpu_us)),
        ("closed", conn.is_closed().to_string()),
        ("local_error", error_code(conn.local_error())),
        ("peer_error", error_code(conn.peer_error())),
    ];

    let json = fields
        .iter()
        .map(|(k, v)| format!("\"{k}\":{v}"))
        .collect::<Vec<_>>()
        .join(",");

    eprintln!("TIMING {{{json}}}");
}
