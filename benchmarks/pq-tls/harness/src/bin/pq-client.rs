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
//! anti-amplification allowance and discards.

use std::net;
use std::sync::Arc;
use std::sync::Mutex;
use std::time::Instant;

use boring::ssl::SslInfoCallbackMode;
use pq_tls_harness::*;

const USAGE: &str = "Usage: pq-client [options] URL

  --connect ADDR       Server address, if not the URL's host
  --ca FILE            Root certificate to verify the server's chain with
  --groups LIST        Key exchange groups to offer, e.g. X25519MLKEM768
  --sigalgs LIST       Signature algorithms to accept, e.g. mldsa65
  --idle-timeout MS    Idle timeout [default: 10000]
  --deadline MS        Give up after this long, and report how far it got";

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

    let recorded = Arc::clone(&negotiated);
    tls.set_info_callback(move |ssl, mode, _| {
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

    config
        .set_application_protos(quiche::h3::APPLICATION_PROTOCOL)
        .unwrap();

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

    let h3_config = quiche::h3::Config::new().unwrap();

    let local_addr = socket.local_addr().unwrap();
    let scid = random_cid();

    let mut udp = UdpCounts::default();
    let mut times = Times::default();
    let mut handshake = HandshakeCounts::default();
    let mut body_bytes = 0;

    // Timing starts before the connection is created: that is when the
    // client generates its key share and its first flight.
    let start = Instant::now();
    let deadline = args.get("deadline").map(|_| {
        start + std::time::Duration::from_millis(args.number("deadline", 0))
    });
    let mut deadline_exceeded = false;

    let mut conn =
        quiche::connect(url.domain(), &scid, local_addr, peer_addr, &mut config)
            .unwrap();

    // A packet waiting for its pacing time.
    let mut paced: Option<Paced> = None;

    // Send the whole first flight before waiting for the server (as far as
    // pacing allows).
    flush(
        &mut conn,
        &socket,
        &mut out,
        &mut udp,
        knobs.pacing,
        &mut paced,
    );
    pad(&conn, &socket, peer_addr, &mut udp, &paced, knobs.pad);

    let mut http3_conn: Option<quiche::h3::Connection> = None;
    let mut req_sent = false;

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

            if conn.recv(&mut buf[..len], recv_info).is_err() {
                continue 'read;
            }
        }

        if times.established.is_none() && conn.is_established() {
            times.established = Some(Instant::now());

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

        if conn.is_established() && http3_conn.is_none() {
            http3_conn = Some(
                quiche::h3::Connection::with_transport(&mut conn, &h3_config)
                    .unwrap(),
            );
        }

        if let Some(h3) = http3_conn.as_mut() {
            if !req_sent {
                let mut path = String::from(url.path());

                if let Some(query) = url.query() {
                    path.push('?');
                    path.push_str(query);
                }

                let req = vec![
                    quiche::h3::Header::new(b":method", b"GET"),
                    quiche::h3::Header::new(b":scheme", url.scheme().as_bytes()),
                    quiche::h3::Header::new(
                        b":authority",
                        url.host_str().unwrap().as_bytes(),
                    ),
                    quiche::h3::Header::new(b":path", path.as_bytes()),
                    quiche::h3::Header::new(b"user-agent", b"quiche"),
                ];

                h3.send_request(&mut conn, &req, true).unwrap();
                req_sent = true;
            }

            loop {
                match h3.poll(&mut conn) {
                    Ok((_, quiche::h3::Event::Headers { .. })) => {
                        times.first_headers.get_or_insert_with(Instant::now);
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
        );
        pad(&conn, &socket, peer_addr, &mut udp, &paced, knobs.pad);

        // Once the response is complete and the CONNECTION_CLOSE is sent,
        // stop instead of waiting out the draining period, which only slows
        // the benchmark down.
        if times.finished.is_some() {
            break;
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
    );

    if times.finished.is_none() {
        std::process::exit(1);
    }
}

/// Sends everything quiche has to send, up to the first packet that must
/// wait for its pacing time.
fn flush(
    conn: &mut quiche::Connection, socket: &mio::net::UdpSocket, out: &mut [u8],
    udp: &mut UdpCounts, pacing: bool, paced: &mut Option<Paced>,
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
fn pad(
    conn: &quiche::Connection, socket: &mio::net::UdpSocket, to: net::SocketAddr,
    udp: &mut UdpCounts, paced: &Option<Paced>, target: usize,
) {
    while udp.sent_datagrams < target &&
        udp.recv_datagrams == 0 &&
        paced.is_none()
    {
        let dgram =
            junk_handshake_packet(&conn.destination_id(), &conn.source_id());
        send(socket, &dgram, to, udp);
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
    body_bytes: usize, deadline_exceeded: bool,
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
