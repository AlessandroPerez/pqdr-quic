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

//! HTTP/3 file server for the benchmark, adapted from quiche's
//! `examples/http3-server.rs`. Changes: TLS settings and certificate chain
//! from the command line (through `Config::with_boring_ssl_ctx_builder`),
//! the transport settings of the benchmark, packets sent at the times
//! quiche's pacer gives them (`--pacing`), stateless Retry only with
//! `--retry on`, files served from `--root`, RFC 8879 certificate
//! compression with `--compress`, 0-RTT only with `--early-data on`, and
//! with `--pad-with parity`, a decoder in front of quiche that rebuilds lost
//! ClientHello datagrams from the client's parity datagrams (parity.rs).

use std::collections::HashMap;
use std::net;

use boring::ssl::SslFiletype;
use pq_tls_harness::*;
use quiche::h3::NameValue;

const USAGE: &str = "Usage: pq-server [options]

  --listen ADDR        Address to listen on [default: 127.0.0.1:4433]
  --chain FILE         Certificate chain, leaf first (PEM)
  --key FILE           Private key of the leaf (PEM)
  --root DIR           Directory to serve files from
  --groups LIST        Key exchange groups to accept
                       [default: X25519MLKEM768:MLKEM1024:X25519:P-256:P-384:P-521]
  --sigalgs LIST       Signature algorithms to sign with, e.g. mldsa65
  --idle-timeout MS    Idle timeout [default: 30000]
  --compress ALG       Compress the certificate chain for clients that offer
                       it: none, brotli, zlib [default: none]
  --early-data on|off  Accept 0-RTT from resuming clients [default: off]
  --app-window PKTS    Release response data as a window of PKTS packets
                       would, whatever quiche's own window, which then
                       serves the handshake flight alone; packets that the
                       handshake flight lost are charged to it [default: 0,
                       off]";

struct PartialResponse {
    headers: Option<Vec<quiche::h3::Header>>,

    body: Vec<u8>,

    written: usize,
}

/// Cubic's multiplicative decrease (RFC 9438), as in quiche's recovery.
const APP_WINDOW_BETA: f64 = 0.7;

/// With `--app-window`: how much response data a connection may write, as
/// a congestion window of `bytes` would allow. quiche has one initial
/// window for the handshake flight and for application data; this
/// emulates, in the application, a larger one for the handshake alone.
///
/// The larger window is a credit to the handshake flight, not to the path:
/// packets that the handshake flight lost are charged to this window as a
/// congestion event, as are packets lost later, so that the response never
/// starts from more than a default connection with the same losses would.
struct AppWindow {
    /// One packet's payload.
    mss: u64,

    /// The window now.
    cwnd: f64,

    /// Whether a loss has ended slow start.
    avoidance: bool,

    /// quiche's counts when last read: acknowledged bytes, lost packets.
    seen: Option<(u64, u64)>,

    /// Bytes acknowledged since the first response began.
    acked: u64,

    /// The count of acknowledged bytes that ends the recovery period: a
    /// loss before it belongs to the congestion event already charged.
    recovery_until: u64,

    /// Response body bytes written so far.
    written: u64,
}

impl AppWindow {
    fn new(packets: u64, mss: u64) -> Self {
        AppWindow {
            mss,
            cwnd: (packets * mss) as f64,
            avoidance: false,
            seen: None,
            acked: 0,
            recovery_until: 0,
            written: 0,
        }
    }

    /// The body bytes that may be written now: the window less the bytes
    /// in flight (written and not yet acknowledged).
    fn room(&mut self, conn: &quiche::Connection) -> usize {
        let stats = conn.stats();

        self.update(stats.acked_bytes, stats.lost as u64)
    }

    /// `room()` from quiche's counts of acknowledged bytes and of packets
    /// declared lost, both since the connection began.
    fn update(&mut self, acked_bytes: u64, lost: u64) -> usize {
        match self.seen {
            // The first response begins. Losses so far are the handshake
            // flight's: one congestion event.
            None =>
                if lost > 0 {
                    self.congestion_event();
                },

            Some((acked_seen, lost_seen)) => {
                let newly = acked_bytes.saturating_sub(acked_seen);
                self.acked += newly;

                // Slow start: one byte per byte acknowledged. Congestion
                // avoidance: one packet per window acknowledged.
                self.cwnd += if self.avoidance {
                    self.mss as f64 * newly as f64 / self.cwnd
                } else {
                    newly as f64
                };

                if lost > lost_seen && self.acked >= self.recovery_until {
                    self.congestion_event();
                }
            },
        }

        self.seen = Some((acked_bytes, lost));

        let in_flight = self.written.saturating_sub(self.acked);

        (self.cwnd as u64).saturating_sub(in_flight) as usize
    }

    fn congestion_event(&mut self) {
        self.cwnd = (self.cwnd * APP_WINDOW_BETA).max(2.0 * self.mss as f64);
        self.avoidance = true;
        self.recovery_until = self.written;
    }
}

struct Client {
    conn: quiche::Connection,

    app_window: Option<AppWindow>,

    http3_conn: Option<quiche::h3::Connection>,

    partial_responses: HashMap<u64, PartialResponse>,

    /// The destination connection ID of the client's first Initial
    /// packets, which it keeps using until it hears from the server.
    original_dcid: quiche::ConnectionId<'static>,

    /// A packet waiting for its pacing time.
    paced: Option<Paced>,

    /// CPU time (ns) when the connection was created, and the CPU time
    /// (us) its handshake took, once complete.
    cpu_start: u64,
    hs_cpu_us: Option<u64>,
}

fn main() {
    let args = Args::parse(&format!("{USAGE}\n{KNOB_USAGE}"));
    let knobs = Knobs::from_args(&args);

    let listen = args.get("listen").unwrap_or("127.0.0.1:4433");
    let app_window: u64 = args
        .get("app-window")
        .map_or(0, |v| v.parse().expect("--app-window: a number of packets"));
    let root = args.required("root").to_string();

    let mut buf = [0; 65535];
    let mut out = vec![0; knobs.payload];

    let mut poll = mio::Poll::new().unwrap();
    let mut events = mio::Events::with_capacity(1024);

    let mut socket = mio::net::UdpSocket::bind(listen.parse().unwrap()).unwrap();
    poll.registry()
        .register(&mut socket, mio::Token(0), mio::Interest::READABLE)
        .unwrap();

    let mut tls = tls_context(
        args.get("groups")
            .unwrap_or("X25519MLKEM768:MLKEM1024:X25519:P-256:P-384:P-521"),
        args.required("sigalgs"),
    );
    tls.set_certificate_chain_file(args.required("chain"))
        .expect("cannot load certificate chain");
    tls.set_private_key_file(args.required("key"), SslFiletype::PEM)
        .expect("cannot load private key");
    cert_compression(&mut tls, args.get("compress").unwrap_or("none"));

    let mut config = quiche::Config::with_boring_ssl_ctx_builder(
        quiche::PROTOCOL_VERSION,
        tls,
    )
    .unwrap();

    config
        .set_application_protos(quiche::h3::APPLICATION_PROTOCOL)
        .unwrap();

    config.set_max_idle_timeout(args.number("idle-timeout", 30_000));
    config.set_initial_max_data(100_000_000);
    config.set_initial_max_stream_data_bidi_local(100_000_000);
    config.set_initial_max_stream_data_bidi_remote(100_000_000);
    config.set_initial_max_stream_data_uni(100_000_000);
    config.set_initial_max_streams_bidi(100);
    config.set_initial_max_streams_uni(100);
    config.set_disable_active_migration(true);
    knobs.apply(&mut config);

    match args.get("early-data").unwrap_or("off") {
        "on" => config.enable_early_data(),
        "off" => (),
        v => {
            eprintln!("--early-data: expected on or off, not {v}");
            std::process::exit(2);
        },
    }

    let h3_config = quiche::h3::Config::new().unwrap();

    // Connections by the server's connection ID, and the server's connection
    // ID by the client's original destination connection ID.
    let mut clients: HashMap<quiche::ConnectionId<'static>, Client> =
        HashMap::new();
    let mut by_original_dcid: HashMap<
        quiche::ConnectionId<'static>,
        quiche::ConnectionId<'static>,
    > = HashMap::new();

    let local_addr = socket.local_addr().unwrap();

    // With --pad-with parity, the server decodes: a lost ClientHello datagram
    // is rebuilt from the parity datagrams of the client's first flight.
    let mut decoder = (knobs.pad_with == PadWith::Parity && knobs.decoder)
        .then(parity::Decoder::new);

    loop {
        let timeout = clients
            .values()
            .filter_map(|c| c.conn.timeout())
            .chain(
                clients
                    .values()
                    .filter_map(|c| c.paced.as_ref())
                    .map(Paced::wait),
            )
            .min();

        poll.poll(&mut events, timeout).unwrap();

        'read: loop {
            if events.is_empty() {
                clients.values_mut().for_each(|c| c.conn.on_timeout());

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

            // A connection's handshake CPU starts with the datagram that
            // creates it, before the parity decoder (if any) has read it.
            let recv_cpu = cpu_ns();

            // The decoder hands back what quiche should receive: this
            // datagram, nothing yet, or held datagrams with lost ones rebuilt.
            // It sees only what is not addressed to a connection ID this
            // server chose, so never a client's genuine Handshake packets.
            let ours = quiche::Header::from_slice(
                &mut buf[..len],
                quiche::MAX_CONN_ID_LEN,
            )
            .is_ok_and(|hdr| {
                clients.contains_key(&hdr.dcid) &&
                    !by_original_dcid.contains_key(&hdr.dcid)
            });
            let mut decoded = decoder
                .as_mut()
                .filter(|_| !ours)
                .map(|d| d.on_datagram(&buf[..len]));
            let count = decoded.as_ref().map_or(1, Vec::len);

            'dgram: for i in 0..count {
                let pkt_buf: &mut [u8] = match decoded.as_mut() {
                    Some(d) => &mut d[i],
                    None => &mut buf[..len],
                };

                let hdr = match quiche::Header::from_slice(
                    pkt_buf,
                    quiche::MAX_CONN_ID_LEN,
                ) {
                    Ok(v) => v,

                    Err(_) => continue 'read,
                };

                let dcid = hdr.dcid.clone().into_owned();
                let scid = if clients.contains_key(&dcid) {
                    dcid
                } else if let Some(scid) = by_original_dcid.get(&dcid) {
                    scid.clone()
                } else {
                    if hdr.ty != quiche::Type::Initial {
                        continue 'dgram;
                    }

                    if !quiche::version_is_supported(hdr.version) {
                        let len = quiche::negotiate_version(
                            &hdr.scid, &hdr.dcid, &mut out,
                        )
                        .unwrap();

                        send(&socket, &out[..len], from);
                        continue 'dgram;
                    }

                    // Without --retry, the server answers the first Initial
                    // directly, under the anti-amplification limit, as servers
                    // usually do when not under attack. With it, it first
                    // validates the client's address with a stateless Retry, as
                    // quiche's example server does.
                    let (scid, odcid) = if knobs.retry {
                        // Token is always present in Initial packets.
                        let token = hdr.token.as_ref().unwrap();

                        if token.is_empty() {
                            // The same Retry for every datagram of a
                            // ClientHello that spans several.
                            let new_scid = retry_cid(&hdr.dcid);
                            let token = mint_token(&hdr, &from);
                            let len = quiche::retry(
                                &hdr.scid,
                                &hdr.dcid,
                                &new_scid,
                                &token,
                                hdr.version,
                                &mut out,
                            )
                            .unwrap();

                            send(&socket, &out[..len], from);
                            continue 'dgram;
                        }

                        let Some(odcid) = validate_token(&from, token) else {
                            continue 'dgram;
                        };

                        // Keep the connection ID sent in the Retry.
                        (dcid.clone(), Some(odcid))
                    } else {
                        (random_cid(), None)
                    };

                    let cpu_start = recv_cpu;
                    let conn = quiche::accept(
                        &scid,
                        odcid.as_ref(),
                        local_addr,
                        from,
                        &mut config,
                    )
                    .unwrap();

                    by_original_dcid.insert(dcid.clone(), scid.clone());
                    clients.insert(scid.clone(), Client {
                        conn,
                        http3_conn: None,
                        partial_responses: HashMap::new(),
                        app_window: (app_window > 0).then(|| {
                            AppWindow::new(app_window, knobs.payload as u64)
                        }),
                        original_dcid: dcid,
                        paced: None,
                        cpu_start,
                        hs_cpu_us: None,
                    });

                    scid
                };

                let client = clients.get_mut(&scid).unwrap();

                let recv_info = quiche::RecvInfo {
                    to: local_addr,
                    from,
                };

                if client.conn.recv(pkt_buf, recv_info).is_err() {
                    continue 'dgram;
                }

                if client.hs_cpu_us.is_none() && client.conn.is_established() {
                    client.hs_cpu_us =
                        Some((cpu_ns().saturating_sub(client.cpu_start)) / 1000);
                }

                if (client.conn.is_in_early_data() ||
                    client.conn.is_established()) &&
                    client.http3_conn.is_none()
                {
                    client.http3_conn = Some(
                        quiche::h3::Connection::with_transport(
                            &mut client.conn,
                            &h3_config,
                        )
                        .unwrap(),
                    );
                }

                if client.http3_conn.is_some() {
                    for stream_id in client.conn.writable() {
                        handle_writable(client, stream_id);
                    }

                    loop {
                        let http3_conn = client.http3_conn.as_mut().unwrap();

                        match http3_conn.poll(&mut client.conn) {
                            Ok((
                                stream_id,
                                quiche::h3::Event::Headers { list, .. },
                            )) => {
                                handle_request(
                                    &mut client.conn,
                                    http3_conn,
                                    stream_id,
                                    &list,
                                    &mut client.partial_responses,
                                    &mut client.app_window,
                                    &root,
                                    (client.cpu_start, client.hs_cpu_us),
                                    decoder.as_ref().map(|d| {
                                        d.rebuilt_for(&client.original_dcid)
                                    }),
                                );
                            },

                            Ok(_) => (),

                            Err(quiche::h3::Error::Done) => break,

                            Err(_) => break,
                        }
                    }
                }
            }
        }

        for client in clients.values_mut() {
            // A packet waiting for its pacing time holds back the rest.
            if let Some(paced) = &client.paced {
                if !paced.is_due() {
                    continue;
                }

                send(&socket, &paced.data, paced.to);
                client.paced = None;
            }

            loop {
                let (write, send_info) = match client.conn.send(&mut out) {
                    Ok(v) => v,

                    Err(quiche::Error::Done) => break,

                    Err(_) => {
                        client.conn.close(false, 0x1, b"fail").ok();
                        break;
                    },
                };

                if Paced::must_wait(knobs.pacing, send_info.at) {
                    client.paced = Some(Paced {
                        data: out[..write].to_vec(),
                        to: send_info.to,
                        at: send_info.at,
                    });
                    break;
                }

                send(&socket, &out[..write], send_info.to);
            }
        }

        clients.retain(|_, c| {
            if c.conn.is_closed() {
                by_original_dcid.remove(&c.original_dcid);
            }

            !c.conn.is_closed()
        });
    }
}

fn send(socket: &mio::net::UdpSocket, buf: &[u8], to: net::SocketAddr) {
    while let Err(e) = socket.send_to(buf, to) {
        if e.kind() != std::io::ErrorKind::WouldBlock {
            panic!("send() failed: {e:?}");
        }
    }
}

fn handle_request(
    conn: &mut quiche::Connection, http3_conn: &mut quiche::h3::Connection,
    stream_id: u64, headers: &[quiche::h3::Header],
    partial_responses: &mut HashMap<u64, PartialResponse>,
    app_window: &mut Option<AppWindow>, root: &str, cpu: (u64, Option<u64>),
    rebuilt: Option<usize>,
) {
    conn.stream_shutdown(stream_id, quiche::Shutdown::Read, 0)
        .ok();

    let (mut headers, body) = build_response(root, headers);

    // The server's own packet counts so far, for the client to record: what
    // its handshake flight lost, which the client cannot see; with the
    // parity decoder, the ClientHello datagrams it rebuilt.
    let stats = conn.stats();
    let mut value = format!(
        "sent={} lost={} retrans={} sent_bytes={} lost_bytes={} hs_cpu_us={} \
         cpu_us={}",
        stats.sent,
        stats.lost,
        stats.retrans,
        stats.sent_bytes,
        stats.lost_bytes,
        cpu.1.map_or("na".to_string(), |v| v.to_string()),
        cpu_ns().saturating_sub(cpu.0) / 1000,
    );
    // The RTT estimate with which the response starts.
    if let Some(path) = conn.path_stats().next() {
        value += &format!(" rtt_us={}", path.rtt.as_micros());
        if let Some(min_rtt) = path.min_rtt {
            value += &format!(" min_rtt_us={}", min_rtt.as_micros());
        }
    }
    if let Some(n) = rebuilt {
        value += &format!(" rebuilt={n}");
    }
    headers.push(quiche::h3::Header::new(
        b"x-pq-server-stats",
        value.as_bytes(),
    ));

    match http3_conn.send_response(conn, stream_id, &headers, false) {
        Ok(v) => v,

        Err(quiche::h3::Error::StreamBlocked) => {
            let response = PartialResponse {
                headers: Some(headers),
                body,
                written: 0,
            };

            partial_responses.insert(stream_id, response);
            return;
        },

        Err(_) => return,
    }

    let room = app_window.as_mut().map_or(body.len(), |w| w.room(conn));
    let now = &body[..room.min(body.len())];
    let fin = now.len() == body.len();

    let written = match http3_conn.send_body(conn, stream_id, now, fin) {
        Ok(v) => v,

        Err(quiche::h3::Error::Done) => 0,

        Err(_) => return,
    };

    if let Some(w) = app_window {
        w.written += written as u64;
    }

    if written < body.len() {
        let response = PartialResponse {
            headers: None,
            body,
            written,
        };

        partial_responses.insert(stream_id, response);
    }
}

/// Builds an HTTP/3 response given a request.
fn build_response(
    root: &str, request: &[quiche::h3::Header],
) -> (Vec<quiche::h3::Header>, Vec<u8>) {
    let mut file_path = std::path::PathBuf::from(root);
    let mut path = std::path::Path::new("");
    let mut method = None;

    for hdr in request {
        match hdr.name() {
            b":path" =>
                path = std::path::Path::new(
                    std::str::from_utf8(hdr.value()).unwrap(),
                ),

            b":method" => method = Some(hdr.value()),

            _ => (),
        }
    }

    let (status, body) = match method {
        Some(b"GET") => {
            for c in path.components() {
                if let std::path::Component::Normal(v) = c {
                    file_path.push(v)
                }
            }

            match std::fs::read(file_path.as_path()) {
                Ok(data) => (200, data),

                Err(_) => (404, b"Not Found!".to_vec()),
            }
        },

        _ => (405, Vec::new()),
    };

    let headers = vec![
        quiche::h3::Header::new(b":status", status.to_string().as_bytes()),
        quiche::h3::Header::new(b"server", b"quiche"),
        quiche::h3::Header::new(
            b"content-length",
            body.len().to_string().as_bytes(),
        ),
    ];

    (headers, body)
}

/// Handles newly writable streams.
fn handle_writable(client: &mut Client, stream_id: u64) {
    let conn = &mut client.conn;
    let http3_conn = &mut client.http3_conn.as_mut().unwrap();

    if !client.partial_responses.contains_key(&stream_id) {
        return;
    }

    let resp = client.partial_responses.get_mut(&stream_id).unwrap();

    if let Some(ref headers) = resp.headers {
        match http3_conn.send_response(conn, stream_id, headers, false) {
            Ok(_) => (),

            Err(_) => return,
        }
    }

    resp.headers = None;

    let body = &resp.body[resp.written..];
    let room = client
        .app_window
        .as_mut()
        .map_or(body.len(), |w| w.room(conn));
    let now = &body[..room.min(body.len())];
    let fin = now.len() == body.len();

    if now.is_empty() && !body.is_empty() {
        return;
    }

    let written = match http3_conn.send_body(conn, stream_id, now, fin) {
        Ok(v) => v,

        Err(quiche::h3::Error::Done) => 0,

        Err(_) => {
            client.partial_responses.remove(&stream_id);
            return;
        },
    };

    resp.written += written;

    if let Some(w) = client.app_window.as_mut() {
        w.written += written as u64;
    }

    if resp.written == resp.body.len() {
        client.partial_responses.remove(&stream_id);
    }
}

/// The connection ID of the Retry for a client's first DCID: derived from it,
/// so that every datagram of a ClientHello gets the same Retry.
fn retry_cid(dcid: &[u8]) -> quiche::ConnectionId<'static> {
    let digest = boring::hash::hash(boring::hash::MessageDigest::sha256(), dcid)
        .expect("no SHA-256");
    quiche::ConnectionId::from_vec(digest[..quiche::MAX_CONN_ID_LEN].to_vec())
}

/// A Retry token: the client's IP address and its original destination
/// connection ID, as in quiche's example server. Like the example's, it is
/// not encrypted or authenticated; a production token would be, adding a few
/// dozen bytes to the client's second Initial.
fn mint_token(hdr: &quiche::Header, src: &net::SocketAddr) -> Vec<u8> {
    let mut token = b"pqbench".to_vec();
    token.extend_from_slice(&ip_bytes(src));
    token.extend_from_slice(&hdr.dcid);
    token
}

/// The original destination connection ID in a token minted for `src`.
fn validate_token(
    src: &net::SocketAddr, token: &[u8],
) -> Option<quiche::ConnectionId<'static>> {
    let rest = token.strip_prefix(b"pqbench")?;
    let addr = ip_bytes(src);
    let odcid = rest.strip_prefix(addr.as_slice())?;
    Some(quiche::ConnectionId::from_vec(odcid.to_vec()))
}

fn ip_bytes(src: &net::SocketAddr) -> Vec<u8> {
    match src.ip() {
        net::IpAddr::V4(a) => a.octets().to_vec(),
        net::IpAddr::V6(a) => a.octets().to_vec(),
    }
}

#[cfg(test)]
mod tests {
    use super::AppWindow;

    const MSS: u64 = 1350;

    #[test]
    fn app_window_slow_start_without_loss() {
        let mut w = AppWindow::new(10, MSS);

        // The response begins after a handshake that lost nothing.
        assert_eq!(w.update(40_000, 0), 10 * MSS as usize);
        w.written += 10 * MSS;
        assert_eq!(w.update(40_000, 0), 0);

        // Five packets acknowledged: five leave the flight, the window
        // grows by five.
        assert_eq!(w.update(40_000 + 5 * MSS, 0), 10 * MSS as usize);
    }

    #[test]
    fn app_window_charges_the_handshake_flights_loss() {
        let mut w = AppWindow::new(10, MSS);

        // The handshake flight lost six packets: the response starts from
        // 0.7 of the window, in congestion avoidance.
        assert_eq!(w.update(40_000, 6), 7 * MSS as usize);
        w.written += 7 * MSS;

        // A window acknowledged: seven packets leave the flight, the
        // window grows by one.
        let room = w.update(40_000 + 7 * MSS, 6);
        assert_eq!(room, 8 * MSS as usize);
    }

    #[test]
    fn app_window_one_event_per_recovery_period() {
        let mut w = AppWindow::new(10, MSS);

        assert_eq!(w.update(0, 0), 10 * MSS as usize);
        w.written += 10 * MSS;

        // Two losses of the same flight: one reduction.
        w.update(MSS, 1);
        let after_first = w.cwnd;
        w.update(2 * MSS, 2);
        assert!(w.cwnd >= after_first);

        // A loss after that flight is acknowledged: another.
        w.update(10 * MSS, 2);
        let before = w.cwnd;
        w.update(11 * MSS, 3);
        assert!(w.cwnd < before);

        // Never below two packets.
        for lost in 4..40 {
            w.recovery_until = 0;
            w.update(11 * MSS, lost);
        }
        assert_eq!(w.cwnd, 2.0 * MSS as f64);
    }
}
