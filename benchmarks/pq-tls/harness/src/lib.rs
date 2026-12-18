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

//! Shared parts of the benchmark client and server: command-line options,
//! the TLS settings (passed to quiche through
//! `Config::with_boring_ssl_ctx_builder`) and the transport settings (set
//! with quiche's own `Config` setters).

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Duration;
use std::time::Instant;

use std::io::Read;
use std::io::Write;

use boring::ssl::CertificateCompressionAlgorithm;
use boring::ssl::CertificateCompressor;
use boring::ssl::SslContextBuilder;
use boring::ssl::SslMethod;

pub mod parity;

/// `--name value` options and positional arguments.
pub struct Args {
    options: HashMap<String, String>,
    pub positional: Vec<String>,
}

impl Args {
    pub fn parse(usage: &str) -> Args {
        let mut options = HashMap::new();
        let mut positional = Vec::new();
        let mut args = std::env::args().skip(1);

        while let Some(arg) = args.next() {
            if arg == "-h" || arg == "--help" {
                println!("{usage}");
                std::process::exit(0);
            }

            match arg.strip_prefix("--") {
                Some(name) => {
                    let value = args.next().unwrap_or_else(|| {
                        eprintln!("--{name} needs a value\n\n{usage}");
                        std::process::exit(2);
                    });
                    options.insert(name.to_string(), value);
                },

                None => positional.push(arg),
            }
        }

        Args {
            options,
            positional,
        }
    }

    pub fn get(&self, name: &str) -> Option<&str> {
        self.options.get(name).map(String::as_str)
    }

    pub fn required(&self, name: &str) -> &str {
        self.get(name).unwrap_or_else(|| {
            eprintln!("--{name} is required");
            std::process::exit(2);
        })
    }

    pub fn number<T: std::str::FromStr>(&self, name: &str, default: T) -> T {
        match self.get(name) {
            Some(v) => v.parse().unwrap_or_else(|_| {
                eprintln!("--{name}: invalid number {v}");
                std::process::exit(2);
            }),

            None => default,
        }
    }
}

/// The transport settings the benchmark varies: limits on how much a server
/// can send before the client answers.
pub struct Knobs {
    /// Anti-amplification limit factor (quiche default 3).
    pub amp: usize,

    /// Initial congestion window, in packets (quiche default 10).
    pub cwnd: usize,

    /// Largest UDP payload to send and receive.
    pub payload: usize,

    /// Initial RTT estimate (quiche default 333 ms).
    pub irtt: Duration,

    /// Whether to send packets at the times quiche's pacer asks for
    /// (quiche paces by default).
    pub pacing: bool,

    /// Client only: datagrams to pad the first flight to (0: no padding).
    pub pad: usize,

    /// Client only: what the padding datagrams are.
    pub pad_with: PadWith,

    /// Client only: send each datagram of the first flight at least this many
    /// times (1: once), as copies counted in `pad`.
    pub min_copies: usize,

    /// Client only: where the padding datagrams go among the first flight's
    /// own.
    pub order: Order,

    /// Server only: with `pad_with` parity, decode it (otherwise the parity
    /// datagrams reach quiche as they arrive, as at a server without a
    /// decoder).
    pub decoder: bool,

    /// Congestion control algorithm, by quiche's name for it.
    pub cc: String,

    /// Server only: answer each new client with a Retry, which validates its
    /// address before the handshake.
    pub retry: bool,
}

pub const KNOB_USAGE: &str =
    "  --amp FACTOR         Anti-amplification limit factor [default: 3]
  --cwnd PACKETS       Initial congestion window, in packets [default: 10]
  --payload BYTES      Largest UDP payload to send and receive [default: 1350]
  --irtt MS            Initial RTT estimate [default: 333]
  --pacing on|off      Send packets when quiche's pacer asks [default: on]
  --pad DATAGRAMS      Client: pad the first flight to this many 1200-byte
                       datagrams [default: 0, none]
  --pad-with junk|copies|renumbered|pings|padding|parity
                       Client: pad with undecryptable Handshake packets,
                       with byte-identical copies of the first flight's
                       datagrams, with its Initial packets again under new
                       packet numbers, with Initial packets that hold a
                       PING and PADDING or PADDING only, or with parity
                       datagrams of an erasure code over the first flight
                       (parity.rs).
                       Server, with parity: rebuild a lost ClientHello
                       datagram from them [default: junk]
  --min-copies N       Client: send each first-flight datagram at least N
                       times, padding with copies [default: 1]
  --order ch-first|between|fill-first
                       Client: send the padding after the first flight's
                       own datagrams, after its first datagram only, or
                       before them [default: ch-first]
  --decoder on|off     Server, with --pad-with parity: decode it
                       [default: on]
  --cc NAME            Congestion control: cubic, reno, bbr2_gcongestion
                       [default: cubic]
  --retry on|off       Server: validate new clients with a Retry [default: off]";

impl Knobs {
    pub fn from_args(args: &Args) -> Knobs {
        Knobs {
            amp: args.number("amp", 3),
            cwnd: args.number("cwnd", 10),
            payload: args.number("payload", 1350),
            irtt: Duration::from_millis(args.number("irtt", 333)),
            pacing: match args.get("pacing").unwrap_or("on") {
                "on" => true,
                "off" => false,
                v => {
                    eprintln!("--pacing: expected on or off, not {v}");
                    std::process::exit(2);
                },
            },
            pad: args.number("pad", 0),
            pad_with: match args.get("pad-with").unwrap_or("junk") {
                "junk" => PadWith::Junk,
                "copies" => PadWith::Copies,
                "parity" => PadWith::Parity,
                "renumbered" => PadWith::Renumbered,
                "pings" => PadWith::Pings,
                "padding" => PadWith::Padding,
                "renumbered+padding" => PadWith::RenumberedPadding,
                v => {
                    eprintln!(
                        "--pad-with: expected junk, copies, renumbered, \
                         pings, padding or parity, not {v}"
                    );
                    std::process::exit(2);
                },
            },
            min_copies: args.number("min-copies", 1),
            order: match args.get("order").unwrap_or("ch-first") {
                "ch-first" => Order::ChFirst,
                "between" => Order::Between,
                "fill-first" => Order::FillFirst,
                v => {
                    eprintln!(
                        "--order: expected ch-first, between or fill-first, \
                         not {v}"
                    );
                    std::process::exit(2);
                },
            },
            decoder: match args.get("decoder").unwrap_or("on") {
                "on" => true,
                "off" => false,
                v => {
                    eprintln!("--decoder: expected on or off, not {v}");
                    std::process::exit(2);
                },
            },
            cc: args.get("cc").unwrap_or("cubic").to_string(),
            retry: match args.get("retry").unwrap_or("off") {
                "on" => true,
                "off" => false,
                v => {
                    eprintln!("--retry: expected on or off, not {v}");
                    std::process::exit(2);
                },
            },
        }
    }

    /// Applies the settings with quiche's own setters.
    pub fn apply(&self, config: &mut quiche::Config) {
        config.set_max_amplification_factor(self.amp);
        config.set_initial_congestion_window_packets(self.cwnd);
        config.set_max_recv_udp_payload_size(self.payload);
        config.set_max_send_udp_payload_size(self.payload);
        config.set_initial_rtt(self.irtt);
        config.enable_pacing(self.pacing);
        config.set_cc_algorithm_name(&self.cc).unwrap_or_else(|e| {
            eprintln!("--cc: unknown algorithm {}: {e:?}", self.cc);
            std::process::exit(2);
        });
    }
}

/// Where the client's padding datagrams go among its first flight's own.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Order {
    /// After them all.
    ChFirst,

    /// After the first, before the rest: as if the padding overtook the
    /// ClientHello's later datagrams, which reach the server after it has
    /// the connection but before it has Handshake keys.
    Between,

    /// Before them all, as if every padding datagram overtook the
    /// ClientHello on the path.
    FillFirst,
}

/// What the client pads its first flight with.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum PadWith {
    /// 1200-byte Handshake packets that no one can decrypt.
    Junk,

    /// Copies of the datagrams of the first flight, which the server counts
    /// as it does the padding, and which stand in for a lost original.
    Copies,

    /// Parity datagrams of a systematic erasure code over the first
    /// flight's datagrams (parity.rs): to a server that decodes, any H of
    /// the first flight's datagrams give the H of the ClientHello; to one
    /// that does not, they are padding.
    Parity,

    /// The first flight's Initial packets again, each under a new packet
    /// number (parity.rs, `renumber`): what a retransmission of the
    /// ClientHello looks like, sent at once. Unlike `Copies`, no packet
    /// number is used twice (RFC 9000, section 12.3).
    Renumbered,

    /// Initial packets with new packet numbers that hold a PING frame and
    /// PADDING (parity.rs, `ping`): padding that is valid QUIC.
    Pings,

    /// Initial packets with new packet numbers that hold PADDING frames only
    /// (parity.rs, `padding`): valid packets that are not ack-eliciting, so
    /// that the server owes no acknowledgement for them.
    Padding,

    /// Each first-flight datagram once more as `Renumbered`, then `Padding`:
    /// one repetition against the loss of a ClientHello datagram, and only
    /// that many packets for the server to acknowledge.
    RenumberedPadding,
}

/// Packets due within this much time are sent right away: the event loop's
/// timers have millisecond resolution. Linux's `fq` scheduler, which applies
/// quiche's send times in production, also sends in small bursts.
pub const PACING_GRANULARITY: Duration = Duration::from_millis(1);

/// A packet waiting for the send time quiche's pacer gave it.
pub struct Paced {
    pub data: Vec<u8>,
    pub to: std::net::SocketAddr,
    pub at: Instant,
}

impl Paced {
    /// Whether a packet quiche wants sent at `at` must wait.
    pub fn must_wait(pacing: bool, at: Instant) -> bool {
        pacing && at > Instant::now() + PACING_GRANULARITY
    }

    pub fn is_due(&self) -> bool {
        self.at <= Instant::now() + PACING_GRANULARITY
    }

    /// Time until the packet is due, for the event loop's timeout.
    pub fn wait(&self) -> Duration {
        self.at.saturating_duration_since(Instant::now())
    }
}

/// A TLS context that offers or accepts only the given key exchange groups
/// and signature algorithms (colon-separated BoringSSL names, e.g.
/// "X25519MLKEM768" and "mldsa65"). The signature algorithms apply both to
/// signing and to verifying the peer.
pub fn tls_context(groups: &str, sigalgs: &str) -> SslContextBuilder {
    let mut ctx = SslContextBuilder::new(SslMethod::tls())
        .expect("cannot create TLS context");

    ctx.set_curves_list(groups)
        .unwrap_or_else(|e| panic!("invalid groups {groups}: {e}"));
    ctx.set_sigalgs_list(sigalgs).unwrap_or_else(|e| {
        panic!("invalid signature algorithms {sigalgs}: {e}")
    });

    ctx
}

/// Registers RFC 8879 certificate compression with `alg` ("none", "brotli"
/// or "zlib"): a server compresses its Certificate message with it if the
/// client offers it, and a client offers it and decompresses.
pub fn cert_compression(ctx: &mut SslContextBuilder, alg: &str) {
    match alg {
        "none" => (),
        "brotli" => ctx
            .add_certificate_compression_algorithm(Brotli::default())
            .expect("cannot register brotli"),
        "zlib" => ctx
            .add_certificate_compression_algorithm(Zlib::default())
            .expect("cannot register zlib"),
        v => {
            eprintln!("--compress: expected none, brotli or zlib, not {v}");
            std::process::exit(2);
        },
    }
}

/// The compressed form of each Certificate message compressed before. A
/// server compresses the same chain for every handshake; production servers
/// keep the result, so that only the bytes saved show in the timings.
#[derive(Default)]
struct Cache(Mutex<HashMap<Vec<u8>, Vec<u8>>>);

impl Cache {
    fn compress<W: Write>(
        &self, input: &[u8], output: &mut W,
        compress: impl FnOnce(&[u8]) -> std::io::Result<Vec<u8>>,
    ) -> std::io::Result<()> {
        let mut cache = self.0.lock().unwrap();
        if let Some(out) = cache.get(input) {
            return output.write_all(out);
        }

        let out = compress(input)?;
        output.write_all(&out)?;
        cache.insert(input.to_vec(), out);
        Ok(())
    }
}

/// Brotli at its highest quality.
#[derive(Default)]
struct Brotli(Cache);

impl CertificateCompressor for Brotli {
    const ALGORITHM: CertificateCompressionAlgorithm =
        CertificateCompressionAlgorithm::BROTLI;
    const CAN_COMPRESS: bool = true;
    const CAN_DECOMPRESS: bool = true;

    fn compress<W: Write>(
        &self, input: &[u8], output: &mut W,
    ) -> std::io::Result<()> {
        self.0.compress(input, output, |input| {
            let mut out = Vec::new();
            {
                let mut w = brotli::CompressorWriter::new(&mut out, 4096, 11, 22);
                w.write_all(input)?;
            }
            Ok(out)
        })
    }

    fn decompress<W: Write>(
        &self, input: &[u8], output: &mut W,
    ) -> std::io::Result<()> {
        brotli::BrotliDecompress(&mut std::io::Cursor::new(input), output)
    }
}

/// zlib at its highest level.
#[derive(Default)]
struct Zlib(Cache);

impl CertificateCompressor for Zlib {
    const ALGORITHM: CertificateCompressionAlgorithm =
        CertificateCompressionAlgorithm::ZLIB;
    const CAN_COMPRESS: bool = true;
    const CAN_DECOMPRESS: bool = true;

    fn compress<W: Write>(
        &self, input: &[u8], output: &mut W,
    ) -> std::io::Result<()> {
        self.0.compress(input, output, |input| {
            let mut w = flate2::write::ZlibEncoder::new(
                Vec::new(),
                flate2::Compression::best(),
            );
            w.write_all(input)?;
            w.finish()
        })
    }

    fn decompress<W: Write>(
        &self, input: &[u8], output: &mut W,
    ) -> std::io::Result<()> {
        let mut out = Vec::new();
        flate2::read::ZlibDecoder::new(input).read_to_end(&mut out)?;
        output.write_all(&out)
    }
}

/// CPU time this thread has used, in nanoseconds (the scheduler's own
/// count, from /proc/thread-self/schedstat); 0 if unavailable. The client
/// and the server are single-threaded.
pub fn cpu_ns() -> u64 {
    std::fs::read_to_string("/proc/thread-self/schedstat")
        .ok()
        .and_then(|s| s.split_whitespace().next()?.parse().ok())
        .unwrap_or(0)
}

/// A random connection ID.
pub fn random_cid() -> quiche::ConnectionId<'static> {
    let mut cid = vec![0; quiche::MAX_CONN_ID_LEN];
    boring::rand::rand_bytes(&mut cid).expect("no randomness");
    quiche::ConnectionId::from_vec(cid)
}
