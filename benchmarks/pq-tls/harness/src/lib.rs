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
use std::time::Duration;
use std::time::Instant;

use boring::ssl::SslContextBuilder;
use boring::ssl::SslMethod;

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
    }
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

/// A random connection ID.
pub fn random_cid() -> quiche::ConnectionId<'static> {
    let mut cid = vec![0; quiche::MAX_CONN_ID_LEN];
    boring::rand::rand_bytes(&mut cid).expect("no randomness");
    quiche::ConnectionId::from_vec(cid)
}
