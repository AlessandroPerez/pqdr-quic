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

//! A systematic erasure code over a client's first flight: an emulated
//! extension, not part of QUIC.
//!
//! The client sends its ClientHello's H datagrams unchanged, then pads its
//! first flight with parity datagrams instead of copies or undecryptable
//! junk. A server that decodes rebuilds the ClientHello from any H of the
//! first flight's datagrams; one that does not counts the parity toward its
//! amplification limit and discards it, as it does junk.
//!
//! The code is maximum-distance separable over GF(2^8): the parity
//! coefficients are a Cauchy matrix (every square submatrix of which is
//! invertible), its columns scaled so that the first parity datagram is the
//! XOR of the source datagrams.
//!
//! A parity datagram is as long as a source datagram (1200 bytes) and has the
//! form of a long-header Handshake packet. A client has no Handshake keys in
//! its first flight, so no genuine Handshake packet can be there; a server
//! that does not decode drops it as undecryptable. Later, a client's genuine
//! Handshake packets are addressed to the connection ID the server chose,
//! which the server keeps from the decoder, and are shorter than a
//! ClientHello datagram:
//!
//! ```text
//! byte 0            0xe0 | j, the parity datagram's index (0-15)
//! version, DCID, SCID   as in the source datagrams
//! Length            2-byte varint: the rest of the datagram
//! meta              0xa0 | (H - 1)
//! symbol            the parity of the source datagrams' bytes after their
//!                   Length field (packet number, protected payload, and
//!                   the zeros after the packet that pad the datagram)
//! ```
//!
//! The rest of a source datagram follows from its structure and the Initial
//! keys, which any server derives from the DCID (RFC 9001, section 5.2):
//! its header up to the Length field is the parity datagram's (version,
//! connection IDs) with an empty token; its packet number is its index; its
//! packet ends where the zeros begin; and the packet number length (in the
//! protected bits of its first byte) is the one with which the packet
//! authenticates, which also checks the rebuilt datagram. The decoder tells
//! which source a received datagram is by its packet number, read by
//! removing header protection, as a decoder inside a QUIC stack would.

use std::collections::HashMap;
use std::collections::VecDeque;
use std::time::Duration;
use std::time::Instant;

/// Source datagrams (ClientHello datagrams) a parity datagram can cover.
pub const MAX_SOURCES: usize = 4;

/// Parity datagrams per first flight.
pub const MAX_PARITY: usize = 16;

const META_MAGIC: u8 = 0xa0;

/// The shortest datagram that can carry a ClientHello (RFC 9000, 14.1), and
/// so the shortest parity datagram.
const MIN_DATAGRAM: usize = 1200;

/// QUIC v1's Initial salt (RFC 9001, section 5.2).
const INITIAL_SALT_V1: [u8; 20] = [
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4,
    0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a,
];

// GF(2^8) with the polynomial x^8 + x^4 + x^3 + x^2 + 1 (0x11d), generator 2.
static GF: ([u8; 512], [u8; 256]) = gf_tables();

const fn gf_tables() -> ([u8; 512], [u8; 256]) {
    let mut exp = [0u8; 512];
    let mut log = [0u8; 256];
    let mut x: u16 = 1;
    let mut i = 0;
    while i < 255 {
        exp[i] = x as u8;
        log[x as usize] = i as u8;
        x <<= 1;
        if x & 0x100 != 0 {
            x ^= 0x11d;
        }
        i += 1;
    }
    while i < 512 {
        exp[i] = exp[i - 255];
        i += 1;
    }
    (exp, log)
}

fn mul(a: u8, b: u8) -> u8 {
    if a == 0 || b == 0 {
        return 0;
    }
    GF.0[GF.1[a as usize] as usize + GF.1[b as usize] as usize]
}

fn inv(a: u8) -> u8 {
    assert!(a != 0, "0 has no inverse");
    GF.0[255 - GF.1[a as usize] as usize]
}

/// The coefficient of source datagram `i` in parity datagram `j`.
fn coef(j: usize, i: usize) -> u8 {
    // Cauchy: 1 / (x_j + y_i), x_j = MAX_SOURCES + j, y_i = i (distinct, and
    // disjoint from each other); column i scaled by x_0 + y_i, so that
    // parity datagram 0 is the XOR of the sources.
    let x = |j: usize| (MAX_SOURCES + j) as u8;
    let y = i as u8;
    mul(inv(x(j) ^ y), x(0) ^ y)
}

/// dst += c * src, byte by byte.
fn mul_add(dst: &mut [u8], src: &[u8], c: u8) {
    match c {
        0 => (),
        1 => dst.iter_mut().zip(src).for_each(|(d, s)| *d ^= s),
        _ => {
            let lc = GF.1[c as usize] as usize;
            for (d, &s) in dst.iter_mut().zip(src) {
                if s != 0 {
                    *d ^= GF.0[GF.1[s as usize] as usize + lc];
                }
            }
        },
    }
}

/// Inverts a square matrix over GF(2^8) (Gauss-Jordan).
fn invert(mut a: Vec<Vec<u8>>) -> Option<Vec<Vec<u8>>> {
    let n = a.len();
    let mut b: Vec<Vec<u8>> = (0..n)
        .map(|r| (0..n).map(|c| (r == c) as u8).collect())
        .collect();
    for col in 0..n {
        let pivot = (col..n).find(|&r| a[r][col] != 0)?;
        a.swap(col, pivot);
        b.swap(col, pivot);
        let p = inv(a[col][col]);
        for c in 0..n {
            a[col][c] = mul(a[col][c], p);
            b[col][c] = mul(b[col][c], p);
        }
        for r in 0..n {
            let f = a[r][col];
            if r != col && f != 0 {
                for c in 0..n {
                    a[r][c] ^= mul(f, a[col][c]);
                    b[r][c] ^= mul(f, b[col][c]);
                }
            }
        }
    }
    Some(b)
}

fn expand_label(secret: &[u8], label: &str, len: usize) -> Vec<u8> {
    // HKDF-Expand-Label (RFC 8446, section 7.1) with an empty context, for
    // outputs of at most one SHA-256 block.
    let label = format!("tls13 {label}");
    let mut info = vec![(len >> 8) as u8, len as u8, label.len() as u8];
    info.extend_from_slice(label.as_bytes());
    info.extend_from_slice(&[0, 1]);
    let t = boring::hash::hmac_sha256(secret, &info).expect("HMAC failed");
    t[..len].to_vec()
}

/// A client's Initial keys for a destination connection ID (RFC 9001,
/// section 5.2): what any server derives from the client's first packet.
struct InitialKeys {
    key: [u8; 16],
    iv: [u8; 12],
    hp: [u8; 16],
}

impl InitialKeys {
    fn client(dcid: &[u8]) -> InitialKeys {
        InitialKeys::derive(dcid, "client in")
    }

    /// The server's Initial keys for the client's first destination
    /// connection ID.
    fn server(dcid: &[u8]) -> InitialKeys {
        InitialKeys::derive(dcid, "server in")
    }

    fn derive(dcid: &[u8], label: &str) -> InitialKeys {
        let initial = boring::hash::hmac_sha256(&INITIAL_SALT_V1, dcid)
            .expect("HMAC failed");
        let client = expand_label(&initial, label, 32);
        InitialKeys {
            key: expand_label(&client, "quic key", 16).try_into().unwrap(),
            iv: expand_label(&client, "quic iv", 12).try_into().unwrap(),
            hp: expand_label(&client, "quic hp", 16).try_into().unwrap(),
        }
    }

    fn mask(&self, sample: &[u8]) -> [u8; 16] {
        let out = boring::symm::encrypt(
            boring::symm::Cipher::aes_128_ecb(),
            &self.hp,
            None,
            &sample[..16],
        )
        .expect("AES failed");
        out[..16].try_into().unwrap()
    }

    /// Whether the Initial packet of `length` bytes after `pn_offset` in `d`
    /// (header protection applied, packet number `pn` of `pn_len` bytes)
    /// authenticates.
    fn opens(
        &self, d: &[u8], pn_offset: usize, pn_len: usize, pn: u64, length: usize,
    ) -> bool {
        if length < pn_len + 16 || pn_offset + length > d.len() {
            return false;
        }
        let mask = self.mask(&d[pn_offset + 4..pn_offset + 20]);
        let mut aad = d[..pn_offset + pn_len].to_vec();
        aad[0] ^= mask[0] & 0x0f;
        for k in 0..pn_len {
            aad[pn_offset + k] ^= mask[1 + k];
        }
        let mut nonce = self.iv;
        for (k, b) in pn.to_be_bytes().iter().enumerate() {
            nonce[4 + k] ^= b;
        }
        let end = pn_offset + length;
        boring::symm::decrypt_aead(
            boring::symm::Cipher::aes_128_gcm(),
            &self.key,
            Some(&nonce),
            &aad,
            &d[pn_offset + pn_len..end - 16],
            &d[end - 16..end],
        )
        .is_ok()
    }
}

impl InitialKeys {
    /// The nonce of packet number `pn` (RFC 9001, section 5.3).
    fn nonce(&self, pn: u64) -> [u8; 12] {
        let mut nonce = self.iv;
        for (k, b) in pn.to_be_bytes().iter().enumerate() {
            nonce[4 + k] ^= b;
        }
        nonce
    }

    /// The frames of the Initial packet of `length` bytes after `pn_offset`
    /// in `d` (header protection applied), if it authenticates.
    fn open(
        &self, d: &[u8], pn_offset: usize, pn_len: usize, pn: u64, length: usize,
    ) -> Option<Vec<u8>> {
        if length < pn_len + 16 || pn_offset + length > d.len() {
            return None;
        }
        let mask = self.mask(&d[pn_offset + 4..pn_offset + 20]);
        let mut aad = d[..pn_offset + pn_len].to_vec();
        aad[0] ^= mask[0] & 0x0f;
        for k in 0..pn_len {
            aad[pn_offset + k] ^= mask[1 + k];
        }
        let end = pn_offset + length;
        boring::symm::decrypt_aead(
            boring::symm::Cipher::aes_128_gcm(),
            &self.key,
            Some(&self.nonce(pn)),
            &aad,
            &d[pn_offset + pn_len..end - 16],
            &d[end - 16..end],
        )
        .ok()
    }

    /// Writes into `d` the Initial packet with packet number `pn` (of
    /// `pn_len` bytes at `pn_offset`) and `frames`, protected: `d` already
    /// holds its header up to the packet number, whose first byte is
    /// `first`, unprotected.
    fn seal(
        &self, d: &mut [u8], first: u8, pn_offset: usize, pn_len: usize, pn: u64,
        frames: &[u8],
    ) {
        d[0] = first;
        for k in 0..pn_len {
            d[pn_offset + k] = (pn >> (8 * (pn_len - 1 - k))) as u8;
        }
        let mut tag = [0; 16];
        let ciphertext = boring::symm::encrypt_aead(
            boring::symm::Cipher::aes_128_gcm(),
            &self.key,
            Some(&self.nonce(pn)),
            &d[..pn_offset + pn_len],
            frames,
            &mut tag,
        )
        .expect("AES-GCM failed");
        let body = pn_offset + pn_len;
        d[body..body + frames.len()].copy_from_slice(&ciphertext);
        d[body + frames.len()..body + frames.len() + 16].copy_from_slice(&tag);
        let mask = self.mask(&d[pn_offset + 4..pn_offset + 20]);
        d[0] ^= mask[0] & 0x0f;
        for k in 0..pn_len {
            d[pn_offset + k] ^= mask[1 + k];
        }
    }
}

/// The client's Initial header protection key for a destination connection
/// ID.
pub fn client_initial_hp_key(dcid: &[u8]) -> [u8; 16] {
    InitialKeys::client(dcid).hp
}

fn varint(d: &[u8], off: usize) -> Option<(u64, usize)> {
    let first = *d.get(off)?;
    let len = 1 << (first >> 6);
    let bytes = d.get(off..off + len)?;
    let mut v = (first & 0x3f) as u64;
    for &b in &bytes[1..] {
        v = (v << 8) | b as u64;
    }
    Some((v, len))
}

/// A long header's packet type, the offset after its source connection ID,
/// and its destination connection ID.
fn long_header(d: &[u8]) -> Option<(u8, usize, &[u8])> {
    if d.len() < 7 || d[0] & 0x80 == 0 {
        return None;
    }
    let dcid_len = d[5] as usize;
    let dcid = d.get(6..6 + dcid_len)?;
    let scid_len = *d.get(6 + dcid_len)? as usize;
    let ids_end = 7 + dcid_len + scid_len;
    (d.len() >= ids_end).then_some(((d[0] >> 4) & 0x3, ids_end, dcid))
}

/// The length of the first QUIC packet in `d`: a long-header packet ends
/// where its Length field says, anything else takes the rest of the
/// datagram.
pub fn first_packet_len(d: &[u8]) -> usize {
    let end = || {
        let (ty, ids_end, _) = long_header(d)?;
        if u32::from_be_bytes(d[1..5].try_into().ok()?) == 0 || ty == 3 {
            // Version Negotiation and Retry have no Length field.
            return None;
        }
        let mut off = ids_end;
        if ty == 0 {
            let (token_len, n) = varint(d, off)?;
            off += n + token_len as usize;
        }
        let (length, n) = varint(d, off)?;
        Some(off + n + length as usize)
    };
    match end() {
        Some(e) if e <= d.len() => e,
        _ => d.len(),
    }
}

/// What a source datagram's header says, its protection removed.
struct Initial {
    token_len: u64,
    length: u64,
    length_len: usize,
    pn_offset: usize,
    /// The first byte, unprotected.
    first: u8,
    pn: u64,
}

fn read_initial(d: &[u8], keys: &InitialKeys) -> Option<Initial> {
    let (ty, ids_end, _) = long_header(d)?;
    if ty != 0 {
        return None;
    }
    let (token_len, token_len_len) = varint(d, ids_end)?;
    let length_off = ids_end + token_len_len + token_len as usize;
    let (length, length_len) = varint(d, length_off)?;
    let pn_offset = length_off + length_len;
    let mask = keys.mask(d.get(pn_offset + 4..pn_offset + 20)?);
    let first = d[0] ^ (mask[0] & 0x0f);
    let pn_len = (first & 0x03) as usize + 1;
    let mut pn = 0;
    for k in 0..pn_len {
        pn = (pn << 8) | (d[pn_offset + k] ^ mask[1 + k]) as u64;
    }
    Some(Initial {
        token_len,
        length,
        length_len,
        pn_offset,
        first,
        pn,
    })
}

/// The first packet number of a first flight's renumbered copies and
/// padding packets (`renumber`, `ping`). A client's own stack would give
/// them the next numbers; here they are made beside quiche, which numbers
/// its own later Initial packets (an acknowledgement, a retransmitted
/// ClientHello) from where the ClientHello ended and knows nothing of
/// these, so they start beyond any number it reaches before it discards its
/// Initial keys. RFC 9000 lets a sender skip packet numbers (section 12.3).
pub const FILL_PACKET_NUMBER: u64 = 16;

/// The Initial packet in ClientHello datagram `d`, again, under packet
/// number `pn`: the same frames (its part of the ClientHello) in a new
/// packet, as a retransmission carries them, and unlike a byte-identical
/// copy, which repeats the packet number (RFC 9000, section 12.3: "MUST
/// NOT"). `frames`: what the new packet carries instead (as long).
fn repacket(
    d: &[u8], pn: u64, frames: impl FnOnce(Vec<u8>) -> Vec<u8>,
) -> Result<Vec<u8>, String> {
    let (_, _, dcid) = long_header(d).ok_or("not a long-header packet")?;
    let keys = InitialKeys::client(dcid);
    let ini = read_initial(d, &keys).ok_or("not an Initial packet")?;
    let pn_len = (ini.first & 0x03) as usize + 1;
    if pn >> (8 * pn_len - 1) != 0 {
        return Err(format!("packet number {pn} needs more than {pn_len} bytes"));
    }
    let old = keys
        .open(d, ini.pn_offset, pn_len, ini.pn, ini.length as usize)
        .ok_or("the Initial packet does not authenticate")?;
    let len = old.len();
    let new = frames(old);
    assert_eq!(new.len(), len);
    let mut out = d.to_vec();
    keys.seal(&mut out, ini.first, ini.pn_offset, pn_len, pn, &new);
    Ok(out)
}

/// ClientHello datagram `d` as a new Initial packet with packet number `pn`
/// and the same CRYPTO data.
pub fn renumber(d: &[u8], pn: u64) -> Result<Vec<u8>, String> {
    repacket(d, pn, |frames| frames)
}

/// A datagram as long as ClientHello datagram `d` whose Initial packet, with
/// packet number `pn`, holds a PING frame and PADDING: padding that is a
/// valid packet (RFC 9000, section 8.1: "A client that sends padded
/// datagrams allows the server to send more data").
pub fn ping(d: &[u8], pn: u64) -> Result<Vec<u8>, String> {
    repacket(d, pn, |mut frames| {
        frames.fill(0);
        frames[0] = 0x01;
        frames
    })
}

/// The same without the PING: an Initial packet of PADDING frames only. It is
/// a valid packet that is not ack-eliciting, so that a server counts it and
/// owes no acknowledgement for it (RFC 9000, section 13.2.1).
pub fn padding(d: &[u8], pn: u64) -> Result<Vec<u8>, String> {
    repacket(d, pn, |mut frames| {
        frames.fill(0);
        frames
    })
}

fn put_varint(out: &mut Vec<u8>, v: u64) {
    match v {
        0..=0x3f => out.push(v as u8),
        0x40..=0x3fff =>
            out.extend_from_slice(&(0x4000 | v as u16).to_be_bytes()),
        0x4000..=0x3fff_ffff =>
            out.extend_from_slice(&(0x8000_0000 | v as u32).to_be_bytes()),
        _ => out.extend_from_slice(&(0xc000_0000_0000_0000 | v).to_be_bytes()),
    }
}

/// The frames of a server's Initial packet with every acknowledgement of a
/// packet number from FILL_PACKET_NUMBER on removed, and PADDING in its
/// place; `None` if there is none, or a frame it does not know.
fn without_fill_acks(frames: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(frames.len());
    let mut changed = false;
    let mut at = 0;
    while at < frames.len() {
        let start = at;
        let ty = frames[at];
        at += 1;
        match ty {
            // PADDING, PING.
            0x00 | 0x01 => (),

            // ACK, with ECN counts or without.
            0x02 | 0x03 => {
                let mut field = || {
                    let (v, len) = varint(frames, at)?;
                    at += len;
                    Some(v)
                };
                let largest = field()?;
                let delay = field()?;
                let count = field()?;
                let first = field()?;
                // Acknowledged ranges, inclusive, highest first.
                let mut ranges = vec![(largest.checked_sub(first)?, largest)];
                for _ in 0..count {
                    let gap = field()?;
                    let len = field()?;
                    let high = ranges.last()?.0.checked_sub(gap + 2)?;
                    ranges.push((high.checked_sub(len)?, high));
                }
                let ecn = if ty == 0x03 {
                    Some([field()?, field()?, field()?])
                } else {
                    None
                };

                let kept: Vec<(u64, u64)> = ranges
                    .iter()
                    .filter(|r| r.0 < FILL_PACKET_NUMBER)
                    .map(|r| (r.0, r.1.min(FILL_PACKET_NUMBER - 1)))
                    .collect();
                if kept == ranges {
                    out.extend_from_slice(&frames[start..at]);
                    continue;
                }
                changed = true;
                if let Some(&(low, high)) = kept.first() {
                    out.push(ty);
                    put_varint(&mut out, high);
                    put_varint(&mut out, delay);
                    put_varint(&mut out, kept.len() as u64 - 1);
                    put_varint(&mut out, high - low);
                    let mut above = low;
                    for &(low, high) in &kept[1..] {
                        put_varint(&mut out, above - high - 2);
                        put_varint(&mut out, high - low);
                        above = low;
                    }
                    for v in ecn.iter().flatten() {
                        put_varint(&mut out, *v);
                    }
                }
                continue;
            },

            // CRYPTO.
            0x06 => {
                let (_, len) = varint(frames, at)?;
                at += len;
                let (data, len) = varint(frames, at)?;
                at = at.checked_add(len + data as usize)?;
            },

            // CONNECTION_CLOSE (transport).
            0x1c => {
                for _ in 0..2 {
                    at += varint(frames, at)?.1;
                }
                let (reason, len) = varint(frames, at)?;
                at = at.checked_add(len + reason as usize)?;
            },

            _ => return None,
        }
        out.extend_from_slice(frames.get(start..at)?);
    }
    if !changed {
        return None;
    }
    // A shorter ACK frame leaves room: PADDING keeps the packet's length.
    out.resize(frames.len(), 0);
    Some(out)
}

/// The packet number that `truncated`, sent in `pn_len` bytes, stands for
/// when `largest` is the largest number received so far (RFC 9000,
/// Appendix A.3); the truncated number itself before any was received.
fn full_packet_number(
    largest: Option<u64>, truncated: u64, pn_len: usize,
) -> u64 {
    let Some(largest) = largest else {
        return truncated;
    };
    let expected = largest + 1;
    let win = 1u64 << (8 * pn_len);
    let half = win / 2;
    let candidate = (expected & !(win - 1)) | truncated;
    if candidate + half <= expected && candidate < (1u64 << 62) - win {
        candidate + win
    } else if candidate > expected + half && candidate >= win {
        candidate - win
    } else {
        candidate
    }
}

/// For a client that sent renumbered copies or padding packets beside
/// quiche (`renumber`, `ping`): removes, from the server's Initial packet at
/// the start of datagram `d`, the acknowledgements of those packets, which
/// quiche did not send itself and would treat as a protocol violation (RFC
/// 9000, section 13.1). `dcid`: the client's first destination connection
/// ID. `largest`: the largest packet number of the server's Initial packets
/// seen so far, which this updates: a server that does not start at zero
/// (ngtcp2) sends later numbers in fewer bytes than they need alone. Leaves
/// anything else untouched.
pub fn hide_fill_acks(
    d: &mut [u8], dcid: &[u8], largest: &mut Option<u64>,
) -> bool {
    let keys = InitialKeys::server(dcid);
    let Some(ini) = read_initial(d, &keys) else {
        return false;
    };
    let pn_len = (ini.first & 0x03) as usize + 1;
    let length = ini.length as usize;
    let pn = full_packet_number(*largest, ini.pn, pn_len);
    let Some(frames) = keys.open(d, ini.pn_offset, pn_len, pn, length) else {
        return false;
    };
    if largest.is_none_or(|l| pn > l) {
        *largest = Some(pn);
    }
    let Some(frames) = without_fill_acks(&frames) else {
        return false;
    };
    keys.seal(d, ini.first, ini.pn_offset, pn_len, pn, &frames);
    true
}

/// Parity datagram `j` of a first flight whose ClientHello datagrams are
/// `sources`, in the order sent. Fails if the sources are not the plain
/// Initial datagrams the code is defined for: equally long and at least
/// MIN_DATAGRAM, the same header
/// up to the Length field, no token, packet numbers 0 to H - 1, and nothing
/// but zeros after the packet.
pub fn encode(sources: &[Vec<u8>], j: usize) -> Result<Vec<u8>, String> {
    let h = sources.len();
    if !(1..=MAX_SOURCES).contains(&h) {
        return Err(format!("{h} source datagrams; at most {MAX_SOURCES}"));
    }
    if j >= MAX_PARITY {
        return Err(format!("parity datagram {j}; at most {MAX_PARITY}"));
    }
    let first = &sources[0];
    let (_, ids_end, dcid) =
        long_header(first).ok_or("the first datagram has no long header")?;
    let keys = InitialKeys::client(dcid);
    let len = first.len();
    if len < MIN_DATAGRAM {
        return Err(format!("{len}-byte datagrams; at least {MIN_DATAGRAM}"));
    }
    let hl = ids_end + 3;
    for (i, s) in sources.iter().enumerate() {
        let ini = read_initial(s, &keys)
            .ok_or(format!("datagram {i} is not an Initial packet"))?;
        if s.len() != len || s[1..ids_end] != first[1..ids_end] {
            return Err(format!("datagram {i} differs in length or header"));
        }
        let end = hl + ini.length as usize;
        if ini.token_len != 0 ||
            ini.length_len != 2 ||
            ini.pn_offset != hl ||
            end > len ||
            s[end..].iter().any(|&b| b != 0)
        {
            return Err(format!(
                "datagram {i} is not a tokenless packet padded with zeros"
            ));
        }
        if ini.pn != i as u64 || ini.first & 0x0c != 0 {
            return Err(format!("datagram {i} has packet number {}", ini.pn));
        }
    }

    let mut symbol = vec![0; len - hl];
    for (i, s) in sources.iter().enumerate() {
        mul_add(&mut symbol, &s[hl..], coef(j, i));
    }

    let mut out = Vec::with_capacity(len);
    out.push(0xe0 | j as u8);
    out.extend_from_slice(&first[1..ids_end]);
    out.extend_from_slice(&(0x4000 | (len - ids_end - 2) as u16).to_be_bytes());
    out.push(META_MAGIC | (h - 1) as u8);
    out.extend_from_slice(&symbol);
    debug_assert_eq!(out.len(), len);
    Ok(out)
}

/// Whether `d` is a parity datagram, with its index and H.
fn read_parity(d: &[u8]) -> Option<(usize, usize)> {
    let (ty, ids_end, _) = long_header(d)?;
    let (length, length_len) = varint(d, ids_end)?;
    let meta = *d.get(ids_end + length_len)?;
    let fits = ids_end + length_len + length as usize == d.len();
    let long_enough = d.len() >= MIN_DATAGRAM;
    ((ty == 2 || ty == 1) &&
        length_len == 2 &&
        fits &&
        long_enough &&
        meta & 0xfc == META_MAGIC)
        .then(|| ((d[0] & 0x0f) as usize, (meta & 0x03) as usize + 1))
}

/// How long the decoder holds an incomplete first flight: longer than a
/// client takes to resend a lost ClientHello datagram (RFC 9002's first
/// probe timeout is three times its 333 ms initial RTT). What it still holds
/// then is dropped.
pub const HOLD: Duration = Duration::from_secs(2);

/// How long it remembers a complete flight, which holds no datagrams, for
/// its count of rebuilt datagrams.
pub const KEEP: Duration = Duration::from_secs(30);

/// Bytes of datagrams held in all, sources and parity. Parity beyond it
/// passes on unheld, as at a server that does not decode.
pub const MAX_HELD_BYTES: usize = 16 << 20;

/// Bytes of parity held for flights none of whose Initial packets has
/// authenticated yet: all that forged parity for random connection IDs can
/// occupy.
pub const MAX_ORPHAN_BYTES: usize = 1 << 20;

/// First flights tracked, complete ones included.
pub const MAX_FLIGHTS: usize = 1 << 16;

/// A first flight being collected.
struct Flight {
    /// Derived once an Initial packet arrives or the flight can be decoded,
    /// not for parity alone.
    keys: Option<InitialKeys>,
    /// Source datagrams received, by packet number; only ones whose packet
    /// authenticates.
    sources: [Option<Vec<u8>>; MAX_SOURCES],
    /// Parity datagrams held back, in the order received.
    parity: Vec<Vec<u8>>,
    /// The number of source datagrams, from the first parity datagram.
    h: Option<usize>,
    /// Whether one of its Initial packets has authenticated.
    vouched: bool,
}

impl Flight {
    /// Bytes held, and of those, parity held without an authenticated
    /// Initial packet.
    fn bytes(&self) -> (usize, usize) {
        let parity: usize = self.parity.iter().map(Vec::len).sum();
        let sources: usize = self.sources.iter().flatten().map(Vec::len).sum();
        (sources + parity, if self.vouched { 0 } else { parity })
    }
}

struct Entry {
    /// The flight, and once complete, how many of its datagrams were rebuilt.
    state: Result<Flight, usize>,
    deadline: Instant,
}

/// The server side: sees every datagram before quiche does, and returns
/// what quiche should receive instead.
///
/// A source datagram passes at once. A parity datagram passes at once once
/// the ClientHello is complete; before, it is held back until the flight can
/// be decoded, then the held datagrams pass, the first ones replaced by the
/// rebuilt source datagrams, which are as long. So quiche counts exactly the
/// bytes that arrived toward its amplification limit, as it would without
/// the decoder, and receives the ClientHello once any H datagrams of the
/// first flight have arrived. A rebuilt datagram passes only if its packet
/// authenticates with the Initial keys.
///
/// What it holds is bounded: at most MAX_PARITY parity datagrams per flight,
/// for at most HOLD, within MAX_HELD_BYTES in all and MAX_ORPHAN_BYTES for
/// flights without an authenticated Initial packet. Parity it has no room
/// for passes on, and the server counts and drops it as one that does not
/// decode would.
#[derive(Default)]
pub struct Decoder {
    /// First flights by the client's original destination connection ID.
    flights: HashMap<Vec<u8>, Entry>,
    /// When incomplete and complete flights expire, in order.
    holding: VecDeque<(Instant, Vec<u8>)>,
    keeping: VecDeque<(Instant, Vec<u8>)>,
    held_bytes: usize,
    orphan_bytes: usize,

    /// Source datagrams rebuilt so far, and rebuilds that did not
    /// authenticate (none, unless the code or the format is broken).
    pub rebuilt: u64,
    pub failed: u64,
    /// Parity datagrams passed on unheld for lack of room, and dropped when
    /// their flight expired incomplete.
    pub unheld: u64,
    pub expired: u64,
}

impl Decoder {
    pub fn new() -> Decoder {
        Decoder::default()
    }

    /// The datagrams rebuilt for the connection whose original destination
    /// connection ID is `dcid`.
    pub fn rebuilt_for(&self, dcid: &[u8]) -> usize {
        match self.flights.get(dcid) {
            Some(Entry { state: Err(n), .. }) => *n,
            _ => 0,
        }
    }

    /// Bytes of datagrams held, and of those, parity held for flights
    /// without an authenticated Initial packet.
    pub fn held(&self) -> (usize, usize) {
        (self.held_bytes, self.orphan_bytes)
    }

    pub fn flights(&self) -> usize {
        self.flights.len()
    }

    pub fn on_datagram(&mut self, d: &[u8]) -> Vec<Vec<u8>> {
        self.on_datagram_at(d, Instant::now())
    }

    pub fn on_datagram_at(&mut self, d: &[u8], now: Instant) -> Vec<Vec<u8>> {
        self.expire(now);
        let Some((ty, _, dcid)) = long_header(d) else {
            return vec![d.to_vec()];
        };
        // Parity has the Handshake type or, with `--fill-type 0rtt`, the
        // 0-RTT type. A genuine 0-RTT packet that looks like parity (one in
        // 64 full-size ones) is held like it, and passes on unchanged when
        // the flight completes: no rebuilt packet authenticates without the
        // parity that was meant.
        let parity = if ty == 2 || ty == 1 {
            read_parity(d)
        } else {
            None
        };
        if ty != 0 && parity.is_none() {
            return vec![d.to_vec()];
        }

        let room = MAX_HELD_BYTES - self.held_bytes;
        let orphan_room = MAX_ORPHAN_BYTES - self.orphan_bytes;
        if !self.flights.contains_key(dcid) &&
            (self.flights.len() >= MAX_FLIGHTS ||
                parity.is_some() && d.len() > orphan_room.min(room))
        {
            self.unheld += parity.is_some() as u64;
            return vec![d.to_vec()];
        }
        let entry = self.flights.entry(dcid.to_vec()).or_insert_with(|| {
            self.holding.push_back((now + HOLD, dcid.to_vec()));
            Entry {
                state: Ok(Flight {
                    keys: None,
                    sources: Default::default(),
                    parity: Vec::new(),
                    h: None,
                    vouched: false,
                }),
                deadline: now + HOLD,
            }
        });
        let Ok(flight) = entry.state.as_mut() else {
            // Complete.
            return vec![d.to_vec()];
        };
        let before = flight.bytes();

        let mut out = Vec::new();
        let mut done = None;
        if let Some((_, h)) = parity {
            if flight.h.is_some_and(|known| known != h) ||
                flight.parity.len() >= MAX_PARITY ||
                d.len() > room ||
                !flight.vouched && d.len() > orphan_room
            {
                self.unheld += 1;
                return vec![d.to_vec()];
            }
            flight.h = Some(h);
            flight.parity.push(d.to_vec());
        } else {
            out.push(d.to_vec());
            let keys: &InitialKeys =
                flight.keys.get_or_insert_with(|| InitialKeys::client(dcid));
            let pn = read_initial(d, keys)
                .filter(|ini| {
                    let pn_len = (ini.first & 0x03) as usize + 1;
                    keys.opens(
                        d,
                        ini.pn_offset,
                        pn_len,
                        ini.pn,
                        ini.length as usize,
                    )
                })
                .map(|ini| ini.pn as usize);
            match pn {
                Some(pn) if pn < flight.h.unwrap_or(MAX_SOURCES) => {
                    flight.vouched = true;
                    if d.len() <= room {
                        flight.sources[pn] = Some(d.to_vec());
                    }
                },

                // Not from the first flight (a retransmission): decoding no
                // longer matters.
                Some(_) => {
                    out.append(&mut flight.parity);
                    done = Some(0);
                },

                // Does not authenticate, so quiche drops it too.
                None => return out,
            }
        }

        if let (None, Some(h)) = (done, flight.h) {
            let missing: Vec<usize> =
                (0..h).filter(|&i| flight.sources[i].is_none()).collect();
            if missing.len() <= flight.parity.len() {
                if flight.keys.is_none() {
                    flight.keys = Some(InitialKeys::client(dcid));
                }
                let rebuilt = rebuild(flight, h, &missing);
                let n = rebuilt.len();
                self.rebuilt += n as u64;
                self.failed += (missing.len() - n) as u64;
                let mut held = std::mem::take(&mut flight.parity);
                held.splice(..n, rebuilt);
                out.append(&mut held);
                done = Some(n);
            }
        }

        let after = if done.is_some() {
            (0, 0)
        } else {
            flight.bytes()
        };
        self.held_bytes = self.held_bytes + after.0 - before.0;
        self.orphan_bytes = self.orphan_bytes + after.1 - before.1;
        if let Some(n) = done {
            entry.state = Err(n);
            entry.deadline = now + KEEP;
            self.keeping.push_back((entry.deadline, dcid.to_vec()));
        }
        out
    }

    /// Forgets the flights whose time is up, dropping what they hold.
    fn expire(&mut self, now: Instant) {
        for queue in [&mut self.holding, &mut self.keeping] {
            while queue.front().is_some_and(|(t, _)| *t <= now) {
                let (t, dcid) = queue.pop_front().unwrap();
                if !self.flights.get(&dcid).is_some_and(|e| e.deadline == t) {
                    continue;
                }
                if let Some(Entry { state: Ok(f), .. }) =
                    self.flights.remove(&dcid)
                {
                    let (held, orphan) = f.bytes();
                    self.held_bytes -= held;
                    self.orphan_bytes -= orphan;
                    self.expired += f.parity.len() as u64;
                }
            }
        }
    }
}

/// The missing source datagrams, from the first parity datagrams held; only
/// those whose packet authenticates.
fn rebuild(flight: &Flight, h: usize, missing: &[usize]) -> Vec<Vec<u8>> {
    let m = missing.len();
    if m == 0 {
        return Vec::new();
    }
    let parity = &flight.parity[..m];
    let (_, ids_end, _) = long_header(&parity[0]).unwrap();
    let len = parity[0].len();
    let hl = ids_end + 3;
    if len < hl + 20 {
        return Vec::new();
    }

    // Each parity symbol less the sources that arrived.
    let mut rhs: Vec<Vec<u8>> = Vec::with_capacity(m);
    let mut a: Vec<Vec<u8>> = Vec::with_capacity(m);
    for p in parity {
        let j = (p[0] & 0x0f) as usize;
        let mut r = p[hl..].to_vec();
        for i in (0..h).filter(|i| !missing.contains(i)) {
            let s = flight.sources[i].as_ref().unwrap();
            if s.len() != len {
                return Vec::new();
            }
            mul_add(&mut r, &s[hl..], coef(j, i));
        }
        rhs.push(r);
        a.push(missing.iter().map(|&i| coef(j, i)).collect());
    }
    let a_inv = invert(a).expect("a Cauchy submatrix is invertible");

    (0..m)
        .filter_map(|t| {
            let mut s = Vec::with_capacity(len);
            s.push(0);
            s.extend_from_slice(&parity[0][1..ids_end]);
            s.extend_from_slice(&[0, 0, 0]);
            let mut payload = vec![0; len - hl];
            for (k, r) in rhs.iter().enumerate() {
                mul_add(&mut payload, r, a_inv[t][k]);
            }
            s.extend_from_slice(&payload);
            restore_header(
                &mut s,
                hl,
                missing[t] as u64,
                flight.keys.as_ref().unwrap(),
            )
            .then_some(s)
        })
        .collect()
}

/// Fills in a rebuilt datagram's first byte and Length field, which the code
/// leaves out: the packet number length and the packet's end (the datagram
/// is zeros after it) are whichever authenticate with packet number `pn`.
fn restore_header(s: &mut [u8], hl: usize, pn: u64, keys: &InitialKeys) -> bool {
    let mask = keys.mask(&s[hl + 4..hl + 20]);
    let last = s.iter().rposition(|&b| b != 0).unwrap_or(0) + 1;
    for end in last.max(hl + 20)..=s.len() {
        let length = end - hl;
        s[hl - 2..hl].copy_from_slice(&(0x4000 | length as u16).to_be_bytes());
        for pn_len in 1..=4 {
            let mut value = 0;
            for k in 0..pn_len {
                value = (value << 8) | (s[hl + k] ^ mask[1 + k]) as u64;
            }
            if value != pn {
                continue;
            }
            s[0] = (0xc0 | (pn_len - 1) as u8) ^ (mask[0] & 0x0f);
            if keys.opens(s, hl, pn_len, pn, length) {
                return true;
            }
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn initial_hp_key_rfc9001() {
        // RFC 9001, appendix A.1.
        assert_eq!(
            client_initial_hp_key(&hex("8394c8f03e515708")).to_vec(),
            hex("9f50449e04a0e810283a1e9933adedd2")
        );
    }

    #[test]
    fn field() {
        for a in 1..=255u8 {
            assert_eq!(mul(a, inv(a)), 1);
        }
        assert_eq!(mul(0x80, 2), 0x1d);
    }

    #[test]
    fn first_parity_is_xor() {
        for i in 0..MAX_SOURCES {
            assert_eq!(coef(0, i), 1);
        }
    }

    #[test]
    fn every_square_submatrix_is_invertible() {
        // MDS: any m parity rows and m source columns.
        fn subsets(n: usize, k: usize) -> Vec<Vec<usize>> {
            (0..1u32 << n)
                .filter(|s| s.count_ones() as usize == k)
                .map(|s| (0..n).filter(|i| s & (1 << i) != 0).collect())
                .collect()
        }
        for m in 1..=MAX_SOURCES {
            for rows in subsets(MAX_PARITY, m) {
                for cols in subsets(MAX_SOURCES, m) {
                    let a = rows
                        .iter()
                        .map(|&j| cols.iter().map(|&i| coef(j, i)).collect())
                        .collect();
                    assert!(invert(a).is_some(), "{rows:?} x {cols:?}");
                }
            }
        }
    }

    /// The datagrams of a real ClientHello from quiche, padded with ALPN
    /// names to `alpn` extra bytes.
    fn client_hello(alpn: usize) -> Vec<Vec<u8>> {
        let tls = crate::tls_context("X25519MLKEM768", "mldsa44");
        let mut config = quiche::Config::with_boring_ssl_ctx_builder(
            quiche::PROTOCOL_VERSION,
            tls,
        )
        .unwrap();
        let mut protos = vec![b"h3".to_vec()];
        let mut extra = 0;
        while extra < alpn {
            protos.push(vec![b'x'; 200]);
            extra += 201;
        }
        let protos: Vec<&[u8]> = protos.iter().map(|p| p.as_slice()).collect();
        config.set_application_protos(&protos).unwrap();
        let scid = crate::random_cid();
        let addr = "127.0.0.1:4433".parse().unwrap();
        let mut conn =
            quiche::connect(Some("localhost"), &scid, addr, addr, &mut config)
                .unwrap();
        let mut out = vec![0; 1350];
        let mut dgrams = Vec::new();
        while let Ok((len, _)) = conn.send(&mut out) {
            dgrams.push(out[..len].to_vec());
        }
        dgrams
    }

    fn every_loss_pattern(h_expected: usize, alpn: usize, parity: usize) {
        let sources = client_hello(alpn);
        assert_eq!(sources.len(), h_expected);
        let mut flight = sources.clone();
        for j in 0..parity {
            let p = encode(&sources, j).unwrap();
            assert_eq!(p.len(), sources[0].len());
            assert_eq!(read_parity(&p), Some((j, sources.len())));
            flight.push(p);
        }

        let n = flight.len();
        for arrived in 0..1u32 << n {
            let mut dec = Decoder::new();
            let mut delivered = Vec::new();
            for (k, d) in flight.iter().enumerate() {
                if arrived & (1 << k) != 0 {
                    delivered.extend(dec.on_datagram(d));
                }
            }
            let count = arrived.count_ones() as usize;
            let got = |s: &Vec<u8>| delivered.contains(s);
            if count >= sources.len() {
                assert!(sources.iter().all(got), "pattern {arrived:b}");
                // As many datagrams, as long, as arrived.
                assert_eq!(delivered.len(), count, "pattern {arrived:b}");
            } else {
                // Nothing to decode with: the sources that arrived pass,
                // the parity waits.
                let passed = (0..sources.len())
                    .filter(|&i| arrived & (1 << i) != 0)
                    .count();
                assert_eq!(delivered.len(), passed, "pattern {arrived:b}");
            }
        }
    }

    #[test]
    fn two_datagram_client_hello() {
        every_loss_pattern(2, 0, 6);
    }

    #[test]
    fn three_datagram_client_hello() {
        every_loss_pattern(3, 1200, 5);
    }

    #[test]
    fn passes_a_client_handshake_ack() {
        // A client's Handshake packet after the handshake: its protected
        // packet number byte can look like a parity marker (one time in 64),
        // but it is shorter than a parity datagram.
        for rest in 1..60 {
            let mut d = vec![0xe0, 0, 0, 0, 1, 20];
            d.extend_from_slice(&[7; 20]);
            d.push(20);
            d.extend_from_slice(&[9; 20]);
            d.extend_from_slice(&(0x4000u16 | rest).to_be_bytes());
            d.push(META_MAGIC);
            d.extend_from_slice(&vec![0x55; rest as usize - 1]);
            let mut dec = Decoder::new();
            assert_eq!(dec.on_datagram(&d), vec![d.clone()], "{rest}");
        }
    }

    #[test]
    fn passes_everything_else() {
        let mut dec = Decoder::new();
        let short = vec![0x40; 50];
        assert_eq!(dec.on_datagram(&short), vec![short.clone()]);
        let sources = client_hello(0);
        let p0 = encode(&sources, 0).unwrap();
        // Complete flight: later parity passes untouched.
        for s in &sources {
            assert_eq!(dec.on_datagram(s), vec![s.clone()]);
        }
        assert_eq!(dec.on_datagram(&p0), vec![p0.clone()]);
        assert_eq!(dec.rebuilt, 0);
    }

    /// What an unmodified quiche server sends in reply to `arrived`, the
    /// datagrams of a first flight that got through, with or without the
    /// decoder in front of it.
    fn server_reply(arrived: &[Vec<u8>], decode: bool) -> usize {
        use boring::ssl::SslFiletype;
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../work/certs-webpki/mldsa44");
        let mut tls = crate::tls_context("X25519MLKEM768", "mldsa44");
        tls.set_certificate_chain_file(dir.join("chain.pem"))
            .unwrap();
        tls.set_private_key_file(dir.join("leaf.key"), SslFiletype::PEM)
            .unwrap();
        let mut config = quiche::Config::with_boring_ssl_ctx_builder(
            quiche::PROTOCOL_VERSION,
            tls,
        )
        .unwrap();
        config.set_application_protos(&[b"h3"]).unwrap();
        config.set_initial_congestion_window_packets(30);
        let addr = "127.0.0.1:4433".parse().unwrap();
        let mut conn =
            quiche::accept(&crate::random_cid(), None, addr, addr, &mut config)
                .unwrap();
        let mut dec = Decoder::new();
        for d in arrived {
            let delivered = if decode {
                dec.on_datagram(d)
            } else {
                vec![d.clone()]
            };
            for mut d in delivered {
                let info = quiche::RecvInfo {
                    from: addr,
                    to: addr,
                };
                let _ = conn.recv(&mut d, info);
            }
        }
        let mut out = vec![0; 1350];
        let mut sent = 0;
        while let Ok((len, _)) = conn.send(&mut out) {
            sent += len;
        }
        sent
    }

    #[test]
    fn quiche_answers_a_rebuilt_client_hello() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../work/certs-webpki/mldsa44");
        if !dir.exists() {
            eprintln!("skipped: no {} (gen_certs.sh)", dir.display());
            return;
        }
        let sources = client_hello(0);
        let p: Vec<Vec<u8>> =
            (0..4).map(|j| encode(&sources, j).unwrap()).collect();
        let whole = vec![
            sources[0].clone(),
            sources[1].clone(),
            p[0].clone(),
            p[1].clone(),
        ];
        let full = server_reply(&whole, true);
        // Three times the 4,800 bytes received: the ServerHello and as much
        // of the rest of the flight as the limit allows.
        assert!(full > 12_000, "{full}");

        // The second ClientHello datagram lost: rebuilt, the same reply.
        let lost = vec![sources[0].clone(), p[0].clone(), p[1].clone()];
        assert_eq!(server_reply(&lost, true), full - 3 * 1200);
        let mut dec = Decoder::new();
        for d in &lost {
            dec.on_datagram(d);
        }
        let (_, _, dcid) = long_header(&sources[0]).unwrap();
        assert_eq!((dec.rebuilt_for(dcid), dec.failed), (1, 0));
        // Both lost, from two parity datagrams other than the XOR.
        let both = vec![p[2].clone(), p[3].clone()];
        assert!(server_reply(&both, true) > 5_000);

        // A server that does not decode: the ClientHello is incomplete.
        assert!(server_reply(&lost, false) < 1_500);

        // Parity with the 0-RTT type decodes alike.
        let retyped: Vec<Vec<u8>> = lost
            .iter()
            .map(|d| {
                let mut d = d.clone();
                if d[0] & 0x30 == 0x20 {
                    d[0] = (d[0] & !0x30) | 0x10;
                }
                d
            })
            .collect();
        assert_ne!(retyped, lost);
        assert_eq!(server_reply(&retyped, true), full - 3 * 1200);
    }

    /// Renumbered copies are packets of their own: quiche assembles the
    /// ClientHello from whichever arrive, in any order, and counts each.
    #[test]
    fn quiche_answers_renumbered_copies() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../work/certs-webpki/mldsa44");
        if !dir.exists() {
            eprintln!("skipped: no {} (gen_certs.sh)", dir.display());
            return;
        }
        let sources = client_hello(0);
        let copy = |j: usize| {
            renumber(&sources[j % 2], FILL_PACKET_NUMBER + j as u64).unwrap()
        };
        assert_ne!(copy(0), sources[0]);
        assert_eq!(copy(0).len(), sources[0].len());
        // A copy cannot take a packet number its length field cannot hold.
        assert!(renumber(&sources[0], 200).is_err());

        let whole = vec![sources[0].clone(), sources[1].clone(), copy(0)];
        let full = server_reply(&whole, false);
        assert!(full > 9_000, "{full}");
        // An original lost, or both, and the copies out of order: the same
        // reply for the same bytes.
        let lost = vec![sources[1].clone(), copy(0), copy(1)];
        assert_eq!(server_reply(&lost, false), full);
        let only = vec![copy(3), copy(1), copy(0)];
        assert_eq!(server_reply(&only, false), full);
        // A byte-identical copy is counted too, but replaces nothing new.
        let dup = vec![sources[0].clone(), sources[0].clone(), copy(1)];
        assert_eq!(server_reply(&dup, false), full);

        // A padding packet is counted and carries nothing.
        let pad = ping(&sources[0], FILL_PACKET_NUMBER).unwrap();
        assert_eq!(pad.len(), sources[0].len());
        let padded = vec![sources[0].clone(), sources[1].clone(), pad.clone()];
        assert_eq!(server_reply(&padded, false), full);
        assert!(server_reply(&[sources[0].clone(), pad], false) < 1_500);

        // So is one of PADDING frames only.
        let pad = padding(&sources[0], FILL_PACKET_NUMBER).unwrap();
        assert_eq!(pad.len(), sources[0].len());
        let padded = vec![sources[0].clone(), sources[1].clone(), pad];
        assert_eq!(server_reply(&padded, false), full);
    }

    #[test]
    fn fill_acks_are_hidden() {
        // ACK of 16-19 and 0-1, delay 5, then a CRYPTO frame of 3 bytes.
        let frames = [0x02, 19, 5, 1, 3, 13, 1, 0x06, 0, 3, 7, 8, 9, 0, 0];
        let kept = without_fill_acks(&frames).unwrap();
        assert_eq!(kept, [0x02, 1, 5, 0, 1, 0x06, 0, 3, 7, 8, 9, 0, 0, 0, 0]);
        // Only fill packets acknowledged: no ACK frame is left.
        let only = [0x02, 17, 5, 0, 1, 0x01];
        assert_eq!(without_fill_acks(&only).unwrap(), [0x01, 0, 0, 0, 0, 0]);
        // A range that straddles the boundary is cut; ECN counts stay.
        let across = [0x03, 17, 0, 0, 17, 1, 2, 3];
        assert_eq!(without_fill_acks(&across).unwrap(), [
            0x03, 15, 0, 0, 15, 1, 2, 3
        ]);
        // Nothing to hide, and a frame it does not know.
        assert!(without_fill_acks(&[0x02, 1, 5, 0, 1]).is_none());
        assert!(without_fill_acks(&[0x02, 17, 5, 0, 1, 0x08]).is_none());

        // In a packet: the datagram changes only if it had such an ACK, and
        // still authenticates.
        let dcid = [7u8; 8];
        let keys = InitialKeys::server(&dcid);
        let mut d = vec![0xc0, 0, 0, 0, 1, 0, 0, 0, 0x40, 0x40];
        let pn_offset = d.len();
        d.resize(pn_offset + 0x40 + 30, 0);
        let mut body = frames.to_vec();
        body.resize(0x40 - 1 - 16, 0);
        keys.seal(&mut d, 0xc0, pn_offset, 1, 2, &body);
        let tail = d[pn_offset + 0x40..].to_vec();
        let mut largest = None;
        assert!(hide_fill_acks(&mut d, &dcid, &mut largest));
        assert_eq!(largest, Some(2));
        assert_eq!(d[pn_offset + 0x40..], tail[..]);
        let ini = read_initial(&d, &keys).unwrap();
        let opened = keys.open(&d, ini.pn_offset, 1, ini.pn, 0x40).unwrap();
        assert_eq!(opened[..5], [0x02, 1, 5, 0, 1]);
        assert_eq!(ini.pn, 2);
        assert!(!hide_fill_acks(&mut d, &dcid, &mut largest));

        // A server whose numbers do not start at zero sends a later one in
        // one byte: it opens only against the largest seen.
        let pn = 0x7e0a_1b2c_u64;
        keys.seal(&mut d, 0xc0, pn_offset, 1, pn + 3, &body);
        assert!(!hide_fill_acks(&mut d, &dcid, &mut None));
        let mut largest = Some(pn);
        assert!(hide_fill_acks(&mut d, &dcid, &mut largest));
        assert_eq!(largest, Some(pn + 3));
        assert_eq!(full_packet_number(Some(0xa82f30ea), 0x9b32, 2), 0xa82f9b32);
    }

    /// The decoder's cost on a server: encoding a parity datagram (client),
    /// and passing a whole first flight through a fresh decoder (server),
    /// with nothing lost and with as many source datagrams lost as the
    /// parity can repair. Each pass includes deriving the Initial keys and
    /// authenticating what it rebuilds. Run alone, on an idle machine:
    /// cargo test --release decoder_timing -- --ignored --nocapture
    #[test]
    #[ignore]
    fn decoder_timing() {
        use std::time::Instant;
        const N: u32 = 2_000;
        for (h, alpn, flight_len) in [
            (2, 0, 4),
            (2, 0, 6),
            (2, 0, 10),
            (3, 1200, 6),
            (3, 1200, 10),
        ] {
            let sources = client_hello(alpn);
            assert_eq!(sources.len(), h);
            let parity = flight_len - h;

            let t = Instant::now();
            for _ in 0..N {
                std::hint::black_box(encode(&sources, parity - 1).unwrap());
            }
            let enc = t.elapsed().as_secs_f64() * 1e6 / N as f64;

            let mut flight = sources.clone();
            for j in 0..parity {
                flight.push(encode(&sources, j).unwrap());
            }
            let lost = h.min(parity);
            let median = |skip: usize| {
                let mut v: Vec<f64> = (0..N)
                    .map(|_| {
                        let t = Instant::now();
                        let mut dec = Decoder::new();
                        let mut out = 0;
                        for d in &flight[skip..] {
                            out += dec.on_datagram(d).len();
                        }
                        std::hint::black_box(out);
                        assert_eq!(dec.rebuilt as usize, skip);
                        t.elapsed().as_secs_f64() * 1e6
                    })
                    .collect();
                v.sort_by(|a, b| a.partial_cmp(b).unwrap());
                v[v.len() / 2]
            };
            let none = median(0);
            let worst = median(lost);
            println!(
                "H={h} C={flight_len}: encode one parity datagram {enc:.1} us; \
                 decoder pass, nothing lost {none:.1} us, {lost} lost and \
                 rebuilt {worst:.1} us (median of {N})"
            );
        }
    }

    /// The parity datagram `p` for another, random destination connection
    /// ID of the same length: what a flood of forged parity looks like.
    fn forged(p: &[u8]) -> Vec<u8> {
        let mut f = p.to_vec();
        let len = f[5] as usize;
        boring::rand::rand_bytes(&mut f[6..6 + len]).unwrap();
        f
    }

    #[test]
    fn holds_within_bounds_and_expires() {
        let sources = client_hello(0);
        let p: Vec<Vec<u8>> =
            (0..2).map(|j| encode(&sources, j).unwrap()).collect();
        let t0 = Instant::now();

        // Parity ahead of its Initial is held, as an orphan, then dropped
        // when the flight expires.
        let mut dec = Decoder::new();
        assert!(dec.on_datagram_at(&p[0], t0).is_empty());
        assert_eq!(dec.held(), (1200, 1200));
        dec.on_datagram_at(&[0x40; 50], t0 + HOLD);
        assert_eq!((dec.held(), dec.flights(), dec.expired), ((0, 0), 0, 1));

        // An Initial that authenticates vouches for the flight: its parity
        // no longer counts as an orphan. (Three source datagrams, so that
        // one parity and one source do not yet decode.)
        let three = client_hello(1200);
        let q: Vec<Vec<u8>> =
            (0..2).map(|j| encode(&three, j).unwrap()).collect();
        let mut dec = Decoder::new();
        dec.on_datagram_at(&q[0], t0);
        assert_eq!(dec.held(), (1200, 1200));
        dec.on_datagram_at(&three[0], t0);
        assert_eq!(dec.held(), (2400, 0));
        // One that does not authenticate is passed on, not held.
        let mut bad = three[1].clone();
        let last = bad.len() - 1;
        bad[last] ^= 1;
        assert_eq!(dec.on_datagram_at(&bad, t0), vec![bad.clone()]);
        assert_eq!(dec.held(), (2400, 0));
        // Decoded: nothing held; the flight is remembered for KEEP.
        assert_eq!(dec.on_datagram_at(&q[1], t0).len(), 2);
        assert_eq!((dec.held(), dec.rebuilt), ((0, 0), 2));
        dec.on_datagram_at(&[0x40; 50], t0 + KEEP);
        assert_eq!(dec.flights(), 0);

        // Forged parity fills the orphan pool and no more; an honest flight
        // whose Initial arrives first still decodes.
        let mut dec = Decoder::new();
        for _ in 0..10_000 {
            dec.on_datagram_at(&forged(&p[0]), t0);
        }
        assert!(dec.held().1 <= MAX_ORPHAN_BYTES);
        assert!(dec.unheld > 9_000);
        dec.on_datagram_at(&sources[0], t0);
        // The parity datagram comes out as the rebuilt second datagram.
        assert_eq!(dec.on_datagram_at(&p[0], t0), vec![sources[1].clone()]);
        assert_eq!(dec.rebuilt, 1);
    }

    /// A flood of forged parity for random connection IDs: the decoder's
    /// cost per datagram and what it holds, and whether honest flights
    /// still decode, with their parity behind or ahead of their Initial.
    /// cargo test --release decoder_flood -- --ignored --nocapture
    #[test]
    #[ignore]
    fn decoder_flood() {
        const N: usize = 2_000_000;
        // Forged datagrams per second: 9.6 Gbit/s of 1,200-byte datagrams.
        const RATE: u64 = 1_000_000;
        let sources = client_hello(0);
        let p: Vec<Vec<u8>> =
            (0..2).map(|j| encode(&sources, j).unwrap()).collect();
        // Each forged datagram with a connection ID of its own.
        let mut flood = p[0].clone();
        let cid_end = 6 + flood[5] as usize;
        // Honest flights, each with its own connection ID, that lost their
        // second ClientHello datagram: the first datagram and one parity.
        let honest: Vec<(Vec<u8>, Vec<u8>)> = (0..N / 10_000)
            .map(|_| {
                let s = client_hello(0);
                let p0 = encode(&s, 0).unwrap();
                (s[0].clone(), p0)
            })
            .collect();

        let t0 = Instant::now();
        let mut dec = Decoder::new();
        let mut max_held = (0, 0);
        let mut max_flights = 0;
        let (mut behind, mut ahead) = ((0, 0), (0, 0));
        let start = Instant::now();
        for i in 0..N {
            let now = t0 + Duration::from_nanos(i as u64 * 1_000_000_000 / RATE);
            flood[cid_end - 8..cid_end]
                .copy_from_slice(&(i as u64).to_be_bytes());
            dec.on_datagram_at(&flood, now);
            if i % 10_000 == 0 {
                max_held = max_held.max(dec.held());
                max_flights = max_flights.max(dec.flights());
                let (s0, p0) = &honest[i / 10_000];
                let rebuilt = dec.rebuilt;
                // Parity behind the Initial, then ahead of it.
                if i % 20_000 == 0 {
                    dec.on_datagram_at(s0, now);
                    dec.on_datagram_at(p0, now);
                    behind.1 += 1;
                    behind.0 += (dec.rebuilt > rebuilt) as u32;
                } else {
                    dec.on_datagram_at(p0, now);
                    dec.on_datagram_at(s0, now);
                    ahead.1 += 1;
                    ahead.0 += (dec.rebuilt > rebuilt) as u32;
                }
            }
        }
        let ns = start.elapsed().as_nanos() as f64 / N as f64;
        println!(
            "{N} forged parity datagrams at {RATE}/s: {ns:.0} ns each; held at \
             most {} bytes ({} without an Initial), {max_flights} flights; \
             honest flights decoded: parity behind the Initial {}/{}, ahead \
             {}/{}",
            max_held.0, max_held.1, behind.0, behind.1, ahead.0, ahead.1
        );
    }
    /// A flood of spoofed flights that vouch for their parity with valid
    /// Initial packets, which anyone can make, since Initial keys follow
    /// from the connection ID: each a ClientHello's first datagram and
    /// forged parity that claims MAX_SOURCES datagrams, so that the decoder
    /// holds as much as it can before it tries to decode. Per rate, the
    /// decoder's cost per datagram, what it holds, and the share of honest
    /// flights (second datagram lost, parity behind the Initial) that it
    /// still rebuilds once the flood has run for HOLD.
    /// cargo test --release decoder_vouched_flood -- --ignored --nocapture
    #[test]
    #[ignore]
    fn decoder_vouched_flood() {
        // One configuration for every ClientHello: building a TLS context
        // per connection would dominate the setup.
        let tls = crate::tls_context("X25519MLKEM768", "mldsa44");
        let mut config = quiche::Config::with_boring_ssl_ctx_builder(
            quiche::PROTOCOL_VERSION,
            tls,
        )
        .unwrap();
        config
            .set_application_protos(quiche::h3::APPLICATION_PROTOCOL)
            .unwrap();
        let addr = "127.0.0.1:4433".parse().unwrap();
        let mut hello = || {
            let scid = crate::random_cid();
            let mut conn = quiche::connect(
                Some("localhost"),
                &scid,
                addr,
                addr,
                &mut config,
            )
            .unwrap();
            let mut out = vec![0; 1350];
            let mut dgrams = Vec::new();
            while let Ok((len, _)) = conn.send(&mut out) {
                dgrams.push(out[..len].to_vec());
            }
            dgrams
        };

        const SECONDS: u64 = 4;
        // Honest flights per second.
        const HONEST: u64 = 100;
        for rate in [1_000u64, 2_000, 4_000, 6_000, 10_000] {
            // Spoofed flights: an Initial and MAX_SOURCES - 2 parity
            // datagrams with its connection ID, one short of what the
            // decoder needs to try to decode (and drop) it.
            let n = (rate * SECONDS) as usize;
            let spoofed: Vec<Vec<Vec<u8>>> = (0..n)
                .map(|_| {
                    let s = hello();
                    let mut flight = vec![s[0].clone()];
                    for j in 0..MAX_SOURCES - 2 {
                        let mut p = encode(&s, j).unwrap();
                        let (_, ids_end, _) = long_header(&p).unwrap();
                        p[ids_end + 2] = META_MAGIC | (MAX_SOURCES - 1) as u8;
                        boring::rand::rand_bytes(&mut p[ids_end + 3..]).unwrap();
                        flight.push(p);
                    }
                    flight
                })
                .collect();
            let honest: Vec<(Vec<u8>, Vec<u8>)> = (0..HONEST * SECONDS)
                .map(|_| {
                    let s = hello();
                    let p0 = encode(&s, 0).unwrap();
                    (s[0].clone(), p0)
                })
                .collect();

            let t0 = Instant::now();
            let mut dec = Decoder::new();
            let mut max_held = (0, 0);
            let mut decoded = (0u32, 0u32);
            let mut datagrams = 0u64;
            let start = Instant::now();
            let per_honest = n / honest.len();
            for (i, flight) in spoofed.iter().enumerate() {
                let now =
                    t0 + Duration::from_nanos(i as u64 * 1_000_000_000 / rate);
                for d in flight {
                    dec.on_datagram_at(d, now);
                    datagrams += 1;
                }
                max_held = max_held.max(dec.held());
                if i % per_honest == 0 {
                    let (s0, p0) = &honest[i / per_honest];
                    let rebuilt = dec.rebuilt;
                    dec.on_datagram_at(s0, now);
                    dec.on_datagram_at(p0, now);
                    datagrams += 2;
                    // After the first HOLD, the flood is in its steady state.
                    if now >= t0 + HOLD {
                        decoded.1 += 1;
                        decoded.0 += (dec.rebuilt > rebuilt) as u32;
                    }
                }
            }
            let ns = start.elapsed().as_nanos() as f64 / datagrams as f64;
            let mbit = (rate * (MAX_SOURCES as u64 - 1) * 1200 * 8) as f64 / 1e6;
            println!(
                "{rate} spoofed flights/s ({mbit:.0} Mbit/s): {ns:.0} ns per \
                 datagram; held at most {} bytes ({} without an Initial); \
                 honest flights rebuilt {}/{}",
                max_held.0, max_held.1, decoded.0, decoded.1
            );
        }
    }
}
