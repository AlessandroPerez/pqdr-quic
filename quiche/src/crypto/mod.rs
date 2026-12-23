// Copyright (C) 2018-2019, Cloudflare, Inc.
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

use libc::c_int;
use libc::c_void;

use crate::Error;
use crate::Result;

use crate::packet;

// All the AEAD algorithms we support use 96-bit nonces.
pub const MAX_NONCE_LEN: usize = 12;

// Length of header protection mask.
pub const HP_MASK_LEN: usize = 5;

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Level {
    Initial   = 0,
    ZeroRTT   = 1,
    Handshake = 2,
    OneRTT    = 3,
}

impl Level {
    pub fn from_epoch(e: packet::Epoch) -> Level {
        match e {
            packet::Epoch::Initial => Level::Initial,

            packet::Epoch::Handshake => Level::Handshake,

            packet::Epoch::Application => Level::OneRTT,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Algorithm {
    #[allow(non_camel_case_types)]
    AES128_GCM,

    #[allow(non_camel_case_types)]
    AES256_GCM,

    #[allow(non_camel_case_types)]
    ChaCha20_Poly1305,
}

// Note: some vendor-specific methods are implemented by each vendor's submodule
// (openssl-quictls / boringssl).
impl Algorithm {
    fn get_evp_digest(self) -> *const EVP_MD {
        match self {
            Algorithm::AES128_GCM => unsafe { EVP_sha256() },
            Algorithm::AES256_GCM => unsafe { EVP_sha384() },
            Algorithm::ChaCha20_Poly1305 => unsafe { EVP_sha256() },
        }
    }

    pub const fn key_len(self) -> usize {
        match self {
            Algorithm::AES128_GCM => 16,
            Algorithm::AES256_GCM => 32,
            Algorithm::ChaCha20_Poly1305 => 32,
        }
    }

    pub const fn tag_len(self) -> usize {
        if cfg!(feature = "fuzzing") {
            return 16;
        }

        match self {
            Algorithm::AES128_GCM => 16,
            Algorithm::AES256_GCM => 16,
            Algorithm::ChaCha20_Poly1305 => 16,
        }
    }

    pub const fn nonce_len(self) -> usize {
        match self {
            Algorithm::AES128_GCM => 12,
            Algorithm::AES256_GCM => 12,
            Algorithm::ChaCha20_Poly1305 => 12,
        }
    }
}

#[allow(non_camel_case_types)]
#[repr(transparent)]
pub struct EVP_AEAD {
    _unused: c_void,
}

#[allow(non_camel_case_types)]
#[repr(transparent)]
struct EVP_MD {
    _unused: c_void,
}

type HeaderProtectionMask = [u8; HP_MASK_LEN];

pub struct Open {
    alg: Algorithm,

    secret: Vec<u8>,

    header: HeaderProtectionKey,

    packet: PacketKey,
}

impl Open {
    // Note: some vendor-specific methods are implemented by each vendor's
    // submodule (openssl-quictls / boringssl).

    pub const DECRYPT: u32 = 0;

    pub fn new(
        alg: Algorithm, key: Vec<u8>, iv: Vec<u8>, hp_key: Vec<u8>,
        secret: Vec<u8>,
    ) -> Result<Open> {
        Ok(Open {
            alg,

            secret,

            header: HeaderProtectionKey::new(alg, hp_key)?,

            packet: PacketKey::new(alg, key, iv, Self::DECRYPT)?,
        })
    }

    pub fn from_secret(aead: Algorithm, secret: &[u8]) -> Result<Open> {
        Ok(Open {
            alg: aead,

            secret: secret.to_vec(),

            header: HeaderProtectionKey::from_secret(aead, secret)?,

            packet: PacketKey::from_secret(aead, secret, Self::DECRYPT)?,
        })
    }

    pub fn new_mask(&self, sample: &[u8]) -> Result<[u8; 5]> {
        if cfg!(feature = "fuzzing") {
            return Ok(<[u8; 5]>::default());
        }

        self.header.new_mask(sample)
    }

    pub fn alg(&self) -> Algorithm {
        self.alg
    }

    pub fn derive_next_packet_key(&self) -> Result<Open> {
        let next_secret = derive_next_secret(self.alg, &self.secret)?;

        let next_packet_key =
            PacketKey::from_secret(self.alg, &next_secret, Self::DECRYPT)?;

        Ok(Open {
            alg: self.alg,

            secret: next_secret,

            header: self.header.clone(),

            packet: next_packet_key,
        })
    }

    pub fn open_with_u64_counter(
        &self, counter: u64, ad: &[u8], buf: &mut [u8],
    ) -> Result<usize> {
        if cfg!(feature = "fuzzing") {
            let tag_len = self.alg.tag_len();
            let out_len = match buf.len().checked_sub(tag_len) {
                Some(n) => n,
                None => return Err(Error::CryptoFail),
            };
            if ad.len() > tag_len && buf[out_len..] == ad[..tag_len] {
                return Err(Error::CryptoFail);
            }
            return Ok(out_len);
        }

        self.packet.open_with_u64_counter(counter, ad, buf)
    }
}

pub struct Seal {
    alg: Algorithm,

    secret: Vec<u8>,

    header: HeaderProtectionKey,

    packet: PacketKey,
}

impl Seal {
    // Note: some vendor-specific methods are implemented by each vendor's
    // submodule (openssl-quictls / boringssl).

    pub const ENCRYPT: u32 = 1;

    pub fn new(
        alg: Algorithm, key: Vec<u8>, iv: Vec<u8>, hp_key: Vec<u8>,
        secret: Vec<u8>,
    ) -> Result<Seal> {
        Ok(Seal {
            alg,

            secret,

            header: HeaderProtectionKey::new(alg, hp_key)?,

            packet: PacketKey::new(alg, key, iv, Self::ENCRYPT)?,
        })
    }

    pub fn from_secret(aead: Algorithm, secret: &[u8]) -> Result<Seal> {
        Ok(Seal {
            alg: aead,

            secret: secret.to_vec(),

            header: HeaderProtectionKey::from_secret(aead, secret)?,

            packet: PacketKey::from_secret(aead, secret, Self::ENCRYPT)?,
        })
    }

    pub fn new_mask(&self, sample: &[u8]) -> Result<[u8; 5]> {
        if cfg!(feature = "fuzzing") {
            return Ok(<[u8; 5]>::default());
        }

        self.header.new_mask(sample)
    }

    pub fn alg(&self) -> Algorithm {
        self.alg
    }

    pub fn derive_next_packet_key(&self) -> Result<Seal> {
        let next_secret = derive_next_secret(self.alg, &self.secret)?;

        let next_packet_key =
            PacketKey::from_secret(self.alg, &next_secret, Self::ENCRYPT)?;

        Ok(Seal {
            alg: self.alg,

            secret: next_secret,

            header: self.header.clone(),

            packet: next_packet_key,
        })
    }

    pub fn seal_with_u64_counter(
        &self, counter: u64, ad: &[u8], buf: &mut [u8], in_len: usize,
        extra_in: Option<&[u8]>,
    ) -> Result<usize> {
        if cfg!(feature = "fuzzing") {
            let tag_len = self.alg.tag_len();

            if let Some(extra) = extra_in {
                if in_len + tag_len + extra.len() > buf.len() {
                    return Err(Error::CryptoFail);
                }
                buf[in_len..in_len + extra.len()].copy_from_slice(extra);
                return Ok(in_len + extra.len());
            }
            if in_len + tag_len > buf.len() {
                return Err(Error::CryptoFail);
            }

            return Ok(in_len + tag_len);
        }

        self.packet
            .seal_with_u64_counter(counter, ad, buf, in_len, extra_in)
    }
}

impl HeaderProtectionKey {
    pub fn from_secret(aead: Algorithm, secret: &[u8]) -> Result<Self> {
        let key_len = aead.key_len();

        let mut hp_key = vec![0; key_len];

        derive_hdr_key(aead, secret, &mut hp_key)?;

        Self::new(aead, hp_key)
    }
}

pub fn derive_initial_key_material(
    cid: &[u8], version: u32, is_server: bool, did_reset: bool,
) -> Result<(Open, Seal)> {
    let mut initial_secret = [0; 32];
    let mut client_secret = vec![0; 32];
    let mut server_secret = vec![0; 32];

    let aead = Algorithm::AES128_GCM;

    let key_len = aead.key_len();
    let nonce_len = aead.nonce_len();

    derive_initial_secret(cid, version, &mut initial_secret)?;

    derive_client_initial_secret(aead, &initial_secret, &mut client_secret)?;

    derive_server_initial_secret(aead, &initial_secret, &mut server_secret)?;

    // When the initial key material has been reset (e.g. due to retry or
    // version negotiation), we need to prime the AEAD context as well, as the
    // following packet will not start from 0 again. This is done through the
    // `Open/Seal::from_secret()` path, rather than `Open/Seal::new()`.
    if did_reset {
        let (open, seal) = if is_server {
            (
                Open::from_secret(aead, &client_secret)?,
                Seal::from_secret(aead, &server_secret)?,
            )
        } else {
            (
                Open::from_secret(aead, &server_secret)?,
                Seal::from_secret(aead, &client_secret)?,
            )
        };

        return Ok((open, seal));
    }

    // Client.
    let mut client_key = vec![0; key_len];
    let mut client_iv = vec![0; nonce_len];
    let mut client_hp_key = vec![0; key_len];

    derive_pkt_key(aead, &client_secret, &mut client_key)?;
    derive_pkt_iv(aead, &client_secret, &mut client_iv)?;
    derive_hdr_key(aead, &client_secret, &mut client_hp_key)?;

    // Server.
    let mut server_key = vec![0; key_len];
    let mut server_iv = vec![0; nonce_len];
    let mut server_hp_key = vec![0; key_len];

    derive_pkt_key(aead, &server_secret, &mut server_key)?;
    derive_pkt_iv(aead, &server_secret, &mut server_iv)?;
    derive_hdr_key(aead, &server_secret, &mut server_hp_key)?;

    let (open, seal) = if is_server {
        (
            Open::new(aead, client_key, client_iv, client_hp_key, client_secret)?,
            Seal::new(aead, server_key, server_iv, server_hp_key, server_secret)?,
        )
    } else {
        (
            Open::new(aead, server_key, server_iv, server_hp_key, server_secret)?,
            Seal::new(aead, client_key, client_iv, client_hp_key, client_secret)?,
        )
    };

    Ok((open, seal))
}

fn derive_initial_secret(
    secret: &[u8], version: u32, out_prk: &mut [u8],
) -> Result<()> {
    const INITIAL_SALT_V1: [u8; 20] = [
        0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6,
        0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a,
    ];

    let salt = match version {
        crate::PROTOCOL_VERSION_V1 => &INITIAL_SALT_V1,

        _ => &INITIAL_SALT_V1,
    };

    hkdf_extract(Algorithm::AES128_GCM, out_prk, secret, salt)
}

fn derive_client_initial_secret(
    aead: Algorithm, prk: &[u8], out: &mut [u8],
) -> Result<()> {
    const LABEL: &[u8] = b"client in";
    hkdf_expand_label(aead, prk, LABEL, out)
}

fn derive_server_initial_secret(
    aead: Algorithm, prk: &[u8], out: &mut [u8],
) -> Result<()> {
    const LABEL: &[u8] = b"server in";
    hkdf_expand_label(aead, prk, LABEL, out)
}

fn derive_next_secret(aead: Algorithm, secret: &[u8]) -> Result<Vec<u8>> {
    const LABEL: &[u8] = b"quic ku";

    let mut next_secret = vec![0u8; secret.len()];

    hkdf_expand_label(aead, secret, LABEL, &mut next_secret)?;

    Ok(next_secret)
}

pub fn derive_hdr_key(
    aead: Algorithm, secret: &[u8], out: &mut [u8],
) -> Result<()> {
    const LABEL: &[u8] = b"quic hp";

    let key_len = aead.key_len();

    if key_len > out.len() {
        return Err(Error::CryptoFail);
    }

    hkdf_expand_label(aead, secret, LABEL, &mut out[..key_len])
}

pub fn derive_pkt_key(aead: Algorithm, prk: &[u8], out: &mut [u8]) -> Result<()> {
    const LABEL: &[u8] = b"quic key";

    let key_len: usize = aead.key_len();

    if key_len > out.len() {
        return Err(Error::CryptoFail);
    }

    hkdf_expand_label(aead, prk, LABEL, &mut out[..key_len])
}

pub fn derive_pkt_iv(aead: Algorithm, prk: &[u8], out: &mut [u8]) -> Result<()> {
    const LABEL: &[u8] = b"quic iv";

    let nonce_len = aead.nonce_len();

    if nonce_len > out.len() {
        return Err(Error::CryptoFail);
    }

    hkdf_expand_label(aead, prk, LABEL, &mut out[..nonce_len])
}

fn hkdf_expand_label(
    alg: Algorithm, prk: &[u8], label: &[u8], out: &mut [u8],
) -> Result<()> {
    const LABEL_PREFIX: &[u8] = b"tls13 ";

    let out_len = (out.len() as u16).to_be_bytes();
    let label_len = (LABEL_PREFIX.len() + label.len()) as u8;

    let info = [&out_len, &[label_len][..], LABEL_PREFIX, label, &[0][..]];
    let info = info.concat();

    hkdf_expand(alg, out, prk, &info)?;

    Ok(())
}

fn make_nonce(iv: &[u8], counter: u64) -> [u8; MAX_NONCE_LEN] {
    let mut nonce = [0; MAX_NONCE_LEN];
    nonce.copy_from_slice(iv);

    // XOR the last bytes of the IV with the counter. This is equivalent to
    // left-padding the counter with zero bytes.
    for (a, b) in nonce[4..].iter_mut().zip(counter.to_be_bytes().iter()) {
        *a ^= b;
    }

    nonce
}

pub fn verify_slices_are_equal(a: &[u8], b: &[u8]) -> Result<()> {
    if a.len() != b.len() {
        return Err(Error::CryptoFail);
    }

    let rc = unsafe { CRYPTO_memcmp(a.as_ptr(), b.as_ptr(), a.len()) };

    if rc == 0 {
        return Ok(());
    }

    Err(Error::CryptoFail)
}

/// The AEAD that protects packet payloads in PQDR-QUIC mode.
///
/// Every packet has a key of its own, so what matters is how fast a cipher is
/// with a new key for each packet, and not just with a long-lived one.
///
/// See `Config::set_pqdr_cipher()` for how the endpoints agree on one.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum PqdrCipher {
    /// ChaCha20-Poly1305 (RFC 8439). It has no key schedule, and is the
    /// fastest of the three on CPUs without AES instructions.
    #[default]
    ChaCha20Poly1305,

    /// AES-256-GCM. Its key schedule and GHASH table are computed again for
    /// every packet.
    Aes256Gcm,

    /// AEGIS-256 (RFC 10032). It is built from AES rounds, but has no key
    /// schedule. It is only fast on CPUs with AES instructions.
    Aegis256,
}

impl PqdrCipher {
    /// The cipher's value in the PQDR-QUIC transport parameter.
    ///
    /// ChaCha20-Poly1305 has the value that was sent before there was a
    /// choice of ciphers, so that older endpoints interoperate.
    pub(crate) const fn to_wire(self) -> u8 {
        match self {
            PqdrCipher::ChaCha20Poly1305 => 1,
            PqdrCipher::Aes256Gcm => 2,
            PqdrCipher::Aegis256 => 3,
        }
    }

    /// The cipher for a value of the PQDR-QUIC transport parameter.
    ///
    /// An unknown value is a cipher that we can't agree on, which is the same
    /// as the peer asking for ChaCha20-Poly1305 (see `negotiate()`).
    pub(crate) const fn from_wire(value: u8) -> PqdrCipher {
        match value {
            2 => PqdrCipher::Aes256Gcm,
            3 => PqdrCipher::Aegis256,
            _ => PqdrCipher::ChaCha20Poly1305,
        }
    }

    /// The cipher to use, given the ones that the two endpoints ask for: that
    /// cipher if they ask for the same, and ChaCha20-Poly1305 otherwise.
    ///
    /// Both endpoints get the same result, and as transport parameters are
    /// authenticated by the TLS handshake, an attacker can't change it.
    pub(crate) fn negotiate(self, peer: PqdrCipher) -> PqdrCipher {
        if self == peer {
            self
        } else {
            PqdrCipher::ChaCha20Poly1305
        }
    }

    /// The cipher's name.
    pub const fn name(self) -> &'static str {
        match self {
            PqdrCipher::ChaCha20Poly1305 => "ChaCha20-Poly1305",
            PqdrCipher::Aes256Gcm => "AES-256-GCM",
            PqdrCipher::Aegis256 => "AEGIS-256",
        }
    }
}

/// Runs `f` with a BoringSSL context set up for a one-time PQDR packet key.
/// AES-256-GCM always needs this; for ChaCha20-Poly1305, `PqdrAead` falls back
/// to it when it can't re-key a context.
///
/// The context lives on the stack (no allocation per packet) and is wiped
/// afterwards, since it holds a copy of the key, or keys derived from it.
#[inline]
fn with_pqdr_aead<T>(
    aes: bool, key: &[u8; 32], f: impl FnOnce(*const EVP_AEAD_CTX_ST) -> T,
) -> Result<T> {
    use std::mem::MaybeUninit;

    let mut ctx = MaybeUninit::<EVP_AEAD_CTX_ST>::uninit();

    let wipe = if aes {
        EVP_AEAD_CTX_ST::wipe_all
    } else {
        EVP_AEAD_CTX_ST::wipe_chacha20_poly1305_key
    };

    let rc = unsafe {
        let aead = if aes {
            EVP_aead_aes_256_gcm()
        } else {
            EVP_aead_chacha20_poly1305()
        };

        EVP_AEAD_CTX_init(
            ctx.as_mut_ptr(),
            aead,
            key.as_ptr(),
            key.len(),
            PQDR_TAG_LEN,
            std::ptr::null_mut(),
        )
    };

    if rc != 1 {
        wipe(ctx.as_mut_ptr());
        return Err(Error::CryptoFail);
    }

    let out = f(ctx.as_ptr());

    unsafe { EVP_AEAD_CTX_cleanup(ctx.as_mut_ptr()) };
    wipe(ctx.as_mut_ptr());

    Ok(out)
}

/// The length of the authentication tag, the same for every `PqdrCipher`.
const PQDR_TAG_LEN: usize = aegis256::TAG_LEN;

/// The nonce of every PQDR packet. Each packet key protects a single packet,
/// so a fixed nonce never repeats under the same key, and no nonce needs to
/// be sent or derived.
const PQDR_NONCE: [u8; 12] = [0; 12];

/// The same, for AEGIS-256, whose nonces are longer.
const PQDR_AEGIS_NONCE: [u8; 32] = [0; 32];

/// The connection's `PqdrCipher` under the one-time PQDR packet keys.
///
/// Setting up a BoringSSL ChaCha20-Poly1305 context for every packet took
/// about 50 ns per packet, though all it does is copy the key into the
/// context. So, when `RekeyableChaCha20Poly1305::new()` confirms that is still
/// all it does, a single context is kept, and each packet's key is written
/// into it, used and wiped again: between packets the context holds no key.
/// Otherwise every packet sets up its own context, as it always does for
/// AES-256-GCM. AEGIS-256 has no context: it starts from the key.
pub struct PqdrAead {
    cipher: PqdrCipher,

    /// Only for ChaCha20-Poly1305.
    rekeyable: Option<RekeyableChaCha20Poly1305>,
}

impl PqdrAead {
    pub fn new(cipher: PqdrCipher) -> Self {
        let rekeyable = match cipher {
            PqdrCipher::ChaCha20Poly1305 => RekeyableChaCha20Poly1305::new(),

            PqdrCipher::Aes256Gcm | PqdrCipher::Aegis256 => None,
        };

        PqdrAead { cipher, rekeyable }
    }

    pub fn cipher(&self) -> PqdrCipher {
        self.cipher
    }

    /// Runs `f` with a BoringSSL context for the key. Not for AEGIS-256.
    #[inline]
    fn with_key<T>(
        &mut self, key: &[u8; 32], f: impl FnOnce(*const EVP_AEAD_CTX_ST) -> T,
    ) -> Result<T> {
        match self.rekeyable {
            Some(ref mut ctx) => Ok(ctx.with_key(key, f)),

            None => with_pqdr_aead(self.cipher == PqdrCipher::Aes256Gcm, key, f),
        }
    }

    /// Seals `buf[..in_len]` in place under a packet key, appending the tag.
    /// `buf` must have room for it.
    #[inline]
    pub fn seal(
        &mut self, key: &[u8; 32], ad: &[u8], buf: &mut [u8], in_len: usize,
    ) -> Result<usize> {
        let mut out_len = 0usize;
        let max_out_len = in_len + PQDR_TAG_LEN;

        if buf.len() < max_out_len {
            return Err(Error::CryptoFail);
        }

        if self.cipher == PqdrCipher::Aegis256 {
            let (msg, rest) = buf.split_at_mut(in_len);

            let tag = aegis256::seal(key, &PQDR_AEGIS_NONCE, ad, msg);
            rest[..PQDR_TAG_LEN].copy_from_slice(&tag);

            return Ok(max_out_len);
        }

        let rc = self.with_key(key, |ctx| unsafe {
            EVP_AEAD_CTX_seal(
                ctx,
                buf.as_mut_ptr(),
                &mut out_len,
                max_out_len,
                PQDR_NONCE.as_ptr(),
                PQDR_NONCE.len(),
                buf.as_ptr(),
                in_len,
                ad.as_ptr(),
                ad.len(),
            )
        })?;

        if rc != 1 {
            return Err(Error::CryptoFail);
        }

        Ok(out_len)
    }

    /// Opens `buf` (ciphertext and tag) in place under a packet key.
    ///
    /// If that fails, the contents of `buf` are lost.
    #[inline]
    pub fn open(
        &mut self, key: &[u8; 32], ad: &[u8], buf: &mut [u8],
    ) -> Result<usize> {
        let mut out_len = 0usize;

        if self.cipher == PqdrCipher::Aegis256 {
            let msg_len = buf
                .len()
                .checked_sub(PQDR_TAG_LEN)
                .ok_or(Error::CryptoFail)?;

            let (msg, tag) = buf.split_at_mut(msg_len);
            let tag = (&*tag).try_into().map_err(|_| Error::CryptoFail)?;

            if !aegis256::open(key, &PQDR_AEGIS_NONCE, ad, msg, tag) {
                return Err(Error::CryptoFail);
            }

            return Ok(msg_len);
        }

        let rc = self.with_key(key, |ctx| unsafe {
            EVP_AEAD_CTX_open(
                ctx,
                buf.as_mut_ptr(),
                &mut out_len,
                buf.len(),
                PQDR_NONCE.as_ptr(),
                PQDR_NONCE.len(),
                buf.as_ptr(),
                buf.len(),
                ad.as_ptr(),
                ad.len(),
            )
        })?;

        if rc != 1 {
            return Err(Error::CryptoFail);
        }

        Ok(out_len)
    }
}

extern "C" {
    fn EVP_sha256() -> *const EVP_MD;

    fn EVP_sha384() -> *const EVP_MD;

    // CRYPTO
    fn CRYPTO_memcmp(a: *const u8, b: *const u8, len: usize) -> c_int;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn derive_initial_secrets_v1() {
        let dcid = [0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08];

        let mut initial_secret = [0; 32];

        let mut secret = [0; 32];
        let mut pkt_key = [0; 16];
        let mut pkt_iv = [0; 12];
        let mut hdr_key = [0; 16];

        let aead = Algorithm::AES128_GCM;

        assert!(derive_initial_secret(
            &dcid,
            crate::PROTOCOL_VERSION_V1,
            &mut initial_secret,
        )
        .is_ok());

        // Client.
        assert!(
            derive_client_initial_secret(aead, &initial_secret, &mut secret)
                .is_ok()
        );
        let expected_client_initial_secret = [
            0xc0, 0x0c, 0xf1, 0x51, 0xca, 0x5b, 0xe0, 0x75, 0xed, 0x0e, 0xbf,
            0xb5, 0xc8, 0x03, 0x23, 0xc4, 0x2d, 0x6b, 0x7d, 0xb6, 0x78, 0x81,
            0x28, 0x9a, 0xf4, 0x00, 0x8f, 0x1f, 0x6c, 0x35, 0x7a, 0xea,
        ];
        assert_eq!(&secret, &expected_client_initial_secret);

        assert!(derive_pkt_key(aead, &secret, &mut pkt_key).is_ok());
        let expected_client_pkt_key = [
            0x1f, 0x36, 0x96, 0x13, 0xdd, 0x76, 0xd5, 0x46, 0x77, 0x30, 0xef,
            0xcb, 0xe3, 0xb1, 0xa2, 0x2d,
        ];
        assert_eq!(&pkt_key, &expected_client_pkt_key);

        assert!(derive_pkt_iv(aead, &secret, &mut pkt_iv).is_ok());
        let expected_client_pkt_iv = [
            0xfa, 0x04, 0x4b, 0x2f, 0x42, 0xa3, 0xfd, 0x3b, 0x46, 0xfb, 0x25,
            0x5c,
        ];
        assert_eq!(&pkt_iv, &expected_client_pkt_iv);

        assert!(derive_hdr_key(aead, &secret, &mut hdr_key).is_ok());
        let expected_client_hdr_key = [
            0x9f, 0x50, 0x44, 0x9e, 0x04, 0xa0, 0xe8, 0x10, 0x28, 0x3a, 0x1e,
            0x99, 0x33, 0xad, 0xed, 0xd2,
        ];
        assert_eq!(&hdr_key, &expected_client_hdr_key);

        // Server.
        assert!(
            derive_server_initial_secret(aead, &initial_secret, &mut secret)
                .is_ok()
        );

        let expected_server_initial_secret = [
            0x3c, 0x19, 0x98, 0x28, 0xfd, 0x13, 0x9e, 0xfd, 0x21, 0x6c, 0x15,
            0x5a, 0xd8, 0x44, 0xcc, 0x81, 0xfb, 0x82, 0xfa, 0x8d, 0x74, 0x46,
            0xfa, 0x7d, 0x78, 0xbe, 0x80, 0x3a, 0xcd, 0xda, 0x95, 0x1b,
        ];
        assert_eq!(&secret, &expected_server_initial_secret);

        assert!(derive_pkt_key(aead, &secret, &mut pkt_key).is_ok());
        let expected_server_pkt_key = [
            0xcf, 0x3a, 0x53, 0x31, 0x65, 0x3c, 0x36, 0x4c, 0x88, 0xf0, 0xf3,
            0x79, 0xb6, 0x06, 0x7e, 0x37,
        ];
        assert_eq!(&pkt_key, &expected_server_pkt_key);

        assert!(derive_pkt_iv(aead, &secret, &mut pkt_iv).is_ok());
        let expected_server_pkt_iv = [
            0x0a, 0xc1, 0x49, 0x3c, 0xa1, 0x90, 0x58, 0x53, 0xb0, 0xbb, 0xa0,
            0x3e,
        ];
        assert_eq!(&pkt_iv, &expected_server_pkt_iv);

        assert!(derive_hdr_key(aead, &secret, &mut hdr_key).is_ok());
        let expected_server_hdr_key = [
            0xc2, 0x06, 0xb8, 0xd9, 0xb9, 0xf0, 0xf3, 0x76, 0x44, 0x43, 0x0b,
            0x49, 0x0e, 0xea, 0xa3, 0x14,
        ];
        assert_eq!(&hdr_key, &expected_server_hdr_key);
    }

    #[test]
    fn derive_chacha20_secrets() {
        let secret = [
            0x9a, 0xc3, 0x12, 0xa7, 0xf8, 0x77, 0x46, 0x8e, 0xbe, 0x69, 0x42,
            0x27, 0x48, 0xad, 0x00, 0xa1, 0x54, 0x43, 0xf1, 0x82, 0x03, 0xa0,
            0x7d, 0x60, 0x60, 0xf6, 0x88, 0xf3, 0x0f, 0x21, 0x63, 0x2b,
        ];

        let aead = Algorithm::ChaCha20_Poly1305;

        let mut pkt_key = [0; 32];
        let mut pkt_iv = [0; 12];
        let mut hdr_key = [0; 32];

        assert!(derive_pkt_key(aead, &secret, &mut pkt_key).is_ok());
        let expected_pkt_key = [
            0xc6, 0xd9, 0x8f, 0xf3, 0x44, 0x1c, 0x3f, 0xe1, 0xb2, 0x18, 0x20,
            0x94, 0xf6, 0x9c, 0xaa, 0x2e, 0xd4, 0xb7, 0x16, 0xb6, 0x54, 0x88,
            0x96, 0x0a, 0x7a, 0x98, 0x49, 0x79, 0xfb, 0x23, 0xe1, 0xc8,
        ];
        assert_eq!(&pkt_key, &expected_pkt_key);

        assert!(derive_pkt_iv(aead, &secret, &mut pkt_iv).is_ok());
        let expected_pkt_iv = [
            0xe0, 0x45, 0x9b, 0x34, 0x74, 0xbd, 0xd0, 0xe4, 0x4a, 0x41, 0xc1,
            0x44,
        ];
        assert_eq!(&pkt_iv, &expected_pkt_iv);

        assert!(derive_hdr_key(aead, &secret, &mut hdr_key).is_ok());
        let expected_hdr_key = [
            0x25, 0xa2, 0x82, 0xb9, 0xe8, 0x2f, 0x06, 0xf2, 0x1f, 0x48, 0x89,
            0x17, 0xa4, 0xfc, 0x8f, 0x1b, 0x73, 0x57, 0x36, 0x85, 0x60, 0x85,
            0x97, 0xd0, 0xef, 0xcb, 0x07, 0x6b, 0x0a, 0xb7, 0xa7, 0xa4,
        ];
        assert_eq!(&hdr_key, &expected_hdr_key);

        let next_secret = derive_next_secret(aead, &secret).unwrap();
        let expected_secret = [
            0x12, 0x23, 0x50, 0x47, 0x55, 0x03, 0x6d, 0x55, 0x63, 0x42, 0xee,
            0x93, 0x61, 0xd2, 0x53, 0x42, 0x1a, 0x82, 0x6c, 0x9e, 0xcd, 0xf3,
            0xc7, 0x14, 0x86, 0x84, 0xb3, 0x6b, 0x71, 0x48, 0x81, 0xf9,
        ];
        assert_eq!(&next_secret, &expected_secret);
    }

    #[test]
    fn pqdr_aead_rekeyed_matches_per_packet_context() {
        let mut rekeyed = PqdrAead::new(PqdrCipher::ChaCha20Poly1305);
        assert!(rekeyed.rekeyable.is_some());

        let mut per_packet = PqdrAead {
            cipher: PqdrCipher::ChaCha20Poly1305,
            rekeyable: None,
        };

        let ad = [0x11; 20];
        let mut key = [7u8; 32];

        for len in 0..300 {
            key = *blake3::hash(&key).as_bytes();

            let plaintext: Vec<u8> =
                (0..len).map(|i| (i * 7 + len) as u8).collect();

            let mut a = plaintext.clone();
            a.resize(len + 16, 0);
            let mut b = a.clone();

            assert_eq!(rekeyed.seal(&key, &ad, &mut a, len), Ok(len + 16));
            assert_eq!(per_packet.seal(&key, &ad, &mut b, len), Ok(len + 16));
            assert_eq!(a, b);

            // Each opens what the other sealed, and only under its key.
            assert_eq!(per_packet.open(&key, &ad, &mut a), Ok(len));
            assert_eq!(a[..len], plaintext[..]);

            let mut wrong_key = key;
            wrong_key[0] ^= 1;
            let mut c = b.clone();
            assert!(rekeyed.open(&wrong_key, &ad, &mut c).is_err());

            assert_eq!(rekeyed.open(&key, &ad, &mut b), Ok(len));
            assert_eq!(b[..len], plaintext[..]);
        }
    }

    const PQDR_CIPHERS: [PqdrCipher; 3] = [
        PqdrCipher::ChaCha20Poly1305,
        PqdrCipher::Aes256Gcm,
        PqdrCipher::Aegis256,
    ];

    #[test]
    fn pqdr_ciphers_seal_and_open() {
        let ad = [0x11; 20];
        let mut key = [7u8; 32];

        for cipher in PQDR_CIPHERS {
            let mut aead = PqdrAead::new(cipher);
            assert_eq!(aead.cipher(), cipher);

            for len in (0..300).chain([1200, 1350, 16000]) {
                key = *blake3::hash(&key).as_bytes();

                let plaintext: Vec<u8> =
                    (0..len).map(|i| (i * 7 + len) as u8).collect();

                let mut sealed = plaintext.clone();
                sealed.resize(len + 16, 0);

                assert_eq!(aead.seal(&key, &ad, &mut sealed, len), Ok(len + 16));

                let mut buf = sealed.clone();
                assert_eq!(aead.open(&key, &ad, &mut buf), Ok(len));
                assert_eq!(buf[..len], plaintext[..]);

                // Not under another key or header, nor if it was changed.
                let mut wrong_key = key;
                wrong_key[31] ^= 1;
                let mut buf = sealed.clone();
                assert!(aead.open(&wrong_key, &ad, &mut buf).is_err());

                let mut wrong_ad = ad;
                wrong_ad[19] ^= 1;
                let mut buf = sealed.clone();
                assert!(aead.open(&key, &wrong_ad, &mut buf).is_err());

                for i in [0, len / 2, len, len + 15] {
                    let mut buf = sealed.clone();
                    buf[i] ^= 0x80;
                    assert!(aead.open(&key, &ad, &mut buf).is_err());
                }

                // Nor without room for a tag.
                assert!(aead.seal(&key, &ad, &mut buf[..len], len).is_err());
                assert!(aead.open(&key, &ad, &mut buf[..15]).is_err());
            }
        }
    }

    /// Each cipher is the one it claims to be: the same key, all-zero nonce,
    /// header and plaintext give what independent implementations give.
    #[test]
    fn pqdr_ciphers_known_answers() {
        let key: [u8; 32] = std::array::from_fn(|i| i as u8);
        let ad: [u8; 20] = std::array::from_fn(|i| 0xa0 + i as u8);
        let plaintext: [u8; 40] = std::array::from_fn(|i| 3 * i as u8);

        for (cipher, expected) in [
            (
                PqdrCipher::ChaCha20Poly1305,
                concat!(
                    "18bb4438a1e9b4c40b7a42408b64640ac882c5ccdd921919a4b3b243",
                    "7e622f01126b6e04bd814e283ebb5d8392c97038d562e42545eaf117"
                ),
            ),
            (
                PqdrCipher::Aes256Gcm,
                concat!(
                    "0ebfb3d7b92391a810b3b7143c0bbbb4e270606a14be226ac8d5fdd2",
                    "91a8070b2e3c80d5469dca7308fd0a89631aa7b07d8c1d94b0fbcbd7"
                ),
            ),
            (
                PqdrCipher::Aegis256,
                concat!(
                    "9d1755dd7dce2c28ab122ab481330a994a13d0fa296d21202c8dd1f1",
                    "d858b0b27fd95e37db52f40215e027063cd74a5e196aec8b353556db"
                ),
            ),
        ] {
            let mut buf = [0; 56];
            buf[..40].copy_from_slice(&plaintext);

            let mut aead = PqdrAead::new(cipher);
            assert_eq!(aead.seal(&key, &ad, &mut buf, 40), Ok(56));

            let hex: String = buf.iter().map(|b| format!("{b:02x}")).collect();
            assert_eq!(hex, expected, "{}", cipher.name());
        }
    }

    #[test]
    fn pqdr_cipher_negotiation() {
        for a in PQDR_CIPHERS {
            assert_eq!(PqdrCipher::from_wire(a.to_wire()), a);

            // Zero means that PQDR-QUIC is not supported.
            assert_ne!(a.to_wire(), 0);

            for b in PQDR_CIPHERS {
                let expected = if a == b {
                    a
                } else {
                    PqdrCipher::ChaCha20Poly1305
                };

                assert_eq!(a.negotiate(b), expected);
                assert_eq!(b.negotiate(a), expected);
            }
        }

        // Endpoints without a choice of ciphers send 1.
        assert_eq!(PqdrCipher::default().to_wire(), 1);

        // A cipher that we don't know.
        assert_eq!(PqdrCipher::from_wire(200), PqdrCipher::ChaCha20Poly1305);
    }
}

// BLAKE3-based key derivation for PQDR-QUIC
pub mod blake3_kdf;

// Double-ratchet for PQDR-QUIC
pub mod ratchet;

// Erasure code for the PQDR-QUIC public key chunks
mod reed_solomon;

// AEGIS-256 for PQDR-QUIC packet payloads
mod aegis256;

#[cfg(test)]
mod kdf_bench;

#[cfg(not(feature = "openssl"))]
mod boringssl;
#[cfg(not(feature = "openssl"))]
pub(crate) use boringssl::*;

#[cfg(feature = "openssl")]
mod openssl_quictls;
#[cfg(feature = "openssl")]
pub(crate) use openssl_quictls::*;
