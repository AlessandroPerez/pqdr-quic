// Copyright (C) 2026, Cloudflare, Inc.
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

//! AEGIS-256 (RFC 10032), for PQDR-QUIC packet payloads, from the `aegis`
//! crate.
//!
//! On x86-64 the crate uses AES instructions only on CPUs that also have AVX.
//! Without AVX it falls back to AES in software, which made PQDR-QUIC
//! transfers four times slower with AEGIS-256 than with ChaCha20-Poly1305 on
//! a CPU with AES instructions but no AVX: such CPUs should use another
//! `PqdrCipher`.

use aegis::aegis256::Aegis256;

/// The length of the tag. RFC 10032 also allows 32 bytes; PQDR-QUIC only uses
/// 16, as for its other ciphers.
pub(crate) const TAG_LEN: usize = 16;

/// Encrypts `msg` in place, and returns the tag over it and `ad`.
#[inline]
pub(crate) fn seal(
    key: &[u8; 32], nonce: &[u8; 32], ad: &[u8], msg: &mut [u8],
) -> [u8; TAG_LEN] {
    let mut cipher = Aegis256::<TAG_LEN>::new(key, nonce);
    let tag = cipher.encrypt_in_place(msg, ad);
    wipe(&mut cipher);

    tag
}

/// Checks `tag` against `msg` and `ad`, and decrypts `msg` in place. If the
/// tag doesn't match, `msg` is zeroed (by the crate) and `false` returned.
#[inline]
pub(crate) fn open(
    key: &[u8; 32], nonce: &[u8; 32], ad: &[u8], msg: &mut [u8],
    tag: &[u8; TAG_LEN],
) -> bool {
    let mut cipher = Aegis256::<TAG_LEN>::new(key, nonce);
    let ok = cipher.decrypt_in_place(msg, tag, ad).is_ok();
    wipe(&mut cipher);

    ok
}

/// Overwrites the crate's copy of the packet key. This is best effort, as
/// for the other ciphers: the type is `Copy`, so the crate's functions may
/// leave copies of their own on the stack.
#[inline]
fn wipe(cipher: &mut Aegis256<TAG_LEN>) {
    *cipher = Aegis256::new(&[0; 32], &[0; 32]);
    std::hint::black_box(cipher);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unhex(s: &str) -> Vec<u8> {
        let s: String = s.split_whitespace().collect();

        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    fn key32(s: &str) -> [u8; 32] {
        unhex(s).try_into().unwrap()
    }

    const KEY: &str = "10010000000000000000000000000000
                       00000000000000000000000000000000";
    const NONCE: &str = "10000200000000000000000000000000
                         00000000000000000000000000000000";

    /// RFC 10032, Appendix A.3.2 to A.3.6: key, nonce, ad, msg, ct, tag128.
    const VECTORS: [(&str, &str, &str, &str, &str, &str); 5] = [
        (
            KEY,
            NONCE,
            "",
            "00000000000000000000000000000000",
            "754fc3d8c973246dcc6d741412a4b236",
            "3fe91994768b332ed7f570a19ec5896e",
        ),
        (KEY, NONCE, "", "", "", "e3def978a0f054afd1e761d7553afba3"),
        (
            KEY,
            NONCE,
            "0001020304050607",
            "000102030405060708090a0b0c0d0e0f
             101112131415161718191a1b1c1d1e1f",
            "f373079ed84b2709faee373584585d60
             accd191db310ef5d8b11833df9dec711",
            "8d86f91ee606e9ff26a01b64ccbdd91d",
        ),
        (
            KEY,
            NONCE,
            "0001020304050607",
            "000102030405060708090a0b0c0d",
            "f373079ed84b2709faee37358458",
            "c60b9c2d33ceb058f96e6dd03c215652",
        ),
        (
            KEY,
            NONCE,
            "000102030405060708090a0b0c0d0e0f
             101112131415161718191a1b1c1d1e1f
             20212223242526272829",
            "101112131415161718191a1b1c1d1e1f
             202122232425262728292a2b2c2d2e2f
             3031323334353637",
            "57754a7d09963e7c787583a2e7b859bb
             24fa1e04d49fd550b2511a358e3bca25
             2a9b1b8b30cc4a67",
            "ab8a7d53fd0e98d727accca94925e128",
        ),
    ];

    /// RFC 10032, Appendix A.3.7 to A.3.10, which must fail: key, nonce, ad,
    /// ct, tag128.
    const BAD_VECTORS: [(&str, &str, &str, &str, &str); 4] = [
        // Key and nonce swapped.
        (
            NONCE,
            KEY,
            "0001020304050607",
            "f373079ed84b2709faee37358458",
            "c60b9c2d33ceb058f96e6dd03c215652",
        ),
        // Ciphertext changed.
        (
            KEY,
            NONCE,
            "0001020304050607",
            "f373079ed84b2709faee37358459",
            "c60b9c2d33ceb058f96e6dd03c215652",
        ),
        // Associated data changed.
        (
            KEY,
            NONCE,
            "0001020304050608",
            "f373079ed84b2709faee37358458",
            "c60b9c2d33ceb058f96e6dd03c215652",
        ),
        // Tag changed.
        (
            KEY,
            NONCE,
            "0001020304050607",
            "f373079ed84b2709faee37358458",
            "c60b9c2d33ceb058f96e6dd03c215653",
        ),
    ];

    #[test]
    fn rfc_vectors() {
        for (key, nonce, ad, msg, ct, tag) in VECTORS {
            let (key, nonce) = (key32(key), key32(nonce));
            let (ad, msg) = (unhex(ad), unhex(msg));

            let mut buf = msg.clone();
            let got = seal(&key, &nonce, &ad, &mut buf);
            assert_eq!(buf, unhex(ct));
            assert_eq!(got.to_vec(), unhex(tag));

            assert!(open(&key, &nonce, &ad, &mut buf, &got));
            assert_eq!(buf, msg);
        }

        for (key, nonce, ad, ct, tag) in BAD_VECTORS {
            let (key, nonce) = (key32(key), key32(nonce));
            let tag: [u8; 16] = unhex(tag).try_into().unwrap();

            let mut buf = unhex(ct);
            assert!(!open(&key, &nonce, &unhex(ad), &mut buf, &tag));
            assert!(buf.iter().all(|&b| b == 0));
        }
    }

    /// Round trips on lengths around block boundaries and packet sizes, and a
    /// changed bit in the ciphertext, the tag or the associated data fails.
    #[test]
    fn round_trips_and_rejects_changes() {
        let mut seed = [3u8; 32];

        for msg_len in (0..=100).chain([1200, 1350, 1452, 16383]) {
            for ad_len in [0, 1, 15, 16, 17, 20, 33] {
                seed = *blake3::hash(&seed).as_bytes();

                let key = seed;
                let nonce = *blake3::hash(&key).as_bytes();

                let mut stream = blake3::Hasher::new_keyed(&key).finalize_xof();
                let mut ad = vec![0; ad_len];
                let mut msg = vec![0; msg_len];
                stream.fill(&mut ad);
                stream.fill(&mut msg);

                let mut buf = msg.clone();
                let tag = seal(&key, &nonce, &ad, &mut buf);

                let mut opened = buf.clone();
                assert!(open(&key, &nonce, &ad, &mut opened, &tag));
                assert_eq!(opened, msg);

                if msg_len > 0 {
                    let mut bad = buf.clone();
                    bad[msg_len - 1] ^= 0x80;
                    assert!(!open(&key, &nonce, &ad, &mut bad, &tag));
                }

                let mut bad_tag = tag;
                bad_tag[0] ^= 1;
                let mut b = buf.clone();
                assert!(!open(&key, &nonce, &ad, &mut b, &bad_tag));

                if ad_len > 0 {
                    let mut bad_ad = ad.clone();
                    bad_ad[ad_len / 2] ^= 4;
                    let mut b = buf.clone();
                    assert!(!open(&key, &nonce, &bad_ad, &mut b, &tag));
                }
            }
        }
    }
}
