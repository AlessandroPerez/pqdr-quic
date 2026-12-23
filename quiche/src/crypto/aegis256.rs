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

//! AEGIS-256 (RFC 10032), for PQDR-QUIC packet payloads.
//!
//! On x86-64 CPUs with AES instructions, this uses them directly, with no
//! other instructions beyond SSE2. Elsewhere it uses the `aegis` crate, whose
//! own x86-64 code also needs AVX: without AVX it falls back to AES in
//! software, which made PQDR-QUIC transfers four times slower with AEGIS-256
//! than with ChaCha20-Poly1305 on a CPU that has AES instructions but no AVX.

/// The length of the tag. RFC 10032 also allows 32 bytes; PQDR-QUIC only uses
/// 16, as for its other ciphers.
pub(crate) const TAG_LEN: usize = 16;

/// Encrypts `msg` in place, and returns the tag over it and `ad`.
#[inline]
pub(crate) fn seal(
    key: &[u8; 32], nonce: &[u8; 32], ad: &[u8], msg: &mut [u8],
) -> [u8; TAG_LEN] {
    #[cfg(target_arch = "x86_64")]
    if std::arch::is_x86_feature_detected!("aes") {
        // SAFETY: the CPU has AES instructions.
        return unsafe { aesni::seal(key, nonce, ad, msg) };
    }

    portable::seal(key, nonce, ad, msg)
}

/// Checks `tag` against `msg` and `ad`, and decrypts `msg` in place. If the
/// tag doesn't match, `msg` is zeroed and `false` returned.
#[inline]
pub(crate) fn open(
    key: &[u8; 32], nonce: &[u8; 32], ad: &[u8], msg: &mut [u8],
    tag: &[u8; TAG_LEN],
) -> bool {
    #[cfg(target_arch = "x86_64")]
    if std::arch::is_x86_feature_detected!("aes") {
        // SAFETY: the CPU has AES instructions.
        return unsafe { aesni::open(key, nonce, ad, msg, tag) };
    }

    portable::open(key, nonce, ad, msg, tag)
}

/// Compares two tags in constant time.
#[inline]
fn tags_match(a: &[u8; TAG_LEN], b: &[u8; TAG_LEN]) -> bool {
    let diff = a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y));

    std::hint::black_box(diff) == 0
}

/// The `aegis` crate.
pub(crate) mod portable {
    use super::TAG_LEN;

    use aegis::aegis256::Aegis256;

    pub(crate) fn seal(
        key: &[u8; 32], nonce: &[u8; 32], ad: &[u8], msg: &mut [u8],
    ) -> [u8; TAG_LEN] {
        Aegis256::<TAG_LEN>::new(key, nonce).encrypt_in_place(msg, ad)
    }

    pub(crate) fn open(
        key: &[u8; 32], nonce: &[u8; 32], ad: &[u8], msg: &mut [u8],
        tag: &[u8; TAG_LEN],
    ) -> bool {
        // The crate zeroes `msg` if the tag doesn't match.
        Aegis256::<TAG_LEN>::new(key, nonce)
            .decrypt_in_place(msg, tag, ad)
            .is_ok()
    }
}

/// With AES instructions, following RFC 10032, Section 3.
#[cfg(target_arch = "x86_64")]
mod aesni {
    use super::tags_match;
    use super::TAG_LEN;

    use std::arch::x86_64::__m128i;
    use std::arch::x86_64::_mm_aesenc_si128;
    use std::arch::x86_64::_mm_and_si128;
    use std::arch::x86_64::_mm_loadu_si128;
    use std::arch::x86_64::_mm_set_epi64x;
    use std::arch::x86_64::_mm_setzero_si128;
    use std::arch::x86_64::_mm_storeu_si128;
    use std::arch::x86_64::_mm_xor_si128;

    const C0: [u8; 16] = [
        0x00, 0x01, 0x01, 0x02, 0x03, 0x05, 0x08, 0x0d, 0x15, 0x22, 0x37, 0x59,
        0x90, 0xe9, 0x79, 0x62,
    ];

    const C1: [u8; 16] = [
        0xdb, 0x3d, 0x18, 0x55, 0x6d, 0xc2, 0x2f, 0xf1, 0x20, 0x11, 0x31, 0x42,
        0x73, 0xb5, 0x28, 0xdd,
    ];

    /// The six 128-bit blocks of the state, S0 to S5.
    pub(super) type State = [__m128i; 6];

    #[inline]
    #[target_feature(enable = "aes")]
    unsafe fn load(b: &[u8; 16]) -> __m128i {
        _mm_loadu_si128(b.as_ptr().cast())
    }

    #[inline]
    #[target_feature(enable = "aes")]
    unsafe fn store(b: &mut [u8; 16], v: __m128i) {
        _mm_storeu_si128(b.as_mut_ptr().cast(), v)
    }

    /// `Update(M)`: each block goes through an AES round keyed with the next
    /// block, and M enters through S0.
    #[inline]
    #[target_feature(enable = "aes")]
    pub(super) unsafe fn update(s: &mut State, m: __m128i) {
        let s5 = s[5];

        s[5] = _mm_aesenc_si128(s[4], s[5]);
        s[4] = _mm_aesenc_si128(s[3], s[4]);
        s[3] = _mm_aesenc_si128(s[2], s[3]);
        s[2] = _mm_aesenc_si128(s[1], s[2]);
        s[1] = _mm_aesenc_si128(s[0], s[1]);
        s[0] = _mm_aesenc_si128(s5, _mm_xor_si128(s[0], m));
    }

    /// The keystream block: S1 ^ S4 ^ S5 ^ (S2 & S3).
    #[inline]
    #[target_feature(enable = "aes")]
    unsafe fn keystream(s: &State) -> __m128i {
        _mm_xor_si128(
            _mm_xor_si128(s[1], s[4]),
            _mm_xor_si128(s[5], _mm_and_si128(s[2], s[3])),
        )
    }

    /// `Init(key, nonce)`, then `Absorb` of the associated data.
    #[inline]
    #[target_feature(enable = "aes")]
    unsafe fn init(key: &[u8; 32], nonce: &[u8; 32], ad: &[u8]) -> State {
        let k0 = _mm_loadu_si128(key.as_ptr().cast());
        let k1 = _mm_loadu_si128(key[16..].as_ptr().cast());
        let n0 = _mm_loadu_si128(nonce.as_ptr().cast());
        let n1 = _mm_loadu_si128(nonce[16..].as_ptr().cast());
        let c0 = load(&C0);
        let c1 = load(&C1);

        let k0n0 = _mm_xor_si128(k0, n0);
        let k1n1 = _mm_xor_si128(k1, n1);

        let mut s = [
            k0n0,
            k1n1,
            c1,
            c0,
            _mm_xor_si128(k0, c0),
            _mm_xor_si128(k1, c1),
        ];

        for _ in 0..4 {
            update(&mut s, k0);
            update(&mut s, k1);
            update(&mut s, k0n0);
            update(&mut s, k1n1);
        }

        let mut blocks = ad.chunks_exact(16);

        for block in &mut blocks {
            update(&mut s, _mm_loadu_si128(block.as_ptr().cast()));
        }

        let rest = blocks.remainder();

        if !rest.is_empty() {
            let mut b = [0; 16];
            b[..rest.len()].copy_from_slice(rest);
            update(&mut s, load(&b));
        }

        s
    }

    /// `Finalize`: the tag, from the lengths in bits. The state is wiped.
    #[inline]
    #[target_feature(enable = "aes")]
    unsafe fn finalize(
        s: &mut State, ad_len: usize, msg_len: usize,
    ) -> [u8; TAG_LEN] {
        let lens = _mm_set_epi64x(
            (msg_len as u64).wrapping_mul(8) as i64,
            (ad_len as u64).wrapping_mul(8) as i64,
        );

        let t = _mm_xor_si128(s[3], lens);

        for _ in 0..7 {
            update(s, t);
        }

        let tag = _mm_xor_si128(
            _mm_xor_si128(_mm_xor_si128(s[0], s[1]), _mm_xor_si128(s[2], s[3])),
            _mm_xor_si128(s[4], s[5]),
        );

        // The state could decrypt the rest of a message, if there were more.
        *s = [_mm_setzero_si128(); 6];
        std::hint::black_box(&*s);

        let mut out = [0; TAG_LEN];
        store(&mut out, tag);

        out
    }

    #[target_feature(enable = "aes")]
    pub(super) unsafe fn seal(
        key: &[u8; 32], nonce: &[u8; 32], ad: &[u8], msg: &mut [u8],
    ) -> [u8; TAG_LEN] {
        let msg_len = msg.len();
        let mut s = init(key, nonce, ad);

        let mut blocks = msg.chunks_exact_mut(16);

        for block in &mut blocks {
            let x = _mm_loadu_si128(block.as_ptr().cast());
            let c = _mm_xor_si128(x, keystream(&s));

            _mm_storeu_si128(block.as_mut_ptr().cast(), c);
            update(&mut s, x);
        }

        let rest = blocks.into_remainder();

        if !rest.is_empty() {
            let mut b = [0; 16];
            b[..rest.len()].copy_from_slice(rest);

            let x = load(&b);
            store(&mut b, _mm_xor_si128(x, keystream(&s)));
            rest.copy_from_slice(&b[..rest.len()]);

            update(&mut s, x);
        }

        finalize(&mut s, ad.len(), msg_len)
    }

    #[target_feature(enable = "aes")]
    pub(super) unsafe fn open(
        key: &[u8; 32], nonce: &[u8; 32], ad: &[u8], msg: &mut [u8],
        tag: &[u8; TAG_LEN],
    ) -> bool {
        let msg_len = msg.len();
        let mut s = init(key, nonce, ad);

        let mut blocks = msg.chunks_exact_mut(16);

        for block in &mut blocks {
            let c = _mm_loadu_si128(block.as_ptr().cast());
            let x = _mm_xor_si128(c, keystream(&s));

            _mm_storeu_si128(block.as_mut_ptr().cast(), x);
            update(&mut s, x);
        }

        let rest = blocks.into_remainder();

        if !rest.is_empty() {
            let mut b = [0; 16];
            b[..rest.len()].copy_from_slice(rest);

            let x = _mm_xor_si128(load(&b), keystream(&s));
            store(&mut b, x);
            rest.copy_from_slice(&b[..rest.len()]);

            // The state takes the plaintext, zero-padded: the bytes after it
            // hold keystream.
            b[rest.len()..].fill(0);
            update(&mut s, load(&b));
        }

        let ok = tags_match(&finalize(&mut s, ad.len(), msg_len), tag);

        if !ok {
            msg.fill(0);
        }

        ok
    }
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

    type Seal = fn(&[u8; 32], &[u8; 32], &[u8], &mut [u8]) -> [u8; TAG_LEN];
    type Open =
        fn(&[u8; 32], &[u8; 32], &[u8], &mut [u8], &[u8; TAG_LEN]) -> bool;

    /// Every implementation that this CPU can run, by name.
    fn implementations() -> Vec<(&'static str, Seal, Open)> {
        let mut v: Vec<(&'static str, Seal, Open)> = vec![
            ("dispatch", seal, open),
            ("portable", portable::seal, portable::open),
        ];

        #[cfg(target_arch = "x86_64")]
        if std::arch::is_x86_feature_detected!("aes") {
            fn s(k: &[u8; 32], n: &[u8; 32], a: &[u8], m: &mut [u8]) -> [u8; 16] {
                unsafe { aesni::seal(k, n, a, m) }
            }

            fn o(
                k: &[u8; 32], n: &[u8; 32], a: &[u8], m: &mut [u8], t: &[u8; 16],
            ) -> bool {
                unsafe { aesni::open(k, n, a, m, t) }
            }

            v.push(("aesni", s, o));
        }

        v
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
        for (name, seal, open) in implementations() {
            for (key, nonce, ad, msg, ct, tag) in VECTORS {
                let (key, nonce) = (key32(key), key32(nonce));
                let (ad, msg) = (unhex(ad), unhex(msg));

                let mut buf = msg.clone();
                let got = seal(&key, &nonce, &ad, &mut buf);
                assert_eq!(buf, unhex(ct), "{name}");
                assert_eq!(got.to_vec(), unhex(tag), "{name}");

                assert!(open(&key, &nonce, &ad, &mut buf, &got), "{name}");
                assert_eq!(buf, msg, "{name}");
            }

            for (key, nonce, ad, ct, tag) in BAD_VECTORS {
                let (key, nonce) = (key32(key), key32(nonce));
                let tag: [u8; 16] = unhex(tag).try_into().unwrap();

                let mut buf = unhex(ct);
                assert!(
                    !open(&key, &nonce, &unhex(ad), &mut buf, &tag),
                    "{name}"
                );
                assert!(buf.iter().all(|&b| b == 0), "{name}");
            }
        }
    }

    /// RFC 10032, Appendix A.3.1.
    #[cfg(target_arch = "x86_64")]
    #[test]
    fn rfc_update_vector() {
        if !std::arch::is_x86_feature_detected!("aes") {
            return;
        }

        let block = |s: &str| -> [u8; 16] { unhex(s).try_into().unwrap() };

        let before = [
            "1fa1207ed76c86f2c4bb40e8b395b43e",
            "b44c375e6c1e1978db64bcd12e9e332f",
            "0dab84bfa9f0226432ff630f233d4e5b",
            "d7ef65c9b93e8ee60c75161407b066e7",
            "a760bb3da073fbd92bdc24734b1f56fb",
            "a828a18d6a964497ac6e7e53c5f55c73",
        ];
        let m = "b165617ed04ab738afb2612c6d18a1ec";
        let after = [
            "e6bc643bae82dfa3d991b1b323839dcd",
            "648578232ba0f2f0a3677f617dc052c3",
            "ea788e0e572044a46059212dd007a789",
            "2f1498ae19b80da13fba698f088a8590",
            "a54c2ee95e8c2a2c3dae2ec743ae6b86",
            "a3240fceb68e32d5d114df1b5363ab67",
        ];

        unsafe {
            use std::arch::x86_64::_mm_loadu_si128;
            use std::arch::x86_64::_mm_storeu_si128;

            let mut s: aesni::State =
                before.map(|b| _mm_loadu_si128(block(b).as_ptr().cast()));

            aesni::update(&mut s, _mm_loadu_si128(block(m).as_ptr().cast()));

            for (i, expected) in after.iter().enumerate() {
                let mut out = [0u8; 16];
                _mm_storeu_si128(out.as_mut_ptr().cast(), s[i]);
                assert_eq!(out, block(expected), "S{i}");
            }
        }
    }

    /// All implementations agree, on lengths around block boundaries and
    /// packet sizes, and each rejects any changed bit.
    #[test]
    fn implementations_agree() {
        let impls = implementations();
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

                let mut first: Option<(Vec<u8>, [u8; 16])> = None;

                for (name, seal, open) in &impls {
                    let mut buf = msg.clone();
                    let tag = seal(&key, &nonce, &ad, &mut buf);

                    match first {
                        Some((ref ct, ref t)) => {
                            assert_eq!(&buf, ct, "{name} {msg_len} {ad_len}");
                            assert_eq!(&tag, t, "{name} {msg_len} {ad_len}");
                        },

                        None => first = Some((buf.clone(), tag)),
                    }

                    let mut opened = buf.clone();
                    assert!(open(&key, &nonce, &ad, &mut opened, &tag));
                    assert_eq!(opened, msg);

                    // One changed bit, in each of ciphertext, tag and ad.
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
}
