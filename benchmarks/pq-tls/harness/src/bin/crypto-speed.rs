//! crypto-speed: times the public-key operations of a TLS 1.3 handshake in
//! the BoringSSL that the harness links (through boring-sys), one thread, to
//! separate the cryptography's share of the `lan` timings from the rest.
//!
//! For each operation it prints the median of 7 batches of about 0.1 s, in
//! microseconds per call. The messages are 130 bytes, about the size of TLS
//! 1.3's CertificateVerify input; the ECDSA digests match the curves (SHA-256,
//! -384, -512).
//!
//! Usage: crypto-speed

use boring_sys as ffi;
use std::ptr;
use std::time::Duration;
use std::time::Instant;

/// Microseconds per call: the median of 7 batches of about 0.1 s each.
fn time<F: FnMut()>(mut f: F) -> f64 {
    let mut n = 1u64;
    loop {
        let t = Instant::now();
        for _ in 0..n {
            f();
        }
        if t.elapsed() > Duration::from_millis(100) {
            break;
        }
        n *= 2;
    }
    let mut v: Vec<f64> = (0..7)
        .map(|_| {
            let t = Instant::now();
            for _ in 0..n {
                f();
            }
            t.elapsed().as_secs_f64() * 1e6 / n as f64
        })
        .collect();
    v.sort_by(|a, b| a.partial_cmp(b).unwrap());
    v[3]
}

fn row(name: &str, us: f64) {
    println!("{name:<28} {us:>9.1} us");
}

unsafe fn ec(name: &str, nid: i32, dlen: usize) {
    let k = ffi::EC_KEY_new_by_curve_name(nid);
    assert_eq!(ffi::EC_KEY_generate_key(k), 1);
    let peer = ffi::EC_KEY_new_by_curve_name(nid);
    assert_eq!(ffi::EC_KEY_generate_key(peer), 1);
    let digest = [7u8; 64];
    let mut sig = vec![0u8; ffi::ECDSA_size(k)];
    let mut slen: u32 = 0;
    row(
        &format!("{name} keygen"),
        time(|| {
            let t = ffi::EC_KEY_new_by_curve_name(nid);
            assert_eq!(ffi::EC_KEY_generate_key(t), 1);
            ffi::EC_KEY_free(t);
        }),
    );
    let mut out = [0u8; 66];
    row(
        &format!("{name} ECDH"),
        time(|| {
            let r = ffi::ECDH_compute_key(
                out.as_mut_ptr().cast(),
                out.len(),
                ffi::EC_KEY_get0_public_key(peer),
                k,
                None,
            );
            assert!(r > 0);
        }),
    );
    row(
        &format!("{name} ECDSA sign"),
        time(|| {
            assert_eq!(
                ffi::ECDSA_sign(
                    0,
                    digest.as_ptr(),
                    dlen,
                    sig.as_mut_ptr(),
                    &mut slen,
                    k
                ),
                1
            );
        }),
    );
    let s = sig[..slen as usize].to_vec();
    row(
        &format!("{name} ECDSA verify"),
        time(|| {
            assert_eq!(
                ffi::ECDSA_verify(
                    0,
                    digest.as_ptr(),
                    dlen,
                    s.as_ptr(),
                    s.len(),
                    k
                ),
                1
            );
        }),
    );
}

macro_rules! mldsa {
    ($name:expr, $gen:ident, $sign:ident, $verify:ident, $pubfp:ident, $priv:ident, $pubt:ident, $pkb:ident, $sigb:ident) => {{
        let mut pk = vec![0u8; ffi::$pkb as usize];
        let mut seed = [0u8; 32];
        let mut sk: Box<ffi::$priv> = Box::new(std::mem::zeroed());
        assert_eq!(ffi::$gen(pk.as_mut_ptr(), seed.as_mut_ptr(), &mut *sk), 1);
        let mut vk: Box<ffi::$pubt> = Box::new(std::mem::zeroed());
        assert_eq!(ffi::$pubfp(&mut *vk, &*sk), 1);
        let msg = [9u8; 130]; // TLS 1.3 CertificateVerify input size
        let mut sig = vec![0u8; ffi::$sigb as usize];
        row(
            &format!("{} sign", $name),
            time(|| {
                assert_eq!(
                    ffi::$sign(
                        sig.as_mut_ptr(),
                        &*sk,
                        msg.as_ptr(),
                        msg.len(),
                        ptr::null(),
                        0
                    ),
                    1
                );
            }),
        );
        row(
            &format!("{} verify", $name),
            time(|| {
                assert_eq!(
                    ffi::$verify(
                        &*vk,
                        sig.as_ptr(),
                        sig.len(),
                        msg.as_ptr(),
                        msg.len(),
                        ptr::null(),
                        0
                    ),
                    1
                );
            }),
        );
    }};
}

macro_rules! mlkem {
    ($name:expr, $gen:ident, $encap:ident, $decap:ident, $pubfp:ident, $priv:ident, $pubt:ident, $pkb:ident, $ctb:ident) => {{
        let mut pk = vec![0u8; ffi::$pkb as usize];
        let mut sk: Box<ffi::$priv> = Box::new(std::mem::zeroed());
        row(
            &format!("{} keygen", $name),
            time(|| {
                ffi::$gen(pk.as_mut_ptr(), ptr::null_mut(), &mut *sk);
            }),
        );
        let mut ek: Box<ffi::$pubt> = Box::new(std::mem::zeroed());
        ffi::$pubfp(&mut *ek, &*sk);
        let mut ct = vec![0u8; ffi::$ctb as usize];
        let mut ss = [0u8; 32];
        row(
            &format!("{} encap", $name),
            time(|| {
                ffi::$encap(ct.as_mut_ptr(), ss.as_mut_ptr(), &*ek);
            }),
        );
        row(
            &format!("{} decap", $name),
            time(|| {
                assert_eq!(
                    ffi::$decap(ss.as_mut_ptr(), ct.as_ptr(), ct.len(), &*sk),
                    1
                );
            }),
        );
    }};
}

fn main() {
    unsafe {
        let (mut p, mut s, mut out) = ([0u8; 32], [0u8; 32], [0u8; 32]);
        let (mut p2, mut s2) = ([0u8; 32], [0u8; 32]);
        ffi::X25519_keypair(p2.as_mut_ptr(), s2.as_mut_ptr());
        row(
            "X25519 keygen",
            time(|| ffi::X25519_keypair(p.as_mut_ptr(), s.as_mut_ptr())),
        );
        row(
            "X25519 ECDH",
            time(|| {
                assert_eq!(
                    ffi::X25519(out.as_mut_ptr(), s.as_ptr(), p2.as_ptr()),
                    1
                );
            }),
        );
        let (mut ep, mut es, mut sig) = ([0u8; 32], [0u8; 64], [0u8; 64]);
        ffi::ED25519_keypair(ep.as_mut_ptr(), es.as_mut_ptr());
        let msg = [9u8; 130];
        row(
            "Ed25519 sign",
            time(|| {
                assert_eq!(
                    ffi::ED25519_sign(
                        sig.as_mut_ptr(),
                        msg.as_ptr(),
                        msg.len(),
                        es.as_ptr()
                    ),
                    1
                );
            }),
        );
        row(
            "Ed25519 verify",
            time(|| {
                assert_eq!(
                    ffi::ED25519_verify(
                        msg.as_ptr(),
                        msg.len(),
                        sig.as_ptr(),
                        ep.as_ptr()
                    ),
                    1
                );
            }),
        );
        ec("P-256", ffi::NID_X9_62_prime256v1 as i32, 32);
        ec("P-384", ffi::NID_secp384r1 as i32, 48);
        ec("P-521", ffi::NID_secp521r1 as i32, 64);
        mlkem!(
            "ML-KEM-768",
            MLKEM768_generate_key,
            MLKEM768_encap,
            MLKEM768_decap,
            MLKEM768_public_from_private,
            MLKEM768_private_key,
            MLKEM768_public_key,
            MLKEM768_PUBLIC_KEY_BYTES,
            MLKEM768_CIPHERTEXT_BYTES
        );
        mlkem!(
            "ML-KEM-1024",
            MLKEM1024_generate_key,
            MLKEM1024_encap,
            MLKEM1024_decap,
            MLKEM1024_public_from_private,
            MLKEM1024_private_key,
            MLKEM1024_public_key,
            MLKEM1024_PUBLIC_KEY_BYTES,
            MLKEM1024_CIPHERTEXT_BYTES
        );
        mldsa!(
            "ML-DSA-44",
            MLDSA44_generate_key,
            MLDSA44_sign,
            MLDSA44_verify,
            MLDSA44_public_from_private,
            MLDSA44_private_key,
            MLDSA44_public_key,
            MLDSA44_PUBLIC_KEY_BYTES,
            MLDSA44_SIGNATURE_BYTES
        );
        mldsa!(
            "ML-DSA-65",
            MLDSA65_generate_key,
            MLDSA65_sign,
            MLDSA65_verify,
            MLDSA65_public_from_private,
            MLDSA65_private_key,
            MLDSA65_public_key,
            MLDSA65_PUBLIC_KEY_BYTES,
            MLDSA65_SIGNATURE_BYTES
        );
        mldsa!(
            "ML-DSA-87",
            MLDSA87_generate_key,
            MLDSA87_sign,
            MLDSA87_verify,
            MLDSA87_public_from_private,
            MLDSA87_private_key,
            MLDSA87_public_key,
            MLDSA87_PUBLIC_KEY_BYTES,
            MLDSA87_SIGNATURE_BYTES
        );
    }
}
