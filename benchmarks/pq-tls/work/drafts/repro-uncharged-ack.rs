// Reproduces the uncharged padded Initial ACK (upstream-issue-initial-padding.md).
// To run: copy to harness/tests/, then `cargo test --release --test
// repro-uncharged-ack -- --nocapture` (needs work/certs-webpki).

use boring::ssl::SslFiletype;

fn client_hello() -> Vec<Vec<u8>> {
    let tls = pq_tls_harness::tls_context("X25519MLKEM768", "mldsa44");
    let mut config =
        quiche::Config::with_boring_ssl_ctx_builder(quiche::PROTOCOL_VERSION, tls)
            .unwrap();
    config.set_application_protos(&[b"h3"]).unwrap();
    let scid = pq_tls_harness::random_cid();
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

fn server() -> quiche::Connection {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../work/certs-webpki/mldsa44");
    let mut tls = pq_tls_harness::tls_context("X25519MLKEM768", "mldsa44");
    tls.set_certificate_chain_file(dir.join("chain.pem")).unwrap();
    tls.set_private_key_file(dir.join("leaf.key"), SslFiletype::PEM)
        .unwrap();
    let mut config =
        quiche::Config::with_boring_ssl_ctx_builder(quiche::PROTOCOL_VERSION, tls)
            .unwrap();
    config.set_application_protos(&[b"h3"]).unwrap();
    let addr = "127.0.0.1:4433".parse().unwrap();
    quiche::accept(&pq_tls_harness::random_cid(), None, addr, addr, &mut config)
        .unwrap()
}

fn drain(conn: &mut quiche::Connection, label: &str) -> Vec<usize> {
    let mut out = vec![0; 1350];
    let mut sizes = Vec::new();
    while let Ok((len, _)) = conn.send(&mut out) {
        println!("  {label}: sent {len} B, first byte {:#04x}", out[0]);
        sizes.push(len);
    }
    sizes
}

#[test]
fn spaced_versus_together() {
    let ch = client_hello();
    assert_eq!(ch.len(), 2);
    let received: usize = ch.iter().map(|d| d.len()).sum();
    let addr = "127.0.0.1:4433".parse().unwrap();
    let info = quiche::RecvInfo { from: addr, to: addr };

    println!("together:");
    let mut s = server();
    for d in &ch {
        s.recv(&mut d.clone(), info).unwrap();
    }
    let together: usize = drain(&mut s, "after both").iter().sum();

    println!("spaced:");
    let mut s = server();
    s.recv(&mut ch[0].clone(), info).unwrap();
    let first: usize = drain(&mut s, "after datagram 1").iter().sum();
    s.recv(&mut ch[1].clone(), info).unwrap();
    let second: usize = drain(&mut s, "after datagram 2").iter().sum();

    println!(
        "received {received} B; together sent {together} B ({:.2}x); \
         spaced sent {first} + {second} = {} B ({:.2}x)",
        together as f64 / received as f64,
        first + second,
        (first + second) as f64 / received as f64
    );
}
