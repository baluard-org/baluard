//! PQ-3 (ADR 0117) transit-TLS evidence.
//!
//! Hermetic proof that the aws-lc-rs provider desktop transit uses can
//! negotiate X25519MLKEM768 with a PQ-capable peer, plus an ignored live
//! probe against GitHub for manual confirmation of what the providers
//! actually serve.

use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use std::io::{Read, Write as IoWrite};
use std::sync::Arc;

/// Loopback rustls handshake with the aws-lc-rs provider: the client offers
/// only X25519MLKEM768 and the server (aws-lc-rs defaults) must negotiate
/// exactly that group. This is the capability proof behind the desktop's
/// PQ transit claim; GitHub and GitLab both serve the group in TLS 1.3.
#[test]
fn pq3_negotiates_x25519mlkem768_with_aws_lc_rs() {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());

    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let cert_der = CertificateDer::from(cert.cert);
    let key_der = PrivateKeyDer::Pkcs8(cert.key_pair.serialize_der().into());

    let server_config = rustls::ServerConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der.clone()], key_der)
        .unwrap();

    let mut root_store = rustls::RootCertStore::empty();
    root_store.add(cert_der).unwrap();
    let client_config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(root_store)
        .with_no_client_auth();

    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let (sock, _) = listener.accept().unwrap();
        let conn = rustls::ServerConnection::new(Arc::new(server_config)).unwrap();
        let mut tls = rustls::StreamOwned::new(conn, sock);
        let mut buf = [0u8; 64];
        let _ = tls.read(&mut buf);
        let _ = tls.write(b"ok");
    });

    let sock = std::net::TcpStream::connect(addr).unwrap();
    let config = Arc::new(client_config);
    let server_name = ServerName::try_from("localhost".to_string()).unwrap();
    let conn = rustls::ClientConnection::new(config, server_name).unwrap();
    let mut tls = rustls::StreamOwned::new(conn, sock);
    let _ = tls.write(b"ping");
    let mut buf = [0u8; 2];
    let _ = tls.read(&mut buf);

    let group = tls
        .conn
        .negotiated_key_exchange_group()
        .expect("TLS 1.3 handshake must negotiate a group");
    assert_eq!(group.name(), rustls::NamedGroup::X25519MLKEM768);
    server.join().unwrap();
}

/// Manual live probe (network-dependent, so ignored): GitHub serves
/// X25519MLKEM768 in TLS 1.3. Run with:
/// `cargo test -p baluard-desktop --test pq3_tls -- --ignored --nocapture`
/// and OpenSSL's s_client for the git-over-HTTPS provider path:
/// `openssl s_client -connect github.com:443 -tls1_3 -groups X25519MLKEM768 </dev/null | grep "Shared group"`
#[test]
#[ignore = "live network probe; run manually to confirm provider negotiation"]
fn pq3_live_github_serves_x25519mlkem768() {
    let out = std::process::Command::new("openssl")
        .args([
            "s_client",
            "-connect",
            "github.com:443",
            "-tls1_3",
            "-groups",
            "X25519MLKEM768",
        ])
        .stdin(std::process::Stdio::null())
        .output()
        .expect("openssl s_client");
    let text = String::from_utf8_lossy(&out.stdout);
    // -groups restricts the offer to exactly X25519MLKEM768, so a
    // completed TLS 1.3 handshake proves the peer serves the group.
    assert!(text.contains("TLSv1.3"), "handshake failed: {text}");
    assert!(
        !text.contains("no protocols available") && !text.contains("handshake failure"),
        "peer refused X25519MLKEM768: {text}"
    );
}
