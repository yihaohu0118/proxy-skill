//! Interop check for the legacy TLS client against a local OpenSSL/LibreSSL
//! server, e.g.:
//!
//! ```sh
//! openssl req -x509 -newkey rsa:2048 -nodes -keyout k.pem -out c.pem -days 1 -subj /CN=localhost
//! openssl s_server -accept 127.0.0.1:44330 -cert c.pem -key k.pem -tls1_1 -cipher AES128-SHA -www
//! cargo run --example legacy_tls_check -- 127.0.0.1:44330 AES128-SHA
//! ```
//!
//! It performs the handshake (certificate not verified), sends `GET /` and
//! prints the first line of the reply.

use westlake_connect::legacy_tls::{connect, CipherSuite, ClientConfig, Verify};

#[tokio::main]
async fn main() -> std::io::Result<()> {
    let mut args = std::env::args().skip(1);
    let addr = args.next().unwrap_or_else(|| "127.0.0.1:44330".into());
    let suite = args.next().and_then(|s| CipherSuite::from_name(&s)).unwrap_or(CipherSuite::Aes128Sha);
    let tcp = tokio::net::TcpStream::connect(&addr).await?;
    let cfg = ClientConfig::tunnel(b"L3IP", vec![suite], Verify::Insecure);
    let tls = connect(tcp, &cfg).await?;
    println!("handshake ok: version {:04x}, {}", tls.info.version, tls.info.suite.name());
    let (mut r, mut w) = tls.into_split();
    w.write_record(b"GET / HTTP/1.0\r\n\r\n").await?;
    let mut got = Vec::new();
    while let Some(rec) = r.read_record().await? {
        got.extend_from_slice(&rec);
        if got.len() > 64 {
            break;
        }
    }
    let text = String::from_utf8_lossy(&got);
    println!("reply: {}", text.lines().next().unwrap_or("(empty)"));
    Ok(())
}
