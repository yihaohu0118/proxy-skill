//! HTTP proxy: `CONNECT host:port` tunnels and plain `GET http://...`
//! requests (forwarded with `Connection: close`, one request per connection).

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use bytes::Bytes;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use super::{relay, DialError, Dialer, Target};

const MAX_HEAD: usize = 64 << 10;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Head {
    pub method: String,
    pub target: String,
    pub version: String,
    pub headers: Vec<(String, String)>,
    /// Length of the head including the final CRLFCRLF.
    pub len: usize,
}

/// Parses a request head. `Ok(None)`: need more bytes.
pub fn parse_head(b: &[u8]) -> Result<Option<Head>, &'static str> {
    let Some(end) = b.windows(4).position(|w| w == b"\r\n\r\n") else {
        if b.len() > MAX_HEAD {
            return Err("request head too large");
        }
        return Ok(None);
    };
    let text = std::str::from_utf8(&b[..end]).map_err(|_| "non-UTF-8 request head")?;
    let mut lines = text.split("\r\n");
    let first = lines.next().ok_or("empty request")?;
    let mut parts = first.split(' ').filter(|s| !s.is_empty());
    let method = parts.next().ok_or("no method")?.to_string();
    let target = parts.next().ok_or("no target")?.to_string();
    let version = parts.next().ok_or("no version")?.to_string();
    if !version.starts_with("HTTP/1.") {
        return Err("not HTTP/1.x");
    }
    let mut headers = Vec::new();
    for l in lines {
        let (k, v) = l.split_once(':').ok_or("bad header line")?;
        headers.push((k.trim().to_string(), v.trim().to_string()));
    }
    Ok(Some(Head { method, target, version, headers, len: end + 4 }))
}

/// Splits `host:port`, `[v6]:port` or `host` (with `default_port`).
pub fn split_authority(a: &str, default_port: u16) -> Option<Target> {
    let (host, port) = if let Some(rest) = a.strip_prefix('[') {
        let (h, after) = rest.split_once(']')?;
        let port = match after.strip_prefix(':') {
            Some(p) => p.parse().ok()?,
            None if after.is_empty() => default_port,
            None => return None,
        };
        (h.to_string(), port)
    } else {
        match a.rsplit_once(':') {
            Some((h, p)) => (h.to_string(), p.parse().ok()?),
            None => (a.to_string(), default_port),
        }
    };
    if host.is_empty() {
        return None;
    }
    Some(match host.parse() {
        Ok(ip) => Target::Addr(SocketAddr::new(ip, port)),
        Err(_) => Target::Name(host, port),
    })
}

/// For an absolute-form request (`GET http://host/path`): the target and the
/// head rewritten to origin-form for the upstream server.
pub fn rewrite_absolute(h: &Head) -> Result<(Target, Vec<u8>), &'static str> {
    let rest = h.target.strip_prefix("http://").ok_or("only http:// URLs (use CONNECT for https)")?;
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let authority = authority.rsplit_once('@').map(|(_, a)| a).unwrap_or(authority);
    let target = split_authority(authority, 80).ok_or("bad host")?;
    let mut out = format!("{} {} {}\r\n", h.method, path, h.version);
    let mut has_host = false;
    for (k, v) in &h.headers {
        let lk = k.to_ascii_lowercase();
        if lk.starts_with("proxy-") || lk == "connection" || lk == "keep-alive" {
            continue;
        }
        has_host |= lk == "host";
        out.push_str(&format!("{k}: {v}\r\n"));
    }
    if !has_host {
        out.push_str(&format!("Host: {authority}\r\n"));
    }
    out.push_str("Connection: close\r\n\r\n");
    Ok((target, out.into_bytes()))
}

fn status_for(e: &DialError) -> &'static str {
    match e {
        DialError::Rejected => "403 Forbidden",
        DialError::TimedOut => "504 Gateway Timeout",
        DialError::NoTunnel => "503 Service Unavailable",
        _ => "502 Bad Gateway",
    }
}

async fn respond(client: &mut TcpStream, status: &str, msg: &str) -> io::Result<()> {
    let body = format!("westlake-connect: {msg}\n");
    let r = format!(
        "HTTP/1.1 {status}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    client.write_all(r.as_bytes()).await
}

pub async fn serve(listener: TcpListener, dialer: Arc<Dialer>) -> io::Result<()> {
    loop {
        let (client, peer) = listener.accept().await?;
        let dialer = dialer.clone();
        tokio::spawn(async move {
            if let Err(e) = handle(client, peer, &dialer).await {
                log::debug!("http {peer}: {e}");
            }
        });
    }
}

async fn handle(mut client: TcpStream, peer: SocketAddr, dialer: &Dialer) -> io::Result<()> {
    let _ = client.set_nodelay(true);
    let mut buf = Vec::with_capacity(4096);
    let head = loop {
        match parse_head(&buf) {
            Ok(Some(h)) => break h,
            Ok(None) => {
                let mut tmp = [0u8; 4096];
                let n = client.read(&mut tmp).await?;
                if n == 0 {
                    return Ok(());
                }
                buf.extend_from_slice(&tmp[..n]);
            }
            Err(e) => {
                respond(&mut client, "400 Bad Request", e).await?;
                return Ok(());
            }
        }
    };
    let rest = buf.split_off(head.len);

    if head.method.eq_ignore_ascii_case("CONNECT") {
        let Some(target) = split_authority(&head.target, 443) else {
            respond(&mut client, "400 Bad Request", "bad CONNECT target").await?;
            return Ok(());
        };
        let (up, how) = match dialer.dial(&target).await {
            Ok(x) => x,
            Err(e) => {
                log::warn!("http {peer} CONNECT {target}: {e}");
                respond(&mut client, status_for(&e), &e.to_string()).await?;
                return Ok(());
            }
        };
        log::info!("http {peer} CONNECT {target} ({how:?})");
        client.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n").await?;
        relay(client, up, Bytes::from(rest)).await?;
        return Ok(());
    }

    let (target, new_head) = match rewrite_absolute(&head) {
        Ok(x) => x,
        Err(e) => {
            respond(&mut client, "400 Bad Request", e).await?;
            return Ok(());
        }
    };
    let (up, how) = match dialer.dial(&target).await {
        Ok(x) => x,
        Err(e) => {
            log::warn!("http {peer} {} {target}: {e}", head.method);
            respond(&mut client, status_for(&e), &e.to_string()).await?;
            return Ok(());
        }
    };
    log::info!("http {peer} {} {target} ({how:?})", head.method);
    let mut first = new_head;
    first.extend_from_slice(&rest);
    relay(client, up, Bytes::from(first)).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn connect_head() {
        let raw = b"CONNECT git.intra.example.edu:443 HTTP/1.1\r\nHost: git.intra.example.edu:443\r\n\r\nEXTRA";
        let h = parse_head(raw).unwrap().unwrap();
        assert_eq!(h.method, "CONNECT");
        assert_eq!(h.target, "git.intra.example.edu:443");
        assert_eq!(&raw[h.len..], b"EXTRA");
        assert_eq!(split_authority(&h.target, 443), Some(Target::Name("git.intra.example.edu".into(), 443)));
        assert_eq!(split_authority("10.1.2.3:2222", 443), Some(Target::Addr("10.1.2.3:2222".parse().unwrap())));
        assert_eq!(split_authority("[::1]:8443", 443), Some(Target::Addr("[::1]:8443".parse().unwrap())));
        assert_eq!(split_authority("host", 80), Some(Target::Name("host".into(), 80)));
        assert_eq!(split_authority("host:notaport", 80), None);
        assert!(parse_head(b"CONNECT x:1 HTTP/1.1\r\nHost: x").unwrap().is_none());
    }

    #[test]
    fn absolute_get_is_rewritten() {
        let raw = b"GET http://10.1.2.3:8000/a/b?c=d HTTP/1.1\r\nHost: 10.1.2.3:8000\r\nProxy-Connection: keep-alive\r\nAccept: */*\r\n\r\n";
        let h = parse_head(raw).unwrap().unwrap();
        let (t, out) = rewrite_absolute(&h).unwrap();
        assert_eq!(t, Target::Addr("10.1.2.3:8000".parse().unwrap()));
        let s = String::from_utf8(out).unwrap();
        assert_eq!(s, "GET /a/b?c=d HTTP/1.1\r\nHost: 10.1.2.3:8000\r\nAccept: */*\r\nConnection: close\r\n\r\n");

        let h = parse_head(b"GET http://intra.example.edu HTTP/1.0\r\n\r\n").unwrap().unwrap();
        let (t, out) = rewrite_absolute(&h).unwrap();
        assert_eq!(t, Target::Name("intra.example.edu".into(), 80));
        assert!(String::from_utf8(out).unwrap().starts_with("GET / HTTP/1.0\r\nHost: intra.example.edu\r\n"));

        let h = parse_head(b"GET https://x/ HTTP/1.1\r\n\r\n").unwrap().unwrap();
        assert!(rewrite_absolute(&h).is_err());
        assert!(parse_head(b"GET / SPDY/3\r\n\r\n").is_err());
    }
}
