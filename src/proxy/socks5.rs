//! SOCKS5 (RFC 1928), CONNECT only, no authentication. Listen on loopback
//! unless you trust the network: there is no access control.

use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;

use bytes::Bytes;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use super::{relay, DialError, Dialer, Target};

pub const REP_OK: u8 = 0x00;
pub const REP_FAILURE: u8 = 0x01;
pub const REP_NOT_ALLOWED: u8 = 0x02;
pub const REP_NET_UNREACHABLE: u8 = 0x03;
pub const REP_HOST_UNREACHABLE: u8 = 0x04;
pub const REP_REFUSED: u8 = 0x05;
pub const REP_TTL_EXPIRED: u8 = 0x06;
pub const REP_CMD_UNSUPPORTED: u8 = 0x07;
pub const REP_ATYP_UNSUPPORTED: u8 = 0x08;

/// Parses the method-selection message. `Ok(None)`: need more bytes.
/// Returns (offers no-auth, bytes used).
pub fn parse_greeting(b: &[u8]) -> Result<Option<(bool, usize)>, &'static str> {
    if b.is_empty() {
        return Ok(None);
    }
    if b[0] != 5 {
        return Err("not SOCKS5");
    }
    if b.len() < 2 {
        return Ok(None);
    }
    let n = b[1] as usize;
    if b.len() < 2 + n {
        return Ok(None);
    }
    Ok(Some((b[2..2 + n].contains(&0), 2 + n)))
}

/// Parses a request. `Ok(None)`: need more bytes. `Err(rep)`: reply code to send.
pub fn parse_request(b: &[u8]) -> Result<Option<(Target, usize)>, u8> {
    if b.len() < 4 {
        return Ok(None);
    }
    if b[0] != 5 {
        return Err(REP_FAILURE);
    }
    let cmd = b[1];
    let (target, used) = match b[3] {
        1 => {
            if b.len() < 10 {
                return Ok(None);
            }
            let ip = Ipv4Addr::new(b[4], b[5], b[6], b[7]);
            let port = u16::from_be_bytes([b[8], b[9]]);
            (Target::Addr(SocketAddr::new(ip.into(), port)), 10)
        }
        3 => {
            if b.len() < 5 {
                return Ok(None);
            }
            let n = b[4] as usize;
            if b.len() < 5 + n + 2 {
                return Ok(None);
            }
            let name = std::str::from_utf8(&b[5..5 + n]).map_err(|_| REP_HOST_UNREACHABLE)?.to_string();
            if name.is_empty() {
                return Err(REP_HOST_UNREACHABLE);
            }
            let port = u16::from_be_bytes([b[5 + n], b[6 + n]]);
            (Target::Name(name, port), 7 + n)
        }
        4 => {
            if b.len() < 22 {
                return Ok(None);
            }
            let mut o = [0u8; 16];
            o.copy_from_slice(&b[4..20]);
            let port = u16::from_be_bytes([b[20], b[21]]);
            (Target::Addr(SocketAddr::new(Ipv6Addr::from(o).into(), port)), 22)
        }
        _ => return Err(REP_ATYP_UNSUPPORTED),
    };
    if cmd != 1 {
        return Err(REP_CMD_UNSUPPORTED);
    }
    Ok(Some((target, used)))
}

pub fn reply(rep: u8) -> [u8; 10] {
    [5, rep, 0, 1, 0, 0, 0, 0, 0, 0]
}

fn rep_for(e: &DialError) -> u8 {
    match e {
        DialError::Rejected => REP_NOT_ALLOWED,
        DialError::NoTunnel => REP_NET_UNREACHABLE,
        DialError::Refused => REP_REFUSED,
        DialError::TimedOut => REP_TTL_EXPIRED,
        DialError::Unreachable(_) => REP_HOST_UNREACHABLE,
    }
}

pub async fn serve(listener: TcpListener, dialer: Arc<Dialer>) -> io::Result<()> {
    loop {
        let (client, peer) = listener.accept().await?;
        let dialer = dialer.clone();
        tokio::spawn(async move {
            if let Err(e) = handle(client, peer, &dialer).await {
                log::debug!("socks5 {peer}: {e}");
            }
        });
    }
}

async fn read_more(s: &mut TcpStream, buf: &mut Vec<u8>) -> io::Result<()> {
    let mut tmp = [0u8; 512];
    let n = s.read(&mut tmp).await?;
    if n == 0 {
        return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "client closed"));
    }
    buf.extend_from_slice(&tmp[..n]);
    if buf.len() > 4096 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "request too long"));
    }
    Ok(())
}

async fn handle(mut client: TcpStream, peer: SocketAddr, dialer: &Dialer) -> io::Result<()> {
    let _ = client.set_nodelay(true);
    let mut buf = Vec::with_capacity(512);
    let (no_auth, used) = loop {
        match parse_greeting(&buf) {
            Ok(Some(x)) => break x,
            Ok(None) => read_more(&mut client, &mut buf).await?,
            Err(e) => return Err(io::Error::new(io::ErrorKind::InvalidData, e)),
        }
    };
    buf.drain(..used);
    if !no_auth {
        client.write_all(&[5, 0xff]).await?;
        return Err(io::Error::new(io::ErrorKind::PermissionDenied, "client wants authentication"));
    }
    client.write_all(&[5, 0]).await?;

    let (target, used) = loop {
        match parse_request(&buf) {
            Ok(Some(x)) => break x,
            Ok(None) => read_more(&mut client, &mut buf).await?,
            Err(rep) => {
                client.write_all(&reply(rep)).await?;
                return Err(io::Error::new(io::ErrorKind::Unsupported, format!("request refused ({rep:#04x})")));
            }
        }
    };
    buf.drain(..used);

    let (up, how) = match dialer.dial(&target).await {
        Ok(x) => x,
        Err(e) => {
            log::warn!("socks5 {peer} -> {target}: {e}");
            client.write_all(&reply(rep_for(&e))).await?;
            return Ok(());
        }
    };
    log::info!("socks5 {peer} -> {target} ({how:?})");
    client.write_all(&reply(REP_OK)).await?;
    let (u, d) = relay(client, up, Bytes::from(buf)).await?;
    log::debug!("socks5 {peer} -> {target} closed, {u} bytes up, {d} bytes down");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn greeting() {
        assert_eq!(parse_greeting(&[]), Ok(None));
        assert_eq!(parse_greeting(&[5]), Ok(None));
        assert_eq!(parse_greeting(&[5, 2, 0]), Ok(None));
        assert_eq!(parse_greeting(&[5, 2, 2, 0]), Ok(Some((true, 4))));
        assert_eq!(parse_greeting(&[5, 1, 2]), Ok(Some((false, 3))));
        assert!(parse_greeting(&[4, 1, 0]).is_err());
    }

    #[test]
    fn requests() {
        let ipv4 = [5, 1, 0, 1, 10, 1, 2, 3, 0x08, 0xae];
        assert_eq!(parse_request(&ipv4), Ok(Some((Target::Addr("10.1.2.3:2222".parse().unwrap()), 10))));
        assert_eq!(parse_request(&ipv4[..7]), Ok(None));

        let mut dom = vec![5, 1, 0, 3, 11];
        dom.extend_from_slice(b"example.edu");
        dom.extend_from_slice(&443u16.to_be_bytes());
        assert_eq!(parse_request(&dom), Ok(Some((Target::Name("example.edu".into(), 443), dom.len()))));
        assert_eq!(parse_request(&dom[..dom.len() - 1]), Ok(None));

        let mut v6 = vec![5, 1, 0, 4];
        v6.extend_from_slice(&Ipv6Addr::LOCALHOST.octets());
        v6.extend_from_slice(&80u16.to_be_bytes());
        assert_eq!(parse_request(&v6), Ok(Some((Target::Addr("[::1]:80".parse().unwrap()), 22))));

        // UDP ASSOCIATE and BIND are not supported.
        assert_eq!(parse_request(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0]), Err(REP_CMD_UNSUPPORTED));
        assert_eq!(parse_request(&[5, 1, 0, 9]), Err(REP_ATYP_UNSUPPORTED));
    }
}
