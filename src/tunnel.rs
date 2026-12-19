//! The EasyConnect L3 tunnel.
//!
//! After login the client derives a 48-byte token, then opens TLS connections
//! whose ClientHello carries the session id `L3IP`:
//!
//! 1. *query IP*: `00 00 00 00 | token | 8 x 00 | ff ff ff ff`; the reply starts
//!    with `00` and carries the virtual IP in bytes 4..8. This connection must
//!    stay open for as long as the tunnel is used.
//! 2. *send stream*: `05 00 00 00 | token | 8 x 00 | ip (reversed)`; reply byte
//!    `02`; afterwards every TLS record the client writes is one IP packet.
//! 3. *receive stream*: same with `06`, reply byte `01`; afterwards the server
//!    writes IP packets.

use std::io;
use std::net::Ipv4Addr;
use std::time::Duration;

use tokio::io::{BufReader, ReadHalf, WriteHalf};
use tokio::net::TcpStream;

use crate::legacy_tls::{self, ClientConfig, RecordReader, RecordWriter, TlsStream};
use crate::secret::Secret;

pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);

pub type Reader = RecordReader<BufReader<ReadHalf<TcpStream>>>;
pub type Writer = RecordWriter<WriteHalf<TcpStream>>;

/// The tunnel token: first 31 hex chars of the ECAgent TLS session id, a NUL,
/// then the 16-character TWFID.
#[derive(Clone)]
pub struct Token([u8; 48]);

impl std::fmt::Debug for Token {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Token([redacted])")
    }
}

impl Drop for Token {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.0);
    }
}

impl Token {
    pub fn derive(server_session_id: &[u8], twfid: &Secret) -> io::Result<Token> {
        let bad = |m: &str| io::Error::new(io::ErrorKind::InvalidData, m.to_string());
        let sid_hex = hex::encode(server_session_id);
        if sid_hex.len() < 31 {
            return Err(bad("server session id too short for a token"));
        }
        let tw = twfid.expose().as_bytes();
        if tw.len() != 16 {
            return Err(bad("TWFID is not 16 characters"));
        }
        let mut t = [0u8; 48];
        t[..31].copy_from_slice(&sid_hex.as_bytes()[..31]);
        t[31] = 0;
        t[32..].copy_from_slice(tw);
        Ok(Token(t))
    }

    pub fn bytes(&self) -> &[u8; 48] {
        &self.0
    }
}

pub const CMD_QUERY_IP: u8 = 0x00;
pub const CMD_SEND: u8 = 0x05;
pub const CMD_RECV: u8 = 0x06;

pub fn query_ip_message(token: &Token) -> [u8; 64] {
    let mut m = [0u8; 64];
    m[0] = CMD_QUERY_IP;
    m[4..52].copy_from_slice(token.bytes());
    m[60..64].copy_from_slice(&[0xff; 4]);
    m
}

pub fn stream_message(cmd: u8, token: &Token, ip: Ipv4Addr) -> [u8; 64] {
    let mut m = [0u8; 64];
    m[0] = cmd;
    m[4..52].copy_from_slice(token.bytes());
    let mut o = ip.octets();
    o.reverse();
    m[60..64].copy_from_slice(&o);
    m
}

pub fn parse_query_ip_reply(reply: &[u8]) -> io::Result<Ipv4Addr> {
    if reply.len() < 8 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "query-IP reply too short"));
    }
    if reply[0] != 0x00 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("server refused the IP request (reply {:#04x}); the session may have expired", reply[0]),
        ));
    }
    let ip = Ipv4Addr::new(reply[4], reply[5], reply[6], reply[7]);
    if ip.is_unspecified() {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "server assigned 0.0.0.0"));
    }
    Ok(ip)
}

/// Why a stream handshake was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamRefusal {
    /// `0x08`: the server ended the session; log in again.
    Shutdown,
    /// `0x05/0x06/0x07/0x09`: busy or session conflict; retry later.
    ReconnectLater(u8),
    Other(u8),
}

impl std::fmt::Display for StreamRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            StreamRefusal::Shutdown => write!(f, "server ended the session (0x08)"),
            StreamRefusal::ReconnectLater(c) => write!(f, "server asks to reconnect later ({c:#04x})"),
            StreamRefusal::Other(c) => write!(f, "unexpected stream reply {c:#04x}"),
        }
    }
}

impl std::error::Error for StreamRefusal {}

pub fn check_stream_reply(cmd: u8, reply: &[u8]) -> Result<(), StreamRefusal> {
    let expected = if cmd == CMD_SEND { 0x02 } else { 0x01 };
    match reply.first().copied() {
        Some(b) if b == expected => Ok(()),
        Some(0x08) => Err(StreamRefusal::Shutdown),
        Some(b @ (0x05 | 0x06 | 0x07 | 0x09)) => Err(StreamRefusal::ReconnectLater(b)),
        Some(b) => Err(StreamRefusal::Other(b)),
        None => Err(StreamRefusal::Other(0)),
    }
}

/// Where to connect and how.
#[derive(Clone)]
pub struct Endpoint {
    pub host: String,
    pub port: u16,
    pub tls: std::sync::Arc<ClientConfig>,
}

/// TCP + legacy TLS to the tunnel endpoint.
pub async fn open_tls(ep: &Endpoint) -> io::Result<TlsStream<TcpStream>> {
    let fut = async {
        let tcp = TcpStream::connect((ep.host.as_str(), ep.port)).await?;
        let _ = tcp.set_nodelay(true);
        let sock = socket2::SockRef::from(&tcp);
        let ka = socket2::TcpKeepalive::new().with_time(Duration::from_secs(30)).with_interval(Duration::from_secs(10));
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        let ka = ka.with_retries(3);
        let _ = sock.set_tcp_keepalive(&ka);
        legacy_tls::connect(tcp, &ep.tls).await
    };
    tokio::time::timeout(HANDSHAKE_TIMEOUT, fut)
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "tunnel TLS handshake timed out"))?
}

async fn first_reply(reader: &mut Reader) -> io::Result<Vec<u8>> {
    tokio::time::timeout(HANDSHAKE_TIMEOUT, reader.read_record())
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "no reply from tunnel"))??
        .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "tunnel closed before replying"))
}

/// Asks for the virtual IP. Returns the IP and the connection, which the caller
/// must keep open.
pub async fn query_ip(ep: &Endpoint, token: &Token) -> io::Result<(Ipv4Addr, Reader, Writer)> {
    let tls = open_tls(ep).await?;
    log::info!("tunnel TLS: {} {}", tls_version_name(tls.info.version), tls.info.suite.name());
    let (mut r, mut w) = tls.into_split();
    w.write_record(&query_ip_message(token)).await?;
    let reply = first_reply(&mut r).await?;
    let ip = parse_query_ip_reply(&reply)?;
    Ok((ip, r, w))
}

/// Opens the send (`CMD_SEND`) or receive (`CMD_RECV`) stream.
pub async fn open_stream(ep: &Endpoint, token: &Token, ip: Ipv4Addr, cmd: u8) -> io::Result<(Reader, Writer)> {
    let tls = open_tls(ep).await?;
    let (mut r, mut w) = tls.into_split();
    w.write_record(&stream_message(cmd, token, ip)).await?;
    let reply = first_reply(&mut r).await?;
    check_stream_reply(cmd, &reply).map_err(|e| {
        let kind = if e == StreamRefusal::Shutdown { io::ErrorKind::PermissionDenied } else { io::ErrorKind::Other };
        io::Error::new(kind, e)
    })?;
    Ok((r, w))
}

pub fn tls_version_name(v: u16) -> &'static str {
    match v {
        0x0301 => "TLS1.0",
        0x0302 => "TLS1.1",
        0x0303 => "TLS1.2",
        _ => "TLS?",
    }
}

/// Splits the receive stream into IP packets. The server normally sends one
/// packet per record, but nothing guarantees it, so packets are delimited by
/// the IP header length field.
#[derive(Default)]
pub struct PacketSplitter {
    buf: Vec<u8>,
}

impl PacketSplitter {
    pub fn push(&mut self, data: &[u8], out: &mut Vec<Vec<u8>>) {
        if self.buf.is_empty() {
            if let Some(n) = packet_len(data) {
                if n == data.len() {
                    out.push(data.to_vec());
                    return;
                }
            }
        }
        self.buf.extend_from_slice(data);
        loop {
            if self.buf.len() < 20 {
                return;
            }
            match packet_len(&self.buf) {
                Some(n) if n <= self.buf.len() => {
                    out.push(self.buf.drain(..n).collect());
                }
                Some(_) => return, // wait for the rest
                None => {
                    log::debug!("dropping {} bytes of non-IP data from tunnel", self.buf.len());
                    self.buf.clear();
                    return;
                }
            }
        }
    }
}

/// Total length of the IP packet starting at `b`, if it looks like one.
fn packet_len(b: &[u8]) -> Option<usize> {
    match b.first()? >> 4 {
        4 => {
            if b.len() < 4 {
                return None;
            }
            let ihl = (b[0] & 0x0f) as usize * 4;
            let total = u16::from_be_bytes([b[2], b[3]]) as usize;
            (ihl >= 20 && total >= ihl).then_some(total)
        }
        6 => {
            if b.len() < 6 {
                return None;
            }
            Some(40 + u16::from_be_bytes([b[4], b[5]]) as usize)
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn token() -> Token {
        let sid: Vec<u8> = (0u8..32).collect();
        Token::derive(&sid, &Secret::new("fedcba9876543210")).unwrap()
    }

    #[test]
    fn token_layout() {
        let t = token();
        let b = t.bytes();
        assert_eq!(&b[..31], b"000102030405060708090a0b0c0d0e0");
        assert_eq!(b[31], 0);
        assert_eq!(&b[32..], b"fedcba9876543210");
        assert!(Token::derive(&[1, 2, 3], &Secret::new("fedcba9876543210")).is_err());
        assert!(Token::derive(&[0; 32], &Secret::new("short")).is_err());
        assert!(!format!("{t:?}").contains("fedcba"));
    }

    #[test]
    fn handshake_messages() {
        let t = token();
        let q = query_ip_message(&t);
        assert_eq!(&q[..4], &[0, 0, 0, 0]);
        assert_eq!(&q[4..52], t.bytes());
        assert_eq!(&q[52..60], &[0; 8]);
        assert_eq!(&q[60..], &[0xff; 4]);

        let ip = Ipv4Addr::new(10, 1, 2, 3);
        let s = stream_message(CMD_SEND, &t, ip);
        assert_eq!(&s[..4], &[5, 0, 0, 0]);
        assert_eq!(&s[4..52], t.bytes());
        assert_eq!(&s[60..], &[3, 2, 1, 10]);
        let r = stream_message(CMD_RECV, &t, ip);
        assert_eq!(r[0], 6);
    }

    #[test]
    fn replies() {
        assert_eq!(parse_query_ip_reply(&[0, 0, 0, 0, 10, 9, 8, 7, 0, 0]).unwrap(), Ipv4Addr::new(10, 9, 8, 7));
        assert!(parse_query_ip_reply(&[1, 0, 0, 0, 10, 9, 8, 7]).is_err());
        assert!(parse_query_ip_reply(&[0, 0, 0]).is_err());
        assert_eq!(check_stream_reply(CMD_SEND, &[2, 0]), Ok(()));
        assert_eq!(check_stream_reply(CMD_RECV, &[1]), Ok(()));
        assert_eq!(check_stream_reply(CMD_SEND, &[1]), Err(StreamRefusal::Other(1)));
        assert_eq!(check_stream_reply(CMD_RECV, &[8]), Err(StreamRefusal::Shutdown));
        assert_eq!(check_stream_reply(CMD_SEND, &[7]), Err(StreamRefusal::ReconnectLater(7)));
    }

    fn ipv4_packet(len: usize, fill: u8) -> Vec<u8> {
        let mut p = vec![fill; len];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&(len as u16).to_be_bytes());
        p
    }

    #[test]
    fn splitter_handles_split_and_merged_records() {
        let a = ipv4_packet(60, 1);
        let b = ipv4_packet(1400, 2);
        let c = ipv4_packet(20, 3);
        let mut s = PacketSplitter::default();
        let mut out = Vec::new();
        s.push(&a, &mut out); // fast path
        let mut merged = b.clone();
        merged.extend_from_slice(&c[..10]);
        s.push(&merged, &mut out);
        s.push(&c[10..], &mut out);
        assert_eq!(out, vec![a, b, c]);
        // Garbage is dropped, not passed on.
        let mut out = Vec::new();
        s.push(&[0x00; 30], &mut out);
        assert!(out.is_empty());
        s.push(&ipv4_packet(40, 4), &mut out);
        assert_eq!(out.len(), 1);
    }
}
