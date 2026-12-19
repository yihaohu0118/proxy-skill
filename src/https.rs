//! A small HTTPS/1.1 client for the EasyConnect web API.
//!
//! Every request uses its own connection with `Connection: close`. Besides
//! plain requests it supports the "ECAgent token" request: the tunnel token is
//! derived from the TLS session id the server picks in its ServerHello on a
//! connection that carries an authenticated request. rustls does not expose
//! that id, so the socket is wrapped in [`Tap`], which records the first bytes
//! the server sends, and the ServerHello is parsed from them.

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use rustls::pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

use crate::legacy_tls::session_id_from_server_stream;
use crate::secret::Secret;

pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_RESPONSE: usize = 8 << 20;
const TAP_LIMIT: usize = 64 << 10;

/// User agents the official clients send; some endpoints only answer XML to them.
pub const UA_WINDOWS: &str = "EasyConnect_windows";
pub const UA_LINUX: &str = "EasyConnect_Linux_Ubuntu";

#[derive(Debug, Clone)]
pub struct Response {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Response {
    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }

    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
    }
}

/// A request to send. Keep secrets out of `path`, it may be logged.
pub struct Request<'a> {
    pub method: &'a str,
    pub path: &'a str,
    pub twfid: Option<&'a Secret>,
    pub form: Option<&'a [(&'a str, &'a str)]>,
    pub user_agent: Option<&'a str>,
    /// Extra query string appended to `path` without being logged.
    pub secret_query: Option<String>,
}

impl<'a> Request<'a> {
    pub fn get(path: &'a str) -> Self {
        Request { method: "GET", path, twfid: None, form: None, user_agent: None, secret_query: None }
    }

    pub fn post(path: &'a str) -> Self {
        Request { method: "POST", ..Request::get(path) }
    }

    pub fn twfid(mut self, t: &'a Secret) -> Self {
        self.twfid = Some(t);
        self
    }

    pub fn form(mut self, f: &'a [(&'a str, &'a str)]) -> Self {
        self.form = Some(f);
        self
    }

    pub fn ua(mut self, ua: &'a str) -> Self {
        self.user_agent = Some(ua);
        self
    }
}

#[derive(Clone)]
pub struct HttpsClient {
    pub host: String,
    pub port: u16,
    connector: TlsConnector,
    server_name: ServerName<'static>,
    /// Intermediate certificates from the last verified handshake.
    intermediates: Arc<std::sync::Mutex<Vec<Vec<u8>>>>,
}

/// Splits `host[:port]` (port defaults to 443).
pub fn split_host_port(server: &str) -> io::Result<(String, u16)> {
    let s = server.trim().trim_start_matches("https://").trim_end_matches('/');
    if let Some((h, p)) = s.rsplit_once(':') {
        if !h.contains(':') {
            let port = p.parse().map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "bad port"))?;
            return Ok((h.to_string(), port));
        }
    }
    Ok((s.to_string(), 443))
}

impl HttpsClient {
    pub fn new(server: &str, insecure: bool) -> io::Result<Self> {
        let (host, port) = split_host_port(server)?;
        // ring keeps static/cross builds simple; the server only speaks TLS 1.2
        // (no post-quantum key exchange), so nothing is lost.
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let builder = rustls::ClientConfig::builder_with_provider(provider)
            // The server speaks TLS 1.2 only, and the token trick needs a
            // TLS 1.2 session id.
            .with_protocol_versions(&[&rustls::version::TLS12])
            .map_err(|e| io::Error::other(e.to_string()))?;
        let mut config = if insecure {
            builder
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(insecure::AcceptAny::new()))
                .with_no_client_auth()
        } else {
            let mut roots = rustls::RootCertStore::empty();
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            builder.with_root_certificates(roots).with_no_client_auth()
        };
        // Fresh full handshake every time: the server must pick a new session id.
        config.resumption = rustls::client::Resumption::disabled();
        let server_name = ServerName::try_from(host.clone())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "bad server name"))?;
        Ok(HttpsClient {
            host,
            port,
            connector: TlsConnector::from(Arc::new(config)),
            server_name,
            intermediates: Arc::default(),
        })
    }

    /// Intermediate CA certificates the server presented on its HTTPS port
    /// (verified unless `insecure`). Empty before the first request.
    pub fn intermediates(&self) -> Vec<Vec<u8>> {
        self.intermediates.lock().unwrap().clone()
    }

    pub fn host_header(&self) -> String {
        if self.port == 443 {
            self.host.clone()
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }

    async fn connect(&self) -> io::Result<tokio_rustls::client::TlsStream<Tap<TcpStream>>> {
        let tcp = tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect((self.host.as_str(), self.port)))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "connect timed out"))??;
        let _ = tcp.set_nodelay(true);
        let tls =
            tokio::time::timeout(CONNECT_TIMEOUT, self.connector.connect(self.server_name.clone(), Tap::new(tcp)))
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "TLS handshake timed out"))??;
        if let Some(chain) = tls.get_ref().1.peer_certificates() {
            if chain.len() > 1 {
                *self.intermediates.lock().unwrap() = chain[1..].iter().map(|c| c.as_ref().to_vec()).collect();
            }
        }
        Ok(tls)
    }

    fn encode(&self, req: &Request<'_>, close: bool) -> Vec<u8> {
        let body = req.form.map(form_urlencode).unwrap_or_default();
        let mut s = String::with_capacity(256 + body.len());
        s.push_str(req.method);
        s.push(' ');
        s.push_str(req.path);
        if let Some(q) = &req.secret_query {
            s.push(if req.path.contains('?') { '&' } else { '?' });
            s.push_str(q);
        }
        s.push_str(" HTTP/1.1\r\nHost: ");
        s.push_str(&self.host_header());
        s.push_str("\r\nAccept: */*\r\n");
        if let Some(ua) = req.user_agent {
            s.push_str("User-Agent: ");
            s.push_str(ua);
            s.push_str("\r\n");
        }
        if let Some(t) = req.twfid {
            s.push_str("Cookie: TWFID=");
            s.push_str(t.expose());
            s.push_str("\r\n");
        }
        if req.form.is_some() || req.method == "POST" {
            s.push_str("Content-Type: application/x-www-form-urlencoded\r\n");
            s.push_str(&format!("Content-Length: {}\r\n", body.len()));
        }
        if close {
            s.push_str("Connection: close\r\n");
        }
        s.push_str("\r\n");
        s.push_str(&body);
        s.into_bytes()
    }

    /// Sends one request and reads the whole response.
    pub async fn send(&self, req: Request<'_>) -> io::Result<Response> {
        log::debug!("HTTPS {} {}", req.method, req.path);
        let fut = async {
            let mut tls = self.connect().await?;
            tls.write_all(&self.encode(&req, true)).await?;
            tls.flush().await?;
            let mut v = read_responses(&mut tls, 1).await?;
            Ok::<_, io::Error>(v.remove(0))
        };
        tokio::time::timeout(REQUEST_TIMEOUT, fut)
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "request timed out"))?
    }

    /// Does a handshake only and returns the session id the server chose
    /// (diagnostics: the tunnel token needs one).
    pub async fn handshake_session_id(&self) -> io::Result<Vec<u8>> {
        let mut tls = self.connect().await?;
        let raw = tls.get_mut().0.take_captured();
        let _ = tls.shutdown().await;
        session_id_from_server_stream(&raw)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "no ServerHello session id"))
    }

    /// Fetches `/por/conf.csp` and `/por/rclist.csp` on one connection, like the
    /// official agent, and returns the server's TLS session id with both bodies.
    pub async fn ecagent_request(&self, twfid: &Secret) -> io::Result<(Vec<u8>, Response, Response)> {
        let fut = async {
            let mut tls = self.connect().await?;
            let raw = tls.get_mut().0.take_captured();
            let sid = session_id_from_server_stream(&raw)
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "no ServerHello session id"))?;
            let mut out = self.encode(&Request::get("/por/conf.csp").twfid(twfid), false);
            out.extend_from_slice(&self.encode(&Request::get("/por/rclist.csp").twfid(twfid), true));
            tls.write_all(&out).await?;
            tls.flush().await?;
            // Some servers answer only the first of two pipelined requests;
            // conf.csp is what matters, rclist.csp is optional.
            let mut v = read_responses(&mut tls, 2).await?;
            let conf = v.remove(0);
            let rclist = v.pop().unwrap_or(Response { status: 0, headers: Vec::new(), body: Vec::new() });
            Ok::<_, io::Error>((sid, conf, rclist))
        };
        tokio::time::timeout(REQUEST_TIMEOUT, fut)
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "request timed out"))?
    }
}

/// Reads until `count` complete responses are parsed. At EOF, returns what was
/// complete if that is at least one response.
async fn read_responses<S: AsyncRead + Unpin>(s: &mut S, count: usize) -> io::Result<Vec<Response>> {
    let mut buf = Vec::with_capacity(16 << 10);
    let mut chunk = vec![0u8; 16 << 10];
    let mut eof = false;
    loop {
        let mut out = Vec::new();
        let mut off = 0;
        while out.len() < count {
            // At EOF, whatever response comes next is the last one and may
            // run to the end of the stream.
            match parse_response(&buf[off..], eof)? {
                Some((r, used)) => {
                    out.push(r);
                    off += used;
                }
                None => break,
            }
        }
        if out.len() == count || (eof && !out.is_empty()) {
            return Ok(out);
        }
        if eof {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "connection closed before the response was complete",
            ));
        }
        let n = match s.read(&mut chunk).await {
            Ok(n) => n,
            // Servers often close without close_notify; treat as EOF.
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => 0,
            Err(e) => return Err(e),
        };
        if n == 0 {
            eof = true;
        } else {
            buf.extend_from_slice(&chunk[..n]);
            if buf.len() > MAX_RESPONSE {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "response too large"));
            }
        }
    }
}

/// Parses one HTTP/1.x response from the start of `buf`. Returns `None` if more
/// bytes are needed. `at_eof` lets a body without length end at EOF.
pub fn parse_response(buf: &[u8], at_eof: bool) -> io::Result<Option<(Response, usize)>> {
    let bad = |m: &str| io::Error::new(io::ErrorKind::InvalidData, m.to_string());
    let Some(head_end) = find(buf, b"\r\n\r\n") else {
        return Ok(None);
    };
    let head = std::str::from_utf8(&buf[..head_end]).map_err(|_| bad("non-UTF-8 response head"))?;
    let mut lines = head.split("\r\n");
    let status_line = lines.next().unwrap_or("");
    let mut parts = status_line.splitn(3, ' ');
    let ver = parts.next().unwrap_or("");
    if !ver.starts_with("HTTP/1.") {
        return Err(bad("not an HTTP/1.x response"));
    }
    let status: u16 = parts.next().and_then(|s| s.parse().ok()).ok_or_else(|| bad("bad status line"))?;
    let mut headers = Vec::new();
    for l in lines {
        if let Some((k, v)) = l.split_once(':') {
            headers.push((k.trim().to_string(), v.trim().to_string()));
        }
    }
    let get = |n: &str| headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(n)).map(|(_, v)| v.as_str());
    let body_start = head_end + 4;
    let rest = &buf[body_start..];
    let no_body = status / 100 == 1 || status == 204 || status == 304;
    let (body, used) = if no_body {
        (Vec::new(), 0)
    } else if get("transfer-encoding").is_some_and(|v| v.to_ascii_lowercase().contains("chunked")) {
        match decode_chunked(rest)? {
            Some(x) => x,
            None => return Ok(None),
        }
    } else if let Some(cl) = get("content-length") {
        let n: usize = cl.parse().map_err(|_| bad("bad Content-Length"))?;
        if rest.len() < n {
            return Ok(None);
        }
        (rest[..n].to_vec(), n)
    } else if at_eof {
        (rest.to_vec(), rest.len())
    } else {
        return Ok(None);
    };
    Ok(Some((Response { status, headers, body }, body_start + used)))
}

fn decode_chunked(mut b: &[u8]) -> io::Result<Option<(Vec<u8>, usize)>> {
    let total = b.len();
    let mut out = Vec::new();
    loop {
        let Some(le) = find(b, b"\r\n") else { return Ok(None) };
        let size_str = std::str::from_utf8(&b[..le]).unwrap_or("").split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size_str, 16)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "bad chunk size"))?;
        if size > MAX_RESPONSE {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "chunk too large"));
        }
        b = &b[le + 2..];
        if size == 0 {
            // Trailers end with an empty line.
            let Some(te) = find(b, b"\r\n") else { return Ok(None) };
            if te == 0 {
                b = &b[2..];
            } else {
                let Some(te) = find(b, b"\r\n\r\n") else { return Ok(None) };
                b = &b[te + 4..];
            }
            return Ok(Some((out, total - b.len())));
        }
        if b.len() < size + 2 {
            return Ok(None);
        }
        out.extend_from_slice(&b[..size]);
        b = &b[size + 2..];
    }
}

fn find(h: &[u8], n: &[u8]) -> Option<usize> {
    h.windows(n.len()).position(|w| w == n)
}

/// `application/x-www-form-urlencoded`, keys sorted like Go's url.Values.
pub fn form_urlencode(pairs: &[(&str, &str)]) -> String {
    let mut v: Vec<&(&str, &str)> = pairs.iter().collect();
    v.sort_by(|a, b| a.0.cmp(b.0));
    v.iter().map(|(k, val)| format!("{}={}", urlencode(k), urlencode(val))).collect::<Vec<_>>().join("&")
}

pub fn urlencode(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => o.push(b as char),
            b' ' => o.push('+'),
            _ => o.push_str(&format!("%{b:02X}")),
        }
    }
    o
}

/// Records the first bytes read from the inner stream.
pub struct Tap<S> {
    inner: S,
    captured: Vec<u8>,
    capturing: bool,
}

impl<S> Tap<S> {
    pub fn new(inner: S) -> Self {
        Tap { inner, captured: Vec::new(), capturing: true }
    }

    /// Returns what was captured and stops capturing.
    pub fn take_captured(&mut self) -> Vec<u8> {
        self.capturing = false;
        std::mem::take(&mut self.captured)
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Tap<S> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let r = Pin::new(&mut self.inner).poll_read(cx, buf);
        if self.capturing {
            let new = buf.filled()[before..].to_vec();
            let room = TAP_LIMIT.saturating_sub(self.captured.len());
            let take = new.len().min(room);
            self.captured.extend_from_slice(&new[..take]);
        }
        r
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Tap<S> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

mod insecure {
    use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
    use rustls::crypto::{verify_tls12_signature, verify_tls13_signature, WebPkiSupportedAlgorithms};
    use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
    use rustls::{DigitallySignedStruct, Error, SignatureScheme};

    /// Accepts any certificate but still checks handshake signatures.
    #[derive(Debug)]
    pub struct AcceptAny {
        algs: WebPkiSupportedAlgorithms,
    }

    impl AcceptAny {
        #[allow(deprecated)]
        pub fn new() -> Self {
            AcceptAny { algs: rustls::crypto::ring::default_provider().signature_verification_algorithms }
        }
    }

    impl ServerCertVerifier for AcceptAny {
        fn verify_server_cert(
            &self,
            _end_entity: &CertificateDer<'_>,
            _intermediates: &[CertificateDer<'_>],
            _server_name: &ServerName<'_>,
            _ocsp_response: &[u8],
            _now: UnixTime,
        ) -> Result<ServerCertVerified, Error> {
            Ok(ServerCertVerified::assertion())
        }

        fn verify_tls12_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, Error> {
            verify_tls12_signature(message, cert, dss, &self.algs)
        }

        fn verify_tls13_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, Error> {
            verify_tls13_signature(message, cert, dss, &self.algs)
        }

        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            self.algs.supported_schemes()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn form_encoding_sorted_and_escaped() {
        let f = form_urlencode(&[("svpn_name", "a b+c@x"), ("mitm", ""), ("svpn_password", "00ff")]);
        assert_eq!(f, "mitm=&svpn_name=a+b%2Bc%40x&svpn_password=00ff");
    }

    #[test]
    fn host_port() {
        assert_eq!(split_host_port("vpn.example.edu").unwrap(), ("vpn.example.edu".into(), 443));
        assert_eq!(split_host_port("https://vpn.example.edu:4433/").unwrap(), ("vpn.example.edu".into(), 4433));
    }

    #[test]
    fn response_content_length_and_pipelined() {
        let two = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhelloHTTP/1.1 404 Not Found\r\nServer: x\r\n\r\nbye";
        let (r1, used) = parse_response(two, false).unwrap().unwrap();
        assert_eq!(r1.status, 200);
        assert_eq!(r1.body, b"hello");
        assert!(parse_response(&two[used..], false).unwrap().is_none());
        let (r2, _) = parse_response(&two[used..], true).unwrap().unwrap();
        assert_eq!(r2.status, 404);
        assert_eq!(r2.header("server"), Some("x"));
        assert_eq!(r2.body, b"bye");
    }

    #[test]
    fn response_chunked() {
        let raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nWiki\r\n5;x=y\r\npedia\r\n0\r\n\r\nNEXT";
        let (r, used) = parse_response(raw, false).unwrap().unwrap();
        assert_eq!(r.body, b"Wikipedia");
        assert_eq!(&raw[used..], b"NEXT");
        assert!(parse_response(&raw[..raw.len() - 8], false).unwrap().is_none());
        // A huge chunk size is an error, not an overflow.
        let bad = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nffffffffffffffff\r\nab\r\n";
        assert!(parse_response(bad, true).is_err());
    }

    #[test]
    fn request_encoding_has_cookie_and_body() {
        let c = HttpsClient::new("vpn.example.edu", false).unwrap();
        let t = Secret::new("0123456789abcdef");
        let form = [("svpn_inputsms", "123456")];
        let raw =
            c.encode(&Request::post("/por/login_sms1.csp?apiversion=1").twfid(&t).form(&form).ua(UA_WINDOWS), true);
        let s = String::from_utf8(raw).unwrap();
        assert!(s.starts_with("POST /por/login_sms1.csp?apiversion=1 HTTP/1.1\r\nHost: vpn.example.edu\r\n"));
        assert!(s.contains("Cookie: TWFID=0123456789abcdef\r\n"));
        assert!(s.contains("Content-Length: 20\r\n"));
        assert!(s.ends_with("\r\n\r\nsvpn_inputsms=123456"));
    }
}
