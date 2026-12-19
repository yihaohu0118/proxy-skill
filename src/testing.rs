//! In-process fake EasyConnect server for end-to-end tests: HTTPS login API
//! (rustls) and the legacy-TLS L3 tunnel on the same port, routing tunnel
//! packets to a fake intranet host (a smoltcp TCP echo service).
//!
//! It implements the server side only as far as this client needs it.

use std::collections::{HashSet, VecDeque};
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex as StdMutex};
use std::task::{Context, Poll};
use std::time::Duration;

use rand::RngCore;
use rsa::pkcs8::EncodePrivateKey;
use rsa::traits::PublicKeyParts;
use rsa::{Pkcs1v15Encrypt, RsaPrivateKey};
use smoltcp::iface::{Config as IfaceConfig, Interface, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp;
use smoltcp::time::Instant as SInstant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, Mutex, Notify};

use crate::legacy_tls::{
    finished_data, handshake_msg, prf10, session_id_from_server_stream, CipherState, CipherSuite, CT_APPLICATION_DATA,
    CT_CHANGE_CIPHER_SPEC, CT_HANDSHAKE,
};

pub const PRE_TWFID: &str = "aaaaaaaaaaaaaaaa";
pub const TWFID: &str = "0123456789abcdef";
pub const USER: &str = "alice";
pub const PASSWORD: &str = "correct horse";
pub const CSRF: &str = "csrf123";
pub const SMS_CODE: &str = "123456";
pub const CLIENT_IP: Ipv4Addr = Ipv4Addr::new(10, 9, 0, 2);
pub const PEER_IP: Ipv4Addr = Ipv4Addr::new(10, 1, 2, 3);
pub const ECHO_PORT: u16 = 2222;

#[derive(Default)]
pub struct Stats {
    pub recv_streams: usize,
    pub send_streams: usize,
    pub ip_queries: usize,
    pub heartbeats: usize,
}

struct Shared {
    sk: RsaPrivateKey,
    cert_der: Vec<u8>,
    acceptor: tokio_rustls::TlsAcceptor,
    authorized: StdMutex<HashSet<String>>,
    tokens: StdMutex<HashSet<Vec<u8>>>,
    to_peer: mpsc::Sender<Vec<u8>>,
    from_peer: Arc<Mutex<mpsc::Receiver<Vec<u8>>>>,
    kill_recv: Notify,
    stats: StdMutex<Stats>,
}

pub struct FakeServer {
    pub addr: SocketAddr,
    shared: Arc<Shared>,
}

impl FakeServer {
    pub async fn start() -> FakeServer {
        let mut rng = rand::thread_rng();
        let sk = RsaPrivateKey::new(&mut rng, 2048).unwrap();
        let pkcs8 = sk.to_pkcs8_der().unwrap();
        let pkcs8_der = rustls::pki_types::PrivatePkcs8KeyDer::from(pkcs8.as_bytes().to_vec());
        let kp = rcgen::KeyPair::from_pkcs8_der_and_sign_algo(&pkcs8_der, &rcgen::PKCS_RSA_SHA256).unwrap();
        let cert = rcgen::CertificateParams::new(vec!["localhost".to_string()]).unwrap().self_signed(&kp).unwrap();
        let cert_der = cert.der().to_vec();

        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let cfg = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS12])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![rustls::pki_types::CertificateDer::from(cert_der.clone())],
                rustls::pki_types::PrivateKeyDer::Pkcs8(pkcs8_der),
            )
            .unwrap();

        let (to_peer, peer_in) = mpsc::channel(4096);
        let (peer_out, from_peer) = mpsc::channel(4096);
        tokio::spawn(fake_peer(peer_in, peer_out));

        let shared = Arc::new(Shared {
            sk,
            cert_der,
            acceptor: tokio_rustls::TlsAcceptor::from(Arc::new(cfg)),
            authorized: StdMutex::new(HashSet::new()),
            tokens: StdMutex::new(HashSet::new()),
            to_peer,
            from_peer: Arc::new(Mutex::new(from_peer)),
            kill_recv: Notify::new(),
            stats: StdMutex::new(Stats::default()),
        });
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let sh = shared.clone();
        tokio::spawn(async move {
            loop {
                let (tcp, _) = listener.accept().await.unwrap();
                let sh = sh.clone();
                tokio::spawn(async move {
                    let _ = serve_conn(tcp, sh).await;
                });
            }
        });
        FakeServer { addr, shared }
    }

    /// Closes the current receive stream (server side), like a network blip.
    pub fn kill_recv_stream(&self) {
        self.shared.kill_recv.notify_waiters();
    }

    pub fn stats(&self) -> std::sync::MutexGuard<'_, Stats> {
        self.shared.stats.lock().unwrap()
    }
}

async fn serve_conn(mut tcp: TcpStream, sh: Arc<Shared>) -> io::Result<()> {
    let mut hdr = [0u8; 5];
    tcp.read_exact(&mut hdr).await?;
    let len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
    let mut body = vec![0u8; len];
    tcp.read_exact(&mut body).await?;
    // ClientHello: type(1) len(3) version(2) random(32) sid_len(1) sid
    let sid_len = body[38] as usize;
    let sid = &body[39..39 + sid_len];
    if sid.starts_with(b"L3IP") {
        let (r, w) = legacy_accept(tcp, body, &sh).await?;
        return l3(r, w, sh).await;
    }
    let mut prefix = hdr.to_vec();
    prefix.extend_from_slice(&body);
    let stream = Replay { prefix, pos: 0, inner: tcp, written: Vec::new() };
    let mut tls = sh.acceptor.accept(stream).await?;
    let sid = session_id_from_server_stream(&tls.get_ref().0.written).unwrap_or_default();
    http_loop(&mut tls, &sid, &sh).await
}

/// Replays the already-read ClientHello, and records what the server writes
/// (to learn the session id it chose).
struct Replay {
    prefix: Vec<u8>,
    pos: usize,
    inner: TcpStream,
    written: Vec<u8>,
}

impl AsyncRead for Replay {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        if self.pos < self.prefix.len() {
            let n = (self.prefix.len() - self.pos).min(buf.remaining());
            let start = self.pos;
            buf.put_slice(&self.prefix[start..start + n]);
            self.pos += n;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for Replay {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let r = Pin::new(&mut self.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = &r {
            if self.written.len() < 65536 {
                let n = *n;
                self.written.extend_from_slice(&buf[..n]);
            }
        }
        r
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

fn form_value(form: &str, key: &str) -> String {
    for pair in form.split('&') {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        if k == key {
            let mut out = Vec::new();
            let b = v.as_bytes();
            let mut i = 0;
            while i < b.len() {
                match b[i] {
                    b'+' => out.push(b' '),
                    b'%' if i + 2 < b.len() => {
                        out.push(u8::from_str_radix(&v[i + 1..i + 3], 16).unwrap());
                        i += 2;
                    }
                    c => out.push(c),
                }
                i += 1;
            }
            return String::from_utf8(out).unwrap();
        }
    }
    String::new()
}

async fn http_loop<S: AsyncRead + AsyncWrite + Unpin>(s: &mut S, sid: &[u8], sh: &Shared) -> io::Result<()> {
    let mut buf = Vec::new();
    loop {
        let head_end = loop {
            if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break p;
            }
            let mut tmp = [0u8; 4096];
            let n = s.read(&mut tmp).await?;
            if n == 0 {
                return Ok(());
            }
            buf.extend_from_slice(&tmp[..n]);
        };
        let head = String::from_utf8_lossy(&buf[..head_end]).into_owned();
        let clen: usize = head
            .lines()
            .find_map(|l| l.to_ascii_lowercase().strip_prefix("content-length:").map(|v| v.trim().parse().unwrap()))
            .unwrap_or(0);
        while buf.len() < head_end + 4 + clen {
            let mut tmp = [0u8; 4096];
            let n = s.read(&mut tmp).await?;
            if n == 0 {
                return Ok(());
            }
            buf.extend_from_slice(&tmp[..n]);
        }
        let body = String::from_utf8_lossy(&buf[head_end + 4..head_end + 4 + clen]).into_owned();
        buf.drain(..head_end + 4 + clen);
        let path = head.split(' ').nth(1).unwrap_or("").to_string();
        let cookie = head.lines().find_map(|l| l.strip_prefix("Cookie: TWFID=")).unwrap_or("").trim().to_string();
        let close = head.contains("Connection: close");
        let reply = route(&path, &cookie, &body, sid, sh);
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/xml\r\nContent-Length: {}\r\n{}\r\n{}",
            reply.len(),
            if close { "Connection: close\r\n" } else { "" },
            reply
        );
        s.write_all(resp.as_bytes()).await?;
        s.flush().await?;
        if close {
            let _ = s.shutdown().await;
            return Ok(());
        }
    }
}

fn route(path: &str, cookie: &str, body: &str, sid: &[u8], sh: &Shared) -> String {
    let p = path.split('?').next().unwrap_or("");
    let authorized = sh.authorized.lock().unwrap().contains(cookie);
    match p {
        "/por/login_auth.csp" => format!(
            "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<Auth>\n<ErrorCode>1</ErrorCode>\n\
             <CSRF_RAND_CODE>{CSRF}</CSRF_RAND_CODE>\n<TwfID>{PRE_TWFID}</TwfID> <!-- twfid -->\n<RndImg>0</RndImg>\n\
             <SSLCipherSuite>\n\t<EC>AES128-SHA</EC>\n</SSLCipherSuite>\n\
             <RSA_ENCRYPT_KEY>{}</RSA_ENCRYPT_KEY>\n<RSA_ENCRYPT_EXP>65537</RSA_ENCRYPT_EXP>\n\
             <VPNVERSION>FAKE</VPNVERSION>\n</Auth>",
            sh.sk.n().to_str_radix(16).to_uppercase()
        ),
        "/por/login_psw.csp" => {
            let enc = hex::decode(form_value(body, "svpn_password")).unwrap_or_default();
            let ok = cookie == PRE_TWFID
                && form_value(body, "svpn_name") == USER
                && form_value(body, "svpn_req_randcode") == CSRF
                && sh.sk.decrypt(Pkcs1v15Encrypt, &enc).ok().as_deref()
                    == Some(format!("{PASSWORD}_{CSRF}").as_bytes());
            if ok && std::env::var_os("WLC_FAKE_NO_SMS").is_some() {
                sh.authorized.lock().unwrap().insert(TWFID.to_string());
                format!("<Auth><Result>1</Result><NextAuth>-1</NextAuth><TwfID>{TWFID}</TwfID></Auth>")
            } else if ok {
                "<Auth><Result>1</Result><NextAuth>2</NextAuth><NextService>auth/sms</NextService></Auth>".into()
            } else {
                "<Auth><Result>0</Result><Message>bad password</Message><ErrorCode>20021</ErrorCode></Auth>".into()
            }
        }
        "/por/login_sms.csp" => {
            "<Auth><USER_PHONE>138****0000</USER_PHONE><Message>验证码已发送到您的手机</Message></Auth>".into()
        }
        "/por/login_sms1.csp" => {
            if cookie == PRE_TWFID && form_value(body, "svpn_inputsms") == SMS_CODE {
                sh.authorized.lock().unwrap().insert(TWFID.to_string());
                format!("<Auth><Result>1</Result><Message>Auth sms suc</Message><TwfID>{TWFID}</TwfID></Auth>")
            } else {
                "<Auth><Result>0</Result><Message>wrong code</Message></Auth>".into()
            }
        }
        "/por/conf.csp" if authorized => {
            let mut t = hex::encode(sid).into_bytes();
            t.truncate(31);
            t.push(0);
            t.extend_from_slice(cookie.as_bytes());
            sh.tokens.lock().unwrap().insert(t);
            "<Conf><Mline enable=\"0\" list=\"\"/></Conf>".into()
        }
        "/por/rclist.csp" if authorized => {
            "<Resource><Rcs></Rcs><Dns dnsserver=\"0.0.0.0\" data=\"\"/></Resource>".into()
        }
        "/por/update_session.csp" if authorized => {
            sh.stats.lock().unwrap().heartbeats += 1;
            "<Auth><Message>success</Message><ErrorCode>1</ErrorCode></Auth>".into()
        }
        _ => "<Auth><Result>0</Result><Message>auth fail</Message></Auth>".into(),
    }
}

struct SrvReader {
    r: OwnedReadHalf,
    st: CipherState,
}

struct SrvWriter {
    w: OwnedWriteHalf,
    st: CipherState,
}

impl SrvReader {
    async fn read(&mut self) -> io::Result<(u8, Vec<u8>)> {
        let mut hdr = [0u8; 5];
        self.r.read_exact(&mut hdr).await?;
        let mut body = vec![0u8; u16::from_be_bytes([hdr[3], hdr[4]]) as usize];
        self.r.read_exact(&mut body).await?;
        let range = self.st.open(hdr[0], &mut body)?;
        Ok((hdr[0], body[range].to_vec()))
    }
}

impl SrvWriter {
    async fn write(&mut self, ct: u8, data: &[u8]) -> io::Result<()> {
        let mut out = Vec::new();
        self.st.seal_into(ct, 0x0302, data, &mut out);
        self.w.write_all(&out).await
    }
}

async fn legacy_accept(tcp: TcpStream, ch: Vec<u8>, sh: &Shared) -> io::Result<(SrvReader, SrvWriter)> {
    let (r, w) = tcp.into_split();
    let mut rd = SrvReader { r, st: CipherState::null() };
    let mut wr = SrvWriter { w, st: CipherState::null() };
    let b = &ch[4..];
    let client_random = b[2..34].to_vec();
    let sid_len = b[34] as usize;
    let sid = b[35..35 + sid_len].to_vec();
    let mut off = 35 + sid_len;
    let n = u16::from_be_bytes([b[off], b[off + 1]]) as usize / 2;
    off += 2;
    let offered: Vec<u16> = (0..n).map(|i| u16::from_be_bytes([b[off + 2 * i], b[off + 2 * i + 1]])).collect();
    assert!(offered.contains(&0x002f), "client must offer AES128-SHA");
    let suite = CipherSuite::Aes128Sha;

    let mut server_random = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut server_random);
    let mut sh_body = vec![0x03, 0x02];
    sh_body.extend_from_slice(&server_random);
    sh_body.push(sid.len() as u8);
    sh_body.extend_from_slice(&sid);
    sh_body.extend_from_slice(&[0x00, 0x2f, 0x00]);
    let mut cert_body = Vec::new();
    let l = sh.cert_der.len() as u32;
    cert_body.extend_from_slice(&(l + 3).to_be_bytes()[1..]);
    cert_body.extend_from_slice(&l.to_be_bytes()[1..]);
    cert_body.extend_from_slice(&sh.cert_der);
    let mut flight = handshake_msg(2, &sh_body);
    flight.extend_from_slice(&handshake_msg(11, &cert_body));
    flight.extend_from_slice(&handshake_msg(14, &[]));
    let mut transcript = ch.clone();
    transcript.extend_from_slice(&flight);
    wr.write(CT_HANDSHAKE, &flight).await?;

    let (ct, cke) = rd.read().await?;
    assert_eq!((ct, cke[0]), (CT_HANDSHAKE, 16));
    let pms = sh.sk.decrypt(Pkcs1v15Encrypt, &cke[6..]).expect("pre-master secret");
    transcript.extend_from_slice(&cke);
    let mut master = [0u8; 48];
    let mut seed = client_random.clone();
    seed.extend_from_slice(&server_random);
    prf10(&pms, b"master secret", &seed, &mut master);
    let mut ks_seed = server_random.to_vec();
    ks_seed.extend_from_slice(&client_random);
    let (m, k, iv) = (20, suite.key_len(), suite.iv_len());
    let mut kb = vec![0u8; 2 * (m + k + iv)];
    prf10(&master, b"key expansion", &ks_seed, &mut kb);
    let c_mac = &kb[..m];
    let s_mac = &kb[m..2 * m];
    let c_key = &kb[2 * m..2 * m + k];
    let s_key = &kb[2 * m + k..2 * m + 2 * k];

    let (ct, _) = rd.read().await?;
    assert_eq!(ct, CT_CHANGE_CIPHER_SPEC);
    rd.st = CipherState::new(suite, 0x0302, c_mac, c_key, &[]);
    let (ct, fin) = rd.read().await?;
    assert_eq!(ct, CT_HANDSHAKE);
    assert_eq!(&fin[4..], &finished_data(&master, b"client finished", &transcript), "client Finished");
    transcript.extend_from_slice(&fin);
    wr.write(CT_CHANGE_CIPHER_SPEC, &[1]).await?;
    wr.st = CipherState::new(suite, 0x0302, s_mac, s_key, &[]);
    wr.write(CT_HANDSHAKE, &handshake_msg(20, &finished_data(&master, b"server finished", &transcript))).await?;
    Ok((rd, wr))
}

async fn l3(mut rd: SrvReader, mut wr: SrvWriter, sh: Arc<Shared>) -> io::Result<()> {
    let (_, msg) = rd.read().await?;
    let token = msg[4..52].to_vec();
    let valid = sh.tokens.lock().unwrap().contains(&token);
    let mut ip_rev = CLIENT_IP.octets();
    ip_rev.reverse();
    match msg[0] {
        0 => {
            sh.stats.lock().unwrap().ip_queries += 1;
            if !valid {
                wr.write(CT_APPLICATION_DATA, &[1, 0, 0, 0, 0, 0, 0, 0]).await?;
                return Ok(());
            }
            let mut reply = vec![0u8; 0x40];
            reply[4..8].copy_from_slice(&CLIENT_IP.octets());
            wr.write(CT_APPLICATION_DATA, &reply).await?;
            // Hold the connection open.
            while rd.read().await.is_ok() {}
            Ok(())
        }
        5 => {
            if !valid || msg[60..64] != ip_rev {
                wr.write(CT_APPLICATION_DATA, &[8]).await?;
                return Ok(());
            }
            sh.stats.lock().unwrap().send_streams += 1;
            wr.write(CT_APPLICATION_DATA, &[2, 0, 0, 0]).await?;
            loop {
                let (ct, pkt) = rd.read().await?;
                if ct == CT_APPLICATION_DATA && sh.to_peer.send(pkt).await.is_err() {
                    return Ok(());
                }
            }
        }
        6 => {
            if !valid || msg[60..64] != ip_rev {
                wr.write(CT_APPLICATION_DATA, &[8]).await?;
                return Ok(());
            }
            sh.stats.lock().unwrap().recv_streams += 1;
            wr.write(CT_APPLICATION_DATA, &[1, 0, 0, 0]).await?;
            let mut from_peer = sh.from_peer.lock().await;
            let killed = sh.kill_recv.notified();
            tokio::pin!(killed);
            loop {
                tokio::select! {
                    p = from_peer.recv() => match p {
                        Some(p) => wr.write(CT_APPLICATION_DATA, &p).await?,
                        None => return Ok(()),
                    },
                    _ = &mut killed => {
                        let _ = wr.w.shutdown().await;
                        return Ok(());
                    }
                }
            }
        }
        _ => Ok(()),
    }
}

struct Dev {
    rx: VecDeque<Vec<u8>>,
    tx: VecDeque<Vec<u8>>,
}
struct Rx(Vec<u8>);
struct Tx<'a>(&'a mut VecDeque<Vec<u8>>);
impl RxToken for Rx {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(&self.0)
    }
}
impl TxToken for Tx<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let mut b = vec![0; len];
        let r = f(&mut b);
        self.0.push_back(b);
        r
    }
}
impl Device for Dev {
    type RxToken<'a> = Rx;
    type TxToken<'a> = Tx<'a>;
    fn receive(&mut self, _: SInstant) -> Option<(Rx, Tx<'_>)> {
        let p = self.rx.pop_front()?;
        Some((Rx(p), Tx(&mut self.tx)))
    }
    fn transmit(&mut self, _: SInstant) -> Option<Tx<'_>> {
        Some(Tx(&mut self.tx))
    }
    fn capabilities(&self) -> DeviceCapabilities {
        let mut c = DeviceCapabilities::default();
        c.medium = Medium::Ip;
        c.max_transmission_unit = crate::netstack::MTU;
        c
    }
}

/// The intranet host: TCP echo on ECHO_PORT.
async fn fake_peer(mut rx: mpsc::Receiver<Vec<u8>>, tx: mpsc::Sender<Vec<u8>>) {
    let mut dev = Dev { rx: VecDeque::new(), tx: VecDeque::new() };
    let mut iface = Interface::new(IfaceConfig::new(HardwareAddress::Ip), &mut dev, SInstant::now());
    iface.update_ip_addrs(|a| {
        a.push(IpCidr::new(IpAddress::Ipv4(PEER_IP), 32)).unwrap();
    });
    iface.routes_mut().add_default_ipv4_route(PEER_IP).unwrap();
    let mut sockets = SocketSet::new(Vec::new());
    let mut handles = Vec::new();
    for _ in 0..4 {
        let mut s =
            tcp::Socket::new(tcp::SocketBuffer::new(vec![0; 256 << 10]), tcp::SocketBuffer::new(vec![0; 256 << 10]));
        s.listen(ECHO_PORT).unwrap();
        handles.push(sockets.add(s));
    }
    let mut buf = vec![0u8; 64 << 10];
    loop {
        tokio::select! {
            p = rx.recv() => match p {
                Some(p) => dev.rx.push_back(p),
                None => return,
            },
            _ = tokio::time::sleep(Duration::from_millis(5)) => {}
        }
        while let Ok(p) = rx.try_recv() {
            dev.rx.push_back(p);
        }
        for _ in 0..4 {
            iface.poll(SInstant::now(), &mut dev, &mut sockets);
            for &h in &handles {
                let s = sockets.get_mut::<tcp::Socket>(h);
                while s.can_recv() && s.can_send() {
                    let take = (s.send_capacity() - s.send_queue()).min(buf.len());
                    let n = s.recv_slice(&mut buf[..take]).unwrap();
                    if n == 0 {
                        break;
                    }
                    s.send_slice(&buf[..n]).unwrap();
                }
                if s.state() == tcp::State::CloseWait && s.send_queue() == 0 {
                    s.close();
                }
                if matches!(s.state(), tcp::State::Closed | tcp::State::TimeWait) {
                    s.abort();
                    let _ = s.listen(ECHO_PORT);
                }
            }
        }
        while let Some(p) = dev.tx.pop_front() {
            if tx.send(p).await.is_err() {
                return;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::{self, Prompter};
    use crate::config::Session;
    use crate::engine::{Engine, EngineSettings};
    use crate::https::HttpsClient;
    use crate::policy::Policy;
    use crate::proxy::{self, Dialer};
    use crate::secret::Secret;
    use tokio::sync::watch;

    struct Fixed(&'static str);
    impl Prompter for Fixed {
        fn code(&self, kind: &str, _hint: &str) -> io::Result<String> {
            assert_eq!(kind, "SMS");
            Ok(self.0.to_string())
        }
        fn captcha(&self, _p: &std::path::Path) -> io::Result<String> {
            panic!("no captcha expected")
        }
    }

    async fn socks(proxy: SocketAddr, ip: Ipv4Addr, port: u16) -> (TcpStream, u8) {
        let mut c = TcpStream::connect(proxy).await.unwrap();
        c.write_all(&[5, 1, 0]).await.unwrap();
        let mut r = [0u8; 2];
        c.read_exact(&mut r).await.unwrap();
        let mut req = vec![5, 1, 0, 1];
        req.extend_from_slice(&ip.octets());
        req.extend_from_slice(&port.to_be_bytes());
        c.write_all(&req).await.unwrap();
        let mut rep = [0u8; 10];
        c.read_exact(&mut rep).await.unwrap();
        (c, rep[1])
    }

    async fn echo(c: &mut TcpStream, len: usize, salt: u8) {
        let data: Vec<u8> = (0..len).map(|i| (i as u8).wrapping_mul(7).wrapping_add(salt)).collect();
        let (mut r, mut w) = c.split();
        let send = async {
            for ch in data.chunks(5000) {
                w.write_all(ch).await.unwrap();
            }
        };
        let mut got = vec![0u8; len];
        let recv = r.read_exact(&mut got);
        let (_, res) = tokio::join!(send, recv);
        res.unwrap();
        assert!(got == data, "echo mismatch");
    }

    /// For trying the real binary against the fake server:
    /// `WLC_FAKE_PORT_FILE=/tmp/p WLC_FAKE_SECS=60 cargo test fake_server_for_manual_runs -- --ignored`
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[ignore]
    async fn fake_server_for_manual_runs() {
        let fake = FakeServer::start().await;
        if let Some(p) = std::env::var_os("WLC_FAKE_PORT_FILE") {
            std::fs::write(p, fake.addr.port().to_string()).unwrap();
        }
        let secs = std::env::var("WLC_FAKE_SECS").ok().and_then(|s| s.parse().ok()).unwrap_or(30);
        tokio::time::sleep(Duration::from_secs(secs)).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn login_sms_tunnel_socks_and_stream_reconnect() {
        let home = std::env::temp_dir().join(format!("wlc-e2e-{}", std::process::id()));
        std::env::set_var("WESTLAKE_CONNECT_HOME", &home);
        let fake = FakeServer::start().await;
        let server = format!("127.0.0.1:{}", fake.addr.port());

        // Login with password + SMS.
        let http = HttpsClient::new(&server, true).unwrap();
        let bad = auth::login(&http, USER, &Secret::new("wrong"), &Fixed(SMS_CODE), &home.join("c")).await;
        assert_eq!(bad.unwrap_err().kind(), io::ErrorKind::PermissionDenied);
        let out = auth::login(&http, USER, &Secret::new(PASSWORD), &Fixed(SMS_CODE), &home.join("c")).await.unwrap();
        assert_eq!(out.twfid.expose(), TWFID);
        assert_eq!(out.info.tunnel_cipher_hint.as_deref(), Some("AES128-SHA"));

        // Tunnel + SOCKS5.
        let (stack_tx, stack_rx) = watch::channel(None);
        let settings = EngineSettings {
            server: server.clone(),
            username: USER.into(),
            password: Some(Secret::new(PASSWORD)),
            insecure: true,
            tunnel_cipher: None,
            dns_servers: vec![],
            prompter: Arc::new(Fixed(SMS_CODE)),
        };
        let session = Session { server: server.clone(), username: USER.into(), twfid: out.twfid, created_at: 0 };
        let engine = Engine::new(settings, session, stack_tx).unwrap();
        let eng = tokio::spawn(engine.run());

        let policy = Arc::new(Policy::new(&["10.0.0.0/8".to_string()], false).unwrap());
        let dialer = Arc::new(Dialer::new(stack_rx, policy));
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let socks_addr = l.local_addr().unwrap();
        tokio::spawn(proxy::socks5::serve(l, dialer));

        tokio::time::timeout(Duration::from_secs(60), async {
            let (mut c, rep) = socks(socks_addr, PEER_IP, ECHO_PORT).await;
            assert_eq!(rep, 0);
            echo(&mut c, 1 << 20, 1).await;
            {
                let st = fake.stats();
                assert_eq!((st.ip_queries, st.send_streams, st.recv_streams), (1, 1, 1));
            }

            // Drop the receive stream; the client re-opens it and the same TCP
            // connection keeps working (lost packets are retransmitted).
            fake.kill_recv_stream();
            tokio::time::sleep(Duration::from_millis(100)).await;
            echo(&mut c, 200_000, 2).await;
            assert_eq!(fake.stats().recv_streams, 2);
            assert_eq!(fake.stats().ip_queries, 1);

            // A second connection after the reconnect.
            let (mut c2, rep) = socks(socks_addr, PEER_IP, ECHO_PORT).await;
            assert_eq!(rep, 0);
            echo(&mut c2, 100_000, 3).await;
        })
        .await
        .expect("timed out");
        eng.abort();
        let _ = std::fs::remove_dir_all(&home);
    }
}
