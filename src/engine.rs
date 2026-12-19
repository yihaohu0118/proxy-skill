//! Keeps the tunnel up: token → virtual IP → send/receive streams, with
//! heartbeats, stream-level retries and full reconnects.

use std::io;
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::sync::{mpsc, watch, Mutex};
use tokio::task::JoinHandle;

use crate::auth::{self, Prompter};
use crate::config::{self, Session};
use crate::https::HttpsClient;
use crate::legacy_tls::{CipherSuite, ClientConfig, Verify};
use crate::netstack::{self, StackConfig, StackHandle, PACKET_QUEUE};
use crate::secret::Secret;
use crate::tunnel::{self, Endpoint, PacketSplitter, Reader, Token, Writer, CMD_RECV, CMD_SEND};
use crate::xmltag;

const HEARTBEAT: Duration = Duration::from_secs(60);
const STREAM_RETRIES: u32 = 3;
const MAX_BACKOFF: Duration = Duration::from_secs(60);
const WRITE_TIMEOUT: Duration = Duration::from_secs(60);

/// Why a tunnel run ended.
#[derive(Debug)]
pub enum RunError {
    /// The server no longer accepts the TWFID: log in again.
    SessionInvalid(String),
    /// Network trouble; retry after a pause.
    Transient(String),
}

impl std::fmt::Display for RunError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RunError::SessionInvalid(m) => write!(f, "session rejected: {m}"),
            RunError::Transient(m) => write!(f, "{m}"),
        }
    }
}

fn classify(e: io::Error) -> RunError {
    if e.kind() == io::ErrorKind::PermissionDenied {
        RunError::SessionInvalid(e.to_string())
    } else {
        RunError::Transient(e.to_string())
    }
}

/// Settings the engine needs from the CLI/config.
pub struct EngineSettings {
    pub server: String,
    pub username: String,
    /// Allows re-login when the server drops the session (from config.json,
    /// or the one typed at `--login`, kept in memory only).
    pub password: Option<Secret>,
    pub insecure: bool,
    pub tunnel_cipher: Option<CipherSuite>,
    pub dns_servers: Vec<Ipv4Addr>,
    pub prompter: Arc<dyn Prompter>,
}

struct StackSlot {
    handle: StackHandle,
    inbound: mpsc::Sender<Vec<u8>>,
    outbound: Arc<Mutex<mpsc::Receiver<Vec<u8>>>>,
}

pub struct Engine {
    s: EngineSettings,
    http: HttpsClient,
    session: Session,
    stack_tx: watch::Sender<Option<StackHandle>>,
    slot: Option<StackSlot>,
    cipher_hint: Option<CipherSuite>,
}

/// Cipher suites to offer on the tunnel: the configured one, else the server's
/// hint first, then the other common ones.
pub fn tunnel_suites(forced: Option<CipherSuite>, hint: Option<CipherSuite>) -> Vec<CipherSuite> {
    if let Some(f) = forced {
        return vec![f];
    }
    let mut v = Vec::new();
    if let Some(h) = hint {
        v.push(h);
    }
    for s in [CipherSuite::Aes128Sha, CipherSuite::Rc4Sha, CipherSuite::Aes256Sha] {
        if !v.contains(&s) {
            v.push(s);
        }
    }
    v
}

impl Engine {
    pub fn new(s: EngineSettings, session: Session, stack_tx: watch::Sender<Option<StackHandle>>) -> io::Result<Self> {
        let http = HttpsClient::new(&s.server, s.insecure)?;
        Ok(Engine { s, http, session, stack_tx, slot: None, cipher_hint: None })
    }

    fn endpoint(&self) -> Endpoint {
        let suites = tunnel_suites(self.s.tunnel_cipher, self.cipher_hint);
        let verify = if self.s.insecure {
            Verify::Insecure
        } else {
            Verify::WebPki { server_name: self.http.host.clone(), extra_intermediates: self.http.intermediates() }
        };
        Endpoint {
            host: self.http.host.clone(),
            port: self.http.port,
            tls: Arc::new(ClientConfig::tunnel(b"L3IP", suites, verify)),
        }
    }

    /// Runs until an unrecoverable error. Never returns `Ok` on its own.
    pub async fn run(mut self) -> io::Result<()> {
        // Learn the server's tunnel cipher (no credentials needed).
        match auth::fetch_auth_info(&self.http).await {
            Ok(info) => {
                self.cipher_hint = info.tunnel_cipher_hint.as_deref().and_then(CipherSuite::from_name);
                if let Some(v) = info.server_version {
                    log::info!(
                        "server {} ({v}), tunnel cipher {}",
                        self.http.host,
                        info.tunnel_cipher_hint.as_deref().unwrap_or("?")
                    );
                }
            }
            Err(e) => log::warn!("could not read server settings: {e}"),
        }
        let mut backoff = Duration::from_secs(2);
        loop {
            let started = Instant::now();
            let err = self.run_once().await;
            if started.elapsed() > Duration::from_secs(120) {
                backoff = Duration::from_secs(2);
            }
            match err {
                RunError::SessionInvalid(msg) => {
                    log::warn!("the VPN session is no longer valid ({msg})");
                    loop {
                        match self.relogin().await {
                            Ok(()) => break,
                            // Wrong password, missing code, no saved password: give up.
                            Err(e) if e.kind() == io::ErrorKind::PermissionDenied => return Err(e),
                            Err(e) => {
                                log::warn!("login failed: {e}; retrying in {}s", backoff.as_secs());
                                tokio::time::sleep(backoff).await;
                                backoff = (backoff * 2).min(MAX_BACKOFF);
                            }
                        }
                    }
                }
                RunError::Transient(msg) => {
                    log::warn!("tunnel down: {msg}; reconnecting in {}s", backoff.as_secs());
                    tokio::time::sleep(backoff).await;
                    backoff = (backoff * 2).min(MAX_BACKOFF);
                }
            }
        }
    }

    async fn relogin(&mut self) -> io::Result<()> {
        // The saved session is only replaced after a successful login.
        let Some(pw) = self.s.password.clone() else {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "the VPN session expired and no password is saved; run `westlake-connect --login --socks` again",
            ));
        };
        log::info!("logging in again as the saved user");
        let out = auth::login(
            &self.http,
            &self.s.username,
            &pw,
            self.s.prompter.as_ref(),
            &config::config_dir().join("captcha.img"),
        )
        .await?;
        self.session = Session {
            server: self.s.server.clone(),
            username: self.s.username.clone(),
            twfid: out.twfid,
            created_at: now_secs(),
        };
        if let Err(e) = config::save_session(&config::session_path(), &self.session) {
            log::warn!("could not save session: {e}");
        }
        Ok(())
    }

    fn publish(&mut self, ip: Ipv4Addr, dns: Vec<Ipv4Addr>) -> &StackSlot {
        let reuse =
            self.slot.as_ref().is_some_and(|s| s.handle.ip() == ip && !s.handle.is_stopped() && !s.inbound.is_closed());
        if !reuse {
            if let Some(old) = self.slot.take() {
                log::info!("virtual IP changed; open connections are reset");
                old.handle.stop();
            }
            let (in_tx, in_rx) = mpsc::channel(PACKET_QUEUE);
            let (out_tx, out_rx) = mpsc::channel(PACKET_QUEUE);
            let handle = netstack::spawn(StackConfig { ip, dns_servers: dns }, in_rx, out_tx);
            self.slot = Some(StackSlot { handle, inbound: in_tx, outbound: Arc::new(Mutex::new(out_rx)) });
        }
        let slot = self.slot.as_ref().unwrap();
        let _ = self.stack_tx.send(Some(slot.handle.clone()));
        slot
    }

    async fn run_once(&mut self) -> RunError {
        let twfid = self.session.twfid.clone();
        let t0 = Instant::now();
        let (sid, conf, rclist) = match self.http.ecagent_request(&twfid).await {
            Ok(x) => x,
            Err(e) => return RunError::Transient(format!("token request: {e}")),
        };
        let conf_text = conf.text();
        match conf.status {
            200 if conf_text.contains("<Conf") => {}
            // A page without a config, a redirect to the login page or an
            // auth error: the TWFID is no longer accepted.
            200 | 301 | 302 | 303 | 307 | 401 | 403 => {
                return RunError::SessionInvalid(format!("conf.csp returned HTTP {} without a config", conf.status))
            }
            // 5xx, maintenance pages and the like: try again later.
            other => return RunError::Transient(format!("conf.csp returned HTTP {other}")),
        }
        let rc = rclist.text();
        let mut dns = self.s.dns_servers.clone();
        if dns.is_empty() {
            if let Some(list) = xmltag::attr(&rc, "Dns", "dnsserver") {
                dns = list
                    .split(';')
                    .filter_map(|s| s.trim().parse::<Ipv4Addr>().ok())
                    .filter(|a| !a.is_unspecified())
                    .collect();
            }
        }
        if xmltag::attr(&rc, "Other", "allocateVip") == Some("0") {
            log::warn!("the server reports allocateVip=0 (no virtual IP); the L3 tunnel may be refused");
        }
        let token = match Token::derive(&sid, &twfid) {
            Ok(t) => t,
            Err(e) => return RunError::Transient(format!("token: {e}")),
        };
        // The server rejects an IP request that follows the token too quickly.
        if let Some(rest) = Duration::from_secs(1).checked_sub(t0.elapsed()) {
            tokio::time::sleep(rest).await;
        }

        let ep = self.endpoint();
        let (ip, q_reader, q_writer) = match tunnel::query_ip(&ep, &token).await {
            Ok(x) => x,
            Err(e) => return classify(e),
        };
        log::info!("virtual IP {ip}");
        if !dns.is_empty() {
            log::info!("intranet DNS {}", dns.iter().map(|d| d.to_string()).collect::<Vec<_>>().join(", "));
        }
        let (inbound, outbound) = {
            let slot = self.publish(ip, dns);
            (slot.inbound.clone(), slot.outbound.clone())
        };
        // Keep the IP connection open for the life of the tunnel.
        let q_task = tokio::spawn(hold_open(q_reader, q_writer));

        let mut send = match self.start_send(&ep, &token, ip, outbound.clone()).await {
            Ok(t) => t,
            Err(e) => {
                q_task.abort();
                return classify(e);
            }
        };
        let mut recv = match start_recv(&ep, &token, ip, inbound.clone()).await {
            Ok(t) => t,
            Err(e) => {
                q_task.abort();
                send.abort();
                return classify(e);
            }
        };
        log::info!("tunnel up; proxies are ready");

        let mut heartbeat = tokio::time::interval_at(tokio::time::Instant::now() + HEARTBEAT, HEARTBEAT);
        heartbeat.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut heartbeat_supported = true;
        let result = loop {
            tokio::select! {
                r = &mut send => {
                    log::warn!("send stream ended: {}", join_msg(r));
                    if self.stack_dead() {
                        break RunError::Transient("network stack stopped".into());
                    }
                    match reopen(|| self.start_send(&ep, &token, ip, outbound.clone())).await {
                        Ok(t) => send = t,
                        Err(e) => break classify(e),
                    }
                }
                r = &mut recv => {
                    log::warn!("receive stream ended: {}", join_msg(r));
                    if self.stack_dead() {
                        break RunError::Transient("network stack stopped".into());
                    }
                    match reopen(|| start_recv(&ep, &token, ip, inbound.clone())).await {
                        Ok(t) => recv = t,
                        Err(e) => break classify(e),
                    }
                }
                _ = heartbeat.tick(), if heartbeat_supported => {
                    match tokio::time::timeout(Duration::from_secs(15), auth::update_session(&self.http, &twfid)).await {
                        Ok(Ok(true)) => log::debug!("heartbeat ok"),
                        Ok(Ok(false)) => {
                            log::info!("server has no update_session.csp; heartbeat off");
                            heartbeat_supported = false;
                        }
                        Ok(Err(e)) => log::warn!("heartbeat: {e}"),
                        Err(_) => log::warn!("heartbeat timed out"),
                    }
                }
            }
        };
        send.abort();
        recv.abort();
        q_task.abort();
        result
    }

    fn stack_dead(&self) -> bool {
        self.slot.as_ref().is_none_or(|s| s.handle.is_stopped() || s.inbound.is_closed())
    }

    async fn start_send(
        &self,
        ep: &Endpoint,
        token: &Token,
        ip: Ipv4Addr,
        outbound: Arc<Mutex<mpsc::Receiver<Vec<u8>>>>,
    ) -> io::Result<JoinHandle<io::Result<()>>> {
        let (r, w) = tunnel::open_stream(ep, token, ip, CMD_SEND).await?;
        Ok(tokio::spawn(async move {
            tokio::select! {
                r = send_pump(w, outbound) => r,
                r = drain(r) => r,
            }
        }))
    }
}

async fn start_recv(
    ep: &Endpoint,
    token: &Token,
    ip: Ipv4Addr,
    inbound: mpsc::Sender<Vec<u8>>,
) -> io::Result<JoinHandle<io::Result<()>>> {
    let (r, w) = tunnel::open_stream(ep, token, ip, CMD_RECV).await?;
    Ok(tokio::spawn(recv_pump(r, w, inbound)))
}

/// Retries a stream a few times with growing pauses.
async fn reopen<F, Fut>(mut f: F) -> io::Result<JoinHandle<io::Result<()>>>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = io::Result<JoinHandle<io::Result<()>>>>,
{
    let mut last = None;
    for i in 0..STREAM_RETRIES {
        tokio::time::sleep(Duration::from_millis(500 << i)).await;
        match f().await {
            Ok(t) => {
                log::info!("stream re-established");
                return Ok(t);
            }
            Err(e) => {
                if e.kind() == io::ErrorKind::PermissionDenied {
                    return Err(e);
                }
                log::warn!("stream retry {}: {e}", i + 1);
                last = Some(e);
            }
        }
    }
    Err(last.unwrap_or_else(|| io::Error::other("stream retries exhausted")))
}

fn join_msg(r: Result<io::Result<()>, tokio::task::JoinError>) -> String {
    match r {
        Ok(Ok(())) => "closed".into(),
        Ok(Err(e)) => e.to_string(),
        Err(e) => e.to_string(),
    }
}

async fn send_pump(mut w: Writer, outbound: Arc<Mutex<mpsc::Receiver<Vec<u8>>>>) -> io::Result<()> {
    let mut rx = outbound.lock().await;
    let mut batch: Vec<Vec<u8>> = Vec::with_capacity(64);
    loop {
        let Some(p) = rx.recv().await else {
            return Err(io::Error::other("network stack stopped"));
        };
        batch.push(p);
        while batch.len() < 64 {
            match rx.try_recv() {
                Ok(p) => batch.push(p),
                Err(_) => break,
            }
        }
        // A server that stops reading must not wedge the tunnel forever.
        tokio::time::timeout(WRITE_TIMEOUT, w.write_records(batch.iter().map(|p| p.as_slice())))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "send stream write timed out"))??;
        batch.clear();
    }
}

async fn recv_pump(mut r: Reader, _w: Writer, inbound: mpsc::Sender<Vec<u8>>) -> io::Result<()> {
    let mut split = PacketSplitter::default();
    let mut out = Vec::new();
    loop {
        let Some(rec) = r.read_record().await? else {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "server closed the receive stream"));
        };
        split.push(&rec, &mut out);
        for p in out.drain(..) {
            if inbound.send(p).await.is_err() {
                return Err(io::Error::other("network stack stopped"));
            }
        }
    }
}

/// Reads and discards whatever the server sends on a write-only stream.
async fn drain(mut r: Reader) -> io::Result<()> {
    loop {
        match r.read_record().await? {
            Some(d) => log::debug!("ignored {} bytes on send stream", d.len()),
            None => return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "server closed the send stream")),
        }
    }
}

async fn hold_open(mut r: Reader, _w: Writer) {
    loop {
        match r.read_record().await {
            Ok(Some(d)) => log::debug!("ignored {} bytes on IP-query connection", d.len()),
            Ok(None) => {
                log::debug!("server closed the IP-query connection");
                // Keep the writer alive; nothing else to do.
                std::future::pending::<()>().await;
            }
            Err(e) => {
                log::debug!("IP-query connection: {e}");
                std::future::pending::<()>().await;
            }
        }
    }
}

pub fn now_secs() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn suite_order() {
        assert_eq!(
            tunnel_suites(None, Some(CipherSuite::Rc4Sha)),
            vec![CipherSuite::Rc4Sha, CipherSuite::Aes128Sha, CipherSuite::Aes256Sha]
        );
        assert_eq!(
            tunnel_suites(None, None),
            vec![CipherSuite::Aes128Sha, CipherSuite::Rc4Sha, CipherSuite::Aes256Sha]
        );
        assert_eq!(tunnel_suites(Some(CipherSuite::Rc4Sha), Some(CipherSuite::Aes128Sha)), vec![CipherSuite::Rc4Sha]);
    }
}
