//! User-space TCP/IP on top of the tunnel, using smoltcp.
//!
//! One task owns the smoltcp interface and all sockets. It exchanges raw IP
//! packets with the tunnel over two channels and talks to proxy connections
//! over per-connection channels, so nothing here needs root, a TUN device or
//! route changes.

use std::collections::{HashSet, VecDeque};
use std::io;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use smoltcp::iface::{Config as IfaceConfig, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium};
use smoltcp::socket::{dns, tcp};
use smoltcp::time::Instant as SInstant;
use smoltcp::wire::{DnsQueryType, HardwareAddress, IpAddress, IpCidr, Ipv4Address};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, oneshot, Notify};

pub const MTU: usize = 1400;
const TCP_RX_BUF: usize = 1 << 20;
const TCP_TX_BUF: usize = 1 << 20;
const CHUNK: usize = 32 << 10;
const CONN_CHAN: usize = 32;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const DNS_TIMEOUT: Duration = Duration::from_secs(8);

/// Packets queued between the tunnel and the stack, each direction.
pub const PACKET_QUEUE: usize = 2048;

#[derive(Clone, Debug)]
pub struct StackConfig {
    pub ip: Ipv4Addr,
    pub dns_servers: Vec<Ipv4Addr>,
}

enum Cmd {
    Connect { dst: SocketAddrV4, reply: oneshot::Sender<io::Result<TcpConn>> },
    Resolve { name: String, reply: oneshot::Sender<io::Result<Vec<Ipv4Addr>>> },
}

/// Handle to a running stack. Cheap to clone.
#[derive(Clone)]
pub struct StackHandle {
    cmd: mpsc::Sender<Cmd>,
    notify: Arc<Notify>,
    stopped: Arc<AtomicBool>,
    ip: Ipv4Addr,
    has_dns: bool,
}

impl StackHandle {
    pub fn ip(&self) -> Ipv4Addr {
        self.ip
    }

    pub fn has_dns(&self) -> bool {
        self.has_dns
    }

    pub fn is_stopped(&self) -> bool {
        self.stopped.load(Ordering::Relaxed)
    }

    /// Stops the stack task; open connections are dropped.
    pub fn stop(&self) {
        self.stopped.store(true, Ordering::Relaxed);
        self.notify.notify_one();
    }

    pub async fn connect(&self, dst: SocketAddrV4) -> io::Result<TcpConn> {
        let (tx, rx) = oneshot::channel();
        self.cmd.send(Cmd::Connect { dst, reply: tx }).await.map_err(|_| gone())?;
        self.notify.notify_one();
        rx.await.map_err(|_| gone())?
    }

    pub async fn resolve(&self, name: &str) -> io::Result<Vec<Ipv4Addr>> {
        let (tx, rx) = oneshot::channel();
        self.cmd.send(Cmd::Resolve { name: name.to_string(), reply: tx }).await.map_err(|_| gone())?;
        self.notify.notify_one();
        rx.await.map_err(|_| gone())?
    }
}

fn gone() -> io::Error {
    io::Error::new(io::ErrorKind::NotConnected, "tunnel stack stopped")
}

/// An established TCP connection through the tunnel.
pub struct TcpConn {
    tx: mpsc::Sender<Bytes>,
    rx: mpsc::Receiver<Bytes>,
    notify: Arc<Notify>,
}

impl TcpConn {
    /// Copies data both ways between `client` and this connection until both
    /// directions are closed. Returns (bytes up, bytes down).
    pub async fn relay(self, client: TcpStream, initial_up: Bytes) -> io::Result<(u64, u64)> {
        let (mut cr, mut cw) = client.into_split();
        let TcpConn { tx, mut rx, notify } = self;
        let n_up = notify.clone();
        let up = async move {
            let mut total = 0u64;
            if !initial_up.is_empty() {
                total += initial_up.len() as u64;
                if tx.send(initial_up).await.is_err() {
                    return total;
                }
                n_up.notify_one();
            }
            let mut buf = BytesMut::with_capacity(CHUNK);
            loop {
                if buf.capacity() < CHUNK / 2 {
                    buf.reserve(CHUNK);
                }
                match cr.read_buf(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        total += n as u64;
                        if tx.send(buf.split().freeze()).await.is_err() {
                            break;
                        }
                        n_up.notify_one();
                    }
                }
            }
            drop(tx); // half-close: the stack sends FIN
            n_up.notify_one();
            total
        };
        let down = async move {
            let mut total = 0u64;
            while let Some(chunk) = rx.recv().await {
                notify.notify_one(); // room in the channel again
                if cw.write_all(&chunk).await.is_err() {
                    break;
                }
                total += chunk.len() as u64;
            }
            let _ = cw.shutdown().await;
            drop(rx);
            notify.notify_one();
            total
        };
        let (u, d) = tokio::join!(up, down);
        Ok((u, d))
    }

    /// Split into raw channels (used by tests and by callers that are not sockets).
    pub fn into_parts(self) -> (mpsc::Sender<Bytes>, mpsc::Receiver<Bytes>, Arc<Notify>) {
        (self.tx, self.rx, self.notify)
    }
}

/// Starts the stack task. `inbound` carries packets from the tunnel,
/// `outbound` packets to it.
pub fn spawn(cfg: StackConfig, inbound: mpsc::Receiver<Vec<u8>>, outbound: mpsc::Sender<Vec<u8>>) -> StackHandle {
    let (cmd_tx, cmd_rx) = mpsc::channel(256);
    let notify = Arc::new(Notify::new());
    let stopped = Arc::new(AtomicBool::new(false));
    let handle = StackHandle {
        cmd: cmd_tx,
        notify: notify.clone(),
        stopped: stopped.clone(),
        ip: cfg.ip,
        has_dns: !cfg.dns_servers.is_empty(),
    };
    tokio::spawn(async move {
        // Marks the stack stopped however the task ends, including a panic.
        let _guard = StopOnDrop(stopped.clone());
        let mut s = Stack::new(cfg, notify, stopped);
        s.run(cmd_rx, inbound, outbound).await;
    });
    handle
}

struct StopOnDrop(Arc<AtomicBool>);

impl Drop for StopOnDrop {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Relaxed);
    }
}

struct VirtDevice {
    rx: VecDeque<Vec<u8>>,
    tx: VecDeque<Vec<u8>>,
}

struct RxTok(Vec<u8>);
struct TxTok<'a>(&'a mut VecDeque<Vec<u8>>);

impl smoltcp::phy::RxToken for RxTok {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(&self.0)
    }
}

impl smoltcp::phy::TxToken for TxTok<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let mut buf = vec![0u8; len];
        let r = f(&mut buf);
        self.0.push_back(buf);
        r
    }
}

impl Device for VirtDevice {
    type RxToken<'a> = RxTok;
    type TxToken<'a> = TxTok<'a>;

    fn receive(&mut self, _ts: SInstant) -> Option<(RxTok, TxTok<'_>)> {
        let p = self.rx.pop_front()?;
        Some((RxTok(p), TxTok(&mut self.tx)))
    }

    fn transmit(&mut self, _ts: SInstant) -> Option<TxTok<'_>> {
        Some(TxTok(&mut self.tx))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut c = DeviceCapabilities::default();
        c.medium = Medium::Ip;
        c.max_transmission_unit = MTU;
        c
    }
}

struct Conn {
    /// `None` once the smoltcp socket is released (data may remain in `tail`).
    handle: Option<SocketHandle>,
    local_port: u16,
    /// Present until the connection is established (or fails).
    pending: Option<(oneshot::Sender<io::Result<TcpConn>>, TcpConn, std::time::Instant)>,
    up_rx: mpsc::Receiver<Bytes>,
    up_pending: Option<Bytes>,
    up_closed: bool,
    fin_sent: bool,
    down_tx: Option<mpsc::Sender<Bytes>>,
    /// Received data saved from a socket that reached TimeWait/Closed while
    /// the client was still reading.
    tail: VecDeque<Bytes>,
    /// Aborted: release the socket once the RST has been sent.
    dead: bool,
    /// The socket was seen in a final state in an earlier pass, so at least one
    /// `poll` (sending the last ACK or RST) has happened since.
    seen_final: bool,
}

/// Sends saved tail data to the client; true if anything moved.
fn flush_tail(c: &mut Conn) -> bool {
    let mut moved = false;
    while !c.tail.is_empty() {
        let Some(tx) = &c.down_tx else {
            c.tail.clear();
            break;
        };
        let closed = match tx.try_reserve() {
            Ok(permit) => {
                permit.send(c.tail.pop_front().unwrap());
                moved = true;
                false
            }
            Err(mpsc::error::TrySendError::Full(())) => break,
            Err(mpsc::error::TrySendError::Closed(())) => true,
        };
        if closed {
            c.tail.clear();
            c.down_tx = None;
        }
    }
    moved
}

struct DnsQuery {
    handle: dns::QueryHandle,
    reply: oneshot::Sender<io::Result<Vec<Ipv4Addr>>>,
    deadline: std::time::Instant,
}

struct Stack {
    iface: Interface,
    dev: VirtDevice,
    sockets: SocketSet<'static>,
    conns: Vec<Conn>,
    ports_in_use: HashSet<u16>,
    next_port: u16,
    dns: Option<SocketHandle>,
    dns_queries: Vec<DnsQuery>,
    notify: Arc<Notify>,
    stopped: Arc<AtomicBool>,
}

impl Stack {
    fn new(cfg: StackConfig, notify: Arc<Notify>, stopped: Arc<AtomicBool>) -> Self {
        let mut dev = VirtDevice { rx: VecDeque::new(), tx: VecDeque::new() };
        let mut ic = IfaceConfig::new(HardwareAddress::Ip);
        ic.random_seed = rand::random();
        let mut iface = Interface::new(ic, &mut dev, SInstant::now());
        let o = cfg.ip.octets();
        let ip = Ipv4Address::new(o[0], o[1], o[2], o[3]);
        iface.update_ip_addrs(|a| {
            let _ = a.push(IpCidr::new(IpAddress::Ipv4(ip), 32));
        });
        // With an IP-only medium the gateway is never used for link lookups;
        // a default route just makes every destination reachable.
        let _ = iface.routes_mut().add_default_ipv4_route(ip);
        let mut sockets = SocketSet::new(Vec::new());
        let dns = if cfg.dns_servers.is_empty() {
            None
        } else {
            let servers: Vec<IpAddress> = cfg
                .dns_servers
                .iter()
                .map(|a| {
                    let o = a.octets();
                    IpAddress::Ipv4(Ipv4Address::new(o[0], o[1], o[2], o[3]))
                })
                .collect();
            let queries: Vec<Option<dns::DnsQuery>> = (0..16).map(|_| None).collect();
            Some(sockets.add(dns::Socket::new(&servers, queries)))
        };
        Stack {
            iface,
            dev,
            sockets,
            conns: Vec::new(),
            ports_in_use: HashSet::new(),
            next_port: 49152 + (rand::random::<u16>() % 16000),
            dns,
            dns_queries: Vec::new(),
            notify,
            stopped,
        }
    }

    fn alloc_port(&mut self) -> Option<u16> {
        for _ in 0..16384 {
            let p = self.next_port;
            self.next_port = if self.next_port == u16::MAX { 49152 } else { self.next_port + 1 };
            if self.ports_in_use.insert(p) {
                return Some(p);
            }
        }
        None
    }

    fn handle_cmd(&mut self, cmd: Cmd) {
        match cmd {
            Cmd::Connect { dst, reply } => {
                let Some(port) = self.alloc_port() else {
                    let _ = reply.send(Err(io::Error::new(io::ErrorKind::AddrInUse, "out of local ports")));
                    return;
                };
                let mut sock = tcp::Socket::new(
                    tcp::SocketBuffer::new(vec![0u8; TCP_RX_BUF]),
                    tcp::SocketBuffer::new(vec![0u8; TCP_TX_BUF]),
                );
                sock.set_nagle_enabled(false);
                sock.set_keep_alive(Some(smoltcp::time::Duration::from_secs(30)));
                sock.set_timeout(Some(smoltcp::time::Duration::from_secs(180)));
                sock.set_congestion_control(tcp::CongestionControl::Cubic);
                let o = dst.ip().octets();
                let remote = (IpAddress::Ipv4(Ipv4Address::new(o[0], o[1], o[2], o[3])), dst.port());
                if let Err(e) = sock.connect(self.iface.context(), remote, port) {
                    self.ports_in_use.remove(&port);
                    let _ = reply.send(Err(io::Error::new(io::ErrorKind::InvalidInput, format!("connect: {e}"))));
                    return;
                }
                let handle = self.sockets.add(sock);
                let (up_tx, up_rx) = mpsc::channel(CONN_CHAN);
                let (down_tx, down_rx) = mpsc::channel(CONN_CHAN);
                let client = TcpConn { tx: up_tx, rx: down_rx, notify: self.notify.clone() };
                self.conns.push(Conn {
                    handle: Some(handle),
                    local_port: port,
                    pending: Some((reply, client, std::time::Instant::now() + CONNECT_TIMEOUT)),
                    up_rx,
                    up_pending: None,
                    up_closed: false,
                    fin_sent: false,
                    down_tx: Some(down_tx),
                    tail: VecDeque::new(),
                    dead: false,
                    seen_final: false,
                });
            }
            Cmd::Resolve { name, reply } => {
                if let Ok(ip) = name.parse::<Ipv4Addr>() {
                    let _ = reply.send(Ok(vec![ip]));
                    return;
                }
                let Some(h) = self.dns else {
                    let _ =
                        reply.send(Err(io::Error::new(io::ErrorKind::NotFound, "no intranet DNS server configured")));
                    return;
                };
                let sock = self.sockets.get_mut::<dns::Socket>(h);
                match sock.start_query(self.iface.context(), &name, DnsQueryType::A) {
                    Ok(handle) => self.dns_queries.push(DnsQuery {
                        handle,
                        reply,
                        deadline: std::time::Instant::now() + DNS_TIMEOUT,
                    }),
                    Err(e) => {
                        let _ = reply.send(Err(io::Error::new(io::ErrorKind::InvalidInput, format!("DNS: {e:?}"))));
                    }
                }
            }
        }
    }

    /// Moves data between sockets and connection channels. Returns true if
    /// anything happened that needs another `poll`.
    fn pump(&mut self) -> bool {
        let mut progress = false;
        let now = std::time::Instant::now();
        let mut remove = Vec::new();
        for (i, c) in self.conns.iter_mut().enumerate() {
            let Some(h) = c.handle else {
                // Socket released: deliver what is left, then EOF.
                progress |= flush_tail(c);
                if c.tail.is_empty() || c.down_tx.is_none() {
                    c.down_tx = None;
                    remove.push(i);
                }
                continue;
            };
            let sock = self.sockets.get_mut::<tcp::Socket>(h);
            if let Some((_, _, deadline)) = &c.pending {
                match sock.state() {
                    tcp::State::Established | tcp::State::CloseWait => {
                        let (reply, client, _) = c.pending.take().unwrap();
                        if reply.send(Ok(client)).is_err() {
                            sock.abort();
                            c.dead = true;
                        }
                        progress = true;
                    }
                    tcp::State::Closed => {
                        let (reply, _, _) = c.pending.take().unwrap();
                        let _ = reply.send(Err(io::Error::new(io::ErrorKind::ConnectionRefused, "connection refused")));
                        c.dead = true;
                        progress = true;
                    }
                    _ if now > *deadline => {
                        let (reply, _, _) = c.pending.take().unwrap();
                        sock.abort();
                        c.dead = true;
                        let _ = reply.send(Err(io::Error::new(io::ErrorKind::TimedOut, "connect timed out")));
                        progress = true;
                    }
                    _ => continue,
                }
            }

            if !c.dead {
                // Client -> tunnel.
                while !c.up_closed && sock.can_send() {
                    let chunk = match c.up_pending.take() {
                        Some(b) => b,
                        None => match c.up_rx.try_recv() {
                            Ok(b) => b,
                            Err(mpsc::error::TryRecvError::Empty) => break,
                            Err(mpsc::error::TryRecvError::Disconnected) => {
                                c.up_closed = true;
                                break;
                            }
                        },
                    };
                    let n = sock.send_slice(&chunk).unwrap_or(0);
                    if n > 0 {
                        progress = true;
                    }
                    if n < chunk.len() {
                        c.up_pending = Some(chunk.slice(n..));
                        break;
                    }
                }
                if !c.up_closed && c.up_pending.is_none() && c.up_rx.is_closed() && c.up_rx.is_empty() {
                    c.up_closed = true;
                }
                if c.up_closed && c.up_pending.is_none() && !c.fin_sent {
                    sock.close();
                    c.fin_sent = true;
                    progress = true;
                }

                // The client stopped reading altogether: reset the connection.
                if c.down_tx.as_ref().is_some_and(|t| t.is_closed()) {
                    sock.abort();
                    c.down_tx = None;
                    c.dead = true;
                    progress = true;
                }
            }

            if !c.dead {
                // Tunnel -> client. Saved tail data goes first, to keep order.
                progress |= flush_tail(c);
                while c.tail.is_empty() && sock.can_recv() {
                    let Some(tx) = &c.down_tx else { break };
                    match tx.try_reserve() {
                        Ok(permit) => {
                            let mut buf = vec![0u8; sock.recv_queue().min(CHUNK)];
                            let n = sock.recv_slice(&mut buf).unwrap_or(0);
                            buf.truncate(n);
                            permit.send(Bytes::from(buf));
                            progress = true;
                        }
                        Err(_) => break,
                    }
                }
                if c.down_tx.is_some() && c.tail.is_empty() && !sock.may_recv() && !sock.can_recv() {
                    c.down_tx = None; // EOF to the client
                    progress = true;
                }
            }

            let state = sock.state();
            if c.dead || matches!(state, tcp::State::TimeWait | tcp::State::Closed) {
                // Keep unread data: smoltcp drops it when the socket times out.
                while c.down_tx.is_some() && sock.can_recv() {
                    let mut buf = vec![0u8; sock.recv_queue().min(CHUNK)];
                    let n = sock.recv_slice(&mut buf).unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    buf.truncate(n);
                    c.tail.push_back(Bytes::from(buf));
                }
                if !c.seen_final {
                    c.seen_final = true;
                    progress = true;
                    continue;
                }
                self.sockets.remove(h);
                c.handle = None;
                progress = true;
                if c.tail.is_empty() {
                    c.down_tx = None;
                    remove.push(i);
                }
            }
        }
        for i in remove.into_iter().rev() {
            let c = self.conns.swap_remove(i);
            if let Some(h) = c.handle {
                self.sockets.remove(h);
            }
            self.ports_in_use.remove(&c.local_port);
        }

        if let Some(h) = self.dns {
            let sock = self.sockets.get_mut::<dns::Socket>(h);
            let mut i = 0;
            while i < self.dns_queries.len() {
                let q = &self.dns_queries[i];
                let res = sock.get_query_result(q.handle);
                let done = match res {
                    Ok(addrs) => {
                        let v: Vec<Ipv4Addr> = addrs
                            .iter()
                            .filter_map(|a| match a {
                                IpAddress::Ipv4(v4) => Some(Ipv4Addr::from(v4.octets())),
                                #[allow(unreachable_patterns)]
                                _ => None,
                            })
                            .collect();
                        Some(Ok(v))
                    }
                    Err(dns::GetQueryResultError::Pending) if now > q.deadline => {
                        sock.cancel_query(q.handle);
                        Some(Err(io::Error::new(io::ErrorKind::TimedOut, "DNS query timed out")))
                    }
                    Err(dns::GetQueryResultError::Pending) => None,
                    Err(dns::GetQueryResultError::Failed) => {
                        Some(Err(io::Error::new(io::ErrorKind::NotFound, "name not found")))
                    }
                };
                if let Some(r) = done {
                    let q = self.dns_queries.swap_remove(i);
                    let _ = q.reply.send(r);
                    progress = true;
                } else {
                    i += 1;
                }
            }
        }
        progress
    }

    async fn run(
        &mut self,
        mut cmd_rx: mpsc::Receiver<Cmd>,
        mut inbound: mpsc::Receiver<Vec<u8>>,
        outbound: mpsc::Sender<Vec<u8>>,
    ) {
        let mut cmd_open = true;
        loop {
            if self.stopped.load(Ordering::Relaxed) {
                break;
            }
            // Take what has arrived, bounded so commands are not starved.
            for _ in 0..512 {
                match inbound.try_recv() {
                    Ok(p) => self.dev.rx.push_back(p),
                    Err(mpsc::error::TryRecvError::Empty) => break,
                    Err(mpsc::error::TryRecvError::Disconnected) => {
                        // Tunnel side dropped for good: nothing more will arrive.
                        if self.dev.rx.is_empty() {
                            self.stopped.store(true, Ordering::Relaxed);
                        }
                        break;
                    }
                }
            }
            while cmd_open {
                match cmd_rx.try_recv() {
                    Ok(c) => self.handle_cmd(c),
                    Err(mpsc::error::TryRecvError::Empty) => break,
                    Err(mpsc::error::TryRecvError::Disconnected) => cmd_open = false,
                }
            }

            for _ in 0..8 {
                let now = SInstant::now();
                self.iface.poll(now, &mut self.dev, &mut self.sockets);
                if !self.pump() {
                    break;
                }
            }
            let now = SInstant::now();
            self.iface.poll(now, &mut self.dev, &mut self.sockets);

            // Hand packets to the tunnel. If its queue is full (tunnel slow or
            // down), wait briefly once, then drop: TCP retransmits, and the
            // stack never stalls on a dead tunnel.
            let mut blocked = false;
            while let Some(p) = self.dev.tx.pop_front() {
                match outbound.try_send(p) {
                    Ok(()) => {}
                    Err(mpsc::error::TrySendError::Full(p)) => {
                        if blocked {
                            continue;
                        }
                        match tokio::time::timeout(Duration::from_millis(20), outbound.send(p)).await {
                            Ok(Ok(())) => {}
                            Ok(Err(_)) => break,
                            Err(_) => blocked = true,
                        }
                    }
                    Err(mpsc::error::TrySendError::Closed(_)) => break,
                }
            }
            self.dev.tx.clear();

            if !self.dev.rx.is_empty() {
                tokio::task::yield_now().await;
                continue;
            }
            let delay = self
                .iface
                .poll_delay(SInstant::now(), &self.sockets)
                .map(|d| Duration::from_micros(d.total_micros()))
                .unwrap_or(Duration::from_secs(1))
                .min(if self.conns.iter().any(|c| c.pending.is_some()) || !self.dns_queries.is_empty() {
                    Duration::from_millis(200)
                } else {
                    Duration::from_secs(1)
                });
            if delay.is_zero() {
                tokio::task::yield_now().await;
                continue;
            }
            tokio::select! {
                p = inbound.recv() => match p {
                    Some(p) => self.dev.rx.push_back(p),
                    None => {
                        self.stopped.store(true, Ordering::Relaxed);
                    }
                },
                c = cmd_rx.recv(), if cmd_open => match c {
                    Some(c) => self.handle_cmd(c),
                    None => cmd_open = false,
                },
                _ = self.notify.notified() => {}
                _ = tokio::time::sleep(delay) => {}
            }
        }
        // Fail anything still waiting.
        for c in self.conns.drain(..) {
            if let Some((reply, _, _)) = c.pending {
                let _ = reply.send(Err(gone()));
            }
        }
        for q in self.dns_queries.drain(..) {
            let _ = q.reply.send(Err(gone()));
        }
        log::debug!("stack task stopped");
    }
}
