//! Local SOCKS5 and HTTP proxies. Both resolve a destination to an
//! [`Upstream`] through the [`Dialer`], which applies the routing policy.

pub mod http;
pub mod socks5;

use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio::sync::watch;

use crate::netstack::{StackHandle, TcpConn};
use crate::policy::{Decision, Policy};

const WAIT_FOR_TUNNEL: Duration = Duration::from_secs(20);
const DIAL_TIMEOUT: Duration = Duration::from_secs(20);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Target {
    Addr(SocketAddr),
    Name(String, u16),
}

impl std::fmt::Display for Target {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Target::Addr(a) => write!(f, "{a}"),
            Target::Name(n, p) => write!(f, "{n}:{p}"),
        }
    }
}

#[derive(Debug)]
pub enum DialError {
    /// Not allowed by the routing policy.
    Rejected,
    /// The tunnel is not up.
    NoTunnel,
    Refused,
    TimedOut,
    Unreachable(io::Error),
}

impl std::fmt::Display for DialError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DialError::Rejected => write!(f, "not routed through the tunnel (see --route / --direct)"),
            DialError::NoTunnel => write!(f, "tunnel is not connected"),
            DialError::Refused => write!(f, "connection refused"),
            DialError::TimedOut => write!(f, "timed out"),
            DialError::Unreachable(e) => write!(f, "{e}"),
        }
    }
}

impl From<io::Error> for DialError {
    fn from(e: io::Error) -> Self {
        match e.kind() {
            io::ErrorKind::ConnectionRefused => DialError::Refused,
            io::ErrorKind::TimedOut => DialError::TimedOut,
            io::ErrorKind::NotConnected => DialError::NoTunnel,
            _ => DialError::Unreachable(e),
        }
    }
}

pub enum Upstream {
    Tunnel(TcpConn),
    Direct(TcpStream),
}

pub struct Dialer {
    stack: watch::Receiver<Option<StackHandle>>,
    policy: Arc<Policy>,
}

impl Dialer {
    pub fn new(stack: watch::Receiver<Option<StackHandle>>, policy: Arc<Policy>) -> Self {
        Dialer { stack, policy }
    }

    async fn current_stack(&self) -> Result<StackHandle, DialError> {
        let mut rx = self.stack.clone();
        let fut = async {
            loop {
                if let Some(h) = rx.borrow_and_update().as_ref() {
                    if !h.is_stopped() {
                        return Ok(h.clone());
                    }
                }
                if rx.changed().await.is_err() {
                    return Err(DialError::NoTunnel);
                }
            }
        };
        tokio::time::timeout(WAIT_FOR_TUNNEL, fut).await.map_err(|_| DialError::NoTunnel)?
    }

    async fn via_tunnel(&self, ip: Ipv4Addr, port: u16) -> Result<Upstream, DialError> {
        let stack = self.current_stack().await?;
        let conn = tokio::time::timeout(DIAL_TIMEOUT, stack.connect(SocketAddrV4::new(ip, port)))
            .await
            .map_err(|_| DialError::TimedOut)??;
        Ok(Upstream::Tunnel(conn))
    }

    async fn direct(&self, addr: SocketAddr) -> Result<Upstream, DialError> {
        let s =
            tokio::time::timeout(DIAL_TIMEOUT, TcpStream::connect(addr)).await.map_err(|_| DialError::TimedOut)??;
        let _ = s.set_nodelay(true);
        Ok(Upstream::Direct(s))
    }

    async fn by_addr(&self, addr: SocketAddr) -> Result<(Upstream, Decision), DialError> {
        match self.policy.for_ip(addr.ip()) {
            Decision::Tunnel => {
                let IpAddr::V4(v4) = addr.ip() else { return Err(DialError::Rejected) };
                Ok((self.via_tunnel(v4, addr.port()).await?, Decision::Tunnel))
            }
            Decision::Direct => Ok((self.direct(addr).await?, Decision::Direct)),
            Decision::Reject => Err(DialError::Rejected),
        }
    }

    /// Connects to `target` according to the policy.
    pub async fn dial(&self, target: &Target) -> Result<(Upstream, Decision), DialError> {
        match target {
            Target::Addr(a) => self.by_addr(*a).await,
            Target::Name(name, port) => {
                if let Ok(ip) = name.parse::<IpAddr>() {
                    return self.by_addr(SocketAddr::new(ip, *port)).await;
                }
                if self.policy.for_domain(name) == Some(Decision::Tunnel) {
                    let ip = self.resolve_intranet(name).await?;
                    return Ok((self.via_tunnel(ip, *port).await?, Decision::Tunnel));
                }
                let addrs: Vec<SocketAddr> =
                    tokio::net::lookup_host((name.as_str(), *port)).await.map_err(DialError::Unreachable)?.collect();
                let addr = addrs
                    .iter()
                    .find(|a| a.is_ipv4())
                    .or_else(|| addrs.first())
                    .copied()
                    .ok_or_else(|| DialError::Unreachable(io::Error::new(io::ErrorKind::NotFound, "no address")))?;
                self.by_addr(addr).await
            }
        }
    }

    /// Resolves a name routed through the tunnel: intranet DNS first (if the
    /// VPN announced one), then the system resolver.
    async fn resolve_intranet(&self, name: &str) -> Result<Ipv4Addr, DialError> {
        if let Ok(stack) = self.current_stack().await {
            if stack.has_dns() {
                match stack.resolve(name).await {
                    Ok(v) if !v.is_empty() => return Ok(v[0]),
                    Ok(_) => log::debug!("intranet DNS: no A record for {name}"),
                    Err(e) => log::debug!("intranet DNS for {name}: {e}"),
                }
            }
        }
        let addrs = tokio::net::lookup_host((name, 0)).await.map_err(DialError::Unreachable)?;
        addrs
            .filter_map(|a| match a.ip() {
                IpAddr::V4(v4) => Some(v4),
                _ => None,
            })
            .next()
            .ok_or_else(|| DialError::Unreachable(io::Error::new(io::ErrorKind::NotFound, "no IPv4 address")))
    }
}

/// Copies between the client and the upstream until both sides are done.
pub async fn relay(client: TcpStream, up: Upstream, initial_up: Bytes) -> io::Result<(u64, u64)> {
    match up {
        Upstream::Tunnel(conn) => conn.relay(client, initial_up).await,
        Upstream::Direct(mut s) => {
            let mut client = client;
            if !initial_up.is_empty() {
                s.write_all(&initial_up).await?;
            }
            let (a, b) = tokio::io::copy_bidirectional(&mut client, &mut s).await?;
            Ok((a + initial_up.len() as u64, b))
        }
    }
}
