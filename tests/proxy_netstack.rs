//! End to end without a VPN server: SOCKS5/HTTP client → local proxy →
//! smoltcp stack → packet channels → a fake intranet host (a second smoltcp
//! stack running a TCP echo service).

use std::collections::VecDeque;
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::Duration;

use smoltcp::iface::{Config, Interface, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp;
use smoltcp::time::Instant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, watch};

use westlake_connect::netstack::{self, StackConfig};
use westlake_connect::policy::Policy;
use westlake_connect::proxy::{self, Dialer};

const PEER_IP: Ipv4Addr = Ipv4Addr::new(10, 1, 2, 3);
const ECHO_PORT: u16 = 2222;
const OUR_IP: Ipv4Addr = Ipv4Addr::new(10, 9, 0, 2);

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
    fn receive(&mut self, _: Instant) -> Option<(Rx, Tx<'_>)> {
        let p = self.rx.pop_front()?;
        Some((Rx(p), Tx(&mut self.tx)))
    }
    fn transmit(&mut self, _: Instant) -> Option<Tx<'_>> {
        Some(Tx(&mut self.tx))
    }
    fn capabilities(&self) -> DeviceCapabilities {
        let mut c = DeviceCapabilities::default();
        c.medium = Medium::Ip;
        c.max_transmission_unit = netstack::MTU;
        c
    }
}

/// The far side of the tunnel: answers TCP on ECHO_PORT by echoing.
async fn fake_peer(mut from_client: mpsc::Receiver<Vec<u8>>, to_client: mpsc::Sender<Vec<u8>>) {
    let mut dev = Dev { rx: VecDeque::new(), tx: VecDeque::new() };
    let mut iface = Interface::new(Config::new(HardwareAddress::Ip), &mut dev, Instant::now());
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
            p = from_client.recv() => match p {
                Some(p) => dev.rx.push_back(p),
                None => return,
            },
            _ = tokio::time::sleep(Duration::from_millis(5)) => {}
        }
        while let Ok(p) = from_client.try_recv() {
            dev.rx.push_back(p);
        }
        for _ in 0..4 {
            iface.poll(Instant::now(), &mut dev, &mut sockets);
            for &h in &handles {
                let s = sockets.get_mut::<tcp::Socket>(h);
                while s.can_recv() && s.can_send() {
                    let room = s.send_capacity() - s.send_queue();
                    let take = room.min(buf.len());
                    let n = s.recv_slice(&mut buf[..take]).unwrap();
                    if n == 0 {
                        break;
                    }
                    assert_eq!(s.send_slice(&buf[..n]).unwrap(), n);
                }
                if s.state() == tcp::State::CloseWait && s.send_queue() == 0 {
                    s.close();
                }
                if s.state() == tcp::State::Closed || s.state() == tcp::State::TimeWait {
                    s.abort();
                    let _ = s.listen(ECHO_PORT);
                }
            }
        }
        while let Some(p) = dev.tx.pop_front() {
            if to_client.send(p).await.is_err() {
                return;
            }
        }
    }
}

async fn setup() -> (std::net::SocketAddr, std::net::SocketAddr) {
    let (in_tx, in_rx) = mpsc::channel(4096);
    let (out_tx, out_rx) = mpsc::channel(4096);
    let stack = netstack::spawn(StackConfig { ip: OUR_IP, dns_servers: vec![] }, in_rx, out_tx);
    tokio::spawn(fake_peer(out_rx, in_tx));

    let (_stack_tx, stack_rx) = watch::channel(Some(stack));
    // Keep the sender alive for the whole test.
    std::mem::forget(_stack_tx);
    let policy = Arc::new(Policy::new(&["10.0.0.0/8".to_string()], false).unwrap());
    let dialer = Arc::new(Dialer::new(stack_rx, policy));

    let socks = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let socks_addr = socks.local_addr().unwrap();
    tokio::spawn(proxy::socks5::serve(socks, dialer.clone()));
    let http = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let http_addr = http.local_addr().unwrap();
    tokio::spawn(proxy::http::serve(http, dialer));
    (socks_addr, http_addr)
}

async fn socks_connect(proxy: std::net::SocketAddr, ip: Ipv4Addr, port: u16) -> (TcpStream, u8) {
    let mut c = TcpStream::connect(proxy).await.unwrap();
    c.write_all(&[5, 1, 0]).await.unwrap();
    let mut r = [0u8; 2];
    c.read_exact(&mut r).await.unwrap();
    assert_eq!(r, [5, 0]);
    let mut req = vec![5, 1, 0, 1];
    req.extend_from_slice(&ip.octets());
    req.extend_from_slice(&port.to_be_bytes());
    c.write_all(&req).await.unwrap();
    let mut rep = [0u8; 10];
    c.read_exact(&mut rep).await.unwrap();
    assert_eq!(rep[0], 5);
    (c, rep[1])
}

async fn echo_roundtrip(c: TcpStream, len: usize) {
    let data: Vec<u8> = (0..len).map(|i| (i * 31 % 251) as u8).collect();
    let (mut r, mut w) = c.into_split();
    let expected = data.clone();
    let writer = tokio::spawn(async move {
        for chunk in data.chunks(7919) {
            w.write_all(chunk).await.unwrap();
        }
        w
    });
    let mut got = vec![0u8; len];
    r.read_exact(&mut got).await.unwrap();
    assert!(got == expected, "echoed bytes differ");
    let mut w = writer.await.unwrap();
    w.shutdown().await.unwrap();
    // The peer closes after our FIN: we must see EOF.
    let mut rest = Vec::new();
    r.read_to_end(&mut rest).await.unwrap();
    assert!(rest.is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn socks5_through_user_space_stack() {
    let (socks, _) = setup().await;
    tokio::time::timeout(Duration::from_secs(60), async {
        // Bulk echo, several MB, to exercise windows and backpressure.
        let (c, rep) = socks_connect(socks, PEER_IP, ECHO_PORT).await;
        assert_eq!(rep, 0, "SOCKS5 CONNECT should succeed");
        echo_roundtrip(c, 4 << 20).await;

        // Two connections in parallel.
        let (a, ra) = socks_connect(socks, PEER_IP, ECHO_PORT).await;
        let (b, rb) = socks_connect(socks, PEER_IP, ECHO_PORT).await;
        assert_eq!((ra, rb), (0, 0));
        tokio::join!(echo_roundtrip(a, 300_000), echo_roundtrip(b, 300_000));

        // Closed port on the peer: RST -> "connection refused".
        let (_c, rep) = socks_connect(socks, PEER_IP, 9).await;
        assert_eq!(rep, 5);

        // Outside the routes: refused by policy, nothing sent.
        let (_c, rep) = socks_connect(socks, Ipv4Addr::new(192, 0, 2, 1), 80).await;
        assert_eq!(rep, 2);
    })
    .await
    .expect("test timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn http_connect_through_user_space_stack() {
    let (_, http) = setup().await;
    tokio::time::timeout(Duration::from_secs(30), async {
        let mut c = TcpStream::connect(http).await.unwrap();
        c.write_all(
            format!("CONNECT {PEER_IP}:{ECHO_PORT} HTTP/1.1\r\nHost: {PEER_IP}:{ECHO_PORT}\r\n\r\n").as_bytes(),
        )
        .await
        .unwrap();
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            let mut b = [0u8; 1];
            c.read_exact(&mut b).await.unwrap();
            head.push(b[0]);
        }
        assert!(head.starts_with(b"HTTP/1.1 200"), "{}", String::from_utf8_lossy(&head));
        echo_roundtrip(c, 200_000).await;

        let mut c = TcpStream::connect(http).await.unwrap();
        c.write_all(b"CONNECT 192.0.2.1:443 HTTP/1.1\r\n\r\n").await.unwrap();
        let mut resp = String::new();
        c.read_to_string(&mut resp).await.unwrap();
        assert!(resp.starts_with("HTTP/1.1 403"), "{resp}");
    })
    .await
    .expect("test timed out");
}

/// The client half-closes first and reads late: data that is still buffered
/// when the peer's FIN arrives (TimeWait) must not be lost.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn half_close_then_slow_reader_gets_everything() {
    let (socks, _) = setup().await;
    tokio::time::timeout(Duration::from_secs(60), async {
        for round in 0..3 {
            let (c, rep) = socks_connect(socks, PEER_IP, ECHO_PORT).await;
            assert_eq!(rep, 0);
            let len = 3 << 20;
            let data: Vec<u8> = (0..len).map(|i| (i * 7 + round) as u8).collect();
            let (mut r, mut w) = c.into_split();
            let d2 = data.clone();
            let writer = tokio::spawn(async move {
                w.write_all(&d2).await.unwrap();
                w.shutdown().await.unwrap();
                w
            });
            tokio::time::sleep(Duration::from_millis(300)).await;
            let mut got = Vec::with_capacity(len);
            let mut buf = vec![0u8; 4096];
            loop {
                let n = r.read(&mut buf).await.unwrap();
                if n == 0 {
                    break;
                }
                got.extend_from_slice(&buf[..n]);
                if got.len() % (256 << 10) < 4096 {
                    // Stay a slow reader.
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            }
            let _w = writer.await.unwrap();
            assert_eq!(got.len(), len, "round {round}: lost data (got {} of {len})", got.len());
            assert!(got == data, "round {round}: corrupted data");
        }
    })
    .await
    .expect("test timed out");
}
