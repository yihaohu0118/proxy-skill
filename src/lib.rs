//! westlake-connect: a headless EasyConnect (Sangfor SSL VPN) client that
//! exposes the intranet through local SOCKS5/HTTP proxies, using a user-space
//! TCP/IP stack (no root, no TUN device, no route changes).

pub mod auth;
pub mod config;
pub mod engine;
pub mod https;
pub mod legacy_tls;
pub mod netstack;
pub mod policy;
pub mod proxy;
pub mod secret;
#[cfg(test)]
mod testing;
pub mod tunnel;
pub mod xmltag;
