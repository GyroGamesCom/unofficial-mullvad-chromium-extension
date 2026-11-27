//! Shadowsocks bridge transport for WireGuard.
//!
//! The entry WireGuard socket sends its encrypted UDP packets to a loopback
//! relay. This module wraps every datagram in a Shadowsocks UDP packet and
//! sends it to a Mullvad bridge. Replies from the bridge are unwrapped and
//! written back to the loopback socket, so the WireGuard implementation does
//! not need to know about the obfuscation layer.

use anyhow::{anyhow, Context, Result};
use shadowsocks::{
    config::{ServerConfig, ServerType},
    context::Context as SsContext,
    crypto::CipherKind,
    relay::{udprelay::proxy_socket::UdpSocketType, Address},
    ProxySocket,
};
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::net::UdpSocket;
use tokio::task::JoinHandle;

/// Safe tunnel MTU for a single-hop obfuscated connection.
///
/// WireGuard adds 32 bytes and Shadowsocks AEAD adds 55 bytes (salt 32 +
/// IPv4 address 7 + tag 16) on top of the tunnel packet. A 1300-byte packet
/// becomes roughly 1415 bytes on the wire, which fits a 1500-byte path.
pub const SINGLE_MTU: u16 = 1300;

/// MTU for the entry stack in an obfuscated multihop connection. The exit
/// packet plus outer IPv4/UDP plus Shadowsocks overhead must fit the path.
pub const MULTIHOP_ENTRY_MTU: u16 = 1300;

/// MTU for the exit stack in an obfuscated multihop connection.
pub const MULTIHOP_EXIT_MTU: u16 = 1240;

pub struct ShadowsocksTransport {
    socket: ProxySocket<shadowsocks::net::UdpSocket>,
    server: SocketAddr,
    target: SocketAddr,
}

impl ShadowsocksTransport {
    /// Create a Shadowsocks UDP client that forwards datagrams to `target`
    /// through the Shadowsocks server at `server`.
    pub async fn new(server: SocketAddr, target: SocketAddr) -> Result<Self> {
        let local = UdpSocket::bind("0.0.0.0:0")
            .await
            .context("failed to bind Shadowsocks UDP socket")?;
        let context = SsContext::new_shared(ServerType::Local);
        let config = ServerConfig::new(server, "mullvad", CipherKind::AES_256_GCM)
            .context("failed to build Shadowsocks config")?;
        let socket = ProxySocket::from_socket(
            UdpSocketType::Client,
            context,
            &config,
            shadowsocks::net::UdpSocket::from(local),
        );
        Ok(Self {
            socket,
            server,
            target,
        })
    }

    pub async fn send(&self, packet: &[u8]) -> Result<()> {
        self.socket
            .send_to(self.server, &Address::SocketAddress(self.target), packet)
            .await
            .map(|_| ())
            .map_err(|error| anyhow!("Shadowsocks send failed: {error}"))
    }

    pub async fn recv(&self, buffer: &mut [u8]) -> Result<usize> {
        loop {
            let (size, rx_addr, addr, _ctrl) = self
                .socket
                .recv_from(buffer)
                .await
                .map_err(|error| anyhow!("Shadowsocks receive failed: {error}"))?;
            if rx_addr != self.server {
                log::trace!("ignoring Shadowsocks packet from unexpected server {rx_addr}");
                continue;
            }
            if addr != Address::SocketAddress(self.target) {
                log::trace!("ignoring Shadowsocks packet for unexpected target {addr:?}");
                continue;
            }
            return Ok(size);
        }
    }
}

/// Run a loopback UDP relay that speaks Shadowsocks to the bridge.
///
/// The returned port is the WireGuard peer endpoint. The task lives until the
/// connection is closed or the task is aborted.
pub async fn start_relay(transport: ShadowsocksTransport) -> Result<(u16, JoinHandle<()>)> {
    let socket = UdpSocket::bind(("127.0.0.1", 0))
        .await
        .context("failed to bind obfuscation relay socket")?;
    let port = socket
        .local_addr()
        .context("failed to read obfuscation relay address")?
        .port();
    let socket = Arc::new(socket);
    let transport = Arc::new(transport);

    let task = tokio::spawn(async move {
        let mut client: Option<SocketAddr> = None;
        let mut from_client = vec![0u8; 65535];
        let mut from_bridge = vec![0u8; 65535];

        loop {
            tokio::select! {
                result = socket.recv_from(&mut from_client) => {
                    match result {
                        Ok((size, from)) => {
                            client = Some(from);
                            if let Err(error) = transport.send(&from_client[..size]).await {
                                log::error!("obfuscation relay send failed: {error:#}");
                            }
                        }
                        Err(error) => {
                            log::error!("obfuscation relay receive failed: {error}");
                            break;
                        }
                    }
                }
                result = transport.recv(&mut from_bridge) => {
                    match result {
                        Ok(size) => {
                            if let Some(client) = client {
                                if let Err(error) = socket.send_to(&from_bridge[..size], client).await {
                                    log::error!("obfuscation relay reply failed: {error}");
                                }
                            }
                        }
                        Err(error) => {
                            log::error!("obfuscation bridge receive failed: {error:#}");
                            break;
                        }
                    }
                }
            }
        }
    });

    Ok((port, task))
}
