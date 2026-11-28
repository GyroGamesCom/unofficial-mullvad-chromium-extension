//! Multihop (entry + exit) support.
//!
//! Mullvad multihop is two WireGuard tunnels: the client first connects to an
//! entry relay, then sends the exit relay's WireGuard UDP packets through that
//! entry tunnel. This module provides that UDP transport.
//!
//! The entry tunnel is a [`WgTunnel`] (the helper's WireGuard layer) with
//! a small UDP-only smoltcp stack. The exit tunnel is a normal dual-stack
//! [`crate::netstack::Tunnel`]; its UDP endpoint is redirected to a loopback
//! relay which forwards datagrams through the entry stack.

use crate::netstack::{
    spawn_watched, spawn_wireguard_loops, tunnel_interface, TunnelAddrs, TunnelHealth,
    VirtualDevice,
};
use crate::state::{Device, RelayInfo};
use crate::transport::{PeerPin, RelayTask};
use crate::tunnel::build_config;
use crate::wg::{TimerParams, WgTunnel};
use anyhow::{anyhow, Context, Result};
use bytes::BytesMut;
use parking_lot::Mutex;
use smoltcp::iface::{Interface, PollResult, SocketHandle, SocketSet};
use smoltcp::socket::udp;
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{IpAddress, IpEndpoint, IpListenEndpoint};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio::task::JoinSet;

/// MTU of the entry stack. This must be large enough to carry an exit
/// WireGuard packet (exit MTU + 32 bytes) plus the IPv4/UDP headers inside
/// the entry tunnel (28 bytes). On the wire the entry packet grows by another
/// 32 bytes of WireGuard and 28 (IPv4) or 48 (IPv6) bytes of outer UDP
/// header: at most 1460 bytes, which is safe on normal 1500-byte paths.
pub const DEFAULT_ENTRY_MTU: u16 = 1380;

/// MTU of the exit stack. The exit packets are encapsulated in the entry
/// tunnel, so leave room for the inner IPv4/UDP and WireGuard headers. It
/// stays above the IPv6 minimum of 1280, so the exit tunnel carries IPv6.
pub const DEFAULT_EXIT_MTU: u16 = 1300;

const UDP_BUFFER_SIZE: usize = 256 * 1024;
const UDP_METADATA_COUNT: usize = 64;

struct UdpInner {
    interface: Interface,
    device: VirtualDevice,
    sockets: SocketSet<'static>,
}

/// A UDP-only userspace network stack backed by a WireGuard tunnel.
///
/// This is deliberately smaller than the TCP stack in `netstack.rs`: multihop
/// only needs to carry the exit relay's WireGuard datagrams through the entry
/// tunnel. The browser's TCP connections use the exit tunnel's stack.
pub struct UdpNetStack {
    inner: Mutex<UdpInner>,
    wg_tx: mpsc::Sender<BytesMut>,
    handle: SocketHandle,
    local_ip: Ipv4Addr,
    local_port: u16,
}

impl UdpNetStack {
    pub fn new(wg: Arc<WgTunnel>, mtu: usize) -> Result<Arc<Self>> {
        let local_ip = wg.tunnel_ip();
        let mut device = VirtualDevice::new(mtu);
        // The entry stack only carries the exit relay's WireGuard datagrams,
        // which go to the exit's IPv4 address inside the entry tunnel.
        let interface = tunnel_interface(
            &mut device,
            &TunnelAddrs {
                ipv4: local_ip,
                ipv6: None,
            },
        );

        let rx_buffer = udp::PacketBuffer::new(
            vec![udp::PacketMetadata::EMPTY; UDP_METADATA_COUNT],
            vec![0u8; UDP_BUFFER_SIZE],
        );
        let tx_buffer = udp::PacketBuffer::new(
            vec![udp::PacketMetadata::EMPTY; UDP_METADATA_COUNT],
            vec![0u8; UDP_BUFFER_SIZE],
        );
        let mut socket = udp::Socket::new(rx_buffer, tx_buffer);

        // Pick a local port in the ephemeral range. 0 is not allowed by smoltcp.
        let local_port = 49152 + (rand::random::<u16>() % 16383);
        socket
            .bind(IpListenEndpoint {
                addr: Some(IpAddress::Ipv4(local_ip)),
                port: local_port,
            })
            .map_err(|error| anyhow!("failed to bind multihop UDP socket: {error}"))?;

        let mut sockets = SocketSet::new(vec![]);
        let handle = sockets.add(socket);

        Ok(Arc::new(Self {
            inner: Mutex::new(UdpInner {
                interface,
                device,
                sockets,
            }),
            wg_tx: wg.outgoing_sender(),
            handle,
            local_ip,
            local_port,
        }))
    }

    pub fn local_addr(&self) -> SocketAddr {
        SocketAddr::V4(SocketAddrV4::new(self.local_ip, self.local_port))
    }

    /// Run the interface once. Packets that do not fit the tunnel's channel
    /// wait in the device's bounded queue (back-pressure, as in the TCP
    /// stack) instead of being dropped one by one with a log line each.
    fn poll(&self) -> bool {
        let mut inner = self.inner.lock();
        let timestamp = SmolInstant::now();
        let UdpInner {
            interface,
            device,
            sockets,
        } = &mut *inner;
        let before = device.flush_tx(&self.wg_tx).unwrap_or(0);
        let result = interface.poll(timestamp, device, sockets);
        let after = device.flush_tx(&self.wg_tx).unwrap_or(0);
        result != PollResult::None || before + after > 0
    }

    /// Send one datagram through the entry tunnel.
    pub async fn send_to(&self, data: &[u8], addr: SocketAddr) -> Result<()> {
        let SocketAddr::V4(addr) = addr else {
            return Err(anyhow!("the exit relay is reached over IPv4"));
        };
        let endpoint = IpEndpoint::new(IpAddress::Ipv4(*addr.ip()), addr.port());

        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let sent = {
                let mut inner = self.inner.lock();
                let socket = inner.sockets.get_mut::<udp::Socket>(self.handle);
                if socket.can_send() {
                    socket.send_slice(data, endpoint)?;
                    true
                } else {
                    false
                }
            };

            self.poll();
            if sent {
                return Ok(());
            }
            if Instant::now() >= deadline {
                return Err(anyhow!("multihop entry UDP send buffer is full"));
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    }

    /// Receive one datagram from the entry tunnel.
    pub async fn recv_from(&self, buffer: &mut [u8]) -> Result<(usize, SocketAddr)> {
        loop {
            self.poll();
            let received = {
                let mut inner = self.inner.lock();
                let socket = inner.sockets.get_mut::<udp::Socket>(self.handle);
                if socket.can_recv() {
                    let (size, metadata) = socket.recv_slice(buffer)?;
                    Some((
                        size,
                        SocketAddr::new(metadata.endpoint.addr.into(), metadata.endpoint.port),
                    ))
                } else {
                    None
                }
            };

            if let Some(value) = received {
                return Ok(value);
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    }

    pub async fn run_poll_loop(self: Arc<Self>) {
        let mut interval = tokio::time::interval(Duration::from_millis(1));
        loop {
            interval.tick().await;
            self.poll();
        }
    }

    pub async fn run_rx_loop(self: Arc<Self>, mut rx: mpsc::Receiver<BytesMut>) {
        while let Some(packet) = rx.recv().await {
            {
                let mut inner = self.inner.lock();
                inner.device.push_rx(packet);
            }
            self.poll();
        }
    }
}

/// Entry side of a multihop circuit.
pub struct EntryTunnel {
    udp: Arc<UdpNetStack>,
    health: Arc<TunnelHealth>,
    tasks: JoinSet<()>,
    relay: Option<RelayTask>,
    _wg: Arc<WgTunnel>,
}

impl EntryTunnel {
    /// Connect the entry hop through `endpoint` (the relay itself, or the
    /// loopback relay of an outer transport). `private_key` and `psk`
    /// override the device key for a quantum-resistant connection; pass
    /// `None` for a plain one. `timers` replaces the standard WireGuard
    /// timers of the entry hop (LWO v2).
    #[allow(clippy::too_many_arguments)]
    pub async fn connect_with_keys(
        device: &Device,
        relay: &RelayInfo,
        endpoint: SocketAddr,
        mtu: u16,
        handshake_timeout: Duration,
        private_key: Option<[u8; 32]>,
        psk: Option<[u8; 32]>,
        timers: Option<TimerParams>,
        pin: Option<&PeerPin>,
    ) -> Result<Self> {
        let config = build_config(device, relay, endpoint, private_key, psk, mtu)?;
        let wg = WgTunnel::new(config, timers)
            .await
            .context("failed to create entry WireGuard tunnel")?;
        if let Some(pin) = pin {
            pin.set(wg.local_addr()?);
        }
        let incoming_rx = wg
            .take_incoming_receiver()
            .ok_or_else(|| anyhow!("entry WireGuard receiver already taken"))?;

        let health = TunnelHealth::new();
        let mut tasks = JoinSet::new();
        spawn_wireguard_loops(&mut tasks, &wg, &health);

        wg.initiate_handshake()
            .await
            .context("failed to initiate entry WireGuard handshake")?;
        wg.wait_for_handshake(handshake_timeout)
            .await
            .context("entry WireGuard handshake failed")?;
        log::info!("entry WireGuard tunnel established via {}", relay.hostname);

        let udp = UdpNetStack::new(wg.clone(), mtu as usize)?;
        log::info!("multihop entry UDP socket {}", udp.local_addr());
        spawn_watched(
            &mut tasks,
            &health,
            "multihop entry poll loop",
            udp.clone().run_poll_loop(),
        );
        spawn_watched(
            &mut tasks,
            &health,
            "multihop entry receive loop",
            udp.clone().run_rx_loop(incoming_rx),
        );

        Ok(Self {
            udp,
            health,
            tasks,
            relay: None,
            _wg: wg,
        })
    }

    /// Bind a loopback UDP relay and forward its datagrams through the entry
    /// tunnel to the exit relay. Returns the loopback port that the exit
    /// tunnel should use as its WireGuard endpoint, and the relay's pin: the
    /// relay serves only the socket set there (the exit tunnel's), and only
    /// datagrams from `exit_endpoint` inside the entry tunnel are passed
    /// back.
    pub async fn start_relay(&mut self, exit_endpoint: SocketAddr) -> Result<(u16, PeerPin)> {
        let socket = UdpSocket::bind(("127.0.0.1", 0))
            .await
            .context("failed to bind multihop relay socket")?;
        let port = socket
            .local_addr()
            .context("failed to read multihop relay address")?
            .port();
        let socket = Arc::new(socket);
        let udp = self.udp.clone();
        let pin = PeerPin::default();
        let exit_client = pin.clone();

        let relay = tokio::spawn(async move {
            let mut from_exit = vec![0u8; 65535];
            let mut from_entry = vec![0u8; 65535];

            loop {
                tokio::select! {
                    result = socket.recv_from(&mut from_exit) => {
                        match result {
                            Ok((size, from)) => {
                                if !exit_client.accepts(from) {
                                    log::debug!("multihop relay: ignoring a datagram from another local socket");
                                    continue;
                                }
                                if let Err(error) =
                                    udp.send_to(&from_exit[..size], exit_endpoint).await
                                {
                                    log::error!("multihop relay failed to reach exit: {error:#}");
                                }
                            }
                            Err(error) if crate::transport::is_transient_udp_error(&error) => {
                                log::debug!("multihop relay: ignoring {error}");
                            }
                            Err(error) => {
                                log::error!("multihop relay receive failed: {error}");
                                break;
                            }
                        }
                    }
                    result = udp.recv_from(&mut from_entry) => {
                        match result {
                            Ok((size, from)) => {
                                if from != exit_endpoint {
                                    log::debug!("multihop relay: ignoring a datagram from {from} inside the entry tunnel");
                                    continue;
                                }
                                if let Some(client) = exit_client.get() {
                                    if let Err(error) = socket.send_to(&from_entry[..size], client).await {
                                        log::error!("multihop relay failed to reply to exit tunnel: {error}");
                                    }
                                }
                            }
                            Err(error) => {
                                log::error!("multihop entry socket failed: {error:#}");
                                break;
                            }
                        }
                    }
                }
            }
        });

        self.relay = Some(RelayTask::new(relay));
        Ok((port, pin))
    }

    /// Why the entry hop stopped working, if it did: one of its tasks
    /// ended, or its relay to the exit stopped.
    pub fn failure(&self) -> Option<String> {
        if self.health.is_dead() {
            return self.health.reason();
        }
        if self.relay.as_ref().is_some_and(RelayTask::is_finished) {
            return Some("the multihop relay to the exit stopped".to_string());
        }
        None
    }

    pub async fn shutdown(mut self) {
        self.health.stop();
        self.relay = None;
        self.tasks.abort_all();
        while self.tasks.join_next().await.is_some() {}
    }
}

impl Drop for EntryTunnel {
    fn drop(&mut self) {
        self.health.stop();
        self.relay = None;
        self.tasks.abort_all();
    }
}
