//! Multihop (entry + exit) support.
//!
//! Mullvad multihop is two WireGuard tunnels: the client first connects to an
//! entry relay, then sends the exit relay's WireGuard UDP packets through that
//! entry tunnel. This module provides the missing UDP transport without
//! changing `wireguard-netstack`.
//!
//! The entry tunnel is built from the crate's public `WireGuardTunnel` API and
//! a small UDP-only smoltcp stack. The exit tunnel is a normal
//! `ManagedTunnel`; its UDP endpoint is redirected to a loopback relay which
//! forwards datagrams through the entry stack.

use crate::state::{Device, RelayInfo};
use crate::tunnel::build_config;
use anyhow::{anyhow, Context, Result};
use bytes::BytesMut;
use parking_lot::Mutex;
use smoltcp::iface::{Config as IfaceConfig, Interface, PollResult, SocketHandle, SocketSet};
use smoltcp::phy::{Device as PhyDevice, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::udp;
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, IpEndpoint, IpListenEndpoint};
use std::collections::VecDeque;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio::task::{JoinHandle, JoinSet};
use wireguard_netstack::WireGuardTunnel;

/// MTU of the entry stack. This must be large enough to carry an exit
/// WireGuard packet (exit MTU + 32 bytes) plus outer IPv4/UDP headers
/// (28 bytes). We use 1380 so the outer WireGuard packet is at most 1412
/// bytes, which is safe on normal 1500-byte paths.
pub const DEFAULT_ENTRY_MTU: u16 = 1380;

/// MTU of the exit stack. The exit packets are encapsulated in the entry
/// tunnel, so leave room for the outer IPv4/UDP and WireGuard headers.
pub const DEFAULT_EXIT_MTU: u16 = 1300;

const UDP_BUFFER_SIZE: usize = 256 * 1024;
const UDP_METADATA_COUNT: usize = 64;

/// A virtual network device that sends/receives through a WireGuard tunnel.
struct VirtualDevice {
    rx_queue: VecDeque<BytesMut>,
    tx_queue: VecDeque<BytesMut>,
    mtu: usize,
}

impl VirtualDevice {
    fn new(mtu: usize) -> Self {
        Self {
            rx_queue: VecDeque::new(),
            tx_queue: VecDeque::new(),
            mtu,
        }
    }

    fn push_rx(&mut self, packet: BytesMut) {
        self.rx_queue.push_back(packet);
    }

    fn drain_tx(&mut self) -> Vec<BytesMut> {
        self.tx_queue.drain(..).collect()
    }
}

struct VirtualRxToken {
    buffer: BytesMut,
}

impl RxToken for VirtualRxToken {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.buffer)
    }
}

struct VirtualTxToken<'a> {
    tx_queue: &'a mut VecDeque<BytesMut>,
}

impl<'a> TxToken for VirtualTxToken<'a> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buffer = BytesMut::zeroed(len);
        let result = f(&mut buffer);
        self.tx_queue.push_back(buffer);
        result
    }

    fn set_meta(&mut self, _meta: smoltcp::phy::PacketMeta) {}
}

impl PhyDevice for VirtualDevice {
    type RxToken<'a> = VirtualRxToken;
    type TxToken<'a> = VirtualTxToken<'a>;

    fn receive(&mut self, _timestamp: SmolInstant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        if let Some(buffer) = self.rx_queue.pop_front() {
            Some((
                VirtualRxToken { buffer },
                VirtualTxToken {
                    tx_queue: &mut self.tx_queue,
                },
            ))
        } else {
            None
        }
    }

    fn transmit(&mut self, _timestamp: SmolInstant) -> Option<Self::TxToken<'_>> {
        Some(VirtualTxToken {
            tx_queue: &mut self.tx_queue,
        })
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        caps
    }
}

struct UdpInner {
    interface: Interface,
    device: VirtualDevice,
    sockets: SocketSet<'static>,
}

/// A UDP-only userspace network stack backed by a WireGuard tunnel.
///
/// This is deliberately smaller than `wireguard-netstack`'s TCP stack: multihop
/// only needs to carry the exit relay's WireGuard datagrams through the entry
/// tunnel. The browser's TCP connections still use the exit tunnel's normal
/// `wireguard-netstack` netstack.
pub struct UdpNetStack {
    inner: Mutex<UdpInner>,
    wg_tx: mpsc::Sender<BytesMut>,
    handle: SocketHandle,
    local_ip: Ipv4Addr,
    local_port: u16,
}

impl UdpNetStack {
    pub fn new(wg: Arc<WireGuardTunnel>, mtu: usize) -> Result<Arc<Self>> {
        let local_ip = wg.tunnel_ip();
        let mut device = VirtualDevice::new(mtu);

        let config = IfaceConfig::new(HardwareAddress::Ip);
        let mut interface = Interface::new(config, &mut device, SmolInstant::now());
        interface.update_ip_addrs(|addrs| {
            addrs
                .push(IpCidr::new(IpAddress::v4(local_ip.octets()[0], local_ip.octets()[1], local_ip.octets()[2], local_ip.octets()[3]), 32))
                .expect("failed to add tunnel address");
        });
        interface
            .routes_mut()
            .add_default_ipv4_route(Ipv4Addr::UNSPECIFIED)
            .expect("failed to add default route");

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
                addr: Some(IpAddress::v4(
                    local_ip.octets()[0],
                    local_ip.octets()[1],
                    local_ip.octets()[2],
                    local_ip.octets()[3],
                )),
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

    fn poll(&self) -> bool {
        let (poll_result, tx_packets) = {
            let mut inner = self.inner.lock();
            let timestamp = SmolInstant::now();
            let UdpInner {
                interface,
                device,
                sockets,
            } = &mut *inner;
            let result = interface.poll(timestamp, device, sockets);
            (result, device.drain_tx())
        };

        for packet in tx_packets {
            match self.wg_tx.try_send(packet) {
                Ok(()) => {}
                Err(mpsc::error::TrySendError::Full(packet)) => {
                    log::warn!(
                        "multihop entry TX queue full, dropping {} bytes",
                        packet.len()
                    );
                }
                Err(mpsc::error::TrySendError::Closed(_)) => break,
            }
        }
        poll_result != PollResult::None
    }

    /// Send one datagram through the entry tunnel.
    pub async fn send_to(&self, data: &[u8], addr: SocketAddr) -> Result<()> {
        let SocketAddr::V4(addr) = addr else {
            return Err(anyhow!("multihop only supports IPv4"));
        };
        let endpoint = IpEndpoint::new(
            IpAddress::v4(
                addr.ip().octets()[0],
                addr.ip().octets()[1],
                addr.ip().octets()[2],
                addr.ip().octets()[3],
            ),
            addr.port(),
        );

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
                    let IpAddress::Ipv4(ip) = metadata.endpoint.addr;
                    Some((
                        size,
                        SocketAddr::V4(SocketAddrV4::new(ip, metadata.endpoint.port)),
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
    tasks: JoinSet<()>,
    relay: Option<JoinHandle<()>>,
    _wg: Arc<WireGuardTunnel>,
}

impl EntryTunnel {
    pub async fn connect(
        device: &Device,
        relay: &RelayInfo,
        port: u16,
        mtu: u16,
        handshake_timeout: Duration,
        endpoint_override: Option<SocketAddr>,
    ) -> Result<Self> {
        Self::connect_with_keys(
            device,
            relay,
            port,
            mtu,
            handshake_timeout,
            None,
            None,
            endpoint_override,
        )
        .await
    }

    pub async fn connect_with_keys(
        device: &Device,
        relay: &RelayInfo,
        port: u16,
        mtu: u16,
        handshake_timeout: Duration,
        private_key: Option<[u8; 32]>,
        psk: Option<[u8; 32]>,
        endpoint_override: Option<SocketAddr>,
    ) -> Result<Self> {
        let mut config = build_config(device, relay, port, private_key, psk, mtu)?;
        if let Some(endpoint) = endpoint_override {
            config.peer_endpoint = endpoint;
        }
        let wg = WireGuardTunnel::new(config)
            .await
            .context("failed to create entry WireGuard tunnel")?;
        let incoming_rx = wg
            .take_incoming_receiver()
            .ok_or_else(|| anyhow!("entry WireGuard receiver already taken"))?;

        let mut tasks = JoinSet::new();
        {
            let wg = wg.clone();
            tasks.spawn(async move {
                if let Err(error) = wg.run_receive_loop().await {
                    log::error!("entry WireGuard receive loop stopped: {error}");
                }
            });
        }
        {
            let wg = wg.clone();
            tasks.spawn(async move {
                if let Err(error) = wg.run_send_loop().await {
                    log::error!("entry WireGuard send loop stopped: {error}");
                }
            });
        }
        {
            let wg = wg.clone();
            tasks.spawn(async move {
                if let Err(error) = wg.run_timer_loop().await {
                    log::error!("entry WireGuard timer loop stopped: {error}");
                }
            });
        }

        wg.initiate_handshake()
            .await
            .context("failed to initiate entry WireGuard handshake")?;
        wg.wait_for_handshake(handshake_timeout)
            .await
            .context("entry WireGuard handshake failed")?;
        log::info!("entry WireGuard tunnel established via {}", relay.hostname);

        let udp = UdpNetStack::new(wg.clone(), mtu as usize)?;
        log::info!("multihop entry UDP socket {}", udp.local_addr());
        {
            let udp = udp.clone();
            tasks.spawn(async move {
                udp.run_poll_loop().await;
            });
        }
        {
            let udp = udp.clone();
            tasks.spawn(async move {
                udp.run_rx_loop(incoming_rx).await;
            });
        }

        Ok(Self {
            udp,
            tasks,
            relay: None,
            _wg: wg,
        })
    }

    /// Bind a loopback UDP relay and forward its datagrams through the entry
    /// tunnel to the exit relay. Returns the loopback port that the exit
    /// tunnel should use as its WireGuard endpoint.
    pub async fn start_relay(&mut self, exit_endpoint: SocketAddr) -> Result<u16> {
        let socket = UdpSocket::bind(("127.0.0.1", 0))
            .await
            .context("failed to bind multihop relay socket")?;
        let port = socket
            .local_addr()
            .context("failed to read multihop relay address")?
            .port();
        let socket = Arc::new(socket);
        let udp = self.udp.clone();

        let relay = tokio::spawn(async move {
            // The exit tunnel's local UDP port is learned from the first
            // handshake packet it sends. That is enough because it is the only
            // client of this relay.
            let mut exit_client: Option<SocketAddr> = None;
            let mut from_exit = vec![0u8; 65535];
            let mut from_entry = vec![0u8; 65535];

            loop {
                tokio::select! {
                    result = socket.recv_from(&mut from_exit) => {
                        match result {
                            Ok((size, from)) => {
                                exit_client = Some(from);
                                if let Err(error) =
                                    udp.send_to(&from_exit[..size], exit_endpoint).await
                                {
                                    log::error!("multihop relay failed to reach exit: {error:#}");
                                }
                            }
                            Err(error) => {
                                log::error!("multihop relay receive failed: {error}");
                                break;
                            }
                        }
                    }
                    result = udp.recv_from(&mut from_entry) => {
                        match result {
                            Ok((size, _from)) => {
                                if let Some(client) = exit_client {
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

        self.relay = Some(relay);
        Ok(port)
    }

    pub async fn shutdown(mut self) {
        if let Some(relay) = self.relay.take() {
            relay.abort();
        }
        self.tasks.abort_all();
        while self.tasks.join_next().await.is_some() {}
    }
}

impl Drop for EntryTunnel {
    fn drop(&mut self) {
        if let Some(relay) = self.relay.take() {
            relay.abort();
        }
        self.tasks.abort_all();
    }
}
