//! Dual-stack (IPv4 + IPv6) userspace TCP/IP stack on top of a WireGuard
//! tunnel.
//!
//! `wireguard-netstack` 0.3 (the latest release) builds its `NetStack` with
//! smoltcp's `proto-ipv4` only, gives the interface a single IPv4 address and
//! rejects IPv6 destinations outright. The WireGuard layer underneath
//! ([`WgTunnel`]: gotatun's noise session plus a UDP socket) carries opaque
//! IP packets and does not care about the IP version. This module provides
//! the TCP/IP part on top of it: a smoltcp
//! interface with an IPv4 address and, when the device has one, an IPv6
//! address, each with a default route — the userspace equivalent of
//! `AllowedIPs = 0.0.0.0/0, ::/0`.
//!
//! Without an IPv6 tunnel address the interface has no IPv6 address and no
//! IPv6 route, and [`TcpConnection::connect`] refuses IPv6 destinations at
//! once with [`NetError::Ipv6Unavailable`]: nothing is queued, nothing waits.
//!
//! Every packet the stack emits goes to the WireGuard tunnel's outgoing
//! channel; there is no other egress.

use crate::wg::{TimerParams, WgTunnel};
use bytes::BytesMut;
use parking_lot::Mutex;
use smoltcp::iface::{Config as IfaceConfig, Interface, PollResult, SocketHandle, SocketSet};
use smoltcp::phy::{Device as PhyDevice, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp;
use smoltcp::time::{Duration as SmolDuration, Instant as SmolInstant};
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, IpEndpoint, IpListenEndpoint};
use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, Notify};
use tokio::task::JoinSet;
use wireguard_netstack::WireGuardConfig;

/// IPv6 requires every link to carry packets of at least 1280 bytes
/// (RFC 8200, section 5). A tunnel with a smaller MTU gets no IPv6 address.
pub const IPV6_MIN_MTU: u16 = 1280;

/// Size of each TCP socket's receive and transmit buffer.
const TCP_BUFFER_SIZE: usize = 64 * 1024;

/// Default time a TCP handshake may take.
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(30);

/// Keep-alive interval for tunnel TCP connections, so a dead path is noticed
/// even when the browser keeps an idle connection open.
const KEEP_ALIVE: Duration = Duration::from_secs(30);

/// A connection whose data or keep-alives go unacknowledged this long is
/// closed by the stack.
const ACK_TIMEOUT: Duration = Duration::from_secs(120);

/// A dropped connection gets this long to finish its FIN exchange before its
/// socket is removed regardless.
const LINGER: Duration = Duration::from_secs(30);

/// Fallback wake-up for waiters in case a notification is missed.
const WAIT_SLICE: Duration = Duration::from_millis(20);

/// Packets the stack may queue for the tunnel while its channel is full.
/// Once this many wait, the device reports "no transmit buffer" to smoltcp,
/// which keeps the data in the sockets' own buffers and retries on a later
/// poll: the same back-pressure a real network interface applies.
pub(crate) const TX_QUEUE_SOFT_LIMIT: usize = 256;
/// Hard bound on that queue. Replies that smoltcp produces while receiving
/// (ACKs, RSTs) can still be queued above the soft limit; beyond this they
/// are dropped and counted, as a full interface queue would drop them.
pub(crate) const TX_QUEUE_HARD_LIMIT: usize = 512;

/// Errors from the tunnel TCP stack.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum NetError {
    #[error("this tunnel has no IPv6 address")]
    Ipv6Unavailable,
    #[error("connection refused")]
    Refused,
    #[error("connection timed out")]
    Timeout,
    #[error("connection closed")]
    Closed,
    /// The peer reset the connection (or the stack gave up on it) before it
    /// was closed normally: what arrived so far may be incomplete.
    #[error("connection reset")]
    Reset,
    #[error("{0}")]
    Other(String),
}

/// Addresses of the local end of the tunnel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TunnelAddrs {
    pub ipv4: Ipv4Addr,
    pub ipv6: Option<Ipv6Addr>,
}

impl TunnelAddrs {
    /// The tunnel's addresses for a link of `mtu` bytes. IPv6 is dropped when
    /// the MTU is below the IPv6 minimum.
    pub fn new(ipv4: Ipv4Addr, ipv6: Option<Ipv6Addr>, mtu: u16) -> Self {
        let ipv6 = match ipv6 {
            Some(address) if mtu < IPV6_MIN_MTU => {
                log::warn!(
                    "tunnel MTU {mtu} is below {IPV6_MIN_MTU}; IPv6 ({address}) disabled in the tunnel"
                );
                None
            }
            other => other,
        };
        Self { ipv4, ipv6 }
    }

    /// The destinations routed into the tunnel, in WireGuard `AllowedIPs`
    /// notation.
    pub fn allowed_ips(&self) -> Vec<&'static str> {
        let mut allowed = vec!["0.0.0.0/0"];
        if self.ipv6.is_some() {
            allowed.push("::/0");
        }
        allowed
    }
}

/// A virtual network device that hands packets to and from a queue.
pub(crate) struct VirtualDevice {
    rx_queue: VecDeque<BytesMut>,
    tx_queue: VecDeque<BytesMut>,
    mtu: usize,
    /// Packets dropped because the transmit queue was at its hard limit.
    tx_dropped: u64,
}

impl VirtualDevice {
    pub(crate) fn new(mtu: usize) -> Self {
        Self {
            rx_queue: VecDeque::new(),
            tx_queue: VecDeque::new(),
            mtu,
            tx_dropped: 0,
        }
    }

    pub(crate) fn push_rx(&mut self, packet: BytesMut) {
        self.rx_queue.push_back(packet);
    }

    /// Hand queued packets to `tx` until it is full; the rest stay queued
    /// for the next poll. Returns how many were handed over, or `None` once
    /// the channel is closed.
    pub(crate) fn flush_tx(&mut self, tx: &mpsc::Sender<BytesMut>) -> Option<usize> {
        let mut sent = 0;
        while let Some(packet) = self.tx_queue.pop_front() {
            match tx.try_send(packet) {
                Ok(()) => sent += 1,
                Err(mpsc::error::TrySendError::Full(packet)) => {
                    self.tx_queue.push_front(packet);
                    break;
                }
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    self.tx_queue.clear();
                    return None;
                }
            }
        }
        Some(sent)
    }

    pub(crate) fn tx_queued(&self) -> usize {
        self.tx_queue.len()
    }

    pub(crate) fn tx_dropped(&self) -> u64 {
        self.tx_dropped
    }
}

pub(crate) struct VirtualRxToken {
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

pub(crate) struct VirtualTxToken<'a> {
    tx_queue: &'a mut VecDeque<BytesMut>,
    tx_dropped: &'a mut u64,
}

impl TxToken for VirtualTxToken<'_> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buffer = BytesMut::zeroed(len);
        let result = f(&mut buffer);
        if self.tx_queue.len() < TX_QUEUE_HARD_LIMIT {
            self.tx_queue.push_back(buffer);
        } else {
            *self.tx_dropped += 1;
        }
        result
    }

    fn set_meta(&mut self, _meta: smoltcp::phy::PacketMeta) {}
}

impl PhyDevice for VirtualDevice {
    type RxToken<'a> = VirtualRxToken;
    type TxToken<'a> = VirtualTxToken<'a>;

    fn receive(
        &mut self,
        _timestamp: SmolInstant,
    ) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let buffer = self.rx_queue.pop_front()?;
        Some((
            VirtualRxToken { buffer },
            VirtualTxToken {
                tx_queue: &mut self.tx_queue,
                tx_dropped: &mut self.tx_dropped,
            },
        ))
    }

    fn transmit(&mut self, _timestamp: SmolInstant) -> Option<Self::TxToken<'_>> {
        // A full queue is a busy interface: smoltcp keeps the data and
        // tries again on a later poll.
        if self.tx_queue.len() >= TX_QUEUE_SOFT_LIMIT {
            return None;
        }
        Some(VirtualTxToken {
            tx_queue: &mut self.tx_queue,
            tx_dropped: &mut self.tx_dropped,
        })
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        caps
    }
}

/// Build a smoltcp interface on `device` with the tunnel addresses and a
/// default route per configured family.
pub(crate) fn tunnel_interface(device: &mut VirtualDevice, addrs: &TunnelAddrs) -> Interface {
    let config = IfaceConfig::new(HardwareAddress::Ip);
    let mut interface = Interface::new(config, device, SmolInstant::now());
    interface.update_ip_addrs(|list| {
        list.push(IpCidr::new(IpAddress::Ipv4(addrs.ipv4), 32))
            .expect("room for the IPv4 address");
        if let Some(ipv6) = addrs.ipv6 {
            list.push(IpCidr::new(IpAddress::Ipv6(ipv6), 128))
                .expect("room for the IPv6 address");
        }
    });
    // With Medium::Ip the gateway is never contacted; the routes only tell
    // smoltcp that every destination of the family is reachable.
    interface
        .routes_mut()
        .add_default_ipv4_route(Ipv4Addr::UNSPECIFIED)
        .expect("room for the IPv4 route");
    if addrs.ipv6.is_some() {
        interface
            .routes_mut()
            .add_default_ipv6_route(Ipv6Addr::UNSPECIFIED)
            .expect("room for the IPv6 route");
    }
    interface
}

struct Inner {
    interface: Interface,
    device: VirtualDevice,
    sockets: SocketSet<'static>,
    /// Sockets whose owner is gone, with the time they were released.
    released: Vec<(SocketHandle, Instant)>,
    /// Data of connections in TIME-WAIT that their owner has not read yet.
    /// smoltcp ends TIME-WAIT after 10 seconds with a full reset of the
    /// socket, which drops the unread receive buffer and the record of the
    /// peer's FIN; a later read would then report a reset and the relay
    /// would turn a complete response into a RST. TIME-WAIT is reached only
    /// after the peer's FIN, so nothing more can arrive: the rest is moved
    /// here and the entry's presence stands for that FIN. At most one
    /// receive buffer per connection, removed with the socket.
    parked: HashMap<SocketHandle, VecDeque<u8>>,
}

impl Inner {
    /// Remove released sockets that have finished closing (or lingered too
    /// long), so the socket set does not grow with every connection.
    fn reap(&mut self) {
        let now = Instant::now();
        let sockets = &mut self.sockets;
        let parked = &mut self.parked;
        self.released.retain(|(handle, since)| {
            let state = sockets.get::<tcp::Socket>(*handle).state();
            let done = matches!(state, tcp::State::Closed | tcp::State::TimeWait)
                || now.duration_since(*since) > LINGER;
            if done {
                sockets.remove(*handle);
                parked.remove(handle);
            }
            !done
        });
    }

    /// Move what is left to read on TIME-WAIT connections into `parked`
    /// before smoltcp's TIME-WAIT timer can discard it.
    fn park_time_wait(&mut self) {
        for (handle, socket) in self.sockets.iter_mut() {
            let smoltcp::socket::Socket::Tcp(socket) = socket else {
                continue;
            };
            if socket.state() != tcp::State::TimeWait {
                continue;
            }
            let parked = self.parked.entry(handle).or_default();
            while let Ok(taken) = socket.recv(|data| {
                parked.extend(data.iter().copied());
                (data.len(), data.len())
            }) {
                if taken == 0 {
                    break;
                }
            }
        }
    }
}

/// A userspace TCP/IP stack whose only egress is a WireGuard tunnel.
pub struct NetStack {
    inner: Mutex<Inner>,
    tx: mpsc::Sender<BytesMut>,
    addrs: TunnelAddrs,
    activity: Notify,
    /// Tests: how far the stack's clock runs ahead of the real one, so
    /// smoltcp's timers can be driven without waiting for them.
    #[cfg(test)]
    clock_ahead_ms: std::sync::atomic::AtomicU64,
}

impl NetStack {
    /// Create a stack that sends its packets to `tx` (the WireGuard tunnel's
    /// outgoing channel) on a link of `mtu` bytes.
    pub fn new(tx: mpsc::Sender<BytesMut>, addrs: TunnelAddrs, mtu: u16) -> Arc<Self> {
        let addrs = TunnelAddrs::new(addrs.ipv4, addrs.ipv6, mtu);
        let mut device = VirtualDevice::new(mtu as usize);
        let interface = tunnel_interface(&mut device, &addrs);
        Arc::new(Self {
            inner: Mutex::new(Inner {
                interface,
                device,
                sockets: SocketSet::new(vec![]),
                released: Vec::new(),
                parked: HashMap::new(),
            }),
            tx,
            addrs,
            activity: Notify::new(),
            #[cfg(test)]
            clock_ahead_ms: std::sync::atomic::AtomicU64::new(0),
        })
    }

    /// The stack's notion of the current time.
    #[cfg(not(test))]
    fn now(&self) -> SmolInstant {
        SmolInstant::now()
    }

    /// Tests: the real time plus however far a test moved the clock on.
    #[cfg(test)]
    fn now(&self) -> SmolInstant {
        let ahead = self
            .clock_ahead_ms
            .load(std::sync::atomic::Ordering::Relaxed);
        SmolInstant::now() + SmolDuration::from_millis(ahead)
    }

    /// Tests: move the stack's clock forward by `by`.
    #[cfg(test)]
    fn advance_clock(&self, by: Duration) {
        self.clock_ahead_ms
            .fetch_add(by.as_millis() as u64, std::sync::atomic::Ordering::Relaxed);
    }

    pub fn has_ipv6(&self) -> bool {
        self.addrs.ipv6.is_some()
    }

    /// Run the interface once and hand emitted packets to the tunnel. When
    /// the tunnel's channel is full the packets wait in the device's
    /// bounded queue (see [`TX_QUEUE_SOFT_LIMIT`]); nothing is spawned per
    /// packet and nothing grows without bound.
    pub fn poll(&self) -> bool {
        let (result, sent) = {
            let mut inner = self.inner.lock();
            let Inner {
                interface,
                device,
                sockets,
                ..
            } = &mut *inner;
            // Packets left over from the last poll go first, in order.
            let before = device.flush_tx(&self.tx).unwrap_or(0);
            let result = interface.poll(self.now(), device, sockets);
            let after = device.flush_tx(&self.tx).unwrap_or(0);
            // Right after the poll that may have entered TIME-WAIT, so the
            // data is safe long before that state's timer runs out.
            inner.park_time_wait();
            // After the poll, so an aborted socket's RST has gone out.
            inner.reap();
            (result, before + after)
        };
        let active = result != PollResult::None || sent > 0;
        if active {
            self.activity.notify_waiters();
        }
        active
    }

    /// Packets waiting for room in the tunnel's channel, and packets dropped
    /// because even the hard limit was reached.
    #[allow(dead_code)]
    pub fn tx_backlog(&self) -> (usize, u64) {
        let inner = self.inner.lock();
        (inner.device.tx_queued(), inner.device.tx_dropped())
    }

    /// Feed a decrypted packet from the tunnel into the stack.
    pub fn push_rx(&self, packet: BytesMut) {
        self.inner.lock().device.push_rx(packet);
    }

    /// Wait until the stack made progress (or a short slice elapsed).
    #[cfg(test)]
    async fn wait(&self) {
        let _ = tokio::time::timeout(WAIT_SLICE, self.activity.notified()).await;
    }

    pub async fn run_poll_loop(self: Arc<Self>) {
        let mut interval = tokio::time::interval(Duration::from_millis(1));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            interval.tick().await;
            self.poll();
        }
    }

    pub async fn run_rx_loop(self: Arc<Self>, mut rx: mpsc::Receiver<BytesMut>) {
        while let Some(packet) = rx.recv().await {
            self.push_rx(packet);
            // Drain whatever else already arrived before polling once.
            while let Ok(packet) = rx.try_recv() {
                self.push_rx(packet);
            }
            self.poll();
        }
    }

    fn new_socket(&self) -> tcp::Socket<'static> {
        let mut socket = tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0u8; TCP_BUFFER_SIZE]),
            tcp::SocketBuffer::new(vec![0u8; TCP_BUFFER_SIZE]),
        );
        socket.set_keep_alive(Some(SmolDuration::from_millis(
            KEEP_ALIVE.as_millis() as u64
        )));
        socket.set_timeout(Some(SmolDuration::from_millis(
            ACK_TIMEOUT.as_millis() as u64
        )));
        socket
    }

    /// Start a TCP connection to `remote` and return the socket handle and
    /// local address.
    fn start_connect(&self, remote: SocketAddr) -> Result<(SocketHandle, SocketAddr), NetError> {
        let local_ip = match remote.ip() {
            IpAddr::V4(_) => IpAddr::V4(self.addrs.ipv4),
            IpAddr::V6(_) => IpAddr::V6(self.addrs.ipv6.ok_or(NetError::Ipv6Unavailable)?),
        };
        if remote.ip().is_unspecified() || remote.ip().is_multicast() || remote.port() == 0 {
            return Err(NetError::Other(format!("cannot connect to {remote}")));
        }
        let local = SocketAddr::new(local_ip, 49152 + rand::random::<u16>() % 16384);
        let mut inner = self.inner.lock();
        let handle = inner.sockets.add(self.new_socket());
        let Inner {
            interface, sockets, ..
        } = &mut *inner;
        let result = sockets.get_mut::<tcp::Socket>(handle).connect(
            interface.context(),
            IpEndpoint::from(remote),
            IpListenEndpoint::from(local),
        );
        if let Err(error) = result {
            sockets.remove(handle);
            return Err(NetError::Other(format!("TCP connect failed: {error}")));
        }
        Ok((handle, local))
    }

    fn state(&self, handle: SocketHandle) -> tcp::State {
        self.inner.lock().sockets.get::<tcp::Socket>(handle).state()
    }

    /// Hand a socket back: close it gracefully when it was established,
    /// abort it otherwise, and let `reap` remove it once it is done.
    fn release(&self, handle: SocketHandle, graceful: bool) {
        {
            let mut inner = self.inner.lock();
            let socket = inner.sockets.get_mut::<tcp::Socket>(handle);
            if graceful {
                socket.close();
            } else {
                socket.abort();
            }
            inner.released.push((handle, Instant::now()));
        }
        self.poll();
    }

    #[cfg(test)]
    fn socket_count(&self) -> usize {
        self.inner.lock().sockets.iter().count()
    }
}

/// A TCP connection through the tunnel. Dropping it closes the connection;
/// dropping it while it is still connecting aborts the attempt.
pub struct TcpConnection {
    netstack: Arc<NetStack>,
    handle: SocketHandle,
    local: SocketAddr,
    remote: SocketAddr,
    established: bool,
}

impl TcpConnection {
    /// Connect with the default timeout.
    pub async fn connect(netstack: Arc<NetStack>, remote: SocketAddr) -> Result<Self, NetError> {
        Self::connect_timeout(netstack, remote, DEFAULT_CONNECT_TIMEOUT).await
    }

    /// Connect to `remote`, giving up after `timeout`. Cancelling the
    /// returned future aborts the attempt and frees its socket.
    pub async fn connect_timeout(
        netstack: Arc<NetStack>,
        remote: SocketAddr,
        timeout: Duration,
    ) -> Result<Self, NetError> {
        let (handle, local) = netstack.start_connect(remote)?;
        let mut connection = Self {
            netstack,
            handle,
            local,
            remote,
            established: false,
        };
        let netstack = connection.netstack.clone();
        let deadline = Instant::now() + timeout;
        loop {
            let notified = netstack.activity.notified();
            netstack.poll();
            match netstack.state(handle) {
                tcp::State::Established => {
                    log::trace!("tunnel TCP {local} -> {remote} established");
                    connection.established = true;
                    return Ok(connection);
                }
                tcp::State::Closed | tcp::State::TimeWait => return Err(NetError::Refused),
                _ => {}
            }
            if Instant::now() >= deadline {
                return Err(NetError::Timeout);
            }
            let _ = tokio::time::timeout(WAIT_SLICE, notified).await;
        }
    }

    /// Wait for an incoming connection on `port` (either address family).
    #[cfg(test)]
    pub(crate) async fn accept(
        netstack: Arc<NetStack>,
        port: u16,
        timeout: Duration,
    ) -> Result<Self, NetError> {
        let handle = {
            let mut inner = netstack.inner.lock();
            let mut socket = netstack.new_socket();
            socket
                .listen(port)
                .map_err(|error| NetError::Other(error.to_string()))?;
            inner.sockets.add(socket)
        };
        let deadline = Instant::now() + timeout;
        loop {
            netstack.poll();
            let endpoints = {
                let mut inner = netstack.inner.lock();
                let socket = inner.sockets.get_mut::<tcp::Socket>(handle);
                match socket.state() {
                    // The client may have sent its data and its FIN before
                    // this task looked (CLOSE-WAIT): still a connection to
                    // hand out, with everything it sent waiting to be read.
                    tcp::State::Established | tcp::State::CloseWait => {
                        Some((socket.local_endpoint(), socket.remote_endpoint()))
                    }
                    // Reset before it was taken: listen again.
                    tcp::State::Closed => {
                        socket
                            .listen(port)
                            .map_err(|error| NetError::Other(error.to_string()))?;
                        None
                    }
                    _ => None,
                }
            };
            if let Some((Some(local), Some(remote))) = endpoints {
                return Ok(Self {
                    netstack,
                    handle,
                    local: SocketAddr::new(local.addr.into(), local.port),
                    remote: SocketAddr::new(remote.addr.into(), remote.port),
                    established: true,
                });
            }
            if Instant::now() >= deadline {
                netstack.release(handle, false);
                return Err(NetError::Timeout);
            }
            netstack.wait().await;
        }
    }

    #[cfg(test)]
    pub(crate) fn local_addr(&self) -> SocketAddr {
        self.local
    }

    #[cfg(test)]
    pub(crate) fn peer_addr(&self) -> SocketAddr {
        self.remote
    }

    /// Read into `buffer`. Returns 0 once the peer has closed its side with
    /// a FIN (after everything it sent has been read), and
    /// [`NetError::Reset`] when the connection ended any other way (a RST
    /// from the peer, or the stack giving up on a dead path), so a
    /// truncated stream is never mistaken for a complete one. Waits as long
    /// as the connection is open: idle connections are kept, dead paths are
    /// detected by keep-alives.
    pub async fn read(&self, buffer: &mut [u8]) -> Result<usize, NetError> {
        if buffer.is_empty() {
            return Ok(0);
        }
        loop {
            let notified = self.netstack.activity.notified();
            self.netstack.poll();
            {
                let mut inner = self.netstack.inner.lock();
                if let Some(parked) = inner.parked.get_mut(&self.handle) {
                    // TIME-WAIT: the rest of the data, then the peer's FIN.
                    let read = parked.len().min(buffer.len());
                    for (slot, byte) in buffer.iter_mut().zip(parked.drain(..read)) {
                        *slot = byte;
                    }
                    if parked.is_empty() {
                        parked.shrink_to_fit();
                    }
                    return Ok(read);
                }
                let socket = inner.sockets.get_mut::<tcp::Socket>(self.handle);
                match socket.recv_slice(buffer) {
                    Ok(0) => {}
                    Ok(read) => {
                        drop(inner);
                        // Let the stack advertise the freed window.
                        self.netstack.poll();
                        return Ok(read);
                    }
                    // A FIN arrived and the buffer is drained.
                    Err(tcp::RecvError::Finished) => return Ok(0),
                    // Closed without a FIN: reset or timed out.
                    Err(tcp::RecvError::InvalidState) => return Err(NetError::Reset),
                }
            }
            let _ = tokio::time::timeout(WAIT_SLICE, notified).await;
        }
    }

    /// Close the sending half (send a FIN once the queued data is out) and
    /// keep receiving: a TCP half-close.
    pub fn shutdown_write(&self) {
        {
            let mut inner = self.netstack.inner.lock();
            inner.sockets.get_mut::<tcp::Socket>(self.handle).close();
        }
        self.netstack.poll();
    }

    /// Abort the connection now with a RST, for example because the other
    /// side of a relay was reset.
    pub fn abort(&self) {
        {
            let mut inner = self.netstack.inner.lock();
            inner.sockets.get_mut::<tcp::Socket>(self.handle).abort();
        }
        self.netstack.poll();
    }

    /// Write all of `data`.
    pub async fn write_all(&self, data: &[u8]) -> Result<(), NetError> {
        let mut written = 0;
        while written < data.len() {
            let notified = self.netstack.activity.notified();
            {
                let mut inner = self.netstack.inner.lock();
                let socket = inner.sockets.get_mut::<tcp::Socket>(self.handle);
                if !socket.may_send() {
                    return Err(if socket.state() == tcp::State::Closed {
                        NetError::Reset
                    } else {
                        NetError::Closed
                    });
                }
                if socket.can_send() {
                    written += socket
                        .send_slice(&data[written..])
                        .map_err(|error| NetError::Other(error.to_string()))?;
                }
            }
            self.netstack.poll();
            if written < data.len() {
                let _ = tokio::time::timeout(WAIT_SLICE, notified).await;
            }
        }
        Ok(())
    }
}

impl Drop for TcpConnection {
    fn drop(&mut self) {
        log::trace!("tunnel TCP {} -> {} released", self.local, self.remote);
        self.netstack.release(self.handle, self.established);
    }
}

/// Whether the tasks that carry a tunnel are all still running.
///
/// Every task of a tunnel (the WireGuard receive, send and timer loops, the
/// stack's poll and receive loops) is spawned through [`spawn_watched`]: when
/// one of them ends for any reason (an error, a panic, a closed channel)
/// while the tunnel is supposed to run, the tunnel is marked dead. The
/// SOCKS5 server then refuses new connections at once and the host reports
/// the tunnel as failed and releases it.
#[derive(Debug, Default)]
pub struct TunnelHealth {
    dead: std::sync::atomic::AtomicBool,
    stopping: std::sync::atomic::AtomicBool,
    reason: Mutex<Option<String>>,
}

impl TunnelHealth {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub fn is_dead(&self) -> bool {
        self.dead.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Why the tunnel died (the first task that stopped).
    pub fn reason(&self) -> Option<String> {
        self.reason.lock().clone()
    }

    pub fn mark_dead(&self, reason: impl Into<String>) {
        if self.stopping.load(std::sync::atomic::Ordering::SeqCst) {
            return;
        }
        let mut slot = self.reason.lock();
        if slot.is_none() {
            let reason = reason.into();
            log::error!("tunnel failed: {reason}");
            *slot = Some(reason);
        }
        self.dead.store(true, std::sync::atomic::Ordering::SeqCst);
    }

    /// The tunnel is being shut down on purpose: tasks that end from now
    /// on do not count as a failure.
    pub fn stop(&self) {
        self.stopping
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }
}

/// Marks the tunnel dead when dropped, i.e. when the task that owns it
/// ends, however it ends.
struct DeathWatch {
    health: Arc<TunnelHealth>,
    name: &'static str,
}

impl Drop for DeathWatch {
    fn drop(&mut self) {
        let reason = if std::thread::panicking() {
            format!("the {} panicked", self.name)
        } else {
            format!("the {} stopped", self.name)
        };
        self.health.mark_dead(reason);
    }
}

/// Spawn a task of a tunnel that must run as long as the tunnel does.
pub(crate) fn spawn_watched<F>(
    tasks: &mut JoinSet<()>,
    health: &Arc<TunnelHealth>,
    name: &'static str,
    future: F,
) where
    F: std::future::Future<Output = ()> + Send + 'static,
{
    let watch = DeathWatch {
        health: health.clone(),
        name,
    };
    tasks.spawn(async move {
        let _watch = watch;
        future.await;
    });
}

/// A connected WireGuard tunnel with a dual-stack TCP/IP stack: the
/// counterpart of `wireguard_netstack::ManagedTunnel`, which is IPv4-only.
pub struct Tunnel {
    netstack: Arc<NetStack>,
    health: Arc<TunnelHealth>,
    tasks: JoinSet<()>,
}

impl Tunnel {
    /// Bring up the tunnel described by `config` and wait for the handshake.
    /// `ipv6` is the device's IPv6 tunnel address, if it has one. `timers`
    /// replaces the standard WireGuard timers (LWO v2's randomised ones).
    /// `pin`, when the endpoint is one of the helper's loopback relays, is
    /// that relay's pin: it is set to this tunnel's socket before anything
    /// is sent.
    pub async fn connect(
        config: WireGuardConfig,
        ipv6: Option<Ipv6Addr>,
        handshake_timeout: Duration,
        timers: Option<TimerParams>,
        pin: Option<&crate::transport::PeerPin>,
    ) -> anyhow::Result<Self> {
        use anyhow::Context;
        let mtu = config.mtu.unwrap_or(wireguard_netstack::DEFAULT_MTU as u16);
        let addrs = TunnelAddrs::new(config.tunnel_ip, ipv6, mtu);
        let wg = WgTunnel::new(config, timers)
            .await
            .context("failed to create WireGuard tunnel")?;
        if let Some(pin) = pin {
            pin.set(wg.local_addr()?);
        }
        let incoming = wg
            .take_incoming_receiver()
            .ok_or_else(|| anyhow::anyhow!("WireGuard receiver already taken"))?;
        let netstack = NetStack::new(wg.outgoing_sender(), addrs, mtu);
        log::info!(
            "tunnel stack: {} (allowed IPs {})",
            match addrs.ipv6 {
                Some(ipv6) => format!("dual-stack, IPv6 {ipv6}"),
                None => "IPv4 only".to_string(),
            },
            addrs.allowed_ips().join(", ")
        );

        let health = TunnelHealth::new();
        let mut tasks = JoinSet::new();
        spawn_wireguard_loops(&mut tasks, &wg, &health);
        spawn_watched(
            &mut tasks,
            &health,
            "tunnel stack poll loop",
            netstack.clone().run_poll_loop(),
        );
        spawn_watched(
            &mut tasks,
            &health,
            "tunnel stack receive loop",
            netstack.clone().run_rx_loop(incoming),
        );
        let tunnel = Self {
            netstack,
            health,
            tasks,
        };

        // From here on, dropping `tunnel` on an error stops its tasks.
        wg.initiate_handshake()
            .await
            .context("failed to send the WireGuard handshake")?;
        wg.wait_for_handshake(handshake_timeout).await?;
        Ok(tunnel)
    }

    pub fn netstack(&self) -> Arc<NetStack> {
        self.netstack.clone()
    }

    pub fn health(&self) -> Arc<TunnelHealth> {
        self.health.clone()
    }

    pub async fn shutdown(mut self) {
        self.health.stop();
        self.tasks.abort_all();
        while self.tasks.join_next().await.is_some() {}
    }
}

impl Drop for Tunnel {
    fn drop(&mut self) {
        // The JoinSet aborts the tasks when it is dropped; that is not a
        // failure.
        self.health.stop();
    }
}

/// Spawn the receive, send and timer loops of a WireGuard tunnel, each
/// watched by `health`.
pub(crate) fn spawn_wireguard_loops(
    tasks: &mut JoinSet<()>,
    wg: &Arc<WgTunnel>,
    health: &Arc<TunnelHealth>,
) {
    let receive = wg.clone();
    spawn_watched(tasks, health, "WireGuard receive loop", async move {
        if let Err(error) = receive.run_receive_loop().await {
            log::error!("WireGuard receive loop stopped: {error:#}");
        }
    });
    let send = wg.clone();
    spawn_watched(tasks, health, "WireGuard send loop", async move {
        if let Err(error) = send.run_send_loop().await {
            log::error!("WireGuard send loop stopped: {error:#}");
        }
    });
    let timers = wg.clone();
    spawn_watched(tasks, health, "WireGuard timer loop", async move {
        if let Err(error) = timers.run_timer_loop().await {
            log::error!("WireGuard timer loop stopped: {error:#}");
        }
    });
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) const V4: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 2);
    pub(crate) const V6: Ipv6Addr = Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 2);

    fn stack(ipv6: Option<Ipv6Addr>, mtu: u16) -> (Arc<NetStack>, mpsc::Receiver<BytesMut>) {
        let (tx, rx) = mpsc::channel(64);
        (NetStack::new(tx, TunnelAddrs { ipv4: V4, ipv6 }, mtu), rx)
    }

    #[test]
    fn addresses_and_allowed_ips_follow_the_device() {
        let dual = TunnelAddrs::new(V4, Some(V6), 1380);
        assert_eq!(dual.ipv6, Some(V6));
        assert_eq!(dual.allowed_ips(), ["0.0.0.0/0", "::/0"]);

        let v4_only = TunnelAddrs::new(V4, None, 1380);
        assert_eq!(v4_only.allowed_ips(), ["0.0.0.0/0"]);
    }

    #[test]
    fn ipv6_needs_the_minimum_mtu() {
        assert_eq!(TunnelAddrs::new(V4, Some(V6), 1280).ipv6, Some(V6));
        assert_eq!(TunnelAddrs::new(V4, Some(V6), 1279).ipv6, None);
        let (netstack, _rx) = stack(Some(V6), 1240);
        assert!(!netstack.has_ipv6());
    }

    // Paused virtual time: any wait inside `connect` would advance the
    // clock, so "at once" is checked exactly, however slow the machine.
    #[tokio::test(start_paused = true)]
    async fn ipv6_destination_fails_at_once_without_an_ipv6_address() {
        let (netstack, mut rx) = stack(None, 1380);
        let started = tokio::time::Instant::now();
        let error = TcpConnection::connect(netstack.clone(), "[2001:db8::1]:443".parse().unwrap())
            .await
            .err()
            .unwrap();
        assert_eq!(error, NetError::Ipv6Unavailable);
        assert_eq!(started.elapsed(), Duration::ZERO, "no waiting at all");
        netstack.poll();
        assert!(rx.try_recv().is_err(), "nothing may be sent anywhere");
        assert_eq!(netstack.socket_count(), 0);
    }

    #[tokio::test]
    async fn connect_emits_syn_of_the_right_family_into_the_tunnel() {
        let (netstack, mut rx) = stack(Some(V6), 1380);
        let attempt = tokio::spawn(TcpConnection::connect_timeout(
            netstack.clone(),
            "[2001:db8::1]:443".parse().unwrap(),
            Duration::from_millis(100),
        ));
        let packet = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(packet[0] >> 4, 6, "IPv6 packet");
        assert_eq!(&packet[8..24], &V6.octets(), "source is the tunnel address");
        assert_eq!(
            &packet[24..40],
            &"2001:db8::1".parse::<Ipv6Addr>().unwrap().octets()
        );
        assert_eq!(packet[6], 6, "next header TCP");
        assert_eq!(attempt.await.unwrap().err(), Some(NetError::Timeout));

        let attempt = tokio::spawn(TcpConnection::connect_timeout(
            netstack.clone(),
            "192.0.2.1:80".parse().unwrap(),
            Duration::from_millis(100),
        ));
        let packet = loop {
            let packet = rx.recv().await.unwrap();
            if packet[0] >> 4 == 4 {
                break packet;
            }
        };
        assert_eq!(&packet[12..16], &V4.octets());
        assert_eq!(&packet[16..20], &[192, 0, 2, 1]);
        assert!(attempt.await.unwrap().is_err());
    }

    #[tokio::test]
    async fn cancelled_and_failed_attempts_free_their_sockets() {
        let (netstack, _rx) = stack(Some(V6), 1380);
        let attempt =
            TcpConnection::connect(netstack.clone(), "[2001:db8::1]:443".parse().unwrap());
        // Cancel the attempt by timing it out from the outside.
        assert!(tokio::time::timeout(Duration::from_millis(50), attempt)
            .await
            .is_err());
        assert!(TcpConnection::connect_timeout(
            netstack.clone(),
            "192.0.2.1:80".parse().unwrap(),
            Duration::from_millis(20),
        )
        .await
        .is_err());
        // Aborted sockets are closed at once and removed on the next poll.
        netstack.poll();
        assert_eq!(netstack.socket_count(), 0);
    }

    /// Feed every packet `from` emits into `to`.
    fn wire(mut from: mpsc::Receiver<BytesMut>, to: Arc<NetStack>) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            while let Some(packet) = from.recv().await {
                to.push_rx(packet);
                to.poll();
            }
        })
    }

    /// The test servers' `accept` hands out a connection whose client has
    /// already sent everything and its FIN (CLOSE-WAIT) before the
    /// accepting task got to look, instead of waiting for ESTABLISHED until
    /// its deadline and then aborting it with a RST. That slow-scheduler
    /// ordering made `client_half_close_still_gets_the_response` fail with
    /// a reset on a loaded CI machine.
    #[tokio::test]
    async fn accept_takes_a_connection_the_client_already_half_closed() {
        const SERVER: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);
        let (client_tx, client_rx) = mpsc::channel(64);
        let client = NetStack::new(
            client_tx,
            TunnelAddrs {
                ipv4: V4,
                ipv6: None,
            },
            1380,
        );
        let (server_tx, server_rx) = mpsc::channel(64);
        let server = NetStack::new(
            server_tx,
            TunnelAddrs {
                ipv4: SERVER,
                ipv6: None,
            },
            1380,
        );
        let _to_server = wire(client_rx, server.clone());
        let _to_client = wire(server_rx, client.clone());

        // Poll the accept once (that puts the listener in place), then let
        // it sit while the client connects, uploads and half-closes.
        let accept = TcpConnection::accept(server.clone(), 9, Duration::from_secs(10));
        tokio::pin!(accept);
        assert!(tokio::time::timeout(Duration::ZERO, &mut accept)
            .await
            .is_err());
        let connection = TcpConnection::connect(client.clone(), SocketAddr::from((SERVER, 9)))
            .await
            .unwrap();
        connection.write_all(b"request").await.unwrap();
        connection.shutdown_write();
        let half_closed = || {
            server
                .inner
                .lock()
                .sockets
                .iter()
                .any(|(_, socket)| match socket {
                    smoltcp::socket::Socket::Tcp(tcp) => tcp.state() == tcp::State::CloseWait,
                    #[allow(unreachable_patterns)]
                    _ => false,
                })
        };
        for _ in 0..500 {
            if half_closed() {
                break;
            }
            server.wait().await;
        }
        assert!(
            half_closed(),
            "the server side reached CLOSE-WAIT unaccepted"
        );

        let accepted = tokio::time::timeout(Duration::from_secs(5), accept)
            .await
            .expect("accepted at once, not after the deadline")
            .unwrap();
        let mut buffer = [0u8; 64];
        let read = accepted.read(&mut buffer).await.unwrap();
        assert_eq!(&buffer[..read], b"request");
        assert_eq!(accepted.read(&mut buffer).await, Ok(0), "then the FIN");
        accepted.write_all(b"answer").await.unwrap();
        accepted.shutdown_write();
        let read = tokio::time::timeout(Duration::from_secs(5), connection.read(&mut buffer))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buffer[..read], b"answer");
        assert_eq!(connection.read(&mut buffer).await, Ok(0), "a clean end");
    }

    /// After the tunnel connection's own FIN (the browser half-closed),
    /// the server's last data and FIN put it in TIME-WAIT. smoltcp resets
    /// the socket when TIME-WAIT ends (10 seconds), discarding whatever was
    /// not read yet; a browser that reads slowly must still get all of it
    /// and a clean end, not a reset.
    #[tokio::test]
    async fn unread_data_survives_the_end_of_time_wait() {
        const SERVER: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);
        let (client_tx, client_rx) = mpsc::channel(64);
        let client = NetStack::new(
            client_tx,
            TunnelAddrs {
                ipv4: V4,
                ipv6: None,
            },
            1380,
        );
        let (server_tx, server_rx) = mpsc::channel(64);
        let server = NetStack::new(
            server_tx,
            TunnelAddrs {
                ipv4: SERVER,
                ipv6: None,
            },
            1380,
        );
        let _to_server = wire(client_rx, server.clone());
        let _to_client = wire(server_rx, client.clone());
        let accept = TcpConnection::accept(server.clone(), 9, Duration::from_secs(10));
        tokio::pin!(accept);
        // The first poll puts the listener in place.
        assert!(tokio::time::timeout(Duration::ZERO, &mut accept)
            .await
            .is_err());
        let connection = TcpConnection::connect(client.clone(), SocketAddr::from((SERVER, 9)))
            .await
            .unwrap();
        connection.shutdown_write();
        let accepted = accept.await.unwrap();
        let mut buffer = vec![0u8; 4096];
        assert_eq!(accepted.read(&mut buffer).await, Ok(0));
        let response: Vec<u8> = (0..30_000u32).map(|i| i as u8).collect();
        accepted.write_all(&response).await.unwrap();
        accepted.shutdown_write();

        // Nothing is read until the client's side is in TIME-WAIT...
        for _ in 0..500 {
            if client.state(connection.handle) == tcp::State::TimeWait {
                break;
            }
            server.poll();
            client.wait().await;
        }
        assert_eq!(client.state(connection.handle), tcp::State::TimeWait);
        // ... and until TIME-WAIT is over.
        client.advance_clock(Duration::from_secs(11));
        for _ in 0..10 {
            client.poll();
        }
        assert_eq!(client.state(connection.handle), tcp::State::Closed);

        let mut received = Vec::new();
        loop {
            match connection.read(&mut buffer).await {
                Ok(0) => break,
                Ok(read) => received.extend_from_slice(&buffer[..read]),
                Err(error) => panic!("{error} after {} bytes", received.len()),
            }
        }
        assert_eq!(received, response);
        assert_eq!(connection.read(&mut buffer).await, Ok(0), "still the end");
        drop(connection);
        client.poll();
        assert!(
            client.inner.lock().parked.is_empty(),
            "freed with the socket"
        );
    }

    #[test]
    fn rejects_unusable_destinations() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let (netstack, _rx) = stack(Some(V6), 1380);
        for target in ["[::]:80", "0.0.0.0:80", "[ff02::1]:80", "192.0.2.1:0"] {
            let result = runtime.block_on(TcpConnection::connect(
                netstack.clone(),
                target.parse().unwrap(),
            ));
            assert!(
                matches!(result, Err(NetError::Other(_))),
                "{target} accepted"
            );
        }
    }

    /// With nobody draining the tunnel channel, a burst of outgoing packets
    /// waits in the device's bounded queue: no task per packet, no growth
    /// beyond the limits, and everything flows once the channel has room.
    #[tokio::test]
    async fn full_tunnel_channel_applies_back_pressure() {
        let (tx, mut rx) = mpsc::channel(4);
        let netstack = NetStack::new(
            tx,
            TunnelAddrs {
                ipv4: V4,
                ipv6: None,
            },
            1380,
        );
        let tasks_before = tokio::runtime::Handle::current()
            .metrics()
            .num_alive_tasks();
        // Many SYNs at once (each connection attempt emits one).
        let attempts: Vec<_> = (0..(TX_QUEUE_HARD_LIMIT + 100))
            .map(|index| {
                netstack
                    .start_connect(SocketAddr::from((
                        Ipv4Addr::new(192, 0, 2, 1),
                        1000 + index as u16,
                    )))
                    .unwrap()
                    .0
            })
            .collect();
        for _ in 0..5 {
            netstack.poll();
        }
        let (queued, dropped) = netstack.tx_backlog();
        assert!(queued <= TX_QUEUE_HARD_LIMIT, "{queued}");
        assert!(
            queued >= TX_QUEUE_SOFT_LIMIT - 4,
            "packets wait instead: {queued}"
        );
        assert_eq!(
            dropped, 0,
            "SYNs are held back by the soft limit, not dropped"
        );
        assert_eq!(
            tokio::runtime::Handle::current()
                .metrics()
                .num_alive_tasks(),
            tasks_before,
            "no task spawned per packet"
        );
        // Draining the channel lets the queue (and then the held-back
        // sockets) flow in order.
        let mut delivered = 0;
        for _ in 0..1000 {
            while rx.try_recv().is_ok() {
                delivered += 1;
            }
            netstack.poll();
            if delivered >= attempts.len() {
                break;
            }
        }
        assert!(delivered >= attempts.len(), "only {delivered} packets left");
        for handle in attempts {
            netstack.release(handle, false);
        }
    }

    #[test]
    fn device_drops_and_counts_beyond_the_hard_limit() {
        let mut device = VirtualDevice::new(1380);
        let now = SmolInstant::now();
        for _ in 0..TX_QUEUE_SOFT_LIMIT {
            let token = device.transmit(now).expect("room below the soft limit");
            token.consume(40, |_| ());
        }
        assert!(device.transmit(now).is_none(), "busy at the soft limit");
        // Replies produced while receiving still fit up to the hard limit.
        for _ in 0..(TX_QUEUE_HARD_LIMIT - TX_QUEUE_SOFT_LIMIT + 10) {
            device.push_rx(BytesMut::zeroed(20));
            let (_, token) = device.receive(now).unwrap();
            token.consume(40, |_| ());
        }
        assert_eq!(device.tx_queued(), TX_QUEUE_HARD_LIMIT);
        assert_eq!(device.tx_dropped(), 10);
        let (tx, _rx) = mpsc::channel(1);
        assert_eq!(device.flush_tx(&tx), Some(1));
        assert_eq!(device.tx_queued(), TX_QUEUE_HARD_LIMIT - 1);
        drop(_rx);
        assert_eq!(device.flush_tx(&tx), None, "closed channel");
        assert_eq!(device.tx_queued(), 0);
    }

    /// Any task of a tunnel that ends (returns or panics) marks the tunnel
    /// dead; tasks that end because the tunnel is shut down do not.
    #[tokio::test]
    async fn watched_tasks_mark_the_tunnel_dead() {
        let health = TunnelHealth::new();
        let mut tasks = JoinSet::new();
        spawn_watched(&mut tasks, &health, "idle loop", std::future::pending());
        tokio::task::yield_now().await;
        assert!(!health.is_dead());
        spawn_watched(&mut tasks, &health, "receive loop", async {});
        while !health.is_dead() {
            tokio::task::yield_now().await;
        }
        assert_eq!(health.reason().as_deref(), Some("the receive loop stopped"));

        let health = TunnelHealth::new();
        let mut tasks = JoinSet::new();
        spawn_watched(&mut tasks, &health, "timer loop", async {
            panic!("boom");
        });
        let _ = tasks.join_next().await;
        assert_eq!(health.reason().as_deref(), Some("the timer loop panicked"));

        let health = TunnelHealth::new();
        let mut tasks = JoinSet::new();
        spawn_watched(&mut tasks, &health, "send loop", std::future::pending());
        health.stop();
        tasks.abort_all();
        while tasks.join_next().await.is_some() {}
        assert!(!health.is_dead(), "a shutdown is not a failure");
    }
}
