//! Outer transport: how the WireGuard datagrams reach the first relay.
//!
//! `wireguard-netstack`'s `WireGuardTunnel` always sends from a UDP socket
//! bound to `0.0.0.0`, so it can only talk to an IPv4 endpoint. Every other
//! way of reaching a relay (IPv6, Shadowsocks, UDP-over-TCP, QUIC, LWO and
//! the `auto` race) is a [`DatagramTransport`] behind a loopback relay
//! ([`start_relay`]): WireGuard sends to `127.0.0.1:<port>` and the transport
//! carries each datagram to the real destination and back.
//!
//! The family used for the outer connection follows the "IP version"
//! setting ([`IpVersion`]); see [`choose_family`].

use anyhow::{anyhow, Context, Result};
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use tokio::net::UdpSocket;
use tokio::task::JoinHandle;

/// The "IP version" setting for the connection to the first relay.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpVersion {
    /// IPv4, unless this computer has no IPv4 route but an IPv6 one.
    Auto,
    V4,
    V6,
}

impl IpVersion {
    /// Parse the native-messaging value (`auto`, `ipv4`, `ipv6`,
    /// case-insensitive).
    pub fn parse(value: &str) -> Option<Self> {
        match value.to_ascii_lowercase().as_str() {
            "auto" => Some(Self::Auto),
            "ipv4" => Some(Self::V4),
            "ipv6" => Some(Self::V6),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::V4 => "ipv4",
            Self::V6 => "ipv6",
        }
    }

    /// Whether an endpoint with these addresses can be used at all.
    pub fn accepts(self, has_ipv4: bool, has_ipv6: bool) -> bool {
        match self {
            Self::Auto => has_ipv4 || has_ipv6,
            Self::V4 => has_ipv4,
            Self::V6 => has_ipv6,
        }
    }
}

/// An IP address family.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpFamily {
    V4,
    V6,
}

impl IpFamily {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::V4 => "ipv4",
            Self::V6 => "ipv6",
        }
    }
}

/// Why no outer address could be chosen.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum FamilyError {
    #[error("the relay has no {} address", .0.as_str())]
    NoAddress(IpFamily),
    #[error("this computer has no {} route to the relay", .0.as_str())]
    NoRoute(IpFamily),
}

/// Pick the address family for reaching an endpoint that has the addresses
/// `ipv4` / `ipv6`. `has_route` tells whether the local routing table can
/// reach an address (see [`route_exists`]).
///
/// - `ipv4` / `ipv6`: that family, if the endpoint has it and it is routable.
/// - `auto`: IPv4 when routable (the long-standing behaviour); IPv6 only when
///   IPv4 is not routable or missing and IPv6 is. With neither routable it
///   stays on IPv4 so the error is the familiar handshake failure.
pub fn choose_family(
    setting: IpVersion,
    ipv4: Option<Ipv4Addr>,
    ipv6: Option<Ipv6Addr>,
    has_route: impl Fn(IpAddr) -> bool,
) -> Result<IpFamily, FamilyError> {
    let explicit = |family: IpFamily, address: Option<IpAddr>| {
        let address = address.ok_or(FamilyError::NoAddress(family))?;
        if has_route(address) {
            Ok(family)
        } else {
            Err(FamilyError::NoRoute(family))
        }
    };
    match setting {
        IpVersion::V4 => explicit(IpFamily::V4, ipv4.map(IpAddr::V4)),
        IpVersion::V6 => explicit(IpFamily::V6, ipv6.map(IpAddr::V6)),
        IpVersion::Auto => {
            if let Some(v4) = ipv4 {
                if has_route(IpAddr::V4(v4)) {
                    return Ok(IpFamily::V4);
                }
            }
            if let Some(v6) = ipv6 {
                if has_route(IpAddr::V6(v6)) {
                    return Ok(IpFamily::V6);
                }
            }
            match (ipv4, ipv6) {
                (Some(_), _) => Ok(IpFamily::V4),
                (None, Some(_)) => Ok(IpFamily::V6),
                (None, None) => Err(FamilyError::NoAddress(IpFamily::V4)),
            }
        }
    }
}

/// Whether the local routing table has a route to `address`. This binds a
/// UDP socket and `connect`s it, which only looks up the route: no packet is
/// sent.
pub fn route_exists(address: IpAddr) -> bool {
    let bind: SocketAddr = match address {
        IpAddr::V4(_) => (Ipv4Addr::UNSPECIFIED, 0).into(),
        IpAddr::V6(_) => (Ipv6Addr::UNSPECIFIED, 0).into(),
    };
    std::net::UdpSocket::bind(bind)
        .and_then(|socket| socket.connect((address, 9)))
        .is_ok()
}

/// Whether a UDP socket error only reports an earlier ICMP "unreachable"
/// and leaves the socket usable. Windows reports it on any UDP socket
/// (`WSAECONNRESET` after a `send_to` to a closed port, for example the
/// local WireGuard socket that a PSK negotiation replaced); Linux and macOS
/// report `ECONNREFUSED` on connected sockets. Receive loops keep going
/// after such an error instead of tearing the tunnel down.
pub fn is_transient_udp_error(error: &std::io::Error) -> bool {
    matches!(
        error.kind(),
        std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::ConnectionRefused
    )
}

/// [`is_transient_udp_error`] for an error chain from a transport.
pub fn is_transient_transport_error(error: &anyhow::Error) -> bool {
    error
        .chain()
        .filter_map(|cause| cause.downcast_ref::<std::io::Error>())
        .any(is_transient_udp_error)
}

/// The unspecified address of `target`'s family, port 0: where a socket that
/// talks to `target` should bind.
pub fn any_addr_for(target: &SocketAddr) -> SocketAddr {
    match target {
        SocketAddr::V4(_) => (Ipv4Addr::UNSPECIFIED, 0).into(),
        SocketAddr::V6(_) => (Ipv6Addr::UNSPECIFIED, 0).into(),
    }
}

/// A datagram path to the first relay.
pub trait DatagramTransport: Send + Sync + 'static {
    /// Send one WireGuard datagram towards the relay. The transport may
    /// rewrite `packet` in place (LWO does), so callers must treat the
    /// buffer as clobbered afterwards.
    fn send(&self, packet: &mut [u8]) -> impl Future<Output = Result<()>> + Send;
    /// Receive one WireGuard datagram from the relay.
    fn recv(&self, buffer: &mut [u8]) -> impl Future<Output = Result<usize>> + Send;
}

/// Plain UDP to `target`, from a socket of `target`'s family. Used for IPv6
/// endpoints, which the WireGuard socket cannot reach itself.
pub struct DirectUdp {
    socket: UdpSocket,
    target: SocketAddr,
}

impl DirectUdp {
    pub async fn new(target: SocketAddr) -> Result<Self> {
        let socket = UdpSocket::bind(any_addr_for(&target))
            .await
            .with_context(|| format!("failed to bind a UDP socket for {target}"))?;
        // A connected socket only accepts datagrams from `target`.
        socket
            .connect(target)
            .await
            .with_context(|| format!("no route to {target}"))?;
        Ok(Self { socket, target })
    }
}

impl DatagramTransport for DirectUdp {
    async fn send(&self, packet: &mut [u8]) -> Result<()> {
        self.socket
            .send(packet)
            .await
            .map(|_| ())
            .with_context(|| format!("UDP send to {} failed", self.target))
    }

    async fn recv(&self, buffer: &mut [u8]) -> Result<usize> {
        self.socket
            .recv(buffer)
            .await
            .with_context(|| format!("UDP receive from {} failed", self.target))
    }
}

/// Handle to a running relay task that aborts the task when dropped.
///
/// A plain `JoinHandle` detaches its task on drop, so an early return or `?`
/// would leave the relay (and its sockets) running in the background.
#[must_use = "dropping a RelayTask stops the relay"]
pub struct RelayTask(JoinHandle<()>);

impl RelayTask {
    pub fn new(handle: JoinHandle<()>) -> Self {
        Self(handle)
    }

    /// Whether the task has ended (returned, failed or panicked).
    pub fn is_finished(&self) -> bool {
        self.0.is_finished()
    }
}

impl Drop for RelayTask {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// The one local socket a loopback relay serves: the helper's own WireGuard
/// socket. The relay forwards datagrams only from this address and sends
/// replies only to it, so another local process can neither inject
/// datagrams into the outer transport nor have the relay's replies sent to
/// itself. Until it is set, the relay forwards nothing.
///
/// The helper sets it, before the first handshake is sent, to the local
/// address of the WireGuard socket that is about to use the relay; a
/// quantum-resistant connection sets it again for the tunnel that replaces
/// the negotiation tunnel (with a new socket).
#[derive(Clone, Default, Debug)]
pub struct PeerPin(Arc<parking_lot::Mutex<Option<SocketAddr>>>);

impl PeerPin {
    pub fn set(&self, address: SocketAddr) {
        *self.0.lock() = Some(address);
    }

    pub fn get(&self) -> Option<SocketAddr> {
        *self.0.lock()
    }

    /// Whether a datagram from `from` is from the pinned socket.
    pub fn accepts(&self, from: SocketAddr) -> bool {
        self.get() == Some(from)
    }
}

/// Run a loopback UDP relay in front of `transport`.
///
/// The returned port on `127.0.0.1` is the WireGuard peer endpoint. The
/// relay forwards what the socket pinned in `pin` sends through the
/// transport and returns the replies to that socket; datagrams from any
/// other local sender are dropped (see [`PeerPin`]). It runs until the
/// returned [`RelayTask`] is dropped.
pub async fn start_relay<T: DatagramTransport>(
    transport: T,
    pin: PeerPin,
) -> Result<(u16, RelayTask)> {
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .context("failed to bind the loopback relay socket")?;
    let port = socket
        .local_addr()
        .context("failed to read the loopback relay address")?
        .port();
    let socket = Arc::new(socket);
    let transport = Arc::new(transport);

    let task = tokio::spawn(async move {
        let mut from_client = vec![0u8; 65535];
        let mut from_remote = vec![0u8; 65535];
        let mut ignored: u64 = 0;

        loop {
            tokio::select! {
                result = socket.recv_from(&mut from_client) => {
                    match result {
                        Ok((size, from)) => {
                            if !pin.accepts(from) {
                                ignored += 1;
                                if ignored == 1 {
                                    log::warn!("loopback relay: ignoring datagrams from a socket that is not the tunnel's");
                                }
                                continue;
                            }
                            if let Err(error) = transport.send(&mut from_client[..size]).await {
                                log::warn!("outer transport send failed: {error:#}");
                            }
                        }
                        Err(error) if is_transient_udp_error(&error) => {
                            log::debug!("loopback relay: ignoring {error}");
                        }
                        Err(error) => {
                            log::error!("loopback relay receive failed: {error}");
                            break;
                        }
                    }
                }
                result = transport.recv(&mut from_remote) => {
                    match result {
                        Ok(size) => {
                            if let Some(client) = pin.get() {
                                if let Err(error) = socket.send_to(&from_remote[..size], client).await {
                                    log::warn!("loopback relay reply failed: {error}");
                                }
                            }
                        }
                        Err(error) if is_transient_transport_error(&error) => {
                            log::debug!("outer transport: ignoring {error:#}");
                        }
                        Err(error) => {
                            log::error!("outer transport receive failed: {error:#}");
                            break;
                        }
                    }
                }
            }
        }
    });

    Ok((port, RelayTask::new(task)))
}

/// Start [`DirectUdp`] to `target` behind a loopback relay serving `pin`.
/// Returns the loopback endpoint for WireGuard.
pub async fn start_direct_relay(
    target: SocketAddr,
    pin: PeerPin,
) -> Result<(SocketAddr, RelayTask)> {
    let transport = DirectUdp::new(target).await?;
    let (port, task) = start_relay(transport, pin)
        .await
        .map_err(|error| anyhow!("failed to start the UDP relay to {target}: {error:#}"))?;
    Ok((SocketAddr::from((Ipv4Addr::LOCALHOST, port)), task))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn icmp_unreachable_errors_do_not_stop_a_relay() {
        use std::io::{Error, ErrorKind};
        assert!(is_transient_udp_error(&Error::from(
            ErrorKind::ConnectionReset
        )));
        assert!(is_transient_udp_error(&Error::from(
            ErrorKind::ConnectionRefused
        )));
        assert!(!is_transient_udp_error(&Error::from(
            ErrorKind::NotConnected
        )));
        let wrapped = anyhow::Error::new(Error::from(ErrorKind::ConnectionRefused))
            .context("UDP receive from 192.0.2.1:51820 failed");
        assert!(is_transient_transport_error(&wrapped));
        assert!(!is_transient_transport_error(&anyhow!(
            "obfuscated receive failed"
        )));
    }

    const V4: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
    const V6: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);

    #[test]
    fn parses_ip_version_setting() {
        assert_eq!(IpVersion::parse("auto"), Some(IpVersion::Auto));
        assert_eq!(IpVersion::parse("IPv4"), Some(IpVersion::V4));
        assert_eq!(IpVersion::parse("ipv6"), Some(IpVersion::V6));
        assert_eq!(IpVersion::parse("ipv5"), None);
        assert_eq!(IpVersion::parse(""), None);
        for version in [IpVersion::Auto, IpVersion::V4, IpVersion::V6] {
            assert_eq!(IpVersion::parse(version.as_str()), Some(version));
        }
        assert!(IpVersion::Auto.accepts(false, true));
        assert!(!IpVersion::Auto.accepts(false, false));
        assert!(!IpVersion::V4.accepts(false, true));
        assert!(!IpVersion::V6.accepts(true, false));
    }

    #[test]
    fn auto_prefers_ipv4_and_falls_back_to_ipv6_only_without_an_ipv4_route() {
        let all = |_: IpAddr| true;
        let v6_only = |address: IpAddr| address.is_ipv6();
        let none = |_: IpAddr| false;
        assert_eq!(
            choose_family(IpVersion::Auto, Some(V4), Some(V6), all),
            Ok(IpFamily::V4)
        );
        assert_eq!(
            choose_family(IpVersion::Auto, Some(V4), Some(V6), v6_only),
            Ok(IpFamily::V6)
        );
        assert_eq!(
            choose_family(IpVersion::Auto, None, Some(V6), all),
            Ok(IpFamily::V6)
        );
        // Nothing routable: keep IPv4 (the old behaviour) if there is one.
        assert_eq!(
            choose_family(IpVersion::Auto, Some(V4), Some(V6), none),
            Ok(IpFamily::V4)
        );
        assert_eq!(
            choose_family(IpVersion::Auto, Some(V4), None, v6_only),
            Ok(IpFamily::V4)
        );
        assert_eq!(
            choose_family(IpVersion::Auto, None, None, all),
            Err(FamilyError::NoAddress(IpFamily::V4))
        );
    }

    #[test]
    fn explicit_versions_need_an_address_and_a_route() {
        let all = |_: IpAddr| true;
        let v4_only = |address: IpAddr| address.is_ipv4();
        assert_eq!(
            choose_family(IpVersion::V6, Some(V4), Some(V6), all),
            Ok(IpFamily::V6)
        );
        assert_eq!(
            choose_family(IpVersion::V6, Some(V4), None, all),
            Err(FamilyError::NoAddress(IpFamily::V6))
        );
        assert_eq!(
            choose_family(IpVersion::V6, Some(V4), Some(V6), v4_only),
            Err(FamilyError::NoRoute(IpFamily::V6))
        );
        assert_eq!(
            choose_family(IpVersion::V4, Some(V4), Some(V6), v4_only),
            Ok(IpFamily::V4)
        );
        assert_eq!(
            choose_family(IpVersion::V4, None, Some(V6), all),
            Err(FamilyError::NoAddress(IpFamily::V4))
        );
    }

    #[test]
    fn route_probe_sends_nothing_and_knows_loopback() {
        assert!(route_exists(IpAddr::V4(Ipv4Addr::LOCALHOST)));
        assert_eq!(IpFamily::V6.as_str(), "ipv6");
        assert_eq!(
            any_addr_for(&"[2001:db8::1]:1".parse().unwrap()).to_string(),
            "[::]:0"
        );
        assert_eq!(
            any_addr_for(&"192.0.2.1:1".parse().unwrap()).to_string(),
            "0.0.0.0:0"
        );
    }

    /// A UDP echo "relay" on `bind`; returns its address.
    async fn echo_server(bind: SocketAddr) -> Option<SocketAddr> {
        let socket = UdpSocket::bind(bind).await.ok()?;
        let address = socket.local_addr().ok()?;
        tokio::spawn(async move {
            let mut buffer = vec![0u8; 2048];
            while let Ok((size, from)) = socket.recv_from(&mut buffer).await {
                let mut reply = b"echo:".to_vec();
                reply.extend_from_slice(&buffer[..size]);
                let _ = socket.send_to(&reply, from).await;
            }
        });
        Some(address)
    }

    async fn round_trip(target: SocketAddr) {
        let pin = PeerPin::default();
        let (endpoint, task) = start_direct_relay(target, pin.clone())
            .await
            .expect("relay");
        assert!(endpoint.ip().is_loopback());
        // The WireGuard side: an IPv4 socket, as in wireguard-netstack.
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        pin.set(client.local_addr().unwrap());
        client.send_to(b"ping", endpoint).await.unwrap();
        let mut buffer = [0u8; 64];
        let (size, from) =
            tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut buffer))
                .await
                .expect("reply in time")
                .unwrap();
        assert_eq!(&buffer[..size], b"echo:ping");
        assert_eq!(from, endpoint);
        assert!(!task.is_finished());
        drop(task);
    }

    /// Another local process can neither send through the relay nor make
    /// it send the replies to itself.
    #[tokio::test]
    async fn relay_serves_only_the_pinned_socket() {
        let target = echo_server("127.0.0.1:0".parse().unwrap()).await.unwrap();
        let pin = PeerPin::default();
        let (endpoint, _task) = start_direct_relay(target, pin.clone()).await.unwrap();
        let tunnel = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let intruder = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut buffer = [0u8; 64];

        // Unpinned: nothing is forwarded, not even for the real socket.
        tunnel.send_to(b"early", endpoint).await.unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(200), tunnel.recv_from(&mut buffer))
                .await
                .is_err()
        );

        pin.set(tunnel.local_addr().unwrap());
        // The intruder's datagram is dropped, and it does not take over the
        // replies to the tunnel's own traffic.
        intruder.send_to(b"inject", endpoint).await.unwrap();
        tunnel.send_to(b"real", endpoint).await.unwrap();
        let (size, _) = tokio::time::timeout(Duration::from_secs(5), tunnel.recv_from(&mut buffer))
            .await
            .expect("reply in time")
            .unwrap();
        assert_eq!(&buffer[..size], b"echo:real");
        assert!(
            tokio::time::timeout(Duration::from_millis(200), intruder.recv_from(&mut buffer))
                .await
                .is_err(),
            "the intruder got a reply"
        );
        assert!(
            tokio::time::timeout(Duration::from_millis(200), tunnel.recv_from(&mut buffer))
                .await
                .is_err(),
            "the injected datagram was forwarded"
        );
    }

    #[tokio::test]
    async fn direct_relay_reaches_ipv4_and_ipv6_endpoints() {
        round_trip(echo_server("127.0.0.1:0".parse().unwrap()).await.unwrap()).await;
        // IPv6 loopback may be disabled on some build machines.
        match echo_server("[::1]:0".parse().unwrap()).await {
            Some(target) => round_trip(target).await,
            None => eprintln!("skipping IPv6 part: ::1 is not available"),
        }
    }

    #[tokio::test]
    async fn direct_transport_ignores_other_senders() {
        let target = echo_server("127.0.0.1:0".parse().unwrap()).await.unwrap();
        let transport = DirectUdp::new(target).await.unwrap();
        let local = transport.socket.local_addr().unwrap();
        let stranger = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        stranger
            .send_to(b"spoof", (Ipv4Addr::LOCALHOST, local.port()))
            .await
            .unwrap();
        transport.send(&mut b"real".to_vec()).await.unwrap();
        let mut buffer = [0u8; 64];
        let size = tokio::time::timeout(Duration::from_secs(2), transport.recv(&mut buffer))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buffer[..size], b"echo:real");
    }
}
