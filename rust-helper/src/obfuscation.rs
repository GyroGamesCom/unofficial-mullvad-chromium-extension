//! WireGuard obfuscation: how the first hop's datagrams are disguised.
//!
//! The entry WireGuard socket always sends its encrypted UDP packets to a
//! loopback relay ([`start_relay`]); a [`DatagramTransport`] behind it carries
//! each datagram to the relay and back, so the WireGuard implementation does
//! not need to know about the obfuscation layer.
//!
//! - `shadowsocks`, `udp2tcp`, `quic`, `lwo`: Mullvad's own transports from
//!   its `tunnel-obfuscation` crate ([`Obfuscator`], [`start_single`]),
//!   talking to the obfuscation services that run on the WireGuard relay
//!   itself. Shadowsocks is the relay-hosted service, as in Mullvad's client
//!   (which no longer uses bridges for WireGuard; they only serve as an API
//!   access method there).
//! - `auto`: plain WireGuard first, then Mullvad's multiplexer, which races
//!   every method the relay supports and keeps the first one that completes
//!   a WireGuard handshake ([`race_candidates`], [`start_race`]).
//!
//! Endpoint selection follows Mullvad's relay selector at the pinned
//! revision: UDP-over-TCP on TCP 80/443/5001 of the relay's WireGuard
//! address, QUIC on UDP 443 of the relay's `features.quic.addr_in` addresses,
//! LWO on the relay's WireGuard address and ports, and relay-hosted
//! Shadowsocks on `shadowsocks_extra_addr_in` (any port) or the WireGuard
//! address on `shadowsocks_port_ranges`.

use crate::transport::{start_relay, DatagramTransport, IpFamily, PeerPin, RelayTask};
use anyhow::{anyhow, Context, Result};
use rand::seq::IndexedRandom;
use rand::Rng;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use talpid_net::bypass::{NoopBypass, SocketBypass};
pub use talpid_types::net::obfuscation::LwoVersion;
use talpid_types::net::wireguard::PublicKey as WgPublicKey;
use tokio::sync::oneshot;
use tunnel_obfuscation::{multiplexer, ObfuscatedTransport};

/// Safe tunnel MTU for a single-hop connection through an encapsulating
/// transport (Shadowsocks, UDP-over-TCP, QUIC, or a race of them).
///
/// WireGuard adds 32 bytes, the outer IPv6/UDP header 48 bytes, and the
/// transport at most [`MAX_ENCAPSULATION_OVERHEAD`] (55 bytes, Shadowsocks
/// AEAD). A 1300-byte packet becomes at most 1435 bytes on the wire, which
/// fits a 1500-byte path, and it stays above the IPv6 minimum of 1280.
pub const SINGLE_MTU: u16 = 1300;

/// MTU for the entry stack of a multihop connection through an
/// encapsulating transport. The exit packet plus outer IPv6/UDP plus the
/// largest transport overhead must fit the path: 1340 + 32 + 48 + 55 = 1475.
pub const MULTIHOP_ENTRY_MTU: u16 = 1340;

/// MTU for the exit stack of such a multihop connection: exactly the IPv6
/// minimum, so the exit tunnel can carry IPv6. Adding 32 bytes of
/// WireGuard and 28 of IPv4/UDP inside the entry tunnel gives 1340, the
/// entry MTU.
pub const MULTIHOP_EXIT_MTU: u16 = 1280;

/// Shadowsocks AEAD (AES-256-GCM, password `mullvad`, both fixed in
/// Mullvad's transport) overhead: a 32-byte salt, the target address (7
/// bytes for `127.0.0.1:51820`) and a 16-byte tag. Reached over IPv6 the
/// relay-hosted service forwards to `[::1]:51820`, whose address takes 19
/// bytes: 67 in total.
pub const SHADOWSOCKS_OVERHEAD_V4: u16 = 32 + 7 + 16;
pub const SHADOWSOCKS_OVERHEAD_V6: u16 = 32 + 19 + 16;

/// UDP-over-TCP replaces the 8-byte UDP header with a TCP header (at most 60
/// bytes) and adds a 2-byte length prefix per datagram. Datagrams are not
/// limited by the path MTU (TCP segments them), but they share one stream,
/// so a lost segment delays every datagram behind it.
pub const UDP2TCP_OVERHEAD: u16 = 60 - 8 + 2;

/// QUIC/MASQUE overhead on top of the outer IP/UDP header: QUIC short header
/// and AEAD tag (at most 41 bytes), the HTTP datagram's quarter stream ID
/// (1 byte) and, when the proxy has to fragment, its fragment header (5
/// bytes). This mirrors the estimate in Mullvad's `quic.rs`.
pub const QUIC_OVERHEAD: u16 = 41 + 1 + 5;

/// The largest of the overheads above: what an encapsulated tunnel's MTU
/// must leave room for when it does not know which transport will win.
pub const MAX_ENCAPSULATION_OVERHEAD: u16 = SHADOWSOCKS_OVERHEAD_V6;

// Checked at compile time: every encapsulating transport fits the
// obfuscated MTUs on a 1500-byte path, even over IPv6 (40 + 8 bytes of
// outer header, 32 of WireGuard).
const _: () = {
    let overheads = [
        SHADOWSOCKS_OVERHEAD_V4,
        SHADOWSOCKS_OVERHEAD_V6,
        UDP2TCP_OVERHEAD,
        QUIC_OVERHEAD,
    ];
    let mut index = 0;
    while index < overheads.len() {
        assert!(overheads[index] <= MAX_ENCAPSULATION_OVERHEAD);
        index += 1;
    }
    assert!(SINGLE_MTU + 32 + 48 + MAX_ENCAPSULATION_OVERHEAD <= 1500);
    assert!(MULTIHOP_ENTRY_MTU + 32 + 48 + MAX_ENCAPSULATION_OVERHEAD <= 1500);
    assert!(MULTIHOP_EXIT_MTU + 32 + 28 <= MULTIHOP_ENTRY_MTU);
};

/// TCP ports of the UDP-over-TCP service on every WireGuard relay. The relay
/// list does not advertise them; Mullvad's client hard-codes the same list.
pub const UDP2TCP_PORTS: [u16; 3] = [80, 443, 5001];

/// UDP port of the QUIC (MASQUE proxy) service.
pub const QUIC_PORT: u16 = 443;

/// Where the relay-side QUIC and Shadowsocks services forward to: the
/// relay's own WireGuard port on loopback (as in Mullvad's client).
pub const RELAY_LOCAL_WIREGUARD_PORT: u16 = 51820;

/// Path MTU handed to the QUIC client. Mullvad passes the route MTU; the
/// helper has no interface to ask, so it assumes the common 1500 bytes. The
/// proxy fragments anything larger, so a smaller real path only costs speed.
pub const QUIC_PATH_MTU: u16 = 1500;

/// How long to wait, after the WireGuard handshake through a race, for the
/// multiplexer to report the transport that carried it.
const RACE_RESULT_WAIT: Duration = Duration::from_secs(5);

/// The `obfuscation` setting of a `connect` request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Setting {
    /// Plain WireGuard first, then race every method the relay supports.
    Auto,
    Off,
    Shadowsocks,
    Udp2Tcp,
    Quic,
    Lwo,
}

impl Setting {
    pub const ALL: [Setting; 6] = [
        Setting::Auto,
        Setting::Off,
        Setting::Shadowsocks,
        Setting::Udp2Tcp,
        Setting::Quic,
        Setting::Lwo,
    ];

    /// Parse the native-messaging value (case-insensitive). Unknown values
    /// are `None`: they must be rejected, never treated as "off".
    pub fn parse(value: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|setting| setting.as_str().eq_ignore_ascii_case(value.trim()))
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Off => "off",
            Self::Shadowsocks => "shadowsocks",
            Self::Udp2Tcp => "udp2tcp",
            Self::Quic => "quic",
            Self::Lwo => "lwo",
        }
    }

    /// The error text for an unknown value.
    pub fn expected() -> String {
        let names: Vec<String> = Self::ALL
            .iter()
            .map(|setting| format!("\"{}\"", setting.as_str()))
            .collect();
        format!("Use one of {}.", names.join(", "))
    }
}

/// An obfuscation method that carries traffic.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Method {
    Shadowsocks,
    Udp2Tcp,
    Quic,
    Lwo,
}

impl Method {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Shadowsocks => "shadowsocks",
            Self::Udp2Tcp => "udp2tcp",
            Self::Quic => "quic",
            Self::Lwo => "lwo",
        }
    }

    /// Human-readable name for messages.
    pub fn label(self) -> &'static str {
        match self {
            Self::Shadowsocks => "Shadowsocks",
            Self::Udp2Tcp => "UDP-over-TCP",
            Self::Quic => "QUIC",
            Self::Lwo => "LWO",
        }
    }

    /// Whether the method wraps each datagram in extra bytes (and so needs
    /// the smaller "obfuscated" MTUs). LWO only rewrites header bytes in
    /// place; its handshake padding does not affect data packets.
    pub fn encapsulates(self) -> bool {
        !matches!(self, Self::Lwo)
    }
}

/// QUIC support advertised by a relay (`features.quic`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuicCapability {
    /// TLS server name (`domain`).
    pub hostname: String,
    /// Bearer token for the CONNECT-UDP request (`token`). It is published
    /// in the relay list, but it is not logged or reported.
    pub token: String,
    pub ipv4: Vec<Ipv4Addr>,
    pub ipv6: Vec<Ipv6Addr>,
}

/// The obfuscation services of one WireGuard relay, from the relay list.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Capabilities {
    /// `features.quic`, when it has at least one usable address.
    pub quic: Option<QuicCapability>,
    /// `features.lwo_v2` (V2) or `features.lwo` (V1).
    pub lwo: Option<LwoVersion>,
    /// `shadowsocks_extra_addr_in`: addresses where any port is Shadowsocks.
    pub shadowsocks_extra: Vec<IpAddr>,
}

/// The parts of the relay list that every relay shares.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SharedEndpointData {
    /// `wireguard.shadowsocks_port_ranges`: Shadowsocks ports on every
    /// relay's WireGuard address.
    pub shadowsocks_port_ranges: Vec<(u16, u16)>,
}

/// A relay's addresses and services, as needed to build an obfuscator.
#[derive(Debug, Clone, Copy)]
pub struct RelayEndpoint<'a> {
    pub ipv4: Option<Ipv4Addr>,
    pub ipv6: Option<Ipv6Addr>,
    /// Public key of the relay (LWO obfuscates with it).
    pub public_key: [u8; 32],
    /// The WireGuard port picked from `wireguard.port_ranges`.
    pub wireguard_port: u16,
    pub capabilities: &'a Capabilities,
    pub shared: &'a SharedEndpointData,
}

impl RelayEndpoint<'_> {
    fn relay_ip(&self, family: IpFamily) -> Option<IpAddr> {
        match family {
            IpFamily::V4 => self.ipv4.map(IpAddr::V4),
            IpFamily::V6 => self.ipv6.map(IpAddr::V6),
        }
    }

    /// The IPv4 / IPv6 addresses through which `method` reaches this relay,
    /// or `None` when the relay does not offer `method` at all.
    pub fn method_addresses(&self, method: Method) -> Option<(Option<Ipv4Addr>, Option<Ipv6Addr>)> {
        let caps = self.capabilities;
        match method {
            Method::Udp2Tcp => Some((self.ipv4, self.ipv6)),
            Method::Lwo => caps.lwo.map(|_| (self.ipv4, self.ipv6)),
            Method::Quic => {
                let quic = caps.quic.as_ref()?;
                Some((quic.ipv4.first().copied(), quic.ipv6.first().copied()))
            }
            Method::Shadowsocks => {
                let ranges = !self.shared.shadowsocks_port_ranges.is_empty();
                let extra_v4 = caps.shadowsocks_extra.iter().find_map(|ip| match ip {
                    IpAddr::V4(ip) => Some(*ip),
                    IpAddr::V6(_) => None,
                });
                let extra_v6 = caps.shadowsocks_extra.iter().find_map(|ip| match ip {
                    IpAddr::V6(ip) => Some(*ip),
                    IpAddr::V4(_) => None,
                });
                let ipv4 = extra_v4.or(if ranges { self.ipv4 } else { None });
                let ipv6 = extra_v6.or(if ranges { self.ipv6 } else { None });
                (ipv4.is_some() || ipv6.is_some()).then_some((ipv4, ipv6))
            }
        }
    }

    /// A concrete obfuscator for `method` over `family`, with a random port
    /// where the method has several. `None` when the relay has no such
    /// endpoint.
    pub fn obfuscator(&self, method: Method, family: IpFamily) -> Option<Obfuscator> {
        let mut rng = rand::rng();
        match method {
            Method::Udp2Tcp => {
                let ip = self.relay_ip(family)?;
                let port = *UDP2TCP_PORTS.choose(&mut rng)?;
                Some(Obfuscator::Udp2Tcp {
                    endpoint: SocketAddr::new(ip, port),
                })
            }
            Method::Lwo => {
                let version = self.capabilities.lwo?;
                let ip = self.relay_ip(family)?;
                Some(Obfuscator::Lwo {
                    endpoint: SocketAddr::new(ip, self.wireguard_port),
                    server_public_key: self.public_key,
                    version,
                })
            }
            Method::Quic => {
                let quic = self.capabilities.quic.as_ref()?;
                let ip: IpAddr = match family {
                    IpFamily::V4 => IpAddr::V4(*quic.ipv4.choose(&mut rng)?),
                    IpFamily::V6 => IpAddr::V6(*quic.ipv6.choose(&mut rng)?),
                };
                Some(Obfuscator::Quic {
                    endpoint: SocketAddr::new(ip, QUIC_PORT),
                    hostname: quic.hostname.clone(),
                    token: quic.token.clone(),
                    target: relay_local_target(IpFamily::V4),
                })
            }
            Method::Shadowsocks => {
                // Dedicated addresses first: every port is Shadowsocks there.
                let dedicated: Vec<IpAddr> = self
                    .capabilities
                    .shadowsocks_extra
                    .iter()
                    .copied()
                    .filter(|ip| family_of(*ip) == family)
                    .collect();
                if let Some(ip) = dedicated.choose(&mut rng) {
                    let port = rng.random_range(1..=u16::MAX);
                    return Some(Obfuscator::Shadowsocks {
                        endpoint: SocketAddr::new(*ip, port),
                        target: relay_local_target(family),
                    });
                }
                let ip = self.relay_ip(family)?;
                let port = random_port(&self.shared.shadowsocks_port_ranges)?;
                Some(Obfuscator::Shadowsocks {
                    endpoint: SocketAddr::new(ip, port),
                    target: relay_local_target(family),
                })
            }
        }
    }
}

fn family_of(ip: IpAddr) -> IpFamily {
    match ip {
        IpAddr::V4(_) => IpFamily::V4,
        IpAddr::V6(_) => IpFamily::V6,
    }
}

/// A uniformly random port from inclusive `ranges`; `None` if they are empty.
pub fn random_port(ranges: &[(u16, u16)]) -> Option<u16> {
    // u64 so that a relay list with very many ranges cannot overflow it.
    let size = |low: u16, high: u16| u64::from(high) - u64::from(low) + 1;
    let valid: Vec<(u16, u16)> = ranges
        .iter()
        .copied()
        .filter(|(low, high)| low <= high && *low > 0)
        .collect();
    let total: u64 = valid.iter().map(|(low, high)| size(*low, *high)).sum();
    if total == 0 {
        return None;
    }
    let mut pick = rand::rng().random_range(0..total);
    for (low, high) in valid {
        if pick < size(low, high) {
            return u16::try_from(u64::from(low) + pick).ok();
        }
        pick -= size(low, high);
    }
    None
}

/// One concrete obfuscator on a relay.
#[derive(Clone, PartialEq, Eq)]
pub enum Obfuscator {
    Udp2Tcp {
        endpoint: SocketAddr,
    },
    Quic {
        endpoint: SocketAddr,
        hostname: String,
        token: String,
        /// Where the proxy forwards to (the relay's own WireGuard port).
        target: SocketAddr,
    },
    Lwo {
        endpoint: SocketAddr,
        server_public_key: [u8; 32],
        version: LwoVersion,
    },
    /// Shadowsocks served by the relay itself (the `shadowsocks` setting and
    /// `auto`'s race).
    Shadowsocks {
        endpoint: SocketAddr,
        /// Where the server forwards to (the relay's own WireGuard port).
        target: SocketAddr,
    },
}

/// The relay-side forwarding target of QUIC and Shadowsocks, as in
/// Mullvad's client: the relay's WireGuard port on loopback, in the family
/// of `endpoint` for Shadowsocks and always IPv4 for QUIC.
pub fn relay_local_target(family: IpFamily) -> SocketAddr {
    match family {
        IpFamily::V4 => SocketAddr::from((Ipv4Addr::LOCALHOST, RELAY_LOCAL_WIREGUARD_PORT)),
        IpFamily::V6 => SocketAddr::from((Ipv6Addr::LOCALHOST, RELAY_LOCAL_WIREGUARD_PORT)),
    }
}

impl std::fmt::Debug for Obfuscator {
    // Hand-written so the QUIC token never reaches a log line.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} {}", self.method().as_str(), self.endpoint())
    }
}

impl Obfuscator {
    pub fn method(&self) -> Method {
        match self {
            Self::Udp2Tcp { .. } => Method::Udp2Tcp,
            Self::Quic { .. } => Method::Quic,
            Self::Lwo { .. } => Method::Lwo,
            Self::Shadowsocks { .. } => Method::Shadowsocks,
        }
    }

    /// The address this computer sends to (TCP for UDP-over-TCP, UDP
    /// otherwise).
    pub fn endpoint(&self) -> SocketAddr {
        match self {
            Self::Udp2Tcp { endpoint }
            | Self::Quic { endpoint, .. }
            | Self::Lwo { endpoint, .. }
            | Self::Shadowsocks { endpoint, .. } => *endpoint,
        }
    }

    /// Whether the transport depends on the WireGuard client key, so it has
    /// to be rebuilt when a quantum-resistant negotiation switches to the
    /// ephemeral key (LWO v1 deobfuscates replies with the client key;
    /// Mullvad's client rebuilds LWO for the ephemeral peer as well).
    pub fn depends_on_client_key(&self) -> bool {
        matches!(self, Self::Lwo { .. })
    }

    /// The `tunnel-obfuscation` settings for this obfuscator.
    fn settings(&self, client_public_key: [u8; 32]) -> Result<tunnel_obfuscation::Settings> {
        use tunnel_obfuscation::{lwo, quic, shadowsocks, udp2tcp, Settings};
        Ok(match self {
            Self::Udp2Tcp { endpoint } => Settings::Udp2Tcp(udp2tcp::Settings { peer: *endpoint }),
            Self::Quic {
                endpoint,
                hostname,
                token,
                target,
            } => {
                let token = quic::AuthToken::new(token.clone())
                    .ok_or_else(|| anyhow!("the relay list has an invalid QUIC token"))?;
                Settings::Quic(
                    quic::Settings::new(*endpoint, hostname.clone(), token, *target)
                        .mtu(QUIC_PATH_MTU),
                )
            }
            Self::Lwo {
                endpoint,
                server_public_key,
                version,
            } => Settings::Lwo(lwo::Settings {
                server_addr: *endpoint,
                client_public_key: WgPublicKey::from(client_public_key).into(),
                server_public_key: WgPublicKey::from(*server_public_key),
                version: *version,
            }),
            Self::Shadowsocks { endpoint, target } => {
                Settings::Shadowsocks(shadowsocks::Settings {
                    shadowsocks_endpoint: *endpoint,
                    wireguard_endpoint: *target,
                })
            }
        })
    }
}

/// One entry of an `auto` race.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Candidate {
    /// Plain WireGuard to this address.
    Direct(SocketAddr),
    Obfuscated(Obfuscator),
}

impl Candidate {
    pub fn method(&self) -> Option<Method> {
        match self {
            Self::Direct(_) => None,
            Self::Obfuscated(obfuscator) => Some(obfuscator.method()),
        }
    }

    pub fn endpoint(&self) -> SocketAddr {
        match self {
            Self::Direct(endpoint) => *endpoint,
            Self::Obfuscated(obfuscator) => obfuscator.endpoint(),
        }
    }
}

/// The order in which `auto` races methods, as in Mullvad's relay selector
/// (`valid_obfuscator_configs`): LWO, Shadowsocks, QUIC, UDP-over-TCP.
pub const RACE_ORDER: [Method; 4] = [
    Method::Lwo,
    Method::Shadowsocks,
    Method::Quic,
    Method::Udp2Tcp,
];

/// The candidates of an `auto` race on one relay, in Mullvad's order:
/// plain WireGuard over the first usable family, then every obfuscator the
/// relay offers. With two `families` (IP version "auto" with both routable)
/// the per-family lists are interleaved, IPv4 first, exactly like Mullvad's
/// `obf_v4.interleave(obf_v6)`.
pub fn race_candidates(relay: &RelayEndpoint<'_>, families: &[IpFamily]) -> Vec<Candidate> {
    let direct = families.iter().find_map(|family| {
        relay
            .relay_ip(*family)
            .map(|ip| Candidate::Direct(SocketAddr::new(ip, relay.wireguard_port)))
    });
    let per_family: Vec<Vec<Candidate>> = families
        .iter()
        .map(|family| {
            RACE_ORDER
                .iter()
                .filter_map(|method| relay.obfuscator(*method, *family))
                .map(Candidate::Obfuscated)
                .collect()
        })
        .collect();
    let mut candidates: Vec<Candidate> = direct.into_iter().collect();
    candidates.extend(interleave(per_family));
    candidates
}

/// Alternate between the lists until all are exhausted.
fn interleave<T>(lists: Vec<Vec<T>>) -> Vec<T> {
    let mut iterators: Vec<_> = lists.into_iter().map(Vec::into_iter).collect();
    let mut out = Vec::new();
    loop {
        let mut any = false;
        for iterator in &mut iterators {
            if let Some(item) = iterator.next() {
                out.push(item);
                any = true;
            }
        }
        if !any {
            return out;
        }
    }
}

/// A `tunnel-obfuscation` transport as a [`DatagramTransport`].
pub struct MullvadTransport(Arc<dyn ObfuscatedTransport>);

impl DatagramTransport for MullvadTransport {
    async fn send(&self, packet: &mut [u8]) -> Result<()> {
        self.0
            .send(packet)
            .await
            .map_err(|error| anyhow!("obfuscated send failed: {error}"))
    }

    async fn recv(&self, buffer: &mut [u8]) -> Result<usize> {
        self.0
            .recv(buffer)
            .await
            .map_err(|error| anyhow!("obfuscated receive failed: {error}"))
    }
}

/// The socket bypass handed to `tunnel-obfuscation`. The helper has no
/// tunnel device and changes no routes, so its sockets need no exclusion.
fn no_bypass() -> Arc<dyn SocketBypass> {
    Arc::new(NoopBypass)
}

/// Start `obfuscator` behind a loopback relay. Returns the loopback endpoint
/// for WireGuard and the task; dropping the task stops the relay, the
/// transport and every socket and task the transport owns.
pub async fn start_single(
    obfuscator: &Obfuscator,
    client_public_key: [u8; 32],
    pin: PeerPin,
) -> Result<(SocketAddr, RelayTask)> {
    let settings = obfuscator.settings(client_public_key)?;
    let transport = tunnel_obfuscation::create_transport(no_bypass(), &settings)
        .await
        .with_context(|| {
            format!(
                "failed to start {} obfuscation",
                obfuscator.method().label()
            )
        })?;
    let (port, task) = start_relay(MullvadTransport(transport), pin).await?;
    log::info!(
        "{} obfuscation 127.0.0.1:{port} -> {}",
        obfuscator.method().label(),
        obfuscator.endpoint()
    );
    Ok((SocketAddr::from((Ipv4Addr::LOCALHOST, port)), task))
}

/// A running `auto` race: Mullvad's multiplexer behind a loopback relay.
pub struct Race {
    /// The loopback endpoint for WireGuard.
    pub endpoint: SocketAddr,
    /// The loopback relay and the discovery task. Dropping them stops the
    /// race and every transport in it.
    _tasks: Vec<RelayTask>,
    result: Option<oneshot::Receiver<std::io::Result<Candidate>>>,
}

impl Race {
    /// Whether the loopback relay of the race has stopped (the discovery
    /// task ends normally once a winner is known and does not count).
    pub fn relay_finished(&self) -> bool {
        self._tasks.first().is_some_and(RelayTask::is_finished)
    }

    /// The candidate that carried the WireGuard handshake. Call it after a
    /// handshake through [`Race::endpoint`] succeeded; it waits briefly for
    /// the multiplexer to report.
    pub async fn winner(&mut self) -> Result<Candidate> {
        let receiver = self
            .result
            .take()
            .ok_or_else(|| anyhow!("the race result was already taken"))?;
        match tokio::time::timeout(RACE_RESULT_WAIT, receiver).await {
            Ok(Ok(Ok(candidate))) => Ok(candidate),
            Ok(Ok(Err(error))) => Err(anyhow!("no obfuscation method answered: {error}")),
            Ok(Err(_)) => Err(anyhow!("the obfuscation race stopped")),
            Err(_) => Err(anyhow!("the obfuscation race did not report a result")),
        }
    }
}

/// Start an `auto` race of `candidates` (in priority order) behind a
/// loopback relay. The multiplexer starts one candidate every 500 ms,
/// sends WireGuard's handshake through all of them, and keeps the first
/// whose answer is a handshake response for `client_public_key`; it gives
/// up `timeout` after the last candidate started.
pub async fn start_race(
    candidates: Vec<Candidate>,
    client_public_key: [u8; 32],
    timeout: Duration,
    pin: PeerPin,
) -> Result<Race> {
    if candidates.is_empty() {
        return Err(anyhow!("no obfuscation method is available on this relay"));
    }
    let transports = candidates
        .iter()
        .map(|candidate| {
            Ok(match candidate {
                Candidate::Direct(endpoint) => multiplexer::Transport::Direct(*endpoint),
                Candidate::Obfuscated(obfuscator) => {
                    multiplexer::Transport::Obfuscated(obfuscator.settings(client_public_key)?)
                }
            })
        })
        .collect::<Result<Vec<_>>>()?;
    let (multiplexer, transport) = multiplexer::Multiplexer::new(
        no_bypass(),
        multiplexer::Settings {
            transports,
            client_public_key: WgPublicKey::from(client_public_key),
            timeout: Some(timeout),
        },
    );
    let (sender, receiver) = oneshot::channel();
    let known = candidates.clone();
    let discovery = RelayTask::new(tokio::spawn(async move {
        let result = multiplexer.discover().await.and_then(|selected| {
            identify(&known, &selected.config).ok_or_else(|| {
                std::io::Error::other("the multiplexer selected an unknown transport")
            })
        });
        let _ = sender.send(result);
    }));
    let (port, relay) = start_relay(MullvadTransport(Arc::new(transport)), pin).await?;
    log::info!(
        "racing {} transports behind 127.0.0.1:{port}: {:?}",
        candidates.len(),
        candidates
    );
    Ok(Race {
        endpoint: SocketAddr::from((Ipv4Addr::LOCALHOST, port)),
        // The relay goes first so it stops sending before discovery ends.
        _tasks: vec![relay, discovery],
        result: Some(receiver),
    })
}

/// Map the multiplexer's selection back to the candidate it came from.
fn identify(candidates: &[Candidate], selected: &multiplexer::Transport) -> Option<Candidate> {
    use tunnel_obfuscation::Settings;
    let (method, endpoint) = match selected {
        multiplexer::Transport::Direct(endpoint) => (None, *endpoint),
        multiplexer::Transport::Obfuscated(settings) => match settings {
            Settings::Udp2Tcp(s) => (Some(Method::Udp2Tcp), s.peer),
            Settings::Shadowsocks(s) => (Some(Method::Shadowsocks), s.shadowsocks_endpoint),
            Settings::Quic(s) => (Some(Method::Quic), s.quic_endpoint()),
            Settings::Lwo(s) => (Some(Method::Lwo), s.server_addr),
        },
    };
    candidates
        .iter()
        .find(|candidate| candidate.method() == method && candidate.endpoint() == endpoint)
        .cloned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, UdpSocket};

    const RELAY_V4: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 5);
    const RELAY_V6: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 5);

    fn quic() -> QuicCapability {
        QuicCapability {
            hostname: "aa-one-wg-001.relays.example".to_string(),
            token: "test-token".to_string(),
            ipv4: vec![Ipv4Addr::new(203, 0, 113, 50)],
            ipv6: vec![Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x50)],
        }
    }

    fn full_caps() -> Capabilities {
        Capabilities {
            quic: Some(quic()),
            lwo: Some(LwoVersion::V1),
            shadowsocks_extra: vec!["198.51.100.60".parse().unwrap()],
        }
    }

    fn shared() -> SharedEndpointData {
        SharedEndpointData {
            shadowsocks_port_ranges: vec![(51900, 51949)],
        }
    }

    fn endpoint<'a>(
        caps: &'a Capabilities,
        shared: &'a SharedEndpointData,
        ipv6: bool,
    ) -> RelayEndpoint<'a> {
        RelayEndpoint {
            ipv4: Some(RELAY_V4),
            ipv6: ipv6.then_some(RELAY_V6),
            public_key: [9u8; 32],
            wireguard_port: 4321,
            capabilities: caps,
            shared,
        }
    }

    #[test]
    fn parses_every_setting_and_rejects_unknown_ones() {
        for setting in Setting::ALL {
            assert_eq!(Setting::parse(setting.as_str()), Some(setting));
            assert_eq!(
                Setting::parse(&setting.as_str().to_uppercase()),
                Some(setting)
            );
        }
        assert_eq!(Setting::parse(" QUIC "), Some(Setting::Quic));
        for unknown in ["", "none", "udp-over-tcp", "obfs4", "shadowsocks2", "of"] {
            assert_eq!(Setting::parse(unknown), None, "{unknown:?}");
        }
        assert!(Setting::expected().contains("\"udp2tcp\""));
        assert!(!Method::Lwo.encapsulates());
        assert!(Method::Quic.encapsulates() && Method::Udp2Tcp.encapsulates());
    }

    #[test]
    fn obfuscator_endpoints_follow_mullvads_ports() {
        let caps = full_caps();
        let shared = shared();
        let relay = endpoint(&caps, &shared, true);

        for _ in 0..20 {
            let Obfuscator::Udp2Tcp { endpoint } =
                relay.obfuscator(Method::Udp2Tcp, IpFamily::V4).unwrap()
            else {
                panic!("udp2tcp");
            };
            assert_eq!(endpoint.ip(), IpAddr::V4(RELAY_V4));
            assert!(UDP2TCP_PORTS.contains(&endpoint.port()));
        }
        let udp2tcp6 = relay.obfuscator(Method::Udp2Tcp, IpFamily::V6).unwrap();
        assert_eq!(udp2tcp6.endpoint().ip(), IpAddr::V6(RELAY_V6));

        // LWO uses the WireGuard address and port and the relay's key.
        let lwo = relay.obfuscator(Method::Lwo, IpFamily::V4).unwrap();
        assert_eq!(lwo.endpoint(), SocketAddr::from((RELAY_V4, 4321)));
        assert!(lwo.depends_on_client_key());
        let Obfuscator::Lwo {
            server_public_key,
            version,
            ..
        } = &lwo
        else {
            panic!("lwo");
        };
        assert_eq!(*server_public_key, [9u8; 32]);
        assert_eq!(*version, LwoVersion::V1);

        // QUIC uses its own addresses on port 443.
        let quic4 = relay.obfuscator(Method::Quic, IpFamily::V4).unwrap();
        assert_eq!(quic4.endpoint(), "203.0.113.50:443".parse().unwrap());
        let quic6 = relay.obfuscator(Method::Quic, IpFamily::V6).unwrap();
        assert_eq!(quic6.endpoint(), "[2001:db8::50]:443".parse().unwrap());
        assert!(!quic6.depends_on_client_key());
        let Obfuscator::Quic { target, .. } = &quic6 else {
            panic!("quic");
        };
        assert_eq!(*target, "127.0.0.1:51820".parse().unwrap());
        assert!(
            !format!("{quic6:?}").contains("test-token"),
            "the token is never logged"
        );

        // Shadowsocks prefers the dedicated address (any port), and falls
        // back to the WireGuard address on the designated ports.
        let ss4 = relay.obfuscator(Method::Shadowsocks, IpFamily::V4).unwrap();
        assert_eq!(
            ss4.endpoint().ip(),
            "198.51.100.60".parse::<IpAddr>().unwrap()
        );
        assert_ne!(ss4.endpoint().port(), 0);
        let ss6 = relay.obfuscator(Method::Shadowsocks, IpFamily::V6).unwrap();
        assert_eq!(ss6.endpoint().ip(), IpAddr::V6(RELAY_V6));
        let Obfuscator::Shadowsocks { target, .. } = &ss6 else {
            panic!("shadowsocks");
        };
        assert_eq!(*target, "[::1]:51820".parse().unwrap());
        assert!((51900..=51949).contains(&ss6.endpoint().port()));
    }

    /// Relay-hosted Shadowsocks as Mullvad's relay selector picks it
    /// (`ShadowsocksEndpoints::random_endpoint`): a dedicated
    /// `shadowsocks_extra_addr_in` address of the family with any port,
    /// else the WireGuard address of the family on a port from
    /// `shadowsocks_port_ranges`; the server forwards to the relay's own
    /// WireGuard port on loopback of the same family.
    #[test]
    fn relay_hosted_shadowsocks_follows_mullvads_selection() {
        let target = |obfuscator: &Obfuscator| match obfuscator {
            Obfuscator::Shadowsocks { target, .. } => *target,
            other => panic!("not Shadowsocks: {other:?}"),
        };
        let v6_extra: IpAddr = "2001:db8::60".parse().unwrap();
        let v4_extra: IpAddr = "198.51.100.60".parse().unwrap();

        // Dedicated addresses of both families: always used, any port.
        let both = Capabilities {
            shadowsocks_extra: vec![v4_extra, v6_extra],
            ..Capabilities::default()
        };
        let shared = shared();
        let relay = endpoint(&both, &shared, true);
        let mut ports = HashSet::new();
        for _ in 0..50 {
            let ss4 = relay.obfuscator(Method::Shadowsocks, IpFamily::V4).unwrap();
            assert_eq!(ss4.endpoint().ip(), v4_extra);
            assert_ne!(ss4.endpoint().port(), 0);
            ports.insert(ss4.endpoint().port());
            assert_eq!(target(&ss4), "127.0.0.1:51820".parse().unwrap());
            let ss6 = relay.obfuscator(Method::Shadowsocks, IpFamily::V6).unwrap();
            assert_eq!(ss6.endpoint().ip(), v6_extra);
            assert_eq!(target(&ss6), "[::1]:51820".parse().unwrap());
        }
        assert!(
            ports.iter().any(|port| !(51900..=51949).contains(port)),
            "dedicated addresses are not limited to the port ranges"
        );

        // No dedicated address: the WireGuard address on the designated
        // ports, per family.
        let none = Capabilities::default();
        let relay = endpoint(&none, &shared, true);
        assert_eq!(
            relay.method_addresses(Method::Shadowsocks),
            Some((Some(RELAY_V4), Some(RELAY_V6)))
        );
        for family in [IpFamily::V4, IpFamily::V6] {
            let ss = relay.obfuscator(Method::Shadowsocks, family).unwrap();
            assert_eq!(Some(ss.endpoint().ip()), relay.relay_ip(family));
            assert!((51900..=51949).contains(&ss.endpoint().port()));
            assert_eq!(target(&ss), relay_local_target(family));
        }

        // Without port ranges only the dedicated addresses count: a relay
        // whose only dedicated address is IPv4 has no IPv6 Shadowsocks.
        let no_ranges = SharedEndpointData::default();
        let v4_only = Capabilities {
            shadowsocks_extra: vec![v4_extra],
            ..Capabilities::default()
        };
        let relay = endpoint(&v4_only, &no_ranges, true);
        assert_eq!(
            relay.method_addresses(Method::Shadowsocks),
            Some((Some(Ipv4Addr::new(198, 51, 100, 60)), None))
        );
        assert!(relay
            .obfuscator(Method::Shadowsocks, IpFamily::V6)
            .is_none());

        // A relay without IPv6 and no dedicated IPv6 address: none over IPv6.
        let relay = endpoint(&none, &shared, false);
        assert!(relay
            .obfuscator(Method::Shadowsocks, IpFamily::V6)
            .is_none());
        assert!(relay
            .obfuscator(Method::Shadowsocks, IpFamily::V4)
            .is_some());
    }

    /// The settings handed to Mullvad's transport carry the chosen endpoint
    /// and the loopback target, and its own overhead computation (fixed
    /// AES-256-GCM cipher) matches the MTU budget for both families.
    #[test]
    fn shadowsocks_settings_match_the_mtu_budget() {
        for (family, overhead) in [
            (IpFamily::V4, SHADOWSOCKS_OVERHEAD_V4),
            (IpFamily::V6, SHADOWSOCKS_OVERHEAD_V6),
        ] {
            let obfuscator = Obfuscator::Shadowsocks {
                endpoint: "203.0.113.5:51900".parse().unwrap(),
                target: relay_local_target(family),
            };
            let tunnel_obfuscation::Settings::Shadowsocks(settings) =
                obfuscator.settings([1u8; 32]).unwrap()
            else {
                panic!("shadowsocks settings");
            };
            assert_eq!(settings.shadowsocks_endpoint, obfuscator.endpoint());
            assert_eq!(settings.wireguard_endpoint, relay_local_target(family));
            assert_eq!(settings.packet_overhead(), overhead);
            assert!(obfuscator.method().encapsulates());
            assert!(!obfuscator.depends_on_client_key());
        }
    }

    #[test]
    fn missing_capabilities_produce_no_obfuscator() {
        let none = Capabilities::default();
        let no_shared = SharedEndpointData::default();
        let relay = endpoint(&none, &no_shared, false);
        assert!(relay.obfuscator(Method::Lwo, IpFamily::V4).is_none());
        assert!(relay.obfuscator(Method::Quic, IpFamily::V4).is_none());
        assert!(relay
            .obfuscator(Method::Shadowsocks, IpFamily::V4)
            .is_none());
        assert!(relay.method_addresses(Method::Lwo).is_none());
        assert!(relay.method_addresses(Method::Quic).is_none());
        assert!(relay.method_addresses(Method::Shadowsocks).is_none());
        // UDP-over-TCP runs on every relay, over the families it has.
        assert_eq!(
            relay.method_addresses(Method::Udp2Tcp),
            Some((Some(RELAY_V4), None))
        );
        assert!(relay.obfuscator(Method::Udp2Tcp, IpFamily::V6).is_none());

        // QUIC with only IPv6 addresses cannot be used over IPv4.
        let v6_quic = Capabilities {
            quic: Some(QuicCapability {
                ipv4: vec![],
                ..quic()
            }),
            ..Capabilities::default()
        };
        let relay = endpoint(&v6_quic, &no_shared, true);
        assert_eq!(
            relay.method_addresses(Method::Quic),
            Some((None, Some("2001:db8::50".parse().unwrap())))
        );
        assert!(relay.obfuscator(Method::Quic, IpFamily::V4).is_none());
        assert!(relay.obfuscator(Method::Quic, IpFamily::V6).is_some());
    }

    #[test]
    fn race_follows_mullvads_order_and_interleaves_families() {
        let caps = full_caps();
        let shared = shared();
        let relay = endpoint(&caps, &shared, true);
        let methods = |candidates: &[Candidate]| -> Vec<(Option<&'static str>, bool)> {
            candidates
                .iter()
                .map(|c| (c.method().map(Method::as_str), c.endpoint().is_ipv6()))
                .collect()
        };

        let v4 = race_candidates(&relay, &[IpFamily::V4]);
        assert_eq!(v4[0], Candidate::Direct(SocketAddr::from((RELAY_V4, 4321))));
        assert_eq!(
            methods(&v4),
            [
                (None, false),
                (Some("lwo"), false),
                (Some("shadowsocks"), false),
                (Some("quic"), false),
                (Some("udp2tcp"), false),
            ]
        );

        let both = race_candidates(&relay, &[IpFamily::V4, IpFamily::V6]);
        assert_eq!(
            methods(&both),
            [
                (None, false),
                (Some("lwo"), false),
                (Some("lwo"), true),
                (Some("shadowsocks"), false),
                (Some("shadowsocks"), true),
                (Some("quic"), false),
                (Some("quic"), true),
                (Some("udp2tcp"), false),
                (Some("udp2tcp"), true),
            ]
        );

        // IPv6 only: plain WireGuard over IPv6 first.
        let v6 = race_candidates(&relay, &[IpFamily::V6]);
        assert_eq!(v6[0], Candidate::Direct(SocketAddr::from((RELAY_V6, 4321))));
        assert!(v6.iter().all(|c| c.endpoint().is_ipv6()));

        // A relay with nothing but UDP-over-TCP still races it.
        let bare = Capabilities::default();
        let none = SharedEndpointData::default();
        let relay = endpoint(&bare, &none, false);
        assert_eq!(
            methods(&race_candidates(&relay, &[IpFamily::V4, IpFamily::V6])),
            [(None, false), (Some("udp2tcp"), false)]
        );
    }

    #[test]
    fn interleave_keeps_mullvads_semantics_for_uneven_lists() {
        assert_eq!(
            interleave(vec![vec![1, 3, 5, 6], vec![2, 4]]),
            [1, 2, 3, 4, 5, 6]
        );
        assert_eq!(interleave(vec![vec![], vec![1, 2]]), [1, 2]);
        assert!(interleave::<u8>(vec![]).is_empty());
    }

    #[test]
    fn random_port_stays_inside_ranges() {
        let ranges = [(51900, 51949), (9, 8), (0, 0)];
        let mut seen = HashSet::new();
        for _ in 0..500 {
            let port = random_port(&ranges).unwrap();
            assert!((51900..=51949).contains(&port));
            seen.insert(port);
        }
        assert!(seen.len() > 10);
        assert_eq!(random_port(&[]), None);
        assert_eq!(random_port(&[(9, 8)]), None);
        assert_eq!(random_port(&[(65535, 65535)]), Some(65535));
    }

    #[test]
    fn quic_tokens_with_a_bearer_prefix_are_rejected() {
        let obfuscator = Obfuscator::Quic {
            endpoint: "203.0.113.50:443".parse().unwrap(),
            hostname: "aa-one-wg-001.relays.example".to_string(),
            token: "Bearer abc".to_string(),
            target: relay_local_target(IpFamily::V4),
        };
        assert!(obfuscator.settings([1u8; 32]).is_err());
    }

    #[test]
    fn identify_maps_the_selection_back_to_its_candidate() {
        let caps = full_caps();
        let shared = shared();
        let relay = endpoint(&caps, &shared, true);
        let candidates = race_candidates(&relay, &[IpFamily::V4, IpFamily::V6]);
        for candidate in &candidates {
            let transport = match candidate {
                Candidate::Direct(endpoint) => multiplexer::Transport::Direct(*endpoint),
                Candidate::Obfuscated(obfuscator) => {
                    multiplexer::Transport::Obfuscated(obfuscator.settings([1u8; 32]).unwrap())
                }
            };
            assert_eq!(identify(&candidates, &transport).as_ref(), Some(candidate));
        }
        let stranger = multiplexer::Transport::Direct("192.0.2.99:1".parse().unwrap());
        assert_eq!(identify(&candidates, &stranger), None);
    }

    /// UDP-over-TCP framing on the wire: a 2-byte big-endian length, then
    /// the datagram, in both directions (Mullvad's `udp-over-tcp` format).
    #[tokio::test]
    async fn udp2tcp_frames_datagrams_with_a_length_prefix() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let obfuscator = Obfuscator::Udp2Tcp {
            endpoint: listener.local_addr().unwrap(),
        };
        let pin = PeerPin::default();
        let (endpoint, task) = start_single(&obfuscator, [1u8; 32], pin.clone())
            .await
            .unwrap();
        let wireguard = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        pin.set(wireguard.local_addr().unwrap());
        wireguard.send_to(&[1, 2, 3], endpoint).await.unwrap();

        let (mut stream, _) = tokio::time::timeout(Duration::from_secs(5), listener.accept())
            .await
            .unwrap()
            .unwrap();
        let mut framed = [0u8; 5];
        stream.read_exact(&mut framed).await.unwrap();
        assert_eq!(framed, [0, 3, 1, 2, 3]);

        stream.write_all(&[0, 2, 9, 8]).await.unwrap();
        let mut buffer = [0u8; 16];
        let (size, from) =
            tokio::time::timeout(Duration::from_secs(5), wireguard.recv_from(&mut buffer))
                .await
                .unwrap()
                .unwrap();
        assert_eq!(&buffer[..size], &[9, 8]);
        assert_eq!(from, endpoint);

        // Dropping the task closes the TCP connection.
        drop(task);
        let mut rest = [0u8; 1];
        let read = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut rest))
            .await
            .expect("the stream closes after teardown");
        assert!(matches!(read, Ok(0) | Err(_)));
    }

    /// LWO v1 on the wire: the WireGuard header is XORed with the relay's
    /// key, byte 1 carries the obfuscation bit, the payload is untouched,
    /// and replies are deobfuscated with the client key.
    #[tokio::test]
    async fn lwo_obfuscates_headers_on_the_wire() {
        use tunnel_obfuscation::lwo;
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server_key = [0x5au8; 32];
        let client_key = [0xa5u8; 32];
        let obfuscator = Obfuscator::Lwo {
            endpoint: server.local_addr().unwrap(),
            server_public_key: server_key,
            version: LwoVersion::V1,
        };
        let pin = PeerPin::default();
        let (endpoint, _task) = start_single(&obfuscator, client_key, pin.clone())
            .await
            .unwrap();
        let wireguard = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        pin.set(wireguard.local_addr().unwrap());

        // A WireGuard data packet: type 4, 32 bytes of header and tag, payload.
        let mut packet = vec![0u8; 32 + 40];
        packet[0] = 4;
        packet[4..]
            .iter_mut()
            .enumerate()
            .for_each(|(i, b)| *b = i as u8);
        wireguard.send_to(&packet, endpoint).await.unwrap();

        let mut buffer = vec![0u8; 256];
        let (size, client) =
            tokio::time::timeout(Duration::from_secs(5), server.recv_from(&mut buffer))
                .await
                .unwrap()
                .unwrap();
        assert_eq!(size, packet.len());
        assert_ne!(&buffer[..16], &packet[..16], "the header is obfuscated");
        assert_eq!(buffer[1] & 0x80, 0x80, "byte 1 marks LWO");
        assert_eq!(&buffer[32..size], &packet[32..], "the payload is untouched");
        lwo::deobfuscate(&mut buffer[..size], &server_key);
        assert_eq!(&buffer[..size], &packet[..]);

        let mut reply = packet.clone();
        reply[40] = 0xee;
        let mut wire = reply.clone();
        lwo::obfuscate(&mut rand::rng(), &mut wire, &client_key);
        server.send_to(&wire, client).await.unwrap();
        let (size, _) =
            tokio::time::timeout(Duration::from_secs(5), wireguard.recv_from(&mut buffer))
                .await
                .unwrap()
                .unwrap();
        assert_eq!(&buffer[..size], &reply[..]);
    }

    #[tokio::test]
    async fn race_needs_candidates_and_stops_when_dropped() {
        assert!(start_race(
            vec![],
            [1u8; 32],
            Duration::from_secs(1),
            PeerPin::default()
        )
        .await
        .is_err());

        // A race whose only candidate is a silent UDP socket.
        let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let pin = PeerPin::default();
        let mut race = start_race(
            vec![Candidate::Direct(silent.local_addr().unwrap())],
            [1u8; 32],
            Duration::from_millis(200),
            pin.clone(),
        )
        .await
        .unwrap();
        let port = race.endpoint.port();
        assert!(UdpSocket::bind(("127.0.0.1", port)).await.is_err());
        assert!(!race.relay_finished());
        // Something must enter the race for it to time out.
        let wireguard = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        pin.set(wireguard.local_addr().unwrap());
        wireguard.send_to(&[1u8; 148], race.endpoint).await.unwrap();
        let error = race.winner().await.unwrap_err();
        assert!(format!("{error:#}").contains("answered"), "{error:#}");

        drop(race);
        let mut released = false;
        for _ in 0..2000 {
            tokio::time::sleep(Duration::from_millis(5)).await;
            if UdpSocket::bind(("127.0.0.1", port)).await.is_ok() {
                released = true;
                break;
            }
        }
        assert!(released, "dropping the race stops its relay");
    }

    #[tokio::test]
    async fn dropping_relay_task_stops_the_relay() {
        // Relay-hosted Shadowsocks on a documentation address; nothing is
        // sent because no client writes to the loopback port.
        let obfuscator = Obfuscator::Shadowsocks {
            endpoint: "192.0.2.10:51900".parse().unwrap(),
            target: relay_local_target(IpFamily::V4),
        };
        let (endpoint, task) = start_single(&obfuscator, [1u8; 32], PeerPin::default())
            .await
            .expect("relay");
        let port = endpoint.port();
        assert!(
            UdpSocket::bind(("127.0.0.1", port)).await.is_err(),
            "the running relay owns its loopback port"
        );

        drop(task);
        // The aborted task drops its socket on the runtime's next turn.
        let mut released = false;
        for _ in 0..2000 {
            tokio::time::sleep(Duration::from_millis(5)).await;
            if UdpSocket::bind(("127.0.0.1", port)).await.is_ok() {
                released = true;
                break;
            }
        }
        assert!(released, "dropping the RelayTask must stop the relay");
    }
}
