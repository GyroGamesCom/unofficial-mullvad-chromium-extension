use crate::dns::MullvadDns;
use crate::multihop::{EntryTunnel, DEFAULT_ENTRY_MTU, DEFAULT_EXIT_MTU};
use crate::netstack::{NetStack, TcpConnection, Tunnel, IPV6_MIN_MTU};
use crate::obfuscation::{self, Candidate, LwoVersion, Method, Obfuscator, Race};
use crate::socks;
use crate::state::{Device, RelayInfo};
use crate::transport::{self, IpFamily, PeerPin, RelayTask};
use crate::wg::{self, TimerParams};
use anyhow::{anyhow, Context, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use wireguard_netstack::WireGuardConfig;

/// WireGuard port of the exit relay in a multihop circuit. Fixed, as in
/// Mullvad's client (`WIREGUARD_EXIT_PORT` in `mullvad-relay-selector`'s
/// `detailer.rs` at the pinned revision): exits accept connections from
/// entry relays on this port whatever port range the user picked for the
/// entry.
pub(crate) const MULTIHOP_EXIT_PORT: u16 = 51820;

/// Tunnel MTU of a plain single-hop connection.
pub const SINGLE_HOP_MTU: u16 = 1380;

/// Options shared by every kind of connection.
#[derive(Debug, Clone, Copy)]
pub struct ConnectParams {
    pub proxy_port: u16,
    pub handshake_timeout: Duration,
    pub dns_server: Ipv4Addr,
    pub dns_block_mask: u8,
    /// Family used to reach the first relay. A race may end up on the other
    /// family; the manager reports what was used.
    pub outer: IpFamily,
    /// The requested `obfuscation` setting, for reporting.
    pub setting: obfuscation::Setting,
    /// Whether this connection is `auto`'s fallback after plain WireGuard
    /// failed, for reporting.
    pub fallback: bool,
}

/// How the first hop is reached, decided by the host from the relay list.
#[derive(Debug, Clone)]
pub enum OuterPlan {
    /// Plain WireGuard to the relay's address (in `ConnectParams::outer`)
    /// on `port`.
    Plain { port: u16 },
    /// One of Mullvad's obfuscation services on the relay (Shadowsocks,
    /// UDP-over-TCP, QUIC, LWO).
    Single(Obfuscator),
    /// `auto`'s race of these candidates, in priority order.
    Race(Vec<Candidate>),
}

impl OuterPlan {
    /// Whether the first hop may be wrapped in extra bytes per datagram, so
    /// the tunnels need the smaller "obfuscated" MTUs. A race has to fit
    /// its largest candidate, as in Mullvad's client.
    pub fn encapsulates(&self) -> bool {
        match self {
            Self::Plain { .. } => false,
            Self::Race(_) => true,
            Self::Single(obfuscator) => obfuscator.method().encapsulates(),
        }
    }

    /// The WireGuard timers of the first hop's peer (the single-hop relay or
    /// the multihop entry, and the PSK negotiation with it): LWO v2's
    /// randomised timers when the plan is LWO v2, the standard ones
    /// otherwise. As in Mullvad's client this keys off an explicit LWO v2
    /// obfuscator only, not a race that LWO happens to win, and never
    /// applies to the multihop exit.
    pub fn timer_params(&self) -> Option<TimerParams> {
        match self {
            Self::Single(Obfuscator::Lwo {
                version: LwoVersion::V2,
                ..
            }) => Some(wg::lwo_v2_timer_params()),
            _ => None,
        }
    }

    /// Tunnel MTUs: (single hop, multihop entry, multihop exit).
    pub fn mtus(&self) -> (u16, u16, u16) {
        if self.encapsulates() {
            (
                obfuscation::SINGLE_MTU,
                obfuscation::MULTIHOP_ENTRY_MTU,
                obfuscation::MULTIHOP_EXIT_MTU,
            )
        } else {
            (SINGLE_HOP_MTU, DEFAULT_ENTRY_MTU, DEFAULT_EXIT_MTU)
        }
    }
}

/// What carried the first hop of the current connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OuterReport {
    /// The obfuscation method, `None` for plain WireGuard.
    pub method: Option<Method>,
    /// The family of the connection that leaves this computer.
    pub family: IpFamily,
    /// The port of the obfuscation service (TCP for UDP-over-TCP).
    pub port: Option<u16>,
    pub setting: obfuscation::Setting,
    pub fallback: bool,
}

pub struct TunnelManager {
    tunnel: Option<Tunnel>,
    entry: Option<EntryTunnel>,
    listener: Option<JoinHandle<()>>,
    /// The outer path (loopback relays, obfuscation transports), if any.
    /// Dropping it stops all of them.
    outer: Option<OuterPath>,
    report: Option<OuterReport>,
    proxy_port: Option<u16>,
    relay: Option<RelayInfo>,
    entry_relay: Option<RelayInfo>,
    tunnel_ipv6: bool,
    dns_server: Ipv4Addr,
    dns_block_mask: u8,
    /// The SOCKS5 listening socket, bound once per `connect` (see
    /// [`TunnelManager::prepare_proxy`]) and kept across its attempts.
    proxy_socket: Option<ProxySocket>,
    /// Why the last connection died on its own, until the next connect or
    /// disconnect.
    failure: Option<String>,
}

/// The SOCKS5 listening socket of a `connect`.
enum ProxySocket {
    /// Bound and listening, not yet registered with the runtime
    /// ([`TunnelManager::prepare_proxy`] also runs outside one).
    Bound(std::net::TcpListener),
    /// Registered with the runtime; each attempt's server holds a clone.
    Listening(Arc<TcpListener>),
}

impl TunnelManager {
    pub fn new() -> Self {
        Self {
            tunnel: None,
            entry: None,
            listener: None,
            outer: None,
            report: None,
            proxy_port: None,
            relay: None,
            entry_relay: None,
            tunnel_ipv6: false,
            dns_server: crate::dns::DEFAULT_DNS_SERVER,
            dns_block_mask: 0,
            proxy_socket: None,
            failure: None,
        }
    }

    pub fn is_connected(&self) -> bool {
        self.tunnel.is_some()
    }

    /// Bind the SOCKS5 port for the next connection and return it. The
    /// socket is bound here once and used by every attempt, so the port
    /// cannot be taken by another process between choosing and binding it
    /// (see [`bind_proxy_listener`]).
    pub fn prepare_proxy(&mut self) -> Result<u16> {
        let listener = bind_proxy_listener(0)?;
        let port = listener.local_addr()?.port();
        self.proxy_socket = Some(ProxySocket::Bound(listener));
        Ok(port)
    }

    /// The SOCKS5 listener for a connection attempt: the prepared socket
    /// (or, without one, a new socket on `port`), registered with the
    /// runtime on first use and shared by every later attempt.
    ///
    /// The socket is never duplicated. A listener made from a `try_clone`
    /// of it does not work on Windows: the runtime is not told about new
    /// connections on the duplicate, so `accept` returned only when the
    /// *next* connection arrived and the browser's requests went unanswered.
    fn proxy_listener(&mut self, port: u16) -> std::io::Result<Arc<TcpListener>> {
        let listener = match self.proxy_socket.take() {
            Some(ProxySocket::Listening(listener)) => listener,
            Some(ProxySocket::Bound(socket)) => Arc::new(TcpListener::from_std(socket)?),
            None => Arc::new(TcpListener::from_std(bind_proxy_listener(port)?)?),
        };
        self.proxy_socket = Some(ProxySocket::Listening(listener.clone()));
        Ok(listener)
    }

    /// Check whether the connection is still alive. When one of its tasks
    /// has died (the WireGuard loops, the stack, the outer transport or the
    /// SOCKS5 server), everything is torn down and the reason is kept for
    /// [`TunnelManager::failure`]. Returns the reason when it just failed.
    pub async fn check_health(&mut self) -> Option<String> {
        let tunnel = self.tunnel.as_ref()?;
        let reason = if tunnel.health().is_dead() {
            tunnel.health().reason()
        } else if let Some(reason) = self.entry.as_ref().and_then(EntryTunnel::failure) {
            Some(reason)
        } else if self.outer.as_ref().is_some_and(OuterPath::stopped) {
            Some("the outer transport to the relay stopped".to_string())
        } else if self.listener.as_ref().is_some_and(JoinHandle::is_finished) {
            Some("the SOCKS5 proxy stopped".to_string())
        } else {
            None
        }?;
        self.disconnect().await;
        self.failure = Some(reason.clone());
        Some(reason)
    }

    /// Why the last connection failed on its own, if it did (cleared by the
    /// next connect or disconnect).
    pub fn failure(&self) -> Option<&str> {
        self.failure.as_deref()
    }

    #[cfg(test)]
    pub fn fail_for_tests(&mut self, reason: &str) {
        self.failure = Some(reason.to_string());
    }

    pub fn is_multihop(&self) -> bool {
        self.entry.is_some()
    }

    pub fn proxy_port(&self) -> Option<u16> {
        self.proxy_port
    }

    pub fn relay(&self) -> Option<&RelayInfo> {
        self.relay.as_ref()
    }

    pub fn entry_relay(&self) -> Option<&RelayInfo> {
        self.entry_relay.as_ref()
    }

    /// The obfuscation method carrying the first hop, while connected.
    pub fn obfuscation(&self) -> Option<&'static str> {
        self.report
            .as_ref()
            .and_then(|report| report.method)
            .map(Method::as_str)
    }

    /// What carried the first hop, while connected.
    pub fn outer_report(&self) -> Option<&OuterReport> {
        self.report.as_ref()
    }

    /// Family of the connection to the first relay, while connected.
    pub fn outer_family(&self) -> Option<IpFamily> {
        self.report.as_ref().map(|report| report.family)
    }

    /// Whether the tunnel carries IPv6.
    pub fn tunnel_ipv6(&self) -> bool {
        self.tunnel_ipv6
    }

    pub fn dns_server(&self) -> Ipv4Addr {
        self.dns_server
    }

    pub fn dns_block_mask(&self) -> u8 {
        self.dns_block_mask
    }

    fn clear_outer(&mut self) {
        // Dropping the outer path aborts its relays and transports.
        self.outer = None;
        self.report = None;
    }

    /// Connect to a single relay through `plan`, optionally with a
    /// quantum-resistant PSK.
    pub async fn connect_single_hop(
        &mut self,
        device: &Device,
        relay: RelayInfo,
        plan: OuterPlan,
        quantum_resistant: bool,
        params: &ConnectParams,
    ) -> Result<()> {
        self.clear_outer();
        self.failure = None;
        let (mtu, _, _) = plan.mtus();
        let timers = plan.timer_params();
        let device_public = device_public_key(device)?;
        // Every early return below drops the outer path, which stops its
        // relays and transports.
        let mut outer = OuterPath::open(
            &relay,
            &plan,
            params.outer,
            device_public,
            params.handshake_timeout,
        )
        .await?;

        let (key, psk) = if quantum_resistant {
            let material = negotiate_hop_psk(
                device,
                &relay,
                outer.endpoint,
                mtu,
                params.handshake_timeout,
                timers.clone(),
                Some(&outer.pin),
                "relay",
            )
            .await?;
            outer.settle().await?;
            outer
                .rekey(public_key_of(material.ephemeral_private_key))
                .await?;
            (Some(material.ephemeral_private_key), Some(material.psk))
        } else {
            (None, None)
        };

        let config = build_config(device, &relay, outer.endpoint, key, psk, mtu)?;
        let ipv6 = device_tunnel_ipv6(device, mtu);
        let tunnel = Tunnel::connect(
            config,
            ipv6,
            params.handshake_timeout,
            timers,
            Some(&outer.pin),
        )
        .await
        .context(if quantum_resistant {
            "ephemeral WireGuard handshake failed"
        } else {
            "WireGuard handshake failed"
        })?;
        if let Err(error) = outer.settle().await {
            tunnel.shutdown().await;
            return Err(error);
        }
        self.install_tunnel(tunnel, relay, params).await?;

        self.report = Some(outer.report(params));
        self.outer = Some(outer);
        self.entry_relay = None;
        Ok(())
    }

    /// Connect through an entry relay to an exit relay.
    ///
    /// The exit tunnel's UDP endpoint is redirected to a loopback relay. The
    /// entry tunnel carries those datagrams to the real exit relay, exactly
    /// like Mullvad's userspace multihop. The outer transport (`plan`:
    /// IPv6, Shadowsocks, UDP-over-TCP, QUIC, LWO or a race) and its timers
    /// apply to the entry; the exit is reached over IPv4 inside the entry
    /// tunnel with standard timers. The browser's traffic (both families)
    /// uses the exit tunnel.
    ///
    /// Teardown on failure: the outer path stops when dropped, and once the
    /// entry tunnel is up every later failure shuts it down explicitly
    /// before the error is returned.
    pub async fn connect_multihop(
        &mut self,
        device: &Device,
        entry_relay: RelayInfo,
        exit_relay: RelayInfo,
        plan: OuterPlan,
        quantum_resistant: bool,
        params: &ConnectParams,
    ) -> Result<()> {
        self.clear_outer();
        self.failure = None;

        // Validate both relays before anything is started, so bad relay data
        // never leaves a half-built circuit behind.
        let exit_ip = relay_ipv4(&exit_relay, "exit relay")?;
        let (_, entry_mtu, exit_mtu) = plan.mtus();
        let entry_timers = plan.timer_params();
        let device_public = device_public_key(device)?;
        let mut outer = OuterPath::open(
            &entry_relay,
            &plan,
            params.outer,
            device_public,
            params.handshake_timeout,
        )
        .await
        .context("entry relay")?;

        let (entry_key, entry_psk) = if quantum_resistant {
            let material = negotiate_hop_psk(
                device,
                &entry_relay,
                outer.endpoint,
                entry_mtu,
                params.handshake_timeout,
                entry_timers.clone(),
                Some(&outer.pin),
                "entry",
            )
            .await?;
            outer.settle().await?;
            outer
                .rekey(public_key_of(material.ephemeral_private_key))
                .await?;
            (Some(material.ephemeral_private_key), Some(material.psk))
        } else {
            (None, None)
        };

        let mut entry = EntryTunnel::connect_with_keys(
            device,
            &entry_relay,
            outer.endpoint,
            entry_mtu,
            params.handshake_timeout,
            entry_key,
            entry_psk,
            entry_timers,
            Some(&outer.pin),
        )
        .await
        .context("entry tunnel failed")?;

        // From here on the entry tunnel is up: shut it down on every error.
        if let Err(error) = outer.settle().await {
            entry.shutdown().await;
            return Err(error);
        }
        let exit = ExitHop {
            device,
            relay: &exit_relay,
            ip: exit_ip,
            mtu: exit_mtu,
            quantum_resistant,
            handshake_timeout: params.handshake_timeout,
            via: &entry_relay.hostname,
        };
        let tunnel = match exit.connect(&mut entry).await {
            Ok(tunnel) => tunnel,
            Err(error) => {
                entry.shutdown().await;
                return Err(error);
            }
        };
        if let Err(error) = self
            .install_tunnel(tunnel, exit_relay.clone(), params)
            .await
        {
            entry.shutdown().await;
            return Err(error);
        }

        self.entry = Some(entry);
        self.entry_relay = Some(entry_relay);
        self.report = Some(outer.report(params));
        self.outer = Some(outer);
        Ok(())
    }

    async fn install_tunnel(
        &mut self,
        tunnel: Tunnel,
        relay: RelayInfo,
        params: &ConnectParams,
    ) -> Result<()> {
        let netstack = tunnel.netstack();
        let dns = MullvadDns::new(netstack.clone(), params.dns_server);
        let listener = self
            .proxy_listener(params.proxy_port)
            .with_context(|| format!("failed to bind SOCKS5 port {}", params.proxy_port))?;
        let options = socks::ServeOptions {
            guard: Some(crate::peercred::PeerGuard::global()),
            dead: Some(tunnel.health()),
            ..socks::ServeOptions::default()
        };
        let listener_task =
            tokio::spawn(socks::serve_with(listener, netstack.clone(), dns, options));

        if let Err(error) = health_probe(netstack.clone()).await {
            listener_task.abort();
            tunnel.shutdown().await;
            return Err(error);
        }

        self.tunnel_ipv6 = netstack.has_ipv6();
        self.tunnel = Some(tunnel);
        self.listener = Some(listener_task);
        self.proxy_port = Some(params.proxy_port);
        self.relay = Some(relay);
        self.dns_server = params.dns_server;
        self.dns_block_mask = params.dns_block_mask;
        Ok(())
    }

    pub async fn disconnect(&mut self) {
        if let Some(listener) = self.listener.take() {
            listener.abort();
        }
        if let Some(tunnel) = self.tunnel.take() {
            tunnel.shutdown().await;
        }
        if let Some(entry) = self.entry.take() {
            entry.shutdown().await;
        }
        self.clear_outer();
        self.proxy_socket = None;
        self.failure = None;
        self.proxy_port = None;
        self.relay = None;
        self.entry_relay = None;
        self.tunnel_ipv6 = false;
        self.dns_server = crate::dns::DEFAULT_DNS_SERVER;
        self.dns_block_mask = 0;
    }
}

impl Drop for TunnelManager {
    fn drop(&mut self) {
        if let Some(listener) = self.listener.take() {
            listener.abort();
        }
        // `tunnel` and `entry` abort their tasks when dropped, and so does
        // `outer` (its RelayTasks).
    }
}

/// What carries the first hop's datagrams.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Carrier {
    /// Plain WireGuard to this relay address.
    Plain(SocketAddr),
    Obfuscated(Obfuscator),
    /// A race whose winner is not known yet.
    Racing,
}

/// How the WireGuard datagrams of the first hop leave this computer.
///
/// - IPv4, no obfuscation: straight from the WireGuard socket to the relay.
/// - IPv6, no obfuscation: through a loopback relay to `[ipv6]:port`
///   (the WireGuard socket is IPv4-only).
/// - Shadowsocks, UDP-over-TCP, QUIC, LWO: through a loopback relay into
///   Mullvad's transport for that method, which talks to the service on
///   the relay itself.
/// - `auto`'s race: through a loopback relay into Mullvad's multiplexer.
///
/// Every relay and transport lives in `tasks` / `race`; dropping the path
/// stops all of them, so nothing outlives a failed or closed connection.
struct OuterPath {
    /// The WireGuard peer endpoint to use.
    endpoint: SocketAddr,
    /// Loopback relays. Dropping them stops the relays and transports.
    tasks: Vec<RelayTask>,
    /// The running race, if the plan was one.
    race: Option<Race>,
    carrier: Carrier,
    /// The local WireGuard socket the loopback relays of this path serve.
    pin: PeerPin,
}

impl OuterPath {
    async fn open(
        relay: &RelayInfo,
        plan: &OuterPlan,
        family: IpFamily,
        client_public_key: [u8; 32],
        race_timeout: Duration,
    ) -> Result<Self> {
        let pin = PeerPin::default();
        match plan {
            OuterPlan::Plain { port } => match family {
                IpFamily::V4 => {
                    let endpoint = SocketAddr::from((relay_ipv4(relay, "relay")?, *port));
                    Ok(Self {
                        endpoint,
                        tasks: Vec::new(),
                        race: None,
                        carrier: Carrier::Plain(endpoint),
                        pin,
                    })
                }
                IpFamily::V6 => {
                    let target = SocketAddr::from((relay_ipv6(relay, "relay")?, *port));
                    let (endpoint, task) =
                        transport::start_direct_relay(target, pin.clone()).await?;
                    log::info!("IPv6 transport 127.0.0.1:{} -> {target}", endpoint.port());
                    Ok(Self {
                        endpoint,
                        tasks: vec![task],
                        race: None,
                        carrier: Carrier::Plain(target),
                        pin,
                    })
                }
            },
            OuterPlan::Single(obfuscator) => {
                let (endpoint, task) =
                    obfuscation::start_single(obfuscator, client_public_key, pin.clone()).await?;
                Ok(Self {
                    endpoint,
                    tasks: vec![task],
                    race: None,
                    carrier: Carrier::Obfuscated(obfuscator.clone()),
                    pin,
                })
            }
            OuterPlan::Race(candidates) => {
                let race = obfuscation::start_race(
                    candidates.clone(),
                    client_public_key,
                    race_timeout,
                    pin.clone(),
                )
                .await?;
                Ok(Self {
                    endpoint: race.endpoint,
                    tasks: Vec::new(),
                    race: Some(race),
                    carrier: Carrier::Racing,
                    pin,
                })
            }
        }
    }

    /// After a handshake went through a race, learn which candidate won.
    /// A no-op for every other path.
    async fn settle(&mut self) -> Result<()> {
        if self.carrier != Carrier::Racing {
            return Ok(());
        }
        let race = self
            .race
            .as_mut()
            .ok_or_else(|| anyhow!("the obfuscation race is gone"))?;
        let winner = race.winner().await?;
        log::info!(
            "auto obfuscation: {} won the race",
            winner.method().map_or("plain WireGuard", Method::label)
        );
        self.carrier = match winner {
            Candidate::Direct(endpoint) => Carrier::Plain(endpoint),
            Candidate::Obfuscated(obfuscator) => Carrier::Obfuscated(obfuscator),
        };
        Ok(())
    }

    /// Switch to a new WireGuard client key (the ephemeral key of a
    /// quantum-resistant negotiation). Transports that depend on the key
    /// (LWO) are rebuilt; the old ones stop when replaced.
    async fn rekey(&mut self, client_public_key: [u8; 32]) -> Result<()> {
        let Carrier::Obfuscated(obfuscator) = &self.carrier else {
            return Ok(());
        };
        if !obfuscator.depends_on_client_key() {
            return Ok(());
        }
        // The new relay serves the same (pinned) tunnel socket.
        let (endpoint, task) =
            obfuscation::start_single(obfuscator, client_public_key, self.pin.clone()).await?;
        self.endpoint = endpoint;
        self.tasks = vec![task];
        self.race = None;
        Ok(())
    }

    /// Whether a relay or transport of this path has stopped.
    fn stopped(&self) -> bool {
        self.tasks.iter().any(RelayTask::is_finished)
            || self.race.as_ref().is_some_and(Race::relay_finished)
    }

    fn report(&self, params: &ConnectParams) -> OuterReport {
        let (method, address, port) = match &self.carrier {
            Carrier::Plain(address) => (None, Some(*address), None),
            Carrier::Obfuscated(obfuscator) => (
                Some(obfuscator.method()),
                Some(obfuscator.endpoint()),
                Some(obfuscator.endpoint().port()),
            ),
            Carrier::Racing => (None, None, None),
        };
        OuterReport {
            method,
            family: match address {
                Some(SocketAddr::V4(_)) => IpFamily::V4,
                Some(SocketAddr::V6(_)) => IpFamily::V6,
                None => params.outer,
            },
            port,
            setting: params.setting,
            fallback: params.fallback,
        }
    }
}

/// The X25519 public key for `private`.
fn public_key_of(private: [u8; 32]) -> [u8; 32] {
    x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(private)).to_bytes()
}

/// The device's WireGuard public key (LWO and the race need it).
fn device_public_key(device: &Device) -> Result<[u8; 32]> {
    Ok(public_key_of(decode_key(&device.private_key)?))
}

/// Parse a relay's IPv4 address. `what` names the relay in the error.
fn relay_ipv4(relay: &RelayInfo, what: &str) -> Result<Ipv4Addr> {
    relay
        .ipv4
        .as_deref()
        .ok_or_else(|| anyhow!("{what} has no IPv4 address"))?
        .parse()
        .map_err(|_| anyhow!("invalid {what} IPv4 address"))
}

/// Parse a relay's IPv6 address. `what` names the relay in the error.
fn relay_ipv6(relay: &RelayInfo, what: &str) -> Result<Ipv6Addr> {
    relay
        .ipv6
        .as_deref()
        .ok_or_else(|| anyhow!("{what} has no IPv6 address"))?
        .parse()
        .map_err(|_| anyhow!("invalid {what} IPv6 address"))
}

/// The exit side of a multihop circuit, built on top of a running entry.
struct ExitHop<'a> {
    device: &'a Device,
    relay: &'a RelayInfo,
    ip: Ipv4Addr,
    mtu: u16,
    quantum_resistant: bool,
    handshake_timeout: Duration,
    via: &'a str,
}

impl ExitHop<'_> {
    /// Start the entry's loopback relay to the exit and connect the exit
    /// tunnel through it. The caller owns the entry and shuts it down if
    /// this fails.
    async fn connect(&self, entry: &mut EntryTunnel) -> Result<Tunnel> {
        let exit_endpoint = SocketAddr::from((self.ip, MULTIHOP_EXIT_PORT));
        let (relay_port, pin) = entry
            .start_relay(exit_endpoint)
            .await
            .context("failed to start multihop relay")?;
        log::info!(
            "multihop relay 127.0.0.1:{relay_port} -> {}:{MULTIHOP_EXIT_PORT} via {}",
            self.ip,
            self.via
        );
        let local_endpoint = SocketAddr::from((Ipv4Addr::LOCALHOST, relay_port));

        let (exit_key, exit_psk) = if self.quantum_resistant {
            let material = negotiate_hop_psk(
                self.device,
                self.relay,
                local_endpoint,
                self.mtu,
                self.handshake_timeout,
                None,
                Some(&pin),
                "exit",
            )
            .await?;
            (Some(material.ephemeral_private_key), Some(material.psk))
        } else {
            (None, None)
        };

        let config = build_config(
            self.device,
            self.relay,
            local_endpoint,
            exit_key,
            exit_psk,
            self.mtu,
        )?;
        Tunnel::connect(
            config,
            device_tunnel_ipv6(self.device, self.mtu),
            self.handshake_timeout,
            None,
            Some(&pin),
        )
        .await
        .context("exit WireGuard handshake failed")
    }
}

#[allow(clippy::too_many_arguments)]
/// Negotiate a quantum-resistant PSK with the relay reached at `endpoint`
/// over a short-lived parent tunnel (IPv4 inside the tunnel only). `timers`
/// are the hop's WireGuard timers (Mullvad's client gives the negotiation
/// with an LWO v2 entry the same randomised timers as the tunnel).
async fn negotiate_hop_psk(
    device: &Device,
    relay: &RelayInfo,
    endpoint: SocketAddr,
    mtu: u16,
    handshake_timeout: Duration,
    timers: Option<TimerParams>,
    pin: Option<&PeerPin>,
    hop: &str,
) -> Result<crate::psk::PskMaterial> {
    let config = build_config(device, relay, endpoint, None, None, mtu)?;
    let parent = Tunnel::connect(config, None, handshake_timeout, timers, pin)
        .await
        .with_context(|| format!("{hop} PSK parent WireGuard handshake failed"))?;
    let material = match crate::psk::negotiate(parent.netstack(), device).await {
        Ok(material) => material,
        Err(error) => {
            parent.shutdown().await;
            return Err(error).with_context(|| format!("{hop} PSK negotiation failed"));
        }
    };
    parent.shutdown().await;
    log::info!("{hop} quantum-resistant PSK negotiated");
    Ok(material)
}

fn decode_key(value: &str) -> Result<[u8; 32]> {
    let bytes = STANDARD
        .decode(value)
        .map_err(|_| anyhow!("invalid base64 key"))?;
    bytes
        .try_into()
        .map_err(|_| anyhow!("key must be 32 bytes"))
}

fn tunnel_ip(value: &str) -> Result<Ipv4Addr> {
    let ip = value.split('/').next().unwrap_or(value);
    ip.parse()
        .map_err(|_| anyhow!("invalid tunnel IPv4 address: {value}"))
}

/// The device's IPv6 tunnel address for a tunnel of `mtu` bytes, or `None`
/// when the device has none (older stored devices, app-device imports
/// without one), it does not parse, or the MTU is below the IPv6 minimum.
/// `None` makes the tunnel IPv4-only: IPv6 destinations then fail at once.
pub(crate) fn device_tunnel_ipv6(device: &Device, mtu: u16) -> Option<Ipv6Addr> {
    let value = device.ipv6_address.as_deref()?.trim();
    let ip = value.split('/').next().unwrap_or(value);
    match ip.parse::<Ipv6Addr>() {
        Ok(address) if mtu >= IPV6_MIN_MTU => Some(address),
        Ok(_) => {
            log::warn!("tunnel MTU {mtu} is below {IPV6_MIN_MTU}; IPv6 disabled in the tunnel");
            None
        }
        Err(_) => {
            log::warn!("ignoring invalid device IPv6 address");
            None
        }
    }
}

/// The WireGuard configuration for `relay`, sending to `endpoint` (the relay
/// itself or the loopback relay of an outer transport). The device's IPv6
/// address is passed to [`Tunnel::connect`] separately because
/// `WireGuardConfig` only has room for IPv4.
pub(crate) fn build_config(
    device: &Device,
    relay: &RelayInfo,
    endpoint: SocketAddr,
    private_override: Option<[u8; 32]>,
    psk: Option<[u8; 32]>,
    mtu: u16,
) -> Result<WireGuardConfig> {
    let private_key = match private_override {
        Some(key) => key,
        None => decode_key(&device.private_key)?,
    };
    let peer_public_key = decode_key(
        relay
            .public_key
            .as_deref()
            .ok_or_else(|| anyhow!("relay has no public key"))?,
    )?;
    let ipv4 = device
        .ipv4_address
        .as_deref()
        .ok_or_else(|| anyhow!("device has no IPv4 address"))?;
    Ok(WireGuardConfig {
        private_key,
        peer_public_key,
        peer_endpoint: endpoint,
        tunnel_ip: tunnel_ip(ipv4)?,
        preshared_key: psk,
        keepalive_seconds: Some(25),
        mtu: Some(mtu),
    })
}

/// Bind the SOCKS5 listening socket on `127.0.0.1:port` so that no other
/// process can take over the port:
///
/// - Windows: `SO_EXCLUSIVEADDRUSE`, without which another process could
///   bind the same address with `SO_REUSEADDR` and receive the browser's
///   connections.
/// - Unix: neither `SO_REUSEADDR` nor `SO_REUSEPORT` (tokio's own `bind`
///   sets `SO_REUSEADDR`): with `SO_REUSEPORT` (Linux: same user only) two
///   listeners could share the port. A second bind of the same address
///   fails while this socket exists.
pub(crate) fn bind_proxy_listener(port: u16) -> std::io::Result<std::net::TcpListener> {
    use socket2::{Domain, Protocol, Socket, Type};
    let socket = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP))?;
    #[cfg(windows)]
    exclusive_address_use(&socket)?;
    socket.bind(&SocketAddr::from((Ipv4Addr::LOCALHOST, port)).into())?;
    socket.listen(1024)?;
    socket.set_nonblocking(true)?;
    Ok(socket.into())
}

#[cfg(windows)]
fn exclusive_address_use(socket: &socket2::Socket) -> std::io::Result<()> {
    use std::os::windows::io::AsRawSocket;
    use windows_sys::Win32::Networking::WinSock::{
        setsockopt, SOCKET, SOCKET_ERROR, SOL_SOCKET, SO_EXCLUSIVEADDRUSE,
    };
    let enable: i32 = 1;
    // SAFETY: a valid socket and a 4-byte BOOL option value.
    let result = unsafe {
        setsockopt(
            socket.as_raw_socket() as SOCKET,
            SOL_SOCKET,
            SO_EXCLUSIVEADDRUSE,
            (&enable as *const i32).cast(),
            std::mem::size_of::<i32>() as i32,
        )
    };
    if result == SOCKET_ERROR {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// Check that the new tunnel carries traffic before the browser is pointed
/// at it, the way Mullvad's own connectivity check does: a TCP connection
/// to the relay's in-tunnel gateway service (`10.64.0.1`, the config
/// service port that the quantum-resistant negotiation uses too). Nothing
/// leaves Mullvad's network and no payload is sent: the completed
/// handshake proves the path works in both directions.
async fn health_probe(netstack: Arc<NetStack>) -> Result<()> {
    let addr = SocketAddr::from((GATEWAY, talpid_tunnel_config_client::CONFIG_SERVICE_PORT));
    let connection = TcpConnection::connect_timeout(netstack, addr, Duration::from_secs(15))
        .await
        .context("tunnel health check failed")?;
    drop(connection);
    Ok(())
}

/// The relay's gateway inside every Mullvad WireGuard tunnel.
const GATEWAY: Ipv4Addr = Ipv4Addr::new(10, 64, 0, 1);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::multihop::{DEFAULT_ENTRY_MTU, DEFAULT_EXIT_MTU};

    /// WireGuard data packet overhead (header 16 + tag 16).
    const WG: u16 = 32;
    /// IPv4 + UDP headers.
    const UDP4: u16 = 20 + 8;
    /// IPv6 + UDP headers: the worst case for the outer packet.
    const UDP6: u16 = 40 + 8;

    fn device() -> Device {
        Device {
            private_key: STANDARD.encode([1u8; 32]),
            ipv4_address: Some("10.0.0.2/32".to_string()),
            ipv6_address: Some("fd00::2/128".to_string()),
            ..Device::default()
        }
    }

    fn relay() -> RelayInfo {
        RelayInfo {
            hostname: "aa-one-wg-001".to_string(),
            ipv4: Some("203.0.113.5".to_string()),
            ipv6: Some("2001:db8::5".to_string()),
            public_key: Some(STANDARD.encode([2u8; 32])),
            ..RelayInfo::default()
        }
    }

    fn endpoint() -> SocketAddr {
        "203.0.113.5:51820".parse().unwrap()
    }

    fn params(outer: IpFamily) -> ConnectParams {
        ConnectParams {
            proxy_port: 0,
            handshake_timeout: Duration::from_secs(30),
            dns_server: crate::dns::DEFAULT_DNS_SERVER,
            dns_block_mask: 0,
            outer,
            setting: obfuscation::Setting::Off,
            fallback: false,
        }
    }

    fn plain() -> OuterPlan {
        OuterPlan::Plain { port: 51820 }
    }

    /// Relay-hosted Shadowsocks on the WireGuard address (a documentation
    /// address, so nothing reaches a real host).
    fn shadowsocks() -> Obfuscator {
        Obfuscator::Shadowsocks {
            endpoint: "203.0.113.5:51900".parse().unwrap(),
            target: obfuscation::relay_local_target(IpFamily::V4),
        }
    }

    async fn open(relay: &RelayInfo, plan: &OuterPlan, family: IpFamily) -> Result<OuterPath> {
        OuterPath::open(relay, plan, family, [5u8; 32], Duration::from_secs(5)).await
    }

    #[test]
    fn builds_single_hop_config() {
        let config = build_config(&device(), &relay(), endpoint(), None, None, 1380).unwrap();
        assert_eq!(config.private_key, [1u8; 32]);
        assert_eq!(config.peer_public_key, [2u8; 32]);
        assert_eq!(config.peer_endpoint, endpoint());
        assert_eq!(config.tunnel_ip, Ipv4Addr::new(10, 0, 0, 2));
        assert_eq!(config.preshared_key, None);
        assert_eq!(config.keepalive_seconds, Some(25));
        assert_eq!(config.mtu, Some(1380));
    }

    #[test]
    fn ephemeral_key_and_psk_override_device_key() {
        let config = build_config(
            &device(),
            &relay(),
            "127.0.0.1:3000".parse().unwrap(),
            Some([7u8; 32]),
            Some([9u8; 32]),
            1300,
        )
        .unwrap();
        assert_eq!(config.private_key, [7u8; 32]);
        assert_eq!(config.preshared_key, Some([9u8; 32]));
        assert_eq!(config.peer_endpoint.port(), 3000);
        assert_eq!(config.mtu, Some(1300));

        // The device key is not even decoded when an override is given.
        let mut broken = device();
        broken.private_key = "not base64".to_string();
        assert!(build_config(&broken, &relay(), endpoint(), Some([7u8; 32]), None, 1300).is_ok());
        assert!(build_config(&broken, &relay(), endpoint(), None, None, 1300).is_err());
    }

    #[test]
    fn config_requires_complete_device_and_relay() {
        let mut no_ip = device();
        no_ip.ipv4_address = None;
        assert!(build_config(&no_ip, &relay(), endpoint(), None, None, 1380).is_err());

        let mut bad_ip = device();
        bad_ip.ipv4_address = Some("fc00::2/128".to_string());
        assert!(build_config(&bad_ip, &relay(), endpoint(), None, None, 1380).is_err());

        let mut no_key = relay();
        no_key.public_key = None;
        assert!(build_config(&device(), &no_key, endpoint(), None, None, 1380).is_err());

        let mut short_key = relay();
        short_key.public_key = Some(STANDARD.encode([2u8; 31]));
        assert!(build_config(&device(), &short_key, endpoint(), None, None, 1380).is_err());

        // The endpoint is given explicitly, so an IPv6-only relay works.
        let mut v6_only = relay();
        v6_only.ipv4 = None;
        let v6_endpoint: SocketAddr = "[2001:db8::5]:51820".parse().unwrap();
        let config = build_config(&device(), &v6_only, v6_endpoint, None, None, 1380).unwrap();
        assert_eq!(config.peer_endpoint, v6_endpoint);
    }

    #[test]
    fn tunnel_ip_strips_prefix() {
        assert_eq!(
            tunnel_ip("10.0.0.2/32").unwrap(),
            Ipv4Addr::new(10, 0, 0, 2)
        );
        assert_eq!(tunnel_ip("10.0.0.2").unwrap(), Ipv4Addr::new(10, 0, 0, 2));
        assert!(tunnel_ip("").is_err());
        assert!(tunnel_ip("10.0.0/24").is_err());
    }

    #[test]
    fn device_ipv6_is_optional_and_needs_the_minimum_mtu() {
        let expected: Ipv6Addr = "fd00::2".parse().unwrap();
        assert_eq!(device_tunnel_ipv6(&device(), 1380), Some(expected));
        assert_eq!(device_tunnel_ipv6(&device(), 1280), Some(expected));
        assert_eq!(device_tunnel_ipv6(&device(), 1279), None);

        let mut bare = device();
        bare.ipv6_address = Some(" fd00::2 ".to_string());
        assert_eq!(device_tunnel_ipv6(&bare, 1380), Some(expected));

        // Older stored devices and app-device imports without IPv6.
        let mut old = device();
        old.ipv6_address = None;
        assert_eq!(device_tunnel_ipv6(&old, 1380), None);

        for invalid in ["", "10.0.0.2/32", "fd00::zz/128", "not an address"] {
            let mut broken = device();
            broken.ipv6_address = Some(invalid.to_string());
            assert_eq!(device_tunnel_ipv6(&broken, 1380), None, "{invalid:?}");
        }
    }

    #[test]
    fn every_tunnel_mtu_can_carry_ipv6() {
        for mtu in [
            SINGLE_HOP_MTU,
            DEFAULT_EXIT_MTU,
            obfuscation::SINGLE_MTU,
            obfuscation::MULTIHOP_EXIT_MTU,
        ] {
            assert!(mtu >= IPV6_MIN_MTU, "MTU {mtu} would disable IPv6");
            assert!(device_tunnel_ipv6(&device(), mtu).is_some());
        }
    }

    #[tokio::test]
    async fn outer_path_per_family() {
        // IPv4 without obfuscation: straight to the relay, no relay task.
        let path = open(&relay(), &plain(), IpFamily::V4).await.unwrap();
        assert_eq!(path.endpoint, endpoint());
        assert!(path.tasks.is_empty());
        assert_eq!(path.carrier, Carrier::Plain(endpoint()));

        // IPv6 without obfuscation: through a loopback relay, because the
        // WireGuard socket is IPv4-only. Skipped where IPv6 is unroutable.
        if transport::route_exists("2001:db8::5".parse().unwrap()) {
            let path = open(&relay(), &plain(), IpFamily::V6).await.unwrap();
            assert!(path.endpoint.ip().is_loopback());
            assert_eq!(path.tasks.len(), 1);
        }

        // A relay without the requested address is an error, not a fallback.
        let mut v4_only = relay();
        v4_only.ipv6 = None;
        assert!(open(&v4_only, &plain(), IpFamily::V6).await.is_err());
        let mut v6_only = relay();
        v6_only.ipv4 = None;
        assert!(open(&v6_only, &plain(), IpFamily::V4).await.is_err());
    }

    #[tokio::test]
    async fn obfuscated_paths_go_through_a_loopback_relay() {
        // Loopback endpoints with nothing listening: UDP-over-TCP and QUIC
        // connect at once, and nothing may leave this machine in a test.
        for obfuscator in [
            Obfuscator::Udp2Tcp {
                endpoint: "127.0.0.1:9".parse().unwrap(),
            },
            Obfuscator::Quic {
                endpoint: "127.0.0.1:9".parse().unwrap(),
                hostname: "aa-one-wg-001.relays.example".to_string(),
                token: "token".to_string(),
                target: obfuscation::relay_local_target(IpFamily::V4),
            },
            Obfuscator::Lwo {
                endpoint: "127.0.0.1:9".parse().unwrap(),
                server_public_key: [2u8; 32],
                version: obfuscation::LwoVersion::V1,
            },
            Obfuscator::Shadowsocks {
                endpoint: "127.0.0.1:9".parse().unwrap(),
                target: obfuscation::relay_local_target(IpFamily::V4),
            },
        ] {
            let plan = OuterPlan::Single(obfuscator.clone());
            let mut path = open(&relay(), &plan, IpFamily::V4).await.unwrap();
            assert!(path.endpoint.ip().is_loopback());
            assert_eq!(path.tasks.len(), 1);
            path.settle().await.unwrap();
            let report = path.report(&params(IpFamily::V6));
            assert_eq!(report.method, Some(obfuscator.method()));
            assert_eq!(report.family, IpFamily::V4, "the endpoint decides");
            assert_eq!(report.port, Some(obfuscator.endpoint().port()));

            // Only LWO is rebuilt for a new client key.
            let before = path.endpoint;
            path.rekey([6u8; 32]).await.unwrap();
            assert_eq!(
                path.endpoint != before,
                obfuscator.depends_on_client_key(),
                "{obfuscator:?}"
            );
            assert_eq!(path.tasks.len(), 1);
        }

        // A race starts the multiplexer behind its own relay.
        let plan = OuterPlan::Race(vec![Candidate::Direct(endpoint())]);
        let path = open(&relay(), &plan, IpFamily::V4).await.unwrap();
        assert!(path.endpoint.ip().is_loopback());
        assert_eq!(path.carrier, Carrier::Racing);
        assert!(path.race.is_some());
    }

    #[test]
    fn plans_pick_the_mtus_their_overhead_needs() {
        let udp2tcp = OuterPlan::Single(Obfuscator::Udp2Tcp {
            endpoint: endpoint(),
        });
        let lwo = OuterPlan::Single(Obfuscator::Lwo {
            endpoint: endpoint(),
            server_public_key: [2u8; 32],
            version: obfuscation::LwoVersion::V2,
        });
        let race = OuterPlan::Race(vec![Candidate::Direct(endpoint())]);
        let plain_mtus = (SINGLE_HOP_MTU, DEFAULT_ENTRY_MTU, DEFAULT_EXIT_MTU);
        let obfuscated_mtus = (
            obfuscation::SINGLE_MTU,
            obfuscation::MULTIHOP_ENTRY_MTU,
            obfuscation::MULTIHOP_EXIT_MTU,
        );
        assert_eq!(plain().mtus(), plain_mtus);
        assert_eq!(lwo.mtus(), plain_mtus, "LWO adds no bytes");
        assert_eq!(
            OuterPlan::Single(shadowsocks()).mtus(),
            obfuscated_mtus,
            "relay-hosted Shadowsocks encapsulates"
        );
        assert_eq!(udp2tcp.mtus(), obfuscated_mtus);
        assert_eq!(race.mtus(), obfuscated_mtus, "a race fits every candidate");
    }

    #[test]
    fn only_an_explicit_lwo_v2_plan_gets_randomised_timers() {
        let lwo = |version| {
            OuterPlan::Single(Obfuscator::Lwo {
                endpoint: endpoint(),
                server_public_key: [2u8; 32],
                version,
            })
        };
        assert_eq!(
            lwo(obfuscation::LwoVersion::V2).timer_params(),
            Some(wg::lwo_v2_timer_params())
        );
        assert_eq!(lwo(obfuscation::LwoVersion::V1).timer_params(), None);
        assert_eq!(plain().timer_params(), None);
        assert_eq!(OuterPlan::Single(shadowsocks()).timer_params(), None);
        // A race that contains (and may be won by) LWO v2 keeps the
        // standard timers, as in Mullvad's client.
        let race = OuterPlan::Race(vec![Candidate::Obfuscated(Obfuscator::Lwo {
            endpoint: endpoint(),
            server_public_key: [2u8; 32],
            version: obfuscation::LwoVersion::V2,
        })]);
        assert_eq!(race.timer_params(), None);
    }

    #[tokio::test]
    async fn multihop_rejects_bad_relay_addresses_before_connecting() {
        // Before the fix the exit address was parsed only after the entry
        // tunnel was up, and the error path leaked that entry tunnel. Now
        // both addresses are validated before anything is started, so this
        // fails at once instead of waiting for a handshake with the entry.
        for plan in [plain(), OuterPlan::Single(shadowsocks())] {
            let mut manager = TunnelManager::new();
            let mut exit = relay();
            exit.ipv4 = Some("not-an-ip".to_string());
            let started = std::time::Instant::now();
            let error = manager
                .connect_multihop(&device(), relay(), exit, plan, false, &params(IpFamily::V4))
                .await
                .unwrap_err();
            assert!(format!("{error:#}").contains("exit relay"), "{error:#}");
            assert!(started.elapsed() < Duration::from_secs(10));
            assert!(!manager.is_connected());
            assert!(!manager.is_multihop());
            assert!(manager.outer.is_none());
            assert!(manager.obfuscation().is_none());
            assert!(manager.outer_family().is_none());
        }
    }

    #[tokio::test]
    async fn missing_outer_address_fails_before_any_handshake() {
        let mut manager = TunnelManager::new();
        let mut v4_only = relay();
        v4_only.ipv6 = None;
        let started = std::time::Instant::now();
        let error = manager
            .connect_single_hop(&device(), v4_only, plain(), false, &params(IpFamily::V6))
            .await
            .unwrap_err();
        assert!(format!("{error:#}").contains("IPv6"), "{error:#}");
        assert!(started.elapsed() < Duration::from_secs(10));
        assert!(!manager.is_connected());
        assert!(!manager.tunnel_ipv6());
    }

    #[test]
    #[allow(clippy::assertions_on_constants)]
    fn mtus_leave_room_for_encapsulation_over_either_family() {
        // The exit tunnel's WireGuard datagrams travel inside the entry tunnel
        // (always to the exit's IPv4 address), so each exit packet plus its
        // overhead must fit the entry MTU.
        assert!(DEFAULT_EXIT_MTU + WG + UDP4 <= DEFAULT_ENTRY_MTU);
        assert!(obfuscation::MULTIHOP_EXIT_MTU + WG + UDP4 <= obfuscation::MULTIHOP_ENTRY_MTU);
        // The outer packet must fit a 1500-byte path even over IPv6.
        assert!(SINGLE_HOP_MTU + WG + UDP6 <= 1500);
        assert!(DEFAULT_ENTRY_MTU + WG + UDP6 <= 1500);
        // Every encapsulating transport fits the obfuscated MTUs over IPv6:
        // Shadowsocks AEAD (salt, target address, tag), UDP-over-TCP (TCP
        // header instead of UDP plus a length prefix) and QUIC/MASQUE.
        for overhead in [
            obfuscation::SHADOWSOCKS_OVERHEAD_V4,
            obfuscation::SHADOWSOCKS_OVERHEAD_V6,
            obfuscation::UDP2TCP_OVERHEAD,
            obfuscation::QUIC_OVERHEAD,
        ] {
            assert!(overhead <= obfuscation::MAX_ENCAPSULATION_OVERHEAD);
        }
        let max = obfuscation::MAX_ENCAPSULATION_OVERHEAD;
        assert!(obfuscation::SINGLE_MTU + WG + UDP6 + max <= 1500);
        assert!(obfuscation::MULTIHOP_ENTRY_MTU + WG + UDP6 + max <= 1500);
        // LWO rewrites header bytes in place and uses the plain MTUs.
        // The MASQUE proxy's own minimum UDP payload (1200) is far below
        // what the QUIC path carries.
        assert!(obfuscation::SINGLE_MTU >= IPV6_MIN_MTU);
        assert!(obfuscation::MULTIHOP_EXIT_MTU >= IPV6_MIN_MTU);
    }

    #[test]
    fn overheads_match_mullvads_own_computation() {
        use tunnel_obfuscation::{shadowsocks, udp2tcp};
        let udp2tcp = udp2tcp::Settings {
            peer: "203.0.113.5:443".parse().unwrap(),
        };
        assert_eq!(udp2tcp.packet_overhead(), obfuscation::UDP2TCP_OVERHEAD);
        let ss = |target: &str| shadowsocks::Settings {
            shadowsocks_endpoint: "198.51.100.60:443".parse().unwrap(),
            wireguard_endpoint: target.parse().unwrap(),
        };
        assert_eq!(
            ss("127.0.0.1:51820").packet_overhead(),
            obfuscation::SHADOWSOCKS_OVERHEAD_V4
        );
        assert_eq!(
            ss("[::1]:51820").packet_overhead(),
            obfuscation::SHADOWSOCKS_OVERHEAD_V6
        );
    }

    #[test]
    fn proxy_port_cannot_be_bound_twice() {
        let listener = bind_proxy_listener(0).unwrap();
        let port = listener.local_addr().unwrap().port();
        assert!(listener.local_addr().unwrap().ip().is_loopback());
        // Neither another listener of the same kind nor a plain bind with
        // the usual options can take the port while it is in use.
        assert!(bind_proxy_listener(port).is_err());
        assert!(std::net::TcpListener::bind(("127.0.0.1", port)).is_err());
        let reuse =
            socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, None).unwrap();
        reuse.set_reuse_address(true).unwrap();
        assert!(reuse
            .bind(&SocketAddr::from((Ipv4Addr::LOCALHOST, port)).into())
            .is_err());
        #[cfg(unix)]
        {
            // The listener does not opt into SO_REUSEPORT, so a socket that
            // does cannot join it.
            let shared =
                socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, None).unwrap();
            shared.set_reuse_port(true).unwrap();
            assert!(shared
                .bind(&SocketAddr::from((Ipv4Addr::LOCALHOST, port)).into())
                .is_err());
        }
    }

    #[test]
    fn prepared_proxy_port_is_kept_until_disconnect() {
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let mut manager = TunnelManager::new();
        let port = manager.prepare_proxy().unwrap();
        assert!(std::net::TcpListener::bind(("127.0.0.1", port)).is_err());
        runtime.block_on(manager.disconnect());
        assert!(std::net::TcpListener::bind(("127.0.0.1", port)).is_ok());
    }

    /// Every attempt of a `connect` serves the same registered listener (no
    /// duplicated socket, see `proxy_listener`), and a connection that
    /// arrives after an earlier attempt's server was aborted is accepted.
    #[tokio::test(flavor = "multi_thread")]
    async fn proxy_listener_is_shared_by_attempts_and_accepts() {
        use tokio::io::AsyncReadExt;
        let mut manager = TunnelManager::new();
        let port = manager.prepare_proxy().unwrap();
        let first = manager.proxy_listener(port).unwrap();
        let abandoned = tokio::spawn({
            let listener = first.clone();
            async move {
                let _ = listener.accept().await;
            }
        });
        tokio::time::sleep(Duration::from_millis(50)).await;
        abandoned.abort();
        let _ = abandoned.await;

        let second = manager.proxy_listener(port).unwrap();
        assert!(Arc::ptr_eq(&first, &second), "one listener per connect");
        let client = std::thread::spawn(move || {
            use std::io::Write;
            // Connect while the server is already waiting in `accept`.
            std::thread::sleep(Duration::from_millis(200));
            let mut stream = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
            stream.write_all(b"hi").unwrap();
            std::thread::sleep(Duration::from_millis(500));
        });
        let greeting = tokio::time::timeout(Duration::from_secs(5), async {
            let (mut stream, _) = second.accept().await.unwrap();
            let mut greeting = [0u8; 2];
            stream.read_exact(&mut greeting).await.unwrap();
            greeting
        })
        .await
        .expect("the connection is accepted and read without waiting for another one");
        assert_eq!(&greeting, b"hi");
        client.join().unwrap();

        // After the disconnect nothing listens on the port any more. (Not
        // checked by binding it again: on Linux the connection accepted
        // above keeps the address busy for a while after it is closed.)
        drop((first, second));
        manager.disconnect().await;
        assert!(std::net::TcpStream::connect(("127.0.0.1", port)).is_err());
    }

    #[tokio::test]
    async fn health_check_without_a_tunnel_is_quiet() {
        let mut manager = TunnelManager::new();
        assert_eq!(manager.check_health().await, None);
        manager.fail_for_tests("the WireGuard receive loop stopped");
        assert!(manager.failure().is_some());
        manager.disconnect().await;
        assert!(manager.failure().is_none(), "cleared by a disconnect");
    }
}
