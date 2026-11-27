use crate::dns::MullvadDns;
use crate::multihop::{EntryTunnel, DEFAULT_ENTRY_MTU, DEFAULT_EXIT_MTU};
use crate::obfuscation::{self, ShadowsocksTransport};
use crate::socks;
use crate::state::{BridgeInfo, Device, RelayInfo};
use anyhow::{anyhow, Context, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use wireguard_netstack::{ManagedTunnel, TcpConnection, WireGuardConfig};

pub struct TunnelManager {
    tunnel: Option<ManagedTunnel>,
    entry: Option<EntryTunnel>,
    listener: Option<JoinHandle<()>>,
    obfuscation_relay: Option<JoinHandle<()>>,
    proxy_port: Option<u16>,
    relay: Option<RelayInfo>,
    entry_relay: Option<RelayInfo>,
    bridge: Option<BridgeInfo>,
    obfuscation: Option<String>,
    dns_server: Ipv4Addr,
    dns_block_mask: u8,
}

impl TunnelManager {
    pub fn new() -> Self {
        Self {
            tunnel: None,
            entry: None,
            listener: None,
            obfuscation_relay: None,
            proxy_port: None,
            relay: None,
            entry_relay: None,
            bridge: None,
            obfuscation: None,
            dns_server: crate::dns::DEFAULT_DNS_SERVER,
            dns_block_mask: 0,
        }
    }

    pub fn is_connected(&self) -> bool {
        self.tunnel.is_some()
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

    pub fn bridge(&self) -> Option<&BridgeInfo> {
        self.bridge.as_ref()
    }

    pub fn obfuscation(&self) -> Option<&str> {
        self.obfuscation.as_deref()
    }

    pub fn dns_server(&self) -> Ipv4Addr {
        self.dns_server
    }

    pub fn dns_block_mask(&self) -> u8 {
        self.dns_block_mask
    }

    fn clear_obfuscation(&mut self) {
        if let Some(task) = self.obfuscation_relay.take() {
            task.abort();
        }
        self.bridge = None;
        self.obfuscation = None;
    }

    pub async fn connect(
        &mut self,
        device: &Device,
        relay: RelayInfo,
        endpoint_port: u16,
        proxy_port: u16,
        handshake_timeout: Duration,
        dns_server: Ipv4Addr,
        dns_block_mask: u8,
    ) -> Result<()> {
        self.clear_obfuscation();
        let config = build_config(device, &relay, endpoint_port, None, None, 1380)?;
        let tunnel = ManagedTunnel::connect_with_timeout(config, handshake_timeout)
            .await
            .context("WireGuard handshake failed")?;
        self.install_tunnel(tunnel, relay, proxy_port, dns_server, dns_block_mask)
            .await?;
        self.entry_relay = None;
        Ok(())
    }

    pub async fn connect_with_psk(
        &mut self,
        device: &Device,
        relay: RelayInfo,
        endpoint_port: u16,
        proxy_port: u16,
        handshake_timeout: Duration,
        dns_server: Ipv4Addr,
        dns_block_mask: u8,
    ) -> Result<()> {
        self.clear_obfuscation();
        let parent_config = build_config(device, &relay, endpoint_port, None, None, 1380)?;
        let parent = ManagedTunnel::connect_with_timeout(parent_config, handshake_timeout)
            .await
            .context("parent WireGuard handshake failed")?;
        let netstack = parent.netstack();
        let material = match crate::psk::negotiate(netstack, device).await {
            Ok(material) => material,
            Err(error) => {
                parent.shutdown().await;
                return Err(error);
            }
        };
        parent.shutdown().await;
        log::info!("quantum-resistant PSK negotiated");

        let config = build_config(
            device,
            &relay,
            endpoint_port,
            Some(material.ephemeral_private_key),
            Some(material.psk),
            1380,
        )?;
        let tunnel = ManagedTunnel::connect_with_timeout(config, handshake_timeout)
            .await
            .context("ephemeral WireGuard handshake failed")?;
        self.install_tunnel(tunnel, relay, proxy_port, dns_server, dns_block_mask)
            .await?;
        self.entry_relay = None;
        Ok(())
    }

    /// Connect to a single relay through a Shadowsocks bridge.
    pub async fn connect_obfuscated(
        &mut self,
        device: &Device,
        relay: RelayInfo,
        endpoint_port: u16,
        bridge: BridgeInfo,
        proxy_port: u16,
        handshake_timeout: Duration,
        dns_server: Ipv4Addr,
        dns_block_mask: u8,
    ) -> Result<()> {
        self.clear_obfuscation();
        let bridge_endpoint = bridge_socket_addr(&bridge)?;
        let relay_ip: Ipv4Addr = relay
            .ipv4
            .as_deref()
            .ok_or_else(|| anyhow!("relay has no IPv4 address"))?
            .parse()
            .map_err(|_| anyhow!("invalid relay IPv4 address"))?;
        let target = SocketAddr::from((relay_ip, endpoint_port));
        let transport = ShadowsocksTransport::new(bridge_endpoint, target)
            .await
            .context("failed to create Shadowsocks transport")?;
        let (local_port, relay_task) = obfuscation::start_relay(transport)
            .await
            .context("failed to start Shadowsocks relay")?;
        let local_endpoint = SocketAddr::from((Ipv4Addr::LOCALHOST, local_port));

        let mut config = build_config(
            device,
            &relay,
            endpoint_port,
            None,
            None,
            obfuscation::SINGLE_MTU,
        )?;
        config.peer_endpoint = local_endpoint;
        let tunnel = match ManagedTunnel::connect_with_timeout(config, handshake_timeout).await {
            Ok(tunnel) => tunnel,
            Err(error) => {
                relay_task.abort();
                return Err(error).context("obfuscated WireGuard handshake failed");
            }
        };

        if let Err(error) = self
            .install_tunnel(tunnel, relay, proxy_port, dns_server, dns_block_mask)
            .await
        {
            relay_task.abort();
            return Err(error);
        }

        self.obfuscation_relay = Some(relay_task);
        self.bridge = Some(bridge);
        self.obfuscation = Some("shadowsocks".to_string());
        self.entry_relay = None;
        Ok(())
    }

    /// Connect to a single relay through a Shadowsocks bridge with a PQ PSK.
    pub async fn connect_with_psk_obfuscated(
        &mut self,
        device: &Device,
        relay: RelayInfo,
        endpoint_port: u16,
        bridge: BridgeInfo,
        proxy_port: u16,
        handshake_timeout: Duration,
        dns_server: Ipv4Addr,
        dns_block_mask: u8,
    ) -> Result<()> {
        self.clear_obfuscation();
        let bridge_endpoint = bridge_socket_addr(&bridge)?;
        let relay_ip: Ipv4Addr = relay
            .ipv4
            .as_deref()
            .ok_or_else(|| anyhow!("relay has no IPv4 address"))?
            .parse()
            .map_err(|_| anyhow!("invalid relay IPv4 address"))?;
        let target = SocketAddr::from((relay_ip, endpoint_port));
        let transport = ShadowsocksTransport::new(bridge_endpoint, target)
            .await
            .context("failed to create Shadowsocks transport")?;
        let (local_port, relay_task) = obfuscation::start_relay(transport)
            .await
            .context("failed to start Shadowsocks relay")?;
        let local_endpoint = SocketAddr::from((Ipv4Addr::LOCALHOST, local_port));

        let mut parent_config = build_config(
            device,
            &relay,
            endpoint_port,
            None,
            None,
            obfuscation::SINGLE_MTU,
        )?;
        parent_config.peer_endpoint = local_endpoint;
        let parent = match ManagedTunnel::connect_with_timeout(parent_config, handshake_timeout)
            .await
        {
            Ok(parent) => parent,
            Err(error) => {
                relay_task.abort();
                return Err(error).context("obfuscated PSK parent handshake failed");
            }
        };
        let material = match crate::psk::negotiate(parent.netstack(), device).await {
            Ok(material) => material,
            Err(error) => {
                parent.shutdown().await;
                relay_task.abort();
                return Err(error).context("obfuscated PSK negotiation failed");
            }
        };
        parent.shutdown().await;
        log::info!("obfuscated quantum-resistant PSK negotiated");

        let mut config = build_config(
            device,
            &relay,
            endpoint_port,
            Some(material.ephemeral_private_key),
            Some(material.psk),
            obfuscation::SINGLE_MTU,
        )?;
        config.peer_endpoint = local_endpoint;
        let tunnel = match ManagedTunnel::connect_with_timeout(config, handshake_timeout).await {
            Ok(tunnel) => tunnel,
            Err(error) => {
                relay_task.abort();
                return Err(error).context("obfuscated ephemeral WireGuard handshake failed");
            }
        };

        if let Err(error) = self
            .install_tunnel(tunnel, relay, proxy_port, dns_server, dns_block_mask)
            .await
        {
            relay_task.abort();
            return Err(error);
        }

        self.obfuscation_relay = Some(relay_task);
        self.bridge = Some(bridge);
        self.obfuscation = Some("shadowsocks".to_string());
        self.entry_relay = None;
        Ok(())
    }

    /// Connect through an entry relay to an exit relay.
    ///
    /// The exit tunnel's UDP endpoint is redirected to a loopback relay. The
    /// entry tunnel carries those datagrams to the real exit relay, exactly
    /// like Mullvad's userspace multihop.
    pub async fn connect_multihop(
        &mut self,
        device: &Device,
        entry_relay: RelayInfo,
        exit_relay: RelayInfo,
        entry_port: u16,
        proxy_port: u16,
        handshake_timeout: Duration,
        quantum_resistant: bool,
        bridge: Option<BridgeInfo>,
        dns_server: Ipv4Addr,
        dns_block_mask: u8,
    ) -> Result<()> {
        self.clear_obfuscation();

        let mut obfuscation_relay: Option<JoinHandle<()>> = None;
        let mut entry_endpoint_override: Option<SocketAddr> = None;
        let (entry_mtu, exit_mtu) = if let Some(bridge) = &bridge {
            let entry_ip: Ipv4Addr = entry_relay
                .ipv4
                .as_deref()
                .ok_or_else(|| anyhow!("entry relay has no IPv4 address"))?
                .parse()
                .map_err(|_| anyhow!("invalid entry relay IPv4 address"))?;
            let bridge_endpoint = bridge_socket_addr(bridge)?;
            let target = SocketAddr::from((entry_ip, entry_port));
            let transport = ShadowsocksTransport::new(bridge_endpoint, target)
                .await
                .context("failed to create Shadowsocks transport")?;
            let (local_port, task) = obfuscation::start_relay(transport)
                .await
                .context("failed to start Shadowsocks relay")?;
            entry_endpoint_override =
                Some(SocketAddr::from((Ipv4Addr::LOCALHOST, local_port)));
            obfuscation_relay = Some(task);
            (
                obfuscation::MULTIHOP_ENTRY_MTU,
                obfuscation::MULTIHOP_EXIT_MTU,
            )
        } else {
            (DEFAULT_ENTRY_MTU, DEFAULT_EXIT_MTU)
        };

        let (entry_key, entry_psk) = if quantum_resistant {
            let material = match negotiate_hop_psk(
                device,
                &entry_relay,
                entry_port,
                entry_endpoint_override,
                entry_mtu,
                handshake_timeout,
                "entry",
            )
            .await
            {
                Ok(material) => material,
                Err(error) => {
                    if let Some(task) = obfuscation_relay.take() {
                        task.abort();
                    }
                    return Err(error);
                }
            };
            (
                Some(material.ephemeral_private_key),
                Some(material.psk),
            )
        } else {
            (None, None)
        };

        let entry = if quantum_resistant {
            EntryTunnel::connect_with_keys(
                device,
                &entry_relay,
                entry_port,
                entry_mtu,
                handshake_timeout,
                entry_key,
                entry_psk,
                entry_endpoint_override,
            )
            .await
        } else {
            EntryTunnel::connect(
                device,
                &entry_relay,
                entry_port,
                entry_mtu,
                handshake_timeout,
                entry_endpoint_override,
            )
            .await
        };
        let mut entry = match entry {
            Ok(entry) => entry,
            Err(error) => {
                if let Some(task) = obfuscation_relay.take() {
                    task.abort();
                }
                return Err(error).context("entry tunnel failed");
            }
        };

        let exit_ip: Ipv4Addr = exit_relay
            .ipv4
            .as_deref()
            .ok_or_else(|| anyhow!("exit relay has no IPv4 address"))?
            .parse()
            .map_err(|_| anyhow!("invalid exit relay IPv4 address"))?;
        let exit_endpoint = SocketAddr::from((exit_ip, 51820));
        let relay_port = entry
            .start_relay(exit_endpoint)
            .await
            .context("failed to start multihop relay")?;
        log::info!(
            "multihop relay 127.0.0.1:{} -> {}:{} via {}",
            relay_port,
            exit_ip,
            51820,
            entry_relay.hostname
        );

        let (exit_key, exit_psk) = if quantum_resistant {
            let material = match negotiate_hop_psk(
                device,
                &exit_relay,
                51820,
                Some(SocketAddr::from((Ipv4Addr::LOCALHOST, relay_port))),
                exit_mtu,
                handshake_timeout,
                "exit",
            )
            .await
            {
                Ok(material) => material,
                Err(error) => {
                    entry.shutdown().await;
                    if let Some(task) = obfuscation_relay.take() {
                        task.abort();
                    }
                    return Err(error);
                }
            };
            (
                Some(material.ephemeral_private_key),
                Some(material.psk),
            )
        } else {
            (None, None)
        };

        let mut config = build_config(
            device,
            &exit_relay,
            51820,
            exit_key,
            exit_psk,
            exit_mtu,
        )?;
        config.peer_endpoint = SocketAddr::from((Ipv4Addr::LOCALHOST, relay_port));

        let tunnel = match ManagedTunnel::connect_with_timeout(config, handshake_timeout).await {
            Ok(tunnel) => tunnel,
            Err(error) => {
                entry.shutdown().await;
                if let Some(task) = obfuscation_relay.take() {
                    task.abort();
                }
                return Err(error).context("exit WireGuard handshake failed");
            }
        };

        if let Err(error) = self
            .install_tunnel(
                tunnel,
                exit_relay.clone(),
                proxy_port,
                dns_server,
                dns_block_mask,
            )
            .await
        {
            entry.shutdown().await;
            if let Some(task) = obfuscation_relay.take() {
                task.abort();
            }
            return Err(error);
        }

        self.entry = Some(entry);
        self.entry_relay = Some(entry_relay);
        self.obfuscation_relay = obfuscation_relay;
        self.obfuscation = bridge
            .as_ref()
            .map(|_| "shadowsocks".to_string());
        self.bridge = bridge;
        Ok(())
    }

    async fn install_tunnel(
        &mut self,
        tunnel: ManagedTunnel,
        relay: RelayInfo,
        proxy_port: u16,
        dns_server: Ipv4Addr,
        dns_block_mask: u8,
    ) -> Result<()> {
        let netstack = tunnel.netstack();
        let dns = MullvadDns::new(netstack.clone(), dns_server);
        let listener = TcpListener::bind(("127.0.0.1", proxy_port))
            .await
            .with_context(|| format!("failed to bind SOCKS5 port {proxy_port}"))?;
        let listener_task = tokio::spawn(socks::serve(listener, netstack.clone(), dns));

        if let Err(error) = health_probe(netstack).await {
            listener_task.abort();
            tunnel.shutdown().await;
            return Err(error);
        }

        self.tunnel = Some(tunnel);
        self.listener = Some(listener_task);
        self.proxy_port = Some(proxy_port);
        self.relay = Some(relay);
        self.dns_server = dns_server;
        self.dns_block_mask = dns_block_mask;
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
        self.clear_obfuscation();
        self.proxy_port = None;
        self.relay = None;
        self.entry_relay = None;
        self.dns_server = crate::dns::DEFAULT_DNS_SERVER;
        self.dns_block_mask = 0;
    }
}

impl Drop for TunnelManager {
    fn drop(&mut self) {
        if let Some(listener) = self.listener.take() {
            listener.abort();
        }
        if let Some(task) = self.obfuscation_relay.take() {
            task.abort();
        }
    }
}

fn bridge_socket_addr(bridge: &BridgeInfo) -> Result<SocketAddr> {
    format!("{}:{}", bridge.ipv4, bridge.port)
        .parse()
        .map_err(|_| anyhow!("invalid bridge address: {}:{}", bridge.ipv4, bridge.port))
}

async fn negotiate_hop_psk(
    device: &Device,
    relay: &RelayInfo,
    port: u16,
    endpoint: Option<SocketAddr>,
    mtu: u16,
    handshake_timeout: Duration,
    hop: &str,
) -> Result<crate::psk::PskMaterial> {    let mut config = build_config(device, relay, port, None, None, mtu)?;
    if let Some(endpoint) = endpoint {
        config.peer_endpoint = endpoint;
    }
    let parent = ManagedTunnel::connect_with_timeout(config, handshake_timeout)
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
    ip.parse().map_err(|_| anyhow!("invalid tunnel IPv4 address: {value}"))
}

pub(crate) fn build_config(
    device: &Device,
    relay: &RelayInfo,
    port: u16,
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
    let relay_ip: Ipv4Addr = relay
        .ipv4
        .as_deref()
        .ok_or_else(|| anyhow!("relay has no IPv4 address"))?
        .parse()
        .map_err(|_| anyhow!("invalid relay IPv4 address"))?;
    Ok(WireGuardConfig {
        private_key,
        peer_public_key,
        peer_endpoint: SocketAddr::from((relay_ip, port)),
        tunnel_ip: tunnel_ip(ipv4)?,
        preshared_key: psk,
        keepalive_seconds: Some(25),
        mtu: Some(mtu),
    })
}

async fn health_probe(netstack: Arc<wireguard_netstack::NetStack>) -> Result<()> {
    let addr: SocketAddr = "1.1.1.1:80".parse().expect("valid address");
    let connection = tokio::time::timeout(
        Duration::from_secs(15),
        TcpConnection::connect(netstack, addr),
    )
    .await
    .map_err(|_| anyhow!("tunnel health check timed out"))?
    .context("tunnel health check failed")?;
    connection
        .write_all(b"HEAD / HTTP/1.0\r\nHost: one.one.one.one\r\n\r\n")
        .await
        .context("tunnel health check write failed")?;
    let mut buffer = [0u8; 64];
    let n = tokio::time::timeout(Duration::from_secs(15), connection.read(&mut buffer))
        .await
        .map_err(|_| anyhow!("tunnel health check read timed out"))?
        .context("tunnel health check read failed")?;
    if n == 0 {
        return Err(anyhow!("tunnel health check returned no data"));
    }
    Ok(())
}
