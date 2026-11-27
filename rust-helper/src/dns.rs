use anyhow::{anyhow, Context, Result};
use hickory_proto::op::{Message, Query, ResponseCode};
use hickory_proto::rr::{DNSClass, Name, RData, RecordType};
use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::str::FromStr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::Mutex;
use wireguard_netstack::{NetStack, TcpConnection};

const DNS_PORT: u16 = 53;
const CACHE_TTL: Duration = Duration::from_secs(5 * 60);

/// Mullvad's unfiltered DNS resolver inside the tunnel.
pub const DEFAULT_DNS_SERVER: Ipv4Addr = Ipv4Addr::new(10, 64, 0, 1);

/// Mullvad exposes filtered DNS on 100.64.0.<bitmask>. A zero mask means the
/// normal resolver.
pub fn blocking_dns_server(mask: u8) -> Ipv4Addr {
    if mask == 0 {
        DEFAULT_DNS_SERVER
    } else {
        Ipv4Addr::new(100, 64, 0, mask & 0x3f)
    }
}

struct CacheEntry {
    ip: Ipv4Addr,
    at: Instant,
}

/// Resolver that sends plain DNS-over-TCP to a Mullvad DNS server through the
/// userspace tunnel. This keeps DNS inside the VPN and avoids third-party DoH
/// resolvers showing up in DNS leak tests.
pub struct MullvadDns {
    netstack: Arc<NetStack>,
    server: Ipv4Addr,
    cache: Mutex<HashMap<String, CacheEntry>>,
}

impl MullvadDns {
    pub fn new(netstack: Arc<NetStack>, server: Ipv4Addr) -> Arc<Self> {
        Arc::new(Self {
            netstack,
            server,
            cache: Mutex::new(HashMap::new()),
        })
    }

    pub async fn resolve(&self, host: &str, port: u16) -> Result<SocketAddr> {
        let host = host.trim_end_matches('.').to_lowercase();
        if let Ok(ip) = host.parse::<Ipv4Addr>() {
            return Ok(SocketAddr::from((ip, port)));
        }
        {
            let cache = self.cache.lock().await;
            if let Some(entry) = cache.get(&host) {
                if entry.at.elapsed() < CACHE_TTL {
                    return Ok(SocketAddr::from((entry.ip, port)));
                }
            }
        }

        let ip = self.query_a(&host).await?;
        let mut cache = self.cache.lock().await;
        cache.insert(
            host,
            CacheEntry {
                ip,
                at: Instant::now(),
            },
        );
        Ok(SocketAddr::from((ip, port)))
    }

    async fn query_a(&self, host: &str) -> Result<Ipv4Addr> {
        log::debug!(
            "DNS A query for {host} via {}:{DNS_PORT}/tcp",
            self.server
        );
        let mut message = Message::query();
        message.metadata.recursion_desired = true;
        let mut query = Query::new();
        query.set_name(Name::from_str(host).context("invalid DNS name")?);
        query.set_query_type(RecordType::A);
        query.set_query_class(DNSClass::IN);
        message.add_query(query);
        let query_bytes = message.to_vec().context("failed to encode DNS query")?;

        let connection = tokio::time::timeout(
            Duration::from_secs(10),
            TcpConnection::connect(
                self.netstack.clone(),
                SocketAddr::from((self.server, DNS_PORT)),
            ),
        )
        .await
        .map_err(|_| anyhow!("DNS connect timed out"))?
        .context("DNS connect failed")?;

        let mut framed = Vec::with_capacity(query_bytes.len() + 2);
        framed.extend_from_slice(&(query_bytes.len() as u16).to_be_bytes());
        framed.extend_from_slice(&query_bytes);
        tokio::time::timeout(Duration::from_secs(10), connection.write_all(&framed))
            .await
            .map_err(|_| anyhow!("DNS write timed out"))?
            .context("DNS write failed")?;

        let mut length_bytes = [0u8; 2];
        read_exact(&connection, &mut length_bytes).await?;
        let length = u16::from_be_bytes(length_bytes) as usize;
        if length == 0 || length > 65535 {
            return Err(anyhow!("invalid DNS response length"));
        }
        let mut response_bytes = vec![0u8; length];
        read_exact(&connection, &mut response_bytes).await?;
        let response =
            Message::from_vec(&response_bytes).context("failed to decode DNS response")?;
        if response.metadata.response_code != ResponseCode::NoError {
            return Err(anyhow!(
                "DNS response error: {:?}",
                response.metadata.response_code
            ));
        }
        for record in response.answers.iter().chain(response.additionals.iter()) {
            if let RData::A(address) = &record.data {
                log::debug!("DNS A {host} -> {address}");
                return Ok(address.0);
            }
        }
        Err(anyhow!("DNS response had no A record for {host}"))
    }
}

async fn read_exact(connection: &TcpConnection, buffer: &mut [u8]) -> Result<()> {
    let mut offset = 0;
    while offset < buffer.len() {
        let read = tokio::time::timeout(
            Duration::from_secs(10),
            connection.read(&mut buffer[offset..]),
        )
        .await
        .map_err(|_| anyhow!("DNS read timed out"))?
        .context("DNS read failed")?;
        if read == 0 {
            return Err(anyhow!("DNS connection closed early"));
        }
        offset += read;
    }
    Ok(())
}
