use anyhow::{anyhow, Context, Result};
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use talpid_tunnel_config_client::{request_ephemeral_peer_over_stream, CONFIG_SERVICE_PORT};
use talpid_types::net::wireguard::PrivateKey;
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use wireguard_netstack::{NetStack, TcpConnection};

use crate::state::Device;

pub struct PskMaterial {
    pub ephemeral_private_key: [u8; 32],
    pub psk: [u8; 32],
}

fn decode_key(value: &str) -> Result<[u8; 32]> {
    use base64::{engine::general_purpose::STANDARD, Engine};
    let bytes = STANDARD
        .decode(value)
        .map_err(|_| anyhow!("invalid base64 key"))?;
    bytes
        .try_into()
        .map_err(|_| anyhow!("key must be 32 bytes"))
}

/// Negotiate a short-lived PSK over the already-established parent tunnel.
///
/// The parent tunnel is used only for gRPC connectivity to the config service
/// at 10.64.0.1:1337. The returned ephemeral private key and PSK are used for
/// the final tunnel; the parent should be shut down afterwards.
pub async fn negotiate(netstack: Arc<NetStack>, device: &Device) -> Result<PskMaterial> {
    let parent_private = PrivateKey::from(decode_key(&device.private_key)?);
    let parent_public = parent_private.public_key();

    let ephemeral_private_key: [u8; 32] = rand::random();
    let ephemeral_private = PrivateKey::from(ephemeral_private_key);
    let ephemeral_public = ephemeral_private.public_key();

    let connection = tokio::time::timeout(
        Duration::from_secs(10),
        TcpConnection::connect(
            netstack,
            SocketAddr::from((Ipv4Addr::new(10, 64, 0, 1), CONFIG_SERVICE_PORT)),
        ),
    )
    .await
    .map_err(|_| anyhow!("config service connect timed out"))?
    .context("config service connect failed")?;

    let (client_side, bridge_side) = tokio::io::duplex(128 * 1024);
    let connection = Arc::new(connection);
    let bridge = tokio::spawn(bridge_stream(bridge_side, connection));

    let peer = tokio::time::timeout(
        Duration::from_secs(90),
        request_ephemeral_peer_over_stream(
            client_side,
            parent_public,
            ephemeral_public,
            true,
            false,
        ),
    )
    .await
    .map_err(|_| anyhow!("PSK negotiation timed out"))?
    .context("PSK negotiation failed")?;
    bridge.abort();

    let psk = peer
        .psk
        .ok_or_else(|| anyhow!("config service returned no PSK"))?;
    Ok(PskMaterial {
        ephemeral_private_key,
        psk: *psk.as_bytes(),
    })
}

async fn bridge_stream(stream: DuplexStream, connection: Arc<TcpConnection>) {
    let (mut client_read, mut client_write) = tokio::io::split(stream);

    let to_tunnel = {
        let connection = connection.clone();
        async move {
            let mut buffer = vec![0u8; 16 * 1024];
            loop {
                let n = match client_read.read(&mut buffer).await {
                    Ok(n) => n,
                    Err(_) => break,
                };
                if n == 0 {
                    break;
                }
                if connection.write_all(&buffer[..n]).await.is_err() {
                    break;
                }
            }
        }
    };

    let from_tunnel = {
        let connection = connection.clone();
        async move {
            let mut buffer = vec![0u8; 16 * 1024];
            loop {
                let n = match connection.read(&mut buffer).await {
                    Ok(n) => n,
                    Err(_) => break,
                };
                if n == 0 {
                    break;
                }
                if client_write.write_all(&buffer[..n]).await.is_err() {
                    break;
                }
            }
        }
    };

    tokio::select! {
        _ = to_tunnel => {},
        _ = from_tunnel => {},
    }
}
