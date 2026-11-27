//! Rust prototype of the userspace WireGuard SOCKS5 helper.
//!
//! This first milestone proves the no-root tunnel + SOCKS5 path. Native
//! messaging, Mullvad API login, state and PSK exchange are ported next.

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use clap::Parser;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use wireguard_netstack::{
    DohResolver, DohServerConfig, ManagedTunnel, TcpConnection, WgConfigFile,
};

#[derive(Parser, Debug)]
#[command(version, about = "Userspace WireGuard SOCKS5 helper prototype")]
struct Args {
    /// Standard WireGuard .conf file (Mullvad config)
    #[arg(long)]
    config: String,
    /// Local SOCKS5 port
    #[arg(long, default_value_t = 25344)]
    port: u16,
    /// Handshake timeout in seconds
    #[arg(long, default_value_t = 15)]
    handshake_timeout: u64,
    /// DoH resolver used inside the tunnel: cloudflare, google, quad9
    #[arg(long, default_value = "cloudflare")]
    doh: String,
}

#[tokio::main]
async fn main() -> Result<()> {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info")).init();
    let args = Args::parse();

    let dns = match args.doh.as_str() {
        "google" => DohServerConfig::google(),
        "quad9" => DohServerConfig::quad9(),
        _ => DohServerConfig::cloudflare(),
    };

    let wg = WgConfigFile::from_file(&args.config)
        .with_context(|| format!("failed to parse {}", args.config))?
        .into_wireguard_config_with_dns(dns)
        .await
        .context("failed to prepare WireGuard config")?;

    log::info!("connecting WireGuard tunnel");
    let tunnel = ManagedTunnel::connect_with_timeout(
        wg,
        Duration::from_secs(args.handshake_timeout),
    )
    .await
    .context("WireGuard handshake failed")?;
    let netstack = tunnel.netstack();
    let resolver = Arc::new(DohResolver::new_tunneled(netstack.clone()));

    let listener = TcpListener::bind(("127.0.0.1", args.port))
        .await
        .with_context(|| format!("failed to bind SOCKS5 port {}", args.port))?;
    log::info!("SOCKS5 listening on 127.0.0.1:{}", args.port);

    let listener_task = tokio::spawn(async move {
        loop {
            match listener.accept().await {
                Ok((stream, peer)) => {
                    log::debug!("SOCKS client {}", peer);
                    let netstack = netstack.clone();
                    let resolver = resolver.clone();
                    tokio::spawn(async move {
                        if let Err(error) = handle_client(stream, netstack, resolver).await {
                            log::debug!("SOCKS client error: {error:#}");
                        }
                    });
                }
                Err(error) => {
                    log::warn!("accept failed: {error}");
                }
            }
        }
    });

    tokio::signal::ctrl_c().await?;
    log::info!("shutting down");
    listener_task.abort();
    tunnel.shutdown().await;
    Ok(())
}

async fn handle_client(
    mut stream: TcpStream,
    netstack: Arc<wireguard_netstack::NetStack>,
    resolver: Arc<DohResolver>,
) -> Result<()> {
    // Greeting
    let mut header = [0u8; 2];
    stream.read_exact(&mut header).await?;
    if header[0] != 5 {
        return Ok(());
    }
    let mut methods = vec![0u8; header[1] as usize];
    stream.read_exact(&mut methods).await?;
    stream.write_all(&[5, 0]).await?; // no auth

    // Request
    let mut request = [0u8; 4];
    stream.read_exact(&mut request).await?;
    if request[0] != 5 || request[1] != 1 {
        write_reply(&mut stream, 7).await?; // command not supported
        return Ok(());
    }

    let target = match request[3] {
        1 => {
            let mut ip = [0u8; 4];
            stream.read_exact(&mut ip).await?;
            let port = read_port(&mut stream).await?;
            SocketAddr::from((Ipv4Addr::from(ip), port))
        }
        3 => {
            let mut length = [0u8; 1];
            stream.read_exact(&mut length).await?;
            let mut host = vec![0u8; length[0] as usize];
            stream.read_exact(&mut host).await?;
            let port = read_port(&mut stream).await?;
            let host = String::from_utf8(host)?;
            resolver
                .resolve_addr(&host, port)
                .await
                .with_context(|| format!("DNS failed for {host}"))?
        }
        4 => {
            write_reply(&mut stream, 8).await?; // IPv6 unsupported by netstack
            return Ok(());
        }
        _ => {
            write_reply(&mut stream, 8).await?;
            return Ok(());
        }
    };

    log::debug!("CONNECT {target}");
    let connection = match TcpConnection::connect(netstack, target).await {
        Ok(connection) => connection,
        Err(error) => {
            log::debug!("tunnel connect failed: {error}");
            write_reply(&mut stream, 3).await?; // network unreachable
            return Err(error.into());
        }
    };

    write_reply(&mut stream, 0).await?;
    pipe(stream, Arc::new(connection)).await
}

async fn read_port(stream: &mut TcpStream) -> Result<u16> {
    let mut port = [0u8; 2];
    stream.read_exact(&mut port).await?;
    Ok(u16::from_be_bytes(port))
}

async fn write_reply(stream: &mut TcpStream, code: u8) -> Result<()> {
    stream
        .write_all(&[5, code, 0, 1, 0, 0, 0, 0, 0, 0])
        .await?;
    Ok(())
}

async fn pipe(stream: TcpStream, connection: Arc<TcpConnection>) -> Result<()> {
    let (mut reader, mut writer) = stream.into_split();

    let up = {
        let connection = connection.clone();
        async move {
            let mut buffer = vec![0u8; 16 * 1024];
            loop {
                let n = reader.read(&mut buffer).await?;
                if n == 0 {
                    break;
                }
                connection.write_all(&buffer[..n]).await?;
            }
            Result::<()>::Ok(())
        }
    };

    let down = {
        let connection = connection.clone();
        async move {
            let mut buffer = vec![0u8; 16 * 1024];
            loop {
                let n = connection.read(&mut buffer).await?;
                if n == 0 {
                    break;
                }
                writer.write_all(&buffer[..n]).await?;
            }
            Result::<()>::Ok(())
        }
    };

    tokio::select! {
        result = up => result?,
        result = down => result?,
    }
    Ok(())
}
