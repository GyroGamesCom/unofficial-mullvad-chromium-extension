use crate::dns::MullvadDns;
use anyhow::{Context, Result};
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use wireguard_netstack::{NetStack, TcpConnection};

pub async fn serve(
    listener: TcpListener,
    netstack: Arc<NetStack>,
    dns: Arc<MullvadDns>,
) {
    loop {
        match listener.accept().await {
            Ok((stream, peer)) => {
                log::debug!("SOCKS client {peer}");
                let netstack = netstack.clone();
                let dns = dns.clone();
                tokio::spawn(async move {
                    if let Err(error) = handle_client(stream, netstack, dns).await {
                        log::debug!("SOCKS client error: {error:#}");
                    }
                });
            }
            Err(error) => {
                log::warn!("SOCKS accept failed: {error}");
            }
        }
    }
}

async fn handle_client(
    mut stream: TcpStream,
    netstack: Arc<NetStack>,
    dns: Arc<MullvadDns>,
) -> Result<()> {
    let mut header = [0u8; 2];
    stream.read_exact(&mut header).await?;
    if header[0] != 5 {
        return Ok(());
    }
    let mut methods = vec![0u8; header[1] as usize];
    stream.read_exact(&mut methods).await?;
    stream.write_all(&[5, 0]).await?; // no auth

    let mut request = [0u8; 4];
    stream.read_exact(&mut request).await?;
    if request[0] != 5 || request[1] != 1 {
        write_reply(&mut stream, 7).await?;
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
            dns.resolve(&host, port)
                .await
                .with_context(|| format!("DNS failed for {host}"))?
        }
        4 => {
            write_reply(&mut stream, 8).await?;
            return Ok(());
        }
        _ => {
            write_reply(&mut stream, 8).await?;
            return Ok(());
        }
    };

    log::debug!("SOCKS CONNECT {target}");
    let connection = match TcpConnection::connect(netstack, target).await {
        Ok(connection) => connection,
        Err(error) => {
            log::debug!("tunnel connect failed: {error}");
            write_reply(&mut stream, 3).await?;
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
