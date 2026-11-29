use crate::dial::{self, Policy, Target, TunnelConnector};
use crate::dns::MullvadDns;
use crate::netstack::{NetError, NetStack, TcpConnection, DEFAULT_CONNECT_TIMEOUT};
use crate::peercred::{PeerGuard, Verdict};
use anyhow::Result;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;

/// How long a client may take for the greeting and the CONNECT request.
pub const NEGOTIATION_TIMEOUT: Duration = Duration::from_secs(10);

/// Most client connections served at once. Chromium limits the sockets it
/// opens to one proxy (32 by default in older versions, up to 128 in newer
/// ones and at most 256 by enterprise policy) and per socket pool (256 for
/// normal and 256 for WebSocket connections), so a browser stays below 512;
/// this leaves room for that. Clients beyond it are not accepted until a
/// slot is free: they wait in the listen backlog, where the kernel keeps
/// (or refuses) them, and nothing is allocated for them here.
pub const MAX_CLIENTS: usize = 1024;

/// Pause after a failed `accept()` (for example EMFILE), doubled up to
/// [`ACCEPT_BACKOFF_MAX`] while the failures continue, so the loop does not
/// spin on an error that only goes away once connections close.
const ACCEPT_BACKOFF_MIN: Duration = Duration::from_millis(50);
const ACCEPT_BACKOFF_MAX: Duration = Duration::from_secs(1);

/// Options of the SOCKS5 server.
#[derive(Clone)]
pub struct ServeOptions {
    pub max_clients: usize,
    pub negotiation_timeout: Duration,
    /// Who may use the proxy (`None`: everyone, for tests).
    pub guard: Option<&'static PeerGuard>,
    /// Set when the tunnel underneath has died: new CONNECTs are refused
    /// at once instead of waiting for a connect timeout.
    pub dead: Option<Arc<crate::netstack::TunnelHealth>>,
}

impl Default for ServeOptions {
    fn default() -> Self {
        Self {
            max_clients: MAX_CLIENTS,
            negotiation_timeout: NEGOTIATION_TIMEOUT,
            guard: None,
            dead: None,
        }
    }
}

#[cfg(test)]
pub async fn serve(listener: TcpListener, netstack: Arc<NetStack>, dns: Arc<MullvadDns>) {
    serve_with(listener, netstack, dns, ServeOptions::default()).await
}

/// Serve SOCKS5 clients of `listener` until the task is aborted.
///
/// The listener may be owned or shared (`Arc<TcpListener>`). The tunnel
/// manager shares one: the socket then stays bound, and registered with
/// the runtime exactly once, while the servers of successive connection
/// attempts come and go.
pub async fn serve_with<L>(
    listener: L,
    netstack: Arc<NetStack>,
    dns: Arc<MullvadDns>,
    options: ServeOptions,
) where
    L: std::borrow::Borrow<TcpListener>,
{
    let listener = listener.borrow();
    let slots = Arc::new(Semaphore::new(options.max_clients.max(1)));
    let mut backoff = ACCEPT_BACKOFF_MIN;
    loop {
        // Take a slot before accepting: at the limit, further clients stay
        // in the listen backlog instead of being accepted and dropped.
        let Ok(permit) = slots.clone().acquire_owned().await else {
            return;
        };
        let (stream, peer) = match listener.accept().await {
            Ok(accepted) => {
                backoff = ACCEPT_BACKOFF_MIN;
                accepted
            }
            Err(error) => {
                log::warn!("SOCKS accept failed: {error}; pausing {backoff:?}");
                drop(permit);
                tokio::time::sleep(backoff).await;
                backoff = (backoff * 2).min(ACCEPT_BACKOFF_MAX);
                continue;
            }
        };
        let netstack = netstack.clone();
        let dns = dns.clone();
        let options = options.clone();
        tokio::spawn(async move {
            let _permit = permit;
            if let Some(guard) = options.guard {
                let Ok(local) = stream.local_addr() else {
                    return;
                };
                let verdict = tokio::task::spawn_blocking(move || guard.check(local, peer))
                    .await
                    .unwrap_or(Verdict::Allow);
                if verdict == Verdict::Reject {
                    // Close without a reply; the client learns nothing.
                    return;
                }
            }
            if let Err(error) = handle_client(stream, netstack, dns, &options).await {
                log::debug!("SOCKS client error: {error:#}");
            }
        });
    }
}

/// Address requested by a SOCKS5 CONNECT.
pub(crate) type SocksTarget = Target;

/// Result of the SOCKS5 greeting and request phase.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Negotiation {
    /// Not a SOCKS5 client; close without a reply.
    NotSocks5,
    /// Send this SOCKS5 reply code and close.
    Reject(u8),
    /// CONNECT to this target.
    Connect(SocksTarget),
}

/// Run the no-auth greeting and read one request. The greeting reply is
/// written here; a rejection reply is left to the caller.
pub(crate) async fn negotiate<S>(stream: &mut S) -> Result<Negotiation>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut header = [0u8; 2];
    stream.read_exact(&mut header).await?;
    if header[0] != 5 {
        return Ok(Negotiation::NotSocks5);
    }
    let mut methods = vec![0u8; header[1] as usize];
    stream.read_exact(&mut methods).await?;
    stream.write_all(&[5, 0]).await?; // no auth

    let mut request = [0u8; 4];
    stream.read_exact(&mut request).await?;
    if request[0] != 5 || request[1] != 1 {
        return Ok(Negotiation::Reject(7));
    }

    let target = match request[3] {
        1 => {
            let mut ip = [0u8; 4];
            stream.read_exact(&mut ip).await?;
            let port = read_port(stream).await?;
            SocksTarget::Ip(SocketAddr::from((Ipv4Addr::from(ip), port)))
        }
        3 => {
            let mut length = [0u8; 1];
            stream.read_exact(&mut length).await?;
            let mut host = vec![0u8; length[0] as usize];
            stream.read_exact(&mut host).await?;
            let port = read_port(stream).await?;
            SocksTarget::Domain(String::from_utf8(host)?, port)
        }
        4 => {
            let mut ip = [0u8; 16];
            stream.read_exact(&mut ip).await?;
            let port = read_port(stream).await?;
            SocksTarget::Ip(SocketAddr::from((Ipv6Addr::from(ip), port)))
        }
        // Unknown address type.
        _ => return Ok(Negotiation::Reject(8)),
    };
    Ok(Negotiation::Connect(target))
}

async fn handle_client(
    mut stream: TcpStream,
    netstack: Arc<NetStack>,
    dns: Arc<MullvadDns>,
    options: &ServeOptions,
) -> Result<()> {
    let negotiation = tokio::time::timeout(options.negotiation_timeout, negotiate(&mut stream))
        .await
        .map_err(|_| anyhow::anyhow!("SOCKS negotiation timed out"))??;
    let target = match negotiation {
        Negotiation::NotSocks5 => return Ok(()),
        Negotiation::Reject(code) => {
            write_reply(&mut stream, code, None).await?;
            return Ok(());
        }
        Negotiation::Connect(target) => target,
    };
    let requested_ipv6 = matches!(target, Target::Ip(SocketAddr::V6(_)));
    let unspecified = requested_ipv6.then(|| SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0)));
    if options.dead.as_ref().is_some_and(|health| health.is_dead()) {
        // General failure: the tunnel is gone (fail closed, at once).
        write_reply(&mut stream, 1, unspecified).await?;
        return Ok(());
    }
    let policy = Policy::new(netstack.has_ipv6());
    let connector = TunnelConnector {
        netstack,
        timeout: DEFAULT_CONNECT_TIMEOUT,
    };
    // The target is a visited site: trace level only.
    log::trace!("SOCKS CONNECT {target:?}");
    match dial::dial(&*dns, &connector, target, policy).await {
        Ok((connection, address)) => {
            write_reply(&mut stream, 0, Some(address)).await?;
            relay(stream, connection).await
        }
        Err(error) => {
            log::trace!("SOCKS CONNECT failed: {error}");
            write_reply(&mut stream, error.socks_reply(), unspecified).await?;
            Err(error.into())
        }
    }
}

async fn read_port<S: AsyncRead + Unpin>(stream: &mut S) -> Result<u16> {
    let mut port = [0u8; 2];
    stream.read_exact(&mut port).await?;
    Ok(u16::from_be_bytes(port))
}

/// Encode a SOCKS5 reply. The bound address is reported as the unspecified
/// address of the connection's family (ATYP 1 or 4): the tunnel-internal
/// source address is nobody's business, but the address type tells the
/// client which family the connection uses. Without a family (greeting-level
/// rejections) the reply uses IPv4.
pub(crate) fn encode_reply(code: u8, family_of: Option<SocketAddr>) -> Vec<u8> {
    match family_of {
        Some(SocketAddr::V6(_)) => {
            let mut reply = vec![5, code, 0, 4];
            reply.extend_from_slice(&[0u8; 16]);
            reply.extend_from_slice(&[0, 0]);
            reply
        }
        _ => vec![5, code, 0, 1, 0, 0, 0, 0, 0, 0],
    }
}

async fn write_reply<S: AsyncWrite + Unpin>(
    stream: &mut S,
    code: u8,
    family_of: Option<SocketAddr>,
) -> Result<()> {
    stream.write_all(&encode_reply(code, family_of)).await?;
    Ok(())
}

/// Why a relay ended early.
#[derive(Debug)]
enum RelayError {
    /// The browser side failed or reset: abort the tunnel connection.
    Client(std::io::Error),
    /// The tunnel side was reset or failed: reset the browser connection.
    Remote(NetError),
}

/// Copy data both ways until both directions are finished, with TCP
/// half-close in each direction: when the browser shuts down its sending
/// side, a FIN goes to the remote host and the answer keeps flowing back;
/// when the remote host sends its FIN, the browser's socket is shut down
/// for writing and its upload keeps flowing on. A reset on either side is
/// passed on as a reset (RST), never as a clean end of stream, so a
/// truncated download is not mistaken for a complete one.
pub(crate) async fn relay(mut stream: TcpStream, connection: TcpConnection) -> Result<()> {
    let result = {
        let (mut reader, mut writer) = stream.split();
        let connection = &connection;
        let up = async {
            let mut buffer = vec![0u8; 16 * 1024];
            loop {
                let n = reader.read(&mut buffer).await.map_err(RelayError::Client)?;
                if n == 0 {
                    connection.shutdown_write();
                    return Ok::<(), RelayError>(());
                }
                connection
                    .write_all(&buffer[..n])
                    .await
                    .map_err(RelayError::Remote)?;
            }
        };
        let down = async {
            let mut buffer = vec![0u8; 16 * 1024];
            loop {
                let n = connection
                    .read(&mut buffer)
                    .await
                    .map_err(RelayError::Remote)?;
                if n == 0 {
                    writer.shutdown().await.map_err(RelayError::Client)?;
                    return Ok::<(), RelayError>(());
                }
                writer
                    .write_all(&buffer[..n])
                    .await
                    .map_err(RelayError::Client)?;
            }
        };
        tokio::try_join!(up, down).map(|_| ())
    };
    match result {
        Ok(()) => Ok(()),
        Err(RelayError::Remote(error)) => {
            // Reset the browser's connection: SO_LINGER 0 makes the close
            // send a RST instead of a FIN.
            let _ = socket2::SockRef::from(&stream).set_linger(Some(Duration::ZERO));
            drop(stream);
            Err(anyhow::anyhow!("tunnel connection ended: {error}"))
        }
        Err(RelayError::Client(error)) => {
            connection.abort();
            Err(anyhow::anyhow!("browser connection ended: {error}"))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::duplex;

    /// Feed `input` to `negotiate` and return its result plus everything it
    /// wrote back to the client.
    async fn run(input: &[u8]) -> (Result<Negotiation>, Vec<u8>) {
        let (mut client, mut server) = duplex(4096);
        client.write_all(input).await.unwrap();
        client.shutdown().await.unwrap();
        let result = negotiate(&mut server).await;
        drop(server);
        let mut written = Vec::new();
        client.read_to_end(&mut written).await.unwrap();
        (result, written)
    }

    #[tokio::test]
    async fn parses_ipv4_connect() {
        let (result, written) = run(&[5, 1, 0, 5, 1, 0, 1, 192, 0, 2, 10, 0x01, 0xbb]).await;
        assert_eq!(
            result.unwrap(),
            Negotiation::Connect(SocksTarget::Ip("192.0.2.10:443".parse().unwrap()))
        );
        assert_eq!(written, vec![5, 0], "no-auth greeting reply");
    }

    #[tokio::test]
    async fn parses_domain_connect() {
        let mut input = vec![5, 2, 0, 2, 5, 1, 0, 3, 11];
        input.extend_from_slice(b"example.com");
        input.extend_from_slice(&80u16.to_be_bytes());
        let (result, _) = run(&input).await;
        assert_eq!(
            result.unwrap(),
            Negotiation::Connect(SocksTarget::Domain("example.com".to_string(), 80))
        );
    }

    #[tokio::test]
    async fn rejects_unsupported_commands() {
        // BIND (2) and UDP ASSOCIATE (3) get "command not supported".
        for command in [2u8, 3] {
            let (result, written) = run(&[5, 1, 0, 5, command, 0, 1, 0, 0, 0, 0, 0, 0]).await;
            assert_eq!(result.unwrap(), Negotiation::Reject(7));
            assert_eq!(written, vec![5, 0]);
        }
        // Wrong version in the request.
        let (result, _) = run(&[5, 1, 0, 4, 1, 0, 1]).await;
        assert_eq!(result.unwrap(), Negotiation::Reject(7));
    }

    #[tokio::test]
    async fn parses_ipv6_connect() {
        let mut input = vec![5, 1, 0, 5, 1, 0, 4];
        input.extend_from_slice(&"2001:db8::1".parse::<Ipv6Addr>().unwrap().octets());
        input.extend_from_slice(&443u16.to_be_bytes());
        let (result, written) = run(&input).await;
        assert_eq!(
            result.unwrap(),
            Negotiation::Connect(SocksTarget::Ip("[2001:db8::1]:443".parse().unwrap()))
        );
        assert_eq!(written, vec![5, 0]);

        // A truncated IPv6 address is an error, not a rejection.
        let (result, _) = run(&[5, 1, 0, 5, 1, 0, 4, 0x20, 0x01, 0x0d, 0xb8]).await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn rejects_unknown_address_types() {
        for atyp in [0u8, 2, 5, 9] {
            let (result, _) = run(&[5, 1, 0, 5, 1, 0, atyp]).await;
            assert_eq!(result.unwrap(), Negotiation::Reject(8), "atyp {atyp}");
        }
    }

    #[tokio::test]
    async fn ignores_non_socks5_clients() {
        let (result, written) = run(b"GET / HTTP/1.1\r\n").await;
        assert_eq!(result.unwrap(), Negotiation::NotSocks5);
        assert!(written.is_empty());
        let (result, _) = run(&[4, 1, 0, 80, 192, 0, 2, 1, 0]).await;
        assert_eq!(result.unwrap(), Negotiation::NotSocks5);
    }

    #[tokio::test]
    async fn malformed_input_is_an_error() {
        // Truncated greeting, truncated methods, truncated request.
        for input in [
            &[5u8][..],
            &[5, 3, 0][..],
            &[5, 1, 0, 5, 1][..],
            &[5, 1, 0, 5, 1, 0, 1, 192, 0][..],
            &[5, 1, 0, 5, 1, 0, 3, 10, b'a', b'b'][..],
        ] {
            let (result, _) = run(input).await;
            assert!(result.is_err(), "accepted {input:?}");
        }
        // Domain names must be UTF-8.
        let (result, _) = run(&[5, 1, 0, 5, 1, 0, 3, 2, 0xff, 0xfe, 0, 80]).await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn reply_has_ipv4_shape_by_default() {
        let (mut client, mut server) = duplex(64);
        write_reply(&mut server, 8, None).await.unwrap();
        drop(server);
        let mut written = Vec::new();
        client.read_to_end(&mut written).await.unwrap();
        assert_eq!(written, vec![5, 8, 0, 1, 0, 0, 0, 0, 0, 0]);
    }

    #[test]
    fn reply_address_type_follows_the_connection_family() {
        let v4 = encode_reply(0, Some("192.0.2.1:443".parse().unwrap()));
        assert_eq!(v4, vec![5, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
        let v6 = encode_reply(0, Some("[2001:db8::1]:443".parse().unwrap()));
        assert_eq!(v6.len(), 4 + 16 + 2);
        assert_eq!(&v6[..4], &[5, 0, 0, 4]);
        assert!(
            v6[4..].iter().all(|byte| *byte == 0),
            "no tunnel address leaks"
        );
        let failed = encode_reply(3, Some("[::]:0".parse().unwrap()));
        assert_eq!(&failed[..4], &[5, 3, 0, 4]);
    }

    /// A SOCKS5 server on a stack whose tunnel goes nowhere (these tests
    /// never get past the negotiation).
    async fn server(options: ServeOptions) -> (u16, crate::transport::RelayTask) {
        use crate::netstack::TunnelAddrs;
        let (tx, rx) = tokio::sync::mpsc::channel(16);
        std::mem::forget(rx);
        let netstack = NetStack::new(
            tx,
            TunnelAddrs {
                ipv4: Ipv4Addr::new(10, 0, 0, 2),
                ipv6: None,
            },
            1380,
        );
        let dns = MullvadDns::new(netstack.clone(), Ipv4Addr::new(10, 0, 0, 1));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let task = tokio::spawn(serve_with(listener, netstack, dns, options));
        (port, crate::transport::RelayTask::new(task))
    }

    /// Whether the server answers a greeting on `stream` within `wait`.
    async fn greets(stream: &mut TcpStream, wait: Duration) -> bool {
        stream.write_all(&[5, 1, 0]).await.unwrap();
        let mut reply = [0u8; 2];
        matches!(
            tokio::time::timeout(wait, stream.read_exact(&mut reply)).await,
            Ok(Ok(_))
        )
    }

    #[tokio::test]
    async fn silent_clients_are_dropped_after_the_negotiation_timeout() {
        let (port, _task) = server(ServeOptions {
            negotiation_timeout: Duration::from_millis(200),
            ..ServeOptions::default()
        })
        .await;
        let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let mut buffer = [0u8; 1];
        // Generous bound: the property is "closed", not "closed quickly".
        let read = tokio::time::timeout(Duration::from_secs(20), stream.read(&mut buffer))
            .await
            .expect("the server closes a silent client");
        assert!(matches!(read, Ok(0) | Err(_)));
    }

    #[tokio::test]
    async fn clients_beyond_the_limit_wait_until_a_slot_is_free() {
        let (port, _task) = server(ServeOptions {
            max_clients: 2,
            ..ServeOptions::default()
        })
        .await;
        let mut first = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let mut second = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        assert!(greets(&mut first, Duration::from_secs(10)).await);
        assert!(greets(&mut second, Duration::from_secs(10)).await);
        // The third connection is not taken up while both slots are busy:
        // it waits in the listen backlog, unanswered.
        let mut third = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        assert!(!greets(&mut third, Duration::from_millis(300)).await);
        // A slot frees up: the waiting client is served.
        drop(first);
        let mut reply = [0u8; 2];
        tokio::time::timeout(Duration::from_secs(10), third.read_exact(&mut reply))
            .await
            .expect("served once a slot is free")
            .unwrap();
        assert_eq!(reply, [5, 0]);
    }

    #[tokio::test]
    async fn other_users_are_turned_away_before_the_greeting() {
        use crate::peercred::PeerGuard;
        // A guard whose every lookup says "another user".
        let guard: &'static PeerGuard = Box::leak(Box::new(PeerGuard::rejecting_for_tests()));
        let (port, _task) = server(ServeOptions {
            guard: Some(guard),
            ..ServeOptions::default()
        })
        .await;
        let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let _ = stream.write_all(&[5, 1, 0]).await;
        let mut buffer = [0u8; 2];
        let read = tokio::time::timeout(Duration::from_secs(10), stream.read(&mut buffer))
            .await
            .expect("closed in time");
        assert!(matches!(read, Ok(0) | Err(_)), "no SOCKS reply: {read:?}");
        assert_eq!(guard.status()["rejected"], 1);

        // The real guard of this platform lets this process's own (same
        // user) connections through.
        let (port, _task) = server(ServeOptions {
            guard: Some(PeerGuard::global()),
            ..ServeOptions::default()
        })
        .await;
        let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        assert!(greets(&mut stream, Duration::from_secs(10)).await);
    }
}
