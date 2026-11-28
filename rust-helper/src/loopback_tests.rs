//! Loopback integration tests: two WireGuard peers on this machine, talking
//! over `127.0.0.1` / `::1` with throwaway keys.
//!
//! The "server" peer is a [`WgTunnel`] with its own dual-stack
//! [`NetStack`] that runs a TCP echo service on port 7 and a minimal DNS
//! service on port 53 (`echo.test` → `10.0.0.1` / `fd00::1`). The "client"
//! peer is the real [`Tunnel`] used by the helper, with the real SOCKS5
//! server and in-tunnel resolver on top. Nothing leaves the machine and no
//! Mullvad account is involved.
//!
//! The WireGuard layer does not expose the local port of its UDP socket, so
//! the two peers are joined by a small UDP "wire" with known sockets: the
//! server sends a handshake initiation first so the wire learns the server's
//! address, then the client connects through the wire.
//!
//! The obfuscation tests put the relay side of each transport between the
//! client and the wire, all on loopback: the `tcp2udp` half of Mullvad's
//! udp-over-tcp, Mullvad's MASQUE (QUIC) proxy server with a throwaway
//! self-signed certificate, an LWO shim built from Mullvad's own
//! obfuscate/deobfuscate functions, and a Shadowsocks server (the
//! `shadowsocks` crate's server side, AES-256-GCM, password `mullvad`) that
//! stands in for the relay-hosted service. The client side is the helper's real
//! code ([`obfuscation::start_single`], [`obfuscation::start_race`]).

use crate::dns::MullvadDns;
use crate::netstack::{spawn_wireguard_loops, NetStack, TcpConnection, Tunnel, TunnelAddrs};
use crate::obfuscation::{self, Candidate, LwoVersion, Method, Obfuscator, Race};
use crate::socks;
use crate::transport;
use crate::wg::{self, WgTunnel};
use bytes::BytesMut;
use parking_lot::Mutex;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::task::JoinSet;
use wireguard_netstack::WireGuardConfig;
use x25519_dalek::{PublicKey, StaticSecret};

const SERVER_V4: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);
const SERVER_V6: Ipv6Addr = Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1);
const CLIENT_V4: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 2);
const CLIENT_V6: Ipv6Addr = Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 2);
const MTU: u16 = 1380;
const ECHO_PORT: u16 = 7;
/// Reads until the client's FIN, then answers with the byte count.
const UPLOAD_PORT: u16 = 9;
/// Sends a greeting and its FIN at once, then counts what still arrives.
const DOWNLOAD_PORT: u16 = 10;
/// Sends part of a response, then resets the connection.
const RESET_PORT: u16 = 11;
const STEP: Duration = Duration::from_secs(10);
/// How long the test servers' listeners wait for a connection: as long as
/// the harness lives (its tasks are aborted with it), so a slow machine
/// never finds a service gone because a listener gave up.
const LISTEN: Duration = Duration::from_secs(3600);

fn keypair() -> ([u8; 32], [u8; 32]) {
    let secret: [u8; 32] = rand::random();
    let public = PublicKey::from(&StaticSecret::from(secret));
    (secret, public.to_bytes())
}

/// Forwards datagrams between the client-facing and server-facing sockets,
/// learning each side's address from the first datagram it sends.
struct Wire {
    client_side: SocketAddr,
    server_side: SocketAddr,
    server_known: Arc<tokio::sync::Notify>,
    _task: transport::RelayTask,
}

impl Wire {
    async fn new(client_bind: SocketAddr) -> Self {
        let client_socket = Arc::new(UdpSocket::bind(client_bind).await.unwrap());
        let server_socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let client_side = client_socket.local_addr().unwrap();
        let server_side = server_socket.local_addr().unwrap();
        let server_known = Arc::new(tokio::sync::Notify::new());
        let known = server_known.clone();
        let task = tokio::spawn(async move {
            let mut client: Option<SocketAddr> = None;
            let mut server: Option<SocketAddr> = None;
            let mut from_client = vec![0u8; 65535];
            let mut from_server = vec![0u8; 65535];
            loop {
                tokio::select! {
                    Ok((size, from)) = client_socket.recv_from(&mut from_client) => {
                        client = Some(from);
                        if let Some(server) = server {
                            let _ = server_socket.send_to(&from_client[..size], server).await;
                        }
                    }
                    Ok((size, from)) = server_socket.recv_from(&mut from_server) => {
                        if server.is_none() {
                            known.notify_one();
                        }
                        server = Some(from);
                        if let Some(client) = client {
                            let _ = client_socket.send_to(&from_server[..size], client).await;
                        }
                    }
                }
            }
        });
        Self {
            client_side,
            server_side,
            server_known,
            _task: transport::RelayTask::new(task),
        }
    }
}

/// Read exactly `buffer.len()` bytes from a tunnel connection.
async fn read_exact(connection: &TcpConnection, buffer: &mut [u8]) -> Option<()> {
    let mut offset = 0;
    while offset < buffer.len() {
        let read = connection.read(&mut buffer[offset..]).await.ok()?;
        if read == 0 {
            return None;
        }
        offset += read;
    }
    Some(())
}

/// Answer one DNS-over-TCP query: `echo.test` A/AAAA, NXDOMAIN otherwise.
async fn serve_dns(connection: TcpConnection) {
    let mut length = [0u8; 2];
    if read_exact(&connection, &mut length).await.is_none() {
        return;
    }
    let mut query = vec![0u8; u16::from_be_bytes(length) as usize];
    if read_exact(&connection, &mut query).await.is_none() || query.len() < 17 {
        return;
    }
    let question = &query[12..];
    let qtype = u16::from_be_bytes([query[query.len() - 4], query[query.len() - 3]]);
    let name_is_echo = question.starts_with(b"\x04echo\x04test\x00");
    let rdata: Option<Vec<u8>> = match (name_is_echo, qtype) {
        (true, 1) => Some(SERVER_V4.octets().to_vec()),
        (true, 28) => Some(SERVER_V6.octets().to_vec()),
        _ => None,
    };
    let mut response = query[..2].to_vec();
    response.extend_from_slice(if name_is_echo {
        &[0x81, 0x80]
    } else {
        &[0x81, 0x83]
    });
    response.extend_from_slice(&[0, 1, 0, rdata.is_some() as u8, 0, 0, 0, 0]);
    response.extend_from_slice(question);
    if let Some(rdata) = rdata {
        response.extend_from_slice(&[0xc0, 0x0c]);
        response.extend_from_slice(&qtype.to_be_bytes());
        response.extend_from_slice(&[0, 1, 0, 0, 0, 60, 0, rdata.len() as u8]);
        response.extend_from_slice(&rdata);
    }
    let mut framed = (response.len() as u16).to_be_bytes().to_vec();
    framed.extend_from_slice(&response);
    let _ = connection.write_all(&framed).await;
}

/// Echo until the peer closes; record the peer's address.
async fn serve_echo(connection: TcpConnection, peers: Arc<Mutex<Vec<SocketAddr>>>) {
    peers.lock().push(connection.peer_addr());
    let mut buffer = vec![0u8; 4096];
    while let Ok(read) = connection.read(&mut buffer).await {
        if read == 0 || connection.write_all(&buffer[..read]).await.is_err() {
            break;
        }
    }
}

/// Read until the peer's FIN; returns the bytes read, `None` on an error.
async fn read_to_fin(connection: &TcpConnection) -> Option<usize> {
    let mut buffer = vec![0u8; 4096];
    let mut total = 0;
    loop {
        match connection.read(&mut buffer).await {
            Ok(0) => return Some(total),
            Ok(read) => total += read,
            Err(_) => return None,
        }
    }
}

/// The half-close and reset services (see the port constants).
async fn serve_special(port: u16, connection: TcpConnection, uploads: Arc<Mutex<Vec<usize>>>) {
    match port {
        UPLOAD_PORT => {
            if let Some(total) = read_to_fin(&connection).await {
                let _ = connection
                    .write_all(format!("got {total}").as_bytes())
                    .await;
                connection.shutdown_write();
            }
        }
        DOWNLOAD_PORT => {
            let _ = connection.write_all(b"hello").await;
            connection.shutdown_write();
            if let Some(total) = read_to_fin(&connection).await {
                uploads.lock().push(total);
            }
        }
        RESET_PORT => {
            let _ = connection.write_all(&[7u8; 3000]).await;
            // Give the data a moment to leave before the RST.
            tokio::time::sleep(Duration::from_millis(100)).await;
            connection.abort();
        }
        _ => {}
    }
    // Keep the socket until the peer is done with it.
    tokio::time::sleep(Duration::from_secs(1)).await;
}

struct Server {
    public_key: [u8; 32],
    netstack: Arc<NetStack>,
    /// Peers of the echo connections, in order.
    echo_peers: Arc<Mutex<Vec<SocketAddr>>>,
    /// Bytes the download service received after its own FIN.
    uploads: Arc<Mutex<Vec<usize>>>,
    _tasks: JoinSet<()>,
}

/// Start the server peer. Its WireGuard endpoint is the wire's server side.
async fn start_server(
    wire: &Wire,
    client_public: [u8; 32],
    secret: [u8; 32],
    public_key: [u8; 32],
    psk: Option<[u8; 32]>,
) -> Server {
    let config = WireGuardConfig {
        private_key: secret,
        peer_public_key: client_public,
        peer_endpoint: wire.server_side,
        tunnel_ip: SERVER_V4,
        preshared_key: psk,
        keepalive_seconds: None,
        mtu: Some(MTU),
    };
    let wg = WgTunnel::new(config, None).await.unwrap();
    let incoming = wg.take_incoming_receiver().unwrap();
    let netstack = NetStack::new(
        wg.outgoing_sender(),
        TunnelAddrs {
            ipv4: SERVER_V4,
            ipv6: Some(SERVER_V6),
        },
        MTU,
    );
    let mut tasks = JoinSet::new();
    let health = crate::netstack::TunnelHealth::new();
    spawn_wireguard_loops(&mut tasks, &wg, &health);
    tasks.spawn(netstack.clone().run_poll_loop());
    tasks.spawn(netstack.clone().run_rx_loop(incoming));

    let echo_peers = Arc::new(Mutex::new(Vec::new()));
    let uploads = Arc::new(Mutex::new(Vec::new()));
    for port in [UPLOAD_PORT, DOWNLOAD_PORT, RESET_PORT] {
        let stack = netstack.clone();
        let uploads = uploads.clone();
        tasks.spawn(async move {
            while let Ok(connection) = TcpConnection::accept(stack.clone(), port, LISTEN).await {
                tokio::spawn(serve_special(port, connection, uploads.clone()));
            }
        });
    }
    // Several listeners per port, so concurrent connections (A and AAAA
    // lookups, parallel attempts) each find one.
    for _ in 0..4 {
        let dns_stack = netstack.clone();
        tasks.spawn(async move {
            while let Ok(connection) = TcpConnection::accept(dns_stack.clone(), 53, LISTEN).await {
                serve_dns(connection).await;
            }
        });
        let echo_stack = netstack.clone();
        let peers = echo_peers.clone();
        tasks.spawn(async move {
            while let Ok(connection) =
                TcpConnection::accept(echo_stack.clone(), ECHO_PORT, LISTEN).await
            {
                serve_echo(connection, peers.clone()).await;
            }
        });
    }

    // Let the wire learn the server's address.
    let known = wire.server_known.notified();
    wg.initiate_handshake().await.unwrap();
    tokio::time::timeout(STEP, known)
        .await
        .expect("wire saw the server");

    Server {
        public_key,
        netstack,
        echo_peers,
        uploads,
        _tasks: tasks,
    }
}

struct Harness {
    server: Server,
    client: Tunnel,
    socks_port: u16,
    _wire: Wire,
    /// The client side of the outer path (loopback relays, transports).
    outer: OuterSide,
    _socks: tokio::task::JoinHandle<()>,
}

impl Drop for Harness {
    fn drop(&mut self) {
        self._socks.abort();
    }
}

/// How the client reaches the server peer.
#[derive(Debug, Clone, Copy)]
enum Outer {
    /// Straight to the wire over IPv4.
    Plain,
    /// Through the IPv6 outer transport to the wire on `::1`.
    Ipv6,
    Udp2Tcp {
        ipv6: bool,
    },
    Lwo {
        version: LwoVersion,
        ipv6: bool,
    },
    Quic {
        ipv6: bool,
    },
    /// Relay-hosted Shadowsocks (the explicit `shadowsocks` setting).
    Shadowsocks {
        ipv6: bool,
    },
    /// `auto`'s race: plain WireGuard and LWO towards silent sockets, then
    /// UDP-over-TCP, which is the only one that answers.
    RaceToUdp2Tcp,
    /// `auto`'s race where plain WireGuard answers.
    RaceToPlain,
}

impl Outer {
    fn loopback(ipv6: bool) -> &'static str {
        if ipv6 {
            "[::1]:0"
        } else {
            "127.0.0.1:0"
        }
    }

    fn mtu(self) -> u16 {
        match self {
            Self::Plain | Self::Ipv6 | Self::Lwo { .. } => MTU,
            _ => obfuscation::SINGLE_MTU,
        }
    }
}

/// The client side of an outer path and the relay-side servers behind it.
#[derive(Default)]
struct OuterSide {
    relays: Vec<transport::RelayTask>,
    race: Option<Race>,
    /// Relay-side servers: tcp2udp, MASQUE proxy, LWO shim, Shadowsocks.
    servers: JoinSet<()>,
    /// Sockets that never answer (losing race candidates).
    _silent: Vec<UdpSocket>,
    /// Datagrams the LWO shim received without obfuscation.
    lwo_plain: Arc<AtomicUsize>,
    /// Forwarding targets the Shadowsocks clients asked for.
    shadowsocks_targets: Arc<Mutex<Vec<SocketAddr>>>,
    /// The client tunnel's socket, which the loopback relays serve.
    pin: transport::PeerPin,
}

impl OuterSide {
    /// Stop the client side: every relay and transport.
    fn stop_client(&mut self) {
        self.relays.clear();
        self.race = None;
    }
}

/// The `tcp2udp` side of udp-over-tcp: accept TCP connections on `bind`
/// and forward their datagrams to `forward_to` over UDP.
async fn udp2tcp_server(
    bind: &str,
    forward_to: SocketAddr,
    servers: &mut JoinSet<()>,
) -> SocketAddr {
    let listener = TcpListener::bind(bind).await.unwrap();
    let address = listener.local_addr().unwrap();
    servers.spawn(async move {
        let mut connections = JoinSet::new();
        while let Ok((stream, _)) = listener.accept().await {
            let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            udp.connect(forward_to).await.unwrap();
            connections.spawn(udp2tcp::process_udp_over_tcp(udp, stream, None));
        }
    });
    address
}

/// An LWO relay: deobfuscate what arrives on `bind` and forward it to
/// `forward_to`; obfuscate the answers. Datagrams that arrive without
/// obfuscation are counted in `plain` (and still forwarded, so a leak would
/// not go unnoticed by a passing test).
async fn lwo_server(
    bind: &str,
    forward_to: SocketAddr,
    version: LwoVersion,
    server_key: [u8; 32],
    client_key: [u8; 32],
    plain: Arc<AtomicUsize>,
    servers: &mut JoinSet<()>,
) -> SocketAddr {
    use tunnel_obfuscation::lwo::{self, v2};
    let outside = Arc::new(UdpSocket::bind(bind).await.unwrap());
    let inside = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    inside.connect(forward_to).await.unwrap();
    let address = outside.local_addr().unwrap();
    let client = Arc::new(Mutex::new(None::<SocketAddr>));

    let (from, to, peer) = (outside.clone(), inside.clone(), client.clone());
    servers.spawn(async move {
        let mut buffer = vec![0u8; 65535];
        while let Ok((mut size, sender)) = from.recv_from(&mut buffer).await {
            *peer.lock() = Some(sender);
            match version {
                LwoVersion::V1 => {
                    if buffer[1] & 0x80 == 0 {
                        plain.fetch_add(1, Ordering::SeqCst);
                    }
                    lwo::deobfuscate(&mut buffer[..size], &server_key);
                }
                LwoVersion::V2 => match v2::deobfuscate(&mut buffer[..size], &server_key) {
                    v2::Verdict::Lwo { trim_to } => size = trim_to.unwrap_or(size),
                    v2::Verdict::Plain => {
                        plain.fetch_add(1, Ordering::SeqCst);
                    }
                    v2::Verdict::Invalid => continue,
                },
            }
            let _ = to.send(&buffer[..size]).await;
        }
    });
    servers.spawn(async move {
        let mut buffer = vec![0u8; 65535];
        while let Ok(size) = inside.recv(&mut buffer).await {
            let Some(client) = *client.lock() else {
                continue;
            };
            let packet = match version {
                LwoVersion::V1 => {
                    let mut packet = buffer[..size].to_vec();
                    lwo::obfuscate(&mut rand::rng(), &mut packet, &client_key);
                    packet
                }
                LwoVersion::V2 => {
                    let mut packet =
                        v2::pad(&buffer[..size]).unwrap_or_else(|| buffer[..size].to_vec());
                    v2::obfuscate(&mut packet, &server_key);
                    packet
                }
            };
            let _ = outside.send_to(&packet, client).await;
        }
    });
    address
}

/// The relay-hosted Shadowsocks service: decrypt what arrives on `bind`
/// (AES-256-GCM, password `mullvad`, as in Mullvad's client), record the
/// requested target and forward the payload to `forward_to`, which stands in
/// for the relay's own WireGuard port; encrypt the answers with that target
/// as their source, as the real service does.
async fn shadowsocks_server(
    bind: &str,
    forward_to: SocketAddr,
    targets: Arc<Mutex<Vec<SocketAddr>>>,
    servers: &mut JoinSet<()>,
) -> SocketAddr {
    use shadowsocks::{
        config::{ServerConfig, ServerType},
        context::Context,
        crypto::CipherKind,
        relay::{udprelay::proxy_socket::UdpSocketType, Address},
        ProxySocket,
    };
    let socket = UdpSocket::bind(bind).await.unwrap();
    let address = socket.local_addr().unwrap();
    let config = ServerConfig::new(address, "mullvad", CipherKind::AES_256_GCM).unwrap();
    let outside = Arc::new(ProxySocket::from_socket(
        UdpSocketType::Server,
        Context::new_shared(ServerType::Server),
        &config,
        shadowsocks::net::UdpSocket::from(socket),
    ));
    let inside = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    inside.connect(forward_to).await.unwrap();
    // (client, requested target) of the latest datagram.
    let peer = Arc::new(Mutex::new(None::<(SocketAddr, SocketAddr)>));

    let (from, to, latest) = (outside.clone(), inside.clone(), peer.clone());
    servers.spawn(async move {
        let mut buffer = vec![0u8; 65535];
        while let Ok((size, client, target, _)) = from.recv_from(&mut buffer).await {
            let Address::SocketAddress(target) = target else {
                continue;
            };
            targets.lock().push(target);
            *latest.lock() = Some((client, target));
            let _ = to.send(&buffer[..size]).await;
        }
    });
    servers.spawn(async move {
        let mut buffer = vec![0u8; 65535];
        while let Ok(size) = inside.recv(&mut buffer).await {
            let Some((client, target)) = *peer.lock() else {
                continue;
            };
            let _ = outside
                .send_to(client, &Address::SocketAddress(target), &buffer[..size])
                .await;
        }
    });
    address
}

const QUIC_HOSTNAME: &str = "aa-one-wg-001.relays.example";
const QUIC_TOKEN: &str = "throwaway-test-token";

/// Mullvad's MASQUE proxy server on `bind`, with a certificate generated
/// for this run. It forwards to whatever target the client asks for.
async fn quic_server(bind: &str, servers: &mut JoinSet<()>) -> SocketAddr {
    use mullvad_masque_proxy::server::{AllowedIps, Server, ServerParams};
    use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
    let certified = rcgen::generate_simple_self_signed(vec![QUIC_HOSTNAME.to_string()]).unwrap();
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(certified.key_pair.serialize_der()));
    let mut tls = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(vec![certified.cert.der().clone()], key)
    .unwrap();
    tls.max_early_data_size = u32::MAX;
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let params = ServerParams::builder()
        .allowed_hosts(AllowedIps::default())
        .hostname(Some(QUIC_HOSTNAME.to_string()))
        .auth_header(Some(format!("Bearer {QUIC_TOKEN}")))
        .build();
    let server = Server::bind(bind.parse().unwrap(), Arc::new(tls), params).unwrap();
    let address = server.local_addr().unwrap();
    servers.spawn(async move {
        let _ = server.run().await;
    });
    address
}

/// Start the relay-side server and the client side of `outer`. Returns the
/// WireGuard endpoint for the client.
async fn open_outer(
    outer: Outer,
    wire: &Wire,
    client_public: [u8; 32],
    server_public: [u8; 32],
) -> (SocketAddr, OuterSide) {
    let mut side = OuterSide::default();
    let target = wire.client_side;
    let pin = side.pin.clone();
    let single = |obfuscator: Obfuscator| {
        let pin = pin.clone();
        async move {
            obfuscation::start_single(&obfuscator, client_public, pin)
                .await
                .unwrap()
        }
    };
    let endpoint = match outer {
        Outer::Plain => target,
        Outer::Ipv6 => {
            let (endpoint, task) = transport::start_direct_relay(target, side.pin.clone())
                .await
                .unwrap();
            side.relays.push(task);
            endpoint
        }
        Outer::Udp2Tcp { ipv6 } => {
            let server = udp2tcp_server(Outer::loopback(ipv6), target, &mut side.servers).await;
            let (endpoint, task) = single(Obfuscator::Udp2Tcp { endpoint: server }).await;
            side.relays.push(task);
            endpoint
        }
        Outer::Lwo { version, ipv6 } => {
            let server = lwo_server(
                Outer::loopback(ipv6),
                target,
                version,
                server_public,
                client_public,
                side.lwo_plain.clone(),
                &mut side.servers,
            )
            .await;
            let (endpoint, task) = single(Obfuscator::Lwo {
                endpoint: server,
                server_public_key: server_public,
                version,
            })
            .await;
            side.relays.push(task);
            endpoint
        }
        Outer::Shadowsocks { ipv6 } => {
            let server = shadowsocks_server(
                Outer::loopback(ipv6),
                target,
                side.shadowsocks_targets.clone(),
                &mut side.servers,
            )
            .await;
            // The same target Mullvad's client asks the relay for.
            let family = if ipv6 {
                transport::IpFamily::V6
            } else {
                transport::IpFamily::V4
            };
            let (endpoint, task) = single(Obfuscator::Shadowsocks {
                endpoint: server,
                target: obfuscation::relay_local_target(family),
            })
            .await;
            side.relays.push(task);
            endpoint
        }
        Outer::Quic { ipv6 } => {
            let server = quic_server(Outer::loopback(ipv6), &mut side.servers).await;
            let (endpoint, task) = single(Obfuscator::Quic {
                endpoint: server,
                hostname: QUIC_HOSTNAME.to_string(),
                token: QUIC_TOKEN.to_string(),
                target,
            })
            .await;
            side.relays.push(task);
            endpoint
        }
        Outer::RaceToUdp2Tcp | Outer::RaceToPlain => {
            let silent_direct = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let silent_lwo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let direct = match outer {
                Outer::RaceToPlain => target,
                _ => silent_direct.local_addr().unwrap(),
            };
            let tcp = udp2tcp_server("127.0.0.1:0", target, &mut side.servers).await;
            let candidates = vec![
                Candidate::Direct(direct),
                Candidate::Obfuscated(Obfuscator::Lwo {
                    endpoint: silent_lwo.local_addr().unwrap(),
                    server_public_key: server_public,
                    version: LwoVersion::V1,
                }),
                Candidate::Obfuscated(Obfuscator::Udp2Tcp { endpoint: tcp }),
            ];
            side._silent = vec![silent_direct, silent_lwo];
            let race = obfuscation::start_race(candidates, client_public, STEP, side.pin.clone())
                .await
                .unwrap();
            let endpoint = race.endpoint;
            side.race = Some(race);
            endpoint
        }
    };
    (endpoint, side)
}

/// Bring up server + client. `outer_ipv6` sends the client's WireGuard
/// datagrams to the wire over `::1` through the IPv6 outer transport.
/// `client_ipv6` gives the client tunnel an IPv6 address.
async fn harness(psk: bool, outer_ipv6: bool, client_ipv6: bool) -> Harness {
    let outer = if outer_ipv6 {
        Outer::Ipv6
    } else {
        Outer::Plain
    };
    harness_via(psk, outer, client_ipv6).await
}

/// Bring up server + client with the client reaching the server via `outer`.
async fn harness_via(psk: bool, outer: Outer, client_ipv6: bool) -> Harness {
    let wire_bind: SocketAddr = if matches!(outer, Outer::Ipv6) {
        "[::1]:0".parse().unwrap()
    } else {
        "127.0.0.1:0".parse().unwrap()
    };
    let wire = Wire::new(wire_bind).await;
    let (client_secret, client_public) = keypair();
    let (server_secret, server_public) = keypair();
    let psk = psk.then(rand::random::<[u8; 32]>);
    let server = start_server(&wire, client_public, server_secret, server_public, psk).await;

    let (endpoint, outer_side) = open_outer(outer, &wire, client_public, server.public_key).await;
    let config = WireGuardConfig {
        private_key: client_secret,
        peer_public_key: server.public_key,
        peer_endpoint: endpoint,
        tunnel_ip: CLIENT_V4,
        preshared_key: psk,
        keepalive_seconds: Some(25),
        mtu: Some(outer.mtu()),
    };
    // The helper gives an LWO v2 peer Mullvad's randomised timers.
    let timers = match outer {
        Outer::Lwo {
            version: LwoVersion::V2,
            ..
        } => Some(wg::lwo_v2_timer_params()),
        _ => None,
    };
    let client = Tunnel::connect(
        config,
        client_ipv6.then_some(CLIENT_V6),
        STEP,
        timers,
        Some(&outer_side.pin),
    )
    .await
    .expect("client handshake");

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let socks_port = listener.local_addr().unwrap().port();
    let dns = MullvadDns::new(client.netstack(), SERVER_V4);
    let socks = tokio::spawn(socks::serve(listener, client.netstack(), dns));
    Harness {
        server,
        client,
        socks_port,
        _wire: wire,
        outer: outer_side,
        _socks: socks,
    }
}

/// Echo `payload` over a direct tunnel connection to `target`.
async fn echo_direct(client: &Tunnel, target: SocketAddr, payload: &[u8]) {
    let connection = tokio::time::timeout(STEP, TcpConnection::connect(client.netstack(), target))
        .await
        .expect("connect in time")
        .expect("connect");
    assert_eq!(connection.peer_addr(), target);
    let expected_local = if target.is_ipv6() {
        IpAddr::V6(CLIENT_V6)
    } else {
        IpAddr::V4(CLIENT_V4)
    };
    assert_eq!(connection.local_addr().ip(), expected_local);
    connection.write_all(payload).await.unwrap();
    let mut echoed = vec![0u8; payload.len()];
    tokio::time::timeout(STEP, read_exact(&connection, &mut echoed))
        .await
        .expect("echo in time")
        .expect("echo");
    assert_eq!(echoed, payload);
}

/// SOCKS5 CONNECT through the helper's proxy. Returns the reply and, on
/// success, the open stream.
async fn socks_connect(port: u16, request: &[u8]) -> (Vec<u8>, TcpStream) {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    stream.write_all(&[5, 1, 0]).await.unwrap();
    let mut greeting = [0u8; 2];
    stream.read_exact(&mut greeting).await.unwrap();
    assert_eq!(greeting, [5, 0]);
    stream.write_all(request).await.unwrap();
    let mut head = [0u8; 4];
    tokio::time::timeout(STEP, stream.read_exact(&mut head))
        .await
        .expect("reply in time")
        .unwrap();
    let rest = match head[3] {
        1 => 6,
        4 => 18,
        other => panic!("unexpected reply address type {other}"),
    };
    let mut tail = vec![0u8; rest];
    stream.read_exact(&mut tail).await.unwrap();
    let mut reply = head.to_vec();
    reply.extend_from_slice(&tail);
    (reply, stream)
}

fn domain_request(host: &str, port: u16) -> Vec<u8> {
    let mut request = vec![5, 1, 0, 3, host.len() as u8];
    request.extend_from_slice(host.as_bytes());
    request.extend_from_slice(&port.to_be_bytes());
    request
}

fn ipv6_request(address: Ipv6Addr, port: u16) -> Vec<u8> {
    let mut request = vec![5, 1, 0, 4];
    request.extend_from_slice(&address.octets());
    request.extend_from_slice(&port.to_be_bytes());
    request
}

async fn assert_echo(stream: &mut TcpStream, payload: &[u8]) {
    stream.write_all(payload).await.unwrap();
    let mut echoed = vec![0u8; payload.len()];
    tokio::time::timeout(STEP, stream.read_exact(&mut echoed))
        .await
        .expect("echo in time")
        .unwrap();
    assert_eq!(echoed, payload);
}

fn ipv6_loopback_available() -> bool {
    std::net::UdpSocket::bind("[::1]:0").is_ok()
}

async fn dual_stack_round_trip(psk: bool, outer_ipv6: bool) {
    let harness = harness(psk, outer_ipv6, true).await;
    check_round_trip(&harness).await;
}

/// Echo over both families directly and through SOCKS5, and check what the
/// server saw.
async fn check_round_trip(harness: &Harness) {
    assert!(harness.client.netstack().has_ipv6());

    // Direct tunnel TCP over IPv6 and IPv4, with a payload larger than one
    // segment so the IPv6 MSS is exercised.
    let payload: Vec<u8> = (0..20_000u32).map(|i| (i % 251) as u8).collect();
    echo_direct(
        &harness.client,
        SocketAddr::from((SERVER_V6, ECHO_PORT)),
        &payload,
    )
    .await;
    echo_direct(
        &harness.client,
        SocketAddr::from((SERVER_V4, ECHO_PORT)),
        b"ipv4",
    )
    .await;

    // SOCKS5 with a domain: A and AAAA through the in-tunnel resolver, IPv6
    // preferred, reply address type IPv6.
    let (reply, mut stream) =
        socks_connect(harness.socks_port, &domain_request("echo.test", ECHO_PORT)).await;
    assert_eq!(reply[1], 0, "SOCKS success");
    assert_eq!(reply[3], 4, "IPv6 chosen for a dual-stack name");
    assert_echo(&mut stream, b"hello over ipv6").await;

    // SOCKS5 with an IPv6 literal (ATYP 4).
    let (reply, mut stream) =
        socks_connect(harness.socks_port, &ipv6_request(SERVER_V6, ECHO_PORT)).await;
    assert_eq!(&reply[..4], &[5, 0, 0, 4]);
    assert_echo(&mut stream, b"literal").await;

    // Unknown names fail with "host unreachable".
    let (reply, _) = socks_connect(
        harness.socks_port,
        &domain_request("nowhere.test", ECHO_PORT),
    )
    .await;
    assert_eq!(reply[1], 4);

    // The server saw the client's tunnel addresses, IPv6 first.
    let peers = harness.server.echo_peers.lock().clone();
    let ips: Vec<IpAddr> = peers.iter().map(|peer| peer.ip()).collect();
    let (v4, v6) = (IpAddr::V4(CLIENT_V4), IpAddr::V6(CLIENT_V6));
    assert_eq!(ips, [v6, v4, v6, v6]);
    assert!(harness.server.netstack.has_ipv6());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ipv6_inside_the_tunnel_over_ipv4_transport() {
    dual_stack_round_trip(false, false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ipv6_inside_the_tunnel_with_preshared_key() {
    dual_stack_round_trip(true, false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ipv6_inside_the_tunnel_over_ipv6_transport() {
    if !ipv6_loopback_available() {
        eprintln!("skipping: ::1 is not available on this machine");
        return;
    }
    dual_stack_round_trip(true, true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tunnel_without_ipv6_fails_closed() {
    let harness = harness(false, false, false).await;
    assert!(!harness.client.netstack().has_ipv6());

    // An IPv6 literal is refused at once with "network unreachable".
    let started = std::time::Instant::now();
    let (reply, _) = socks_connect(harness.socks_port, &ipv6_request(SERVER_V6, ECHO_PORT)).await;
    assert_eq!(&reply[..4], &[5, 3, 0, 4]);
    assert!(started.elapsed() < Duration::from_secs(5));

    // A dual-stack name goes over IPv4 (only A is asked).
    let (reply, mut stream) =
        socks_connect(harness.socks_port, &domain_request("echo.test", ECHO_PORT)).await;
    assert_eq!(&reply[..4], &[5, 0, 0, 1]);
    assert_echo(&mut stream, b"ipv4 only").await;

    let peers = harness.server.echo_peers.lock().clone();
    assert_eq!(peers.len(), 1, "the IPv6 literal never reached the server");
    assert_eq!(peers[0].ip(), IpAddr::V4(CLIENT_V4));

    // And the direct API refuses IPv6 too.
    let error = TcpConnection::connect(
        harness.client.netstack(),
        SocketAddr::from((SERVER_V6, ECHO_PORT)),
    )
    .await
    .err()
    .unwrap();
    assert_eq!(error, crate::netstack::NetError::Ipv6Unavailable);
}

/// The client never emits a packet that is not WireGuard-encrypted: every
/// IP packet of the stack goes to the tunnel's channel. Here the stack's
/// channel is captured and every packet checked for the tunnel source.
#[tokio::test]
async fn stack_packets_only_carry_tunnel_source_addresses() {
    let (tx, mut rx) = tokio::sync::mpsc::channel::<BytesMut>(64);
    let netstack = NetStack::new(
        tx,
        TunnelAddrs {
            ipv4: CLIENT_V4,
            ipv6: Some(CLIENT_V6),
        },
        MTU,
    );
    for target in ["[2001:db8::1]:443", "192.0.2.1:443"] {
        let _ = TcpConnection::connect_timeout(
            netstack.clone(),
            target.parse().unwrap(),
            Duration::from_millis(50),
        )
        .await;
    }
    let mut seen = 0;
    while let Ok(packet) = rx.try_recv() {
        seen += 1;
        match packet[0] >> 4 {
            4 => assert_eq!(&packet[12..16], &CLIENT_V4.octets()),
            6 => assert_eq!(&packet[8..24], &CLIENT_V6.octets()),
            version => panic!("unexpected IP version {version}"),
        }
    }
    assert!(seen >= 2);
}

// ---------------------------------------------------------------------------
// Obfuscation transports
// ---------------------------------------------------------------------------

/// A full dual-stack round trip through `outer`. Skipped (with a note) when
/// the outer path needs `::1` and it is not available.
async fn obfuscated_round_trip(psk: bool, outer: Outer) -> Option<Harness> {
    let needs_ipv6 = matches!(
        outer,
        Outer::Udp2Tcp { ipv6: true }
            | Outer::Lwo { ipv6: true, .. }
            | Outer::Quic { ipv6: true }
            | Outer::Shadowsocks { ipv6: true }
    );
    if needs_ipv6 && !ipv6_loopback_available() {
        eprintln!("skipping: ::1 is not available on this machine");
        return None;
    }
    let harness = harness_via(psk, outer, true).await;
    check_round_trip(&harness).await;
    assert_eq!(
        harness.outer.lwo_plain.load(Ordering::SeqCst),
        0,
        "every datagram on the LWO path was obfuscated"
    );
    Some(harness)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn udp2tcp_over_ipv4() {
    obfuscated_round_trip(false, Outer::Udp2Tcp { ipv6: false }).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn udp2tcp_over_ipv6_with_preshared_key() {
    obfuscated_round_trip(true, Outer::Udp2Tcp { ipv6: true }).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn lwo_v1_over_ipv4() {
    let outer = Outer::Lwo {
        version: LwoVersion::V1,
        ipv6: false,
    };
    obfuscated_round_trip(false, outer).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn lwo_v2_with_preshared_key() {
    let outer = Outer::Lwo {
        version: LwoVersion::V2,
        ipv6: false,
    };
    obfuscated_round_trip(true, outer).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn lwo_over_ipv6() {
    let outer = Outer::Lwo {
        version: LwoVersion::V1,
        ipv6: true,
    };
    obfuscated_round_trip(true, outer).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn quic_over_ipv4() {
    obfuscated_round_trip(false, Outer::Quic { ipv6: false }).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn quic_over_ipv6_with_preshared_key() {
    obfuscated_round_trip(true, Outer::Quic { ipv6: true }).await;
}

/// The explicit `shadowsocks` setting: Mullvad's Shadowsocks transport to
/// the relay-hosted service, which is asked to forward to the relay's own
/// WireGuard port on loopback of the family it was reached over.
async fn shadowsocks_round_trip(psk: bool, ipv6: bool) {
    let Some(harness) = obfuscated_round_trip(psk, Outer::Shadowsocks { ipv6 }).await else {
        return;
    };
    let family = if ipv6 {
        transport::IpFamily::V6
    } else {
        transport::IpFamily::V4
    };
    let targets = harness.outer.shadowsocks_targets.lock().clone();
    assert!(!targets.is_empty());
    assert!(
        targets
            .iter()
            .all(|target| *target == obfuscation::relay_local_target(family)),
        "{targets:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shadowsocks_relay_hosted_over_ipv4() {
    shadowsocks_round_trip(false, false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shadowsocks_relay_hosted_over_ipv6_with_preshared_key() {
    shadowsocks_round_trip(true, true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn auto_race_settles_on_the_method_that_answers() {
    let mut harness = obfuscated_round_trip(false, Outer::RaceToUdp2Tcp)
        .await
        .unwrap();
    let race = harness.outer.race.as_mut().unwrap();
    let winner = race.winner().await.unwrap();
    assert_eq!(winner.method(), Some(Method::Udp2Tcp));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn auto_race_keeps_plain_wireguard_when_it_answers() {
    let mut harness = obfuscated_round_trip(false, Outer::RaceToPlain)
        .await
        .unwrap();
    let race = harness.outer.race.as_mut().unwrap();
    let winner = race.winner().await.unwrap();
    assert_eq!(winner.method(), None, "plain WireGuard goes first");
}

/// Once the obfuscation stops (disconnect, or a failed connection), the
/// tunnel has no path left: nothing falls back to sending plain WireGuard
/// or anything else outside the obfuscated path.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stopping_the_obfuscation_cuts_the_tunnel_off() {
    for outer in [
        Outer::Udp2Tcp { ipv6: false },
        Outer::Lwo {
            version: LwoVersion::V1,
            ipv6: false,
        },
        Outer::Quic { ipv6: false },
        Outer::Shadowsocks { ipv6: false },
        Outer::RaceToUdp2Tcp,
    ] {
        let mut harness = harness_via(false, outer, false).await;
        echo_direct(
            &harness.client,
            SocketAddr::from((SERVER_V4, ECHO_PORT)),
            b"before",
        )
        .await;
        harness.outer.stop_client();
        let result = TcpConnection::connect_timeout(
            harness.client.netstack(),
            SocketAddr::from((SERVER_V4, ECHO_PORT)),
            Duration::from_secs(1),
        )
        .await;
        assert!(result.is_err(), "{outer:?}: the tunnel still worked");
        assert_eq!(harness.server.echo_peers.lock().len(), 1, "{outer:?}");
    }
}

// ---------------------------------------------------------------------------
// TCP half-close and resets through SOCKS5
// ---------------------------------------------------------------------------

fn ipv4_request(address: Ipv4Addr, port: u16) -> Vec<u8> {
    let mut request = vec![5, 1, 0, 1];
    request.extend_from_slice(&address.octets());
    request.extend_from_slice(&port.to_be_bytes());
    request
}

/// The browser shuts down its sending side (`SHUT_WR`) after a request: the
/// FIN reaches the server, and the server's answer still comes back.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn client_half_close_still_gets_the_response() {
    let harness = harness(false, false, false).await;
    let (reply, mut stream) =
        socks_connect(harness.socks_port, &ipv4_request(SERVER_V4, UPLOAD_PORT)).await;
    assert_eq!(reply[1], 0);
    let upload: Vec<u8> = (0..50_000u32).map(|i| i as u8).collect();
    stream.write_all(&upload).await.unwrap();
    stream.shutdown().await.unwrap();
    let mut answer = Vec::new();
    tokio::time::timeout(STEP, stream.read_to_end(&mut answer))
        .await
        .expect("answer in time")
        .expect("a clean end of stream");
    assert_eq!(answer, b"got 50000");
}

/// The server sends its FIN first: the browser sees the end of the
/// download, and its upload keeps flowing to the server afterwards.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn remote_half_close_keeps_the_upload_open() {
    let harness = harness(false, false, false).await;
    let (reply, mut stream) =
        socks_connect(harness.socks_port, &ipv4_request(SERVER_V4, DOWNLOAD_PORT)).await;
    assert_eq!(reply[1], 0);
    let mut greeting = [0u8; 5];
    stream.read_exact(&mut greeting).await.unwrap();
    assert_eq!(&greeting, b"hello");
    let mut more = [0u8; 1];
    let read = tokio::time::timeout(STEP, stream.read(&mut more))
        .await
        .expect("the server's FIN arrives")
        .unwrap();
    assert_eq!(read, 0, "end of the download");

    let upload = vec![3u8; 30_000];
    stream.write_all(&upload).await.unwrap();
    stream.shutdown().await.unwrap();
    for _ in 0..1000 {
        if !harness.server.uploads.lock().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(*harness.server.uploads.lock(), vec![30_000]);
}

/// A reset from the server reaches the browser as a reset, not as a clean
/// end of stream, so a truncated response is never taken as complete.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn remote_reset_reaches_the_browser_as_a_reset() {
    let harness = harness(false, false, false).await;
    let (reply, mut stream) =
        socks_connect(harness.socks_port, &ipv4_request(SERVER_V4, RESET_PORT)).await;
    assert_eq!(reply[1], 0);
    let mut received = Vec::new();
    let result = tokio::time::timeout(STEP, stream.read_to_end(&mut received))
        .await
        .expect("the connection ends in time");
    let error = result.expect_err("a reset must not look like a clean EOF");
    assert_eq!(error.kind(), std::io::ErrorKind::ConnectionReset, "{error}");
    assert!(received.len() <= 3000);

    // The tunnel API reports it the same way.
    let connection = TcpConnection::connect(
        harness.client.netstack(),
        SocketAddr::from((SERVER_V4, RESET_PORT)),
    )
    .await
    .unwrap();
    let mut buffer = vec![0u8; 4096];
    let outcome = loop {
        match tokio::time::timeout(STEP, connection.read(&mut buffer))
            .await
            .expect("in time")
        {
            Ok(0) => break Ok(()),
            Ok(_) => continue,
            Err(error) => break Err(error),
        }
    };
    assert_eq!(outcome, Err(crate::netstack::NetError::Reset));
}

/// Once the tunnel is marked dead, the SOCKS5 server refuses new CONNECTs
/// at once with "general failure" instead of letting them time out.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dead_tunnel_refuses_new_connections_at_once() {
    let harness = harness(false, false, false).await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let health = harness.client.health();
    let options = socks::ServeOptions {
        dead: Some(health.clone()),
        ..socks::ServeOptions::default()
    };
    let dns = MullvadDns::new(harness.client.netstack(), SERVER_V4);
    let _server = transport::RelayTask::new(tokio::spawn(socks::serve_with(
        listener,
        harness.client.netstack(),
        dns,
        options,
    )));
    let (reply, mut stream) = socks_connect(port, &ipv4_request(SERVER_V4, ECHO_PORT)).await;
    assert_eq!(reply[1], 0);
    assert_echo(&mut stream, b"alive").await;

    health.mark_dead("test");
    let (reply, _) = socks_connect(port, &ipv4_request(SERVER_V4, ECHO_PORT)).await;
    assert_eq!(reply[1], 1, "general failure");
    assert_eq!(health.reason().as_deref(), Some("test"));
}
