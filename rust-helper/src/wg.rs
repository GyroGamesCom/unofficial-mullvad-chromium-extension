//! The WireGuard layer of every tunnel: gotatun's noise session (`Tunn`)
//! plus a UDP socket, with channels for the IP packets that go in and out.
//!
//! This replaces `wireguard_netstack::WireGuardTunnel`, which wraps gotatun
//! 0.2 and its fixed WireGuard timers. It keeps the same shape (send,
//! receive and timer loops; a handshake helper) but is built on gotatun
//! 0.10's public `noise::Tunn`, the version Mullvad's client uses at the
//! pinned revision, because that version takes [`TimerParams`]: LWO v2
//! relays expect randomised WireGuard timers (see [`lwo_v2_timer_params`]
//! and docs/obfuscation.md).
//!
//! Like the original, the UDP socket is IPv4 and sends only to the configured
//! peer endpoint; datagrams from anywhere else are dropped. Outgoing data
//! packets are zero-padded to a multiple of 16 bytes (capped at the MTU), as
//! the WireGuard paper specifies and as Mullvad's client and the kernel
//! implementation do.

use anyhow::{anyhow, Context, Result};
use bytes::BytesMut;
pub use gotatun::noise::TimerParams;
use gotatun::noise::{
    errors::WireGuardError, index_table::IndexTable, rate_limiter::RateLimiter, Tunn, TunnResult,
};
use gotatun::packet::{Packet, WgKind};
use gotatun::tun::MtuWatcher;
use gotatun::x25519::{PublicKey, StaticSecret};
use parking_lot::Mutex;
use rand::rngs::StdRng;
use rand::{RngCore, SeedableRng};
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use wireguard_netstack::WireGuardConfig;

/// WireGuard protocol constants (WireGuard paper, section 6.1). Custom timer
/// parameters are checked against them by [`check_timer_params`].
pub const REKEY_AFTER_TIME: Duration = Duration::from_secs(120);
pub const REJECT_AFTER_TIME: Duration = Duration::from_secs(180);
pub const REKEY_ATTEMPT_TIME: Duration = Duration::from_secs(90);

/// Size of the UDP socket's send and receive buffers.
const SOCKET_BUFFER: usize = 1024 * 1024;

/// How often the timers are checked: the same 250 ms gotatun's own device
/// sleeps between two passes.
const TIMER_TICK: Duration = Duration::from_millis(250);

/// The WireGuard timers Mullvad's client gives an LWO v2 peer
/// (`tunnel_obfuscation::gotatun_transport::lwo_timer_params`), built from
/// the same constants in `tunnel_obfuscation::lwo::v2::timers`. gotatun
/// samples each deadline uniformly from its range whenever the timer is
/// armed:
///
/// | Timer | Standard | LWO v2 |
/// |---|---|---|
/// | passive keepalive | 10 s | 8–12 s |
/// | new handshake after unanswered data | 15–15.333 s | 13–17 s |
/// | handshake retransmit (`REKEY_TIMEOUT` + jitter) | 5–5.333 s | 4.75–5.25 s |
/// | rekey after time (initiator) | 120 s | 100–120 s |
///
/// `REJECT_AFTER_TIME`, `REKEY_ATTEMPT_TIME`, the message limits and the
/// persistent keepalive stay fixed.
pub fn lwo_v2_timer_params() -> TimerParams {
    use tunnel_obfuscation::lwo::v2::timers;
    TimerParams {
        keepalive_timeout: timers::KEEPALIVE_TIMEOUT,
        new_handshake_timeout: timers::NEW_HANDSHAKE_TIMEOUT,
        rekey_timeout: timers::REKEY_TIMEOUT,
        rekey_after_time: timers::REKEY_AFTER_TIME,
    }
}

/// Check that custom timers stay within WireGuard's security bounds:
/// sessions are never used longer than the protocol allows (rekeying may
/// only move earlier), handshake retries keep happening well inside
/// `REKEY_ATTEMPT_TIME`, and a passive keepalive is due before the peer
/// would give up on silence and start a new handshake.
pub fn check_timer_params(params: &TimerParams) -> Result<()> {
    let ranges = [
        ("keepalive", &params.keepalive_timeout),
        ("new handshake", &params.new_handshake_timeout),
        ("rekey timeout", &params.rekey_timeout),
        ("rekey after time", &params.rekey_after_time),
    ];
    for (name, range) in ranges {
        if range.start() > range.end() || range.start().is_zero() {
            return Err(anyhow!("invalid {name} range {range:?}"));
        }
    }
    if *params.rekey_after_time.end() > REKEY_AFTER_TIME {
        return Err(anyhow!("rekey after time may only be moved earlier"));
    }
    if *params.rekey_timeout.end() * 3 > REKEY_ATTEMPT_TIME {
        return Err(anyhow!("handshake retransmissions would be too sparse"));
    }
    if params.keepalive_timeout.end() >= params.new_handshake_timeout.start() {
        return Err(anyhow!(
            "the passive keepalive must come before a new handshake"
        ));
    }
    if *params.new_handshake_timeout.end() >= REJECT_AFTER_TIME {
        return Err(anyhow!(
            "new handshake timeout exceeds the session lifetime"
        ));
    }
    Ok(())
}

/// Build the noise session for `config`. `timers` replaces the standard
/// timers (after [`check_timer_params`]); `jitter_rng` is what gotatun
/// samples them with (injectable for tests).
pub(crate) fn new_tunn<R: RngCore + Send>(
    config: &WireGuardConfig,
    timers: Option<TimerParams>,
    jitter_rng: R,
) -> Result<Tunn<R>> {
    let peer_public_key = PublicKey::from(config.peer_public_key);
    let mut tunn = Tunn::new_with_rng(
        StaticSecret::from(config.private_key),
        peer_public_key,
        config.preshared_key,
        config.keepalive_seconds,
        IndexTable::from_os_rng(),
        Arc::new(RateLimiter::new(&peer_public_key, 0)),
        jitter_rng,
    );
    if let Some(timers) = timers {
        check_timer_params(&timers).context("refusing unsafe WireGuard timers")?;
        tunn.dangerously_set_timer_params(timers);
    }
    Ok(tunn)
}

/// A WireGuard tunnel that encrypts and decrypts IP packets.
pub struct WgTunnel {
    tunn: Mutex<Tunn>,
    udp_socket: UdpSocket,
    peer_endpoint: SocketAddr,
    tunnel_ip: Ipv4Addr,
    mtu: u16,
    incoming_tx: mpsc::Sender<BytesMut>,
    incoming_rx: Mutex<Option<mpsc::Receiver<BytesMut>>>,
    outgoing_tx: mpsc::Sender<BytesMut>,
    outgoing_rx: tokio::sync::Mutex<mpsc::Receiver<BytesMut>>,
}

impl WgTunnel {
    /// Create the tunnel and its UDP socket. Nothing is sent until
    /// [`WgTunnel::initiate_handshake`] or the first outgoing packet.
    pub async fn new(config: WireGuardConfig, timers: Option<TimerParams>) -> Result<Arc<Self>> {
        let tunn = new_tunn(&config, timers, StdRng::from_os_rng())?;
        let SocketAddr::V4(peer) = config.peer_endpoint else {
            // The socket is IPv4; IPv6 relays are reached through a loopback
            // relay (transport.rs).
            return Err(anyhow!("the WireGuard peer endpoint must be IPv4"));
        };
        // A peer on loopback is one of the helper's own relays: bind to
        // loopback too, so the socket's address is exactly what the relay
        // is pinned to and the socket is not reachable from the network.
        let bind = if peer.ip().is_loopback() {
            Ipv4Addr::LOCALHOST
        } else {
            Ipv4Addr::UNSPECIFIED
        };
        let udp_socket = UdpSocket::bind((bind, 0))
            .await
            .context("failed to bind the WireGuard UDP socket")?;
        let socket = socket2::SockRef::from(&udp_socket);
        if let Err(error) = socket.set_recv_buffer_size(SOCKET_BUFFER) {
            log::warn!("failed to set the WireGuard receive buffer: {error}");
        }
        if let Err(error) = socket.set_send_buffer_size(SOCKET_BUFFER) {
            log::warn!("failed to set the WireGuard send buffer: {error}");
        }
        let (incoming_tx, incoming_rx) = mpsc::channel(256);
        let (outgoing_tx, outgoing_rx) = mpsc::channel(256);
        Ok(Arc::new(Self {
            tunn: Mutex::new(tunn),
            udp_socket,
            peer_endpoint: config.peer_endpoint,
            tunnel_ip: config.tunnel_ip,
            mtu: config.mtu.unwrap_or(wireguard_netstack::DEFAULT_MTU as u16),
            incoming_tx,
            incoming_rx: Mutex::new(Some(incoming_rx)),
            outgoing_tx,
            outgoing_rx: tokio::sync::Mutex::new(outgoing_rx),
        }))
    }

    /// Our IPv4 address inside the tunnel.
    pub fn tunnel_ip(&self) -> Ipv4Addr {
        self.tunnel_ip
    }

    /// The local address of the UDP socket (what a loopback relay is pinned
    /// to).
    pub fn local_addr(&self) -> Result<SocketAddr> {
        self.udp_socket
            .local_addr()
            .context("failed to read the WireGuard socket address")
    }

    /// Where IP packets to encrypt and send go.
    pub fn outgoing_sender(&self) -> mpsc::Sender<BytesMut> {
        self.outgoing_tx.clone()
    }

    /// The decrypted IP packets (once; later calls return `None`).
    pub fn take_incoming_receiver(&self) -> Option<mpsc::Receiver<BytesMut>> {
        self.incoming_rx.lock().take()
    }

    /// The timers this tunnel runs with.
    #[cfg(test)]
    pub fn timer_params(&self) -> TimerParams {
        self.tunn.lock().timer_params().clone()
    }

    fn mtu_watcher(&self) -> MtuWatcher {
        MtuWatcher::new(self.mtu)
    }

    async fn send(&self, packet: impl Into<Packet>) {
        let packet: Packet = packet.into();
        if let Err(error) = self.udp_socket.send_to(&packet, self.peer_endpoint).await {
            log::debug!("WireGuard send to {} failed: {error}", self.peer_endpoint);
        }
    }

    /// Send a handshake initiation now.
    pub async fn initiate_handshake(&self) -> Result<()> {
        let initiation = self.tunn.lock().format_handshake_initiation(false);
        if let Some(packet) = initiation {
            let packet: Packet = packet.into();
            self.udp_socket
                .send_to(&packet, self.peer_endpoint)
                .await
                .context("failed to send the WireGuard handshake")?;
        }
        Ok(())
    }

    /// Wait until a session exists, or fail after `timeout`.
    pub async fn wait_for_handshake(&self, timeout: Duration) -> Result<()> {
        let started = tokio::time::Instant::now();
        loop {
            if self.tunn.lock().time_since_last_handshake().is_some() {
                log::info!("WireGuard handshake completed");
                return Ok(());
            }
            if started.elapsed() > timeout {
                return Err(anyhow!(
                    "WireGuard handshake timed out after {}s",
                    timeout.as_secs()
                ));
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    /// Decrypt one datagram from the peer. Returns the IP packet for the
    /// stack, if any, and the datagrams to send back (handshake responses,
    /// queued packets), which are sent after the lock is released.
    fn process_incoming(&self, data: &[u8]) -> (Option<BytesMut>, Vec<Packet>) {
        let Ok(wg) = Packet::from_bytes(BytesMut::from(data)).try_into_wg() else {
            log::trace!("dropping a datagram that is not WireGuard");
            return (None, Vec::new());
        };
        let mut tunn = self.tunn.lock();
        match tunn.handle_incoming_packet(wg) {
            TunnResult::Done => (None, Vec::new()),
            TunnResult::Err(error) => {
                log::debug!("WireGuard: {error:?}");
                (None, Vec::new())
            }
            TunnResult::WriteToNetwork(response) => {
                let mut replies = vec![Packet::from(response)];
                let mut mtu = self.mtu_watcher();
                replies.extend(tunn.get_queued_packets(&mut mtu).map(Packet::from));
                (None, replies)
            }
            TunnResult::WriteToTunnel(decrypted) if decrypted.is_empty() => (None, Vec::new()),
            TunnResult::WriteToTunnel(decrypted) => {
                (Some(BytesMut::from(&decrypted[..])), Vec::new())
            }
        }
    }

    /// Receive, decrypt and hand IP packets to the stack until the socket
    /// or the stack's channel closes.
    pub async fn run_receive_loop(self: &Arc<Self>) -> Result<()> {
        let mut buffer = vec![0u8; 65535];
        loop {
            let (size, from) = match self.udp_socket.recv_from(&mut buffer).await {
                Ok(received) => received,
                // An ICMP "unreachable" for an earlier datagram (reported on
                // every UDP socket on Windows, for example after a loopback
                // relay was replaced) leaves the socket usable; ending the
                // loop here would kill a working tunnel.
                Err(error) if crate::transport::is_transient_udp_error(&error) => {
                    log::debug!("WireGuard receive: ignoring {error}");
                    continue;
                }
                Err(error) => return Err(error).context("WireGuard UDP receive failed"),
            };
            if from != self.peer_endpoint {
                log::trace!("dropping a datagram from unknown peer {from}");
                continue;
            }
            let (packet, replies) = self.process_incoming(&buffer[..size]);
            for reply in replies {
                self.send(reply).await;
            }
            if let Some(packet) = packet {
                if self.incoming_tx.send(packet).await.is_err() {
                    return Ok(());
                }
            }
        }
    }

    /// Encrypt and send the stack's IP packets.
    pub async fn run_send_loop(self: &Arc<Self>) -> Result<()> {
        let mut outgoing = self.outgoing_rx.lock().await;
        let mut mtu = self.mtu_watcher();
        while let Some(packet) = outgoing.recv().await {
            let encrypted = self
                .tunn
                .lock()
                .handle_outgoing_packet(Packet::from_bytes(packet), Some(&mut mtu));
            if let Some(encrypted) = encrypted {
                self.send(encrypted).await;
            }
        }
        Ok(())
    }

    /// Keepalives, handshake retransmissions and rekeying.
    pub async fn run_timer_loop(self: &Arc<Self>) -> Result<()> {
        loop {
            let due: Option<WgKind> = match self.tunn.lock().update_timers() {
                Ok(packet) => packet,
                Err(WireGuardError::ConnectionExpired) => None,
                Err(error) => {
                    log::trace!("WireGuard timers: {error:?}");
                    None
                }
            };
            if let Some(packet) = due {
                self.send(packet).await;
            }
            tokio::time::sleep(TIMER_TICK).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::UdpSocket;

    fn config() -> WireGuardConfig {
        let peer = StaticSecret::from([7u8; 32]);
        WireGuardConfig {
            private_key: [1u8; 32],
            peer_public_key: PublicKey::from(&peer).to_bytes(),
            // A documentation address: nothing is sent in these tests.
            peer_endpoint: "192.0.2.1:51820".parse().unwrap(),
            tunnel_ip: Ipv4Addr::new(10, 0, 0, 2),
            preshared_key: None,
            keepalive_seconds: Some(25),
            mtu: Some(1380),
        }
    }

    const fn ms(millis: u64) -> Duration {
        Duration::from_millis(millis)
    }

    #[test]
    fn lwo_v2_timers_are_mullvads() {
        let params = lwo_v2_timer_params();
        // Pinned against tunnel-obfuscation's `lwo::v2::timers` at the
        // pinned revision (10 s ± 2 s, 15 s ± 2 s, 5 s ± 250 ms, 100–120 s).
        assert_eq!(params.keepalive_timeout, ms(8_000)..=ms(12_000));
        assert_eq!(params.new_handshake_timeout, ms(13_000)..=ms(17_000));
        assert_eq!(params.rekey_timeout, ms(4_750)..=ms(5_250));
        assert_eq!(params.rekey_after_time, ms(100_000)..=ms(120_000));
        check_timer_params(&params).unwrap();
        // gotatun's defaults are the standard timers and pass too.
        let standard = TimerParams::default();
        check_timer_params(&standard).unwrap();
        assert_eq!(*standard.rekey_after_time.end(), REKEY_AFTER_TIME);
        assert_ne!(standard, params);
    }

    #[test]
    fn unsafe_timers_are_rejected() {
        let base = lwo_v2_timer_params;
        let cases = [
            TimerParams {
                // Rekeying later than the protocol allows.
                rekey_after_time: ms(100_000)..=ms(130_000),
                ..base()
            },
            TimerParams {
                #[allow(clippy::reversed_empty_ranges)]
                keepalive_timeout: ms(12_000)..=ms(8_000),
                ..base()
            },
            TimerParams {
                rekey_timeout: Duration::ZERO..=ms(5_000),
                ..base()
            },
            TimerParams {
                rekey_timeout: ms(4_000)..=ms(40_000),
                ..base()
            },
            TimerParams {
                // Keepalive no longer due before the new-handshake timer.
                keepalive_timeout: ms(8_000)..=ms(14_000),
                ..base()
            },
            TimerParams {
                new_handshake_timeout: ms(13_000)..=ms(200_000),
                ..base()
            },
        ];
        for params in cases {
            assert!(check_timer_params(&params).is_err(), "{params:?}");
            assert!(new_tunn(&config(), Some(params), StdRng::seed_from_u64(1)).is_err());
        }
    }

    #[tokio::test]
    async fn tunnels_get_the_timers_they_are_given() {
        let standard = WgTunnel::new(config(), None).await.unwrap();
        assert_eq!(standard.timer_params(), TimerParams::default());
        let lwo = WgTunnel::new(config(), Some(lwo_v2_timer_params()))
            .await
            .unwrap();
        assert_eq!(lwo.timer_params(), lwo_v2_timer_params());
    }

    /// When an unanswered handshake initiation is sent again, measured on
    /// the real clock (gotatun's timers have no injectable clock; its RNG
    /// is injected).
    fn retransmit_after(timers: Option<TimerParams>, seed: u64) -> Duration {
        let mut tunn = new_tunn(&config(), timers, StdRng::seed_from_u64(seed)).unwrap();
        let started = std::time::Instant::now();
        assert!(tunn.format_handshake_initiation(false).is_some());
        loop {
            std::thread::sleep(ms(2));
            if let Ok(Some(WgKind::HandshakeInit(_))) = tunn.update_timers() {
                return started.elapsed();
            }
            assert!(started.elapsed() < Duration::from_secs(20), "no retransmit");
        }
    }

    /// The deadline gotatun draws first from `range` with this seed: the
    /// handshake retransmit timer is the first use of its RNG.
    fn first_sample(seed: u64, range: std::ops::RangeInclusive<Duration>) -> Duration {
        use rand::Rng;
        StdRng::seed_from_u64(seed).random_range(range)
    }

    /// A seed whose first LWO v2 retransmit deadline satisfies `wanted`.
    fn seed_where(wanted: impl Fn(Duration) -> bool) -> u64 {
        (0..10_000)
            .find(|seed| wanted(first_sample(*seed, lwo_v2_timer_params().rekey_timeout)))
            .expect("a seed")
    }

    /// The handshake retransmit deadline is drawn from the configured range
    /// with the (seeded) RNG: with LWO v2 timers it can come before the
    /// standard 5 s and stays within 5.25 s; the standard timers never retry
    /// before 5 s. Each retry happens at the deadline gotatun sampled, give
    /// or take the polling interval and scheduling.
    #[test]
    fn handshake_retransmit_follows_the_sampled_timer() {
        let early = seed_where(|deadline| deadline < ms(4_850));
        let late = seed_where(|deadline| deadline > ms(5_150));
        let lwo = lwo_v2_timer_params();
        let standard = TimerParams::default();
        let cases = [
            (
                Some(lwo.clone()),
                early,
                first_sample(early, lwo.rekey_timeout.clone()),
            ),
            (
                Some(lwo.clone()),
                late,
                first_sample(late, lwo.rekey_timeout.clone()),
            ),
            (
                None,
                early,
                first_sample(early, standard.rekey_timeout.clone()),
            ),
        ];
        for (_, _, deadline) in &cases {
            assert!((ms(4_750)..=ms(5_334)).contains(deadline));
        }
        assert!(cases[0].2 < ms(5_000), "LWO v2 can retry before 5 s");
        assert!(cases[2].2 >= ms(5_000), "standard never retries before 5 s");
        let threads: Vec<_> = cases
            .into_iter()
            .map(|(timers, seed, deadline)| {
                std::thread::spawn(move || (retransmit_after(timers, seed), deadline))
            })
            .collect();
        for thread in threads {
            let (elapsed, deadline) = thread.join().unwrap();
            // Never early. The upper bound is generous so a loaded machine
            // (late thread wake-ups) cannot fail the test; which deadline is
            // used is pinned exactly by the seeded samples above.
            assert!(
                elapsed >= deadline && elapsed < deadline + ms(2_500),
                "retransmitted after {elapsed:?}, sampled deadline {deadline:?}"
            );
        }
    }

    #[tokio::test]
    async fn ipv6_endpoints_are_refused_and_loopback_peers_get_a_loopback_socket() {
        let mut v6 = config();
        v6.peer_endpoint = "[2001:db8::1]:51820".parse().unwrap();
        assert!(WgTunnel::new(v6, None).await.is_err());

        let mut local = config();
        local.peer_endpoint = "127.0.0.1:9".parse().unwrap();
        let tunnel = WgTunnel::new(local, None).await.unwrap();
        assert!(tunnel.local_addr().unwrap().ip().is_loopback());
        let remote = WgTunnel::new(config(), None).await.unwrap();
        assert!(remote.local_addr().unwrap().ip().is_unspecified());
    }

    /// A WireGuard datagram that does not come from the configured peer
    /// endpoint is dropped unanswered, even a valid handshake initiation
    /// from the right key; the same datagram from the peer is answered.
    #[tokio::test]
    async fn datagrams_from_other_sources_are_dropped() {
        let peer_secret = [7u8; 32];
        let peer_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let stranger = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut ours = config();
        ours.peer_endpoint = peer_socket.local_addr().unwrap();
        let tunnel = WgTunnel::new(ours, None).await.unwrap();
        let our_address = tunnel.local_addr().unwrap();
        let receiver = tunnel.clone();
        let task = tokio::spawn(async move { receiver.run_receive_loop().await });

        // The peer's side of the handshake, made with the peer's key.
        let peer_config = WireGuardConfig {
            private_key: peer_secret,
            peer_public_key: PublicKey::from(&StaticSecret::from([1u8; 32])).to_bytes(),
            peer_endpoint: our_address,
            ..config()
        };
        let mut peer = new_tunn(&peer_config, None, StdRng::seed_from_u64(3)).unwrap();
        let initiation: Packet = peer.format_handshake_initiation(false).unwrap().into();

        let mut buffer = [0u8; 256];
        stranger.send_to(&initiation, our_address).await.unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(300), stranger.recv_from(&mut buffer))
                .await
                .is_err(),
            "answered a datagram from another source"
        );
        peer_socket.send_to(&initiation, our_address).await.unwrap();
        let (size, from) =
            tokio::time::timeout(Duration::from_secs(10), peer_socket.recv_from(&mut buffer))
                .await
                .expect("the peer gets its handshake response")
                .unwrap();
        assert_eq!(from, our_address);
        assert_eq!(buffer[0], 2, "a handshake response");
        assert_eq!(size, 92);

        // Garbage from the peer neither panics nor stops the loop.
        for garbage in [&[][..], &[4u8; 3][..], &[1u8; 148][..], &[4u8; 40][..]] {
            peer_socket.send_to(garbage, our_address).await.unwrap();
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(!task.is_finished(), "the receive loop survived");
        task.abort();
    }
}
