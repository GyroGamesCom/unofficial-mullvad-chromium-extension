//! Opening a TCP connection to a SOCKS5 target through the tunnel, with the
//! address-selection policy for names that have both IPv4 and IPv6
//! addresses.
//!
//! # Policy (a simplified Happy Eyeballs, RFC 8305)
//!
//! - **No IPv6 in the tunnel** (the device has no IPv6 address, or the
//!   tunnel MTU is below 1280): only A is queried and only IPv4 is used. An
//!   IPv6 literal fails at once with [`DialError::Ipv6Unavailable`] (SOCKS
//!   reply 3, "network unreachable"); nothing is sent.
//! - **Dual-stack tunnel**: A and AAAA are queried at the same time over the
//!   in-tunnel resolver.
//!   - IPv6 is preferred. As soon as an AAAA address is known an IPv6
//!     connection attempt starts.
//!   - If the A answer comes first, the AAAA answer gets
//!     [`Policy::resolution_delay`] (50 ms) more; after that IPv4 starts
//!     alone and a late AAAA answer is only used if IPv4 fails.
//!   - If the IPv6 attempt has not connected after
//!     [`Policy::attempt_delay`] (250 ms), an IPv4 attempt starts in
//!     parallel; the first to connect wins and the other is aborted.
//!   - A failed attempt starts the other family at once.
//!   - A family whose lookup fails, times out or returns nothing is simply
//!     not used; only when neither family yields a connection does the dial
//!     fail.
//!
//! So a broken IPv6 path costs at most 250 ms per new connection, and a slow
//! or broken AAAA lookup costs at most 50 ms once the A answer is in.

use crate::netstack::{NetError, NetStack, TcpConnection};
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;
use tokio::time::{sleep_until, Instant};

/// What to connect to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Target {
    Ip(SocketAddr),
    Domain(String, u16),
}

/// Name lookups through the tunnel.
pub trait Resolve: Sync {
    fn lookup_ipv4(
        &self,
        host: &str,
    ) -> impl Future<Output = anyhow::Result<Option<Ipv4Addr>>> + Send;
    fn lookup_ipv6(
        &self,
        host: &str,
    ) -> impl Future<Output = anyhow::Result<Option<Ipv6Addr>>> + Send;
}

/// TCP connections through the tunnel.
pub trait Connect: Sync {
    type Conn: Send;
    fn connect(
        &self,
        address: SocketAddr,
    ) -> impl Future<Output = Result<Self::Conn, NetError>> + Send;
}

/// Timing of the address selection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Policy {
    /// Whether the tunnel has an IPv6 address.
    pub ipv6: bool,
    /// How long to wait for AAAA after A has answered.
    pub resolution_delay: Duration,
    /// How long an IPv6 attempt runs alone before IPv4 starts too.
    pub attempt_delay: Duration,
}

impl Policy {
    pub fn new(ipv6: bool) -> Self {
        Self {
            ipv6,
            resolution_delay: Duration::from_millis(50),
            attempt_delay: Duration::from_millis(250),
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum DialError {
    #[error("IPv6 is not available in this tunnel")]
    Ipv6Unavailable,
    #[error("DNS lookup for {host} failed: {reason}")]
    Resolve { host: String, reason: String },
    #[error("{host} has no usable address")]
    NoAddress { host: String },
    #[error("connecting to {address} failed: {source}")]
    Connect {
        address: SocketAddr,
        source: NetError,
    },
}

impl DialError {
    /// The SOCKS5 reply code for this failure.
    pub fn socks_reply(&self) -> u8 {
        match self {
            DialError::Ipv6Unavailable => 3,
            DialError::Resolve { .. } | DialError::NoAddress { .. } => 4,
            DialError::Connect {
                source: NetError::Ipv6Unavailable,
                ..
            } => 3,
            DialError::Connect {
                source: NetError::Refused,
                ..
            } => 5,
            DialError::Connect { .. } => 4,
        }
    }
}

/// An IPv4-mapped IPv6 address (`::ffff:a.b.c.d`) is IPv4.
fn normalize(address: SocketAddr) -> SocketAddr {
    match address {
        SocketAddr::V6(v6) => match v6.ip().to_ipv4_mapped() {
            Some(v4) => SocketAddr::from((v4, v6.port())),
            None => address,
        },
        v4 => v4,
    }
}

/// A host name that is really an address literal (`192.0.2.1`,
/// `2001:db8::1` or `[2001:db8::1]`).
fn literal(host: &str) -> Option<IpAddr> {
    let trimmed = host
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
        .unwrap_or(host);
    trimmed.parse().ok()
}

/// Connect to `target` according to `policy`. Returns the connection and
/// the address it went to.
pub async fn dial<R: Resolve, C: Connect>(
    resolver: &R,
    connector: &C,
    target: Target,
    policy: Policy,
) -> Result<(C::Conn, SocketAddr), DialError> {
    let (host, port) = match target {
        Target::Ip(address) => return connect_address(connector, address, policy).await,
        Target::Domain(host, port) => match literal(&host) {
            Some(ip) => return connect_address(connector, SocketAddr::new(ip, port), policy).await,
            None => (host, port),
        },
    };
    if !policy.ipv6 {
        let address = match resolver.lookup_ipv4(&host).await {
            Ok(Some(address)) => SocketAddr::from((address, port)),
            Ok(None) => return Err(DialError::NoAddress { host }),
            Err(error) => {
                return Err(DialError::Resolve {
                    host,
                    reason: format!("{error:#}"),
                })
            }
        };
        return connect_address(connector, address, policy).await;
    }
    dual_stack(resolver, connector, &host, port, policy).await
}

async fn connect_address<C: Connect>(
    connector: &C,
    address: SocketAddr,
    policy: Policy,
) -> Result<(C::Conn, SocketAddr), DialError> {
    let address = normalize(address);
    if address.is_ipv6() && !policy.ipv6 {
        return Err(DialError::Ipv6Unavailable);
    }
    connector
        .connect(address)
        .await
        .map(|connection| (connection, address))
        .map_err(|source| DialError::Connect { address, source })
}

type Attempt<'a, T> = Pin<Box<dyn Future<Output = Result<T, NetError>> + Send + 'a>>;
type Lookup<'a, T> = Pin<Box<dyn Future<Output = anyhow::Result<Option<T>>> + Send + 'a>>;

/// Progress of one address family during a dual-stack dial. The lookup and
/// connection futures live in separate variables so `select!` can borrow
/// them independently.
#[derive(Default)]
struct Family {
    looking_up: bool,
    /// The resolved address (set once the lookup returned one).
    address: Option<SocketAddr>,
    /// Lookup failure, kept for the final error.
    lookup_error: Option<String>,
    connecting: bool,
    attempted: bool,
    connect_error: Option<NetError>,
}

impl Family {
    /// An address is known but has not been tried yet.
    fn ready(&self) -> bool {
        self.address.is_some() && !self.attempted
    }

    /// Can still produce a connection.
    fn alive(&self) -> bool {
        self.looking_up || self.connecting || self.ready()
    }
}

async fn dual_stack<R: Resolve, C: Connect>(
    resolver: &R,
    connector: &C,
    host: &str,
    port: u16,
    policy: Policy,
) -> Result<(C::Conn, SocketAddr), DialError> {
    let mut v6_lookup: Option<Lookup<'_, Ipv6Addr>> = Some(Box::pin(resolver.lookup_ipv6(host)));
    let mut v4_lookup: Option<Lookup<'_, Ipv4Addr>> = Some(Box::pin(resolver.lookup_ipv4(host)));
    let mut v6_attempt: Option<Attempt<'_, C::Conn>> = None;
    let mut v4_attempt: Option<Attempt<'_, C::Conn>> = None;
    let mut v6 = Family {
        looking_up: true,
        ..Family::default()
    };
    let mut v4 = Family {
        looking_up: true,
        ..Family::default()
    };
    // IPv4 may start once this instant has passed. `None` until either the
    // A answer starts the resolution delay or IPv6 starts its head start.
    let mut v4_allowed_at: Option<Instant> = None;

    loop {
        // Start whatever may start now.
        let now = Instant::now();
        if v6.ready() && !v4.connecting {
            let address = v6.address.expect("ready");
            v6.attempted = true;
            v6.connecting = true;
            v6_attempt = Some(Box::pin(connector.connect(address)));
            // Give IPv6 a head start before racing IPv4.
            v4_allowed_at = Some(now + policy.attempt_delay);
        }
        if v4.ready() {
            let allowed = !v6.alive() || v4_allowed_at.is_some_and(|at| now >= at);
            if allowed {
                let address = v4.address.expect("ready");
                v4.attempted = true;
                v4.connecting = true;
                v4_attempt = Some(Box::pin(connector.connect(address)));
            }
        }
        if !v6.alive() && !v4.alive() {
            break;
        }

        let deadline = v4_allowed_at.filter(|_| v4.ready());
        tokio::select! {
            result = async { v6_lookup.as_mut().expect("lookup").await }, if v6_lookup.is_some() => {
                v6_lookup = None;
                v6.looking_up = false;
                match result {
                    Ok(Some(address)) => v6.address = Some(SocketAddr::from((address, port))),
                    Ok(None) => {}
                    Err(error) => v6.lookup_error = Some(format!("{error:#}")),
                }
            }
            result = async { v4_lookup.as_mut().expect("lookup").await }, if v4_lookup.is_some() => {
                v4_lookup = None;
                v4.looking_up = false;
                match result {
                    Ok(Some(address)) => {
                        v4.address = Some(SocketAddr::from((address, port)));
                        if v4_allowed_at.is_none() {
                            v4_allowed_at = Some(Instant::now() + policy.resolution_delay);
                        }
                    }
                    Ok(None) => {}
                    Err(error) => v4.lookup_error = Some(format!("{error:#}")),
                }
            }
            result = async { v6_attempt.as_mut().expect("attempt").await }, if v6_attempt.is_some() => {
                v6_attempt = None;
                v6.connecting = false;
                match result {
                    Ok(connection) => return Ok((connection, v6.address.expect("attempted"))),
                    Err(error) => {
                        log::trace!("IPv6 attempt for {host} failed: {error}");
                        v6.connect_error = Some(error);
                        // Fall back to IPv4 at once.
                        v4_allowed_at = Some(Instant::now());
                    }
                }
            }
            result = async { v4_attempt.as_mut().expect("attempt").await }, if v4_attempt.is_some() => {
                v4_attempt = None;
                v4.connecting = false;
                match result {
                    Ok(connection) => return Ok((connection, v4.address.expect("attempted"))),
                    Err(error) => {
                        log::trace!("IPv4 attempt for {host} failed: {error}");
                        v4.connect_error = Some(error);
                    }
                }
            }
            _ = async { sleep_until(deadline.expect("deadline")).await }, if deadline.is_some() => {}
            else => break,
        }
    }

    // Prefer reporting a connect failure, then a lookup failure.
    if let (Some(source), Some(address)) = (v4.connect_error, v4.address) {
        return Err(DialError::Connect { address, source });
    }
    if let (Some(source), Some(address)) = (v6.connect_error, v6.address) {
        return Err(DialError::Connect { address, source });
    }
    match (v4.lookup_error, v6.lookup_error) {
        (Some(reason), _) | (None, Some(reason)) => Err(DialError::Resolve {
            host: host.to_string(),
            reason,
        }),
        (None, None) => Err(DialError::NoAddress {
            host: host.to_string(),
        }),
    }
}

/// [`Connect`] through a tunnel stack.
pub struct TunnelConnector {
    pub netstack: Arc<NetStack>,
    pub timeout: Duration,
}

impl Connect for TunnelConnector {
    type Conn = TcpConnection;

    fn connect(
        &self,
        address: SocketAddr,
    ) -> impl Future<Output = Result<TcpConnection, NetError>> + Send {
        TcpConnection::connect_timeout(self.netstack.clone(), address, self.timeout)
    }
}

impl Resolve for crate::dns::MullvadDns {
    fn lookup_ipv4(
        &self,
        host: &str,
    ) -> impl Future<Output = anyhow::Result<Option<Ipv4Addr>>> + Send {
        crate::dns::MullvadDns::lookup_ipv4(self, host)
    }

    fn lookup_ipv6(
        &self,
        host: &str,
    ) -> impl Future<Output = anyhow::Result<Option<Ipv6Addr>>> + Send {
        crate::dns::MullvadDns::lookup_ipv6(self, host)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use parking_lot::Mutex;
    use std::collections::HashMap;

    const V4: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 10);
    const V6: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 10);

    /// One scripted lookup: answer after a delay.
    #[derive(Clone)]
    enum Answer<T> {
        After(u64, Option<T>),
        FailAfter(u64),
        Never,
    }

    struct FakeResolver {
        a: Answer<Ipv4Addr>,
        aaaa: Answer<Ipv6Addr>,
        asked: Mutex<Vec<&'static str>>,
    }

    impl FakeResolver {
        fn new(a: Answer<Ipv4Addr>, aaaa: Answer<Ipv6Addr>) -> Self {
            Self {
                a,
                aaaa,
                asked: Mutex::new(Vec::new()),
            }
        }
    }

    async fn answer<T>(answer: Answer<T>) -> anyhow::Result<Option<T>> {
        match answer {
            Answer::After(ms, value) => {
                tokio::time::sleep(Duration::from_millis(ms)).await;
                Ok(value)
            }
            Answer::FailAfter(ms) => {
                tokio::time::sleep(Duration::from_millis(ms)).await;
                Err(anyhow::anyhow!("SERVFAIL"))
            }
            Answer::Never => std::future::pending().await,
        }
    }

    impl Resolve for FakeResolver {
        fn lookup_ipv4(
            &self,
            _host: &str,
        ) -> impl Future<Output = anyhow::Result<Option<Ipv4Addr>>> + Send {
            self.asked.lock().push("A");
            answer(self.a.clone())
        }

        fn lookup_ipv6(
            &self,
            _host: &str,
        ) -> impl Future<Output = anyhow::Result<Option<Ipv6Addr>>> + Send {
            self.asked.lock().push("AAAA");
            answer(self.aaaa.clone())
        }
    }

    /// One scripted connection outcome per address: after `ms`, succeed or
    /// fail with the error.
    #[derive(Clone)]
    enum Outcome {
        Ok(u64),
        Err(u64, NetError),
        Hang,
    }

    #[derive(Default)]
    struct FakeConnector {
        outcomes: HashMap<IpAddr, Outcome>,
        /// (virtual ms since start, address) of every attempt.
        attempts: Mutex<Vec<(u64, IpAddr)>>,
        /// Attempts that were dropped before finishing.
        cancelled: Arc<Mutex<Vec<IpAddr>>>,
        start: Option<Instant>,
    }

    impl FakeConnector {
        fn new(outcomes: &[(IpAddr, Outcome)]) -> Self {
            Self {
                outcomes: outcomes.iter().cloned().collect(),
                start: Some(Instant::now()),
                ..Self::default()
            }
        }
    }

    /// Records the address as cancelled unless disarmed on completion.
    struct CancelGuard {
        address: IpAddr,
        cancelled: Option<Arc<Mutex<Vec<IpAddr>>>>,
    }

    impl Drop for CancelGuard {
        fn drop(&mut self) {
            if let Some(cancelled) = self.cancelled.take() {
                cancelled.lock().push(self.address);
            }
        }
    }

    impl Connect for FakeConnector {
        type Conn = IpAddr;

        fn connect(
            &self,
            address: SocketAddr,
        ) -> impl Future<Output = Result<IpAddr, NetError>> + Send {
            let elapsed = self.start.expect("start").elapsed().as_millis() as u64;
            self.attempts.lock().push((elapsed, address.ip()));
            let outcome = self
                .outcomes
                .get(&address.ip())
                .cloned()
                .unwrap_or(Outcome::Err(0, NetError::Refused));
            let mut guard = CancelGuard {
                address: address.ip(),
                cancelled: Some(self.cancelled.clone()),
            };
            async move {
                let result = match outcome {
                    Outcome::Ok(ms) => {
                        tokio::time::sleep(Duration::from_millis(ms)).await;
                        Ok(address.ip())
                    }
                    Outcome::Err(ms, error) => {
                        tokio::time::sleep(Duration::from_millis(ms)).await;
                        Err(error)
                    }
                    Outcome::Hang => std::future::pending().await,
                };
                guard.cancelled.take();
                result
            }
        }
    }

    fn domain() -> Target {
        Target::Domain("example.com".to_string(), 443)
    }

    fn v4() -> IpAddr {
        IpAddr::V4(V4)
    }

    fn v6() -> IpAddr {
        IpAddr::V6(V6)
    }

    async fn run(
        resolver: &FakeResolver,
        connector: &FakeConnector,
        ipv6: bool,
    ) -> (Result<IpAddr, DialError>, u64) {
        let start = Instant::now();
        let result = dial(resolver, connector, domain(), Policy::new(ipv6))
            .await
            .map(|(connection, address)| {
                assert_eq!(connection, address.ip());
                assert_eq!(address.port(), 443);
                connection
            });
        (result, start.elapsed().as_millis() as u64)
    }

    #[tokio::test(start_paused = true)]
    async fn prefers_ipv6_when_both_work() {
        let resolver = FakeResolver::new(Answer::After(10, Some(V4)), Answer::After(20, Some(V6)));
        let connector = FakeConnector::new(&[(v4(), Outcome::Ok(30)), (v6(), Outcome::Ok(30))]);
        let (result, elapsed) = run(&resolver, &connector, true).await;
        assert_eq!(result.unwrap(), v6());
        assert_eq!(elapsed, 50, "AAAA at 20 ms + 30 ms connect");
        assert_eq!(*connector.attempts.lock(), [(20, v6())]);
    }

    #[tokio::test(start_paused = true)]
    async fn waits_resolution_delay_for_aaaa_after_a() {
        // AAAA arrives 40 ms after A: within the 50 ms resolution delay.
        let resolver = FakeResolver::new(Answer::After(10, Some(V4)), Answer::After(50, Some(V6)));
        let connector = FakeConnector::new(&[(v4(), Outcome::Ok(5)), (v6(), Outcome::Ok(5))]);
        let (result, _) = run(&resolver, &connector, true).await;
        assert_eq!(result.unwrap(), v6());
        assert_eq!(*connector.attempts.lock(), [(50, v6())]);
    }

    #[tokio::test(start_paused = true)]
    async fn slow_aaaa_does_not_stall_ipv4() {
        // AAAA never answers: IPv4 starts 50 ms after the A answer.
        let resolver = FakeResolver::new(Answer::After(10, Some(V4)), Answer::Never);
        let connector = FakeConnector::new(&[(v4(), Outcome::Ok(5))]);
        let (result, elapsed) = run(&resolver, &connector, true).await;
        assert_eq!(result.unwrap(), v4());
        assert_eq!(elapsed, 65);
        assert_eq!(*connector.attempts.lock(), [(60, v4())]);
    }

    #[tokio::test(start_paused = true)]
    async fn hanging_ipv6_falls_back_after_attempt_delay() {
        let resolver = FakeResolver::new(Answer::After(10, Some(V4)), Answer::After(10, Some(V6)));
        let connector = FakeConnector::new(&[(v4(), Outcome::Ok(20)), (v6(), Outcome::Hang)]);
        let (result, elapsed) = run(&resolver, &connector, true).await;
        assert_eq!(result.unwrap(), v4());
        assert_eq!(elapsed, 10 + 250 + 20);
        assert_eq!(*connector.attempts.lock(), [(10, v6()), (260, v4())]);
        assert_eq!(
            *connector.cancelled.lock(),
            [v6()],
            "the losing attempt is aborted"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn failed_ipv6_falls_back_at_once() {
        let resolver = FakeResolver::new(Answer::After(10, Some(V4)), Answer::After(10, Some(V6)));
        let connector = FakeConnector::new(&[
            (v4(), Outcome::Ok(20)),
            (v6(), Outcome::Err(30, NetError::Refused)),
        ]);
        let (result, elapsed) = run(&resolver, &connector, true).await;
        assert_eq!(result.unwrap(), v4());
        assert_eq!(elapsed, 60);
        assert_eq!(*connector.attempts.lock(), [(10, v6()), (40, v4())]);
    }

    #[tokio::test(start_paused = true)]
    async fn ipv6_that_connects_late_still_wins_if_first() {
        // Both attempts run; IPv6 completes first after the race starts.
        let resolver = FakeResolver::new(Answer::After(0, Some(V4)), Answer::After(0, Some(V6)));
        let connector = FakeConnector::new(&[(v4(), Outcome::Ok(100)), (v6(), Outcome::Ok(300))]);
        let (result, elapsed) = run(&resolver, &connector, true).await;
        assert_eq!(result.unwrap(), v6());
        assert_eq!(elapsed, 300);
        assert_eq!(*connector.cancelled.lock(), [v4()]);
    }

    #[tokio::test(start_paused = true)]
    async fn ipv4_only_name_and_aaaa_errors_are_tolerated() {
        for aaaa in [Answer::After(5, None), Answer::FailAfter(5)] {
            let resolver = FakeResolver::new(Answer::After(10, Some(V4)), aaaa);
            let connector = FakeConnector::new(&[(v4(), Outcome::Ok(5))]);
            let (result, elapsed) = run(&resolver, &connector, true).await;
            assert_eq!(result.unwrap(), v4());
            assert_eq!(elapsed, 15, "no resolution delay once AAAA is done");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn ipv6_only_name_works_when_a_fails() {
        let resolver = FakeResolver::new(Answer::FailAfter(1), Answer::After(30, Some(V6)));
        let connector = FakeConnector::new(&[(v6(), Outcome::Ok(5))]);
        let (result, _) = run(&resolver, &connector, true).await;
        assert_eq!(result.unwrap(), v6());
    }

    #[tokio::test(start_paused = true)]
    async fn late_aaaa_is_used_when_ipv4_fails() {
        let resolver = FakeResolver::new(Answer::After(10, Some(V4)), Answer::After(200, Some(V6)));
        let connector = FakeConnector::new(&[
            (v4(), Outcome::Err(20, NetError::Timeout)),
            (v6(), Outcome::Ok(5)),
        ]);
        let (result, elapsed) = run(&resolver, &connector, true).await;
        assert_eq!(result.unwrap(), v6());
        assert_eq!(elapsed, 205);
        assert_eq!(*connector.attempts.lock(), [(60, v4()), (200, v6())]);
    }

    #[tokio::test(start_paused = true)]
    async fn reports_errors_when_nothing_works() {
        let resolver = FakeResolver::new(Answer::After(1, None), Answer::After(1, None));
        let (result, _) = run(&resolver, &FakeConnector::new(&[]), true).await;
        let error = result.unwrap_err();
        assert!(matches!(error, DialError::NoAddress { .. }), "{error}");
        assert_eq!(error.socks_reply(), 4);

        let resolver = FakeResolver::new(Answer::FailAfter(1), Answer::After(1, None));
        let (result, _) = run(&resolver, &FakeConnector::new(&[]), true).await;
        assert!(matches!(result.unwrap_err(), DialError::Resolve { .. }));

        let resolver = FakeResolver::new(Answer::After(1, Some(V4)), Answer::After(1, Some(V6)));
        let connector = FakeConnector::new(&[
            (v4(), Outcome::Err(1, NetError::Refused)),
            (v6(), Outcome::Err(1, NetError::Timeout)),
        ]);
        let (result, _) = run(&resolver, &connector, true).await;
        let error = result.unwrap_err();
        assert_eq!(error.socks_reply(), 5, "{error}");
    }

    #[tokio::test(start_paused = true)]
    async fn without_tunnel_ipv6_only_a_is_queried() {
        let resolver = FakeResolver::new(Answer::After(10, Some(V4)), Answer::After(0, Some(V6)));
        let connector = FakeConnector::new(&[(v4(), Outcome::Ok(5)), (v6(), Outcome::Ok(1))]);
        let (result, elapsed) = run(&resolver, &connector, false).await;
        assert_eq!(result.unwrap(), v4());
        assert_eq!(elapsed, 15);
        assert_eq!(*resolver.asked.lock(), ["A"]);
        assert_eq!(*connector.attempts.lock(), [(10, v4())]);

        // A name with only AAAA has no usable address.
        let resolver = FakeResolver::new(Answer::After(1, None), Answer::After(1, Some(V6)));
        let (result, _) = run(&resolver, &connector, false).await;
        assert!(matches!(result.unwrap_err(), DialError::NoAddress { .. }));
    }

    #[tokio::test(start_paused = true)]
    async fn literals_skip_dns_and_ipv6_literals_fail_closed() {
        let resolver = FakeResolver::new(Answer::Never, Answer::Never);
        let connector = FakeConnector::new(&[(v4(), Outcome::Ok(1)), (v6(), Outcome::Ok(1))]);

        let target = Target::Ip(SocketAddr::from((V6, 443)));
        let error = dial(&resolver, &connector, target.clone(), Policy::new(false))
            .await
            .err()
            .unwrap();
        assert!(matches!(error, DialError::Ipv6Unavailable));
        assert_eq!(error.socks_reply(), 3);
        assert!(connector.attempts.lock().is_empty(), "nothing attempted");

        let (_, address) = dial(&resolver, &connector, target, Policy::new(true))
            .await
            .unwrap();
        assert_eq!(address, SocketAddr::from((V6, 443)));

        // A domain that is an address literal, with or without brackets.
        for host in ["[2001:db8::a]", "2001:db8::a"] {
            let target = Target::Domain(host.to_string(), 443);
            let (_, address) = dial(&resolver, &connector, target, Policy::new(true))
                .await
                .unwrap();
            assert_eq!(address, SocketAddr::from((V6, 443)));
        }
        let target = Target::Domain("192.0.2.10".to_string(), 80);
        let (_, address) = dial(&resolver, &connector, target, Policy::new(false))
            .await
            .unwrap();
        assert_eq!(address, SocketAddr::from((V4, 80)));

        // IPv4-mapped IPv6 is IPv4, even without tunnel IPv6.
        let mapped = Target::Ip("[::ffff:192.0.2.10]:80".parse().unwrap());
        let (_, address) = dial(&resolver, &connector, mapped, Policy::new(false))
            .await
            .unwrap();
        assert_eq!(address, SocketAddr::from((V4, 80)));
        assert!(resolver.asked.lock().is_empty(), "literals skip DNS");
    }
}
