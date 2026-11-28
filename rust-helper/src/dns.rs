use crate::netstack::{NetStack, TcpConnection};
use anyhow::{anyhow, Context, Result};
use hickory_proto::op::{Message, MessageType, Query, ResponseCode};
use hickory_proto::rr::{DNSClass, Name, RData, RecordType};
use parking_lot::Mutex;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;
use tokio::time::Instant;

const DNS_PORT: u16 = 53;
/// Longest CNAME chain followed before giving up.
const MAX_CNAME_HOPS: usize = 8;

/// Most names kept in the cache. A full cache drops expired entries first,
/// then the least recently used one.
pub(crate) const CACHE_CAPACITY: usize = 1024;
/// Record TTLs are honoured within these bounds: a TTL of 0 is still cached
/// briefly (as the browser does), and nothing is kept longer than an hour.
pub(crate) const MIN_TTL: Duration = Duration::from_secs(5);
pub(crate) const MAX_TTL: Duration = Duration::from_secs(60 * 60);
/// Negative answers (NODATA, NXDOMAIN) are kept for the SOA's negative TTL
/// (RFC 2308), within these bounds, or for the default without an SOA.
pub(crate) const MIN_NEGATIVE_TTL: Duration = Duration::from_secs(5);
pub(crate) const MAX_NEGATIVE_TTL: Duration = Duration::from_secs(5 * 60);
pub(crate) const DEFAULT_NEGATIVE_TTL: Duration = Duration::from_secs(60);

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

/// A parsed answer and how long it may be cached.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Answer {
    /// The address, or `None` when the name exists but has no record of the
    /// asked type (NODATA).
    Found(Option<IpAddr>, Duration),
    /// The name does not exist.
    NxDomain(Duration),
}

impl Answer {
    fn ttl(&self) -> Duration {
        match self {
            Self::Found(_, ttl) | Self::NxDomain(ttl) => *ttl,
        }
    }

    fn into_result(self) -> Result<Option<IpAddr>> {
        match self {
            Self::Found(address, _) => Ok(address),
            Self::NxDomain(_) => Err(anyhow!("DNS response error: NXDomain")),
        }
    }
}

/// One cached answer.
struct CacheEntry {
    answer: Answer,
    expires: Instant,
    /// Value of the cache's use counter when this entry was last used.
    used: u64,
}

/// A bounded cache of DNS answers that honours their TTLs. Times come from
/// tokio's clock, so tests can run it on paused time.
pub(crate) struct DnsCache {
    entries: HashMap<(String, RecordType), CacheEntry>,
    capacity: usize,
    counter: u64,
}

impl DnsCache {
    pub(crate) fn new(capacity: usize) -> Self {
        Self {
            entries: HashMap::new(),
            capacity: capacity.max(1),
            counter: 0,
        }
    }

    pub(crate) fn get(&mut self, host: &str, record_type: RecordType) -> Option<Answer> {
        let key = (host.to_string(), record_type);
        let now = Instant::now();
        match self.entries.get_mut(&key) {
            Some(entry) if entry.expires > now => {
                self.counter += 1;
                entry.used = self.counter;
                Some(entry.answer.clone())
            }
            Some(_) => {
                self.entries.remove(&key);
                None
            }
            None => None,
        }
    }

    pub(crate) fn insert(&mut self, host: &str, record_type: RecordType, answer: Answer) {
        let key = (host.to_string(), record_type);
        if !self.entries.contains_key(&key) && self.entries.len() >= self.capacity {
            let now = Instant::now();
            self.entries.retain(|_, entry| entry.expires > now);
            if self.entries.len() >= self.capacity {
                if let Some(oldest) = self
                    .entries
                    .iter()
                    .min_by_key(|(_, entry)| entry.used)
                    .map(|(key, _)| key.clone())
                {
                    self.entries.remove(&oldest);
                }
            }
        }
        self.counter += 1;
        let expires = Instant::now() + answer.ttl();
        self.entries.insert(
            key,
            CacheEntry {
                answer,
                expires,
                used: self.counter,
            },
        );
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.entries.len()
    }
}

/// Resolver that sends plain DNS-over-TCP to a Mullvad DNS server through the
/// userspace tunnel. This keeps DNS inside the VPN and avoids third-party DoH
/// resolvers showing up in DNS leak tests.
///
/// The resolver itself is always reached over IPv4 inside the tunnel
/// (`10.64.0.1` or a content-blocking `100.64.0.x`); it answers both A and
/// AAAA questions, so content blocking applies to both families.
pub struct MullvadDns {
    netstack: Arc<NetStack>,
    server: Ipv4Addr,
    cache: Mutex<DnsCache>,
}

impl MullvadDns {
    pub fn new(netstack: Arc<NetStack>, server: Ipv4Addr) -> Arc<Self> {
        Arc::new(Self {
            netstack,
            server,
            cache: Mutex::new(DnsCache::new(CACHE_CAPACITY)),
        })
    }

    /// The first IPv4 address of `host`, `None` if it has no A record.
    pub async fn lookup_ipv4(&self, host: &str) -> Result<Option<Ipv4Addr>> {
        Ok(match self.lookup(host, RecordType::A).await? {
            Some(IpAddr::V4(address)) => Some(address),
            _ => None,
        })
    }

    /// The first IPv6 address of `host`, `None` if it has no AAAA record.
    pub async fn lookup_ipv6(&self, host: &str) -> Result<Option<Ipv6Addr>> {
        Ok(match self.lookup(host, RecordType::AAAA).await? {
            Some(IpAddr::V6(address)) => Some(address),
            _ => None,
        })
    }

    async fn lookup(&self, host: &str, record_type: RecordType) -> Result<Option<IpAddr>> {
        let host = host.trim_end_matches('.').to_lowercase();
        if let Some(answer) = self.cache.lock().get(&host, record_type) {
            return answer.into_result();
        }
        // Only definite answers are cached; transport errors are not.
        let answer = self.query(&host, record_type).await?;
        self.cache.lock().insert(&host, record_type, answer.clone());
        answer.into_result()
    }

    async fn query(&self, host: &str, record_type: RecordType) -> Result<Answer> {
        // The name is only logged at trace level: visited sites must not end
        // up in the browser's or the helper's logs at the usual levels.
        log::trace!(
            "DNS {record_type} query for {host} via {}:{DNS_PORT}/tcp",
            self.server
        );
        let query_id: u16 = rand::random();
        let query_bytes = build_query(host, record_type, query_id)?;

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

        let framed = frame_tcp(&query_bytes);
        tokio::time::timeout(Duration::from_secs(10), connection.write_all(&framed))
            .await
            .map_err(|_| anyhow!("DNS write timed out"))?
            .context("DNS write failed")?;

        let mut length_bytes = [0u8; 2];
        read_exact(&connection, &mut length_bytes).await?;
        let length = u16::from_be_bytes(length_bytes) as usize;
        if length == 0 {
            return Err(anyhow!("invalid DNS response length"));
        }
        let mut response_bytes = vec![0u8; length];
        read_exact(&connection, &mut response_bytes).await?;
        parse_answer(&response_bytes, host, record_type, query_id)
    }
}

/// Encode a recursive `record_type`/IN query for `host` with transaction id
/// `id`. Only A and AAAA are supported.
pub(crate) fn build_query(host: &str, record_type: RecordType, id: u16) -> Result<Vec<u8>> {
    if !matches!(record_type, RecordType::A | RecordType::AAAA) {
        return Err(anyhow!("unsupported DNS query type {record_type}"));
    }
    let mut message = Message::query();
    message.metadata.id = id;
    message.metadata.recursion_desired = true;
    let mut query = Query::new();
    query.set_name(Name::from_str(host).context("invalid DNS name")?);
    query.set_query_type(record_type);
    query.set_query_class(DNSClass::IN);
    message.add_query(query);
    message.to_vec().context("failed to encode DNS query")
}

/// Encode a recursive A/IN query.
#[cfg(test)]
pub(crate) fn build_a_query(host: &str, id: u16) -> Result<Vec<u8>> {
    build_query(host, RecordType::A, id)
}

/// Prefix a DNS message with its two-byte length for DNS over TCP.
pub(crate) fn frame_tcp(message: &[u8]) -> Vec<u8> {
    let mut framed = Vec::with_capacity(message.len() + 2);
    framed.extend_from_slice(&(message.len() as u16).to_be_bytes());
    framed.extend_from_slice(message);
    framed
}

/// Case-insensitive comparison key for a DNS name, ignoring the root dot.
fn name_key(name: &Name) -> String {
    name.to_ascii().trim_end_matches('.').to_ascii_lowercase()
}

/// Return the address for `host` from a response to the `record_type` query
/// with transaction id `expected_id`; `Ok(None)` means the name exists but
/// has no record of that type (NODATA).
///
/// The response must carry the same id, be a response (not a query), echo
/// the question for `host` and `record_type` if it has one, and the address
/// must come from a record of exactly that type and class IN in the answer
/// section whose owner is `host` or the end of a CNAME chain that starts at
/// `host`. Records in the additional section, records for unrelated names and
/// records of the other address family are ignored. A non-zero response
/// code (NXDOMAIN, SERVFAIL, ...) is an error.
#[cfg(test)]
pub(crate) fn parse_response(
    response_bytes: &[u8],
    host: &str,
    record_type: RecordType,
    expected_id: u16,
) -> Result<Option<IpAddr>> {
    parse_answer(response_bytes, host, record_type, expected_id)?.into_result()
}

/// [`parse_response`] with the cache lifetime of the answer: the smallest
/// TTL of the records used (the CNAME chain and the address record), or
/// for NODATA and NXDOMAIN the negative TTL of the SOA in the authority
/// section (RFC 2308, section 5: the smaller of the SOA's own TTL and its
/// MINIMUM field). Both are clamped to sane bounds.
pub(crate) fn parse_answer(
    response_bytes: &[u8],
    host: &str,
    record_type: RecordType,
    expected_id: u16,
) -> Result<Answer> {
    let response = Message::from_vec(response_bytes).context("failed to decode DNS response")?;
    if response.metadata.id != expected_id {
        return Err(anyhow!(
            "DNS response id {} does not match query id {expected_id}",
            response.metadata.id
        ));
    }
    if response.metadata.message_type != MessageType::Response {
        return Err(anyhow!("DNS reply is not a response"));
    }

    let wanted = Name::from_str(host).context("invalid DNS name")?;
    let mut current = name_key(&wanted);
    if let Some(question) = response.queries.first() {
        if name_key(question.name()) != current
            || question.query_type() != record_type
            || question.query_class() != DNSClass::IN
        {
            return Err(anyhow!("DNS response is for a different question"));
        }
    }
    let negative_ttl = || {
        response
            .authorities
            .iter()
            .find_map(|record| match &record.data {
                RData::SOA(soa) => Some(record.ttl.min(soa.minimum)),
                _ => None,
            })
            .map(|seconds| {
                Duration::from_secs(u64::from(seconds)).clamp(MIN_NEGATIVE_TTL, MAX_NEGATIVE_TTL)
            })
            .unwrap_or(DEFAULT_NEGATIVE_TTL)
    };
    match response.metadata.response_code {
        ResponseCode::NoError => {}
        ResponseCode::NXDomain => return Ok(Answer::NxDomain(negative_ttl())),
        other => return Err(anyhow!("DNS response error: {other:?}")),
    }

    let answers = || {
        response
            .answers
            .iter()
            .filter(|record| record.dns_class == DNSClass::IN)
    };
    let mut ttl = u32::MAX;
    for _ in 0..=MAX_CNAME_HOPS {
        if let Some((address, record_ttl)) = answers().find_map(|record| {
            if name_key(&record.name) != current {
                return None;
            }
            match (&record.data, record_type) {
                (RData::A(address), RecordType::A) => Some((IpAddr::V4(address.0), record.ttl)),
                (RData::AAAA(address), RecordType::AAAA) => {
                    Some((IpAddr::V6(address.0), record.ttl))
                }
                _ => None,
            }
        }) {
            log::trace!("DNS {record_type} {host} -> {address}");
            let ttl = Duration::from_secs(u64::from(ttl.min(record_ttl))).clamp(MIN_TTL, MAX_TTL);
            return Ok(Answer::Found(Some(address), ttl));
        }
        match answers().find_map(|record| match &record.data {
            RData::CNAME(target) if name_key(&record.name) == current => {
                Some((name_key(&target.0), record.ttl))
            }
            _ => None,
        }) {
            Some((target, record_ttl)) => {
                current = target;
                ttl = ttl.min(record_ttl);
            }
            None => break,
        }
    }
    Ok(Answer::Found(None, negative_ttl()))
}

/// The IPv4 address for `host`; a response without one is an error.
#[cfg(test)]
pub(crate) fn parse_a_response(
    response_bytes: &[u8],
    host: &str,
    expected_id: u16,
) -> Result<Ipv4Addr> {
    match parse_response(response_bytes, host, RecordType::A, expected_id)? {
        Some(IpAddr::V4(address)) => Ok(address),
        _ => Err(anyhow!("DNS response had no A record for {host}")),
    }
}

/// The IPv6 address for `host`; a response without one is an error.
#[cfg(test)]
pub(crate) fn parse_aaaa_response(
    response_bytes: &[u8],
    host: &str,
    expected_id: u16,
) -> Result<Ipv6Addr> {
    match parse_response(response_bytes, host, RecordType::AAAA, expected_id)? {
        Some(IpAddr::V6(address)) => Ok(address),
        _ => Err(anyhow!("DNS response had no AAAA record for {host}")),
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

#[cfg(test)]
mod tests {
    use super::*;

    const ID: u16 = 0x1234;

    const QUESTION: &[u8] = &[
        7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm', 0, 0, 1, 0, 1,
    ];

    /// Hand-built wire-format response for example.com.
    fn response(flags: [u8; 2], answers: &[&[u8]]) -> Vec<u8> {
        response_with(ID, flags, answers, &[])
    }

    fn response_with(id: u16, flags: [u8; 2], answers: &[&[u8]], additionals: &[&[u8]]) -> Vec<u8> {
        let mut bytes = id.to_be_bytes().to_vec();
        bytes.extend_from_slice(&[
            flags[0],
            flags[1],
            0,
            1,
            0,
            answers.len() as u8,
            0,
            0,
            0,
            additionals.len() as u8,
        ]);
        bytes.extend_from_slice(QUESTION);
        for record in answers.iter().chain(additionals) {
            bytes.extend_from_slice(record);
        }
        bytes
    }

    // Name pointer to the question, type A, class IN, TTL 300, 4 bytes.
    const A_RECORD: &[u8] = &[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 1, 0x2c, 0, 4, 192, 0, 2, 1];
    // example.com CNAME www.example.com (pointer at offset 12).
    const CNAME_RECORD: &[u8] = &[
        0xc0, 0x0c, 0, 5, 0, 1, 0, 0, 1, 0x2c, 0, 6, 3, b'w', b'w', b'w', 0xc0, 0x0c,
    ];

    #[test]
    fn blocking_server_encodes_mask() {
        assert_eq!(blocking_dns_server(0), DEFAULT_DNS_SERVER);
        assert_eq!(blocking_dns_server(1), Ipv4Addr::new(100, 64, 0, 1));
        assert_eq!(blocking_dns_server(0x3f), Ipv4Addr::new(100, 64, 0, 63));
        // Bits above the six known categories are ignored.
        assert_eq!(blocking_dns_server(0x41), Ipv4Addr::new(100, 64, 0, 1));
        // A mask with only unknown bits still selects the filtered range.
        assert_eq!(blocking_dns_server(0x40), Ipv4Addr::new(100, 64, 0, 0));
    }

    #[test]
    fn builds_recursive_a_query() {
        let query = build_a_query("example.com", 0xbeef).unwrap();
        assert_eq!(&query[..2], &[0xbe, 0xef], "transaction id");
        assert_eq!(query[2] & 0x80, 0, "QR must be a query");
        assert_eq!(query[2] & 0x01, 1, "RD must be set");
        assert_eq!(&query[4..6], &[0, 1], "one question");
        assert_eq!(&query[6..12], &[0, 0, 0, 0, 0, 0]);
        assert_eq!(&query[12..], QUESTION);
    }

    #[test]
    fn rejects_invalid_names() {
        assert!(
            build_a_query(&"a".repeat(64), 1).is_err(),
            "label longer than 63"
        );
        assert!(build_a_query(&format!("{}.com", "a.".repeat(130)), 1).is_err());
    }

    #[test]
    fn frames_with_big_endian_length() {
        assert_eq!(frame_tcp(&[1, 2, 3]), vec![0, 3, 1, 2, 3]);
        let long = vec![0u8; 300];
        assert_eq!(&frame_tcp(&long)[..2], &[1, 44]);
    }

    #[test]
    fn parses_a_answer() {
        let bytes = response([0x81, 0x80], &[A_RECORD]);
        assert_eq!(
            parse_a_response(&bytes, "example.com", ID).unwrap(),
            Ipv4Addr::new(192, 0, 2, 1)
        );
    }

    #[test]
    fn follows_cname_to_a_answer() {
        let bytes = response([0x81, 0x80], &[CNAME_RECORD, A_RECORD]);
        assert_eq!(
            parse_a_response(&bytes, "example.com", ID).unwrap(),
            Ipv4Addr::new(192, 0, 2, 1)
        );
    }

    // other.example A 198.51.100.7 (owner name written out in full).
    const OTHER_A_RECORD: &[u8] = &[
        5, b'o', b't', b'h', b'e', b'r', 7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 0, 0, 1, 0,
        1, 0, 0, 1, 0x2c, 0, 4, 198, 51, 100, 7,
    ];
    // example.com CNAME other.example
    const CNAME_TO_OTHER: &[u8] = &[
        0xc0, 0x0c, 0, 5, 0, 1, 0, 0, 1, 0x2c, 0, 15, 5, b'o', b't', b'h', b'e', b'r', 7, b'e',
        b'x', b'a', b'm', b'p', b'l', b'e', 0,
    ];

    #[test]
    fn rejects_mismatched_transaction_id() {
        let bytes = response_with(ID ^ 1, [0x81, 0x80], &[A_RECORD], &[]);
        let error = parse_a_response(&bytes, "example.com", ID).unwrap_err();
        assert!(format!("{error}").contains("does not match"), "{error}");
    }

    #[test]
    fn rejects_records_for_other_names() {
        // An A record whose owner is not the queried name (and not reached
        // through a CNAME) must not be accepted.
        let bytes = response([0x81, 0x80], &[OTHER_A_RECORD]);
        assert!(parse_a_response(&bytes, "example.com", ID).is_err());
        // Asking for a different name than the response's question fails.
        let bytes = response([0x81, 0x80], &[A_RECORD]);
        assert!(parse_a_response(&bytes, "other.example", ID).is_err());
    }

    #[test]
    fn ignores_a_records_in_additional_section() {
        let bytes = response_with(ID, [0x81, 0x80], &[], &[A_RECORD]);
        assert!(parse_a_response(&bytes, "example.com", ID).is_err());
    }

    #[test]
    fn follows_cname_chain_by_name() {
        // The unrelated record comes first; only the CNAME target counts.
        let bytes = response([0x81, 0x80], &[CNAME_TO_OTHER, OTHER_A_RECORD]);
        assert_eq!(
            parse_a_response(&bytes, "example.com", ID).unwrap(),
            Ipv4Addr::new(198, 51, 100, 7)
        );
        // Matching is case-insensitive and ignores a trailing dot.
        assert_eq!(
            parse_a_response(&bytes, "EXAMPLE.com.", ID).unwrap(),
            Ipv4Addr::new(198, 51, 100, 7)
        );
        // A chain that ends without an address is an error.
        let bytes = response([0x81, 0x80], &[CNAME_TO_OTHER]);
        assert!(parse_a_response(&bytes, "example.com", ID).is_err());
    }

    #[test]
    fn errors_on_nxdomain_and_empty_answers() {
        let nxdomain = response([0x81, 0x83], &[]);
        let error = parse_a_response(&nxdomain, "example.com", ID).unwrap_err();
        assert!(format!("{error}").contains("NXDomain"), "{error}");

        let empty = response([0x81, 0x80], &[]);
        assert!(parse_a_response(&empty, "example.com", ID).is_err());

        let cname_only = response([0x81, 0x80], &[CNAME_RECORD]);
        assert!(parse_a_response(&cname_only, "example.com", ID).is_err());
    }

    #[test]
    fn errors_on_garbage() {
        assert!(parse_a_response(&[], "example.com", ID).is_err());
        assert!(parse_a_response(&[0x12, 0x34, 0x81], "example.com", ID).is_err());
        let mut truncated = response([0x81, 0x80], &[A_RECORD]);
        truncated.truncate(truncated.len() - 2);
        assert!(parse_a_response(&truncated, "example.com", ID).is_err());
    }

    #[test]
    fn query_round_trips_through_parser_shape() {
        // A query has no answers, so parsing it as a response must fail
        // cleanly rather than panic.
        let query = build_a_query("example.com", ID).unwrap();
        assert!(parse_a_response(&query, "example.com", ID).is_err());
    }

    // ---------------------------------------------------------------
    // AAAA
    // ---------------------------------------------------------------

    const QUESTION_AAAA: &[u8] = &[
        7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm', 0, 0, 28, 0, 1,
    ];

    fn aaaa_response(id: u16, flags: [u8; 2], answers: &[&[u8]], additionals: &[&[u8]]) -> Vec<u8> {
        let mut bytes = response_with(id, flags, answers, additionals);
        // Same layout as the A fixture; only the question type differs.
        bytes[12..12 + QUESTION_AAAA.len()].copy_from_slice(QUESTION_AAAA);
        bytes
    }

    // Name pointer to the question, type AAAA, class IN, TTL 300, 16 bytes.
    const AAAA_RECORD: &[u8] = &[
        0xc0, 0x0c, 0, 28, 0, 1, 0, 0, 1, 0x2c, 0, 16, 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 1,
    ];
    // other.example AAAA 2001:db8::7 (owner written out in full).
    const OTHER_AAAA_RECORD: &[u8] = &[
        5, b'o', b't', b'h', b'e', b'r', 7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 0, 0, 28, 0,
        1, 0, 0, 1, 0x2c, 0, 16, 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 7,
    ];

    fn v6(text: &str) -> Ipv6Addr {
        text.parse().unwrap()
    }

    #[test]
    fn builds_recursive_aaaa_query() {
        let query = build_query("example.com", RecordType::AAAA, 0xbeef).unwrap();
        assert_eq!(&query[..2], &[0xbe, 0xef]);
        assert_eq!(query[2] & 0x81, 0x01, "query with RD");
        assert_eq!(&query[12..], QUESTION_AAAA);
        assert!(build_query("example.com", RecordType::MX, 1).is_err());
    }

    #[test]
    fn parses_aaaa_answer_and_cname_chain() {
        let bytes = aaaa_response(ID, [0x81, 0x80], &[AAAA_RECORD], &[]);
        assert_eq!(
            parse_aaaa_response(&bytes, "example.com", ID).unwrap(),
            v6("2001:db8::1")
        );
        let bytes = aaaa_response(ID, [0x81, 0x80], &[CNAME_TO_OTHER, OTHER_AAAA_RECORD], &[]);
        assert_eq!(
            parse_aaaa_response(&bytes, "Example.COM.", ID).unwrap(),
            v6("2001:db8::7")
        );
    }

    #[test]
    fn aaaa_validation_matches_a_validation() {
        let good = aaaa_response(ID, [0x81, 0x80], &[AAAA_RECORD], &[]);
        // Transaction id.
        let bytes = aaaa_response(ID ^ 1, [0x81, 0x80], &[AAAA_RECORD], &[]);
        assert!(parse_aaaa_response(&bytes, "example.com", ID).is_err());
        // Question echo: different name, or the A question.
        assert!(parse_aaaa_response(&good, "other.example", ID).is_err());
        let a_question = response([0x81, 0x80], &[AAAA_RECORD]);
        assert!(parse_aaaa_response(&a_question, "example.com", ID).is_err());
        // Answer section only.
        let bytes = aaaa_response(ID, [0x81, 0x80], &[], &[AAAA_RECORD]);
        assert!(parse_aaaa_response(&bytes, "example.com", ID).is_err());
        // Unrelated owner name.
        let bytes = aaaa_response(ID, [0x81, 0x80], &[OTHER_AAAA_RECORD], &[]);
        assert!(parse_aaaa_response(&bytes, "example.com", ID).is_err());
        // A query, not a response.
        let query = build_query("example.com", RecordType::AAAA, ID).unwrap();
        assert!(parse_aaaa_response(&query, "example.com", ID).is_err());
        // Errors and garbage.
        let nxdomain = aaaa_response(ID, [0x81, 0x83], &[], &[]);
        assert!(parse_aaaa_response(&nxdomain, "example.com", ID).is_err());
        let mut truncated = good.clone();
        truncated.truncate(truncated.len() - 3);
        assert!(parse_aaaa_response(&truncated, "example.com", ID).is_err());
    }

    #[test]
    fn records_of_the_other_family_are_ignored() {
        // An A record in a response to an AAAA question (and vice versa)
        // does not count.
        let bytes = aaaa_response(ID, [0x81, 0x80], &[A_RECORD], &[]);
        assert_eq!(
            parse_response(&bytes, "example.com", RecordType::AAAA, ID).unwrap(),
            None
        );
        let bytes = response([0x81, 0x80], &[AAAA_RECORD]);
        assert_eq!(
            parse_response(&bytes, "example.com", RecordType::A, ID).unwrap(),
            None
        );
    }

    #[test]
    fn nodata_is_not_an_error_but_nxdomain_is() {
        // NOERROR without a matching record: the name exists, no address of
        // this family (common for IPv4-only sites).
        let empty = aaaa_response(ID, [0x81, 0x80], &[], &[]);
        assert_eq!(
            parse_response(&empty, "example.com", RecordType::AAAA, ID).unwrap(),
            None
        );
        let cname_only = aaaa_response(ID, [0x81, 0x80], &[CNAME_TO_OTHER], &[]);
        assert_eq!(
            parse_response(&cname_only, "example.com", RecordType::AAAA, ID).unwrap(),
            None
        );
        let nxdomain = aaaa_response(ID, [0x81, 0x83], &[], &[]);
        assert!(parse_response(&nxdomain, "example.com", RecordType::AAAA, ID).is_err());
        let servfail = aaaa_response(ID, [0x81, 0x82], &[], &[]);
        assert!(parse_response(&servfail, "example.com", RecordType::AAAA, ID).is_err());
    }

    // ---------------------------------------------------------------
    // Cache lifetime
    // ---------------------------------------------------------------

    /// A response with an SOA (TTL `soa_ttl`, MINIMUM `minimum`) in the
    /// authority section.
    fn with_soa(flags: [u8; 2], answers: &[&[u8]], soa_ttl: u32, minimum: u32) -> Vec<u8> {
        let mut bytes = response(flags, answers);
        bytes[9] = 1; // NSCOUNT
        bytes.extend_from_slice(&[0xc0, 0x0c, 0, 6, 0, 1]);
        bytes.extend_from_slice(&soa_ttl.to_be_bytes());
        bytes.extend_from_slice(&[0, 22, 0, 0]); // rdlength, root MNAME and RNAME
        for value in [1u32, 2, 3, 4, minimum] {
            bytes.extend_from_slice(&value.to_be_bytes());
        }
        bytes
    }

    fn a_record_with_ttl(ttl: u32) -> Vec<u8> {
        let mut record = A_RECORD.to_vec();
        record[6..10].copy_from_slice(&ttl.to_be_bytes());
        record
    }

    #[test]
    fn answers_carry_their_clamped_ttl() {
        let answer = |records: &[&[u8]]| {
            parse_answer(
                &response([0x81, 0x80], records),
                "example.com",
                RecordType::A,
                ID,
            )
            .unwrap()
        };
        let a = Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)));
        assert_eq!(
            answer(&[A_RECORD]),
            Answer::Found(a, Duration::from_secs(300))
        );
        // The chain is only as fresh as its shortest-lived record.
        let mut cname = CNAME_RECORD.to_vec();
        cname[6..10].copy_from_slice(&42u32.to_be_bytes());
        let www_a = {
            // www.example.com A, owner written as a pointer to the CNAME target.
            let mut record = vec![0xc0, 0x29];
            record.extend_from_slice(&A_RECORD[2..]);
            record
        };
        assert_eq!(
            answer(&[&cname, &www_a]),
            Answer::Found(a, Duration::from_secs(42))
        );
        assert_eq!(answer(&[&a_record_with_ttl(0)]), Answer::Found(a, MIN_TTL));
        assert_eq!(
            answer(&[&a_record_with_ttl(u32::MAX)]),
            Answer::Found(a, MAX_TTL)
        );
    }

    #[test]
    fn negative_answers_use_the_soa_negative_ttl() {
        let parse = |bytes: &[u8]| parse_answer(bytes, "example.com", RecordType::A, ID).unwrap();
        // NODATA: min(SOA TTL, MINIMUM).
        assert_eq!(
            parse(&with_soa([0x81, 0x80], &[], 900, 30)),
            Answer::Found(None, Duration::from_secs(30))
        );
        assert_eq!(
            parse(&with_soa([0x81, 0x80], &[], 20, 3600)),
            Answer::Found(None, Duration::from_secs(20))
        );
        // NXDOMAIN is an answer too, cached like NODATA; clamped.
        assert_eq!(
            parse(&with_soa([0x81, 0x83], &[], 86_400, 86_400)),
            Answer::NxDomain(MAX_NEGATIVE_TTL)
        );
        assert_eq!(
            parse(&with_soa([0x81, 0x83], &[], 0, 0)),
            Answer::NxDomain(MIN_NEGATIVE_TTL)
        );
        // Without an SOA, the default.
        assert_eq!(
            parse(&response([0x81, 0x83], &[])),
            Answer::NxDomain(DEFAULT_NEGATIVE_TTL)
        );
        // SERVFAIL is not an answer and is never cached.
        assert!(parse_answer(
            &response([0x81, 0x82], &[]),
            "example.com",
            RecordType::A,
            ID
        )
        .is_err());
    }

    fn found(last: u8, ttl: u64) -> Answer {
        Answer::Found(
            Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, last))),
            Duration::from_secs(ttl),
        )
    }

    #[tokio::test(start_paused = true)]
    async fn cache_entries_expire_with_their_ttl() {
        let mut cache = DnsCache::new(8);
        cache.insert("a.example", RecordType::A, found(1, 30));
        cache.insert(
            "a.example",
            RecordType::AAAA,
            Answer::NxDomain(Duration::from_secs(10)),
        );
        assert_eq!(cache.get("a.example", RecordType::A), Some(found(1, 30)));
        assert!(cache.get("a.example", RecordType::AAAA).is_some());
        tokio::time::advance(Duration::from_secs(11)).await;
        assert_eq!(
            cache.get("a.example", RecordType::AAAA),
            None,
            "negative TTL over"
        );
        assert!(cache.get("a.example", RecordType::A).is_some());
        tokio::time::advance(Duration::from_secs(20)).await;
        assert_eq!(cache.get("a.example", RecordType::A), None);
        assert_eq!(cache.len(), 0, "expired entries are dropped when seen");
    }

    #[tokio::test(start_paused = true)]
    async fn cache_is_bounded_and_evicts_the_least_recently_used() {
        let mut cache = DnsCache::new(3);
        for (index, name) in ["a", "b", "c"].iter().enumerate() {
            cache.insert(name, RecordType::A, found(index as u8, 600));
        }
        // "a" is used again, so "b" is now the least recently used.
        assert!(cache.get("a", RecordType::A).is_some());
        cache.insert("d", RecordType::A, found(4, 600));
        assert_eq!(cache.len(), 3);
        assert!(cache.get("b", RecordType::A).is_none());
        assert!(cache.get("a", RecordType::A).is_some());
        assert!(cache.get("d", RecordType::A).is_some());

        // An expired entry goes first, before any live one.
        cache.insert("short", RecordType::AAAA, found(5, 5));
        tokio::time::advance(Duration::from_secs(6)).await;
        cache.insert("e", RecordType::A, found(6, 600));
        assert_eq!(cache.len(), 3);
        for name in ["a", "d", "e"] {
            assert!(cache.get(name, RecordType::A).is_some(), "{name}");
        }

        // Many distinct names never grow it beyond its capacity.
        let mut big = DnsCache::new(CACHE_CAPACITY);
        for index in 0..(3 * CACHE_CAPACITY) {
            big.insert(&format!("n{index}.example"), RecordType::A, found(1, 600));
        }
        assert_eq!(big.len(), CACHE_CAPACITY);
    }
}
