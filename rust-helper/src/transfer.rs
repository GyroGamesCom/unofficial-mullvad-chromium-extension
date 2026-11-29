//! "Send this device to another computer": hand the account number and the
//! WireGuard device of this profile to a helper on another computer in the
//! same local network, so both use the same Mullvad device.
//!
//! The receiving helper announces itself with small UDP datagrams (IPv4
//! multicast to an administratively scoped group with TTL 1, plus limited
//! broadcast) and listens on an ephemeral TCP port. The sending helper lists
//! the announcements it hears; when the user picks one, it connects and both
//! run a key exchange whose result both users compare as a 6-digit code:
//!
//! ```text
//! sender                                         receiver
//! HELLO  version, commit = H(tag, pub_S, nonce_S), name  ->
//!                                  <-  KEY  version, pub_R, nonce_R, name
//! REVEAL pub_S, nonce_S  ->        (receiver checks the commitment)
//! both: X25519, HKDF over the whole transcript -> two AEAD keys + code
//! ```
//!
//! The commitment makes the code a real check: the sender is bound to its
//! key before it sees the receiver's, and the receiver reveals its key
//! before it learns the sender's, so a machine in the middle cannot pick
//! keys that give both sides the same code except by guessing it (one chance
//! in a million per attempt, and every attempt is visible to the users).
//!
//! Everything after the exchange is ChaCha20-Poly1305 with one key per
//! direction and counter nonces. The receiver sends `accept` when its user
//! confirms; the sender sends the payload only once its own user has
//! confirmed too. The receiver hands the payload to the host, which stores
//! it like a login would (see `import_transferred` in the host), and reports
//! the outcome back.
//!
//! The host owns the credential store, so the session task never touches it:
//! it parks the payload in [`Transfer`] and the host picks it up the next
//! time it handles a command (the extension polls `transfer_status` while a
//! transfer is running).

use crate::app_device;
use crate::state::{self, Device, State};
use aws_lc_rs::{aead, constant_time, digest, hkdf};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::tcp::OwnedReadHalf;
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio::time::Instant;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::{Zeroize, Zeroizing};

/// Version of the wire protocol, announced in discovery and in the first
/// two handshake frames. `ping` reports it as `transfer`.
pub const PROTOCOL_VERSION: u8 = 1;

/// A session that has not finished by then fails with `TRANSFER_TIMEOUT`.
pub const SESSION_TIMEOUT: Duration = Duration::from_secs(5 * 60);
/// Longest wait for one handshake frame, for the rest of a frame once its
/// header has arrived, and for a write.
const STEP_TIMEOUT: Duration = Duration::from_secs(10);
/// The whole key exchange of one connection. A receiver handles one
/// connection at a time, so a peer that connects and then stalls blocks it
/// for at most this long.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(20);
/// Best-effort wait for telling the other side about a cancel.
const CANCEL_NOTICE_WAIT: Duration = Duration::from_secs(1);

/// Largest frame (type byte plus body). The payload is well below 1 KiB.
pub const MAX_FRAME: usize = 4096;
/// Longest label taken from the extension, in characters.
pub const MAX_LABEL_CHARS: usize = 40;
/// Longest computer name taken from the network, in characters.
pub const MAX_NAME_CHARS: usize = 48;
/// Longest error message taken from the network, in characters.
const MAX_MESSAGE_CHARS: usize = 200;

/// Administratively scoped (RFC 2365, organization-local) group for the
/// announcements. Never routed beyond the local network, and TTL 1 keeps
/// the datagrams on the link anyway.
pub const DISCOVERY_GROUP: Ipv4Addr = Ipv4Addr::new(239, 255, 77, 77);
/// UDP port the announcements are sent to.
pub const DISCOVERY_PORT: u16 = 47_823;
const ANNOUNCE_INTERVAL: Duration = Duration::from_secs(1);
/// A receiver that has not been heard for this long leaves the list.
const PEER_TTL: Duration = Duration::from_secs(4);
/// Most receivers listed at once, so a noisy network cannot grow the list.
const MAX_PEERS: usize = 32;
const ANNOUNCE_APP: &str = "mullvad-browser-vpn-transfer";
const MAX_ANNOUNCE_BYTES: usize = 512;

const COMMIT_TAG: &[u8] = b"mullvad-browser-vpn transfer v1 commit";
const TRANSCRIPT_TAG: &[u8] = b"mullvad-browser-vpn transfer v1 transcript";
const KEYS_INFO: &[u8] = b"mullvad-browser-vpn transfer v1 keys";
const CODE_INFO: &[u8] = b"mullvad-browser-vpn transfer v1 code";

const FRAME_HELLO: u8 = 1;
const FRAME_KEY: u8 = 2;
const FRAME_REVEAL: u8 = 3;
const FRAME_SEALED: u8 = 16;

pub const TIMEOUT: &str = "TRANSFER_TIMEOUT";
pub const REJECTED: &str = "TRANSFER_REJECTED";
pub const PEER_GONE: &str = "TRANSFER_PEER_GONE";
pub const PROTOCOL: &str = "TRANSFER_PROTOCOL";
pub const IMPORT_FAILED: &str = "TRANSFER_IMPORT_FAILED";
/// A command that does not fit the current phase (for example a pick while
/// not discovering).
pub const INVALID_STATE: &str = "TRANSFER_INVALID_STATE";
/// The listening socket could not be opened.
pub const NETWORK: &str = "TRANSFER_NETWORK";
/// Internal: this side cancelled. Never shown: the session is idle then.
const CANCELLED: &str = "TRANSFER_CANCELLED";

/// Why a session (or a command) failed: an error code from the list above
/// and a message for the user.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Failure {
    pub code: &'static str,
    pub message: String,
}

impl Failure {
    pub fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    fn protocol(detail: &str) -> Self {
        Self::new(
            PROTOCOL,
            format!("The other computer did not follow the transfer protocol: {detail}"),
        )
    }

    fn gone(detail: &str) -> Self {
        Self::new(PEER_GONE, format!("The other computer {detail}."))
    }

    fn rejected() -> Self {
        Self::new(REJECTED, "The other computer cancelled the transfer.")
    }

    fn timeout() -> Self {
        Self::new(
            TIMEOUT,
            "The transfer took too long. Start it again on both computers.",
        )
    }

    fn cancelled() -> Self {
        Self::new(CANCELLED, "Cancelled.")
    }

    pub fn to_json(&self) -> Value {
        json!({ "code": self.code, "message": self.message })
    }
}

// ----------------------------------------------------------------------
// Names and addresses
// ----------------------------------------------------------------------

/// Characters that render as nothing or reorder text: a name could use them
/// to look like another one.
fn is_invisible(character: char) -> bool {
    character.is_control()
        || matches!(
            character,
            '\u{00AD}'
                | '\u{034F}'
                | '\u{061C}'
                | '\u{115F}'
                | '\u{1160}'
                | '\u{17B4}'
                | '\u{17B5}'
                | '\u{180E}'
                | '\u{200B}'..='\u{200F}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2060}'..='\u{206F}'
                | '\u{3164}'
                | '\u{FE00}'..='\u{FE0F}'
                | '\u{FEFF}'
                | '\u{FFA0}'
                | '\u{FFF0}'..='\u{FFFB}'
        )
}

/// Make free text safe to show: no control, invisible or direction
/// characters, runs of whitespace folded into one space, no leading or
/// trailing space, at most `max_chars` characters.
pub fn sanitize_text(input: &str, max_chars: usize) -> String {
    let mut out = String::new();
    let mut count = 0;
    let mut space = false;
    for character in input.chars() {
        if character.is_whitespace() {
            space = count > 0;
            continue;
        }
        if is_invisible(character) {
            continue;
        }
        if space {
            if count + 1 >= max_chars {
                break;
            }
            out.push(' ');
            count += 1;
            space = false;
        }
        if count >= max_chars {
            break;
        }
        out.push(character);
        count += 1;
    }
    out
}

/// How this computer is announced: the extension's label (for example
/// "Brave on macOS") and four random hex digits that tell two computers
/// with the same label apart. Nothing about the computer or its user.
pub fn announced_name(label: &str) -> String {
    let mut label = sanitize_text(label, MAX_LABEL_CHARS);
    if label.is_empty() {
        label = "Browser".to_string();
    }
    let suffix: u16 = rand::random();
    format!("{label} \u{b7} {suffix:04X}")
}

/// A name received from the network, ready to show.
fn received_name(raw: &str) -> String {
    let name = sanitize_text(raw, MAX_NAME_CHARS);
    if name.is_empty() {
        "Unnamed computer".to_string()
    } else {
        name
    }
}

/// A random peer id for one receive session: 16 lowercase hex digits.
fn random_peer_id() -> String {
    let bytes: [u8; 8] = rand::random();
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn is_valid_peer_id(id: &str) -> bool {
    (8..=32).contains(&id.len())
        && id
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// Whether a connection or announcement from `ip` can come from the local
/// network: loopback, the RFC 1918 ranges, IPv4 link-local, IPv6 unique
/// local (fc00::/7) and link-local (fe80::/10). Shared address space
/// (100.64.0.0/10, carrier-grade NAT and overlay VPNs) and public addresses
/// are refused.
pub fn is_local_peer(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => ip.is_loopback() || ip.is_private() || ip.is_link_local(),
        IpAddr::V6(ip) => match ip.to_ipv4_mapped() {
            Some(mapped) => is_local_peer(IpAddr::V4(mapped)),
            None => ip.is_loopback() || ip.is_unique_local() || ip.is_unicast_link_local(),
        },
    }
}

// ----------------------------------------------------------------------
// Key exchange
// ----------------------------------------------------------------------

/// `SHA-256(tag || pub_S || nonce_S)`: what the sender commits to first.
pub fn commitment(public: &[u8; 32], nonce: &[u8; 32]) -> [u8; 32] {
    let mut context = digest::Context::new(&digest::SHA256);
    context.update(COMMIT_TAG);
    context.update(public);
    context.update(nonce);
    let mut out = [0u8; 32];
    out.copy_from_slice(context.finish().as_ref());
    out
}

/// What both sides saw during the exchange. The keys and the code are
/// derived from all of it, so changing any part changes the code.
pub struct Transcript<'a> {
    pub commit: &'a [u8; 32],
    pub sender_public: &'a [u8; 32],
    pub sender_nonce: &'a [u8; 32],
    pub receiver_public: &'a [u8; 32],
    pub receiver_nonce: &'a [u8; 32],
    pub sender_name: &'a [u8],
    pub receiver_name: &'a [u8],
}

impl Transcript<'_> {
    pub fn hash(&self) -> [u8; 32] {
        let mut context = digest::Context::new(&digest::SHA256);
        context.update(TRANSCRIPT_TAG);
        context.update(&[PROTOCOL_VERSION]);
        context.update(self.commit);
        context.update(self.sender_public);
        context.update(self.sender_nonce);
        context.update(self.receiver_public);
        context.update(self.receiver_nonce);
        for name in [self.sender_name, self.receiver_name] {
            // Length-prefixed, so the two names cannot trade bytes.
            context.update(&(name.len() as u32).to_be_bytes());
            context.update(name);
        }
        let mut out = [0u8; 32];
        out.copy_from_slice(context.finish().as_ref());
        out
    }
}

/// An HKDF output length for `Prk::expand`.
struct Length(usize);

impl hkdf::KeyType for Length {
    fn len(&self) -> usize {
        self.0
    }
}

fn expand(prk: &hkdf::Prk, info: &[&[u8]], out: &mut [u8]) {
    prk.expand(info, Length(out.len()))
        .and_then(|okm| okm.fill(out))
        .expect("HKDF-SHA256 output of at most 64 bytes");
}

/// Largest multiple of 10^6 that fits a u32: values at or above it are
/// skipped, so every code is equally likely.
const CODE_LIMIT: u32 = (u32::MAX / 1_000_000) * 1_000_000;

/// The 6-digit code for a pseudorandom key, as `"123 456"`. Rejection
/// sampling over 32-bit blocks keeps it uniform; with 256 blocks a fallback
/// is never needed in practice (each block is rejected with p < 0.0003).
fn derive_code(prk: &hkdf::Prk) -> String {
    let mut value = 0u32;
    for counter in 0u8..=255 {
        let mut block = [0u8; 4];
        expand(prk, &[CODE_INFO, &[counter]], &mut block);
        value = u32::from_be_bytes(block);
        if value < CODE_LIMIT {
            break;
        }
    }
    let code = value % 1_000_000;
    format!("{:03} {:03}", code / 1000, code % 1000)
}

/// Which end of the connection a [`Channel`] belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Side {
    Sender,
    Receiver,
}

/// Derive the two directional keys and the code from the X25519 shared
/// secret, with the transcript hash as the HKDF salt.
pub fn derive_session(shared: &[u8; 32], transcript: &[u8; 32], side: Side) -> (Channel, String) {
    let prk = hkdf::Salt::new(hkdf::HKDF_SHA256, transcript).extract(shared);
    let mut keys = Zeroizing::new([0u8; 64]);
    expand(&prk, &[KEYS_INFO], &mut keys[..]);
    let (to_receiver, to_sender) = keys.split_at(32);
    let (seal, open) = match side {
        Side::Sender => (to_receiver, to_sender),
        Side::Receiver => (to_sender, to_receiver),
    };
    let channel = Channel {
        seal_key: aead_key(seal),
        open_key: aead_key(open),
        seal_counter: 0,
        open_counter: 0,
        aad: *transcript,
    };
    (channel, derive_code(&prk))
}

fn aead_key(bytes: &[u8]) -> aead::LessSafeKey {
    aead::LessSafeKey::new(
        aead::UnboundKey::new(&aead::CHACHA20_POLY1305, bytes).expect("32-byte ChaCha20 key"),
    )
}

/// The encrypted half of a connection: ChaCha20-Poly1305 with one key per
/// direction, a 64-bit message counter as the nonce (a replayed, dropped or
/// reordered frame fails to open) and the transcript hash as associated
/// data.
pub struct Channel {
    seal_key: aead::LessSafeKey,
    open_key: aead::LessSafeKey,
    seal_counter: u64,
    open_counter: u64,
    aad: [u8; 32],
}

fn counter_nonce(counter: u64) -> aead::Nonce {
    let mut nonce = [0u8; 12];
    nonce[4..].copy_from_slice(&counter.to_be_bytes());
    aead::Nonce::assume_unique_for_key(nonce)
}

impl Channel {
    /// Encrypt `buffer` in place and append the tag.
    pub fn seal(&mut self, buffer: &mut Vec<u8>) -> Result<(), Failure> {
        let nonce = counter_nonce(self.seal_counter);
        self.seal_key
            .seal_in_place_append_tag(nonce, aead::Aad::from(&self.aad), buffer)
            .map_err(|_| Failure::protocol("a message could not be encrypted"))?;
        self.seal_counter += 1;
        Ok(())
    }

    /// Decrypt and authenticate one sealed frame body.
    pub fn open(&mut self, mut sealed: Zeroizing<Vec<u8>>) -> Result<Zeroizing<Vec<u8>>, Failure> {
        let nonce = counter_nonce(self.open_counter);
        let length = self
            .open_key
            .open_in_place(nonce, aead::Aad::from(&self.aad), &mut sealed[..])
            .map_err(|_| Failure::protocol("a message failed authentication"))?
            .len();
        sealed.truncate(length);
        self.open_counter += 1;
        Ok(sealed)
    }
}

/// A connection after the key exchange.
pub struct Established {
    pub channel: Channel,
    pub code: String,
    /// The other side's name, sanitised.
    pub peer_name: String,
}

/// A fresh X25519 key pair and nonce. `StaticSecret` zeroises itself when
/// dropped; the temporary byte array is wiped here.
fn ephemeral() -> (StaticSecret, PublicKey, [u8; 32]) {
    let mut bytes: [u8; 32] = rand::random();
    let secret = StaticSecret::from(bytes);
    bytes.zeroize();
    let public = PublicKey::from(&secret);
    (secret, public, rand::random())
}

fn shared_secret(secret: &StaticSecret, peer: [u8; 32]) -> Result<Zeroizing<[u8; 32]>, Failure> {
    let shared = secret.diffie_hellman(&PublicKey::from(peer));
    // A low-order public key gives an all-zero secret that an attacker
    // knows too.
    if !shared.was_contributory() {
        return Err(Failure::protocol("its key was not usable"));
    }
    Ok(Zeroizing::new(*shared.as_bytes()))
}

fn take<const N: usize>(body: &[u8], offset: usize) -> Result<[u8; N], Failure> {
    body.get(offset..offset + N)
        .and_then(|slice| slice.try_into().ok())
        .ok_or_else(|| Failure::protocol("a message was too short"))
}

fn name_bytes(name: &str) -> &[u8] {
    // Names are sanitised to at most MAX_NAME_CHARS characters already;
    // this only guards the frame size.
    let bytes = name.as_bytes();
    &bytes[..bytes.len().min(MAX_NAME_CHARS * 4)]
}

fn parse_name(raw: &[u8]) -> Result<String, Failure> {
    if raw.len() > MAX_NAME_CHARS * 4 {
        return Err(Failure::protocol("its name was too long"));
    }
    std::str::from_utf8(raw)
        .map(received_name)
        .map_err(|_| Failure::protocol("its name was not text"))
}

/// Sender side of the key exchange over `reader`/`writer`.
pub async fn sender_handshake<R, W>(
    reader: &mut R,
    writer: &mut W,
    name: &str,
) -> Result<Established, Failure>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let (secret, public, nonce) = ephemeral();
    let commit = commitment(public.as_bytes(), &nonce);
    let own_name = name_bytes(name);
    let mut hello = vec![PROTOCOL_VERSION];
    hello.extend_from_slice(&commit);
    hello.extend_from_slice(own_name);
    write_frame(writer, FRAME_HELLO, &hello).await?;

    let (kind, body) = read_frame(reader, STEP_TIMEOUT).await?;
    if kind != FRAME_KEY {
        return Err(Failure::protocol("it did not answer with its key"));
    }
    if body.first() != Some(&PROTOCOL_VERSION) {
        return Err(Failure::protocol("it uses another protocol version"));
    }
    let receiver_public: [u8; 32] = take(&body, 1)?;
    let receiver_nonce: [u8; 32] = take(&body, 33)?;
    let receiver_name_raw = &body[65..];
    let peer_name = parse_name(receiver_name_raw)?;

    let mut reveal = Vec::with_capacity(64);
    reveal.extend_from_slice(public.as_bytes());
    reveal.extend_from_slice(&nonce);
    write_frame(writer, FRAME_REVEAL, &reveal).await?;

    let shared = shared_secret(&secret, receiver_public)?;
    let transcript = Transcript {
        commit: &commit,
        sender_public: public.as_bytes(),
        sender_nonce: &nonce,
        receiver_public: &receiver_public,
        receiver_nonce: &receiver_nonce,
        sender_name: own_name,
        receiver_name: receiver_name_raw,
    }
    .hash();
    let (channel, code) = derive_session(&shared, &transcript, Side::Sender);
    Ok(Established {
        channel,
        code,
        peer_name,
    })
}

/// Receiver side of the key exchange over `reader`/`writer`.
pub async fn receiver_handshake<R, W>(
    reader: &mut R,
    writer: &mut W,
    name: &str,
) -> Result<Established, Failure>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let (kind, hello) = read_frame(reader, STEP_TIMEOUT).await?;
    if kind != FRAME_HELLO {
        return Err(Failure::protocol("it did not start with a greeting"));
    }
    if hello.first() != Some(&PROTOCOL_VERSION) {
        return Err(Failure::protocol("it uses another protocol version"));
    }
    let commit: [u8; 32] = take(&hello, 1)?;
    let sender_name_raw = &hello[33..];
    let peer_name = parse_name(sender_name_raw)?;

    let (secret, public, nonce) = ephemeral();
    let own_name = name_bytes(name);
    let mut key = vec![PROTOCOL_VERSION];
    key.extend_from_slice(public.as_bytes());
    key.extend_from_slice(&nonce);
    key.extend_from_slice(own_name);
    write_frame(writer, FRAME_KEY, &key).await?;

    let (kind, reveal) = read_frame(reader, STEP_TIMEOUT).await?;
    if kind != FRAME_REVEAL || reveal.len() != 64 {
        return Err(Failure::protocol("it did not reveal its key"));
    }
    let sender_public: [u8; 32] = take(&reveal, 0)?;
    let sender_nonce: [u8; 32] = take(&reveal, 32)?;
    if constant_time::verify_slices_are_equal(&commitment(&sender_public, &sender_nonce), &commit)
        .is_err()
    {
        return Err(Failure::protocol(
            "its key did not match what it committed to",
        ));
    }

    let shared = shared_secret(&secret, sender_public)?;
    let transcript = Transcript {
        commit: &commit,
        sender_public: &sender_public,
        sender_nonce: &sender_nonce,
        receiver_public: public.as_bytes(),
        receiver_nonce: &nonce,
        sender_name: sender_name_raw,
        receiver_name: own_name,
    }
    .hash();
    let (channel, code) = derive_session(&shared, &transcript, Side::Receiver);
    Ok(Established {
        channel,
        code,
        peer_name,
    })
}

// ----------------------------------------------------------------------
// Framing
// ----------------------------------------------------------------------

/// Write one frame: a big-endian u16 length, then a type byte and the body
/// (the length covers both).
pub async fn write_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    kind: u8,
    body: &[u8],
) -> Result<(), Failure> {
    let length = body.len() + 1;
    if length > MAX_FRAME {
        return Err(Failure::protocol("a message was too large"));
    }
    let mut frame = Zeroizing::new(Vec::with_capacity(2 + length));
    frame.extend_from_slice(&(length as u16).to_be_bytes());
    frame.push(kind);
    frame.extend_from_slice(body);
    let write = async {
        writer.write_all(&frame).await?;
        writer.flush().await
    };
    match tokio::time::timeout(STEP_TIMEOUT, write).await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(_)) => Err(Failure::gone("closed the connection")),
        Err(_) => Err(Failure::gone("stopped answering")),
    }
}

/// Read one frame. `wait` bounds the wait for its first bytes; the rest
/// must follow within [`STEP_TIMEOUT`]. Nothing larger than [`MAX_FRAME`]
/// is ever buffered.
pub async fn read_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
    wait: Duration,
) -> Result<(u8, Zeroizing<Vec<u8>>), Failure> {
    let mut header = [0u8; 2];
    match tokio::time::timeout(wait, reader.read_exact(&mut header)).await {
        Ok(Ok(_)) => {}
        Ok(Err(_)) => return Err(Failure::gone("closed the connection")),
        Err(_) => return Err(Failure::gone("stopped answering")),
    }
    let length = u16::from_be_bytes(header) as usize;
    if length == 0 || length > MAX_FRAME {
        return Err(Failure::protocol("a message had an invalid length"));
    }
    let mut frame = Zeroizing::new(vec![0u8; length]);
    match tokio::time::timeout(STEP_TIMEOUT, reader.read_exact(&mut frame[..])).await {
        Ok(Ok(_)) => {}
        Ok(Err(_)) => return Err(Failure::gone("closed the connection")),
        Err(_) => return Err(Failure::gone("stopped answering")),
    }
    let kind = frame[0];
    Ok((kind, Zeroizing::new(frame[1..].to_vec())))
}

// ----------------------------------------------------------------------
// Encrypted messages and the payload
// ----------------------------------------------------------------------

/// What travels inside sealed frames, as JSON. Externally tagged, so
/// deserialising never buffers the payload in an intermediate value.
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Message {
    /// Receiver to sender: its user confirmed that the codes match.
    Accept,
    /// Either way: this side cancelled or rejected.
    Cancel,
    /// Sender to receiver: the account and device.
    Payload(TransferPayload),
    /// Receiver to sender: whether the import worked.
    Result {
        ok: bool,
        #[serde(default)]
        code: Option<String>,
        #[serde(default)]
        message: Option<String>,
    },
}

fn seal_message(channel: &mut Channel, message: &Message) -> Result<Zeroizing<Vec<u8>>, Failure> {
    // Reserved up front so the JSON (which may hold secrets) is never
    // copied by a reallocation; the buffer is wiped when dropped.
    let mut buffer = Zeroizing::new(Vec::with_capacity(MAX_FRAME));
    serde_json::to_writer(&mut *buffer, message)
        .map_err(|_| Failure::protocol("a message could not be encoded"))?;
    if buffer.len() + aead::MAX_TAG_LEN + 1 > MAX_FRAME {
        return Err(Failure::protocol("a message was too large"));
    }
    channel.seal(&mut buffer)?;
    Ok(buffer)
}

async fn send_message<W: AsyncWrite + Unpin>(
    writer: &mut W,
    channel: &mut Channel,
    message: &Message,
) -> Result<(), Failure> {
    let sealed = seal_message(channel, message)?;
    write_frame(writer, FRAME_SEALED, &sealed).await
}

/// One frame (type and body) as [`read_frame`] returns it.
type FrameResult = Result<(u8, Zeroizing<Vec<u8>>), Failure>;

fn open_message(channel: &mut Channel, frame: Option<FrameResult>) -> Result<Message, Failure> {
    let (kind, body) = frame.unwrap_or_else(|| Err(Failure::gone("closed the connection")))?;
    if kind != FRAME_SEALED {
        return Err(Failure::protocol("it sent an unencrypted message"));
    }
    let plain = channel.open(body)?;
    serde_json::from_slice(&plain).map_err(|_| Failure::protocol("a message was not understood"))
}

/// Tell the other side that this side cancelled, without waiting long.
async fn notify_cancel<W: AsyncWrite + Unpin>(writer: &mut W, channel: &mut Channel) {
    let _ = tokio::time::timeout(
        CANCEL_NOTICE_WAIT,
        send_message(writer, channel, &Message::Cancel),
    )
    .await;
}

/// What the receiving computer needs to use this computer's device exactly
/// like it does: the account number and the device record. Not the access
/// token: the receiver gets its own with the account number.
#[derive(Default, Serialize, Deserialize)]
pub struct TransferPayload {
    pub account_number: String,
    #[serde(default)]
    pub device_id: Option<String>,
    #[serde(default)]
    pub device_name: Option<String>,
    pub private_key: String,
    #[serde(default)]
    pub public_key: Option<String>,
    pub ipv4_address: String,
    #[serde(default)]
    pub ipv6_address: Option<String>,
    #[serde(default)]
    pub created: Option<String>,
    /// The device is the Mullvad desktop app's device on the sending
    /// computer (sent from app-device mode). Added after the first release
    /// of the protocol: written only when true, and an older receiver
    /// ignores it (unknown fields are skipped when the payload is read).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub desktop_app: bool,
}

impl Drop for TransferPayload {
    fn drop(&mut self) {
        self.account_number.zeroize();
        self.private_key.zeroize();
    }
}

impl std::fmt::Debug for TransferPayload {
    // Hand-written: the account number and the key never reach a log.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TransferPayload")
            .field("account_number", &"<redacted>")
            .field("device_id", &self.device_id)
            .field("device_name", &self.device_name)
            .field("private_key", &"<redacted>")
            .field("public_key", &self.public_key)
            .field("ipv4_address", &self.ipv4_address)
            .field("ipv6_address", &self.ipv6_address)
            .field("desktop_app", &self.desktop_app)
            .finish_non_exhaustive()
    }
}

fn is_valid_device_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
}

/// An interface address such as `10.64.0.2/32`, of the given family.
fn is_tunnel_address(value: &str, v4: bool) -> bool {
    if value.len() > 64 {
        return false;
    }
    let (address, prefix) = value.split_once('/').unwrap_or((value, "128"));
    let prefix_ok = prefix.parse::<u8>().is_ok_and(|bits| bits <= 128);
    match address.parse::<IpAddr>() {
        Ok(IpAddr::V4(_)) => v4 && prefix_ok,
        Ok(IpAddr::V6(_)) => !v4 && prefix_ok,
        Err(_) => false,
    }
}

impl TransferPayload {
    /// The payload for this profile's extension device, if it is complete
    /// enough to connect with.
    pub fn from_state(state: &State) -> Option<Self> {
        if state.device_source.is_some() {
            return None;
        }
        Self::from_device(
            state.account_number.as_ref()?,
            state.device.as_ref()?,
            false,
        )
    }

    /// The payload for the Mullvad desktop app's device as this profile
    /// holds it in app-device mode. The account number is not part of that
    /// state; the caller reads it from the app. The device id is required,
    /// so the receiver can tell when the app has replaced the device's key.
    pub fn from_app_device(account_number: &str, device: &Device) -> Option<Self> {
        device.id.as_ref()?;
        Self::from_device(account_number, device, true)
    }

    fn from_device(account_number: &str, device: &Device, desktop_app: bool) -> Option<Self> {
        if device.private_key.is_empty() {
            return None;
        }
        Some(Self {
            account_number: account_number.to_string(),
            device_id: device.id.clone(),
            device_name: device.name.clone(),
            private_key: device.private_key.clone(),
            // Derived, not copied: a stored public key could be out of
            // date, and the receiver checks that the two belong together.
            public_key: app_device::public_key_for(&device.private_key)
                .ok()
                .or_else(|| device.public_key.clone()),
            ipv4_address: device.ipv4_address.clone()?,
            ipv6_address: device.ipv6_address.clone(),
            created: device.created.clone(),
            desktop_app,
        })
    }

    /// Check everything before it is stored: the account number, that the
    /// public key belongs to the private key, and the shape of the rest.
    pub fn validate(&self) -> Result<(), String> {
        let normalized = Zeroizing::new(
            state::normalize_account(&self.account_number)
                .map_err(|_| "The account number received is not valid.".to_string())?,
        );
        if *normalized != self.account_number {
            return Err("The account number received is not valid.".to_string());
        }
        let derived = app_device::public_key_for(&self.private_key)
            .map_err(|_| "The device key received is not valid.".to_string())?;
        if let Some(public) = &self.public_key {
            if public != &derived {
                return Err("The device keys received do not belong together.".to_string());
            }
        }
        if let Some(id) = &self.device_id {
            if !is_valid_device_id(id) {
                return Err("The device id received is not valid.".to_string());
            }
        }
        if !is_tunnel_address(&self.ipv4_address, true)
            || self
                .ipv6_address
                .as_deref()
                .is_some_and(|address| !is_tunnel_address(address, false))
        {
            return Err("The device addresses received are not valid.".to_string());
        }
        if self
            .created
            .as_deref()
            .is_some_and(|value| value.len() > 64)
        {
            return Err("The device details received are not valid.".to_string());
        }
        Ok(())
    }

    /// The device record to store. The caller marks it as shared/imported.
    pub fn to_device(&self) -> Device {
        Device {
            id: self.device_id.clone(),
            name: self
                .device_name
                .as_deref()
                .map(|name| sanitize_text(name, 64))
                .filter(|name| !name.is_empty()),
            private_key: self.private_key.clone(),
            public_key: app_device::public_key_for(&self.private_key).ok(),
            ipv4_address: Some(self.ipv4_address.clone()),
            ipv6_address: self.ipv6_address.clone(),
            created: self.created.clone(),
            desktop_app: self.desktop_app,
            ..Device::default()
        }
    }
}

// ----------------------------------------------------------------------
// Discovery
// ----------------------------------------------------------------------

#[derive(Serialize, Deserialize)]
struct Announcement {
    app: String,
    v: u8,
    id: String,
    name: String,
    port: u16,
}

/// The datagram a receiver announces itself with.
pub fn encode_announcement(id: &str, name: &str, port: u16) -> Vec<u8> {
    serde_json::to_vec(&Announcement {
        app: ANNOUNCE_APP.to_string(),
        v: PROTOCOL_VERSION,
        id: id.to_string(),
        name: name.to_string(),
        port,
    })
    .unwrap_or_default()
}

/// A receiver heard on the network: `(id, name, port)`. Announcements of
/// other protocol versions, other applications or with odd fields are
/// ignored.
pub fn parse_announcement(datagram: &[u8]) -> Option<(String, String, u16)> {
    if datagram.len() > MAX_ANNOUNCE_BYTES {
        return None;
    }
    let announcement: Announcement = serde_json::from_slice(datagram).ok()?;
    if announcement.app != ANNOUNCE_APP
        || announcement.v != PROTOCOL_VERSION
        || announcement.port == 0
        || !is_valid_peer_id(&announcement.id)
    {
        return None;
    }
    Some((
        announcement.id,
        received_name(&announcement.name),
        announcement.port,
    ))
}

/// IPv4 addresses of the interfaces the announcements go out on: up,
/// multicast-capable, not loopback, not point-to-point (VPN tunnels), with
/// a private or link-local address.
#[cfg(unix)]
fn local_ipv4_interfaces() -> Vec<Ipv4Addr> {
    let mut found = Vec::new();
    let mut list: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: getifaddrs fills `list` with a linked list that is only read
    // here and released with freeifaddrs below.
    if unsafe { libc::getifaddrs(&mut list) } != 0 {
        return found;
    }
    let mut cursor = list;
    while !cursor.is_null() {
        // SAFETY: `cursor` is a node of the list returned above.
        let entry = unsafe { &*cursor };
        cursor = entry.ifa_next;
        let flags = entry.ifa_flags as libc::c_int;
        let wanted = flags & libc::IFF_UP != 0
            && flags & libc::IFF_MULTICAST != 0
            && flags & libc::IFF_LOOPBACK == 0
            && flags & libc::IFF_POINTOPOINT == 0;
        if !wanted || entry.ifa_addr.is_null() {
            continue;
        }
        // SAFETY: a non-null ifa_addr points to a sockaddr; for AF_INET it
        // is a sockaddr_in.
        let address = unsafe {
            if i32::from((*entry.ifa_addr).sa_family) != libc::AF_INET {
                continue;
            }
            let inet = &*(entry.ifa_addr as *const libc::sockaddr_in);
            Ipv4Addr::from(u32::from_be(inet.sin_addr.s_addr))
        };
        if is_local_peer(IpAddr::V4(address)) && !found.contains(&address) {
            found.push(address);
        }
    }
    // SAFETY: `list` came from getifaddrs and is released exactly once.
    unsafe { libc::freeifaddrs(list) };
    found
}

/// Without an interface list the system's default multicast interface and
/// the limited broadcast are used.
#[cfg(not(unix))]
fn local_ipv4_interfaces() -> Vec<Ipv4Addr> {
    Vec::new()
}

/// Send announcements until the task is aborted.
async fn announce(id: String, name: String, port: u16) {
    let socket = match announce_socket() {
        Ok(socket) => socket,
        Err(error) => {
            log::warn!("transfer: cannot announce on the local network: {error}");
            return;
        }
    };
    let packet = encode_announcement(&id, &name, port);
    let group = SocketAddr::from((DISCOVERY_GROUP, DISCOVERY_PORT));
    let broadcast = SocketAddr::from((Ipv4Addr::BROADCAST, DISCOVERY_PORT));
    let mut ticker = tokio::time::interval(ANNOUNCE_INTERVAL);
    let mut reported = false;
    loop {
        ticker.tick().await;
        let mut sent = false;
        let interfaces = local_ipv4_interfaces();
        let sock = socket2::SockRef::from(&socket);
        for interface in &interfaces {
            if sock.set_multicast_if_v4(interface).is_ok()
                && socket.send_to(&packet, group).await.is_ok()
            {
                sent = true;
            }
        }
        if interfaces.is_empty() {
            let _ = sock.set_multicast_if_v4(&Ipv4Addr::UNSPECIFIED);
            sent |= socket.send_to(&packet, group).await.is_ok();
        }
        // Fallback for networks that drop multicast.
        sent |= socket.send_to(&packet, broadcast).await.is_ok();
        if !sent && !reported {
            log::warn!("transfer: no announcement could be sent");
            reported = true;
        }
    }
}

fn announce_socket() -> std::io::Result<UdpSocket> {
    use socket2::{Domain, Protocol, Socket, Type};
    let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    socket.set_multicast_ttl_v4(1)?;
    socket.set_multicast_loop_v4(true)?;
    socket.set_broadcast(true)?;
    socket.set_nonblocking(true)?;
    socket.bind(&SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0).into())?;
    UdpSocket::from_std(socket.into())
}

/// The socket a sender listens for announcements on. Shared with other
/// helpers on this computer (one per browser profile) through address
/// reuse; multicast and broadcast datagrams reach all of them.
fn discovery_socket() -> std::io::Result<UdpSocket> {
    use socket2::{Domain, Protocol, Socket, Type};
    let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    socket.set_reuse_address(true)?;
    #[cfg(unix)]
    socket.set_reuse_port(true)?;
    socket.set_nonblocking(true)?;
    socket.bind(&SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, DISCOVERY_PORT).into())?;
    let socket = UdpSocket::from_std(socket.into())?;
    let mut joined = false;
    for interface in local_ipv4_interfaces() {
        joined |= socket.join_multicast_v4(DISCOVERY_GROUP, interface).is_ok();
    }
    if !joined {
        let _ = socket.join_multicast_v4(DISCOVERY_GROUP, Ipv4Addr::UNSPECIFIED);
    }
    Ok(socket)
}

/// Collect announcements into the peer list until the task is aborted.
async fn listen_for_receivers(inner: Arc<Mutex<Inner>>, generation: u64) {
    let socket = match discovery_socket() {
        Ok(socket) => socket,
        Err(error) => {
            log::warn!("transfer: cannot listen for other computers: {error}");
            return;
        }
    };
    let mut buffer = [0u8; MAX_ANNOUNCE_BYTES + 1];
    loop {
        let (length, from) = match socket.recv_from(&mut buffer).await {
            Ok(received) => received,
            Err(_) => {
                // For example an ICMP error reported on the socket
                // (Windows); never spin on a persistent one.
                tokio::time::sleep(Duration::from_millis(200)).await;
                continue;
            }
        };
        if !is_local_peer(from.ip()) {
            continue;
        }
        if let Some((id, name, port)) = parse_announcement(&buffer[..length]) {
            record_peer(
                &inner,
                generation,
                id,
                name,
                SocketAddr::new(from.ip(), port),
            );
        }
    }
}

fn record_peer(
    inner: &Mutex<Inner>,
    generation: u64,
    id: String,
    name: String,
    address: SocketAddr,
) {
    let mut inner = inner.lock();
    if inner.generation != generation || inner.phase != Phase::Discovering {
        return;
    }
    let now = Instant::now();
    if !inner.peers.contains_key(&id) && inner.peers.len() >= MAX_PEERS {
        inner.prune(now);
        if inner.peers.len() >= MAX_PEERS {
            return;
        }
    }
    inner.peers.insert(
        id,
        PeerEntry {
            name,
            address,
            seen: now,
        },
    );
}

// ----------------------------------------------------------------------
// Sessions
// ----------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    Idle,
    Send,
    Receive,
}

impl Role {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Idle => "idle",
            Self::Send => "send",
            Self::Receive => "receive",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase {
    Idle,
    Discovering,
    Waiting,
    Connecting,
    Verify,
    Transferring,
    Done,
    Failed,
}

impl Phase {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Idle => "idle",
            Self::Discovering => "discovering",
            Self::Waiting => "waiting",
            Self::Connecting => "connecting",
            Self::Verify => "verify",
            Self::Transferring => "transferring",
            Self::Done => "done",
            Self::Failed => "failed",
        }
    }

    fn finished(self) -> bool {
        matches!(self, Self::Idle | Self::Done | Self::Failed)
    }
}

#[derive(Clone)]
struct PeerEntry {
    name: String,
    address: SocketAddr,
    seen: Instant,
}

/// A received payload waiting for the host to store it.
pub struct PendingImport {
    generation: u64,
    pub payload: TransferPayload,
    reply: oneshot::Sender<Result<(), Failure>>,
}

impl PendingImport {
    pub fn generation(&self) -> u64 {
        self.generation
    }
}

/// Session state shared between the host and the session task. Every
/// start and cancel bumps `generation`; a task only ever changes the state
/// of its own generation.
struct Inner {
    generation: u64,
    role: Role,
    phase: Phase,
    name: Option<String>,
    peers: HashMap<String, PeerEntry>,
    peer_name: Option<String>,
    code: Option<String>,
    confirmed: bool,
    deadline: Option<Instant>,
    error: Option<Failure>,
    account: Option<Value>,
    import: Option<PendingImport>,
    /// The sender has started writing the payload: from here on the other
    /// computer may have the device.
    payload_sent: bool,
    #[cfg_attr(not(test), allow(dead_code))]
    listen_port: Option<u16>,
}

impl Inner {
    fn idle(generation: u64) -> Self {
        Self {
            generation,
            role: Role::Idle,
            phase: Phase::Idle,
            name: None,
            peers: HashMap::new(),
            peer_name: None,
            code: None,
            confirmed: false,
            deadline: None,
            error: None,
            account: None,
            import: None,
            payload_sent: false,
            listen_port: None,
        }
    }

    fn prune(&mut self, now: Instant) {
        self.peers
            .retain(|_, peer| now.saturating_duration_since(peer.seen) < PEER_TTL);
    }

    fn fail(&mut self, failure: Failure) {
        if self.phase.finished() {
            return;
        }
        self.phase = Phase::Failed;
        self.error = Some(failure);
        self.code = None;
        self.peers.clear();
        // Drops (and wipes) a payload nobody stored.
        self.import = None;
    }
}

/// What the host tells a session task. Dropping the sender cancels.
enum Control {
    Pick { name: String, address: SocketAddr },
    Confirm(Option<Box<TransferPayload>>),
}

/// How sessions run. Tests turn discovery off, listen on loopback, shorten
/// the timeout and swap the address filter.
#[derive(Clone, Copy)]
pub struct Options {
    pub discovery: bool,
    pub listen: Ipv4Addr,
    pub timeout: Duration,
    pub accept: fn(IpAddr) -> bool,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            discovery: true,
            listen: Ipv4Addr::UNSPECIFIED,
            timeout: SESSION_TIMEOUT,
            accept: is_local_peer,
        }
    }
}

/// The transfer side of one helper: at most one session at a time.
pub struct Transfer {
    inner: Arc<Mutex<Inner>>,
    control: Option<mpsc::UnboundedSender<Control>>,
    task: Option<JoinHandle<()>>,
    options: Options,
    /// The host marked the device as shared when its user confirmed
    /// sending, and it was not shared before.
    share_marked: bool,
    /// That mark must be taken back: the session ended before any payload
    /// left this computer.
    share_revert: bool,
}

impl Default for Transfer {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for Transfer {
    fn drop(&mut self) {
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

/// Aborts a helper task (discovery, frame reader) when its owner ends.
struct AbortOnDrop(JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

impl Transfer {
    pub fn new() -> Self {
        Self::with_options(Options::default())
    }

    pub fn with_options(options: Options) -> Self {
        Self {
            inner: Arc::new(Mutex::new(Inner::idle(0))),
            control: None,
            task: None,
            options,
            share_marked: false,
            share_revert: false,
        }
    }

    pub fn role(&self) -> Role {
        self.inner.lock().role
    }

    pub fn phase(&self) -> Phase {
        self.inner.lock().phase
    }

    pub fn confirmed(&self) -> bool {
        self.inner.lock().confirmed
    }

    /// Stop the current session, if any, and go back to idle. A running
    /// task notices that its control channel closed: it tells the other
    /// side (best effort) and ends.
    fn reset(&mut self) {
        self.settle_share(true);
        self.control = None;
        // Detached, not aborted, so it can still send its cancel notice.
        self.task = None;
        let mut inner = self.inner.lock();
        let generation = inner.generation + 1;
        *inner = Inner::idle(generation);
    }

    pub fn cancel(&mut self) -> Value {
        self.reset();
        self.status()
    }

    /// Start receive mode: listen on an ephemeral TCP port and announce it.
    pub async fn start_receive(&mut self, label: &str) -> Result<Value, Failure> {
        self.reset();
        let listener = TcpListener::bind(SocketAddr::from((self.options.listen, 0)))
            .await
            .map_err(|error| {
                Failure::new(
                    NETWORK,
                    format!("Could not open a network port for the transfer: {error}"),
                )
            })?;
        let port = listener
            .local_addr()
            .map_err(|error| Failure::new(NETWORK, error.to_string()))?
            .port();
        let name = announced_name(label);
        let (control, receiver) = mpsc::unbounded_channel();
        let context = self.begin(Role::Receive, Phase::Waiting, name, Some(port));
        self.task = Some(tokio::spawn(run_session(context, receiver, Some(listener))));
        self.control = Some(control);
        Ok(self.status())
    }

    /// Start send mode: listen for receivers.
    pub fn start_send(&mut self, label: &str) -> Value {
        self.reset();
        let name = announced_name(label);
        let (control, receiver) = mpsc::unbounded_channel();
        let context = self.begin(Role::Send, Phase::Discovering, name, None);
        self.task = Some(tokio::spawn(run_session(context, receiver, None)));
        self.control = Some(control);
        self.status()
    }

    fn begin(&mut self, role: Role, phase: Phase, name: String, port: Option<u16>) -> Context {
        let deadline = Instant::now() + self.options.timeout;
        let mut inner = self.inner.lock();
        inner.role = role;
        inner.phase = phase;
        inner.name = Some(name.clone());
        inner.deadline = Some(deadline);
        inner.listen_port = port;
        Context {
            inner: self.inner.clone(),
            generation: inner.generation,
            options: self.options,
            name,
            deadline,
        }
    }

    /// Sender: connect to a receiver from the list.
    pub fn pick(&mut self, peer_id: &str) -> Result<Value, Failure> {
        let (name, address) = {
            let mut inner = self.inner.lock();
            if inner.role != Role::Send || inner.phase != Phase::Discovering {
                return Err(Failure::new(
                    INVALID_STATE,
                    "Pick a computer while this one is looking for receivers.",
                ));
            }
            inner.prune(Instant::now());
            let peer = inner.peers.get(peer_id).ok_or_else(|| {
                Failure::new(PEER_GONE, "That computer is no longer in the list.")
            })?;
            (peer.name.clone(), peer.address)
        };
        self.send_control(Control::Pick { name, address })?;
        Ok(self.status())
    }

    /// This side's user says the codes match. The sender passes the payload;
    /// it leaves this computer only once the receiver has accepted too.
    pub fn confirm(&mut self, payload: Option<TransferPayload>) -> Result<Value, Failure> {
        {
            let mut inner = self.inner.lock();
            if inner.phase != Phase::Verify {
                return Err(Failure::new(
                    INVALID_STATE,
                    "There is no code to confirm right now.",
                ));
            }
            if inner.confirmed {
                drop(inner);
                return Ok(self.status());
            }
            if inner.role == Role::Send && payload.is_none() {
                return Err(Failure::new(
                    INVALID_STATE,
                    "This computer has no device to send.",
                ));
            }
            inner.confirmed = true;
        }
        self.send_control(Control::Confirm(payload.map(Box::new)))?;
        Ok(self.status())
    }

    fn send_control(&mut self, command: Control) -> Result<(), Failure> {
        let sent = self
            .control
            .as_ref()
            .is_some_and(|control| control.send(command).is_ok());
        if sent {
            Ok(())
        } else {
            Err(Failure::new(INVALID_STATE, "The transfer has ended."))
        }
    }

    /// The host is about to send: remember whether marking the device as
    /// shared must be undone if nothing is sent after all.
    pub fn mark_shared(&mut self, newly_shared: bool) {
        self.share_marked = newly_shared;
    }

    fn settle_share(&mut self, ending: bool) {
        if !self.share_marked {
            return;
        }
        let (sent, failed) = {
            let inner = self.inner.lock();
            (inner.payload_sent, inner.phase == Phase::Failed)
        };
        if sent {
            self.share_marked = false;
        } else if failed || ending {
            self.share_marked = false;
            self.share_revert = true;
        }
    }

    /// Whether the host must clear the device's shared mark again (see
    /// [`Transfer::mark_shared`]). Returns true once.
    pub fn take_share_revert(&mut self) -> bool {
        self.settle_share(false);
        std::mem::take(&mut self.share_revert)
    }

    /// A received payload for the host to store, if one is waiting.
    pub fn take_import(&self) -> Option<PendingImport> {
        self.inner.lock().import.take()
    }

    /// The host's answer for [`Transfer::take_import`]: `Ok` with the
    /// account payload, or why storing failed. Updates the status at once
    /// and lets the session task tell the sender.
    pub fn complete_import(&self, pending: PendingImport, result: Result<Value, Failure>) {
        let reply = {
            let mut inner = self.inner.lock();
            let current = inner.generation == pending.generation;
            match &result {
                Ok(account) if current => {
                    inner.phase = Phase::Done;
                    inner.account = Some(account.clone());
                    inner.error = None;
                }
                Err(failure) if current => inner.fail(failure.clone()),
                _ => {}
            }
            result.map(|_| ())
        };
        let PendingImport { reply: sender, .. } = pending;
        let _ = sender.send(reply);
    }

    /// Replace the account payload of a finished import (the host fetches
    /// the full one after replying).
    pub fn update_account(&self, generation: u64, account: Value) {
        let mut inner = self.inner.lock();
        if inner.generation == generation && inner.phase == Phase::Done {
            inner.account = Some(account);
        }
    }

    /// The `transfer_*` status object.
    pub fn status(&self) -> Value {
        let mut inner = self.inner.lock();
        let now = Instant::now();
        inner.prune(now);
        let mut peers: Vec<(&String, &PeerEntry)> =
            if inner.role == Role::Send && inner.phase == Phase::Discovering {
                inner.peers.iter().collect()
            } else {
                Vec::new()
            };
        peers.sort_by(|a, b| a.1.name.cmp(&b.1.name).then(a.0.cmp(b.0)));
        let peers: Vec<Value> = peers
            .into_iter()
            .map(|(id, peer)| json!({ "id": id, "name": peer.name }))
            .collect();
        let expires_in_ms = if inner.phase.finished() {
            None
        } else {
            inner.deadline.map(|deadline| {
                u64::try_from(deadline.saturating_duration_since(now).as_millis())
                    .unwrap_or(u64::MAX)
            })
        };
        let code = inner.code.clone().filter(|_| inner.phase == Phase::Verify);
        let error = inner
            .error
            .as_ref()
            .filter(|_| inner.phase == Phase::Failed)
            .map(Failure::to_json);
        let account = inner
            .account
            .clone()
            .filter(|_| inner.role == Role::Receive && inner.phase == Phase::Done);
        json!({
            "role": inner.role.as_str(),
            "phase": inner.phase.as_str(),
            "name": inner.name,
            "peers": peers,
            "peer": inner.peer_name.as_ref().map(|name| json!({ "name": name })),
            "code": code,
            "confirmed": inner.confirmed,
            "expires_in_ms": expires_in_ms,
            "error": error,
            "account": account,
        })
    }

    #[cfg(test)]
    pub fn listen_port(&self) -> Option<u16> {
        self.inner.lock().listen_port
    }

    /// Put a receiver into the list as if it had been heard on the network.
    #[cfg(test)]
    pub fn inject_peer(&self, id: &str, name: &str, address: SocketAddr) {
        let generation = self.inner.lock().generation;
        record_peer(
            &self.inner,
            generation,
            id.to_string(),
            name.to_string(),
            address,
        );
    }

    #[cfg(test)]
    pub fn payload_sent(&self) -> bool {
        self.inner.lock().payload_sent
    }
}

/// What a session task knows about its session.
#[derive(Clone)]
struct Context {
    inner: Arc<Mutex<Inner>>,
    generation: u64,
    options: Options,
    name: String,
    deadline: Instant,
}

impl Context {
    fn update(&self, change: impl FnOnce(&mut Inner)) {
        let mut inner = self.inner.lock();
        if inner.generation == self.generation {
            change(&mut inner);
        }
    }
}

/// Run `future` unless the host cancels first (the control channel closes).
/// Commands that do not fit this step are ignored.
async fn guarded<F: Future>(
    control: &mut mpsc::UnboundedReceiver<Control>,
    future: F,
) -> Result<F::Output, Failure> {
    tokio::pin!(future);
    loop {
        tokio::select! {
            output = &mut future => return Ok(output),
            command = control.recv() => {
                if command.is_none() {
                    return Err(Failure::cancelled());
                }
            }
        }
    }
}

async fn run_session(
    context: Context,
    mut control: mpsc::UnboundedReceiver<Control>,
    listener: Option<TcpListener>,
) {
    let flow = async {
        match listener {
            Some(listener) => receive_flow(&context, &mut control, listener).await,
            None => send_flow(&context, &mut control).await,
        }
    };
    let failure = match tokio::time::timeout_at(context.deadline, flow).await {
        Ok(Ok(())) => None,
        Ok(Err(failure)) => Some(failure),
        Err(_) => Some(Failure::timeout()),
    };
    if let Some(failure) = failure {
        if failure.code != CANCELLED {
            log::info!("transfer failed: {}", failure.code);
            context.update(|inner| inner.fail(failure));
        }
    }
}

/// Read frames into a channel, so the verify loops can wait for a frame
/// and a user decision at the same time without losing half-read frames.
fn spawn_reader(mut reader: OwnedReadHalf) -> (mpsc::Receiver<FrameResult>, AbortOnDrop) {
    let (sender, receiver) = mpsc::channel(4);
    let task = tokio::spawn(async move {
        loop {
            // The session deadline bounds the wait.
            let frame = read_frame(&mut reader, Duration::from_secs(24 * 3600)).await;
            let stop = frame.is_err();
            if sender.send(frame).await.is_err() || stop {
                return;
            }
        }
    });
    (receiver, AbortOnDrop(task))
}

async fn send_flow(
    context: &Context,
    control: &mut mpsc::UnboundedReceiver<Control>,
) -> Result<(), Failure> {
    let discovery = context.options.discovery.then(|| {
        AbortOnDrop(tokio::spawn(listen_for_receivers(
            context.inner.clone(),
            context.generation,
        )))
    });
    let (peer_name, address) = loop {
        match control.recv().await {
            None => return Err(Failure::cancelled()),
            Some(Control::Pick { name, address }) => break (name, address),
            Some(Control::Confirm(_)) => {}
        }
    };
    drop(discovery);
    context.update(|inner| {
        inner.phase = Phase::Connecting;
        inner.peers.clear();
        inner.peer_name = Some(peer_name);
    });

    let stream = guarded(
        control,
        tokio::time::timeout(STEP_TIMEOUT, TcpStream::connect(address)),
    )
    .await?
    .map_err(|_| Failure::gone("did not answer"))?
    .map_err(|_| Failure::gone("could not be reached"))?;
    let _ = stream.set_nodelay(true);
    let (mut reader, mut writer) = stream.into_split();
    let established = guarded(
        control,
        tokio::time::timeout(
            HANDSHAKE_TIMEOUT,
            sender_handshake(&mut reader, &mut writer, &context.name),
        ),
    )
    .await?
    .map_err(|_| Failure::gone("stopped answering"))??;
    let Established {
        mut channel,
        code,
        peer_name,
    } = established;
    let (mut frames, _reader_task) = spawn_reader(reader);
    context.update(|inner| {
        inner.phase = Phase::Verify;
        inner.code = Some(code);
        inner.peer_name = Some(peer_name);
    });

    // Both confirmations, in either order.
    let mut payload: Option<Box<TransferPayload>> = None;
    let mut accepted = false;
    while payload.is_none() || !accepted {
        tokio::select! {
            command = control.recv() => match command {
                None => {
                    notify_cancel(&mut writer, &mut channel).await;
                    return Err(Failure::cancelled());
                }
                Some(Control::Confirm(Some(confirmed))) => {
                    payload = Some(confirmed);
                    context.update(|inner| inner.confirmed = true);
                }
                Some(_) => {}
            },
            frame = frames.recv() => match open_message(&mut channel, frame)? {
                Message::Accept => accepted = true,
                Message::Cancel => return Err(Failure::rejected()),
                _ => return Err(Failure::protocol("it sent a message out of turn")),
            },
        }
    }

    context.update(|inner| {
        inner.phase = Phase::Transferring;
        inner.code = None;
        inner.payload_sent = true;
    });
    let message = Message::Payload(*payload.take().expect("confirmed above"));
    let sent = send_message(&mut writer, &mut channel, &message).await;
    drop(message);
    sent?;

    let frame = guarded(control, frames.recv()).await?;
    match open_message(&mut channel, frame)? {
        Message::Result { ok: true, .. } => {
            context.update(|inner| {
                inner.phase = Phase::Done;
                inner.error = None;
            });
            let _ = writer.shutdown().await;
            Ok(())
        }
        Message::Result {
            ok: false, message, ..
        } => Err(Failure::new(
            IMPORT_FAILED,
            message
                .map(|text| sanitize_text(&text, MAX_MESSAGE_CHARS))
                .filter(|text| !text.is_empty())
                .unwrap_or_else(|| "The other computer could not store the device.".to_string()),
        )),
        Message::Cancel => Err(Failure::rejected()),
        _ => Err(Failure::protocol("it sent a message out of turn")),
    }
}

async fn receive_flow(
    context: &Context,
    control: &mut mpsc::UnboundedReceiver<Control>,
    listener: TcpListener,
) -> Result<(), Failure> {
    let port = listener
        .local_addr()
        .map_err(|error| Failure::new(NETWORK, error.to_string()))?
        .port();
    let announcer = context.options.discovery.then(|| {
        AbortOnDrop(tokio::spawn(announce(
            random_peer_id(),
            context.name.clone(),
            port,
        )))
    });

    // One connection at a time. A connection that fails before the code is
    // shown (a port scan, a wrong commitment, another version) is dropped
    // and the receiver keeps waiting: nobody on the network can end the
    // session that way.
    let (mut writer, established, reader) = loop {
        let (stream, address) = match guarded(control, listener.accept()).await? {
            Ok(accepted) => accepted,
            Err(error) => {
                log::warn!("transfer: accept failed: {}", error.kind());
                guarded(control, tokio::time::sleep(Duration::from_millis(200))).await?;
                continue;
            }
        };
        if !(context.options.accept)(address.ip()) {
            log::warn!("transfer: refused a connection from outside the local network");
            continue;
        }
        let _ = stream.set_nodelay(true);
        let (mut reader, mut writer) = stream.into_split();
        match guarded(
            control,
            tokio::time::timeout(
                HANDSHAKE_TIMEOUT,
                receiver_handshake(&mut reader, &mut writer, &context.name),
            ),
        )
        .await?
        {
            Ok(Ok(established)) => break (writer, established, reader),
            Ok(Err(failure)) => {
                log::info!(
                    "transfer: a connection failed ({}); still waiting",
                    failure.code
                )
            }
            Err(_) => log::info!("transfer: a connection timed out; still waiting"),
        }
    };
    drop(announcer);
    drop(listener);
    let Established {
        mut channel,
        code,
        peer_name,
    } = established;
    let (mut frames, _reader_task) = spawn_reader(reader);
    context.update(|inner| {
        inner.phase = Phase::Verify;
        inner.code = Some(code);
        inner.peer_name = Some(peer_name);
    });

    let mut confirmed = false;
    let payload = loop {
        tokio::select! {
            command = control.recv() => match command {
                None => {
                    notify_cancel(&mut writer, &mut channel).await;
                    return Err(Failure::cancelled());
                }
                Some(Control::Confirm(_)) if !confirmed => {
                    send_message(&mut writer, &mut channel, &Message::Accept).await?;
                    confirmed = true;
                    context.update(|inner| inner.confirmed = true);
                }
                Some(_) => {}
            },
            frame = frames.recv() => match open_message(&mut channel, frame)? {
                Message::Payload(payload) if confirmed => break payload,
                Message::Payload(_) => {
                    return Err(Failure::protocol("it sent the device before this computer confirmed"))
                }
                Message::Cancel => return Err(Failure::rejected()),
                _ => return Err(Failure::protocol("it sent a message out of turn")),
            },
        }
    };
    context.update(|inner| {
        inner.phase = Phase::Transferring;
        inner.code = None;
    });

    let result = match payload.validate() {
        Err(message) => Err(Failure::new(IMPORT_FAILED, message)),
        Ok(()) => {
            let (reply, answer) = oneshot::channel();
            let mut pending = Some(PendingImport {
                generation: context.generation,
                payload,
                reply,
            });
            context.update(|inner| inner.import = pending.take());
            drop(pending);
            guarded(control, answer).await?.unwrap_or_else(|_| {
                Err(Failure::new(
                    IMPORT_FAILED,
                    "The device was not stored on this computer.",
                ))
            })
        }
    };
    let message = match &result {
        Ok(()) => Message::Result {
            ok: true,
            code: None,
            message: None,
        },
        Err(failure) => Message::Result {
            ok: false,
            code: Some(failure.code.to_string()),
            message: Some(failure.message.clone()),
        },
    };
    let _ = send_message(&mut writer, &mut channel, &message).await;
    let _ = writer.shutdown().await;
    // The host has already set `done` or `failed` for a stored payload; an
    // invalid one fails here.
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{engine::general_purpose::STANDARD, Engine};

    // ------------------------------------------------------------------
    // Pure parts
    // ------------------------------------------------------------------

    #[test]
    fn names_are_sanitised_and_capped() {
        assert_eq!(
            sanitize_text("  Brave   on\tmacOS \n", 40),
            "Brave on macOS"
        );
        assert_eq!(
            sanitize_text("a\u{202E}b\u{200B}c\u{0007}d\u{FEFF}", 40),
            "abcd"
        );
        assert_eq!(sanitize_text(&"x".repeat(100), 40).chars().count(), 40);
        assert_eq!(sanitize_text("ab cd", 3), "ab");
        assert_eq!(sanitize_text("\u{200B} \u{202A}", 40), "");
        assert_eq!(sanitize_text("Ünïcödé 🙂", 40), "Ünïcödé 🙂");

        let name = announced_name("  Brave on macOS ");
        let (label, suffix) = name.split_once(" \u{b7} ").unwrap();
        assert_eq!(label, "Brave on macOS");
        assert_eq!(suffix.len(), 4);
        assert!(suffix
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_lowercase()));
        assert!(announced_name("\u{0000}").starts_with("Browser \u{b7} "));
        assert!(announced_name(&"y".repeat(500)).chars().count() <= MAX_LABEL_CHARS + 7);
        assert_eq!(received_name("\u{202E}"), "Unnamed computer");
    }

    #[test]
    fn only_local_addresses_are_accepted() {
        for local in [
            "127.0.0.1",
            "10.1.2.3",
            "172.16.0.9",
            "172.31.255.1",
            "192.168.1.20",
            "169.254.3.4",
            "::1",
            "fd12:3456::1",
            "fe80::1",
            "::ffff:192.168.0.2",
        ] {
            assert!(is_local_peer(local.parse().unwrap()), "{local}");
        }
        for remote in [
            "192.0.2.10",
            "198.51.100.7",
            "203.0.113.1",
            "100.64.0.1",
            "172.32.0.1",
            "0.0.0.0",
            "255.255.255.255",
            "239.255.77.77",
            "2001:db8::1",
            "::ffff:198.51.100.7",
            "::",
            "ff02::1",
        ] {
            assert!(!is_local_peer(remote.parse().unwrap()), "{remote}");
        }
    }

    #[test]
    fn peer_ids_are_random_hex() {
        let id = random_peer_id();
        assert!(is_valid_peer_id(&id), "{id}");
        assert_ne!(id, random_peer_id());
        for bad in [
            "",
            "abc",
            "ABCDEF0123456789",
            "../../../etc/pass",
            &"a".repeat(33),
        ] {
            assert!(!is_valid_peer_id(bad), "{bad}");
        }
    }

    #[test]
    fn announcements_round_trip_and_odd_ones_are_ignored() {
        let packet = encode_announcement("0123456789abcdef", "Brave on Linux \u{b7} 1A2B", 40123);
        assert_eq!(
            parse_announcement(&packet),
            Some((
                "0123456789abcdef".to_string(),
                "Brave on Linux \u{b7} 1A2B".to_string(),
                40123
            ))
        );
        // A hostile name is cleaned up.
        let packet = encode_announcement(
            "0123456789abcdef",
            &format!("a\u{202E}{}", "b".repeat(300)),
            1,
        );
        let (_, name, _) = parse_announcement(&packet).unwrap();
        assert_eq!(name.chars().count(), MAX_NAME_CHARS);
        assert!(!name.contains('\u{202E}'));

        let other_version = br#"{"app":"mullvad-browser-vpn-transfer","v":2,"id":"0123456789abcdef","name":"x","port":1}"#;
        let other_app =
            br#"{"app":"something-else","v":1,"id":"0123456789abcdef","name":"x","port":1}"#;
        let bad_id =
            br#"{"app":"mullvad-browser-vpn-transfer","v":1,"id":"zz","name":"x","port":1}"#;
        let no_port = br#"{"app":"mullvad-browser-vpn-transfer","v":1,"id":"0123456789abcdef","name":"x","port":0}"#;
        for datagram in [
            &other_version[..],
            other_app,
            bad_id,
            no_port,
            b"garbage",
            &[b' '; 600],
        ] {
            assert_eq!(parse_announcement(datagram), None);
        }
    }

    #[test]
    fn codes_are_six_digits_and_bound_to_the_transcript() {
        let shared = [7u8; 32];
        let transcript = [9u8; 32];
        let (_, code) = derive_session(&shared, &transcript, Side::Sender);
        let (_, same) = derive_session(&shared, &transcript, Side::Receiver);
        assert_eq!(code, same, "both sides derive the same code");
        assert_eq!(code.len(), 7);
        assert_eq!(&code[3..4], " ");
        assert!(code
            .chars()
            .filter(|c| *c != ' ')
            .all(|c| c.is_ascii_digit()));

        let (_, other) = derive_session(&shared, &[8u8; 32], Side::Sender);
        let (_, other_secret) = derive_session(&[6u8; 32], &transcript, Side::Sender);
        // Different inputs give different codes (with overwhelming
        // probability; fixed inputs keep this deterministic).
        assert_ne!(code, other);
        assert_ne!(code, other_secret);

        // Every field of the transcript changes its hash.
        let full = |index: usize| {
            let mut fields = [[1u8; 32]; 5];
            if index < 5 {
                fields[index] = [2u8; 32];
            }
            let names: (&[u8], &[u8]) = match index {
                5 => (b"ab", b"c"),
                6 => (b"a", b"bc"),
                _ => (b"a", b"c"),
            };
            Transcript {
                commit: &fields[0],
                sender_public: &fields[1],
                sender_nonce: &fields[2],
                receiver_public: &fields[3],
                receiver_nonce: &fields[4],
                sender_name: names.0,
                receiver_name: names.1,
            }
            .hash()
        };
        let reference = full(99);
        let mut seen = vec![reference];
        for index in 0..7 {
            let hash = full(index);
            assert!(!seen.contains(&hash), "field {index}");
            seen.push(hash);
        }
    }

    #[test]
    fn code_reduction_is_uniform() {
        assert_eq!(CODE_LIMIT, 4_294_000_000);
        assert_eq!(CODE_LIMIT % 1_000_000, 0);
        // Spread over many transcripts: every leading digit appears.
        let mut first_digits = [0usize; 10];
        for index in 0..400u32 {
            let mut transcript = [0u8; 32];
            transcript[..4].copy_from_slice(&index.to_be_bytes());
            let (_, code) = derive_session(&[3u8; 32], &transcript, Side::Sender);
            first_digits[(code.as_bytes()[0] - b'0') as usize] += 1;
        }
        assert!(
            first_digits.iter().all(|count| *count > 10),
            "{first_digits:?}"
        );
    }

    #[test]
    fn channels_seal_and_open_in_order_and_reject_tampering() {
        let (mut sender, _) = derive_session(&[5u8; 32], &[4u8; 32], Side::Sender);
        let (mut receiver, _) = derive_session(&[5u8; 32], &[4u8; 32], Side::Receiver);

        let first = seal_message(&mut sender, &Message::Accept).unwrap();
        let second = seal_message(&mut sender, &Message::Cancel).unwrap();
        assert!(
            !first.windows(6).any(|window| window == b"accept"),
            "encrypted"
        );
        assert!(matches!(
            serde_json::from_slice::<Message>(&receiver.open(first.clone()).unwrap()).unwrap(),
            Message::Accept
        ));
        // Replaying the first frame fails: the counter has moved on.
        assert_eq!(receiver.open(first.clone()).unwrap_err().code, PROTOCOL);

        // A fresh pair: a flipped bit fails, and so does the wrong
        // direction.
        let (mut sender, _) = derive_session(&[5u8; 32], &[4u8; 32], Side::Sender);
        let (mut receiver, _) = derive_session(&[5u8; 32], &[4u8; 32], Side::Receiver);
        let mut tampered = seal_message(&mut sender, &Message::Accept).unwrap();
        tampered[0] ^= 1;
        assert_eq!(receiver.open(tampered).unwrap_err().code, PROTOCOL);
        let (mut sender, _) = derive_session(&[5u8; 32], &[4u8; 32], Side::Sender);
        let mut other_sender = derive_session(&[5u8; 32], &[4u8; 32], Side::Sender).0;
        let own = seal_message(&mut other_sender, &Message::Accept).unwrap();
        assert_eq!(sender.open(own).unwrap_err().code, PROTOCOL);
        // Another transcript (associated data and keys) fails too.
        let (mut stranger, _) = derive_session(&[5u8; 32], &[3u8; 32], Side::Receiver);
        assert_eq!(stranger.open(second).unwrap_err().code, PROTOCOL);
    }

    #[tokio::test]
    async fn frames_round_trip_and_bad_lengths_are_refused() {
        let (mut a, mut b) = tokio::io::duplex(16 * 1024);
        write_frame(&mut a, 7, b"hello").await.unwrap();
        let (kind, body) = read_frame(&mut b, STEP_TIMEOUT).await.unwrap();
        assert_eq!((kind, &body[..]), (7, &b"hello"[..]));

        assert_eq!(
            write_frame(&mut a, 7, &vec![0u8; MAX_FRAME])
                .await
                .unwrap_err()
                .code,
            PROTOCOL
        );
        // A length above the limit is refused before anything is buffered.
        a.write_all(&((MAX_FRAME + 1) as u16).to_be_bytes())
            .await
            .unwrap();
        assert_eq!(
            read_frame(&mut b, STEP_TIMEOUT).await.unwrap_err().code,
            PROTOCOL
        );
        let (mut a, mut b) = tokio::io::duplex(1024);
        a.write_all(&[0, 0]).await.unwrap();
        assert_eq!(
            read_frame(&mut b, STEP_TIMEOUT).await.unwrap_err().code,
            PROTOCOL
        );
        // A frame cut short, then closed.
        a.write_all(&[0, 10, 1, 2]).await.unwrap();
        drop(a);
        assert_eq!(
            read_frame(&mut b, STEP_TIMEOUT).await.unwrap_err().code,
            PEER_GONE
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_silent_peer_times_out() {
        let (_a, mut b) = tokio::io::duplex(1024);
        let failure = read_frame(&mut b, Duration::from_secs(3))
            .await
            .unwrap_err();
        assert_eq!(failure.code, PEER_GONE);
    }

    fn sample_payload() -> TransferPayload {
        let private = STANDARD.encode([42u8; 32]);
        TransferPayload {
            account_number: "1234567890123456".to_string(),
            device_id: Some("0f1e2d3c-device".to_string()),
            device_name: Some("Witty Otter".to_string()),
            public_key: app_device::public_key_for(&private).ok(),
            private_key: private,
            ipv4_address: "10.64.12.34/32".to_string(),
            ipv6_address: Some("fc00:bbbb:bbbb:bb01::1:abcd/128".to_string()),
            created: Some("2026-01-01T00:00:00+00:00".to_string()),
            desktop_app: false,
        }
    }

    #[test]
    fn payloads_round_trip_and_are_validated() {
        let payload = sample_payload();
        payload.validate().unwrap();
        let json = serde_json::to_vec(&Message::Payload(sample_payload())).unwrap();
        let Message::Payload(decoded) = serde_json::from_slice(&json).unwrap() else {
            panic!("not a payload");
        };
        assert_eq!(decoded.account_number, payload.account_number);
        assert_eq!(decoded.private_key, payload.private_key);
        let device = decoded.to_device();
        assert_eq!(device.public_key, payload.public_key);
        assert_eq!(device.ipv4_address.as_deref(), Some("10.64.12.34/32"));
        assert!(
            !device.shared && !device.imported,
            "the host sets the marks"
        );

        let debug = format!("{payload:?}");
        assert!(!debug.contains("1234567890123456"), "{debug}");
        assert!(!debug.contains(&payload.private_key), "{debug}");

        let broken: Vec<fn(&mut TransferPayload)> = vec![
            |p| p.account_number = "12-34".into(),
            |p| p.account_number = "1234 5678 9012".into(),
            |p| p.private_key = "c2hvcnQ=".into(),
            |p| p.public_key = Some(STANDARD.encode([1u8; 32])),
            |p| p.device_id = Some("../../x".into()),
            |p| p.ipv4_address = "fc00::1/128".into(),
            |p| p.ipv4_address = "not an address".into(),
            |p| p.ipv6_address = Some("10.0.0.1/32".into()),
            |p| p.created = Some("x".repeat(100)),
        ];
        for (index, breaker) in broken.iter().enumerate() {
            let mut payload = sample_payload();
            breaker(&mut payload);
            assert!(payload.validate().is_err(), "case {index}");
        }
    }

    #[test]
    fn payload_comes_only_from_a_complete_extension_device() {
        let mut state = State {
            account_number: Some("1234567890123456".to_string()),
            device: Some(sample_payload().to_device()),
            ..State::default()
        };
        assert!(TransferPayload::from_state(&state).is_some());
        state.device_source = Some("mullvad-app".to_string());
        assert!(TransferPayload::from_state(&state).is_none());
        state.device_source = None;
        state.device.as_mut().unwrap().ipv4_address = None;
        assert!(TransferPayload::from_state(&state).is_none());
        state.device = None;
        assert!(TransferPayload::from_state(&state).is_none());
    }

    #[test]
    fn an_app_device_payload_needs_the_device_id_and_says_where_it_is_from() {
        let mut device = sample_payload().to_device();
        device.source = Some("mullvad-app".to_string());
        // A stored public key that is out of date is not sent; the one
        // derived from the private key is.
        device.public_key = Some(STANDARD.encode([1u8; 32]));
        let payload = TransferPayload::from_app_device("1234567890123456", &device).unwrap();
        assert!(payload.desktop_app);
        assert_eq!(payload.public_key, sample_payload().public_key);
        payload.validate().unwrap();
        assert!(payload.to_device().desktop_app);
        device.id = None;
        assert!(TransferPayload::from_app_device("1234567890123456", &device).is_none());
    }

    /// The `desktop_app` field came after the first release: a payload
    /// without it is written byte for byte as before, and a reader skips
    /// fields it does not know (as a receiver built before the field does
    /// with `desktop_app`).
    #[test]
    fn the_desktop_app_field_is_compatible_both_ways() {
        let plain = serde_json::to_string(&Message::Payload(sample_payload())).unwrap();
        assert!(!plain.contains("desktop_app"), "{plain}");
        let mut app = sample_payload();
        app.desktop_app = true;
        let tagged = serde_json::to_string(&Message::Payload(app)).unwrap();
        assert!(tagged.contains("\"desktop_app\":true"), "{tagged}");
        // An older sender's payload: the field defaults to false.
        let Message::Payload(old) = serde_json::from_str(&plain).unwrap() else {
            panic!("not a payload");
        };
        assert!(!old.desktop_app);
        // A field this build does not know is skipped, not refused.
        let newer = tagged.replace(
            "\"desktop_app\":true",
            "\"desktop_app\":true,\"later_field\":1",
        );
        let Message::Payload(read) = serde_json::from_str(&newer).unwrap() else {
            panic!("not a payload");
        };
        assert!(read.desktop_app);
    }

    #[tokio::test]
    async fn handshake_over_a_pipe_gives_both_sides_the_same_code() {
        let (sender_end, receiver_end) = tokio::io::duplex(16 * 1024);
        let (mut sender_read, mut sender_write) = tokio::io::split(sender_end);
        let (mut receiver_read, mut receiver_write) = tokio::io::split(receiver_end);
        let (sender, receiver) = tokio::join!(
            sender_handshake(&mut sender_read, &mut sender_write, "Sender \u{b7} 0001"),
            receiver_handshake(
                &mut receiver_read,
                &mut receiver_write,
                "Receiver \u{b7} 0002"
            ),
        );
        let (mut sender, mut receiver) = (sender.unwrap(), receiver.unwrap());
        assert_eq!(sender.code, receiver.code);
        assert_eq!(sender.peer_name, "Receiver \u{b7} 0002");
        assert_eq!(receiver.peer_name, "Sender \u{b7} 0001");
        let sealed = seal_message(&mut sender.channel, &Message::Accept).unwrap();
        assert!(receiver.channel.open(sealed).is_ok());
        let sealed = seal_message(&mut receiver.channel, &Message::Cancel).unwrap();
        assert!(sender.channel.open(sealed).is_ok());
    }

    /// A sender that commits to one key and reveals another.
    async fn lying_sender<R, W>(reader: &mut R, writer: &mut W) -> Result<(), Failure>
    where
        R: AsyncRead + Unpin,
        W: AsyncWrite + Unpin,
    {
        let (_, committed, nonce) = ephemeral();
        let mut hello = vec![PROTOCOL_VERSION];
        hello.extend_from_slice(&commitment(committed.as_bytes(), &nonce));
        hello.extend_from_slice(b"Liar");
        write_frame(writer, FRAME_HELLO, &hello).await?;
        let (kind, _) = read_frame(reader, STEP_TIMEOUT).await?;
        assert_eq!(kind, FRAME_KEY);
        let (_, other, _) = ephemeral();
        let mut reveal = other.as_bytes().to_vec();
        reveal.extend_from_slice(&nonce);
        write_frame(writer, FRAME_REVEAL, &reveal).await
    }

    #[tokio::test]
    async fn receiver_refuses_a_key_that_does_not_match_the_commitment() {
        let (sender_end, receiver_end) = tokio::io::duplex(16 * 1024);
        let (mut sender_read, mut sender_write) = tokio::io::split(sender_end);
        let (mut receiver_read, mut receiver_write) = tokio::io::split(receiver_end);
        let (lie, received) = tokio::join!(
            lying_sender(&mut sender_read, &mut sender_write),
            receiver_handshake(&mut receiver_read, &mut receiver_write, "Receiver"),
        );
        lie.unwrap();
        let failure = received.err().expect("the commitment check fails");
        assert_eq!(failure.code, PROTOCOL);
        assert!(failure.message.contains("committed"), "{}", failure.message);
    }

    #[tokio::test]
    async fn low_order_keys_are_refused() {
        // The all-zero point gives an all-zero shared secret.
        let (sender_end, receiver_end) = tokio::io::duplex(16 * 1024);
        let (mut sender_read, mut sender_write) = tokio::io::split(sender_end);
        let (mut receiver_read, mut receiver_write) = tokio::io::split(receiver_end);
        let attacker = async {
            let nonce = [1u8; 32];
            let zero = [0u8; 32];
            let mut hello = vec![PROTOCOL_VERSION];
            hello.extend_from_slice(&commitment(&zero, &nonce));
            write_frame(&mut sender_write, FRAME_HELLO, &hello).await?;
            read_frame(&mut sender_read, STEP_TIMEOUT).await?;
            let mut reveal = zero.to_vec();
            reveal.extend_from_slice(&nonce);
            write_frame(&mut sender_write, FRAME_REVEAL, &reveal).await
        };
        let (sent, received) = tokio::join!(
            attacker,
            receiver_handshake(&mut receiver_read, &mut receiver_write, "Receiver"),
        );
        sent.unwrap();
        assert_eq!(received.err().unwrap().code, PROTOCOL);
    }

    // ------------------------------------------------------------------
    // End to end over 127.0.0.1, discovery injected
    // ------------------------------------------------------------------

    fn options(timeout: Duration) -> Options {
        Options {
            discovery: false,
            listen: Ipv4Addr::LOCALHOST,
            timeout,
            accept: is_local_peer,
        }
    }

    const PEER_ID: &str = "00112233aabbccdd";

    /// A receiver in `waiting` and a sender that lists it.
    async fn pair(sender_timeout: Duration, receiver_timeout: Duration) -> (Transfer, Transfer) {
        let mut receiver = Transfer::with_options(options(receiver_timeout));
        let status = receiver.start_receive("Receiving browser").await.unwrap();
        assert_eq!(status["role"], "receive");
        assert_eq!(status["phase"], "waiting");
        assert!(status["name"]
            .as_str()
            .unwrap()
            .starts_with("Receiving browser \u{b7} "));
        let port = receiver.listen_port().unwrap();

        let mut sender = Transfer::with_options(options(sender_timeout));
        let status = sender.start_send("Sending browser");
        assert_eq!(status["phase"], "discovering");
        assert_eq!(status["peers"], json!([]));
        sender.inject_peer(
            PEER_ID,
            "Receiving browser \u{b7} ABCD",
            SocketAddr::from((Ipv4Addr::LOCALHOST, port)),
        );
        let status = sender.status();
        assert_eq!(
            status["peers"],
            json!([{ "id": PEER_ID, "name": "Receiving browser \u{b7} ABCD" }])
        );
        (sender, receiver)
    }

    async fn wait_for(transfer: &Transfer, phase: &str) -> Value {
        for _ in 0..400 {
            let status = transfer.status();
            if status["phase"] == phase {
                return status;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("never reached {phase}: {}", transfer.status());
    }

    /// Both in `verify` with the same code.
    async fn verified(sender: &mut Transfer, receiver: &Transfer) -> String {
        verified_with(sender, receiver, PEER_ID).await
    }

    async fn verified_with(sender: &mut Transfer, receiver: &Transfer, peer_id: &str) -> String {
        sender.pick(peer_id).unwrap();
        let sent = wait_for(sender, "verify").await;
        let received = wait_for(receiver, "verify").await;
        assert_eq!(sent["code"], received["code"]);
        assert_eq!(sent["peer"]["name"], received["name"]);
        assert_eq!(received["peer"]["name"], sent["name"]);
        assert_eq!(sent["confirmed"], false);
        assert!(sent["expires_in_ms"].as_u64().unwrap() > 0);
        sent["code"].as_str().unwrap().to_string()
    }

    /// Play the host on the receiving side: store nothing, answer `result`.
    async fn answer_import(receiver: &Transfer, result: Result<Value, Failure>) -> TransferPayload {
        for _ in 0..400 {
            if let Some(pending) = receiver.take_import() {
                let payload = TransferPayload {
                    account_number: pending.payload.account_number.clone(),
                    device_id: pending.payload.device_id.clone(),
                    private_key: pending.payload.private_key.clone(),
                    ipv4_address: pending.payload.ipv4_address.clone(),
                    device_name: None,
                    public_key: None,
                    ipv6_address: None,
                    created: None,
                    desktop_app: pending.payload.desktop_app,
                };
                receiver.complete_import(pending, result);
                return payload;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("no import arrived: {}", receiver.status());
    }

    #[tokio::test]
    async fn happy_path_sender_confirms_first() {
        let (mut sender, mut receiver) = pair(SESSION_TIMEOUT, SESSION_TIMEOUT).await;
        let code = verified(&mut sender, &receiver).await;
        assert_eq!(code.len(), 7);

        let status = sender.confirm(Some(sample_payload())).unwrap();
        assert_eq!(status["confirmed"], true);
        // Nothing leaves before the receiver accepts.
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(!sender.payload_sent());
        assert!(receiver.take_import().is_none());
        assert_eq!(sender.status()["phase"], "verify");

        receiver.confirm(None).unwrap();
        let account = json!({ "logged_in": true, "masked_account": "**** 3456" });
        let received = answer_import(&receiver, Ok(account.clone())).await;
        assert_eq!(received.account_number, "1234567890123456");
        assert_eq!(received.private_key, sample_payload().private_key);
        assert_eq!(received.device_id.as_deref(), Some("0f1e2d3c-device"));

        let done = wait_for(&receiver, "done").await;
        assert_eq!(done["account"], account);
        assert_eq!(done["code"], Value::Null);
        assert_eq!(done["expires_in_ms"], Value::Null);
        let done = wait_for(&sender, "done").await;
        assert_eq!(done["account"], Value::Null, "only the receiver reports it");
        assert_eq!(done["error"], Value::Null);
        assert!(sender.payload_sent());

        // Readable until cancelled; cancel goes back to idle.
        assert_eq!(sender.status()["phase"], "done");
        let idle = sender.cancel();
        assert_eq!(idle["role"], "idle");
        assert_eq!(idle["phase"], "idle");
        assert_eq!(idle["name"], Value::Null);
        receiver.cancel();
    }

    #[tokio::test]
    async fn happy_path_receiver_confirms_first() {
        let (mut sender, mut receiver) = pair(SESSION_TIMEOUT, SESSION_TIMEOUT).await;
        verified(&mut sender, &receiver).await;
        receiver.confirm(None).unwrap();
        // Confirming twice is harmless.
        receiver.confirm(None).unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(receiver.take_import().is_none());
        assert_eq!(receiver.status()["confirmed"], true);
        sender.confirm(Some(sample_payload())).unwrap();
        answer_import(&receiver, Ok(json!({}))).await;
        wait_for(&sender, "done").await;
        wait_for(&receiver, "done").await;
    }

    #[tokio::test]
    async fn a_failed_import_fails_both_sides() {
        let (mut sender, mut receiver) = pair(SESSION_TIMEOUT, SESSION_TIMEOUT).await;
        verified(&mut sender, &receiver).await;
        receiver.confirm(None).unwrap();
        sender.confirm(Some(sample_payload())).unwrap();
        answer_import(
            &receiver,
            Err(Failure::new(
                IMPORT_FAILED,
                "This computer is already logged in.",
            )),
        )
        .await;
        let failed = wait_for(&receiver, "failed").await;
        assert_eq!(failed["error"]["code"], IMPORT_FAILED);
        let failed = wait_for(&sender, "failed").await;
        assert_eq!(failed["error"]["code"], IMPORT_FAILED);
        assert_eq!(
            failed["error"]["message"],
            "This computer is already logged in."
        );
        assert!(sender.payload_sent(), "it did leave this computer");
    }

    #[tokio::test]
    async fn receiver_rejects_during_verify() {
        let (mut sender, mut receiver) = pair(SESSION_TIMEOUT, SESSION_TIMEOUT).await;
        verified(&mut sender, &receiver).await;
        sender.confirm(Some(sample_payload())).unwrap();
        let idle = receiver.cancel();
        assert_eq!(idle["phase"], "idle");
        let failed = wait_for(&sender, "failed").await;
        assert_eq!(failed["error"]["code"], REJECTED);
        assert!(!sender.payload_sent());
        // The receiver can start again at once.
        receiver.start_receive("Again").await.unwrap();
        assert_eq!(receiver.status()["phase"], "waiting");
    }

    #[tokio::test]
    async fn sender_rejects_during_verify() {
        let (mut sender, mut receiver) = pair(SESSION_TIMEOUT, SESSION_TIMEOUT).await;
        verified(&mut sender, &receiver).await;
        receiver.confirm(None).unwrap();
        sender.mark_shared(true);
        sender.cancel();
        assert!(
            sender.take_share_revert(),
            "nothing was sent: undo the mark"
        );
        assert!(!sender.take_share_revert(), "only once");
        let failed = wait_for(&receiver, "failed").await;
        assert_eq!(failed["error"]["code"], REJECTED);
        assert!(receiver.take_import().is_none());
    }

    #[tokio::test]
    async fn the_session_times_out() {
        // The receiver's session ends first; the sender sees it go.
        let (mut sender, receiver) =
            pair(Duration::from_secs(30), Duration::from_millis(1500)).await;
        verified(&mut sender, &receiver).await;
        let failed = wait_for(&receiver, "failed").await;
        assert_eq!(failed["error"]["code"], TIMEOUT);
        assert_eq!(failed["code"], Value::Null);
        let failed = wait_for(&sender, "failed").await;
        assert_eq!(failed["error"]["code"], PEER_GONE);

        // A sender that never picks anyone times out too.
        let mut lonely = Transfer::with_options(options(Duration::from_millis(300)));
        lonely.start_send("Lonely");
        let failed = wait_for(&lonely, "failed").await;
        assert_eq!(failed["error"]["code"], TIMEOUT);
        assert_eq!(failed["peers"], json!([]));
    }

    #[tokio::test]
    async fn receiver_refuses_connections_from_outside_the_local_network() {
        fn nobody_is_local(_: IpAddr) -> bool {
            false
        }
        let mut receiver = Transfer::with_options(Options {
            accept: nobody_is_local,
            ..options(SESSION_TIMEOUT)
        });
        receiver.start_receive("Picky").await.unwrap();
        let port = receiver.listen_port().unwrap();
        let mut sender = Transfer::with_options(options(SESSION_TIMEOUT));
        sender.start_send("Outsider");
        sender.inject_peer(
            PEER_ID,
            "Picky",
            SocketAddr::from((Ipv4Addr::LOCALHOST, port)),
        );
        sender.pick(PEER_ID).unwrap();
        let failed = wait_for(&sender, "failed").await;
        assert_eq!(failed["error"]["code"], PEER_GONE);
        assert_eq!(receiver.status()["phase"], "waiting");
        assert_eq!(receiver.status()["peer"], Value::Null);
    }

    #[tokio::test]
    async fn a_wrong_commitment_leaves_the_receiver_waiting_for_a_real_sender() {
        let mut receiver = Transfer::with_options(options(SESSION_TIMEOUT));
        receiver.start_receive("Target").await.unwrap();
        let port = receiver.listen_port().unwrap();

        let stream = TcpStream::connect((Ipv4Addr::LOCALHOST, port))
            .await
            .unwrap();
        let (mut reader, mut writer) = stream.into_split();
        lying_sender(&mut reader, &mut writer).await.unwrap();
        // The receiver drops the liar without a code.
        let closed = read_frame(&mut reader, STEP_TIMEOUT).await.unwrap_err();
        assert_eq!(closed.code, PEER_GONE);
        assert_eq!(receiver.status()["phase"], "waiting");
        assert_eq!(receiver.status()["code"], Value::Null);

        // An honest sender still gets through.
        let mut sender = Transfer::with_options(options(SESSION_TIMEOUT));
        sender.start_send("Honest");
        sender.inject_peer(
            PEER_ID,
            "Target",
            SocketAddr::from((Ipv4Addr::LOCALHOST, port)),
        );
        verified(&mut sender, &receiver).await;
    }

    /// Forwards one connection to `target`, flipping a bit in the first
    /// sealed frame that travels from the receiver to the sender.
    async fn tampering_proxy(target: u16) -> u16 {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (client, _) = listener.accept().await.unwrap();
            let server = TcpStream::connect((Ipv4Addr::LOCALHOST, target))
                .await
                .unwrap();
            let (mut client_read, mut client_write) = client.into_split();
            let (mut server_read, mut server_write) = server.into_split();
            let upstream = tokio::spawn(async move {
                let _ = tokio::io::copy(&mut client_read, &mut server_write).await;
            });
            let mut tampered = false;
            while let Ok((kind, mut body)) = read_frame(&mut server_read, STEP_TIMEOUT * 6).await {
                if kind == FRAME_SEALED && !tampered {
                    body[3] ^= 0x40;
                    tampered = true;
                }
                if write_frame(&mut client_write, kind, &body).await.is_err() {
                    break;
                }
            }
            upstream.abort();
        });
        port
    }

    #[tokio::test]
    async fn a_tampered_frame_fails_the_transfer() {
        let mut receiver = Transfer::with_options(options(SESSION_TIMEOUT));
        receiver.start_receive("Receiver").await.unwrap();
        let proxy = tampering_proxy(receiver.listen_port().unwrap()).await;
        let mut sender = Transfer::with_options(options(SESSION_TIMEOUT));
        sender.start_send("Sender");
        sender.inject_peer(
            PEER_ID,
            "Receiver",
            SocketAddr::from((Ipv4Addr::LOCALHOST, proxy)),
        );
        verified(&mut sender, &receiver).await;
        sender.confirm(Some(sample_payload())).unwrap();
        // The receiver's `accept` is altered on the way.
        receiver.confirm(None).unwrap();
        let failed = wait_for(&sender, "failed").await;
        assert_eq!(failed["error"]["code"], PROTOCOL);
        assert!(!sender.payload_sent(), "no payload after a bad frame");
        let failed = wait_for(&receiver, "failed").await;
        assert_eq!(failed["error"]["code"], PEER_GONE);
        assert!(receiver.take_import().is_none());
    }

    #[tokio::test]
    async fn commands_out_of_turn_are_refused() {
        let mut transfer = Transfer::with_options(options(SESSION_TIMEOUT));
        assert_eq!(transfer.status()["phase"], "idle");
        assert_eq!(transfer.pick(PEER_ID).unwrap_err().code, INVALID_STATE);
        assert_eq!(transfer.confirm(None).unwrap_err().code, INVALID_STATE);
        transfer.start_send("Sender");
        assert_eq!(
            transfer.pick("ffffffffffffffff").unwrap_err().code,
            PEER_GONE
        );
        assert_eq!(transfer.confirm(None).unwrap_err().code, INVALID_STATE);
        transfer.start_receive("Receiver").await.unwrap();
        assert_eq!(transfer.status()["role"], "receive");
        assert_eq!(transfer.pick(PEER_ID).unwrap_err().code, INVALID_STATE);
        let status = transfer.status();
        for key in [
            "role",
            "phase",
            "name",
            "peers",
            "peer",
            "code",
            "confirmed",
            "expires_in_ms",
            "error",
            "account",
        ] {
            assert!(status.get(key).is_some(), "{key} missing: {status}");
        }
    }

    /// Manual check of the real discovery sockets on this computer
    /// (multicast loopback and broadcast). Not run by `cargo test`, because
    /// CI runners may not allow multicast and desktop firewalls may ask:
    /// `cargo test --bin mullvad-browser-host discovery_smoke -- --ignored`
    #[tokio::test]
    #[ignore = "sends multicast and broadcast datagrams on the local network"]
    async fn discovery_smoke() {
        // The production settings: all interfaces, local addresses only.
        let mut receiver = Transfer::new();
        receiver.start_receive("Smoke receiver").await.unwrap();
        let name = receiver.status()["name"].clone();
        let mut sender = Transfer::new();
        sender.start_send("Smoke sender");
        for _ in 0..50 {
            let peers = sender.status()["peers"].clone();
            if let Some(peer) = peers
                .as_array()
                .unwrap()
                .iter()
                .find(|peer| peer["name"] == name)
            {
                let id = peer["id"].as_str().unwrap().to_string();
                verified_with(&mut sender, &receiver, &id).await;
                return;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        panic!("the receiver was never heard: {}", sender.status());
    }

    #[tokio::test]
    async fn peers_that_stop_announcing_drop_out() {
        let mut sender = Transfer::with_options(options(SESSION_TIMEOUT));
        sender.start_send("Sender");
        sender.inject_peer(PEER_ID, "Old", SocketAddr::from((Ipv4Addr::LOCALHOST, 9)));
        sender.inner.lock().peers.get_mut(PEER_ID).unwrap().seen =
            Instant::now() - PEER_TTL - Duration::from_millis(1);
        assert_eq!(sender.status()["peers"], json!([]));
        assert_eq!(sender.pick(PEER_ID).unwrap_err().code, PEER_GONE);
        // The list is capped.
        for index in 0..(MAX_PEERS + 10) {
            sender.inject_peer(
                &format!("{index:016x}"),
                "Peer",
                SocketAddr::from((Ipv4Addr::LOCALHOST, 9)),
            );
        }
        assert_eq!(
            sender.status()["peers"].as_array().unwrap().len(),
            MAX_PEERS
        );
    }
}
