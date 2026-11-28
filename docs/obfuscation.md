# Anti-censorship (WireGuard obfuscation)

Design note for maintainers. The popup calls this setting "Anti-censorship";
the protocol and the code call it `obfuscation`.

Status: implemented in the helper and the extension and covered by offline
loopback tests. Relay-hosted Shadowsocks, UDP-over-TCP, QUIC, LWO (including
LWO v2's timers) and the helper's `auto` race have **not** been tested against
real Mullvad relays.

The reference is Mullvad's own client at the revision pinned in
`rust-helper/Cargo.toml`: the `tunnel-obfuscation` crate, the relay selector
(`mullvad-relay-selector/src/relay_selector/endpoint_set.rs`), the relay-list
parser (`mullvad-api/src/relay_list.rs`) and the glue in
`talpid-wireguard/src/obfuscation.rs`. The relay-list field names below were
also checked against the public `GET /app/v1/relays` response.

## Methods

Every method sits behind a loopback UDP relay (`transport::start_relay`): the
WireGuard socket sends to `127.0.0.1:<port>`, and a `DatagramTransport`
carries each datagram to the relay and back. Mullvad's transports
(`tunnel_obfuscation::create_transport`) are used as a library with a no-op
socket bypass, since the helper has no tunnel device and changes no routes;
`obfuscation::MullvadTransport` wraps their `ObfuscatedTransport`.

| Setting | Implementation | Relay-list fields | Endpoint |
|---|---|---|---|
| `shadowsocks` | `tunnel-obfuscation::shadowsocks` (AES-256-GCM, password `mullvad`, both fixed there) | `shadowsocks_extra_addr_in` (per relay), `wireguard.shadowsocks_port_ranges` (list-wide) | a random dedicated address of the family on a random port 1–65535, else the relay's WireGuard address on a random port from the ranges; the relay forwards to `127.0.0.1:51820` / `[::1]:51820` |
| `udp2tcp` | `tunnel-obfuscation::udp2tcp` (`udp2tcp` framing) | none: every WireGuard relay runs it; Mullvad's client hard-codes the ports | relay's WireGuard address, TCP 80, 443 or 5001 (random) |
| `quic` | `tunnel-obfuscation::quic` (`mullvad-masque-proxy` client) | `features.quic.addr_in` (IPv4/IPv6), `.domain` (TLS server name), `.token` (sent as `Authorization: Bearer <token>`) | a random `addr_in` address of the family, UDP 443; forwards to `127.0.0.1:51820` on the relay |
| `lwo` | `tunnel-obfuscation::lwo` | `features.lwo` (v1), `features.lwo_v2` (v2, preferred) | relay's WireGuard address, a port from `wireguard.port_ranges` |

Wire formats come from Mullvad's code: UDP-over-TCP puts a 2-byte big-endian
length before each datagram; QUIC is RFC 9298 CONNECT-UDP over HTTP/3 with
HTTP datagrams (fragmented by the proxy when a datagram does not fit); LWO v1
XORs the WireGuard header with the relay's public key (outgoing) or the
client's (incoming) and marks byte 1; LWO v2 XORs a length-mixed key stream
with the relay's key and pads handshakes with up to 256 random bytes.

Notes:

- The QUIC client accepts any server certificate (Mullvad's choice; the
  WireGuard handshake inside authenticates the relay) and never resolves
  `domain`, which is only the TLS server name.
- The QUIC `token` is never logged or returned to the extension
  (`Obfuscator`'s `Debug` prints method and endpoint only).
- LWO v1 depends on the WireGuard client key. With the quantum-resistant
  tunnel the final connection uses an ephemeral key, so the LWO transport is
  rebuilt with that key after the PSK negotiation, as in Mullvad's client.
- Shadowsocks is the relay-hosted service, as in Mullvad's client, whose
  relay selector (`ShadowsocksEndpoints`) no longer uses bridges for
  WireGuard. The helper has no bridge code. Since `shadowsocks_port_ranges`
  is list-wide, every relay with an address of the family offers the
  service.

## LWO v2 timers

Mullvad's client gives an LWO v2 peer custom WireGuard timers
(`tunnel-obfuscation/src/lwo/v2.rs`, `pub mod timers`, turned into gotatun's
`TimerParams` by `lwo_timer_params()` in
`tunnel-obfuscation/src/gotatun_transport/lwo.rs`). gotatun samples each
deadline uniformly from its range whenever the timer is armed
(`Tunn::sample_timer` in gotatun's `noise/timers.rs`):

| Timer | Standard (gotatun defaults) | LWO v2 | Sampled when |
|---|---|---|---|
| passive keepalive | 10 s | 8–12 s | first data packet received without a reply |
| new handshake after unanswered data | 15–15.333 s | 13–17 s | first data packet sent without a reply |
| handshake retransmit (`REKEY_TIMEOUT` + jitter) | 5–5.333 s | 4.75–5.25 s | every handshake initiation |
| rekey after time (initiator) | 120 s | 100–120 s | every session established |

Unchanged: `REJECT_AFTER_TIME` (180 s), `REKEY_ATTEMPT_TIME` (90 s), the
message counters and the persistent keepalive (25 s). Mullvad applies these
timers only when the tunnel's obfuscator is a single LWO v2 obfuscator
(`lwo_version()` in `talpid-wireguard/src/gotatun/obfuscation/mod.rs`): to the
single-hop or multihop entry peer (`configure_entry_device` in
`talpid-wireguard/src/gotatun/mod.rs`) and to the ingress peer of the
quantum-resistant negotiation (`ingress_timer_params` in
`talpid-wireguard/src/ephemeral.rs` and
`talpid-tunnel-config-client/src/negotiation.rs`). Not to the multihop exit,
not to LWO v1, and not when LWO v2 merely wins a race.

The helper does the same. Its WireGuard layer (`src/wg.rs`, `WgTunnel`)
drives gotatun's `noise::Tunn` directly, in the version Mullvad's client uses,
and calls `Tunn::dangerously_set_timer_params` with values built from
`tunnel_obfuscation::lwo::v2::timers` (`wg::lwo_v2_timer_params`), so they
cannot drift. `OuterPlan::timer_params` applies them only to an explicit LWO
v2 plan's first hop and its PSK negotiation. Like Mullvad's client and kernel
WireGuard, outgoing data packets are zero-padded to a multiple of 16 bytes
(capped at the MTU).

`wg::check_timer_params` refuses timers that would weaken WireGuard: rekeying
later than 120 s, empty or zero ranges, retransmissions so sparse that fewer
than three fit into `REKEY_ATTEMPT_TIME`, a keepalive not due before the
new-handshake timer, or a new-handshake timeout beyond the session lifetime.

## Relay selection

`select_relay_for` keeps only relays that offer the method with an address of
the requested family *for that method* (QUIC has its own `addr_in`, so a
relay with IPv6-only QUIC is not picked for IPv4). For multihop the
requirement applies to the entry relay.

- No active relay in the location: `NO_RELAYS`.
- Relays, but none offers the method: `OBFUSCATION_UNAVAILABLE`, naming the
  method.
- Relays offer the method, but not over a forced IP version:
  `IP_VERSION_UNAVAILABLE` (`reason: "address"`, `target: "relay"`).

## `auto`

Mullvad's automatic anti-censorship (its `docs/relay-selector.md`): a plain
WireGuard attempt, and if that fails, one attempt on a relay where a
multiplexer races every method the relay offers. It starts one candidate every
500 ms in this order and keeps the first whose answer is a valid WireGuard
handshake response for this client (checked with `mac1`):

1. plain WireGuard (first usable family),
2. LWO, 3. Shadowsocks, 4. QUIC, 5. UDP-over-TCP.

With "Device IP version: Automatic" and both families routable, each method
is tried over IPv4, then IPv6, before the next method (Mullvad's interleave);
with `ipv4`/`ipv6` only that family is used. The race gives up one handshake
timeout after the last candidate started.

The helper runs this for `obfuscation: "auto"` in one `connect` call:

| Step | Relay | Handshake timeout |
|---|---|---|
| Plain WireGuard | any relay in the location | `min(handshake_timeout_secs, 12)` |
| Race | a fresh weighted-random relay in the location | `handshake_timeout_secs` (default 20, multihop 25) |

Only `TUNNEL_FAILED` moves on to the race; location, IP-version and credential
errors end the request. If both steps fail, the error is `TUNNEL_FAILED` with
both reasons. The tunnel MTUs during and after a race fit the largest
candidate, as in Mullvad's client, even if plain WireGuard wins. Mullvad's
"next relay covers the methods the previous one lacked" is left to the
extension's reconnect loop.

Extension side (`extension/shared/obfuscation.js`,
`background/connection.js`): a helper whose `ping` lists `auto` in
`obfuscation_methods` gets one `connect` without `handshake_timeout_secs`.
A helper without that list gets the extension's own fallback: `off` with a
12 s timeout, then `shadowsocks` on `TUNNEL_FAILED`. Modes the helper does not
list are disabled in the popup and never sent. `OBFUSCATION_UNAVAILABLE` and
`UNKNOWN_OBFUSCATION` are settings errors that do not feed the reconnect
loop.

## MTU

Encapsulating transports (Shadowsocks, UDP-over-TCP, QUIC, a race) use the
smaller MTUs; LWO only rewrites header bytes and keeps the plain ones.

| Connection | Tunnel MTU | Worst-case outer packet (IPv6) |
|---|---|---|
| Plain or LWO, single-hop | 1380 | 1380 + 32 + 48 = 1460 |
| Plain or LWO, multihop entry / exit | 1380 / 1300 | 1460 |
| Encapsulated, single-hop | 1300 | 1300 + 32 + 48 + 67 = 1447 |
| Encapsulated, multihop entry / exit | 1340 / 1280 | 1340 + 32 + 48 + 67 = 1487 |

Overheads on top of the WireGuard datagram and the outer IP/UDP header:
Shadowsocks 55 (IPv4 target) or 67 (IPv6 target); UDP-over-TCP 54 (a TCP
header of up to 60 bytes replaces the 8-byte UDP header, plus the 2-byte
length; matches Mullvad's `packet_overhead()`); QUIC 47 (short header and tag
41, quarter stream ID 1, fragment header 5; Mullvad's estimate). The QUIC
client is given a 1500-byte path MTU and fragments anything larger itself.
UDP-over-TCP has no datagram size limit but a single stream, so a lost
segment delays every datagram behind it; throughput suffers on lossy links.
These sums are checked at compile time in `obfuscation.rs`, and every tunnel
MTU stays at least 1280 so IPv6 inside the tunnel keeps working.

## Teardown and failing closed

Each loopback relay, Mullvad transport and the race's discovery task is
owned by a `RelayTask` (abort on drop) inside the connection's outer path.
Mullvad's transports own their sockets and tasks with abort-on-drop handles,
so dropping the outer path (disconnect, any error, a replaced connection)
stops all of them. If a transport dies, its relay stops and WireGuard has
nowhere to send: there is no fallback outside the chosen path (loopback test
`stopping_the_obfuscation_cuts_the_tunnel_off`). The only plain WireGuard that
`auto` sends is its first step and the race's first candidate, as in
Mullvad's client.

## Protocol fields

- `connect` accepts `obfuscation`: `auto`, `off`, `shadowsocks`, `udp2tcp`,
  `quic`, `lwo` (case-insensitive). Anything else, including an empty string,
  is `UNKNOWN_OBFUSCATION`; a missing field means `off`.
- `connect` and `status` replies: `obfuscation` (the method carrying traffic:
  `null`, `shadowsocks`, `udp2tcp`, `quic` or `lwo`), `obfuscation_setting`,
  `obfuscation_port` (the service port, TCP for `udp2tcp`, or `null`),
  `obfuscation_fallback` (`true` when `auto` had to leave plain WireGuard)
  and `device_ip_version` (the family used; a race may end on the other
  family). `bridge` is always `null`.
- `diagnose`: `obfuscation` (`{method, setting, port, family, fallback}`
  while connected, else `null`) and `obfuscation_methods`.
- `ping`: `obfuscation_methods`.

## What the tests show

`cargo test` carries a full WireGuard session over loopback through each of
Mullvad's transports, with TCP echo over IPv4 and IPv6 inside the tunnel and
via SOCKS5, with and without a preshared key: UDP-over-TCP (`tcp2udp` server
half), QUIC (Mullvad's MASQUE proxy server, throwaway self-signed
certificate), LWO v1 and v2, and relay-hosted Shadowsocks (the `shadowsocks`
crate's server, which also checks the `127.0.0.1:51820` / `[::1]:51820`
target), each over IPv4 and IPv6. The race picks the only answering method
and keeps plain WireGuard when it answers. Unit tests cover the wire formats,
endpoint and port choice from fixture relay lists, the LWO v2 timer values and
their sampling (the handshake retransmission is measured on a seeded RNG),
capability filtering, the race order, the `auto` fallback on paused virtual
time, MTU sums and teardown.

Not covered: anything against real relays (the real QUIC server's behaviour,
whether LWO v2 relays accept this client's timing, relay-hosted Shadowsocks,
today's UDP-over-TCP ports), the LWO v2 keepalive, new-handshake and rekey
timers in real time (only their values are checked), the multihop entry hop
over these transports (same code path as single-hop, but no loopback multihop
relay), the LWO rekey after a real PSK negotiation, and path MTU on real
networks.

## Platforms

The code is platform-neutral. `tunnel-obfuscation` and `mullvad-masque-proxy`
build for Linux and Windows in Mullvad's own client; `talpid-net` is used only
for its no-op socket bypass. CI builds and tests the helper, loopback tests
included, on Linux and Windows. Not verified there: real relays, and Windows
arm64 (built best effort by the release workflow).

## Manual test checklist (needs a Mullvad account)

Use `diagnose` after each connect and `https://am.i.mullvad.net/json`.

1. `udp2tcp`, `quic`, `lwo` each single-hop: connects; `obfuscation` and
   `obfuscation_port` match (TCP 80/443/5001, UDP 443, a WireGuard port); a
   packet capture shows only TCP, QUIC on UDP 443 or LWO-marked UDP to the
   relay.
2. Repeat with the quantum-resistant tunnel (LWO especially: the transport is
   rebuilt for the ephemeral key).
3. Repeat with multihop (entry over the method, exit inside).
4. `device_ip_version: "ipv6"` on a network with IPv6, for each method;
   `ipv4` with a location whose QUIC is IPv6-only fails with
   `IP_VERSION_UNAVAILABLE` (`family: "ipv4"`, `reason: "address"`).
5. A location without QUIC or LWO relays: `OBFUSCATION_UNAVAILABLE`.
6. `auto` with UDP blocked by a local firewall (only TCP 80/443 allowed): the
   plain step fails after about 12 s, the race connects with `udp2tcp` and
   `obfuscation_fallback: true`. With UDP 443 open, QUIC (or LWO) wins.
7. `auto` on an open network: plain WireGuard, `obfuscation: null`,
   `obfuscation_fallback: false`.
8. Disconnect during a race and while connected: no helper sockets remain
   (`lsof -p <helper pid> -i`), and a blocked kill-switch state stays
   blocked.
9. Large downloads over `udp2tcp` and `quic` (MTU and head-of-line effects),
   and an IPv6 test site inside the tunnel for each method.
10. `shadowsocks` single-hop and multihop, with and without the
    quantum-resistant tunnel, `ipv4` and `ipv6`: connects;
    `obfuscation_port` is in `shadowsocks_port_ranges`, or any port on a
    dedicated address; a capture shows UDP only to the relay's (or its
    dedicated Shadowsocks) address.
11. `lwo` on a relay with `features.lwo_v2`: stays up for more than 10
    minutes (several rekeys); a capture of an idle tunnel shows keepalives
    and rekeys at varying intervals (8–12 s, rekey 100–120 s) rather than
    fixed 10 s / 120 s.
