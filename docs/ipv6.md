# IPv6

Design note for maintainers. Status: implemented in the helper and covered by
offline loopback tests; not yet verified against real Mullvad relays (see the
checklist at the end).

"IPv6" means two independent things here:

- **Inside the tunnel:** the browser reaches IPv6 destinations. This is on
  whenever the device has an IPv6 tunnel address, whatever the settings say.
- **Outer transport:** the WireGuard (or anti-censorship) datagrams reach the
  first relay over IPv6. This follows the "Device IP version" setting.

## Design

- `rust-helper/src/netstack.rs`: `NetStack`, `TcpConnection` and `Tunnel`,
  a smoltcp stack with `proto-ipv4` and `proto-ipv6` on top of the helper's
  WireGuard layer (`src/wg.rs`). The interface gets the device's IPv4 `/32`
  and, if present, its IPv6 `/128`, plus a default route per family: the
  userspace equivalent of `AllowedIPs = 0.0.0.0/0, ::/0`.
- `rust-helper/src/transport.rs`: the outer transport. Anything the WireGuard
  socket cannot do itself (IPv6 endpoints, the anti-censorship methods, the
  `auto` race) is a `DatagramTransport` behind a loopback UDP relay. Plain
  IPv6 is `DirectUdp`; see [`obfuscation.md`](obfuscation.md) for the others.

`wireguard-netstack`'s own stack is IPv4-only (only `proto-ipv4`, a single
IPv4 address, `Ipv6NotSupported` for IPv6 targets, a socket bound to
`0.0.0.0:0`), so the helper no longer uses it for tunnels; the crate remains
for its `WireGuardConfig` type and the IPv4-only prototype in `src/main.rs`.

TCP behaviour of the stack: closed sockets are removed from the socket set, a
cancelled connection attempt is aborted instead of retransmitting SYNs, and
reads have no idle timeout (WebSockets stay open); dead paths are detected by
TCP keep-alives every 30 s and a 120 s acknowledgement timeout.

## Fail closed

- Without an IPv6 tunnel address (older devices, app-device imports without
  one, an unparsable value, or a tunnel MTU below 1280) the interface has no
  IPv6 address and no IPv6 route. `TcpConnection::connect` to an IPv6
  address fails at once with `Ipv6Unavailable`, and SOCKS5 answers reply code
  3 (network unreachable). Nothing is queued or sent, and domains are
  resolved with A only.
- The stack's only egress is the WireGuard tunnel's outgoing channel; the
  outer transports only ever carry encrypted WireGuard datagrams.

## DNS

`dns.rs` asks for A and AAAA from the same in-tunnel resolver over TCP, so
content blocking through `100.64.0.x` applies to both. Both are validated the
same way: transaction id, response bit, `NOERROR`, question echo (name, type,
class), answer section only, the owner name or a CNAME chain from it, and the
record type. `NOERROR` without a record means "no address of this family",
not an error; `NXDOMAIN` and `SERVFAIL` are errors. Answers, including "none",
are cached per name and type for their TTL (see "Robustness" in the
[helper README](../rust-helper/README.md#robustness)); transport errors are
not cached.

## Address selection for a SOCKS5 domain CONNECT

`dial.rs` implements a simplified Happy Eyeballs (RFC 8305):

- Tunnel without IPv6: A only, IPv4 only.
- Dual-stack tunnel: A and AAAA in parallel.
  - IPv6 is preferred and starts as soon as an AAAA address is known.
  - If A answers first, AAAA gets 50 ms more; then IPv4 starts alone (a late
    AAAA answer is used only if IPv4 fails).
  - If IPv6 has not connected after 250 ms, IPv4 starts in parallel; the
    first connection wins and the other attempt is aborted.
  - A failed attempt starts the other family at once; a failed or empty
    lookup removes that family.
- IPv4-mapped IPv6 literals are treated as IPv4; address literals sent as
  domain names skip DNS.

Worst case: 250 ms extra per new connection on a broken IPv6 path, 50 ms after
the A answer for a broken AAAA lookup.

SOCKS5 replies: success 0; DNS failure, no address or other connect failure 4;
refused 5; IPv6 without tunnel IPv6 3; unknown address type 8. The bound
address in a reply is all zeros, with address type 1 or 4 matching the family
used, so the tunnel-internal address is not disclosed.

## Outer transport: `device_ip_version`

| Value | Behaviour |
|---|---|
| `auto` (default) | IPv4, unless this computer has no IPv4 route to the relay and does have an IPv6 route (checked with a UDP `connect`, which sends nothing). |
| `ipv4` | IPv4 only. |
| `ipv6` | IPv6 only; relays without an IPv6 address for the method are skipped. Fails at once with `IP_VERSION_UNAVAILABLE` if there is no IPv6 route. |

- Single-hop: applies to the relay. Multihop: applies to the entry relay; the
  exit is always reached over IPv4 inside the entry tunnel.
- Relay-hosted Shadowsocks: applies to the relay's Shadowsocks address (a
  dedicated `shadowsocks_extra_addr_in` address of that family, else the
  relay's own address); the service forwards to the relay's WireGuard port on
  loopback of the same family.
- IPv4 endpoints are sent to straight from the WireGuard socket; IPv6
  endpoints go through a loopback `DirectUdp` relay.

## MTU

Inner IPv6 needs a link MTU of at least 1280; every tunnel MTU meets it.

| Connection | Tunnel MTU | Worst-case outer packet (IPv6 outer) |
|---|---|---|
| Single-hop, or LWO | 1380 | 1380 + 32 + 48 = 1460 |
| Single-hop, encapsulated (Shadowsocks, UDP-over-TCP, QUIC, `auto` race) | 1300 | 1300 + 32 + 48 + 67 = 1447 |
| Multihop entry / exit, or LWO | 1380 / 1300 | 1460 |
| Multihop encapsulated, entry / exit | 1340 / 1280 | 1340 + 32 + 48 + 67 = 1487 |

32 = WireGuard data overhead, 48 = IPv6 + UDP, 67 = Shadowsocks with the
`[::1]:51820` target the relay-hosted service gets when reached over IPv6 (55
with `127.0.0.1:51820`). The exit packet inside the entry tunnel adds
32 + 28. Other methods' overheads are in [`obfuscation.md`](obfuscation.md#mtu).
A tunnel with an MTU below 1280 never gets an IPv6 address (defensive check).

## Protocol fields

- `connect` accepts `device_ip_version`: `auto`, `ipv4`, `ipv6`
  (case-insensitive); anything else is `UNSUPPORTED_IP_VERSION`.
- `IP_VERSION_UNAVAILABLE`: an explicit `ipv4`/`ipv6` that the relays or this
  computer cannot do, with `family`, `reason` (`route` | `address`) and
  `target`; see the [helper README](../rust-helper/README.md#native-messaging-protocol).
- `connect` result: `device_ip_version` (the family actually used),
  `ip_version_setting`, `tunnel_ipv6`. `status` (connected):
  `device_ip_version`, `tunnel_ipv6`.
- `diagnose`: `device_ip_version` (`null` when disconnected), `tunnel_ipv6`,
  `device_has_ipv6` (`null` without a device).
- `relay` and `entry_relay` objects carry `ipv6`.
- `state.json`'s `connection` has `ip_version` and `tunnel_ipv6`.

## What the tests show

`src/loopback_tests.rs` runs two WireGuard peers on `127.0.0.1` / `::1` with
throwaway keys: the real `Tunnel`, SOCKS5 server and resolver on one side, a
peer with an echo and a small DNS service on the other. Covered: TCP over IPv6
and IPv4 inside the tunnel, SOCKS5 domain CONNECT choosing IPv6 via AAAA,
SOCKS5 IPv6 literals, with and without a PSK, over IPv4 and IPv6 outer
transports, and an IPv4-only tunnel failing closed. The selection policy runs
on paused virtual time with fake resolvers and connectors.

Not covered: real Mullvad relays and their IPv6 addresses, multihop with IPv6
(no loopback multihop relay exists in the tests), PSK negotiation over an IPv6
outer transport against the real config service, and path MTU on real IPv6
networks.

## Manual test checklist (needs a Mullvad account)

1. Single-hop, default settings: `https://am.i.mullvad.net/json` and an
   IPv6-only test site both show the relay's exit addresses; `diagnose`
   shows `tunnel_ipv6: true`.
2. A dual-stack site loads over IPv6; an IPv4-only site still loads quickly.
3. Repeat 1–2 with the quantum-resistant tunnel, with multihop, with each
   anti-censorship method, and with multihop + PSK + Shadowsocks.
4. `device_ip_version: "ipv6"` on a network with IPv6 connects and `status`
   shows `device_ip_version: "ipv6"`; on an IPv4-only network it fails at
   once with `IP_VERSION_UNAVAILABLE`. `auto` on an IPv6-only network
   connects over IPv6.
5. With DNS blocking on, a blocked domain fails for both A and AAAA.
6. A device without an IPv6 address (app-device import or old device):
   IPv6-only sites fail at once (no hang), dual-stack sites load over IPv4.
7. Leak checks: a DNS leak test and an IPv6 leak test show only Mullvad.
