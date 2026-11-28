# Multihop and the quantum-resistant key exchange

Design note for maintainers. Status: implemented in the helper and the
extension. Multihop with the post-quantum PSK was checked by hand against
real relays with an earlier helper (see
["What has and has not been verified"](../rust-helper/README.md#what-has-and-has-not-been-verified));
the current WireGuard and TCP/IP layers have not been re-checked live.

## How Mullvad multihop works

Mullvad multihop uses two WireGuard sessions:

- **entry**: the client's outer tunnel to an entry relay;
- **exit**: a second tunnel whose encrypted UDP packets travel inside the
  entry tunnel.

The exit relay answers through the entry relay, and the client decrypts with
the exit session. Both sessions use the device's tunnel addresses and, unless
the quantum-resistant tunnel replaces it with an ephemeral key, its WireGuard
key.

The exit relay is always contacted on port 51820 (`MULTIHOP_EXIT_PORT`, as
`WIREGUARD_EXIT_PORT` in Mullvad's relay selector). The entry relay uses a
random port from the relay list's WireGuard `port_ranges`, or the port of the
chosen anti-censorship method.

## Implementation

```text
Browser SOCKS5
   |
   v
exit tunnel (dual-stack smoltcp TCP stack, src/netstack.rs)
   |  exit-encrypted UDP
   v
127.0.0.1:<port>  (loopback UDP relay)
   |
   v
entry UDP stack (small UDP-only smoltcp stack, src/multihop.rs)
   |  inner IPv4 packet
   v
entry WireGuard session (src/wg.rs)
   |
   v
first relay, directly or through an anti-censorship transport
```

- The exit tunnel is an ordinary dual-stack `Tunnel` whose peer endpoint is
  the loopback relay. It carries the browser's IPv4 and IPv6 traffic (see
  [`ipv6.md`](ipv6.md)); SOCKS5 and Mullvad's DNS (`10.64.0.1:53` over TCP)
  use it exactly as in single-hop.
- The loopback relay forwards the exit datagrams through a UDP-only smoltcp
  stack on the entry WireGuard session (`EntryTunnel` in `src/multihop.rs`);
  no TCP is needed there.
- The exit relay is always reached over IPv4 inside the entry tunnel. The
  "Device IP version" setting and the anti-censorship method only affect how
  the entry relay is reached.
- MTUs: entry 1380, exit 1300; with an encapsulating anti-censorship method,
  entry 1340 and exit 1280 (the IPv6 minimum). The sums are in
  [`obfuscation.md`](obfuscation.md#mtu).
- Entry and exit must be different relays (`MULTIHOP_SAME_RELAY`).

## Quantum-resistant PSK

Each hop negotiates its own ephemeral key and post-quantum PSK with Mullvad's
config service at `10.64.0.1:1337` (`src/psk.rs`, using
`talpid-tunnel-config-client`):

1. Connect a short-lived parent tunnel to the entry relay with the device
   key.
2. Negotiate the entry PSK, shut the parent down, and connect the entry with
   the ephemeral key and PSK.
3. Connect a short-lived parent tunnel to the exit relay through the entry
   tunnel.
4. Negotiate the exit PSK, shut that parent down, and connect the exit with
   its ephemeral key and PSK.

Single-hop does steps 1 and 2 only. PSKs and ephemeral keys are never
stored. With an LWO v2 entry, the entry's parent tunnel uses the same
randomised timers as the tunnel (see
[`obfuscation.md`](obfuscation.md#lwo-v2-timers)).

## Remaining work

- Live tests of the current helper with multihop, and of every
  anti-censorship method on the entry hop.
- IPv6 between entry and exit.
- MTU and path testing on mobile and restrictive networks.
