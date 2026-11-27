# Multihop and obfuscation

Status: **implemented** in the Rust host `0.8.0-rs` / extension `0.15.0`.
Multihop and Shadowsocks are live-tested; QUIC/LWO/`udp2tcp` are not.

## How Mullvad multihop works

Mullvad uses two WireGuard sessions:

- **entry** — the client's outer WireGuard tunnel to an entry relay,
- **exit** — a second WireGuard tunnel whose encrypted UDP packets are sent
  through the entry tunnel.

The exit relay returns traffic through the entry relay, and the client
decrypts it with the exit session. Both sessions share the device's tunnel IP
and (before the ephemeral exchange) its WireGuard key.

The exit relay is always contacted on **port 51820**. The entry relay uses a
random port from the relay list's WireGuard `port_ranges`.

## Implementation without forking `wireguard-netstack`

`wireguard-netstack` 0.3 is single-peer and only exposes a TCP netstack. Rather
than fork it, the host composes two unmodified layers:

```
Chrome SOCKS5
   │
   ▼
exit netstack (wireguard-netstack, TCP)
   │  exit-encrypted UDP
   ▼
127.0.0.1:<multihop-relay>  (local UDP relay)
   │
   ▼
entry UDP netstack (small smoltcp UDP-only stack)
   │  outer IP packet
   ▼
entry WireGuard device (wireguard-netstack's WireGuardTunnel)
   │
   ▼
UDP to entry relay
```

- The exit tunnel is a normal `ManagedTunnel`; its peer endpoint is redirected
  to a loopback UDP relay.
- The relay forwards the exit WireGuard datagrams through a small UDP-only
  smoltcp stack built on the entry `WireGuardTunnel`.
- The entry stack is implemented in `rust-helper/src/multihop.rs` and uses
  `smoltcp`'s UDP socket support directly. It does not need TCP.
- The exit tunnel remains the normal `wireguard-netstack` stack, so SOCKS5 and
  Mullvad DNS (`10.64.0.1:53` over TCP) work unchanged.
- MTUs: entry 1380, exit 1300 (without obfuscation), leaving room for the
  outer IPv4/UDP and WireGuard headers. With Shadowsocks: entry 1300, exit
  1240.

## PSK

Both hops negotiate their own ephemeral key and PQ PSK with the Mullvad config
service at `10.64.0.1:1337`:

1. Connect a temporary parent tunnel to the entry relay.
2. Negotiate the entry PSK, shut the parent down, reconnect the entry with the
   ephemeral key + PSK.
3. Connect a temporary parent to the exit relay through the entry tunnel.
4. Negotiate the exit PSK, shut the parent down, reconnect the exit with its
   ephemeral key + PSK.

Tested with two different entry → exit relay pairs.

## Shadowsocks obfuscation

The entry WireGuard endpoint is redirected to another loopback relay. That
relay wraps each datagram in a Shadowsocks AES-256-GCM UDP packet and sends it
to a Mullvad bridge (`bridge.shadowsocks`, UDP port 1236, password `mullvad`).
The bridge forwards it to the real entry relay.

This works for single-hop and multihop, with or without PSK. It uses the
`shadowsocks` crate directly (`rust-helper/src/obfuscation.rs`), not the
desktop app's `tunnel-obfuscation` stack.

Tested single-hop through a Shadowsocks bridge.
Tested multihop + PSK through a Shadowsocks bridge.

## Remaining work

- **QUIC, LWO, `udp2tcp`** obfuscators. Shadowsocks uses UDP; `udp2tcp` is the
  important one for networks that block UDP entirely.
- Multiple obfuscators / automatic fallback (the desktop app's multiplexer).
- More MTU/path testing on mobile and restrictive networks.
- Production hardening: notarization, portable release, auto-update.

## Milestones

1. ✅ UDP support in a userspace netstack.
2. ✅ Exit WireGuard handshake over the entry tunnel.
3. ✅ End-to-end SOCKS5 through the exit tunnel (`am.i.mullvad.net`).
4. ✅ Entry + exit PSK negotiation.
5. ✅ Shadowsocks obfuscation (single-hop and multihop).
6. ✅ Multihop/obfuscation settings in the extension.
7. ⬜ QUIC / LWO / `udp2tcp`.
