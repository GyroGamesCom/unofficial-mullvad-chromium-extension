# Rust native helper

This is the native macOS helper used by the browser extension. It replaces the
older Python + `wireproxy` path with one userspace Rust binary.

## What it implements

- Userspace WireGuard without root (`gotatun`).
- A userspace TCP/IP stack (`smoltcp`) and a local SOCKS5 server.
- DNS through Mullvad's resolver at `10.64.0.1:53` inside the tunnel, over TCP.
- The native messaging protocol used by the extension.
- Per-profile state and local ports for multiple Brave profiles.
- Post-quantum PSK negotiation through Mullvad's config service (gRPC + PQ KEM),
  for single-hop and multihop.
- Multihop entry + exit relays, each with its own WireGuard session and PSK.
- Shadowsocks obfuscation through a Mullvad bridge, for single-hop and multihop.
- Anti-censorship support: the host can do direct WireGuard or Shadowsocks. The
  extension's `Automatic` mode tries direct first, then the bridge.
- DNS content blocking through `100.64.0.x` (ads, trackers, malware, gambling,
  adult, social media).
- A cross-profile app-device lock so two profiles cannot use the same
  desktop-app key at once.
- IPv4-only networking. IPv6 is not implemented in the userspace stack, DNS or
  SOCKS5.
- Mullvad API integration: login, devices, relay list and server selection.
- Apple Silicon and Intel support in one universal binary.

## Verified live

- App-device mode end-to-end through a single relay, SOCKS5 and DNS via
  `10.64.0.1`.
- Normal account mode: login, new device, connect, logout and revoke.
- Single-hop PSK through the config service at `10.64.0.1:1337`.
- Multihop + PSK: entry relay → exit relay, exit IP matched the exit relay.
- Multihop + PSK + Shadowsocks: entry relay → exit relay through a bridge,
  exit IP matched the exit relay.
- DNS content blocking: `100.64.0.1` returned `NXDOMAIN` for
  `doubleclick.net` while `example.com` worked. Verified for single-hop and
  multihop.
- Cross-profile app-device lock: unit test covers exclusivity and release.

## Not implemented yet

- QUIC, LWO and UDP-over-TCP (`udp2tcp`) obfuscators. Shadowsocks is the only
  supported obfuscation.
- IPv6 dual-stack netstack, DNS AAAA and SOCKS5 IPv6.
- Keychain/Touch ID storage instead of a `0600` file.
- A notarized, production-hardened release.
- A production security audit and testing across many networks.

## Build

Requirements:

- macOS with Xcode command line tools
- `rustup`
- `protoc`

The toolchain is pinned in `rust-toolchain.toml` (Rust 1.100.0 and both Apple
targets). `build-universal.sh` builds `arm64` and `x86_64`, uses `Cargo.lock`
with `--locked`, and produces a universal binary. It remaps the builder's home
and repository paths so the binary does not contain a local username.

```bash
cd rust-helper
PROTOC=/path/to/protoc ./build-universal.sh
```

Output:

```text
rust-helper/dist/mullvad-browser-rs
rust-helper/dist/mullvad-browser-host
```

If Homebrew `protobuf` is broken, download protoc 29.3:

```bash
# Apple Silicon
curl -fsSL https://github.com/protocolbuffers/protobuf/releases/download/v29.3/protoc-29.3-osx-aarch_64.zip -o /tmp/protoc.zip
# Intel: protoc-29.3-osx-x86_64.zip
unzip -q /tmp/protoc.zip -d /tmp/protoc29
PROTOC=/tmp/protoc29/bin/protoc ./build-universal.sh
```

## Standalone usage

```bash
./dist/mullvad-browser-rs --config ~/Downloads/mullvad.conf --port 25344
```

The native messaging host is normally started by the browser through
`run_host.sh`. For local development:

```bash
cd ..
bash native/install.sh --rust
```

Then click **Reload** in `brave://extensions`.

The release uses this Rust helper. The Python fallback under `native/` exists
for development and does not support multihop, PSK, obfuscation, DNS blockers or
the newer split/incognito features.

## License and security

This crate is **GPL-3.0-only** because it uses `wireguard-netstack` (GPL-3.0)
and `talpid-tunnel-config-client` from the Mullvad repository (GPL-3.0).
`gotatun` is MPL-2.0. If you distribute a binary, make the corresponding source
available and include the license texts.

This is a prototype without a production audit. The local SOCKS5 server has no
authentication and is intended only for the local machine. Do not expose it to a
network.
