# Rust helper

The native messaging host behind the extension, for macOS, Linux and Windows:
one userspace Rust binary, `mullvad-browser-host`, that speaks Chromium's
native messaging protocol, talks to the Mullvad API and runs the WireGuard
tunnel with a local SOCKS5 proxy. It needs no root or administrator rights and
creates no network interface.

This document is for developers working on the helper. Users start with the
[repository README](../README.md). Design notes:
[`docs/obfuscation.md`](../docs/obfuscation.md) (anti-censorship methods),
[`docs/ipv6.md`](../docs/ipv6.md) (IPv6) and
[`docs/multihop-spike.md`](../docs/multihop-spike.md) (multihop and the
quantum-resistant key exchange).

The helper's version is `HOST_VERSION` in `src/bin/mullvad-browser-host.rs`;
`ping` reports it.

## Source layout

```text
src/bin/mullvad-browser-host.rs  Native messaging host: commands, connect flow
src/api.rs            Mullvad API client (accounts, devices, relay list)
src/tunnel.rs         Single-hop and multihop tunnel setup, relay selection
src/wg.rs             WireGuard layer: gotatun noise session, UDP socket, timers
src/netstack.rs       Dual-stack userspace TCP/IP stack (smoltcp) in the tunnel
src/multihop.rs       UDP-only entry stack that carries the exit tunnel
src/transport.rs      Outer transport to the first relay, loopback UDP relays
src/obfuscation.rs    Shadowsocks, UDP-over-TCP, QUIC, LWO and the auto race
src/psk.rs            Post-quantum pre-shared key negotiation
src/socks.rs          Local SOCKS5 server on 127.0.0.1
src/peercred.rs       Which OS user owns a SOCKS5 client connection
src/dns.rs            DNS over TCP through the tunnel, content blocking
src/dial.rs           Address selection for SOCKS5 domain targets (IPv4/IPv6)
src/state.rs          Per-profile state and the app-device lock
src/secrets.rs        Credential stores, migration and file fallback
src/app_device.rs     Mullvad desktop app device and CLI, per platform
src/transfer.rs       Send this device to another computer on the LAN
src/le_root_cert.pem  Pinned root certificate for api.mullvad.net
src/loopback_tests.rs Offline end-to-end tests with two WireGuard peers
src/main.rs           Standalone prototype binary (not shipped)
```

Main dependencies: `gotatun` (WireGuard, the version Mullvad's client uses),
`smoltcp`, and from the Mullvad VPN app repository at the revision pinned in
`Cargo.toml`: `talpid-tunnel-config-client` (PSK), `tunnel-obfuscation` and
`talpid-net`. `wireguard-netstack` is still linked for its `WireGuardConfig`
type and the prototype.

## Build

Requirements:

- `rustup`; the toolchain is pinned in `rust-toolchain.toml` (with both Apple
  targets).
- `protoc`, for the gRPC types of the PSK client.
- A C compiler: Xcode command line tools (macOS), `gcc`/`cc` (Linux), or
  Visual Studio Build Tools with the C++ workload (Windows; also `clang-cl`,
  Visual Studio's LLVM component, for arm64).
- Internet access for crates.io and the pinned Mullvad Git dependency.

macOS, universal binary (`arm64` + `x86_64`, `--locked`, ad-hoc signed):

```bash
PROTOC=/path/to/protoc ./build-universal.sh
# -> dist/mullvad-browser-host and dist/mullvad-browser-rs (prototype)
```

Linux, or Windows in Git Bash, one target per run:

```bash
PROTOC=/path/to/protoc ./build-release.sh                                  # -> dist/host/
PROTOC=/path/to/protoc ./build-release.sh --target x86_64-pc-windows-msvc  # -> dist/<target>/
```

Both scripts remap the home and repository paths (`--remap-path-prefix`) and
the release profile strips symbols, so the binary contains no user name;
`scripts/package-release.sh` refuses a binary that still does. On Windows
x86_64 set `AWS_LC_SYS_PREBUILT_NASM=1` unless NASM is installed.

If the system `protoc` is missing or broken, use protobuf 29.3 from
<https://github.com/protocolbuffers/protobuf/releases/tag/v29.3>;
`../scripts/ci/install-protoc.sh <dir>` downloads it with checksum
verification and prints the path to pass as `PROTOC`.

No system TLS library, libdbus or CMake is needed. `reqwest` uses `rustls`
(ring provider, bundled roots). Mullvad's QUIC (`quinn`,
`mullvad-masque-proxy`) and PSK crates enable `rustls`'s `aws-lc-rs`
provider, so both `ring` and `aws-lc-sys` are compiled; both build with the
`cc` crate only (`aws-lc-sys` ships pre-generated bindings for every target
used here). Removing `aws-lc-rs` would mean patching Mullvad's crates. The
Linux Secret Service client is pure Rust (`zbus`, RustCrypto).

### Packaging a release

From the repository root, after building:

```bash
bash scripts/package-release.sh                     # macOS, uses rust-helper/dist/
bash scripts/package-release.sh --platform linux --arch x86_64 \
  --helper rust-helper/dist/host/mullvad-browser-host
bash scripts/package-release.sh --platform windows --arch x86_64 \
  --helper rust-helper/dist/x86_64-pc-windows-msvc/mullvad-browser-host.exe
```

It writes the release folder, the archive, a `.sha256` file and release notes
to `dist/` (or `--out DIR`), substituting the versions into the shipped
`README.txt`. Archives are reproducible: every file gets the time
`SOURCE_DATE_EPOCH` (default: the last commit's time) and entries are sorted.
Published releases are built by `.github/workflows/release.yml`; see "CI and
releases" in the [repository README](../README.md#ci-and-releases).

For a development install see "Build from source" in the
[repository README](../README.md#build-from-source).

## Tests

```bash
cargo test
```

The tests run offline and need no Mullvad account. Besides unit tests,
`src/loopback_tests.rs` runs two WireGuard peers on `127.0.0.1`/`::1` with
throwaway keys and carries TCP through the real tunnel, SOCKS5 server and
resolver, with and without a PSK, over IPv4 and IPv6 outer transports and
through every anti-censorship method (against server halves from Mullvad's
and the `shadowsocks` crates). Time-dependent logic (address selection, the
`auto` fallback, credential-store waits) runs on paused virtual time.

`cargo test` never touches a real credential store. To check one by hand:

```bash
cargo test --bin mullvad-browser-host keychain_smoke -- --ignored      # macOS Keychain
cargo test --bin mullvad-browser-host native_store_smoke -- --ignored  # any platform's store
```

Both use a throwaway service name.

## What has and has not been verified

Checked by hand against real Mullvad relays, on macOS, with an earlier
helper (IPv4 only, the previous WireGuard and TCP/IP layer, Shadowsocks
through a bridge):

- account mode: login, new device, connect, logout and revoke;
- app-device mode, with SOCKS5 and DNS through `10.64.0.1`;
- single-hop and multihop with the PSK from the config service at
  `10.64.0.1:1337`; the public IP was the exit relay's;
- DNS content blocking through `100.64.0.x` (a blocked name got `NXDOMAIN`),
  single-hop and multihop.

Not verified against real relays:

- the current WireGuard layer (`src/wg.rs`) and dual-stack stack
  (`src/netstack.rs`), and IPv6 in general;
- relay-hosted Shadowsocks, UDP-over-TCP, QUIC, LWO (including LWO v2's
  timers) and the `auto` race;
- any use of the Linux or Windows helper with a real browser: they are
  built, linted and unit-tested in CI only;
- sending a device between two real computers: discovery by multicast and
  broadcast, firewall prompts (macOS asks whether the helper may accept
  incoming connections, Windows Defender Firewall about the listening port)
  and networks that isolate clients. The protocol is tested over
  `127.0.0.1` with discovery injected.

Not implemented:

- IPv6 between the multihop entry and exit relay (IPv4 inside the entry
  tunnel; not visible to the local network);
- IPv6 in the standalone prototype (`src/main.rs`);
- app-device mode on Windows (see [Platforms](#platforms));
- Touch ID or other user-presence protection for the Keychain entry;
- a notarized or code-signed release, and a security audit.

## Platforms

| | macOS | Linux | Windows |
|---|---|---|---|
| State directory | `~/Library/Application Support/MullvadBrowserVPN` | `$XDG_DATA_HOME/MullvadBrowserVPN` (`~/.local/share/...`) | `%LOCALAPPDATA%\MullvadBrowserVPN` (local, not roaming) |
| File protection | `0700` directories, `0600` files | same | the profile's inherited ACL (user, SYSTEM, Administrators); no extra ACL is set |
| Atomic replace | `rename(2)` | `rename(2)` | `std::fs::rename` (`MoveFileExW`), retried briefly on sharing violations |
| App-device lock liveness | `kill(pid, 0)` | `kill(pid, 0)` | `OpenProcess` + `GetExitCodeProcess` |
| Credential store | Keychain | Secret Service (optional) | Credential Manager |
| App-device import | `osascript` administrator prompt reading `/etc/mullvad-vpn/device.json` | `pkexec cat /etc/mullvad-vpn/device.json` (polkit), or `import_app_device.sh` (sudo) piping into `--import-app-device` | not supported: `APP_DEVICE_UNSUPPORTED` |
| Mullvad CLI | `/usr/local/bin/mullvad`, `/opt/homebrew/bin/mullvad` | `/usr/bin/mullvad`, `/usr/local/bin/mullvad` | `%ProgramFiles%\Mullvad VPN\resources\mullvad.exe`, started with `CREATE_NO_WINDOW` |

Where these come from (Mullvad app source at the pinned revision):
`mullvad-paths` keeps the daemon's `device.json` in `/etc/mullvad-vpn` on Unix
(mode `0600`) and in the SYSTEM account's local application data on Windows
(`C:\Windows\System32\config\systemprofile\AppData\Local\Mullvad VPN`). On
Windows `DeviceCacher` holds the file open with share mode 0 for the
service's whole lifetime, so not even an elevated process can read it; that
is why app-device mode is refused there instead of asking for elevation.

Other platform points:

- Native messaging framing is a little-endian length plus JSON everywhere.
  Rust's standard library does no text-mode translation on Windows; only
  native messages go to standard output, logs go to standard error.
- On Windows the browser passes `--parent-window=<handle>` next to the
  caller's origin; the helper ignores both.
- The macOS installers register `native/run_host.sh`, a wrapper that execs
  the helper; Linux and Windows register the helper directly.
- The "route available" check (`transport::route_exists`) `connect`s a UDP
  socket, which sends nothing and works the same on all three systems.
- Windows reports an earlier ICMP "port unreachable" as `WSAECONNRESET` on
  the next receive of any UDP socket (Linux and macOS: `ECONNREFUSED` on
  connected sockets). The loopback relays treat both as transient, so a PSK
  renegotiation that replaces the local WireGuard socket does not end the
  tunnel.

Command-line flags besides the browser's arguments: `--version`,
`--purge-credentials` (used by the uninstallers' purge option) and
`--import-app-device [--profile <id>]` (reads the daemon's device file on
standard input).

## Credential storage

`src/secrets.rs` keeps secrets out of `state.json`.

- **Secret:** the account number, the access token, the device's WireGuard
  private key and the imported desktop-app key. PSKs are ephemeral and never
  stored; the Shadowsocks password (`mullvad`) is public. Settings, relay
  cache, device id and name and ports stay in `state.json`.
- **Where:** one entry per browser profile, service `MullvadBrowserVPN`,
  account = profile id, holding a small JSON bundle (so a new build causes one
  prompt per profile, not one per secret). `keyring-core` behind a
  `SecretStore` trait, with one store crate per platform:
  - macOS: `apple-native-keyring-store`, a generic password in the login
    keychain (backend id `macos-keychain`).
  - Windows: `windows-native-keyring-store`, a generic credential with target
    name `MullvadBrowserVPN/<profile>` and persistence `Local`, stored as
    UTF-8 bytes (`windows-credential-manager`). A credential blob holds at most
    2560 bytes; the bundle is about 300.
  - Linux: `zbus-secret-service-keyring-store`, an item in the Secret
    Service default collection with attributes `service` and `username`
    (`linux-secret-service`). Without a D-Bus session bus the store is
    disabled at once; the connection is made lazily on the store thread, so a
    missing or slow Secret Service never delays start-up.
- **Fallback:** if the store is unavailable, denied, locked or silent, the
  secrets stay in (or return to) the protected files; nothing is dropped. A
  bundle over a store's size limit is never written.
- **Migration:** secrets found in `state.json` or `app-device.json` are
  written to the store, read back and compared, and only then removed from
  the files. `state.json` records `secrets_location` and a revision
  `secrets_rev` that the bundle also carries; after an interrupted run the
  higher revision wins. Re-running is a no-op.
- **Prompts and timeouts:** an ad-hoc signed binary's Keychain access is tied
  to its code hash, so every new build asks once. The browser starts the
  helper without a terminal, so the system prompt is the only UI. Store
  calls run on their own thread: start-up waits at most 3 s, a command that
  needs secrets 12 s, a write 10 s. Until the prompt is answered such commands
  fail with `CREDENTIALS_LOCKED`; a later command picks up the answer. After a
  denial the helper waits 30 s before asking again.
- **Removal:** logout deletes the profile's entry (and `app-device.json`);
  revoking the extension's device removes its key from the entry.
  `--purge-credentials` deletes every entry of the service; the uninstallers
  fall back to `security delete-generic-password` (macOS) or
  `secret-tool clear service MullvadBrowserVPN` (Linux).
- **Development:** `MULLVAD_BRIDGE_SECRET_STORE=file` forces the file
  fallback, `MULLVAD_BRIDGE_SECRET_SERVICE` changes the service name, and a
  custom `MULLVAD_BRIDGE_STATE_DIR` gets its own entry names, so test runs
  never touch a real installation.

## Native messaging protocol

Requests are `{id, profile_id, cmd, args}`; replies are
`{id, ok: true, result}` or `{id, ok: false, error: {code, message, ...}}`.
One helper process serves one browser profile (`PROFILE_ERROR` for another).
Commands: `ping`, `login`, `logout`,
`account`, `servers`, `detect_account`, `use_app_device`, `devices`,
`revoke_device` (also `revokeDevice`), `connect`, `disconnect`, `status`,
`diagnose`, and the `transfer_*` commands below. New fields are only ever added, so an older extension ignores
them and the extension checks `ping` before using a newer capability.

When the browser starts the helper (its first argument is the caller's
origin, `chrome-extension://<id>/`), the helper writes that origin, and
nothing else, to `extension-seen` in the state directory, if the directory
exists. The installers delete the file and wait for it to reappear, to
confirm that the loaded extension reaches the helper.

- `ping`: `version`, `platform` (`macos` | `linux` | `windows`), `features`
  (`detect_account`, `transfer`, and `app_device` where app-device mode
  works), `transfer` (protocol version of the `transfer_*` commands, `1`),
  `credential_backends` (preferred first, `file` last), `credentials_locked`
  and `obfuscation_methods` (the accepted `obfuscation` values; a helper
  without this field accepts only `off` and `shadowsocks`, and the extension
  then runs "Automatic" itself).
- `connect` arguments: `country`, `city`, `prefer_local`, `multihop`,
  `entry_country`, `entry_city`, `quantum_resistant`, `obfuscation`,
  `device_ip_version`, `dns_block_mask`, `handshake_timeout_secs` (default
  20, multihop 25, clamped to 5–120). `obfuscation` and `device_ip_version`
  are described in the design notes.
- `status`: `connected`, `disconnected`, or `error` when the tunnel stopped
  on its own (with `error`, `error_code: "TUNNEL_FAILED"` and the fields of a
  disconnected status; the tunnel and its port are already released, and the
  state stays `error` until the next `connect` or `disconnect`). Also
  `credential_storage` and `credentials_locked`.
- `credential_storage` (in `status` and `diagnose`): `backend`, `preferred`,
  `state` (`ok` | `pending` | `unavailable` | `disabled`), `locked`,
  `detail`, `warning`, and `state_file`: `null`, or
  `{status: "damaged", reason, kept_as}` when `state.json` could not be
  used at start-up.
- `diagnose` adds, among others, `last_error`, `device_has_ipv6` (`null`
  without a device), `tunnel_ipv6`, `obfuscation`, `obfuscation_methods` and
  `proxy_access` (`mode`: `same-user` or `unrestricted`, `mechanism`,
  `detail`, `rejected`, `lookup_errors`, `last_lookup_error`).
- `connect` and `status` still include `bridge`, always `null`, because older
  extensions read it.
- `login` and `account` include `device_shared` (the device was sent from
  or imported on this computer; in app-device mode: the desktop app's
  device was sent from here), `device_imported` (imported here),
  `device_desktop_app` (the imported device is a desktop app's device on
  the computer it came from) and `device_changed` (the imported device's
  key at Mullvad is no longer the one held here).
- "Send this device to another computer": `transfer_receive {label}` (only
  while logged out, else `TRANSFER_LOGGED_IN`), `transfer_send {label}`
  (the extension's own device, or in app-device mode the desktop app's
  device; `TRANSFER_NOT_AVAILABLE` with the reason in `message` when there
  is nothing to send; a login without a device yet creates it first),
  `transfer_pick {peer_id}`,
  `transfer_confirm`, `transfer_cancel` and `transfer_status`. Each returns
  `{role, phase, name, peers, peer, code, confirmed, expires_in_ms, error,
  account}`; see `src/transfer.rs` for the phases and the wire protocol.
  Failure codes: `TRANSFER_TIMEOUT` (5 minutes), `TRANSFER_REJECTED`,
  `TRANSFER_PEER_GONE`, `TRANSFER_PROTOCOL`, `TRANSFER_IMPORT_FAILED`;
  commands out of turn fail with `TRANSFER_INVALID_STATE`, a port that
  cannot be opened with `TRANSFER_NETWORK`. `login`, `logout` and
  `use_app_device` cancel a running transfer. A received device is stored
  when the host handles its next command, so the extension polls
  `transfer_status` while a transfer runs.

Error codes with extra fields or non-obvious meaning:

- `CREDENTIALS_LOCKED`: `retry_after_ms` (2000 while a prompt is open,
  otherwise the rest of the 30 s back-off, at least 1000).
- `IP_VERSION_UNAVAILABLE`: a forced IP version cannot be used. `family`
  (`ipv4` | `ipv6`), `reason` (`route`: this computer has no route of that
  family; `address`: no relay there has an address of that family for the
  method) and, for relay selection, `target: "relay"` (older helpers could
  also say `"bridge"`).
- `NO_RELAYS`: no active relay in the location. `OBFUSCATION_UNAVAILABLE`:
  no relay there offers the method at all.
- `UNKNOWN_OBFUSCATION`, `UNSUPPORTED_IP_VERSION`: an invalid setting value.
- `TUNNEL_FAILED`: the handshake or tunnel failed. It is the only error
  after which `auto` moves on to its race; location, IP-version and
  credential errors end the request.
- `APP_DEVICE_UNSUPPORTED`: app-device mode on a platform without it.
- `SHARED_DEVICE_CHANGED` (`connect`): the device was received from another
  computer and its key at Mullvad has changed there (for a desktop app's
  device: the app replaced its key). Not retryable; the device has to be
  sent again. The helper leaves it untouched; `logout` only forgets it.

## Security

This is a prototype without an audit. The SOCKS5 server listens on
`127.0.0.1` only; do not expose it to a network.

### Who can use the SOCKS5 port

Chromium cannot authenticate to a SOCKS5 proxy, so the helper checks the
*peer* of every connection: it looks up which OS user owns the connecting
socket and closes connections from other users without a reply
(`src/peercred.rs`). Each lookup reads the current tables; nothing is cached.

| Platform | Mechanism |
|---|---|
| Linux | `uid` of the client socket in `/proc/net/tcp` and `/proc/net/tcp6` |
| macOS | libproc: the socket descriptors of the helper user's processes (`PROC_PIDLISTFDS`, `PROC_PIDFDSOCKETINFO`). Found there: same user. Found in none of them while the connection is still open: another user (the kernel lets a process read only its own user's processes). A process of the user that cannot be read makes the result undetermined |
| Windows | `GetExtendedTcpTable(TCP_TABLE_OWNER_PID_ALL)`, then the owning process's token user compared with the helper's (`EqualSid`); a process this user may not open counts as another user |

The `net.inet.tcp.pcblist_n` sysctl that `netstat` reads is no use on macOS:
without Apple's private `com.apple.private.network.statistics` entitlement a
process sees only its own sockets there (macOS 27).

At start-up the helper checks the mechanism with a socket owned by *another*
process: it runs itself as a short-lived child (environment variable
`MULLVAD_BROWSER_PEER_PROBE`) that connects to a throwaway listener, and the
lookup must attribute that socket to this user. If not (an unusual kernel, a
hardened `/proc`, an unsupported platform), the port stays open to every
local process, no lookups are made, and `diagnose.proxy_access.mode` is
`unrestricted` with the reason in `detail`: a broken lookup must not take
the browser offline. A lookup that fails or does not find the socket later
(out of file descriptors, a client that has already closed) lets that
connection through and is counted in `lookup_errors`. Refusing another
user's connection is covered by unit tests only, not yet by a test with a
second real account.

This does **not** separate processes of the same OS user: they can use the
proxy like the browser, and they can read the helper's state and the browser
profile anyway. That needs operating-system sandboxing.

The server accepts at most 1024 clients at a time (Chromium stays below 512),
gives each 10 s for the greeting and request, and backs off after `accept()`
errors such as `EMFILE`. The listening socket is bound without
`SO_REUSEADDR`/`SO_REUSEPORT` (and with `SO_EXCLUSIVEADDRUSE` on Windows), so
no other process can take over the port.

### The helper's own network traffic

- `api.mullvad.net` (login, devices, relay list) over HTTPS, trusting only
  ISRG Root X1 (`src/le_root_cert.pem`), the Let's Encrypt root that Mullvad's
  own client pins. Pinning a root keeps routine certificate rotation working;
  if Mullvad moved the API away from Let's Encrypt, the helper would need an
  update, like Mullvad's client.
- With `prefer_local` and an automatic location,
  `https://am.i.mullvad.net/json`, outside the tunnel, at most once an hour
  (failures retried after five minutes), without cookies or identifiers.
- The connectivity check after connecting is a TCP connection to the relay's
  in-tunnel config service (`10.64.0.1:1337`), as in Mullvad's client; no
  payload is sent.

### Sending a device to another computer

The receiving helper announces a random id, the label from the extension
plus four random hex digits, and an ephemeral TCP port, once a second, to
`239.255.77.77:47823` (IPv4 multicast, TTL 1, on every up, multicast-capable,
non-point-to-point interface with a private or link-local address; on
Windows the default interface) and to the limited broadcast address. No
host name, user name or other identifying detail is sent. The sender
listens on that port only while it is looking for receivers. The receiver
accepts TCP connections only from loopback, RFC 1918, link-local and IPv6
unique-local addresses, one at a time; a connection that fails before the
code is shown is dropped and the receiver keeps waiting.

Pairing: the sender commits to its X25519 key and nonce (SHA-256) before it
sees the receiver's, then reveals them; HKDF-SHA256 over the shared secret
with the hash of the whole exchange as salt gives one ChaCha20-Poly1305 key
per direction and a uniformly distributed 6-digit code that both users
compare. The account number and the device (key, id, name, addresses) are
sent only after both users have confirmed; the access token is not sent.
A computer that imported a device does not revoke it on logout, and never
revokes it when another account logs in there.

The helper never rotates a device's WireGuard key. Both computers then use
one Mullvad device: if it is revoked (from either computer, the Mullvad app
or the website), each helper forgets it the next time it reads the device
list and creates a new device of its own on the next connect.

A computer that imported a device compares it with the account's device
list on every `connect` (a device of its own only once per process). If the
record with its id has a different public key, the computer it came from
replaced the key: `connect` fails with `SHARED_DEVICE_CHANGED`, and the
device list never overwrites the stored public key, so the stored key pair
stays consistent and nothing is created, re-keyed or revoked at the API.

In app-device mode the helper sends the desktop app's device. That mode
stores no account number, so the helper reads it from `mullvad account
get`; the device (id, name, key pair, addresses) is the copy the profile
holds (`state.json` plus `device_private_key` in the credential-store
entry). Before sending, and again when the user confirms the code, it asks
the CLI whether the app is logged in and whether `mullvad tunnel get` still
reports the public key of that copy (falling back to the age of the app's
device file, as `connect` does). A stale copy is refused with
`TRANSFER_NOT_AVAILABLE` instead of being re-imported, because that needs
the administrator or polkit prompt that `connect` shows. A copy without a
device id is refused too, since the receiver needs the id to notice a
replaced key. The payload then carries `"desktop_app": true`; it is only
written when true, and helpers built before the field ignore it (unknown
payload fields are skipped), so they import such a device as an ordinary
one. The receiver stores it as an ordinary imported device (not app-device
mode), on any platform. The sending profile keeps its `shared` mark when
`connect` copies the same app device again after a key change.

### Robustness

- A `state.json` that cannot be parsed is never taken for an empty state: it
  is renamed to `state.json.corrupt` (`.corrupt.1`, ... if older copies
  exist), the secrets are recovered from the credential store without
  changing it, and `credential_storage.state_file` reports it. The device's
  other details are refreshed from the account's device list (matched by
  public key). Leftover `state.json.<pid>.tmp` files are removed at start-up.
- `Debug` output of every type that holds an account number, token or key is
  redacted. Visited host names and addresses are logged only at `trace`
  level (the default is `info`).
- TCP half-close works in both directions through the proxy, and a reset by
  the remote host reaches the browser as a reset, never as a clean end of
  stream.
- The tunnel stack applies back-pressure when the WireGuard channel is full.
  The DNS cache holds at most 1024 names (least recently used first) and
  honours record TTLs, clamped to 5 s–1 h (negative answers 5 s–5 min, from
  the SOA).
- The loopback UDP relays (IPv6, anti-censorship, multihop) accept datagrams
  only from the helper's own WireGuard socket.

## Standalone prototype

`mullvad-browser-rs` (`src/main.rs`, not shipped) runs a tunnel from a
WireGuard `.conf` file and serves SOCKS5, using `wireguard-netstack`'s
IPv4-only stack and DNS over HTTPS:

```bash
./dist/mullvad-browser-rs --config /path/to/mullvad.conf --port 25344
```

## License

This crate is **GPL-3.0-only** because it uses `wireguard-netstack`
(GPL-3.0) and crates from the Mullvad VPN app repository
(GPL-3.0-or-later). `gotatun` is MPL-2.0. If you distribute a binary, make
the corresponding source available and include the licence texts; see
[`release/NOTICE.txt`](../release/NOTICE.txt).
