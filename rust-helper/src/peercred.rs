//! Who owns the other end of a loopback TCP connection.
//!
//! The SOCKS5 port is on `127.0.0.1`, so any local process can connect to
//! it, including processes of other users on a shared computer. Chromium
//! cannot authenticate to a SOCKS5 proxy (no username/password), so the
//! helper authenticates the *peer* instead: for every accepted connection
//! it looks up which OS user owns the client socket and turns away other
//! users. Processes of the same user are out of scope: they can read the
//! helper's state (and the browser profile) anyway.
//!
//! Mechanism per platform, all unprivileged:
//!
//! - **Linux**: `/proc/net/tcp` and `/proc/net/tcp6` (the `uid` column of
//!   the client socket's row). Addresses are printed as native-endian
//!   32-bit words, ports as host-order numbers.
//! - **macOS**: the `net.inet.tcp.pcblist_n` sysctl that `netstat` reads
//!   (`xinpcb_n` + `xsocket_n` records, `so_uid` of the client socket).
//! - **Windows**: `GetExtendedTcpTable(TCP_TABLE_OWNER_PID_ALL)` gives the
//!   client socket's owning process; its token user is compared with this
//!   process's token user (`EqualSid`).
//!
//! Every lookup reads the current table; nothing is cached, so nothing can
//! go stale. The mechanism is checked once per process with a connection to
//! a throwaway listener of its own ([`PeerGuard::global`]): if that does not
//! find this process's own socket as belonging to this user, the mechanism
//! is considered broken and the proxy stays open to every local process,
//! reported through `diagnose`, rather than taking the browser offline.

use parking_lot::Mutex;
use serde_json::{json, Value};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::OnceLock;

/// What a lookup found for the client socket.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Owner {
    /// Owned by the user this helper runs as.
    SameUser,
    /// Owned by someone else (or by a process this user may not inspect).
    OtherUser,
    /// No such socket: the client is gone, or it is not a local TCP socket.
    NotFound,
}

/// The name of this platform's mechanism, for `diagnose`.
pub const MECHANISM: &str = if cfg!(target_os = "linux") {
    "proc-net-tcp"
} else if cfg!(target_os = "macos") {
    "sysctl-pcblist_n"
} else if cfg!(windows) {
    "tcp-table-owner-pid"
} else {
    "none"
};

/// Find the owner of the client socket of an accepted connection: the
/// socket whose local address is `peer` and whose remote address is
/// `local` (the listener's side of the accepted connection).
pub fn lookup(local: SocketAddr, peer: SocketAddr) -> Result<Owner, String> {
    platform::lookup(local, peer)
}

/// The decision for one connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Allow,
    Reject,
}

/// How the proxy port is protected in this process.
#[derive(Debug)]
pub struct PeerGuard {
    /// `None` while the check is enforced, otherwise why it is not.
    unavailable: Option<String>,
    rejected: AtomicU64,
    lookup_errors: AtomicU64,
    /// The first lookup error since start, reported by `diagnose`.
    last_error: Mutex<Option<String>>,
    /// Tests: answer every lookup with this instead of asking the system.
    #[cfg(test)]
    force_owner: Option<Owner>,
}

impl PeerGuard {
    /// The process-wide guard, checked on first use.
    pub fn global() -> &'static PeerGuard {
        static GUARD: OnceLock<PeerGuard> = OnceLock::new();
        GUARD.get_or_init(|| {
            let guard = PeerGuard::from_self_test(self_test());
            match &guard.unavailable {
                None => log::info!("SOCKS5 proxy accepts only this user ({MECHANISM})"),
                Some(reason) => log::warn!(
                    "SOCKS5 proxy cannot check which user connects ({reason}); it is open to every local process"
                ),
            }
            guard
        })
    }

    fn from_self_test(result: Result<(), String>) -> Self {
        Self {
            unavailable: result.err(),
            rejected: AtomicU64::new(0),
            lookup_errors: AtomicU64::new(0),
            last_error: Mutex::new(None),
            #[cfg(test)]
            force_owner: None,
        }
    }

    /// A guard that treats every connection as another user's.
    #[cfg(test)]
    pub fn rejecting_for_tests() -> Self {
        let mut guard = Self::from_self_test(Ok(()));
        guard.force_owner = Some(Owner::OtherUser);
        guard
    }

    pub fn enforced(&self) -> bool {
        self.unavailable.is_none()
    }

    /// Decide about one connection from the result of [`lookup`].
    ///
    /// - Same user: allowed.
    /// - Another user: rejected.
    /// - No such socket in the table: allowed and counted as a lookup error.
    ///   Some systems only show a process its own sockets, so "not found"
    ///   says nothing about who connected; refusing it would cut the user's
    ///   own browser off.
    /// - The lookup failed (for example out of file descriptors): allowed,
    ///   counted, and reported once. A failing lookup must not take the
    ///   user's browser offline; the self-test has already shown that the
    ///   mechanism works on this system, so such failures are transient.
    pub fn decide(&self, lookup: Result<Owner, String>) -> Verdict {
        if !self.enforced() {
            return Verdict::Allow;
        }
        match lookup {
            Ok(Owner::SameUser) => Verdict::Allow,
            Ok(Owner::NotFound) => {
                if self.lookup_errors.fetch_add(1, Ordering::Relaxed) == 0 {
                    let error = "the connecting socket is not visible in the TCP table".to_string();
                    log::warn!("could not check the owner of a SOCKS5 connection: {error}");
                    *self.last_error.lock() = Some(error);
                }
                Verdict::Allow
            }
            Ok(owner) => {
                if self.rejected.fetch_add(1, Ordering::Relaxed) == 0 {
                    log::warn!(
                        "refused a SOCKS5 connection from another user's process ({owner:?}); further refusals are only counted"
                    );
                }
                Verdict::Reject
            }
            Err(error) => {
                if self.lookup_errors.fetch_add(1, Ordering::Relaxed) == 0 {
                    log::warn!("could not check the owner of a SOCKS5 connection: {error}");
                    *self.last_error.lock() = Some(error);
                }
                Verdict::Allow
            }
        }
    }

    /// Check one accepted connection (blocking; run it off the runtime).
    pub fn check(&self, local: SocketAddr, peer: SocketAddr) -> Verdict {
        if !self.enforced() {
            return Verdict::Allow;
        }
        #[cfg(test)]
        if let Some(owner) = self.force_owner {
            return self.decide(Ok(owner));
        }
        self.decide(lookup(local, peer))
    }

    /// The `proxy_access` object of `diagnose` (additive).
    pub fn status(&self) -> Value {
        json!({
            // "same-user": only processes of this OS user may use the
            // proxy; "unrestricted": the check is not available here.
            "mode": if self.enforced() { "same-user" } else { "unrestricted" },
            "mechanism": MECHANISM,
            "detail": self.unavailable,
            "rejected": self.rejected.load(Ordering::Relaxed),
            "lookup_errors": self.lookup_errors.load(Ordering::Relaxed),
            "last_lookup_error": self.last_error.lock().clone(),
        })
    }
}

/// Connect to a listener of our own and check that the lookup finds the
/// client socket as ours, over IPv4 (the proxy's family) and, where the
/// machine has it, IPv6.
fn self_test() -> Result<(), String> {
    use std::net::{TcpListener, TcpStream};
    let check = |bind: &str| -> Result<(), String> {
        let listener = match TcpListener::bind(bind) {
            Ok(listener) => listener,
            // No IPv6 loopback: nothing to test for that family.
            Err(_) if bind.starts_with('[') => return Ok(()),
            Err(error) => return Err(format!("self-test listener: {error}")),
        };
        let address = listener
            .local_addr()
            .map_err(|error| format!("self-test listener: {error}"))?;
        let _client =
            TcpStream::connect(address).map_err(|error| format!("self-test connect: {error}"))?;
        let (_server, peer) = listener
            .accept()
            .map_err(|error| format!("self-test accept: {error}"))?;
        match lookup(address, peer)? {
            Owner::SameUser => Ok(()),
            other => Err(format!(
                "the self-test did not find its own connection ({other:?})"
            )),
        }
    };
    check("127.0.0.1:0")?;
    check("[::1]:0")
}

/// Whether two addresses are the same, treating an IPv4-mapped IPv6
/// address like the IPv4 address it maps.
fn same_endpoint(a: SocketAddr, b: SocketAddr) -> bool {
    let canonical = |ip: IpAddr| match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
        other => other,
    };
    a.port() == b.port() && canonical(a.ip()) == canonical(b.ip())
}

// ---------------------------------------------------------------------------
// Linux: /proc/net/tcp{,6}
// ---------------------------------------------------------------------------

/// Parse one `/proc/net/tcp` or `/proc/net/tcp6` address (`0100007F:1F90`).
/// The address is printed as 32-bit words in the kernel's native byte
/// order, the port as a host-order number.
#[cfg(any(target_os = "linux", test))]
fn parse_proc_address(text: &str) -> Option<SocketAddr> {
    let (address, port) = text.split_once(':')?;
    let port = u16::from_str_radix(port, 16).ok()?;
    let word = |chunk: &str| u32::from_str_radix(chunk, 16).ok().map(u32::to_ne_bytes);
    let ip = match address.len() {
        8 => IpAddr::from(word(address)?),
        32 => {
            let mut octets = [0u8; 16];
            for index in 0..4 {
                let bytes = word(address.get(index * 8..index * 8 + 8)?)?;
                octets[index * 4..index * 4 + 4].copy_from_slice(&bytes);
            }
            IpAddr::from(octets)
        }
        _ => return None,
    };
    Some(SocketAddr::new(ip, port))
}

/// Find the uid of the socket with local address `client` and remote
/// address `server` in the text of `/proc/net/tcp{,6}`. Columns: `sl`,
/// `local_address`, `rem_address`, `st`, `tx_queue:rx_queue`,
/// `tr:tm->when`, `retrnsmt`, `uid`, ...
#[cfg(any(target_os = "linux", test))]
fn find_proc_uid(table: &str, client: SocketAddr, server: SocketAddr) -> Option<u32> {
    table.lines().skip(1).find_map(|line| {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 8 {
            return None;
        }
        let local = parse_proc_address(fields[1])?;
        let remote = parse_proc_address(fields[2])?;
        (same_endpoint(local, client) && same_endpoint(remote, server))
            .then(|| fields[7].parse().ok())
            .flatten()
    })
}

#[cfg(target_os = "linux")]
mod platform {
    use super::{find_proc_uid, Owner};
    use std::net::SocketAddr;

    pub fn lookup(local: SocketAddr, peer: SocketAddr) -> Result<Owner, String> {
        // An IPv4 client of an IPv4 listener is in `tcp`; anything that
        // involves IPv6 (including v4-mapped) is in `tcp6`.
        let files: &[&str] = match peer {
            SocketAddr::V4(_) => &["/proc/net/tcp"],
            SocketAddr::V6(_) => &["/proc/net/tcp6", "/proc/net/tcp"],
        };
        // SAFETY: geteuid has no preconditions.
        let own = unsafe { libc::geteuid() };
        for file in files {
            let table = std::fs::read_to_string(file)
                .map_err(|error| format!("could not read {file}: {error}"))?;
            if let Some(uid) = find_proc_uid(&table, peer, local) {
                return Ok(if uid == own {
                    Owner::SameUser
                } else {
                    Owner::OtherUser
                });
            }
        }
        Ok(Owner::NotFound)
    }
}

// ---------------------------------------------------------------------------
// macOS: sysctl net.inet.tcp.pcblist_n
// ---------------------------------------------------------------------------

/// Record kinds and layouts of `net.inet.tcp.pcblist_n` (xnu,
/// `bsd/netinet/in_pcb.h` and `bsd/sys/socketvar.h`, `#pragma pack(4)`).
/// The buffer is an `xinpgen` header followed by records, each starting
/// with its `u32` length and `u32` kind and padded to 8 bytes; a trailing
/// `xinpgen` ends it. Each PCB contributes an `xinpcb_n`, an `xsocket_n`
/// and further records, `xinpcb_n` first.
#[cfg(any(target_os = "macos", test))]
mod pcblist {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

    pub const XSO_SOCKET: u32 = 0x001;
    pub const XSO_INPCB: u32 = 0x010;
    /// `sizeof(struct xinpgen)`.
    pub const XINPGEN_LEN: usize = 24;

    // struct xinpcb_n
    pub const INP_FPORT: usize = 16;
    pub const INP_LPORT: usize = 18;
    pub const INP_VFLAG: usize = 44;
    pub const INP_FADDR: usize = 48;
    pub const INP_LADDR: usize = 64;
    pub const INPCB_MIN_LEN: usize = INP_LADDR + 16;
    pub const INP_IPV4: u8 = 0x1;
    pub const INP_IPV6: u8 = 0x2;

    // struct xsocket_n
    pub const SO_UID: usize = 64;
    pub const XSOCKET_MIN_LEN: usize = SO_UID + 4;

    fn u32_at(buffer: &[u8], offset: usize) -> Option<u32> {
        Some(u32::from_ne_bytes(
            buffer.get(offset..offset + 4)?.try_into().ok()?,
        ))
    }

    fn port_at(buffer: &[u8], offset: usize) -> Option<u16> {
        // Network byte order, as in the kernel.
        Some(u16::from_be_bytes(
            buffer.get(offset..offset + 2)?.try_into().ok()?,
        ))
    }

    fn address_at(record: &[u8], offset: usize, vflag: u8) -> Option<IpAddr> {
        let bytes: [u8; 16] = record.get(offset..offset + 16)?.try_into().ok()?;
        if vflag & INP_IPV4 != 0 {
            // struct in_addr_4in6: 12 bytes of padding, then the address.
            Some(IpAddr::V4(Ipv4Addr::new(
                bytes[12], bytes[13], bytes[14], bytes[15],
            )))
        } else if vflag & INP_IPV6 != 0 {
            Some(IpAddr::V6(Ipv6Addr::from(bytes)))
        } else {
            None
        }
    }

    /// One TCP PCB: (local, foreign, socket owner uid).
    pub type Pcb = (SocketAddr, SocketAddr, u32);

    /// Parse the buffer into PCBs. A record shorter than the fields read
    /// from it means the layout is not what this code expects: an error,
    /// so the caller can report the mechanism as broken instead of
    /// guessing.
    pub fn parse(buffer: &[u8]) -> Result<Vec<Pcb>, String> {
        let header = u32_at(buffer, 0).ok_or("short pcblist")? as usize;
        if header != XINPGEN_LEN {
            return Err(format!("unexpected pcblist header length {header}"));
        }
        let mut pcbs = Vec::new();
        let mut offset = XINPGEN_LEN;
        let mut current: Option<(SocketAddr, SocketAddr)> = None;
        while offset + 8 <= buffer.len() {
            let length = u32_at(buffer, offset).ok_or("truncated record")? as usize;
            let kind = u32_at(buffer, offset + 4).ok_or("truncated record")?;
            // The trailing xinpgen (netstat stops the same way).
            if length <= XINPGEN_LEN {
                break;
            }
            let record = buffer
                .get(offset..offset + length)
                .ok_or("record runs past the end of the buffer")?;
            match kind {
                XSO_INPCB => {
                    if length < INPCB_MIN_LEN {
                        return Err(format!("xinpcb_n of {length} bytes"));
                    }
                    let vflag = record[INP_VFLAG];
                    let local = address_at(record, INP_LADDR, vflag);
                    let foreign = address_at(record, INP_FADDR, vflag);
                    current = match (local, foreign) {
                        (Some(local), Some(foreign)) => Some((
                            SocketAddr::new(local, port_at(record, INP_LPORT).unwrap_or(0)),
                            SocketAddr::new(foreign, port_at(record, INP_FPORT).unwrap_or(0)),
                        )),
                        _ => None,
                    };
                }
                XSO_SOCKET => {
                    if length < XSOCKET_MIN_LEN {
                        return Err(format!("xsocket_n of {length} bytes"));
                    }
                    if let Some((local, foreign)) = current.take() {
                        let uid = u32_at(record, SO_UID).ok_or("truncated xsocket_n")?;
                        pcbs.push((local, foreign, uid));
                    }
                }
                _ => {}
            }
            offset += length.div_ceil(8) * 8;
        }
        Ok(pcbs)
    }
}

#[cfg(target_os = "macos")]
mod platform {
    use super::{pcblist, same_endpoint, Owner};
    use std::net::SocketAddr;

    fn read_pcblist() -> Result<Vec<u8>, String> {
        let name = c"net.inet.tcp.pcblist_n";
        // The table can grow between the size query and the read; retry a
        // few times with some headroom.
        for _ in 0..4 {
            let mut length: libc::size_t = 0;
            // SAFETY: size query with a null buffer.
            let status = unsafe {
                libc::sysctlbyname(
                    name.as_ptr(),
                    std::ptr::null_mut(),
                    &mut length,
                    std::ptr::null_mut(),
                    0,
                )
            };
            if status != 0 {
                return Err(format!("sysctl: {}", std::io::Error::last_os_error()));
            }
            length += length / 4 + 4096;
            let mut buffer = vec![0u8; length];
            // SAFETY: `buffer` has `length` writable bytes.
            let status = unsafe {
                libc::sysctlbyname(
                    name.as_ptr(),
                    buffer.as_mut_ptr().cast(),
                    &mut length,
                    std::ptr::null_mut(),
                    0,
                )
            };
            if status == 0 {
                buffer.truncate(length);
                return Ok(buffer);
            }
            let error = std::io::Error::last_os_error();
            if error.raw_os_error() != Some(libc::ENOMEM) {
                return Err(format!("sysctl: {error}"));
            }
        }
        Err("the TCP table kept growing".to_string())
    }

    pub fn lookup(local: SocketAddr, peer: SocketAddr) -> Result<Owner, String> {
        let buffer = read_pcblist()?;
        let pcbs = pcblist::parse(&buffer)?;
        // SAFETY: geteuid has no preconditions.
        let own = unsafe { libc::geteuid() };
        Ok(pcbs
            .iter()
            .find(|(pcb_local, pcb_foreign, _)| {
                same_endpoint(*pcb_local, peer) && same_endpoint(*pcb_foreign, local)
            })
            .map_or(Owner::NotFound, |(_, _, uid)| {
                if *uid == own {
                    Owner::SameUser
                } else {
                    Owner::OtherUser
                }
            }))
    }
}

// ---------------------------------------------------------------------------
// Windows: GetExtendedTcpTable + process token
// ---------------------------------------------------------------------------

/// A row of the Windows TCP table: (local, remote, owning pid). Ports in
/// the table are in network byte order in the low 16 bits of a `u32`.
#[cfg(any(windows, test))]
pub(crate) fn windows_port(raw: u32) -> u16 {
    u16::from_be_bytes([(raw & 0xff) as u8, ((raw >> 8) & 0xff) as u8])
}

#[cfg(any(windows, test))]
fn find_owner_pid(
    rows: &[(SocketAddr, SocketAddr, u32)],
    client: SocketAddr,
    server: SocketAddr,
) -> Option<u32> {
    rows.iter()
        .find(|(local, remote, _)| same_endpoint(*local, client) && same_endpoint(*remote, server))
        .map(|(_, _, pid)| *pid)
}

#[cfg(windows)]
mod platform {
    use super::{find_owner_pid, windows_port, Owner};
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
    use windows_sys::Win32::Foundation::{
        CloseHandle, ERROR_INSUFFICIENT_BUFFER, HANDLE, NO_ERROR,
    };
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCPROW_OWNER_PID, TCP_TABLE_OWNER_PID_ALL,
    };
    use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};
    use windows_sys::Win32::Security::{
        EqualSid, GetTokenInformation, TokenUser, TOKEN_QUERY, TOKEN_USER,
    };
    use windows_sys::Win32::System::Threading::{
        GetCurrentProcess, GetCurrentProcessId, OpenProcess, OpenProcessToken,
        PROCESS_QUERY_LIMITED_INFORMATION,
    };

    /// The table for one family as raw bytes (u32-aligned).
    fn table(family: u16) -> Result<Vec<u32>, String> {
        let mut size: u32 = 0;
        for _ in 0..4 {
            let mut buffer = vec![0u32; (size as usize).div_ceil(4).max(1)];
            let mut length = (buffer.len() * 4) as u32;
            // SAFETY: `buffer` has `length` writable bytes.
            let status = unsafe {
                GetExtendedTcpTable(
                    buffer.as_mut_ptr().cast(),
                    &mut length,
                    0,
                    u32::from(family),
                    TCP_TABLE_OWNER_PID_ALL,
                    0,
                )
            };
            if status == NO_ERROR {
                return Ok(buffer);
            }
            if status != ERROR_INSUFFICIENT_BUFFER {
                return Err(format!("GetExtendedTcpTable failed ({status})"));
            }
            size = length + length / 4 + 1024;
        }
        Err("the TCP table kept growing".to_string())
    }

    fn rows(family: u16) -> Result<Vec<(SocketAddr, SocketAddr, u32)>, String> {
        let buffer = table(family)?;
        let count = buffer[0] as usize;
        // SAFETY: the table is `dwNumEntries` followed by that many rows;
        // the API filled `buffer` with exactly that structure.
        unsafe {
            let first = buffer.as_ptr().add(1).cast::<u8>();
            if family == AF_INET {
                let rows = std::slice::from_raw_parts(first.cast::<MIB_TCPROW_OWNER_PID>(), count);
                Ok(rows
                    .iter()
                    .map(|row| {
                        (
                            SocketAddr::new(
                                IpAddr::V4(Ipv4Addr::from(row.dwLocalAddr.to_ne_bytes())),
                                windows_port(row.dwLocalPort),
                            ),
                            SocketAddr::new(
                                IpAddr::V4(Ipv4Addr::from(row.dwRemoteAddr.to_ne_bytes())),
                                windows_port(row.dwRemotePort),
                            ),
                            row.dwOwningPid,
                        )
                    })
                    .collect())
            } else {
                let rows = std::slice::from_raw_parts(first.cast::<MIB_TCP6ROW_OWNER_PID>(), count);
                Ok(rows
                    .iter()
                    .map(|row| {
                        (
                            SocketAddr::new(
                                IpAddr::V6(Ipv6Addr::from(row.ucLocalAddr)),
                                windows_port(row.dwLocalPort),
                            ),
                            SocketAddr::new(
                                IpAddr::V6(Ipv6Addr::from(row.ucRemoteAddr)),
                                windows_port(row.dwRemotePort),
                            ),
                            row.dwOwningPid,
                        )
                    })
                    .collect())
            }
        }
    }

    /// The `TOKEN_USER` of a process handle, in a buffer that also holds
    /// the SID it points to (so the buffer must stay alive while it is used).
    fn token_user(process: HANDLE) -> Option<Vec<u64>> {
        // SAFETY: plain Win32 calls; the token handle is closed before
        // returning, the buffer is sized by the first call.
        unsafe {
            let mut token: HANDLE = std::ptr::null_mut();
            if OpenProcessToken(process, TOKEN_QUERY, &mut token) == 0 {
                return None;
            }
            let mut needed = 0u32;
            GetTokenInformation(token, TokenUser, std::ptr::null_mut(), 0, &mut needed);
            let mut buffer = vec![0u64; (needed as usize).div_ceil(8).max(1)];
            let ok = GetTokenInformation(
                token,
                TokenUser,
                buffer.as_mut_ptr().cast(),
                (buffer.len() * 8) as u32,
                &mut needed,
            ) != 0;
            CloseHandle(token);
            if !ok {
                return None;
            }
            // The SID pointer points into this heap buffer, which moves with
            // the Vec without being copied.
            Some(buffer)
        }
    }

    fn same_user(pid: u32) -> Owner {
        // SAFETY: as in `token_user`; the process handle is closed.
        unsafe {
            if pid == GetCurrentProcessId() {
                return Owner::SameUser;
            }
            let Some(mut own) = token_user(GetCurrentProcess()) else {
                return Owner::OtherUser;
            };
            let process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if process.is_null() {
                // Access denied: another user's (or a protected) process.
                return Owner::OtherUser;
            }
            let other = token_user(process);
            CloseHandle(process);
            let Some(mut other) = other else {
                return Owner::OtherUser;
            };
            let own_sid = (*own.as_mut_ptr().cast::<TOKEN_USER>()).User.Sid;
            let other_sid = (*other.as_mut_ptr().cast::<TOKEN_USER>()).User.Sid;
            if EqualSid(own_sid, other_sid) != 0 {
                Owner::SameUser
            } else {
                Owner::OtherUser
            }
        }
    }

    pub fn lookup(local: SocketAddr, peer: SocketAddr) -> Result<Owner, String> {
        let family = match peer {
            SocketAddr::V4(_) => AF_INET,
            SocketAddr::V6(_) => AF_INET6,
        };
        let rows = rows(family)?;
        Ok(match find_owner_pid(&rows, peer, local) {
            // pid 0 (idle) and 4 (System) own no user socket.
            Some(pid) if pid > 4 => same_user(pid),
            Some(_) => Owner::OtherUser,
            None => Owner::NotFound,
        })
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
mod platform {
    use super::Owner;
    use std::net::SocketAddr;

    pub fn lookup(_local: SocketAddr, _peer: SocketAddr) -> Result<Owner, String> {
        Err("no peer lookup on this platform".to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr, TcpListener, TcpStream};

    #[test]
    fn decisions_fail_open_only_on_lookup_errors() {
        let guard = PeerGuard::from_self_test(Ok(()));
        assert_eq!(guard.decide(Ok(Owner::SameUser)), Verdict::Allow);
        assert_eq!(guard.decide(Ok(Owner::OtherUser)), Verdict::Reject);
        assert_eq!(guard.decide(Err("EMFILE".into())), Verdict::Allow);
        assert_eq!(guard.decide(Err("again".into())), Verdict::Allow);
        // A socket the table does not show must not lock the browser out.
        assert_eq!(guard.decide(Ok(Owner::NotFound)), Verdict::Allow);
        let status = guard.status();
        assert_eq!(status["mode"], "same-user");
        assert_eq!(status["rejected"], 1);
        assert_eq!(status["lookup_errors"], 3);
        assert_eq!(
            status["last_lookup_error"], "EMFILE",
            "the first error is kept"
        );

        // A mechanism that failed its self-test is reported and not used.
        let open = PeerGuard::from_self_test(Err("no /proc".into()));
        assert_eq!(open.decide(Ok(Owner::OtherUser)), Verdict::Allow);
        assert_eq!(open.status()["mode"], "unrestricted");
        assert_eq!(open.status()["detail"], "no /proc");
    }

    /// Real kernel output: the first two rows are a loopback connection
    /// (client 127.0.0.1:40012 -> 127.0.0.1:1080, uid 1000, and the server
    /// side, uid 1001), on a little-endian machine.
    const PROC_TCP: &str = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:9C4C 0100007F:0438 01 00000000:00000000 00:00000000 00000000  1000        0 54165785 1 0000000000000000 20 4 30 10 -1
   1: 0100007F:0438 0100007F:9C4C 01 00000000:00000000 00:00000000 00000000  1001        0 54165786 1 0000000000000000 20 4 30 10 -1
   2: 00000000:0438 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1001        0 54165700 1 0000000000000000 100 0 0 10 0
";

    const PROC_TCP6: &str = "  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000000000000000000001000000:9C4D 00000000000000000000000001000000:0438 01 00000000:00000000 00:00000000 00000000  1002        0 1 1 0000000000000000 20 4 30 10 -1
   1: 0000000000000000FFFF00000100007F:9C4E 0000000000000000FFFF00000100007F:0438 01 00000000:00000000 00:00000000 00000000  1003        0 1 1 0000000000000000 20 4 30 10 -1
";

    #[test]
    fn proc_net_tcp_is_parsed_in_native_byte_order() {
        if cfg!(target_endian = "big") {
            return; // the fixtures were captured on a little-endian machine
        }
        let server = SocketAddr::from((Ipv4Addr::LOCALHOST, 1080));
        let client = SocketAddr::from((Ipv4Addr::LOCALHOST, 40012));
        assert_eq!(find_proc_uid(PROC_TCP, client, server), Some(1000));
        // The server side of the same connection is a different row.
        assert_eq!(find_proc_uid(PROC_TCP, server, client), Some(1001));
        assert_eq!(
            find_proc_uid(
                PROC_TCP,
                SocketAddr::from((Ipv4Addr::LOCALHOST, 40013)),
                server
            ),
            None
        );

        let v6_server = SocketAddr::from((Ipv6Addr::LOCALHOST, 1080));
        let v6_client = SocketAddr::from((Ipv6Addr::LOCALHOST, 40013));
        assert_eq!(find_proc_uid(PROC_TCP6, v6_client, v6_server), Some(1002));
        // A v4-mapped row matches the IPv4 addresses it carries.
        let mapped_client = SocketAddr::from((Ipv4Addr::LOCALHOST, 40014));
        assert_eq!(find_proc_uid(PROC_TCP6, mapped_client, server), Some(1003));
        assert_eq!(parse_proc_address("0100007F"), None);
        assert_eq!(parse_proc_address("XYZ0007F:0438"), None);
    }

    #[test]
    fn windows_ports_are_network_order_in_the_low_word() {
        // 1080 = 0x0438, stored as bytes 04 38 in memory: 0x3804 on a
        // little-endian machine.
        assert_eq!(windows_port(u32::from_ne_bytes([0x04, 0x38, 0, 0])), 1080);
        let server = SocketAddr::from((Ipv4Addr::LOCALHOST, 1080));
        let client = SocketAddr::from((Ipv4Addr::LOCALHOST, 40012));
        let rows = [(server, client, 10), (client, server, 20)];
        assert_eq!(find_owner_pid(&rows, client, server), Some(20));
        assert_eq!(find_owner_pid(&rows, client, client), None);
    }

    #[test]
    fn pcblist_records_are_parsed() {
        use pcblist::*;
        // Header, one PCB (inpcb + socket + an unrelated record), trailer.
        let mut buffer = vec![0u8; XINPGEN_LEN];
        buffer[..4].copy_from_slice(&(XINPGEN_LEN as u32).to_ne_bytes());
        let mut inpcb = vec![0u8; 104];
        inpcb[..4].copy_from_slice(&104u32.to_ne_bytes());
        inpcb[4..8].copy_from_slice(&XSO_INPCB.to_ne_bytes());
        inpcb[INP_FPORT..INP_FPORT + 2].copy_from_slice(&1080u16.to_be_bytes());
        inpcb[INP_LPORT..INP_LPORT + 2].copy_from_slice(&40012u16.to_be_bytes());
        inpcb[INP_VFLAG] = INP_IPV4;
        inpcb[INP_FADDR + 12..INP_FADDR + 16].copy_from_slice(&[127, 0, 0, 1]);
        inpcb[INP_LADDR + 12..INP_LADDR + 16].copy_from_slice(&[127, 0, 0, 1]);
        buffer.extend_from_slice(&inpcb);
        let mut socket = vec![0u8; 116]; // padded to 120 below
        socket[..4].copy_from_slice(&116u32.to_ne_bytes());
        socket[4..8].copy_from_slice(&XSO_SOCKET.to_ne_bytes());
        socket[SO_UID..SO_UID + 4].copy_from_slice(&501u32.to_ne_bytes());
        buffer.extend_from_slice(&socket);
        buffer.extend_from_slice(&[0u8; 4]);
        let mut other = vec![0u8; 32];
        other[..4].copy_from_slice(&32u32.to_ne_bytes());
        other[4..8].copy_from_slice(&0x20u32.to_ne_bytes());
        buffer.extend_from_slice(&other);
        let mut trailer = vec![0u8; XINPGEN_LEN];
        trailer[..4].copy_from_slice(&(XINPGEN_LEN as u32).to_ne_bytes());
        buffer.extend_from_slice(&trailer);
        let pcbs = parse(&buffer).unwrap();
        assert_eq!(
            pcbs,
            vec![(
                SocketAddr::from((Ipv4Addr::LOCALHOST, 40012)),
                SocketAddr::from((Ipv4Addr::LOCALHOST, 1080)),
                501
            )]
        );
        // A record shorter than the fields read is a layout error.
        let mut short = buffer[..XINPGEN_LEN].to_vec();
        let mut tiny = vec![0u8; 40];
        tiny[..4].copy_from_slice(&40u32.to_ne_bytes());
        tiny[4..8].copy_from_slice(&XSO_INPCB.to_ne_bytes());
        short.extend_from_slice(&tiny);
        assert!(parse(&short).is_err());
        assert!(parse(&[1, 2]).is_err());
    }

    /// The real mechanism of this platform finds this process's own client
    /// sockets (IPv4 and IPv6) as belonging to this user, never confuses
    /// them with the server side, and reports a connection that does not
    /// exist as not found. Also prints the cost of one lookup.
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    #[test]
    fn own_connections_are_found_as_this_user() {
        for bind in ["127.0.0.1:0", "[::1]:0"] {
            let Ok(listener) = TcpListener::bind(bind) else {
                eprintln!("skipping {bind}: not available");
                continue;
            };
            let server = listener.local_addr().unwrap();
            let _client = TcpStream::connect(server).unwrap();
            let (_accepted, peer) = listener.accept().unwrap();
            assert_eq!(lookup(server, peer).unwrap(), Owner::SameUser, "{bind}");
            let bogus = SocketAddr::new(peer.ip(), peer.port().wrapping_add(1).max(1));
            assert_eq!(lookup(server, bogus).unwrap(), Owner::NotFound, "{bind}");

            let rounds = 50;
            let started = std::time::Instant::now();
            for _ in 0..rounds {
                lookup(server, peer).unwrap();
            }
            eprintln!(
                "peer lookup ({MECHANISM}, {bind}): {:?} per connection",
                started.elapsed() / rounds
            );
        }
        assert!(
            PeerGuard::global().enforced(),
            "{}",
            PeerGuard::global().status()
        );
    }
}
