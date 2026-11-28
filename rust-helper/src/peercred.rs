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
//! - **macOS**: libproc. The `net.inet.tcp.pcblist_n` sysctl that
//!   `netstat` reads shows an unentitled process only its own sockets, so
//!   the helper looks through the socket descriptors of this user's
//!   processes instead (see `platform` below).
//! - **Windows**: `GetExtendedTcpTable(TCP_TABLE_OWNER_PID_ALL)` gives the
//!   client socket's owning process; its token user is compared with this
//!   process's token user (`EqualSid`).
//!
//! Every lookup reads the current tables; nothing is cached but a guess of
//! which process to look at first. The mechanism is checked once per
//! process ([`PeerGuard::global`]): a short-lived child process (this
//! executable, see [`run_probe_if_requested`]) connects to a throwaway
//! listener, and the lookup must find that socket, owned by *another*
//! process, as this user's. If it does not, the mechanism is considered
//! broken, the per-connection lookup is skipped and the proxy stays open
//! to every local process, reported through `diagnose`, rather than taking
//! the browser offline.

use parking_lot::Mutex;
use serde_json::{json, Value};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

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
    "libproc-socket-fds"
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
    /// - No such socket (usually: the client has already closed it): allowed
    ///   and counted as a lookup error. Refusing it would gain nothing, and
    ///   a table that hid sockets would cut the user's own browser off.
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
                    let error =
                        "the connecting socket was not found (closed by its client?)".to_string();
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

/// The environment variable that turns this executable into the
/// self-test's probe: it holds the loopback address to connect to.
pub const PROBE_ENV: &str = "MULLVAD_BROWSER_PEER_PROBE";

/// How long the self-test waits for its probe to connect.
const PROBE_TIMEOUT: Duration = Duration::from_secs(10);

/// If this process was started as the self-test's probe, connect to the
/// given loopback address, hold the connection until stdin closes (the
/// parent closes it, or exits) and exit. Returns at once otherwise. Call
/// it first thing in `main`, before anything else touches stdin/stdout.
pub fn run_probe_if_requested() {
    let Some(target) = std::env::var_os(PROBE_ENV) else {
        return;
    };
    let target = target
        .to_str()
        .and_then(|text| text.parse::<SocketAddr>().ok());
    let Some(target) = target.filter(|address| address.ip().is_loopback()) else {
        std::process::exit(2);
    };
    let Ok(stream) = TcpStream::connect_timeout(&target, PROBE_TIMEOUT) else {
        std::process::exit(3);
    };
    // Never outlive the self-test by much, whatever happens to stdin.
    std::thread::spawn(|| {
        std::thread::sleep(PROBE_TIMEOUT * 3);
        std::process::exit(4);
    });
    let _ = std::io::Read::read_to_end(&mut std::io::stdin(), &mut Vec::new());
    drop(stream);
    std::process::exit(0);
}

/// Start this executable as a probe that connects to `address`.
fn spawn_probe(address: SocketAddr) -> Result<Child, String> {
    let exe = std::env::current_exe().map_err(|error| format!("self-test: {error}"))?;
    let mut command = Command::new(exe);
    // Under `cargo test` the executable is the test binary: run only the
    // test that hands over to the probe.
    if cfg!(test) {
        command.args(["peer_probe_child", "--nocapture", "--test-threads=1"]);
    }
    command
        .env(PROBE_ENV, address.to_string())
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        // CREATE_NO_WINDOW
        command.creation_flags(0x0800_0000);
    }
    command
        .spawn()
        .map_err(|error| format!("self-test: could not start the probe: {error}"))
}

/// A connection from a child process to a listener of ours: the child, our
/// side of the connection and the child's address. Dropping the child's
/// stdin (or the `Probe`) lets it exit.
struct Probe {
    child: Child,
    _server: TcpStream,
    listener: SocketAddr,
    peer: SocketAddr,
}

impl Probe {
    fn start() -> Result<Self, String> {
        let listener =
            TcpListener::bind("127.0.0.1:0").map_err(|error| format!("self-test: {error}"))?;
        let address = listener
            .local_addr()
            .map_err(|error| format!("self-test: {error}"))?;
        listener
            .set_nonblocking(true)
            .map_err(|error| format!("self-test: {error}"))?;
        let mut child = spawn_probe(address)?;
        let started = Instant::now();
        let accepted = loop {
            match listener.accept() {
                Ok(accepted) => break Ok(accepted),
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {}
                Err(error) => break Err(format!("self-test accept: {error}")),
            }
            if let Ok(Some(status)) = child.try_wait() {
                break Err(format!("self-test: the probe exited early ({status})"));
            }
            if started.elapsed() > PROBE_TIMEOUT {
                break Err("self-test: the probe did not connect in time".to_string());
            }
            std::thread::sleep(Duration::from_millis(5));
        };
        match accepted {
            Ok((server, peer)) => Ok(Self {
                child,
                _server: server,
                listener: address,
                peer,
            }),
            Err(error) => {
                let _ = child.kill();
                let _ = child.wait();
                Err(error)
            }
        }
    }

    /// Let the child exit and reap it.
    fn finish(mut self) {
        drop(self.child.stdin.take());
        if !matches!(self.child.try_wait(), Ok(Some(_))) {
            let started = Instant::now();
            while started.elapsed() < Duration::from_secs(5) {
                if let Ok(Some(_)) = self.child.try_wait() {
                    return;
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            let _ = self.child.kill();
        }
        let _ = self.child.wait();
    }
}

impl Drop for Probe {
    fn drop(&mut self) {
        // Only reached when `finish` was not called (a panic in a test).
        if let Ok(None) = self.child.try_wait() {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

/// Check that the lookup attributes a socket held by *another* process (a
/// child of this one) to this user. A lookup that only ever finds this
/// process's own sockets proves nothing: macOS, for one, shows a process
/// its own sockets in tables that hide everybody else's.
fn self_test() -> Result<(), String> {
    let probe = Probe::start()?;
    let result = lookup(probe.listener, probe.peer);
    probe.finish();
    match result? {
        Owner::SameUser => Ok(()),
        other => Err(format!(
            "the self-test did not find a child process's connection as this user's ({other:?})"
        )),
    }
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
// macOS: libproc, the socket descriptors of this user's processes
// ---------------------------------------------------------------------------

/// `struct socket_fdinfo` of `<sys/proc_info.h>` (`PROC_PIDFDSOCKETINFO`),
/// the fields of a TCP socket. Offsets checked against the SDK headers
/// (arm64 and x86_64 have the same layout).
#[cfg(any(target_os = "macos", test))]
mod fdinfo {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

    /// `PROC_PIDFDSOCKETINFO_SIZE`.
    pub const SIZE: usize = 792;
    /// `psi.soi_kind`; `SOCKINFO_TCP` is 2.
    pub const SOI_KIND: usize = 256;
    pub const SOCKINFO_TCP: i32 = 2;
    // `psi.soi_proto.pri_tcp.tcpsi_ini` (`struct in_sockinfo`) and
    // `tcpsi_state`.
    pub const INSI_FPORT: usize = 264;
    pub const INSI_LPORT: usize = 268;
    pub const INSI_VFLAG: usize = 288;
    pub const INSI_FADDR: usize = 296;
    pub const INSI_LADDR: usize = 312;
    pub const TCPSI_STATE: usize = 344;
    pub const INI_IPV4: u8 = 0x1;
    pub const INI_IPV6: u8 = 0x2;
    /// `TSI_S_ESTABLISHED`.
    pub const ESTABLISHED: i32 = 4;

    /// A TCP socket: local and foreign address and the TCP state.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct TcpSocket {
        pub local: SocketAddr,
        pub foreign: SocketAddr,
        pub state: i32,
    }

    fn i32_at(buffer: &[u8], offset: usize) -> Option<i32> {
        Some(i32::from_ne_bytes(
            buffer.get(offset..offset + 4)?.try_into().ok()?,
        ))
    }

    /// `insi_lport`/`insi_fport` are `int`s holding the network-order port.
    fn port_at(buffer: &[u8], offset: usize) -> Option<u16> {
        Some(u16::from_be(i32_at(buffer, offset)? as u16))
    }

    fn address_at(buffer: &[u8], offset: usize, vflag: u8) -> Option<IpAddr> {
        let bytes: [u8; 16] = buffer.get(offset..offset + 16)?.try_into().ok()?;
        if vflag & INI_IPV4 != 0 {
            // struct in4in6_addr: 12 bytes of padding, then the address.
            Some(IpAddr::V4(Ipv4Addr::new(
                bytes[12], bytes[13], bytes[14], bytes[15],
            )))
        } else if vflag & INI_IPV6 != 0 {
            Some(IpAddr::V6(Ipv6Addr::from(bytes)))
        } else {
            None
        }
    }

    /// The TCP socket described by a `socket_fdinfo`, `None` for any other
    /// kind of socket.
    pub fn parse(buffer: &[u8]) -> Option<TcpSocket> {
        if buffer.len() < SIZE || i32_at(buffer, SOI_KIND)? != SOCKINFO_TCP {
            return None;
        }
        let vflag = buffer[INSI_VFLAG];
        Some(TcpSocket {
            local: SocketAddr::new(
                address_at(buffer, INSI_LADDR, vflag)?,
                port_at(buffer, INSI_LPORT)?,
            ),
            foreign: SocketAddr::new(
                address_at(buffer, INSI_FADDR, vflag)?,
                port_at(buffer, INSI_FPORT)?,
            ),
            state: i32_at(buffer, TCPSI_STATE)?,
        })
    }
}

/// macOS 27 (and possibly earlier releases) shows a process without
/// Apple's private `com.apple.private.network.statistics` entitlement only
/// its *own* sockets in `net.inet.tcp.pcblist_n`, so the table `netstat`
/// reads cannot attribute another process's socket. libproc can: the
/// kernel lets a process list the descriptors of every process with the
/// same effective uid (`PROC_PIDLISTFDS`, `PROC_PIDFDSOCKETINFO`) and
/// refuses those of other users with `EPERM`. So the owner is found by
/// elimination:
///
/// - the client socket is held by a process of this user: same user;
/// - it is held by none of them, every one of them could be read, and the
///   connection is still established on the helper's side: another user's
///   (or root's) process holds it;
/// - the connection is no longer established: the client is gone (not
///   found, nothing to decide);
/// - a process of this user could not be read: undetermined (an error).
#[cfg(target_os = "macos")]
mod platform {
    use super::fdinfo::{self, TcpSocket};
    use super::{same_endpoint, Owner};
    use std::net::SocketAddr;
    use std::sync::atomic::{AtomicI32, Ordering};

    /// `<sys/proc_info.h>`.
    const PROC_UID_ONLY: u32 = 4;
    const PROC_PIDFDSOCKETINFO: libc::c_int = 3;

    /// The process that held the last client socket found. Browsers open
    /// their connections from one network process, so it is asked first;
    /// a wrong guess only costs the full scan.
    static LAST_OWNER: AtomicI32 = AtomicI32::new(0);

    fn errno() -> i32 {
        std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
    }

    fn clear_errno() {
        // SAFETY: __error returns this thread's errno location.
        unsafe { *libc::__error() = 0 };
    }

    /// The pids of this user's processes (effective uid).
    fn same_user_pids() -> Result<Vec<i32>, String> {
        // SAFETY: geteuid has no preconditions.
        let uid = unsafe { libc::geteuid() };
        for _ in 0..4 {
            // SAFETY: size query with a null buffer.
            let size = unsafe { libc::proc_listpids(PROC_UID_ONLY, uid, std::ptr::null_mut(), 0) };
            if size <= 0 {
                return Err(format!(
                    "proc_listpids: {}",
                    std::io::Error::last_os_error()
                ));
            }
            let mut pids = vec![0i32; size as usize / 4 + 64];
            // SAFETY: `pids` has the given number of writable bytes.
            let bytes = unsafe {
                libc::proc_listpids(
                    PROC_UID_ONLY,
                    uid,
                    pids.as_mut_ptr().cast(),
                    (pids.len() * 4) as libc::c_int,
                )
            };
            if bytes <= 0 {
                return Err(format!(
                    "proc_listpids: {}",
                    std::io::Error::last_os_error()
                ));
            }
            let count = bytes as usize / 4;
            if count < pids.len() {
                pids.truncate(count);
                pids.retain(|pid| *pid > 0);
                return Ok(pids);
            }
        }
        Err("the process list kept growing".to_string())
    }

    /// The descriptors of a process: `Ok(None)` if it has exited, `Err`
    /// with the errno if it may not be read.
    fn descriptors(pid: i32) -> Result<Option<Vec<libc::proc_fdinfo>>, i32> {
        let mut capacity = 256usize;
        loop {
            let mut fds = vec![
                libc::proc_fdinfo {
                    proc_fd: 0,
                    proc_fdtype: 0,
                };
                capacity
            ];
            let size = (capacity * std::mem::size_of::<libc::proc_fdinfo>()) as libc::c_int;
            clear_errno();
            // SAFETY: `fds` has `size` writable bytes.
            let bytes = unsafe {
                libc::proc_pidinfo(pid, libc::PROC_PIDLISTFDS, 0, fds.as_mut_ptr().cast(), size)
            };
            if bytes <= 0 {
                return match errno() {
                    // Exited, or a zombie without descriptors.
                    0 | libc::ESRCH => Ok(None),
                    error => Err(error),
                };
            }
            if bytes < size {
                fds.truncate(bytes as usize / std::mem::size_of::<libc::proc_fdinfo>());
                return Ok(Some(fds));
            }
            if capacity >= 1 << 20 {
                return Err(libc::E2BIG);
            }
            capacity *= 4;
        }
    }

    /// The TCP socket behind descriptor `fd` of `pid`, if it is one.
    fn tcp_socket(pid: i32, fd: i32) -> Result<Option<TcpSocket>, i32> {
        let mut buffer = [0u64; fdinfo::SIZE / 8];
        clear_errno();
        // SAFETY: `buffer` has SIZE writable bytes.
        let bytes = unsafe {
            libc::proc_pidfdinfo(
                pid,
                fd,
                PROC_PIDFDSOCKETINFO,
                buffer.as_mut_ptr().cast(),
                fdinfo::SIZE as libc::c_int,
            )
        };
        if bytes as usize != fdinfo::SIZE {
            return match errno() {
                // The process may not be read after all.
                libc::EPERM => Err(libc::EPERM),
                // Closed or exited in the meantime.
                _ => Ok(None),
            };
        }
        // SAFETY: plain bytes of the initialised buffer.
        let bytes: &[u8] =
            unsafe { std::slice::from_raw_parts(buffer.as_ptr().cast(), fdinfo::SIZE) };
        Ok(fdinfo::parse(bytes))
    }

    /// What one scan found.
    #[derive(Default)]
    struct Scan {
        /// A process of this user holds the client socket.
        owner: Option<i32>,
        /// The state of the helper's side of the connection.
        server_state: Option<i32>,
        /// Processes of this user that could not be read, and why.
        unreadable: usize,
        last_errno: i32,
    }

    impl Scan {
        /// Look through one process. Returns true once the client socket
        /// is found.
        fn process(&mut self, pid: i32, own_pid: i32, local: SocketAddr, peer: SocketAddr) -> bool {
            let fds = match descriptors(pid) {
                Ok(Some(fds)) => fds,
                Ok(None) => return false,
                Err(error) => {
                    self.unreadable += 1;
                    self.last_errno = error;
                    return false;
                }
            };
            for fd in fds {
                if fd.proc_fdtype != libc::PROX_FDTYPE_SOCKET as u32 {
                    continue;
                }
                let socket = match tcp_socket(pid, fd.proc_fd) {
                    Ok(Some(socket)) => socket,
                    Ok(None) => continue,
                    Err(error) => {
                        self.unreadable += 1;
                        self.last_errno = error;
                        return false;
                    }
                };
                if same_endpoint(socket.local, peer) && same_endpoint(socket.foreign, local) {
                    self.owner = Some(pid);
                    return true;
                }
                if pid == own_pid
                    && same_endpoint(socket.local, local)
                    && same_endpoint(socket.foreign, peer)
                {
                    self.server_state = Some(socket.state);
                }
            }
            false
        }
    }

    pub fn lookup(local: SocketAddr, peer: SocketAddr) -> Result<Owner, String> {
        let own_pid = std::process::id() as i32;
        let hint = LAST_OWNER.load(Ordering::Relaxed);
        if hint > 0 && Scan::default().process(hint, own_pid, local, peer) {
            return Ok(Owner::SameUser);
        }
        // Two full passes: a process that forked and exited between the
        // process list and the scan may have handed the socket on.
        let mut scan = Scan::default();
        for _ in 0..2 {
            scan = Scan::default();
            for pid in same_user_pids()? {
                if scan.process(pid, own_pid, local, peer) {
                    LAST_OWNER.store(pid, Ordering::Relaxed);
                    return Ok(Owner::SameUser);
                }
            }
        }
        if scan.server_state != Some(fdinfo::ESTABLISHED) {
            // The client closed (or never had) this connection.
            return Ok(Owner::NotFound);
        }
        if scan.unreadable > 0 {
            return Err(format!(
                "{} process(es) of this user could not be inspected ({})",
                scan.unreadable,
                std::io::Error::from_raw_os_error(scan.last_errno)
            ));
        }
        Ok(Owner::OtherUser)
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
    use std::net::{Ipv4Addr, Ipv6Addr};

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

        // A mechanism that failed its self-test is reported and not used:
        // no lookup, nothing counted.
        let open = PeerGuard::from_self_test(Err("no /proc".into()));
        assert_eq!(open.decide(Ok(Owner::OtherUser)), Verdict::Allow);
        let local = SocketAddr::from((Ipv4Addr::LOCALHOST, 1));
        assert_eq!(open.check(local, local), Verdict::Allow);
        assert_eq!(open.status()["mode"], "unrestricted");
        assert_eq!(open.status()["detail"], "no /proc");
        assert_eq!(open.status()["lookup_errors"], 0);
        assert_eq!(open.status()["last_lookup_error"], Value::Null);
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
    fn socket_fdinfo_is_parsed() {
        use fdinfo::*;
        let mut buffer = vec![0u8; SIZE];
        buffer[SOI_KIND..SOI_KIND + 4].copy_from_slice(&SOCKINFO_TCP.to_ne_bytes());
        // Ports: network-order u16 values stored in `int`s.
        let port = |value: u16| i32::from(u16::from_ne_bytes(value.to_be_bytes()));
        buffer[INSI_LPORT..INSI_LPORT + 4].copy_from_slice(&port(40012).to_ne_bytes());
        buffer[INSI_FPORT..INSI_FPORT + 4].copy_from_slice(&port(1080).to_ne_bytes());
        buffer[INSI_VFLAG] = INI_IPV4;
        buffer[INSI_LADDR + 12..INSI_LADDR + 16].copy_from_slice(&[127, 0, 0, 1]);
        buffer[INSI_FADDR + 12..INSI_FADDR + 16].copy_from_slice(&[127, 0, 0, 2]);
        buffer[TCPSI_STATE..TCPSI_STATE + 4].copy_from_slice(&ESTABLISHED.to_ne_bytes());
        assert_eq!(
            parse(&buffer),
            Some(TcpSocket {
                local: SocketAddr::from((Ipv4Addr::LOCALHOST, 40012)),
                foreign: SocketAddr::from((Ipv4Addr::new(127, 0, 0, 2), 1080)),
                state: ESTABLISHED,
            })
        );
        buffer[INSI_VFLAG] = INI_IPV6;
        buffer[INSI_LADDR..INSI_LADDR + 16].copy_from_slice(&Ipv6Addr::LOCALHOST.octets());
        buffer[INSI_FADDR..INSI_FADDR + 16].copy_from_slice(&Ipv6Addr::LOCALHOST.octets());
        let socket = parse(&buffer).unwrap();
        assert_eq!(socket.local, SocketAddr::from((Ipv6Addr::LOCALHOST, 40012)));
        // Not a TCP socket, unknown family, short buffer.
        buffer[INSI_VFLAG] = 0;
        assert_eq!(parse(&buffer), None);
        buffer[SOI_KIND..SOI_KIND + 4].copy_from_slice(&1i32.to_ne_bytes());
        assert_eq!(parse(&buffer), None);
        assert_eq!(parse(&buffer[..100]), None);
    }

    /// Not a test: the entry point of the self-test's probe when the test
    /// binary is started as one (see `spawn_probe`). Returns at once in a
    /// normal test run.
    #[test]
    fn peer_probe_child() {
        run_probe_if_requested();
    }

    /// The property the self-test relies on, checked directly: a socket
    /// held by a *different* process (a child) is found as this user's.
    /// A lookup that sees only this process's own sockets (as the macOS
    /// TCP table does for unentitled processes) fails here. On macOS, where
    /// "another user" is concluded by elimination, a connection whose
    /// client has gone must come out as "not found" instead.
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    #[test]
    fn child_process_connections_are_found_as_this_user() {
        let probe = Probe::start().unwrap();
        let started = Instant::now();
        let owner = lookup(probe.listener, probe.peer).unwrap();
        let first = started.elapsed();
        assert_eq!(owner, Owner::SameUser);
        let rounds = 20;
        let started = Instant::now();
        for _ in 0..rounds {
            assert_eq!(lookup(probe.listener, probe.peer).unwrap(), Owner::SameUser);
        }
        let repeated = started.elapsed() / rounds;
        // A connection nobody has: the full scan of every process.
        let bogus = SocketAddr::new(probe.peer.ip(), probe.peer.port().wrapping_add(1).max(1));
        let started = Instant::now();
        assert_eq!(lookup(probe.listener, bogus).unwrap(), Owner::NotFound);
        eprintln!(
            "child peer lookup ({MECHANISM}): first {first:?}, then {repeated:?}, miss {:?}",
            started.elapsed()
        );
        let (listener, peer) = (probe.listener, probe.peer);
        let server = probe._server.try_clone().unwrap();
        probe.finish();
        // The client side is closed; give the FIN a moment to arrive.
        std::thread::sleep(Duration::from_millis(50));
        if cfg!(target_os = "macos") {
            assert_eq!(lookup(listener, peer).unwrap(), Owner::NotFound);
        }
        drop(server);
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
