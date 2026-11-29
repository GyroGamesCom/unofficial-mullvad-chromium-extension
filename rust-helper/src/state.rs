use serde::{Deserialize, Serialize};
use std::fs;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

pub const APP_NAME: &str = "MullvadBrowserVPN";
/// Per-profile copy of the Mullvad desktop app's device (see app_device.rs).
pub const APP_DEVICE_FILE: &str = "app-device.json";
static PROFILE: OnceLock<String> = OnceLock::new();

#[derive(Clone, Serialize, Deserialize, Default)]
pub struct Device {
    #[serde(default)]
    pub id: Option<String>,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub private_key: String,
    #[serde(default)]
    pub public_key: Option<String>,
    #[serde(default)]
    pub ipv4_address: Option<String>,
    #[serde(default)]
    pub ipv6_address: Option<String>,
    #[serde(default)]
    pub created: Option<String>,
    #[serde(default)]
    pub source: Option<String>,
    #[serde(default)]
    pub source_mtime: Option<f64>,
    /// This device is also used by another computer: it was sent from here
    /// with "Send this device to another computer", or imported here.
    #[serde(default, skip_serializing_if = "is_false")]
    pub shared: bool,
    /// This device was created by another computer's helper and imported
    /// here. Logging out only forgets it locally: revoking it would cut off
    /// the computer it came from.
    #[serde(default, skip_serializing_if = "is_false")]
    pub imported: bool,
    /// An imported device that is a Mullvad desktop app's device on the
    /// computer it came from (sent from app-device mode). The app there
    /// replaces its key on its own, which ends the use here; only used for
    /// wording.
    #[serde(default, skip_serializing_if = "is_false")]
    pub desktop_app: bool,
}

fn is_false(value: &bool) -> bool {
    !*value
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct RelayInfo {
    #[serde(default)]
    pub hostname: String,
    #[serde(default)]
    pub country: Option<String>,
    #[serde(default)]
    pub city: Option<String>,
    #[serde(default)]
    pub location: Option<String>,
    #[serde(default)]
    pub ipv4: Option<String>,
    /// The relay's IPv6 address (`ipv6_addr_in`), used when the connection
    /// to it goes over IPv6.
    #[serde(default)]
    pub ipv6: Option<String>,
    #[serde(default)]
    pub public_key: Option<String>,
    #[serde(default)]
    pub latency_ms: Option<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Connection {
    #[serde(default)]
    pub proxy_port: u16,
    #[serde(default)]
    pub relay: Option<RelayInfo>,
    #[serde(default)]
    pub entry_relay: Option<RelayInfo>,
    #[serde(default)]
    pub multihop: bool,
    // Files written while Shadowsocks went through bridges also have a
    // `bridge` object here; it is ignored when they are read.
    #[serde(default)]
    pub obfuscation: Option<String>,
    /// Address family of the connection to the first relay
    /// (`"ipv4"` / `"ipv6"`). Absent in files written by older helpers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ip_version: Option<String>,
    /// Whether the tunnel carries IPv6 (the device has an IPv6 address).
    #[serde(default)]
    pub tunnel_ipv6: bool,
    #[serde(default)]
    pub started_at: Option<String>,
    #[serde(default)]
    pub pid: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct LocationChoice {
    #[serde(default = "default_auto")]
    pub country: String,
    #[serde(default = "default_auto")]
    pub city: String,
}

fn default_auto() -> String {
    "auto".to_string()
}

#[derive(Clone, Serialize, Deserialize, Default)]
pub struct State {
    #[serde(default)]
    pub account_number: Option<String>,
    #[serde(default)]
    pub access_token: Option<String>,
    #[serde(default)]
    pub token_expiry: Option<String>,
    #[serde(default)]
    pub device: Option<Device>,
    #[serde(default)]
    pub device_source: Option<String>,
    #[serde(default)]
    pub last_location: Option<LocationChoice>,
    #[serde(default)]
    pub last_error: Option<String>,
    #[serde(default)]
    pub connection: Option<Connection>,
    #[serde(default)]
    pub app_device_imported_at: Option<String>,
    #[serde(default)]
    pub last_connection: Option<serde_json::Value>,
    /// Where the secrets of this state are kept: `"file"` (inline here) or
    /// `"credential-store"`. Absent in files written by older helpers. See
    /// `secrets.rs`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secrets_location: Option<String>,
    /// Revision of the secrets, shared with the credential-store entry.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secrets_rev: Option<u64>,
}

/// What `Debug` prints instead of a secret: whether one is set, never its
/// value.
pub(crate) fn redacted<T>(value: &Option<T>) -> &'static str {
    if value.is_some() {
        "Some(<redacted>)"
    } else {
        "None"
    }
}

// `Device` and `State` hold the WireGuard private key, the account number
// and the access token. Their `Debug` output is written by hand so that a
// `{:?}` in a log line can never print one of them.
impl std::fmt::Debug for Device {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Device")
            .field("id", &self.id)
            .field("name", &self.name)
            .field(
                "private_key",
                &if self.private_key.is_empty() {
                    ""
                } else {
                    "<redacted>"
                },
            )
            .field("public_key", &self.public_key)
            .field("ipv4_address", &self.ipv4_address)
            .field("ipv6_address", &self.ipv6_address)
            .field("created", &self.created)
            .field("source", &self.source)
            .field("source_mtime", &self.source_mtime)
            .field("shared", &self.shared)
            .field("imported", &self.imported)
            .finish()
    }
}

impl std::fmt::Debug for State {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("State")
            .field("account_number", &redacted(&self.account_number))
            .field("access_token", &redacted(&self.access_token))
            .field("token_expiry", &self.token_expiry)
            .field("device", &self.device)
            .field("device_source", &self.device_source)
            .field("last_location", &self.last_location)
            .field("last_error", &self.last_error)
            .field("connection", &self.connection)
            .field("app_device_imported_at", &self.app_device_imported_at)
            .field("secrets_location", &self.secrets_location)
            .field("secrets_rev", &self.secrets_rev)
            .finish_non_exhaustive()
    }
}

/// The per-user state directory:
///
/// - macOS: `~/Library/Application Support/MullvadBrowserVPN`
/// - Linux: `$XDG_DATA_HOME/MullvadBrowserVPN` (`~/.local/share/...`)
/// - Windows: `%LOCALAPPDATA%\MullvadBrowserVPN`. The local, not the roaming,
///   application data folder: the fallback copy of the device keys must
///   never be synchronised to other computers with a roaming profile.
///
/// `MULLVAD_BRIDGE_STATE_DIR` overrides it (development, tests).
pub fn base_dir() -> PathBuf {
    if let Ok(path) = std::env::var("MULLVAD_BRIDGE_STATE_DIR") {
        return PathBuf::from(path);
    }
    let data = if cfg!(windows) {
        dirs::data_local_dir()
    } else {
        dirs::data_dir()
    };
    data.unwrap_or_else(|| PathBuf::from(".")).join(APP_NAME)
}

/// Written to `base_dir()` when a browser starts the helper for an
/// extension. The installers delete it and wait for it to appear again, to
/// confirm that the loaded extension reached the helper. It holds only the
/// calling extension's origin, which is public and fixed by the manifest key:
/// no time, profile, account or browsing data.
pub const EXTENSION_SEEN_FILE: &str = "extension-seen";

/// `chrome-extension://<32 letters a-p>/`, the origin Chromium passes as the
/// first argument when it starts a native messaging host.
pub fn is_extension_origin(arg: &str) -> bool {
    arg.strip_prefix("chrome-extension://")
        .and_then(|rest| rest.strip_suffix('/'))
        .is_some_and(|id| id.len() == 32 && id.bytes().all(|byte| (b'a'..=b'p').contains(&byte)))
}

/// Record that the browser started this helper for `origin` (see
/// [`EXTENSION_SEEN_FILE`]). Does nothing for any other argument, and
/// nothing when `base` does not exist (the installer creates it); never
/// fails the helper. Returns whether the marker was written.
pub fn record_extension_seen(base: &Path, origin: &str) -> bool {
    if !is_extension_origin(origin) || !base.is_dir() {
        return false;
    }
    let path = base.join(EXTENSION_SEEN_FILE);
    let temporary = base.join(format!("{EXTENSION_SEEN_FILE}.tmp"));
    let written = fs::write(&temporary, format!("{origin}\n"))
        .and_then(|()| fs::rename(&temporary, &path))
        .is_ok();
    if !written {
        let _ = fs::remove_file(&temporary);
    }
    written
}

/// A browser profile id is used as a directory name, so only a short,
/// path-safe alphabet is accepted.
pub fn is_valid_profile_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id.chars().all(|character| {
            character.is_ascii_alphanumeric() || character == '-' || character == '_'
        })
}

pub fn set_profile(id: &str) -> Result<(), String> {
    if !is_valid_profile_id(id) {
        return Err("Invalid browser profile id.".to_string());
    }
    if let Some(existing) = PROFILE.get() {
        if existing == id {
            return Ok(());
        }
        return Err("This helper is already bound to another browser profile.".to_string());
    }
    let _ = PROFILE.set(id.to_string());
    Ok(())
}

pub fn profile_id() -> String {
    PROFILE
        .get()
        .cloned()
        .unwrap_or_else(|| "default".to_string())
}

pub fn state_dir() -> PathBuf {
    let base = base_dir();
    let profile = profile_id();
    if profile == "default" {
        base
    } else {
        base.join("profiles").join(profile)
    }
}

pub fn app_device_file() -> PathBuf {
    state_dir().join(APP_DEVICE_FILE)
}

pub fn app_device_lock_file() -> PathBuf {
    base_dir().join("app-device.lock")
}

/// A cross-profile lock for the shared Mullvad desktop-app device key.
///
/// The lock is an exclusive lock on `app-device.lock`, held for as long as
/// this value lives: `flock` on the whole file on Unix (advisory, so the
/// file stays readable), and on Windows `LockFileEx` on one byte far beyond
/// the file's content (see [`APP_DEVICE_LOCK_BYTE`]), because a Windows
/// byte-range lock is mandatory: a whole-file lock would make the owner
/// details unreadable to everyone but the owner's handle. The operating system releases it when the process
/// ends, so a crashed helper never leaves a stale lock behind and there is
/// no "is the owner still alive?" takeover that two helpers could race
/// through. The file itself is never deleted (deleting a locked file would
/// let a third process lock a new file of the same name); it only records
/// the owner's pid and profile for diagnostics, and the pid on its first
/// line also keeps helpers older than 0.11 (which used `create_new` plus a
/// liveness check) away while this one holds the lock.
pub struct AppDeviceLock {
    _file: fs::File,
}

/// Windows: the byte of `app-device.lock` that is locked. Every helper
/// locks the same byte, so the lock is exactly as exclusive as a whole-file
/// lock, while the owner details at the start of the file stay readable.
/// Locking beyond the end of a file is allowed and allocates nothing.
/// 0.16.0 locked the whole range (`File::try_lock`), which contains this
/// byte, so a 0.16.0 helper and this one still exclude each other.
#[cfg(windows)]
const APP_DEVICE_LOCK_BYTE: u64 = 1 << 30;

/// Take the app-device lock on `file` without waiting.
#[cfg(not(windows))]
fn try_lock_app_device(file: &fs::File) -> Result<(), fs::TryLockError> {
    file.try_lock()
}

#[cfg(windows)]
fn try_lock_app_device(file: &fs::File) -> Result<(), fs::TryLockError> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Foundation::ERROR_LOCK_VIOLATION;
    use windows_sys::Win32::Storage::FileSystem::{
        LockFileEx, LOCKFILE_EXCLUSIVE_LOCK, LOCKFILE_FAIL_IMMEDIATELY,
    };
    use windows_sys::Win32::System::IO::OVERLAPPED;

    let mut overlapped = OVERLAPPED::default();
    overlapped.Anonymous.Anonymous.Offset = APP_DEVICE_LOCK_BYTE as u32;
    overlapped.Anonymous.Anonymous.OffsetHigh = (APP_DEVICE_LOCK_BYTE >> 32) as u32;
    // SAFETY: the handle is open for as long as `file` is borrowed, and the
    // handle is synchronous (std opens files without FILE_FLAG_OVERLAPPED),
    // so the call completes before it returns and `overlapped` only needs
    // to live until then.
    let locked = unsafe {
        LockFileEx(
            file.as_raw_handle() as _,
            LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY,
            0,
            1,
            0,
            &mut overlapped,
        )
    };
    if locked != 0 {
        return Ok(());
    }
    let error = std::io::Error::last_os_error();
    match error.raw_os_error() {
        // Held through another handle (this process or another one).
        Some(code) if code == ERROR_LOCK_VIOLATION as i32 => Err(fs::TryLockError::WouldBlock),
        _ => Err(fs::TryLockError::Error(error)),
    }
}

impl AppDeviceLock {
    pub fn acquire(profile: &str) -> Result<Self, String> {
        let base = base_dir();
        fs::create_dir_all(&base)
            .map_err(|error| format!("Could not create the state directory: {error}"))?;
        let path = app_device_lock_file();
        let mut options = OpenOptions::new();
        options.read(true).write(true).create(true).truncate(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options
            .open(&path)
            .map_err(|error| format!("Could not create the app-device lock: {error}"))?;
        match try_lock_app_device(&file) {
            Ok(()) => {}
            Err(fs::TryLockError::WouldBlock) => {
                return Err(
                    "Another browser profile is already using the Mullvad desktop app device. Disconnect it first."
                        .to_string(),
                );
            }
            Err(fs::TryLockError::Error(error)) => {
                return Err(format!(
                    "Could not lock the Mullvad desktop app device: {error}"
                ));
            }
        }
        // Owner details for diagnostics (and for older helpers, see above).
        let _ = file.set_len(0);
        let _ = writeln!(file, "{}", std::process::id());
        let _ = writeln!(file, "{profile}");
        let _ = file.flush();
        Ok(Self { _file: file })
    }
}

#[cfg(unix)]
pub(crate) fn process_alive(pid: u32) -> bool {
    // A value that does not fit a positive pid_t would name a process
    // group (or every process) in kill(2).
    let Ok(pid) = libc::pid_t::try_from(pid) else {
        return false;
    };
    if pid <= 0 {
        return false;
    }
    // SAFETY: signal 0 only checks whether the process exists.
    unsafe { libc::kill(pid, 0) == 0 }
}

/// Whether `pid` names a running process. A process this user may not
/// query (another user's, or a protected one) counts as alive, so the lock
/// is never taken over by mistake.
#[cfg(windows)]
pub(crate) fn process_alive(pid: u32) -> bool {
    use windows_sys::Win32::Foundation::{
        CloseHandle, GetLastError, ERROR_ACCESS_DENIED, STILL_ACTIVE,
    };
    use windows_sys::Win32::System::Threading::{
        GetExitCodeProcess, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
    };
    if pid == 0 {
        return false;
    }
    // SAFETY: plain Win32 calls; the handle is closed before returning.
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle.is_null() {
            return GetLastError() == ERROR_ACCESS_DENIED;
        }
        let mut code = 0u32;
        let ok = GetExitCodeProcess(handle, &mut code) != 0;
        CloseHandle(handle);
        !ok || code == STILL_ACTIVE as u32
    }
}

#[cfg(not(any(unix, windows)))]
pub(crate) fn process_alive(_pid: u32) -> bool {
    false
}

pub fn relay_cache_file() -> PathBuf {
    // Relay data is public and can be shared by all profiles.
    base_dir().join("relays.json")
}

/// The Mullvad daemon's device file (`<settings dir>/device.json`, see
/// `mullvad-paths` in the Mullvad app). Root-only on macOS and Linux. On
/// Windows it lives in the SYSTEM account's profile and the running
/// service holds it open without sharing, so it cannot be read there (see
/// `app_device::SUPPORTED`).
pub fn app_device_source() -> PathBuf {
    if cfg!(windows) {
        let system_root = std::env::var_os("SystemRoot")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
        system_root
            .join(r"System32\config\systemprofile\AppData\Local")
            .join("Mullvad VPN")
            .join("device.json")
    } else {
        PathBuf::from("/etc/mullvad-vpn/device.json")
    }
}

/// The outcome of reading `state.json`.
#[derive(Debug)]
pub enum StateFile {
    /// No file: a fresh profile.
    Missing,
    Loaded(Box<State>),
    /// The file exists but cannot be used. It must never be mistaken for an
    /// empty state: that would make the helper "forget" (and then delete)
    /// the secrets it points to. `kept_as` names the copy set aside.
    Damaged {
        reason: String,
        kept_as: Option<String>,
    },
}

/// Suffix of a `state.json` that could not be parsed and was set aside. It
/// carries no timestamp or other identifying detail.
pub const CORRUPT_SUFFIX: &str = "corrupt";

/// Read a state file. A file that exists but cannot be read or parsed is
/// reported as [`StateFile::Damaged`]; an unparsable one is renamed to
/// `state.json.corrupt` (or `.corrupt.1` ... `.corrupt.9` when older copies
/// are kept already) so it can be inspected and is not overwritten by the
/// next save. The host reads and writes state through `secrets::Vault`,
/// which keeps the secrets out of this file.
pub fn read_state_file(path: &Path) -> StateFile {
    let raw = match fs::read(path) {
        Ok(raw) => raw,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return StateFile::Missing,
        Err(error) => {
            return StateFile::Damaged {
                reason: format!("the state file could not be read ({})", error.kind()),
                kept_as: None,
            }
        }
    };
    match serde_json::from_slice::<State>(&raw) {
        Ok(state) => StateFile::Loaded(Box::new(state)),
        Err(error) => {
            // Only the category goes into the message: serde's text can
            // quote parts of the file, which may be secrets.
            let reason = format!(
                "the state file is damaged ({:?} error at line {})",
                error.classify(),
                error.line()
            );
            let kept_as = set_aside(path);
            StateFile::Damaged { reason, kept_as }
        }
    }
}

/// Rename a damaged file out of the way. Returns the new file name.
fn set_aside(path: &Path) -> Option<String> {
    let name = path.file_name()?.to_string_lossy().into_owned();
    let dir = path.parent()?;
    let candidates = std::iter::once(format!("{name}.{CORRUPT_SUFFIX}"))
        .chain((1..=9).map(|index| format!("{name}.{CORRUPT_SUFFIX}.{index}")));
    let mut last = None;
    for candidate in candidates {
        let target = dir.join(&candidate);
        last = Some((target.clone(), candidate.clone()));
        if !target.exists() {
            return match fs::rename(path, &target) {
                Ok(()) => Some(candidate),
                Err(error) => {
                    log::error!("could not set the damaged state file aside: {error}");
                    None
                }
            };
        }
    }
    // Every slot is taken: replace the newest one.
    let (target, candidate) = last?;
    rename_replacing(path, &target).ok().map(|()| candidate)
}

/// Read a state file; anything but a parsable file yields the default
/// state. Only for tests and tools: the host uses [`read_state_file`].
#[cfg(test)]
pub fn load_state_from(path: &Path) -> State {
    match read_state_file(path) {
        StateFile::Loaded(state) => *state,
        _ => State::default(),
    }
}

/// Remove temporary files that an earlier helper process left behind when
/// it stopped between writing and renaming them (`state.json.<pid>.tmp`,
/// `app-device.json.<pid>.tmp`). They may hold secrets. Files of a process
/// that is still running are left alone. Returns how many were removed.
pub fn cleanup_stale_temp_files(dir: &Path) -> usize {
    let Ok(entries) = fs::read_dir(dir) else {
        return 0;
    };
    let own = std::process::id();
    let mut removed = 0;
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let Some(pid) = stale_temp_pid(&name) else {
            continue;
        };
        if pid == own || process_alive(pid) {
            continue;
        }
        if fs::remove_file(entry.path()).is_ok() {
            removed += 1;
        }
    }
    if removed > 0 {
        log::info!("removed {removed} leftover temporary file(s)");
    }
    removed
}

/// The pid in a temporary file name written by [`write_private_file`] for
/// one of the files holding secrets, if `name` is one.
fn stale_temp_pid(name: &str) -> Option<u32> {
    let rest = ["state.json.", "app-device.json."]
        .iter()
        .find_map(|prefix| name.strip_prefix(prefix))?;
    let pid = rest.strip_suffix(".tmp")?;
    if pid.is_empty() || !pid.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    pid.parse().ok()
}

/// Write `state.json` into `dir` (0700) atomically with 0600 permissions.
pub fn save_state_in(dir: &Path, state: &State) -> std::io::Result<()> {
    let raw = serde_json::to_string_pretty(state).unwrap_or_else(|_| "{}".to_string());
    write_private_file(&dir.join("state.json"), raw.as_bytes())
}

/// Atomically replace `path` with `contents`: the parent directory is
/// created with 0700, the file gets 0600 before it is renamed into place.
///
/// On Windows there are no Unix modes. The files live in the user's
/// `%LOCALAPPDATA%`, whose inherited ACL grants access only to the user,
/// SYSTEM and Administrators (the same set that can read a 0600 file on
/// Unix: the user and root), so the defaults are kept. The rename replaces
/// the old file (`MoveFileExW` with `MOVEFILE_REPLACE_EXISTING`); it is
/// retried briefly because a virus scanner or indexer may hold the file.
pub fn write_private_file(path: &Path, contents: &[u8]) -> std::io::Result<()> {
    let dir = path
        .parent()
        .ok_or_else(|| std::io::Error::other("path has no parent directory"))?;
    fs::create_dir_all(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
    }
    // A per-process name: helpers of different browser profiles share
    // files such as the relay cache.
    let mut tmp_name = path.file_name().unwrap_or_default().to_os_string();
    tmp_name.push(format!(".{}.tmp", std::process::id()));
    let tmp = dir.join(tmp_name);
    {
        let mut options = OpenOptions::new();
        options.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&tmp)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(fs::Permissions::from_mode(0o600))?;
        }
        file.write_all(contents)?;
        file.sync_all()?;
    }
    let result = rename_replacing(&tmp, path);
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

#[cfg(not(windows))]
fn rename_replacing(from: &Path, to: &Path) -> std::io::Result<()> {
    fs::rename(from, to)
}

#[cfg(windows)]
fn rename_replacing(from: &Path, to: &Path) -> std::io::Result<()> {
    let mut attempt = 0;
    loop {
        match fs::rename(from, to) {
            Err(error) if attempt < 10 && error.kind() == std::io::ErrorKind::PermissionDenied => {
                attempt += 1;
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            result => return result,
        }
    }
}

pub fn mask_account(account: &str) -> String {
    // Count characters, not bytes: slicing by byte index panics on input
    // that is not ASCII.
    let count = account.chars().count();
    if count >= 4 {
        let tail: String = account.chars().skip(count - 4).collect();
        format!("**** {tail}")
    } else {
        "****".to_string()
    }
}

pub fn normalize_account(input: &str) -> Result<String, String> {
    let account: String = input
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .collect();
    if account.len() < 9 || account.len() > 20 || !account.chars().all(|c| c.is_ascii_digit()) {
        return Err("Enter the account number from the Mullvad app (9-20 digits).".to_string());
    }
    Ok(account)
}

/// Shared state directory for unit tests.
///
/// `MULLVAD_BRIDGE_STATE_DIR` is process-global and tests run in parallel, so
/// every test that relies on `base_dir()` must use this one directory instead
/// of setting the variable itself.
#[cfg(test)]
pub(crate) fn test_base_dir() -> PathBuf {
    static DIR: OnceLock<PathBuf> = OnceLock::new();
    DIR.get_or_init(|| {
        let dir = std::env::temp_dir().join(format!("mullvad-browser-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create test state dir");
        std::env::set_var("MULLVAD_BRIDGE_STATE_DIR", &dir);
        dir
    })
    .clone()
}

/// A fresh, empty directory for a single test.
#[cfg(test)]
pub(crate) fn unique_test_dir(name: &str) -> PathBuf {
    use std::sync::atomic::{AtomicUsize, Ordering};
    static COUNTER: AtomicUsize = AtomicUsize::new(0);
    let dir = test_base_dir().join(format!("{name}-{}", COUNTER.fetch_add(1, Ordering::SeqCst)));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create unique test dir");
    dir
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extension_origin_is_recognised() {
        let origin = "chrome-extension://aaolifkkkdpecbiijoajdaeoijiiagek/";
        assert!(is_extension_origin(origin));
        for other in [
            "--version",
            "--parent-window=0",
            "chrome-extension://aaolifkkkdpecbiijoajdaeoijiiagek",
            "chrome-extension://aaolifkkkdpecbiijoajdaeoijiiagez/",
            "chrome-extension://short/",
            "chrome-extension://../../../../etc/passwdaaaaaaaaaaaaaa/",
            "https://example.com/",
            "",
        ] {
            assert!(!is_extension_origin(other), "{other:?}");
        }
    }

    #[test]
    fn extension_seen_marker_holds_only_the_origin() {
        let dir = unique_test_dir("extension-seen");
        let marker = dir.join(EXTENSION_SEEN_FILE);
        let origin = "chrome-extension://aaolifkkkdpecbiijoajdaeoijiiagek/";

        // Manual runs (and anything else) leave no marker.
        assert!(!record_extension_seen(&dir, "--version"));
        assert!(!marker.exists());
        // A missing state directory is not created.
        assert!(!record_extension_seen(&dir.join("missing"), origin));
        assert!(!dir.join("missing").exists());

        assert!(record_extension_seen(&dir, origin));
        assert_eq!(fs::read_to_string(&marker).unwrap(), format!("{origin}\n"));
        // Written again on every start (the installer deletes it first),
        // with the same content: nothing that changes per start.
        fs::remove_file(&marker).unwrap();
        assert!(record_extension_seen(&dir, origin));
        assert!(record_extension_seen(&dir, origin));
        assert_eq!(fs::read_to_string(&marker).unwrap(), format!("{origin}\n"));
        assert!(!dir.join(format!("{EXTENSION_SEEN_FILE}.tmp")).exists());
    }

    /// The lock tests share `app-device.lock` in the shared test directory.
    static LOCK_TEST: parking_lot::Mutex<()> = parking_lot::Mutex::new(());

    #[test]
    fn app_device_lock_is_exclusive() {
        let base = test_base_dir();
        let _guard = LOCK_TEST.lock();
        assert_eq!(base_dir(), base);

        let first = AppDeviceLock::acquire("profile-one").expect("first lock");
        let second = AppDeviceLock::acquire("profile-two");
        assert!(second.is_err(), "a second profile must not get the lock");
        let owner = fs::read_to_string(app_device_lock_file()).unwrap();
        assert_eq!(
            owner.lines().next(),
            Some(std::process::id().to_string().as_str()),
            "the owner's pid is on the first line, for older helpers"
        );
        // Readable through another handle while the lock is held, also on
        // Windows, where a byte-range lock is mandatory.
        assert_eq!(owner.lines().nth(1), Some("profile-one"));

        drop(first);
        let third = AppDeviceLock::acquire("profile-three").expect("lock after release");
        drop(third);
        // The file stays (deleting it would reopen the takeover race); only
        // the lock on it is released.
        assert!(app_device_lock_file().exists());
        AppDeviceLock::acquire("profile-four").expect("lock again");
    }

    #[test]
    fn a_leftover_lock_file_without_a_lock_is_free() {
        // Before 0.11 a crashed helper left a pid file behind, and two
        // helpers could both "take over" such a stale file. The OS lock has
        // no stale state: a file nobody holds a lock on is simply free, and
        // of many concurrent takers exactly one wins.
        test_base_dir();
        let _guard = LOCK_TEST.lock();
        fs::write(app_device_lock_file(), "999999999\nold-profile\n").unwrap();
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(8));
        let winners: Vec<_> = (0..8)
            .map(|index| {
                let barrier = barrier.clone();
                std::thread::spawn(move || {
                    barrier.wait();
                    AppDeviceLock::acquire(&format!("p{index}")).ok()
                })
            })
            .collect::<Vec<_>>()
            .into_iter()
            .map(|thread| thread.join().unwrap())
            .collect();
        assert_eq!(winners.iter().filter(|lock| lock.is_some()).count(), 1);
    }

    #[test]
    fn own_process_is_alive_and_a_bogus_pid_is_not() {
        assert!(process_alive(std::process::id()));
        assert!(!process_alive(0));
        // Far above any real pid limit (Linux: 2^22, macOS: 99998,
        // Windows: multiples of 4 below 2^32 are possible but this one
        // is not a multiple of 4).
        assert!(!process_alive(u32::MAX - 2));
    }

    #[test]
    fn daemon_device_file_follows_the_platform() {
        let source = app_device_source();
        assert!(source.ends_with("device.json"));
        if cfg!(windows) {
            assert!(source.to_string_lossy().contains("Mullvad VPN"));
        } else {
            assert_eq!(source, PathBuf::from("/etc/mullvad-vpn/device.json"));
        }
    }

    #[test]
    fn mask_account_keeps_last_four_digits() {
        assert_eq!(mask_account("1234567890123456"), "**** 3456");
        assert_eq!(mask_account("1234"), "**** 1234");
        assert_eq!(mask_account("123"), "****");
        assert_eq!(mask_account(""), "****");
    }

    #[test]
    fn mask_account_does_not_panic_on_multibyte_input() {
        // Only normalized (ASCII digit) accounts reach this today, but the
        // function must be char-boundary safe on any input.
        assert_eq!(
            mask_account("ab\u{20ac}\u{20ac}"),
            "**** ab\u{20ac}\u{20ac}"
        );
        assert_eq!(mask_account("1\u{20ac}234"), "**** \u{20ac}234");
        assert_eq!(mask_account("\u{20ac}\u{20ac}\u{20ac}"), "****");
    }

    #[test]
    fn normalize_account_strips_spaces_and_dashes() {
        assert_eq!(
            normalize_account(" 1234 5678-9012 3456 ").unwrap(),
            "1234567890123456"
        );
        assert_eq!(normalize_account("123456789").unwrap(), "123456789");
        assert_eq!(
            normalize_account("12345678901234567890").unwrap(),
            "12345678901234567890"
        );
    }

    #[test]
    fn normalize_account_rejects_bad_input() {
        for input in [
            "",
            "12345678",              // too short
            "123456789012345678901", // too long
            "1234abcd56789",
            "1234_5678_9012",
            "\u{0661}\u{0662}\u{0663}\u{0664}\u{0665}\u{0666}\u{0667}\u{0668}\u{0669}", // non-ASCII digits
        ] {
            assert!(normalize_account(input).is_err(), "accepted {input:?}");
        }
    }

    #[test]
    fn profile_ids_are_path_safe() {
        for ok in ["default", "Profile_1", "abc-DEF-123", &"a".repeat(64)] {
            assert!(is_valid_profile_id(ok), "rejected {ok:?}");
        }
        for bad in [
            "",
            "../etc",
            "a/b",
            "a b",
            ".",
            "profile.1",
            &"a".repeat(65),
        ] {
            assert!(!is_valid_profile_id(bad), "accepted {bad:?}");
        }
    }

    #[test]
    fn state_round_trips_through_disk() {
        let dir = unique_test_dir("roundtrip");
        let state = State {
            account_number: Some("1234567890123456".to_string()),
            access_token: Some("token".to_string()),
            device: Some(Device {
                id: Some("device-id".to_string()),
                name: Some("Test Device".to_string()),
                private_key: "cHJpdmF0ZQ==".to_string(),
                ipv4_address: Some("10.0.0.2/32".to_string()),
                ..Device::default()
            }),
            last_location: Some(LocationChoice {
                country: "xx".to_string(),
                city: "yyy".to_string(),
            }),
            connection: Some(Connection {
                proxy_port: 41000,
                multihop: true,
                relay: Some(RelayInfo {
                    hostname: "xx-yyy-wg-001".to_string(),
                    ipv4: Some("203.0.113.1".to_string()),
                    ..RelayInfo::default()
                }),
                ..Connection::default()
            }),
            ..State::default()
        };
        save_state_in(&dir, &state).expect("save");
        let leftovers: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .filter_map(Result::ok)
            .filter(|entry| entry.file_name().to_string_lossy().ends_with(".tmp"))
            .collect();
        assert!(leftovers.is_empty(), "temp file left behind");

        let loaded = load_state_from(&dir.join("state.json"));
        assert_eq!(
            serde_json::to_value(&loaded).unwrap(),
            serde_json::to_value(&state).unwrap()
        );
    }

    #[cfg(unix)]
    #[test]
    fn saved_state_is_private() {
        use std::os::unix::fs::PermissionsExt;
        let dir = unique_test_dir("perms");
        save_state_in(&dir, &State::default()).expect("save");
        let file_mode = fs::metadata(dir.join("state.json"))
            .unwrap()
            .permissions()
            .mode();
        let dir_mode = fs::metadata(&dir).unwrap().permissions().mode();
        assert_eq!(file_mode & 0o777, 0o600);
        assert_eq!(dir_mode & 0o777, 0o700);
    }

    #[test]
    fn missing_state_is_missing_and_corrupt_state_is_set_aside() {
        let dir = unique_test_dir("corrupt");
        let path = dir.join("state.json");
        assert!(matches!(read_state_file(&path), StateFile::Missing));

        fs::write(&path, "{\"account_number\": \"1234567890123456\", oops").unwrap();
        match read_state_file(&path) {
            StateFile::Damaged { reason, kept_as } => {
                assert_eq!(kept_as.as_deref(), Some("state.json.corrupt"));
                assert!(!reason.contains("1234567890123456"), "{reason}");
            }
            other => panic!("not reported as damaged: {other:?}"),
        }
        assert!(!path.exists(), "the damaged file is moved out of the way");
        let kept = fs::read_to_string(dir.join("state.json.corrupt")).unwrap();
        assert!(kept.contains("oops"), "the damaged file is kept as it was");

        // A second damaged file does not replace the first copy.
        fs::write(&path, "{\"secrets_rev\": \"x\"}").unwrap();
        match read_state_file(&path) {
            StateFile::Damaged { kept_as, .. } => {
                assert_eq!(kept_as.as_deref(), Some("state.json.corrupt.1"))
            }
            other => panic!("not reported as damaged: {other:?}"),
        }
        assert!(fs::read_to_string(dir.join("state.json.corrupt"))
            .unwrap()
            .contains("oops"));
    }

    #[test]
    fn stale_temp_files_are_removed_but_live_ones_are_not() {
        let dir = unique_test_dir("tmp-cleanup");
        let own = std::process::id();
        // A pid far above any real limit is not running.
        let dead = u32::MAX - 2;
        for name in [
            format!("state.json.{dead}.tmp"),
            format!("app-device.json.{dead}.tmp"),
            format!("state.json.{own}.tmp"),
            "state.json.abc.tmp".to_string(),
            format!("relays.json.{dead}.tmp"),
            "state.json".to_string(),
        ] {
            fs::write(dir.join(name), "x").unwrap();
        }
        assert_eq!(cleanup_stale_temp_files(&dir), 2);
        let mut left: Vec<String> = fs::read_dir(&dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        left.sort();
        let mut expected = vec![
            format!("state.json.{own}.tmp"),
            "state.json.abc.tmp".to_string(),
            format!("relays.json.{dead}.tmp"),
            "state.json".to_string(),
        ];
        expected.sort();
        assert_eq!(left, expected);
        assert_eq!(stale_temp_pid("state.json.12.tmp"), Some(12));
        assert_eq!(stale_temp_pid("state.json..tmp"), None);
        assert_eq!(stale_temp_pid("state.json.12.tmp.x"), None);
    }

    #[test]
    fn debug_output_never_contains_secrets() {
        let state = State {
            account_number: Some("1234567890123456".to_string()),
            access_token: Some("secret-access-token".to_string()),
            device: Some(Device {
                private_key: "cHJpdmF0ZS1rZXktYnl0ZXM=".to_string(),
                public_key: Some("cHVibGlj".to_string()),
                ..Device::default()
            }),
            ..State::default()
        };
        let text = format!("{state:?} {:#?}", state.device);
        for secret in [
            "1234567890123456",
            "secret-access-token",
            "cHJpdmF0ZS1rZXktYnl0ZXM=",
        ] {
            assert!(!text.contains(secret), "{text}");
        }
        assert!(text.contains("<redacted>"));
        assert!(text.contains("cHVibGlj"), "public data stays visible");
    }

    #[test]
    fn older_state_files_with_missing_fields_still_load() {
        let dir = unique_test_dir("partial");
        fs::write(
            dir.join("state.json"),
            r#"{"account_number":"123456789","last_location":{},"unknown_field":1}"#,
        )
        .unwrap();
        let state = load_state_from(&dir.join("state.json"));
        assert_eq!(state.account_number.as_deref(), Some("123456789"));
        let location = state.last_location.expect("location");
        assert_eq!(location.country, "auto");
        assert_eq!(location.city, "auto");
    }
}
