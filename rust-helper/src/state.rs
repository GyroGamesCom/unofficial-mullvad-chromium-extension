use serde::{Deserialize, Serialize};
use std::fs;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::PathBuf;
use std::sync::OnceLock;

pub const APP_NAME: &str = "MullvadBrowserVPN";
static PROFILE: OnceLock<String> = OnceLock::new();

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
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
    #[serde(default)]
    pub public_key: Option<String>,
    #[serde(default)]
    pub latency_ms: Option<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct BridgeInfo {
    #[serde(default)]
    pub hostname: String,
    #[serde(default)]
    pub ipv4: String,
    #[serde(default)]
    pub port: u16,
    #[serde(default)]
    pub cipher: String,
    #[serde(default)]
    pub password: String,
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
    #[serde(default)]
    pub bridge: Option<BridgeInfo>,
    #[serde(default)]
    pub obfuscation: Option<String>,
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

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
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
}

pub fn base_dir() -> PathBuf {
    if let Ok(path) = std::env::var("MULLVAD_BRIDGE_STATE_DIR") {
        return PathBuf::from(path);
    }
    dirs::data_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join(APP_NAME)
}

pub fn set_profile(id: &str) -> Result<(), String> {
    let valid = !id.is_empty()
        && id.len() <= 64
        && id
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || character == '-' || character == '_');
    if !valid {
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
    PROFILE.get().cloned().unwrap_or_else(|| "default".to_string())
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

pub fn state_file() -> PathBuf {
    state_dir().join("state.json")
}

pub fn app_device_file() -> PathBuf {
    state_dir().join("app-device.json")
}

pub fn app_device_lock_file() -> PathBuf {
    base_dir().join("app-device.lock")
}

/// A cross-profile lock for the shared Mullvad desktop-app device key.
pub struct AppDeviceLock {
    path: PathBuf,
    pid: u32,
}

impl AppDeviceLock {
    pub fn acquire(profile: &str) -> Result<Self, String> {
        let base = base_dir();
        fs::create_dir_all(&base)
            .map_err(|error| format!("Could not create the state directory: {error}"))?;
        let path = app_device_lock_file();
        let pid = std::process::id();

        for _ in 0..2 {
            match OpenOptions::new().write(true).create_new(true).open(&path) {
                Ok(mut file) => {
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::PermissionsExt;
                        let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));
                    }
                    let _ = writeln!(file, "{pid}");
                    let _ = writeln!(file, "{profile}");
                    let _ = file.flush();
                    return Ok(Self { path, pid });
                }
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                    let owner = fs::read_to_string(&path).ok().and_then(|contents| {
                        contents
                            .lines()
                            .next()?
                            .trim()
                            .parse::<u32>()
                            .ok()
                    });
                    if let Some(owner_pid) = owner {
                        if process_alive(owner_pid) {
                            return Err(
                                "Another Brave profile is already using the Mullvad desktop app device. Disconnect it first."
                                    .to_string(),
                            );
                        }
                    }
                    let _ = fs::remove_file(&path);
                }
                Err(error) => {
                    return Err(format!("Could not create the app-device lock: {error}"));
                }
            }
        }

        Err("Could not lock the Mullvad desktop app device. Try again.".to_string())
    }
}

impl Drop for AppDeviceLock {
    fn drop(&mut self) {
        if let Ok(contents) = fs::read_to_string(&self.path) {
            if contents
                .lines()
                .next()
                .and_then(|line| line.trim().parse::<u32>().ok())
                == Some(self.pid)
            {
                let _ = fs::remove_file(&self.path);
            }
        }
    }
}

#[cfg(unix)]
fn process_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    unsafe { libc::kill(pid as libc::pid_t, 0) == 0 }
}

#[cfg(not(unix))]
fn process_alive(_pid: u32) -> bool {
    false
}

pub fn relay_cache_file() -> PathBuf {
    // Relay data is public and can be shared by all profiles.
    base_dir().join("relays.json")
}

pub fn app_device_source() -> PathBuf {
    PathBuf::from("/etc/mullvad-vpn/device.json")
}

pub fn load_state() -> State {
    match fs::read_to_string(state_file()) {
        Ok(raw) => serde_json::from_str(&raw).unwrap_or_default(),
        Err(_) => State::default(),
    }
}

pub fn save_state(state: &State) -> std::io::Result<()> {
    let dir = state_dir();
    fs::create_dir_all(&dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o700));
    }
    let tmp = dir.join("state.json.tmp");
    let raw = serde_json::to_string_pretty(state).unwrap_or_else(|_| "{}".to_string());
    fs::write(&tmp, raw)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
    }
    fs::rename(&tmp, state_file())
}

pub fn mask_account(account: &str) -> String {
    if account.len() >= 4 {
        format!("**** {}", &account[account.len() - 4..])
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

#[cfg(test)]
mod tests {
    #[test]
    fn app_device_lock_is_exclusive() {
        let dir = std::env::temp_dir().join(format!(
            "mullvad-browser-lock-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::env::set_var("MULLVAD_BRIDGE_STATE_DIR", &dir);

        let first = super::AppDeviceLock::acquire("profile-one").expect("first lock");
        let second = super::AppDeviceLock::acquire("profile-two");
        assert!(second.is_err(), "a second profile must not get the lock");

        drop(first);
        let third = super::AppDeviceLock::acquire("profile-three").expect("lock after release");
        drop(third);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
