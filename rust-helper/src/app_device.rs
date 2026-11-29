use crate::state::{self, Device};
use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::Value;
use std::path::Path;
use std::time::Duration;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret};

/// Whether app-device mode (sharing the desktop app's device key) can work
/// on this platform. On Windows the daemon keeps `device.json` in the
/// SYSTEM profile and holds it open with an exclusive share mode for as
/// long as the service runs (`DeviceCacher::file_options` in the Mullvad
/// app), so not even an elevated process can read it without stopping the
/// service. The mode is therefore not offered there.
pub const SUPPORTED: bool = !cfg!(windows);

/// Error code and message for app-device requests where [`SUPPORTED`] is
/// false.
pub const UNSUPPORTED_CODE: &str = "APP_DEVICE_UNSUPPORTED";
pub const UNSUPPORTED_MESSAGE: &str = "Using the Mullvad desktop app's device is not supported on this platform: the Mullvad service keeps its device file locked. Log in with your account number instead.";

/// Where the Mullvad CLI is installed by the desktop app:
/// macOS `/usr/local/bin/mullvad` (Homebrew cask: `/opt/homebrew/bin`),
/// Linux `/usr/bin/mullvad` (deb/rpm), Windows
/// `%ProgramFiles%\Mullvad VPN\resources\mullvad.exe` (also on the system
/// PATH).
fn cli_candidates() -> Vec<std::path::PathBuf> {
    use std::path::PathBuf;
    if cfg!(windows) {
        let mut list = Vec::new();
        for variable in ["ProgramFiles", "ProgramW6432"] {
            if let Some(dir) = std::env::var_os(variable) {
                list.push(
                    PathBuf::from(dir)
                        .join("Mullvad VPN")
                        .join("resources")
                        .join("mullvad.exe"),
                );
            }
        }
        list.push(PathBuf::from(
            r"C:\Program Files\Mullvad VPN\resources\mullvad.exe",
        ));
        list
    } else if cfg!(target_os = "macos") {
        vec![
            PathBuf::from("/usr/local/bin/mullvad"),
            PathBuf::from("/opt/homebrew/bin/mullvad"),
        ]
    } else {
        vec![
            PathBuf::from("/usr/bin/mullvad"),
            PathBuf::from("/usr/local/bin/mullvad"),
        ]
    }
}

pub fn find_cli() -> Option<String> {
    cli_candidates()
        .into_iter()
        .find(|candidate| candidate.is_file())
        .map(|candidate| candidate.to_string_lossy().into_owned())
}

/// A command for the Mullvad CLI. On Windows it is a console program; the
/// helper has no console, so it must not open a window for it.
pub fn cli_command(cli: &str) -> std::process::Command {
    #[allow(unused_mut)]
    let mut command = std::process::Command::new(cli);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        command.creation_flags(windows_sys::Win32::System::Threading::CREATE_NO_WINDOW);
    }
    command.stdin(std::process::Stdio::null());
    command
}

/// Longest a Mullvad CLI call may take. The CLI talks to the daemon, which
/// can hang (for example while it starts); the helper must keep answering
/// the browser meanwhile.
pub const CLI_TIMEOUT: Duration = Duration::from_secs(5);

/// Run the Mullvad CLI at `cli` without blocking the async runtime, with
/// [`CLI_TIMEOUT`]; a CLI that does not finish in time is killed. Returns
/// its standard output followed by its standard error.
pub async fn cli_output(cli: &str, args: &[&str]) -> Result<String, String> {
    let mut command = tokio::process::Command::from(cli_command(cli));
    command.args(args).kill_on_drop(true);
    let output = tokio::time::timeout(CLI_TIMEOUT, command.output())
        .await
        .map_err(|_| "The Mullvad CLI did not answer in time.".to_string())?
        .map_err(|error| error.to_string())?;
    let mut text = String::from_utf8_lossy(&output.stdout).to_string();
    text.push_str(&String::from_utf8_lossy(&output.stderr));
    Ok(text)
}

async fn run_cli(args: &[&str]) -> Option<String> {
    let cli = find_cli()?;
    cli_output(&cli, args).await.ok()
}

pub async fn app_is_connected() -> bool {
    let Some(text) = run_cli(&["status"]).await else {
        return false;
    };
    let first = text.lines().next().unwrap_or("").trim();
    first.starts_with("Connected") || first.starts_with("Connecting")
}

pub async fn app_is_logged_out() -> bool {
    let Some(text) = run_cli(&["account", "get"]).await else {
        return false;
    };
    text.contains("Not logged in")
}

pub async fn app_public_key_from_cli() -> Option<String> {
    let text = run_cli(&["tunnel", "get"]).await?;
    for line in text.lines() {
        if let Some(rest) = line.trim_start().strip_prefix("Public key:") {
            return Some(rest.trim().to_string());
        }
    }
    None
}

fn decode_private(private_key: &str) -> Result<[u8; 32], String> {
    let bytes = STANDARD
        .decode(private_key)
        .map_err(|_| "The imported app device key is not valid base64.".to_string())?;
    bytes
        .try_into()
        .map_err(|_| "The imported app device key has an invalid length.".to_string())
}

pub fn public_key_for(private_key: &str) -> Result<String, String> {
    let bytes = decode_private(private_key)?;
    let secret = StaticSecret::from(bytes);
    let public = X25519PublicKey::from(&secret);
    Ok(STANDARD.encode(public.as_bytes()))
}

pub fn source_mtime() -> Option<f64> {
    std::fs::metadata(state::app_device_source())
        .ok()
        .and_then(|metadata| metadata.modified().ok())
        .and_then(|time| time.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|duration| duration.as_secs_f64())
}

pub fn parse_raw(raw: &str) -> Result<Device, String> {
    let value: Value = serde_json::from_str(raw)
        .map_err(|error| format!("Could not parse the Mullvad app device file: {error}"))?;
    if let Some(kind) = value.as_str() {
        if kind == "logged_out" || kind == "revoked" {
            return Err(
                "The Mullvad app is logged out. Log in to the app, keep it disconnected, and try again."
                    .to_string(),
            );
        }
        return Err("The Mullvad app device file has an unexpected format.".to_string());
    }
    let data = value.get("logged_in").unwrap_or(&value);
    let device = data.get("device").unwrap_or(data);
    let wg = device
        .get("wg_data")
        .or_else(|| device.get("wireguard"))
        .unwrap_or(device);
    let addresses = wg.get("addresses").unwrap_or(wg);

    let private_key = wg
        .get("private_key")
        .or_else(|| wg.get("privateKey"))
        .or_else(|| device.get("private_key"))
        .and_then(Value::as_str)
        .ok_or_else(|| "No WireGuard private key found in the app device file.".to_string())?;
    decode_private(private_key)?;

    let ipv4 = addresses
        .get("ipv4_address")
        .or_else(|| addresses.get("ipv4"))
        .or_else(|| device.get("ipv4_address"))
        .and_then(Value::as_str)
        .ok_or_else(|| "No IPv4 address found for the app device.".to_string())?;
    let ipv6 = addresses
        .get("ipv6_address")
        .or_else(|| addresses.get("ipv6"))
        .or_else(|| device.get("ipv6_address"))
        .and_then(Value::as_str);
    let name = device
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or("Mullvad app device");
    let created = device
        .get("created")
        .or_else(|| wg.get("created"))
        .and_then(Value::as_str);

    let public_key = public_key_for(private_key)?;
    Ok(Device {
        id: device
            .get("id")
            .and_then(Value::as_str)
            .map(ToString::to_string),
        name: Some(name.to_string()),
        private_key: private_key.to_string(),
        public_key: Some(public_key),
        ipv4_address: Some(ipv4.to_string()),
        ipv6_address: ipv6.map(ToString::to_string),
        created: created.map(ToString::to_string),
        source: Some("mullvad-app".to_string()),
        source_mtime: source_mtime(),
        ..Device::default()
    })
}

/// Load the imported app device. Once the helper has moved its private key
/// into the credential store, `app-device.json` no longer contains it and
/// `stored_key` supplies it.
pub fn load(stored_key: Option<&str>) -> Result<Device, String> {
    let raw = std::fs::read_to_string(state::app_device_file()).map_err(|_| {
        "No imported Mullvad app device. Run the import or use the extension button.".to_string()
    })?;
    parse_imported(&raw, stored_key)
}

/// Parse the minimal `app-device.json` written by `write` or by
/// `native/import_app_device.sh`. A private key in the file wins over
/// `stored_key`.
pub fn parse_imported(raw: &str, stored_key: Option<&str>) -> Result<Device, String> {
    let value: Value = serde_json::from_str(raw)
        .map_err(|error| format!("Could not read the imported app device: {error}"))?;
    let private_key = value
        .get("private_key")
        .and_then(Value::as_str)
        .filter(|key| !key.is_empty())
        .or(stored_key)
        .ok_or_else(|| "The imported app device has no private key.".to_string())?;
    decode_private(private_key)?;
    let ipv4 = value
        .get("ipv4_address")
        .and_then(Value::as_str)
        .ok_or_else(|| "The imported app device has no IPv4 address.".to_string())?;
    Ok(Device {
        id: value
            .get("id")
            .and_then(Value::as_str)
            .map(ToString::to_string),
        name: value
            .get("name")
            .and_then(Value::as_str)
            .map(ToString::to_string)
            .or_else(|| Some("Mullvad app device".to_string())),
        private_key: private_key.to_string(),
        public_key: value
            .get("public_key")
            .and_then(Value::as_str)
            .map(ToString::to_string)
            .or_else(|| public_key_for(private_key).ok()),
        ipv4_address: Some(ipv4.to_string()),
        ipv6_address: value
            .get("ipv6_address")
            .and_then(Value::as_str)
            .map(ToString::to_string),
        created: value
            .get("created")
            .and_then(Value::as_str)
            .map(ToString::to_string),
        source: Some("mullvad-app".to_string()),
        source_mtime: value.get("source_mtime").and_then(Value::as_f64),
        ..Device::default()
    })
}

pub fn write(device: &Device) -> Result<(), String> {
    let dir = state::state_dir();
    std::fs::create_dir_all(&dir).map_err(|error| error.to_string())?;
    let target = state::app_device_file();
    let value = serde_json::json!({
        "private_key": device.private_key,
        "ipv4_address": device.ipv4_address,
        "ipv6_address": device.ipv6_address,
        "id": device.id,
        "name": device.name,
        "created": device.created,
        "public_key": device.public_key,
        "source_mtime": device.source_mtime,
    });
    let raw = serde_json::to_string_pretty(&value).map_err(|error| error.to_string())?;
    state::write_private_file(&target, raw.as_bytes()).map_err(|error| error.to_string())
}

/// The private key stored in an `app-device.json`, if any.
pub struct FileKey {
    pub key: Option<String>,
}

/// Read the private key from an `app-device.json` without validating the
/// rest of the file.
pub fn file_private_key(path: &Path) -> FileKey {
    let key = std::fs::read_to_string(path)
        .ok()
        .and_then(|raw| serde_json::from_str::<Value>(&raw).ok())
        .and_then(|value| {
            value
                .get("private_key")
                .and_then(Value::as_str)
                .filter(|key| !key.is_empty())
                .map(ToString::to_string)
        });
    FileKey { key }
}

/// Set (`Some`) or remove (`None`) the private key in an existing
/// `app-device.json`, keeping its other fields. A missing or unparsable file
/// is left alone.
pub fn set_file_private_key(path: &Path, key: Option<&str>) -> Result<(), String> {
    let Ok(raw) = std::fs::read_to_string(path) else {
        return Ok(());
    };
    let Ok(Value::Object(mut object)) = serde_json::from_str::<Value>(&raw) else {
        return Ok(());
    };
    let current = object.get("private_key").and_then(Value::as_str);
    if current.filter(|key| !key.is_empty()) == key {
        return Ok(());
    }
    match key {
        Some(key) => {
            // The public key lets staleness checks work without the secret.
            if !object.contains_key("public_key") {
                if let Ok(public) = public_key_for(key) {
                    object.insert("public_key".to_string(), Value::String(public));
                }
            }
            object.insert("private_key".to_string(), Value::String(key.to_string()));
        }
        None => {
            if let Some(private) = current {
                if !object.contains_key("public_key") {
                    if let Ok(public) = public_key_for(private) {
                        object.insert("public_key".to_string(), Value::String(public));
                    }
                }
            }
            object.remove("private_key");
        }
    }
    let raw =
        serde_json::to_string_pretty(&Value::Object(object)).map_err(|error| error.to_string())?;
    state::write_private_file(path, raw.as_bytes()).map_err(|error| error.to_string())
}

pub async fn is_stale(stored_key: Option<&str>) -> bool {
    if !state::app_device_file().exists() {
        return true;
    }
    let Ok(device) = load(stored_key) else {
        // No usable key (for example the stored copy is not available).
        return true;
    };
    let imported = device.public_key.clone();
    let current = app_public_key_from_cli().await;
    if let (Some(imported), Some(current)) = (&imported, &current) {
        return imported != current;
    }
    let imported_mtime = device.source_mtime.unwrap_or(0.0);
    match source_mtime() {
        Some(source) => source > imported_mtime + 2.0,
        None => false,
    }
}

#[cfg(target_os = "macos")]
async fn read_with_admin() -> Result<String, String> {
    let command = format!("/bin/cat {}", state::app_device_source().display());
    let output = tokio::time::timeout(
        Duration::from_secs(150),
        tokio::process::Command::new("/usr/bin/osascript")
            .args([
                "-e",
                "on run argv",
                "-e",
                "do shell script (item 1 of argv) with administrator privileges",
                "-e",
                "end run",
                "--",
                command.as_str(),
            ])
            .output(),
    )
    .await
    .map_err(|_| "macOS authorization timed out. Run the import script manually.".to_string())?
    .map_err(|error| format!("Could not ask macOS for authorization: {error}"))?;
    if !output.status.success() || output.stdout.is_empty() {
        let detail = String::from_utf8_lossy(&output.stderr).trim().to_string();
        return Err(format!(
            "macOS authorization was cancelled or failed.{}{}",
            if detail.is_empty() { "" } else { " " },
            detail
        ));
    }
    Ok(String::from_utf8_lossy(&output.stdout).to_string())
}

/// The terminal command shown when the polkit prompt cannot be used. The
/// script is POSIX sh; without `--profile` it would import into the
/// "default" profile, which a browser profile with its own id never reads.
#[cfg(any(test, not(any(target_os = "macos", windows))))]
fn manual_import_hint(script: &Path, profile: &str) -> String {
    let profile = if profile == "default" {
        String::new()
    } else {
        format!(" --profile {profile}")
    };
    format!(
        "Run the import script in a terminal instead: sh \"{}\"{profile}",
        script.display()
    )
}

/// Read the daemon's root-only device file through polkit: `pkexec` shows
/// the desktop's graphical authentication dialog. The browser starts the
/// helper without a terminal, so `sudo` cannot ask for a password here;
/// without a polkit agent (headless, minimal window managers) the user runs
/// `import_app_device.sh` in a terminal instead.
#[cfg(not(any(target_os = "macos", windows)))]
async fn read_with_admin() -> Result<String, String> {
    let script = state::base_dir()
        .join("native")
        .join("import_app_device.sh");
    let manual = manual_import_hint(&script, &state::profile_id());
    let manual = manual.as_str();
    let pkexec = ["/usr/bin/pkexec", "/bin/pkexec"]
        .into_iter()
        .find(|path| Path::new(path).is_file())
        .ok_or_else(|| format!("pkexec (polkit) is not installed. {manual}"))?;
    let cat = ["/usr/bin/cat", "/bin/cat"]
        .into_iter()
        .find(|path| Path::new(path).is_file())
        .unwrap_or("/bin/cat");
    let source = state::app_device_source();
    let output = tokio::time::timeout(
        Duration::from_secs(150),
        tokio::process::Command::new(pkexec)
            .arg(cat)
            .arg(&source)
            .stdin(std::process::Stdio::null())
            .kill_on_drop(true)
            .output(),
    )
    .await
    .map_err(|_| format!("The authorization prompt timed out. {manual}"))?
    .map_err(|error| format!("Could not start pkexec: {error}. {manual}"))?;
    if !output.status.success() || output.stdout.is_empty() {
        let reason = match output.status.code() {
            Some(126) => "The authorization was cancelled or refused.".to_string(),
            Some(127) => "No polkit authentication agent is running.".to_string(),
            _ => {
                let detail = String::from_utf8_lossy(&output.stderr).trim().to_string();
                format!("Reading the Mullvad app's device file failed. {detail}")
            }
        };
        return Err(format!("{} {manual}", reason.trim_end()));
    }
    Ok(String::from_utf8_lossy(&output.stdout).to_string())
}

#[cfg(windows)]
async fn read_with_admin() -> Result<String, String> {
    Err(UNSUPPORTED_MESSAGE.to_string())
}

/// Import the daemon's device file from `raw` (its contents, read by the
/// caller with administrator rights) into the current profile's
/// `app-device.json`. Used by `import_app_device.sh` on Linux through
/// `mullvad-browser-host --import-app-device`. Returns the device name.
pub fn import_raw(raw: &str) -> Result<String, String> {
    let mut device = parse_raw(raw)?;
    device.source_mtime = source_mtime();
    write(&device)?;
    Ok(device
        .name
        .clone()
        .unwrap_or_else(|| "Mullvad app device".to_string()))
}

/// Return the imported app device, importing it again (admin prompt) when
/// the copy is missing or older than the desktop app's device.
pub async fn ensure_fresh(stored_key: Option<String>) -> Result<Device, String> {
    if !SUPPORTED {
        return Err(UNSUPPORTED_MESSAGE.to_string());
    }
    if !is_stale(stored_key.as_deref()).await {
        return load(stored_key.as_deref());
    }
    if app_is_logged_out().await {
        return Err(
            "The Mullvad app is logged out. Log in to the app, keep it disconnected, and try again."
                .to_string(),
        );
    }
    let raw = read_with_admin().await?;
    let mut device = parse_raw(&raw)?;
    device.source_mtime = source_mtime();
    write(&device)?;
    Ok(device)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn manual_import_hint_names_the_profile() {
        let script = Path::new("/data/MullvadBrowserVPN/native/import_app_device.sh");
        assert_eq!(
            manual_import_hint(script, "default"),
            "Run the import script in a terminal instead: sh \"/data/MullvadBrowserVPN/native/import_app_device.sh\""
        );
        assert!(manual_import_hint(script, "0f3c-aa")
            .ends_with("import_app_device.sh\" --profile 0f3c-aa"));
    }

    // RFC 7748 section 6.1 X25519 test vector (Alice).
    const RFC_PRIVATE_HEX: &str =
        "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a";
    const RFC_PUBLIC_HEX: &str = "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a";

    fn hex_to_base64(hex: &str) -> String {
        let bytes: Vec<u8> = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect();
        STANDARD.encode(bytes)
    }

    fn key() -> String {
        hex_to_base64(RFC_PRIVATE_HEX)
    }

    #[test]
    fn public_key_matches_rfc7748_vector() {
        assert_eq!(
            public_key_for(&key()).unwrap(),
            hex_to_base64(RFC_PUBLIC_HEX)
        );
    }

    #[test]
    fn public_key_rejects_bad_keys() {
        assert!(public_key_for("not base64!").is_err());
        assert!(public_key_for(&STANDARD.encode([0u8; 16])).is_err());
        assert!(public_key_for(&STANDARD.encode([0u8; 33])).is_err());
    }

    #[test]
    fn parses_logged_in_daemon_format() {
        let raw = json!({
            "logged_in": {
                "account_token": "0000000000000000",
                "device": {
                    "id": "device-id",
                    "name": "Test Device",
                    "created": "2026-01-01T00:00:00Z",
                    "wg_data": {
                        "private_key": key(),
                        "addresses": {
                            "ipv4_address": "10.0.0.2/32",
                            "ipv6_address": "fc00::2/128"
                        }
                    }
                }
            }
        })
        .to_string();
        let device = parse_raw(&raw).expect("parse");
        assert_eq!(device.id.as_deref(), Some("device-id"));
        assert_eq!(device.name.as_deref(), Some("Test Device"));
        assert_eq!(device.private_key, key());
        assert_eq!(device.public_key, Some(hex_to_base64(RFC_PUBLIC_HEX)));
        assert_eq!(device.ipv4_address.as_deref(), Some("10.0.0.2/32"));
        assert_eq!(device.ipv6_address.as_deref(), Some("fc00::2/128"));
        assert_eq!(device.created.as_deref(), Some("2026-01-01T00:00:00Z"));
        assert_eq!(device.source.as_deref(), Some("mullvad-app"));
    }

    #[test]
    fn parses_flat_and_alternative_field_names() {
        let raw = json!({
            "wireguard": { "privateKey": key(), "addresses": { "ipv4": "10.0.0.3" } }
        })
        .to_string();
        let device = parse_raw(&raw).expect("parse");
        assert_eq!(device.ipv4_address.as_deref(), Some("10.0.0.3"));
        assert_eq!(device.name.as_deref(), Some("Mullvad app device"));
        assert!(device.ipv6_address.is_none());
        assert!(device.id.is_none());
    }

    #[test]
    fn rejects_logged_out_and_malformed_files() {
        let logged_out = parse_raw("\"logged_out\"").unwrap_err();
        assert!(logged_out.contains("logged out"), "{logged_out}");
        let revoked = parse_raw("\"revoked\"").unwrap_err();
        assert!(revoked.contains("logged out"), "{revoked}");
        assert!(parse_raw("\"something_else\"")
            .unwrap_err()
            .contains("unexpected format"));
        assert!(parse_raw("not json")
            .unwrap_err()
            .contains("Could not parse"));

        let no_key = json!({ "logged_in": { "device": { "wg_data": {
            "addresses": { "ipv4_address": "10.0.0.2/32" } } } } });
        assert!(parse_raw(&no_key.to_string())
            .unwrap_err()
            .contains("private key"));

        let bad_key = json!({ "logged_in": { "device": { "wg_data": {
            "private_key": STANDARD.encode([1u8; 31]),
            "addresses": { "ipv4_address": "10.0.0.2/32" } } } } });
        assert!(parse_raw(&bad_key.to_string())
            .unwrap_err()
            .contains("invalid length"));

        let no_ipv4 = json!({ "logged_in": { "device": { "wg_data": {
            "private_key": key(), "addresses": {} } } } });
        assert!(parse_raw(&no_ipv4.to_string())
            .unwrap_err()
            .contains("IPv4"));
    }

    #[test]
    fn parses_import_script_output() {
        // Shape written by native/import_app_device.sh (no public_key field).
        let raw = json!({
            "private_key": key(),
            "ipv4_address": "10.0.0.2/32",
            "ipv6_address": null,
            "id": null,
            "name": "Test Device",
            "created": null,
            "source_mtime": 1700000000.5
        })
        .to_string();
        let device = parse_imported(&raw, None).expect("parse");
        assert_eq!(device.public_key, Some(hex_to_base64(RFC_PUBLIC_HEX)));
        assert_eq!(device.source_mtime, Some(1700000000.5));
        assert_eq!(device.name.as_deref(), Some("Test Device"));
        assert!(device.id.is_none());
    }

    #[test]
    fn imported_file_requires_key_and_ipv4() {
        assert!(parse_imported("{}", None)
            .unwrap_err()
            .contains("private key"));
        let no_ip = json!({ "private_key": key() }).to_string();
        assert!(parse_imported(&no_ip, None).unwrap_err().contains("IPv4"));
        let bad = json!({ "private_key": "AAAA", "ipv4_address": "10.0.0.2" }).to_string();
        assert!(parse_imported(&bad, None).is_err());
    }

    #[test]
    fn stripped_file_uses_the_stored_key() {
        let raw = json!({ "ipv4_address": "10.0.0.2/32", "public_key": "x" }).to_string();
        assert!(parse_imported(&raw, None)
            .unwrap_err()
            .contains("private key"));
        let device = parse_imported(&raw, Some(&key())).expect("parse");
        assert_eq!(device.private_key, key());
        // A key still in the file wins over the stored one.
        let other = STANDARD.encode([5u8; 32]);
        let raw = json!({ "private_key": key(), "ipv4_address": "10.0.0.2" }).to_string();
        assert_eq!(
            parse_imported(&raw, Some(&other)).unwrap().private_key,
            key()
        );
    }

    #[test]
    fn cli_candidates_match_the_platform() {
        let candidates = cli_candidates();
        assert!(!candidates.is_empty());
        for candidate in &candidates {
            let name = candidate.file_name().unwrap().to_string_lossy();
            if cfg!(windows) {
                assert_eq!(name, "mullvad.exe");
            } else {
                assert_eq!(name, "mullvad");
                assert!(candidate.is_absolute());
            }
        }
        if cfg!(target_os = "linux") {
            assert_eq!(candidates[0], std::path::PathBuf::from("/usr/bin/mullvad"));
        }
        assert_eq!(SUPPORTED, !cfg!(windows));
    }

    #[test]
    fn import_raw_rejects_a_logged_out_app() {
        assert!(import_raw("\"logged_out\"")
            .unwrap_err()
            .contains("logged out"));
        assert!(import_raw("{}").unwrap_err().contains("private key"));
    }

    #[test]
    fn file_key_can_be_stripped_and_restored() {
        let dir = state::unique_test_dir("app-device-key");
        let path = dir.join(state::APP_DEVICE_FILE);
        // A missing file is left alone.
        set_file_private_key(&path, None).unwrap();
        assert!(!path.exists());
        assert!(file_private_key(&path).key.is_none());

        std::fs::write(
            &path,
            json!({ "private_key": key(), "ipv4_address": "10.0.0.2/32", "name": "Test Device" })
                .to_string(),
        )
        .unwrap();
        assert_eq!(file_private_key(&path).key, Some(key()));

        set_file_private_key(&path, None).unwrap();
        let raw = std::fs::read_to_string(&path).unwrap();
        assert!(!raw.contains(&key()), "the private key must be gone");
        let value: Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(value["name"], "Test Device");
        assert_eq!(value["public_key"], hex_to_base64(RFC_PUBLIC_HEX));
        assert!(file_private_key(&path).key.is_none());

        set_file_private_key(&path, Some(&key())).unwrap();
        assert_eq!(file_private_key(&path).key, Some(key()));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
    }
}
