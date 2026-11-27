use crate::state::{self, Device};
use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::Value;
use std::path::Path;
use std::time::Duration;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret};

pub fn find_cli() -> Option<String> {
    for candidate in [
        "/usr/local/bin/mullvad",
        "/opt/homebrew/bin/mullvad",
    ] {
        if Path::new(candidate).exists() {
            return Some(candidate.to_string());
        }
    }
    None
}

fn run_cli(args: &[&str]) -> Option<String> {
    let cli = find_cli()?;
    let output = std::process::Command::new(cli)
        .args(args)
        .output()
        .ok()?;
    let mut text = String::from_utf8_lossy(&output.stdout).to_string();
    text.push_str(&String::from_utf8_lossy(&output.stderr));
    Some(text)
}

pub fn app_is_connected() -> bool {
    let Some(text) = run_cli(&["status"]) else {
        return false;
    };
    let first = text.lines().next().unwrap_or("").trim();
    first.starts_with("Connected") || first.starts_with("Connecting")
}

pub fn app_is_logged_out() -> bool {
    let Some(text) = run_cli(&["account", "get"]) else {
        return false;
    };
    text.contains("Not logged in")
}

pub fn app_public_key_from_cli() -> Option<String> {
    let text = run_cli(&["tunnel", "get"])?;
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
    })
}

pub fn load() -> Result<Device, String> {
    let raw = std::fs::read_to_string(state::app_device_file())
        .map_err(|_| "No imported Mullvad app device. Run the import or use the extension button.".to_string())?;
    let value: Value = serde_json::from_str(&raw)
        .map_err(|error| format!("Could not read the imported app device: {error}"))?;
    let private_key = value
        .get("private_key")
        .and_then(Value::as_str)
        .ok_or_else(|| "The imported app device has no private key.".to_string())?;
    decode_private(private_key)?;
    let ipv4 = value
        .get("ipv4_address")
        .and_then(Value::as_str)
        .ok_or_else(|| "The imported app device has no IPv4 address.".to_string())?;
    Ok(Device {
        id: value.get("id").and_then(Value::as_str).map(ToString::to_string),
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
        ipv6_address: value.get("ipv6_address").and_then(Value::as_str).map(ToString::to_string),
        created: value.get("created").and_then(Value::as_str).map(ToString::to_string),
        source: Some("mullvad-app".to_string()),
        source_mtime: value.get("source_mtime").and_then(Value::as_f64),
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
    std::fs::write(&target, raw).map_err(|error| error.to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

pub fn imported_public_key() -> Option<String> {
    load()
        .ok()
        .and_then(|device| device.public_key)
        .or_else(|| load().ok().and_then(|device| public_key_for(&device.private_key).ok()))
}

pub fn is_stale() -> bool {
    if !state::app_device_file().exists() {
        return true;
    }
    let imported = imported_public_key();
    let current = app_public_key_from_cli();
    if let (Some(imported), Some(current)) = (&imported, &current) {
        return imported != current;
    }
    let imported_mtime = load()
        .ok()
        .and_then(|device| device.source_mtime)
        .unwrap_or(0.0);
    match source_mtime() {
        Some(source) => source > imported_mtime + 2.0,
        None => false,
    }
}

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

pub async fn ensure_fresh() -> Result<Device, String> {
    if !is_stale() {
        return load();
    }
    if app_is_logged_out() {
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
