#[path = "../api.rs"]
mod api;
#[path = "../app_device.rs"]
mod app_device;
#[path = "../dns.rs"]
mod dns;
#[path = "../multihop.rs"]
mod multihop;
#[path = "../obfuscation.rs"]
mod obfuscation;
#[path = "../psk.rs"]
mod psk;
#[path = "../socks.rs"]
mod socks;
#[path = "../state.rs"]
mod state;
#[path = "../tunnel.rs"]
mod tunnel;

use api::{Api, ApiError};
use base64::{engine::general_purpose::STANDARD, Engine};
use rand::Rng;
use serde_json::{json, Value};
use state::{BridgeInfo, Connection, Device, LocationChoice, RelayInfo, State};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tunnel::TunnelManager;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret};

const HOST_VERSION: &str = "0.8.0-rs";

#[derive(Debug)]
struct HostError {
    code: String,
    message: String,
}

impl HostError {
    fn new(code: &str, message: impl Into<String>) -> Self {
        Self {
            code: code.to_string(),
            message: message.into(),
        }
    }
}

impl From<ApiError> for HostError {
    fn from(error: ApiError) -> Self {
        Self {
            code: error.code().to_string(),
            message: error.to_string(),
        }
    }
}

impl From<String> for HostError {
    fn from(message: String) -> Self {
        Self::new("ERROR", message)
    }
}

impl From<anyhow::Error> for HostError {
    fn from(error: anyhow::Error) -> Self {
        Self::new("ERROR", format!("{error:#}"))
    }
}

struct Host {
    api: Api,
    state: State,
    tunnel: TunnelManager,
    app_device_lock: Option<state::AppDeviceLock>,
}

impl Host {
    fn new() -> Self {
        let mut state = state::load_state();
        // The Rust host has no child process; a connection recorded by the
        // Python helper is stale once this process starts.
        state.connection = None;
        let _ = state::save_state(&state);
        Self {
            api: Api::new(),
            state,
            tunnel: TunnelManager::new(),
            app_device_lock: None,
        }
    }

    async fn handle(&mut self, command: &str, args: &Value) -> Result<Value, HostError> {
        match command {
            "ping" => Ok(json!({
                "version": HOST_VERSION,
                "logged_in": self.logged_in(),
                "wireproxy": true,
                "helper": "rust",
                "device_source": self.state.device_source,
                "app_device_present": state::app_device_file().exists(),
                "profile_id": state::profile_id(),
                "app_device_locked": self.app_device_lock.is_some(),
            })),
            "login" => self.login(args).await,
            "logout" => self.logout().await,
            "account" => self.account_payload().await,
            "servers" => self.servers(args).await,
            "detect_account" => self.detect_account(),
            "use_app_device" => self.use_app_device().await,
            "devices" => self.devices().await,
            "revoke_device" => self.revoke_device(args).await,
            "connect" => self.connect(args).await,
            "disconnect" => self.disconnect().await,
            "status" => Ok(self.status().await),
            "diagnose" => Ok(self.diagnose().await),
            other => Err(HostError::new(
                "UNKNOWN_COMMAND",
                format!("Unknown command: {other}"),
            )),
        }
    }

    fn logged_in(&self) -> bool {
        self.state.account_number.is_some() || self.state.device_source.as_deref() == Some("mullvad-app")
    }

    async fn login(&mut self, args: &Value) -> Result<Value, HostError> {
        let account = state::normalize_account(
            args.get("account_number")
                .and_then(Value::as_str)
                .unwrap_or(""),
        )
        .map_err(|message| HostError::new("INVALID_ACCOUNT_INPUT", message))?;
        let previous = self.state.clone();

        if self.state.device_source.as_deref() == Some("mullvad-app") {
            self.tunnel.disconnect().await;
            let location = self.state.last_location.clone();
            self.state = State {
                last_location: location,
                ..State::default()
            };
        }

        if let Some(old_account) = &self.state.account_number {
            if old_account != &account {
                self.tunnel.disconnect().await;
                if let (Some(device), Some(token)) =
                    (self.state.device.clone(), self.state.access_token.clone())
                {
                    if let Some(device_id) = device.id {
                        let _ = self.api.delete_device(&token, &device_id).await;
                    }
                }
                self.state = State {
                    last_location: self.state.last_location.clone(),
                    ..State::default()
                };
            }
        }

        self.state.account_number = Some(account.clone());
        let auth = match self.api.auth(&account).await {
            Ok(auth) => auth,
            Err(error) => {
                self.state = previous;
                let _ = state::save_state(&self.state);
                return Err(error.into());
            }
        };
        self.state.access_token = Some(auth.access_token);
        self.state.token_expiry = auth.expiry;
        let token = self
            .state
            .access_token
            .clone()
            .ok_or_else(|| HostError::new("API_ERROR", "Mullvad returned no access token."))?;
        let devices = self.api.devices(&token).await?;
        if let Some(device) = &self.state.device {
            if !devices.iter().any(|known| Some(&known.id) == device.id.as_ref()) {
                self.state.device = None;
            }
        }
        self.state.last_error = None;
        let _ = state::save_state(&self.state);
        self.account_payload_with_devices(devices).await
    }

    async fn logout(&mut self) -> Result<Value, HostError> {
        if self.state.device_source.as_deref() == Some("mullvad-app") {
            self.tunnel.disconnect().await;
            self.app_device_lock = None;
            self.state = State::default();
            let _ = state::save_state(&self.state);
            return Ok(json!({
                "logged_out": true,
                "warning": "Stopped using the Mullvad app device. The app's device stays registered."
            }));
        }

        let mut warning: Option<String> = None;
        if let (Some(token), Some(device_id)) = (
            self.state.access_token.clone(),
            self.state.device.as_ref().and_then(|device| device.id.clone()),
        ) {
            if let Err(error) = self.api.delete_device(&token, &device_id).await {
                warning = Some(format!("Device could not be revoked: {error}"));
            }
        }
        self.tunnel.disconnect().await;
        self.app_device_lock = None;
        self.state = State::default();
        let _ = state::save_state(&self.state);
        Ok(json!({ "logged_out": true, "warning": warning }))
    }

    async fn account_payload(&mut self) -> Result<Value, HostError> {
        if self.state.device_source.as_deref() == Some("mullvad-app") {
            return Ok(self.app_account_payload());
        }
        let token = api::ensure_token(&self.api, &mut self.state, false).await?;
        let devices = match self.api.devices(&token).await {
            Ok(devices) => devices,
            Err(error) if error.code() == "INVALID_ACCESS_TOKEN" => {
                let token = api::ensure_token(&self.api, &mut self.state, true).await?;
                self.api.devices(&token).await?
            }
            Err(error) => return Err(error.into()),
        };
        self.account_payload_with_devices(devices).await
    }

    async fn account_payload_with_devices(
        &mut self,
        devices: Vec<api::ApiDevice>,
    ) -> Result<Value, HostError> {
        if self.state.device_source.as_deref() == Some("mullvad-app") {
            return Ok(self.app_account_payload());
        }
        let token = self.state.access_token.clone();
        let account_expiry = if let Some(token) = token {
            self.api
                .account_data(&token)
                .await
                .ok()
                .and_then(|data| data.expiry)
        } else {
            None
        };
        let own_id = self
            .state
            .device
            .as_ref()
            .and_then(|device| device.id.clone());
        let own_present = devices
            .iter()
            .any(|device| Some(&device.id) == own_id.as_ref());
        let device_name = if own_present {
            self.state
                .device
                .as_ref()
                .and_then(|device| device.name.clone())
        } else {
            None
        };
        Ok(json!({
            "logged_in": self.state.account_number.is_some(),
            "masked_account": self.state.account_number.as_deref().map(state::mask_account),
            "token_expiry": self.state.token_expiry,
            "account_expiry": account_expiry,
            "device_name": device_name,
            "device_count": devices.len(),
            "max_devices": 5,
            "has_extension_device": own_present,
        }))
    }

    fn app_account_payload(&self) -> Value {
        json!({
            "logged_in": true,
            "masked_account": "Mullvad app device",
            "account_expiry": null,
            "token_expiry": null,
            "device_name": self.state.device.as_ref().and_then(|device| device.name.clone()),
            "device_count": 1,
            "max_devices": 1,
            "has_extension_device": true,
            "source": "mullvad-app",
            "experimental": true,
            "app_connected": app_device::app_is_connected(),
        })
    }

    async fn use_app_device(&mut self) -> Result<Value, HostError> {
        if app_device::app_is_logged_out() {
            return Err(HostError::new(
                "APP_LOGGED_OUT",
                "The Mullvad app is logged out. Log in to the app, keep it disconnected, and try again.",
            ));
        }
        let device = app_device::ensure_fresh().await?;
        self.tunnel.disconnect().await;
        self.app_device_lock = None;
        let location = self.state.last_location.clone();
        self.state = State {
            device_source: Some("mullvad-app".to_string()),
            device: Some(device),
            last_location: location,
            app_device_imported_at: Some(chrono::Utc::now().to_rfc3339()),
            ..State::default()
        };
        let _ = state::save_state(&self.state);
        Ok(self.app_account_payload())
    }

    async fn servers(&mut self, args: &Value) -> Result<Value, HostError> {
        let refresh = args.get("refresh").and_then(Value::as_bool).unwrap_or(false);
        if refresh {
            let _ = std::fs::remove_file(state::relay_cache_file());
        }
        let relays = self.api.relays().await?;
        Ok(servers_payload(&relays))
    }

    fn detect_account(&self) -> Result<Value, HostError> {
        if let Some(account) = &self.state.account_number {
            return Ok(json!({
                "account_number": account,
                "masked_account": state::mask_account(account),
                "source": "extension",
            }));
        }
        let Some(cli) = app_device::find_cli() else {
            return Err(HostError::new(
                "DETECT_FAILED",
                "The Mullvad CLI was not found. Install the Mullvad VPN app first.",
            ));
        };
        let output = std::process::Command::new(cli)
            .args(["account", "get"])
            .output()
            .map_err(|error| HostError::new("DETECT_FAILED", error.to_string()))?;
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        for line in text.lines() {
            if let Some(rest) = line.trim_start().strip_prefix("Mullvad account:") {
                let account: String = rest.chars().filter(|c| c.is_ascii_digit()).collect();
                if account.len() >= 9 {
                    return Ok(json!({
                        "account_number": account,
                        "masked_account": state::mask_account(&account),
                        "source": "mullvad-app",
                    }));
                }
            }
        }
        Err(HostError::new(
            "DETECT_FAILED",
            "The Mullvad app is not logged in, or its daemon is not running.",
        ))
    }

    async fn devices(&mut self) -> Result<Value, HostError> {
        if self.state.device_source.as_deref() == Some("mullvad-app") {
            return Err(HostError::new(
                "APP_DEVICE_MODE",
                "This device is managed by the Mullvad desktop app.",
            ));
        }
        let token = api::ensure_token(&self.api, &mut self.state, false).await?;
        let devices = self.api.devices(&token).await?;
        let own_id = self
            .state
            .device
            .as_ref()
            .and_then(|device| device.id.clone());
        let mut list: Vec<Value> = devices
            .iter()
            .map(|device| {
                json!({
                    "id": device.id,
                    "name": device.name,
                    "created": device.created,
                    "is_extension_device": Some(&device.id) == own_id.as_ref(),
                })
            })
            .collect();
        list.sort_by(|a, b| {
            b.get("created")
                .and_then(Value::as_str)
                .cmp(&a.get("created").and_then(Value::as_str))
        });
        Ok(json!({ "devices": list, "max_devices": 5 }))
    }

    async fn revoke_device(&mut self, args: &Value) -> Result<Value, HostError> {
        if self.state.device_source.as_deref() == Some("mullvad-app") {
            return Err(HostError::new(
                "APP_DEVICE_MODE",
                "This device is managed by the Mullvad desktop app.",
            ));
        }
        let device_id = args
            .get("id")
            .and_then(Value::as_str)
            .ok_or_else(|| HostError::new("INVALID_INPUT", "Missing device id."))?
            .to_string();
        let token = api::ensure_token(&self.api, &mut self.state, false).await?;
        self.api.delete_device(&token, &device_id).await?;
        let was_extension = self
            .state
            .device
            .as_ref()
            .and_then(|device| device.id.clone())
            .as_deref()
            == Some(device_id.as_str());
        if was_extension {
            self.tunnel.disconnect().await;
            self.state.device = None;
            self.state.connection = None;
            let _ = state::save_state(&self.state);
        }
        Ok(json!({ "revoked": true, "was_extension_device": was_extension }))
    }

    async fn ensure_device(&mut self, token: &str) -> Result<Device, HostError> {
        if let Some(device) = &self.state.device {
            if !device.private_key.is_empty() && device.ipv4_address.is_some() {
                return Ok(device.clone());
            }
        }
        let devices = self.api.devices(token).await?;
        if devices.len() >= 5 {
            return Err(HostError::new(
                "MAX_DEVICES_REACHED",
                "All 5 device slots are in use. Revoke a device in the Mullvad app or in the extension.",
            ));
        }
        for attempt in 0..2 {
            let private_bytes: [u8; 32] = rand::random();
            let secret = StaticSecret::from(private_bytes);
            let public = X25519PublicKey::from(&secret);
            let private_key = STANDARD.encode(private_bytes);
            let public_key = STANDARD.encode(public.as_bytes());
            match self.api.create_device(token, &public_key).await {
                Ok(created) => {
                    let mut device: Device = created.into();
                    device.private_key = private_key;
                    device.public_key = Some(public_key);
                    self.state.device = Some(device.clone());
                    let _ = state::save_state(&self.state);
                    return Ok(device);
                }
                Err(error) if error.code() == "PUBKEY_IN_USE" && attempt == 0 => continue,
                Err(error) => return Err(error.into()),
            }
        }
        Err(HostError::new("DEVICE_ERROR", "Could not register a WireGuard device."))
    }

    async fn connect(&mut self, args: &Value) -> Result<Value, HostError> {
        let country = args
            .get("country")
            .and_then(Value::as_str)
            .unwrap_or("auto")
            .to_lowercase();
        let city = args
            .get("city")
            .and_then(Value::as_str)
            .unwrap_or("auto")
            .to_lowercase();
        let prefer_local = args
            .get("prefer_local")
            .and_then(Value::as_bool)
            .unwrap_or(true);
        let quantum_resistant = args
            .get("quantum_resistant")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let multihop = args
            .get("multihop")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let entry_country = args
            .get("entry_country")
            .and_then(Value::as_str)
            .unwrap_or("auto")
            .to_lowercase();
        let entry_city = args
            .get("entry_city")
            .and_then(Value::as_str)
            .unwrap_or("auto")
            .to_lowercase();
        let obfuscation = args
            .get("obfuscation")
            .and_then(Value::as_str)
            .unwrap_or("off")
            .to_lowercase();
        if obfuscation != "off" && obfuscation != "shadowsocks" {
            return Err(HostError::new(
                "UNKNOWN_OBFUSCATION",
                "Unknown obfuscation mode. Use \"off\" or \"shadowsocks\".",
            ));
        }
        let use_shadowsocks = obfuscation == "shadowsocks";
        let device_ip_version = args
            .get("device_ip_version")
            .and_then(Value::as_str)
            .unwrap_or("auto")
            .to_lowercase();
        if device_ip_version != "auto" && device_ip_version != "ipv4" {
            return Err(HostError::new(
                "UNSUPPORTED_IP_VERSION",
                "This build supports IPv4 only. IPv6 is not implemented yet.",
            ));
        }
        let dns_block_mask = args
            .get("dns_block_mask")
            .and_then(Value::as_u64)
            .unwrap_or(0)
            .min(0x3f) as u8;
        let dns_server = dns::blocking_dns_server(dns_block_mask);
        let handshake_timeout_secs = args
            .get("handshake_timeout_secs")
            .and_then(Value::as_u64)
            .unwrap_or(if multihop { 25 } else { 20 })
            .clamp(5, 120);
        let handshake_timeout = Duration::from_secs(handshake_timeout_secs);

        // The desktop-app device key must not be used by two browser profiles
        // at the same time. Acquire the cross-profile lock before reading the
        // app key so a second profile fails without an admin prompt.
        let app_mode = self.state.device_source.as_deref() == Some("mullvad-app");
        let mut app_lock: Option<state::AppDeviceLock> = None;
        if app_mode {
            if self.app_device_lock.is_none() {
                app_lock = Some(
                    state::AppDeviceLock::acquire(&state::profile_id())
                        .map_err(|message| HostError::new("APP_DEVICE_IN_USE", message))?,
                );
            }
        } else {
            self.app_device_lock = None;
        }

        let device = if app_mode {
            if app_device::app_is_connected() {
                return Err(HostError::new(
                    "APP_CONNECTED",
                    "The Mullvad desktop app is connected. Disconnect it first; the extension and the app cannot use the same device at the same time.",
                ));
            }
            if app_device::app_is_logged_out() {
                return Err(HostError::new(
                    "APP_LOGGED_OUT",
                    "The Mullvad app is logged out, so its device was removed. Log in and try again.",
                ));
            }
            let device = app_device::ensure_fresh().await?;
            self.state.device = Some(device.clone());
            let _ = state::save_state(&self.state);
            device
        } else {
            if self.state.account_number.is_none() {
                return Err(HostError::new(
                    "NOT_LOGGED_IN",
                    "Log in with your Mullvad account first.",
                ));
            }
            let token = api::ensure_token(&self.api, &mut self.state, true).await?;
            self.ensure_device(&token).await?
        };

        self.tunnel.disconnect().await;
        let relays = self.api.relays().await?;
        let proxy_port = free_port().await?;

        if multihop {
            let mut entry = select_relay(&relays, &entry_country, &entry_city, prefer_local).await?;
            let mut exit = select_relay(&relays, &country, &city, prefer_local).await?;
            if entry.hostname == exit.hostname {
                if country == "auto" && city == "auto" {
                    for _ in 0..8 {
                        exit = select_relay(&relays, &country, &city, prefer_local).await?;
                        if exit.hostname != entry.hostname {
                            break;
                        }
                    }
                } else if entry_country == "auto" && entry_city == "auto" {
                    for _ in 0..8 {
                        entry = select_relay(&relays, &entry_country, &entry_city, prefer_local).await?;
                        if entry.hostname != exit.hostname {
                            break;
                        }
                    }
                }
            }
            if entry.hostname == exit.hostname {
                return Err(HostError::new(
                    "MULTIHOP_SAME_RELAY",
                    "Entry and exit resolved to the same relay. Choose a different entry or exit country/city.",
                ));
            }

            let entry_info = relay_description(&relays, &entry);
            let exit_info = relay_description(&relays, &exit);
            let bridge = if use_shadowsocks {
                Some(select_bridge(
                    &relays,
                    entry.location.split('-').next(),
                )?)
            } else {
                None
            };
            let entry_port = relay_port(&relays);
            self.tunnel
                .connect_multihop(
                    &device,
                    entry_info.clone(),
                    exit_info.clone(),
                    entry_port,
                    proxy_port,
                    handshake_timeout,
                    quantum_resistant,
                    bridge.clone(),
                    dns_server,
                    dns_block_mask,
                )
                .await
                .map_err(|error| HostError::new("TUNNEL_FAILED", format!("{error:#}")))?;

            self.state.connection = Some(Connection {
                proxy_port,
                relay: Some(exit_info.clone()),
                entry_relay: Some(entry_info.clone()),
                multihop: true,
                bridge: bridge.clone(),
                obfuscation: use_shadowsocks.then(|| "shadowsocks".to_string()),
                started_at: Some(chrono::Utc::now().to_rfc3339()),
                pid: None,
            });
            self.state.last_location = Some(LocationChoice {
                country: country.clone(),
                city: city.clone(),
            });
            self.state.last_error = None;
            let _ = state::save_state(&self.state);
            if let Some(lock) = app_lock {
                self.app_device_lock = Some(lock);
            }
            return Ok(json!({
                "connected": true,
                "relay": exit_info,
                "entry_relay": entry_info,
                "multihop": true,
                "proxy": { "host": "127.0.0.1", "port": proxy_port },
                "device_name": device.name,
                "quantum_resistant": quantum_resistant,
                "device_ip_version": "ipv4",
                "obfuscation": if use_shadowsocks { Some("shadowsocks") } else { None },
                "bridge": bridge,
                "dns_block_mask": dns_block_mask,
                "dns": dns_server.to_string(),
            }));
        }

        let relay = select_relay(&relays, &country, &city, prefer_local).await?;
        let endpoint_port = relay_port(&relays);
        let relay_info = relay_description(&relays, &relay);
        let bridge = if use_shadowsocks {
            Some(select_bridge(
                &relays,
                relay.location.split('-').next(),
            )?)
        } else {
            None
        };
        match (use_shadowsocks, quantum_resistant) {
            (true, true) => {
                self.tunnel
                    .connect_with_psk_obfuscated(
                        &device,
                        relay_info.clone(),
                        endpoint_port,
                        bridge.clone().expect("bridge selected"),
                        proxy_port,
                        handshake_timeout,
                        dns_server,
                        dns_block_mask,
                    )
                    .await
            }
            (true, false) => {
                self.tunnel
                    .connect_obfuscated(
                        &device,
                        relay_info.clone(),
                        endpoint_port,
                        bridge.clone().expect("bridge selected"),
                        proxy_port,
                        handshake_timeout,
                        dns_server,
                        dns_block_mask,
                    )
                    .await
            }
            (false, true) => {
                self.tunnel
                    .connect_with_psk(
                        &device,
                        relay_info.clone(),
                        endpoint_port,
                        proxy_port,
                        handshake_timeout,
                        dns_server,
                        dns_block_mask,
                    )
                    .await
            }
            (false, false) => {
                self.tunnel
                    .connect(
                        &device,
                        relay_info.clone(),
                        endpoint_port,
                        proxy_port,
                        handshake_timeout,
                        dns_server,
                        dns_block_mask,
                    )
                    .await
            }
        }
        .map_err(|error| HostError::new("TUNNEL_FAILED", format!("{error:#}")))?;

        self.state.connection = Some(Connection {
            proxy_port,
            relay: Some(relay_info.clone()),
            entry_relay: None,
            multihop: false,
            bridge: bridge.clone(),
            obfuscation: use_shadowsocks.then(|| "shadowsocks".to_string()),
            started_at: Some(chrono::Utc::now().to_rfc3339()),
            pid: None,
        });
        self.state.last_location = Some(LocationChoice {
            country: country.clone(),
            city: city.clone(),
        });
        self.state.last_error = None;
        let _ = state::save_state(&self.state);
        if let Some(lock) = app_lock {
            self.app_device_lock = Some(lock);
        }
        Ok(json!({
            "connected": true,
            "relay": relay_info,
            "proxy": { "host": "127.0.0.1", "port": proxy_port },
            "device_name": device.name,
            "quantum_resistant": quantum_resistant,
            "device_ip_version": "ipv4",
            "obfuscation": if use_shadowsocks { Some("shadowsocks") } else { None },
            "bridge": bridge,
            "dns_block_mask": dns_block_mask,
            "dns": dns_server.to_string(),
        }))
    }

    async fn disconnect(&mut self) -> Result<Value, HostError> {
        self.tunnel.disconnect().await;
        self.app_device_lock = None;
        self.state.connection = None;
        self.state.last_error = None;
        let _ = state::save_state(&self.state);
        Ok(json!({ "connected": false }))
    }

    async fn status(&mut self) -> Value {
        let app_mode = self.state.device_source.as_deref() == Some("mullvad-app");
        if self.tunnel.is_connected() {
            let relay = self.tunnel.relay().cloned();
            let entry_relay = self.tunnel.entry_relay().cloned();
            let bridge = self.tunnel.bridge().cloned();
            let proxy_port = self.tunnel.proxy_port();
            return json!({
                "status": "connected",
                "logged_in": self.logged_in(),
                "device_ip_version": "ipv4",
                "relay": relay,
                "entry_relay": entry_relay,
                "multihop": self.tunnel.is_multihop(),
                "bridge": bridge,
                "obfuscation": self.tunnel.obfuscation(),
                "dns_block_mask": self.tunnel.dns_block_mask(),
                "dns": self.tunnel.dns_server().to_string(),
                "proxy": proxy_port.map(|port| json!({ "host": "127.0.0.1", "port": port })),
                "since": self.state.connection.as_ref().and_then(|connection| connection.started_at.clone()),
                "device_source": self.state.device_source,
                "app_connected": if app_mode { app_device::app_is_connected() } else { false },
            });
        }
        if self.state.connection.is_some() {
            self.state.connection = None;
            let _ = state::save_state(&self.state);
        }
        json!({
            "status": "disconnected",
            "logged_in": self.logged_in(),
            "device_source": self.state.device_source,
            "app_connected": if app_mode { app_device::app_is_connected() } else { false },
        })
    }

    async fn diagnose(&mut self) -> Value {
        let status = self.status().await;
        json!({
            "host_version": HOST_VERSION,
            "helper": "rust",
            "state_dir": state::state_dir().display().to_string(),
            "wireproxy": null,
            "wireproxy_exists": true,
            "logged_in": self.logged_in(),
            "device": {
                "name": self.state.device.as_ref().and_then(|device| device.name.clone()),
                "id": self.state.device.as_ref().and_then(|device| device.id.clone()),
            },
            "device_source": self.state.device_source,
            "app_device_present": state::app_device_file().exists(),
            "app_connected": if self.state.device_source.as_deref() == Some("mullvad-app") {
                app_device::app_is_connected()
            } else { false },
            "dns": format!("{}:53 (TCP via tunnel)", self.tunnel.dns_server()),
            "dns_block_mask": self.tunnel.dns_block_mask(),
            "device_ip_version": "ipv4",
            "profile_id": state::profile_id(),
            "app_device_locked": self.app_device_lock.is_some(),
            "status": status,
            "last_error": self.state.last_error,
        })
    }
}

async fn run_host() {
    let mut host: Option<Host> = None;
    loop {
        let Some(message) = read_message().await else {
            break;
        };
        let requested_profile = message
            .get("profile_id")
            .and_then(Value::as_str)
            .unwrap_or("default")
            .to_string();
        if host.is_none() {
            if let Err(error) = state::set_profile(&requested_profile) {
                let id = message.get("id").cloned().unwrap_or(Value::Null);
                let _ = write_message(&json!({
                    "id": id,
                    "ok": false,
                    "error": { "code": "PROFILE_ERROR", "message": error }
                }))
                .await;
                break;
            }
            host = Some(Host::new());
        } else if requested_profile != state::profile_id() {
            let id = message.get("id").cloned().unwrap_or(Value::Null);
            let _ = write_message(&json!({
                "id": id,
                "ok": false,
                "error": {
                    "code": "PROFILE_ERROR",
                    "message": "This helper is already bound to another browser profile."
                }
            }))
            .await;
            continue;
        }

        let host = host.as_mut().expect("host initialized");
        let id = message.get("id").cloned().unwrap_or(Value::Null);
        let command = message
            .get("cmd")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let args = message.get("args").cloned().unwrap_or_else(|| json!({}));
        let result = host.handle(&command, &args).await;
        let response = match result {
            Ok(value) => json!({ "id": id, "ok": true, "result": value }),
            Err(error) => {
                log::warn!("{command} failed: {} ({})", error.message, error.code);
                json!({
                    "id": id,
                    "ok": false,
                    "error": { "code": error.code, "message": error.message }
                })
            }
        };
        if write_message(&response).await.is_err() {
            break;
        }
    }
    if let Some(mut host) = host {
        host.tunnel.disconnect().await;
        if host.state.connection.take().is_some() {
            let _ = state::save_state(&host.state);
        }
    }
}

struct RelayEntry {
    hostname: String,
    location: String,
    ipv4: String,
    public_key: String,
    weight: u64,
}

fn relay_entries(relays: &Value) -> Vec<RelayEntry> {
    relays
        .get("wireguard")
        .and_then(|value| value.get("relays"))
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter(|item| item.get("active").and_then(Value::as_bool).unwrap_or(false))
                .filter_map(|item| {
                    Some(RelayEntry {
                        hostname: item.get("hostname")?.as_str()?.to_string(),
                        location: item.get("location")?.as_str()?.to_lowercase(),
                        ipv4: item.get("ipv4_addr_in")?.as_str()?.to_string(),
                        public_key: item.get("public_key")?.as_str()?.to_string(),
                        weight: item.get("weight").and_then(Value::as_u64).unwrap_or(100),
                    })
                })
                .collect()
        })
        .unwrap_or_default()
}

fn locations(relays: &Value) -> serde_json::Map<String, Value> {
    relays
        .get("locations")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default()
}

fn servers_payload(relays: &Value) -> Value {
    let locations = locations(relays);
    let mut counts: std::collections::HashMap<String, u64> = std::collections::HashMap::new();
    for relay in relay_entries(relays) {
        *counts.entry(relay.location).or_default() += 1;
    }
    let mut countries: std::collections::BTreeMap<String, Value> =
        std::collections::BTreeMap::new();
    for (code, info) in locations {
        let Some(city_code) = code.split_once('-').map(|(_, city)| city) else {
            continue;
        };
        let Some(count) = counts.get(&code) else {
            continue;
        };
        let country_code = code.split('-').next().unwrap_or("").to_string();
        let country = countries.entry(country_code.clone()).or_insert_with(|| {
            json!({
                "code": country_code,
                "name": info.get("country").and_then(Value::as_str).unwrap_or(&code),
                "cities": [],
                "relay_count": 0,
            })
        });
        if let Some(cities) = country.get_mut("cities").and_then(Value::as_array_mut) {
            cities.push(json!({
                "code": city_code,
                "name": info.get("city").and_then(Value::as_str).unwrap_or(city_code),
                "relay_count": count,
            }));
        }
        if let Some(total) = country.get_mut("relay_count") {
            *total = json!(total.as_u64().unwrap_or(0) + count);
        }
    }
    let mut list: Vec<Value> = countries.into_values().collect();
    for country in &mut list {
        if let Some(cities) = country.get_mut("cities").and_then(Value::as_array_mut) {
            cities.sort_by(|a, b| {
                a.get("name")
                    .and_then(Value::as_str)
                    .cmp(&b.get("name").and_then(Value::as_str))
            });
        }
    }
    list.sort_by(|a, b| {
        a.get("name")
            .and_then(Value::as_str)
            .cmp(&b.get("name").and_then(Value::as_str))
    });
    let relay_count: u64 = list
        .iter()
        .filter_map(|country| country.get("relay_count").and_then(Value::as_u64))
        .sum();
    json!({
        "countries": list,
        "relay_count": relay_count,
        "updated_at": chrono::Utc::now().to_rfc3339(),
    })
}

async fn geo_country() -> Option<String> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(8))
        .build()
        .ok()?;
    let value: Value = client
        .get("https://am.i.mullvad.net/json")
        .send()
        .await
        .ok()?
        .json()
        .await
        .ok()?;
    value
        .get("country")
        .and_then(Value::as_str)
        .map(ToString::to_string)
}

fn select_bridge(
    relays: &Value,
    preferred_country: Option<&str>,
) -> Result<BridgeInfo, HostError> {
    let shadowsocks = relays
        .get("bridge")
        .and_then(|value| value.get("shadowsocks"))
        .and_then(Value::as_array)
        .ok_or_else(|| {
            HostError::new(
                "OBFUSCATION_UNAVAILABLE",
                "The relay list has no Shadowsocks bridge settings.",
            )
        })?;
    let entry = shadowsocks
        .iter()
        .find(|item| {
            item.get("protocol").and_then(Value::as_str) == Some("udp")
                && item.get("cipher").and_then(Value::as_str) == Some("aes-256-gcm")
        })
        .ok_or_else(|| {
            HostError::new(
                "OBFUSCATION_UNAVAILABLE",
                "No Shadowsocks UDP bridge with AES-256-GCM is available.",
            )
        })?;
    let port = entry
        .get("port")
        .and_then(Value::as_u64)
        .unwrap_or(1236) as u16;
    let cipher = entry
        .get("cipher")
        .and_then(Value::as_str)
        .unwrap_or("aes-256-gcm")
        .to_string();
    let password = entry
        .get("password")
        .and_then(Value::as_str)
        .unwrap_or("mullvad")
        .to_string();

    let bridges = relays
        .get("bridge")
        .and_then(|value| value.get("relays"))
        .and_then(Value::as_array)
        .ok_or_else(|| {
            HostError::new(
                "OBFUSCATION_UNAVAILABLE",
                "The relay list has no bridge relays.",
            )
        })?;
    let active: Vec<&Value> = bridges
        .iter()
        .filter(|item| item.get("active").and_then(Value::as_bool).unwrap_or(false))
        .filter(|item| item.get("ipv4_addr_in").and_then(Value::as_str).is_some())
        .collect();
    if active.is_empty() {
        return Err(HostError::new(
            "OBFUSCATION_UNAVAILABLE",
            "No active Shadowsocks bridge relays are available.",
        ));
    }

    // Prefer a bridge in the same country as the entry relay. It is only the
    // first hop, so this keeps latency down; fall back to any active bridge.
    let preferred: Vec<&Value> = preferred_country
        .map(|country| {
            active
                .iter()
                .copied()
                .filter(|item| {
                    item.get("location")
                        .and_then(Value::as_str)
                        .and_then(|location| location.split('-').next())
                        .map(|code| code == country)
                        .unwrap_or(false)
                })
                .collect()
        })
        .unwrap_or_default();
    let pool = if preferred.is_empty() {
        active
    } else {
        preferred
    };

    let bridge = pool[rand::rng().random_range(0..pool.len())];
    let hostname = bridge
        .get("hostname")
        .and_then(Value::as_str)
        .unwrap_or("bridge")
        .to_string();
    let ipv4 = bridge
        .get("ipv4_addr_in")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();

    Ok(BridgeInfo {
        hostname,
        ipv4,
        port,
        cipher,
        password,
    })
}

async fn select_relay(
    relays: &Value,
    country: &str,
    city: &str,
    prefer_local: bool,
) -> Result<RelayEntry, HostError> {
    let all = relay_entries(relays);
    if all.is_empty() {
        return Err(HostError::new("NO_RELAYS", "The relay list is empty."));
    }
    let mut filtered: Vec<RelayEntry> = all
        .into_iter()
        .filter(|relay| {
            if country != "auto" {
                relay.location.split('-').next() == Some(country)
            } else {
                true
            }
        })
        .filter(|relay| {
            if city != "auto" {
                relay.location == format!("{country}-{city}")
            } else {
                true
            }
        })
        .collect();

    if country == "auto" && prefer_local {
        if let Some(geo) = geo_country().await {
            let geo_lower = geo.to_lowercase();
            let local_codes: std::collections::HashSet<String> = locations(relays)
                .into_iter()
                .filter(|(_, info)| {
                    info.get("country")
                        .and_then(Value::as_str)
                        .map(|name| name.to_lowercase() == geo_lower)
                        .unwrap_or(false)
                })
                .filter_map(|(code, _)| code.split('-').next().map(ToString::to_string))
                .collect();
            if !local_codes.is_empty() {
                let local: Vec<RelayEntry> = filtered
                    .iter()
                    .filter(|relay| {
                        relay
                            .location
                            .split('-')
                            .next()
                            .map(|code| local_codes.contains(code))
                            .unwrap_or(false)
                    })
                    .map(|relay| RelayEntry {
                        hostname: relay.hostname.clone(),
                        location: relay.location.clone(),
                        ipv4: relay.ipv4.clone(),
                        public_key: relay.public_key.clone(),
                        weight: relay.weight,
                    })
                    .collect();
                if !local.is_empty() {
                    filtered = local;
                }
            }
        }
    }

    if filtered.is_empty() {
        return Err(HostError::new(
            "NO_RELAYS",
            "No active Mullvad relays match that location.",
        ));
    }
    let total: f64 = filtered.iter().map(|relay| relay.weight.max(1) as f64).sum();
    let mut pick = rand::random::<f64>() * total;
    let mut selected = filtered.last().unwrap();
    for relay in &filtered {
        pick -= relay.weight.max(1) as f64;
        if pick <= 0.0 {
            selected = relay;
            break;
        }
    }
    Ok(RelayEntry {
        hostname: selected.hostname.clone(),
        location: selected.location.clone(),
        ipv4: selected.ipv4.clone(),
        public_key: selected.public_key.clone(),
        weight: selected.weight,
    })
}

fn relay_description(relays: &Value, relay: &RelayEntry) -> RelayInfo {
    let info = locations(relays).get(&relay.location).cloned().unwrap_or_default();
    RelayInfo {
        hostname: relay.hostname.clone(),
        country: info.get("country").and_then(Value::as_str).map(ToString::to_string),
        city: info.get("city").and_then(Value::as_str).map(ToString::to_string),
        location: Some(relay.location.clone()),
        ipv4: Some(relay.ipv4.clone()),
        public_key: Some(relay.public_key.clone()),
        latency_ms: None,
    }
}

fn relay_port(relays: &Value) -> u16 {
    let ranges: Vec<(u16, u16)> = relays
        .get("wireguard")
        .and_then(|value| value.get("port_ranges"))
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(|pair| {
                    let pair = pair.as_array()?;
                    Some((pair.first()?.as_u64()? as u16, pair.get(1)?.as_u64()? as u16))
                })
                .filter(|(low, high)| low > &0 && low <= high)
                .collect()
        })
        .unwrap_or_default();
    if ranges.is_empty() {
        return 51820;
    }
    let total: u32 = ranges.iter().map(|(low, high)| (*high - *low + 1) as u32).sum();
    let mut pick = rand::rng().random_range(0..total);
    for (low, high) in ranges {
        let size = (high - low + 1) as u32;
        if pick < size {
            return low + pick as u16;
        }
        pick -= size;
    }
    51820
}

async fn free_port() -> Result<u16, HostError> {
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .map_err(|error| HostError::new("PORT_ERROR", error.to_string()))?;
    let port = listener
        .local_addr()
        .map_err(|error| HostError::new("PORT_ERROR", error.to_string()))?
        .port();
    drop(listener);
    Ok(port)
}

// ---------------------------------------------------------------------------
// Native messaging framing
// ---------------------------------------------------------------------------

async fn read_message() -> Option<Value> {
    let mut stdin = tokio::io::stdin();
    let mut header = [0u8; 4];
    stdin.read_exact(&mut header).await.ok()?;
    let length = u32::from_le_bytes(header) as usize;
    if length > 16 * 1024 * 1024 {
        return None;
    }
    let mut body = vec![0u8; length];
    stdin.read_exact(&mut body).await.ok()?;
    serde_json::from_slice(&body).ok()
}

async fn write_message(value: &Value) -> std::io::Result<()> {
    let body = serde_json::to_vec(value).unwrap_or_else(|_| b"{}".to_vec());
    let mut stdout = tokio::io::stdout();
    stdout.write_all(&(body.len() as u32).to_le_bytes()).await?;
    stdout.write_all(&body).await?;
    stdout.flush().await
}

#[tokio::main]
async fn main() {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info")).init();
    log::info!("Rust native host started ({HOST_VERSION})");
    run_host().await;
    log::info!("Rust native host stopped");
}
