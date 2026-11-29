#[path = "../api.rs"]
mod api;
#[path = "../app_device.rs"]
mod app_device;
#[path = "../dial.rs"]
mod dial;
#[path = "../dns.rs"]
mod dns;
#[cfg(test)]
#[path = "../loopback_tests.rs"]
mod loopback_tests;
#[path = "../multihop.rs"]
mod multihop;
#[path = "../netstack.rs"]
mod netstack;
#[path = "../obfuscation.rs"]
mod obfuscation;
#[path = "../peercred.rs"]
mod peercred;
#[path = "../psk.rs"]
mod psk;
#[path = "../secrets.rs"]
mod secrets;
#[path = "../socks.rs"]
mod socks;
#[path = "../state.rs"]
mod state;
#[path = "../transfer.rs"]
mod transfer;
#[path = "../transport.rs"]
mod transport;
#[path = "../tunnel.rs"]
mod tunnel;
#[path = "../wg.rs"]
mod wg;

use api::{Api, ApiError};
use base64::{engine::general_purpose::STANDARD, Engine};
use obfuscation::{Capabilities, Method, QuicCapability, RelayEndpoint, SharedEndpointData};
use rand::Rng;
use serde_json::{json, Value};
use state::{Connection, Device, LocationChoice, RelayInfo, State};
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::pin::Pin;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use transport::{IpFamily, IpVersion};
use tunnel::{ConnectParams, OuterPlan, OuterReport, TunnelManager};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret};

const HOST_VERSION: &str = "0.11.0-rs";

/// The platform reported by `ping` and `diagnose`.
const PLATFORM: &str = if cfg!(target_os = "macos") {
    "macos"
} else if cfg!(windows) {
    "windows"
} else {
    "linux"
};

#[derive(Debug)]
struct HostError {
    code: String,
    message: String,
    /// Additive, machine-readable fields sent next to `code` and `message`
    /// in the error object (for example `retry_after_ms`).
    extra: serde_json::Map<String, Value>,
}

impl HostError {
    fn new(code: &str, message: impl Into<String>) -> Self {
        Self {
            code: code.to_string(),
            message: message.into(),
            extra: serde_json::Map::new(),
        }
    }

    fn with(mut self, key: &str, value: impl Into<Value>) -> Self {
        self.extra.insert(key.to_string(), value.into());
        self
    }

    /// The `error` object of a reply.
    fn to_json(&self) -> Value {
        let mut object = self.extra.clone();
        object.insert("code".to_string(), json!(self.code));
        object.insert("message".to_string(), json!(self.message));
        Value::Object(object)
    }
}

impl From<ApiError> for HostError {
    fn from(error: ApiError) -> Self {
        Self::new(error.code(), error.to_string())
    }
}

impl From<String> for HostError {
    fn from(message: String) -> Self {
        Self::new("ERROR", message)
    }
}

impl From<transfer::Failure> for HostError {
    fn from(failure: transfer::Failure) -> Self {
        Self::new(failure.code, failure.message)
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
    vault: secrets::Vault,
    tunnel: TunnelManager,
    app_device_lock: Option<state::AppDeviceLock>,
    /// The stored device was compared with the account's device list in
    /// this process (so a device without IPv6 is not looked up again on
    /// every connect).
    device_checked: bool,
    /// "Send this device to another computer" (see transfer.rs).
    transfer: transfer::Transfer,
    /// What the Mullvad app reports, in unit tests (which must never run
    /// the real Mullvad CLI). `None` there means "no app found".
    #[cfg(test)]
    app_probe_for_tests: Option<AppProbe>,
}

/// What sending the Mullvad desktop app's device needs to know from the app
/// (through its CLI, which asks for no password).
#[derive(Clone, Debug, Default)]
struct AppProbe {
    /// The app reports that it is logged out (its device is gone).
    logged_out: bool,
    /// The account number the app is logged in with.
    account_number: Option<String>,
    /// The app's device key has changed since this profile copied it.
    stale: bool,
}

/// The message of `SHARED_DEVICE_CHANGED`: a device imported from another
/// computer no longer matches its record at Mullvad (the computer it came
/// from, or its desktop app, replaced the key). This computer never changes
/// that device itself.
const SHARED_DEVICE_CHANGED_MESSAGE: &str = "The device this computer received has a new key on the computer it came from, so it no longer works here. Log out here (that only removes it from this computer), then send it from the other computer again.";

impl Host {
    async fn new() -> Self {
        let vault = secrets::Vault::new(
            state::state_dir(),
            secrets::entry_name(&state::profile_id()),
            secrets::platform_store(),
        );
        Self::with_vault(vault).await
    }

    async fn with_vault(mut vault: secrets::Vault) -> Self {
        let mut state = vault.load().await;
        // The host has no child process, so a connection recorded by an
        // earlier host process is stale once this process starts.
        state.connection = None;
        vault.save(&state).await;
        Self {
            api: Api::new(),
            state,
            vault,
            tunnel: TunnelManager::new(),
            app_device_lock: None,
            device_checked: false,
            transfer: transfer::Transfer::new(),
            #[cfg(test)]
            app_probe_for_tests: None,
        }
    }

    #[cfg(test)]
    fn vault_dir_for_tests(&self) -> std::path::PathBuf {
        self.vault.dir().to_path_buf()
    }

    /// Persist the state; secrets go to the credential store when possible.
    async fn save(&mut self) {
        self.vault.save(&self.state).await;
    }

    /// Load secrets that are still locked in the credential store. Fails
    /// with `CREDENTIALS_LOCKED` instead of waiting for a prompt forever.
    async fn unlock(&mut self) -> Result<(), HostError> {
        match self.vault.unlock(&mut self.state).await {
            Ok(()) => Ok(()),
            Err(message) => Err(self.credentials_locked(message)),
        }
    }

    /// `CREDENTIALS_LOCKED` with `retry_after_ms`: when retrying makes
    /// sense (soon while a prompt is open, after the back-off otherwise).
    fn credentials_locked(&self, message: String) -> HostError {
        let retry = u64::try_from(self.vault.retry_after().as_millis()).unwrap_or(u64::MAX);
        HostError::new("CREDENTIALS_LOCKED", message).with("retry_after_ms", retry)
    }

    /// What `ping` lists as supported, so the extension can adapt its UI.
    fn features() -> Vec<&'static str> {
        let mut features = vec!["detect_account", "transfer"];
        if app_device::SUPPORTED {
            features.push("app_device");
        }
        features
    }

    /// The `credential_storage` summary for `status` (the full object, the
    /// same as in `diagnose`).
    fn credential_storage(&self) -> Value {
        self.vault.status()
    }

    async fn handle(&mut self, command: &str, args: &Value) -> Result<Value, HostError> {
        // Pick up a credential-store answer that arrived after its timeout.
        self.vault.poll(&mut self.state).await;
        self.check_tunnel().await;
        // Store a device received from another computer, if one arrived.
        self.transfer_tick().await;
        if matches!(command, "login" | "logout" | "use_app_device") {
            // These replace the account or device a transfer is about.
            self.transfer.cancel();
            self.apply_share_revert().await;
        }
        match command {
            "ping" => Ok(json!({
                "version": HOST_VERSION,
                "logged_in": self.logged_in(),
                "helper": "rust",
                // "macos" | "linux" | "windows"
                "platform": PLATFORM,
                // Optional features of this build: "app_device" (share the
                // desktop app's device key), "detect_account" (read the
                // account number from the Mullvad CLI).
                "features": Host::features(),
                // Credential stores this build can use, preferred first;
                // "file" is the protected-file fallback.
                "credential_backends": secrets::supported_backends(),
                "device_source": self.state.device_source,
                "app_device_present": state::app_device_file().exists(),
                "profile_id": state::profile_id(),
                "app_device_locked": self.app_device_lock.is_some(),
                "credentials_locked": self.vault.is_locked(),
                // `connect` accepts these `obfuscation` values; "auto" runs
                // the whole fallback sequence inside the helper.
                "obfuscation_methods": obfuscation::Setting::ALL.map(obfuscation::Setting::as_str),
                // Version of "Send this device to another computer" (the
                // `transfer_*` commands); absent in older helpers.
                "transfer": transfer::PROTOCOL_VERSION,
            })),
            "login" => self.login(args).await,
            "logout" => self.logout().await,
            "account" => self.account_payload().await,
            "servers" => self.servers(args).await,
            "detect_account" => self.detect_account().await,
            "use_app_device" => self.use_app_device().await,
            "devices" => self.devices().await,
            // The extension has always sent "revokeDevice"; accept both.
            "revoke_device" | "revokeDevice" => self.revoke_device(args).await,
            "connect" => self.connect(args).await,
            "disconnect" => self.disconnect().await,
            "status" => Ok(self.status().await),
            "diagnose" => Ok(self.diagnose().await),
            "transfer_receive" => self.transfer_receive(args).await,
            "transfer_send" => self.transfer_send(args).await,
            "transfer_pick" => self.transfer_pick(args),
            "transfer_confirm" => self.transfer_confirm().await,
            "transfer_cancel" => {
                let status = self.transfer.cancel();
                self.apply_share_revert().await;
                Ok(status)
            }
            "transfer_status" => Ok(self.transfer.status()),
            other => Err(HostError::new(
                "UNKNOWN_COMMAND",
                format!("Unknown command: {other}"),
            )),
        }
    }

    /// Notice a tunnel whose tasks have died: release it (the SOCKS5 port
    /// included) and remember why, so `status` reports the failure.
    async fn check_tunnel(&mut self) {
        if let Some(reason) = self.tunnel.check_health().await {
            self.app_device_lock = None;
            self.state.connection = None;
            self.state.last_error = Some(format!("The tunnel stopped: {reason}"));
            self.save().await;
        }
    }

    fn logged_in(&self) -> bool {
        self.state.account_number.is_some()
            || self.state.device_source.as_deref() == Some("mullvad-app")
            // Credentials exist but are still locked in the store.
            || self.vault.is_locked()
    }

    async fn login(&mut self, args: &Value) -> Result<Value, HostError> {
        let account = state::normalize_account(
            args.get("account_number")
                .and_then(Value::as_str)
                .unwrap_or(""),
        )
        .map_err(|message| HostError::new("INVALID_ACCOUNT_INPUT", message))?;
        // The previous account's device can only be revoked with its token.
        self.unlock().await?;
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
                    // A device imported from another computer is still that
                    // computer's: only forget it here.
                    if let (Some(device_id), false) = (device.id, device.imported) {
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
                self.save().await;
                return Err(error.into());
            }
        };
        self.state.access_token = Some(auth.access_token);
        self.state.token_expiry = auth.expiry;
        self.state.last_error = None;
        // The login itself succeeded: persist it before anything else can
        // fail, so the session never holds an account and token that are
        // not saved (and lost or contradicted by the next start).
        self.save().await;
        let token = self
            .state
            .access_token
            .clone()
            .ok_or_else(|| HostError::new("API_ERROR", "Mullvad returned no access token."))?;
        let devices = self.api.devices(&token).await?;
        self.sync_device(&devices).await;
        self.account_payload_with_devices(devices).await
    }

    async fn logout(&mut self) -> Result<Value, HostError> {
        // Without the token the device cannot be revoked, but logging out
        // must still work when the stored credentials are unreadable.
        let unlock_error = self.unlock().await.err();
        if self.state.device_source.as_deref() == Some("mullvad-app") {
            self.tunnel.disconnect().await;
            self.app_device_lock = None;
            let store_warning = self.forget_local().await;
            return Ok(json!({
                "logged_out": true,
                "warning": join_warnings([
                    Some("Stopped using the Mullvad app device. The app's device stays registered.".to_string()),
                    store_warning,
                ])
            }));
        }

        if self
            .state
            .device
            .as_ref()
            .is_some_and(|device| device.imported)
        {
            // Revoking it would cut off the computer it was sent from.
            self.tunnel.disconnect().await;
            self.app_device_lock = None;
            let store_warning = self.forget_local().await;
            return Ok(json!({
                "logged_out": true,
                "warning": join_warnings([
                    Some("This computer used a device sent from another computer. It was removed from this computer only; the other computer keeps using it.".to_string()),
                    store_warning,
                ])
            }));
        }
        let mut warning: Option<String> = unlock_error.map(|error| {
            format!(
                "The device could not be revoked because the saved credentials were not readable: {}",
                error.message
            )
        });
        if let (Some(token), Some(device_id)) = (
            self.state.access_token.clone(),
            self.state
                .device
                .as_ref()
                .and_then(|device| device.id.clone()),
        ) {
            if let Err(error) = self.api.delete_device(&token, &device_id).await {
                warning = Some(format!("Device could not be revoked: {error}"));
            }
        }
        self.tunnel.disconnect().await;
        self.app_device_lock = None;
        let store_warning = self.forget_local().await;
        Ok(json!({ "logged_out": true, "warning": join_warnings([warning, store_warning]) }))
    }

    /// Delete the local credentials: the credential-store entry, the
    /// imported app-device key and the state. Returns a warning if the store
    /// entry could not be removed yet.
    async fn forget_local(&mut self) -> Option<String> {
        let warning = self.vault.forget().await;
        let _ = std::fs::remove_file(state::app_device_file());
        self.state = State::default();
        self.save().await;
        warning
    }

    async fn account_payload(&mut self) -> Result<Value, HostError> {
        if self.state.device_source.as_deref() == Some("mullvad-app") {
            return Ok(self.app_account_payload().await);
        }
        self.unlock().await?;
        let token = self.token(false).await?;
        let devices = match self.api.devices(&token).await {
            Ok(devices) => devices,
            Err(error) if error.code() == "INVALID_ACCESS_TOKEN" => {
                let token = self.token(true).await?;
                self.api.devices(&token).await?
            }
            Err(error) => return Err(error.into()),
        };
        self.sync_device(&devices).await;
        self.account_payload_with_devices(devices).await
    }

    /// Bring the stored device in line with the account's device list,
    /// without ever creating a device:
    ///
    /// - Imported from another computer, and its key at Mullvad is no
    ///   longer the one stored here: left alone (see
    ///   [`shared_device_changed`]).
    /// - Gone from the account: forgotten (its key is useless now).
    /// - Present: the non-secret details are refreshed from the list, so a
    ///   device stored before it had an IPv6 address (or whose details were
    ///   lost with a damaged state file) gets them. It is found by id, or by
    ///   its public key when the id is unknown.
    async fn sync_device(&mut self, devices: &[api::ApiDevice]) {
        self.device_checked = true;
        if self
            .state
            .device
            .as_ref()
            .is_some_and(|device| shared_device_changed(device, devices))
        {
            // Taking the account's public key would pair it with a private
            // key it does not belong to. The device stays as it is, and
            // `connect` says why it cannot be used.
            log::warn!("the imported device has a different key at Mullvad");
            return;
        }
        let Some(device) = self.state.device.as_mut() else {
            return;
        };
        let known = devices.iter().find(|known| match &device.id {
            Some(id) => &known.id == id,
            None => device.public_key.as_deref() == Some(known.pubkey.as_str()),
        });
        let Some(known) = known else {
            if device.id.is_some() {
                self.state.device = None;
                self.save().await;
            }
            return;
        };
        let refreshed = state::Device {
            id: Some(known.id.clone()),
            name: Some(known.name.clone()),
            ipv4_address: Some(known.ipv4_address.clone()),
            ipv6_address: known.ipv6_address.clone().or(device.ipv6_address.clone()),
            created: known.created.clone().or(device.created.clone()),
            public_key: Some(known.pubkey.clone()),
            ..device.clone()
        };
        let changed = refreshed.id != device.id
            || refreshed.name != device.name
            || refreshed.ipv4_address != device.ipv4_address
            || refreshed.ipv6_address != device.ipv6_address
            || refreshed.public_key != device.public_key;
        if changed {
            *device = refreshed;
            self.save().await;
        }
    }

    async fn account_payload_with_devices(
        &mut self,
        devices: Vec<api::ApiDevice>,
    ) -> Result<Value, HostError> {
        if self.state.device_source.as_deref() == Some("mullvad-app") {
            return Ok(self.app_account_payload().await);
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
            // The device is also used by another computer (sent from or
            // imported on this one), and whether it was imported here.
            "device_shared": self.device_shared(),
            "device_imported": self.device_imported(),
            // The imported device is a desktop app's device on the computer
            // it came from, and whether its key changed there.
            "device_desktop_app": self.device_desktop_app(),
            "device_changed": self
                .state
                .device
                .as_ref()
                .is_some_and(|device| shared_device_changed(device, &devices)),
        }))
    }

    fn device_shared(&self) -> bool {
        self.state
            .device
            .as_ref()
            .is_some_and(|device| device.shared || device.imported)
    }

    fn device_imported(&self) -> bool {
        self.state
            .device
            .as_ref()
            .is_some_and(|device| device.imported)
    }

    fn device_desktop_app(&self) -> bool {
        self.state
            .device
            .as_ref()
            .is_some_and(|device| device.imported && device.desktop_app)
    }

    async fn app_account_payload(&self) -> Value {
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
            // Sent to another computer with "Send this device".
            "device_shared": self.device_shared(),
            "device_imported": false,
            "app_connected": app_device::app_is_connected().await,
        })
    }

    /// A valid access token, refreshed when `force` is set or none is
    /// stored. A new token is saved.
    async fn token(&mut self, force: bool) -> Result<String, HostError> {
        let before = self.state.access_token.clone();
        let token = api::ensure_token(&self.api, &mut self.state, force).await?;
        if self.state.access_token != before {
            self.save().await;
        }
        Ok(token)
    }

    async fn use_app_device(&mut self) -> Result<Value, HostError> {
        if !app_device::SUPPORTED {
            return Err(HostError::new(
                app_device::UNSUPPORTED_CODE,
                app_device::UNSUPPORTED_MESSAGE,
            ));
        }
        self.unlock().await?;
        if app_device::app_is_logged_out().await {
            return Err(HostError::new(
                "APP_LOGGED_OUT",
                "The Mullvad app is logged out. Log in to the app, keep it disconnected, and try again.",
            ));
        }
        let device = app_device::ensure_fresh(self.vault.app_device_key()).await?;
        self.vault
            .set_app_device_key(Some(device.private_key.clone()));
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
        self.save().await;
        Ok(self.app_account_payload().await)
    }

    /// `transfer_receive {label}`: wait for another computer to send its
    /// device. Only while logged out, so nothing here is replaced.
    async fn transfer_receive(&mut self, args: &Value) -> Result<Value, HostError> {
        if self.logged_in() {
            return Err(HostError::new(
                "TRANSFER_LOGGED_IN",
                "This computer is logged in. Log out first to receive a device from another computer.",
            ));
        }
        Ok(self.transfer.start_receive(transfer_label(args)).await?)
    }

    /// `transfer_send {label}`: look for computers in receive mode. With
    /// the extension's own device, or in app-device mode with the desktop
    /// app's device (checked against the app first, see
    /// [`Host::app_transfer_payload`]). A login that has not created its
    /// device yet creates it now, so there is something to send.
    async fn transfer_send(&mut self, args: &Value) -> Result<Value, HostError> {
        let not_available = |message: &str| HostError::new("TRANSFER_NOT_AVAILABLE", message);
        if self.vault.is_locked() {
            self.unlock().await?;
        }
        if self.state.device_source.as_deref() == Some("mullvad-app") {
            self.app_transfer_payload().await?;
            return Ok(self.transfer.start_send(transfer_label(args)));
        }
        if self.state.account_number.is_none() {
            return Err(not_available(
                "Log in on this computer first, then send its device.",
            ));
        }
        if transfer::TransferPayload::from_state(&self.state).is_none() {
            let token = self.token(false).await?;
            self.ensure_device(&token).await?;
        }
        if transfer::TransferPayload::from_state(&self.state).is_none() {
            return Err(not_available("This computer has no device to send."));
        }
        Ok(self.transfer.start_send(transfer_label(args)))
    }

    /// The payload for sending the Mullvad desktop app's device from
    /// app-device mode: the device as this profile holds it, after checking
    /// with the app (through its CLI, without a password prompt) that it is
    /// still logged in and that the copy here is still its current key, and
    /// the account number, which app-device mode does not store and the app
    /// reports. A stale copy is not refreshed here: that needs the
    /// administrator prompt `connect` shows, which would be a surprise in
    /// the middle of a transfer.
    async fn app_transfer_payload(&mut self) -> Result<transfer::TransferPayload, HostError> {
        let not_available = |message: &str| HostError::new("TRANSFER_NOT_AVAILABLE", message);
        if !app_device::SUPPORTED {
            return Err(HostError::new(
                app_device::UNSUPPORTED_CODE,
                app_device::UNSUPPORTED_MESSAGE,
            ));
        }
        let Some(device) = self
            .state
            .device
            .clone()
            .filter(|device| !device.private_key.is_empty())
        else {
            return Err(not_available(
                "This browser has no copy of the Mullvad app's device. Stop using the app device, use it again, then send it.",
            ));
        };
        let probe = self.app_probe(&device).await;
        if probe.logged_out {
            return Err(not_available(
                "The Mullvad app is logged out, so its device no longer exists. Log in to the app, connect here once, then send it.",
            ));
        }
        if probe.stale {
            return Err(not_available(
                "The Mullvad app has replaced its device key since this browser copied it. Connect here once to copy the new key, then send it.",
            ));
        }
        let Some(account) = probe.account_number else {
            return Err(not_available(
                "The account number could not be read from the Mullvad app. Make sure the app is running and logged in, then try again.",
            ));
        };
        transfer::TransferPayload::from_app_device(&account, &device).ok_or_else(|| {
            not_available(
                "The copy of the Mullvad app's device is incomplete. Stop using the app device, use it again, then send it.",
            )
        })
    }

    /// Ask the Mullvad app about `device` (the copy of its device here).
    #[cfg(not(test))]
    async fn app_probe(&self, device: &Device) -> AppProbe {
        let Some(cli) = app_device::find_cli() else {
            return AppProbe::default();
        };
        let account_text = app_device::cli_output(&cli, &["account", "get"])
            .await
            .unwrap_or_default();
        let logged_out = account_text.contains("Not logged in");
        let held = app_device::public_key_for(&device.private_key).ok();
        let stale = match app_device::app_public_key_from_cli().await {
            Some(current) => held.as_deref() != Some(current.as_str()),
            // No key from the CLI: compare the copy's time with the app's
            // device file, as `connect` does.
            None => app_device::is_stale(self.vault.app_device_key().as_deref()).await,
        };
        AppProbe {
            logged_out,
            account_number: cli_account_number(&account_text),
            stale,
        }
    }

    #[cfg(test)]
    async fn app_probe(&self, _device: &Device) -> AppProbe {
        self.app_probe_for_tests.clone().unwrap_or_default()
    }

    fn transfer_pick(&mut self, args: &Value) -> Result<Value, HostError> {
        let peer_id = args
            .get("peer_id")
            .and_then(Value::as_str)
            .ok_or_else(|| HostError::new("INVALID_INPUT", "Missing peer id."))?;
        Ok(self.transfer.pick(peer_id)?)
    }

    /// `transfer_confirm`: this computer's user says the codes match. On
    /// the sending side the device is marked as shared before anything is
    /// sent (and the mark is taken back if nothing leaves after all), so a
    /// device that may be on another computer is never shown as unshared.
    async fn transfer_confirm(&mut self) -> Result<Value, HostError> {
        let sending = self.transfer.role() == transfer::Role::Send
            && self.transfer.phase() == transfer::Phase::Verify
            && !self.transfer.confirmed();
        if !sending {
            return Ok(self.transfer.confirm(None)?);
        }
        let payload = if self.state.device_source.as_deref() == Some("mullvad-app") {
            // Checked again: the app may have replaced its key or logged out
            // while the codes were compared.
            self.app_transfer_payload().await
        } else {
            transfer::TransferPayload::from_state(&self.state).ok_or_else(|| {
                HostError::new(
                    "TRANSFER_NOT_AVAILABLE",
                    "This computer no longer has a device to send.",
                )
            })
        };
        let payload = match payload {
            Ok(payload) => payload,
            Err(error) => {
                self.transfer.cancel();
                self.apply_share_revert().await;
                return Err(error);
            }
        };
        let was_shared = self.device_shared();
        if let Some(device) = self.state.device.as_mut() {
            device.shared = true;
        }
        self.save().await;
        self.transfer.mark_shared(!was_shared);
        let result = self.transfer.confirm(Some(payload));
        self.apply_share_revert().await;
        Ok(result?)
    }

    /// Housekeeping for a running transfer, done at the start of every
    /// command: store a received device, and take back the "shared" mark of
    /// a send that ended before anything left this computer.
    async fn transfer_tick(&mut self) {
        self.apply_share_revert().await;
        let Some(pending) = self.transfer.take_import() else {
            return;
        };
        let generation = pending.generation();
        let result = self.import_transferred(&pending.payload).await;
        let stored = result.is_ok();
        // Answers the sender at once; the full account details follow.
        self.transfer.complete_import(pending, result);
        if stored && Self::refresh_after_import() {
            if let Ok(Ok(account)) =
                tokio::time::timeout(IMPORT_REFRESH_WAIT, self.account_payload()).await
            {
                self.transfer.update_account(generation, account);
            }
        }
    }

    /// Whether an import fetches the account details right away (not in
    /// unit tests, which must not reach the Mullvad API).
    fn refresh_after_import() -> bool {
        !cfg!(test)
    }

    async fn apply_share_revert(&mut self) {
        if self.transfer.take_share_revert() {
            if let Some(device) = self.state.device.as_mut() {
                device.shared = false;
            }
            self.save().await;
        }
    }

    /// Store a device received from another computer the way `login`
    /// stores an account: through the vault (credential store or the file
    /// fallback), without creating a device at the Mullvad API. The access
    /// token is fetched later with the account number, like after a restart.
    async fn import_transferred(
        &mut self,
        payload: &transfer::TransferPayload,
    ) -> Result<Value, transfer::Failure> {
        let failed = |message: &str| transfer::Failure::new(transfer::IMPORT_FAILED, message);
        if self.logged_in() {
            return Err(failed(
                "The receiving computer was logged in meanwhile, so nothing was changed there.",
            ));
        }
        payload.validate().map_err(|message| failed(&message))?;
        let mut device = payload.to_device();
        device.shared = true;
        device.imported = true;
        self.tunnel.disconnect().await;
        self.app_device_lock = None;
        let location = self.state.last_location.clone();
        self.state = State {
            account_number: Some(payload.account_number.clone()),
            device: Some(device),
            last_location: location,
            ..State::default()
        };
        self.device_checked = false;
        self.save().await;
        log::info!("stored a device received from another computer");
        Ok(self.offline_account_payload())
    }

    /// The `login` payload as far as it is known without the Mullvad API.
    fn offline_account_payload(&self) -> Value {
        let device = self.state.device.as_ref();
        json!({
            "logged_in": self.state.account_number.is_some(),
            "masked_account": self.state.account_number.as_deref().map(state::mask_account),
            "token_expiry": self.state.token_expiry,
            "account_expiry": null,
            "device_name": device.and_then(|device| device.name.clone()),
            "device_count": null,
            "max_devices": 5,
            "has_extension_device": device.is_some(),
            "device_shared": self.device_shared(),
            "device_imported": self.device_imported(),
            "device_desktop_app": self.device_desktop_app(),
            "device_changed": false,
        })
    }

    async fn servers(&mut self, args: &Value) -> Result<Value, HostError> {
        let refresh = args
            .get("refresh")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        if refresh {
            let _ = std::fs::remove_file(state::relay_cache_file());
        }
        let relays = self.api.relays().await?;
        Ok(servers_payload(&relays))
    }

    async fn detect_account(&mut self) -> Result<Value, HostError> {
        if self.vault.is_locked() {
            self.unlock().await?;
        }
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
        let text = app_device::cli_output(&cli, &["account", "get"])
            .await
            .map_err(|error| HostError::new("DETECT_FAILED", error))?;
        if let Some(account) = cli_account_number(&text) {
            return Ok(json!({
                "account_number": account,
                "masked_account": state::mask_account(&account),
                "source": "mullvad-app",
            }));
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
        self.unlock().await?;
        let token = self.token(false).await?;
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
        // The id goes into the API URL path with the account's bearer
        // token; never let it change the path or add a query.
        if !is_valid_device_id(&device_id) {
            return Err(HostError::new("INVALID_INPUT", "Invalid device id."));
        }
        self.unlock().await?;
        let token = self.token(false).await?;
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
            // Saving without the device removes its private key from the
            // credential store (or the state file).
            self.state.device = None;
            self.state.connection = None;
            self.save().await;
        }
        Ok(json!({ "revoked": true, "was_extension_device": was_extension }))
    }

    async fn ensure_device(&mut self, token: &str) -> Result<Device, HostError> {
        if let Some(device) = &self.state.device {
            // A device imported from another computer is checked against
            // the account on every connect: the computer it came from (or
            // its desktop app) may have replaced its key at any time.
            if !device.imported
                && !device.private_key.is_empty()
                && device.ipv4_address.is_some()
                && (device.ipv6_address.is_some() || self.device_checked)
            {
                return Ok(device.clone());
            }
        }
        let devices = self.api.devices(token).await?;
        if let Some(device) = self.stored_device_for(&devices).await? {
            return Ok(device);
        }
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
                    self.save().await;
                    return Ok(device);
                }
                Err(error) if error.code() == "PUBKEY_IN_USE" && attempt == 0 => continue,
                Err(error) => return Err(error.into()),
            }
        }
        Err(HostError::new(
            "DEVICE_ERROR",
            "Could not register a WireGuard device.",
        ))
    }

    /// The stored device after comparing it with the account's device
    /// list, if it can be used as it is. A device stored without its IPv6
    /// address (older helpers) or without its details (recovered from the
    /// credential store) is completed from the account instead of being
    /// replaced. An imported device whose key changed at Mullvad fails with
    /// `SHARED_DEVICE_CHANGED`: it is neither re-keyed nor replaced here,
    /// since it belongs to the computer it came from. One removed from the
    /// account is forgotten (`None`), so this computer then registers its
    /// own.
    async fn stored_device_for(
        &mut self,
        devices: &[api::ApiDevice],
    ) -> Result<Option<Device>, HostError> {
        self.sync_device(devices).await;
        let Some(device) = &self.state.device else {
            return Ok(None);
        };
        if shared_device_changed(device, devices) {
            return Err(HostError::new(
                "SHARED_DEVICE_CHANGED",
                SHARED_DEVICE_CHANGED_MESSAGE,
            ));
        }
        if !device.private_key.is_empty() && device.ipv4_address.is_some() {
            return Ok(Some(device.clone()));
        }
        Ok(None)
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
        let setting_value = args
            .get("obfuscation")
            .and_then(Value::as_str)
            .unwrap_or("off");
        let setting = obfuscation::Setting::parse(setting_value).ok_or_else(|| {
            HostError::new(
                "UNKNOWN_OBFUSCATION",
                format!(
                    "Unknown obfuscation mode {setting_value:?}. {}",
                    obfuscation::Setting::expected()
                ),
            )
        })?;
        // "Device IP version": the family used to reach the first relay.
        // Inside the tunnel both families are used whenever the device has
        // an IPv6 address, whatever this setting says.
        let ip_version = IpVersion::parse(
            args.get("device_ip_version")
                .and_then(Value::as_str)
                .unwrap_or("auto"),
        )
        .ok_or_else(|| {
            HostError::new(
                "UNSUPPORTED_IP_VERSION",
                "Unknown IP version. Use \"auto\", \"ipv4\" or \"ipv6\".",
            )
        })?;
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

        self.unlock().await?;

        // The desktop-app device key must not be used by two browser profiles
        // at the same time. Acquire the cross-profile lock before reading the
        // app key so a second profile fails without an admin prompt.
        let app_mode = self.state.device_source.as_deref() == Some("mullvad-app");
        if app_mode && !app_device::SUPPORTED {
            return Err(HostError::new(
                app_device::UNSUPPORTED_CODE,
                app_device::UNSUPPORTED_MESSAGE,
            ));
        }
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
            if app_device::app_is_connected().await {
                return Err(HostError::new(
                    "APP_CONNECTED",
                    "The Mullvad desktop app is connected. Disconnect it first; the extension and the app cannot use the same device at the same time.",
                ));
            }
            if app_device::app_is_logged_out().await {
                return Err(HostError::new(
                    "APP_LOGGED_OUT",
                    "The Mullvad app is logged out, so its device was removed. Log in and try again.",
                ));
            }
            let mut device = app_device::ensure_fresh(self.vault.app_device_key()).await?;
            self.vault
                .set_app_device_key(Some(device.private_key.clone()));
            keep_share_mark(self.state.device.as_ref(), &mut device);
            self.state.device = Some(device.clone());
            self.save().await;
            device
        } else {
            if self.state.account_number.is_none() {
                return Err(HostError::new(
                    "NOT_LOGGED_IN",
                    "Log in with your Mullvad account first.",
                ));
            }
            let token = self.token(true).await?;
            self.ensure_device(&token).await?
        };

        self.tunnel.disconnect().await;
        let relays = self.api.relays().await?;
        let proxy_port = self
            .tunnel
            .prepare_proxy()
            .map_err(|error| HostError::new("PORT_ERROR", format!("{error:#}")))?;
        let request = ConnectRequest {
            country: country.clone(),
            city: city.clone(),
            entry_country,
            entry_city,
            prefer_local,
            quantum_resistant,
            multihop,
            setting,
            ip_version,
            params: ConnectParams {
                proxy_port,
                handshake_timeout,
                dns_server,
                dns_block_mask,
                outer: IpFamily::V4,
                setting,
                fallback: false,
            },
        };
        let mut attempt = Attempt {
            tunnel: &mut self.tunnel,
            device: &device,
            relays: &relays,
            request: &request,
        };
        let ((relay_info, entry_info), _) =
            run_steps(&mut attempt, &connection_steps(setting), Attempt::run).await?;

        let tunnel_ipv6 = self.tunnel.tunnel_ipv6();
        let report = self
            .tunnel
            .outer_report()
            .cloned()
            .ok_or_else(|| HostError::new("TUNNEL_FAILED", "The tunnel is not connected."))?;
        let obfuscation = report.method.map(|method| method.as_str().to_string());
        self.state.connection = Some(Connection {
            proxy_port,
            relay: Some(relay_info.clone()),
            entry_relay: entry_info.clone(),
            multihop,
            obfuscation: obfuscation.clone(),
            ip_version: Some(report.family.as_str().to_string()),
            tunnel_ipv6,
            started_at: Some(chrono::Utc::now().to_rfc3339()),
            pid: None,
        });
        self.state.last_location = Some(LocationChoice {
            country: country.clone(),
            city: city.clone(),
        });
        self.state.last_error = None;
        self.save().await;
        if let Some(lock) = app_lock {
            self.app_device_lock = Some(lock);
        }
        let mut result = json!({
            "connected": true,
            "relay": relay_info,
            "proxy": { "host": "127.0.0.1", "port": proxy_port },
            "device_name": device.name,
            "quantum_resistant": quantum_resistant,
            // The family actually used to reach the first relay.
            "device_ip_version": report.family.as_str(),
            "ip_version_setting": ip_version.as_str(),
            "tunnel_ipv6": tunnel_ipv6,
            "obfuscation": obfuscation,
            // Always null since Shadowsocks is relay-hosted; kept for older
            // extensions, which read it.
            "bridge": Value::Null,
            "dns_block_mask": dns_block_mask,
            "dns": dns_server.to_string(),
        });
        add_obfuscation_fields(&mut result, &report);
        if multihop {
            result["entry_relay"] = json!(entry_info);
            result["multihop"] = json!(true);
        }
        Ok(result)
    }

    async fn disconnect(&mut self) -> Result<Value, HostError> {
        self.tunnel.disconnect().await;
        self.app_device_lock = None;
        self.state.connection = None;
        self.state.last_error = None;
        self.save().await;
        Ok(json!({ "connected": false }))
    }

    async fn status(&mut self) -> Value {
        let app_mode = self.state.device_source.as_deref() == Some("mullvad-app");
        if self.tunnel.is_connected() {
            let relay = self.tunnel.relay().cloned();
            let entry_relay = self.tunnel.entry_relay().cloned();
            let proxy_port = self.tunnel.proxy_port();
            let mut status = json!({
                "status": "connected",
                "logged_in": self.logged_in(),
                "device_ip_version": self.tunnel.outer_family().unwrap_or(IpFamily::V4).as_str(),
                "tunnel_ipv6": self.tunnel.tunnel_ipv6(),
                "relay": relay,
                "entry_relay": entry_relay,
                "multihop": self.tunnel.is_multihop(),
                // Always null (relay-hosted Shadowsocks); kept for older
                // extensions.
                "bridge": Value::Null,
                "obfuscation": self.tunnel.obfuscation(),
                "dns_block_mask": self.tunnel.dns_block_mask(),
                "dns": self.tunnel.dns_server().to_string(),
                "proxy": proxy_port.map(|port| json!({ "host": "127.0.0.1", "port": port })),
                "since": self.state.connection.as_ref().and_then(|connection| connection.started_at.clone()),
                "credentials_locked": self.vault.is_locked(),
                "credential_storage": self.credential_storage(),
                "device_source": self.state.device_source,
                "app_connected": if app_mode { app_device::app_is_connected().await } else { false },
            });
            if let Some(report) = self.tunnel.outer_report() {
                add_obfuscation_fields(&mut status, report);
            }
            return status;
        }
        if self.state.connection.is_some() {
            self.state.connection = None;
            self.save().await;
        }
        if let Some(reason) = self.tunnel.failure() {
            // The connection died on its own (not a disconnect). The
            // extension treats "error" like a lost connection: it reconnects
            // or keeps its kill switch closed. `error` is the message it
            // shows; `error_code` is additive.
            return json!({
                "status": "error",
                "error": format!("The tunnel stopped unexpectedly ({reason})."),
                "error_code": "TUNNEL_FAILED",
                "logged_in": self.logged_in(),
                "credentials_locked": self.vault.is_locked(),
                "credential_storage": self.credential_storage(),
                "device_source": self.state.device_source,
                "app_connected": if app_mode { app_device::app_is_connected().await } else { false },
            });
        }
        json!({
            "status": "disconnected",
            "logged_in": self.logged_in(),
            "credentials_locked": self.vault.is_locked(),
            "credential_storage": self.credential_storage(),
            "device_source": self.state.device_source,
            "app_connected": if app_mode { app_device::app_is_connected().await } else { false },
        })
    }

    async fn diagnose(&mut self) -> Value {
        let status = self.status().await;
        json!({
            "host_version": HOST_VERSION,
            "helper": "rust",
            "platform": PLATFORM,
            "features": Host::features(),
            "state_dir": state::state_dir().display().to_string(),
            "logged_in": self.logged_in(),
            "device": {
                "name": self.state.device.as_ref().and_then(|device| device.name.clone()),
                "id": self.state.device.as_ref().and_then(|device| device.id.clone()),
            },
            "device_source": self.state.device_source,
            "app_device_present": state::app_device_file().exists(),
            "app_connected": if self.state.device_source.as_deref() == Some("mullvad-app") {
                app_device::app_is_connected().await
            } else { false },
            "dns": format!("{}:53 (TCP via tunnel)", self.tunnel.dns_server()),
            "dns_block_mask": self.tunnel.dns_block_mask(),
            // Family of the connection to the first relay; null while
            // disconnected.
            "device_ip_version": self.tunnel.outer_family().map(IpFamily::as_str),
            "tunnel_ipv6": self.tunnel.tunnel_ipv6(),
            // null without a device (nothing to say yet).
            "device_has_ipv6": self.state.device.as_ref().map(|device| {
                tunnel::device_tunnel_ipv6(device, netstack::IPV6_MIN_MTU).is_some()
            }),
            // What carries the first hop while connected; null otherwise.
            "obfuscation": self.tunnel.outer_report().map(|report| json!({
                "method": report.method.map(obfuscation::Method::as_str),
                "setting": report.setting.as_str(),
                "port": report.port,
                "family": report.family.as_str(),
                "fallback": report.fallback,
            })),
            "obfuscation_methods": obfuscation::Setting::ALL.map(obfuscation::Setting::as_str),
            "profile_id": state::profile_id(),
            "app_device_locked": self.app_device_lock.is_some(),
            "status": status,
            "last_error": self.state.last_error,
            "credential_storage": self.vault.status(),
            // Who may use the SOCKS5 port (additive): "same-user" or
            // "unrestricted", the mechanism, and refusal/error counters.
            "proxy_access": peercred::PeerGuard::global().status(),
        })
    }
}

async fn run_host() {
    run_host_on(&mut tokio::io::stdin(), &mut tokio::io::stdout()).await;
}

/// Serve native messages from `reader` until it closes. Replies go to `writer`.
async fn run_host_on<R, W>(reader: &mut R, writer: &mut W)
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut host: Option<Host> = None;
    loop {
        let message = match read_message_from(reader).await {
            Incoming::Message(message) => message,
            Incoming::Invalid { code, message } => {
                // Only the code: a parser message can quote the message,
                // which may contain an account number.
                log::warn!("rejected native message ({code})");
                let reply = json!({
                    "id": Value::Null,
                    "ok": false,
                    "error": { "code": code, "message": message }
                });
                if write_message_to(writer, &reply).await.is_err() {
                    break;
                }
                continue;
            }
            Incoming::Closed => break,
        };
        let id = message.get("id").cloned().unwrap_or(Value::Null);
        let requested_profile = message
            .get("profile_id")
            .and_then(Value::as_str)
            .unwrap_or("default")
            .to_string();
        if host.is_none() {
            if let Err(error) = state::set_profile(&requested_profile) {
                let _ = write_message_to(
                    writer,
                    &json!({
                        "id": id,
                        "ok": false,
                        "error": { "code": "PROFILE_ERROR", "message": error }
                    }),
                )
                .await;
                break;
            }
            host = Some(Host::new().await);
        } else if requested_profile != state::profile_id() {
            let reply = json!({
                "id": id,
                "ok": false,
                "error": {
                    "code": "PROFILE_ERROR",
                    "message": "This helper is already bound to another browser profile."
                }
            });
            if write_message_to(writer, &reply).await.is_err() {
                break;
            }
            continue;
        }

        let host = host.as_mut().expect("host initialized");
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
                    "error": error.to_json()
                })
            }
        };
        if write_message_to(writer, &response).await.is_err() {
            break;
        }
    }
    if let Some(mut host) = host {
        host.tunnel.disconnect().await;
        if host.state.connection.take().is_some() {
            host.save().await;
        }
    }
}

/// How long an import waits for the account details from the Mullvad API
/// before the status shows what is known without them.
const IMPORT_REFRESH_WAIT: Duration = Duration::from_secs(10);

/// The account number in the output of `mullvad account get`
/// ("Mullvad account: 1234..."), if the app is logged in.
fn cli_account_number(text: &str) -> Option<String> {
    text.lines().find_map(|line| {
        let rest = line.trim_start().strip_prefix("Mullvad account:")?;
        let account: String = rest.chars().filter(|c| c.is_ascii_digit()).collect();
        (account.len() >= 9).then_some(account)
    })
}

/// Whether `device`, imported from another computer, no longer matches its
/// record in the account's device list `devices`: the record with its id
/// has a different public key (the computer it came from, or the desktop
/// app there, replaced the key), or, for a device without an id, no record
/// has its key. A device removed from the account is not "changed" (it is
/// simply gone). Always false for this computer's own devices.
fn shared_device_changed(device: &Device, devices: &[api::ApiDevice]) -> bool {
    if !device.imported {
        return false;
    }
    let held = app_device::public_key_for(&device.private_key)
        .ok()
        .or_else(|| device.public_key.clone());
    let Some(held) = held else {
        return false;
    };
    match &device.id {
        Some(id) => devices
            .iter()
            .find(|known| &known.id == id)
            .is_some_and(|known| known.pubkey != held),
        None => !devices.iter().any(|known| known.pubkey == held),
    }
}

/// Carry the "sent to another computer" mark of the desktop app's device
/// over to a fresh copy of it (`connect` copies the app's device again
/// whenever the app replaced its key). Same device id: still the device
/// the other computer was given.
fn keep_share_mark(previous: Option<&Device>, fresh: &mut Device) {
    if let Some(previous) = previous {
        if previous.shared && previous.id.is_some() && previous.id == fresh.id {
            fresh.shared = true;
        }
    }
}

/// The `label` argument of `transfer_receive`/`transfer_send` (sanitised by
/// the transfer module).
fn transfer_label(args: &Value) -> &str {
    args.get("label").and_then(Value::as_str).unwrap_or("")
}

/// Join optional warnings into one message, or `None` if there are none.
fn join_warnings<const N: usize>(warnings: [Option<String>; N]) -> Option<String> {
    let parts: Vec<String> = warnings.into_iter().flatten().collect();
    (!parts.is_empty()).then(|| parts.join(" "))
}

/// Add the additive obfuscation fields of `connect` / `status` replies.
fn add_obfuscation_fields(value: &mut Value, report: &OuterReport) {
    // `obfuscation` itself (the method, or null for plain WireGuard) is set
    // by the caller, as before.
    value["obfuscation_setting"] = json!(report.setting.as_str());
    value["obfuscation_port"] = json!(report.port);
    value["obfuscation_fallback"] = json!(report.fallback);
}

/// One way of connecting, tried by `connect`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Step {
    /// Plain WireGuard (`off`, and `auto`'s first step).
    Plain,
    /// One of Mullvad's relay-side methods (`shadowsocks`, `udp2tcp`,
    /// `quic`, `lwo`).
    Single(Method),
    /// `auto`'s second step: race every method of one relay.
    Race,
}

impl Step {
    fn label(self) -> String {
        match self {
            Self::Plain => "Plain WireGuard".to_string(),
            Self::Single(method) => format!("{} obfuscation", method.label()),
            Self::Race => "Automatic obfuscation".to_string(),
        }
    }
}

/// How long `auto`'s plain-WireGuard step waits for a handshake before the
/// race starts. Matches the extension's long-standing direct attempt.
const AUTO_PLAIN_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(12);

/// The steps of a `connect` request, in order. `auto` mirrors Mullvad's
/// automatic anti-censorship: a plain WireGuard attempt first, then one
/// attempt that races every method the chosen relay offers (plain
/// WireGuard, LWO, Shadowsocks, QUIC, UDP-over-TCP).
fn connection_steps(setting: obfuscation::Setting) -> Vec<Step> {
    use obfuscation::Setting;
    match setting {
        Setting::Auto => vec![Step::Plain, Step::Race],
        Setting::Off => vec![Step::Plain],
        Setting::Shadowsocks => vec![Step::Single(Method::Shadowsocks)],
        Setting::Udp2Tcp => vec![Step::Single(Method::Udp2Tcp)],
        Setting::Quic => vec![Step::Single(Method::Quic)],
        Setting::Lwo => vec![Step::Single(Method::Lwo)],
    }
}

type StepFuture<'a, T> = Pin<Box<dyn Future<Output = Result<T, HostError>> + 'a>>;

/// Run `steps` in order until one succeeds; returns its value and step.
///
/// Only a tunnel failure (`TUNNEL_FAILED`) moves on to the next step. Any
/// other error (no matching relay, IP version, credentials) ends the
/// sequence at once, because another method would not fix it. When the
/// last step fails too, its error carries every step's reason.
async fn run_steps<C, T>(
    context: &mut C,
    steps: &[Step],
    attempt: for<'a> fn(&'a mut C, Step, usize) -> StepFuture<'a, T>,
) -> Result<(T, Step), HostError> {
    let mut failures: Vec<String> = Vec::new();
    for (index, step) in steps.iter().copied().enumerate() {
        match attempt(context, step, index).await {
            Ok(value) => {
                if index > 0 {
                    log::info!("connected with {} after a fallback", step.label());
                }
                return Ok((value, step));
            }
            Err(error) if error.code == "TUNNEL_FAILED" && index + 1 < steps.len() => {
                log::warn!(
                    "{} failed, trying {}: {}",
                    step.label(),
                    steps[index + 1].label(),
                    error.message
                );
                failures.push(format!("{}: {}", step.label(), error.message));
            }
            Err(mut error) => {
                if !failures.is_empty() {
                    failures.push(format!("{}: {}", step.label(), error.message));
                    error.message =
                        format!("Every connection method failed. {}", failures.join(" | "));
                }
                return Err(error);
            }
        }
    }
    Err(HostError::new("TUNNEL_FAILED", "There was nothing to try."))
}

/// The validated options of a `connect` request.
struct ConnectRequest {
    country: String,
    city: String,
    entry_country: String,
    entry_city: String,
    prefer_local: bool,
    quantum_resistant: bool,
    multihop: bool,
    setting: obfuscation::Setting,
    ip_version: IpVersion,
    params: ConnectParams,
}

/// Everything one connection step needs.
struct Attempt<'h> {
    tunnel: &'h mut TunnelManager,
    device: &'h Device,
    relays: &'h Value,
    request: &'h ConnectRequest,
}

impl<'h> Attempt<'h> {
    fn run<'a>(
        attempt: &'a mut Attempt<'h>,
        step: Step,
        index: usize,
    ) -> StepFuture<'a, (RelayInfo, Option<RelayInfo>)> {
        Box::pin(attempt.connect(step, index > 0))
    }

    /// Select relays for `step`, then connect. Returns the relay that
    /// carries the traffic (the exit in multihop) and the entry relay.
    async fn connect(
        &mut self,
        step: Step,
        fallback: bool,
    ) -> Result<(RelayInfo, Option<RelayInfo>), HostError> {
        let request = self.request;
        let mut params = request.params;
        params.fallback = fallback;
        if request.setting == obfuscation::Setting::Auto && step == Step::Plain {
            params.handshake_timeout = params.handshake_timeout.min(AUTO_PLAIN_HANDSHAKE_TIMEOUT);
        }
        let requirement = Requirement::for_step(step, request.ip_version);
        if request.multihop {
            let (entry, exit) = select_multihop(self.relays, request, requirement).await?;
            let entry_info = relay_description(self.relays, &entry);
            let exit_info = relay_description(self.relays, &exit);
            let (plan, outer) = first_hop_plan(
                self.relays,
                &entry,
                &entry_info,
                step,
                request.ip_version,
                transport::route_exists,
            )?;
            params.outer = outer;
            self.tunnel
                .connect_multihop(
                    self.device,
                    entry_info.clone(),
                    exit_info.clone(),
                    plan,
                    request.quantum_resistant,
                    &params,
                )
                .await
                .map_err(|error| HostError::new("TUNNEL_FAILED", format!("{error:#}")))?;
            Ok((exit_info, Some(entry_info)))
        } else {
            let relay = select_relay_for(
                self.relays,
                &request.country,
                &request.city,
                request.prefer_local,
                requirement,
            )
            .await?;
            let relay_info = relay_description(self.relays, &relay);
            let (plan, outer) = first_hop_plan(
                self.relays,
                &relay,
                &relay_info,
                step,
                request.ip_version,
                transport::route_exists,
            )?;
            params.outer = outer;
            self.tunnel
                .connect_single_hop(
                    self.device,
                    relay_info.clone(),
                    plan,
                    request.quantum_resistant,
                    &params,
                )
                .await
                .map_err(|error| HostError::new("TUNNEL_FAILED", format!("{error:#}")))?;
            Ok((relay_info, None))
        }
    }
}

/// What the first relay must offer for a step.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Requirement {
    /// Which addresses count (of the relay, or of the method's service).
    ip_version: IpVersion,
    /// The obfuscation service the relay must run, if any.
    method: Option<Method>,
}

impl Requirement {
    fn any(ip_version: IpVersion) -> Self {
        Self {
            ip_version,
            method: None,
        }
    }

    fn for_step(step: Step, ip_version: IpVersion) -> Self {
        match step {
            // A race always has UDP-over-TCP, which every relay runs.
            Step::Plain | Step::Race => Self::any(ip_version),
            Step::Single(method) => Self {
                ip_version,
                method: Some(method),
            },
        }
    }

    fn accepts(&self, relay: &RelayEntry, shared: &SharedEndpointData) -> bool {
        let (ipv4, ipv6) = match self.method {
            None => (relay.ipv4, relay.ipv6),
            Some(method) => match relay
                .endpoint(shared, 0, [0u8; 32])
                .method_addresses(method)
            {
                Some(addresses) => addresses,
                None => return false,
            },
        };
        self.ip_version.accepts(ipv4.is_some(), ipv6.is_some())
    }
}

/// Pick entry and exit relays for multihop. The entry must meet
/// `requirement`; the exit is reached over IPv4 inside the entry tunnel.
async fn select_multihop(
    relays: &Value,
    request: &ConnectRequest,
    requirement: Requirement,
) -> Result<(RelayEntry, RelayEntry), HostError> {
    let (country, city) = (request.country.as_str(), request.city.as_str());
    let (entry_country, entry_city) = (request.entry_country.as_str(), request.entry_city.as_str());
    let prefer_local = request.prefer_local;
    let exit_requirement = Requirement::any(IpVersion::V4);
    let mut entry =
        select_relay_for(relays, entry_country, entry_city, prefer_local, requirement).await?;
    let mut exit = select_relay_for(relays, country, city, prefer_local, exit_requirement).await?;
    if entry.hostname == exit.hostname {
        if country == "auto" && city == "auto" {
            for _ in 0..8 {
                exit =
                    select_relay_for(relays, country, city, prefer_local, exit_requirement).await?;
                if exit.hostname != entry.hostname {
                    break;
                }
            }
        } else if entry_country == "auto" && entry_city == "auto" {
            for _ in 0..8 {
                entry =
                    select_relay_for(relays, entry_country, entry_city, prefer_local, requirement)
                        .await?;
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
    Ok((entry, exit))
}

/// How to reach the first relay for `step`, and the planned outer family.
fn first_hop_plan(
    relays: &Value,
    relay: &RelayEntry,
    info: &RelayInfo,
    step: Step,
    ip_version: IpVersion,
    has_route: impl Fn(IpAddr) -> bool + Copy,
) -> Result<(OuterPlan, IpFamily), HostError> {
    let port = relay_port(relays);
    match step {
        Step::Plain => {
            let outer = outer_family(ip_version, info, has_route)?;
            Ok((OuterPlan::Plain { port }, outer))
        }
        Step::Single(method) => {
            let shared = shared_endpoint_data(relays);
            let endpoint = relay.endpoint(&shared, port, relay_public_key(relay)?);
            let unavailable = || {
                HostError::new(
                    "OBFUSCATION_UNAVAILABLE",
                    format!(
                        "Relay {} does not offer {} obfuscation.",
                        relay.hostname,
                        method.label()
                    ),
                )
            };
            let (ipv4, ipv6) = endpoint.method_addresses(method).ok_or_else(unavailable)?;
            let family = transport::choose_family(ip_version, ipv4, ipv6, has_route)
                .map_err(|error| ip_version_unavailable(ip_version, error))?;
            let obfuscator = endpoint
                .obfuscator(method, family)
                .ok_or_else(unavailable)?;
            Ok((OuterPlan::Single(obfuscator), family))
        }
        Step::Race => {
            let shared = shared_endpoint_data(relays);
            let endpoint = relay.endpoint(&shared, port, relay_public_key(relay)?);
            let families = race_families(ip_version, relay.ipv4, relay.ipv6, has_route)?;
            let candidates = obfuscation::race_candidates(&endpoint, &families);
            Ok((OuterPlan::Race(candidates), families[0]))
        }
    }
}

/// The families an `auto` race uses: with IP version "auto" every family
/// the relay has and this computer can route (IPv4 first), like Mullvad's
/// client with "Device IP version: Automatic"; otherwise the chosen one.
fn race_families(
    ip_version: IpVersion,
    ipv4: Option<Ipv4Addr>,
    ipv6: Option<Ipv6Addr>,
    has_route: impl Fn(IpAddr) -> bool + Copy,
) -> Result<Vec<IpFamily>, HostError> {
    let chosen = transport::choose_family(ip_version, ipv4, ipv6, has_route)
        .map_err(|error| ip_version_unavailable(ip_version, error))?;
    if ip_version != IpVersion::Auto {
        return Ok(vec![chosen]);
    }
    let mut families = Vec::new();
    if ipv4.is_some_and(|ip| has_route(IpAddr::V4(ip))) {
        families.push(IpFamily::V4);
    }
    if ipv6.is_some_and(|ip| has_route(IpAddr::V6(ip))) {
        families.push(IpFamily::V6);
    }
    if families.is_empty() {
        families.push(chosen);
    }
    Ok(families)
}

/// A Mullvad device id (a UUID) as accepted by `revoke_device`.
fn is_valid_device_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= 64 && id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
}

/// `IP_VERSION_UNAVAILABLE` with its structured fields:
/// `family` (`"ipv4"` / `"ipv6"`), `reason` (`"route"`: this computer
/// cannot reach that family; `"address"`: the relay has no such address)
/// and, when known, `target` (`"relay"`; older helpers that used
/// Shadowsocks bridges could also say `"bridge"`).
fn ip_version_error(
    family: IpFamily,
    reason: &str,
    target: Option<&str>,
    message: impl Into<String>,
) -> HostError {
    let mut error = HostError::new("IP_VERSION_UNAVAILABLE", message)
        .with("family", family.as_str())
        .with("reason", reason);
    if let Some(target) = target {
        error = error.with("target", target);
    }
    error
}

fn ip_version_unavailable(setting: IpVersion, error: transport::FamilyError) -> HostError {
    let (family, reason) = match error {
        transport::FamilyError::NoAddress(family) => (family, "address"),
        transport::FamilyError::NoRoute(family) => (family, "route"),
    };
    ip_version_error(
        family,
        reason,
        None,
        format!(
            "Cannot connect with IP version {}: {error}.",
            setting.as_str()
        ),
    )
}

/// The family an explicit IP version setting asks for (`None` for auto).
fn forced_family(ip_version: IpVersion) -> Option<IpFamily> {
    match ip_version {
        IpVersion::Auto => None,
        IpVersion::V4 => Some(IpFamily::V4),
        IpVersion::V6 => Some(IpFamily::V6),
    }
}

fn family_label(family: IpFamily) -> &'static str {
    match family {
        IpFamily::V4 => "IPv4",
        IpFamily::V6 => "IPv6",
    }
}

/// The relay's public key as bytes (LWO obfuscates with it).
fn relay_public_key(relay: &RelayEntry) -> Result<[u8; 32], HostError> {
    STANDARD
        .decode(relay.public_key.trim())
        .ok()
        .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
        .ok_or_else(|| {
            HostError::new(
                "TUNNEL_FAILED",
                format!("Relay {} has an invalid public key.", relay.hostname),
            )
        })
}

/// The relay-list wide endpoint data (`wireguard.shadowsocks_port_ranges`).
fn shared_endpoint_data(relays: &Value) -> SharedEndpointData {
    SharedEndpointData {
        shadowsocks_port_ranges: port_ranges(
            relays
                .get("wireguard")
                .and_then(|value| value.get("shadowsocks_port_ranges")),
        ),
    }
}

/// Parse a relay's obfuscation services: `features.quic` (`addr_in`,
/// `domain`, `token`), `features.lwo` / `features.lwo_v2`, and
/// `shadowsocks_extra_addr_in`. Malformed entries count as absent.
fn relay_capabilities(item: &Value) -> Capabilities {
    let features = item.get("features");
    let feature = |key: &str| {
        features
            .and_then(|features| features.get(key))
            .filter(|value| !value.is_null())
    };
    let quic = feature("quic").and_then(|quic| {
        let hostname = quic.get("domain")?.as_str()?.trim().to_string();
        let token = quic.get("token")?.as_str()?.trim().to_string();
        if hostname.is_empty() || token.is_empty() {
            return None;
        }
        let mut capability = QuicCapability {
            hostname,
            token,
            ipv4: Vec::new(),
            ipv6: Vec::new(),
        };
        for address in quic.get("addr_in")?.as_array()? {
            match address.as_str().and_then(|text| text.trim().parse().ok()) {
                Some(IpAddr::V4(ip)) => capability.ipv4.push(ip),
                Some(IpAddr::V6(ip)) => capability.ipv6.push(ip),
                None => {}
            }
        }
        (!capability.ipv4.is_empty() || !capability.ipv6.is_empty()).then_some(capability)
    });
    let lwo = if feature("lwo_v2").is_some() {
        Some(obfuscation::LwoVersion::V2)
    } else if feature("lwo").is_some() {
        Some(obfuscation::LwoVersion::V1)
    } else {
        None
    };
    let shadowsocks_extra = item
        .get("shadowsocks_extra_addr_in")
        .and_then(Value::as_array)
        .map(|addresses| {
            addresses
                .iter()
                .filter_map(|address| address.as_str()?.trim().parse().ok())
                .collect()
        })
        .unwrap_or_default();
    Capabilities {
        quic,
        lwo,
        shadowsocks_extra,
    }
}

#[derive(Clone)]
struct RelayEntry {
    hostname: String,
    location: String,
    ipv4: Option<Ipv4Addr>,
    ipv6: Option<Ipv6Addr>,
    public_key: String,
    weight: u64,
    capabilities: Capabilities,
}

impl RelayEntry {
    fn endpoint<'a>(
        &'a self,
        shared: &'a SharedEndpointData,
        wireguard_port: u16,
        public_key: [u8; 32],
    ) -> RelayEndpoint<'a> {
        RelayEndpoint {
            ipv4: self.ipv4,
            ipv6: self.ipv6,
            public_key,
            wireguard_port,
            capabilities: &self.capabilities,
            shared,
        }
    }
}

/// Parse an optional address field of the relay list; a missing or invalid
/// value counts as absent.
fn json_ip<T: std::str::FromStr>(item: &Value, key: &str) -> Option<T> {
    item.get(key)?.as_str()?.trim().parse().ok()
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
                    let ipv4 = json_ip(item, "ipv4_addr_in");
                    let ipv6 = json_ip(item, "ipv6_addr_in");
                    if ipv4.is_none() && ipv6.is_none() {
                        return None;
                    }
                    Some(RelayEntry {
                        hostname: item.get("hostname")?.as_str()?.to_string(),
                        location: item.get("location")?.as_str()?.to_lowercase(),
                        ipv4,
                        ipv6,
                        public_key: item.get("public_key")?.as_str()?.to_string(),
                        weight: item.get("weight").and_then(Value::as_u64).unwrap_or(100),
                        capabilities: relay_capabilities(item),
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

/// The country this computer appears to be in, for "prefer a relay in my
/// country". Asked from Mullvad's own `am.i.mullvad.net` (the service the
/// Mullvad app uses for its location), outside the tunnel, with no cookies,
/// no user agent and nothing about the user. The answer is kept for an hour
/// (a failure for five minutes), so a connect, or a multihop selection that
/// picks relays several times, asks at most once.
async fn geo_country() -> Option<String> {
    static CACHE: GeoCache = GeoCache::new();
    CACHE.get_or_fetch(fetch_geo_country).await
}

/// One cached geolocation answer, see [`geo_country`].
struct GeoCache(tokio::sync::Mutex<Option<(tokio::time::Instant, Option<String>)>>);

impl GeoCache {
    const KEEP: Duration = Duration::from_secs(60 * 60);
    const KEEP_FAILURE: Duration = Duration::from_secs(5 * 60);

    const fn new() -> Self {
        Self(tokio::sync::Mutex::const_new(None))
    }

    async fn get_or_fetch<F, Fut>(&self, fetch: F) -> Option<String>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Option<String>>,
    {
        // Held across the fetch, so concurrent callers wait for one request.
        let mut cache = self.0.lock().await;
        if let Some((at, country)) = cache.as_ref() {
            let keep = if country.is_some() {
                Self::KEEP
            } else {
                Self::KEEP_FAILURE
            };
            if at.elapsed() < keep {
                return country.clone();
            }
        }
        let country = fetch().await;
        *cache = Some((tokio::time::Instant::now(), country.clone()));
        country
    }
}

async fn fetch_geo_country() -> Option<String> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(8))
        .https_only(true)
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

/// Pick a relay by location among those with an address `ip_version` can
/// use.
#[cfg(test)]
async fn select_relay(
    relays: &Value,
    country: &str,
    city: &str,
    prefer_local: bool,
    ip_version: IpVersion,
) -> Result<RelayEntry, HostError> {
    select_relay_for(
        relays,
        country,
        city,
        prefer_local,
        Requirement::any(ip_version),
    )
    .await
}

/// Pick a relay by location among those that meet `requirement`: an
/// address the IP version can use and, for an obfuscation method, that
/// service. A location without such a relay fails with
/// `OBFUSCATION_UNAVAILABLE` (method) or `NO_RELAYS`.
async fn select_relay_for(
    relays: &Value,
    country: &str,
    city: &str,
    prefer_local: bool,
    requirement: Requirement,
) -> Result<RelayEntry, HostError> {
    let all = relay_entries(relays);
    if all.is_empty() {
        return Err(HostError::new("NO_RELAYS", "The relay list is empty."));
    }
    // The extension sends a bare city code ("one" in "aa-one") that is only
    // meaningful together with a country: its city picker is disabled and
    // reset to "auto" whenever the country is "auto". A city that arrives with
    // country "auto" is a stale leftover, so it is ignored instead of building
    // the never-matching location "auto-<city>".
    let city = if country == "auto" { "auto" } else { city };
    let in_location: Vec<RelayEntry> = all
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
    let shared = shared_endpoint_data(relays);
    let mut filtered: Vec<RelayEntry> = in_location
        .iter()
        .filter(|relay| requirement.accepts(relay, &shared))
        .cloned()
        .collect();

    if country == "auto" && prefer_local && !filtered.is_empty() {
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
                    .cloned()
                    .collect();
                if !local.is_empty() {
                    filtered = local;
                }
            }
        }
    }

    if filtered.is_empty() {
        if in_location.is_empty() {
            return Err(HostError::new(
                "NO_RELAYS",
                "No active Mullvad relays match that location.",
            ));
        }
        // Relays are there, but not with what the request needs. When the
        // forced IP version is the only obstacle, say so with
        // IP_VERSION_UNAVAILABLE; a missing obfuscation service stays
        // OBFUSCATION_UNAVAILABLE.
        let any_family = Requirement {
            ip_version: IpVersion::Auto,
            ..requirement
        };
        let family_is_the_problem = in_location
            .iter()
            .any(|relay| any_family.accepts(relay, &shared));
        if let (true, Some(family)) = (family_is_the_problem, forced_family(requirement.ip_version))
        {
            let what = match requirement.method {
                Some(method) => format!("offers {} obfuscation on an", method.label()),
                None => "has an".to_string(),
            };
            return Err(ip_version_error(
                family,
                "address",
                Some("relay"),
                format!(
                    "No active Mullvad relay in that location {what} {} address. Choose another location, or set the IP version to automatic.",
                    family_label(family)
                ),
            ));
        }
        if let Some(method) = requirement.method {
            let over = match requirement.ip_version {
                IpVersion::Auto => "",
                IpVersion::V4 => " over IPv4",
                IpVersion::V6 => " over IPv6",
            };
            return Err(HostError::new(
                "OBFUSCATION_UNAVAILABLE",
                format!(
                    "No active Mullvad relay in that location offers {} obfuscation{over}. Choose another location or obfuscation mode.",
                    method.label()
                ),
            ));
        }
        return Err(HostError::new(
            "NO_RELAYS",
            "No active Mullvad relays match that location.",
        ));
    }
    let total: f64 = filtered
        .iter()
        .map(|relay| relay.weight.max(1) as f64)
        .sum();
    let mut pick = rand::random::<f64>() * total;
    let mut selected = filtered.last().unwrap();
    for relay in &filtered {
        pick -= relay.weight.max(1) as f64;
        if pick <= 0.0 {
            selected = relay;
            break;
        }
    }
    Ok(selected.clone())
}

/// The family for the plain connection to the first hop (the single-hop or
/// entry relay). See [`transport::choose_family`].
fn outer_family(
    setting: IpVersion,
    relay: &RelayInfo,
    has_route: impl Fn(IpAddr) -> bool,
) -> Result<IpFamily, HostError> {
    let ipv4 = relay.ipv4.as_deref().and_then(|ip| ip.parse().ok());
    let ipv6 = relay.ipv6.as_deref().and_then(|ip| ip.parse().ok());
    transport::choose_family(setting, ipv4, ipv6, has_route)
        .map_err(|error| ip_version_unavailable(setting, error))
}

fn relay_description(relays: &Value, relay: &RelayEntry) -> RelayInfo {
    let info = locations(relays)
        .get(&relay.location)
        .cloned()
        .unwrap_or_default();
    RelayInfo {
        hostname: relay.hostname.clone(),
        country: info
            .get("country")
            .and_then(Value::as_str)
            .map(ToString::to_string),
        city: info
            .get("city")
            .and_then(Value::as_str)
            .map(ToString::to_string),
        location: Some(relay.location.clone()),
        ipv4: relay.ipv4.map(|ip| ip.to_string()),
        ipv6: relay.ipv6.map(|ip| ip.to_string()),
        public_key: Some(relay.public_key.clone()),
        latency_ms: None,
    }
}

/// Parse a UDP port from the relay list. Values outside 1..=65535 are
/// rejected instead of being truncated (`as u16` would turn 65536 into 0 and
/// 70000 into 4464).
fn json_port(value: &Value) -> Option<u16> {
    value
        .as_u64()
        .and_then(|port| u16::try_from(port).ok())
        .filter(|port| *port > 0)
}

/// Parse a list of inclusive `[low, high]` port ranges; invalid pairs are
/// skipped.
fn port_ranges(value: Option<&Value>) -> Vec<(u16, u16)> {
    value
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(|pair| {
                    let pair = pair.as_array()?;
                    if pair.len() != 2 {
                        return None;
                    }
                    Some((json_port(&pair[0])?, json_port(&pair[1])?))
                })
                .filter(|(low, high)| low <= high)
                .collect()
        })
        .unwrap_or_default()
}

fn relay_port(relays: &Value) -> u16 {
    let ranges = port_ranges(
        relays
            .get("wireguard")
            .and_then(|value| value.get("port_ranges")),
    );
    if ranges.is_empty() {
        return 51820;
    }
    // u64: a relay list with many ranges cannot overflow the total (each
    // range has at most 65535 ports, and a list cannot have 2^48 ranges).
    let size = |low: u16, high: u16| u64::from(high) - u64::from(low) + 1;
    let total: u64 = ranges.iter().map(|(low, high)| size(*low, *high)).sum();
    let mut pick = rand::rng().random_range(0..total);
    for (low, high) in ranges {
        if pick < size(low, high) {
            // pick < high - low + 1, so low + pick <= high fits in a u16.
            return u16::try_from(u64::from(low) + pick).unwrap_or(high);
        }
        pick -= size(low, high);
    }
    51820
}

// ---------------------------------------------------------------------------
// Native messaging framing
// ---------------------------------------------------------------------------

/// Largest incoming message the host parses. Larger frames are skipped.
const MAX_MESSAGE_BYTES: usize = 16 * 1024 * 1024;

/// Chrome rejects native messages from the host that are larger than 1 MB
/// and then disconnects the port, so the host never sends one.
const MAX_OUTGOING_BYTES: usize = 1024 * 1024;

/// One frame read from the browser.
#[derive(Debug, PartialEq)]
enum Incoming {
    /// A JSON object.
    Message(Value),
    /// A complete frame that could not be used. The stream is still in sync,
    /// so the host answers with an error and keeps reading.
    Invalid { code: &'static str, message: String },
    /// End of input, or framing that cannot be trusted any more (a truncated
    /// header or body). The host stops.
    Closed,
}

/// Read one native-messaging frame: a native-endian (little-endian on every
/// supported platform) u32 length followed by that many bytes of JSON.
///
/// A frame whose length is larger than [`MAX_MESSAGE_BYTES`] is drained and
/// reported as invalid instead of ending the session: its length prefix is
/// intact, so the next frame starts right after it. Only EOF or a frame cut
/// short ends the session, because after that no frame boundary is known.
async fn read_message_from<R: AsyncRead + Unpin>(reader: &mut R) -> Incoming {
    let mut header = [0u8; 4];
    if reader.read_exact(&mut header).await.is_err() {
        return Incoming::Closed;
    }
    let length = u32::from_le_bytes(header) as usize;
    if length > MAX_MESSAGE_BYTES {
        let mut remaining = length as u64;
        let mut sink = vec![0u8; 64 * 1024];
        while remaining > 0 {
            let chunk = remaining.min(sink.len() as u64) as usize;
            match reader.read(&mut sink[..chunk]).await {
                Ok(0) | Err(_) => return Incoming::Closed,
                Ok(read) => remaining -= read as u64,
            }
        }
        return Incoming::Invalid {
            code: "MESSAGE_TOO_LARGE",
            message: format!(
                "The message is {length} bytes; the helper accepts at most {MAX_MESSAGE_BYTES}."
            ),
        };
    }
    let mut body = vec![0u8; length];
    if reader.read_exact(&mut body).await.is_err() {
        return Incoming::Closed;
    }
    match serde_json::from_slice::<Value>(&body) {
        Ok(value) if value.is_object() => Incoming::Message(value),
        Ok(_) => Incoming::Invalid {
            code: "INVALID_MESSAGE",
            message: "A native message must be a JSON object.".to_string(),
        },
        Err(error) => Incoming::Invalid {
            code: "INVALID_MESSAGE",
            message: format!("The message is not valid JSON: {error}"),
        },
    }
}

/// Serialize a response. A response that would exceed Chrome's 1 MB limit is
/// replaced by a small `RESPONSE_TOO_LARGE` error for the same request id, so
/// the browser gets an answer instead of a dropped connection.
fn encode_response(value: &Value) -> Vec<u8> {
    let body = serde_json::to_vec(value).unwrap_or_else(|_| b"{}".to_vec());
    if body.len() <= MAX_OUTGOING_BYTES {
        return body;
    }
    log::warn!(
        "response of {} bytes exceeds the native messaging limit",
        body.len()
    );
    let id = value.get("id").cloned().unwrap_or(Value::Null);
    serde_json::to_vec(&json!({
        "id": id,
        "ok": false,
        "error": {
            "code": "RESPONSE_TOO_LARGE",
            "message": format!(
                "The helper's response was {} bytes, more than the browser's 1 MB native messaging limit.",
                body.len()
            ),
        }
    }))
    .unwrap_or_else(|_| b"{}".to_vec())
}

async fn write_message_to<W: AsyncWrite + Unpin>(
    writer: &mut W,
    value: &Value,
) -> std::io::Result<()> {
    let body = encode_response(value);
    writer.write_all(&(body.len() as u32).to_le_bytes()).await?;
    writer.write_all(&body).await?;
    writer.flush().await
}

#[tokio::main]
async fn main() {
    // The peer check's start-up self-test runs this executable as a probe
    // that only connects to a loopback port (see peercred.rs).
    peercred::run_probe_if_requested();
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info")).init();
    // Used by the uninstaller. The browser starts the host with the caller's
    // origin as its argument, never with this flag.
    if std::env::args()
        .skip(1)
        .any(|arg| arg == "--purge-credentials")
    {
        match secrets::purge_all() {
            Ok(count) => {
                println!(
                    "Removed {count} stored credential entr{}.",
                    if count == 1 { "y" } else { "ies" }
                );
                return;
            }
            Err(error) => {
                eprintln!("Could not remove the stored credentials: {error}");
                std::process::exit(1);
            }
        }
    }
    // Used by native/import_app_device.sh on Linux: the script reads the
    // daemon's root-only device file with sudo and pipes it in here.
    let args: Vec<String> = std::env::args().skip(1).collect();
    // Used by the installers to check that the binary runs on this
    // computer (architecture, C library).
    if args.iter().any(|arg| arg == "--version") {
        println!("mullvad-browser-host {HOST_VERSION} ({PLATFORM})");
        return;
    }
    if args.iter().any(|arg| arg == "--import-app-device") {
        std::process::exit(import_app_device_cli(&args));
    }
    // The browser passes the caller's origin first. Leave the marker the
    // installers wait for to confirm that the extension reached the helper.
    if let Some(origin) = args.first() {
        state::record_extension_seen(&state::base_dir(), origin);
    }
    log::info!("Rust native host started ({HOST_VERSION})");
    // Run the peer check's self-test now, off the runtime, rather than when
    // the first tunnel or `diagnose` needs it.
    std::thread::spawn(|| {
        peercred::PeerGuard::global();
    });
    run_host().await;
    log::info!("Rust native host stopped");
}

/// `--import-app-device [--profile <id>]`: import the Mullvad daemon's
/// device file from standard input into the profile's `app-device.json`
/// (default profile when none is given). Never used by the browser, which
/// only passes its origin (and on Windows `--parent-window=`).
fn import_app_device_cli(args: &[String]) -> i32 {
    use std::io::Read;
    if !app_device::SUPPORTED {
        eprintln!("{}", app_device::UNSUPPORTED_MESSAGE);
        return 1;
    }
    if let Some(index) = args.iter().position(|arg| arg == "--profile") {
        let Some(profile) = args.get(index + 1) else {
            eprintln!("--profile needs a browser profile id.");
            return 2;
        };
        if let Err(error) = state::set_profile(profile) {
            eprintln!("{error}");
            return 2;
        }
    }
    let mut raw = String::new();
    if let Err(error) = std::io::stdin().take(1024 * 1024).read_to_string(&mut raw) {
        eprintln!("Could not read the device file from standard input: {error}");
        return 1;
    }
    match app_device::import_raw(&raw) {
        Ok(name) => {
            println!("Imported Mullvad app device: {name}");
            println!("Saved to: {}", state::app_device_file().display());
            0
        }
        Err(error) => {
            eprintln!("{error}");
            1
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::duplex;

    // ------------------------------------------------------------------
    // Native messaging framing
    // ------------------------------------------------------------------

    async fn frame(bytes: &[u8]) -> Incoming {
        let (mut client, mut host) = duplex(64 * 1024);
        client.write_all(bytes).await.unwrap();
        drop(client);
        read_message_from(&mut host).await
    }

    fn invalid_code(incoming: Incoming) -> &'static str {
        match incoming {
            Incoming::Invalid { code, .. } => code,
            other => panic!("expected an invalid frame, got {other:?}"),
        }
    }

    /// Split a stream of host frames into JSON values.
    fn decode_frames(mut bytes: &[u8]) -> Vec<Value> {
        let mut frames = Vec::new();
        while bytes.len() >= 4 {
            let length = u32::from_le_bytes(bytes[..4].try_into().unwrap()) as usize;
            assert!(length <= MAX_OUTGOING_BYTES, "frame over the browser limit");
            frames.push(serde_json::from_slice(&bytes[4..4 + length]).unwrap());
            bytes = &bytes[4 + length..];
        }
        assert!(bytes.is_empty(), "trailing bytes");
        frames
    }

    fn framed(body: &[u8]) -> Vec<u8> {
        let mut bytes = (body.len() as u32).to_le_bytes().to_vec();
        bytes.extend_from_slice(body);
        bytes
    }

    #[tokio::test]
    async fn framing_round_trips() {
        let message = json!({ "id": 7, "cmd": "ping", "args": { "text": "h\u{e9}llo \u{2713}" } });
        let (mut a, mut b) = duplex(64 * 1024);
        write_message_to(&mut a, &message).await.unwrap();
        write_message_to(&mut a, &json!({ "id": 8 })).await.unwrap();
        drop(a);
        assert_eq!(read_message_from(&mut b).await, Incoming::Message(message));
        assert_eq!(
            read_message_from(&mut b).await,
            Incoming::Message(json!({ "id": 8 }))
        );
        assert_eq!(
            read_message_from(&mut b).await,
            Incoming::Closed,
            "EOF ends the stream"
        );
    }

    #[tokio::test]
    async fn written_frame_has_little_endian_byte_length() {
        let (mut a, mut b) = duplex(1024);
        let value = json!({ "k": "\u{e9}" });
        write_message_to(&mut a, &value).await.unwrap();
        drop(a);
        let mut bytes = Vec::new();
        b.read_to_end(&mut bytes).await.unwrap();
        let body = serde_json::to_vec(&value).unwrap();
        assert_eq!(&bytes[..4], &(body.len() as u32).to_le_bytes());
        assert_eq!(&bytes[4..], &body[..]);
    }

    #[tokio::test]
    async fn broken_framing_closes_the_session() {
        assert_eq!(frame(&[]).await, Incoming::Closed, "empty stream");
        assert_eq!(frame(&[5, 0]).await, Incoming::Closed, "truncated header");
        assert_eq!(
            frame(&[10, 0, 0, 0, b'{']).await,
            Incoming::Closed,
            "truncated body"
        );
        let oversized = ((MAX_MESSAGE_BYTES + 1) as u32).to_le_bytes();
        assert_eq!(
            frame(&oversized).await,
            Incoming::Closed,
            "oversized frame cut short"
        );
    }

    #[tokio::test]
    async fn unusable_messages_are_reported_not_fatal() {
        assert_eq!(
            invalid_code(frame(&framed(b"{not json")).await),
            "INVALID_MESSAGE"
        );
        assert_eq!(invalid_code(frame(&framed(b"")).await), "INVALID_MESSAGE");
        assert_eq!(
            invalid_code(frame(&framed(b"[1,2]")).await),
            "INVALID_MESSAGE"
        );
        assert_eq!(
            frame(&framed(b" {\"a\":1} ")).await,
            Incoming::Message(json!({ "a": 1 }))
        );
    }

    #[tokio::test]
    async fn host_keeps_serving_after_bad_messages() {
        // Before the fix any of these made the helper exit.
        let mut input = Vec::new();
        input.extend(framed(b"{not json"));
        input.extend(framed(b"[\"not an object\"]"));
        let oversized = MAX_MESSAGE_BYTES + 1;
        input.extend((oversized as u32).to_le_bytes());
        input.extend(std::iter::repeat_n(b' ', oversized));
        input.extend(framed(br#"{"id":42,"cmd":"ping","args":{}}"#));
        state::test_base_dir();

        let mut reader = std::io::Cursor::new(input);
        let mut output: Vec<u8> = Vec::new();
        run_host_on(&mut reader, &mut output).await;

        let replies = decode_frames(&output);
        assert_eq!(replies.len(), 4, "{replies:?}");
        assert_eq!(replies[0]["error"]["code"], "INVALID_MESSAGE");
        assert_eq!(replies[1]["error"]["code"], "INVALID_MESSAGE");
        assert_eq!(replies[2]["error"]["code"], "MESSAGE_TOO_LARGE");
        assert_eq!(replies[3]["id"], 42);
        assert_eq!(replies[3]["ok"], true);
        assert_eq!(replies[3]["result"]["helper"], "rust");
    }

    #[tokio::test]
    async fn oversized_responses_become_an_error() {
        let big = "x".repeat(MAX_OUTGOING_BYTES);
        let (mut a, mut b) = duplex(4 * 1024 * 1024);
        write_message_to(&mut a, &json!({ "id": 9, "ok": true, "result": big }))
            .await
            .unwrap();
        drop(a);
        let mut bytes = Vec::new();
        b.read_to_end(&mut bytes).await.unwrap();
        let frames = decode_frames(&bytes);
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0]["id"], 9);
        assert_eq!(frames[0]["ok"], false);
        assert_eq!(frames[0]["error"]["code"], "RESPONSE_TOO_LARGE");

        // Exactly at the limit is still sent as is.
        let fits = json!({ "id": 1 });
        assert_eq!(encode_response(&fits), serde_json::to_vec(&fits).unwrap());
    }

    // ------------------------------------------------------------------
    // Command dispatch (paths that need no network)
    // ------------------------------------------------------------------

    async fn host() -> Host {
        state::test_base_dir();
        let mut host = Host::new().await;
        host.state = State::default();
        host
    }

    async fn app_mode_host() -> Host {
        let mut host = host().await;
        host.state.device_source = Some("mullvad-app".to_string());
        host
    }

    /// A host whose secrets live in an in-memory credential store.
    async fn host_with_store(
        name: &str,
        store: &std::sync::Arc<secrets::mock::MemoryStore>,
    ) -> Host {
        state::test_base_dir();
        let dir = state::unique_test_dir(name);
        let vault = secrets::Vault::new(
            dir,
            "test-profile".to_string(),
            Ok(store.clone() as std::sync::Arc<dyn secrets::SecretStore>),
        )
        .with_waits(Duration::from_secs(10));
        Host::with_vault(vault).await
    }

    fn error_code(result: Result<Value, HostError>) -> String {
        match result {
            Ok(value) => panic!("expected an error, got {value}"),
            Err(error) => error.code,
        }
    }

    #[tokio::test]
    async fn ping_reports_rust_helper() {
        let mut host = host().await;
        let value = host.handle("ping", &json!({})).await.unwrap();
        assert_eq!(value["version"], HOST_VERSION);
        assert_eq!(value["helper"], "rust");
        assert_eq!(value["logged_in"], false);
        assert_eq!(value["app_device_locked"], false);
        assert_eq!(value["profile_id"], "default");
        assert_eq!(
            value["obfuscation_methods"],
            json!(["auto", "off", "shadowsocks", "udp2tcp", "quic", "lwo"])
        );
    }

    #[tokio::test]
    async fn ping_reports_platform_and_features() {
        let mut host = host().await;
        let value = host.handle("ping", &json!({})).await.unwrap();
        let platform = value["platform"].as_str().unwrap();
        assert!(["macos", "linux", "windows"].contains(&platform));
        assert_eq!(platform == "macos", cfg!(target_os = "macos"));
        assert_eq!(platform == "windows", cfg!(windows));
        let features: Vec<&str> = value["features"]
            .as_array()
            .unwrap()
            .iter()
            .map(|item| item.as_str().unwrap())
            .collect();
        assert!(features.contains(&"detect_account"));
        assert_eq!(features.contains(&"app_device"), !cfg!(windows));
        let backends = value["credential_backends"].as_array().unwrap();
        assert_eq!(backends.last().unwrap(), "file");
        if cfg!(target_os = "macos") {
            assert_eq!(backends[0], "macos-keychain");
        }
        let diagnose = host.handle("diagnose", &json!({})).await.unwrap();
        assert_eq!(diagnose["platform"], platform);
    }

    #[tokio::test]
    async fn app_device_mode_is_refused_where_unsupported() {
        if app_device::SUPPORTED {
            return;
        }
        let mut host = host().await;
        assert_eq!(
            error_code(host.handle("use_app_device", &json!({})).await),
            "APP_DEVICE_UNSUPPORTED"
        );
        let mut host = app_mode_host().await;
        assert_eq!(
            error_code(host.handle("connect", &json!({})).await),
            "APP_DEVICE_UNSUPPORTED"
        );
    }

    #[tokio::test]
    async fn logged_in_reflects_account_or_app_device() {
        let mut host = host().await;
        host.state.account_number = Some("1234567890".to_string());
        assert_eq!(
            host.handle("ping", &json!({})).await.unwrap()["logged_in"],
            true
        );
        let mut host = app_mode_host().await;
        assert_eq!(
            host.handle("ping", &json!({})).await.unwrap()["logged_in"],
            true
        );
    }

    #[tokio::test]
    async fn unknown_command_is_rejected() {
        let mut host = host().await;
        assert_eq!(
            error_code(host.handle("bogus", &json!({})).await),
            "UNKNOWN_COMMAND"
        );
        assert_eq!(
            error_code(host.handle("", &json!({})).await),
            "UNKNOWN_COMMAND"
        );
    }

    #[tokio::test]
    async fn login_validates_account_before_network() {
        let mut host = host().await;
        for args in [
            json!({}),
            json!({ "account_number": "12" }),
            json!({ "account_number": 123456789 }),
        ] {
            assert_eq!(
                error_code(host.handle("login", &args).await),
                "INVALID_ACCOUNT_INPUT"
            );
        }
        assert!(host.state.account_number.is_none());
    }

    #[tokio::test]
    async fn detect_account_prefers_stored_account() {
        let mut host = host().await;
        host.state.account_number = Some("1234567890123456".to_string());
        let value = host.handle("detect_account", &json!({})).await.unwrap();
        assert_eq!(value["source"], "extension");
        assert_eq!(value["masked_account"], "**** 3456");
    }

    #[tokio::test]
    async fn connect_validates_options_before_network() {
        let mut host = host().await;
        // Unknown modes are rejected, never treated as "off".
        for unknown in [
            json!("obfs4"),
            json!(""),
            json!("udp-over-tcp"),
            json!("none"),
        ] {
            let result = host
                .handle("connect", &json!({ "obfuscation": unknown }))
                .await;
            let Err(error) = result else {
                panic!("{unknown} was accepted");
            };
            assert_eq!(error.code, "UNKNOWN_OBFUSCATION", "{unknown}");
            assert!(error.message.contains("\"udp2tcp\""), "{}", error.message);
        }
        // Every supported mode passes validation (and then needs a login).
        for mode in [
            "auto",
            "off",
            "shadowsocks",
            "udp2tcp",
            "quic",
            "lwo",
            "QUIC",
        ] {
            let code = error_code(
                host.handle("connect", &json!({ "obfuscation": mode }))
                    .await,
            );
            assert_eq!(code, "NOT_LOGGED_IN", "{mode}");
        }
        let code = error_code(
            host.handle("connect", &json!({ "device_ip_version": "ipv5" }))
                .await,
        );
        assert_eq!(code, "UNSUPPORTED_IP_VERSION");
        // Every supported IP version passes validation (and then needs a
        // login), including IPv6 and differently-cased values.
        for version in ["auto", "ipv4", "ipv6", "IPv6"] {
            let code = error_code(
                host.handle("connect", &json!({ "device_ip_version": version }))
                    .await,
            );
            assert_eq!(code, "NOT_LOGGED_IN", "{version}");
        }
        let code = error_code(
            host.handle("connect", &json!({ "obfuscation": "Off" }))
                .await,
        );
        assert_eq!(code, "NOT_LOGGED_IN", "options are case-insensitive");
    }

    #[tokio::test]
    async fn account_commands_are_refused_in_app_device_mode() {
        let mut host = app_mode_host().await;
        assert_eq!(
            error_code(host.handle("devices", &json!({})).await),
            "APP_DEVICE_MODE"
        );
        assert_eq!(
            error_code(host.handle("revoke_device", &json!({ "id": "x" })).await),
            "APP_DEVICE_MODE"
        );
    }

    #[tokio::test]
    async fn revoke_requires_device_id() {
        let mut host = host().await;
        host.state.account_number = Some("1234567890".to_string());
        host.state.access_token = Some("token".to_string());
        assert_eq!(
            error_code(host.handle("revoke_device", &json!({})).await),
            "INVALID_INPUT"
        );
        // Ids that would change the API path are refused before any
        // request (no network in tests: these must not reach the API).
        for id in [
            "",
            "../../accounts/v1/me",
            "a/b",
            "a?b=c",
            "a#b",
            "a%2fb",
            &"a".repeat(65),
        ] {
            assert_eq!(
                error_code(host.handle("revoke_device", &json!({ "id": id })).await),
                "INVALID_INPUT",
                "{id}"
            );
        }
        assert!(is_valid_device_id("0b5f7f8e-1d2c-4a3b-9c8d-7e6f5a4b3c2d"));
    }

    #[tokio::test]
    async fn status_and_disconnect_without_tunnel() {
        let mut host = host().await;
        host.state.connection = Some(Connection::default());
        let status = host.handle("status", &json!({})).await.unwrap();
        assert_eq!(status["status"], "disconnected");
        assert!(
            host.state.connection.is_none(),
            "stale connection is cleared"
        );

        let value = host.handle("disconnect", &json!({})).await.unwrap();
        assert_eq!(value, json!({ "connected": false }));

        // `status` carries the credential storage summary, so the popup
        // does not need `diagnose` for it.
        assert_eq!(status["credential_storage"]["backend"], "file");
        assert_eq!(status["credential_storage"]["state"], "disabled");

        let diagnose = host.handle("diagnose", &json!({})).await.unwrap();
        assert_eq!(diagnose["helper"], "rust");
        assert_eq!(diagnose["status"]["status"], "disconnected");
        assert_eq!(diagnose["dns"], "10.64.0.1:53 (TCP via tunnel)");
        // Unit tests never use the real credential store.
        assert_eq!(diagnose["credential_storage"]["backend"], "file");
        assert_eq!(diagnose["credential_storage"]["state"], "disabled");
    }

    #[tokio::test]
    async fn logout_deletes_stored_credentials() {
        let store = std::sync::Arc::new(secrets::mock::MemoryStore::default());
        let mut host = host_with_store("host-logout", &store).await;
        host.state.account_number = Some("1234567890".to_string());
        host.state.device = Some(Device {
            private_key: STANDARD.encode([4u8; 32]),
            ..Device::default()
        });
        host.save().await;
        assert!(store.raw("test-profile").is_some());
        let diagnose = host.handle("diagnose", &json!({})).await.unwrap();
        assert_eq!(diagnose["credential_storage"]["backend"], "memory");

        // No token and no device id: nothing to revoke, so no network.
        let value = host.handle("logout", &json!({})).await.unwrap();
        assert_eq!(value["logged_out"], true);
        assert!(store.raw("test-profile").is_none(), "store entry deleted");
        assert!(!host.logged_in());
    }

    // ------------------------------------------------------------------
    // Send this device to another computer
    // ------------------------------------------------------------------

    /// Transfer sessions on loopback without discovery (peers are injected).
    fn loopback_transfer() -> transfer::Transfer {
        transfer::Transfer::with_options(transfer::Options {
            discovery: false,
            listen: Ipv4Addr::LOCALHOST,
            timeout: transfer::SESSION_TIMEOUT,
            accept: transfer::is_local_peer,
        })
    }

    const TRANSFER_PEER: &str = "0011223344556677";
    const SHARED_ACCOUNT: &str = "1234567890123456";

    /// A logged-in host with a complete extension device.
    async fn sending_host(name: &str, store: &std::sync::Arc<secrets::mock::MemoryStore>) -> Host {
        let mut host = host_with_store(name, store).await;
        host.transfer = loopback_transfer();
        host.state.account_number = Some(SHARED_ACCOUNT.to_string());
        host.state.device = Some(Device {
            id: Some("transfer-device".to_string()),
            name: Some("Brave Otter".to_string()),
            private_key: STANDARD.encode([21u8; 32]),
            public_key: app_device::public_key_for(&STANDARD.encode([21u8; 32])).ok(),
            ipv4_address: Some("10.64.1.2/32".to_string()),
            ipv6_address: Some("fc00:bbbb:bbbb:bb01::1:2/128".to_string()),
            ..Device::default()
        });
        host.save().await;
        host
    }

    async fn transfer_phase(host: &mut Host, phase: &str) -> Value {
        for _ in 0..400 {
            let status = host.handle("transfer_status", &json!({})).await.unwrap();
            if status["phase"] == phase {
                return status;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("never reached {phase}: {}", host.transfer.status());
    }

    /// Sender and receiver hosts, both in `verify`.
    async fn hosts_in_verify(
        sender_store: &std::sync::Arc<secrets::mock::MemoryStore>,
        receiver_store: &std::sync::Arc<secrets::mock::MemoryStore>,
    ) -> (Host, Host) {
        let sender = sending_host("transfer-sender", sender_store).await;
        hosts_in_verify_from(sender, receiver_store).await
    }

    /// `sender` and a fresh receiver, both in `verify`.
    async fn hosts_in_verify_from(
        mut sender: Host,
        receiver_store: &std::sync::Arc<secrets::mock::MemoryStore>,
    ) -> (Host, Host) {
        let mut receiver = host_with_store("transfer-receiver", receiver_store).await;
        receiver.transfer = loopback_transfer();

        let status = receiver
            .handle("transfer_receive", &json!({ "label": "Chrome on Linux" }))
            .await
            .unwrap();
        assert_eq!(status["phase"], "waiting");
        let port = receiver.transfer.listen_port().unwrap();
        let status = sender
            .handle("transfer_send", &json!({ "label": "Brave on macOS" }))
            .await
            .unwrap();
        assert_eq!(status["phase"], "discovering");
        sender.transfer.inject_peer(
            TRANSFER_PEER,
            status["name"].as_str().unwrap(),
            std::net::SocketAddr::from((Ipv4Addr::LOCALHOST, port)),
        );
        sender
            .handle("transfer_pick", &json!({ "peer_id": TRANSFER_PEER }))
            .await
            .unwrap();
        let sent = transfer_phase(&mut sender, "verify").await;
        let received = transfer_phase(&mut receiver, "verify").await;
        assert_eq!(sent["code"], received["code"]);
        (sender, receiver)
    }

    #[tokio::test]
    async fn ping_advertises_transfer() {
        let mut host = host().await;
        let value = host.handle("ping", &json!({})).await.unwrap();
        assert_eq!(value["transfer"], 1);
        assert!(value["features"]
            .as_array()
            .unwrap()
            .contains(&json!("transfer")));
        let status = host.handle("transfer_status", &json!({})).await.unwrap();
        assert_eq!(status["role"], "idle");
        assert_eq!(status["phase"], "idle");
        assert_eq!(status["peers"], json!([]));
    }

    #[tokio::test]
    async fn transfer_commands_check_the_login_state() {
        let mut host = host().await;
        host.transfer = loopback_transfer();
        // Logged out: nothing to send.
        let error = error_code(host.handle("transfer_send", &json!({})).await);
        assert_eq!(error, "TRANSFER_NOT_AVAILABLE");
        // App-device mode without a copy of the app's device.
        let mut app = app_mode_host().await;
        let error = error_code(app.handle("transfer_send", &json!({})).await);
        let expected = if app_device::SUPPORTED {
            "TRANSFER_NOT_AVAILABLE"
        } else {
            app_device::UNSUPPORTED_CODE
        };
        assert_eq!(error, expected);
        let error = error_code(app.handle("transfer_receive", &json!({})).await);
        assert_eq!(error, "TRANSFER_LOGGED_IN");
        // Logged in: no receiving.
        host.state.account_number = Some(SHARED_ACCOUNT.to_string());
        let error = error_code(host.handle("transfer_receive", &json!({})).await);
        assert_eq!(error, "TRANSFER_LOGGED_IN");
        let error = error_code(host.handle("transfer_pick", &json!({})).await);
        assert_eq!(error, "INVALID_INPUT");
        let error = error_code(host.handle("transfer_confirm", &json!({})).await);
        assert_eq!(error, "TRANSFER_INVALID_STATE");
    }

    #[tokio::test]
    async fn a_device_is_sent_and_imported_between_two_helpers() {
        let sender_store = std::sync::Arc::new(secrets::mock::MemoryStore::default());
        let receiver_store = std::sync::Arc::new(secrets::mock::MemoryStore::default());
        let (mut sender, mut receiver) = hosts_in_verify(&sender_store, &receiver_store).await;

        receiver
            .handle("transfer_confirm", &json!({}))
            .await
            .unwrap();
        let status = sender.handle("transfer_confirm", &json!({})).await.unwrap();
        assert_eq!(status["confirmed"], true);
        // Marked before anything leaves, and saved.
        assert!(sender.state.device.as_ref().unwrap().shared);

        let done = transfer_phase(&mut receiver, "done").await;
        let account = &done["account"];
        assert_eq!(account["logged_in"], true);
        assert_eq!(account["masked_account"], "**** 3456");
        assert_eq!(account["device_name"], "Brave Otter");
        assert_eq!(account["device_shared"], true);
        assert_eq!(account["device_imported"], true);
        transfer_phase(&mut sender, "done").await;

        // The receiver holds the same account and device, stored through
        // the vault, without an access token (fetched later).
        let device = receiver.state.device.clone().unwrap();
        let original = sender.state.device.clone().unwrap();
        assert_eq!(
            receiver.state.account_number.as_deref(),
            Some(SHARED_ACCOUNT)
        );
        assert_eq!(receiver.state.access_token, None);
        assert_eq!(device.private_key, original.private_key);
        assert_eq!(device.public_key, original.public_key);
        assert_eq!(device.id, original.id);
        assert_eq!(device.ipv4_address, original.ipv4_address);
        assert_eq!(device.ipv6_address, original.ipv6_address);
        assert!(device.imported && device.shared);
        let stored = receiver_store.raw("test-profile").expect("stored");
        assert!(stored.contains(SHARED_ACCOUNT));
        assert!(stored.contains("\"device_imported\":true"));
        let file =
            std::fs::read_to_string(receiver.vault_dir_for_tests().join("state.json")).unwrap();
        assert!(!file.contains(SHARED_ACCOUNT), "secrets are in the store");
        assert!(file.contains("\"imported\": true"));
        let ping = receiver.handle("ping", &json!({})).await.unwrap();
        assert_eq!(ping["logged_in"], true);

        // The sender keeps its device, marked as shared on disk.
        assert!(original.shared && !original.imported);
        let file =
            std::fs::read_to_string(sender.vault_dir_for_tests().join("state.json")).unwrap();
        assert!(file.contains("\"shared\": true"));

        // Logging out where the device was imported only forgets it: with
        // a token and a device id it would otherwise be revoked through
        // the API.
        receiver.state.access_token = Some("token".to_string());
        let logout = receiver.handle("logout", &json!({})).await.unwrap();
        assert_eq!(logout["logged_out"], true);
        assert!(logout["warning"]
            .as_str()
            .unwrap()
            .contains("other computer keeps using it"));
        assert!(!receiver.logged_in());
        assert!(receiver_store.raw("test-profile").is_none());
    }

    const APP_DEVICE_ID: &str = "app-device-id";

    fn app_private_key() -> String {
        STANDARD.encode([33u8; 32])
    }

    /// A profile in app-device mode holding a copy of the desktop app's
    /// device, whose app reports `probe`. No account number is stored in
    /// that mode.
    async fn app_sending_host(
        store: &std::sync::Arc<secrets::mock::MemoryStore>,
        probe: AppProbe,
    ) -> Host {
        let mut host = host_with_store("transfer-app-sender", store).await;
        host.transfer = loopback_transfer();
        host.app_probe_for_tests = Some(probe);
        host.state.device_source = Some("mullvad-app".to_string());
        host.state.device = Some(Device {
            id: Some(APP_DEVICE_ID.to_string()),
            name: Some("Quick Heron".to_string()),
            private_key: app_private_key(),
            public_key: app_device::public_key_for(&app_private_key()).ok(),
            ipv4_address: Some("10.64.3.4/32".to_string()),
            ipv6_address: Some("fc00:bbbb:bbbb:bb01::3:4/128".to_string()),
            source: Some("mullvad-app".to_string()),
            ..Device::default()
        });
        host.save().await;
        host
    }

    fn app_logged_in() -> AppProbe {
        AppProbe {
            account_number: Some(SHARED_ACCOUNT.to_string()),
            ..AppProbe::default()
        }
    }

    #[tokio::test]
    async fn the_desktop_apps_device_is_sent_from_app_device_mode() {
        if !app_device::SUPPORTED {
            return;
        }
        let sender_store = std::sync::Arc::new(secrets::mock::MemoryStore::default());
        let receiver_store = std::sync::Arc::new(secrets::mock::MemoryStore::default());
        let sender = app_sending_host(&sender_store, app_logged_in()).await;
        let (mut sender, mut receiver) = hosts_in_verify_from(sender, &receiver_store).await;
        receiver
            .handle("transfer_confirm", &json!({}))
            .await
            .unwrap();
        sender.handle("transfer_confirm", &json!({})).await.unwrap();
        let done = transfer_phase(&mut receiver, "done").await;
        transfer_phase(&mut sender, "done").await;
        assert_eq!(done["account"]["device_desktop_app"], true);
        assert_eq!(done["account"]["device_imported"], true);

        // The receiver has an ordinary imported device (not app-device
        // mode), with the account number the app reported.
        assert_eq!(receiver.state.device_source, None);
        assert_eq!(
            receiver.state.account_number.as_deref(),
            Some(SHARED_ACCOUNT)
        );
        let device = receiver.state.device.clone().unwrap();
        assert!(device.imported && device.shared && device.desktop_app);
        assert_eq!(device.id.as_deref(), Some(APP_DEVICE_ID));
        assert_eq!(device.private_key, app_private_key());
        assert_eq!(device.source, None);

        // The sender stays in app-device mode, without storing the account
        // number, and its device is marked as sent.
        assert_eq!(sender.state.device_source.as_deref(), Some("mullvad-app"));
        assert_eq!(sender.state.account_number, None);
        assert!(sender.state.device.as_ref().unwrap().shared);
        let account = sender.app_account_payload().await;
        assert_eq!(account["device_shared"], true);
        assert_eq!(account["source"], "mullvad-app");

        // A fresh copy of the same app device keeps the mark (`connect`
        // copies it again after the app replaced its key); another device
        // does not get it.
        let mut fresh = Device {
            id: Some(APP_DEVICE_ID.to_string()),
            private_key: STANDARD.encode([34u8; 32]),
            ..Device::default()
        };
        keep_share_mark(sender.state.device.as_ref(), &mut fresh);
        assert!(fresh.shared);
        let mut other = Device {
            id: Some("another-device".to_string()),
            ..Device::default()
        };
        keep_share_mark(sender.state.device.as_ref(), &mut other);
        assert!(!other.shared);

        // Leaving app-device mode still never touches the app's device.
        let logout = sender.handle("logout", &json!({})).await.unwrap();
        assert!(logout["warning"]
            .as_str()
            .unwrap()
            .contains("The app's device stays registered"));
    }

    #[tokio::test]
    async fn app_device_sending_is_refused_with_a_reason() {
        if !app_device::SUPPORTED {
            return;
        }
        let store = std::sync::Arc::new(secrets::mock::MemoryStore::default());
        let cases = [
            (
                AppProbe {
                    logged_out: true,
                    ..app_logged_in()
                },
                "logged out",
            ),
            (
                AppProbe {
                    stale: true,
                    ..app_logged_in()
                },
                "replaced its device key",
            ),
            (AppProbe::default(), "account number could not be read"),
        ];
        for (probe, reason) in cases {
            let mut host = app_sending_host(&store, probe).await;
            let error = host.handle("transfer_send", &json!({})).await.unwrap_err();
            assert_eq!(error.code, "TRANSFER_NOT_AVAILABLE");
            assert!(error.message.contains(reason), "{}", error.message);
            assert_eq!(host.transfer.status()["phase"], "idle");
        }
        // Without the device id the receiver could not tell a replaced key.
        let mut host = app_sending_host(&store, app_logged_in()).await;
        host.state.device.as_mut().unwrap().id = None;
        let error = host.handle("transfer_send", &json!({})).await.unwrap_err();
        assert_eq!(error.code, "TRANSFER_NOT_AVAILABLE");
        assert!(error.message.contains("incomplete"), "{}", error.message);
    }

    #[tokio::test]
    async fn a_replaced_app_key_during_the_codes_sends_nothing() {
        if !app_device::SUPPORTED {
            return;
        }
        let sender_store = std::sync::Arc::new(secrets::mock::MemoryStore::default());
        let receiver_store = std::sync::Arc::new(secrets::mock::MemoryStore::default());
        let sender = app_sending_host(&sender_store, app_logged_in()).await;
        let (mut sender, mut receiver) = hosts_in_verify_from(sender, &receiver_store).await;
        sender.app_probe_for_tests = Some(AppProbe {
            stale: true,
            ..app_logged_in()
        });
        let error = error_code(sender.handle("transfer_confirm", &json!({})).await);
        assert_eq!(error, "TRANSFER_NOT_AVAILABLE");
        assert!(!sender.state.device.as_ref().unwrap().shared);
        assert_eq!(sender.transfer.status()["phase"], "idle");
        transfer_phase(&mut receiver, "failed").await;
        assert!(!receiver.logged_in());
    }

    fn api_device(id: &str, private_key: &str) -> api::ApiDevice {
        api::ApiDevice {
            id: id.to_string(),
            name: "Quick Heron".to_string(),
            pubkey: app_device::public_key_for(private_key).unwrap(),
            ipv4_address: "10.64.3.4/32".to_string(),
            ipv6_address: None,
            created: None,
        }
    }

    /// A host holding a device imported from another computer.
    async fn importing_host(name: &str) -> Host {
        let mut host = host_with_store(name, &Default::default()).await;
        host.state.account_number = Some(SHARED_ACCOUNT.to_string());
        host.state.device = Some(Device {
            id: Some(APP_DEVICE_ID.to_string()),
            name: Some("Quick Heron".to_string()),
            private_key: app_private_key(),
            public_key: app_device::public_key_for(&app_private_key()).ok(),
            ipv4_address: Some("10.64.3.4/32".to_string()),
            ipv6_address: Some("fc00:bbbb:bbbb:bb01::3:4/128".to_string()),
            shared: true,
            imported: true,
            desktop_app: true,
            ..Device::default()
        });
        host.save().await;
        host
    }

    #[tokio::test]
    async fn an_imported_device_whose_key_changed_is_left_alone() {
        let mut host = importing_host("imported-changed").await;
        let before = host.state.device.clone().unwrap();
        // Still the same key at Mullvad: usable as it is.
        let same = [api_device(APP_DEVICE_ID, &app_private_key())];
        let device = host.stored_device_for(&same).await.unwrap().unwrap();
        assert_eq!(device.private_key, before.private_key);

        // The computer it came from (its desktop app) replaced the key.
        let rotated = [
            api_device("someone-else", &STANDARD.encode([7u8; 32])),
            api_device(APP_DEVICE_ID, &STANDARD.encode([35u8; 32])),
        ];
        let error = host.stored_device_for(&rotated).await.unwrap_err();
        assert_eq!(error.code, "SHARED_DEVICE_CHANGED");
        // Stable: the same answer again, and nothing in the state changed
        // (not the key, not the public key, the device stays imported).
        let again = host.stored_device_for(&rotated).await.unwrap_err();
        assert_eq!(again.code, "SHARED_DEVICE_CHANGED");
        let after = host.state.device.clone().unwrap();
        assert_eq!(after.private_key, before.private_key);
        assert_eq!(after.public_key, before.public_key);
        assert!(after.imported && after.desktop_app);
        let account = host
            .account_payload_with_devices(rotated.to_vec())
            .await
            .unwrap();
        assert_eq!(account["device_changed"], true);
        assert_eq!(account["device_imported"], true);

        // Logging out here only forgets it, without the API; then the
        // computer can receive the device again.
        host.state.access_token = Some("token".to_string());
        host.transfer = loopback_transfer();
        let logout = host.handle("logout", &json!({})).await.unwrap();
        assert_eq!(logout["logged_out"], true);
        assert!(!host.logged_in());
        let status = host.handle("transfer_receive", &json!({})).await.unwrap();
        assert_eq!(status["phase"], "waiting");
        host.handle("transfer_cancel", &json!({})).await.unwrap();
    }

    #[tokio::test]
    async fn an_imported_device_removed_from_the_account_is_forgotten() {
        let mut host = importing_host("imported-removed").await;
        let others = [api_device("someone-else", &STANDARD.encode([7u8; 32]))];
        // Not "changed": gone. Forgotten here, so the next connect
        // registers this computer's own device.
        assert!(host.stored_device_for(&others).await.unwrap().is_none());
        assert!(host.state.device.is_none());
        assert_eq!(host.state.account_number.as_deref(), Some(SHARED_ACCOUNT));
    }

    #[test]
    fn only_imported_devices_count_as_changed() {
        let key = app_private_key();
        let mut device = Device {
            id: Some(APP_DEVICE_ID.to_string()),
            private_key: key.clone(),
            imported: true,
            ..Device::default()
        };
        let rotated = [api_device(APP_DEVICE_ID, &STANDARD.encode([35u8; 32]))];
        assert!(shared_device_changed(&device, &rotated));
        assert!(!shared_device_changed(
            &device,
            &[api_device(APP_DEVICE_ID, &key)]
        ));
        assert!(!shared_device_changed(&device, &[]), "removed, not changed");
        // Without an id it is found by its key, or counts as changed.
        device.id = None;
        assert!(!shared_device_changed(&device, &[api_device("x", &key)]));
        assert!(shared_device_changed(&device, &rotated));
        // This computer's own device is never "changed".
        device.imported = false;
        device.id = Some(APP_DEVICE_ID.to_string());
        assert!(!shared_device_changed(&device, &rotated));
    }

    #[test]
    fn account_number_is_read_from_the_cli() {
        assert_eq!(
            cli_account_number("Mullvad account: 1234 5678 9012 3456\nExpires at: 2027-01-01\n")
                .as_deref(),
            Some("1234567890123456")
        );
        assert_eq!(cli_account_number("Not logged in\n"), None);
        assert_eq!(cli_account_number("Mullvad account: 12\n"), None);
    }

    #[tokio::test]
    async fn a_cancelled_send_takes_back_the_shared_mark() {
        let sender_store = std::sync::Arc::new(secrets::mock::MemoryStore::default());
        let receiver_store = std::sync::Arc::new(secrets::mock::MemoryStore::default());
        let (mut sender, mut receiver) = hosts_in_verify(&sender_store, &receiver_store).await;
        sender.handle("transfer_confirm", &json!({})).await.unwrap();
        assert!(sender.state.device.as_ref().unwrap().shared);
        // Cancelled before the receiver accepted: nothing was sent.
        let idle = sender.handle("transfer_cancel", &json!({})).await.unwrap();
        assert_eq!(idle["phase"], "idle");
        assert!(!sender.state.device.as_ref().unwrap().shared);
        let failed = transfer_phase(&mut receiver, "failed").await;
        assert_eq!(failed["error"]["code"], "TRANSFER_REJECTED");
        assert!(!receiver.logged_in());
    }

    #[tokio::test]
    async fn login_cancels_a_running_transfer() {
        let mut host = host().await;
        host.transfer = loopback_transfer();
        host.handle("transfer_receive", &json!({})).await.unwrap();
        assert_eq!(host.transfer.status()["phase"], "waiting");
        // Even a login that fails its input check ends the session.
        let error = error_code(
            host.handle("login", &json!({ "account_number": "x" }))
                .await,
        );
        assert_eq!(error, "INVALID_ACCOUNT_INPUT");
        assert_eq!(host.transfer.status()["phase"], "idle");
    }

    #[tokio::test]
    async fn locked_credentials_fail_fast_instead_of_hanging() {
        let store = std::sync::Arc::new(secrets::mock::MemoryStore::default());
        let mut host = host_with_store("host-locked", &store).await;
        host.state.account_number = Some("1234567890".to_string());
        host.save().await;
        let dir = host.vault_dir_for_tests();

        // The next start finds the keychain unanswered (prompt open).
        store.gate.hold();
        let vault = secrets::Vault::new(
            dir,
            "test-profile".to_string(),
            Ok(store.clone() as std::sync::Arc<dyn secrets::SecretStore>),
        )
        .with_waits(Duration::from_millis(100));
        let started = std::time::Instant::now();
        let mut host = Host::with_vault(vault).await;
        let ping = host.handle("ping", &json!({})).await.unwrap();
        assert_eq!(ping["logged_in"], true);
        assert_eq!(ping["credentials_locked"], true);
        let Err(error) = host.handle("connect", &json!({})).await else {
            panic!("connect must fail while the credentials are locked");
        };
        assert_eq!(error.code, "CREDENTIALS_LOCKED");
        // A machine-readable hint for when to try again.
        let retry = error.to_json()["retry_after_ms"].as_u64().unwrap();
        assert!((1000..=30_000).contains(&retry), "{retry}");
        let status = host.handle("status", &json!({})).await.unwrap();
        assert_eq!(status["credentials_locked"], true);
        assert_eq!(status["credential_storage"]["locked"], true);
        assert_eq!(status["credential_storage"]["backend"], "memory");
        // The prompt is never answered while the commands run, so they all
        // returned on their own timeouts. The bound is generous on purpose.
        assert!(started.elapsed() < Duration::from_secs(20));
        store.gate.release();
    }

    #[tokio::test]
    async fn error_replies_carry_structured_fields() {
        let error = HostError::new("CREDENTIALS_LOCKED", "locked").with("retry_after_ms", 2000);
        assert_eq!(
            error.to_json(),
            json!({ "code": "CREDENTIALS_LOCKED", "message": "locked", "retry_after_ms": 2000 })
        );
        // The structured fields never replace code or message.
        let error = HostError::new("X", "m")
            .with("code", "Y")
            .with("message", "n");
        assert_eq!(error.to_json(), json!({ "code": "X", "message": "m" }));
        let route =
            ip_version_unavailable(IpVersion::V6, transport::FamilyError::NoRoute(IpFamily::V6));
        assert_eq!(route.code, "IP_VERSION_UNAVAILABLE");
        assert_eq!(
            route.to_json(),
            json!({
                "code": "IP_VERSION_UNAVAILABLE",
                "message": route.message,
                "family": "ipv6",
                "reason": "route",
            })
        );
        let address = ip_version_unavailable(
            IpVersion::V4,
            transport::FamilyError::NoAddress(IpFamily::V4),
        );
        assert_eq!(address.to_json()["family"], "ipv4");
        assert_eq!(address.to_json()["reason"], "address");
    }

    // ------------------------------------------------------------------
    // Relay list handling (fixture uses fake names and documentation IPs)
    // ------------------------------------------------------------------

    fn relay(hostname: &str, location: &str, ip: &str, active: bool, weight: u64) -> Value {
        json!({
            "hostname": hostname,
            "location": location,
            "active": active,
            "ipv4_addr_in": ip,
            "public_key": STANDARD.encode([3u8; 32]),
            "weight": weight,
        })
    }

    fn fixture() -> Value {
        json!({
            "locations": {
                "aa-one": { "country": "Alphaland", "city": "One City" },
                "aa-two": { "country": "Alphaland", "city": "Two City" },
                "bb-three": { "country": "Betaland", "city": "Three City" },
                "cc-empty": { "country": "Gammaland", "city": "Empty City" },
                "nodash": { "country": "Broken", "city": "Broken" }
            },
            "wireguard": {
                "port_ranges": [[0, 10], [53, 53], [4000, 4001], [9, 8]],
                "relays": [
                    relay("aa-one-wg-001", "aa-one", "192.0.2.1", true, 100),
                    relay("aa-one-wg-002", "aa-one", "192.0.2.2", true, 0),
                    relay("aa-two-wg-001", "AA-TWO", "192.0.2.3", true, 100),
                    relay("bb-three-wg-001", "bb-three", "198.51.100.1", true, 50),
                    relay("bb-three-wg-002", "bb-three", "198.51.100.2", false, 50),
                    relay("cc-empty-wg-001", "cc-empty", "203.0.113.9", false, 50),
                    { "hostname": "incomplete", "location": "aa-one", "active": true }
                ]
            },
            "bridge": {
                "shadowsocks": [
                    { "protocol": "tcp", "cipher": "aes-256-gcm", "port": 443, "password": "x" },
                    { "protocol": "udp", "cipher": "chacha20", "port": 1, "password": "x" },
                    { "protocol": "udp", "cipher": "aes-256-gcm", "port": 1236, "password": "mullvad" }
                ],
                "relays": [
                    { "hostname": "aa-one-br-001", "location": "aa-one", "active": true, "ipv4_addr_in": "192.0.2.50" },
                    { "hostname": "bb-three-br-001", "location": "bb-three", "active": true, "ipv4_addr_in": "198.51.100.50" },
                    { "hostname": "bb-three-br-002", "location": "bb-three", "active": false, "ipv4_addr_in": "198.51.100.51" },
                    { "hostname": "no-ip-br", "location": "aa-one", "active": true }
                ]
            }
        })
    }

    #[test]
    fn relay_entries_keep_only_active_complete_relays() {
        let entries = relay_entries(&fixture());
        let names: Vec<&str> = entries
            .iter()
            .map(|relay| relay.hostname.as_str())
            .collect();
        assert_eq!(
            names,
            [
                "aa-one-wg-001",
                "aa-one-wg-002",
                "aa-two-wg-001",
                "bb-three-wg-001"
            ]
        );
        assert_eq!(entries[2].location, "aa-two", "locations are lower-cased");
        assert_eq!(entries[1].weight, 0);
        assert!(relay_entries(&json!({})).is_empty());
    }

    #[test]
    fn servers_payload_groups_and_sorts_by_name() {
        let payload = servers_payload(&fixture());
        assert_eq!(payload["relay_count"], 4);
        let countries = payload["countries"].as_array().unwrap();
        let names: Vec<&str> = countries
            .iter()
            .map(|c| c["name"].as_str().unwrap())
            .collect();
        assert_eq!(
            names,
            ["Alphaland", "Betaland"],
            "countries without active relays are hidden"
        );

        let alpha = &countries[0];
        assert_eq!(alpha["code"], "aa");
        assert_eq!(alpha["relay_count"], 3);
        let cities: Vec<(&str, u64)> = alpha["cities"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| {
                (
                    c["code"].as_str().unwrap(),
                    c["relay_count"].as_u64().unwrap(),
                )
            })
            .collect();
        assert_eq!(cities, [("one", 2), ("two", 1)]);
        assert_eq!(countries[1]["relay_count"], 1);
    }

    #[tokio::test]
    async fn select_relay_filters_by_country_and_city() {
        let relays = fixture();
        for _ in 0..20 {
            let relay = select_relay(&relays, "aa", "two", false, IpVersion::Auto)
                .await
                .unwrap();
            assert_eq!(relay.hostname, "aa-two-wg-001");
            let relay = select_relay(&relays, "bb", "auto", false, IpVersion::Auto)
                .await
                .unwrap();
            assert_eq!(
                relay.hostname, "bb-three-wg-001",
                "inactive relays are skipped"
            );
            let relay = select_relay(&relays, "aa", "auto", false, IpVersion::Auto)
                .await
                .unwrap();
            assert!(relay.location.starts_with("aa-"));
        }
    }

    #[tokio::test]
    async fn select_relay_reports_no_match() {
        let relays = fixture();
        let error = select_relay(&relays, "cc", "auto", false, IpVersion::Auto)
            .await
            .err()
            .unwrap();
        assert_eq!(error.code, "NO_RELAYS");
        let error = select_relay(&relays, "aa", "nowhere", false, IpVersion::Auto)
            .await
            .err()
            .unwrap();
        assert_eq!(error.code, "NO_RELAYS");
        let error = select_relay(&json!({}), "auto", "auto", false, IpVersion::Auto)
            .await
            .err()
            .unwrap();
        assert_eq!(error.code, "NO_RELAYS");
    }

    #[tokio::test]
    async fn select_relay_ignores_city_without_country() {
        // Before the fix this built "auto-two" and found nothing.
        let relays = fixture();
        for _ in 0..20 {
            let relay = select_relay(&relays, "auto", "two", false, IpVersion::Auto)
                .await
                .unwrap();
            assert!(relay_entries(&relays)
                .iter()
                .any(|entry| entry.hostname == relay.hostname));
        }
    }

    #[tokio::test]
    async fn zero_weight_relays_remain_selectable() {
        let relays = json!({ "wireguard": { "relays": [
            relay("aa-one-wg-001", "aa-one", "192.0.2.1", true, 0)
        ] } });
        let relay = select_relay(&relays, "auto", "auto", false, IpVersion::Auto)
            .await
            .unwrap();
        assert_eq!(relay.hostname, "aa-one-wg-001");
    }

    #[test]
    fn relay_description_adds_location_names() {
        let relays = fixture();
        let entry = relay_entries(&relays).remove(0);
        let info = relay_description(&relays, &entry);
        assert_eq!(info.hostname, "aa-one-wg-001");
        assert_eq!(info.country.as_deref(), Some("Alphaland"));
        assert_eq!(info.city.as_deref(), Some("One City"));
        assert_eq!(info.ipv4.as_deref(), Some("192.0.2.1"));
        assert_eq!(info.location.as_deref(), Some("aa-one"));
    }

    #[test]
    fn relay_port_stays_inside_valid_ranges() {
        let relays = fixture();
        for _ in 0..200 {
            let port = relay_port(&relays);
            assert!(
                port == 53 || port == 4000 || port == 4001,
                "port {port} outside the valid ranges"
            );
        }
        assert_eq!(relay_port(&json!({})), 51820);
        let only_invalid = json!({ "wireguard": { "port_ranges": [[0, 5], [10, 9], [7]] } });
        assert_eq!(relay_port(&only_invalid), 51820);
    }

    #[test]
    fn relay_port_rejects_out_of_range_values() {
        // `as u16` turned [70000, 70000] into port 4464 and [65536, 65540]
        // into [0, 4].
        let relays = json!({ "wireguard": { "port_ranges": [
            [70000, 70000], [65536, 65540], [-1, 5], [1.5, 2], [5000, 5000, 1], [4000, 4001]
        ] } });
        for _ in 0..200 {
            let port = relay_port(&relays);
            assert!(port == 4000 || port == 4001, "port {port}");
        }
        let full = json!({ "wireguard": { "port_ranges": [[65535, 65535]] } });
        assert_eq!(relay_port(&full), 65535);
        let none_valid = json!({ "wireguard": { "port_ranges": [[70000, 80000]] } });
        assert_eq!(relay_port(&none_valid), 51820);
    }

    // ------------------------------------------------------------------
    // IP version: relay and outer-family selection
    // ------------------------------------------------------------------

    fn dual_relay(hostname: &str, location: &str, ipv4: Option<&str>, ipv6: Option<&str>) -> Value {
        let mut value = relay(hostname, location, "", true, 100);
        value["ipv4_addr_in"] = json!(ipv4);
        value["ipv6_addr_in"] = json!(ipv6);
        value
    }

    fn dual_fixture() -> Value {
        json!({
            "locations": { "aa-one": { "country": "Alphaland", "city": "One City" } },
            "wireguard": { "relays": [
                dual_relay("aa-one-wg-004", "aa-one", Some("192.0.2.4"), None),
                dual_relay("aa-one-wg-006", "aa-one", None, Some("2001:db8::6")),
                dual_relay("aa-one-wg-046", "aa-one", Some("192.0.2.46"), Some("2001:db8::46")),
                dual_relay("aa-one-wg-bad", "aa-one", Some("not-an-ip"), Some("::zz")),
            ] },
            "bridge": {
                "shadowsocks": [{ "protocol": "udp", "cipher": "aes-256-gcm", "port": 1236 }],
                "relays": [
                    { "hostname": "aa-one-br-004", "location": "aa-one", "active": true, "ipv4_addr_in": "198.51.100.4" },
                    { "hostname": "aa-one-br-046", "location": "aa-one", "active": true,
                      "ipv4_addr_in": "198.51.100.46", "ipv6_addr_in": "2001:db8::b:46" }
                ]
            }
        })
    }

    #[test]
    fn relay_entries_keep_ipv6_only_relays_and_drop_unusable_ones() {
        let entries = relay_entries(&dual_fixture());
        let names: Vec<&str> = entries
            .iter()
            .map(|relay| relay.hostname.as_str())
            .collect();
        assert_eq!(names, ["aa-one-wg-004", "aa-one-wg-006", "aa-one-wg-046"]);
        assert_eq!(entries[1].ipv4, None);
        assert_eq!(entries[1].ipv6, Some("2001:db8::6".parse().unwrap()));
        let info = relay_description(&dual_fixture(), &entries[2]);
        assert_eq!(info.ipv4.as_deref(), Some("192.0.2.46"));
        assert_eq!(info.ipv6.as_deref(), Some("2001:db8::46"));
        let info = relay_description(&dual_fixture(), &entries[0]);
        assert_eq!(info.ipv6, None);
    }

    #[tokio::test]
    async fn select_relay_honours_the_ip_version() {
        let relays = dual_fixture();
        for _ in 0..30 {
            let relay = select_relay(&relays, "aa", "auto", false, IpVersion::V6)
                .await
                .unwrap();
            assert!(relay.ipv6.is_some(), "{} has no IPv6", relay.hostname);
            let relay = select_relay(&relays, "aa", "auto", false, IpVersion::V4)
                .await
                .unwrap();
            assert!(relay.ipv4.is_some(), "{} has no IPv4", relay.hostname);
        }
        // The plain fixture has no IPv6 relays at all: the IP version is
        // the problem, not the location.
        let error = select_relay(&fixture(), "aa", "auto", false, IpVersion::V6)
            .await
            .err()
            .unwrap();
        assert_eq!(error.code, "IP_VERSION_UNAVAILABLE");
        assert!(error.message.contains("IPv6"), "{}", error.message);
        let json = error.to_json();
        assert_eq!(json["family"], "ipv6");
        assert_eq!(json["reason"], "address");
        assert_eq!(json["target"], "relay");
        assert_eq!(json["code"], "IP_VERSION_UNAVAILABLE");
        // An unknown location is still NO_RELAYS, whatever the IP version.
        let error = select_relay(&fixture(), "zz", "auto", false, IpVersion::V6)
            .await
            .err()
            .unwrap();
        assert_eq!(error.code, "NO_RELAYS");
        assert!(error.extra.is_empty());
    }

    #[test]
    fn outer_family_follows_the_relay_and_the_routes() {
        let entries = relay_entries(&dual_fixture());
        let v4_relay = relay_description(&dual_fixture(), &entries[0]);
        let v6_relay = relay_description(&dual_fixture(), &entries[1]);
        let dual_relay = relay_description(&dual_fixture(), &entries[2]);
        let routes = |_: IpAddr| true;
        let only_v6_routes = |address: IpAddr| address.is_ipv6();

        // Auto keeps IPv4 when it is routable, switches only without it.
        assert_eq!(
            outer_family(IpVersion::Auto, &dual_relay, routes).unwrap(),
            IpFamily::V4
        );
        assert_eq!(
            outer_family(IpVersion::Auto, &dual_relay, only_v6_routes).unwrap(),
            IpFamily::V6
        );
        assert_eq!(
            outer_family(IpVersion::Auto, &v6_relay, routes).unwrap(),
            IpFamily::V6
        );
        assert_eq!(
            outer_family(IpVersion::V6, &dual_relay, routes).unwrap(),
            IpFamily::V6
        );
        let error = outer_family(IpVersion::V6, &v4_relay, routes)
            .err()
            .unwrap();
        assert_eq!(error.code, "IP_VERSION_UNAVAILABLE");
        let error = outer_family(IpVersion::V6, &dual_relay, |address: IpAddr| {
            address.is_ipv4()
        })
        .err()
        .unwrap();
        assert_eq!(error.code, "IP_VERSION_UNAVAILABLE");
        assert!(error.message.contains("route"), "{}", error.message);
    }

    #[test]
    fn older_connection_state_without_ip_fields_still_loads() {
        let connection: Connection = serde_json::from_value(
            json!({ "proxy_port": 1, "relay": { "hostname": "x", "ipv4": "192.0.2.1" } }),
        )
        .unwrap();
        assert_eq!(connection.ip_version, None);
        assert!(!connection.tunnel_ipv6);
        assert_eq!(connection.relay.unwrap().ipv6, None);
        // State written while bridges were used still loads; the old
        // `bridge` object is ignored.
        let connection: Connection = serde_json::from_value(json!({
            "proxy_port": 1,
            "bridge": { "hostname": "aa-one-br-001", "ipv4": "192.0.2.9", "port": 1236 },
            "obfuscation": "shadowsocks"
        }))
        .unwrap();
        assert_eq!(connection.obfuscation.as_deref(), Some("shadowsocks"));
    }

    #[tokio::test]
    async fn diagnose_reports_ipv6_capability_of_the_device() {
        let mut host = host().await;
        host.state.device = Some(Device {
            ipv4_address: Some("10.0.0.2/32".to_string()),
            ipv6_address: Some("fd00::2/128".to_string()),
            ..Device::default()
        });
        let diagnose = host.handle("diagnose", &json!({})).await.unwrap();
        assert_eq!(diagnose["device_has_ipv6"], true);
        assert_eq!(diagnose["tunnel_ipv6"], false, "not connected");
        assert_eq!(diagnose["device_ip_version"], Value::Null);
        host.state.device.as_mut().unwrap().ipv6_address = None;
        let diagnose = host.handle("diagnose", &json!({})).await.unwrap();
        assert_eq!(diagnose["device_has_ipv6"], false);
        // Without a device there is nothing to report yet.
        host.state.device = None;
        let diagnose = host.handle("diagnose", &json!({})).await.unwrap();
        assert_eq!(diagnose["device_has_ipv6"], Value::Null);
    }

    // ------------------------------------------------------------------
    // Obfuscation: relay capabilities, selection, plans and auto fallback
    // (fake names, documentation addresses, throwaway keys)
    // ------------------------------------------------------------------

    fn obfuscation_relay(hostname: &str, location: &str, ipv4: &str, ipv6: Option<&str>) -> Value {
        let mut value = relay(hostname, location, ipv4, true, 100);
        value["ipv6_addr_in"] = json!(ipv6);
        value
    }

    fn obfuscation_fixture() -> Value {
        let mut quic = obfuscation_relay(
            "aa-one-wg-101",
            "aa-one",
            "192.0.2.101",
            Some("2001:db8::101"),
        );
        quic["features"] = json!({
            "quic": {
                "addr_in": ["192.0.2.201", "2001:db8::201", "not-an-ip"],
                "domain": "aa-one-wg-101.relays.example",
                "token": "throwaway-token"
            },
            "daita": {}
        });
        let mut lwo = obfuscation_relay("aa-one-wg-102", "aa-one", "192.0.2.102", None);
        lwo["features"] = json!({ "lwo": {} });
        lwo["shadowsocks_extra_addr_in"] = json!(["198.51.100.102", "2001:db8::b:102"]);
        let mut lwo2 = obfuscation_relay("bb-three-wg-103", "bb-three", "198.51.100.103", None);
        lwo2["features"] = json!({ "lwo": {}, "lwo_v2": {} });
        let mut v6_quic = obfuscation_relay("bb-three-wg-104", "bb-three", "198.51.100.104", None);
        v6_quic["features"] = json!({ "quic": {
            "addr_in": ["2001:db8::204"], "domain": "bb-three-wg-104.relays.example", "token": "t"
        } });
        let mut broken = obfuscation_relay("cc-four-wg-105", "cc-four", "203.0.113.105", None);
        broken["features"] = json!({
            "quic": { "addr_in": [], "domain": "x.example", "token": "t" },
            "lwo": null
        });
        let plain = obfuscation_relay("cc-four-wg-106", "cc-four", "203.0.113.106", None);
        json!({
            "locations": {
                "aa-one": { "country": "Alphaland", "city": "One City" },
                "bb-three": { "country": "Betaland", "city": "Three City" },
                "cc-four": { "country": "Gammaland", "city": "Four City" }
            },
            "wireguard": {
                "port_ranges": [[4000, 4000]],
                "shadowsocks_port_ranges": [[51900, 51949]],
                "relays": [quic, lwo, lwo2, v6_quic, broken, plain]
            },
            "bridge": { "shadowsocks": [], "relays": [] }
        })
    }

    fn entry(relays: &Value, hostname: &str) -> RelayEntry {
        relay_entries(relays)
            .into_iter()
            .find(|relay| relay.hostname == hostname)
            .unwrap()
    }

    #[test]
    fn relay_capabilities_follow_the_relay_list_fields() {
        let relays = obfuscation_fixture();
        let quic = entry(&relays, "aa-one-wg-101").capabilities;
        let capability = quic.quic.expect("quic");
        assert_eq!(capability.hostname, "aa-one-wg-101.relays.example");
        assert_eq!(capability.token, "throwaway-token");
        assert_eq!(
            capability.ipv4,
            ["192.0.2.201".parse::<Ipv4Addr>().unwrap()]
        );
        assert_eq!(
            capability.ipv6,
            ["2001:db8::201".parse::<Ipv6Addr>().unwrap()]
        );
        assert_eq!(quic.lwo, None);

        let lwo = entry(&relays, "aa-one-wg-102").capabilities;
        assert_eq!(lwo.lwo, Some(obfuscation::LwoVersion::V1));
        assert_eq!(lwo.shadowsocks_extra.len(), 2);
        assert_eq!(
            entry(&relays, "bb-three-wg-103").capabilities.lwo,
            Some(obfuscation::LwoVersion::V2),
            "lwo_v2 wins over lwo"
        );
        // No usable QUIC address, and an explicit null, count as absent.
        assert_eq!(
            entry(&relays, "cc-four-wg-105").capabilities,
            Capabilities::default()
        );
        assert_eq!(
            shared_endpoint_data(&relays).shadowsocks_port_ranges,
            [(51900, 51949)]
        );
        assert!(shared_endpoint_data(&json!({}))
            .shadowsocks_port_ranges
            .is_empty());
    }

    fn requirement(method: Method, ip_version: IpVersion) -> Requirement {
        Requirement {
            ip_version,
            method: Some(method),
        }
    }

    #[tokio::test]
    async fn selection_only_picks_relays_that_offer_the_method() {
        let relays = obfuscation_fixture();
        let pick = |country: &'static str, method, ip_version| {
            let relays = relays.clone();
            async move {
                select_relay_for(
                    &relays,
                    country,
                    "auto",
                    false,
                    requirement(method, ip_version),
                )
                .await
            }
        };
        for _ in 0..20 {
            let quic = pick("auto", Method::Quic, IpVersion::Auto).await.unwrap();
            assert!(quic.hostname == "aa-one-wg-101" || quic.hostname == "bb-three-wg-104");
            let lwo = pick("auto", Method::Lwo, IpVersion::Auto).await.unwrap();
            assert!(lwo.hostname == "aa-one-wg-102" || lwo.hostname == "bb-three-wg-103");
            // QUIC over IPv4 rules out the relay whose QUIC is IPv6-only:
            // the location has QUIC, just not over IPv4.
            let quic4 = pick("bb", Method::Quic, IpVersion::V4).await;
            assert_eq!(
                error_code(quic4.map(|_| json!(null))),
                "IP_VERSION_UNAVAILABLE"
            );
            let quic6 = pick("bb", Method::Quic, IpVersion::V6).await.unwrap();
            assert_eq!(quic6.hostname, "bb-three-wg-104");
            // UDP-over-TCP runs on every relay.
            assert!(pick("cc", Method::Udp2Tcp, IpVersion::V4).await.is_ok());
        }
        let error = pick("cc", Method::Quic, IpVersion::Auto)
            .await
            .err()
            .unwrap();
        assert_eq!(error.code, "OBFUSCATION_UNAVAILABLE");
        assert!(error.message.contains("QUIC"), "{}", error.message);
        let error = pick("bb", Method::Quic, IpVersion::V4).await.err().unwrap();
        assert_eq!(error.to_json()["family"], "ipv4");
        assert_eq!(error.to_json()["reason"], "address");
        assert!(error.message.contains("QUIC"), "{}", error.message);
        // No LWO at all in "cc": still an obfuscation problem.
        let error = pick("cc", Method::Lwo, IpVersion::V6).await.err().unwrap();
        assert_eq!(error.code, "OBFUSCATION_UNAVAILABLE");
        assert!(
            error.message.contains("LWO obfuscation over IPv6"),
            "{}",
            error.message
        );
        // An unknown location is still "no relays", not an obfuscation error.
        let error = pick("zz", Method::Quic, IpVersion::Auto)
            .await
            .err()
            .unwrap();
        assert_eq!(error.code, "NO_RELAYS");
    }

    /// The explicit `shadowsocks` setting uses the Shadowsocks service on
    /// the relay itself, chosen like Mullvad's relay selector does: a
    /// dedicated `shadowsocks_extra_addr_in` address of the family (any
    /// port), else the WireGuard address on `shadowsocks_port_ranges`. The
    /// relay list's bridges are never used.
    #[tokio::test]
    async fn explicit_shadowsocks_uses_the_relay_hosted_service() {
        let relays = obfuscation_fixture();
        let routes = |_: IpAddr| true;
        let plan = |hostname: &str, ip_version| {
            let relay = entry(&relays, hostname);
            let info = relay_description(&relays, &relay);
            first_hop_plan(
                &relays,
                &relay,
                &info,
                Step::Single(Method::Shadowsocks),
                ip_version,
                routes,
            )
        };
        let shadowsocks = |result: Result<(OuterPlan, IpFamily), HostError>| {
            let (plan, outer) = result.unwrap();
            assert!(plan.encapsulates(), "obfuscated MTUs");
            assert_eq!(plan.timer_params(), None);
            match plan {
                OuterPlan::Single(obfuscation::Obfuscator::Shadowsocks { endpoint, target }) => {
                    (endpoint, target, outer)
                }
                other => panic!("not relay-hosted Shadowsocks: {other:?}"),
            }
        };

        // No dedicated address: the WireGuard address on a designated port,
        // forwarding to the relay's own WireGuard port.
        for _ in 0..20 {
            let (endpoint, target, outer) = shadowsocks(plan("cc-four-wg-106", IpVersion::Auto));
            assert_eq!(endpoint.ip(), "203.0.113.106".parse::<IpAddr>().unwrap());
            assert!((51900..=51949).contains(&endpoint.port()));
            assert_eq!(target, "127.0.0.1:51820".parse().unwrap());
            assert_eq!(outer, IpFamily::V4);
        }
        let error = plan("cc-four-wg-106", IpVersion::V6).err().unwrap();
        assert_eq!(error.code, "IP_VERSION_UNAVAILABLE");
        assert_eq!(error.to_json()["family"], "ipv6");
        assert_eq!(error.to_json()["reason"], "address");

        // Dedicated addresses win, per family, even on a relay without an
        // IPv6 WireGuard address.
        let (endpoint, target, outer) = shadowsocks(plan("aa-one-wg-102", IpVersion::V4));
        assert_eq!(endpoint.ip(), "198.51.100.102".parse::<IpAddr>().unwrap());
        assert_ne!(endpoint.port(), 0);
        assert_eq!(target, "127.0.0.1:51820".parse().unwrap());
        assert_eq!(outer, IpFamily::V4);
        let (endpoint, target, outer) = shadowsocks(plan("aa-one-wg-102", IpVersion::V6));
        assert_eq!(endpoint.ip(), "2001:db8::b:102".parse::<IpAddr>().unwrap());
        assert_eq!(target, "[::1]:51820".parse().unwrap());
        assert_eq!(outer, IpFamily::V6);

        // Selection: over IPv6 only relays with an IPv6 WireGuard address or
        // a dedicated IPv6 address qualify.
        let pick = |relays: Value, country: &'static str, ip_version| async move {
            select_relay_for(
                &relays,
                country,
                "auto",
                false,
                requirement(Method::Shadowsocks, ip_version),
            )
            .await
        };
        for _ in 0..20 {
            let relay = pick(relays.clone(), "aa", IpVersion::V6).await.unwrap();
            assert!(
                relay.hostname == "aa-one-wg-101" || relay.hostname == "aa-one-wg-102",
                "{}",
                relay.hostname
            );
            assert!(pick(relays.clone(), "cc", IpVersion::Auto).await.is_ok());
        }
        let error = pick(relays.clone(), "cc", IpVersion::V6)
            .await
            .err()
            .unwrap();
        assert_eq!(error.code, "IP_VERSION_UNAVAILABLE");
        assert_eq!(error.to_json()["target"], "relay");
        assert!(error.message.contains("Shadowsocks"), "{}", error.message);

        // A relay list without port ranges: only relays with dedicated
        // addresses offer it, otherwise the method is unavailable there.
        let mut no_ranges = relays.clone();
        no_ranges["wireguard"]
            .as_object_mut()
            .unwrap()
            .remove("shadowsocks_port_ranges");
        let error = pick(no_ranges.clone(), "cc", IpVersion::Auto)
            .await
            .err()
            .unwrap();
        assert_eq!(error.code, "OBFUSCATION_UNAVAILABLE");
        assert!(error.message.contains("Shadowsocks"), "{}", error.message);
        for _ in 0..10 {
            let relay = pick(no_ranges.clone(), "aa", IpVersion::Auto)
                .await
                .unwrap();
            assert_eq!(relay.hostname, "aa-one-wg-102");
        }
    }

    #[test]
    fn plans_use_the_relay_list_endpoints() {
        let relays = obfuscation_fixture();
        let routes = |_: IpAddr| true;
        let v4_routes = |ip: IpAddr| ip.is_ipv4();
        let quic_relay = entry(&relays, "aa-one-wg-101");
        let info = relay_description(&relays, &quic_relay);

        let (plan, outer) = first_hop_plan(
            &relays,
            &quic_relay,
            &info,
            Step::Plain,
            IpVersion::Auto,
            routes,
        )
        .unwrap();
        assert!(matches!(plan, OuterPlan::Plain { port: 4000 }));
        assert_eq!(outer, IpFamily::V4);

        let (plan, outer) = first_hop_plan(
            &relays,
            &quic_relay,
            &info,
            Step::Single(Method::Quic),
            IpVersion::V6,
            routes,
        )
        .unwrap();
        let OuterPlan::Single(obfuscator) = plan else {
            panic!("single");
        };
        assert_eq!(
            obfuscator.endpoint(),
            "[2001:db8::201]:443".parse().unwrap()
        );
        assert_eq!(outer, IpFamily::V6);

        let (plan, _) = first_hop_plan(
            &relays,
            &quic_relay,
            &info,
            Step::Single(Method::Udp2Tcp),
            IpVersion::V4,
            routes,
        )
        .unwrap();
        let OuterPlan::Single(obfuscator) = plan else {
            panic!("single");
        };
        assert_eq!(
            obfuscator.endpoint().ip(),
            "192.0.2.101".parse::<IpAddr>().unwrap()
        );
        assert!(obfuscation::UDP2TCP_PORTS.contains(&obfuscator.endpoint().port()));

        // A relay without LWO: the plan fails instead of falling back.
        let error = first_hop_plan(
            &relays,
            &quic_relay,
            &info,
            Step::Single(Method::Lwo),
            IpVersion::Auto,
            routes,
        )
        .err()
        .unwrap();
        assert_eq!(error.code, "OBFUSCATION_UNAVAILABLE");

        // LWO uses the WireGuard port from the relay list.
        let lwo_relay = entry(&relays, "aa-one-wg-102");
        let lwo_info = relay_description(&relays, &lwo_relay);
        let (plan, _) = first_hop_plan(
            &relays,
            &lwo_relay,
            &lwo_info,
            Step::Single(Method::Lwo),
            IpVersion::Auto,
            routes,
        )
        .unwrap();
        let OuterPlan::Single(obfuscator) = plan else {
            panic!("single");
        };
        assert_eq!(obfuscator.endpoint(), "192.0.2.102:4000".parse().unwrap());
        // ... and has no IPv6 address on this relay.
        let error = first_hop_plan(
            &relays,
            &lwo_relay,
            &lwo_info,
            Step::Single(Method::Lwo),
            IpVersion::V6,
            routes,
        )
        .err()
        .unwrap();
        assert_eq!(error.code, "IP_VERSION_UNAVAILABLE");

        // auto's race: both families when both are routable, IPv4 only
        // when IPv6 is not.
        let (plan, outer) = first_hop_plan(
            &relays,
            &quic_relay,
            &info,
            Step::Race,
            IpVersion::Auto,
            routes,
        )
        .unwrap();
        let OuterPlan::Race(candidates) = plan else {
            panic!("race");
        };
        assert_eq!(outer, IpFamily::V4);
        assert_eq!(
            candidates[0],
            obfuscation::Candidate::Direct("192.0.2.101:4000".parse().unwrap())
        );
        let methods: Vec<Option<&str>> = candidates
            .iter()
            .map(|candidate| candidate.method().map(Method::as_str))
            .collect();
        assert_eq!(
            methods,
            [
                None,
                Some("shadowsocks"),
                Some("shadowsocks"),
                Some("quic"),
                Some("quic"),
                Some("udp2tcp"),
                Some("udp2tcp"),
            ]
        );
        let (plan, _) = first_hop_plan(
            &relays,
            &quic_relay,
            &info,
            Step::Race,
            IpVersion::Auto,
            v4_routes,
        )
        .unwrap();
        let OuterPlan::Race(candidates) = plan else {
            panic!("race");
        };
        assert!(candidates.iter().all(|c| c.endpoint().is_ipv4()));
    }

    #[test]
    fn race_families_follow_the_ip_version() {
        let v4: Option<Ipv4Addr> = Some("192.0.2.1".parse().unwrap());
        let v6: Option<Ipv6Addr> = Some("2001:db8::1".parse().unwrap());
        let all = |_: IpAddr| true;
        let none = |_: IpAddr| false;
        let v6_only = |ip: IpAddr| ip.is_ipv6();
        let families = |version, v4, v6, routes: fn(IpAddr) -> bool| {
            race_families(version, v4, v6, routes).map_err(|error| error.code)
        };
        assert_eq!(
            families(IpVersion::Auto, v4, v6, all),
            Ok(vec![IpFamily::V4, IpFamily::V6])
        );
        assert_eq!(
            families(IpVersion::Auto, v4, v6, v6_only),
            Ok(vec![IpFamily::V6])
        );
        assert_eq!(
            families(IpVersion::Auto, v4, v6, none),
            Ok(vec![IpFamily::V4])
        );
        assert_eq!(
            families(IpVersion::Auto, v4, None, all),
            Ok(vec![IpFamily::V4])
        );
        assert_eq!(families(IpVersion::V6, v4, v6, all), Ok(vec![IpFamily::V6]));
        assert_eq!(
            families(IpVersion::V6, v4, None, all),
            Err("IP_VERSION_UNAVAILABLE".to_string())
        );
    }

    #[test]
    fn steps_per_setting() {
        use obfuscation::Setting;
        assert_eq!(connection_steps(Setting::Auto), [Step::Plain, Step::Race]);
        assert_eq!(connection_steps(Setting::Off), [Step::Plain]);
        assert_eq!(
            connection_steps(Setting::Shadowsocks),
            [Step::Single(Method::Shadowsocks)],
            "relay-hosted Shadowsocks, no bridge"
        );
        assert_eq!(
            connection_steps(Setting::Udp2Tcp),
            [Step::Single(Method::Udp2Tcp)]
        );
        assert_eq!(
            connection_steps(Setting::Quic),
            [Step::Single(Method::Quic)]
        );
        assert_eq!(connection_steps(Setting::Lwo), [Step::Single(Method::Lwo)]);
        assert_eq!(
            Requirement::for_step(Step::Single(Method::Shadowsocks), IpVersion::V6),
            Requirement {
                ip_version: IpVersion::V6,
                method: Some(Method::Shadowsocks),
            },
            "the relay's Shadowsocks service follows the IP version"
        );
        assert_eq!(
            Requirement::for_step(Step::Race, IpVersion::V6),
            Requirement::any(IpVersion::V6)
        );
    }

    /// A fake transport for `run_steps`: each step takes some (virtual)
    /// time and then succeeds or fails with a given code.
    struct FakeSteps {
        outcomes: Vec<(Step, Duration, Result<&'static str, &'static str>)>,
        tried: Vec<Step>,
    }

    fn fake_attempt<'a>(
        fake: &'a mut FakeSteps,
        step: Step,
        index: usize,
    ) -> StepFuture<'a, String> {
        Box::pin(async move {
            fake.tried.push(step);
            let (expected, delay, outcome) = fake.outcomes[index];
            assert_eq!(expected, step, "steps run in order");
            tokio::time::sleep(delay).await;
            match outcome {
                Ok(name) => Ok(name.to_string()),
                Err(code) => Err(HostError::new(code, format!("{} broke", step.label()))),
            }
        })
    }

    #[tokio::test(start_paused = true)]
    async fn auto_falls_back_to_the_race_only_after_a_tunnel_failure() {
        let steps = connection_steps(obfuscation::Setting::Auto);
        let started = tokio::time::Instant::now();

        // Plain WireGuard times out (12 s); the race wins after 8 s.
        let mut fake = FakeSteps {
            outcomes: vec![
                (
                    Step::Plain,
                    AUTO_PLAIN_HANDSHAKE_TIMEOUT,
                    Err("TUNNEL_FAILED"),
                ),
                (Step::Race, Duration::from_secs(8), Ok("race")),
            ],
            tried: vec![],
        };
        let (value, step) = run_steps(&mut fake, &steps, fake_attempt).await.unwrap();
        assert_eq!((value.as_str(), step), ("race", Step::Race));
        assert_eq!(fake.tried, [Step::Plain, Step::Race]);
        assert_eq!(started.elapsed(), Duration::from_secs(20));

        // Plain WireGuard works: the race never starts.
        let mut fake = FakeSteps {
            outcomes: vec![(Step::Plain, Duration::from_secs(1), Ok("plain"))],
            tried: vec![],
        };
        let (value, step) = run_steps(&mut fake, &steps, fake_attempt).await.unwrap();
        assert_eq!((value.as_str(), step), ("plain", Step::Plain));
        assert_eq!(fake.tried, [Step::Plain]);

        // A non-tunnel error (here: the location has no relays) is final.
        let mut fake = FakeSteps {
            outcomes: vec![(Step::Plain, Duration::ZERO, Err("NO_RELAYS"))],
            tried: vec![],
        };
        let error = run_steps(&mut fake, &steps, fake_attempt)
            .await
            .err()
            .unwrap();
        assert_eq!(error.code, "NO_RELAYS");
        assert_eq!(fake.tried, [Step::Plain]);

        // Both fail: the last code, with every step's reason.
        let mut fake = FakeSteps {
            outcomes: vec![
                (Step::Plain, Duration::from_secs(12), Err("TUNNEL_FAILED")),
                (Step::Race, Duration::from_secs(25), Err("TUNNEL_FAILED")),
            ],
            tried: vec![],
        };
        let error = run_steps(&mut fake, &steps, fake_attempt)
            .await
            .err()
            .unwrap();
        assert_eq!(error.code, "TUNNEL_FAILED");
        assert!(
            error.message.contains("Plain WireGuard broke"),
            "{}",
            error.message
        );
        assert!(
            error.message.contains("Automatic obfuscation broke"),
            "{}",
            error.message
        );

        // A single forced method never falls back.
        let mut fake = FakeSteps {
            outcomes: vec![(
                Step::Single(Method::Quic),
                Duration::ZERO,
                Err("TUNNEL_FAILED"),
            )],
            tried: vec![],
        };
        let steps = connection_steps(obfuscation::Setting::Quic);
        let error = run_steps(&mut fake, &steps, fake_attempt)
            .await
            .err()
            .unwrap();
        assert_eq!(error.message, "QUIC obfuscation broke");
        assert_eq!(fake.tried, [Step::Single(Method::Quic)]);
    }

    /// After the tunnel died on its own, `status` says "error" (which the
    /// extension already handles by reconnecting or keeping its kill switch
    /// closed), with a message and an additive code; a disconnect clears it.
    #[tokio::test]
    async fn status_reports_a_dead_tunnel_as_an_error() {
        let mut host = host().await;
        host.tunnel
            .fail_for_tests("the WireGuard receive loop stopped");
        let status = host.handle("status", &json!({})).await.unwrap();
        assert_eq!(status["status"], "error");
        assert_eq!(status["error_code"], "TUNNEL_FAILED");
        assert!(status["error"]
            .as_str()
            .unwrap()
            .contains("WireGuard receive loop stopped"));
        let diagnose = host.handle("diagnose", &json!({})).await.unwrap();
        assert_eq!(diagnose["status"]["status"], "error");
        assert!(diagnose["proxy_access"]["mode"].is_string());
        host.handle("disconnect", &json!({})).await.unwrap();
        let status = host.handle("status", &json!({})).await.unwrap();
        assert_eq!(status["status"], "disconnected");
    }

    #[tokio::test(start_paused = true)]
    async fn geolocation_is_asked_once_and_cached() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let cache = GeoCache::new();
        let calls = AtomicUsize::new(0);
        let fetch = |answer: Option<&'static str>| {
            let calls = &calls;
            move || async move {
                calls.fetch_add(1, Ordering::SeqCst);
                answer.map(ToString::to_string)
            }
        };
        // A failure is retried only after five minutes.
        assert_eq!(cache.get_or_fetch(fetch(None)).await, None);
        assert_eq!(cache.get_or_fetch(fetch(Some("Testland"))).await, None);
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        tokio::time::advance(Duration::from_secs(5 * 60)).await;
        assert_eq!(
            cache.get_or_fetch(fetch(Some("Testland"))).await.as_deref(),
            Some("Testland")
        );
        // Many selections (a multihop connect picks relays up to 18 times)
        // reuse the answer for an hour.
        for _ in 0..18 {
            cache.get_or_fetch(fetch(Some("Other"))).await;
        }
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        tokio::time::advance(Duration::from_secs(60 * 60)).await;
        cache.get_or_fetch(fetch(Some("Other"))).await;
        assert_eq!(calls.load(Ordering::SeqCst), 3);
    }

    #[test]
    fn relay_port_total_cannot_overflow() {
        // 70 000 full ranges would overflow a u32 total.
        let ranges: Vec<Value> = (0..70_000).map(|_| json!([1, 65535])).collect();
        let relays = json!({ "wireguard": { "port_ranges": ranges } });
        for _ in 0..20 {
            let port = relay_port(&relays);
            assert!(port >= 1);
        }
    }

    #[test]
    fn multihop_exit_port_is_mullvads_fixed_port() {
        assert_eq!(tunnel::MULTIHOP_EXIT_PORT, 51820);
    }

    #[tokio::test]
    async fn status_reports_no_obfuscation_while_disconnected() {
        let mut host = host().await;
        let diagnose = host.handle("diagnose", &json!({})).await.unwrap();
        assert_eq!(diagnose["obfuscation"], Value::Null);
        assert_eq!(
            diagnose["obfuscation_methods"],
            json!(["auto", "off", "shadowsocks", "udp2tcp", "quic", "lwo"])
        );
        let mut value = json!({});
        add_obfuscation_fields(
            &mut value,
            &OuterReport {
                method: Some(Method::Quic),
                family: IpFamily::V6,
                port: Some(443),
                setting: obfuscation::Setting::Auto,
                fallback: true,
            },
        );
        assert_eq!(
            value,
            json!({
                "obfuscation_setting": "auto",
                "obfuscation_port": 443,
                "obfuscation_fallback": true,
            })
        );
    }
}
