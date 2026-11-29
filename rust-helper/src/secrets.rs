//! Secret storage for the account number, access token and WireGuard keys.
//!
//! Secrets live in the operating system's credential store when one is
//! available: the macOS Keychain, the Windows Credential Manager or the
//! Linux Secret Service (GNOME Keyring, KWallet, KeePassXC, ...), each behind
//! [`SecretStore`]. Everything else stays in the per-profile `state.json`.
//!
//! All secrets of one browser profile are kept in a single store entry, a JSON
//! [`SecretBundle`]. One entry per profile means one Keychain access prompt per
//! profile when a new, differently signed helper build first reads it, instead
//! of one prompt per secret.
//!
//! # Consistency rules
//!
//! `state.json` records where the secrets are (`secrets_location`) and a
//! revision counter (`secrets_rev`); the bundle in the store carries the same
//! counter. Every change of the secrets increments it. The store is always
//! written (and read back) before `state.json` is rewritten without secrets,
//! so a crash at any point leaves at least one complete copy, and on the next
//! start the copy with the higher revision wins. A file without these fields
//! was written by an older helper and is always taken as the newest copy.
//!
//! # Fallback
//!
//! When the store is missing, locked, denied or does not answer within a
//! timeout, secrets are written inline into `state.json` (0600) exactly like
//! older helpers did, and the reason is reported through `diagnose`. Store
//! calls run on their own thread with a timeout, so a Keychain prompt that
//! nobody answers never blocks the native-messaging loop for long.

use crate::app_device;
use crate::state::{self, State};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::oneshot;

/// Store service name. The store account (user) is the profile id.
pub const SERVICE: &str = state::APP_NAME;

/// `secrets_location` value: the secrets are inline in `state.json`.
pub const LOCATION_FILE: &str = "file";
/// `secrets_location` value: the secrets are in the credential store.
pub const LOCATION_STORE: &str = "credential-store";

/// How long the helper waits for the store when it starts. Short, so the
/// browser's first request is answered even while a prompt is on screen.
pub const STARTUP_WAIT: Duration = Duration::from_secs(3);
/// How long a command that needs the secrets waits for the store. Stays well
/// below the extension's shortest timeout for such commands (20 s).
pub const COMMAND_WAIT: Duration = Duration::from_secs(12);
/// Timeout for a store write.
pub const WRITE_WAIT: Duration = Duration::from_secs(10);
/// After a failure, the store is not asked again for this long, so a denied
/// prompt does not reappear on every popup refresh.
const RETRY_AFTER: Duration = Duration::from_secs(30);
/// `retry_after_ms` while a store prompt is open: poll again soon.
const PENDING_RETRY_HINT: Duration = Duration::from_secs(2);
/// Smallest `retry_after_ms` hint, so a client never spins.
const MIN_RETRY_HINT: Duration = Duration::from_secs(1);

/// Why the credential store could not be used.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoreError(pub String);

impl std::fmt::Display for StoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// A platform credential store holding one text secret per `user` under the
/// app's service name. Calls may block (for example on a Keychain prompt);
/// [`Vault`] runs them on a separate thread.
pub trait SecretStore: Send + Sync {
    /// Short id reported by `diagnose`, for example `macos-keychain`.
    fn backend(&self) -> &'static str;
    /// Read an entry. A missing entry is `Ok(None)`.
    fn get(&self, user: &str) -> Result<Option<String>, StoreError>;
    /// Create or replace an entry.
    fn set(&self, user: &str, secret: &str) -> Result<(), StoreError>;
    /// Delete an entry. A missing entry is not an error.
    fn delete(&self, user: &str) -> Result<(), StoreError>;
    /// Delete every entry under the service. Returns how many were removed.
    fn delete_all(&self) -> Result<usize, StoreError>;
    /// Largest secret (UTF-8 bytes) the store accepts, if it has a limit.
    fn max_secret_len(&self) -> Option<usize> {
        None
    }
}

/// Everything secret about one profile, stored as one JSON entry.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretBundle {
    #[serde(default)]
    pub rev: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account_number: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access_token: Option<String>,
    /// Private key of the device in `state.json` (extension device, or the
    /// desktop-app device in app-device mode).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_private_key: Option<String>,
    /// Private key from `app-device.json` (copy of the desktop app's key).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_device_private_key: Option<String>,
    /// The device in `state.json` was imported from another computer (see
    /// `transfer.rs`). Kept with the key so that a profile recovered from
    /// the store after a damaged `state.json` still knows not to revoke it
    /// on logout. Older helpers ignore it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub device_imported: bool,
}

impl std::fmt::Debug for SecretBundle {
    // Hand-written: only whether each secret is present may reach a log.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        use state::redacted;
        f.debug_struct("SecretBundle")
            .field("rev", &self.rev)
            .field("account_number", &redacted(&self.account_number))
            .field("access_token", &redacted(&self.access_token))
            .field("device_private_key", &redacted(&self.device_private_key))
            .field(
                "app_device_private_key",
                &redacted(&self.app_device_private_key),
            )
            .field("device_imported", &self.device_imported)
            .finish()
    }
}

impl SecretBundle {
    /// Collect the secrets of `state` plus the app-device key.
    pub fn from_state(state: &State, app_device_key: Option<String>) -> Self {
        Self {
            rev: 0,
            account_number: state.account_number.clone(),
            access_token: state.access_token.clone(),
            device_private_key: state
                .device
                .as_ref()
                .map(|device| device.private_key.clone())
                .filter(|key| !key.is_empty()),
            app_device_private_key: app_device_key.filter(|key| !key.is_empty()),
            device_imported: state.device.as_ref().is_some_and(|device| device.imported),
        }
    }

    /// Remove all secrets from `state`.
    pub fn strip(state: &mut State) {
        state.account_number = None;
        state.access_token = None;
        if let Some(device) = state.device.as_mut() {
            device.private_key.clear();
        }
    }

    /// Put the secrets (except the app-device key) into `state`.
    pub fn apply_to(&self, state: &mut State) {
        state.account_number = self.account_number.clone();
        state.access_token = self.access_token.clone();
        if let Some(device) = state.device.as_mut() {
            device.private_key = self.device_private_key.clone().unwrap_or_default();
            if self.device_imported {
                device.imported = true;
                device.shared = true;
            }
        }
    }

    pub fn is_empty(&self) -> bool {
        self.account_number.is_none()
            && self.access_token.is_none()
            && self.device_private_key.is_none()
            && self.app_device_private_key.is_none()
    }

    /// Equal secrets, ignoring the revision.
    pub fn same_secrets(&self, other: &Self) -> bool {
        Self {
            rev: 0,
            ..self.clone()
        } == Self {
            rev: 0,
            ..other.clone()
        }
    }
}

/// Which copy of the secrets is authoritative after a restart.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    /// The secrets inline in `state.json` (possibly none).
    File,
    /// The bundle in the credential store.
    Store,
    /// `state.json` says the secrets are in the store, but the store has no
    /// entry (for example the user deleted it). Nothing can be recovered.
    Missing,
}

/// Decide between the copy in `state.json` and the one in the store.
pub fn choose_source(
    location: Option<&str>,
    file_rev: Option<u64>,
    store: Option<&SecretBundle>,
) -> Source {
    if location == Some(LOCATION_STORE) {
        return if store.is_some() {
            Source::Store
        } else {
            Source::Missing
        };
    }
    match (file_rev, store) {
        // Written by an older helper, or nothing in the store.
        (None, _) | (_, None) => Source::File,
        // A store copy newer than the file only exists if the helper stopped
        // between writing the store and rewriting the file.
        (Some(file_rev), Some(store)) if store.rev > file_rev => Source::Store,
        _ => Source::File,
    }
}

/// What the helper last confirmed is in the store.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Known {
    Unknown,
    Empty,
    Holds(SecretBundle),
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Health {
    Ok,
    /// A store call is still running (typically a prompt is on screen).
    Pending,
    Unavailable(String),
    Disabled(String),
}

enum Output {
    Read(Result<Option<String>, StoreError>),
    Write(Result<(), StoreError>),
}

/// Per-profile secret storage: the credential store with a `state.json`
/// fallback. See the module documentation for the rules.
pub struct Vault {
    dir: PathBuf,
    user: String,
    store: Option<Arc<dyn SecretStore>>,
    health: Health,
    pending: Option<oneshot::Receiver<Output>>,
    retry_at: Option<Instant>,
    known: Known,
    /// Highest secrets revision seen in the file or the store.
    rev: u64,
    /// `secrets_location` as last read from or written to `state.json`.
    location: Option<String>,
    /// The secrets `state.json` points to are in the store but not loaded.
    locked: bool,
    app_device_key: Option<String>,
    warning: Option<String>,
    /// Set when `state.json` existed but could not be used at startup:
    /// (reason, name of the copy set aside).
    damaged: Option<(String, Option<String>)>,
    startup_wait: Duration,
    command_wait: Duration,
    write_wait: Duration,
}

impl Vault {
    /// `store` is the platform store, or the reason none is used.
    pub fn new(dir: PathBuf, user: String, store: Result<Arc<dyn SecretStore>, String>) -> Self {
        let (store, health) = match store {
            Ok(store) => (Some(store), Health::Ok),
            Err(reason) => (None, Health::Disabled(reason)),
        };
        Self {
            dir,
            user,
            store,
            health,
            pending: None,
            retry_at: None,
            known: Known::Unknown,
            rev: 0,
            location: None,
            locked: false,
            app_device_key: None,
            warning: None,
            damaged: None,
            startup_wait: STARTUP_WAIT,
            command_wait: COMMAND_WAIT,
            write_wait: WRITE_WAIT,
        }
    }

    /// Use `wait` for every store timeout (tests).
    #[cfg(test)]
    pub fn with_waits(mut self, wait: Duration) -> Self {
        self.startup_wait = wait;
        self.command_wait = wait;
        self.write_wait = wait;
        self
    }

    #[cfg(test)]
    pub fn dir(&self) -> &std::path::Path {
        &self.dir
    }

    fn state_path(&self) -> PathBuf {
        self.dir.join("state.json")
    }

    fn app_device_path(&self) -> PathBuf {
        self.dir.join(state::APP_DEVICE_FILE)
    }

    /// True while `state.json` says the secrets are in the store but they
    /// could not be read yet (prompt pending, access denied, store locked).
    pub fn is_locked(&self) -> bool {
        self.locked
    }

    pub fn app_device_key(&self) -> Option<String> {
        self.app_device_key.clone()
    }

    pub fn set_app_device_key(&mut self, key: Option<String>) {
        self.app_device_key = key.filter(|key| !key.is_empty());
    }

    /// Load `state.json` with its secrets, migrating secrets found in the
    /// file (or in `app-device.json`) into the store.
    ///
    /// A `state.json` that exists but cannot be used is never treated as an
    /// empty state: it is set aside, the problem is reported through
    /// `status`/`diagnose`, and whatever the credential store holds is
    /// recovered. Nothing in the store is deleted or overwritten because of
    /// it (see [`Vault::recover`]).
    pub async fn load(&mut self) -> State {
        // Temporary files of an earlier process may hold secrets.
        state::cleanup_stale_temp_files(&self.dir);
        let mut state = match state::read_state_file(&self.state_path()) {
            state::StateFile::Missing => State::default(),
            state::StateFile::Loaded(state) => *state,
            state::StateFile::Damaged { reason, kept_as } => {
                return self.recover(reason, kept_as).await;
            }
        };
        let location = state.secrets_location.clone();
        let file_rev = state.secrets_rev;
        let file_bundle = SecretBundle::from_state(&state, None);
        SecretBundle::strip(&mut state);
        let app_file = app_device::file_private_key(&self.app_device_path());

        self.rev = file_rev.unwrap_or(0);
        self.location = location.clone();
        // Until the store answers, use what the file has.
        file_bundle.apply_to(&mut state);
        self.app_device_key = app_file.key.clone();
        self.locked = location.as_deref() == Some(LOCATION_STORE);

        if self.store.is_none() {
            return state;
        }
        let wait = self.startup_wait;
        match self.read_store(wait).await {
            Ok(stored) => self.reconcile(&mut state, stored, location, file_rev).await,
            Err(error) => self.mark_unavailable(error),
        }
        state
    }

    /// Start from a damaged `state.json`. The secrets it may have pointed to
    /// are recovered from the store; until the store has answered, the
    /// profile counts as locked, so no save touches the store. The
    /// non-secret details of the device (id, addresses) are refreshed from
    /// the account's device list by the host the next time it is fetched.
    async fn recover(&mut self, reason: String, kept_as: Option<String>) -> State {
        log::error!(
            "{reason}; it was kept as {}",
            kept_as.as_deref().unwrap_or("(could not be renamed)")
        );
        let message = format!(
            "The helper's settings file was damaged and has been reset{}. Saved credentials are recovered from the {} where possible; check your location and connection settings.",
            kept_as
                .as_deref()
                .map(|name| format!(" (the damaged copy was kept as {name})"))
                .unwrap_or_default(),
            backend_label(self.backend_id()),
        );
        self.damaged = Some((reason, kept_as));
        self.warning = Some(message);
        let mut state = State::default();
        let app_file = app_device::file_private_key(&self.app_device_path());
        self.app_device_key = app_file.key;
        // Unknown where the secrets were: treat them as locked in the store
        // until it answers. `save` then never writes or deletes the entry.
        self.location = Some(LOCATION_STORE.to_string());
        self.locked = self.store.is_some();
        if self.store.is_none() {
            return state;
        }
        let wait = self.startup_wait;
        match self.read_store(wait).await {
            Ok(stored) => self.adopt_recovered(&mut state, stored).await,
            Err(error) => self.mark_unavailable(error),
        }
        state
    }

    /// Take everything from the store after a damaged `state.json`: the
    /// bundle becomes the session's secrets exactly as stored (including an
    /// app-device key whose file may be gone), so the following save finds
    /// the store already up to date and leaves it alone.
    async fn adopt_recovered(&mut self, state: &mut State, stored: Option<SecretBundle>) {
        self.health = Health::Ok;
        self.locked = false;
        match stored {
            Some(bundle) => {
                self.rev = self.rev.max(bundle.rev);
                state.account_number = bundle.account_number.clone();
                state.access_token = bundle.access_token.clone();
                if let Some(key) = bundle.device_private_key.clone() {
                    state.device = Some(state::Device {
                        public_key: app_device::public_key_for(&key).ok(),
                        private_key: key,
                        imported: bundle.device_imported,
                        shared: bundle.device_imported,
                        ..state::Device::default()
                    });
                }
                if bundle.app_device_private_key.is_some() {
                    self.app_device_key = bundle.app_device_private_key.clone();
                }
                self.known = Known::Holds(bundle);
                self.location = Some(LOCATION_STORE.to_string());
            }
            None => {
                self.known = Known::Empty;
                self.location = None;
            }
        }
        self.save(state).await;
    }

    /// Merge what the store holds into `state` and bring both copies in line.
    /// `location` and `file_rev` describe the copy `state` holds now.
    async fn reconcile(
        &mut self,
        state: &mut State,
        stored: Option<SecretBundle>,
        location: Option<String>,
        file_rev: Option<u64>,
    ) {
        self.health = Health::Ok;
        self.known = match &stored {
            Some(bundle) => Known::Holds(bundle.clone()),
            None => Known::Empty,
        };
        match choose_source(location.as_deref(), file_rev, stored.as_ref()) {
            Source::File => {}
            Source::Store => stored.clone().unwrap_or_default().apply_to(state),
            Source::Missing => {
                SecretBundle::default().apply_to(state);
                self.warning = Some(format!(
                    "The saved credentials were not found in the {}. Log in again.",
                    backend_label(self.backend_id())
                ));
                log::warn!("credential store entry is missing; the profile is logged out");
            }
        }
        // The app-device key follows app-device.json: a key in the file is
        // the newest import; without the file there is no app device.
        if !self.app_device_path().exists() {
            self.app_device_key = None;
        } else if self.app_device_key.is_none() {
            self.app_device_key = stored
                .as_ref()
                .and_then(|bundle| bundle.app_device_private_key.clone());
        }
        if let Some(bundle) = &stored {
            self.rev = self.rev.max(bundle.rev);
        }
        self.locked = false;
        // Write the store and strip the files where needed. Cheap when
        // nothing changed: no store call is made.
        self.save(state).await;
    }

    /// Persist `state`: secrets to the store if possible, otherwise inline in
    /// `state.json`. Never loses a secret: the store is written and read back
    /// before the file copy is removed.
    pub async fn save(&mut self, state: &State) {
        let current = SecretBundle::from_state(state, self.app_device_key.clone());

        if self.locked && current.is_empty() {
            // The real secrets are in the store but not loaded: keep the
            // pointer to them and do not touch the store.
            let rev = self.rev;
            let location = self.location.clone();
            self.write_file(state, false, location, Some(rev));
            return;
        }

        let in_store = match &self.known {
            Known::Holds(bundle) => bundle.same_secrets(&current),
            Known::Empty => current.is_empty(),
            Known::Unknown => false,
        };
        if in_store {
            let location = (!current.is_empty()).then(|| LOCATION_STORE.to_string());
            let rev = self.rev;
            self.write_file(state, false, location, Some(rev));
            self.strip_app_device_file();
            return;
        }

        if self.store_usable() {
            let rev = self.rev + 1;
            let user = self.user.clone();
            let result = if current.is_empty() {
                self.run(self.write_wait, move |store| {
                    Output::Write(store.delete(&user))
                })
                .await
            } else {
                let bundle = SecretBundle {
                    rev,
                    ..current.clone()
                };
                let raw = serde_json::to_string(&bundle).unwrap_or_default();
                self.run(self.write_wait, move |store| {
                    Output::Write(
                        check_size(store, &raw).and_then(|()| write_verified(store, &user, &raw)),
                    )
                })
                .await
            };
            match result {
                Ok(Output::Write(Ok(()))) => {
                    self.rev = rev;
                    self.health = Health::Ok;
                    self.locked = false;
                    self.known = if current.is_empty() {
                        Known::Empty
                    } else {
                        Known::Holds(SecretBundle {
                            rev,
                            ..current.clone()
                        })
                    };
                    let location = (!current.is_empty()).then(|| LOCATION_STORE.to_string());
                    self.write_file(state, false, location, Some(rev));
                    self.strip_app_device_file();
                    return;
                }
                Ok(Output::Write(Err(error))) => self.mark_unavailable(error),
                Ok(Output::Read(_)) => {}
                Err(error) => self.mark_unavailable(error),
            }
        }

        // Fallback: keep the secrets in the 0600 files.
        self.rev += 1;
        let rev = self.rev;
        self.locked = false;
        self.write_file(state, true, Some(LOCATION_FILE.to_string()), Some(rev));
        if let Some(key) = self.app_device_key.clone() {
            if let Err(error) =
                app_device::set_file_private_key(&self.app_device_path(), Some(&key))
            {
                log::error!("could not keep the app-device key in its file: {error}");
            }
        }
    }

    /// Make the secrets available if they are still locked in the store.
    /// Waits at most the command timeout; a prompt that is still open keeps
    /// running in the background and is picked up by a later call.
    pub async fn unlock(&mut self, state: &mut State) -> Result<(), String> {
        self.poll(state).await;
        if !self.locked {
            return Ok(());
        }
        let wait = self.command_wait;
        if let Some(mut pending) = self.pending.take() {
            match tokio::time::timeout(wait, &mut pending).await {
                Err(_) => {
                    self.pending = Some(pending);
                    return Err(self.locked_message());
                }
                Ok(Ok(output)) => self.handle_late(state, output).await,
                Ok(Err(_)) => self.mark_unavailable(StoreError("the store call failed".into())),
            }
            if !self.locked {
                return Ok(());
            }
        }
        if !self.store_usable() {
            return Err(self.locked_message());
        }
        match self.read_store(wait).await {
            Ok(stored) => {
                self.apply_locked_read(state, stored).await;
                Ok(())
            }
            Err(error) => {
                self.mark_unavailable(error);
                Err(self.locked_message())
            }
        }
    }

    /// Apply a store read that unlocks the profile.
    async fn apply_locked_read(&mut self, state: &mut State, stored: Option<SecretBundle>) {
        if self.damaged.is_some() && state.account_number.is_none() && state.device.is_none() {
            // Still the empty state of a damaged file: recover from the store.
            self.adopt_recovered(state, stored).await;
        } else {
            let rev = Some(self.rev);
            self.reconcile(state, stored, Some(LOCATION_STORE.to_string()), rev)
                .await;
        }
    }

    /// Delete the stored secrets (logout). Returns a warning if the store
    /// entry could not be removed; the next start removes it then.
    pub async fn forget(&mut self) -> Option<String> {
        self.app_device_key = None;
        self.locked = false;
        self.warning = None;
        // Any later file write must win over whatever is left in the store.
        self.rev += 1;
        // Without a store there is nothing to delete.
        self.store.as_ref()?;
        let user = self.user.clone();
        let result = if self.pending.is_none() {
            self.run(self.write_wait, move |store| {
                Output::Write(store.delete(&user))
            })
            .await
        } else {
            Err(StoreError(
                "a previous credential store request is still waiting".into(),
            ))
        };
        match result {
            Ok(Output::Write(Ok(()))) => {
                self.known = Known::Empty;
                None
            }
            Ok(Output::Write(Err(error))) | Err(error) => {
                self.known = Known::Unknown;
                let message = format!(
                    "The credentials could not be removed from the {} yet ({error}). They will be removed the next time the helper can access it.",
                    backend_label(self.backend_id())
                );
                self.mark_unavailable(error);
                Some(message)
            }
            Ok(Output::Read(_)) => None,
        }
    }

    /// Status for `diagnose`/`status` (additive protocol field).
    pub fn status(&self) -> Value {
        let preferred = self.store.as_ref().map(|store| store.backend());
        let (state_name, detail) = match &self.health {
            Health::Ok => ("ok", None),
            Health::Pending => ("pending", Some(self.locked_message())),
            Health::Unavailable(reason) => ("unavailable", Some(reason.clone())),
            Health::Disabled(reason) => ("disabled", Some(reason.clone())),
        };
        let backend = match self.location.as_deref() {
            Some(LOCATION_STORE) => preferred.unwrap_or("file"),
            Some(LOCATION_FILE) => "file",
            _ if self.health == Health::Ok => preferred.unwrap_or("file"),
            _ => "file",
        };
        json!({
            "backend": backend,
            "preferred": preferred,
            "state": state_name,
            "locked": self.locked,
            "detail": detail,
            "warning": self.warning,
            // Additive: set when `state.json` was damaged at startup.
            "state_file": self.damaged.as_ref().map(|(reason, kept_as)| json!({
                "status": "damaged",
                "reason": reason,
                "kept_as": kept_as,
            })),
        })
    }

    /// When retrying a command that failed with `CREDENTIALS_LOCKED` makes
    /// sense: while a prompt is open, soon (the answer is picked up by the
    /// next command); after a failure, once the retry delay has passed.
    pub fn retry_after(&self) -> Duration {
        match &self.health {
            Health::Pending => PENDING_RETRY_HINT,
            _ => self
                .retry_at
                .map(|at| at.saturating_duration_since(Instant::now()))
                .unwrap_or_default()
                .max(MIN_RETRY_HINT),
        }
    }

    // ------------------------------------------------------------------

    fn backend_id(&self) -> &'static str {
        self.store
            .as_ref()
            .map(|store| store.backend())
            .unwrap_or("file")
    }

    fn locked_message(&self) -> String {
        let store = backend_label(self.backend_id());
        let answer = match self.backend_id() {
            "macos-keychain" => "Answer the system prompt (choose \"Always Allow\")",
            "linux-secret-service" => "Unlock the keyring in the system prompt",
            _ => "Answer the system prompt",
        };
        match &self.health {
            Health::Pending => format!(
                "The helper is waiting for access to the {store}. {answer}, then try again."
            ),
            Health::Unavailable(reason) => format!(
                "The saved credentials are in the {store}, which could not be accessed ({reason}). Try again and allow access, or log out to start over."
            ),
            _ => format!("The saved credentials in the {store} are not available."),
        }
    }

    fn store_usable(&self) -> bool {
        self.store.is_some()
            && self.pending.is_none()
            && match self.health {
                Health::Ok => true,
                Health::Unavailable(_) => self.retry_at.is_none_or(|at| Instant::now() >= at),
                Health::Pending | Health::Disabled(_) => false,
            }
    }

    fn mark_unavailable(&mut self, error: StoreError) {
        log::warn!("credential store unavailable: {error}");
        self.health = if self.pending.is_some() {
            Health::Pending
        } else {
            Health::Unavailable(error.0)
        };
        self.retry_at = Some(Instant::now() + RETRY_AFTER);
    }

    /// Run a blocking store call on its own thread and wait at most `wait`.
    /// A plain thread (not the tokio blocking pool) is used so a call stuck
    /// on a prompt never delays the process exit. On timeout the call keeps
    /// running and its result is collected later.
    async fn run<F>(&mut self, wait: Duration, call: F) -> Result<Output, StoreError>
    where
        F: FnOnce(&dyn SecretStore) -> Output + Send + 'static,
    {
        let Some(store) = self.store.clone() else {
            return Err(StoreError("no credential store".into()));
        };
        if self.pending.is_some() {
            return Err(StoreError(
                "a previous credential store request is still waiting".into(),
            ));
        }
        let (sender, mut receiver) = oneshot::channel();
        std::thread::Builder::new()
            .name("secret-store".into())
            .spawn(move || {
                let _ = sender.send(call(store.as_ref()));
            })
            .map_err(|error| StoreError(format!("could not start the store thread: {error}")))?;
        match tokio::time::timeout(wait, &mut receiver).await {
            Ok(Ok(output)) => Ok(output),
            Ok(Err(_)) => Err(StoreError("the credential store call failed".into())),
            Err(_) => {
                self.pending = Some(receiver);
                Err(StoreError(format!(
                    "no answer from the {} within {} s (a system prompt may be waiting)",
                    backend_label(self.backend_id()),
                    wait.as_secs()
                )))
            }
        }
    }

    async fn read_store(&mut self, wait: Duration) -> Result<Option<SecretBundle>, StoreError> {
        let user = self.user.clone();
        match self
            .run(wait, move |store| Output::Read(store.get(&user)))
            .await?
        {
            Output::Read(result) => result.and_then(|raw| parse_bundle(raw.as_deref())),
            Output::Write(_) => Err(StoreError("unexpected store answer".into())),
        }
    }

    /// Collect a store call that outlived its timeout, if it has finished.
    /// Call this before handling a command.
    pub async fn poll(&mut self, state: &mut State) {
        let Some(pending) = self.pending.as_mut() else {
            return;
        };
        match pending.try_recv() {
            Err(oneshot::error::TryRecvError::Empty) => {}
            Err(oneshot::error::TryRecvError::Closed) => {
                self.pending = None;
                self.mark_unavailable(StoreError("the store call failed".into()));
            }
            Ok(output) => {
                self.pending = None;
                self.handle_late(state, output).await;
            }
        }
    }

    /// Apply the result of a store call that finished after its timeout.
    async fn handle_late(&mut self, state: &mut State, output: Output) {
        match output {
            Output::Read(result) => match result.and_then(|raw| parse_bundle(raw.as_deref())) {
                Ok(stored) if self.locked => self.apply_locked_read(state, stored).await,
                Ok(stored) => {
                    // The session already has its own secrets, which are
                    // newer. Record what the store holds; the next save
                    // brings the store up to date.
                    self.health = Health::Ok;
                    self.known = match stored {
                        Some(bundle) => {
                            self.rev = self.rev.max(bundle.rev);
                            Known::Holds(bundle)
                        }
                        None => Known::Empty,
                    };
                    self.save(state).await;
                }
                Err(error) => self.mark_unavailable(error),
            },
            Output::Write(result) => {
                // The revision rule settles which copy is newer on the next
                // start; the next save rewrites the store.
                self.known = Known::Unknown;
                match result {
                    Ok(()) => self.health = Health::Ok,
                    Err(error) => self.mark_unavailable(error),
                }
            }
        }
    }

    fn write_file(
        &mut self,
        state: &State,
        with_secrets: bool,
        location: Option<String>,
        rev: Option<u64>,
    ) {
        let mut copy = state.clone();
        if !with_secrets {
            SecretBundle::strip(&mut copy);
        }
        copy.secrets_location = location.clone();
        copy.secrets_rev = rev;
        if let Err(error) = state::save_state_in(&self.dir, &copy) {
            log::error!("could not write the state file: {error}");
            return;
        }
        self.location = location;
    }

    fn strip_app_device_file(&self) {
        if let Err(error) = app_device::set_file_private_key(&self.app_device_path(), None) {
            log::error!("could not remove the key from the app-device file: {error}");
        }
    }
}

/// Write `raw` and read it back. The caller only removes the file copy of the
/// secrets after this succeeded.
fn write_verified(store: &dyn SecretStore, user: &str, raw: &str) -> Result<(), StoreError> {
    store.set(user, raw)?;
    match store.get(user)? {
        Some(read) if read == raw => Ok(()),
        _ => Err(StoreError(
            "the credential store did not return what was written".into(),
        )),
    }
}

/// Refuse a bundle the store cannot hold; the caller falls back to the file.
fn check_size(store: &dyn SecretStore, raw: &str) -> Result<(), StoreError> {
    match store.max_secret_len() {
        Some(limit) if raw.len() > limit => Err(StoreError(format!(
            "the credentials ({} bytes) are larger than the {} accepts ({limit} bytes)",
            raw.len(),
            backend_label(store.backend())
        ))),
        _ => Ok(()),
    }
}

fn parse_bundle(raw: Option<&str>) -> Result<Option<SecretBundle>, StoreError> {
    match raw {
        None => Ok(None),
        Some(raw) => serde_json::from_str(raw).map(Some).map_err(|_| {
            StoreError("the stored credentials are not in the expected format".into())
        }),
    }
}

fn backend_label(backend: &str) -> &'static str {
    match backend {
        "macos-keychain" => "macOS Keychain",
        "windows-credential-manager" => "Windows Credential Manager",
        "linux-secret-service" => "Secret Service keyring",
        _ => "credential store",
    }
}

/// Windows' `CRED_MAX_CREDENTIAL_BLOB_SIZE` (5 * 512 bytes): the largest
/// secret one Credential Manager entry holds. Defined for every platform so
/// the size test runs everywhere.
#[cfg(any(windows, test))]
pub const WINDOWS_MAX_BLOB: usize = 2560;

/// Backend id of this platform's credential store (as reported by
/// `diagnose`), or `None` where there is none.
pub const NATIVE_BACKEND: Option<&str> = if cfg!(target_os = "macos") {
    Some("macos-keychain")
} else if cfg!(windows) {
    Some("windows-credential-manager")
} else if cfg!(target_os = "linux") {
    Some("linux-secret-service")
} else {
    None
};

/// Every backend this build can use, preferred first (`ping`).
pub fn supported_backends() -> Vec<&'static str> {
    NATIVE_BACKEND.into_iter().chain(["file"]).collect()
}

/// Store account name for a profile. When the state directory is overridden
/// (development, tests), a hash of it is appended so such runs never touch
/// the entries of a real installation.
pub fn entry_name(profile: &str) -> String {
    match std::env::var_os("MULLVAD_BRIDGE_STATE_DIR") {
        None => profile.to_string(),
        Some(dir) => format!("{profile}@{:016x}", fnv1a(dir.as_encoded_bytes())),
    }
}

fn fnv1a(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0xcbf2_9ce4_8422_2325, |hash, byte| {
        (hash ^ u64::from(*byte)).wrapping_mul(0x0100_0000_01b3)
    })
}

fn service_name() -> String {
    std::env::var("MULLVAD_BRIDGE_SECRET_SERVICE")
        .ok()
        .filter(|name| !name.is_empty())
        .unwrap_or_else(|| SERVICE.to_string())
}

/// The credential store for this platform, or why none is used.
///
/// `MULLVAD_BRIDGE_SECRET_STORE=file` forces the file fallback.
/// `MULLVAD_BRIDGE_SECRET_SERVICE` overrides the service name.
pub fn platform_store() -> Result<Arc<dyn SecretStore>, String> {
    if std::env::var("MULLVAD_BRIDGE_SECRET_STORE").as_deref() == Ok("file") {
        return Err("disabled by MULLVAD_BRIDGE_SECRET_STORE=file".to_string());
    }
    if cfg!(test) {
        // Unit tests never touch the real credential store.
        return Err("disabled in unit tests".to_string());
    }
    native_store(&service_name())
}

#[cfg(target_os = "macos")]
fn native_store(service: &str) -> Result<Arc<dyn SecretStore>, String> {
    keychain::KeychainStore::new(service)
        .map(|store| Arc::new(store) as Arc<dyn SecretStore>)
        .map_err(|error| error.0)
}

#[cfg(windows)]
fn native_store(service: &str) -> Result<Arc<dyn SecretStore>, String> {
    credential_manager::CredentialManagerStore::new(service)
        .map(|store| Arc::new(store) as Arc<dyn SecretStore>)
        .map_err(|error| error.0)
}

#[cfg(target_os = "linux")]
fn native_store(service: &str) -> Result<Arc<dyn SecretStore>, String> {
    linux_secret_service::SecretServiceStore::new(service)
        .map(|store| Arc::new(store) as Arc<dyn SecretStore>)
        .map_err(|error| error.0)
}

#[cfg(not(any(target_os = "macos", windows, target_os = "linux")))]
fn native_store(_service: &str) -> Result<Arc<dyn SecretStore>, String> {
    Err("no credential store backend for this platform".to_string())
}

/// Turn a `keyring-core` error into a [`StoreError`] with the store's name.
#[cfg(any(target_os = "macos", windows, target_os = "linux"))]
fn map_keyring_error(store: &str, error: keyring_core::Error) -> StoreError {
    use keyring_core::Error;
    StoreError(match error {
        Error::NoStorageAccess(inner) => {
            format!("access denied or {store} locked: {inner}")
        }
        Error::PlatformFailure(inner) => format!("{store} error: {inner}"),
        other => other.to_string(),
    })
}

/// Delete every stored credential of this app (all profiles). Used by the
/// uninstaller through `--purge-credentials`.
pub fn purge_all() -> Result<usize, String> {
    match platform_store() {
        Ok(store) => store.delete_all().map_err(|error| error.0),
        Err(_) => Ok(0),
    }
}

#[cfg(target_os = "macos")]
pub mod keychain {
    //! macOS Keychain backend (`keyring-core` + `apple-native-keyring-store`,
    //! generic passwords in the login keychain).

    use super::{SecretStore, StoreError};
    use keyring_core::{CredentialStore, Error};
    use std::collections::HashMap;
    use std::sync::Arc;

    pub struct KeychainStore {
        store: Arc<CredentialStore>,
        service: String,
    }

    impl KeychainStore {
        pub fn new(service: &str) -> Result<Self, StoreError> {
            let store: Arc<CredentialStore> =
                apple_native_keyring_store::keychain::Store::new().map_err(map_error)?;
            Ok(Self {
                store,
                service: service.to_string(),
            })
        }

        fn entry(&self, user: &str) -> Result<keyring_core::Entry, StoreError> {
            self.store
                .build(&self.service, user, None)
                .map_err(map_error)
        }
    }

    fn map_error(error: Error) -> StoreError {
        match error {
            Error::PlatformFailure(inner) => StoreError(format!("Keychain error: {inner}")),
            other => super::map_keyring_error("keychain", other),
        }
    }

    impl SecretStore for KeychainStore {
        fn backend(&self) -> &'static str {
            "macos-keychain"
        }

        fn get(&self, user: &str) -> Result<Option<String>, StoreError> {
            match self.entry(user)?.get_password() {
                Ok(secret) => Ok(Some(secret)),
                Err(Error::NoEntry) => Ok(None),
                Err(error) => Err(map_error(error)),
            }
        }

        fn set(&self, user: &str, secret: &str) -> Result<(), StoreError> {
            self.entry(user)?.set_password(secret).map_err(map_error)
        }

        fn delete(&self, user: &str) -> Result<(), StoreError> {
            match self.entry(user)?.delete_credential() {
                Ok(()) | Err(Error::NoEntry) => Ok(()),
                Err(error) => Err(map_error(error)),
            }
        }

        fn delete_all(&self) -> Result<usize, StoreError> {
            let spec = HashMap::from([("service", self.service.as_str())]);
            let entries = self.store.search(&spec).map_err(map_error)?;
            let mut removed = 0;
            for entry in entries {
                match entry.delete_credential() {
                    Ok(()) => removed += 1,
                    Err(Error::NoEntry) => {}
                    Err(error) => return Err(map_error(error)),
                }
            }
            Ok(removed)
        }
    }
}

#[cfg(windows)]
pub mod credential_manager {
    //! Windows Credential Manager backend (`keyring-core` +
    //! `windows-native-keyring-store`): one generic credential per profile,
    //! target name `<service>/<profile>`.
    //!
    //! The secret is stored as raw UTF-8 bytes (not as a UTF-16 "password"),
    //! so the bundle may use the whole credential blob, which Windows limits
    //! to `CRED_MAX_CREDENTIAL_BLOB_SIZE` = 2560 bytes. A bundle is about
    //! 300 bytes; a larger one is refused by `check_size` and the secrets
    //! stay in the 0600-equivalent file fallback instead.
    //!
    //! Persistence is `Local` (this user on this computer), not the crate's
    //! default `Enterprise`, so the device keys never roam with a domain
    //! profile.

    use super::{map_keyring_error, SecretStore, StoreError};
    use keyring_core::{CredentialStore, Error};
    use std::collections::HashMap;
    use std::sync::Arc;

    use super::WINDOWS_MAX_BLOB as MAX_BLOB;

    pub struct CredentialManagerStore {
        store: Arc<CredentialStore>,
        service: String,
    }

    impl CredentialManagerStore {
        pub fn new(service: &str) -> Result<Self, StoreError> {
            let store: Arc<CredentialStore> =
                windows_native_keyring_store::Store::new().map_err(map_error)?;
            Ok(Self {
                store,
                service: service.to_string(),
            })
        }

        fn entry(&self, user: &str) -> Result<keyring_core::Entry, StoreError> {
            let target = target_name(&self.service, user);
            let modifiers = HashMap::from([("target", target.as_str()), ("persistence", "Local")]);
            self.store
                .build(&self.service, user, Some(&modifiers))
                .map_err(map_error)
        }
    }

    pub fn target_name(service: &str, user: &str) -> String {
        format!("{service}/{user}")
    }

    /// A regular expression matching the target names of `service`.
    pub fn target_pattern(service: &str) -> String {
        let mut pattern = String::from("^");
        for character in service.chars() {
            if !character.is_ascii_alphanumeric() && character != '_' {
                pattern.push('\\');
            }
            pattern.push(character);
        }
        pattern.push('/');
        pattern
    }

    fn map_error(error: Error) -> StoreError {
        map_keyring_error("Credential Manager", error)
    }

    impl SecretStore for CredentialManagerStore {
        fn backend(&self) -> &'static str {
            "windows-credential-manager"
        }

        fn get(&self, user: &str) -> Result<Option<String>, StoreError> {
            match self.entry(user)?.get_secret() {
                Ok(bytes) => String::from_utf8(bytes).map(Some).map_err(|_| {
                    StoreError("the stored credentials are not valid UTF-8".to_string())
                }),
                Err(Error::NoEntry) => Ok(None),
                Err(error) => Err(map_error(error)),
            }
        }

        fn set(&self, user: &str, secret: &str) -> Result<(), StoreError> {
            self.entry(user)?
                .set_secret(secret.as_bytes())
                .map_err(map_error)
        }

        fn delete(&self, user: &str) -> Result<(), StoreError> {
            match self.entry(user)?.delete_credential() {
                Ok(()) | Err(Error::NoEntry) => Ok(()),
                Err(error) => Err(map_error(error)),
            }
        }

        fn delete_all(&self) -> Result<usize, StoreError> {
            let pattern = target_pattern(&self.service);
            let spec = HashMap::from([("pattern", pattern.as_str())]);
            let entries = self.store.search(&spec).map_err(map_error)?;
            let mut removed = 0;
            for entry in entries {
                match entry.delete_credential() {
                    Ok(()) => removed += 1,
                    Err(Error::NoEntry) => {}
                    Err(error) => return Err(map_error(error)),
                }
            }
            Ok(removed)
        }

        fn max_secret_len(&self) -> Option<usize> {
            Some(MAX_BLOB)
        }
    }
}

#[cfg(target_os = "linux")]
pub mod linux_secret_service {
    //! Linux Secret Service backend (`keyring-core` +
    //! `zbus-secret-service-keyring-store`, a pure-Rust D-Bus client, so the
    //! helper does not need libdbus or OpenSSL at run time). One item per
    //! profile in the default collection, attributes `service` and
    //! `username` (= profile).
    //!
    //! Many Linux sessions have no Secret Service (headless machines,
    //! minimal window managers, some containers) or keep it locked. The
    //! D-Bus connection is therefore made lazily, on the store thread, so a
    //! missing or slow service never delays the helper's start; every
    //! failure falls back to the file, and `diagnose` reports why.

    use super::{map_keyring_error, SecretStore, StoreError};
    use keyring_core::{CredentialStore, Error};
    use parking_lot::Mutex;
    use std::collections::HashMap;
    use std::path::PathBuf;
    use std::sync::Arc;

    pub struct SecretServiceStore {
        store: Mutex<Option<Arc<CredentialStore>>>,
        service: String,
    }

    /// Whether this session has a D-Bus session bus at all. Without one
    /// there can be no Secret Service, and connecting would only fail.
    pub fn session_bus_present() -> bool {
        if std::env::var_os("DBUS_SESSION_BUS_ADDRESS").is_some_and(|value| !value.is_empty()) {
            return true;
        }
        std::env::var_os("XDG_RUNTIME_DIR")
            .map(|dir| PathBuf::from(dir).join("bus").exists())
            .unwrap_or(false)
    }

    impl SecretServiceStore {
        pub fn new(service: &str) -> Result<Self, StoreError> {
            if !session_bus_present() {
                return Err(StoreError(
                    "no D-Bus session bus in this session, so no Secret Service is available"
                        .to_string(),
                ));
            }
            Ok(Self {
                store: Mutex::new(None),
                service: service.to_string(),
            })
        }

        /// Connect on first use (and again after a failed attempt).
        fn store(&self) -> Result<Arc<CredentialStore>, StoreError> {
            let mut slot = self.store.lock();
            if let Some(store) = slot.as_ref() {
                return Ok(store.clone());
            }
            let store: Arc<CredentialStore> = zbus_secret_service_keyring_store::Store::new()
                .map_err(|error| {
                    StoreError(format!("could not reach the Secret Service: {error}"))
                })?;
            *slot = Some(store.clone());
            Ok(store)
        }

        fn entry(&self, user: &str) -> Result<keyring_core::Entry, StoreError> {
            let label = format!("{} ({user})", self.service);
            let modifiers = HashMap::from([("label", label.as_str())]);
            self.store()?
                .build(&self.service, user, Some(&modifiers))
                .map_err(map_error)
        }
    }

    fn map_error(error: Error) -> StoreError {
        map_keyring_error("Secret Service keyring", error)
    }

    impl SecretStore for SecretServiceStore {
        fn backend(&self) -> &'static str {
            "linux-secret-service"
        }

        fn get(&self, user: &str) -> Result<Option<String>, StoreError> {
            match self.entry(user)?.get_password() {
                Ok(secret) => Ok(Some(secret)),
                Err(Error::NoEntry) => Ok(None),
                Err(error) => Err(map_error(error)),
            }
        }

        fn set(&self, user: &str, secret: &str) -> Result<(), StoreError> {
            self.entry(user)?.set_password(secret).map_err(map_error)
        }

        fn delete(&self, user: &str) -> Result<(), StoreError> {
            match self.entry(user)?.delete_credential() {
                Ok(()) | Err(Error::NoEntry) => Ok(()),
                Err(error) => Err(map_error(error)),
            }
        }

        fn delete_all(&self) -> Result<usize, StoreError> {
            let spec = HashMap::from([("service", self.service.as_str())]);
            let entries = self.store()?.search(&spec).map_err(map_error)?;
            let mut removed = 0;
            for entry in entries {
                match entry.delete_credential() {
                    Ok(()) => removed += 1,
                    Err(Error::NoEntry) => {}
                    Err(error) => return Err(map_error(error)),
                }
            }
            Ok(removed)
        }
    }
}

#[cfg(test)]
pub mod mock {
    //! In-memory stores for tests.

    use super::{SecretStore, StoreError};
    use parking_lot::{Condvar, Mutex};
    use std::collections::HashMap;

    /// A gate store calls wait at while it is held.
    #[derive(Default)]
    pub struct Gate {
        held: Mutex<bool>,
        opened: Condvar,
    }

    impl Gate {
        pub fn hold(&self) {
            *self.held.lock() = true;
        }

        pub fn release(&self) {
            *self.held.lock() = false;
            self.opened.notify_all();
        }

        fn pass(&self) {
            let mut held = self.held.lock();
            while *held {
                self.opened.wait(&mut held);
            }
        }
    }

    #[derive(Default)]
    pub struct MemoryStore {
        pub entries: Mutex<HashMap<String, String>>,
        /// Fail every call with this message.
        pub fail: Mutex<Option<String>>,
        /// While held, every call blocks until it is released (simulates a
        /// prompt nobody has answered yet). A gate rather than a sleep, so
        /// the tests do not depend on how fast this machine is.
        pub gate: Gate,
        /// Accept writes but return something else on read-back.
        pub corrupt_reads: Mutex<bool>,
        /// Report this as the store's size limit.
        pub limit: Mutex<Option<usize>>,
        pub calls: Mutex<usize>,
    }

    impl MemoryStore {
        fn enter(&self) -> Result<(), StoreError> {
            *self.calls.lock() += 1;
            self.gate.pass();
            match self.fail.lock().clone() {
                Some(message) => Err(StoreError(message)),
                None => Ok(()),
            }
        }

        pub fn raw(&self, user: &str) -> Option<String> {
            self.entries.lock().get(user).cloned()
        }
    }

    impl SecretStore for MemoryStore {
        fn backend(&self) -> &'static str {
            "memory"
        }

        fn get(&self, user: &str) -> Result<Option<String>, StoreError> {
            self.enter()?;
            if *self.corrupt_reads.lock() {
                return Ok(Some("{}".to_string()));
            }
            Ok(self.entries.lock().get(user).cloned())
        }

        fn set(&self, user: &str, secret: &str) -> Result<(), StoreError> {
            self.enter()?;
            self.entries
                .lock()
                .insert(user.to_string(), secret.to_string());
            Ok(())
        }

        fn delete(&self, user: &str) -> Result<(), StoreError> {
            self.enter()?;
            self.entries.lock().remove(user);
            Ok(())
        }

        fn delete_all(&self) -> Result<usize, StoreError> {
            self.enter()?;
            let mut entries = self.entries.lock();
            let count = entries.len();
            entries.clear();
            Ok(count)
        }

        fn max_secret_len(&self) -> Option<usize> {
            *self.limit.lock()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::mock::MemoryStore;
    use super::*;
    use crate::state::{Device, State};
    use std::path::Path;

    const ACCOUNT: &str = "1234567890123456";
    const OTHER_ACCOUNT: &str = "9999888877776666";
    const TOKEN: &str = "test-access-token";
    const DEVICE_KEY: &str = "ZGV2aWNlLWtleS1kZXZpY2Uta2V5LWRldmljZS1rZXk=";
    const APP_KEY: &str = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=";

    fn legacy_state() -> State {
        State {
            account_number: Some(ACCOUNT.to_string()),
            access_token: Some(TOKEN.to_string()),
            device: Some(Device {
                id: Some("device-id".to_string()),
                name: Some("Test Device".to_string()),
                private_key: DEVICE_KEY.to_string(),
                ipv4_address: Some("10.0.0.2/32".to_string()),
                ..Device::default()
            }),
            ..State::default()
        }
    }

    fn vault(dir: &Path, store: &Arc<MemoryStore>) -> Vault {
        Vault::new(
            dir.to_path_buf(),
            "profile-a".to_string(),
            Ok(store.clone() as Arc<dyn SecretStore>),
        )
        // Generous: only reached when this machine is very slow. The
        // tests that need a store call to time out hold the store's gate.
        .with_waits(Duration::from_secs(10))
    }

    fn file_vault(dir: &Path) -> Vault {
        Vault::new(
            dir.to_path_buf(),
            "profile-a".to_string(),
            Err("off".into()),
        )
    }

    fn raw_file(dir: &Path) -> String {
        std::fs::read_to_string(dir.join("state.json")).unwrap()
    }

    fn file_value(dir: &Path) -> Value {
        serde_json::from_str(&raw_file(dir)).unwrap()
    }

    fn stored(store: &MemoryStore) -> Option<SecretBundle> {
        store
            .raw("profile-a")
            .map(|raw| serde_json::from_str(&raw).unwrap())
    }

    fn assert_no_secrets_in_files(dir: &Path) {
        let raw = raw_file(dir);
        for secret in [ACCOUNT, TOKEN, DEVICE_KEY, APP_KEY] {
            assert!(!raw.contains(secret), "state.json still holds a secret");
        }
        if let Ok(raw) = std::fs::read_to_string(dir.join(state::APP_DEVICE_FILE)) {
            assert!(
                !raw.contains(APP_KEY),
                "app-device.json still holds the key"
            );
        }
    }

    fn write_app_device(dir: &Path, with_key: bool) {
        let mut value = json!({ "ipv4_address": "10.0.0.3/32", "name": "App Device" });
        if with_key {
            value["private_key"] = json!(APP_KEY);
        }
        std::fs::write(dir.join(state::APP_DEVICE_FILE), value.to_string()).unwrap();
    }

    #[test]
    fn source_selection_rules() {
        let store = |rev| SecretBundle {
            rev,
            account_number: Some(ACCOUNT.into()),
            ..SecretBundle::default()
        };
        // Files of older helpers always win.
        assert_eq!(choose_source(None, None, Some(&store(9))), Source::File);
        // Nothing in the store.
        assert_eq!(
            choose_source(Some(LOCATION_FILE), Some(1), None),
            Source::File
        );
        // Inline copy at least as new as the store copy wins.
        assert_eq!(
            choose_source(Some(LOCATION_FILE), Some(3), Some(&store(3))),
            Source::File
        );
        assert_eq!(choose_source(None, Some(4), Some(&store(3))), Source::File);
        // Store written, file not rewritten yet (crash window).
        assert_eq!(
            choose_source(Some(LOCATION_FILE), Some(3), Some(&store(4))),
            Source::Store
        );
        // File points to the store.
        assert_eq!(
            choose_source(Some(LOCATION_STORE), Some(3), Some(&store(3))),
            Source::Store
        );
        assert_eq!(
            choose_source(Some(LOCATION_STORE), Some(3), None),
            Source::Missing
        );
    }

    #[tokio::test]
    async fn migrates_legacy_files_into_the_store() {
        let dir = state::unique_test_dir("secrets-migrate");
        state::save_state_in(&dir, &legacy_state()).unwrap();
        write_app_device(&dir, true);
        let store = Arc::new(MemoryStore::default());

        let mut vault = vault(&dir, &store);
        let state = vault.load().await;
        assert_eq!(state.account_number.as_deref(), Some(ACCOUNT));
        assert_eq!(state.access_token.as_deref(), Some(TOKEN));
        assert_eq!(state.device.as_ref().unwrap().private_key, DEVICE_KEY);
        assert_eq!(vault.app_device_key().as_deref(), Some(APP_KEY));

        let bundle = stored(&store).expect("bundle in the store");
        assert_eq!(bundle.rev, 1);
        assert_eq!(bundle.account_number.as_deref(), Some(ACCOUNT));
        assert_eq!(bundle.access_token.as_deref(), Some(TOKEN));
        assert_eq!(bundle.device_private_key.as_deref(), Some(DEVICE_KEY));
        assert_eq!(bundle.app_device_private_key.as_deref(), Some(APP_KEY));

        assert_no_secrets_in_files(&dir);
        let value = file_value(&dir);
        assert_eq!(value["secrets_location"], LOCATION_STORE);
        assert_eq!(value["secrets_rev"], 1);
        assert_eq!(value["device"]["id"], "device-id", "non-secret data stays");
        assert_eq!(vault.status()["backend"], "memory");
        assert_eq!(vault.status()["state"], "ok");

        // A second start reads the store and writes nothing to it.
        let calls = *store.calls.lock();
        let mut again = self::vault(&dir, &store);
        let state = again.load().await;
        assert_eq!(state.account_number.as_deref(), Some(ACCOUNT));
        assert_eq!(state.device.as_ref().unwrap().private_key, DEVICE_KEY);
        assert_eq!(again.app_device_key().as_deref(), Some(APP_KEY));
        assert_eq!(*store.calls.lock(), calls + 1, "one read, no write");
        assert_eq!(stored(&store).unwrap().rev, 1);
    }

    #[tokio::test]
    async fn interrupted_migration_is_completed_without_loss() {
        // The helper stopped after writing the store but before stripping
        // the file: both hold the same secrets at the same revision.
        let dir = state::unique_test_dir("secrets-crash");
        let mut state = legacy_state();
        state.secrets_location = Some(LOCATION_FILE.into());
        state.secrets_rev = Some(1);
        state::save_state_in(&dir, &state).unwrap();
        let store = Arc::new(MemoryStore::default());
        let bundle = SecretBundle {
            rev: 1,
            ..SecretBundle::from_state(&legacy_state(), None)
        };
        store
            .set("profile-a", &serde_json::to_string(&bundle).unwrap())
            .unwrap();

        let mut vault = vault(&dir, &store);
        let loaded = vault.load().await;
        assert_eq!(loaded.account_number.as_deref(), Some(ACCOUNT));
        assert_eq!(loaded.device.as_ref().unwrap().private_key, DEVICE_KEY);
        assert_no_secrets_in_files(&dir);
        assert_eq!(file_value(&dir)["secrets_location"], LOCATION_STORE);
        assert_eq!(
            stored(&store).unwrap().account_number.as_deref(),
            Some(ACCOUNT)
        );
    }

    #[tokio::test]
    async fn store_newer_than_file_wins() {
        // Store rewritten (rev 2) but the helper stopped before rewriting the
        // file, which still has rev 1 inline.
        let dir = state::unique_test_dir("secrets-store-newer");
        let mut state = legacy_state();
        state.secrets_location = Some(LOCATION_FILE.into());
        state.secrets_rev = Some(1);
        state::save_state_in(&dir, &state).unwrap();
        let store = Arc::new(MemoryStore::default());
        let newer = SecretBundle {
            rev: 2,
            account_number: Some(OTHER_ACCOUNT.into()),
            device_private_key: Some(DEVICE_KEY.into()),
            ..SecretBundle::default()
        };
        store
            .set("profile-a", &serde_json::to_string(&newer).unwrap())
            .unwrap();

        let loaded = vault(&dir, &store).load().await;
        assert_eq!(loaded.account_number.as_deref(), Some(OTHER_ACCOUNT));
        assert_eq!(loaded.access_token, None);
        assert_no_secrets_in_files(&dir);
    }

    #[tokio::test]
    async fn newer_fallback_file_replaces_stale_store_entry() {
        // A session without store access logged in to another account and
        // wrote it inline (rev 2); the store still has rev 1.
        let dir = state::unique_test_dir("secrets-file-newer");
        let mut state = legacy_state();
        state.account_number = Some(OTHER_ACCOUNT.into());
        state.secrets_location = Some(LOCATION_FILE.into());
        state.secrets_rev = Some(2);
        state::save_state_in(&dir, &state).unwrap();
        let store = Arc::new(MemoryStore::default());
        let stale = SecretBundle {
            rev: 1,
            account_number: Some(ACCOUNT.into()),
            ..SecretBundle::default()
        };
        store
            .set("profile-a", &serde_json::to_string(&stale).unwrap())
            .unwrap();

        let loaded = vault(&dir, &store).load().await;
        assert_eq!(loaded.account_number.as_deref(), Some(OTHER_ACCOUNT));
        let bundle = stored(&store).unwrap();
        assert_eq!(bundle.account_number.as_deref(), Some(OTHER_ACCOUNT));
        assert_eq!(bundle.rev, 3);
        assert_eq!(file_value(&dir)["secrets_rev"], 3);
        assert!(!raw_file(&dir).contains(OTHER_ACCOUNT));
    }

    #[tokio::test]
    async fn unavailable_store_falls_back_to_the_file() {
        let dir = state::unique_test_dir("secrets-fallback");
        state::save_state_in(&dir, &legacy_state()).unwrap();
        write_app_device(&dir, true);
        let store = Arc::new(MemoryStore::default());
        *store.fail.lock() = Some("access denied".into());

        let mut vault = vault(&dir, &store);
        let mut state = vault.load().await;
        assert_eq!(state.account_number.as_deref(), Some(ACCOUNT));
        assert!(!vault.is_locked());
        let status = vault.status();
        assert_eq!(status["backend"], "file");
        assert_eq!(status["preferred"], "memory");
        assert_eq!(status["state"], "unavailable");
        assert!(status["detail"].as_str().unwrap().contains("access denied"));

        // Saving keeps every secret in the 0600 files.
        state.access_token = Some("new-token".into());
        vault.save(&state).await;
        let value = file_value(&dir);
        assert_eq!(value["account_number"], ACCOUNT);
        assert_eq!(value["access_token"], "new-token");
        assert_eq!(value["device"]["private_key"], DEVICE_KEY);
        assert_eq!(value["secrets_location"], LOCATION_FILE);
        assert!(std::fs::read_to_string(dir.join(state::APP_DEVICE_FILE))
            .unwrap()
            .contains(APP_KEY));
        assert!(store.raw("profile-a").is_none());

        // Once the store works again, the next start migrates.
        *store.fail.lock() = None;
        let loaded = self::vault(&dir, &store).load().await;
        assert_eq!(loaded.access_token.as_deref(), Some("new-token"));
        assert_no_secrets_in_files(&dir);
        assert!(!raw_file(&dir).contains("new-token"));
        assert_eq!(
            stored(&store).unwrap().access_token.as_deref(),
            Some("new-token")
        );
    }

    #[tokio::test]
    async fn failed_read_back_keeps_secrets_in_the_file() {
        let dir = state::unique_test_dir("secrets-verify");
        state::save_state_in(&dir, &legacy_state()).unwrap();
        let store = Arc::new(MemoryStore::default());
        *store.corrupt_reads.lock() = true;

        let mut vault = vault(&dir, &store);
        let state = vault.load().await;
        // The bogus read at startup parses as an empty bundle; the write's
        // read-back then does not match, so nothing is stripped.
        assert_eq!(state.account_number.as_deref(), Some(ACCOUNT));
        let value = file_value(&dir);
        assert_eq!(value["account_number"], ACCOUNT);
        assert_eq!(value["device"]["private_key"], DEVICE_KEY);
        assert_eq!(value["secrets_location"], LOCATION_FILE);
        assert_eq!(vault.status()["state"], "unavailable");
    }

    #[tokio::test]
    async fn locked_store_keeps_its_pointer_and_unlocks_later() {
        let dir = state::unique_test_dir("secrets-locked");
        state::save_state_in(&dir, &legacy_state()).unwrap();
        let store = Arc::new(MemoryStore::default());
        vault(&dir, &store).load().await; // migrate
        assert!(stored(&store).is_some());

        *store.fail.lock() = Some("keychain locked".into());
        let mut vault = vault(&dir, &store);
        let mut state = vault.load().await;
        assert!(vault.is_locked());
        assert_eq!(state.account_number, None);
        assert_eq!(state.device.as_ref().unwrap().private_key, "");
        assert_eq!(vault.status()["locked"], true);

        // Saving non-secret changes neither empties the store nor loses the
        // pointer to it.
        state.last_error = Some("x".into());
        vault.save(&state).await;
        assert_eq!(file_value(&dir)["secrets_location"], LOCATION_STORE);
        assert_eq!(file_value(&dir)["secrets_rev"], 1);
        assert!(stored(&store).is_some());

        // Still failing: unlock reports it (the retry delay applies).
        let error = vault.unlock(&mut state).await.unwrap_err();
        assert!(error.contains("keychain locked"), "{error}");

        // Access granted: unlock loads the secrets.
        *store.fail.lock() = None;
        vault.retry_at = None;
        vault.unlock(&mut state).await.expect("unlock");
        assert!(!vault.is_locked());
        assert_eq!(state.account_number.as_deref(), Some(ACCOUNT));
        assert_eq!(state.device.as_ref().unwrap().private_key, DEVICE_KEY);
        assert_eq!(state.last_error.as_deref(), Some("x"));
        assert_no_secrets_in_files(&dir);
    }

    /// Wait (generously) until `vault.poll` has picked up a late answer.
    async fn poll_until_unlocked(vault: &mut Vault, state: &mut State) {
        for _ in 0..1000 {
            vault.poll(state).await;
            if !vault.is_locked() && vault.pending.is_none() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("the store answer was never picked up");
    }

    #[tokio::test]
    async fn unanswered_prompt_does_not_block_and_is_picked_up_later() {
        let dir = state::unique_test_dir("secrets-timeout");
        state::save_state_in(&dir, &legacy_state()).unwrap();
        let store = Arc::new(MemoryStore::default());
        vault(&dir, &store).load().await; // migrate

        // The prompt stays unanswered until the gate is released, however
        // long the test takes: the waits below can only time out.
        store.gate.hold();
        let mut vault = vault(&dir, &store).with_waits(Duration::from_millis(50));
        let mut state = vault.load().await;
        assert!(vault.is_locked(), "load returned without the store");
        assert_eq!(vault.status()["state"], "pending");

        let error = vault.unlock(&mut state).await.unwrap_err();
        assert!(error.contains("waiting"), "{error}");
        assert!(vault.is_locked());

        // The prompt is answered; a later command picks the result up.
        store.gate.release();
        poll_until_unlocked(&mut vault, &mut state).await;
        assert_eq!(state.account_number.as_deref(), Some(ACCOUNT));
        assert_eq!(vault.status()["state"], "ok");
    }

    #[tokio::test]
    async fn write_timeout_falls_back_to_the_file() {
        let dir = state::unique_test_dir("secrets-write-timeout");
        let store = Arc::new(MemoryStore::default());
        let mut vault = vault(&dir, &store).with_waits(Duration::from_millis(50));
        let mut state = vault.load().await;
        assert_eq!(vault.status()["state"], "ok");

        store.gate.hold();
        state.account_number = Some(ACCOUNT.into());
        vault.save(&state).await;
        let value = file_value(&dir);
        assert_eq!(value["account_number"], ACCOUNT, "never dropped");
        assert_eq!(value["secrets_location"], LOCATION_FILE);
        assert_eq!(vault.status()["state"], "pending");
        store.gate.release();
    }

    #[tokio::test]
    async fn forget_deletes_the_entry_and_a_stale_entry_never_returns() {
        let dir = state::unique_test_dir("secrets-forget");
        state::save_state_in(&dir, &legacy_state()).unwrap();
        let store = Arc::new(MemoryStore::default());
        let mut vault = vault(&dir, &store);
        vault.load().await;
        assert!(stored(&store).is_some());

        assert_eq!(vault.forget().await, None);
        vault.save(&State::default()).await;
        assert!(stored(&store).is_none());
        assert!(file_value(&dir).get("secrets_location").is_none());

        // Again, but the store cannot delete: the warning is reported and
        // the stale entry is removed on the next start instead of coming
        // back.
        state::save_state_in(&dir, &legacy_state()).unwrap();
        let mut vault = self::vault(&dir, &store);
        vault.load().await;
        *store.fail.lock() = Some("access denied".into());
        let warning = vault.forget().await.expect("warning");
        assert!(warning.contains("access denied"), "{warning}");
        vault.save(&State::default()).await;
        assert!(stored(&store).is_some(), "entry is still there");

        *store.fail.lock() = None;
        let state = self::vault(&dir, &store).load().await;
        assert_eq!(state.account_number, None);
        assert!(stored(&store).is_none(), "stale entry removed");
    }

    #[tokio::test]
    async fn missing_store_entry_is_reported() {
        let dir = state::unique_test_dir("secrets-missing");
        state::save_state_in(&dir, &legacy_state()).unwrap();
        let store = Arc::new(MemoryStore::default());
        vault(&dir, &store).load().await;
        store.entries.lock().clear(); // removed outside the helper

        let mut vault = vault(&dir, &store);
        let state = vault.load().await;
        assert_eq!(state.account_number, None);
        assert!(!vault.is_locked());
        assert!(vault.status()["warning"]
            .as_str()
            .unwrap()
            .contains("not found"));
    }

    #[tokio::test]
    async fn profiles_use_separate_entries() {
        let store = Arc::new(MemoryStore::default());
        let dir_a = state::unique_test_dir("secrets-profile-a");
        let dir_b = state::unique_test_dir("secrets-profile-b");
        let mut a = Vault::new(
            dir_a.clone(),
            "a".into(),
            Ok(store.clone() as Arc<dyn SecretStore>),
        );
        let mut b = Vault::new(
            dir_b.clone(),
            "b".into(),
            Ok(store.clone() as Arc<dyn SecretStore>),
        );
        let mut state_a = a.load().await;
        let mut state_b = b.load().await;
        state_a.account_number = Some(ACCOUNT.into());
        state_b.account_number = Some(OTHER_ACCOUNT.into());
        a.save(&state_a).await;
        b.save(&state_b).await;
        assert!(store.raw("a").unwrap().contains(ACCOUNT));
        assert!(store.raw("b").unwrap().contains(OTHER_ACCOUNT));

        a.forget().await;
        assert!(store.raw("a").is_none());
        assert!(store.raw("b").is_some(), "other profile untouched");

        state::test_base_dir();
        assert_ne!(entry_name("a"), entry_name("b"));
        assert!(
            entry_name("a").starts_with("a@"),
            "test runs never use real entry names"
        );
    }

    #[tokio::test]
    async fn no_store_keeps_the_previous_file_behaviour() {
        let dir = state::unique_test_dir("secrets-none");
        state::save_state_in(&dir, &legacy_state()).unwrap();
        let mut vault = file_vault(&dir);
        let state = vault.load().await;
        vault.save(&state).await;
        let value = file_value(&dir);
        assert_eq!(value["account_number"], ACCOUNT);
        assert_eq!(value["device"]["private_key"], DEVICE_KEY);
        let status = vault.status();
        assert_eq!(status["backend"], "file");
        assert_eq!(status["preferred"], Value::Null);
        assert_eq!(status["state"], "disabled");
    }

    #[test]
    fn largest_realistic_bundle_fits_a_windows_credential() {
        // Longest values the helper can store: a 20-digit account number
        // (the most `normalize_account` accepts), an access token far
        // longer than Mullvad's, two base64 WireGuard keys and the largest
        // revision. The whole bundle must still fit one Credential Manager
        // blob with room to spare.
        let bundle = SecretBundle {
            rev: u64::MAX,
            account_number: Some("9".repeat(20)),
            access_token: Some("t".repeat(512)),
            device_private_key: Some(DEVICE_KEY.to_string()),
            app_device_private_key: Some(APP_KEY.to_string()),
            device_imported: true,
        };
        let raw = serde_json::to_string(&bundle).unwrap();
        assert!(
            raw.len() * 2 < WINDOWS_MAX_BLOB,
            "{} bytes leave too little headroom",
            raw.len()
        );
    }

    #[tokio::test]
    async fn bundle_larger_than_the_store_allows_stays_in_the_file() {
        let dir = state::unique_test_dir("secrets-too-large");
        state::save_state_in(&dir, &legacy_state()).unwrap();
        let store = Arc::new(MemoryStore::default());
        *store.limit.lock() = Some(32);

        let mut vault = vault(&dir, &store);
        let state = vault.load().await;
        assert_eq!(state.account_number.as_deref(), Some(ACCOUNT));
        assert!(store.raw("profile-a").is_none(), "nothing written");
        let value = file_value(&dir);
        assert_eq!(value["account_number"], ACCOUNT);
        assert_eq!(value["secrets_location"], LOCATION_FILE);
        let status = vault.status();
        assert_eq!(status["backend"], "file");
        assert_eq!(status["state"], "unavailable");
        assert!(status["detail"].as_str().unwrap().contains("larger than"));
    }

    #[tokio::test]
    async fn retry_hint_follows_the_store_state() {
        let dir = state::unique_test_dir("secrets-retry-hint");
        state::save_state_in(&dir, &legacy_state()).unwrap();
        let store = Arc::new(MemoryStore::default());
        vault(&dir, &store).load().await; // migrate

        // Denied: retry once the 30 s back-off has passed.
        *store.fail.lock() = Some("access denied".into());
        let mut denied = vault(&dir, &store);
        denied.load().await;
        let hint = denied.retry_after();
        assert!(
            hint > Duration::from_secs(25) && hint <= RETRY_AFTER,
            "{hint:?}"
        );
        denied.retry_at = Some(Instant::now());
        assert_eq!(denied.retry_after(), MIN_RETRY_HINT, "never zero");

        // A prompt still open: poll again soon.
        *store.fail.lock() = None;
        store.gate.hold();
        let mut pending = vault(&dir, &store).with_waits(Duration::from_millis(30));
        pending.load().await;
        assert_eq!(pending.status()["state"], "pending");
        assert_eq!(pending.retry_after(), PENDING_RETRY_HINT);
        store.gate.release();
    }

    /// A damaged `state.json` must never make the helper delete or
    /// overwrite the stored secrets: it is set aside, reported, and the
    /// secrets are recovered from the store.
    #[tokio::test]
    async fn damaged_state_file_recovers_from_the_store_without_touching_it() {
        let dir = state::unique_test_dir("secrets-damaged");
        state::save_state_in(&dir, &legacy_state()).unwrap();
        write_app_device(&dir, true);
        let store = Arc::new(MemoryStore::default());
        vault(&dir, &store).load().await; // migrate
        let before = store.raw("profile-a").expect("bundle");

        std::fs::write(dir.join("state.json"), "{\"device\": {\"id\": tru").unwrap();
        // So the recovery has to come from the store bundle alone.
        std::fs::remove_file(dir.join(state::APP_DEVICE_FILE)).unwrap();
        let calls = *store.calls.lock();
        let mut vault = vault(&dir, &store);
        let mut state = vault.load().await;

        assert_eq!(store.raw("profile-a").as_deref(), Some(before.as_str()));
        assert_eq!(
            *store.calls.lock(),
            calls + 1,
            "one read, no write or delete"
        );
        assert_eq!(state.account_number.as_deref(), Some(ACCOUNT));
        assert_eq!(state.access_token.as_deref(), Some(TOKEN));
        let device = state.device.clone().expect("device key recovered");
        assert_eq!(device.private_key, DEVICE_KEY);
        assert!(device.public_key.is_some(), "to find the device again");
        assert_eq!(vault.app_device_key().as_deref(), Some(APP_KEY));
        assert!(dir.join("state.json.corrupt").exists());

        let status = vault.status();
        assert_eq!(status["state_file"]["status"], "damaged");
        assert_eq!(status["state_file"]["kept_as"], "state.json.corrupt");
        assert!(status["warning"].as_str().unwrap().contains("damaged"));

        // Saving the recovered state writes a clean file, still without
        // secrets, and the store is left as it was.
        vault.save(&state).await;
        assert_no_secrets_in_files(&dir);
        assert_eq!(file_value(&dir)["secrets_location"], LOCATION_STORE);
        assert_eq!(store.raw("profile-a").as_deref(), Some(before.as_str()));

        // A later change (a new token) is written normally.
        state.access_token = Some("newer-token".into());
        vault.save(&state).await;
        assert_eq!(
            stored(&store).unwrap().access_token.as_deref(),
            Some("newer-token")
        );
        assert_eq!(
            stored(&store).unwrap().account_number.as_deref(),
            Some(ACCOUNT)
        );
    }

    /// A device imported from another computer must stay marked as
    /// imported after a damaged `state.json`, or the next logout would
    /// revoke it for the computer it came from.
    #[tokio::test]
    async fn damaged_state_file_keeps_the_imported_mark() {
        let dir = state::unique_test_dir("secrets-damaged-imported");
        let store = Arc::new(MemoryStore::default());
        let mut state = State {
            account_number: Some(ACCOUNT.into()),
            device: Some(state::Device {
                private_key: DEVICE_KEY.into(),
                imported: true,
                shared: true,
                ..state::Device::default()
            }),
            ..State::default()
        };
        vault(&dir, &store).save(&state).await;
        assert!(stored(&store).unwrap().device_imported);

        std::fs::write(dir.join("state.json"), "{\"device\": {\"id\": tru").unwrap();
        state = vault(&dir, &store).load().await;
        let device = state.device.expect("device key recovered");
        assert_eq!(device.private_key, DEVICE_KEY);
        assert!(device.imported && device.shared);
    }

    #[tokio::test]
    async fn damaged_state_file_with_a_locked_store_waits_for_it() {
        let dir = state::unique_test_dir("secrets-damaged-locked");
        state::save_state_in(&dir, &legacy_state()).unwrap();
        let store = Arc::new(MemoryStore::default());
        vault(&dir, &store).load().await; // migrate
        let before = store.raw("profile-a").expect("bundle");

        std::fs::write(dir.join("state.json"), "not json at all").unwrap();
        *store.fail.lock() = Some("keychain locked".into());
        let mut vault = vault(&dir, &store);
        let mut state = vault.load().await;
        assert!(vault.is_locked());
        assert_eq!(state.account_number, None);
        // Saves while locked keep pointing at the store and never touch it.
        vault.save(&state).await;
        assert_eq!(file_value(&dir)["secrets_location"], LOCATION_STORE);
        *store.fail.lock() = None;
        assert_eq!(store.raw("profile-a").as_deref(), Some(before.as_str()));

        vault.retry_at = None;
        vault.unlock(&mut state).await.expect("unlock");
        assert_eq!(state.account_number.as_deref(), Some(ACCOUNT));
        assert_eq!(state.device.unwrap().private_key, DEVICE_KEY);
        assert_eq!(store.raw("profile-a").as_deref(), Some(before.as_str()));
    }

    #[tokio::test]
    async fn damaged_state_file_without_a_store_entry_starts_empty() {
        let dir = state::unique_test_dir("secrets-damaged-empty");
        std::fs::write(dir.join("state.json"), "{").unwrap();
        let store = Arc::new(MemoryStore::default());
        let mut vault = vault(&dir, &store);
        let state = vault.load().await;
        assert!(!vault.is_locked());
        assert_eq!(state.account_number, None);
        assert!(store.raw("profile-a").is_none());
        assert!(dir.join("state.json.corrupt").exists());
        assert_eq!(vault.status()["state_file"]["status"], "damaged");
    }

    #[tokio::test]
    async fn stale_temp_files_are_removed_at_startup() {
        let dir = state::unique_test_dir("secrets-tmp");
        let leftover = dir.join(format!("state.json.{}.tmp", u32::MAX - 2));
        std::fs::write(&leftover, legacy_state().account_number.unwrap()).unwrap();
        file_vault(&dir).load().await;
        assert!(!leftover.exists());
    }

    #[test]
    fn bundle_debug_output_is_redacted() {
        let bundle = SecretBundle {
            rev: 7,
            account_number: Some(ACCOUNT.into()),
            access_token: Some(TOKEN.into()),
            device_private_key: Some(DEVICE_KEY.into()),
            app_device_private_key: Some(APP_KEY.into()),
            device_imported: true,
        };
        let text = format!("{bundle:?} {:?}", Known::Holds(bundle.clone()));
        for secret in [ACCOUNT, TOKEN, DEVICE_KEY, APP_KEY] {
            assert!(!text.contains(secret), "{text}");
        }
        assert!(text.contains("rev: 7"));
    }

    #[test]
    fn every_platform_names_its_backends() {
        let backends = supported_backends();
        assert_eq!(backends.last(), Some(&"file"));
        if let Some(native) = NATIVE_BACKEND {
            assert_eq!(backends[0], native);
            assert_ne!(backend_label(native), "credential store");
        }
    }

    #[cfg(windows)]
    #[test]
    fn credential_manager_targets_are_scoped_to_the_service() {
        use credential_manager::{target_name, target_pattern};
        assert_eq!(
            target_name("MullvadBrowserVPN", "p1"),
            "MullvadBrowserVPN/p1"
        );
        assert_eq!(target_pattern("MullvadBrowserVPN"), "^MullvadBrowserVPN/");
        assert_eq!(target_pattern("a.b-c_d"), "^a\\.b\\-c_d/");
    }

    /// Manual smoke test against the real macOS Keychain with a throwaway
    /// service name and fake values. Not run by `cargo test`:
    /// `cargo test --bin mullvad-browser-host keychain_smoke -- --ignored`
    #[cfg(target_os = "macos")]
    #[test]
    #[ignore = "touches the real login keychain"]
    fn keychain_smoke() {
        let service = format!("{SERVICE}-smoke-test-{}", std::process::id());
        let store = keychain::KeychainStore::new(&service).expect("keychain");
        let user = "smoke-profile";
        assert_eq!(store.get(user).unwrap(), None);
        store.set(user, "fake-secret-value-1").unwrap();
        assert_eq!(
            store.get(user).unwrap().as_deref(),
            Some("fake-secret-value-1")
        );
        store.set(user, "fake-secret-value-2").unwrap();
        assert_eq!(
            store.get(user).unwrap().as_deref(),
            Some("fake-secret-value-2")
        );
        store.set("smoke-profile-2", "fake-secret-value-3").unwrap();
        store.delete(user).unwrap();
        assert_eq!(store.get(user).unwrap(), None);
        store.delete(user).unwrap(); // deleting twice is fine
        assert_eq!(store.delete_all().unwrap(), 1);
        assert_eq!(store.get("smoke-profile-2").unwrap(), None);
    }

    /// Manual smoke test against the real Windows Credential Manager or
    /// Linux Secret Service with a throwaway service name. Not run by
    /// `cargo test`:
    /// `cargo test --bin mullvad-browser-host native_store_smoke -- --ignored`
    #[cfg(any(windows, target_os = "linux"))]
    #[test]
    #[ignore = "touches the real credential store"]
    fn native_store_smoke() {
        let service = format!("{SERVICE}-smoke-test-{}", std::process::id());
        let store = native_store(&service).expect("credential store");
        let user = "smoke-profile";
        assert_eq!(store.get(user).unwrap(), None);
        store.set(user, "fake-secret-value-1").unwrap();
        assert_eq!(
            store.get(user).unwrap().as_deref(),
            Some("fake-secret-value-1")
        );
        store.set("smoke-profile-2", "fake-secret-value-2").unwrap();
        store.delete(user).unwrap();
        store.delete(user).unwrap();
        assert_eq!(store.get(user).unwrap(), None);
        assert_eq!(store.delete_all().unwrap(), 1);
        assert_eq!(store.get("smoke-profile-2").unwrap(), None);
    }
}
