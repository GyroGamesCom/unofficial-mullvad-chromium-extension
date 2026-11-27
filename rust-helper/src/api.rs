use crate::state::{self, Device, State};
use serde::Deserialize;
use serde_json::{json, Value};
use std::time::{Duration, SystemTime};
use thiserror::Error;

const API_BASE: &str = "https://api.mullvad.net";
const USER_AGENT: &str = "mullvad-browser-rs/0.1";

#[derive(Debug, Error)]
pub enum ApiError {
    #[error("Cannot reach api.mullvad.net. Check your internet connection and try again.")]
    Network(String),
    #[error("{message}")]
    Api { status: u16, code: String, message: String },
    #[error("Unexpected API response: {0}")]
    Parse(String),
    #[error("Not logged in.")]
    NotLoggedIn,
}

impl ApiError {
    pub fn code(&self) -> &str {
        match self {
            ApiError::Api { code, .. } => code,
            ApiError::NotLoggedIn => "NOT_LOGGED_IN",
            ApiError::Network(_) => "NETWORK_ERROR",
            ApiError::Parse(_) => "API_ERROR",
        }
    }
}

#[derive(Clone)]
pub struct Api {
    client: reqwest::Client,
}

#[derive(Debug, Deserialize)]
pub struct AuthResponse {
    pub access_token: String,
    pub expiry: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ApiDevice {
    pub id: String,
    pub name: String,
    pub pubkey: String,
    pub ipv4_address: String,
    pub ipv6_address: Option<String>,
    #[serde(default)]
    pub created: Option<String>,
}

impl From<ApiDevice> for Device {
    fn from(device: ApiDevice) -> Self {
        Device {
            id: Some(device.id),
            name: Some(device.name),
            private_key: String::new(),
            public_key: Some(device.pubkey),
            ipv4_address: Some(device.ipv4_address),
            ipv6_address: device.ipv6_address,
            created: device.created,
            source: None,
            source_mtime: None,
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct AccountData {
    pub expiry: Option<String>,
}

fn error_message(status: u16, code: &str, detail: Option<&str>) -> String {
    match code {
        "INVALID_ACCOUNT" => "Mullvad rejected that account number. Check it in the Mullvad app.".to_string(),
        "INVALID_ACCOUNT_INPUT" => "Enter a valid Mullvad account number.".to_string(),
        "MAX_DEVICES_REACHED" => {
            "All 5 device slots are in use. Revoke a device in the Mullvad app or in the extension.".to_string()
        }
        "DEVICE_NOT_FOUND" => "The extension's device no longer exists on your account.".to_string(),
        "INVALID_ACCESS_TOKEN" => "The Mullvad session expired. Log in again.".to_string(),
        "PUBKEY_IN_USE" => "That WireGuard key is already registered.".to_string(),
        _ => detail
            .map(|value| value.to_string())
            .unwrap_or_else(|| format!("Mullvad API error ({code}, HTTP {status}).")),
    }
}

impl Api {
    pub fn new() -> Self {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(30))
            .user_agent(USER_AGENT)
            .build()
            .expect("HTTP client");
        Self { client }
    }

    async fn request(
        &self,
        method: reqwest::Method,
        path: &str,
        token: Option<&str>,
        body: Option<Value>,
    ) -> Result<Value, ApiError> {
        let url = format!("{API_BASE}{path}");
        let mut request = self
            .client
            .request(method, url)
            .header("Accept", "application/json");
        if let Some(token) = token {
            request = request.header("Authorization", format!("Bearer {token}"));
        }
        if let Some(body) = body {
            request = request.json(&body);
        }
        let response = request
            .send()
            .await
            .map_err(|error| ApiError::Network(error.to_string()))?;
        let status = response.status().as_u16();
        let bytes = response
            .bytes()
            .await
            .map_err(|error| ApiError::Network(error.to_string()))?;
        if bytes.is_empty() {
            if (200..300).contains(&status) {
                return Ok(Value::Null);
            }
            return Err(ApiError::Parse(format!("HTTP {status} with empty body")));
        }
        let value: Value = serde_json::from_slice(&bytes)
            .map_err(|error| ApiError::Parse(error.to_string()))?;
        if (200..300).contains(&status) {
            return Ok(value);
        }
        let code = value
            .get("code")
            .or_else(|| value.get("type"))
            .and_then(Value::as_str)
            .unwrap_or("API_ERROR")
            .to_string();
        let detail = value
            .get("detail")
            .or_else(|| value.get("error"))
            .or_else(|| value.get("message"))
            .and_then(Value::as_str);
        Err(ApiError::Api {
            status,
            message: error_message(status, &code, detail),
            code,
        })
    }

    pub async fn auth(&self, account_number: &str) -> Result<AuthResponse, ApiError> {
        let value = self
            .request(
                reqwest::Method::POST,
                "/auth/v1/token",
                None,
                Some(json!({ "account_number": account_number })),
            )
            .await?;
        serde_json::from_value(value).map_err(|error| ApiError::Parse(error.to_string()))
    }

    pub async fn devices(&self, token: &str) -> Result<Vec<ApiDevice>, ApiError> {
        let value = self
            .request(reqwest::Method::GET, "/accounts/v1/devices", Some(token), None)
            .await?;
        serde_json::from_value(value).map_err(|error| ApiError::Parse(error.to_string()))
    }

    pub async fn create_device(
        &self,
        token: &str,
        public_key: &str,
    ) -> Result<ApiDevice, ApiError> {
        let value = self
            .request(
                reqwest::Method::POST,
                "/accounts/v1/devices",
                Some(token),
                Some(json!({ "pubkey": public_key, "hijack_dns": false })),
            )
            .await?;
        serde_json::from_value(value).map_err(|error| ApiError::Parse(error.to_string()))
    }

    pub async fn delete_device(&self, token: &str, device_id: &str) -> Result<(), ApiError> {
        self.request(
            reqwest::Method::DELETE,
            &format!("/accounts/v1/devices/{device_id}"),
            Some(token),
            None,
        )
        .await?;
        Ok(())
    }

    pub async fn account_data(&self, token: &str) -> Result<AccountData, ApiError> {
        let value = self
            .request(reqwest::Method::GET, "/accounts/v1/accounts/me", Some(token), None)
            .await?;
        serde_json::from_value(value).map_err(|error| ApiError::Parse(error.to_string()))
    }

    pub async fn relays(&self) -> Result<Value, ApiError> {
        if let Ok(metadata) = std::fs::metadata(state::relay_cache_file()) {
            if let Ok(modified) = metadata.modified() {
                if SystemTime::now()
                    .duration_since(modified)
                    .unwrap_or(Duration::ZERO)
                    < Duration::from_secs(6 * 60 * 60)
                {
                    if let Ok(raw) = std::fs::read_to_string(state::relay_cache_file()) {
                        if let Ok(value) = serde_json::from_str(&raw) {
                            return Ok(value);
                        }
                    }
                }
            }
        }
        let value = self
            .request(reqwest::Method::GET, "/app/v1/relays", None, None)
            .await?;
        let dir = state::state_dir();
        let _ = std::fs::create_dir_all(&dir);
        if let Ok(raw) = serde_json::to_vec(&value) {
            let _ = std::fs::write(state::relay_cache_file(), raw);
        }
        Ok(value)
    }
}

pub async fn ensure_token(api: &Api, state: &mut State, force: bool) -> Result<String, ApiError> {
    if !force {
        if let Some(token) = &state.access_token {
            return Ok(token.clone());
        }
    }
    let account = state
        .account_number
        .clone()
        .ok_or(ApiError::NotLoggedIn)?;
    let auth = api.auth(&account).await?;
    state.access_token = Some(auth.access_token.clone());
    state.token_expiry = auth.expiry;
    let _ = state::save_state(state);
    Ok(auth.access_token)
}
