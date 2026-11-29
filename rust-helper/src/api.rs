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
    Api {
        status: u16,
        code: String,
        message: String,
    },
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

#[derive(Deserialize)]
pub struct AuthResponse {
    pub access_token: String,
    pub expiry: Option<String>,
}

impl std::fmt::Debug for AuthResponse {
    // The access token never reaches a log line.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuthResponse")
            .field("access_token", &"<redacted>")
            .field("expiry", &self.expiry)
            .finish()
    }
}

/// The only trust anchor accepted for `api.mullvad.net`: ISRG Root X1, the
/// Let's Encrypt root, byte for byte the `le_root_cert.pem` that Mullvad's
/// own client pins (`mullvad-tls-client`, `LE_ROOT_STORE`) at the revision
/// this helper builds against. Pinning the root rather than a leaf or an
/// intermediate certificate keeps working across Let's Encrypt's routine
/// certificate rotations. The root is valid until 2035.
const API_ROOT_CERT: &[u8] = include_bytes!("le_root_cert.pem");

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
            shared: false,
            imported: false,
            desktop_app: false,
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct AccountData {
    pub expiry: Option<String>,
}

fn error_message(status: u16, code: &str, detail: Option<&str>) -> String {
    match code {
        "INVALID_ACCOUNT" => {
            "Mullvad rejected that account number. Check it in the Mullvad app.".to_string()
        }
        "INVALID_ACCOUNT_INPUT" => "Enter a valid Mullvad account number.".to_string(),
        "MAX_DEVICES_REACHED" => {
            "All 5 device slots are in use. Revoke a device in the Mullvad app or in the extension."
                .to_string()
        }
        "DEVICE_NOT_FOUND" => {
            "The extension's device no longer exists on your account.".to_string()
        }
        "INVALID_ACCESS_TOKEN" => "The Mullvad session expired. Log in again.".to_string(),
        "PUBKEY_IN_USE" => "That WireGuard key is already registered.".to_string(),
        _ => detail
            .map(|value| value.to_string())
            .unwrap_or_else(|| format!("Mullvad API error ({code}, HTTP {status}).")),
    }
}

impl Api {
    pub fn new() -> Self {
        let root = reqwest::Certificate::from_pem(API_ROOT_CERT).expect("bundled root certificate");
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(30))
            .user_agent(USER_AGENT)
            .https_only(true)
            // Like Mullvad's client: trust only the pinned root, not the
            // system's or the bundled web PKI roots.
            .tls_built_in_root_certs(false)
            .add_root_certificate(root)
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
        let value: Value =
            serde_json::from_slice(&bytes).map_err(|error| ApiError::Parse(error.to_string()))?;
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
            .request(
                reqwest::Method::GET,
                "/accounts/v1/devices",
                Some(token),
                None,
            )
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
            .request(
                reqwest::Method::GET,
                "/accounts/v1/accounts/me",
                Some(token),
                None,
            )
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
    let account = state.account_number.clone().ok_or(ApiError::NotLoggedIn)?;
    let auth = api.auth(&account).await?;
    state.access_token = Some(auth.access_token.clone());
    state.token_expiry = auth.expiry;
    // The caller persists the state; the token is a secret and goes through
    // the credential store.
    Ok(auth.access_token)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pinned_root_is_mullvads_lets_encrypt_root() {
        let text = std::str::from_utf8(API_ROOT_CERT).unwrap();
        assert_eq!(text.matches("BEGIN CERTIFICATE").count(), 1);
        assert!(reqwest::Certificate::from_pem(API_ROOT_CERT).is_ok());
        // Building the pinned client works (no system roots are needed).
        let _ = Api::new();
        let auth = AuthResponse {
            access_token: "secret-token-value".into(),
            expiry: None,
        };
        assert!(!format!("{auth:?}").contains("secret-token-value"));
    }

    #[test]
    fn known_error_codes_get_friendly_messages() {
        assert!(error_message(400, "INVALID_ACCOUNT", Some("raw")).contains("rejected"));
        assert!(error_message(400, "MAX_DEVICES_REACHED", None).contains("5 device slots"));
        assert!(error_message(401, "INVALID_ACCESS_TOKEN", None).contains("expired"));
        assert!(error_message(400, "PUBKEY_IN_USE", None).contains("already registered"));
        assert!(error_message(404, "DEVICE_NOT_FOUND", None).contains("no longer exists"));
    }

    #[test]
    fn unknown_error_codes_use_detail_or_fallback() {
        assert_eq!(
            error_message(500, "SOMETHING", Some("Server says no")),
            "Server says no"
        );
        assert_eq!(
            error_message(503, "SOMETHING", None),
            "Mullvad API error (SOMETHING, HTTP 503)."
        );
    }

    #[test]
    fn error_codes_map_to_host_codes() {
        assert_eq!(ApiError::Network("x".into()).code(), "NETWORK_ERROR");
        assert_eq!(ApiError::Parse("x".into()).code(), "API_ERROR");
        assert_eq!(ApiError::NotLoggedIn.code(), "NOT_LOGGED_IN");
        let api = ApiError::Api {
            status: 400,
            code: "PUBKEY_IN_USE".into(),
            message: "m".into(),
        };
        assert_eq!(api.code(), "PUBKEY_IN_USE");
        assert_eq!(api.to_string(), "m");
    }

    #[test]
    fn parses_device_list_response() {
        let value = json!([
            {
                "id": "device-a",
                "name": "test device",
                "pubkey": "cHVi",
                "ipv4_address": "10.0.0.2/32",
                "ipv6_address": "fc00::2/128",
                "created": "2026-01-01T00:00:00+00:00",
                "hijack_dns": false
            },
            {
                "id": "device-b",
                "name": "other",
                "pubkey": "cHViMg==",
                "ipv4_address": "10.0.0.3/32",
                "ipv6_address": null
            }
        ]);
        let devices: Vec<ApiDevice> = serde_json::from_value(value).expect("parse");
        assert_eq!(devices.len(), 2);
        assert_eq!(devices[1].created, None);

        let device: Device = devices[0].clone().into();
        assert_eq!(device.id.as_deref(), Some("device-a"));
        assert_eq!(device.public_key.as_deref(), Some("cHVi"));
        assert_eq!(device.ipv4_address.as_deref(), Some("10.0.0.2/32"));
        assert!(
            device.private_key.is_empty(),
            "the API never returns a private key"
        );
        assert!(device.source.is_none());
    }

    #[test]
    fn device_without_required_fields_is_rejected() {
        let value = json!([{ "id": "device-a", "name": "x" }]);
        assert!(serde_json::from_value::<Vec<ApiDevice>>(value).is_err());
    }

    #[test]
    fn parses_auth_and_account_responses() {
        let auth: AuthResponse = serde_json::from_value(
            json!({ "access_token": "tok", "expiry": "2026-01-01T00:00:00Z" }),
        )
        .unwrap();
        assert_eq!(auth.access_token, "tok");
        assert!(serde_json::from_value::<AuthResponse>(json!({ "expiry": null })).is_err());

        let account: AccountData =
            serde_json::from_value(json!({ "id": "x", "expiry": "2027-01-01T00:00:00+00:00" }))
                .unwrap();
        assert_eq!(account.expiry.as_deref(), Some("2027-01-01T00:00:00+00:00"));
    }
}
