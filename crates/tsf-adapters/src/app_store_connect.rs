//! Native Rust ES256 App Store Connect API client (`reqwest 0.13` + `jsonwebtoken 12` ES256)
//! for trusted host-side TestFlight release staging (Spec §4.4, §4.6, ADR-0015).
//!
//! # Human Release Authority Invariant (Non-Negotiable)
//!
//! This client intentionally implements **zero** App Store Review submission, App Store Version
//! creation/attachment, external beta review submission, or external beta group distribution
//! endpoints. It is structurally restricted to:
//! - App access verification (`GET /v1/apps/{id}`)
//! - Build listing & ambiguous-upload reconciliation (`GET /v1/builds?...`)
//! - Build processing state polling (`GET /v1/builds/{id}`)
//! - TestFlight `"What to Test"` localization upsert (`GET/POST/PATCH /v1/betaBuildLocalizations`)
//! - Internal beta group verification (`GET /v1/betaGroups/{id}`, asserting `isInternalGroup == true`)
//! - Internal beta group build attachment (`POST /v1/betaGroups/{id}/relationships/builds`)
//!
//! Neither `.p8` private key bytes nor minted ES256 JWTs are ever logged or included in errors.

use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, UNIX_EPOCH};

use http::HeaderMap;
use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use zeroize::Zeroizing;

use crate::keychain::{KeychainError, SecretStore};

/// Fixed production App Store Connect REST API base URL (Spec §4.4).
pub const DEFAULT_ASC_API_BASE_URL: &str = "https://api.appstoreconnect.apple.com";

/// Required JWT audience for App Store Connect API v1 tokens.
pub const ASC_JWT_AUDIENCE: &str = "appstoreconnect-v1";

/// Maximum permitted ES256 JWT lifetime (`<= 15m`, Spec §4.4).
pub const ASC_JWT_MAX_TTL_SECS: u64 = 15 * 60;

/// Default ES256 JWT lifetime (14 minutes, keeping `exp <= now + 15m` even with clock skew).
pub const ASC_JWT_DEFAULT_TTL_SECS: u64 = 14 * 60;

/// Fallback delay when ASC returns HTTP 429 without a parseable `Retry-After` header.
pub const DEFAULT_ASC_RATE_LIMIT_FALLBACK_SECS: u64 = 60;

/// Forbidden App Store Connect API endpoint segments that MUST NEVER be called (ADR-0015).
pub const FORBIDDEN_ASC_ENDPOINTS: &[&str] = &[
    "appStoreVersionSubmissions",
    "betaAppReviewSubmissions",
    "appStoreVersions",
    "reviewSubmissions",
];

/// Canonical `tsf.keychain-db` account name for a Project's App Store Connect `App Manager` key.
pub fn asc_keychain_account(project_id: &str) -> String {
    format!("tsf-asc-key-{}", project_id.trim())
}

#[derive(Debug, Error)]
pub enum AscError {
    #[error("invalid App Store Connect credentials: {0}")]
    InvalidCredentials(String),

    #[error("invalid App Store Connect ES256 .p8 private key: {0}")]
    InvalidPrivateKey(String),

    #[error("keychain error: {0}")]
    SecretStore(#[from] KeychainError),

    #[error("ES256 JWT signing failed")]
    JwtSigningFailed,

    #[error("HTTP transport error: {0}")]
    Http(String),

    #[error("App Store Connect rate limited (HTTP {status}), retry after {retry_after:?}: {message}")]
    RateLimited {
        status: u16,
        retry_after: Duration,
        message: String,
    },

    #[error("App Store Connect API error (HTTP {status}): {message}")]
    Api { status: u16, message: String },

    #[error("App Store Connect response parse error: {0}")]
    Parse(String),

    #[error(
        "refusing non-internal TestFlight beta group '{group_id}' (name='{name}', isInternalGroup=false): external distribution is forbidden (ADR-0015)"
    )]
    ExternalBetaGroupForbidden { group_id: String, name: String },

    #[error(
        "refusing TestFlight beta group '{group_id}' (name='{name}'): public link enabled is forbidden for internal-only staging (ADR-0015)"
    )]
    PublicLinkBetaGroupForbidden { group_id: String, name: String },

    #[error(
        "beta group '{group_id}' belongs to ASC app '{actual_app_id}', expected '{expected_app_id}'"
    )]
    BetaGroupAppMismatch {
        group_id: String,
        expected_app_id: String,
        actual_app_id: String,
    },

    #[error("refusing forbidden App Store Connect endpoint path '{0}' (ADR-0015)")]
    ForbiddenEndpoint(String),
}

/// Serialized App Store Connect API key record stored inside `tsf.keychain-db`
/// (`tsf-asc-key-<project_id>`). Private key material is zeroized on drop and redacted in `Debug`.
#[derive(Clone)]
pub struct StoredAscKey {
    pub key_id: String,
    pub issuer_id: String,
    pub private_key_pem: Zeroizing<String>,
}

#[derive(Serialize)]
struct StoredAscKeySer<'a> {
    key_id: &'a str,
    issuer_id: &'a str,
    private_key_pem: &'a str,
}

#[derive(Deserialize)]
struct StoredAscKeyDe {
    #[serde(default)]
    key_id: String,
    #[serde(default)]
    issuer_id: String,
    private_key_pem: String,
}

impl fmt::Debug for StoredAscKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoredAscKey")
            .field("key_id", &self.key_id)
            .field("issuer_id", &self.issuer_id)
            .field("private_key_pem", &"<REDACTED>")
            .finish()
    }
}

impl StoredAscKey {
    /// Construct and validate a `StoredAscKey`, asserting the `.p8` PEM parses as an ES256 key.
    pub fn new(
        key_id: impl Into<String>,
        issuer_id: impl Into<String>,
        private_key_pem: Zeroizing<String>,
    ) -> Result<Self, AscError> {
        let key_id = key_id.into().trim().to_string();
        let issuer_id = issuer_id.into().trim().to_string();
        if key_id.is_empty() || key_id.chars().any(char::is_whitespace) {
            return Err(AscError::InvalidCredentials(
                "key_id must be a non-empty token without whitespace".into(),
            ));
        }
        if issuer_id.is_empty() || issuer_id.chars().any(char::is_whitespace) {
            return Err(AscError::InvalidCredentials(
                "issuer_id must be a non-empty UUID without whitespace".into(),
            ));
        }
        validate_asc_p8_pem(private_key_pem.as_bytes())?;
        Ok(Self {
            key_id,
            issuer_id,
            private_key_pem,
        })
    }

    /// Serialize into a `Zeroizing<Vec<u8>>` JSON payload for `tsf.keychain-db` storage.
    pub fn to_keychain_bytes(&self) -> Result<Zeroizing<Vec<u8>>, AscError> {
        let ser = StoredAscKeySer {
            key_id: &self.key_id,
            issuer_id: &self.issuer_id,
            private_key_pem: self.private_key_pem.as_str(),
        };
        let bytes = serde_json::to_vec(&ser)
            .map_err(|_| AscError::InvalidCredentials("failed to encode ASC key material".into()))?;
        Ok(Zeroizing::new(bytes))
    }

    /// Decode either a JSON `StoredAscKey` payload or a raw PEM `.p8` secret paired with
    /// fallback `key_id`/`issuer_id` metadata from `projects.toml`.
    pub fn from_keychain_bytes(
        raw: &[u8],
        fallback_key_id: Option<&str>,
        fallback_issuer_id: Option<&str>,
    ) -> Result<Self, AscError> {
        let trimmed_str = std::str::from_utf8(raw)
            .map_err(|_| AscError::InvalidPrivateKey("stored ASC secret is not valid UTF-8".into()))?
            .trim();
        if trimmed_str.starts_with("-----BEGIN") {
            let key_id = fallback_key_id
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    AscError::InvalidCredentials(
                        "raw .p8 key in Keychain requires testflight.asc_key_id in projects.toml"
                            .into(),
                    )
                })?;
            let issuer_id = fallback_issuer_id
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    AscError::InvalidCredentials(
                        "raw .p8 key in Keychain requires testflight.asc_issuer_id in projects.toml"
                            .into(),
                    )
                })?;
            return Self::new(key_id, issuer_id, Zeroizing::new(trimmed_str.to_string()));
        }

        let parsed: StoredAscKeyDe = serde_json::from_str(trimmed_str).map_err(|_| {
            AscError::InvalidCredentials(
                "stored ASC secret is neither a valid StoredAscKey JSON payload nor a PEM key"
                    .into(),
            )
        })?;
        let effective_key_id = if parsed.key_id.trim().is_empty() {
            fallback_key_id.unwrap_or_default().to_string()
        } else {
            parsed.key_id
        };
        let effective_issuer_id = if parsed.issuer_id.trim().is_empty() {
            fallback_issuer_id.unwrap_or_default().to_string()
        } else {
            parsed.issuer_id
        };
        Self::new(
            effective_key_id,
            effective_issuer_id,
            Zeroizing::new(parsed.private_key_pem),
        )
    }
}

/// Summary of an App Store Connect app returned by `GET /v1/apps/{id}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AscAppInfo {
    pub id: String,
    pub name: String,
    pub bundle_id: String,
}

/// Build processing state observed from App Store Connect (`GET /v1/builds/{id}`, Spec §4.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AscBuildProcessingState {
    Processing,
    Valid,
    Failed,
    Invalid,
    ExportComplianceMissing,
}

/// One build record returned by `GET /v1/builds?...` or `GET /v1/builds/{id}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AscBuildSummary {
    pub id: String,
    pub build_number: String,
    pub processing_state: AscBuildProcessingState,
    pub uploaded_date: Option<String>,
    pub expired: bool,
    pub uses_non_exempt_encryption: Option<bool>,
}

/// Localization record returned by `betaBuildLocalizations` upsert.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AscBetaBuildLocalization {
    pub id: String,
    pub locale: String,
    pub whats_new: String,
}

/// Metadata returned by `GET /v1/betaGroups/{id}` after enforcing `isInternalGroup == true`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AscBetaGroupInfo {
    pub id: String,
    pub name: String,
    pub is_internal_group: bool,
    pub public_link_enabled: bool,
    pub app_id: Option<String>,
}

/// Object-safe async trait seam for safe TestFlight staging App Store Connect operations.
///
/// Structurally excludes all App Store submission and external beta distribution operations.
pub trait AppStoreConnectApi: Send + Sync {
    fn verify_app_access<'a>(
        &'a self,
        asc_app_id: &'a str,
        now_secs: u64,
    ) -> Pin<Box<dyn Future<Output = Result<AscAppInfo, AscError>> + Send + 'a>>;

    fn list_builds_for_version<'a>(
        &'a self,
        asc_app_id: &'a str,
        marketing_version: &'a str,
        build_number: Option<&'a str>,
        now_secs: u64,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<AscBuildSummary>, AscError>> + Send + 'a>>;

    fn get_build_processing_state<'a>(
        &'a self,
        asc_build_id: &'a str,
        now_secs: u64,
    ) -> Pin<Box<dyn Future<Output = Result<AscBuildSummary, AscError>> + Send + 'a>>;

    fn upsert_beta_build_localization<'a>(
        &'a self,
        asc_build_id: &'a str,
        locale: &'a str,
        whats_new: &'a str,
        now_secs: u64,
    ) -> Pin<Box<dyn Future<Output = Result<AscBetaBuildLocalization, AscError>> + Send + 'a>>;

    fn verify_internal_beta_group<'a>(
        &'a self,
        beta_group_id: &'a str,
        expected_asc_app_id: Option<&'a str>,
        now_secs: u64,
    ) -> Pin<Box<dyn Future<Output = Result<AscBetaGroupInfo, AscError>> + Send + 'a>>;

    fn add_build_to_beta_group<'a>(
        &'a self,
        asc_build_id: &'a str,
        beta_group_id: &'a str,
        expected_asc_app_id: Option<&'a str>,
        now_secs: u64,
    ) -> Pin<Box<dyn Future<Output = Result<AscBetaGroupInfo, AscError>> + Send + 'a>>;
}

#[derive(Debug, Serialize)]
struct AscJwtClaims<'a> {
    iss: &'a str,
    iat: u64,
    exp: u64,
    aud: &'static str,
}

/// Validate that `pem_bytes` is a well-formed PKCS#8 / SEC1 ECDSA P-256 private key usable
/// for ES256 JWT signing. Never includes key bytes in errors.
pub fn validate_asc_p8_pem(pem_bytes: &[u8]) -> Result<(), AscError> {
    let text = std::str::from_utf8(pem_bytes)
        .map_err(|_| AscError::InvalidPrivateKey("key file is not valid UTF-8 PEM".into()))?
        .trim();
    if text.is_empty() {
        return Err(AscError::InvalidPrivateKey("PEM input is empty".into()));
    }
    if !text.contains("-----BEGIN PRIVATE KEY-----")
        && !text.contains("-----BEGIN EC PRIVATE KEY-----")
    {
        return Err(AscError::InvalidPrivateKey(
            "expected PEM PKCS#8 ('BEGIN PRIVATE KEY') or EC ('BEGIN EC PRIVATE KEY') header"
                .into(),
        ));
    }

    let encoding_key = EncodingKey::from_ec_pem(text.as_bytes()).map_err(|_| {
        AscError::InvalidPrivateKey("failed to parse ECDSA P-256 private key PEM".into())
    })?;

    // Perform a probe ES256 sign to confirm curve compatibility (P-256) with `aws_lc_rs`.
    let mut header = Header::new(Algorithm::ES256);
    header.kid = Some("probe".into());
    header.typ = Some("JWT".into());
    let claims = AscJwtClaims {
        iss: "probe",
        iat: 1_700_000_000,
        exp: 1_700_000_060,
        aud: ASC_JWT_AUDIENCE,
    };
    let _token = Zeroizing::new(encode(&header, &claims, &encoding_key).map_err(|_| {
        AscError::InvalidPrivateKey(
            "private key failed ES256 signing probe (expected ECDSA P-256 .p8 key)".into(),
        )
    })?);
    Ok(())
}

/// Mint a short-lived (`<= 15m`) App Store Connect ES256 JWT wrapped in `Zeroizing<String>`.
///
/// Header: `alg = "ES256"`, `kid = key_id`, `typ = "JWT"`.
/// Claims: `iss = issuer_id`, `aud = "appstoreconnect-v1"`, `iat = now_secs`, `exp = now_secs + ttl`.
pub fn mint_asc_jwt(
    key_id: &str,
    issuer_id: &str,
    private_key_pem: &[u8],
    now_secs: u64,
    ttl_secs: u64,
) -> Result<Zeroizing<String>, AscError> {
    let key_id = key_id.trim();
    let issuer_id = issuer_id.trim();
    if key_id.is_empty() || issuer_id.is_empty() {
        return Err(AscError::InvalidCredentials(
            "key_id and issuer_id must be non-empty".into(),
        ));
    }
    let clamped_ttl = ttl_secs.clamp(60, ASC_JWT_MAX_TTL_SECS);
    let encoding_key = EncodingKey::from_ec_pem(private_key_pem)
        .map_err(|_| AscError::InvalidPrivateKey("invalid ES256 .p8 private key PEM".into()))?;

    let mut header = Header::new(Algorithm::ES256);
    header.kid = Some(key_id.to_string());
    header.typ = Some("JWT".to_string());

    let claims = AscJwtClaims {
        iss: issuer_id,
        iat: now_secs,
        exp: now_secs.saturating_add(clamped_ttl),
        aud: ASC_JWT_AUDIENCE,
    };

    let token = encode(&header, &claims, &encoding_key).map_err(|_| AscError::JwtSigningFailed)?;
    Ok(Zeroizing::new(token))
}

/// Load and validate `StoredAscKey` from a [`SecretStore`] (`FactoryKeychain` in production).
pub fn load_asc_key_from_store(
    store: &dyn SecretStore,
    account: &str,
    fallback_key_id: Option<&str>,
    fallback_issuer_id: Option<&str>,
) -> Result<StoredAscKey, AscError> {
    let raw = store.read_secret(account)?;
    StoredAscKey::from_keychain_bytes(raw.as_slice(), fallback_key_id, fallback_issuer_id)
}

/// Native Rust ES256 App Store Connect REST API client (Spec §4.4, ADR-0015).
pub struct AppStoreConnectClient {
    http: reqwest::Client,
    api_base_url: String,
    key_source: AscKeySource,
}

enum AscKeySource {
    Inline(StoredAscKey),
    Keychain {
        store: Arc<dyn SecretStore>,
        account: String,
        fallback_key_id: Option<String>,
        fallback_issuer_id: Option<String>,
    },
}

impl fmt::Debug for AppStoreConnectClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AppStoreConnectClient")
            .field("api_base_url", &self.api_base_url)
            .field("key_source", &"<REDACTED>")
            .finish()
    }
}

impl AppStoreConnectClient {
    /// Construct a client backed by validated in-memory [`StoredAscKey`] credentials.
    pub fn from_stored_key(key: StoredAscKey) -> Result<Self, AscError> {
        Ok(Self {
            http: build_asc_http_client()?,
            api_base_url: DEFAULT_ASC_API_BASE_URL.to_string(),
            key_source: AscKeySource::Inline(key),
        })
    }

    /// Construct a client that reads `.p8` credentials on demand from a [`SecretStore`]
    /// (`FactoryKeychain` in production, `InMemorySecretStore` in tests).
    pub fn from_secret_store(
        store: Arc<dyn SecretStore>,
        account: impl Into<String>,
        fallback_key_id: Option<String>,
        fallback_issuer_id: Option<String>,
    ) -> Result<Self, AscError> {
        let account = account.into().trim().to_string();
        if account.is_empty() {
            return Err(AscError::InvalidCredentials(
                "Keychain account name for ASC key must not be empty".into(),
            ));
        }
        Ok(Self {
            http: build_asc_http_client()?,
            api_base_url: DEFAULT_ASC_API_BASE_URL.to_string(),
            key_source: AscKeySource::Keychain {
                store,
                account,
                fallback_key_id,
                fallback_issuer_id,
            },
        })
    }

    /// Override the App Store Connect API base URL (intended strictly for mock-server tests).
    pub fn with_api_base_url(mut self, base_url: impl Into<String>) -> Self {
        self.api_base_url = base_url.into().trim_end_matches('/').to_string();
        self
    }

    /// Return the configured API base URL.
    pub fn api_base_url(&self) -> &str {
        &self.api_base_url
    }

    /// Defense-in-depth URL builder that refuses any forbidden App Store submission path segment.
    pub fn build_safe_endpoint_url(&self, path: &str) -> Result<String, AscError> {
        let normalized = if path.starts_with('/') {
            path.to_string()
        } else {
            format!("/{path}")
        };
        let lower = normalized.to_ascii_lowercase();
        for forbidden in FORBIDDEN_ASC_ENDPOINTS {
            if lower.contains(&forbidden.to_ascii_lowercase()) {
                return Err(AscError::ForbiddenEndpoint(normalized));
            }
        }
        Ok(format!("{}{}", self.api_base_url, normalized))
    }

    fn resolve_key(&self) -> Result<StoredAscKey, AscError> {
        match &self.key_source {
            AscKeySource::Inline(k) => Ok(k.clone()),
            AscKeySource::Keychain {
                store,
                account,
                fallback_key_id,
                fallback_issuer_id,
            } => load_asc_key_from_store(
                store.as_ref(),
                account,
                fallback_key_id.as_deref(),
                fallback_issuer_id.as_deref(),
            ),
        }
    }

    /// Mint a fresh short-lived (`<= 15m`) ES256 bearer JWT without logging token bytes.
    pub fn mint_bearer_jwt(&self, now_secs: u64) -> Result<Zeroizing<String>, AscError> {
        let key = self.resolve_key()?;
        mint_asc_jwt(
            &key.key_id,
            &key.issuer_id,
            key.private_key_pem.as_bytes(),
            now_secs,
            ASC_JWT_DEFAULT_TTL_SECS,
        )
    }

    /// Verify live App Store Connect access to `asc_app_id` via `GET /v1/apps/{asc_app_id}`.
    pub async fn verify_app_access(
        &self,
        asc_app_id: &str,
        now_secs: u64,
    ) -> Result<AscAppInfo, AscError> {
        validate_path_segment("asc_app_id", asc_app_id)?;
        let jwt = self.mint_bearer_jwt(now_secs)?;
        let url = self.build_safe_endpoint_url(&format!("/v1/apps/{asc_app_id}"))?;
        let resp = self
            .http
            .get(url)
            .bearer_auth(jwt.as_str())
            .header("Accept", "application/json")
            .send()
            .await
            .map_err(|e| AscError::Http(sanitize_reqwest_error(e)))?;
        let resp = check_asc_response(resp, now_secs).await?;
        let doc: SingleDataResponse<AscAppResource> = resp
            .json()
            .await
            .map_err(|e| AscError::Parse(format!("failed to decode /v1/apps response: {e}")))?;
        Ok(AscAppInfo {
            id: doc.data.id,
            name: doc.data.attributes.name.unwrap_or_default(),
            bundle_id: doc.data.attributes.bundle_id.unwrap_or_default(),
        })
    }

    /// List builds for `(asc_app_id, marketing_version)` with optional exact `build_number` filter.
    ///
    /// Used both for computing the ASC build-number floor and for `UploadOutcomeUnknown`
    /// reconciliation by `(marketing_version, build_number)` (Spec §4.4, §4.5).
    pub async fn list_builds_for_version(
        &self,
        asc_app_id: &str,
        marketing_version: &str,
        build_number: Option<&str>,
        now_secs: u64,
    ) -> Result<Vec<AscBuildSummary>, AscError> {
        validate_path_segment("asc_app_id", asc_app_id)?;
        let version_clean = marketing_version.trim().trim_start_matches('v');
        if version_clean.is_empty() {
            return Err(AscError::InvalidCredentials(
                "marketing_version must not be empty".into(),
            ));
        }

        let jwt = self.mint_bearer_jwt(now_secs)?;
        let url = self.build_safe_endpoint_url("/v1/builds")?;

        let mut query: Vec<(&str, &str)> = vec![
            ("filter[app]", asc_app_id),
            ("filter[preReleaseVersion.version]", version_clean),
            ("limit", "200"),
        ];
        if let Some(bn) = build_number.map(str::trim).filter(|s| !s.is_empty()) {
            query.push(("filter[version]", bn));
        }

        let resp = self
            .http
            .get(url)
            .query(&query)
            .bearer_auth(jwt.as_str())
            .header("Accept", "application/json")
            .send()
            .await
            .map_err(|e| AscError::Http(sanitize_reqwest_error(e)))?;
        let resp = check_asc_response(resp, now_secs).await?;
        let doc: ListDataResponse<AscBuildResource> = resp
            .json()
            .await
            .map_err(|e| AscError::Parse(format!("failed to decode /v1/builds response: {e}")))?;

        Ok(doc.data.into_iter().map(AscBuildSummary::from).collect())
    }

    /// Return the highest numeric `CFBundleVersion` currently registered on App Store Connect
    /// for `(asc_app_id, marketing_version)`.
    pub async fn max_build_number_for_version(
        &self,
        asc_app_id: &str,
        marketing_version: &str,
        now_secs: u64,
    ) -> Result<Option<u64>, AscError> {
        let builds = self
            .list_builds_for_version(asc_app_id, marketing_version, None, now_secs)
            .await?;
        Ok(builds
            .iter()
            .filter_map(|b| b.build_number.trim().parse::<u64>().ok())
            .max())
    }

    /// Reconcile an ambiguous upload (`UploadOutcomeUnknown`) by exact `(marketing_version, build_number)`.
    pub async fn reconcile_build_by_version_and_number(
        &self,
        asc_app_id: &str,
        marketing_version: &str,
        build_number: u64,
        now_secs: u64,
    ) -> Result<Option<AscBuildSummary>, AscError> {
        let bn_str = build_number.to_string();
        let builds = self
            .list_builds_for_version(asc_app_id, marketing_version, Some(&bn_str), now_secs)
            .await?;
        Ok(builds
            .into_iter()
            .find(|b| b.build_number.trim() == bn_str))
    }

    /// Poll a single build's processing state (`GET /v1/builds/{asc_build_id}`).
    pub async fn get_build_processing_state(
        &self,
        asc_build_id: &str,
        now_secs: u64,
    ) -> Result<AscBuildSummary, AscError> {
        validate_path_segment("asc_build_id", asc_build_id)?;
        let jwt = self.mint_bearer_jwt(now_secs)?;
        let url = self.build_safe_endpoint_url(&format!("/v1/builds/{asc_build_id}"))?;
        let resp = self
            .http
            .get(url)
            .bearer_auth(jwt.as_str())
            .header("Accept", "application/json")
            .send()
            .await
            .map_err(|e| AscError::Http(sanitize_reqwest_error(e)))?;
        let resp = check_asc_response(resp, now_secs).await?;
        let doc: SingleDataResponse<AscBuildResource> = resp.json().await.map_err(|e| {
            AscError::Parse(format!("failed to decode /v1/builds/{{id}} response: {e}"))
        })?;
        Ok(AscBuildSummary::from(doc.data))
    }

    /// Idempotently create or update `betaBuildLocalizations` `"What to Test"` notes for `locale`
    /// (typically `"en-US"`).
    pub async fn upsert_beta_build_localization(
        &self,
        asc_build_id: &str,
        locale: &str,
        whats_new: &str,
        now_secs: u64,
    ) -> Result<AscBetaBuildLocalization, AscError> {
        validate_path_segment("asc_build_id", asc_build_id)?;
        let locale = locale.trim();
        if locale.is_empty() {
            return Err(AscError::InvalidCredentials(
                "beta build localization locale must not be empty".into(),
            ));
        }

        let jwt = self.mint_bearer_jwt(now_secs)?;
        let list_url = self.build_safe_endpoint_url(&format!(
            "/v1/builds/{asc_build_id}/betaBuildLocalizations"
        ))?;
        let list_resp = self
            .http
            .get(list_url)
            .bearer_auth(jwt.as_str())
            .header("Accept", "application/json")
            .send()
            .await
            .map_err(|e| AscError::Http(sanitize_reqwest_error(e)))?;
        let list_resp = check_asc_response(list_resp, now_secs).await?;
        let existing: ListDataResponse<AscBetaLocalizationResource> =
            list_resp.json().await.map_err(|e| {
                AscError::Parse(format!(
                    "failed to decode betaBuildLocalizations list response: {e}"
                ))
            })?;

        if let Some(found) = existing
            .data
            .into_iter()
            .find(|item| item.attributes.locale.eq_ignore_ascii_case(locale))
        {
            validate_path_segment("beta_build_localization_id", &found.id)?;
            let patch_url =
                self.build_safe_endpoint_url(&format!("/v1/betaBuildLocalizations/{}", found.id))?;
            let body = serde_json::json!({
                "data": {
                    "type": "betaBuildLocalizations",
                    "id": found.id,
                    "attributes": {
                        "whatsNew": whats_new,
                    }
                }
            });
            let patch_resp = self
                .http
                .patch(patch_url)
                .bearer_auth(jwt.as_str())
                .header("Accept", "application/json")
                .json(&body)
                .send()
                .await
                .map_err(|e| AscError::Http(sanitize_reqwest_error(e)))?;
            let patch_resp = check_asc_response(patch_resp, now_secs).await?;
            let updated: SingleDataResponse<AscBetaLocalizationResource> =
                patch_resp.json().await.map_err(|e| {
                    AscError::Parse(format!(
                        "failed to decode PATCH betaBuildLocalizations response: {e}"
                    ))
                })?;
            return Ok(AscBetaBuildLocalization {
                id: updated.data.id,
                locale: updated.data.attributes.locale,
                whats_new: updated.data.attributes.whats_new.unwrap_or_default(),
            });
        }

        let create_url = self.build_safe_endpoint_url("/v1/betaBuildLocalizations")?;
        let body = serde_json::json!({
            "data": {
                "type": "betaBuildLocalizations",
                "attributes": {
                    "locale": locale,
                    "whatsNew": whats_new,
                },
                "relationships": {
                    "build": {
                        "data": {
                            "type": "builds",
                            "id": asc_build_id,
                        }
                    }
                }
            }
        });
        let create_resp = self
            .http
            .post(create_url)
            .bearer_auth(jwt.as_str())
            .header("Accept", "application/json")
            .json(&body)
            .send()
            .await
            .map_err(|e| AscError::Http(sanitize_reqwest_error(e)))?;
        let create_resp = check_asc_response(create_resp, now_secs).await?;
        let created: SingleDataResponse<AscBetaLocalizationResource> =
            create_resp.json().await.map_err(|e| {
                AscError::Parse(format!(
                    "failed to decode POST betaBuildLocalizations response: {e}"
                ))
            })?;
        Ok(AscBetaBuildLocalization {
            id: created.data.id,
            locale: created.data.attributes.locale,
            whats_new: created.data.attributes.whats_new.unwrap_or_default(),
        })
    }

    /// Fetch `GET /v1/betaGroups/{beta_group_id}` and **fail closed** unless
    /// `attributes.isInternalGroup == true` (and `publicLinkEnabled != true`).
    pub async fn verify_internal_beta_group(
        &self,
        beta_group_id: &str,
        expected_asc_app_id: Option<&str>,
        now_secs: u64,
    ) -> Result<AscBetaGroupInfo, AscError> {
        validate_path_segment("beta_group_id", beta_group_id)?;
        let jwt = self.mint_bearer_jwt(now_secs)?;
        let url = self.build_safe_endpoint_url(&format!("/v1/betaGroups/{beta_group_id}"))?;
        let resp = self
            .http
            .get(url)
            .bearer_auth(jwt.as_str())
            .header("Accept", "application/json")
            .send()
            .await
            .map_err(|e| AscError::Http(sanitize_reqwest_error(e)))?;
        let resp = check_asc_response(resp, now_secs).await?;
        let doc: SingleDataResponse<AscBetaGroupResource> = resp.json().await.map_err(|e| {
            AscError::Parse(format!("failed to decode /v1/betaGroups/{{id}} response: {e}"))
        })?;

        let name = doc.data.attributes.name.unwrap_or_default();
        let is_internal = doc.data.attributes.is_internal_group.unwrap_or(false);
        let public_link_enabled = doc.data.attributes.public_link_enabled.unwrap_or(false);
        let app_id = doc
            .data
            .relationships
            .and_then(|r| r.app)
            .and_then(|a| a.data)
            .map(|d| d.id);

        if !is_internal {
            return Err(AscError::ExternalBetaGroupForbidden {
                group_id: beta_group_id.to_string(),
                name,
            });
        }
        if public_link_enabled {
            return Err(AscError::PublicLinkBetaGroupForbidden {
                group_id: beta_group_id.to_string(),
                name,
            });
        }
        if let (Some(expected), Some(actual)) = (expected_asc_app_id, app_id.as_deref())
            && expected.trim() != actual.trim()
        {
            return Err(AscError::BetaGroupAppMismatch {
                group_id: beta_group_id.to_string(),
                expected_app_id: expected.to_string(),
                actual_app_id: actual.to_string(),
            });
        }

        Ok(AscBetaGroupInfo {
            id: doc.data.id,
            name,
            is_internal_group: true,
            public_link_enabled: false,
            app_id,
        })
    }

    /// Attach `asc_build_id` to `beta_group_id` ONLY after proving `isInternalGroup == true`.
    pub async fn add_build_to_beta_group(
        &self,
        asc_build_id: &str,
        beta_group_id: &str,
        expected_asc_app_id: Option<&str>,
        now_secs: u64,
    ) -> Result<AscBetaGroupInfo, AscError> {
        validate_path_segment("asc_build_id", asc_build_id)?;
        let group = self
            .verify_internal_beta_group(beta_group_id, expected_asc_app_id, now_secs)
            .await?;

        let jwt = self.mint_bearer_jwt(now_secs)?;
        let url = self.build_safe_endpoint_url(&format!(
            "/v1/betaGroups/{beta_group_id}/relationships/builds"
        ))?;
        let body = serde_json::json!({
            "data": [
                {
                    "type": "builds",
                    "id": asc_build_id,
                }
            ]
        });
        let resp = self
            .http
            .post(url)
            .bearer_auth(jwt.as_str())
            .header("Accept", "application/json")
            .json(&body)
            .send()
            .await
            .map_err(|e| AscError::Http(sanitize_reqwest_error(e)))?;
        let _ = check_asc_response(resp, now_secs).await?;
        Ok(group)
    }
}

impl AppStoreConnectApi for AppStoreConnectClient {
    fn verify_app_access<'a>(
        &'a self,
        asc_app_id: &'a str,
        now_secs: u64,
    ) -> Pin<Box<dyn Future<Output = Result<AscAppInfo, AscError>> + Send + 'a>> {
        Box::pin(async move {
            AppStoreConnectClient::verify_app_access(self, asc_app_id, now_secs).await
        })
    }

    fn list_builds_for_version<'a>(
        &'a self,
        asc_app_id: &'a str,
        marketing_version: &'a str,
        build_number: Option<&'a str>,
        now_secs: u64,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<AscBuildSummary>, AscError>> + Send + 'a>> {
        Box::pin(async move {
            AppStoreConnectClient::list_builds_for_version(
                self,
                asc_app_id,
                marketing_version,
                build_number,
                now_secs,
            )
            .await
        })
    }

    fn get_build_processing_state<'a>(
        &'a self,
        asc_build_id: &'a str,
        now_secs: u64,
    ) -> Pin<Box<dyn Future<Output = Result<AscBuildSummary, AscError>> + Send + 'a>> {
        Box::pin(async move {
            AppStoreConnectClient::get_build_processing_state(self, asc_build_id, now_secs).await
        })
    }

    fn upsert_beta_build_localization<'a>(
        &'a self,
        asc_build_id: &'a str,
        locale: &'a str,
        whats_new: &'a str,
        now_secs: u64,
    ) -> Pin<Box<dyn Future<Output = Result<AscBetaBuildLocalization, AscError>> + Send + 'a>> {
        Box::pin(async move {
            AppStoreConnectClient::upsert_beta_build_localization(
                self,
                asc_build_id,
                locale,
                whats_new,
                now_secs,
            )
            .await
        })
    }

    fn verify_internal_beta_group<'a>(
        &'a self,
        beta_group_id: &'a str,
        expected_asc_app_id: Option<&'a str>,
        now_secs: u64,
    ) -> Pin<Box<dyn Future<Output = Result<AscBetaGroupInfo, AscError>> + Send + 'a>> {
        Box::pin(async move {
            AppStoreConnectClient::verify_internal_beta_group(
                self,
                beta_group_id,
                expected_asc_app_id,
                now_secs,
            )
            .await
        })
    }

    fn add_build_to_beta_group<'a>(
        &'a self,
        asc_build_id: &'a str,
        beta_group_id: &'a str,
        expected_asc_app_id: Option<&'a str>,
        now_secs: u64,
    ) -> Pin<Box<dyn Future<Output = Result<AscBetaGroupInfo, AscError>> + Send + 'a>> {
        Box::pin(async move {
            AppStoreConnectClient::add_build_to_beta_group(
                self,
                asc_build_id,
                beta_group_id,
                expected_asc_app_id,
                now_secs,
            )
            .await
        })
    }
}

fn build_asc_http_client() -> Result<reqwest::Client, AscError> {
    reqwest::Client::builder()
        .user_agent("tsf-app-store-connect/0.1")
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(30))
        .build()
        .map_err(|e| AscError::Http(sanitize_reqwest_error(e)))
}

fn sanitize_reqwest_error(err: reqwest::Error) -> String {
    // Never include request headers/credentials; strip URL query strings if present.
    let raw = err.without_url().to_string();
    if raw.is_empty() {
        "HTTP request failed".into()
    } else {
        raw
    }
}

fn validate_path_segment(field: &str, value: &str) -> Result<(), AscError> {
    let trimmed = value.trim();
    if trimmed.is_empty()
        || trimmed != value
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        || trimmed.contains("..")
    {
        return Err(AscError::InvalidCredentials(format!(
            "invalid {field} path segment"
        )));
    }
    Ok(())
}

async fn check_asc_response(
    resp: reqwest::Response,
    now_secs: u64,
) -> Result<reqwest::Response, AscError> {
    let status = resp.status().as_u16();
    if (200..300).contains(&status) {
        return Ok(resp);
    }
    let headers = resp.headers().clone();
    let body_text = resp.text().await.unwrap_or_default();
    let message = extract_asc_error_message(&body_text);
    if status == 429 {
        let retry_after = compute_asc_retry_delay(&headers, now_secs);
        return Err(AscError::RateLimited {
            status,
            retry_after,
            message,
        });
    }
    Err(AscError::Api { status, message })
}

fn compute_asc_retry_delay(headers: &HeaderMap, now_secs: u64) -> Duration {
    if let Some(raw) = headers
        .get("retry-after")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
    {
        if let Ok(secs) = raw.parse::<u64>() {
            return Duration::from_secs(secs.max(1));
        }
        if let Ok(target) = httpdate::parse_http_date(raw) {
            let target_secs = target
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(now_secs);
            return Duration::from_secs(target_secs.saturating_sub(now_secs).max(1));
        }
    }
    Duration::from_secs(DEFAULT_ASC_RATE_LIMIT_FALLBACK_SECS)
}

fn extract_asc_error_message(body: &str) -> String {
    #[derive(Deserialize)]
    struct AscErrorItem {
        #[serde(default)]
        code: Option<String>,
        #[serde(default)]
        title: Option<String>,
        #[serde(default)]
        detail: Option<String>,
    }
    #[derive(Deserialize)]
    struct AscErrorEnvelope {
        #[serde(default)]
        errors: Vec<AscErrorItem>,
    }
    if let Ok(env) = serde_json::from_str::<AscErrorEnvelope>(body)
        && !env.errors.is_empty()
    {
        let parts: Vec<String> = env
            .errors
            .into_iter()
            .take(3)
            .map(|e| {
                let code = e.code.unwrap_or_default();
                let title = e.title.unwrap_or_default();
                let detail = e.detail.unwrap_or_default();
                format!("{code} {title}: {detail}").trim().to_string()
            })
            .filter(|s| !s.is_empty())
            .collect();
        if !parts.is_empty() {
            return parts.join("; ");
        }
    }
    let trimmed = body.trim();
    if trimmed.len() > 256 {
        format!("{}...", &trimmed[..256])
    } else if trimmed.is_empty() {
        "empty error response".into()
    } else {
        trimmed.to_string()
    }
}

#[derive(Debug, Deserialize)]
struct SingleDataResponse<T> {
    data: T,
}

#[derive(Debug, Deserialize)]
struct ListDataResponse<T> {
    #[serde(default = "Vec::new")]
    data: Vec<T>,
}

#[derive(Debug, Deserialize)]
struct AscAppResource {
    id: String,
    #[serde(default)]
    attributes: AscAppAttributes,
}

#[derive(Debug, Default, Deserialize)]
struct AscAppAttributes {
    #[serde(default)]
    name: Option<String>,
    #[serde(rename = "bundleId", default)]
    bundle_id: Option<String>,
}

/// Distinguish omitted JSON field from explicit JSON `null` (`Some(None)`) for
/// `usesNonExemptEncryption` so Apple's real null compliance flag maps to
/// `ExportComplianceMissing` while minimal fixtures omitting the field map to `Valid`.
fn deserialize_nullable_opt<'de, D>(deserializer: D) -> Result<Option<Option<bool>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Ok(Some(Option::<bool>::deserialize(deserializer)?))
}

#[derive(Debug, Deserialize)]
struct AscBuildResource {
    id: String,
    #[serde(default)]
    attributes: AscBuildAttributes,
}

#[derive(Debug, Default, Deserialize)]
struct AscBuildAttributes {
    #[serde(default)]
    version: String,
    #[serde(rename = "processingState", default)]
    processing_state: String,
    #[serde(rename = "uploadedDate", default)]
    uploaded_date: Option<String>,
    #[serde(default)]
    expired: bool,
    #[serde(
        rename = "usesNonExemptEncryption",
        default,
        deserialize_with = "deserialize_nullable_opt"
    )]
    uses_non_exempt_encryption: Option<Option<bool>>,
    #[serde(rename = "internalBuildState", default)]
    internal_build_state: Option<String>,
}

impl From<AscBuildResource> for AscBuildSummary {
    fn from(res: AscBuildResource) -> Self {
        let attr = res.attributes;
        let explicit_missing_compliance = attr
            .internal_build_state
            .as_deref()
            .is_some_and(|s| s.eq_ignore_ascii_case("MISSING_EXPORT_COMPLIANCE"))
            || matches!(attr.uses_non_exempt_encryption, Some(None));

        let processing_state = match attr.processing_state.trim().to_ascii_uppercase().as_str() {
            "PROCESSING" => AscBuildProcessingState::Processing,
            "VALID" if explicit_missing_compliance => {
                AscBuildProcessingState::ExportComplianceMissing
            }
            "VALID" => AscBuildProcessingState::Valid,
            "FAILED" => AscBuildProcessingState::Failed,
            "INVALID" => AscBuildProcessingState::Invalid,
            "MISSING_EXPORT_COMPLIANCE" => AscBuildProcessingState::ExportComplianceMissing,
            _ => AscBuildProcessingState::Invalid,
        };

        Self {
            id: res.id,
            build_number: attr.version,
            processing_state,
            uploaded_date: attr.uploaded_date,
            expired: attr.expired,
            uses_non_exempt_encryption: attr.uses_non_exempt_encryption.flatten(),
        }
    }
}

#[derive(Debug, Deserialize)]
struct AscBetaLocalizationResource {
    id: String,
    attributes: AscBetaLocalizationAttributes,
}

#[derive(Debug, Deserialize)]
struct AscBetaLocalizationAttributes {
    locale: String,
    #[serde(rename = "whatsNew", default)]
    whats_new: Option<String>,
}

#[derive(Debug, Deserialize)]
struct AscBetaGroupResource {
    id: String,
    #[serde(default)]
    attributes: AscBetaGroupAttributes,
    #[serde(default)]
    relationships: Option<AscBetaGroupRelationships>,
}

#[derive(Debug, Default, Deserialize)]
struct AscBetaGroupAttributes {
    #[serde(default)]
    name: Option<String>,
    #[serde(rename = "isInternalGroup", default)]
    is_internal_group: Option<bool>,
    #[serde(rename = "publicLinkEnabled", default)]
    public_link_enabled: Option<bool>,
}

#[derive(Debug, Default, Deserialize)]
struct AscBetaGroupRelationships {
    #[serde(default)]
    app: Option<AscRelationshipSingle>,
}

#[derive(Debug, Default, Deserialize)]
struct AscRelationshipSingle {
    #[serde(default)]
    data: Option<AscResourceId>,
}

#[derive(Debug, Deserialize)]
struct AscResourceId {
    id: String,
}
