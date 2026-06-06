//! Error surface for the Toolkit SDK.
//!
//! The server returns opaque, uniform errors (no user enumeration). The SDK maps
//! those, plus every local verification failure, into a single [`ToolkitError`]
//! enum. Any signature, nonce, timestamp, decrypt, or token-verification failure
//! becomes an `Err` — the SDK fails closed, never silently accepting.

use thiserror::Error;

/// The single error type surfaced by every fallible SDK call.
#[derive(Debug, Error)]
pub enum ToolkitError {
    // ---- Server-reported, opaque application errors --------------------
    /// Username/password (or license key) rejected by the server.
    #[error("invalid credentials")]
    InvalidCredentials,
    /// The HWID presented does not match the one bound to the account.
    #[error("hwid mismatch")]
    HwidMismatch,
    /// The end-user account is banned.
    #[error("banned")]
    Banned,
    /// The subscription / license has expired.
    #[error("expired")]
    Expired,
    /// Too many requests; the server is rate-limiting this client/IP.
    #[error("rate limited")]
    RateLimited,
    /// The per-request HMAC signature was rejected by the server.
    #[error("invalid signature")]
    InvalidSignature,
    /// The server detected a reused nonce (replay) or stale timestamp.
    #[error("replay detected")]
    ReplayDetected,
    /// A catch-all for any other opaque server error code.
    #[error("server error: {0}")]
    Server(String),

    // ---- Local protocol / state errors --------------------------------
    /// A signed call was attempted before [`crate::ToolkitClient::init`].
    #[error("session not initialised: call init() first")]
    NotInitialised,
    /// A call requiring an authenticated user was made before `login()`.
    #[error("not logged in: call login() first")]
    NotLoggedIn,
    /// The PASETO session token failed offline verification (bad signature,
    /// wrong issuer/app, or malformed). Treated as a hard auth failure.
    #[error("session token verification failed: {0}")]
    TokenVerification(String),
    /// The PASETO session token's `exp` claim is in the past.
    #[error("session token expired")]
    TokenExpired,

    // ---- Crypto / transport / encoding errors -------------------------
    /// AES-256-GCM decryption or GCM tag verification failed.
    #[error("decryption / authentication-tag verification failed")]
    Decrypt,
    /// AES-256-GCM encryption failed.
    #[error("encryption failed")]
    Encrypt,
    /// HKDF expansion produced an unexpected length (should never happen).
    #[error("key derivation failed")]
    KeyDerivation,
    /// A base64 field from the server (or config) could not be decoded.
    #[error("base64 decode error: {0}")]
    Base64(String),
    /// A network / HTTP transport failure.
    #[error("transport error: {0}")]
    Transport(String),
    /// A JSON (de)serialisation failure.
    #[error("json error: {0}")]
    Json(String),
}

impl ToolkitError {
    /// Map an opaque server error *code* string to a typed variant.
    ///
    /// Unknown codes fall through to [`ToolkitError::Server`] so callers can
    /// still observe them, but the common security-relevant codes get first
    /// class enum variants for ergonomic `match`ing.
    pub(crate) fn from_code(code: &str) -> Self {
        match code {
            "invalid_credentials" => Self::InvalidCredentials,
            "hwid_mismatch" => Self::HwidMismatch,
            "banned" => Self::Banned,
            "expired" => Self::Expired,
            "rate_limited" => Self::RateLimited,
            "invalid_signature" => Self::InvalidSignature,
            "replay_detected" => Self::ReplayDetected,
            other => Self::Server(other.to_string()),
        }
    }
}

impl From<reqwest::Error> for ToolkitError {
    fn from(e: reqwest::Error) -> Self {
        ToolkitError::Transport(e.to_string())
    }
}

impl From<serde_json::Error> for ToolkitError {
    fn from(e: serde_json::Error) -> Self {
        ToolkitError::Json(e.to_string())
    }
}

/// Convenient result alias used throughout the SDK.
pub type Result<T> = std::result::Result<T, ToolkitError>;
