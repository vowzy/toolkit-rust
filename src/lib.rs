//! # Toolkit Rust SDK
//!
//! Client SDK for **Toolkit**, a self-hosted auth & licensing platform. It lets
//! a developer authenticate their software's end-users and validate license
//! keys against the Toolkit `/v2` API. The wire protocol:
//!
//! 1. `init()` — ephemeral X25519 ECDH handshake; derive two subkeys via
//!    HKDF-SHA256 (one for request HMAC, one for AES-GCM payloads).
//! 2. Signed requests — every post-`init` call carries an HMAC-SHA256 signature
//!    over a canonical string plus a nonce and timestamp (anti-replay).
//! 3. Sensitive fields (`password`, `license_key`) and whole responses are
//!    AES-256-GCM encrypted with a fresh 96-bit IV.
//! 4. `login()` returns a PASETO v4.public token, verified offline with the
//!    app's Ed25519 public key, so the client cannot forge a session.
//!
//! The binary embeds `app_id`, the app's Ed25519 *public* key (base64), and the
//! API base URL. No secret is embedded; the private key never leaves the server.
//! Since the session is a server-signed token, a patched binary can't forge one:
//! gate anything that matters on the server, not on the local `check()`. This SDK
//! implements no obfuscation.

mod crypto;
mod error;
mod hwid;

pub use error::{Result, ToolkitError};

use std::time::{SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use serde::Deserialize;
use serde_json::{json, Value};

use crypto::{random_hex, EphemeralKeyPair, SessionKeys};

use pasetors::claims::ClaimsValidationRules;
use pasetors::keys::AsymmetricPublicKey;
use pasetors::token::UntrustedToken;
use pasetors::version4::V4;
use pasetors::{public, Public};

/// Default Toolkit API base URL (overridable in the constructor).
pub const DEFAULT_BASE_URL: &str = "https://toolkits.info/api/v2";

/// PASETO `implicit assertion` binding the token to this protocol version.
/// Must match the value the server uses when signing. `None` if your server
/// signs without an implicit assertion.
const PASETO_IMPLICIT_ASSERT: &[u8] = b"toolkit-v1";

/// An active, verified session: the raw PASETO token plus its decoded claims.
#[derive(Clone, Debug)]
pub struct Session {
    /// The raw `v4.public.*` PASETO token string returned by `/login`.
    pub token: String,
    /// The verified claims decoded from the token (JSON object).
    pub claims: Value,
}

impl Session {
    /// Convenience accessor for the `sub` (subject / username) claim, if present.
    pub fn subject(&self) -> Option<&str> {
        self.claims.get("sub").and_then(Value::as_str)
    }
    /// Convenience accessor for the `exp` (expiry) claim as an RFC3339 string.
    pub fn expires_at(&self) -> Option<&str> {
        self.claims.get("exp").and_then(Value::as_str)
    }
}

/// Per-session handshake state established by [`ToolkitClient::init`].
struct HandshakeState {
    handshake_id: String,
    keys: SessionKeys,
}

/// The Toolkit client.
///
/// Construct with [`ToolkitClient::new`], call [`init`](Self::init) once, then
/// [`register`](Self::register) / [`login`](Self::login) / [`check`](Self::check)
/// and friends. The struct is **not** `Sync`-shared internally; create one per
/// logical session (it is cheap).
pub struct ToolkitClient {
    app_id: String,
    /// App Ed25519 public key (base64) embedded in the binary. Used to verify
    /// the PASETO session token offline.
    app_public_key_b64: String,
    base_url: String,
    http: reqwest::blocking::Client,

    /// Established after `init()`.
    handshake: Option<HandshakeState>,
    /// Optional caller-supplied HWID override; falls back to [`hwid::machine_hwid`].
    hwid_override: Option<String>,
    /// Cached, verified session after `login()`.
    session: Option<Session>,
}

impl ToolkitClient {
    /// Create a client.
    ///
    /// * `app_id` — your app identifier.
    /// * `app_public_key_b64` — the app's **Ed25519 public key**, base64 (32
    ///   raw bytes encoded). Safe to embed in the shipped binary.
    /// * `base_url` — `None` uses [`DEFAULT_BASE_URL`].
    pub fn new(
        app_id: impl Into<String>,
        app_public_key_b64: impl Into<String>,
        base_url: Option<impl Into<String>>,
    ) -> Result<Self> {
        let http = reqwest::blocking::Client::builder()
            .user_agent(concat!("toolkit-rust-sdk/", env!("CARGO_PKG_VERSION")))
            .build()?;
        Ok(Self {
            app_id: app_id.into(),
            app_public_key_b64: app_public_key_b64.into(),
            base_url: base_url
                .map(Into::into)
                .unwrap_or_else(|| DEFAULT_BASE_URL.to_string()),
            http,
            handshake: None,
            hwid_override: None,
            session: None,
        })
    }

    // -------------------------------------------------------------------
    // Accessors
    // -------------------------------------------------------------------

    /// The current verified session, if logged in.
    pub fn session(&self) -> Option<&Session> {
        self.session.as_ref()
    }

    /// The current end-user (subject claim), if logged in.
    pub fn current_user(&self) -> Option<&str> {
        self.session.as_ref().and_then(Session::subject)
    }

    /// Whether [`init`](Self::init) has established a handshake.
    pub fn is_initialised(&self) -> bool {
        self.handshake.is_some()
    }

    /// Override the machine HWID (e.g. to supply your own fingerprint policy).
    pub fn set_hwid(&mut self, hwid: impl Into<String>) {
        self.hwid_override = Some(hwid.into());
    }

    /// The HWID this client will present: the caller override if set, otherwise
    /// the OS-derived [`hwid::machine_hwid`].
    pub fn get_hwid(&self) -> String {
        self.hwid_override
            .clone()
            .unwrap_or_else(hwid::machine_hwid)
    }

    // -------------------------------------------------------------------
    // 1) init — X25519 ECDH handshake + HKDF subkeys
    // -------------------------------------------------------------------

    /// Perform the `/init` handshake.
    ///
    /// Generates an ephemeral X25519 keypair, posts our public key, computes the
    /// ECDH shared secret with the server's public key, and derives the HMAC and
    /// AES subkeys via HKDF-SHA256. The app Ed25519 public key the server echoes
    /// is checked against the one embedded at construction; a mismatch is rejected.
    pub fn init(&mut self) -> Result<()> {
        let ephemeral = EphemeralKeyPair::generate();

        let body = json!({
            "app_id": self.app_id,
            "client_pubkey": ephemeral.public_b64,
        });

        let url = self.endpoint("/init");
        let resp = self
            .http
            .post(url)
            .header("X-App-Id", &self.app_id)
            .json(&body)
            .send()?;
        let resp = self.check_http_status(resp)?;

        #[derive(Deserialize)]
        struct InitResponse {
            handshake_id: String,
            server_pubkey: String,
            app_ed25519_public_key: String,
        }
        let parsed: InitResponse = resp.json()?;

        // Pin the embedded app public key. The server echoes it; if it doesn't
        // match what we shipped, refuse to continue.
        if parsed.app_ed25519_public_key != self.app_public_key_b64 {
            return Err(ToolkitError::TokenVerification(
                "server app public key does not match embedded key".into(),
            ));
        }

        let shared = ephemeral.diffie_hellman(&parsed.server_pubkey)?;
        let keys = SessionKeys::derive(&shared, &parsed.handshake_id)?;

        self.handshake = Some(HandshakeState {
            handshake_id: parsed.handshake_id,
            keys,
        });
        Ok(())
    }

    // -------------------------------------------------------------------
    // 3) register
    // -------------------------------------------------------------------

    /// `/register` — create an end-user from a license key and bind the HWID.
    ///
    /// `password` and `license_key` are AES-256-GCM encrypted before transit.
    /// `hwid` defaults to [`get_hwid`](Self::get_hwid) when `None`.
    pub fn register(
        &self,
        username: &str,
        password: &str,
        license_key: &str,
        hwid: Option<&str>,
    ) -> Result<Value> {
        let hs = self.require_handshake()?;
        let hwid = hwid.map(str::to_string).unwrap_or_else(|| self.get_hwid());

        let body = json!({
            "username": username,
            "password": hs.keys.encrypt(password.as_bytes())?,
            "license_key": hs.keys.encrypt(license_key.as_bytes())?,
            "hwid": hwid,
        });
        self.signed_request("/register", &body)
    }

    // -------------------------------------------------------------------
    // 4) login -> PASETO v4.public, verified OFFLINE
    // -------------------------------------------------------------------

    /// `/login` — authenticate and obtain a PASETO v4.public session token.
    ///
    /// The returned token is verified offline with the app Ed25519 public key
    /// (signature + `exp`). On success the verified session is cached on the
    /// client and returned.
    pub fn login(
        &mut self,
        username: &str,
        password: &str,
        hwid: Option<&str>,
    ) -> Result<Session> {
        let hwid = hwid.map(str::to_string).unwrap_or_else(|| self.get_hwid());

        let body = {
            let hs = self.require_handshake()?;
            json!({
                "username": username,
                "password": hs.keys.encrypt(password.as_bytes())?,
                "hwid": hwid,
            })
        };

        let resp = self.signed_request("/login", &body)?;
        let token = resp
            .get("token")
            .and_then(Value::as_str)
            .ok_or_else(|| ToolkitError::Server("login response missing token".into()))?;

        let session = self.verify_token(token)?;
        self.session = Some(session.clone());
        Ok(session)
    }

    // -------------------------------------------------------------------
    // 5) check — re-validate the active session
    // -------------------------------------------------------------------

    /// `/check` — re-validate the active session against the server.
    ///
    /// First re-verifies the cached token offline (sig + exp), then asks the
    /// server to confirm it is not revoked and the user is still OK. Safe to call
    /// at high frequency. Errors if there is no session or the token no longer verifies.
    pub fn check(&mut self) -> Result<Value> {
        let token = self
            .session
            .as_ref()
            .map(|s| s.token.clone())
            .ok_or(ToolkitError::NotLoggedIn)?;

        // Offline re-verification first: catches local expiry without a round-trip.
        let refreshed = self.verify_token(&token)?;
        self.session = Some(refreshed);

        let body = json!({ "token": token });
        self.signed_request("/check", &body)
    }

    // -------------------------------------------------------------------
    // 6) heartbeat / license / hwid reset / log
    // -------------------------------------------------------------------

    /// `/heartbeat` — keep the active session alive. Requires a logged-in user.
    pub fn heartbeat(&self) -> Result<Value> {
        let token = self.require_token()?;
        let body = json!({ "token": token });
        self.signed_request("/heartbeat", &body)
    }

    /// `/license` — redeem or upgrade a license key onto the logged-in user
    /// (extend time / raise level). The key is AES-256-GCM encrypted.
    pub fn license(&self, license_key: &str) -> Result<Value> {
        let hs = self.require_handshake()?;
        let token = self.require_token()?;
        let body = json!({
            "token": token,
            "license_key": hs.keys.encrypt(license_key.as_bytes())?,
        });
        self.signed_request("/license", &body)
    }

    /// `/hwid/reset` — reset the bound HWID (server enforces the remaining-reset
    /// limit). Requires a logged-in user.
    pub fn reset_hwid(&self) -> Result<Value> {
        let token = self.require_token()?;
        let body = json!({
            "token": token,
            "hwid": self.get_hwid(),
        });
        self.signed_request("/hwid/reset", &body)
    }

    /// `/log` — push a custom audit event. `details` is arbitrary JSON.
    pub fn log(&self, event: &str, details: Value) -> Result<Value> {
        // A token is optional for logging, but include it when present so the
        // server can attribute the event to the user.
        let token = self.session.as_ref().map(|s| s.token.clone());
        let body = json!({
            "token": token,
            "event": event,
            "details": details,
        });
        self.signed_request("/log", &body)
    }

    // -------------------------------------------------------------------
    // 2) signed request helper — used by every post-init call
    // -------------------------------------------------------------------

    /// Build, sign, send a request, then decrypt and verify the response body.
    ///
    /// Wire details:
    /// * `nonce` = 16 random bytes, hex.
    /// * `timestamp` = current unix seconds.
    /// * canonical = `app_id . handshake_id . nonce . timestamp . rawJsonBody`.
    /// * `X-Signature` = `HMAC-SHA256(hmac_key, canonical)` hex.
    /// * Response body is `base64(iv||ciphertext||tag)`; we AES-256-GCM decrypt,
    ///   verify the GCM tag, then parse JSON.
    fn signed_request(&self, path: &str, body: &Value) -> Result<Value> {
        let hs = self.require_handshake()?;

        // Serialize the body once: the bytes we sign must be the bytes we send.
        let raw_body = serde_json::to_string(body)?;
        let nonce = random_hex(16);
        let timestamp = unix_now();

        let canonical = format!(
            "{}.{}.{}.{}.{}",
            self.app_id, hs.handshake_id, nonce, timestamp, raw_body
        );
        let signature = hs.keys.hmac_hex(canonical.as_bytes());

        let url = self.endpoint(path);
        let resp = self
            .http
            .post(url)
            .header("X-App-Id", &self.app_id)
            .header("X-Handshake-Id", &hs.handshake_id)
            .header("X-Nonce", &nonce)
            .header("X-Timestamp", timestamp.to_string())
            .header("X-Signature", &signature)
            .header("Content-Type", "application/json")
            .body(raw_body)
            .send()?;

        let resp = self.check_http_status(resp)?;

        // The whole response body is AES-256-GCM encrypted. Read it as text
        // (a base64 blob), decrypt, verify the tag, then parse JSON.
        let cipher_b64 = resp.text()?;
        let cipher_b64 = cipher_b64.trim();
        if cipher_b64.is_empty() {
            return Ok(Value::Null);
        }
        let plaintext = hs.keys.decrypt(cipher_b64)?;
        let value: Value = serde_json::from_slice(&plaintext)?;

        // Some servers wrap success/error inside the encrypted envelope.
        self.surface_app_error(&value)?;
        Ok(value)
    }

    // -------------------------------------------------------------------
    // PASETO v4.public offline verification (Ed25519)
    // -------------------------------------------------------------------

    /// Verify a `v4.public` token offline with the embedded app Ed25519 public
    /// key. Validates the signature and the `exp`/`iat`/`nbf` claims, then
    /// returns the decoded [`Session`].
    fn verify_token(&self, token: &str) -> Result<Session> {
        let pk_bytes = B64
            .decode(&self.app_public_key_b64)
            .map_err(|e| ToolkitError::Base64(e.to_string()))?;
        let public_key = AsymmetricPublicKey::<V4>::from(&pk_bytes)
            .map_err(|e| ToolkitError::TokenVerification(e.to_string()))?;

        let untrusted = UntrustedToken::<Public, V4>::try_from(token)
            .map_err(|e| ToolkitError::TokenVerification(e.to_string()))?;

        // Default rules validate `exp` (and require/validate `iat`, `nbf`).
        let rules = ClaimsValidationRules::new();

        let trusted = public::verify(
            &public_key,
            &untrusted,
            &rules,
            None,
            Some(PASETO_IMPLICIT_ASSERT),
        )
        .map_err(map_paseto_error)?;

        let claims = trusted
            .payload_claims()
            .ok_or_else(|| ToolkitError::TokenVerification("token has no claims".into()))?;
        let claims_value: Value = serde_json::to_value(claims)
            .map_err(|e| ToolkitError::TokenVerification(e.to_string()))?;

        Ok(Session {
            token: token.to_string(),
            claims: claims_value,
        })
    }

    // -------------------------------------------------------------------
    // Internal helpers
    // -------------------------------------------------------------------

    fn endpoint(&self, path: &str) -> String {
        format!("{}{}", self.base_url.trim_end_matches('/'), path)
    }

    fn require_handshake(&self) -> Result<&HandshakeState> {
        self.handshake.as_ref().ok_or(ToolkitError::NotInitialised)
    }

    fn require_token(&self) -> Result<String> {
        self.session
            .as_ref()
            .map(|s| s.token.clone())
            .ok_or(ToolkitError::NotLoggedIn)
    }

    /// Map an HTTP error response into a typed [`ToolkitError`]. The server
    /// returns opaque uniform errors; we extract an optional `error` code from
    /// the (possibly plaintext) JSON body.
    fn check_http_status(
        &self,
        resp: reqwest::blocking::Response,
    ) -> Result<reqwest::blocking::Response> {
        let status = resp.status();
        if status.is_success() {
            return Ok(resp);
        }
        if status.as_u16() == 429 {
            return Err(ToolkitError::RateLimited);
        }
        // Try to read an opaque error code from the body.
        let text = resp.text().unwrap_or_default();
        if let Ok(v) = serde_json::from_str::<Value>(&text) {
            if let Some(code) = v.get("error").and_then(Value::as_str) {
                return Err(ToolkitError::from_code(code));
            }
        }
        Err(ToolkitError::Server(format!("http {}", status.as_u16())))
    }

    /// If a decrypted response envelope carries an `error` code, surface it as a
    /// typed error. Otherwise pass through.
    fn surface_app_error(&self, value: &Value) -> Result<()> {
        if let Some(code) = value.get("error").and_then(Value::as_str) {
            // Treat `ok`/empty as non-errors; everything else is an error code.
            if !code.is_empty() {
                return Err(ToolkitError::from_code(code));
            }
        }
        Ok(())
    }
}

/// Current unix time in seconds.
fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Map a `pasetors` verification error into the SDK's typed errors, separating
/// "expired" from generic signature/format failures so callers can react.
fn map_paseto_error(e: pasetors::errors::Error) -> ToolkitError {
    use pasetors::errors::{ClaimValidationError as C, Error as P};
    match e {
        // An expired (or missing) `exp` claim maps to a dedicated variant.
        P::ClaimValidation(C::Exp) | P::ClaimValidation(C::NoExp) => ToolkitError::TokenExpired,
        // Any other claim-validation failure is still a hard verification fail.
        other => ToolkitError::TokenVerification(format!("{other:?}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn endpoint_join_is_clean() {
        let c = ToolkitClient::new("app", "AAAA", Some("https://x.test/v1/")).unwrap();
        assert_eq!(c.endpoint("/login"), "https://x.test/v1/login");
        let c2 = ToolkitClient::new("app", "AAAA", None::<String>).unwrap();
        assert_eq!(c2.endpoint("/init"), format!("{DEFAULT_BASE_URL}/init"));
    }

    #[test]
    fn signed_calls_require_init() {
        let c = ToolkitClient::new("app", "AAAA", None::<String>).unwrap();
        assert!(matches!(
            c.register("u", "p", "k", None),
            Err(ToolkitError::NotInitialised)
        ));
        assert!(matches!(c.heartbeat(), Err(ToolkitError::NotLoggedIn)));
    }

    #[test]
    fn hwid_override_takes_precedence() {
        let mut c = ToolkitClient::new("app", "AAAA", None::<String>).unwrap();
        c.set_hwid("custom-hwid");
        assert_eq!(c.get_hwid(), "custom-hwid");
    }

    #[test]
    fn full_paseto_round_trip_verifies_offline() {
        // Mint a real v4.public token with a generated keypair, then verify it
        // through the client's offline path using the matching public key.
        use pasetors::claims::Claims;
        use pasetors::keys::{AsymmetricKeyPair, Generate};
        use pasetors::version4::V4 as V4k;

        let kp = AsymmetricKeyPair::<V4k>::generate().unwrap();
        let mut claims = Claims::new().unwrap();
        claims.subject("alice").unwrap();
        let token =
            public::sign(&kp.secret, &claims, None, Some(PASETO_IMPLICIT_ASSERT)).unwrap();

        let pub_b64 = B64.encode(kp.public.as_bytes());
        let client = ToolkitClient::new("app", pub_b64, None::<String>).unwrap();

        let session = client.verify_token(&token).unwrap();
        assert_eq!(session.subject(), Some("alice"));
    }

    #[test]
    fn wrong_public_key_fails_closed() {
        use pasetors::claims::Claims;
        use pasetors::keys::{AsymmetricKeyPair, Generate};
        use pasetors::version4::V4 as V4k;

        let kp = AsymmetricKeyPair::<V4k>::generate().unwrap();
        let claims = Claims::new().unwrap();
        let token =
            public::sign(&kp.secret, &claims, None, Some(PASETO_IMPLICIT_ASSERT)).unwrap();

        // A DIFFERENT keypair's public key must reject the token.
        let other = AsymmetricKeyPair::<V4k>::generate().unwrap();
        let other_b64 = B64.encode(other.public.as_bytes());
        let client = ToolkitClient::new("app", other_b64, None::<String>).unwrap();

        assert!(client.verify_token(&token).is_err());
    }
}
