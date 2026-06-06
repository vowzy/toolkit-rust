# Toolkit Rust SDK

A client SDK for **Toolkit**, a self-hosted auth & licensing platform. It
authenticates your software's end-users and validates license keys against the
Toolkit `/v2` API over a maximum-security request/response protocol.

## What the SDK embeds (all safe to ship)

- `app_id`, your application identifier (string)
- the app's Ed25519 *public* key (base64), used to verify session tokens offline
- the API base URL (default `https://toolkits.info/api/v2`, configurable)

No secret is ever embedded. The Ed25519 private key never leaves the server.

## Security protocol (summary)

| Stage | Primitive | Crate |
|-------|-----------|-------|
| Handshake key exchange | **X25519 ECDH** (ephemeral) | `x25519-dalek` |
| Subkey derivation | **HKDF-SHA256** → 2× 32-byte subkeys | `hkdf` + `sha2` |
| Per-request signing | **HMAC-SHA256** over a canonical string + nonce + timestamp | `hmac` + `sha2` |
| Payload confidentiality | **AES-256-GCM**, fresh 96-bit IV per message | `aes-gcm` |
| Session token | **PASETO v4.public**, verified **offline** with the app Ed25519 public key | `pasetors` |
| HTTP + JSON | blocking client, rustls TLS | `reqwest` + `serde_json` |

After `init()`, every call is HMAC-signed with a nonce and timestamp
(anti-replay), and sensitive fields (`password`, `license_key`) plus the whole
response body are AES-256-GCM encrypted. The GCM tag is verified on every
response; any failure fails closed.

## Dependencies (exact crates + versions)

Declared in `Cargo.toml`:

```toml
reqwest       = { version = "0.12", default-features = false, features = ["blocking", "json", "rustls-tls"] }
serde         = { version = "1.0", features = ["derive"] }
serde_json    = "1.0"
x25519-dalek  = { version = "2.0", features = ["getrandom", "static_secrets"] }
pasetors      = { version = "0.7", features = ["v4", "std", "serde"] }
hkdf          = "0.12"
hmac          = "0.12"
sha2          = "0.10"
aes-gcm       = { version = "0.10", features = ["aes"] }
base64        = "0.22"
hex           = "0.4"
rand          = "0.8"
getrandom     = "0.2"
thiserror     = "1.0"
winreg        = "0.52"   # Windows only (HWID via registry MachineGuid)
```

All crypto comes from standard, audited Rust crates; no primitive is hand-rolled.

## Install

Add the crate to your project (path or git dependency):

```toml
[dependencies]
toolkit-sdk = { path = "../sdks/rust" }
```

Then `cargo build`.

## Quickstart (init → login → check)

```rust
use toolkit_sdk::ToolkitClient;

fn main() -> Result<(), toolkit_sdk::ToolkitError> {
    // Embed your app_id + Ed25519 PUBLIC key (base64). No secret here.
    let mut client = ToolkitClient::new(
        "my-app-id",
        "BASE64_ED25519_PUBLIC_KEY",
        None::<String>, // None => default https://toolkits.info/api/v2
    )?;

    client.init()?;                                  // X25519 ECDH handshake
    let session = client.login("alice", "pw", None)?; // PASETO token, verified offline
    println!("logged in as {:?}", session.subject());
    client.check()?;                                  // re-validate (sig + exp + revocation)
    client.heartbeat()?;                              // keep session alive

    Ok(())
}
```

## API

`ToolkitClient::new(app_id, app_public_key_b64, base_url?)` then:

| Method | Endpoint | Notes |
|--------|----------|-------|
| `init()` | `POST /init` | Ephemeral X25519 handshake; derives session subkeys. Call once. |
| `register(username, password, license_key, hwid?)` | `POST /register` | Creates the end-user from a license key; binds HWID. Sensitive fields encrypted. |
| `login(username, password, hwid?)` | `POST /login` | Returns a PASETO v4.public token, **verified offline**; caches the session. |
| `check()` | `POST /check` | Re-validates the active session (offline sig+exp, then server revocation). High-frequency. |
| `heartbeat()` | `POST /heartbeat` | Keeps the session alive. |
| `license(key)` | `POST /license` | Redeems/upgrades a key onto the logged-in user. |
| `reset_hwid()` | `POST /hwid/reset` | Resets the bound HWID (server enforces the reset limit). |
| `log(event, details)` | `POST /log` | Pushes a custom audit event. |
| `get_hwid()` / `set_hwid(..)` | — | Read or override the machine fingerprint. |
| `session()` / `current_user()` | — | Accessors for the cached session/claims. |

### Errors

All fallible calls return `Result<_, ToolkitError>`. The server returns opaque
uniform errors; they are mapped to a single enum:
`InvalidCredentials`, `HwidMismatch`, `Banned`, `Expired`, `RateLimited`,
`InvalidSignature`, `ReplayDetected`, plus local variants
(`NotInitialised`, `NotLoggedIn`, `TokenExpired`, `TokenVerification`,
`Decrypt`, `Transport`, …). The SDK fails closed on every verification failure.

## HWID note

`get_hwid()` derives a stable per-machine fingerprint as the SHA-256 (hex) of an
OS-appropriate stable identifier, domain-separated with a `toolkit-hwid-v1:` prefix:

| OS | Source |
|----|--------|
| **Windows** | `HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid` (registry) |
| **Linux** | `/etc/machine-id` (falls back to `/var/lib/dbus/machine-id`) |
| **macOS** | `IOPlatformUUID` (via `ioreg`) |

Callers who need a different policy can override it with `client.set_hwid("...")`
before calling `register` / `login`.

## Anti-tamper notes

Session authorization is a server-signed PASETO v4.public token the client
verifies with the app's Ed25519 public key, so a patched binary can't forge a
valid session. Bypassing the local `check()` yields no valid token, and every
server-gated feature still fails server-side. The server signature, not local
obfuscation, is the real protection; this SDK ships none. Harden the host binary
separately if desired.

## Tests

```bash
cargo test
```

Unit tests cover the AES-256-GCM round-trip (and tamper rejection), HKDF subkey
derivation (deterministic + distinct subkeys), the X25519 shared-secret
agreement, and a full PASETO v4.public sign → offline-verify round-trip
(including rejection under the wrong public key).
