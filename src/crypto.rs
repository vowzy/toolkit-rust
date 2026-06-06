//! Crypto primitives for the Toolkit wire protocol. Each is backed by a standard
//! Rust crate; nothing is hand-rolled:
//!
//! * X25519 ECDH — `x25519-dalek`
//! * HKDF-SHA256 — `hkdf` + `sha2`
//! * HMAC-SHA256 — `hmac` + `sha2`
//! * AES-256-GCM — `aes-gcm`
//! * PASETO v4.public verify (Ed25519) — `pasetors`
//!
//! The handshake derives two 32-byte subkeys from the ECDH shared secret via
//! HKDF-SHA256: `salt = handshake_id bytes`, `info = "toolkit-v1"`, 64 bytes out
//! split into `hmac_key = out[..32]`, `aes_key = out[32..]`.

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use rand::RngCore;
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey, StaticSecret};

use crate::error::{Result, ToolkitError};

/// HKDF `info` context string. Domain-separates this protocol version.
const HKDF_INFO: &[u8] = b"toolkit-v1";
/// AES-256-GCM IV length in bytes (96-bit nonce, the GCM-recommended size).
const GCM_IV_LEN: usize = 12;

/// An ephemeral X25519 keypair generated per `init()`.
pub struct EphemeralKeyPair {
    secret: StaticSecret,
    pub public_b64: String,
}

impl EphemeralKeyPair {
    /// Generate a fresh ephemeral X25519 keypair using the OS CSPRNG.
    ///
    /// Uses `StaticSecret` (not `EphemeralSecret`) so the secret can be held
    /// across the round-trip between sending our public key and receiving the
    /// server's. The keypair is discarded after the handshake.
    pub fn generate() -> Self {
        let mut bytes = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut bytes);
        let secret = StaticSecret::from(bytes);
        let public = PublicKey::from(&secret);
        Self {
            public_b64: B64.encode(public.as_bytes()),
            secret,
        }
    }

    /// Compute the X25519 shared secret with the server's public key.
    pub fn diffie_hellman(&self, server_pubkey_b64: &str) -> Result<[u8; 32]> {
        let raw = B64
            .decode(server_pubkey_b64)
            .map_err(|e| ToolkitError::Base64(e.to_string()))?;
        let arr: [u8; 32] = raw
            .as_slice()
            .try_into()
            .map_err(|_| ToolkitError::Base64("server pubkey must be 32 bytes".into()))?;
        let server_pub = PublicKey::from(arr);
        Ok(*self.secret.diffie_hellman(&server_pub).as_bytes())
    }
}

/// The two per-session subkeys derived from the ECDH shared secret.
#[derive(Clone)]
pub struct SessionKeys {
    /// HMAC-SHA256 key for per-request signing (first 32 bytes of HKDF output).
    pub hmac_key: [u8; 32],
    /// AES-256-GCM key for payload encryption (last 32 bytes of HKDF output).
    pub aes_key: [u8; 32],
}

impl SessionKeys {
    /// Derive the session subkeys:
    /// `HKDF-SHA256(ikm = shared, salt = handshake_id bytes, info = "toolkit-v1")`
    /// expanded to 64 bytes, split `[0..32] -> hmac`, `[32..64] -> aes`.
    pub fn derive(shared: &[u8; 32], handshake_id: &str) -> Result<Self> {
        let hk = Hkdf::<Sha256>::new(Some(handshake_id.as_bytes()), shared);
        let mut okm = [0u8; 64];
        hk.expand(HKDF_INFO, &mut okm)
            .map_err(|_| ToolkitError::KeyDerivation)?;

        let mut hmac_key = [0u8; 32];
        let mut aes_key = [0u8; 32];
        hmac_key.copy_from_slice(&okm[..32]);
        aes_key.copy_from_slice(&okm[32..]);
        Ok(Self { hmac_key, aes_key })
    }

    /// HMAC-SHA256 over `message`, returned as lowercase hex. Used to sign the
    /// canonical request string; the server recomputes it and rejects a mismatch.
    pub fn hmac_hex(&self, message: &[u8]) -> String {
        let mut mac = Hmac::<Sha256>::new_from_slice(&self.hmac_key)
            .expect("HMAC accepts any key length");
        mac.update(message);
        hex::encode(mac.finalize().into_bytes())
    }

    /// AES-256-GCM encrypt `plaintext` with a fresh random 96-bit IV per call.
    /// The wire format is `base64(iv || ciphertext || tag)`; `aes-gcm` appends the
    /// 16-byte tag to the ciphertext, so `iv || sealed` already has that layout.
    pub fn encrypt(&self, plaintext: &[u8]) -> Result<String> {
        let cipher = Aes256Gcm::new_from_slice(&self.aes_key)
            .map_err(|_| ToolkitError::Encrypt)?;

        let mut iv = [0u8; GCM_IV_LEN];
        rand::rngs::OsRng.fill_bytes(&mut iv);
        let nonce = Nonce::from_slice(&iv);

        let sealed = cipher
            .encrypt(nonce, Payload { msg: plaintext, aad: b"" })
            .map_err(|_| ToolkitError::Encrypt)?; // ciphertext || tag

        let mut out = Vec::with_capacity(GCM_IV_LEN + sealed.len());
        out.extend_from_slice(&iv);
        out.extend_from_slice(&sealed);
        Ok(B64.encode(out))
    }

    /// AES-256-GCM decrypt a `base64(iv || ciphertext || tag)` blob. The GCM tag
    /// is verified by `aes-gcm`; tamper or a wrong key yields [`ToolkitError::Decrypt`].
    pub fn decrypt(&self, b64_blob: &str) -> Result<Vec<u8>> {
        let raw = B64
            .decode(b64_blob.trim())
            .map_err(|e| ToolkitError::Base64(e.to_string()))?;
        if raw.len() < GCM_IV_LEN + 16 {
            return Err(ToolkitError::Decrypt);
        }
        let (iv, sealed) = raw.split_at(GCM_IV_LEN);

        let cipher = Aes256Gcm::new_from_slice(&self.aes_key)
            .map_err(|_| ToolkitError::Decrypt)?;
        let nonce = Nonce::from_slice(iv);

        cipher
            .decrypt(nonce, Payload { msg: sealed, aad: b"" })
            .map_err(|_| ToolkitError::Decrypt)
    }
}

/// Generate `n` cryptographically-random bytes as lowercase hex.
///
/// Used for the per-request 16-byte nonce.
pub fn random_hex(n: usize) -> String {
    let mut buf = vec![0u8; n];
    rand::rngs::OsRng.fill_bytes(&mut buf);
    hex::encode(buf)
}

/// SHA-256 over `data`, returned as lowercase hex. Used by the HWID fingerprint.
pub fn sha256_hex(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    hex::encode(h.finalize())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aes_gcm_round_trip() {
        let keys = SessionKeys { hmac_key: [7u8; 32], aes_key: [9u8; 32] };
        let blob = keys.encrypt(b"hello toolkit").unwrap();
        assert_eq!(keys.decrypt(&blob).unwrap(), b"hello toolkit");
    }

    #[test]
    fn aes_gcm_rejects_tamper() {
        let keys = SessionKeys { hmac_key: [7u8; 32], aes_key: [9u8; 32] };
        let mut bad = keys.encrypt(b"secret").unwrap().into_bytes();
        // Flip a base64 char to corrupt the ciphertext/tag.
        let last = bad.len() - 2;
        bad[last] ^= 0x01;
        let bad = String::from_utf8(bad).unwrap();
        assert!(keys.decrypt(&bad).is_err());
    }

    #[test]
    fn hkdf_split_is_deterministic_and_distinct() {
        let shared = [42u8; 32];
        let a = SessionKeys::derive(&shared, "hs-123").unwrap();
        let b = SessionKeys::derive(&shared, "hs-123").unwrap();
        assert_eq!(a.hmac_key, b.hmac_key);
        assert_eq!(a.aes_key, b.aes_key);
        // The two subkeys must differ from each other.
        assert_ne!(a.hmac_key, a.aes_key);
        // A different salt (handshake id) yields different keys.
        let c = SessionKeys::derive(&shared, "hs-999").unwrap();
        assert_ne!(a.hmac_key, c.hmac_key);
    }

    #[test]
    fn x25519_shared_secret_matches() {
        // Two parties derive the same shared secret.
        let alice = EphemeralKeyPair::generate();
        let bob = EphemeralKeyPair::generate();
        let alice_to_bob = alice.diffie_hellman(&bob.public_b64).unwrap();
        let bob_to_alice = bob.diffie_hellman(&alice.public_b64).unwrap();
        assert_eq!(alice_to_bob, bob_to_alice);
    }
}
