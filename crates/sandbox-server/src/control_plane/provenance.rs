//! Signed provenance metadata for fencing provider resources against ambiguity.
//!
//! Control-plane created sandboxes stamp a compact HMAC-SHA256 provenance tag over
//! `(organization_id, backend, sandbox_id, incarnation_id)`. During orphan
//! discovery, only resources bearing a valid signature for the expected tenant and
//! backend can be classified as `response_loss` or `verified_orphan`; anything
//! missing provenance, carrying an invalid signature, or matched only by name
//! prefix is quarantined for operator review rather than auto-deleted or adopted.

use hmac::{Hmac, Mac};
use serde_json::json;
use sha2::Sha256;

use crate::control_plane::store::canonical;

pub const SANDBOX_ID_LABEL: &str = "bespokelabs.sandbox/sandbox-id";
pub const INCARNATION_ID_LABEL: &str = "bespokelabs.sandbox/incarnation-id";
pub const PROVENANCE_LABEL: &str = "bespokelabs.sandbox/provenance";

/// 128-bit truncated HMAC-SHA256 hex digest (32 lowercase hex chars).
/// Strictly valid as a Kubernetes label value (<= 63 chars, alphanumeric).
const PROVENANCE_HEX_LENGTH: usize = 32;
const PROVENANCE_DOMAIN: &str = "bespokelabs.sandbox/provenance:v1";
const DERIVED_KEY_DOMAIN: &[u8] = b"bespokelabs.sandbox/provenance-key:v1";

#[derive(Debug)]
pub enum ProvenanceError {
    EmptyKey,
    EmptyComponent(&'static str),
}

impl std::fmt::Display for ProvenanceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::EmptyKey => write!(f, "provenance key must not be empty"),
            Self::EmptyComponent(name) => {
                write!(f, "{name} must be a non-empty string")
            }
        }
    }
}

impl std::error::Error for ProvenanceError {}

fn require_component<'a>(value: &'a str, name: &'static str) -> Result<&'a str, ProvenanceError> {
    if value.trim().is_empty() {
        Err(ProvenanceError::EmptyComponent(name))
    } else {
        Ok(value)
    }
}

/// Derive a dedicated provenance signing key from an existing key pepper.
pub fn derive_provenance_key(key_pepper: &[u8]) -> Result<Vec<u8>, ProvenanceError> {
    if key_pepper.is_empty() {
        return Err(ProvenanceError::EmptyKey);
    }
    let mut mac = Hmac::<Sha256>::new_from_slice(key_pepper).expect("HMAC key of any length");
    mac.update(DERIVED_KEY_DOMAIN);
    Ok(mac.finalize().into_bytes().to_vec())
}

fn canonical_payload(
    organization_id: &str,
    backend: &str,
    sandbox_id: &str,
    incarnation_id: &str,
) -> Result<Vec<u8>, ProvenanceError> {
    let org = require_component(organization_id, "organization_id")?;
    let normalized_backend = require_component(backend, "backend")?.trim().to_lowercase();
    let sandbox = require_component(sandbox_id, "sandbox_id")?;
    let incarnation = require_component(incarnation_id, "incarnation_id")?;
    let payload = json!([
        PROVENANCE_DOMAIN,
        org,
        normalized_backend,
        sandbox,
        incarnation
    ]);
    Ok(canonical(&payload).into_bytes())
}

/// Return a compact, label-safe HMAC-SHA256 provenance tag.
pub fn sign_provenance(
    key: &[u8],
    organization_id: &str,
    backend: &str,
    sandbox_id: &str,
    incarnation_id: &str,
) -> Result<String, ProvenanceError> {
    if key.is_empty() {
        return Err(ProvenanceError::EmptyKey);
    }
    let payload = canonical_payload(organization_id, backend, sandbox_id, incarnation_id)?;
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("HMAC key of any length");
    mac.update(&payload);
    let digest = hex::encode(mac.finalize().into_bytes());
    Ok(digest[..PROVENANCE_HEX_LENGTH].to_string())
}

/// Verify a provenance tag in constant time, failing closed on bad inputs.
pub fn verify_provenance(
    key: &[u8],
    organization_id: &str,
    backend: &str,
    sandbox_id: &str,
    incarnation_id: &str,
    signature: &str,
) -> bool {
    if signature.len() != PROVENANCE_HEX_LENGTH
        || !signature.is_ascii()
        || !signature
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return false;
    }
    let Ok(expected) = sign_provenance(key, organization_id, backend, sandbox_id, incarnation_id)
    else {
        return false;
    };
    // Constant-time comparison over equal-length ASCII hex.
    let mut diff = 0u8;
    for (a, b) in expected.bytes().zip(signature.bytes()) {
        diff |= a ^ b;
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_is_stable_and_verify_roundtrips() {
        let tag = sign_provenance(b"pepper", "org_1", "Daytona", "sbx_1", "inc_1").unwrap();
        assert_eq!(tag.len(), 32);
        assert!(
            tag.chars()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
        );
        assert!(verify_provenance(
            b"pepper", "org_1", "daytona", "sbx_1", "inc_1", &tag
        ));
        assert!(!verify_provenance(
            b"pepper", "org_2", "daytona", "sbx_1", "inc_1", &tag
        ));
    }

    #[test]
    fn verify_rejects_malformed_signatures() {
        assert!(!verify_provenance(b"k", "o", "b", "s", "i", ""));
        assert!(!verify_provenance(b"k", "o", "b", "s", "i", "ABCDEF"));
        assert!(!verify_provenance(
            b"k",
            "o",
            "b",
            "s",
            "i",
            "0123456789abcdef0123456789abcdeZ"
        ));
        assert!(!verify_provenance(b"", "o", "b", "s", "i", &"a".repeat(32)));
    }
}
