//! HMAC-signed provenance for provider operations.
use hmac::{Hmac, Mac};
use sha2::Sha256;

pub fn sign(secret: &str, payload: &str) -> String {
    let mut mac =
        Hmac::<Sha256>::new_from_slice(secret.as_bytes()).expect("HMAC key of any length");
    mac.update(payload.as_bytes());
    hex::encode(mac.finalize().into_bytes())
}

pub fn verify(secret: &str, payload: &str, signature: &str) -> bool {
    sign(secret, payload) == signature
}
