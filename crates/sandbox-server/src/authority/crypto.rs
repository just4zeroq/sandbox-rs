//! API key hashing.

use hmac::{Hmac, Mac};
use sha2::Sha256;

/// Derive a stable digest of a secret using a server-side pepper.
pub fn api_key_digest(pepper: &str, secret: &str) -> String {
    let mut mac =
        Hmac::<Sha256>::new_from_slice(pepper.as_bytes()).expect("HMAC accepts any key length");
    mac.update(secret.as_bytes());
    hex::encode(mac.finalize().into_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn digest_is_stable_and_pepper_sensitive() {
        let a = api_key_digest("pepper", "secret");
        let b = api_key_digest("pepper", "secret");
        let c = api_key_digest("other", "secret");
        assert_eq!(a, b);
        assert_ne!(a, c);
        assert_eq!(a.len(), 64);
    }
}
