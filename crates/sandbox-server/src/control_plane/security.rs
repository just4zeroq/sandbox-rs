//! Request security helpers.
use axum::http::HeaderMap;

pub fn masked_key(prefix: &str) -> String {
    if prefix.len() <= 4 {
        "****".to_string()
    } else {
        format!("{}****", &prefix[..4])
    }
}

pub fn client_ip(headers: &HeaderMap) -> Option<String> {
    headers
        .get("x-forwarded-for")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(',').next())
        .map(str::trim)
        .map(String::from)
}
