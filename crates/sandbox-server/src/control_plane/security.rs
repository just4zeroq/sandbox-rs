//! Security helpers for public logging, audit records, and pagination.

use std::sync::LazyLock;

use axum::http::HeaderMap;
use base64::Engine;
use regex::Regex;
use serde_json::{Map, Value};

/// `(?:authorization|cookie|csrf|password|secret|token|api[_-]?key|credential)`
static SECRET_KEY: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(?:authorization|cookie|csrf|password|secret|token|api[_-]?key|credential)")
        .unwrap()
});

/// `(?:bsk_live_[A-Za-z0-9_-]+|bss_[A-Za-z0-9_-]+|Bearer\s+[A-Za-z0-9._~+/=-]+)`
static SECRET_VALUE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(?:bsk_live_[A-Za-z0-9_-]+|bss_[A-Za-z0-9_-]+|Bearer\s+[A-Za-z0-9._~+/=-]+)")
        .unwrap()
});

pub const MAX_PERSISTED_STREAM_BYTES: usize = 1024 * 1024;
const TRUNCATION_SUFFIX: &str = "\n...[truncated]";

pub fn masked_key(prefix: &str) -> String {
    if prefix.chars().count() <= 4 {
        "****".to_string()
    } else {
        format!("{}****", prefix.chars().take(4).collect::<String>())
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

fn truncate_utf8(text: &str, budget: usize) -> String {
    let mut end = budget.min(text.len());
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    text[..end].to_string()
}

/// Redact secret tokens and cap a persisted stream to `max_bytes` UTF-8 bytes.
pub fn sanitize_stream_text(text: &str, max_bytes: usize) -> (String, bool) {
    let redacted = SECRET_VALUE.replace_all(text, "[REDACTED]").into_owned();
    if redacted.len() <= max_bytes {
        return (redacted, false);
    }
    if max_bytes <= TRUNCATION_SUFFIX.len() {
        return (truncate_utf8(&redacted, max_bytes), true);
    }
    let budget = max_bytes - TRUNCATION_SUFFIX.len();
    let mut truncated = truncate_utf8(&redacted, budget);
    truncated.push_str(TRUNCATION_SUFFIX);
    (truncated, true)
}

/// Return a copy of an execution response safe for durable persistence.
pub fn sanitize_execution_response(response: &Value, max_stream_bytes: usize) -> Value {
    let mut sanitized = response.as_object().cloned().unwrap_or_else(Map::new);
    let mut truncated_fields: Vec<Value> = Vec::new();
    for field in ["stdout", "stderr", "text"] {
        let Some(Value::String(value)) = sanitized.get(field).cloned() else {
            continue;
        };
        let (clean, was_truncated) = sanitize_stream_text(&value, max_stream_bytes);
        sanitized.insert(field.to_string(), Value::String(clean));
        if was_truncated {
            truncated_fields.push(Value::String(field.to_string()));
        }
    }
    if !truncated_fields.is_empty() {
        sanitized.insert("output_truncated".into(), Value::Bool(true));
        sanitized.insert("truncated_fields".into(), Value::Array(truncated_fields));
    }
    Value::Object(sanitized)
}

/// Recursively redact likely secrets before logging or persistence.
pub fn redact_payload(value: Value) -> Value {
    redact_with_key(value, "")
}

fn redact_with_key(value: Value, key: &str) -> Value {
    if !key.is_empty() && SECRET_KEY.is_match(key) {
        return Value::String("[REDACTED]".into());
    }
    match value {
        Value::Object(map) => Value::Object(
            map.into_iter()
                .map(|(item_key, item_value)| {
                    let redacted = redact_with_key(item_value, &item_key);
                    (item_key, redacted)
                })
                .collect(),
        ),
        Value::Array(items) => Value::Array(
            items
                .into_iter()
                .map(|item| redact_with_key(item, ""))
                .collect(),
        ),
        Value::String(text) => {
            let redacted = SECRET_VALUE.replace_all(&text, "[REDACTED]").into_owned();
            Value::String(truncate_utf8(&redacted, 1000))
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => value,
    }
}

/// Return an opaque cursor for a non-negative row offset.
pub fn encode_cursor(offset: i64) -> Option<String> {
    if offset <= 0 {
        return None;
    }
    Some(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(offset.to_string().as_bytes()))
}

/// Decode a cursor and reject malformed or negative values.
pub fn decode_cursor(cursor: Option<&str>) -> Result<i64, String> {
    let Some(cursor) = cursor else {
        return Ok(0);
    };
    let decoded = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(cursor.as_bytes())
        .map_err(|_| "invalid pagination cursor".to_string())?;
    let text = String::from_utf8(decoded).map_err(|_| "invalid pagination cursor".to_string())?;
    let value: i64 = text
        .parse()
        .map_err(|_| "invalid pagination cursor".to_string())?;
    if value < 0 {
        return Err("invalid pagination cursor".into());
    }
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn secrets_are_redacted_by_key_and_value() {
        let redacted = redact_payload(json!({
            "api_key": "bsk_live_abc",
            "note": "Bearer xyz",
            "nested": [{"token": "t"}],
        }));
        assert_eq!(redacted["api_key"], json!("[REDACTED]"));
        assert_eq!(redacted["note"], json!("[REDACTED]"));
        assert_eq!(redacted["nested"][0]["token"], json!("[REDACTED]"));
    }

    #[test]
    fn stream_text_is_capped() {
        let (clean, truncated) = sanitize_stream_text("bsk_live_x", 100);
        assert_eq!(clean, "[REDACTED]");
        assert!(!truncated);
        let long = "a".repeat(5000);
        let (clean, truncated) = sanitize_stream_text(&long, 100);
        assert!(truncated);
        assert!(clean.ends_with("\n...[truncated]"));
        assert_eq!(clean.len(), 100);
    }

    #[test]
    fn cursors_round_trip() {
        assert_eq!(encode_cursor(0), None);
        assert_eq!(encode_cursor(5).as_deref(), Some("NQ"));
        assert_eq!(decode_cursor(Some("NQ")), Ok(5));
        assert!(decode_cursor(Some("!!")).is_err());
    }
}
