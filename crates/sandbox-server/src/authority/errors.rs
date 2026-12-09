//! Control-plane error taxonomy.

use std::fmt;

use serde_json::{Value, json};

#[derive(Debug, Clone)]
pub struct ControlPlaneError {
    pub message: String,
    pub code: String,
    pub status: u16,
    /// Extra wire fields merged into the JSON error payload.
    pub details: Option<Value>,
}

impl ControlPlaneError {
    pub fn new(status: u16, code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            code: code.into(),
            status,
            details: None,
        }
    }

    pub fn with_details(mut self, details: Value) -> Self {
        self.details = Some(details);
        self
    }

    pub fn payload(&self) -> Value {
        let mut payload = json!({"code": self.code, "message": self.message});
        if let (Some(Value::Object(details)), Some(map)) = (&self.details, payload.as_object_mut())
        {
            for (key, value) in details {
                map.insert(key.clone(), value.clone());
            }
        }
        payload
    }
}

impl fmt::Display for ControlPlaneError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}
impl std::error::Error for ControlPlaneError {}

pub type AuthenticationError = ControlPlaneError;
pub type AuthorizationError = ControlPlaneError;
pub type NotFoundError = ControlPlaneError;
pub type ConflictError = ControlPlaneError;

#[derive(Debug, Clone)]
pub struct FileTooLargeError {
    pub message: String,
}

impl fmt::Display for FileTooLargeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}
impl std::error::Error for FileTooLargeError {}

#[derive(Debug, Clone)]
pub struct PolicyDeniedError {
    pub message: String,
    pub policy: String,
    pub current: Value,
    pub limit: Value,
}

impl PolicyDeniedError {
    pub fn payload(&self) -> Value {
        json!({
            "code": "policy_denied",
            "message": self.message,
            "policy": self.policy,
            "current": self.current,
            "limit": self.limit,
        })
    }
}

impl fmt::Display for PolicyDeniedError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}
impl std::error::Error for PolicyDeniedError {}

/// Normalize a provider error to the wire contract.
///
/// Serialize only stable fields and allowlisted, non-secret context.
pub fn provider_error_payload(exc: &sandbox::exceptions::SandboxError) -> Value {
    use sandbox::exceptions::ErrorCode;

    const SAFE_KEYS: &[&str] = &[
        "cleanup_status",
        "exit_code",
        "provider_code",
        "provider_resource_id",
        "provider_status",
    ];
    let message = match exc.code {
        ErrorCode::Authentication => "Provider authentication failed.",
        ErrorCode::BackendNotInstalled => "Provider backend is unavailable.",
        ErrorCode::Configuration => "Provider configuration is invalid.",
        ErrorCode::FeatureNotSupported => "Provider does not support this operation or policy.",
        ErrorCode::Connection => "Provider connection failed.",
        ErrorCode::CreationFailed => "Provider sandbox creation failed.",
        ErrorCode::ExecutionFailed => "Provider execution failed.",
        ErrorCode::NotFound => "Provider resource was not found.",
        ErrorCode::Timeout => "Provider request timed out.",
        _ => "Provider operation failed.",
    };
    let mut context = serde_json::Map::new();
    for (key, value) in &exc.context {
        if !SAFE_KEYS.contains(&key.as_str()) {
            continue;
        }
        if key == "exit_code" || key == "provider_status" {
            if let Some(number) = value.as_i64() {
                context.insert(key.clone(), json!(number));
            }
            continue;
        }
        if key == "cleanup_status" {
            if let Some(text) = value.as_str()
                && matches!(text, "not_found" | "deleted" | "unknown")
            {
                context.insert(key.clone(), json!(text));
            }
            continue;
        }
        if let Some(text) = value.as_str()
            && safe_identifier(text)
        {
            let lowered = text.to_lowercase();
            if !["bsk_live_", "api_key", "password", "secret"]
                .iter()
                .any(|marker| lowered.contains(marker))
            {
                context.insert(key.clone(), json!(text));
            }
        }
    }
    json!({
        "message": message,
        "code": exc.code.as_str(),
        "backend": exc.backend,
        "op": exc.op,
        "retryable": exc.retryable,
        "outcome": exc.outcome.as_str(),
        "context": context,
    })
}

fn safe_identifier(text: &str) -> bool {
    let length = text.chars().count();
    (1..=255).contains(&length)
        && text
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '_' | '.' | ':' | '/' | '-'))
}
