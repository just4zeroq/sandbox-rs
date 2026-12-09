//! Control-plane error taxonomy.

use std::fmt;

use serde_json::{Value, json};

#[derive(Debug, Clone)]
pub struct ControlPlaneError {
    pub message: String,
    pub code: String,
    pub status: u16,
}

impl ControlPlaneError {
    pub fn new(status: u16, code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            code: code.into(),
            status,
        }
    }

    pub fn payload(&self) -> Value {
        json!({"code": self.code, "message": self.message})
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
pub fn provider_error_payload(exc: &sandbox::exceptions::SandboxError) -> Value {
    json!({
        "code": exc.code.as_str(),
        "message": exc.message,
        "backend": exc.backend,
        "op": exc.op,
        "retryable": exc.retryable,
        "outcome": exc.outcome.as_str(),
    })
}
