//! Control-plane error helpers.
pub use crate::authority::errors::{
    AuthenticationError, AuthorizationError, ConflictError, ControlPlaneError, FileTooLargeError,
    NotFoundError, PolicyDeniedError,
};

pub fn sandbox_error_response(err: &sandbox::exceptions::SandboxError) -> axum::response::Response {
    crate::common::http::sandbox_error_response(err)
}

/// Return a structured provider error without exposing an opaque message.
pub fn normalize_provider_error(
    exc: sandbox::exceptions::SandboxError,
    backend: &str,
    op: &str,
) -> sandbox::exceptions::SandboxError {
    use sandbox::exceptions::{ErrorKind, ErrorOutcome};

    let mut error = exc;
    if error.backend.is_none() {
        error.backend = Some(backend.to_string());
    }
    if error.op.is_none() {
        error.op = Some(op.to_string());
    }
    if op == "create" && error.outcome == ErrorOutcome::Unknown {
        error.retryable = false;
    }
    error
}

/// Wrap a non-provider failure as an opaque, unknown-outcome sandbox error.
pub fn opaque_provider_error(backend: &str, op: &str) -> sandbox::exceptions::SandboxError {
    use sandbox::exceptions::{ErrorKind, ErrorOutcome};

    let kind = if op == "create" {
        ErrorKind::Creation
    } else {
        ErrorKind::Execution
    };
    sandbox::exceptions::SandboxError {
        kind,
        code: kind.default_code(),
        retryable: false,
        outcome: ErrorOutcome::Unknown,
        backend: Some(backend.to_string()),
        op: Some(op.to_string()),
        ..sandbox::exceptions::SandboxError::new("Provider sandbox operation failed.")
    }
}
