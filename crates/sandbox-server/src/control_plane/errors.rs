//! Control-plane error helpers.
pub use crate::authority::errors::{
    AuthenticationError, AuthorizationError, ConflictError, ControlPlaneError, FileTooLargeError,
    NotFoundError, PolicyDeniedError,
};

pub fn sandbox_error_response(err: &sandbox::exceptions::SandboxError) -> axum::response::Response {
    crate::common::http::sandbox_error_response(err)
}
