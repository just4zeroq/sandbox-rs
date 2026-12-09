//! Shared HTTP helpers for the control plane.

use axum::Json;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use serde_json::{Value, json};

use crate::authority::errors::ControlPlaneError;

/// Extract a bearer token from an Authorization header.
pub fn bearer(headers: &HeaderMap) -> Option<&str> {
    let value = headers.get("authorization")?.to_str().ok()?;
    let mut parts = value.split_whitespace();
    if parts.next()? != "Bearer" {
        return None;
    }
    parts.next()
}

/// Attach standard security headers to a response.
pub fn add_security_headers(mut response: Response) -> Response {
    let headers = response.headers_mut();
    headers.insert("x-content-type-options", "nosniff".parse().unwrap());
    headers.insert("x-frame-options", "DENY".parse().unwrap());
    headers.insert("referrer-policy", "no-store".parse().unwrap());
    headers.insert("cache-control", "no-store".parse().unwrap());
    headers.insert(
        "content-security-policy",
        "default-src 'self'".parse().unwrap(),
    );
    response
}

pub fn audit_outcome(status_code: u16) -> &'static str {
    match status_code {
        200..=299 => "success",
        400..=499 => "denied",
        _ => "error",
    }
}

pub fn control_plane_error_response(err: &ControlPlaneError) -> Response {
    (
        StatusCode::from_u16(err.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
        Json(err.payload()),
    )
        .into_response()
}

pub fn sandbox_error_response(err: &sandbox::exceptions::SandboxError) -> Response {
    let status = match err.code {
        sandbox::exceptions::ErrorCode::NotFound => StatusCode::NOT_FOUND,
        sandbox::exceptions::ErrorCode::Conflict => StatusCode::CONFLICT,
        sandbox::exceptions::ErrorCode::Authentication => StatusCode::UNAUTHORIZED,
        sandbox::exceptions::ErrorCode::RateLimited => StatusCode::TOO_MANY_REQUESTS,
        sandbox::exceptions::ErrorCode::Configuration
        | sandbox::exceptions::ErrorCode::FeatureNotSupported => StatusCode::BAD_REQUEST,
        sandbox::exceptions::ErrorCode::Timeout => StatusCode::GATEWAY_TIMEOUT,
        _ => StatusCode::INTERNAL_SERVER_ERROR,
    };
    (
        status,
        Json(json!({
            "code": err.code.as_str(),
            "message": err.message,
            "backend": err.backend,
            "op": err.op,
            "retryable": err.retryable,
            "outcome": err.outcome.as_str(),
        })),
    )
        .into_response()
}

pub fn not_found(message: &str) -> Response {
    (
        StatusCode::NOT_FOUND,
        Json(json!({"code": "not_found", "message": message})),
    )
        .into_response()
}

pub fn bad_request(message: &str) -> Response {
    (
        StatusCode::BAD_REQUEST,
        Json(json!({"code": "bad_request", "message": message})),
    )
        .into_response()
}

pub fn value_response(value: Value) -> Response {
    Json(value).into_response()
}
