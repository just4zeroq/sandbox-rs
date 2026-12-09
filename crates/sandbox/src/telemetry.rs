//! Lifecycle telemetry for sandboxes.
//!
//! Every sandbox create, setup, exec, and destroy emits one `SandboxEvent`.
//! Events never carry commands, code, file contents, paths, environment
//! variables, or error messages.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Instant;

use serde::Serialize;
use serde_json::Value;
use tracing::{info, warn};

use crate::exceptions::{ErrorCode, SandboxError};

pub const OP_CREATE: &str = "create";
pub const OP_SETUP: &str = "setup";
pub const OP_EXEC: &str = "exec";
pub const OP_DESTROY: &str = "destroy";

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct SandboxEvent {
    pub op: String,
    pub backend: String,
    pub outcome: String,
    pub duration_secs: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub retryable: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub preset: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lifetime_secs: Option<f64>,
    pub extra: BTreeMap<String, Value>,
}

pub type Listener = Arc<dyn Fn(SandboxEvent) + Send + Sync>;

type Registry = Mutex<Vec<Listener>>;

fn listeners() -> &'static Registry {
    static LISTENERS: OnceLock<Registry> = OnceLock::new();
    LISTENERS.get_or_init(|| Mutex::new(Vec::new()))
}

pub fn add_listener(listener: Listener) {
    if let Ok(mut guard) = listeners().lock() {
        if !guard
            .iter()
            .any(|existing| Arc::ptr_eq(existing, &listener))
        {
            guard.push(listener);
        }
    }
}

pub fn remove_listener(listener: &Listener) {
    if let Ok(mut guard) = listeners().lock() {
        guard.retain(|existing| !Arc::ptr_eq(existing, listener));
    }
}

/// Log and call listeners. Never panics or propagates listener failures.
pub fn emit(event: SandboxEvent) {
    let failed = event.outcome != "ok";
    if failed {
        warn!(
            op = %event.op,
            backend = %event.backend,
            outcome = %event.outcome,
            duration_secs = event.duration_secs,
            error_code = ?event.error_code,
            error_type = ?event.error_type,
            "sandbox operation"
        );
    } else {
        info!(
            op = %event.op,
            backend = %event.backend,
            outcome = %event.outcome,
            duration_secs = event.duration_secs,
            "sandbox operation"
        );
    }
    let snapshot = listeners()
        .lock()
        .map(|guard| guard.clone())
        .unwrap_or_default();
    for listener in snapshot {
        let event = event.clone();
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || listener(event)));
    }
}

/// Mutable attributes recorded onto the event when the span closes.
#[derive(Debug, Default)]
pub struct Span {
    pub attrs: BTreeMap<String, Value>,
}

impl Span {
    pub fn set(&mut self, key: impl Into<String>, value: impl Serialize + Send + 'static) {
        let value = serde_json::to_value(value).unwrap_or(Value::Null);
        self.attrs.insert(key.into(), value);
    }
}

fn take_attr<T: serde::de::DeserializeOwned>(
    attrs: &mut BTreeMap<String, Value>,
    key: &str,
) -> Option<T> {
    attrs
        .remove(key)
        .and_then(|v| serde_json::from_value(v).ok())
}

fn build(
    op: &str,
    backend: &str,
    outcome: &str,
    duration: f64,
    mut attrs: BTreeMap<String, Value>,
    error: Option<&SandboxError>,
) -> SandboxEvent {
    let exit_code = take_attr(&mut attrs, "exit_code");
    let preset = take_attr(&mut attrs, "preset");
    let lifetime_secs = take_attr(&mut attrs, "lifetime_secs");
    let (error_code, error_type, retryable) = match error {
        Some(err) => (
            Some(err.code.as_str().to_string()),
            Some(error_type_name(err.kind)),
            Some(err.retryable),
        ),
        None => (None, None, None),
    };
    SandboxEvent {
        op: op.to_string(),
        backend: backend.to_string(),
        outcome: outcome.to_string(),
        duration_secs: duration,
        error_code,
        error_type,
        retryable,
        exit_code,
        preset,
        lifetime_secs,
        extra: attrs,
    }
}

fn error_type_name(kind: crate::exceptions::ErrorKind) -> String {
    use crate::exceptions::ErrorKind as K;
    match kind {
        K::Sandbox => "SandboxError",
        K::BackendNotInstalled => "BackendNotInstalledError",
        K::Configuration => "SandboxConfigurationError",
        K::Creation => "SandboxCreationError",
        K::Execution => "SandboxExecutionError",
        K::CommandFailed => "CommandFailedError",
        K::Timeout => "SandboxTimeoutError",
        K::Connection => "SandboxConnectionError",
        K::Authentication => "SandboxAuthenticationError",
        K::NotFound => "SandboxNotFoundError",
        K::Conflict => "SandboxConflictError",
        K::FeatureNotSupported => "FeatureNotSupportedError",
        K::Workspace => "WorkspaceError",
        K::Quota => "SandboxQuotaError",
        K::RateLimited => "SandboxRateLimitError",
        K::Capacity => "SandboxCapacityError",
    }
    .to_string()
}

/// Time an async block and emit one event; propagates any error.
pub async fn span<F, T>(
    op: &str,
    backend: &str,
    attrs: BTreeMap<String, Value>,
    f: F,
) -> Result<T, SandboxError>
where
    F: std::future::Future<Output = Result<T, SandboxError>>,
{
    let start = Instant::now();
    let mut sp = Span { attrs };
    let outcome = f.await;
    let duration = start.elapsed().as_secs_f64();
    match &outcome {
        Ok(_) => emit(build(op, backend, "ok", duration, sp.attrs, None)),
        Err(err) => {
            sp.attrs.insert(
                "error_code".into(),
                serde_json::to_value(err.code.as_str()).unwrap(),
            );
            emit(build(op, backend, "error", duration, sp.attrs, Some(err)));
        }
    }
    outcome
}

/// Synchronous variant of `span`.
pub fn span_sync<T>(
    op: &str,
    backend: &str,
    attrs: BTreeMap<String, Value>,
    f: impl FnOnce(&mut Span) -> Result<T, SandboxError>,
) -> Result<T, SandboxError> {
    let start = Instant::now();
    let mut sp = Span { attrs };
    let outcome = f(&mut sp);
    let duration = start.elapsed().as_secs_f64();
    match &outcome {
        Ok(_) => emit(build(op, backend, "ok", duration, sp.attrs, None)),
        Err(err) => emit(build(op, backend, "error", duration, sp.attrs, Some(err))),
    }
    outcome
}

pub fn error_code_of(err: &SandboxError) -> ErrorCode {
    err.code
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    fn event() -> SandboxEvent {
        SandboxEvent {
            op: OP_EXEC.to_string(),
            backend: "test".to_string(),
            outcome: "ok".to_string(),
            duration_secs: 0.0,
            error_code: None,
            error_type: None,
            retryable: None,
            exit_code: None,
            preset: None,
            lifetime_secs: None,
            extra: BTreeMap::new(),
        }
    }

    #[test]
    fn listener_registration_is_unique_and_removable() {
        let counter = Arc::new(AtomicUsize::new(0));
        let observer = counter.clone();
        let listener: Listener = Arc::new(move |_| {
            observer.fetch_add(1, Ordering::SeqCst);
        });
        add_listener(listener.clone());
        add_listener(listener.clone());
        emit(event());
        assert_eq!(counter.load(Ordering::SeqCst), 1);
        remove_listener(&listener);
        emit(event());
        assert_eq!(counter.load(Ordering::SeqCst), 1);
    }
}
