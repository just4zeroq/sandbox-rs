//! Exception hierarchy and structured error details for sandbox operations.

use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};

/// Stable, machine-readable error codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    Unknown,
    BackendNotInstalled,
    Configuration,
    CreationFailed,
    ExecutionFailed,
    CommandFailed,
    Timeout,
    Connection,
    Authentication,
    NotFound,
    Conflict,
    FeatureNotSupported,
    Workspace,
    QuotaExceeded,
    RateLimited,
    CapacityUnavailable,
}

impl ErrorCode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Unknown => "unknown",
            Self::BackendNotInstalled => "backend_not_installed",
            Self::Configuration => "configuration",
            Self::CreationFailed => "creation_failed",
            Self::ExecutionFailed => "execution_failed",
            Self::CommandFailed => "command_failed",
            Self::Timeout => "timeout",
            Self::Connection => "connection",
            Self::Authentication => "authentication",
            Self::NotFound => "not_found",
            Self::Conflict => "conflict",
            Self::FeatureNotSupported => "feature_not_supported",
            Self::Workspace => "workspace",
            Self::QuotaExceeded => "quota_exceeded",
            Self::RateLimited => "rate_limited",
            Self::CapacityUnavailable => "capacity_unavailable",
        }
    }
}

impl fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Whether an operation is known to have failed without side effects.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorOutcome {
    Failed,
    #[default]
    Unknown,
}

impl ErrorOutcome {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Failed => "failed",
            Self::Unknown => "unknown",
        }
    }

    pub fn parse(value: &str) -> Self {
        if value == "failed" {
            Self::Failed
        } else {
            Self::Unknown
        }
    }
}

impl fmt::Display for ErrorOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The kind of a sandbox error. Mirrors the Python exception subclasses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorKind {
    Sandbox,
    BackendNotInstalled,
    Configuration,
    Creation,
    Execution,
    CommandFailed,
    Timeout,
    Connection,
    Authentication,
    NotFound,
    Conflict,
    FeatureNotSupported,
    Workspace,
    Quota,
    RateLimited,
    Capacity,
}

impl ErrorKind {
    pub fn default_code(self) -> ErrorCode {
        match self {
            Self::Sandbox => ErrorCode::Unknown,
            Self::BackendNotInstalled => ErrorCode::BackendNotInstalled,
            Self::Configuration => ErrorCode::Configuration,
            Self::Creation => ErrorCode::CreationFailed,
            Self::Execution => ErrorCode::ExecutionFailed,
            Self::CommandFailed => ErrorCode::CommandFailed,
            Self::Timeout => ErrorCode::Timeout,
            Self::Connection => ErrorCode::Connection,
            Self::Authentication => ErrorCode::Authentication,
            Self::NotFound => ErrorCode::NotFound,
            Self::Conflict => ErrorCode::Conflict,
            Self::FeatureNotSupported => ErrorCode::FeatureNotSupported,
            Self::Workspace => ErrorCode::Workspace,
            Self::Quota => ErrorCode::QuotaExceeded,
            Self::RateLimited => ErrorCode::RateLimited,
            Self::Capacity => ErrorCode::CapacityUnavailable,
        }
    }

    pub fn default_retryable(self) -> bool {
        matches!(
            self,
            Self::Timeout | Self::Connection | Self::RateLimited | Self::Capacity
        )
    }
}

/// Structured sandbox error. `SandboxError("message")` is represented by
/// `SandboxError::new("message")`; the compact `[...]` suffix is only added
/// when structured fields are present, matching Python's `__str__`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SandboxError {
    pub message: String,
    pub kind: ErrorKind,
    pub code: ErrorCode,
    pub backend: Option<String>,
    pub op: Option<String>,
    pub retryable: bool,
    pub outcome: ErrorOutcome,
    pub context: BTreeMap<String, serde_json::Value>,
    pub exit_code: Option<i32>,
    pub stdout: Option<String>,
    pub stderr: Option<String>,
    pub source: Option<String>,
}

impl SandboxError {
    pub fn new(message: impl Into<String>) -> Self {
        let kind = ErrorKind::Sandbox;
        Self {
            message: message.into(),
            kind,
            code: kind.default_code(),
            backend: None,
            op: None,
            retryable: kind.default_retryable(),
            outcome: ErrorOutcome::Failed,
            context: BTreeMap::new(),
            exit_code: None,
            stdout: None,
            stderr: None,
            source: None,
        }
    }

    pub fn with_kind(kind: ErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            code: kind.default_code(),
            retryable: kind.default_retryable(),
            ..Self::new(message)
        }
    }

    pub fn backend(mut self, backend: impl Into<String>) -> Self {
        self.backend = Some(backend.into());
        self
    }

    pub fn op(mut self, op: impl Into<String>) -> Self {
        self.op = Some(op.into());
        self
    }

    pub fn context(mut self, key: impl Into<String>, value: impl Serialize) -> Self {
        self.context.insert(
            key.into(),
            serde_json::to_value(value).unwrap_or(serde_json::Value::Null),
        );
        self
    }

    pub fn context_map(mut self, map: BTreeMap<String, serde_json::Value>) -> Self {
        self.context.extend(map);
        self
    }

    pub fn retryable(mut self, retryable: bool) -> Self {
        self.retryable = retryable;
        self
    }

    pub fn code(mut self, code: ErrorCode) -> Self {
        self.code = code;
        self
    }

    pub fn outcome(mut self, outcome: ErrorOutcome) -> Self {
        self.outcome = outcome;
        self
    }

    pub fn cause(mut self, source: impl Into<String>) -> Self {
        self.source = Some(source.into());
        self
    }

    /// Attach an underlying error's text as the cause, mirroring `raise ... from`.
    pub fn from_source(mut self, source: &(dyn std::error::Error + 'static)) -> Self {
        self.source = Some(source.to_string());
        self
    }

    pub fn command_failed(
        message: impl Into<String>,
        exit_code: Option<i32>,
        stdout: Option<String>,
        stderr: Option<String>,
    ) -> Self {
        let mut err = Self::with_kind(ErrorKind::CommandFailed, message);
        if let Some(code) = exit_code {
            err.context.insert("exit_code".into(), code.into());
        }
        err.exit_code = exit_code;
        err.stdout = stdout;
        err.stderr = stderr;
        err
    }

    pub fn is(&self, kind: ErrorKind) -> bool {
        self.kind == kind
    }
}

impl fmt::Display for SandboxError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut parts: Vec<String> = Vec::new();
        if let Some(backend) = &self.backend {
            parts.push(format!("backend={backend}"));
        }
        if let Some(op) = &self.op {
            parts.push(format!("op={op}"));
        }
        for (key, value) in &self.context {
            parts.push(format!("{key}={value}"));
        }
        if parts.is_empty() {
            return f.write_str(&self.message);
        }
        let mut head = format!("code={}", self.code);
        if self.retryable {
            head.push_str(", retryable");
        }
        write!(f, "{} [{head}; {}]", self.message, parts.join("; "))
    }
}

impl std::error::Error for SandboxError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        None
    }
}

pub type Result<T> = std::result::Result<T, SandboxError>;

/// Convenience constructors matching the Python exception classes.
pub mod constructors {
    use super::{ErrorKind, SandboxError};

    pub fn sandbox_error(msg: impl Into<String>) -> SandboxError {
        SandboxError::with_kind(ErrorKind::Sandbox, msg)
    }

    pub fn backend_not_installed(msg: impl Into<String>) -> SandboxError {
        SandboxError::with_kind(ErrorKind::BackendNotInstalled, msg)
    }
    pub fn config(msg: impl Into<String>) -> SandboxError {
        SandboxError::with_kind(ErrorKind::Configuration, msg)
    }
    pub fn creation(msg: impl Into<String>) -> SandboxError {
        SandboxError::with_kind(ErrorKind::Creation, msg)
    }
    pub fn execution(msg: impl Into<String>) -> SandboxError {
        SandboxError::with_kind(ErrorKind::Execution, msg)
    }
    pub fn feature(msg: impl Into<String>) -> SandboxError {
        SandboxError::with_kind(ErrorKind::FeatureNotSupported, msg)
    }
    pub fn not_found(msg: impl Into<String>) -> SandboxError {
        SandboxError::with_kind(ErrorKind::NotFound, msg)
    }
    pub fn timeout(msg: impl Into<String>) -> SandboxError {
        SandboxError::with_kind(ErrorKind::Timeout, msg)
    }
    pub fn connection(msg: impl Into<String>) -> SandboxError {
        SandboxError::with_kind(ErrorKind::Connection, msg)
    }
    pub fn workspace(msg: impl Into<String>) -> SandboxError {
        SandboxError::with_kind(ErrorKind::Workspace, msg)
    }
}
