//! Operations the control plane needs from a live sandbox.
//!
//! Mirrors the reference `SandboxRuntime` protocol so the service layer can be
//! unit-tested with a fake runtime and used with the real SDK `Sandbox`.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use async_trait::async_trait;
use sandbox::exceptions::SandboxError;
use sandbox::types::{
    AgentRunResult, ExposedPort, FileInfo, NetworkPolicy, SandboxResult, SandboxSessionState,
    SnapshotInfo, SnapshotKind,
};
use serde_json::Value;

/// Atomic test-and-set custody for a reusable transport (Modal-style client).
///
/// A rejected alias must never dispose another publication's transport, so the
/// claim is atomic rather than a cache-presence check.
#[derive(Debug, Default)]
pub struct Custody {
    claimed: AtomicBool,
}

impl Custody {
    pub fn new() -> Self {
        Self::default()
    }

    /// Claim custody; returns false when it is already claimed.
    pub fn claim(&self) -> bool {
        !self.claimed.swap(true, Ordering::SeqCst)
    }

    pub fn is_claimed(&self) -> bool {
        self.claimed.load(Ordering::SeqCst)
    }
}

/// Agent invocation options, matching the reference keyword arguments.
#[derive(Debug, Clone, Default)]
pub struct AgentOptions {
    pub harness: String,
    pub model: Option<String>,
    pub command: Option<String>,
    pub extra_args: Option<Vec<String>>,
    pub resume: bool,
}

/// Operations the control plane needs from a live sandbox.
#[async_trait]
pub trait SandboxRuntime: Send + Sync {
    fn backend_name(&self) -> &str;

    fn provider_resource_id(&self) -> Option<String>;

    fn provider_uid(&self) -> Option<String> {
        None
    }

    async fn execute_code(&self, code: &str, language: &str)
    -> Result<SandboxResult, SandboxError>;

    async fn execute_command(
        &self,
        command: &str,
        args: Option<&[String]>,
    ) -> Result<SandboxResult, SandboxError>;

    async fn run_agent(
        &self,
        prompt: &str,
        options: &AgentOptions,
    ) -> Result<AgentRunResult, SandboxError>;

    async fn set_network(&self, policy: &NetworkPolicy) -> Result<(), SandboxError>;

    fn estimate_compute_cost(&self, elapsed_secs: f64) -> f64;

    async fn destroy(&self) -> Result<(), SandboxError>;

    async fn resource_usage(&self) -> Value {
        Value::Object(serde_json::Map::new())
    }

    async fn list_files(&self, path: &str) -> Result<Vec<FileInfo>, SandboxError>;

    async fn read_file(&self, path: &str) -> Result<Vec<u8>, SandboxError>;

    async fn write_file(&self, path: &str, content: &[u8]) -> Result<(), SandboxError>;

    async fn expose_port(&self, port: i32) -> Result<ExposedPort, SandboxError>;

    async fn snapshot(&self, kind: Option<SnapshotKind>) -> Result<SnapshotInfo, SandboxError>;

    async fn suspend(&self) -> Result<(), SandboxError>;

    async fn wake(&self) -> Result<(), SandboxError>;

    fn session_state(&self) -> Result<SandboxSessionState, SandboxError>;

    /// Dispose a known owned transport, with atomic custody fencing.
    ///
    /// Backends whose sessions are plain HTTP handles have nothing to release.
    fn release_transport(&self, _custody: Option<&Custody>, _unclaimed_only: bool) {}
}

/// Runtime factory used when no attachment adapter is bound.
pub type RuntimeFactory =
    Arc<dyn Fn(&str, &Value) -> Result<Arc<dyn SandboxRuntime>, SandboxError> + Send + Sync>;

#[async_trait]
impl SandboxRuntime for sandbox::Sandbox {
    fn backend_name(&self) -> &str {
        sandbox::Sandbox::backend_name(self)
    }

    fn provider_resource_id(&self) -> Option<String> {
        sandbox::Sandbox::provider_resource_id(self)
    }

    async fn execute_code(
        &self,
        code: &str,
        language: &str,
    ) -> Result<SandboxResult, SandboxError> {
        sandbox::Sandbox::execute_code(self, code, language).await
    }

    async fn execute_command(
        &self,
        command: &str,
        args: Option<&[String]>,
    ) -> Result<SandboxResult, SandboxError> {
        sandbox::Sandbox::execute_command(self, command, args).await
    }

    async fn run_agent(
        &self,
        prompt: &str,
        options: &AgentOptions,
    ) -> Result<AgentRunResult, SandboxError> {
        sandbox::Sandbox::run_agent(
            self,
            prompt,
            options.command.as_deref(),
            &options.harness,
            options.model.as_deref(),
            options.extra_args.as_deref(),
            "json",
            options.resume,
        )
        .await
    }

    async fn set_network(&self, policy: &NetworkPolicy) -> Result<(), SandboxError> {
        sandbox::Sandbox::set_network(self, policy).await
    }

    fn estimate_compute_cost(&self, elapsed_secs: f64) -> f64 {
        sandbox::Sandbox::estimate_compute_cost(self, elapsed_secs)
    }

    async fn destroy(&self) -> Result<(), SandboxError> {
        sandbox::Sandbox::destroy(self).await
    }

    async fn resource_usage(&self) -> Value {
        match sandbox::Sandbox::resource_usage(self).await {
            Ok(usage) => Value::Object(usage.into_iter().collect()),
            Err(_) => Value::Object(serde_json::Map::new()),
        }
    }

    async fn list_files(&self, path: &str) -> Result<Vec<FileInfo>, SandboxError> {
        sandbox::Sandbox::list_files(self, path).await
    }

    async fn read_file(&self, path: &str) -> Result<Vec<u8>, SandboxError> {
        sandbox::Sandbox::read_file(self, path).await
    }

    async fn write_file(&self, path: &str, content: &[u8]) -> Result<(), SandboxError> {
        sandbox::Sandbox::write_file(self, path, content).await
    }

    async fn expose_port(&self, port: i32) -> Result<ExposedPort, SandboxError> {
        sandbox::Sandbox::expose_port(self, port).await
    }

    async fn snapshot(&self, kind: Option<SnapshotKind>) -> Result<SnapshotInfo, SandboxError> {
        sandbox::Sandbox::snapshot(self, kind).await
    }

    async fn suspend(&self) -> Result<(), SandboxError> {
        sandbox::Sandbox::suspend(self).await
    }

    async fn wake(&self) -> Result<(), SandboxError> {
        sandbox::Sandbox::wake(self).await
    }

    fn session_state(&self) -> Result<SandboxSessionState, SandboxError> {
        sandbox::Sandbox::session_state(self)
    }
}
