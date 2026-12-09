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

    /// Whether the backend can delete a snapshot it created.
    fn supports_delete_snapshot(&self) -> bool {
        false
    }

    /// Best-effort snapshot removal used to clean up an unrecorded save.
    async fn delete_snapshot(&self, _snapshot_id: &str) -> Result<(), SandboxError> {
        Err(SandboxError::with_kind(
            sandbox::exceptions::ErrorKind::FeatureNotSupported,
            "Snapshot deletion is not supported.",
        ))
    }

    /// Dispose a known owned transport, with atomic custody fencing.
    ///
    /// Backends whose sessions are plain HTTP handles have nothing to release.
    fn release_transport(&self, _custody: Option<&Custody>, _unclaimed_only: bool) {}
}

/// Runtime factory used when no attachment adapter is bound.
///
/// `Sandbox(backend, **config)` is asynchronous in Rust, so the factory
/// returns a boxed future instead of a plain result.
pub type RuntimeFactory = Arc<
    dyn Fn(
            String,
            Value,
        )
            -> futures::future::BoxFuture<'static, Result<Arc<dyn SandboxRuntime>, SandboxError>>
        + Send
        + Sync,
>;

/// The stock factory: build an SDK `Sandbox` from the runtime config.
pub fn sdk_runtime_factory() -> RuntimeFactory {
    Arc::new(|backend: String, config: Value| {
        Box::pin(async move {
            let options = sandbox_options(&config)?;
            let sandbox = sandbox::Sandbox::create(&backend, options).await?;
            Ok(Arc::new(sandbox) as Arc<dyn SandboxRuntime>)
        })
    })
}

/// Translate control-plane runtime config into SDK sandbox options.
pub fn sandbox_options(config: &Value) -> Result<sandbox::sandbox::SandboxOptions, SandboxError> {
    use sandbox::exceptions::{ErrorKind, SandboxError};
    use sandbox::types::{NetworkMode, NetworkPolicy};

    let mut options = sandbox::sandbox::SandboxOptions::new();
    if let Some(preset) = config.get("preset").and_then(Value::as_str) {
        options.preset = Some(sandbox::presets::get_preset(preset)?);
    }
    options.cpu = config.get("cpu").and_then(Value::as_f64);
    options.memory_mb = config.get("memory_mb").and_then(Value::as_i64);
    options.disk_mb = config.get("disk_mb").and_then(Value::as_i64);
    options.gpu = config.get("gpu").and_then(Value::as_str).map(String::from);
    options.timeout_secs = config.get("timeout_secs").and_then(Value::as_i64);
    options.image = config
        .get("image")
        .and_then(Value::as_str)
        .map(String::from);
    options.dockerfile = config
        .get("dockerfile")
        .and_then(Value::as_str)
        .map(String::from);
    options.app_name = config
        .get("app_name")
        .and_then(Value::as_str)
        .map(String::from);
    options.template = config
        .get("template")
        .and_then(Value::as_str)
        .map(String::from);
    options.snapshot_id = config
        .get("snapshot_id")
        .and_then(Value::as_str)
        .map(String::from);
    options.workdir = config
        .get("workdir")
        .and_then(Value::as_str)
        .map(String::from);
    options.git_repo = config
        .get("git_repo")
        .and_then(Value::as_str)
        .map(String::from);
    options.git_ref = config
        .get("git_ref")
        .and_then(Value::as_str)
        .map(String::from);
    options.allow_internet = config.get("allow_internet").and_then(Value::as_bool);
    options.docker = config
        .get("docker")
        .map(|value| match value {
            Value::Bool(flag) => *flag,
            Value::Null => false,
            _ => true,
        })
        .unwrap_or(false);
    if let Some(env_vars) = config.get("env_vars").and_then(Value::as_object) {
        let mut map = std::collections::BTreeMap::new();
        for (key, value) in env_vars {
            map.insert(key.clone(), value.as_str().unwrap_or_default().to_string());
        }
        options.env_vars = Some(map);
    }
    if let Some(network) = config.get("network").filter(|value| !value.is_null()) {
        let mode = match network.get("mode").and_then(Value::as_str) {
            Some("none") => NetworkMode::None,
            Some("allowlist") => NetworkMode::Allowlist,
            Some("public") | None => NetworkMode::Public,
            Some(other) => {
                return Err(SandboxError::with_kind(
                    ErrorKind::Configuration,
                    format!("unsupported network mode: {other}"),
                ));
            }
        };
        options.network = Some(NetworkPolicy {
            mode,
            domains: string_items(network.get("domains")),
            cidrs: string_items(network.get("cidrs")),
        });
    }
    if let Some(labels) = config.get("labels").and_then(Value::as_object) {
        let mut map = std::collections::BTreeMap::new();
        for (key, value) in labels {
            map.insert(key.clone(), value.as_str().unwrap_or_default().to_string());
        }
        options.labels = Some(map);
    }
    if let Some(backend_options) = config.get("backend_options").and_then(Value::as_object) {
        options.backend_options = Some(backend_options.clone().into_iter().collect());
    }
    if config
        .as_object()
        .is_some_and(|map| map.contains_key("idle_timeout_secs"))
    {
        return Err(SandboxError::with_kind(
            ErrorKind::Configuration,
            "idle_timeout_secs is a control-plane setting.",
        ));
    }
    Ok(options)
}

fn string_items(value: Option<&Value>) -> Vec<String> {
    value
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(Value::as_str)
                .map(String::from)
                .collect()
        })
        .unwrap_or_default()
}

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
