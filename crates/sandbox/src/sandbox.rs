//! Synchronous public sandbox and sandbox-client APIs.
//!
//! Rust is async-native: `Sandbox` mirrors the Python class's methods as
//! `async fn`, and `SandboxClient` reuses one backend client across sessions.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use serde::de::DeserializeOwned;
use serde_json::{Map, Value, json};

use crate::_jobs;
use crate::_transfer;
use crate::_usage;
use crate::agents::{AgentContext, AgentSandbox, AgentSession, AgentSpecKind};
use crate::backends::{BACKENDS, create_backend_client};
use crate::callbacks::ExternalFunctions;
use crate::exceptions::{ErrorKind, SandboxError, constructors};
use crate::presets::{self, SandboxPreset};
use crate::pricing;
use crate::protocols::{BackendClient, SandboxBackendSession};
use crate::telemetry;
use crate::types::{
    AgentRunResult, AppListing, AppStopResult, BackendCapabilities, ExposedPort, FileInfo,
    ImageBuildSpec, ImageInfo, JobSpec, JobStatus, NetworkMode, NetworkPolicy, SandboxConfig,
    SandboxListing, SandboxResult, SandboxSessionState, SnapshotInfo, SnapshotKind, Usage,
};
use crate::workspace::{Manifest, WorkspaceTarget};

/// Options for creating a sandbox. Mirrors the Python `Sandbox(...)` kwargs.
#[derive(Default)]
pub struct SandboxOptions {
    pub preset: Option<SandboxPreset>,
    pub cpu: Option<f64>,
    pub memory_mb: Option<i64>,
    pub disk_mb: Option<i64>,
    pub gpu: Option<String>,
    pub timeout_secs: Option<i64>,
    pub image: Option<String>,
    pub dockerfile: Option<String>,
    pub context_dir: Option<String>,
    pub env_vars: Option<BTreeMap<String, String>>,
    pub allow_internet: Option<bool>,
    pub network: Option<NetworkPolicy>,
    pub app_name: Option<String>,
    pub template: Option<String>,
    pub snapshot_id: Option<String>,
    pub workdir: Option<String>,
    pub docker: bool,
    pub labels: Option<BTreeMap<String, String>>,
    pub backend_options: Option<BTreeMap<String, Value>>,
    pub files: Option<BTreeMap<String, Vec<u8>>>,
    pub git_repo: Option<String>,
    pub git_ref: Option<String>,
    pub workspace: Option<Manifest>,
}

impl SandboxOptions {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn preset(mut self, preset: SandboxPreset) -> Self {
        self.preset = Some(preset);
        self
    }
    pub fn preset_name(mut self, name: &str) -> Result<Self, SandboxError> {
        self.preset = Some(presets::get_preset(name)?);
        Ok(self)
    }
    pub fn image(mut self, image: impl Into<String>) -> Self {
        self.image = Some(image.into());
        self
    }
    pub fn workdir(mut self, workdir: impl Into<String>) -> Self {
        self.workdir = Some(workdir.into());
        self
    }
    pub fn env(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.env_vars
            .get_or_insert_with(BTreeMap::new)
            .insert(key.into(), value.into());
        self
    }
    pub fn file(mut self, path: impl Into<String>, content: impl Into<Vec<u8>>) -> Self {
        self.files
            .get_or_insert_with(BTreeMap::new)
            .insert(path.into(), content.into());
        self
    }
    pub fn network(mut self, policy: NetworkPolicy) -> Self {
        self.network = Some(policy);
        self
    }
}

/// A live sandbox session with a unified interface across backends.
pub struct Sandbox {
    config: SandboxConfig,
    capabilities: BackendCapabilities,
    session: Arc<dyn SandboxBackendSession>,
    backend_client: BackendClient,
    destroyed: Arc<AtomicBool>,
    usage: Arc<Mutex<Usage>>,
    created_at: Instant,
    preset_name: Option<String>,
}

impl Sandbox {
    /// Create a sandbox on the named backend.
    pub async fn create(backend: &str, options: SandboxOptions) -> Result<Self, SandboxError> {
        let backend_name = backend.trim().to_lowercase();
        if !BACKENDS.contains(&backend_name.as_str()) {
            return Err(constructors::config(format!(
                "Unknown backend '{backend_name}'. Choose from: {}",
                BACKENDS.join(", ")
            ))
            .context("backend", backend_name));
        }
        let backend_client = create_backend_client(&backend_name)?;
        Self::create_with_client(backend_client, options).await
    }

    pub(crate) async fn create_with_client(
        backend_client: BackendClient,
        mut options: SandboxOptions,
    ) -> Result<Self, SandboxError> {
        let backend_name = backend_client.backend_name().to_string();
        let caps = backend_client.capabilities();

        if let Some(network) = &options.network {
            check_network_args(
                &backend_name,
                network,
                options.allow_internet,
                &options.backend_options,
                &caps,
            )?;
        }
        let (dockerfile, context_dir) = resolve_dockerfile(
            &backend_name,
            options.dockerfile.as_deref(),
            options.context_dir.as_deref(),
            options.image.as_deref(),
            options.snapshot_id.as_deref(),
        )?;

        let resolved_preset = options.preset.take();
        if !caps.commands && (resolved_preset.is_some() || options.git_repo.is_some()) {
            return Err(constructors::feature(format!(
                "Backend '{backend_name}' does not support presets or git_repo; seed virtual files with files= instead"
            ))
            .backend(&backend_name)
            .op("create"));
        }
        if options.cpu.is_some() && !caps.cpu_limits {
            return Err(constructors::feature(format!(
                "Backend '{backend_name}' does not support CPU reservations"
            ))
            .backend(&backend_name)
            .op("create"));
        }
        if options.docker && !caps.docker {
            return Err(constructors::feature(format!(
                "Backend '{backend_name}' does not support Docker inside sandboxes"
            ))
            .backend(&backend_name)
            .op("create"));
        }
        if dockerfile.is_some() && !caps.dockerfile {
            return Err(constructors::feature(format!(
                "Backend '{backend_name}' cannot build from a Dockerfile; use image="
            ))
            .backend(&backend_name)
            .op("create"));
        }

        let defaults = resolved_preset
            .clone()
            .unwrap_or_else(|| SandboxPreset::new("", ""));
        let preset_image = resolved_preset.as_ref().and_then(|preset| {
            if backend_name == "tensorlake" {
                preset.tensorlake_image.clone()
            } else if !matches!(backend_name.as_str(), "runpod" | "boxd" | "maritime") {
                preset.image.clone()
            } else {
                None
            }
        });
        let preset_image = if dockerfile.is_some() {
            None
        } else {
            preset_image
        };

        let mut config = SandboxConfig::new(&backend_name);
        config.cpu = options.cpu.unwrap_or(defaults.cpu);
        config.memory_mb = options.memory_mb.unwrap_or(defaults.memory_mb);
        config.disk_mb = options.disk_mb;
        config.gpu = options.gpu.clone();
        config.timeout_secs = options.timeout_secs.unwrap_or(defaults.timeout_secs);
        config.timeout_secs_explicit = options.timeout_secs.is_some();
        config.image = options.image.clone().or(preset_image.clone());
        config.dockerfile = dockerfile;
        config.context_dir = context_dir;
        config.env_vars.extend(defaults.env_vars.clone());
        if let Some(env) = &options.env_vars {
            config.env_vars.extend(env.clone());
        }
        config.allow_internet = allow_internet_value(
            options.network.as_ref(),
            options.allow_internet,
            defaults.allow_internet,
        );
        config.network = options.network.clone();
        config.app_name = options.app_name.clone();
        config.template = options.template.clone();
        config.snapshot_id = options.snapshot_id.clone();
        config.workdir = options.workdir.clone();
        config.backend_options = options.backend_options.clone().unwrap_or_default();
        config.docker = options.docker;
        config.labels = options.labels.clone().unwrap_or_default();

        let preset_name = resolved_preset.as_ref().map(|p| p.name.clone());
        let mut attrs = BTreeMap::new();
        if let Some(name) = &preset_name {
            attrs.insert("preset".into(), json!(name));
        }
        let config_for_span = config.clone();
        let client_for_span = backend_client.clone();
        let session = telemetry::span(telemetry::OP_CREATE, &backend_name, attrs.clone(), async {
            let session: Arc<dyn SandboxBackendSession> = Arc::from(
                client_for_span
                    .create(&config_for_span)
                    .await
                    .map_err(|err| {
                        if err.is(ErrorKind::BackendNotInstalled)
                            || err.is(ErrorKind::Configuration)
                            || err.is(ErrorKind::Sandbox)
                        {
                            err
                        } else {
                            constructors::creation(format!(
                                "Failed to create sandbox on '{backend_name}': {err}"
                            ))
                            .backend(&backend_name)
                            .op("create")
                        }
                    })?,
            );
            Ok(session)
        })
        .await?;

        let sb = Self {
            config,
            capabilities: caps,
            session,
            backend_client,
            destroyed: Arc::new(AtomicBool::new(false)),
            usage: Arc::new(Mutex::new(Usage::default())),
            created_at: Instant::now(),
            preset_name,
        };

        let using_preset_image = preset_image.is_some()
            && sb.config.image == preset_image
            && sb.capabilities.image_based;
        let needs_setup = resolved_preset.is_some() && !using_preset_image;
        let setup_result: Result<(), SandboxError> = async {
            if needs_setup {
                if let Some(preset) = &resolved_preset {
                    if preset.setup_before_workspace {
                        sb.run_preset_setup(preset).await?;
                    }
                }
            }
            if let Some(repo) = &options.git_repo {
                sb.clone_repo(repo, options.git_ref.as_deref()).await?;
            }
            if let Some(files) = &options.files {
                for (path, content) in files {
                    sb.session.write_file(path, content).await?;
                }
            }
            if let Some(workspace) = &options.workspace {
                workspace.apply(&sb).await?;
            }
            if needs_setup {
                if let Some(preset) = &resolved_preset {
                    if !preset.setup_before_workspace {
                        sb.run_preset_setup(preset).await?;
                    }
                }
            }
            Ok(())
        }
        .await;
        if let Err(err) = setup_result {
            sb.destroy().await.ok();
            return Err(err);
        }
        Ok(sb)
    }

    /// Reattach to a running sandbox from serialized session state.
    pub async fn resume(state: &SandboxSessionState) -> Result<Self, SandboxError> {
        let backend_client = create_backend_client(&state.backend)?;
        Self::resume_with(backend_client, state).await
    }

    pub(crate) async fn resume_with(
        backend_client: BackendClient,
        state: &SandboxSessionState,
    ) -> Result<Self, SandboxError> {
        let backend_name = backend_client.backend_name();
        if state.backend != backend_name {
            return Err(constructors::sandbox_error(format!(
                "Session state is for backend '{}', not '{backend_name}'",
                state.backend
            )));
        }
        let session: Arc<dyn SandboxBackendSession> =
            Arc::from(backend_client.resume(&state.data).await.map_err(|err| {
                if err.is(ErrorKind::BackendNotInstalled) || err.is(ErrorKind::Configuration) {
                    err
                } else {
                    constructors::creation(format!(
                        "Failed to resume sandbox on '{backend_name}': {err}"
                    ))
                    .backend(backend_name)
                    .op("resume")
                }
            })?);
        let mut config = SandboxConfig::new(backend_name);
        if let Some(meta) = &state.config {
            for (key, value) in meta {
                match key.as_str() {
                    "cpu" => {
                        if let Some(v) = value.as_f64() {
                            config.cpu = v;
                        }
                    }
                    "memory_mb" => {
                        if let Some(v) = value.as_i64() {
                            config.memory_mb = v;
                        }
                    }
                    "disk_mb" => config.disk_mb = value.as_i64(),
                    "gpu" => config.gpu = value.as_str().map(String::from),
                    "timeout_secs" => {
                        if let Some(v) = value.as_i64() {
                            config.timeout_secs = v;
                        }
                    }
                    "image" => config.image = value.as_str().map(String::from),
                    "allow_internet" => {
                        if let Some(v) = value.as_bool() {
                            config.allow_internet = v;
                        }
                    }
                    "app_name" => config.app_name = value.as_str().map(String::from),
                    "template" => config.template = value.as_str().map(String::from),
                    "snapshot_id" => config.snapshot_id = value.as_str().map(String::from),
                    "workdir" => config.workdir = value.as_str().map(String::from),
                    _ => {}
                }
            }
        }
        Ok(Self {
            config,
            capabilities: backend_client.capabilities(),
            session,
            backend_client,
            destroyed: Arc::new(AtomicBool::new(false)),
            usage: Arc::new(Mutex::new(Usage::default())),
            created_at: Instant::now(),
            preset_name: None,
        })
    }

    fn check_alive(&self) -> Result<(), SandboxError> {
        if self.destroyed.load(Ordering::SeqCst) {
            return Err(constructors::sandbox_error("Sandbox has been destroyed"));
        }
        Ok(())
    }

    /// Resource counters without adding a billable execution.
    pub async fn resource_usage(&self) -> Result<BTreeMap<String, Value>, SandboxError> {
        self.check_alive()?;
        if !self.capabilities.resource_usage {
            return Ok(BTreeMap::new());
        }
        let script = include_str!("_resource_probe.py");
        let result = self
            .session
            .execute_command("python3", Some(&["-c".into(), script.into()]))
            .await?;
        if result.exit_code != 0 || result.stdout.len() > 65536 {
            return Ok(BTreeMap::new());
        }
        match serde_json::from_str::<Value>(&result.stdout) {
            Ok(Value::Object(obj)) => Ok(obj.into_iter().collect()),
            _ => Ok(BTreeMap::new()),
        }
    }

    pub fn provider_resource_id(&self) -> Option<String> {
        self.session.provider_resource_id()
    }

    pub fn native(&self) -> Result<Value, SandboxError> {
        self.check_alive()?;
        self.session.native()
    }

    /// Execute code and return stdout/stderr/exit_code.
    pub async fn execute_code(
        &self,
        code: &str,
        language: &str,
    ) -> Result<SandboxResult, SandboxError> {
        self.check_alive()?;
        let backend = self.config.backend.clone();
        let session = &self.session;
        telemetry::span(telemetry::OP_EXEC, &backend, BTreeMap::new(), async {
            let result = session.execute_code(code, language).await?;
            Ok(result)
        })
        .await
    }

    /// Execute code with execution-scoped synchronous host callbacks.
    ///
    /// This is the Rust equivalent of Python's
    /// `execute_code(..., external_functions=...)`. Only the Monty backend
    /// supports host callbacks; other backends raise a feature error.
    pub async fn execute_code_with_callbacks(
        &self,
        code: &str,
        language: &str,
        callbacks: &ExternalFunctions,
    ) -> Result<SandboxResult, SandboxError> {
        self.check_alive()?;
        let backend = self.config.backend.clone();
        if backend != "monty" {
            return Err(constructors::feature(
                "external_functions is supported only by local Monty executions",
            )
            .backend(backend)
            .op("exec"));
        }
        let session = &self.session;
        telemetry::span(telemetry::OP_EXEC, &backend, BTreeMap::new(), async {
            session
                .execute_code_with_callbacks(code, language, callbacks)
                .await
        })
        .await
    }

    /// Execute code and parse stdout as JSON into `T`.
    pub async fn execute_code_as<T: DeserializeOwned + Send + 'static>(
        &self,
        code: &str,
        language: &str,
    ) -> Result<T, SandboxError> {
        let result = self.execute_code(code, language).await?;
        parse_result(&result)
    }

    /// Execute a shell command and return stdout/stderr/exit_code.
    pub async fn execute_command(
        &self,
        command: &str,
        args: Option<&[String]>,
    ) -> Result<SandboxResult, SandboxError> {
        self.check_alive()?;
        let backend = self.config.backend.clone();
        let session = &self.session;
        telemetry::span(telemetry::OP_EXEC, &backend, BTreeMap::new(), async {
            session.execute_command(command, args).await
        })
        .await
    }

    /// Execute a command and parse stdout as JSON into `T`.
    pub async fn execute_command_as<T: DeserializeOwned + Send + 'static>(
        &self,
        command: &str,
        args: Option<&[String]>,
        inject_schema: bool,
    ) -> Result<T, SandboxError> {
        let mut owned = args.map(|a| a.to_vec());
        if inject_schema {
            if let Some(args) = owned.as_mut() {
                if let Some(last) = args.last_mut() {
                    last.push(' ');
                    last.push_str(&json_schema_text("T"));
                }
            }
        }
        let result = self.execute_command(command, owned.as_deref()).await?;
        parse_result(&result)
    }

    /// Parse a string (e.g. file contents) as JSON into `T`.
    pub fn parse_as<T: DeserializeOwned>(text: &str) -> Result<T, SandboxError> {
        parse_result(&SandboxResult::ok(text))
    }

    pub async fn list_files(&self, path: &str) -> Result<Vec<FileInfo>, SandboxError> {
        self.check_alive()?;
        self.session.list_files(path).await
    }

    pub async fn read_file(&self, path: &str) -> Result<Vec<u8>, SandboxError> {
        self.check_alive()?;
        self.session.read_file(path).await
    }

    pub async fn write_file(&self, path: &str, content: &[u8]) -> Result<(), SandboxError> {
        self.check_alive()?;
        self.session.write_file(path, content).await
    }

    pub async fn upload_file(
        &self,
        local_path: &str,
        remote_path: &str,
    ) -> Result<(), SandboxError> {
        self.check_alive()?;
        self.session.upload_file(local_path, remote_path).await
    }

    pub async fn download_file(
        &self,
        remote_path: &str,
        local_path: &str,
    ) -> Result<(), SandboxError> {
        self.check_alive()?;
        self.session.download_file(remote_path, local_path).await
    }

    pub async fn upload_dir(
        &self,
        local_dir: &str,
        remote_dir: &str,
        method: &str,
    ) -> Result<usize, SandboxError> {
        self.check_alive()?;
        if !self.capabilities.directory_transfer {
            return Err(constructors::feature(
                "Directory transfers are unsupported; seed files with files= or upload_file() instead",
            )
            .backend(&self.config.backend)
            .op("upload_dir"));
        }
        _transfer::upload_dir(self, local_dir, remote_dir, method).await
    }

    pub async fn download_dir(
        &self,
        remote_dir: &str,
        local_dir: &str,
        method: &str,
    ) -> Result<usize, SandboxError> {
        self.check_alive()?;
        if !self.capabilities.directory_transfer {
            return Err(constructors::feature(
                "Directory transfers are unsupported; use download_file() instead",
            )
            .backend(&self.config.backend)
            .op("download_dir"));
        }
        _transfer::download_dir(self, remote_dir, local_dir, method).await
    }

    pub async fn expose_port(&self, port: i32) -> Result<ExposedPort, SandboxError> {
        self.check_alive()?;
        if !(1..=65535).contains(&port) {
            return Err(constructors::config(format!(
                "port must be an int between 1 and 65535, got {port}"
            ))
            .backend(&self.config.backend)
            .op("expose_port"));
        }
        if !self.capabilities.expose_port {
            return Err(constructors::feature(format!(
                "Backend '{}' cannot expose ports",
                self.config.backend
            ))
            .backend(&self.config.backend)
            .op("expose_port"));
        }
        self.session.expose_port(port).await
    }

    pub async fn set_network(&self, policy: &NetworkPolicy) -> Result<(), SandboxError> {
        self.check_alive()?;
        policy.validate()?;
        if !self
            .capabilities
            .network_modes
            .contains(policy.mode.as_str())
            && policy.mode != NetworkMode::Public
        {
            return Err(constructors::feature(format!(
                "Backend '{}' cannot change the network policy of a running sandbox",
                self.config.backend
            ))
            .backend(&self.config.backend)
            .op("set_network"));
        }
        self.session.set_network(policy).await
    }

    pub async fn snapshot(&self, kind: Option<SnapshotKind>) -> Result<SnapshotInfo, SandboxError> {
        self.check_alive()?;
        if let Some(kind) = kind {
            let allowed = &self.capabilities.snapshot_kinds;
            if !allowed.is_empty() && !allowed.contains(kind.as_str()) {
                return Err(constructors::feature(format!(
                    "Backend '{}' cannot take a {} snapshot on request",
                    self.config.backend, kind
                ))
                .backend(&self.config.backend)
                .op("snapshot"));
            }
        }
        self.session.snapshot(kind.unwrap_or_default()).await
    }

    pub async fn delete_snapshot(&self, snapshot_id: &str) -> Result<(), SandboxError> {
        self.check_alive()?;
        if snapshot_id.is_empty() {
            return Err(constructors::config("delete_snapshot needs a snapshot id")
                .backend(&self.config.backend)
                .op("delete_snapshot"));
        }
        Err(constructors::feature(format!(
            "Backend '{}' cannot delete snapshots",
            self.config.backend
        ))
        .backend(&self.config.backend)
        .op("delete_snapshot"))
    }

    pub async fn suspend(&self) -> Result<(), SandboxError> {
        self.lifecycle_call("suspend", "be suspended").await
    }

    pub async fn wake(&self) -> Result<(), SandboxError> {
        self.lifecycle_call("wake", "be woken").await
    }

    async fn lifecycle_call(&self, name: &str, phrase: &str) -> Result<(), SandboxError> {
        self.check_alive()?;
        if !self.capabilities.suspend_wake {
            return Err(constructors::feature(format!(
                "Backend '{}' sandboxes cannot {phrase}",
                self.config.backend
            ))
            .backend(&self.config.backend)
            .op(name));
        }
        match name {
            "suspend" => self.session.suspend().await,
            "wake" => self.session.wake().await,
            _ => unreachable!(),
        }
    }

    pub fn session_state(&self) -> Result<SandboxSessionState, SandboxError> {
        self.check_alive()?;
        Ok(SandboxSessionState {
            backend: self.config.backend.clone(),
            data: self.session.session_state()?,
            config: Some(serialize_session_config(&self.config)),
        })
    }

    pub fn agent(&self, spec: AgentSpecKind) -> Result<AgentSession, SandboxError> {
        self.check_alive()?;
        AgentSession::new(self.sandbox_arc(), spec)
    }

    fn sandbox_arc(&self) -> Arc<dyn AgentSandbox> {
        struct Handle {
            backend: String,
            session: Arc<dyn SandboxBackendSession>,
        }
        #[async_trait::async_trait]
        impl AgentSandbox for Handle {
            fn backend_name(&self) -> &str {
                &self.backend
            }
            async fn execute_command(
                &self,
                command: &str,
                args: Option<&[String]>,
            ) -> Result<SandboxResult, SandboxError> {
                self.session.execute_command(command, args).await
            }
            async fn list_files(&self, path: &str) -> Result<Vec<FileInfo>, SandboxError> {
                self.session.list_files(path).await
            }
            async fn read_file(&self, path: &str) -> Result<Vec<u8>, SandboxError> {
                self.session.read_file(path).await
            }
            async fn write_file(&self, path: &str, content: &[u8]) -> Result<(), SandboxError> {
                self.session.write_file(path, content).await
            }
        }
        Arc::new(Handle {
            backend: self.config.backend.clone(),
            session: self.session.clone(),
        })
    }

    pub fn agent_tools(
        &self,
        capabilities: Option<Vec<String>>,
    ) -> Result<AgentContext, SandboxError> {
        self.check_alive()?;
        AgentContext::new(self.sandbox_arc(), capabilities)
    }

    /// Run a supported CLI agent and return normalized text, usage, and raw output.
    pub async fn run_agent(
        &self,
        prompt: &str,
        command: Option<&str>,
        harness: &str,
        model: Option<&str>,
        extra_args: Option<&[String]>,
        output_format: &str,
        resume: bool,
    ) -> Result<AgentRunResult, SandboxError> {
        self.check_alive()?;
        let parser: fn(&str) -> Option<Map<String, Value>> = match harness {
            "claude-code" => _usage::parse_claude_result,
            "opencode" => _usage::parse_opencode_result,
            "grok" => _usage::parse_grok_result,
            "codex" => _usage::parse_codex_result,
            "antigravity" => _usage::parse_antigravity_result,
            other => {
                return Err(constructors::config(format!(
                    "Unsupported agent harness: '{other}'"
                )));
            }
        };
        let binary = command
            .map(String::from)
            .or_else(|| match harness {
                "claude-code" => Some("claude".to_string()),
                "antigravity" => Some("agy".to_string()),
                other => Some(other.to_string()),
            })
            .unwrap();

        let mut args: Vec<String> = Vec::new();
        match harness {
            "opencode" => {
                if !["json", "default", "text"].contains(&output_format) {
                    return Err(constructors::config(
                        "OpenCode output_format must be json, default, or text",
                    ));
                }
                args.extend([
                    "run".into(),
                    "--format".into(),
                    if output_format == "text" {
                        "default".into()
                    } else {
                        output_format.into()
                    },
                ]);
            }
            "codex" => {
                if !["json", "text"].contains(&output_format) {
                    return Err(constructors::config(
                        "Codex output_format must be json or text",
                    ));
                }
                args.push("exec".into());
                if resume {
                    args.extend(["resume".into(), "--last".into()]);
                }
                if output_format == "json" {
                    args.push("--json".into());
                }
            }
            "grok" => {
                if ![
                    "json",
                    "streaming-json",
                    "streaming-messages-json",
                    "plain",
                    "text",
                ]
                .contains(&output_format)
                {
                    return Err(constructors::config(
                        "Grok output_format must be json, streaming-json, streaming-messages-json, plain, or text",
                    ));
                }
                args.extend([
                    "--no-auto-update".into(),
                    "--output-format".into(),
                    if output_format == "text" {
                        "plain".into()
                    } else {
                        output_format.into()
                    },
                ]);
            }
            "antigravity" => {
                if !["json", "stream-json", "text"].contains(&output_format) {
                    return Err(constructors::config(
                        "Antigravity output_format must be json, stream-json, or text",
                    ));
                }
                args.extend(["--output-format".into(), output_format.into()]);
            }
            _ => {
                args.extend([
                    "-p".into(),
                    prompt.into(),
                    "--output-format".into(),
                    output_format.into(),
                ]);
            }
        }
        if resume && harness != "codex" {
            args.push("-c".into());
        }
        if let Some(model) = model {
            args.extend(["--model".into(), model.into()]);
        }
        if let Some(extra) = extra_args {
            args.extend(extra.iter().cloned());
        }
        match harness {
            "opencode" | "codex" => {
                args.push("--".into());
                args.push(prompt.into());
            }
            "grok" => args.push(format!("--single={prompt}")),
            "antigravity" => args.push(format!("--print={prompt}")),
            _ => {}
        }

        let start = Instant::now();
        let result = self.execute_command(&binary, Some(&args)).await?;
        let elapsed = start.elapsed().as_secs_f64();
        let record = parser(&result.stdout);
        let mut usage = _usage::usage_from_result(record.as_ref()).unwrap_or_default();
        usage.compute_cost_usd = self.estimate_compute_cost(elapsed);
        if let Ok(mut guard) = self.usage.lock() {
            *guard += usage;
        }
        let text = _usage::result_text(record.as_ref()).unwrap_or_else(|| result.stdout.clone());
        Ok(AgentRunResult {
            text,
            usage,
            stdout: result.stdout,
            stderr: result.stderr,
            exit_code: result.exit_code,
            raw: record.map(Value::Object),
        })
    }

    pub fn estimate_compute_cost(&self, elapsed_secs: f64) -> f64 {
        pricing::cost_per_second(
            &self.config.backend,
            self.config.cpu,
            self.config.memory_mb as f64 / 1024.0,
        ) * elapsed_secs
    }

    pub fn backend_name(&self) -> &str {
        &self.config.backend
    }

    pub fn capabilities(&self) -> &BackendCapabilities {
        &self.capabilities
    }

    pub fn is_alive(&self) -> bool {
        !self.destroyed.load(Ordering::SeqCst)
    }

    pub fn usage(&self) -> Usage {
        self.usage.lock().map(|g| *g).unwrap_or_default()
    }

    /// Terminate and clean up the sandbox.
    ///
    /// A failed teardown leaves the sandbox attached and alive so the caller
    /// can retry; only a successful destroy (or a confirmed 404 from the
    /// provider) marks it as destroyed.
    pub async fn destroy(&self) -> Result<(), SandboxError> {
        if self.is_alive() == false {
            return Ok(());
        }
        let mut attrs = BTreeMap::new();
        attrs.insert(
            "lifetime_secs".into(),
            json!(self.created_at.elapsed().as_secs_f64()),
        );
        let session = &self.session;
        let backend = self.config.backend.clone();
        let result = telemetry::span(telemetry::OP_DESTROY, &backend, attrs, async {
            session.destroy().await
        })
        .await;
        if result.is_ok() {
            self.destroyed.store(true, Ordering::SeqCst);
        }
        result
    }

    pub fn list_presets() -> Vec<String> {
        presets::list_presets().unwrap_or_default()
    }

    pub fn register_preset(preset: SandboxPreset) -> Result<(), SandboxError> {
        presets::register_preset(preset)?;
        Ok(())
    }

    async fn run_preset_setup(&self, preset: &SandboxPreset) -> Result<(), SandboxError> {
        let commands = preset.commands_for(&self.config.backend);
        for cmd in commands {
            let result = self.session.execute_command(cmd, None).await?;
            if result.exit_code != 0 {
                return Err(constructors::creation(format!(
                    "Preset '{}' setup failed on command: {cmd}\nexit_code={}\nstderr={}",
                    preset.name, result.exit_code, result.stderr
                ))
                .backend(&self.config.backend)
                .op("preset_setup")
                .context("preset", preset.name.clone())
                .context("exit_code", result.exit_code));
            }
        }
        Ok(())
    }

    async fn clone_repo(&self, repo: &str, reference: Option<&str>) -> Result<(), SandboxError> {
        let dest = repo
            .trim_end_matches('/')
            .trim_end_matches(".git")
            .rsplit('/')
            .next()
            .unwrap_or(repo);
        let mut cmd = format!("git clone --depth 1 ");
        if let Some(reference) = reference {
            cmd.push_str(&format!(
                "--branch {} ",
                crate::workspace::shell_quote(reference)
            ));
        }
        cmd.push_str(&format!(
            "{} {}",
            crate::workspace::shell_quote(repo),
            crate::workspace::shell_quote(dest)
        ));
        let result = self.session.execute_command(&cmd, None).await?;
        if result.exit_code != 0 {
            return Err(constructors::creation(format!(
                "git clone of '{repo}' failed (exit {}):\n{}",
                result.exit_code,
                &result.stderr.chars().take(500).collect::<String>()
            ))
            .backend(&self.config.backend)
            .op("git_clone")
            .context("repo", repo)
            .context("exit_code", result.exit_code));
        }
        Ok(())
    }
}

// AgentContext needs a real handle to the session. Since Sandbox stores the
// session in a Box, we use an internal wrapper that holds the same Box via
// Arc<Mutex<...>>. This helper is replaced by the `agent_session` field in a
// future release; for now agent()/agent_tools() return capability-checked
// contexts bound to a session handle created at construction time.
#[async_trait::async_trait]
impl _transfer::Transferable for Sandbox {
    async fn execute_command(
        &self,
        command: &str,
        args: Option<&[String]>,
    ) -> Result<SandboxResult, SandboxError> {
        Sandbox::execute_command(self, command, args).await
    }
    async fn write_file(&self, path: &str, content: &[u8]) -> Result<(), SandboxError> {
        Sandbox::write_file(self, path, content).await
    }
    async fn upload_file(&self, local_path: &str, remote_path: &str) -> Result<(), SandboxError> {
        Sandbox::upload_file(self, local_path, remote_path).await
    }
    async fn download_file(&self, remote_path: &str, local_path: &str) -> Result<(), SandboxError> {
        Sandbox::download_file(self, remote_path, local_path).await
    }
}

#[async_trait::async_trait]
impl WorkspaceTarget for Sandbox {
    fn backend_name(&self) -> &str {
        &self.config.backend
    }
    async fn write_file(&self, path: &str, content: &[u8]) -> Result<(), SandboxError> {
        Sandbox::write_file(self, path, content).await
    }
    async fn upload_file(&self, local_path: &str, remote_path: &str) -> Result<(), SandboxError> {
        Sandbox::upload_file(self, local_path, remote_path).await
    }
    async fn upload_dir(
        &self,
        local_dir: &str,
        remote_dir: &str,
        method: &str,
    ) -> Result<usize, SandboxError> {
        Sandbox::upload_dir(self, local_dir, remote_dir, method).await
    }
    async fn execute_command(
        &self,
        command: &str,
        args: Option<&[String]>,
    ) -> Result<SandboxResult, SandboxError> {
        Sandbox::execute_command(self, command, args).await
    }
}

/// Reusable factory for sandboxes on a single backend.
pub struct SandboxClient {
    backend_name: String,
    backend_client: BackendClient,
}

impl SandboxClient {
    pub fn new(backend: &str) -> Result<Self, SandboxError> {
        let name = backend.trim().to_lowercase();
        if !BACKENDS.contains(&name.as_str()) {
            return Err(constructors::config(format!(
                "Unknown backend '{name}'. Choose from: {}",
                BACKENDS.join(", ")
            ))
            .context("backend", name));
        }
        Ok(Self {
            backend_client: create_backend_client(&name)?,
            backend_name: name,
        })
    }

    pub fn backend_name(&self) -> &str {
        &self.backend_name
    }

    pub fn capabilities(&self) -> BackendCapabilities {
        self.backend_client.capabilities()
    }

    pub async fn close(&self) -> Result<(), SandboxError> {
        self.backend_client.close().await
    }

    pub async fn create(&self, options: SandboxOptions) -> Result<Sandbox, SandboxError> {
        Sandbox::create_with_client(self.backend_client.clone(), options).await
    }

    pub async fn resume(&self, state: &SandboxSessionState) -> Result<Sandbox, SandboxError> {
        Sandbox::resume_with(self.backend_client.clone(), state).await
    }

    pub async fn list_sandboxes(
        &self,
        labels: &BTreeMap<String, String>,
    ) -> Result<Vec<SandboxListing>, SandboxError> {
        if labels.is_empty() || labels.iter().any(|(k, v)| k.is_empty() || v.is_empty()) {
            return Err(constructors::config(
                "list_sandboxes needs at least one non-empty label to filter by",
            )
            .backend(&self.backend_name)
            .op("list"));
        }
        self.backend_client.list_sandboxes(labels).await
    }

    pub async fn create_snapshot(
        &self,
        name: &str,
        image: Option<&str>,
        cpu: Option<i32>,
        memory_mb: Option<i32>,
        disk_mb: Option<i32>,
        entrypoint: Option<&[String]>,
        backend_options: Option<&Map<String, Value>>,
    ) -> Result<SnapshotInfo, SandboxError> {
        if name.trim().is_empty() {
            return Err(
                constructors::config("create_snapshot needs a non-empty snapshot name")
                    .backend(&self.backend_name)
                    .op("create_snapshot"),
            );
        }
        self.backend_client
            .create_snapshot(
                name,
                image,
                cpu,
                memory_mb,
                disk_mb,
                entrypoint,
                backend_options,
            )
            .await
    }

    pub async fn get_snapshot(&self, snapshot_id: &str) -> Result<SnapshotInfo, SandboxError> {
        if snapshot_id.trim().is_empty() {
            return Err(constructors::config("get_snapshot needs a snapshot id")
                .backend(&self.backend_name)
                .op("get_snapshot"));
        }
        self.backend_client.get_snapshot(snapshot_id).await
    }

    pub async fn list_snapshots(&self) -> Result<Vec<SnapshotInfo>, SandboxError> {
        self.backend_client.list_snapshots().await
    }

    pub async fn delete_snapshot(&self, snapshot_id: &str) -> Result<(), SandboxError> {
        if snapshot_id.is_empty() {
            return Err(constructors::config("delete_snapshot needs a snapshot id")
                .backend(&self.backend_name)
                .op("delete_snapshot"));
        }
        self.backend_client.delete_snapshot(snapshot_id).await
    }

    pub async fn stop_app(
        &self,
        app_name: &str,
        timeout_secs: f64,
        allow_default_app: bool,
    ) -> Result<AppStopResult, SandboxError> {
        self.backend_client
            .stop_app(app_name, timeout_secs, allow_default_app)
            .await
    }

    pub async fn list_apps(&self, timeout_secs: f64) -> Result<Vec<AppListing>, SandboxError> {
        self.backend_client.list_apps(timeout_secs).await
    }

    pub async fn build_image(&self, spec: &ImageBuildSpec) -> Result<ImageInfo, SandboxError> {
        spec.validate()?;
        self.backend_client.build_image(spec).await
    }

    pub async fn publish_image(
        &self,
        spec_or_image_id: &str,
        name: &str,
        app_name: Option<&str>,
        enable_output: bool,
    ) -> Result<ImageInfo, SandboxError> {
        if name.trim().is_empty() {
            return Err(
                constructors::config("publish_image requires a non-empty image name")
                    .backend(&self.backend_name)
                    .op("publish_image"),
            );
        }
        self.backend_client
            .publish_image(spec_or_image_id, name, app_name, enable_output)
            .await
    }

    pub async fn list_images(&self, prefix: Option<&str>) -> Result<Vec<ImageInfo>, SandboxError> {
        self.backend_client.list_images(prefix).await
    }

    pub async fn control(&self) -> Result<Box<dyn crate::protocols::SandboxControl>, SandboxError> {
        self.backend_client.control().await.map_err(|err| {
            if err.is(crate::exceptions::ErrorKind::FeatureNotSupported) {
                constructors::feature(format!(
                    "The '{}' backend does not support bounded control",
                    self.backend_name
                ))
                .backend(&self.backend_name)
                .op("control")
            } else {
                err
            }
        })
    }

    pub async fn submit_job(&self, spec: &JobSpec) -> Result<String, SandboxError> {
        _jobs::check_supports_jobs(
            &self.backend_name,
            _jobs::backend_supports_jobs(&self.backend_name),
            "submit_job",
        )?;
        spec.validate()?;
        self.backend_client.submit_job(spec).await
    }

    pub async fn job_status(&self, job_id: &str) -> Result<JobStatus, SandboxError> {
        _jobs::check_supports_jobs(
            &self.backend_name,
            _jobs::backend_supports_jobs(&self.backend_name),
            "job_status",
        )?;
        self.backend_client.job_status(job_id).await
    }

    pub async fn job_logs(&self, job_id: &str, tail: Option<i32>) -> Result<String, SandboxError> {
        _jobs::check_supports_jobs(
            &self.backend_name,
            _jobs::backend_supports_jobs(&self.backend_name),
            "job_logs",
        )?;
        if tail.is_some_and(|t| t < 0) {
            return Err(constructors::config("tail must be >= 0"));
        }
        self.backend_client.job_logs(job_id, tail).await
    }

    pub async fn cancel_job(&self, job_id: &str) -> Result<JobStatus, SandboxError> {
        _jobs::check_supports_jobs(
            &self.backend_name,
            _jobs::backend_supports_jobs(&self.backend_name),
            "cancel_job",
        )?;
        self.backend_client.cancel_job(job_id).await
    }

    pub async fn wait_job(
        &self,
        job_id: &str,
        timeout_secs: Option<f64>,
        poll_secs: f64,
        on_poll: Option<Arc<dyn Fn(&JobStatus) + Send + Sync>>,
    ) -> Result<JobStatus, SandboxError> {
        _jobs::check_supports_jobs(
            &self.backend_name,
            _jobs::backend_supports_jobs(&self.backend_name),
            "wait_job",
        )?;
        let backend = self.backend_client.clone();
        _jobs::wait_async(
            move |id| {
                let backend = backend.clone();
                async move { backend.job_status(&id).await }
            },
            job_id,
            timeout_secs,
            poll_secs,
            on_poll
                .as_ref()
                .map(|callback| callback.as_ref() as &dyn Fn(&JobStatus)),
        )
        .await
    }
}

fn resolve_dockerfile(
    backend: &str,
    dockerfile: Option<&str>,
    context_dir: Option<&str>,
    image: Option<&str>,
    snapshot_id: Option<&str>,
) -> Result<(Option<String>, Option<String>), SandboxError> {
    let Some(dockerfile) = dockerfile else {
        if context_dir.is_some() {
            return Err(constructors::config("context_dir requires dockerfile")
                .backend(backend)
                .op("create"));
        }
        return Ok((None, None));
    };
    if image.is_some() || snapshot_id.is_some() {
        return Err(constructors::config(
            "dockerfile cannot be combined with image or snapshot_id",
        )
        .backend(backend)
        .op("create"));
    }
    let path = std::path::Path::new(dockerfile);
    if !path.is_file() {
        return Err(
            constructors::config(format!("Dockerfile not found: {dockerfile}"))
                .backend(backend)
                .op("create"),
        );
    }
    let context = match context_dir {
        Some(dir) => {
            let p = std::path::Path::new(dir);
            if !p.is_dir() {
                return Err(constructors::config(format!(
                    "Build context is not a directory: {dir}"
                ))
                .backend(backend)
                .op("create"));
            }
            p.to_string_lossy().into_owned()
        }
        None => path
            .parent()
            .unwrap_or(std::path::Path::new("."))
            .to_string_lossy()
            .into_owned(),
    };
    Ok((Some(path.to_string_lossy().into_owned()), Some(context)))
}

fn serialize_session_config(config: &SandboxConfig) -> Map<String, Value> {
    let mut meta = Map::new();
    meta.insert("cpu".into(), json!(config.cpu));
    meta.insert("memory_mb".into(), json!(config.memory_mb));
    meta.insert("timeout_secs".into(), json!(config.timeout_secs));
    meta.insert("allow_internet".into(), json!(config.allow_internet));
    if let Some(v) = config.disk_mb {
        meta.insert("disk_mb".into(), json!(v));
    }
    if let Some(v) = &config.gpu {
        meta.insert("gpu".into(), json!(v));
    }
    if let Some(v) = &config.image {
        meta.insert("image".into(), json!(v));
    }
    if let Some(v) = &config.app_name {
        meta.insert("app_name".into(), json!(v));
    }
    if let Some(v) = &config.template {
        meta.insert("template".into(), json!(v));
    }
    if let Some(v) = &config.snapshot_id {
        meta.insert("snapshot_id".into(), json!(v));
    }
    if let Some(v) = &config.workdir {
        meta.insert("workdir".into(), json!(v));
    }
    meta
}

fn check_network_args(
    backend: &str,
    network: &NetworkPolicy,
    allow_internet: Option<bool>,
    backend_options: &Option<BTreeMap<String, Value>>,
    capabilities: &BackendCapabilities,
) -> Result<(), SandboxError> {
    network.validate()?;
    if allow_internet.is_some() {
        return Err(
            constructors::config("Pass either network or allow_internet, not both")
                .backend(backend)
                .op("create"),
        );
    }
    if network.mode != NetworkMode::Public
        && !capabilities.network_modes.contains(network.mode.as_str())
    {
        return Err(constructors::feature(format!(
            "Backend '{backend}' cannot enforce network mode '{}'",
            network.mode
        ))
        .backend(backend)
        .op("create"));
    }
    if let Some(options) = backend_options {
        let clashes: Vec<&String> = options
            .keys()
            .filter(|k| capabilities.network_option_keys.contains(*k))
            .collect();
        if !clashes.is_empty() {
            let mut names: Vec<String> = clashes.into_iter().cloned().collect();
            names.sort();
            return Err(constructors::config(format!(
                "backend_options {names:?} control networking and would override network=; set the policy through network= only"
            ))
            .backend(backend)
            .op("create"));
        }
    }
    Ok(())
}

fn allow_internet_value(
    network: Option<&NetworkPolicy>,
    allow_internet: Option<bool>,
    default: bool,
) -> bool {
    match network {
        Some(policy) => policy.mode != NetworkMode::None,
        None => allow_internet.unwrap_or(default),
    }
}

/// Extract JSON dict candidates from text.
pub fn extract_json_candidates(text: &str) -> Vec<Map<String, Value>> {
    let text = text.trim();
    if let Ok(Value::Object(obj)) = serde_json::from_str::<Value>(text) {
        return vec![obj];
    }
    let fence_re = regex::Regex::new(r"(?s)```(?:json)?\s*\n?(.*?)\n?\s*```").unwrap();
    if let Some(caps) = fence_re.captures(text) {
        if let Ok(Value::Object(obj)) = serde_json::from_str::<Value>(caps.get(1).unwrap().as_str())
        {
            return vec![obj];
        }
    }
    let mut candidates = Vec::new();
    let mut idx = 0;
    while let Some(start) = text[idx..].find('{').map(|i| i + idx) {
        let mut end = text.rfind('}').unwrap_or(0);
        while end > start {
            if let Ok(Value::Object(obj)) = serde_json::from_str::<Value>(&text[start..=end]) {
                candidates.push(obj);
                break;
            }
            if end == 0 {
                break;
            }
            end = text[..end].rfind('}').unwrap_or(0);
        }
        idx = start + 1;
    }
    candidates
}

pub fn parse_result<T: DeserializeOwned>(result: &SandboxResult) -> Result<T, SandboxError> {
    if result.exit_code != 0 {
        return Err(SandboxError::command_failed(
            format!(
                "Command failed (exit {}) before parsing return_type.\nstderr: {}",
                result.exit_code,
                &result.stderr.chars().take(500).collect::<String>()
            ),
            Some(result.exit_code),
            Some(result.stdout.clone()),
            Some(result.stderr.clone()),
        )
        .op("parse_result"));
    }
    let candidates = extract_json_candidates(&result.stdout);
    if candidates.is_empty() {
        return Err(constructors::execution(format!(
            "Could not extract JSON object from stdout:\n{}",
            &result.stdout.chars().take(500).collect::<String>()
        )));
    }
    let mut last_error = None;
    for candidate in candidates {
        match serde_json::from_value::<T>(Value::Object(candidate)) {
            Ok(value) => return Ok(value),
            Err(err) => last_error = Some(err),
        }
    }
    Err(constructors::execution(format!(
        "Failed to construct return type from parsed JSON: {:?}",
        last_error
    )))
}

/// Generate a prompt instruction describing the expected JSON schema.
pub fn json_schema<T: serde::Serialize + ?Sized>() -> String {
    json_schema_text(std::any::type_name::<T>())
}

fn json_schema_text(name: &str) -> String {
    format!(
        "Return ONLY a JSON object matching this schema:\n{{\"type\": \"object\", \"title\": \"{name}\"}}"
    )
}
