//! Shared value types for sandbox configuration, results, and usage.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use chrono::{DateTime, Utc};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::exceptions::{SandboxError, constructors};

pub type ExternalFunctions = BTreeMap<String, serde_json::Value>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NetworkMode {
    #[default]
    Public,
    None,
    Allowlist,
}

impl NetworkMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Public => "public",
            Self::None => "none",
            Self::Allowlist => "allowlist",
        }
    }

    pub fn parse(value: &str) -> Result<Self, SandboxError> {
        match value {
            "public" => Ok(Self::Public),
            "none" => Ok(Self::None),
            "allowlist" => Ok(Self::Allowlist),
            other => Err(constructors::config(format!(
                "Unknown network mode '{other}'; use 'public', 'none' or 'allowlist'"
            ))),
        }
    }
}

impl fmt::Display for NetworkMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SnapshotKind {
    #[default]
    Filesystem,
    Memory,
}

impl SnapshotKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Filesystem => "filesystem",
            Self::Memory => "memory",
        }
    }
}

impl fmt::Display for SnapshotKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Explicit contract declaring what a sandbox backend supports.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackendCapabilities {
    pub commands: bool,
    pub cpu_limits: bool,
    pub dockerfile: bool,
    pub sessions: bool,
    pub directory_transfer: bool,
    pub network_modes: BTreeSet<String>,
    pub network_option_keys: BTreeSet<String>,
    pub snapshot_kinds: BTreeSet<String>,
    pub expose_port: bool,
    pub suspend_wake: bool,
    pub resource_usage: bool,
    pub image_based: bool,
    pub docker: bool,
}

impl Default for BackendCapabilities {
    fn default() -> Self {
        Self {
            commands: true,
            cpu_limits: true,
            dockerfile: false,
            sessions: true,
            directory_transfer: true,
            network_modes: BTreeSet::new(),
            network_option_keys: BTreeSet::new(),
            snapshot_kinds: BTreeSet::new(),
            expose_port: false,
            suspend_wake: false,
            resource_usage: false,
            image_based: false,
            docker: false,
        }
    }
}

impl BackendCapabilities {
    pub fn builder() -> BackendCapabilitiesBuilder {
        BackendCapabilitiesBuilder::default()
    }

    pub fn supports_network_mode(&self, mode: NetworkMode) -> bool {
        self.network_modes.contains(mode.as_str())
    }
}

#[derive(Default)]
pub struct BackendCapabilitiesBuilder(BackendCapabilities);

impl BackendCapabilitiesBuilder {
    pub fn commands(mut self, v: bool) -> Self {
        self.0.commands = v;
        self
    }
    pub fn cpu_limits(mut self, v: bool) -> Self {
        self.0.cpu_limits = v;
        self
    }
    pub fn dockerfile(mut self, v: bool) -> Self {
        self.0.dockerfile = v;
        self
    }
    pub fn sessions(mut self, v: bool) -> Self {
        self.0.sessions = v;
        self
    }
    pub fn directory_transfer(mut self, v: bool) -> Self {
        self.0.directory_transfer = v;
        self
    }
    pub fn network_modes<I: IntoIterator<Item = impl Into<String>>>(mut self, v: I) -> Self {
        self.0.network_modes = v.into_iter().map(Into::into).collect();
        self
    }
    pub fn network_option_keys<I: IntoIterator<Item = impl Into<String>>>(mut self, v: I) -> Self {
        self.0.network_option_keys = v.into_iter().map(Into::into).collect();
        self
    }
    pub fn snapshot_kinds<I: IntoIterator<Item = impl Into<String>>>(mut self, v: I) -> Self {
        self.0.snapshot_kinds = v.into_iter().map(Into::into).collect();
        self
    }
    pub fn expose_port(mut self, v: bool) -> Self {
        self.0.expose_port = v;
        self
    }
    pub fn suspend_wake(mut self, v: bool) -> Self {
        self.0.suspend_wake = v;
        self
    }
    pub fn resource_usage(mut self, v: bool) -> Self {
        self.0.resource_usage = v;
        self
    }
    pub fn image_based(mut self, v: bool) -> Self {
        self.0.image_based = v;
        self
    }
    pub fn docker(mut self, v: bool) -> Self {
        self.0.docker = v;
        self
    }
    pub fn build(self) -> BackendCapabilities {
        self.0
    }
}

/// Outbound network policy for a sandbox.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkPolicy {
    pub mode: NetworkMode,
    #[serde(default)]
    pub domains: Vec<String>,
    #[serde(default)]
    pub cidrs: Vec<String>,
}

impl Default for NetworkPolicy {
    fn default() -> Self {
        Self {
            mode: NetworkMode::Public,
            domains: Vec::new(),
            cidrs: Vec::new(),
        }
    }
}

impl NetworkPolicy {
    pub fn new(mode: NetworkMode) -> Self {
        Self {
            mode,
            ..Self::default()
        }
    }

    pub fn validate(&self) -> Result<(), SandboxError> {
        if self.mode == NetworkMode::Allowlist {
            if self.domains.is_empty() && self.cidrs.is_empty() {
                return Err(constructors::config(
                    "An allowlist policy needs at least one domain or CIDR",
                ));
            }
        } else if !self.domains.is_empty() || !self.cidrs.is_empty() {
            return Err(constructors::config(
                "domains and cidrs apply only to mode='allowlist'",
            ));
        }
        for cidr in &self.cidrs {
            cidr.parse::<IpNet>()
                .map_err(|exc| constructors::config(format!("Invalid CIDR '{cidr}': {exc}")))?;
        }
        Ok(())
    }

    pub fn allowlist(domains: Vec<String>, cidrs: Vec<String>) -> Result<Self, SandboxError> {
        let policy = Self {
            mode: NetworkMode::Allowlist,
            domains,
            cidrs,
        };
        policy.validate()?;
        Ok(policy)
    }
}

/// Normalized configuration passed to every backend adapter.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SandboxConfig {
    pub backend: String,
    #[serde(default = "default_cpu")]
    pub cpu: f64,
    #[serde(default = "default_memory")]
    pub memory_mb: i64,
    #[serde(default)]
    pub disk_mb: Option<i64>,
    #[serde(default)]
    pub gpu: Option<String>,
    #[serde(default = "default_timeout")]
    pub timeout_secs: i64,
    #[serde(default)]
    pub timeout_secs_explicit: bool,
    #[serde(default)]
    pub image: Option<String>,
    #[serde(default)]
    pub env_vars: BTreeMap<String, String>,
    #[serde(default = "default_true")]
    pub allow_internet: bool,
    #[serde(default)]
    pub app_name: Option<String>,
    #[serde(default)]
    pub template: Option<String>,
    #[serde(default)]
    pub snapshot_id: Option<String>,
    #[serde(default)]
    pub workdir: Option<String>,
    #[serde(default)]
    pub backend_options: BTreeMap<String, Value>,
    #[serde(default)]
    pub dockerfile: Option<String>,
    #[serde(default)]
    pub context_dir: Option<String>,
    #[serde(default)]
    pub network: Option<NetworkPolicy>,
    #[serde(default)]
    pub docker: bool,
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
}

fn default_cpu() -> f64 {
    1.0
}
fn default_memory() -> i64 {
    1024
}
fn default_timeout() -> i64 {
    600
}
fn default_true() -> bool {
    true
}

impl SandboxConfig {
    pub fn new(backend: impl Into<String>) -> Self {
        Self {
            backend: backend.into(),
            cpu: default_cpu(),
            memory_mb: default_memory(),
            disk_mb: None,
            gpu: None,
            timeout_secs: default_timeout(),
            timeout_secs_explicit: false,
            image: None,
            env_vars: BTreeMap::new(),
            allow_internet: true,
            app_name: None,
            template: None,
            snapshot_id: None,
            workdir: None,
            backend_options: BTreeMap::new(),
            dockerfile: None,
            context_dir: None,
            network: None,
            docker: false,
            labels: BTreeMap::new(),
        }
    }

    pub fn effective_network(&self) -> NetworkPolicy {
        self.network.clone().unwrap_or_else(|| {
            if self.allow_internet {
                NetworkPolicy::default()
            } else {
                NetworkPolicy::new(NetworkMode::None)
            }
        })
    }
}

/// Normalized execution result returned by every backend.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxResult {
    #[serde(default)]
    pub stdout: String,
    #[serde(default)]
    pub stderr: String,
    #[serde(default)]
    pub exit_code: i32,
}

impl SandboxResult {
    pub fn ok(stdout: impl Into<String>) -> Self {
        Self {
            stdout: stdout.into(),
            ..Self::default()
        }
    }

    pub fn succeeded(&self) -> bool {
        self.exit_code == 0
    }

    pub fn into_error(self, op: &str, backend: &str) -> Option<SandboxError> {
        if self.exit_code == 0 {
            return None;
        }
        Some(
            SandboxError::command_failed(
                format!("Command failed with exit code {}", self.exit_code),
                Some(self.exit_code),
                Some(self.stdout),
                Some(self.stderr),
            )
            .backend(backend)
            .op(op),
        )
    }
}

/// Token and cost usage for an agent run.
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
pub struct Usage {
    #[serde(default)]
    pub input_tokens: i64,
    #[serde(default)]
    pub output_tokens: i64,
    #[serde(default)]
    pub cache_read_tokens: i64,
    #[serde(default)]
    pub cache_creation_tokens: i64,
    #[serde(default)]
    pub llm_cost_usd: f64,
    #[serde(default)]
    pub compute_cost_usd: f64,
}

impl Usage {
    pub fn total_tokens(&self) -> i64 {
        self.input_tokens + self.output_tokens + self.cache_read_tokens + self.cache_creation_tokens
    }

    pub fn total_cost_usd(&self) -> f64 {
        self.llm_cost_usd + self.compute_cost_usd
    }

    pub fn is_empty(&self) -> bool {
        self.input_tokens == 0
            && self.output_tokens == 0
            && self.cache_read_tokens == 0
            && self.cache_creation_tokens == 0
            && self.llm_cost_usd == 0.0
            && self.compute_cost_usd == 0.0
    }
}

impl std::ops::Add for Usage {
    type Output = Usage;

    fn add(self, rhs: Usage) -> Usage {
        Usage {
            input_tokens: self.input_tokens + rhs.input_tokens,
            output_tokens: self.output_tokens + rhs.output_tokens,
            cache_read_tokens: self.cache_read_tokens + rhs.cache_read_tokens,
            cache_creation_tokens: self.cache_creation_tokens + rhs.cache_creation_tokens,
            llm_cost_usd: self.llm_cost_usd + rhs.llm_cost_usd,
            compute_cost_usd: self.compute_cost_usd + rhs.compute_cost_usd,
        }
    }
}

impl std::ops::AddAssign for Usage {
    fn add_assign(&mut self, rhs: Usage) {
        *self = *self + rhs;
    }
}

/// Result of a `Sandbox::run_agent` call.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AgentRunResult {
    #[serde(default)]
    pub text: String,
    #[serde(default)]
    pub usage: Usage,
    #[serde(default)]
    pub stdout: String,
    #[serde(default)]
    pub stderr: String,
    #[serde(default)]
    pub exit_code: i32,
    #[serde(default)]
    pub raw: Option<Value>,
}

/// Metadata for a file or directory inside the sandbox.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileInfo {
    pub path: String,
    #[serde(default)]
    pub is_dir: bool,
    #[serde(default)]
    pub size: Option<i64>,
}

/// Reference to a saved sandbox snapshot.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnapshotInfo {
    pub snapshot_id: String,
    pub backend: String,
    #[serde(default)]
    pub created_at: Option<String>,
    #[serde(default)]
    pub kind: Option<String>,
    #[serde(default)]
    pub state: Option<String>,
    #[serde(default)]
    pub details: BTreeMap<String, Value>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ImageRegistryType {
    #[default]
    Registry,
    GcpArtifactRegistry,
}

impl ImageRegistryType {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Registry => "registry",
            Self::GcpArtifactRegistry => "gcp_artifact_registry",
        }
    }
}

/// Reference to a built or published provider image.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImageInfo {
    pub image_id: String,
    pub backend: String,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub created_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub updated_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub details: BTreeMap<String, Value>,
}

/// Registry authentication credentials for pulling a base image.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ImagePullSecret {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub required_keys: Vec<String>,
    #[serde(default)]
    pub values: Option<BTreeMap<String, String>>,
}

impl ImagePullSecret {
    pub fn validate(&self) -> Result<(), SandboxError> {
        let has_name = self.name.is_some();
        let has_values = self.values.is_some();
        if has_name == has_values {
            return Err(constructors::config(
                "ImagePullSecret requires exactly one of 'name' or 'values'",
            ));
        }
        if let Some(name) = &self.name {
            if name.trim().is_empty() {
                return Err(constructors::config(
                    "ImagePullSecret.name must be a non-empty string",
                ));
            }
        }
        if let Some(values) = &self.values {
            if values.is_empty() {
                return Err(constructors::config(
                    "ImagePullSecret.values must be a non-empty mapping",
                ));
            }
            for (key, value) in values {
                if key.trim().is_empty() {
                    return Err(constructors::config(
                        "ImagePullSecret.values keys must be non-empty strings",
                    ));
                }
                if value.is_empty() {
                    return Err(constructors::config(format!(
                        "ImagePullSecret.values[{key:?}] must be a string"
                    )));
                }
            }
        }
        for key in &self.required_keys {
            if key.trim().is_empty() {
                return Err(constructors::config(
                    "ImagePullSecret.required_keys entries must be non-empty strings",
                ));
            }
        }
        Ok(())
    }
}

/// Declarative specification for building a provider image.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImageBuildSpec {
    pub base_image: String,
    #[serde(default)]
    pub registry_type: ImageRegistryType,
    #[serde(default)]
    pub pull_secret: Option<ImagePullSecret>,
    #[serde(default)]
    pub setup_dockerfile_commands: Vec<String>,
    #[serde(default)]
    pub env: Option<BTreeMap<String, String>>,
    #[serde(default)]
    pub local_files: Vec<(String, String)>,
    #[serde(default)]
    pub local_dirs: Vec<(String, String, Option<String>)>,
    #[serde(default)]
    pub run_commands: Vec<String>,
    #[serde(default)]
    pub app_name: Option<String>,
    #[serde(default)]
    pub enable_output: bool,
}

impl ImageBuildSpec {
    pub fn new(base_image: impl Into<String>) -> Self {
        Self {
            base_image: base_image.into(),
            registry_type: ImageRegistryType::Registry,
            pull_secret: None,
            setup_dockerfile_commands: Vec::new(),
            env: None,
            local_files: Vec::new(),
            local_dirs: Vec::new(),
            run_commands: Vec::new(),
            app_name: None,
            enable_output: false,
        }
    }

    pub fn validate(&self) -> Result<(), SandboxError> {
        if self.base_image.trim().is_empty() {
            return Err(constructors::config(
                "ImageBuildSpec.base_image must be a non-empty string",
            ));
        }
        if let Some(secret) = &self.pull_secret {
            secret.validate()?;
        }
        for cmd in &self.setup_dockerfile_commands {
            if cmd.trim().is_empty() {
                return Err(constructors::config(
                    "ImageBuildSpec.setup_dockerfile_commands entries must be non-empty strings",
                ));
            }
        }
        if let Some(env) = &self.env {
            for (key, value) in env {
                if key.trim().is_empty() {
                    return Err(constructors::config(
                        "ImageBuildSpec.env keys must be non-empty strings",
                    ));
                }
                if value.is_empty() {
                    return Err(constructors::config(format!(
                        "ImageBuildSpec.env[{key:?}] must be a string"
                    )));
                }
            }
        }
        for (local, remote) in &self.local_files {
            if local.trim().is_empty() || remote.trim().is_empty() {
                return Err(constructors::config(
                    "ImageBuildSpec.local_files entries must be (local_path, remote_path) non-empty string pairs",
                ));
            }
        }
        for (local, remote, ignore) in &self.local_dirs {
            if local.trim().is_empty() || remote.trim().is_empty() {
                return Err(constructors::config(
                    "ImageBuildSpec.local_dirs local_dir and remote_dir must be non-empty strings",
                ));
            }
            if let Some(ignore) = ignore {
                if ignore.trim().is_empty() {
                    return Err(constructors::config(
                        "ImageBuildSpec.local_dirs ignore_file must be a non-empty string or None",
                    ));
                }
            }
        }
        for cmd in &self.run_commands {
            if cmd.trim().is_empty() {
                return Err(constructors::config(
                    "ImageBuildSpec.run_commands entries must be non-empty strings",
                ));
            }
        }
        if let Some(name) = &self.app_name {
            if name.trim().is_empty() {
                return Err(constructors::config(
                    "ImageBuildSpec.app_name must be a non-empty string",
                ));
            }
        }
        Ok(())
    }
}

/// A URL that reaches a port inside the sandbox from outside it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExposedPort {
    pub port: i32,
    pub url: String,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
}

/// Serializable handle to a running sandbox.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SandboxSessionState {
    pub backend: String,
    pub data: serde_json::Map<String, Value>,
    #[serde(default)]
    pub config: Option<serde_json::Map<String, Value>>,
}

impl SandboxSessionState {
    pub fn new(backend: impl Into<String>, data: serde_json::Map<String, Value>) -> Self {
        Self {
            backend: backend.into(),
            data,
            config: None,
        }
    }

    pub fn to_json(&self) -> Result<String, SandboxError> {
        serde_json::to_string(self)
            .map_err(|e| constructors::config(format!("Failed to serialize session state: {e}")))
    }

    pub fn from_json(raw: &str) -> Result<Self, SandboxError> {
        serde_json::from_str(raw)
            .map_err(|e| constructors::config(format!("Failed to parse session state: {e}")))
    }
}

/// One running sandbox listed by a provider.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SandboxListing {
    pub provider_resource_id: String,
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
    #[serde(default)]
    pub state: Option<String>,
    #[serde(default)]
    pub created_at: Option<DateTime<Utc>>,
    pub session_state: SandboxSessionState,
    #[serde(default = "default_true")]
    pub labels_complete: bool,
}

/// One provider app (a named group of sandboxes).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppListing {
    pub name: Option<String>,
    pub app_id: String,
    pub state: Option<String>,
    pub created_at: Option<DateTime<Utc>>,
}

/// What `SandboxClient::stop_app` did to one provider app.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppStopResult {
    pub app_name: String,
    pub stopped: bool,
    #[serde(default)]
    pub app_id: Option<String>,
    #[serde(default)]
    pub reason: Option<String>,
}

impl AppStopResult {
    pub fn not_found(&self) -> bool {
        self.reason.as_deref() == Some("not_found")
    }
}

/// Lifecycle state of a job.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum JobState {
    Pending,
    Running,
    Succeeded,
    Failed,
    Cancelled,
    Unknown,
}

impl JobState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Running => "running",
            Self::Succeeded => "succeeded",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
            Self::Unknown => "unknown",
        }
    }

    pub fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::Succeeded | Self::Failed | Self::Cancelled | Self::Unknown
        )
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "pending" => Some(Self::Pending),
            "running" => Some(Self::Running),
            "succeeded" => Some(Self::Succeeded),
            "failed" => Some(Self::Failed),
            "cancelled" => Some(Self::Cancelled),
            "unknown" => Some(Self::Unknown),
            _ => None,
        }
    }
}

impl fmt::Display for JobState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A command to run to completion, detached from the submitting process.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum JobCommand {
    Shell(String),
    Argv(Vec<String>),
}

impl JobCommand {
    pub fn argv(&self) -> Vec<String> {
        match self {
            Self::Shell(s) => vec!["sh".into(), "-c".into(), s.clone()],
            Self::Argv(v) => v.clone(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JobSpec {
    pub command: JobCommand,
    #[serde(default)]
    pub image: Option<String>,
    #[serde(default)]
    pub env_vars: BTreeMap<String, String>,
    #[serde(default = "default_cpu")]
    pub cpu: f64,
    #[serde(default = "default_memory")]
    pub memory_mb: i64,
    #[serde(default)]
    pub disk_mb: Option<i64>,
    #[serde(default)]
    pub gpu: Option<String>,
    #[serde(default = "default_job_timeout")]
    pub timeout_secs: i64,
    #[serde(default = "default_true")]
    pub allow_internet: bool,
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
    #[serde(default)]
    pub workdir: Option<String>,
    #[serde(default)]
    pub backend_options: BTreeMap<String, Value>,
}

fn default_job_timeout() -> i64 {
    3600
}

impl JobSpec {
    pub fn new(command: impl Into<JobCommand>) -> Self {
        Self {
            command: command.into(),
            image: None,
            env_vars: BTreeMap::new(),
            cpu: 1.0,
            memory_mb: 1024,
            disk_mb: None,
            gpu: None,
            timeout_secs: 3600,
            allow_internet: true,
            labels: BTreeMap::new(),
            workdir: None,
            backend_options: BTreeMap::new(),
        }
    }

    pub fn validate(&self) -> Result<(), SandboxError> {
        match &self.command {
            JobCommand::Shell(s) if s.trim().is_empty() => {
                return Err(constructors::config("JobSpec.command is empty"));
            }
            JobCommand::Argv(v) if v.is_empty() || v.iter().any(|s| s.is_empty()) => {
                return Err(constructors::config(
                    "JobSpec.command must be a shell string or a non-empty list of strings",
                ));
            }
            _ => {}
        }
        for (name, value) in [
            ("cpu", self.cpu),
            ("memory_mb", self.memory_mb as f64),
            ("timeout_secs", self.timeout_secs as f64),
        ] {
            if !value.is_finite() || value <= 0.0 {
                return Err(constructors::config(format!(
                    "JobSpec.{name} must be positive, got {value}"
                )));
            }
        }
        if self.memory_mb <= 0 {
            return Err(constructors::config(format!(
                "JobSpec.memory_mb must be positive, got {}",
                self.memory_mb
            )));
        }
        if self.timeout_secs <= 0 {
            return Err(constructors::config(format!(
                "JobSpec.timeout_secs must be positive, got {}",
                self.timeout_secs
            )));
        }
        if let Some(disk) = self.disk_mb {
            if disk <= 0 {
                return Err(constructors::config(format!(
                    "JobSpec.disk_mb must be positive, got {disk}"
                )));
            }
        }
        let name_re = regex::Regex::new(r"^[A-Za-z_][A-Za-z0-9_]*$").unwrap();
        for (key, value) in &self.env_vars {
            if !name_re.is_match(key) {
                return Err(constructors::config(format!(
                    "JobSpec.env_vars name {key:?} is not a valid variable name"
                )));
            }
            if value.is_empty() {
                return Err(constructors::config(format!(
                    "JobSpec.env_vars[{key:?}] must be a string"
                )));
            }
        }
        Ok(())
    }
}

/// A job's state as last observed from its provider.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JobStatus {
    pub job_id: String,
    pub state: JobState,
    #[serde(default)]
    pub exit_code: Option<i32>,
    #[serde(default)]
    pub started_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub finished_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub reason: Option<String>,
    #[serde(default)]
    pub details: BTreeMap<String, Value>,
}

impl JobStatus {
    pub fn new(job_id: impl Into<String>, state: JobState) -> Self {
        Self {
            job_id: job_id.into(),
            state,
            exit_code: None,
            started_at: None,
            finished_at: None,
            reason: None,
            details: BTreeMap::new(),
        }
    }

    pub fn done(&self) -> bool {
        self.state.is_terminal()
    }
}
