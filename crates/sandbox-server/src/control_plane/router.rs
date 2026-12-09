//! Requirement-based multi-cloud placement and backend router.
//!
//! Selects an eligible sandbox backend (plus ordered fallbacks) from configured
//! backend profiles using allowlists, health status, capability requirements, GPU
//! support, and a deterministic ranking strategy. Also provides safe failover
//! execution that retries only on proven non-mutating transient/capacity errors.

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::sync::OnceLock;

use regex::Regex;
use sandbox::backends::{BACKENDS, backend_capabilities};
use sandbox::exceptions::{ErrorCode, ErrorOutcome, SandboxError};
use sandbox::pricing::get_backend_pricing;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::authority::errors::ControlPlaneError;

const VALID_STRATEGIES: &[&str] = &["cost", "preference", "balanced"];
const VALID_NETWORK_MODES: &[&str] = &["public", "none", "allowlist"];
const DISK_BACKENDS: &[&str] = &["daytona", "runpod", "tensorlake", "kubernetes"];
const CANONICAL_GPU_TOKENS: &[&str] = &[
    "B200", "H200", "H100", "A100", "L40S", "L40", "A40", "A10G", "A10", "L4", "T4", "V100",
    "P100", "K80", "RTX4090", "RTX3090",
];
const UNHEALTHY_STATUSES: &[&str] = &["unhealthy", "unconfigured", "down"];
const DEGRADED_STATUSES: &[&str] = &["degraded"];

const FAILOVER_HTTP_STATUSES: &[i64] = &[429, 502, 503, 504];
const FAILOVER_ERROR_KEYWORDS: &[&str] = &[
    "capacity",
    "exhausted",
    "insufficient",
    "overloaded",
    "quota",
    "rate limit",
    "rate_limit",
    "ratelimit",
    "resource_exhausted",
    "temporarily unavailable",
    "throttl",
    "too many requests",
    "try again",
    "unavailable",
];
const NON_FAILOVER_ERROR_CODES: &[ErrorCode] = &[
    ErrorCode::Authentication,
    ErrorCode::BackendNotInstalled,
    ErrorCode::CommandFailed,
    ErrorCode::Configuration,
    ErrorCode::ExecutionFailed,
    ErrorCode::FeatureNotSupported,
    ErrorCode::NotFound,
    ErrorCode::Workspace,
];

fn gpu_split_pattern() -> &'static Regex {
    static PATTERN: OnceLock<Regex> = OnceLock::new();
    PATTERN.get_or_init(|| Regex::new(r"[\s/_-]+").expect("valid GPU split pattern"))
}

fn normalize_name(name: &str) -> String {
    name.trim().to_lowercase()
}

fn normalize_backend_list(values: &[String]) -> Vec<String> {
    let mut seen: Vec<String> = Vec::new();
    for value in values {
        let normalized = normalize_name(value);
        if !normalized.is_empty() && !seen.contains(&normalized) {
            seen.push(normalized);
        }
    }
    seen
}

fn normalize_string_tuple(values: &[String]) -> Vec<String> {
    let mut seen: Vec<String> = Vec::new();
    for value in values {
        let cleaned = value.trim().to_string();
        if !cleaned.is_empty() && !seen.contains(&cleaned) {
            seen.push(cleaned);
        }
    }
    seen
}

/// Normalize provider-specific GPU identifiers to canonical model names.
///
/// Examples:
/// * `"NVIDIA H100 80GB HBM3:2"` -> `"H100"`
/// * `"nvidia-tesla-t4"` -> `"T4"`
/// * `"NVIDIA A100 80GB PCIe"` -> `"A100-80GB"`
/// * `"NVIDIA GeForce RTX 4090"` -> `"RTX4090"`
pub fn normalize_gpu_class(gpu: &str) -> String {
    let base = gpu.split_once(':').map_or(gpu, |(head, _)| head);
    let base = base.trim().to_uppercase();
    if base.is_empty() {
        return String::new();
    }
    let tokens: BTreeSet<&str> = gpu_split_pattern()
        .split(&base)
        .filter(|token| !token.is_empty())
        .collect();
    if tokens.contains("RTX") && tokens.contains("4090") {
        return "RTX4090".into();
    }
    if tokens.contains("RTX") && tokens.contains("3090") {
        return "RTX3090".into();
    }
    if tokens.contains("A100") {
        if tokens.contains("80GB") {
            return "A100-80GB".into();
        }
        if tokens.contains("40GB") {
            return "A100-40GB".into();
        }
        return "A100".into();
    }
    for canonical in CANONICAL_GPU_TOKENS {
        if tokens.contains(canonical) {
            return (*canonical).to_string();
        }
    }
    base
}

/// Placement strategy: `cost`, `preference`, or `balanced`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PlacementStrategy {
    Cost,
    Preference,
    #[default]
    Balanced,
}

impl PlacementStrategy {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Cost => "cost",
            Self::Preference => "preference",
            Self::Balanced => "balanced",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "cost" => Some(Self::Cost),
            "preference" => Some(Self::Preference),
            "balanced" => Some(Self::Balanced),
            _ => None,
        }
    }
}

/// Workload requirements and preferences for backend placement.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PlacementRequest {
    #[serde(default = "default_cpu")]
    pub cpu: f64,
    #[serde(default = "default_memory_mb")]
    pub memory_mb: i64,
    #[serde(default)]
    pub disk_mb: Option<i64>,
    #[serde(default)]
    pub gpu_class: Option<String>,
    #[serde(default)]
    pub gpu_count: i64,
    #[serde(default = "default_network_mode")]
    pub network_mode: String,
    #[serde(default)]
    pub network_domains: Vec<String>,
    #[serde(default)]
    pub network_cidrs: Vec<String>,
    #[serde(default)]
    pub requires_dockerfile: bool,
    #[serde(default)]
    pub requires_expose_port: bool,
    #[serde(default)]
    pub requires_suspend_wake: bool,
    #[serde(default)]
    pub requires_snapshots: bool,
    #[serde(default)]
    pub preferred_backends: Vec<String>,
    #[serde(default)]
    pub excluded_backends: Vec<String>,
    #[serde(default)]
    pub strategy: PlacementStrategy,
    #[serde(default)]
    pub requires_commands: bool,
    #[serde(default)]
    pub requires_docker: bool,
}

fn default_cpu() -> f64 {
    1.0
}

fn default_memory_mb() -> i64 {
    1024
}

fn default_network_mode() -> String {
    "public".into()
}

impl Default for PlacementRequest {
    fn default() -> Self {
        Self {
            cpu: 1.0,
            memory_mb: 1024,
            disk_mb: None,
            gpu_class: None,
            gpu_count: 0,
            network_mode: "public".into(),
            network_domains: Vec::new(),
            network_cidrs: Vec::new(),
            requires_dockerfile: false,
            requires_expose_port: false,
            requires_suspend_wake: false,
            requires_snapshots: false,
            preferred_backends: Vec::new(),
            excluded_backends: Vec::new(),
            strategy: PlacementStrategy::Balanced,
            requires_commands: false,
            requires_docker: false,
        }
    }
}

impl PlacementRequest {
    /// Validate and normalize the request, matching `__post_init__`.
    pub fn normalized(mut self) -> Result<Self, String> {
        if self.cpu <= 0.0 {
            return Err("cpu must be positive".into());
        }
        if self.memory_mb <= 0 {
            return Err("memory_mb must be positive".into());
        }
        if self.disk_mb.is_some_and(|disk| disk <= 0) {
            return Err("disk_mb must be positive when provided".into());
        }
        if self.gpu_count < 0 {
            return Err("gpu_count must be non-negative".into());
        }
        let network_mode = self.network_mode.trim().to_lowercase();
        if !VALID_NETWORK_MODES.contains(&network_mode.as_str()) {
            return Err(format!(
                "Unknown network_mode {:?}; expected 'public', 'none', or 'allowlist'",
                self.network_mode
            ));
        }
        self.network_mode = network_mode;
        self.network_domains = normalize_string_tuple(&self.network_domains);
        self.network_cidrs = normalize_string_tuple(&self.network_cidrs);
        self.preferred_backends = normalize_backend_list(&self.preferred_backends);
        self.excluded_backends = normalize_backend_list(&self.excluded_backends);
        if let Some(gpu) = &self.gpu_class {
            let cleaned = gpu.trim();
            self.gpu_class = if cleaned.is_empty() {
                None
            } else {
                Some(cleaned.to_string())
            };
        }
        Ok(self)
    }
}

/// Router-relevant capability facts for one candidate backend.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct RouterCapabilities {
    pub sessions: bool,
    pub commands: bool,
    pub dockerfile: bool,
    pub expose_port: bool,
    pub suspend_wake: bool,
    pub snapshots: bool,
    pub docker: bool,
    pub disk: bool,
    pub network_modes: BTreeSet<String>,
    pub network_allowlist_domains: bool,
    pub network_allowlist_cidrs: bool,
    pub network_allowlist_mixed: bool,
}

impl RouterCapabilities {
    fn supports_network_mode(&self, mode: &str) -> bool {
        self.network_modes.contains(mode)
    }
}

/// Static and runtime profile for one candidate sandbox backend.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BackendCandidate {
    pub backend: String,
    #[serde(default = "default_true")]
    pub healthy: bool,
    #[serde(default)]
    pub hourly_rate_usd: f64,
    #[serde(default)]
    pub capabilities: RouterCapabilities,
    #[serde(default)]
    pub supported_gpus: BTreeSet<String>,
    #[serde(default)]
    pub priority: i64,
    #[serde(default)]
    pub vcpu_hourly_rate_usd: Option<f64>,
    #[serde(default)]
    pub ram_gib_hourly_rate_usd: Option<f64>,
}

fn default_true() -> bool {
    true
}

impl BackendCandidate {
    pub fn new(backend: impl Into<String>) -> Self {
        Self {
            backend: normalize_name(&backend.into()),
            healthy: true,
            hourly_rate_usd: 0.0,
            capabilities: RouterCapabilities::default(),
            supported_gpus: BTreeSet::new(),
            priority: 0,
            vcpu_hourly_rate_usd: None,
            ram_gib_hourly_rate_usd: None,
        }
    }

    /// Estimate hourly USD rate for the requested CPU and memory.
    pub fn estimate_hourly_rate(&self, cpu: f64, memory_mb: i64) -> f64 {
        if self.vcpu_hourly_rate_usd.is_some() || self.ram_gib_hourly_rate_usd.is_some() {
            let vcpu_rate = self.vcpu_hourly_rate_usd.unwrap_or(0.0);
            let ram_rate = self.ram_gib_hourly_rate_usd.unwrap_or(0.0);
            let ram_gib = memory_mb as f64 / 1024.0;
            return vcpu_rate * cpu + ram_rate * ram_gib;
        }
        self.hourly_rate_usd
    }
}

/// Result of backend placement selection.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PlacementDecision {
    pub selected_backend: String,
    #[serde(default)]
    pub fallback_backends: Vec<String>,
    #[serde(default)]
    pub rejected: BTreeMap<String, String>,
    pub strategy: String,
}

impl PlacementDecision {
    /// Selected backend followed by ordered fallbacks.
    pub fn ordered_backends(&self) -> Vec<String> {
        let mut ordered = Vec::with_capacity(self.fallback_backends.len() + 1);
        ordered.push(self.selected_backend.clone());
        ordered.extend(self.fallback_backends.iter().cloned());
        ordered
    }
}

/// Outcome of one backend provisioning attempt during failover.
#[derive(Debug, Clone)]
pub struct FailoverAttempt {
    pub backend: String,
    pub succeeded: bool,
    pub error: Option<SandboxError>,
    pub failover_triggered: bool,
}

/// Build the error raised when no configured backend satisfies a request.
pub fn no_eligible_backend_error(
    rejected: &BTreeMap<String, String>,
    request: Option<&PlacementRequest>,
) -> ControlPlaneError {
    let sorted: BTreeMap<String, String> = rejected
        .iter()
        .map(|(key, value)| (key.clone(), value.clone()))
        .collect();
    let message = if sorted.is_empty() {
        "No eligible backend found.".to_string()
    } else {
        let details = sorted
            .iter()
            .map(|(backend, reason)| format!("{backend}: {reason}"))
            .collect::<Vec<_>>()
            .join(", ");
        format!("No eligible backend found ({details}).")
    };
    let mut details = serde_json::Map::new();
    details.insert("retryable".into(), Value::Bool(false));
    details.insert(
        "rejected".into(),
        serde_json::to_value(&sorted).unwrap_or_else(|_| Value::Object(Default::default())),
    );
    if let Some(request) = request {
        details.insert(
            "strategy".into(),
            Value::String(request.strategy.as_str().to_string()),
        );
    }
    ControlPlaneError::new(400, "no_eligible_backend", message).with_details(Value::Object(details))
}

/// Return true only when the error is a safe, retryable placement failure.
///
/// Failover is permitted only when the provider call is proven not to have
/// created a resource (`ErrorOutcome::Failed`) and failed due to a transient
/// transport/timeout issue or capacity/quota/rate-limit exhaustion.
/// Configuration, authentication, validation, unsupported-feature, and
/// ambiguous `ErrorOutcome::Unknown` failures never trigger failover.
pub fn is_retryable_placement_error(exc: &SandboxError) -> bool {
    if exc.outcome == ErrorOutcome::Unknown {
        return false;
    }
    if NON_FAILOVER_ERROR_CODES.contains(&exc.code) {
        return false;
    }
    if matches!(
        exc.code,
        ErrorCode::Timeout
            | ErrorCode::Connection
            | ErrorCode::QuotaExceeded
            | ErrorCode::RateLimited
            | ErrorCode::CapacityUnavailable
    ) {
        return true;
    }
    if exc.code == ErrorCode::CreationFailed {
        if exc.retryable {
            return true;
        }
        if let Some(status) = exc.context.get("provider_status").and_then(Value::as_i64)
            && FAILOVER_HTTP_STATUSES.contains(&status)
        {
            return true;
        }
        let mut text_parts = vec![exc.message.clone()];
        if let Some(provider_code) = exc.context.get("provider_code").and_then(Value::as_str) {
            text_parts.push(provider_code.to_string());
        }
        let combined = text_parts.join(" ").to_lowercase();
        return FAILOVER_ERROR_KEYWORDS
            .iter()
            .any(|keyword| combined.contains(keyword));
    }
    false
}

/// Static capability facts verified against backend implementations.
fn static_capabilities() -> &'static BTreeMap<&'static str, BTreeMap<&'static str, bool>> {
    static TABLE: OnceLock<BTreeMap<&'static str, BTreeMap<&'static str, bool>>> = OnceLock::new();
    TABLE.get_or_init(|| {
        let mut table: BTreeMap<&'static str, BTreeMap<&'static str, bool>> = BTreeMap::new();
        let mut entry = |backend: &'static str, commands: bool, snapshots: bool, docker: bool| {
            let mut facts = BTreeMap::new();
            facts.insert("commands", commands);
            facts.insert("snapshots", snapshots);
            facts.insert("docker", docker);
            table.insert(backend, facts);
        };
        entry("boxd", true, true, false);
        entry("daytona", true, false, true);
        entry("docker", true, true, false);
        entry("e2b", true, false, false);
        entry("gcp_batch", true, false, false);
        entry("kubernetes", true, false, true);
        entry("local", true, false, false);
        entry("maritime", true, true, false);
        entry("modal", true, true, false);
        entry("monty", false, false, false);
        entry("novita", true, false, false);
        entry("ray", true, false, false);
        entry("runpod", true, false, false);
        entry("safehouse", true, false, false);
        entry("tensorlake", true, true, false);
        table
    })
}

fn static_flag(backend: &str, key: &str) -> bool {
    static_capabilities()
        .get(backend)
        .and_then(|facts| facts.get(key))
        .copied()
        .unwrap_or(false)
}

fn backend_gpus() -> &'static BTreeMap<&'static str, BTreeSet<&'static str>> {
    static TABLE: OnceLock<BTreeMap<&'static str, BTreeSet<&'static str>>> = OnceLock::new();
    TABLE.get_or_init(|| {
        let mut table: BTreeMap<&'static str, BTreeSet<&'static str>> = BTreeMap::new();
        table.insert(
            "modal",
            BTreeSet::from([
                "T4",
                "L4",
                "A10G",
                "A100",
                "A100-40GB",
                "A100-80GB",
                "L40S",
                "H100",
                "H200",
                "B200",
            ]),
        );
        table.insert(
            "runpod",
            BTreeSet::from([
                "T4",
                "L4",
                "A10G",
                "A40",
                "L40",
                "L40S",
                "RTX4090",
                "A100",
                "A100-80GB",
                "H100",
                "H200",
                "B200",
            ]),
        );
        table.insert(
            "tensorlake",
            BTreeSet::from(["T4", "L4", "A10", "A10G", "A100", "A100-80GB", "H100"]),
        );
        table
    })
}

/// Build default backend profiles from the backend registry and pricing.
///
/// Does not import any optional cloud provider SDKs.
pub fn default_backend_profiles() -> BTreeMap<String, BackendCandidate> {
    let mut profiles = BTreeMap::new();
    let mut names: Vec<&str> = BACKENDS.to_vec();
    names.sort_unstable();
    for name in names {
        let normalized = normalize_name(name);
        let pricing = get_backend_pricing(&normalized);
        let number = |key: &str| -> f64 {
            pricing
                .and_then(|info| info.get(key))
                .and_then(Value::as_f64)
                .unwrap_or(0.0)
        };
        let vcpu_rate = number("vcpu_per_hour_usd");
        let ram_rate = number("ram_gib_per_hour_usd");
        let base_hourly = vcpu_rate + ram_rate;

        let declared = backend_capabilities(&normalized).unwrap_or_default();
        let network_modes: BTreeSet<String> = if declared.network_modes.is_empty() {
            BTreeSet::from(["public".to_string()])
        } else {
            declared
                .network_modes
                .iter()
                .map(|mode| normalize_name(mode))
                .collect()
        };
        let capabilities = RouterCapabilities {
            sessions: declared.sessions,
            commands: declared.commands,
            dockerfile: declared.dockerfile,
            expose_port: declared.expose_port,
            suspend_wake: declared.suspend_wake,
            snapshots: !declared.snapshot_kinds.is_empty() || static_flag(&normalized, "snapshots"),
            docker: declared.docker || static_flag(&normalized, "docker"),
            disk: DISK_BACKENDS.contains(&normalized.as_str()),
            network_allowlist_domains: network_modes.contains("allowlist")
                && normalized != "kubernetes",
            network_allowlist_cidrs: network_modes.contains("allowlist")
                && normalized != "maritime",
            network_allowlist_mixed: network_modes.contains("allowlist") && normalized != "daytona",
            network_modes,
        };
        let supported_gpus = backend_gpus()
            .get(&normalized.as_str())
            .map(|gpus| gpus.iter().map(|gpu| (*gpu).to_string()).collect())
            .unwrap_or_default();
        profiles.insert(
            normalized.clone(),
            BackendCandidate {
                backend: normalized,
                healthy: true,
                hourly_rate_usd: base_hourly,
                capabilities,
                supported_gpus,
                priority: 0,
                vcpu_hourly_rate_usd: Some(vcpu_rate),
                ram_gib_hourly_rate_usd: Some(ram_rate),
            },
        );
    }
    profiles
}

fn gpu_supported(candidate: &BackendCandidate, gpu_class: &str) -> bool {
    if candidate.supported_gpus.is_empty() {
        return false;
    }
    let raw_supported: BTreeSet<String> = candidate
        .supported_gpus
        .iter()
        .map(|gpu| gpu.trim().to_uppercase())
        .collect();
    if raw_supported.contains("*") {
        return true;
    }
    let requested = gpu_class.trim().to_uppercase();
    if raw_supported.contains(&requested) {
        return true;
    }
    let base_gpu = requested
        .split_once(':')
        .map_or(requested.as_str(), |(head, _)| head)
        .trim();
    if raw_supported.contains(base_gpu) {
        return true;
    }
    let canonical_requested = normalize_gpu_class(gpu_class);
    if canonical_requested.is_empty() {
        return false;
    }
    candidate
        .supported_gpus
        .iter()
        .map(|gpu| normalize_gpu_class(gpu))
        .any(|canonical| canonical == canonical_requested)
}

/// Return `(eligible, health_rank)` where rank 0 is healthy, 1 degraded.
fn health_tier(
    candidate: &BackendCandidate,
    health_by_backend: Option<&BTreeMap<String, String>>,
) -> (bool, i64) {
    if !candidate.healthy {
        return (false, 2);
    }
    let Some(health) = health_by_backend else {
        return (true, 0);
    };
    let Some(raw_status) = health.get(&candidate.backend) else {
        return (true, 0);
    };
    let status = raw_status.trim().to_lowercase();
    if UNHEALTHY_STATUSES.contains(&status.as_str()) {
        return (false, 2);
    }
    if DEGRADED_STATUSES.contains(&status.as_str()) {
        return (true, 1);
    }
    (true, 0)
}

/// Return `(reason, health_rank)`; `reason` is `None` if eligible.
fn rejection_reason(
    candidate: &BackendCandidate,
    request: &PlacementRequest,
    allowed: &BTreeSet<String>,
    org_allowed: Option<&BTreeSet<String>>,
    excluded: &BTreeSet<String>,
    health_by_backend: Option<&BTreeMap<String, String>>,
) -> (Option<String>, i64) {
    let name = candidate.backend.as_str();
    if !allowed.contains(name) {
        return (Some("not_allowed".into()), 2);
    }
    if let Some(org_allowed) = org_allowed
        && !org_allowed.contains(name)
    {
        return (Some("not_allowed".into()), 2);
    }
    if excluded.contains(name) {
        return (Some("excluded".into()), 2);
    }

    let (healthy, health_rank) = health_tier(candidate, health_by_backend);
    if !healthy {
        return (Some("unhealthy".into()), 2);
    }

    let caps = &candidate.capabilities;
    if !caps.sessions {
        return (Some("missing_capability:sessions".into()), 2);
    }
    if request.requires_commands && !caps.commands {
        return (Some("missing_capability:commands".into()), 2);
    }
    if request.requires_dockerfile && !caps.dockerfile {
        return (Some("missing_capability:dockerfile".into()), 2);
    }
    if request.requires_expose_port && !caps.expose_port {
        return (Some("missing_capability:expose_port".into()), 2);
    }
    if request.requires_suspend_wake && !caps.suspend_wake {
        return (Some("missing_capability:suspend_wake".into()), 2);
    }
    if request.requires_snapshots && !caps.snapshots {
        return (Some("missing_capability:snapshots".into()), 2);
    }
    if request.requires_docker && !caps.docker {
        return (Some("missing_capability:docker".into()), 2);
    }
    if request.disk_mb.is_some() && !caps.disk {
        return (Some("missing_capability:disk".into()), 2);
    }

    if !caps.supports_network_mode(&request.network_mode) {
        return (
            Some(format!("unsupported_network_mode:{}", request.network_mode)),
            2,
        );
    }
    if request.network_mode == "allowlist" {
        let has_domains = !request.network_domains.is_empty();
        let has_cidrs = !request.network_cidrs.is_empty();
        if has_domains && !caps.network_allowlist_domains {
            return (Some("unsupported_network_allowlist:domains".into()), 2);
        }
        if has_cidrs && !caps.network_allowlist_cidrs {
            return (Some("unsupported_network_allowlist:cidrs".into()), 2);
        }
        if has_domains && has_cidrs && !caps.network_allowlist_mixed {
            return (Some("unsupported_network_allowlist:mixed".into()), 2);
        }
    }

    match &request.gpu_class {
        Some(gpu_class) => {
            if !gpu_supported(candidate, gpu_class) {
                return (Some(format!("unsupported_gpu:{gpu_class}")), 2);
            }
        }
        None => {
            if request.gpu_count > 0 && candidate.supported_gpus.is_empty() {
                return (Some("unsupported_gpu:any".into()), 2);
            }
        }
    }
    (None, health_rank)
}

/// Multi-cloud placement and failover router for sandbox backends.
#[derive(Debug, Clone)]
pub struct BackendRouter {
    profiles: BTreeMap<String, BackendCandidate>,
}

impl Default for BackendRouter {
    fn default() -> Self {
        Self::new(None)
    }
}

impl BackendRouter {
    pub fn new(profiles: Option<BTreeMap<String, BackendCandidate>>) -> Self {
        let source = profiles.unwrap_or_else(default_backend_profiles);
        let profiles = source
            .into_iter()
            .map(|(name, candidate)| (normalize_name(&name), candidate))
            .collect();
        Self { profiles }
    }

    /// Shallow copy of registered backend profiles.
    pub fn profiles(&self) -> BTreeMap<String, BackendCandidate> {
        self.profiles.clone()
    }

    /// Select the best backend and ordered fallbacks for `request`.
    pub fn select(
        &self,
        request: &PlacementRequest,
        allowed_backends: &[String],
        org_allowed_backends: Option<&[String]>,
        health_by_backend: Option<&BTreeMap<String, String>>,
    ) -> Result<PlacementDecision, ControlPlaneError> {
        let allowed: BTreeSet<String> = allowed_backends
            .iter()
            .map(|backend| normalize_name(backend))
            .collect();
        let org_allowed: Option<BTreeSet<String>> = org_allowed_backends.map(|values| {
            values
                .iter()
                .map(|backend| normalize_name(backend))
                .collect()
        });
        let excluded: BTreeSet<String> = request.excluded_backends.iter().cloned().collect();
        let normalized_health: Option<BTreeMap<String, String>> = health_by_backend.map(|health| {
            health
                .iter()
                .map(|(backend, status)| (normalize_name(backend), status.clone()))
                .collect()
        });

        let mut rejected: BTreeMap<String, String> = BTreeMap::new();
        let mut eligible: Vec<(BackendCandidate, i64, f64)> = Vec::new();

        for name in self.profiles.keys() {
            let candidate = &self.profiles[name];
            let (reason, health_rank) = rejection_reason(
                candidate,
                request,
                &allowed,
                org_allowed.as_ref(),
                &excluded,
                normalized_health.as_ref(),
            );
            match reason {
                Some(reason) => {
                    rejected.insert(name.clone(), reason);
                }
                None => {
                    let rate = candidate.estimate_hourly_rate(request.cpu, request.memory_mb);
                    eligible.push((candidate.clone(), health_rank, rate));
                }
            }
        }

        if eligible.is_empty() {
            return Err(no_eligible_backend_error(&rejected, Some(request)));
        }

        let ordered = rank(&eligible, request);
        let selected = ordered[0].backend.clone();
        let fallbacks = ordered[1..]
            .iter()
            .map(|candidate| candidate.backend.clone())
            .collect();
        Ok(PlacementDecision {
            selected_backend: selected,
            fallback_backends: fallbacks,
            rejected,
            strategy: request.strategy.as_str().to_string(),
        })
    }

    /// Execute `provision_fn` across `decision`'s ordered backends.
    ///
    /// Fails over to the next candidate only when `is_failover_error` (by
    /// default [`is_retryable_placement_error`]) returns `true`. Per-backend
    /// attempt outcomes are appended to `attempts`.
    pub async fn execute_with_failover<T, F, Fut>(
        &self,
        decision: &PlacementDecision,
        attempts: &mut Vec<FailoverAttempt>,
        is_failover_error: Option<&dyn Fn(&SandboxError) -> bool>,
        mut provision_fn: F,
    ) -> Result<(String, T), SandboxError>
    where
        F: FnMut(String) -> Fut,
        Fut: Future<Output = Result<T, SandboxError>>,
    {
        let predicate = |error: &SandboxError| match is_failover_error {
            Some(predicate) => predicate(error),
            None => is_retryable_placement_error(error),
        };
        let candidates = decision.ordered_backends();
        let last_index = candidates.len().saturating_sub(1);

        for (index, backend) in candidates.iter().enumerate() {
            match provision_fn(backend.clone()).await {
                Ok(result) => {
                    attempts.push(FailoverAttempt {
                        backend: backend.clone(),
                        succeeded: true,
                        error: None,
                        failover_triggered: false,
                    });
                    return Ok((backend.clone(), result));
                }
                Err(error) => {
                    let should_failover = index < last_index && predicate(&error);
                    attempts.push(FailoverAttempt {
                        backend: backend.clone(),
                        succeeded: false,
                        error: Some(error.clone()),
                        failover_triggered: should_failover,
                    });
                    if !should_failover {
                        return Err(error);
                    }
                }
            }
        }
        // Unreachable because a PlacementDecision always has a selected backend.
        Err(SandboxError::new(
            "No backend candidates available for failover.",
        ))
    }
}

fn rank(
    eligible: &[(BackendCandidate, i64, f64)],
    request: &PlacementRequest,
) -> Vec<BackendCandidate> {
    let pref_order: BTreeMap<&str, usize> = request
        .preferred_backends
        .iter()
        .enumerate()
        .map(|(index, backend)| (backend.as_str(), index))
        .collect();
    let pref_count = request.preferred_backends.len();

    let mut ranked: Vec<&(BackendCandidate, i64, f64)> = eligible.iter().collect();
    match request.strategy {
        PlacementStrategy::Preference => {
            ranked.sort_by(|a, b| {
                let a_pref = pref_order
                    .get(a.0.backend.as_str())
                    .copied()
                    .unwrap_or(pref_count);
                let b_pref = pref_order
                    .get(b.0.backend.as_str())
                    .copied()
                    .unwrap_or(pref_count);
                a.1.cmp(&b.1)
                    .then(a_pref.cmp(&b_pref))
                    .then(b.0.priority.cmp(&a.0.priority))
                    .then(a.2.partial_cmp(&b.2).unwrap_or(std::cmp::Ordering::Equal))
                    .then(a.0.backend.cmp(&b.0.backend))
            });
        }
        PlacementStrategy::Cost => {
            ranked.sort_by(|a, b| {
                let a_pref = pref_order
                    .get(a.0.backend.as_str())
                    .copied()
                    .unwrap_or(pref_count);
                let b_pref = pref_order
                    .get(b.0.backend.as_str())
                    .copied()
                    .unwrap_or(pref_count);
                a.1.cmp(&b.1)
                    .then(a.2.partial_cmp(&b.2).unwrap_or(std::cmp::Ordering::Equal))
                    .then(a_pref.cmp(&b_pref))
                    .then(b.0.priority.cmp(&a.0.priority))
                    .then(a.0.backend.cmp(&b.0.backend))
            });
        }
        PlacementStrategy::Balanced => {
            // Health tier first, then a deterministic composite combining
            // preference, normalized hourly cost, and priority.
            let min_rate = eligible
                .iter()
                .map(|item| item.2)
                .fold(f64::INFINITY, f64::min);
            let max_rate = eligible
                .iter()
                .map(|item| item.2)
                .fold(f64::NEG_INFINITY, f64::max);
            let rate_span = max_rate - min_rate;

            let min_prio = eligible
                .iter()
                .map(|item| item.0.priority)
                .min()
                .unwrap_or(0);
            let max_prio = eligible
                .iter()
                .map(|item| item.0.priority)
                .max()
                .unwrap_or(0);
            let prio_span = max_prio - min_prio;

            let score = |item: &(BackendCandidate, i64, f64)| -> f64 {
                let (candidate, _, rate) = item;
                let cost_norm = if rate_span > 0.0 {
                    (rate - min_rate) / rate_span
                } else {
                    0.0
                };
                let prio_norm = if prio_span > 0 {
                    (max_prio - candidate.priority) as f64 / prio_span as f64
                } else {
                    0.0
                };
                if pref_count > 0 {
                    let pref_norm = pref_order
                        .get(candidate.backend.as_str())
                        .map(|index| *index as f64 / pref_count as f64)
                        .unwrap_or(1.0);
                    0.55 * pref_norm + 0.35 * cost_norm + 0.10 * prio_norm
                } else {
                    0.75 * cost_norm + 0.25 * prio_norm
                }
            };

            ranked.sort_by(|a, b| {
                let a_pref = pref_order
                    .get(a.0.backend.as_str())
                    .copied()
                    .unwrap_or(pref_count);
                let b_pref = pref_order
                    .get(b.0.backend.as_str())
                    .copied()
                    .unwrap_or(pref_count);
                a.1.cmp(&b.1)
                    .then(
                        score(a)
                            .partial_cmp(&score(b))
                            .unwrap_or(std::cmp::Ordering::Equal),
                    )
                    .then(a.2.partial_cmp(&b.2).unwrap_or(std::cmp::Ordering::Equal))
                    .then(a_pref.cmp(&b_pref))
                    .then(b.0.priority.cmp(&a.0.priority))
                    .then(a.0.backend.cmp(&b.0.backend))
            });
        }
    }
    ranked
        .into_iter()
        .map(|(candidate, _, _)| candidate.clone())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn profile(name: &str, rate: f64, gpus: &[&str]) -> BackendCandidate {
        let mut candidate = BackendCandidate::new(name);
        candidate.hourly_rate_usd = rate;
        candidate.vcpu_hourly_rate_usd = Some(rate);
        candidate.ram_gib_hourly_rate_usd = Some(0.0);
        candidate.supported_gpus = gpus.iter().map(|gpu| (*gpu).to_string()).collect();
        candidate.capabilities = RouterCapabilities {
            sessions: true,
            commands: true,
            dockerfile: false,
            expose_port: true,
            suspend_wake: false,
            snapshots: false,
            docker: false,
            disk: false,
            network_modes: BTreeSet::from(["public".to_string()]),
            ..Default::default()
        };
        candidate
    }

    #[test]
    fn gpu_normalization_matches_reference_examples() {
        assert_eq!(normalize_gpu_class("NVIDIA H100 80GB HBM3:2"), "H100");
        assert_eq!(normalize_gpu_class("nvidia-tesla-t4"), "T4");
        assert_eq!(normalize_gpu_class("NVIDIA A100 80GB PCIe"), "A100-80GB");
        assert_eq!(normalize_gpu_class("NVIDIA GeForce RTX 4090"), "RTX4090");
        assert_eq!(normalize_gpu_class(""), "");
    }

    #[test]
    fn request_validation_rejects_bad_input() {
        assert!(
            PlacementRequest {
                cpu: 0.0,
                ..Default::default()
            }
            .normalized()
            .is_err()
        );
        assert!(
            PlacementRequest {
                network_mode: "bogus".into(),
                ..Default::default()
            }
            .normalized()
            .is_err()
        );
        let request = PlacementRequest {
            preferred_backends: vec!["Modal".into(), "modal ".into(), "".into()],
            ..Default::default()
        }
        .normalized()
        .unwrap();
        assert_eq!(request.preferred_backends, vec!["modal".to_string()]);
    }

    #[test]
    fn cost_strategy_prefers_the_cheapest_eligible() {
        let profiles = BTreeMap::from([
            ("aa".to_string(), profile("aa", 0.0, &[])),
            ("bb".to_string(), profile("bb", 2.0, &[])),
            ("cc".to_string(), profile("cc", 1.0, &[])),
        ]);
        let router = BackendRouter::new(Some(profiles));
        let request = PlacementRequest {
            strategy: PlacementStrategy::Cost,
            ..Default::default()
        };
        let decision = router
            .select(
                &request,
                &["aa".into(), "bb".into(), "cc".into()],
                None,
                None,
            )
            .unwrap();
        assert_eq!(decision.selected_backend, "aa");
        assert_eq!(decision.fallback_backends, vec!["cc", "bb"]);
    }

    #[test]
    fn preference_strategy_honours_order() {
        let profiles = BTreeMap::from([
            ("aa".to_string(), profile("aa", 0.0, &[])),
            ("bb".to_string(), profile("bb", 2.0, &[])),
        ]);
        let router = BackendRouter::new(Some(profiles));
        let request = PlacementRequest {
            strategy: PlacementStrategy::Preference,
            preferred_backends: vec!["bb".into()],
            ..Default::default()
        };
        let decision = router
            .select(&request, &["aa".into(), "bb".into()], None, None)
            .unwrap();
        assert_eq!(decision.selected_backend, "bb");
    }

    #[test]
    fn unhealthy_and_org_disallowed_backends_are_rejected() {
        let profiles = BTreeMap::from([
            ("aa".to_string(), profile("aa", 0.0, &[])),
            ("bb".to_string(), profile("bb", 0.0, &[])),
        ]);
        let router = BackendRouter::new(Some(profiles));
        let request = PlacementRequest::default();
        let health = BTreeMap::from([("aa".to_string(), "down".to_string())]);
        let decision = router
            .select(&request, &["aa".into(), "bb".into()], None, Some(&health))
            .unwrap();
        assert_eq!(decision.selected_backend, "bb");
        assert_eq!(decision.rejected["aa"], "unhealthy");

        let error = router
            .select(
                &request,
                &["aa".into(), "bb".into()],
                Some(&["cc".to_string()]),
                None,
            )
            .unwrap_err();
        assert_eq!(error.code, "no_eligible_backend");
        assert!(error.payload()["rejected"].is_object());
    }

    #[test]
    fn gpu_requirements_filter_candidates() {
        let profiles = BTreeMap::from([
            ("aa".to_string(), profile("aa", 0.0, &[])),
            ("bb".to_string(), profile("bb", 1.0, &["A100-80GB"])),
        ]);
        let router = BackendRouter::new(Some(profiles));
        let request = PlacementRequest {
            gpu_class: Some("NVIDIA A100 80GB".into()),
            gpu_count: 1,
            ..Default::default()
        };
        let decision = router
            .select(&request, &["aa".into(), "bb".into()], None, None)
            .unwrap();
        assert_eq!(decision.selected_backend, "bb");
        assert_eq!(decision.rejected["aa"], "unsupported_gpu:NVIDIA A100 80GB");
    }

    #[test]
    fn retryable_placement_errors_are_narrowly_classified() {
        let mut error = SandboxError::new("timed out");
        error.code = ErrorCode::Timeout;
        error.outcome = ErrorOutcome::Failed;
        assert!(is_retryable_placement_error(&error));

        error.outcome = ErrorOutcome::Unknown;
        assert!(!is_retryable_placement_error(&error));

        let mut created = SandboxError::new("insufficient capacity");
        created.code = ErrorCode::CreationFailed;
        created.outcome = ErrorOutcome::Failed;
        assert!(is_retryable_placement_error(&created));

        let mut config = SandboxError::new("bad config");
        config.code = ErrorCode::Configuration;
        config.outcome = ErrorOutcome::Failed;
        assert!(!is_retryable_placement_error(&config));
    }

    #[tokio::test]
    async fn failover_stops_on_non_retryable_errors() {
        let profiles = BTreeMap::from([
            ("aa".to_string(), profile("aa", 0.0, &[])),
            ("bb".to_string(), profile("bb", 0.0, &[])),
        ]);
        let router = BackendRouter::new(Some(profiles));
        let request = PlacementRequest::default();
        let decision = router
            .select(&request, &["aa".into(), "bb".into()], None, None)
            .unwrap();

        let mut attempts = Vec::new();
        let mut calls = 0;
        let primary = decision.selected_backend.clone();
        let result: Result<(String, ()), SandboxError> = router
            .execute_with_failover(&decision, &mut attempts, None, |backend| {
                calls += 1;
                let primary = primary.clone();
                async move {
                    if backend == primary {
                        let mut error = SandboxError::new("capacity exhausted");
                        error.code = ErrorCode::CapacityUnavailable;
                        error.outcome = ErrorOutcome::Failed;
                        Err(error)
                    } else {
                        Ok(())
                    }
                }
            })
            .await;
        let (backend, ()) = result.expect("failover succeeds");
        assert_eq!(calls, 2);
        assert_eq!(backend, decision.fallback_backends[0]);
        assert!(attempts[0].failover_triggered);
    }
}
