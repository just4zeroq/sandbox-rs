//! Tenant-aware sandbox lifecycle and metering service.
//!
//! A faithful port of `control_plane/service.py`: authentication and scopes,
//! placement and failover, runtime custody, execution metering, snapshots and
//! files, provider reconciliation and quarantine, alerts and webhooks, and the
//! supervised watchdog that reaps idle, expired, and orphaned resources.
//!
//! Python's process-local `threading` state maps to Tokio primitives: the
//! per-sandbox lifecycle locks become `Arc<tokio::sync::Mutex<()>>`, the
//! activity heartbeat and supervisor threads become spawned tasks, and the
//! runtime registry stays an in-process map guarded by a short-lived mutex.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use chrono::{DateTime, Duration as ChronoDuration, SecondsFormat, Utc};
use futures::future::BoxFuture;
use rust_decimal::Decimal;
use serde_json::{Map, Value, json};
use tokio::sync::Mutex as AsyncMutex;
use tokio::task::JoinHandle;
use uuid::Uuid;

use sandbox::exceptions::{ErrorCode, ErrorKind, ErrorOutcome, SandboxError};
use sandbox::types::{
    AgentRunResult, ExposedPort, FileInfo, NetworkPolicy, SandboxResult, SnapshotInfo, SnapshotKind,
};

use crate::authority::errors::{ControlPlaneError, provider_error_payload};
use crate::authority::interfaces::AuthorityStore;
use crate::authority::models::{Principal, Scope};
use crate::common::coordination::{Lease, LeaseCoordinator};
use crate::control_plane::agent_usage::{add_agent_usage, agent_usage_record, empty_agent_summary};
use crate::control_plane::attachments::{
    AttachmentAdapter, AttachmentCoordinator, AttachmentDescriptor, AttachmentError,
    AttachmentErrorKind, AttachmentRecord, BindingRegistry, ProviderBinding,
};
use crate::control_plane::connections::Connection;
use crate::control_plane::errors::normalize_provider_error;
use crate::control_plane::interfaces::{AttachmentStorage, SandboxStore};
use crate::control_plane::labels::validate_labels;
use crate::control_plane::models::{
    AlertConfiguration, OrganizationPolicy, RetentionPolicy, SandboxRecord,
};
use crate::control_plane::provenance::{
    INCARNATION_ID_LABEL, PROVENANCE_LABEL, SANDBOX_ID_LABEL, sign_provenance, verify_provenance,
};
use crate::control_plane::provider_ops::{
    ProviderHealthCheck, ProviderTerminator, apply_provider_labels, apply_tenant_ownership,
};
use crate::control_plane::reaper::{
    LivenessReport, OwnershipPredicate, ReapCandidate, ReapLimits, plan_reap,
};
use crate::control_plane::reconciliation::{
    PROVIDER_STATUSES, ProviderObservation, ProviderReconciler, isoformat, lookup_resource,
    normalize_observation, provider_timestamp,
};
use crate::control_plane::resource_metrics::{
    Clock, ResourceMonitor, ResourceSampler, STALE_SECONDS, SampleSink, TargetList,
};
use crate::control_plane::router::{BackendRouter, PlacementDecision, PlacementRequest};
use crate::control_plane::runtime::{AgentOptions, RuntimeFactory, SandboxRuntime, sdk_runtime_factory};
use crate::control_plane::security::redact_payload;
use crate::control_plane::store::{AlertUpdate, PolicyUpdate, PublishHook, RetentionUpdate};
use crate::control_plane::webhooks::{
    WEBHOOK_EVENT_TYPES, WebhookResolver, build_webhook_headers, build_webhook_payload,
    send_webhook_request, validate_webhook_url,
};

pub const SANDBOX_CONFIG_FIELDS: &[&str] = &[
    "preset",
    "cpu",
    "memory_mb",
    "disk_mb",
    "gpu",
    "timeout_secs",
    "idle_timeout_secs",
    "image",
    "env_vars",
    "allow_internet",
    "network",
    "app_name",
    "template",
    "snapshot_id",
    "workdir",
    "docker",
    "git_repo",
    "git_ref",
];

/// Backends whose exposed-port request header is the service's own provider key.
pub const PROVIDER_KEY_PORT_BACKENDS: &[&str] = &["tensorlake"];
/// Header names that carry an account credential rather than a per-port token.
pub const ACCOUNT_CREDENTIAL_HEADERS: &[&str] =
    &["authorization", "proxy-authorization", "cookie", "x-api-key"];

/// An idle timeout must comfortably exceed the in-flight heartbeat.
pub const MIN_IDLE_TIMEOUT_SECS: i64 = 60;
pub const ACTIVITY_HEARTBEAT_SECS: f64 = 15.0;

/// Backends that have no provider-account cost estimate to ask for.
const LOCAL_BACKENDS: &[&str] = &["docker", "local", "ray", "safehouse", "monty"];

/// Webhook delivery sender: `(url, payload, headers) -> (status, error)`.
pub type WebhookSender = Arc<
    dyn Fn(String, Vec<u8>, BTreeMap<String, String>) -> BoxFuture<'static, (Option<i64>, Option<String>)>
        + Send
        + Sync,
>;

type RuntimeMap = Arc<Mutex<BTreeMap<String, Arc<dyn SandboxRuntime>>>>;
type AttachmentMap = Arc<Mutex<BTreeMap<String, (AttachmentRecord, Arc<ProviderBinding>)>>>;
type LockMap = Arc<Mutex<BTreeMap<String, Arc<AsyncMutex<()>>>>>;

pub fn invalid(message: impl Into<String>) -> ControlPlaneError {
    ControlPlaneError::new(400, "invalid_request", message)
}

pub fn conflict_error(message: impl Into<String>) -> ControlPlaneError {
    ControlPlaneError::new(409, "conflict", message)
}

pub fn not_found_error(message: impl Into<String>) -> ControlPlaneError {
    ControlPlaneError::new(404, "not_found", message)
}

pub fn forbidden(message: impl Into<String>) -> ControlPlaneError {
    ControlPlaneError::new(403, "forbidden", message)
}

pub fn unsupported(message: impl Into<String>) -> ControlPlaneError {
    ControlPlaneError::new(400, "feature_not_supported", message)
}

/// Map a provider failure to the HTTP contract used by the reference API.
pub fn provider_failure(error: SandboxError) -> ControlPlaneError {
    // Reference contract: 504 for timeouts, 422 for configuration-class
    // failures, 502 for every other provider failure.
    let status = match error.code {
        ErrorCode::Timeout => 504,
        ErrorCode::BackendNotInstalled
        | ErrorCode::Configuration
        | ErrorCode::FeatureNotSupported => 422,
        _ => 502,
    };
    let payload = provider_error_payload(&error);
    ControlPlaneError::new(status, error.code.as_str().to_string(), error.message.clone())
        .with_details(payload)
}

/// `Decimal(str(value))`
fn decimal_of(value: f64) -> Decimal {
    value.to_string().parse().unwrap_or(Decimal::ZERO)
}

fn seconds(value: f64) -> u64 {
    value.max(0.0).round() as u64
}

/// `_invoke_terminator`: one tenant-aware call, never a legacy single-arg form.
fn invoke_terminator(
    terminator: &ProviderTerminator,
    organization_id: &str,
    provider_resource_id: &str,
) -> Result<(), SandboxError> {
    terminator.terminate(provider_resource_id, Some(organization_id))
}

/// One failed provisioning attempt, with its failover eligibility.
pub struct ProvisionFailure {
    pub control: ControlPlaneError,
    pub retryable: bool,
}

impl From<ControlPlaneError> for ProvisionFailure {
    fn from(control: ControlPlaneError) -> Self {
        Self {
            control,
            retryable: false,
        }
    }
}

impl ProvisionFailure {
    fn provider(error: SandboxError) -> Self {
        let retryable = crate::control_plane::router::is_retryable_placement_error(&error);
        Self {
            control: provider_failure(error),
            retryable,
        }
    }
}

/// Provisioning progress shared by the failover attempts.
pub struct ProvisionState {
    pub attempt_index: usize,
    pub incarnation_id: Option<String>,
}

/// The single failure a runtime call can produce while holding custody.
#[derive(Debug, Clone)]
pub enum RuntimeFailure {
    Provider(SandboxError),
    Control(ControlPlaneError),
}

impl From<SandboxError> for RuntimeFailure {
    fn from(error: SandboxError) -> Self {
        Self::Provider(error)
    }
}

impl From<ControlPlaneError> for RuntimeFailure {
    fn from(error: ControlPlaneError) -> Self {
        Self::Control(error)
    }
}

impl RuntimeFailure {
    pub fn into_control(self) -> ControlPlaneError {
        match self {
            Self::Provider(error) => provider_failure(error),
            Self::Control(error) => error,
        }
    }

    pub fn provider_error(&self) -> Option<&SandboxError> {
        match self {
            Self::Provider(error) => Some(error),
            Self::Control(_) => None,
        }
    }
}

/// Outcome of one `_call_runtime` operation.
pub enum RuntimeOutcome {
    Files(Vec<FileInfo>),
    Bytes(Vec<u8>),
    Unit,
    Port(ExposedPort),
    Snapshot(SnapshotInfo),
}

impl RuntimeOutcome {
    pub fn unit(self) {
        debug_assert!(matches!(self, Self::Unit));
    }
}

/// Which session operation `_call_runtime` should perform.
enum RuntimeCall<'a> {
    ListFiles(&'a str),
    ReadFile(&'a str),
    WriteFile(&'a str, &'a [u8]),
    Snapshot(Option<SnapshotKind>),
    Suspend,
    Wake,
    ExposePort(i32),
}

impl RuntimeCall<'_> {
    fn op(&self) -> &'static str {
        match self {
            Self::ListFiles(_) => "list_files",
            Self::ReadFile(_) => "read_file",
            Self::WriteFile(_, _) => "write_file",
            Self::Snapshot(_) => "snapshot",
            Self::Suspend => "suspend",
            Self::Wake => "wake",
            Self::ExposePort(_) => "expose_port",
        }
    }

    async fn invoke(&self, runtime: &Arc<dyn SandboxRuntime>) -> Result<RuntimeOutcome, SandboxError> {
        match self {
            Self::ListFiles(path) => runtime.list_files(path).await.map(RuntimeOutcome::Files),
            Self::ReadFile(path) => runtime.read_file(path).await.map(RuntimeOutcome::Bytes),
            Self::WriteFile(path, content) => runtime
                .write_file(path, content)
                .await
                .map(|()| RuntimeOutcome::Unit),
            Self::Snapshot(kind) => runtime
                .snapshot(*kind)
                .await
                .map(RuntimeOutcome::Snapshot),
            Self::Suspend => runtime.suspend().await.map(|()| RuntimeOutcome::Unit),
            Self::Wake => runtime.wake().await.map(|()| RuntimeOutcome::Unit),
            Self::ExposePort(port) => runtime
                .expose_port(*port)
                .await
                .map(RuntimeOutcome::Port),
        }
    }
}

/// Options mirroring the reference constructor's keyword arguments.
#[derive(Clone)]
pub struct ControlPlaneOptions {
    pub sandbox_factory: RuntimeFactory,
    pub customer_markup: Decimal,
    pub allowed_backends: Option<Vec<String>>,
    pub provider_reconcilers: BTreeMap<String, Arc<dyn ProviderReconciler>>,
    pub provider_settings: BTreeMap<String, BTreeMap<String, String>>,
    pub provider_health_checks: BTreeMap<String, Arc<ProviderHealthCheck>>,
    pub provider_terminators: BTreeMap<String, ProviderTerminator>,
    pub attachment_bindings: Vec<ProviderBinding>,
    pub attachment_adapters: BTreeMap<String, Arc<dyn AttachmentAdapter>>,
    pub supervision_interval_secs: f64,
    pub resource_sampling_interval_secs: f64,
    pub idle_timeout_secs: Option<f64>,
    pub allow_unrecorded_snapshots: bool,
    pub router: Option<BackendRouter>,
    pub destroy_on_close: bool,
    pub orphan_reap_limits: ReapLimits,
    pub provenance_key: Option<Vec<u8>>,
    pub lease_coordinator: Option<Arc<dyn LeaseCoordinator>>,
    pub lease_owner_id: Option<String>,
    pub lease_ttl_secs: f64,
    pub reconciliation_batch_limit: usize,
    pub reconciliation_backoff_base_secs: f64,
    pub reconciliation_backoff_max_secs: f64,
    pub webhook_url_resolver: Option<Arc<WebhookResolver>>,
    pub webhook_sender: Option<WebhookSender>,
    pub now: Option<Clock>,
}

impl Default for ControlPlaneOptions {
    fn default() -> Self {
        Self {
            sandbox_factory: sdk_runtime_factory(),
            customer_markup: Decimal::ONE,
            allowed_backends: None,
            provider_reconcilers: BTreeMap::new(),
            provider_settings: BTreeMap::new(),
            provider_health_checks: BTreeMap::new(),
            provider_terminators: BTreeMap::new(),
            attachment_bindings: Vec::new(),
            attachment_adapters: BTreeMap::new(),
            supervision_interval_secs: 30.0,
            resource_sampling_interval_secs: 15.0,
            idle_timeout_secs: None,
            allow_unrecorded_snapshots: false,
            router: None,
            destroy_on_close: true,
            orphan_reap_limits: ReapLimits::default(),
            provenance_key: None,
            lease_coordinator: None,
            lease_owner_id: None,
            lease_ttl_secs: 60.0,
            reconciliation_batch_limit: 100,
            reconciliation_backoff_base_secs: 5.0,
            reconciliation_backoff_max_secs: 300.0,
            webhook_url_resolver: None,
            webhook_sender: None,
            now: None,
        }
    }
}

/// Counts one sandbox's in-flight operations, released explicitly.
struct ActivityGuard {
    sandbox_id: String,
}

pub struct ControlPlaneService {
    /// Tenant identity, sandbox records and every other durable row.
    pub store: Arc<dyn SandboxStore>,
    pub authority: Arc<dyn AuthorityStore>,
    pub repository: Arc<dyn AttachmentStorage>,
    router: BackendRouter,
    allow_unrecorded_snapshots: bool,
    sandbox_factory: RuntimeFactory,
    customer_markup: Decimal,
    allowed_backends: BTreeSet<String>,
    runtimes: RuntimeMap,
    runtime_attachment_records: AttachmentMap,
    attachment_bindings: Vec<ProviderBinding>,
    binding_registry: Arc<BindingRegistry>,
    attachment_adapters: BTreeMap<String, Arc<dyn AttachmentAdapter>>,
    attachment_backends: BTreeSet<String>,
    attachment_coordinators: BTreeMap<String, Arc<AttachmentCoordinator>>,
    lifecycle_locks: LockMap,
    provider_reconcilers: BTreeMap<String, Arc<dyn ProviderReconciler>>,
    provider_settings: BTreeMap<String, BTreeMap<String, String>>,
    provider_health_checks: BTreeMap<String, Arc<ProviderHealthCheck>>,
    provider_terminators: BTreeMap<String, ProviderTerminator>,
    provenance_key: Option<Vec<u8>>,
    supervision_interval_secs: f64,
    destroy_on_close: bool,
    orphan_reap_limits: ReapLimits,
    orphan_first_seen: Arc<Mutex<BTreeMap<(String, String, String), DateTime<Utc>>>>,
    idle_timeout_secs: Option<f64>,
    active_operations: Arc<Mutex<BTreeMap<String, usize>>>,
    activity_heartbeat_secs: f64,
    heartbeat_task: Arc<AsyncMutex<Option<JoinHandle<()>>>>,
    supervisor_stop: Arc<tokio::sync::Notify>,
    supervisor_stopping: Arc<AtomicBool>,
    supervisor_task: Arc<AsyncMutex<Option<JoinHandle<()>>>>,
    supervisor_owner: String,
    lease_coordinator: Option<Arc<dyn LeaseCoordinator>>,
    lease_owner_id: String,
    lease_ttl_secs: f64,
    active_watchdog_lease: Arc<Mutex<Option<Lease>>>,
    reconciliation_batch_limit: usize,
    reconciliation_backoff_base_secs: f64,
    reconciliation_backoff_max_secs: f64,
    reconciliation_backoff: Arc<Mutex<BTreeMap<String, (u32, DateTime<Utc>)>>>,
    reconciliation_cursors: Arc<Mutex<BTreeMap<String, (String, String)>>>,
    webhook_url_resolver: Option<Arc<WebhookResolver>>,
    webhook_sender: Option<WebhookSender>,
    now: Clock,
    resource_sampling_interval_secs: f64,
    resource_monitor: Arc<AsyncMutex<Option<ResourceMonitor>>>,
    resource_pruned_at: Arc<Mutex<Option<DateTime<Utc>>>>,
}

impl ControlPlaneService {
    pub async fn new(
        store: Arc<dyn SandboxStore>,
        authority: Arc<dyn AuthorityStore>,
        options: ControlPlaneOptions,
    ) -> Result<Arc<Self>, ControlPlaneError> {
        let job_only: BTreeSet<String> = sandbox::backends::BACKENDS
            .iter()
            .filter(|name| {
                !sandbox::backends::backend_capabilities(name)
                    .map(|caps| caps.sessions)
                    .unwrap_or(true)
            })
            .map(|name| (*name).to_string())
            .collect();
        let allowed_backends: BTreeSet<String> = match &options.allowed_backends {
            None => sandbox::backends::BACKENDS
                .iter()
                .filter(|name| !job_only.contains(**name))
                .map(|name| (*name).to_string())
                .collect(),
            Some(names) => names.iter().map(|name| name.trim().to_lowercase()).collect(),
        };
        let offending: Vec<&String> = allowed_backends.intersection(&job_only).collect();
        if !offending.is_empty() {
            return Err(invalid(format!(
                "allowed_backends includes job-only backends that cannot create sandboxes: {offending:?}"
            )));
        }
        if options.customer_markup < Decimal::ZERO {
            return Err(invalid("customer_markup must be non-negative"));
        }
        if options
            .idle_timeout_secs
            .is_some_and(|value| value != 0.0 && value < MIN_IDLE_TIMEOUT_SECS as f64)
        {
            return Err(invalid(format!(
                "idle_timeout_secs must be 0 (disabled) or at least {MIN_IDLE_TIMEOUT_SECS} seconds"
            )));
        }
        if options.lease_ttl_secs <= 0.0 {
            return Err(invalid("lease_ttl_secs must be positive"));
        }
        if options.reconciliation_batch_limit < 1 {
            return Err(invalid("reconciliation_batch_limit must be positive"));
        }
        if options.reconciliation_backoff_base_secs <= 0.0 {
            return Err(invalid(
                "reconciliation_backoff_base_secs must be positive",
            ));
        }
        if options.reconciliation_backoff_max_secs < options.reconciliation_backoff_base_secs {
            return Err(invalid("reconciliation_backoff_max_secs must be >= base"));
        }
        if options.resource_sampling_interval_secs != 0.0
            && !(5.0..=15.0).contains(&options.resource_sampling_interval_secs)
        {
            return Err(invalid(
                "resource sampling interval must be 0 (disabled) or 5–15 seconds",
            ));
        }
        let supervisor_owner = format!("supervisor-{}", Uuid::new_v4().simple());
        let binding_registry = Arc::new(
            BindingRegistry::new(options.attachment_bindings.clone())
                .map_err(|error| invalid(error.to_string()))?,
        );
        let repository = store.attachment_repository();
        // Durable binding authority has to exist before a create can publish an
        // attachment inside its lifecycle transaction; without it `resolve`
        // would reject every handle for want of a stored version.
        if !options.attachment_bindings.is_empty() || !options.attachment_adapters.is_empty() {
            binding_registry
                .attach_repository(Arc::clone(&repository))
                .await
                .map_err(|error| invalid(error.to_string()))?;
        }
        let mut attachment_backends: BTreeSet<String> = options
            .attachment_bindings
            .iter()
            .map(|binding| binding.backend.clone())
            .collect();
        attachment_backends.extend(options.attachment_adapters.keys().cloned());
        let mut attachment_coordinators = BTreeMap::new();
        for (backend, adapter) in &options.attachment_adapters {
            attachment_coordinators.insert(
                backend.clone(),
                Arc::new(AttachmentCoordinator::new(
                    repository.clone(),
                    Arc::clone(&binding_registry),
                    Some(Arc::clone(adapter)),
                )),
            );
        }
        let idle_timeout_secs = options.idle_timeout_secs.filter(|value| *value != 0.0);
        let now = options
            .now
            .clone()
            .unwrap_or_else(|| Arc::new(Utc::now) as Clock);
        let service = Arc::new(Self {
            store,
            authority,
            repository,
            router: options.router.clone().unwrap_or_default(),
            allow_unrecorded_snapshots: options.allow_unrecorded_snapshots,
            sandbox_factory: Arc::clone(&options.sandbox_factory),
            customer_markup: options.customer_markup,
            allowed_backends,
            runtimes: Arc::new(Mutex::new(BTreeMap::new())),
            runtime_attachment_records: Arc::new(Mutex::new(BTreeMap::new())),
            attachment_bindings: options.attachment_bindings.clone(),
            binding_registry,
            attachment_adapters: options.attachment_adapters.clone(),
            attachment_backends,
            attachment_coordinators,
            lifecycle_locks: Arc::new(Mutex::new(BTreeMap::new())),
            provider_reconcilers: options.provider_reconcilers.clone(),
            provider_settings: options.provider_settings.clone(),
            provider_health_checks: options.provider_health_checks.clone(),
            provider_terminators: options.provider_terminators.clone(),
            provenance_key: options.provenance_key.clone(),
            supervision_interval_secs: options.supervision_interval_secs,
            destroy_on_close: options.destroy_on_close,
            orphan_reap_limits: options.orphan_reap_limits.clone(),
            orphan_first_seen: Arc::new(Mutex::new(BTreeMap::new())),
            idle_timeout_secs,
            active_operations: Arc::new(Mutex::new(BTreeMap::new())),
            activity_heartbeat_secs: ACTIVITY_HEARTBEAT_SECS,
            heartbeat_task: Arc::new(AsyncMutex::new(None)),
            supervisor_stop: Arc::new(tokio::sync::Notify::new()),
            supervisor_stopping: Arc::new(AtomicBool::new(false)),
            supervisor_task: Arc::new(AsyncMutex::new(None)),
            supervisor_owner: supervisor_owner.clone(),
            lease_coordinator: options.lease_coordinator.clone(),
            lease_owner_id: options.lease_owner_id.clone().unwrap_or(supervisor_owner),
            lease_ttl_secs: options.lease_ttl_secs,
            active_watchdog_lease: Arc::new(Mutex::new(None)),
            reconciliation_batch_limit: options.reconciliation_batch_limit,
            reconciliation_backoff_base_secs: options.reconciliation_backoff_base_secs,
            reconciliation_backoff_max_secs: options.reconciliation_backoff_max_secs,
            reconciliation_backoff: Arc::new(Mutex::new(BTreeMap::new())),
            reconciliation_cursors: Arc::new(Mutex::new(BTreeMap::new())),
            webhook_url_resolver: options.webhook_url_resolver.clone(),
            webhook_sender: options.webhook_sender.clone(),
            now,
            resource_sampling_interval_secs: options.resource_sampling_interval_secs,
            resource_monitor: Arc::new(AsyncMutex::new(None)),
            resource_pruned_at: Arc::new(Mutex::new(None)),
        });
        Ok(service)
    }

    /// Current time, honoring the injected clock.
    pub fn now(&self) -> DateTime<Utc> {
        (self.now)()
    }

    pub fn now_iso(&self) -> String {
        isoformat(self.now())
    }

    fn require(&self, principal: &Principal, scope: Scope) -> Result<(), ControlPlaneError> {
        if principal.allows(scope.clone()) {
            Ok(())
        } else {
            Err(forbidden(format!("API key requires scope: {scope}")))
        }
    }

    fn require_any(&self, principal: &Principal, scopes: &[Scope]) -> Result<(), ControlPlaneError> {
        if scopes.iter().any(|scope| principal.allows(scope.clone())) {
            Ok(())
        } else {
            let names: Vec<&str> = scopes.iter().map(Scope::as_str).collect();
            Err(forbidden(format!(
                "API key requires one of: {}",
                names.join(", ")
            )))
        }
    }

    // -- identity -----------------------------------------------------------

    pub async fn bootstrap_organization(
        &self,
        name: &str,
    ) -> Result<(Value, Value), ControlPlaneError> {
        let organization = self.store.create_organization(name).await?;
        let organization_id = organization
            .get("id")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let key = self
            .store
            .issue_api_key(
                organization_id,
                "Initial key",
                &["*".to_string()],
                None,
            )
            .await?;
        Ok((organization, key))
    }

    pub async fn authenticate(
        &self,
        secret: &str,
        scope: Scope,
    ) -> Result<Principal, ControlPlaneError> {
        let principal = self.store.authenticate(secret).await?;
        self.require(&principal, scope)?;
        Ok(principal)
    }

    pub async fn issue_api_key(
        &self,
        principal: &Principal,
        name: &str,
        scopes: &[String],
        expires_at: Option<&str>,
    ) -> Result<Value, ControlPlaneError> {
        self.require(principal, Scope::KeysWrite)?;
        let mut requested: Vec<String> = scopes.iter().map(|item| item.trim().to_string()).collect();
        requested.sort();
        requested.dedup();
        if !principal.scopes.contains(&Scope::Wildcard) {
            let disallowed: Vec<&String> = requested
                .iter()
                .filter(|scope| !principal.allows_str(scope))
                .collect();
            if !disallowed.is_empty() {
                return Err(forbidden(format!(
                    "API key cannot grant scopes it does not possess: {}",
                    disallowed
                        .iter()
                        .map(|value| value.as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                )));
            }
        }
        self.store
            .issue_api_key(&principal.organization_id, name, &requested, expires_at)
            .await
    }

    // -- placement ----------------------------------------------------------

    pub async fn resolve_placement(
        &self,
        principal: &Principal,
        config: &Value,
        placement: Option<&Value>,
    ) -> Result<PlacementDecision, ControlPlaneError> {
        if config.get("snapshot_id").is_some_and(|value| !value.is_null()) {
            return Err(invalid("snapshot_id requires an explicit backend"));
        }
        let opts = placement.and_then(Value::as_object).cloned().unwrap_or_default();
        let mut network_mode = String::new();
        let mut network_domains: Vec<String> = Vec::new();
        let mut network_cidrs: Vec<String> = Vec::new();
        match config.get("network") {
            Some(network) if !network.is_null() => {
                // A policy is only accepted as the typed value elsewhere; here
                // the object form carries the same fields.
                let network = network
                    .as_object()
                    .ok_or_else(|| invalid("network must be a NetworkPolicy"))?;
                network_mode = network
                    .get("mode")
                    .and_then(Value::as_str)
                    .unwrap_or("public")
                    .to_string();
                network_domains = string_list(network.get("domains"));
                network_cidrs = string_list(network.get("cidrs"));
            }
            _ => {
                if config.get("allow_internet") == Some(&Value::Bool(false)) {
                    network_mode = "none".into();
                } else {
                    network_mode = opts
                        .get("network_mode")
                        .and_then(Value::as_str)
                        .unwrap_or("public")
                        .to_string();
                    network_domains = string_list(opts.get("network_domains"));
                    network_cidrs = string_list(opts.get("network_cidrs"));
                }
            }
        }
        let gpu = config.get("gpu");
        let mut gpu_class = opts
            .get("gpu_class")
            .and_then(Value::as_str)
            .map(String::from);
        let mut gpu_count = opts.get("gpu_count").and_then(Value::as_i64).unwrap_or(0);
        if gpu_class.is_none()
            && let Some(text) = gpu.and_then(Value::as_str).map(str::trim).filter(|text| !text.is_empty())
        {
            let mut parts = text.splitn(2, ':');
            gpu_class = parts.next().map(|part| part.trim().to_string());
            match parts.next() {
                Some(count) if count.trim().parse::<i64>().is_ok() => {
                    gpu_count = gpu_count.max(count.trim().parse().unwrap_or(0));
                }
                _ => gpu_count = gpu_count.max(1),
            }
        }
        let request = PlacementRequest {
            cpu: config.get("cpu").and_then(Value::as_f64).unwrap_or(1.0),
            memory_mb: config
                .get("memory_mb")
                .and_then(Value::as_i64)
                .unwrap_or(1024),
            disk_mb: config.get("disk_mb").and_then(Value::as_i64),
            gpu_class,
            gpu_count,
            network_mode,
            network_domains,
            network_cidrs,
            requires_dockerfile: truthy(opts.get("requires_dockerfile"))
                || config.get("dockerfile").is_some_and(|value| !value.is_null()),
            requires_expose_port: truthy(opts.get("requires_expose_port")),
            requires_suspend_wake: truthy(opts.get("requires_suspend_wake")),
            requires_snapshots: truthy(opts.get("requires_snapshots")),
            requires_commands: truthy(opts.get("requires_commands"))
                || config.get("preset").is_some_and(|value| !value.is_null())
                || config.get("git_repo").is_some_and(|value| !value.is_null()),
            requires_docker: truthy(opts.get("requires_docker"))
                || truthy(config.get("docker")),
            preferred_backends: string_list(opts.get("preferred_backends")),
            excluded_backends: string_list(opts.get("excluded_backends")),
            strategy: opts
                .get("strategy")
                .and_then(Value::as_str)
                .and_then(crate::control_plane::router::PlacementStrategy::parse)
                .unwrap_or_default(),
        };
        let policy = self.store.get_policy(&principal.organization_id).await?;
        let org_allowed = policy.allowed_backends.clone();
        let stored_health = self.store.list_provider_health().await?;
        let mut health_by_backend = BTreeMap::new();
        for (name, row) in stored_health {
            if let Some(status) = row.get("status").and_then(Value::as_str) {
                health_by_backend.insert(name, status.to_string());
            }
        }
        let allowed: Vec<String> = self.allowed_backends.iter().cloned().collect();
        self.router.select(
            &request,
            &allowed,
            org_allowed.as_deref(),
            if health_by_backend.is_empty() {
                None
            } else {
                Some(&health_by_backend)
            },
        )
    }

    /// Estimate an hourly rate from bundled pricing.
    pub fn estimate_hourly_rate(backend: &str, config: &Value) -> Decimal {
        let price = sandbox::pricing::get_backend_pricing(backend);
        let vcpu = price
            .and_then(|value| value.get("vcpu_per_hour_usd"))
            .map(|value| decimal_of(value.as_f64().unwrap_or(0.0)))
            .unwrap_or(Decimal::ZERO);
        let ram = price
            .and_then(|value| value.get("ram_gib_per_hour_usd"))
            .map(|value| decimal_of(value.as_f64().unwrap_or(0.0)))
            .unwrap_or(Decimal::ZERO);
        let cpu = config.get("cpu").and_then(Value::as_f64).unwrap_or(1.0);
        let memory = config
            .get("memory_mb")
            .and_then(Value::as_f64)
            .unwrap_or(1024.0);
        vcpu * decimal_of(cpu) + ram * (decimal_of(memory) / Decimal::from(1024))
    }

    fn price_version() -> String {
        sandbox::pricing::get_pricing().last_updated.clone()
    }

    // -- creation -----------------------------------------------------------

    #[allow(clippy::too_many_arguments)]
    pub async fn create_sandbox(
        &self,
        principal: &Principal,
        backend: Option<&str>,
        config: &Value,
        idempotency_key: Option<&str>,
        labels: Option<&BTreeMap<String, String>>,
        placement: Option<&Value>,
    ) -> Result<SandboxRecord, ControlPlaneError> {
        self.require(principal, Scope::SandboxesCreate)?;
        let labels = validate_labels(labels, false).map_err(invalid)?;
        let auto_route = backend.is_none_or(|name| name.trim().eq_ignore_ascii_case("auto"));
        let normalized_backend = if auto_route {
            "auto".to_string()
        } else {
            backend.unwrap_or_default().trim().to_lowercase()
        };
        if !auto_route && !self.allowed_backends.contains(&normalized_backend) {
            return Err(invalid(format!(
                "backend is not enabled: {normalized_backend}"
            )));
        }
        let mut config = config
            .as_object()
            .cloned()
            .ok_or_else(|| invalid("config must be an object"))?;
        let unknown: Vec<String> = config
            .keys()
            .filter(|key| !SANDBOX_CONFIG_FIELDS.contains(&key.as_str()))
            .cloned()
            .collect();
        if !unknown.is_empty() {
            let mut names = unknown;
            names.sort();
            return Err(invalid(format!(
                "unsupported sandbox configuration: {}",
                names.join(", ")
            )));
        }
        if let Some(key) = idempotency_key {
            let length = key.chars().count();
            if !(1..=255).contains(&length) {
                return Err(invalid("idempotency key must contain 1 to 255 characters"));
            }
        }
        if let Some(snapshot_id) = config.get("snapshot_id").filter(|value| !value.is_null()) {
            if auto_route {
                return Err(invalid("snapshot_id requires an explicit backend"));
            }
            self.require_snapshot_access(principal, &normalized_backend, snapshot_id)
                .await?;
        }
        if let Some(network) = config.get("network").filter(|value| !value.is_null()) {
            if !network.is_object() {
                return Err(invalid("network must be a NetworkPolicy"));
            }
            if config.get("allow_internet").is_some_and(|value| !value.is_null()) {
                return Err(invalid(
                    "Pass either network or allow_internet, not both",
                ));
            }
        }
        let request_config = config.clone();
        // A control-plane setting, recorded with the sandbox but never passed
        // to the provider.
        let idle_timeout = config.remove("idle_timeout_secs");
        if let Some(value) = idle_timeout.filter(|value| !value.is_null()) {
            match value.as_i64() {
                Some(number) if number >= MIN_IDLE_TIMEOUT_SECS => {}
                _ => {
                    return Err(invalid(format!(
                        "idle_timeout_secs must be an integer of at least {MIN_IDLE_TIMEOUT_SECS} seconds"
                    )));
                }
            }
        }
        let mut persisted_config = request_config.clone();
        if let Some(env_vars) = persisted_config.remove("env_vars") {
            if let Some(map) = env_vars.as_object()
                && !map.is_empty()
            {
                let mut names: Vec<String> = map.keys().cloned().collect();
                names.sort();
                persisted_config.insert("env_var_names".into(), json!(names));
            }
        }
        let mut request_payload = Map::new();
        request_payload.insert("backend".into(), json!(normalized_backend));
        for (key, value) in &request_config {
            request_payload.insert(key.clone(), value.clone());
        }
        if !labels.is_empty() {
            request_payload.insert("labels".into(), json!(labels));
        }
        if auto_route && placement.is_some_and(|value| !value.is_null()) {
            request_payload.insert("placement".into(), placement.cloned().unwrap_or(Value::Null));
        }
        let request_payload = Value::Object(request_payload);

        if auto_route
            && let Some(key) = idempotency_key
            && let Some(existing) = self
                .store
                .find_idempotent_sandbox(&principal.organization_id, key, &request_payload)
                .await?
        {
            return Ok(existing);
        }

        let config_value = Value::Object(config.clone());
        let decision = if auto_route {
            self.resolve_placement(principal, &config_value, placement)
                .await?
        } else {
            PlacementDecision {
                selected_backend: normalized_backend.clone(),
                fallback_backends: Vec::new(),
                rejected: BTreeMap::new(),
                strategy: "preference".into(),
            }
        };

        let timestamp = self.now_iso();
        self.accrue_active(principal, Some(&timestamp)).await?;
        let hourly_rate = Self::estimate_hourly_rate(&decision.selected_backend, &config_value);
        let (record, claimed) = self
            .store
            .claim_sandbox_creation(
                &principal.organization_id,
                &decision.selected_backend,
                &Value::Object(persisted_config),
                idempotency_key,
                Some(&request_payload),
                Some(&timestamp),
                &hourly_rate.to_string(),
                "USD",
                &Self::price_version(),
                principal.api_key_id.as_deref(),
                true,
                &labels,
                None,
            )
            .await?;
        if !claimed {
            return Ok(record);
        }

        let candidates = decision.ordered_backends();
        let mut state = ProvisionState {
            attempt_index: 0,
            incarnation_id: record.incarnation_id.clone(),
        };
        let mut last_error: Option<ControlPlaneError> = None;
        for (index, chosen) in candidates.iter().enumerate() {
            let outcome = self
                .provision_on_backend(
                    principal,
                    &record.id,
                    chosen,
                    &config_value,
                    &labels,
                    &mut state,
                    &candidates,
                    index,
                )
                .await;
            match outcome {
                Ok(created) => return Ok(created),
                Err(failure) => {
                    let retryable = failure.retryable;
                    last_error = Some(failure.control);
                    if index + 1 >= candidates.len() || !retryable {
                        break;
                    }
                }
            }
        }
        Err(last_error.unwrap_or_else(|| conflict_error("sandbox creation failed")))
    }

    /// One backend attempt, recording its failure for the caller.
    #[allow(clippy::too_many_arguments)]
    async fn provision_on_backend(
        &self,
        principal: &Principal,
        sandbox_id: &str,
        chosen: &str,
        config: &Value,
        labels: &BTreeMap<String, String>,
        state: &mut ProvisionState,
        candidates: &[String],
        chosen_index: usize,
    ) -> Result<SandboxRecord, ProvisionFailure> {
        let current_index = chosen_index;
        let mut runtime: Option<Arc<dyn SandboxRuntime>> = None;
        let mut runtime_verified = false;
        let mut binding: Option<Arc<ProviderBinding>> = None;
        let mut publication: Option<AttachmentRecord> = None;
        let attempt = self.provision_inner(
            principal,
            sandbox_id,
            chosen,
            config,
            labels,
            state,
            &mut runtime,
            &mut runtime_verified,
            &mut binding,
            &mut publication,
        )
        .await;
        if let Err(failure) = attempt {
            let mut error = failure.control;
            let retryable = failure.retryable;
            if let Some(handle) = &runtime
                && runtime_verified
            {
                // Provenance succeeded but publication did not. Keep the known
                // owned identity and ambiguous cleanup outcome, never an
                // unverified handle or its claimed provider identity.
                self.runtimes
                    .lock()
                    .expect("runtime registry")
                    .insert(sandbox_id.to_string(), Arc::clone(handle));
                let mut created = SandboxError::with_kind(
                    ErrorKind::Creation,
                    "Runtime publication failed.",
                );
                created.backend = Some(chosen.to_string());
                created.op = Some("create".into());
                created.outcome = ErrorOutcome::Unknown;
                created.retryable = false;
                if let Some(resource) = handle.provider_resource_id() {
                    created
                        .context
                        .insert("provider_resource_id".into(), json!(resource));
                }
                created.context.insert("cleanup_status".into(), json!("unknown"));
                error = provider_failure(created);
            }
            let completed_at = self.now_iso();
            let payload = error.details.clone().unwrap_or_else(|| json!({}));
            let cleanup_status = payload
                .get("context")
                .and_then(|context| context.get("cleanup_status"))
                .and_then(Value::as_str)
                .map(String::from);
            let provider_resource_id = payload
                .get("context")
                .and_then(|context| context.get("provider_resource_id"))
                .and_then(Value::as_str)
                .map(String::from);
            let retry_status = Self::retry_status(&error, cleanup_status.as_deref());
            if current_index + 1 < candidates.len() && retryable {
                let next_backend = candidates[current_index + 1].clone();
                let next_incarnation = format!("inc_{}", Uuid::new_v4().simple());
                self.store
                    .advance_sandbox_creation_failover(
                        sandbox_id,
                        &next_backend,
                        &Self::estimate_hourly_rate(&next_backend, config).to_string(),
                        Some(&payload),
                        &retry_status,
                        cleanup_status.as_deref(),
                        Some(&completed_at),
                        Some(&next_incarnation),
                    )
                    .await?;
                state.incarnation_id = Some(next_incarnation);
            } else {
                self.store
                    .complete_sandbox_creation(
                        sandbox_id,
                        "failed",
                        Some(&payload),
                        &retry_status,
                        cleanup_status.as_deref(),
                        provider_resource_id.as_deref(),
                        None,
                        Some(&completed_at),
                        None,
                        None,
                    )
                    .await?;
                let failed = self
                    .store
                    .get_sandbox(&principal.organization_id, sandbox_id)
                    .await?;
                self.record_lifecycle_estimate(
                    &failed,
                    &completed_at,
                    &format!("create:{sandbox_id}"),
                    None,
                    None,
                )
                .await?;
            }
            if let Some(handle) = runtime
                && !runtime_verified
            {
                handle.release_transport(None, true);
            }
            return Err(ProvisionFailure {
                control: error,
                retryable,
            });
        }
        // Final authority check outside the creation transaction.
        let mut connection = self
            .repository
            .transaction()
            .await
            .map_err(attachment_failure)?;
        let authority = self
            .repository
            .load_authority(connection.handle(), &principal.organization_id, sandbox_id)
            .await
            .map_err(attachment_failure)?;
        connection
            .commit()
            .await
            .map_err(|error| invalid(error.to_string()))?;
        if authority.status != "running" {
            return Err(ProvisionFailure::from(conflict_error(
                "sandbox stopped during creation",
            )));
        }
        if let Some(handle) = runtime.clone() {
            self.runtimes
                .lock()
                .expect("runtime registry")
                .insert(sandbox_id.to_string(), handle);
            if let (Some(record), Some(binding)) = (publication, binding) {
                self.runtime_attachment_records
                    .lock()
                    .expect("attachment registry")
                    .insert(sandbox_id.to_string(), (record, binding));
            }
        }
        Ok(self
            .store
            .get_sandbox(&principal.organization_id, sandbox_id)
            .await?)
    }

    #[allow(clippy::too_many_arguments)]
    async fn provision_inner(
        &self,
        principal: &Principal,
        sandbox_id: &str,
        chosen: &str,
        config: &Value,
        labels: &BTreeMap<String, String>,
        state: &ProvisionState,
        runtime: &mut Option<Arc<dyn SandboxRuntime>>,
        runtime_verified: &mut bool,
        binding: &mut Option<Arc<ProviderBinding>>,
        publication: &mut Option<AttachmentRecord>,
    ) -> Result<(), ProvisionFailure> {
        let reconciler = self.provider_reconcilers.get(chosen).cloned();
        let terminator = self.provider_terminators.get(chosen).cloned();
        let tenant_label = reconciler
            .as_ref()
            .and_then(|value| value.tenant_label().map(String::from))
            .or_else(|| terminator.as_ref().map(|value| value.tenant_label().to_string()));
        let provenance_tag = match (&self.provenance_key, &state.incarnation_id) {
            (Some(key), Some(incarnation)) => Some(
                sign_provenance(
                    key,
                    &principal.organization_id,
                    chosen,
                    sandbox_id,
                    incarnation,
                )
                .map_err(|error| invalid(error.to_string()))?,
            ),
            _ => None,
        };
        let mut runtime_config = apply_provider_labels(chosen, config, Some(labels))
            .map_err(|message| invalid(message))?;
        if reconciler.is_some() || terminator.is_some() || self.provenance_key.is_some() {
            let label = tenant_label.clone().unwrap_or_default();
            runtime_config = apply_tenant_ownership(
                chosen,
                &principal.organization_id,
                &runtime_config,
                if label.is_empty() {
                    crate::control_plane::provider_ops::TENANT_ORG_LABEL
                } else {
                    label.as_str()
                },
                Some(sandbox_id),
                state.incarnation_id.as_deref(),
                provenance_tag.as_deref(),
            )
            .map_err(|message| invalid(message))?;
        }
        let created: Arc<dyn SandboxRuntime>;
        if self.attachment_backends.contains(chosen) {
            let selected = self.creation_binding(principal, chosen).await?;
            let adapter = self.attachment_adapters.get(chosen).cloned();
            let create = adapter
                .as_ref()
                .and_then(|value| value.create(&selected, runtime_config.clone()));
            let Some(create) = create else {
                return Err(ProvisionFailure::from(unsupported(
                    "Bound runtime creation is not configured.",
                )));
            };
            *binding = Some(Arc::clone(&selected));
            let mut verified = false;
            if let Ok(handle) = create.await {
                if let Some(adapter) = adapter.as_ref()
                    && adapter.verify_created(&handle, &selected).is_ok()
                {
                    verified = true;
                }
                if !verified {
                    handle.release_transport(None, true);
                }
                created = handle;
            } else {
                return Err(ProvisionFailure::from(unsupported(
                    "Runtime creation provenance could not be verified.",
                )));
            }
            *runtime_verified = verified;
        } else {
            created = (self.sandbox_factory)(chosen.to_string(), runtime_config.clone())
                .await
                .map_err(|error| {
                    // A create failure is normalized with its backend and op so
                    // an unknown outcome can never be reported as retryable.
                    ProvisionFailure::provider(normalize_provider_error(error, chosen, "create"))
                })?;
            *runtime_verified = true;
        }
        *runtime = Some(Arc::clone(&created));
        let mut dynamic_rate: Option<Decimal> = None;
        if !LOCAL_BACKENDS.contains(&chosen) {
            let candidate = decimal_of(created.estimate_compute_cost(3600.0));
            if candidate > Decimal::ZERO {
                dynamic_rate = Some(candidate);
            }
        }
        let remote_workdir = if matches!(chosen, "daytona" | "tensorlake") {
            config.get("workdir").and_then(Value::as_str)
        } else {
            None
        };
        let binding_id = binding.as_ref().map(|value| value.id.clone());
        let coordinator = self.attachment_coordinators.get(chosen).cloned();
        let runtime_for_publish = Arc::clone(&created);
        let principal_for_publish = principal.clone();
        let incarnation = state.incarnation_id.clone();
        let sandbox_id_owned = sandbox_id.to_string();
        let workdir_owned = remote_workdir.map(String::from);
        let publication_slot: Arc<Mutex<Option<AttachmentRecord>>> = Arc::new(Mutex::new(None));
        let slot = Arc::clone(&publication_slot);
        let publish: Option<Box<dyn PublishHook>> = match (coordinator, binding_id) {
            (Some(coordinator), Some(binding_id)) => Some(Box::new(CreationPublisher {
                coordinator,
                principal: principal_for_publish,
                sandbox_id: sandbox_id_owned,
                runtime: runtime_for_publish,
                binding_id,
                remote_workdir: workdir_owned,
                incarnation,
                slot: Arc::clone(&publication_slot),
            })),
            _ => None,
        };
        self.store
            .complete_sandbox_creation(
                sandbox_id,
                "running",
                None,
                "not_applicable",
                None,
                created.provider_resource_id().as_deref(),
                created.provider_uid().as_deref(),
                Some(&self.now_iso()),
                dynamic_rate.map(|value| value.to_string()).as_deref(),
                publish,
            )
            .await?;
        *publication = publication_slot.lock().expect("publication").take();
        Ok(())
    }

    // -- reads --------------------------------------------------------------

    pub async fn list_sandboxes(
        &self,
        principal: &Principal,
        labels: Option<&BTreeMap<String, String>>,
    ) -> Result<Vec<SandboxRecord>, ControlPlaneError> {
        self.require(principal, Scope::SandboxesRead)?;
        let selector = validate_labels(labels, true).map_err(invalid)?;
        self.store
            .list_sandboxes(
                &principal.organization_id,
                if selector.is_empty() {
                    None
                } else {
                    Some(&selector)
                },
            )
            .await
    }

    pub async fn get_sandbox(
        &self,
        principal: &Principal,
        sandbox_id: &str,
    ) -> Result<SandboxRecord, ControlPlaneError> {
        self.require(principal, Scope::SandboxesRead)?;
        self.store
            .get_sandbox(&principal.organization_id, sandbox_id)
            .await
    }

    // -- custody -------------------------------------------------------------

    fn lifecycle_lock(&self, sandbox_id: &str) -> Arc<AsyncMutex<()>> {
        self.lifecycle_locks
            .lock()
            .expect("lifecycle locks")
            .entry(sandbox_id.to_string())
            .or_insert_with(|| Arc::new(AsyncMutex::new(())))
            .clone()
    }

    /// Count an operation as use of the sandbox for as long as it runs.
    async fn begin_activity(
        &self,
        sandbox_id: &str,
    ) -> Result<ActivityGuard, ControlPlaneError> {
        {
            let mut active = self.active_operations.lock().expect("active operations");
            *active.entry(sandbox_id.to_string()).or_insert(0) += 1;
        }
        self.ensure_activity_heartbeat().await;
        self.store
            .touch_sandbox_activity(&[sandbox_id.to_string()], &self.now_iso())
            .await?;
        Ok(ActivityGuard {
            sandbox_id: sandbox_id.to_string(),
        })
    }

    async fn end_activity(&self, guard: ActivityGuard) {
        // Never replace the operation's own outcome: the heartbeat records
        // still stand when this write fails.
        let _ = self
            .store
            .touch_sandbox_activity(std::slice::from_ref(&guard.sandbox_id), &self.now_iso())
            .await;
        let mut active = self.active_operations.lock().expect("active operations");
        let remaining = active.get(&guard.sandbox_id).copied().unwrap_or(1) - 1;
        if remaining > 0 {
            active.insert(guard.sandbox_id.clone(), remaining);
        } else {
            active.remove(&guard.sandbox_id);
        }
    }

    async fn ensure_activity_heartbeat(&self) {
        let mut task = self.heartbeat_task.lock().await;
        if task.as_ref().is_some_and(|handle| !handle.is_finished()) {
            return;
        }
        let active = Arc::clone(&self.active_operations);
        let heartbeat = self.heartbeat_task.clone();
        let store = self.store.clone();
        let now = Arc::clone(&self.now);
        let seconds = self.activity_heartbeat_secs;
        *task = Some(tokio::spawn(async move {
            loop {
                tokio::time::sleep(std::time::Duration::from_secs_f64(seconds)).await;
                let sandbox_ids: Vec<String> = {
                    let active = active.lock().expect("active operations");
                    active.keys().cloned().collect()
                };
                if sandbox_ids.is_empty() {
                    let mut slot = heartbeat.lock().await;
                    *slot = None;
                    return;
                }
                if store
                    .touch_sandbox_activity(&sandbox_ids, &isoformat((now)()))
                    .await
                    .is_err()
                {
                    tracing::error!(
                        "Activity heartbeat failed for {} sandbox(es)",
                        sandbox_ids.len()
                    );
                }
            }
        }));
    }

    async fn creation_binding(
        &self,
        principal: &Principal,
        backend: &str,
    ) -> Result<Arc<ProviderBinding>, ControlPlaneError> {
        let candidates: Vec<&ProviderBinding> = self
            .attachment_bindings
            .iter()
            .filter(|binding| {
                binding.backend == backend
                    && binding.organization_ids.contains(&principal.organization_id)
            })
            .collect();
        if candidates.len() != 1 {
            return Err(unsupported("A unique provider account binding is required."));
        }
        let selected = candidates[0];
        let descriptor = AttachmentDescriptor::new(
            selected.backend.clone(),
            selected.id.clone(),
            selected.version,
            "creation",
            None,
            None,
        )
        .map_err(attachment_failure)?;
        self.binding_registry
            .resolve(&principal.organization_id, &descriptor, None)
            .await
            .map_err(attachment_failure)
    }

    /// Check the local handle against durable authority inside a transaction.
    async fn validate_local_attachment(
        &self,
        mut connection: Connection<'_>,
        organization_id: &str,
        sandbox_id: &str,
        local: &(AttachmentRecord, Arc<ProviderBinding>),
    ) -> Result<(), AttachmentError> {
        let authority = self
            .repository
            .load_authority(connection.reborrow(), organization_id, sandbox_id)
            .await?;
        let current = self
            .repository
            .load(connection.reborrow(), organization_id, sandbox_id)
            .await?;
        let Some(descriptor) = current.descriptor.clone() else {
            return Err(AttachmentError::conflict("Sandbox is not attachable."));
        };
        if authority.status != "running" {
            return Err(AttachmentError::conflict("Sandbox is not attachable."));
        }
        let binding = self
            .binding_registry
            .resolve(
                organization_id,
                &descriptor,
                Some(connection.reborrow()),
            )
            .await?;
        if current != local.0
            || !Arc::ptr_eq(&binding, &local.1)
            || authority.provider_resource_id.as_deref()
                != Some(descriptor.provider_resource_id.as_str())
            || authority.backend != descriptor.backend
        {
            return Err(AttachmentError::conflict("Runtime attachment changed."));
        }
        Ok(())
    }

    /// Install the runtime only under durable DB authority.
    async fn resolve_runtime(
        &self,
        principal: &Principal,
        sandbox_id: &str,
        scope: &str,
    ) -> Result<Arc<dyn SandboxRuntime>, ControlPlaneError> {
        let record = self
            .store
            .get_sandbox(&principal.organization_id, sandbox_id)
            .await?;
        if record.status != "running" {
            return Err(conflict_error(format!("sandbox is {}", record.status)));
        }
        let (runtime, local) = {
            let runtimes = self.runtimes.lock().expect("runtime registry");
            let attachments = self
                .runtime_attachment_records
                .lock()
                .expect("attachment registry");
            (
                runtimes.get(sandbox_id).cloned(),
                attachments.get(sandbox_id).cloned(),
            )
        };
        let coordinator = self.attachment_coordinators.get(&record.backend).cloned();
        if !self.attachment_backends.contains(&record.backend) {
            return match runtime {
                Some(runtime) => Ok(runtime),
                None => Err(conflict_error(
                    "sandbox runtime is unavailable after a control-plane restart",
                )),
            };
        }
        let Some(coordinator) = coordinator else {
            return Err(unsupported("Runtime attachment is not configured."));
        };
        let installed: Arc<Mutex<Vec<Arc<dyn SandboxRuntime>>>> = Arc::new(Mutex::new(Vec::new()));
        let resolved = AtomicBool::new(false);
        let outcome = async {
            if let (Some(runtime), Some(local)) = (runtime.clone(), local.clone()) {
                let mut connection = self
                    .repository
                    .transaction()
                    .await
                    .map_err(attachment_failure)?;
                let validation = self
                    .validate_local_attachment(
                        connection.handle(),
                        &principal.organization_id,
                        sandbox_id,
                        &local,
                    )
                    .await;
                connection
                    .commit()
                    .await
                    .map_err(|error| invalid(error.to_string()))?;
                validation.map_err(attachment_failure)?;
                return Ok(runtime);
            }
            let runtimes = Arc::clone(&self.runtimes);
            let attachments = Arc::clone(&self.runtime_attachment_records);
            let installed_slot = Arc::clone(&installed);
            let sandbox_id_owned = sandbox_id.to_string();
            let install = move |runtime: &Arc<dyn SandboxRuntime>,
                                attachment: &AttachmentRecord,
                                binding: &Arc<ProviderBinding>| {
                let mut registry = runtimes.lock().expect("runtime registry");
                let previous = registry.insert(sandbox_id_owned.clone(), Arc::clone(runtime));
                if let Some(previous) = previous
                    && !Arc::ptr_eq(&previous, runtime)
                {
                    previous.release_transport(None, false);
                }
                attachments
                    .lock()
                    .expect("attachment registry")
                    .insert(sandbox_id_owned.clone(), (attachment.clone(), Arc::clone(binding)));
                installed_slot
                    .lock()
                    .expect("installed")
                    .push(Arc::clone(runtime));
            };
            coordinator
                .resolve(principal, sandbox_id, scope, Some(&install))
                .await
                .map_err(attachment_failure)
        }
        .await;
        let result = match outcome {
            Ok(runtime) => {
                resolved.store(true, Ordering::SeqCst);
                Ok(runtime)
            }
            Err(error) => Err(error),
        };
        let installed_list = installed.lock().expect("installed").clone();
        if !resolved.load(Ordering::SeqCst)
            && let Some(last) = installed_list.last()
        {
            let mut registry = self.runtimes.lock().expect("runtime registry");
            if registry
                .get(sandbox_id)
                .is_some_and(|current| Arc::ptr_eq(current, last))
            {
                registry.remove(sandbox_id);
                self.runtime_attachment_records
                    .lock()
                    .expect("attachment registry")
                    .remove(sandbox_id);
            }
            drop(registry);
            last.release_transport(None, false);
        }
        // The runtime registry remains the only local runtime authority.
        coordinator
            .forget(&principal.organization_id, sandbox_id, false)
            .await;
        result
    }

    pub async fn attach_sandbox(
        &self,
        principal: &Principal,
        sandbox_id: &str,
    ) -> Result<SandboxRecord, ControlPlaneError> {
        self.require(principal, Scope::SandboxesExecute)?;
        let record = self
            .store
            .get_sandbox(&principal.organization_id, sandbox_id)
            .await?;
        if !self.attachment_backends.contains(&record.backend) {
            return Err(unsupported("Runtime attachment is not configured."));
        }
        let lock = self.lifecycle_lock(sandbox_id);
        let guard = lock.lock().await;
        let activity = self.begin_activity(sandbox_id).await?;
        let outcome = self
            .resolve_runtime(principal, sandbox_id, "sandboxes:execute")
            .await;
        self.end_activity(activity).await;
        drop(guard);
        outcome?;
        self.store
            .get_sandbox(&principal.organization_id, sandbox_id)
            .await
    }

    pub async fn set_network(
        &self,
        principal: &Principal,
        sandbox_id: &str,
        policy: &NetworkPolicy,
    ) -> Result<SandboxRecord, ControlPlaneError> {
        self.require(principal, Scope::SandboxesExecute)?;
        let record = self
            .store
            .get_sandbox(&principal.organization_id, sandbox_id)
            .await?;
        // Hold through persistence so termination cannot strand an applied
        // policy.
        let lock = self.lifecycle_lock(sandbox_id);
        let guard = lock.lock().await;
        let activity = self.begin_activity(sandbox_id).await?;
        let outcome = async {
            let record = self
                .store
                .get_sandbox(&principal.organization_id, sandbox_id)
                .await?;
            if record.status != "running" {
                return Err(conflict_error(format!("sandbox is {}", record.status)));
            }
            let runtime = self
                .resolve_runtime(principal, sandbox_id, "sandboxes:execute")
                .await?;
            runtime
                .set_network(policy)
                .await
                .map_err(|error| {
                    provider_failure(normalize_provider_error(error, &record.backend, "set_network"))
                })?;
            let network = serde_json::to_value(policy).unwrap_or(Value::Null);
            self.store
                .update_sandbox_network(&principal.organization_id, sandbox_id, &network)
                .await
        }
        .await;
        self.end_activity(activity).await;
        drop(guard);
        outcome?;
        self.store
            .get_sandbox(&principal.organization_id, sandbox_id)
            .await
    }

    // -- execution -----------------------------------------------------------

    #[allow(clippy::too_many_arguments)]
    pub async fn execute(
        &self,
        principal: &Principal,
        sandbox_id: &str,
        code: Option<&str>,
        language: &str,
        command: Option<&str>,
        args: Option<&[String]>,
        request_id: Option<&str>,
    ) -> Result<Value, ControlPlaneError> {
        self.require(principal, Scope::SandboxesExecute)?;
        if code.is_some() == command.is_some() {
            return Err(invalid("provide exactly one of code or command"));
        }
        let record = self
            .store
            .get_sandbox(&principal.organization_id, sandbox_id)
            .await?;
        // Only the digest is persisted: code and arguments may contain secrets.
        let fingerprint = self.store.fingerprint_execution_request(&json!({
            "operation": "execute",
            "code": code,
            "language": language,
            "command": command,
            "args": args,
        }));
        let request_id = request_id
            .map(String::from)
            .unwrap_or_else(|| format!("req_{}", Uuid::new_v4().simple()));
        if let Some(cached) = self
            .store
            .cached_execution(
                &principal.organization_id,
                sandbox_id,
                &request_id,
                &fingerprint,
            )
            .await?
        {
            return Ok(cached);
        }
        if record.status != "running" {
            return Err(conflict_error(format!("sandbox is {}", record.status)));
        }
        let activity = self.begin_activity(sandbox_id).await?;
        let outcome = async {
            let (runtime, execution_id) = {
                let lock = self.lifecycle_lock(sandbox_id);
                let guard = lock.lock().await;
                let resolved = self
                    .resolve_runtime(principal, sandbox_id, "sandboxes:execute")
                    .await;
                drop(guard);
                let runtime = resolved?;
                let (execution_id, cached) = self
                    .store
                    .begin_execution(
                        &principal.organization_id,
                        sandbox_id,
                        &request_id,
                        Some(&fingerprint),
                    )
                    .await?;
                if let Some(cached) = cached {
                    return Ok(cached);
                }
                (runtime, execution_id)
            };
            let started = std::time::Instant::now();
            let result = match (code, command) {
                (Some(code), None) => runtime.execute_code(code, language).await,
                (None, Some(command)) => runtime.execute_command(command, args).await,
                _ => unreachable!("validated above"),
            };
            let elapsed = started.elapsed().as_secs_f64();
            let usage = self
                .record_usage(principal, &record, &runtime, Some(&execution_id), &request_id, elapsed)
                .await?;
            match result {
                Ok(result) => {
                    let response = json!({
                        "request_id": request_id,
                        "stdout": result.stdout,
                        "stderr": result.stderr,
                        "exit_code": result.exit_code,
                        "usage": usage,
                    });
                    self.store.finish_execution(&execution_id, &response, None).await?;
                    Ok(response)
                }
                Err(error) => {
                    let provider_error =
                        normalize_provider_error(error, &record.backend, "execute");
                    let payload = provider_error_payload(&provider_error);
                    self.store
                        .fail_execution(
                            &execution_id,
                            &crate::control_plane::store::canonical(&payload),
                            None,
                        )
                        .await?;
                    Err(provider_failure(provider_error))
                }
            }
        }
        .await;
        self.end_activity(activity).await;
        outcome
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn run_agent(
        &self,
        principal: &Principal,
        sandbox_id: &str,
        prompt: &str,
        options: &AgentOptions,
        request_id: Option<&str>,
    ) -> Result<Value, ControlPlaneError> {
        self.require(principal, Scope::SandboxesExecute)?;
        if ![
            "claude-code",
            "opencode",
            "grok",
            "codex",
            "antigravity",
        ]
        .contains(&options.harness.as_str())
        {
            return Err(invalid("unsupported agent harness"));
        }
        let record = self
            .store
            .get_sandbox(&principal.organization_id, sandbox_id)
            .await?;
        let fingerprint = {
            let mut payload = Map::new();
            payload.insert("operation".into(), json!("agent"));
            payload.insert("prompt".into(), json!(prompt));
            payload.insert("harness".into(), json!(options.harness));
            payload.insert("model".into(), json!(options.model));
            payload.insert("command".into(), json!(options.command));
            payload.insert("extra_args".into(), json!(options.extra_args));
            payload.insert("resume".into(), json!(options.resume));
            crate::control_plane::store::sha256_hex(
                crate::control_plane::store::canonical(&Value::Object(payload)).as_bytes(),
            )
        };
        let can_read_usage = principal.allows(Scope::UsageRead);
        let visible = |response: Value| -> Value {
            if can_read_usage {
                return response;
            }
            match response {
                Value::Object(mut map) => {
                    map.remove("agent_usage");
                    Value::Object(map)
                }
                other => other,
            }
        };
        let request_id = request_id
            .map(String::from)
            .unwrap_or_else(|| format!("req_{}", Uuid::new_v4().simple()));
        if let Some(cached) = self
            .store
            .cached_agent_execution(
                &principal.organization_id,
                sandbox_id,
                &request_id,
                &fingerprint,
            )
            .await?
        {
            return Ok(visible(cached));
        }
        if record.status != "running" {
            return Err(conflict_error(format!("sandbox is {}", record.status)));
        }
        let activity = self.begin_activity(sandbox_id).await?;
        let outcome = async {
            let (runtime, execution_id) = {
                let lock = self.lifecycle_lock(sandbox_id);
                let guard = lock.lock().await;
                let resolved = self
                    .resolve_runtime(principal, sandbox_id, "sandboxes:execute")
                    .await;
                drop(guard);
                let runtime = resolved?;
                let (execution_id, cached) = self
                    .store
                    .begin_execution(
                        &principal.organization_id,
                        sandbox_id,
                        &request_id,
                        Some(&fingerprint),
                    )
                    .await?;
                if let Some(cached) = cached {
                    return Ok(visible(cached));
                }
                (runtime, execution_id)
            };
            let started = std::time::Instant::now();
            let placeholder = AgentRunResult::default();
            let mut agent_usage = agent_usage_record(
                &placeholder,
                &options.harness,
                options.model.as_deref(),
                options.extra_args.as_deref(),
            );
            let result = runtime.run_agent(prompt, options).await;
            let elapsed = started.elapsed().as_secs_f64();
            let usage = self
                .record_usage(principal, &record, &runtime, Some(&execution_id), &request_id, elapsed)
                .await?;
            match result {
                Ok(result) => {
                    agent_usage = agent_usage_record(
                        &result,
                        &options.harness,
                        options.model.as_deref(),
                        options.extra_args.as_deref(),
                    );
                    let response = json!({
                        "request_id": request_id,
                        "text": result.text,
                        "stdout": result.stdout,
                        "stderr": result.stderr,
                        "exit_code": result.exit_code,
                        "usage": usage,
                        "agent_usage": Value::Object(agent_usage),
                    });
                    self.store
                        .finish_execution(
                            &execution_id,
                            &response,
                            response.get("agent_usage"),
                        )
                        .await?;
                    Ok(visible(response))
                }
                Err(error) => {
                    let provider_error =
                        normalize_provider_error(error, &record.backend, "execute");
                    let payload = provider_error_payload(&provider_error);
                    self.store
                        .fail_execution(
                            &execution_id,
                            &crate::control_plane::store::canonical(&payload),
                            Some(&Value::Object(agent_usage)),
                        )
                        .await?;
                    Err(provider_failure(provider_error))
                }
            }
        }
        .await;
        self.end_activity(activity).await;
        outcome
    }

    /// Run one session operation on a running sandbox, metered as use.
    async fn call_runtime(
        &self,
        principal: &Principal,
        sandbox_id: &str,
        scope: Scope,
        call: RuntimeCall<'_>,
    ) -> Result<RuntimeOutcome, ControlPlaneError> {
        self.require(principal, scope.clone())?;
        let record = self
            .store
            .get_sandbox(&principal.organization_id, sandbox_id)
            .await?;
        if record.status != "running" {
            return Err(conflict_error(format!("sandbox is {}", record.status)));
        }
        let op = call.op();
        if op == "expose_port" && PROVIDER_KEY_PORT_BACKENDS.contains(&record.backend.as_str()) {
            return Err(unsupported(
                "This backend authenticates exposed ports with the service's provider \
                 credential, which is never returned to a caller.",
            ));
        }
        let activity = self.begin_activity(sandbox_id).await?;
        let outcome = async {
            let runtime = {
                let lock = self.lifecycle_lock(sandbox_id);
                let guard = lock.lock().await;
                let resolved = self.resolve_runtime(principal, sandbox_id, scope.as_str()).await;
                drop(guard);
                resolved?
            };
            let started = std::time::Instant::now();
            let result = call.invoke(&runtime).await;
            let elapsed = started.elapsed().as_secs_f64();
            let _ = self
                .record_usage(
                    principal,
                    &record,
                    &runtime,
                    None,
                    &format!("op_{}", Uuid::new_v4().simple()),
                    elapsed,
                )
                .await;
            result.map_err(|error| {
                provider_failure(normalize_provider_error(error, &record.backend, op))
            })
        }
        .await;
        self.end_activity(activity).await;
        outcome
    }

    pub async fn list_files(
        &self,
        principal: &Principal,
        sandbox_id: &str,
        path: &str,
    ) -> Result<Vec<Value>, ControlPlaneError> {
        let outcome = self
            .call_runtime(
                principal,
                sandbox_id,
                Scope::SandboxesExecute,
                RuntimeCall::ListFiles(path),
            )
            .await?;
        let RuntimeOutcome::Files(files) = outcome else {
            return Err(conflict_error("unexpected runtime result"));
        };
        Ok(files
            .iter()
            .map(|file| serde_json::to_value(file).unwrap_or(Value::Null))
            .collect())
    }

    /// Return the size the backend lists for a file, when it lists one.
    async fn listed_file_size(
        &self,
        principal: &Principal,
        sandbox_id: &str,
        path: &str,
    ) -> Result<Option<i64>, ControlPlaneError> {
        let directory = posix_dirname(path);
        let entries = match self.list_files(principal, sandbox_id, &directory).await {
            Ok(entries) => entries,
            Err(_) => return Ok(None),
        };
        let name = posix_basename(path);
        for entry in entries {
            let is_dir = entry.get("is_dir").and_then(Value::as_bool).unwrap_or(false);
            let entry_path = entry.get("path").and_then(Value::as_str).unwrap_or_default();
            if !is_dir && posix_basename(entry_path) == name {
                return Ok(entry.get("size").and_then(Value::as_i64));
            }
        }
        Ok(None)
    }

    pub async fn read_file(
        &self,
        principal: &Principal,
        sandbox_id: &str,
        path: &str,
        max_bytes: Option<i64>,
    ) -> Result<Vec<u8>, ControlPlaneError> {
        if let Some(max_bytes) = max_bytes
            && let Some(size) = self.listed_file_size(principal, sandbox_id, path).await?
            && size > max_bytes
        {
            return Err(file_too_large(path));
        }
        let outcome = self
            .call_runtime(
                principal,
                sandbox_id,
                Scope::SandboxesExecute,
                RuntimeCall::ReadFile(path),
            )
            .await?;
        let RuntimeOutcome::Bytes(content) = outcome else {
            return Err(conflict_error("unexpected runtime result"));
        };
        if let Some(max_bytes) = max_bytes
            && content.len() as i64 > max_bytes
        {
            return Err(file_too_large(path));
        }
        Ok(content)
    }

    pub async fn write_file(
        &self,
        principal: &Principal,
        sandbox_id: &str,
        path: &str,
        content: &[u8],
    ) -> Result<(), ControlPlaneError> {
        self.call_runtime(
            principal,
            sandbox_id,
            Scope::SandboxesExecute,
            RuntimeCall::WriteFile(path, content),
        )
        .await
        .map(|_| ())
    }

    // -- snapshots -----------------------------------------------------------

    pub async fn snapshot_sandbox(
        &self,
        principal: &Principal,
        sandbox_id: &str,
        kind: Option<SnapshotKind>,
    ) -> Result<Value, ControlPlaneError> {
        self.require(principal, Scope::SandboxesSnapshot)?;
        // Read before the provider call: nothing between the snapshot and its
        // ownership record can then fail without naming the snapshot.
        let record = self
            .store
            .get_sandbox(&principal.organization_id, sandbox_id)
            .await?;
        let outcome = self
            .call_runtime(
                principal,
                sandbox_id,
                Scope::SandboxesSnapshot,
                RuntimeCall::Snapshot(kind),
            )
            .await?;
        let RuntimeOutcome::Snapshot(snapshot) = outcome else {
            return Err(conflict_error("unexpected runtime result"));
        };
        let mut result = serde_json::to_value(&snapshot).unwrap_or_else(|_| json!({}));
        let recorded = self
            .store
            .record_snapshot(
                &principal.organization_id,
                &record.backend,
                &snapshot.snapshot_id,
                sandbox_id,
                snapshot.kind.as_deref(),
                &self.now_iso(),
            )
            .await;
        if let Err(error) = recorded {
            if error.status == 409 {
                return Err(error);
            }
            // A failed write can still have committed. Only a snapshot the
            // store confirms nobody owns is deleted.
            let owner = self
                .store
                .snapshot_owner(&record.backend, &snapshot.snapshot_id)
                .await
                .ok()
                .flatten();
            let deleted = match &owner {
                None => self
                    .delete_unrecorded_snapshot(sandbox_id, &snapshot.snapshot_id)
                    .await,
                Some(_) => false,
            };
            if owner.as_deref() == Some(principal.organization_id.as_str()) {
                redact_details(&mut result);
                return Ok(result);
            }
            let mut failure = SandboxError::with_kind(
                ErrorKind::Execution,
                "Snapshot was created but its ownership was not recorded.",
            );
            failure.backend = Some(record.backend.clone());
            failure.op = Some("snapshot".into());
            failure.outcome = if deleted {
                ErrorOutcome::Failed
            } else {
                ErrorOutcome::Unknown
            };
            failure.context.insert(
                "provider_resource_id".into(),
                json!(snapshot.snapshot_id),
            );
            failure.context.insert(
                "cleanup_status".into(),
                json!(if deleted { "deleted" } else { "unknown" }),
            );
            return Err(provider_failure(failure));
        }
        redact_details(&mut result);
        Ok(result)
    }

    /// Best-effort removal of a snapshot nobody owns; `true` when deleted.
    async fn delete_unrecorded_snapshot(&self, sandbox_id: &str, snapshot_id: &str) -> bool {
        let runtime = self
            .runtimes
            .lock()
            .expect("runtime registry")
            .get(sandbox_id)
            .cloned();
        let Some(runtime) = runtime else {
            return false;
        };
        if !runtime.supports_delete_snapshot() {
            return false;
        }
        runtime.delete_snapshot(snapshot_id).await.is_ok()
    }

    pub async fn list_snapshots(&self, principal: &Principal) -> Result<Vec<Value>, ControlPlaneError> {
        self.require(principal, Scope::SandboxesRead)?;
        self.store
            .list_snapshots(&principal.organization_id)
            .await
    }

    async fn require_snapshot_access(
        &self,
        principal: &Principal,
        backend: &str,
        snapshot_id: &Value,
    ) -> Result<(), ControlPlaneError> {
        let snapshot_id = match snapshot_id {
            Value::String(text) => text.clone(),
            other => other.to_string(),
        };
        let owner = self.store.snapshot_owner(backend, &snapshot_id).await?;
        if owner.as_deref() == Some(principal.organization_id.as_str()) {
            return Ok(());
        }
        if owner.is_none() && self.allow_unrecorded_snapshots {
            return Ok(());
        }
        Err(not_found_error("snapshot not found"))
    }

    // -- session operations --------------------------------------------------

    pub async fn suspend_sandbox(
        &self,
        principal: &Principal,
        sandbox_id: &str,
    ) -> Result<SandboxRecord, ControlPlaneError> {
        self.call_runtime(
            principal,
            sandbox_id,
            Scope::SandboxesExecute,
            RuntimeCall::Suspend,
        )
        .await?;
        self.store
            .get_sandbox(&principal.organization_id, sandbox_id)
            .await
    }

    pub async fn wake_sandbox(
        &self,
        principal: &Principal,
        sandbox_id: &str,
    ) -> Result<SandboxRecord, ControlPlaneError> {
        self.call_runtime(
            principal,
            sandbox_id,
            Scope::SandboxesExecute,
            RuntimeCall::Wake,
        )
        .await?;
        self.store
            .get_sandbox(&principal.organization_id, sandbox_id)
            .await
    }

    pub async fn expose_port(
        &self,
        principal: &Principal,
        sandbox_id: &str,
        port: i32,
    ) -> Result<Value, ControlPlaneError> {
        let outcome = self
            .call_runtime(
                principal,
                sandbox_id,
                Scope::SandboxesExecute,
                RuntimeCall::ExposePort(port),
            )
            .await?;
        let RuntimeOutcome::Port(exposed) = outcome else {
            return Err(conflict_error("unexpected runtime result"));
        };
        let headers = exposed.headers.clone();
        if headers
            .keys()
            .any(|name| ACCOUNT_CREDENTIAL_HEADERS.contains(&name.to_lowercase().as_str()))
        {
            let backend = self
                .store
                .get_sandbox(&principal.organization_id, sandbox_id)
                .await?
                .backend;
            return Err(unsupported(format!(
                "This backend authenticates exposed ports with an account credential, \
                 which is never returned to a caller. ({backend})"
            )));
        }
        Ok(json!({
            "port": exposed.port,
            "url": exposed.url,
            "headers": headers,
        }))
    }

    // -- termination ---------------------------------------------------------

    pub async fn destroy_sandbox(
        &self,
        principal: &Principal,
        sandbox_id: &str,
        expected_version: Option<i32>,
    ) -> Result<SandboxRecord, ControlPlaneError> {
        self.require(principal, Scope::SandboxesTerminate)?;
        self.store
            .get_sandbox(&principal.organization_id, sandbox_id)
            .await?;
        let lock = self.lifecycle_lock(sandbox_id);
        let _guard = lock.lock().await;
        self.destroy_locked(principal, sandbox_id, expected_version)
            .await
    }

    /// Terminate while the caller holds this sandbox's lifecycle lock.
    async fn destroy_locked(
        &self,
        principal: &Principal,
        sandbox_id: &str,
        expected_version: Option<i32>,
    ) -> Result<SandboxRecord, ControlPlaneError> {
        let record = self
            .store
            .get_sandbox(&principal.organization_id, sandbox_id)
            .await?;
        if record.status == "destroyed" {
            return Ok(record);
        }
        let terminator = self.provider_terminators.get(&record.backend).cloned();
        let runtime = self
            .runtimes
            .lock()
            .expect("runtime registry")
            .get(sandbox_id)
            .cloned();
        if runtime.is_none() && (terminator.is_none() || record.provider_resource_id.is_none()) {
            return Err(conflict_error(
                "sandbox runtime is not attached and provider termination is not configured",
            ));
        }
        let stopping_at = self.now_iso();
        let stopping = self
            .store
            .begin_termination(
                &principal.organization_id,
                sandbox_id,
                &stopping_at,
                expected_version,
            )
            .await?;
        {
            let mut registry = self.runtimes.lock().expect("runtime registry");
            registry.remove(sandbox_id);
        }
        self.runtime_attachment_records
            .lock()
            .expect("attachment registry")
            .remove(sandbox_id);
        if let Some(coordinator) = self.attachment_coordinators.get(&record.backend).cloned() {
            coordinator
                .forget(
                    &principal.organization_id,
                    sandbox_id,
                    runtime.is_none(),
                )
                .await;
        }
        let destroyed = match &runtime {
            Some(runtime) => runtime.destroy().await,
            None => invoke_terminator(
                terminator.as_ref().expect("checked above"),
                &principal.organization_id,
                record.provider_resource_id.as_deref().unwrap_or_default(),
            ),
        };
        if let Err(error) = destroyed {
            let failed_at = self.now_iso();
            let provider_error = normalize_provider_error(error, &record.backend, "destroy");
            self.store
                .fail_termination(
                    sandbox_id,
                    &failed_at,
                    &provider_error_payload(&provider_error),
                    Some(stopping.version),
                )
                .await?;
            self.record_lifecycle_estimate(
                &self.store.get_sandbox_internal(sandbox_id).await?,
                &failed_at,
                &format!("terminate-failed:{sandbox_id}"),
                None,
                None,
            )
            .await?;
            if let Some(runtime) = &runtime {
                runtime.release_transport(None, false);
            }
            return Err(provider_failure(provider_error));
        }
        if let Some(runtime) = &runtime {
            runtime.release_transport(None, false);
        }
        let terminated_at = self.now_iso();
        self.store
            .mark_lifecycle(
                sandbox_id,
                "destroyed",
                &terminated_at,
                principal.api_key_id.as_deref(),
                Some("operator"),
            )
            .await?;
        let record = self
            .store
            .get_sandbox(&principal.organization_id, sandbox_id)
            .await?;
        self.record_lifecycle_estimate(
            &record,
            &terminated_at,
            &format!("terminate:{sandbox_id}"),
            None,
            None,
        )
        .await?;
        self.store
            .get_sandbox(&principal.organization_id, sandbox_id)
            .await
    }

    /// Terminate the tenant's live sandboxes that carry all of `labels`.
    pub async fn terminate_sandboxes_by_labels(
        &self,
        principal: &Principal,
        labels: &BTreeMap<String, String>,
    ) -> Result<Vec<Value>, ControlPlaneError> {
        self.require(principal, Scope::SandboxesTerminate)?;
        let selector = validate_labels(Some(labels), true).map_err(invalid)?;
        if selector.is_empty() {
            return Err(invalid("a non-empty label selector is required"));
        }
        let mut outcomes = Vec::new();
        for record in self
            .store
            .list_sandboxes(&principal.organization_id, Some(&selector))
            .await?
        {
            if record.status == "destroyed"
                || (record.status == "failed" && !self.store.resource_is_held(&record.id).await?)
            {
                continue;
            }
            let mut outcome = Map::new();
            outcome.insert("id".into(), json!(record.id));
            let label = {
                let lock = self.lifecycle_lock(&record.id);
                let guard = lock.lock().await;
                let result = self.destroy_locked(principal, &record.id, None).await;
                drop(guard);
                match result {
                    Ok(_) => "terminated",
                    Err(error) if error.status == 409 => {
                        outcome.insert("outcome".into(), json!("conflict"));
                        outcome.insert(
                            "error".into(),
                            json!({"code": "conflict", "message": error.message}),
                        );
                        "conflict"
                    }
                    Err(error) => {
                        outcome.insert("outcome".into(), json!("failed"));
                        outcome.insert("error".into(), error.payload());
                        "failed"
                    }
                }
            };
            if label == "terminated" {
                outcome.insert("outcome".into(), json!("terminated"));
            }
            outcome.insert(
                "status".into(),
                json!(
                    self.store
                        .get_sandbox(&principal.organization_id, &record.id)
                        .await?
                        .status
                ),
            );
            let audit_outcome = match label {
                "terminated" => "success",
                "conflict" => "denied",
                _ => "failure",
            };
            self.record_audit(
                principal,
                "sandbox.terminate",
                audit_outcome,
                None,
                Some("sandbox"),
                Some(&record.id),
                Some(json!({"selector": selector, "result": label})),
            )
            .await?;
            outcomes.push(Value::Object(outcome));
        }
        Ok(outcomes)
    }

    // -- detail and metrics ---------------------------------------------------

    pub async fn sandbox_detail(
        &self,
        principal: &Principal,
        sandbox_id: &str,
    ) -> Result<Value, ControlPlaneError> {
        self.require(principal, Scope::SandboxesRead)?;
        self.accrue_active(principal, None).await?;
        let mut detail = self
            .store
            .sandbox_detail(&principal.organization_id, sandbox_id)
            .await?;
        let map = detail
            .as_object_mut()
            .ok_or_else(|| conflict_error("unexpected detail shape"))?;
        if principal.allows(Scope::UsageRead) {
            let runs = self
                .store
                .agent_runs(&principal.organization_id, Some(sandbox_id), None, None)
                .await?;
            let mut summary = empty_agent_summary();
            for run in &runs {
                if let Some(run) = run.as_object() {
                    add_agent_usage(&mut summary, run);
                }
            }
            map.insert("agent_usage".into(), Value::Object(summary));
            map.insert("agent_runs".into(), json!(runs));
            map.insert(
                "resource_usage".into(),
                self.resource_usage(principal, sandbox_id).await?,
            );
        } else {
            map.insert("agent_usage".into(), Value::Null);
            map.insert("agent_runs".into(), json!([]));
            if let Some(Value::Array(executions)) = map.get_mut("executions") {
                for execution in executions {
                    if let Some(response) = execution.get_mut("response")
                        && let Some(response) = response.as_object_mut()
                    {
                        response.remove("agent_usage");
                    }
                }
            }
        }
        Ok(detail)
    }

    /// Read sampled resource history without executing provider commands.
    pub async fn resource_usage(
        &self,
        principal: &Principal,
        sandbox_id: &str,
    ) -> Result<Value, ControlPlaneError> {
        self.require(principal, Scope::SandboxesRead)?;
        self.require(principal, Scope::UsageRead)?;
        let record = self
            .store
            .get_sandbox(&principal.organization_id, sandbox_id)
            .await?;
        let cutoff = self.now() - ChronoDuration::hours(1);
        let samples: Vec<Value> = self
            .store
            .resource_samples(&principal.organization_id, sandbox_id)
            .await?
            .into_iter()
            .filter(|sample| {
                sample
                    .get("collected_at")
                    .and_then(Value::as_str)
                    .and_then(|text| crate::control_plane::store::parse_time(text))
                    .is_some_and(|when| when >= cutoff)
            })
            .collect();
        let attached = self
            .runtimes
            .lock()
            .expect("runtime registry")
            .contains_key(sandbox_id);
        let interval = self.resource_sampling_interval_secs;
        let latest = samples.last().cloned();
        let status = if record.status != "running" {
            "stopped".to_string()
        } else if interval <= 0.0 {
            "disabled".to_string()
        } else if !attached {
            "unavailable".to_string()
        } else {
            match &latest {
                None => "waiting".to_string(),
                Some(sample) => {
                    let collected = sample
                        .get("collected_at")
                        .and_then(Value::as_str)
                        .and_then(|text| crate::control_plane::store::parse_time(text));
                    match collected {
                        Some(when) if (self.now() - when).num_seconds() > STALE_SECONDS => {
                            "stale".to_string()
                        }
                        _ => sample
                            .get("status")
                            .and_then(Value::as_str)
                            .unwrap_or("unavailable")
                            .to_string(),
                    }
                }
            }
        };
        Ok(json!({
            "status": status,
            "samples": samples,
            "interval_seconds": interval,
            "stale_after_seconds": STALE_SECONDS,
            "window_seconds": 3600,
        }))
    }

    /// Candidate runtimes the monitor may probe.
    async fn resource_targets(&self) -> Vec<(SandboxRecord, Arc<dyn ResourceSampler>)> {
        let now = self.now();
        let should_prune = {
            let pruned = self.resource_pruned_at.lock().expect("prune stamp");
            pruned.is_none_or(|stamp| now - stamp >= ChronoDuration::hours(1))
        };
        if should_prune {
            let before = isoformat(now - ChronoDuration::hours(24));
            let _ = self.store.prune_resource_samples(&before).await;
            *self.resource_pruned_at.lock().expect("prune stamp") = Some(now);
        }
        let runtimes: Vec<(String, Arc<dyn SandboxRuntime>)> = self
            .runtimes
            .lock()
            .expect("runtime registry")
            .iter()
            .map(|(id, runtime)| (id.clone(), Arc::clone(runtime)))
            .collect();
        let attachments = self
            .runtime_attachment_records
            .lock()
            .expect("attachment registry")
            .clone();
        let mut targets = Vec::new();
        for (sandbox_id, runtime) in runtimes {
            let Ok(record) = self.store.get_sandbox_internal(&sandbox_id).await else {
                continue;
            };
            if record.status != "running" {
                continue;
            }
            if self.attachment_backends.contains(&record.backend) {
                let Some(local) = attachments.get(&sandbox_id).cloned() else {
                    continue;
                };
                let valid = match self.repository.transaction().await {
                    Ok(mut connection) => {
                        let outcome = self
                            .validate_local_attachment(
                                connection.handle(),
                                &record.organization_id,
                                &sandbox_id,
                                &local,
                            )
                            .await;
                        let _ = connection.commit().await;
                        outcome.is_ok()
                    }
                    Err(_) => false,
                };
                // Sampling never reconnects or revives an invalidated handle.
                if !valid {
                    continue;
                }
            }
            targets.push((
                record,
                Arc::new(RuntimeSampler(runtime)) as Arc<dyn ResourceSampler>,
            ));
        }
        targets
    }

    // -- policy --------------------------------------------------------------

    pub async fn get_policy(
        &self,
        principal: &Principal,
    ) -> Result<OrganizationPolicy, ControlPlaneError> {
        self.require(principal, Scope::PoliciesRead)?;
        self.store.get_policy(&principal.organization_id).await
    }

    /// Validate and persist the organization policy, normalizing its sets.
    pub async fn set_policy(
        &self,
        principal: &Principal,
        update: PolicyUpdate,
    ) -> Result<OrganizationPolicy, ControlPlaneError> {
        self.require(principal, Scope::PoliciesWrite)?;
        if let Some(value) = update.max_concurrent_sandboxes
            && value < 0
        {
            return Err(invalid("max_concurrent_sandboxes must be non-negative"));
        }
        if let Some(value) = update.max_sandbox_lifetime_secs
            && value < 1
        {
            return Err(invalid("max_sandbox_lifetime_secs must be positive"));
        }
        for (name, value) in [
            ("hourly_spend_limit_usd", &update.hourly_spend_limit_usd),
            ("daily_spend_limit_usd", &update.daily_spend_limit_usd),
        ] {
            if let Some(text) = value {
                let amount: Decimal = text
                    .parse()
                    .map_err(|_| invalid(format!("{name} must be a decimal amount")))?;
                if amount < Decimal::ZERO {
                    return Err(invalid(format!("{name} must be non-negative")));
                }
            }
        }
        let allowed_backends = match update.allowed_backends.clone() {
            None => None,
            Some(items) => {
                let normalized: BTreeSet<String> =
                    items.iter().map(|item| item.trim().to_lowercase()).collect();
                if let Some(unknown) = normalized
                    .iter()
                    .find(|item| !self.allowed_backends.contains(*item))
                {
                    return Err(invalid(format!("backend is not enabled: {unknown}")));
                }
                Some(normalized.into_iter().collect())
            }
        };
        let allowed_gpu_types = match update.allowed_gpu_types.clone() {
            None => None,
            Some(items) => {
                let normalized: BTreeSet<String> =
                    items.iter().map(|item| item.trim().to_string()).collect();
                if normalized.contains("") {
                    return Err(invalid("allowed GPU types must not be empty strings"));
                }
                Some(normalized.into_iter().collect())
            }
        };
        let timestamp = self.now_iso();
        self.store
            .set_policy(
                &principal.organization_id,
                &PolicyUpdate {
                    actor_api_key_id: principal.api_key_id.clone(),
                    max_concurrent_sandboxes: update.max_concurrent_sandboxes,
                    hourly_spend_limit_usd: update.hourly_spend_limit_usd.clone(),
                    daily_spend_limit_usd: update.daily_spend_limit_usd.clone(),
                    allowed_backends,
                    allowed_gpu_types,
                    max_sandbox_lifetime_secs: update.max_sandbox_lifetime_secs,
                    timestamp: Some(timestamp),
                },
            )
            .await
    }

    pub async fn policy_summary(
        &self,
        principal: &Principal,
    ) -> Result<Value, ControlPlaneError> {
        self.require(principal, Scope::PoliciesRead)?;
        self.require(principal, Scope::UsageRead)?;
        let timestamp = self.now_iso();
        self.accrue_active(principal, Some(&timestamp)).await?;
        self.store
            .policy_summary(&principal.organization_id, Some(&timestamp))
            .await
    }

    // -- providers -----------------------------------------------------------

    pub async fn provider_summary(
        &self,
        principal: &Principal,
    ) -> Result<Vec<Value>, ControlPlaneError> {
        self.require(principal, Scope::ProvidersRead)?;
        let stored = self.store.list_provider_health().await?;
        let mut backends: BTreeSet<String> = self.allowed_backends.clone();
        backends.extend(self.provider_settings.keys().cloned());
        backends.extend(self.provider_health_checks.keys().cloned());
        Ok(backends
            .iter()
            .map(|backend| self.provider_public_status(backend, stored.get(backend)))
            .collect())
    }

    pub async fn check_provider_health(
        &self,
        principal: &Principal,
        backend: &str,
    ) -> Result<Value, ControlPlaneError> {
        self.require(principal, Scope::ProvidersWrite)?;
        let backend = backend.trim().to_lowercase();
        if !self.allowed_backends.contains(&backend) {
            return Err(invalid(format!("backend is not enabled: {backend}")));
        }
        let previous = self.store.list_provider_health().await?.remove(&backend);
        let settings = self.provider_settings.get(&backend).cloned().unwrap_or_default();
        let health_check = self.provider_health_checks.get(&backend).cloned();
        let configured = Self::provider_is_configured(&backend, &settings);
        let (status, message) = if !configured && health_check.is_none() {
            ("unconfigured", "Provider configuration is incomplete.")
        } else if health_check.is_none() {
            ("unchecked", "Provider health check is unavailable.")
        } else {
            let healthy = match &health_check {
                Some(check) => check.check(Some(&settings)).await.is_healthy(),
                None => false,
            };
            if healthy {
                ("healthy", "Provider health check succeeded.")
            } else {
                ("degraded", "Provider health check failed.")
            }
        };
        let checked_at = self.now_iso();
        // A newer check written first makes this one stale: it is not kept,
        // and it must not raise an alert either.
        let accepted = self
            .store
            .record_provider_health(
                &backend,
                status,
                &checked_at,
                message,
                principal.api_key_id.as_deref(),
            )
            .await?;
        if accepted
            && status == "degraded"
            && previous
                .as_ref()
                .and_then(|value| value.get("status"))
                .and_then(Value::as_str)
                != Some("degraded")
        {
            for organization_id in self.store.list_organization_ids().await? {
                let configuration = self
                    .store
                    .get_alert_configuration(&organization_id)
                    .await?;
                if configuration.provider_degradation_enabled {
                    self.store
                        .record_alert(
                            &organization_id,
                            "provider_degradation",
                            "critical",
                            &format!("Provider {backend} is degraded."),
                            &format!("provider_degradation:{backend}:{checked_at}"),
                            &checked_at,
                            Some("provider"),
                            Some(&backend),
                        )
                        .await?;
                }
            }
        }
        let stored = self.store.list_provider_health().await?;
        Ok(self.provider_public_status(&backend, stored.get(&backend)))
    }

    pub async fn get_alert_configuration(
        &self,
        principal: &Principal,
    ) -> Result<AlertConfiguration, ControlPlaneError> {
        self.require(principal, Scope::AlertsRead)?;
        self.store
            .get_alert_configuration(&principal.organization_id)
            .await
    }

    pub async fn set_alert_configuration(
        &self,
        principal: &Principal,
        settings: AlertSettings,
    ) -> Result<AlertConfiguration, ControlPlaneError> {
        self.require(principal, Scope::AlertsWrite)?;
        let update_unexpected_exit = !settings
            .preserve_omitted_fields
            .contains("unexpected_exit_enabled")
            && settings.unexpected_exit_enabled.is_some();
        let update_stale_secs = !settings
            .preserve_omitted_fields
            .contains("stale_observation_secs");
        if let Some(value) = settings.budget_threshold_percent
            && !(1..=100).contains(&value)
        {
            return Err(invalid("budget threshold must be between 1 and 100"));
        }
        if let Some(value) = settings.repeated_failures_count
            && value < 1
        {
            return Err(invalid("repeated failure count must be positive"));
        }
        if settings.repeated_failures_window_minutes < 1 {
            return Err(invalid("repeated failure window must be positive"));
        }
        if let Some(value) = settings.long_running_secs
            && value < 1
        {
            return Err(invalid("long-running threshold must be positive"));
        }
        if update_stale_secs
            && let Some(value) = settings.stale_observation_secs
            && value < 1
        {
            return Err(invalid("stale observation threshold must be positive"));
        }
        let timestamp = self.now_iso();
        self.store
            .set_alert_configuration(
                &principal.organization_id,
                &AlertUpdate {
                    actor_api_key_id: principal.api_key_id.clone(),
                    budget_threshold_percent: settings.budget_threshold_percent,
                    repeated_failures_count: settings.repeated_failures_count,
                    repeated_failures_window_minutes: settings
                        .repeated_failures_window_minutes,
                    provider_degradation_enabled: settings.provider_degradation_enabled,
                    long_running_secs: settings.long_running_secs,
                    failed_cleanup_enabled: settings.failed_cleanup_enabled,
                    unexpected_exit_enabled: settings.unexpected_exit_enabled.unwrap_or(true),
                    stale_observation_secs: settings.stale_observation_secs,
                    update_unexpected_exit_enabled: update_unexpected_exit,
                    update_stale_observation_secs: update_stale_secs,
                    timestamp: Some(timestamp),
                },
            )
            .await
    }

    /// Return tenant-scoped sandboxes exhibiting lifecycle anomalies.
    pub async fn lifecycle_overview(
        &self,
        principal: &Principal,
        issue_type: Option<&str>,
        backend: Option<&str>,
        stale_secs: Option<i64>,
        offset: i64,
        limit: i64,
    ) -> Result<(Vec<Value>, Option<i64>), ControlPlaneError> {
        self.require(principal, Scope::SandboxesRead)?;
        if stale_secs.is_some_and(|value| value < 1) {
            return Err(invalid("stale_secs must be positive"));
        }
        let effective = match stale_secs {
            Some(value) => Some(value),
            None => {
                self.store
                    .get_alert_configuration(&principal.organization_id)
                    .await?
                    .stale_observation_secs
            }
        };
        let stale_before = effective
            .map(|value| isoformat(self.now() - ChronoDuration::seconds(value)));
        self.store
            .list_lifecycle_issues(
                &principal.organization_id,
                issue_type,
                backend,
                stale_before.as_deref(),
                offset,
                limit,
            )
            .await
    }

    // -- webhooks ------------------------------------------------------------

    /// Register a tenant-scoped SSRF-validated webhook subscription.
    pub async fn create_webhook(
        &self,
        principal: &Principal,
        url: &str,
        event_types: Option<Vec<String>>,
        signing_secret: Option<String>,
        allow_insecure_local: bool,
    ) -> Result<Value, ControlPlaneError> {
        self.require(principal, Scope::AlertsWrite)?;
        let validated_url = validate_webhook_url(
            url,
            allow_insecure_local,
            self.webhook_url_resolver.as_deref(),
        )
        .map_err(invalid)?;
        let selected_events: Vec<String> = match event_types {
            None => WEBHOOK_EVENT_TYPES
                .iter()
                .map(|value| (*value).to_string())
                .collect(),
            Some(items) => {
                let mut unique: BTreeSet<String> = BTreeSet::new();
                for item in &items {
                    let trimmed = item.trim();
                    if !trimmed.is_empty() {
                        unique.insert(trimmed.to_string());
                    }
                }
                if unique.is_empty()
                    || unique
                        .iter()
                        .any(|value| !WEBHOOK_EVENT_TYPES.contains(&value.as_str()))
                {
                    return Err(invalid(format!(
                        "event_types must be a non-empty subset of {WEBHOOK_EVENT_TYPES:?}"
                    )));
                }
                unique.into_iter().collect()
            }
        };
        let secret = match signing_secret {
            Some(value) => value,
            None => token_hex(32),
        };
        if secret.trim().is_empty() {
            return Err(invalid("signing_secret must be a non-empty string"));
        }
        let created_at = self.now_iso();
        self.store
            .create_webhook_subscription(
                &principal.organization_id,
                &validated_url,
                &secret,
                &selected_events,
                principal.api_key_id.as_deref(),
                Some(&created_at),
            )
            .await
    }

    /// List active webhook subscriptions for the caller's organization.
    pub async fn list_webhooks(
        &self,
        principal: &Principal,
    ) -> Result<Vec<Value>, ControlPlaneError> {
        self.require(principal, Scope::AlertsRead)?;
        self.store
            .list_webhook_subscriptions(&principal.organization_id)
            .await
    }

    pub async fn delete_webhook(
        &self,
        principal: &Principal,
        webhook_id: &str,
    ) -> Result<(), ControlPlaneError> {
        self.require(principal, Scope::AlertsWrite)?;
        let deleted_at = self.now_iso();
        let deleted = self
            .store
            .delete_webhook_subscription(
                &principal.organization_id,
                webhook_id,
                Some(&deleted_at),
            )
            .await?;
        if !deleted {
            return Err(not_found_error(format!("webhook not found: {webhook_id}")));
        }
        Ok(())
    }

    /// Atomically claim and deliver due webhook events with bounded retries.
    pub async fn dispatch_pending_webhooks(
        &self,
        sender: Option<WebhookSender>,
        options: &WebhookDispatchOptions,
    ) -> Result<BTreeMap<String, i64>, ControlPlaneError> {
        if options.limit < 1 {
            return Err(invalid("limit must be positive"));
        }
        if options.max_attempts < 1 {
            return Err(invalid("max_attempts must be positive"));
        }
        if options.lease_ttl_secs <= 0.0 {
            return Err(invalid("lease_ttl_secs must be positive"));
        }
        if options.timeout_secs <= 0.0 {
            return Err(invalid("timeout_secs must be positive"));
        }
        if options.lease_ttl_secs <= options.timeout_secs {
            return Err(invalid(
                "lease_ttl_secs must be greater than timeout_secs",
            ));
        }
        // Bound each claimed sub-batch so worst-case timeouts stay strictly
        // within half of the claim lease duration.
        let per_claim_limit = options
            .limit
            .min((options.lease_ttl_secs / options.timeout_secs.max(1.0)) as i64 / 2)
            .max(1);
        let deliver: WebhookSender = match sender.or_else(|| self.webhook_sender.clone()) {
            Some(sender) => sender,
            None => {
                let timeout_secs = options.timeout_secs;
                let allow_insecure_local = options.allow_insecure_local;
                let resolver = self.webhook_url_resolver.clone();
                Arc::new(move |url, payload, headers| {
                    let resolver = resolver.clone();
                    Box::pin(async move {
                        send_webhook_request(
                            &url,
                            &payload,
                            &headers,
                            timeout_secs,
                            allow_insecure_local,
                            resolver.as_deref(),
                        )
                        .await
                    })
                })
            }
        };
        let mut summary: BTreeMap<String, i64> = BTreeMap::from([
            ("attempted".into(), 0),
            ("delivered".into(), 0),
            ("retried".into(), 0),
            ("dead_lettered".into(), 0),
        ]);
        let mut remaining = options.limit;
        while remaining > 0 {
            let now = self.now();
            let now_iso = isoformat(now);
            let claim_token = format!("whc-{}", Uuid::new_v4().simple());
            let lease_expires_at =
                isoformat(now + milliseconds(options.lease_ttl_secs * 1000.0));
            let due = self
                .store
                .claim_due_webhook_deliveries(
                    &now_iso,
                    &claim_token,
                    &lease_expires_at,
                    options.max_attempts,
                    per_claim_limit.min(remaining),
                )
                .await?;
            if due.is_empty() {
                break;
            }
            for item in due {
                remaining -= 1;
                *summary.entry("attempted".into()).or_insert(0) += 1;
                let attempts = item
                    .get("attempt_count")
                    .and_then(Value::as_i64)
                    .unwrap_or(0);
                let payload_json = item
                    .get("payload_json")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string();
                let payload_bytes = payload_json.clone().into_bytes();
                let headers = build_webhook_headers(
                    item.get("signing_secret")
                        .and_then(Value::as_str)
                        .unwrap_or_default(),
                    &payload_bytes,
                    item.get("event_id").and_then(Value::as_str).unwrap_or_default(),
                    item.get("delivery_id")
                        .and_then(Value::as_str)
                        .unwrap_or_default(),
                );
                let url = item
                    .get("url")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string();
                let delivery_id = item
                    .get("delivery_id")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string();
                let item_claim = item
                    .get("claim_token")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string();
                let mut status_code: Option<i64> = None;
                let mut error_text: Option<String> = None;
                match validate_webhook_url(
                    &url,
                    options.allow_insecure_local,
                    self.webhook_url_resolver.as_deref(),
                ) {
                    Ok(_) => {
                        let (code, err) = deliver(url.clone(), payload_bytes, headers).await;
                        status_code = code;
                        error_text = err;
                    }
                    Err(message) => error_text = Some(message),
                }
                let done_now = self.now();
                let done_iso = isoformat(done_now);
                if let Some(code) = status_code
                    && (200..300).contains(&code)
                {
                    let updated = self
                        .store
                        .update_webhook_delivery(
                            &delivery_id,
                            &item_claim,
                            "delivered",
                            attempts,
                            &done_iso,
                            status_code,
                            None,
                            &done_iso,
                        )
                        .await?;
                    if updated {
                        *summary.entry("delivered".into()).or_insert(0) += 1;
                    }
                    continue;
                }
                let safe_error = match &error_text {
                    Some(text) => truncate_text(
                        redact_payload(Value::String(text.clone()))
                            .as_str()
                            .unwrap_or_default(),
                        500,
                    ),
                    None => format!("HTTP {}", display_option(status_code)),
                };
                if attempts >= options.max_attempts {
                    let updated = self
                        .store
                        .update_webhook_delivery(
                            &delivery_id,
                            &item_claim,
                            "dead_letter",
                            attempts,
                            &done_iso,
                            status_code,
                            Some(&safe_error),
                            &done_iso,
                        )
                        .await?;
                    if updated {
                        *summary.entry("dead_lettered".into()).or_insert(0) += 1;
                    }
                } else {
                    let delay = options.max_backoff_secs.min(
                        options.base_backoff_secs * 2f64.powi((attempts - 1).max(0) as i32),
                    );
                    let next_at = isoformat(done_now + milliseconds(delay * 1000.0));
                    let updated = self
                        .store
                        .update_webhook_delivery(
                            &delivery_id,
                            &item_claim,
                            "pending",
                            attempts,
                            &next_at,
                            status_code,
                            Some(&safe_error),
                            &done_iso,
                        )
                        .await?;
                    if updated {
                        *summary.entry("retried".into()).or_insert(0) += 1;
                    }
                }
            }
        }
        Ok(summary)
    }

    #[allow(clippy::too_many_arguments)]
    async fn enqueue_lifecycle_webhook(
        &self,
        organization_id: &str,
        event_id: &str,
        event_type: &str,
        sandbox_id: Option<&str>,
        backend: Option<&str>,
        occurred_at: &str,
        details: Option<&Value>,
    ) -> Result<i64, ControlPlaneError> {
        let (_, payload_bytes) = build_webhook_payload(
            event_id,
            event_type,
            organization_id,
            sandbox_id,
            backend,
            occurred_at,
            details,
            crate::control_plane::webhooks::WEBHOOK_MAX_PAYLOAD_BYTES,
        );
        self.store
            .enqueue_webhook_events(
                organization_id,
                event_id,
                event_type,
                &String::from_utf8_lossy(&payload_bytes),
                occurred_at,
            )
            .await
    }

    // -- alerts, audit, retention, exports -----------------------------------

    pub async fn alert_history(
        &self,
        principal: &Principal,
        offset: i64,
        limit: i64,
    ) -> Result<(Vec<Value>, Option<i64>), ControlPlaneError> {
        self.require(principal, Scope::AlertsRead)?;
        self.evaluate_alerts(&principal.organization_id).await?;
        self.store
            .list_alerts(&principal.organization_id, offset, limit)
            .await
    }

    pub async fn audit_history(
        &self,
        principal: &Principal,
        offset: i64,
        limit: i64,
    ) -> Result<(Vec<Value>, Option<i64>), ControlPlaneError> {
        self.require(principal, Scope::AuditRead)?;
        self.store
            .list_audit(&principal.organization_id, offset, limit)
            .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn record_audit(
        &self,
        principal: &Principal,
        action: &str,
        outcome: &str,
        session_id: Option<&str>,
        resource_type: Option<&str>,
        resource_id: Option<&str>,
        details: Option<Value>,
    ) -> Result<String, ControlPlaneError> {
        let created_at = self.now_iso();
        self.store
            .record_audit(
                &principal.organization_id,
                action,
                outcome,
                &created_at,
                principal.api_key_id.as_deref(),
                session_id,
                resource_type,
                resource_id,
                details.as_ref(),
            )
            .await
    }

    pub async fn get_retention_policy(
        &self,
        principal: &Principal,
    ) -> Result<RetentionPolicy, ControlPlaneError> {
        self.require(principal, Scope::RetentionRead)?;
        self.store
            .get_retention_policy(&principal.organization_id)
            .await
    }

    pub async fn set_retention_policy(
        &self,
        principal: &Principal,
        operational_days: i64,
        audit_days: i64,
    ) -> Result<RetentionPolicy, ControlPlaneError> {
        self.require(principal, Scope::RetentionWrite)?;
        if !(1..=3650).contains(&operational_days) {
            return Err(invalid("operational retention must be 1 to 3650 days"));
        }
        if !(1..=3650).contains(&audit_days) {
            return Err(invalid("audit retention must be 1 to 3650 days"));
        }
        let timestamp = self.now_iso();
        self.store
            .set_retention_policy(
                &principal.organization_id,
                &RetentionUpdate {
                    actor_api_key_id: principal.api_key_id.clone(),
                    operational_days,
                    audit_days,
                    timestamp: Some(timestamp),
                },
            )
            .await
    }

    pub async fn apply_retention(
        &self,
        principal: &Principal,
    ) -> Result<BTreeMap<String, i64>, ControlPlaneError> {
        self.require(principal, Scope::RetentionWrite)?;
        let timestamp = self.now_iso();
        self.store
            .apply_retention(&principal.organization_id, &timestamp)
            .await
    }

    pub async fn export_rows(
        &self,
        principal: &Principal,
        kind: &str,
        offset: i64,
        limit: i64,
    ) -> Result<(Vec<String>, Vec<Value>, Option<i64>), ControlPlaneError> {
        self.require(principal, Scope::ExportsRead)?;
        self.accrue_active(principal, None).await?;
        self.store
            .export_rows(&principal.organization_id, kind, offset, limit)
            .await
    }

    pub async fn cost_summary(
        &self,
        principal: &Principal,
        group_by: &str,
        start: Option<&str>,
        end: Option<&str>,
    ) -> Result<Vec<Value>, ControlPlaneError> {
        self.require(principal, Scope::UsageRead)?;
        self.accrue_active(principal, None).await?;
        let summaries = self
            .store
            .summarize_costs(&principal.organization_id, group_by, start, end)
            .await?;
        let agent_totals = self
            .store
            .summarize_agent_usage(&principal.organization_id, group_by, start, end)
            .await?;
        let mut items: BTreeMap<String, Value> = BTreeMap::new();
        for summary in summaries {
            let key = summary
                .get("key")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string();
            items.insert(
                key.clone(),
                json!({
                    "key": key,
                    "runtime_seconds": summary.get("runtime_seconds").cloned().unwrap_or(json!("0")),
                    "provider_cost_usd": summary.get("provider_cost_usd").cloned().unwrap_or(json!("0")),
                    "customer_cost_usd": summary.get("customer_cost_usd").cloned().unwrap_or(json!("0")),
                }),
            );
        }
        for key in agent_totals.keys() {
            items.entry(key.clone()).or_insert_with(|| {
                json!({
                    "key": key,
                    "runtime_seconds": "0",
                    "provider_cost_usd": "0",
                    "customer_cost_usd": "0",
                })
            });
        }
        let mut rows = Vec::new();
        for (key, item) in items {
            let agent_usage = agent_totals
                .get(&key)
                .cloned()
                .unwrap_or_else(|| Value::Object(empty_agent_summary()));
            let mut row = item.as_object().cloned().unwrap_or_default();
            row.insert("agent_usage".into(), agent_usage);
            rows.push(Value::Object(row));
        }
        Ok(rows)
    }

    // -- reconciliation ------------------------------------------------------

    /// Observe one tenant without treating partial inventories as deletion.
    pub async fn reconcile(
        &self,
        principal: &Principal,
        backend: &str,
    ) -> Result<Value, ControlPlaneError> {
        self.require(principal, Scope::ProvidersReconcile)?;
        let backend = backend.trim().to_lowercase();
        if !self.allowed_backends.contains(&backend) {
            return Err(invalid(format!("backend is not enabled: {backend}")));
        }
        let Some(reconciler) = self.provider_reconcilers.get(&backend).cloned() else {
            return Err(invalid(format!(
                "reconciliation is not configured: {backend}"
            )));
        };
        // Capture before I/O: a delayed missing result must not outrank a newer
        // positive observation from another reconciliation run.
        let now = self.now();
        let observed_at = isoformat(now);
        let listed = match reconciler.list_resources(&principal.organization_id).await {
            Ok(items) => items,
            Err(_) => {
                self.accrue_active(principal, Some(&observed_at)).await?;
                let mut unknown = 0i64;
                for record in self.store.list_sandboxes(&principal.organization_id, None).await? {
                    if record.backend != backend {
                        continue;
                    }
                    let active_identity = record.provider_resource_id.is_some()
                        && matches!(
                            record.status.as_str(),
                            "creating" | "running" | "stopping"
                        );
                    if active_identity || self.store.resource_is_held(&record.id).await? {
                        unknown += 1;
                    }
                }
                return Ok(json!({
                    "backend": backend,
                    "status": "partial_outage",
                    "updated": 0,
                    "missing": 0,
                    "orphans": 0,
                    "unknown": unknown,
                    "rejected": 0,
                }));
            }
        };
        let mut observations: Vec<ProviderObservation> = Vec::new();
        let mut invalid_resources: BTreeSet<String> = BTreeSet::new();
        let mut rejected = 0i64;
        for item in &listed {
            match normalize_observation(item, now) {
                None => {
                    rejected += 1;
                    // A malformed duplicate must not let a contradictory terminal
                    // sibling stop billing. Preserve uncertainty for scoped IDs.
                    if !item.provider_resource_id.is_empty()
                        && item
                            .organization_id
                            .as_deref()
                            .is_none_or(|value| value == principal.organization_id)
                        && item.backend.as_deref().is_none_or(|value| value == backend)
                    {
                        invalid_resources.insert(item.provider_resource_id.clone());
                    }
                }
                Some(normalized) => {
                    if !normalized.matches(&principal.organization_id, &backend) {
                        rejected += 1;
                    } else {
                        observations.push(normalized);
                    }
                }
            }
        }
        let known_records: Vec<SandboxRecord> = self
            .store
            .list_sandboxes(&principal.organization_id, None)
            .await?
            .into_iter()
            .filter(|record| {
                record.backend == backend && record.provider_resource_id.is_some()
            })
            .collect();
        let known_resource_ids: BTreeSet<String> = known_records
            .iter()
            .filter_map(|record| record.provider_resource_id.clone())
            .collect();
        let mut grouped: BTreeMap<String, Vec<ProviderObservation>> = BTreeMap::new();
        for observation in observations {
            grouped
                .entry(observation.provider_resource_id.clone())
                .or_default()
                .push(observation);
        }
        let mut by_resource: BTreeMap<String, ProviderObservation> = BTreeMap::new();
        for (resource_id, group) in &grouped {
            if invalid_resources.contains(resource_id) {
                continue;
            }
            // Boundary normalization makes these UTC strings comparable.
            let latest = group
                .iter()
                .map(|item| item.observed_at.clone())
                .max()
                .unwrap_or_default();
            let candidates: Vec<&ProviderObservation> = group
                .iter()
                .filter(|item| item.observed_at == latest)
                .collect();
            rejected += (group.len() - candidates.len()) as i64;
            let evidence: BTreeSet<(String, Option<String>, String)> = candidates
                .iter()
                .map(|item| {
                    (
                        item.status.clone(),
                        item.provider_cost_usd.clone(),
                        item.currency.clone(),
                    )
                })
                .collect();
            if evidence.len() != 1 {
                // Equal-time contradictory lifecycle/cost evidence is unknown,
                // regardless of pagination order.
                rejected += candidates.len() as i64;
                by_resource.insert(
                    resource_id.clone(),
                    ProviderObservation {
                        observation_id: format!("conflict:{resource_id}:{latest}"),
                        provider_resource_id: resource_id.clone(),
                        status: "unknown".into(),
                        observed_at: latest.clone(),
                        provider_cost_usd: None,
                        currency: "USD".into(),
                        organization_id: None,
                        backend: None,
                        created_at: None,
                        labels: None,
                        labels_complete: true,
                        provider_uid: None,
                    },
                );
            } else if let Some(chosen) = candidates.iter().min_by_key(|item| &item.observation_id) {
                by_resource.insert(resource_id.clone(), (*chosen).clone());
            }
        }
        for resource_id in &invalid_resources {
            rejected += grouped.get(resource_id).map(Vec::len).unwrap_or(0) as i64;
            by_resource.insert(
                resource_id.clone(),
                ProviderObservation {
                    observation_id: format!("invalid:{resource_id}:{observed_at}"),
                    provider_resource_id: resource_id.clone(),
                    status: "unknown".into(),
                    observed_at: observed_at.clone(),
                    provider_cost_usd: None,
                    currency: "USD".into(),
                    organization_id: None,
                    backend: None,
                    created_at: None,
                    labels: None,
                    labels_complete: true,
                    provider_uid: None,
                },
            );
        }
        let mut updated = 0i64;
        let mut missing = 0i64;
        let mut unknown = 0i64;
        for record in self.store.list_sandboxes(&principal.organization_id, None).await? {
            if record.backend == backend
                && record.provider_resource_id.is_none()
                && self.store.resource_is_held(&record.id).await?
            {
                unknown += 1;
            }
        }
        for record in &known_records {
            let resource_id = record.provider_resource_id.clone().unwrap_or_default();
            let mut observation = by_resource.get(&resource_id).cloned();
            let active = matches!(
                record.status.as_str(),
                "creating" | "running" | "stopping"
            ) || self.store.resource_is_held(&record.id).await?;
            let Some(present) = observation.clone() else {
                if !active {
                    // Never probe terminal resources or reopen their billable window.
                    continue;
                }
                self.reconcile_record(
                    principal,
                    &backend,
                    record,
                    None,
                    &observed_at,
                    now,
                    true,
                    &mut updated,
                    &mut missing,
                    &mut unknown,
                    &mut rejected,
                )
                .await?;
                continue;
            };
            if !active && matches!(present.status.as_str(), "unknown" | "missing") {
                // A listing tombstone is not authoritative, even for an already
                // terminal resource. Only retain substantive terminal evidence.
                unknown += 1;
                rejected += 1;
                continue;
            }
            if active
                && (present.status == "missing"
                    || (present.status == "unknown" && reconciler.supports_lookup()))
            {
                // Even an explicit listing tombstone needs direct confirmation.
                let result = lookup_resource(
                    reconciler.as_ref(),
                    &principal.organization_id,
                    &backend,
                    &resource_id,
                    &observed_at,
                )
                .await;
                observation = normalize_observation(&result, now);
                if observation.as_ref().is_none_or(|value| {
                    value.provider_resource_id != resource_id
                        || !value.matches(&principal.organization_id, &backend)
                }) {
                    rejected += 1;
                    observation = None;
                }
            }
            self.reconcile_record(
                principal,
                &backend,
                record,
                observation,
                &observed_at,
                now,
                active,
                &mut updated,
                &mut missing,
                &mut unknown,
                &mut rejected,
            )
            .await?;
        }
        // Classify unknown provider resources when provenance or incomplete
        // labels apply.
        let unknown_resource_ids: Vec<String> = by_resource
            .keys()
            .filter(|resource_id| !known_resource_ids.contains(*resource_id))
            .cloned()
            .collect();
        let mut quarantined = 0i64;
        for resource_id in &unknown_resource_ids {
            let Some(observation) = by_resource.get(resource_id) else {
                continue;
            };
            if self.requires_provenance_classification(observation) {
                let (classification, reason, sandbox_id, incarnation_id, provenance_status) =
                    self.classify_unknown_resource(
                        &principal.organization_id,
                        &backend,
                        observation,
                    )
                    .await;
                if matches!(classification.as_str(), "ambiguous" | "response_loss") {
                    self.store
                        .upsert_quarantined_resource(
                            &principal.organization_id,
                            &backend,
                            resource_id,
                            &classification,
                            &reason,
                            &observation.observed_at,
                            sandbox_id.as_deref(),
                            incarnation_id.as_deref(),
                            &provenance_status,
                        )
                        .await?;
                    quarantined += 1;
                }
            }
        }
        // Uncertainty retains both capacity and the billable window, including
        // the estimated tail after a cumulative provider cost observation.
        self.accrue_active(principal, Some(&observed_at)).await?;
        let mut summary = Map::new();
        summary.insert("backend".into(), json!(backend));
        summary.insert(
            "status".into(),
            json!(if unknown > 0 || rejected > 0 {
                "partial_outage"
            } else {
                "ok"
            }),
        );
        summary.insert("updated".into(), json!(updated));
        summary.insert("missing".into(), json!(missing));
        summary.insert("unknown".into(), json!(unknown));
        summary.insert("rejected".into(), json!(rejected));
        summary.insert("orphans".into(), json!(unknown_resource_ids.len()));
        if self.provenance_key.is_some() || quarantined > 0 {
            summary.insert("quarantined".into(), json!(quarantined));
        }
        Ok(Value::Object(summary))
    }

    /// Apply one record's observation and count what happened.
    #[allow(clippy::too_many_arguments)]
    async fn reconcile_record(
        &self,
        principal: &Principal,
        backend: &str,
        record: &SandboxRecord,
        observation: Option<ProviderObservation>,
        observed_at: &str,
        now: DateTime<Utc>,
        active: bool,
        updated: &mut i64,
        missing: &mut i64,
        unknown: &mut i64,
        rejected: &mut i64,
    ) -> Result<(), ControlPlaneError> {
        let resource_id = record.provider_resource_id.clone().unwrap_or_default();
        let mut observation = observation;
        if observation.is_none() && active {
            let result = lookup_resource(
                self.provider_reconcilers
                    .get(backend)
                    .map(|value| value.as_ref())
                    .ok_or_else(|| invalid("reconciliation is not configured"))?,
                &principal.organization_id,
                backend,
                &resource_id,
                observed_at,
            )
            .await;
            let normalized = normalize_observation(&result, now);
            observation = match normalized {
                Some(value)
                    if value.provider_resource_id == resource_id
                        && value.matches(&principal.organization_id, backend) =>
                {
                    Some(value)
                }
                _ => {
                    *rejected += 1;
                    None
                }
            };
        }
        let observation = observation.unwrap_or_else(|| ProviderObservation {
            observation_id: format!("unknown:{}:{observed_at}", record.id),
            provider_resource_id: resource_id.clone(),
            status: "unknown".into(),
            observed_at: observed_at.to_string(),
            provider_cost_usd: None,
            currency: "USD".into(),
            organization_id: None,
            backend: None,
            created_at: None,
            labels: None,
            labels_complete: true,
            provider_uid: None,
        });
        let status = observation.status.clone();
        let mut diagnostics: BTreeMap<String, bool> = BTreeMap::new();
        let applied = self
            .store
            .reconcile_provider_observation(
                &principal.organization_id,
                &record.id,
                backend,
                &observation,
                self.customer_markup,
                Some(now),
                &mut diagnostics,
            )
            .await?;
        let held = self.store.resource_is_held(&record.id).await?;
        if status == "unknown" || diagnostics.get("unknown").copied().unwrap_or(false) || held {
            *unknown += 1;
        }
        if !applied {
            // Includes stale, terminal, and reused identities (exact replay is
            // a no-op too). None may masquerade as a successful update.
            *rejected += 1;
            return Ok(());
        }
        if status == "missing" {
            *missing += 1;
        } else if status != "unknown" {
            *updated += 1;
        }
        self.maybe_report_unexpected_exit(
            &principal.organization_id,
            backend,
            record,
            &observation,
            observed_at,
        )
        .await?;
        Ok(())
    }

    fn requires_provenance_classification(&self, observation: &ProviderObservation) -> bool {
        if self.provenance_key.is_some() {
            return true;
        }
        if !observation.labels_complete {
            return true;
        }
        observation
            .labels
            .as_ref()
            .is_some_and(|labels| labels.contains_key(PROVENANCE_LABEL))
    }

    /// Classify an unknown provider resource without guessing ownership.
    async fn classify_unknown_resource(
        &self,
        organization_id: &str,
        backend: &str,
        observation: &ProviderObservation,
    ) -> (String, String, Option<String>, Option<String>, String) {
        if !observation.labels_complete || observation.labels.is_none() {
            return (
                "ambiguous".into(),
                "incomplete or missing provider labels".into(),
                None,
                None,
                "incomplete".into(),
            );
        }
        let labels = observation.labels.as_ref().expect("checked above");
        let sandbox_id = labels
            .get(SANDBOX_ID_LABEL)
            .filter(|value| !value.is_empty())
            .cloned();
        let incarnation_id = labels
            .get(INCARNATION_ID_LABEL)
            .filter(|value| !value.is_empty())
            .cloned();
        let signature = labels
            .get(PROVENANCE_LABEL)
            .filter(|value| !value.is_empty())
            .cloned();
        let Some(key) = self.provenance_key.as_deref() else {
            return (
                "ambiguous".into(),
                "provenance key not configured to verify resource tag".into(),
                sandbox_id,
                incarnation_id,
                "unverifiable".into(),
            );
        };
        let (Some(sandbox_id), Some(incarnation_id), Some(signature)) =
            (sandbox_id, incarnation_id, signature)
        else {
            return (
                "ambiguous".into(),
                "missing signed provenance metadata".into(),
                None,
                None,
                "missing".into(),
            );
        };
        if !verify_provenance(
            key,
            organization_id,
            backend,
            &sandbox_id,
            &incarnation_id,
            &signature,
        ) {
            return (
                "ambiguous".into(),
                "invalid provenance signature".into(),
                Some(sandbox_id),
                Some(incarnation_id),
                "invalid".into(),
            );
        }
        let attempt = match self
            .store
            .find_creation_attempt_by_incarnation(organization_id, &incarnation_id)
            .await
        {
            Ok(value) => value,
            Err(_) => None,
        };
        if attempt
            .as_ref()
            .and_then(|value| value.get("sandbox_id"))
            .and_then(Value::as_str)
            == Some(sandbox_id.as_str())
        {
            return (
                "response_loss".into(),
                "matched known creation attempt incarnation".into(),
                Some(sandbox_id),
                Some(incarnation_id),
                "valid".into(),
            );
        }
        (
            "verified_orphan".into(),
            "verified signed provenance with no active sandbox".into(),
            Some(sandbox_id),
            Some(incarnation_id),
            "valid".into(),
        )
    }

    /// List tenant-scoped quarantined provider resources.
    pub async fn list_quarantined_resources(
        &self,
        principal: &Principal,
        status: Option<&str>,
        backend: Option<&str>,
        limit: i64,
        offset: i64,
    ) -> Result<Vec<Value>, ControlPlaneError> {
        self.require(principal, Scope::ProvidersReconcile)?;
        if let Some(status) = status
            && !matches!(
                status,
                "quarantined" | "terminating" | "resolved_terminated" | "resolved_dismissed"
            )
        {
            return Err(invalid(format!("invalid quarantine status: {status}")));
        }
        if !(1..=500).contains(&limit) {
            return Err(invalid("limit must be between 1 and 500"));
        }
        if offset < 0 {
            return Err(invalid("offset must be non-negative"));
        }
        let normalized_backend = backend.map(|value| value.trim().to_lowercase());
        self.store
            .list_quarantined_resources(
                &principal.organization_id,
                status,
                normalized_backend.as_deref(),
                limit,
                offset,
            )
            .await
    }

    /// Resolve a quarantined provider resource with explicit operator evidence.
    pub async fn resolve_quarantined_resource(
        &self,
        principal: &Principal,
        quarantine_id: &str,
        action: &str,
        evidence: &str,
    ) -> Result<Value, ControlPlaneError> {
        self.require(principal, Scope::ProvidersReconcile)?;
        if !matches!(action, "terminate" | "dismiss") {
            return Err(invalid("action must be 'terminate' or 'dismiss'"));
        }
        let cleaned_evidence = evidence.trim().to_string();
        if cleaned_evidence.is_empty() {
            return Err(invalid("evidence must not be empty"));
        }
        let mut claim_token: Option<String> = None;
        let entry: Value;
        let target_status: &str;
        if action == "terminate" {
            let claim_now = self.now();
            let token = Uuid::new_v4().simple().to_string();
            claim_token = Some(token.clone());
            entry = self
                .store
                .claim_quarantine_termination(
                    &principal.organization_id,
                    quarantine_id,
                    &isoformat(claim_now),
                    &isoformat(claim_now - ChronoDuration::seconds(300)),
                    &token,
                )
                .await?;
            let entry_backend = entry
                .get("backend")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string();
            let provider_resource_id = entry
                .get("provider_resource_id")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string();
            let outcome = match self.provider_terminators.get(&entry_backend) {
                None => Err(SandboxError::with_kind(
                    ErrorKind::Configuration,
                    format!("provider terminator is not configured: {entry_backend}"),
                )),
                Some(terminator) => invoke_terminator(
                    terminator,
                    &principal.organization_id,
                    &provider_resource_id,
                ),
            };
            if let Err(error) = outcome {
                self.store
                    .release_quarantine_termination(
                        &principal.organization_id,
                        quarantine_id,
                        &token,
                    )
                    .await?;
                return Err(provider_failure(error));
            }
            target_status = "resolved_terminated";
        } else {
            entry = self
                .store
                .get_quarantined_resource(&principal.organization_id, quarantine_id)
                .await?;
            if entry.get("status").and_then(Value::as_str) != Some("quarantined") {
                return Err(conflict_error(
                    "quarantined resource is already resolved",
                ));
            }
            target_status = "resolved_dismissed";
        }
        let resolved_at = self.now_iso();
        let resolved = self
            .store
            .resolve_quarantined_resource(
                &principal.organization_id,
                quarantine_id,
                target_status,
                &cleaned_evidence,
                principal.api_key_id.as_deref(),
                &resolved_at,
                claim_token.as_deref(),
            )
            .await?;
        self.store
            .record_audit(
                &principal.organization_id,
                &format!("reconciliation.quarantine.{action}"),
                "succeeded",
                &resolved_at,
                principal.api_key_id.as_deref(),
                None,
                Some("orphan_quarantine"),
                Some(quarantine_id),
                Some(&json!({
                    "backend": entry.get("backend").cloned().unwrap_or(Value::Null),
                    "provider_resource_id": entry.get("provider_resource_id").cloned().unwrap_or(Value::Null),
                    "classification": entry.get("classification").cloned().unwrap_or(Value::Null),
                    "status": target_status,
                    "evidence": cleaned_evidence,
                })),
            )
            .await?;
        Ok(resolved)
    }

    /// Return tenant-scoped reconciliation health.
    pub async fn reconciliation_summary(
        &self,
        principal: &Principal,
    ) -> Result<Value, ControlPlaneError> {
        self.require(principal, Scope::SandboxesRead)?;
        let records = self.store.list_sandboxes(&principal.organization_id, None).await?;
        let mut unreconciled = 0i64;
        let mut provider_reported = 0i64;
        let mut reconciled = 0i64;
        let mut missing = 0i64;
        let mut last: Option<String> = None;
        for record in &records {
            match record.cost_state.as_str() {
                "estimated" => unreconciled += 1,
                "provider_reported" | "reconciled" => provider_reported += 1,
                _ => {}
            }
            if record.cost_state == "reconciled" {
                reconciled += 1;
            }
            if record.provider_missing {
                missing += 1;
            }
            if let Some(at) = &record.last_provider_observed_at
                && last.as_ref().is_none_or(|current| at > current)
            {
                last = Some(at.clone());
            }
        }
        Ok(json!({
            "total": records.len(),
            "unreconciled": unreconciled,
            "provider_reported": provider_reported,
            "reconciled": reconciled,
            "missing": missing,
            "last_provider_observed_at": last,
        }))
    }

    // -- shutdown ------------------------------------------------------------

    /// Stop background workers and clean up or detach process-owned runtimes.
    pub async fn close(self: &Arc<Self>) {
        self.stop_supervision().await;
        let sandbox_ids: Vec<String> = self
            .runtimes
            .lock()
            .expect("runtime registry")
            .keys()
            .cloned()
            .collect();
        if !self.destroy_on_close {
            for sandbox_id in sandbox_ids {
                let lock = self.lifecycle_lock(&sandbox_id);
                let _guard = lock.lock().await;
                let runtime = self
                    .runtimes
                    .lock()
                    .expect("runtime registry")
                    .remove(&sandbox_id);
                self.runtime_attachment_records
                    .lock()
                    .expect("attachment registry")
                    .remove(&sandbox_id);
                if let Some(runtime) = runtime {
                    runtime.release_transport(None, false);
                }
            }
            return;
        }
        for sandbox_id in sandbox_ids {
            let lock = self.lifecycle_lock(&sandbox_id);
            let _guard = lock.lock().await;
            let runtime = self
                .runtimes
                .lock()
                .expect("runtime registry")
                .remove(&sandbox_id);
            self.runtime_attachment_records
                .lock()
                .expect("attachment registry")
                .remove(&sandbox_id);
            let Some(runtime) = runtime else {
                continue;
            };
            let _ = self
                .store
                .mark_lifecycle(&sandbox_id, "stopping", &self.now_iso(), None, None)
                .await;
            let destroyed = runtime.destroy().await;
            let (status, reason) = match &destroyed {
                Err(_) => ("failed", None),
                Ok(()) => ("destroyed", Some("shutdown")),
            };
            runtime.release_transport(None, false);
            let completed_at = self.now_iso();
            let bookkeeping = async {
                if status == "failed" {
                    let backend = self
                        .store
                        .get_sandbox_internal(&sandbox_id)
                        .await?
                        .backend;
                    let mut failure = SandboxError::with_kind(
                        ErrorKind::Sandbox,
                        "Shutdown cleanup failed.",
                    );
                    failure.backend = Some(backend.clone());
                    failure.op = Some("destroy".into());
                    let normalized = normalize_provider_error(failure, &backend, "destroy");
                    self.store
                        .fail_termination(
                            &sandbox_id,
                            &completed_at,
                            &provider_error_payload(&normalized),
                            None,
                        )
                        .await?;
                } else {
                    self.store
                        .mark_lifecycle(&sandbox_id, status, &completed_at, None, reason)
                        .await?;
                }
                let record = self.store.get_sandbox_internal(&sandbox_id).await?;
                self.record_lifecycle_estimate(
                    &record,
                    &completed_at,
                    &format!("close:{sandbox_id}"),
                    None,
                    None,
                )
                .await
            };
            // Provider cleanup for later runtimes takes priority over
            // best-effort shutdown bookkeeping while persistence is down.
            let _ = bookkeeping.await;
        }
    }

    // -- metering ------------------------------------------------------------

    async fn record_usage(
        &self,
        principal: &Principal,
        record: &SandboxRecord,
        runtime: &Arc<dyn SandboxRuntime>,
        execution_id: Option<&str>,
        request_id: &str,
        elapsed: f64,
    ) -> Result<Value, ControlPlaneError> {
        let provider_cost = decimal_of(runtime.estimate_compute_cost(elapsed));
        let customer_cost = provider_cost * self.customer_markup;
        let runtime_seconds = decimal_of(elapsed);
        self.store
            .record_runtime_usage(
                &principal.organization_id,
                &record.id,
                execution_id,
                request_id,
                &runtime_seconds.to_string(),
                &provider_cost.to_string(),
                &customer_cost.to_string(),
                &Self::price_version(),
            )
            .await?;
        Ok(json!({
            "runtime_seconds": runtime_seconds.to_string(),
            "provider_cost_usd": provider_cost.to_string(),
            "customer_cost_usd": customer_cost.to_string(),
        }))
    }

    async fn accrue_active(
        &self,
        principal: &Principal,
        timestamp: Option<&str>,
    ) -> Result<(), ControlPlaneError> {
        self.accrue_organization(&principal.organization_id, timestamp)
            .await
    }

    async fn accrue_organization(
        &self,
        organization_id: &str,
        timestamp: Option<&str>,
    ) -> Result<(), ControlPlaneError> {
        let timestamp = timestamp
            .map(str::to_string)
            .unwrap_or_else(|| self.now_iso());
        for record in self.store.list_accruable_sandboxes(organization_id).await? {
            self.record_lifecycle_estimate(
                &record,
                &timestamp,
                &format!("estimate:{}:{timestamp}", record.id),
                None,
                None,
            )
            .await?;
        }
        Ok(())
    }

    // -- supervision ---------------------------------------------------------

    /// Start the daemon supervisor once for this service process.
    pub async fn start_supervision(self: &Arc<Self>) {
        {
            let mut slot = self.resource_monitor.lock().await;
            if slot.is_none() && self.resource_sampling_interval_secs > 0.0 {
                let weak = Arc::downgrade(self);
                let targets: TargetList = Arc::new(move || {
                    let weak = weak.clone();
                    Box::pin(async move {
                        match weak.upgrade() {
                            Some(service) => service.resource_targets().await,
                            None => Vec::new(),
                        }
                    })
                });
                let store = self.store.clone();
                let save: SampleSink = Arc::new(move |organization_id, sandbox_id, sample| {
                    let store = store.clone();
                    Box::pin(async move {
                        let _ = store
                            .record_resource_sample(&organization_id, &sandbox_id, &sample)
                            .await;
                    })
                });
                let monitor = ResourceMonitor::new(
                    targets,
                    save,
                    self.now.clone(),
                    self.resource_sampling_interval_secs,
                );
                monitor.start().await;
                *slot = Some(monitor);
            }
        }
        if self.supervision_interval_secs <= 0.0 {
            return;
        }
        let mut slot = self.supervisor_task.lock().await;
        if slot.as_ref().is_some_and(|handle| !handle.is_finished()) {
            return;
        }
        self.supervisor_stopping.store(false, Ordering::SeqCst);
        let service = Arc::clone(self);
        *slot = Some(tokio::spawn(async move {
            service.supervision_loop().await;
        }));
    }

    pub async fn stop_supervision(&self) {
        if let Some(monitor) = self.resource_monitor.lock().await.as_ref() {
            monitor.stop().await;
        }
        self.supervisor_stopping.store(true, Ordering::SeqCst);
        self.supervisor_stop.notify_waiters();
        if let Some(handle) = self.supervisor_task.lock().await.take() {
            let timeout = std::time::Duration::from_secs_f64(
                (self.supervision_interval_secs + 1.0).max(1.0),
            );
            if tokio::time::timeout(timeout, handle).await.is_err() {
                // The loop stops on the next tick; shutdown must not hang.
            }
        }
        self.release_watchdog_lease().await;
    }

    async fn acquire_watchdog_lease(&self) -> Option<Lease> {
        let coordinator = self.lease_coordinator.as_ref()?;
        let lease = coordinator
            .try_acquire(
                "control_plane:watchdog",
                &self.lease_owner_id,
                self.lease_ttl_secs.round().max(1.0) as u64,
            )
            .await
            .ok()
            .flatten();
        *self.active_watchdog_lease.lock().expect("lease slot") = lease.clone();
        lease
    }

    async fn renew_watchdog_lease(&self, lease: Option<Lease>) -> Option<Lease> {
        let Some(coordinator) = self.lease_coordinator.as_ref() else {
            return lease;
        };
        let Some(current) = lease else {
            return None;
        };
        let renewed = coordinator
            .renew(
                "control_plane:watchdog",
                &self.lease_owner_id,
                current.fencing_token,
                self.lease_ttl_secs.round().max(1.0) as u64,
            )
            .await
            .ok()
            .flatten();
        *self.active_watchdog_lease.lock().expect("lease slot") = renewed.clone();
        renewed
    }

    async fn release_watchdog_lease(&self) {
        let lease = self
            .active_watchdog_lease
            .lock()
            .expect("lease slot")
            .take();
        if let (Some(lease), Some(coordinator)) = (lease, self.lease_coordinator.as_ref()) {
            let _ = coordinator
                .release(
                    "control_plane:watchdog",
                    &self.lease_owner_id,
                    lease.fencing_token,
                )
                .await;
        }
    }

    /// Persist a deduped unexpected_exit alert and matching webhooks.
    #[allow(clippy::too_many_arguments)]
    async fn emit_unexpected_exit_alert_and_webhooks(
        &self,
        organization_id: &str,
        sandbox_id: &str,
        backend: &str,
        provider_resource_id: Option<&str>,
        observed_status: &str,
        observed_at: &str,
        last_error: Option<&str>,
        reported_at: &str,
    ) -> Result<bool, ControlPlaneError> {
        let evidence = redact_payload(json!({
            "backend": backend,
            "provider_resource_id": provider_resource_id,
            "observed_status": observed_status,
            "observed_at": observed_at,
            "last_error": last_error,
        }));
        let dedupe_key = format!("unexpected_exit:{sandbox_id}:{observed_at}");
        let mut message = format!(
            "Sandbox {sandbox_id} exited unexpectedly on {backend} (resource={}, status={observed_status}, observed_at={observed_at})",
            display_value(evidence.get("provider_resource_id")),
        );
        if let Some(error) = evidence.get("last_error").and_then(Value::as_str)
            && !error.is_empty()
        {
            message = format!("{message}: {error}");
        }
        let (_, payload_bytes) = build_webhook_payload(
            &dedupe_key,
            "unexpected_exit",
            organization_id,
            Some(sandbox_id),
            Some(backend),
            observed_at,
            Some(&evidence),
            crate::control_plane::webhooks::WEBHOOK_MAX_PAYLOAD_BYTES,
        );
        self.store
            .record_alert_with_webhooks(
                organization_id,
                "unexpected_exit",
                "critical",
                &truncate_text(&message, 1000),
                &dedupe_key,
                reported_at,
                &String::from_utf8_lossy(&payload_bytes),
                Some("sandbox"),
                Some(sandbox_id),
            )
            .await
    }

    /// Emit durable crash evidence only for confirmed unexpected exits.
    async fn maybe_report_unexpected_exit(
        &self,
        organization_id: &str,
        backend: &str,
        before: &SandboxRecord,
        observation: &ProviderObservation,
        reported_at: &str,
    ) -> Result<bool, ControlPlaneError> {
        if !matches!(observation.status.as_str(), "failed" | "terminated" | "missing") {
            return Ok(false);
        }
        if !matches!(before.status.as_str(), "creating" | "running" | "stopping")
            || before.desired_state != "running"
            || before.terminated_by_api_key_id.is_some()
            || before.termination_reason.is_some()
        {
            return Ok(false);
        }
        let after = self.store.get_sandbox_internal(&before.id).await?;
        if after.terminated_by_api_key_id.is_some()
            || after.termination_reason.is_some()
            || after.desired_state != "running"
        {
            return Ok(false);
        }
        if !matches!(
            after.status.as_str(),
            "failed" | "terminated" | "destroyed"
        ) && !after.provider_missing
        {
            return Ok(false);
        }
        let configuration = self.store.get_alert_configuration(organization_id).await?;
        if !configuration.unexpected_exit_enabled {
            return Ok(false);
        }
        let mut last_error = after.error.clone();
        if last_error.is_none()
            && let Some(latest) = after.latest_error.as_ref().and_then(Value::as_object)
        {
            last_error = latest
                .get("message")
                .or_else(|| latest.get("error"))
                .and_then(Value::as_str)
                .map(str::to_string);
        }
        self.emit_unexpected_exit_alert_and_webhooks(
            organization_id,
            &before.id,
            backend,
            before.provider_resource_id.as_deref(),
            &observation.status,
            &observation.observed_at,
            last_error.as_deref(),
            reported_at,
        )
        .await
    }

    /// Run one bounded reconciliation pass for a single provider backend.
    async fn reconcile_backend_in_watchdog(
        &self,
        backend: &str,
        reconciler: &Arc<dyn ProviderReconciler>,
        now_utc: DateTime<Utc>,
    ) -> Result<BTreeMap<String, i64>, ControlPlaneError> {
        let mut stats: BTreeMap<String, i64> = BTreeMap::from([
            ("reconciled".into(), 0),
            ("reconciled_missing".into(), 0),
            ("unexpected_exits".into(), 0),
            ("reconciliation_errors".into(), 0),
            ("reconciliation_skipped_backoff".into(), 0),
        ]);
        let cursor = {
            let backoff = self.reconciliation_backoff.lock().expect("backoff");
            if let Some((_, until)) = backoff.get(backend)
                && now_utc < *until
            {
                stats.insert("reconciliation_skipped_backoff".into(), 1);
                return Ok(stats);
            }
            self.reconciliation_cursors
                .lock()
                .expect("cursors")
                .get(backend)
                .cloned()
        };
        let observed_at = isoformat(now_utc);
        let mut all_candidates: Vec<(String, SandboxRecord)> = Vec::new();
        for organization_id in self.store.list_organization_ids().await? {
            for record in self.store.list_sandboxes(&organization_id, None).await? {
                let active = matches!(
                    record.status.as_str(),
                    "creating" | "running" | "stopping"
                ) || self.store.resource_is_held(&record.id).await?;
                if record.backend == backend && record.provider_resource_id.is_some() && active {
                    all_candidates.push((organization_id.clone(), record));
                }
            }
        }
        if all_candidates.is_empty() {
            self.reconciliation_cursors
                .lock()
                .expect("cursors")
                .remove(backend);
            return Ok(stats);
        }
        all_candidates.sort_by(|left, right| {
            (&left.0, &left.1.id).cmp(&(&right.0, &right.1.id))
        });
        let ordered: Vec<(String, SandboxRecord)> = match cursor {
            None => all_candidates,
            Some((org, sandbox_id)) => {
                let mut after = Vec::new();
                let mut before = Vec::new();
                for pair in all_candidates {
                    if (&pair.0, &pair.1.id) > (&org, &sandbox_id) {
                        after.push(pair);
                    } else {
                        before.push(pair);
                    }
                }
                after.extend(before);
                after
            }
        };
        let selected: Vec<(String, SandboxRecord)> = ordered
            .into_iter()
            .take(self.reconciliation_batch_limit)
            .collect();
        let mut grouped: Vec<(String, Vec<SandboxRecord>)> = Vec::new();
        for (organization_id, record) in selected {
            match grouped.last_mut() {
                Some((existing, batch)) if existing == &organization_id => batch.push(record),
                _ => grouped.push((organization_id, vec![record])),
            }
        }
        let mut backend_failed = false;
        let mut backend_succeeded = false;
        let mut last_processed: Option<(String, String)> = None;
        for (organization_id, batch) in grouped {
            // Advance the cursor past the attempted tenant batch even if
            // listing fails so a persistently failing tenant cannot starve
            // later ones.
            if let Some(last) = batch.last() {
                last_processed = Some((organization_id.clone(), last.id.clone()));
            }
            let listed = match reconciler.list_resources(&organization_id).await {
                Ok(items) => items,
                Err(_) => {
                    backend_failed = true;
                    *stats.entry("reconciliation_errors".into()).or_insert(0) += 1;
                    break;
                }
            };
            backend_succeeded = true;
            let mut observations: Vec<ProviderObservation> = Vec::new();
            let mut invalid_resources: BTreeSet<String> = BTreeSet::new();
            for item in &listed {
                match normalize_observation(item, now_utc) {
                    None => {
                        if !item.provider_resource_id.is_empty()
                            && item
                                .organization_id
                                .as_deref()
                                .is_none_or(|value| value == organization_id)
                            && item.backend.as_deref().is_none_or(|value| value == backend)
                        {
                            invalid_resources.insert(item.provider_resource_id.clone());
                        }
                    }
                    Some(normalized) => {
                        if normalized.matches(&organization_id, backend) {
                            observations.push(normalized);
                        }
                    }
                }
            }
            let mut grouped_observations: BTreeMap<String, Vec<ProviderObservation>> =
                BTreeMap::new();
            for observation in observations {
                grouped_observations
                    .entry(observation.provider_resource_id.clone())
                    .or_default()
                    .push(observation);
            }
            let mut by_resource: BTreeMap<String, ProviderObservation> = BTreeMap::new();
            for (resource_id, group) in &grouped_observations {
                if invalid_resources.contains(resource_id) {
                    continue;
                }
                let latest = group
                    .iter()
                    .map(|item| item.observed_at.clone())
                    .max()
                    .unwrap_or_default();
                let same_time: Vec<&ProviderObservation> = group
                    .iter()
                    .filter(|item| item.observed_at == latest)
                    .collect();
                let evidence: BTreeSet<(String, Option<String>, String)> = same_time
                    .iter()
                    .map(|item| {
                        (
                            item.status.clone(),
                            item.provider_cost_usd.clone(),
                            item.currency.clone(),
                        )
                    })
                    .collect();
                if evidence.len() != 1 {
                    by_resource.insert(
                        resource_id.clone(),
                        ProviderObservation {
                            observation_id: format!("conflict:{resource_id}:{latest}"),
                            provider_resource_id: resource_id.clone(),
                            status: "unknown".into(),
                            observed_at: latest.clone(),
                            provider_cost_usd: None,
                            currency: "USD".into(),
                            organization_id: None,
                            backend: None,
                            created_at: None,
                            labels: None,
                            labels_complete: true,
                            provider_uid: None,
                        },
                    );
                } else if let Some(chosen) = same_time.iter().min_by_key(|item| &item.observation_id)
                {
                    by_resource.insert(resource_id.clone(), (*chosen).clone());
                }
            }
            for resource_id in &invalid_resources {
                by_resource.insert(
                    resource_id.clone(),
                    ProviderObservation {
                        observation_id: format!("invalid:{resource_id}:{observed_at}"),
                        provider_resource_id: resource_id.clone(),
                        status: "unknown".into(),
                        observed_at: observed_at.clone(),
                        provider_cost_usd: None,
                        currency: "USD".into(),
                        organization_id: None,
                        backend: None,
                        created_at: None,
                        labels: None,
                        labels_complete: true,
                        provider_uid: None,
                    },
                );
            }
            for record in &batch {
                last_processed = Some((organization_id.clone(), record.id.clone()));
                let resource_id = record.provider_resource_id.clone().unwrap_or_default();
                let mut observation = by_resource.get(&resource_id).cloned();
                if observation.as_ref().is_none_or(|value| {
                    value.status == "missing"
                        || (value.status == "unknown" && reconciler.supports_lookup())
                }) {
                    let result = lookup_resource(
                        reconciler.as_ref(),
                        &organization_id,
                        backend,
                        &resource_id,
                        &observed_at,
                    )
                    .await;
                    observation = normalize_observation(&result, now_utc);
                    if observation.as_ref().is_none_or(|value| {
                        value.provider_resource_id != resource_id
                            || !value.matches(&organization_id, backend)
                    }) {
                        observation = None;
                    }
                }
                let observation = observation.unwrap_or_else(|| ProviderObservation {
                    observation_id: format!("unknown:{}:{observed_at}", record.id),
                    provider_resource_id: resource_id.clone(),
                    status: "unknown".into(),
                    observed_at: observed_at.clone(),
                    provider_cost_usd: None,
                    currency: "USD".into(),
                    organization_id: None,
                    backend: None,
                    created_at: None,
                    labels: None,
                    labels_complete: true,
                    provider_uid: None,
                });
                let mut diagnostics: BTreeMap<String, bool> = BTreeMap::new();
                let applied = self
                    .store
                    .reconcile_provider_observation(
                        &organization_id,
                        &record.id,
                        backend,
                        &observation,
                        self.customer_markup,
                        Some(now_utc),
                        &mut diagnostics,
                    )
                    .await?;
                if !applied {
                    continue;
                }
                if observation.status == "missing" {
                    *stats.entry("reconciled_missing".into()).or_insert(0) += 1;
                } else if observation.status != "unknown" {
                    *stats.entry("reconciled".into()).or_insert(0) += 1;
                }
                if self
                    .maybe_report_unexpected_exit(
                        &organization_id,
                        backend,
                        record,
                        &observation,
                        &observed_at,
                    )
                    .await?
                {
                    *stats.entry("unexpected_exits".into()).or_insert(0) += 1;
                }
            }
            self.accrue_organization(&organization_id, Some(&observed_at))
                .await?;
        }
        {
            let mut cursors = self.reconciliation_cursors.lock().expect("cursors");
            if let Some(processed) = last_processed {
                cursors.insert(backend.to_string(), processed);
            }
            let mut backoff = self.reconciliation_backoff.lock().expect("backoff");
            if backend_failed {
                let failures = backoff
                    .get(backend)
                    .map(|entry| entry.0 + 1)
                    .unwrap_or(1);
                let delay = self.reconciliation_backoff_max_secs.min(
                    self.reconciliation_backoff_base_secs
                        * 2f64.powi((failures - 1) as i32),
                );
                backoff.insert(
                    backend.to_string(),
                    (failures, now_utc + milliseconds(delay * 1000.0)),
                );
            } else if backend_succeeded {
                backoff.remove(backend);
            }
        }
        Ok(stats)
    }

    /// Clean expired, idle, and orphaned provider resources idempotently.
    pub async fn run_watchdog_once(&self) -> Result<BTreeMap<String, i64>, ControlPlaneError> {
        let mut result: BTreeMap<String, i64> = BTreeMap::from([
            ("expired_claimed".into(), 0),
            ("expired_terminated".into(), 0),
            ("expired_failed".into(), 0),
            ("idle_claimed".into(), 0),
            ("idle_terminated".into(), 0),
            ("idle_failed".into(), 0),
            ("reconciled".into(), 0),
            ("reconciled_missing".into(), 0),
            ("unexpected_exits".into(), 0),
            ("reconciliation_errors".into(), 0),
            ("reconciliation_skipped_backoff".into(), 0),
            ("orphans_deleted".into(), 0),
            ("orphan_failures".into(), 0),
            ("orphans_quarantined".into(), 0),
            ("webhooks_delivered".into(), 0),
            ("webhooks_retried".into(), 0),
            ("webhooks_dead_lettered".into(), 0),
            ("skipped_not_leader".into(), 0),
            ("lease_lost".into(), 0),
        ]);
        let mut lease: Option<Lease> = None;
        if self.lease_coordinator.is_some() {
            lease = self.acquire_watchdog_lease().await;
            if lease.is_none() {
                result.insert("skipped_not_leader".into(), 1);
                return Ok(result);
            }
        }
        let when = self.now();
        let timestamp = isoformat(when);
        let stale_before = isoformat(
            when - ChronoDuration::milliseconds(
                ((self.supervision_interval_secs * 3.0).max(60.0) * 1000.0) as i64,
            ),
        );
        let lifecycle_in_flight: Vec<String> = self
            .lifecycle_locks
            .lock()
            .expect("lifecycle locks")
            .keys()
            .cloned()
            .collect();
        let mut excluded = lifecycle_in_flight.clone();
        excluded.extend(
            self.active_operations
                .lock()
                .expect("active operations")
                .keys()
                .cloned(),
        );
        // Registering a lifecycle operation and claiming expiry share this
        // snapshot. Defer busy sandboxes to the next pass.
        let expired = self
            .store
            .claim_expired_sandboxes(
                &timestamp,
                &self.supervisor_owner,
                &stale_before,
                &lifecycle_in_flight,
            )
            .await?;
        let idle = self
            .store
            .claim_idle_sandboxes(
                &timestamp,
                &self.supervisor_owner,
                &stale_before,
                self.idle_timeout_secs,
                &excluded,
            )
            .await?;
        result.insert("expired_claimed".into(), expired.len() as i64);
        result.insert("idle_claimed".into(), idle.len() as i64);
        for record in &expired {
            if self
                .supervised_destroy(record, &timestamp, "ttl_expired")
                .await?
            {
                *result.entry("expired_terminated".into()).or_insert(0) += 1;
            } else {
                *result.entry("expired_failed".into()).or_insert(0) += 1;
            }
        }
        for record in &idle {
            if self
                .supervised_destroy(record, &timestamp, "idle_timeout")
                .await?
            {
                *result.entry("idle_terminated".into()).or_insert(0) += 1;
            } else {
                *result.entry("idle_failed".into()).or_insert(0) += 1;
            }
        }
        if self.lease_coordinator.is_some() {
            lease = self.renew_watchdog_lease(lease).await;
            if lease.is_none() {
                result.insert("lease_lost".into(), 1);
                return Ok(result);
            }
        }
        let now_utc = when;
        let reconcilers: Vec<(String, Arc<dyn ProviderReconciler>)> = self
            .provider_reconcilers
            .iter()
            .map(|(backend, reconciler)| (backend.clone(), Arc::clone(reconciler)))
            .collect();
        for (backend, reconciler) in &reconcilers {
            if self.lease_coordinator.is_some() {
                lease = self.renew_watchdog_lease(lease).await;
                if lease.is_none() {
                    result.insert("lease_lost".into(), 1);
                    return Ok(result);
                }
            }
            let stats = self
                .reconcile_backend_in_watchdog(backend, reconciler, now_utc)
                .await?;
            for (key, count) in stats {
                *result.entry(key).or_insert(0) += count;
            }
        }
        if self.lease_coordinator.is_some() {
            lease = self.renew_watchdog_lease(lease).await;
            if lease.is_none() {
                result.insert("lease_lost".into(), 1);
                return Ok(result);
            }
        }
        let mut remaining_deletes = self.orphan_reap_limits.max_deletes as i64;
        for (backend, reconciler) in &reconcilers {
            if remaining_deletes <= 0 {
                break;
            }
            let Some(terminator) = self.provider_terminators.get(backend).cloned() else {
                continue;
            };
            for organization_id in self.store.list_organization_ids().await? {
                if remaining_deletes <= 0 {
                    break;
                }
                let observations = match reconciler.list_resources(&organization_id).await {
                    Ok(items) => items,
                    Err(_) => continue,
                };
                let known = match self
                    .store
                    .known_provider_resource_ids(&organization_id, backend)
                    .await
                {
                    Ok(values) => Some(values),
                    Err(_) => None,
                };
                let mut candidates: Vec<ReapCandidate> = Vec::new();
                let mut observed_by_id: BTreeMap<String, String> = BTreeMap::new();
                for raw in &observations {
                    let Some(observation) = normalize_observation(raw, now_utc) else {
                        continue;
                    };
                    if known
                        .as_ref()
                        .is_some_and(|values| {
                            !values.contains(&observation.provider_resource_id)
                        })
                        && self.requires_provenance_classification(&observation)
                    {
                        let (classification, reason, sandbox_id, incarnation_id, provenance) =
                            self.classify_unknown_resource(
                                &organization_id,
                                backend,
                                &observation,
                            )
                            .await;
                        if matches!(classification.as_str(), "ambiguous" | "response_loss") {
                            self.store
                                .upsert_quarantined_resource(
                                    &organization_id,
                                    backend,
                                    &observation.provider_resource_id,
                                    &classification,
                                    &reason,
                                    &observation.observed_at,
                                    sandbox_id.as_deref(),
                                    incarnation_id.as_deref(),
                                    &provenance,
                                )
                                .await?;
                            *result.entry("orphans_quarantined".into()).or_insert(0) += 1;
                            continue;
                        }
                    }
                    let created_at = match observation
                        .created_at
                        .as_deref()
                        .and_then(provider_timestamp)
                    {
                        Some(value) => Some(value),
                        None => {
                            let key = (
                                organization_id.clone(),
                                backend.clone(),
                                observation.provider_resource_id.clone(),
                            );
                            let mut first_seen =
                                self.orphan_first_seen.lock().expect("orphan first seen");
                            Some(*first_seen.entry(key).or_insert(now_utc))
                        }
                    };
                    let mut labels: BTreeMap<String, String> = BTreeMap::new();
                    if let Some(value) = &observation.organization_id {
                        labels.insert("organization_id".into(), value.clone());
                    }
                    if let Some(value) = &observation.backend {
                        labels.insert("backend".into(), value.clone());
                    }
                    candidates.push(ReapCandidate {
                        resource_id: observation.provider_resource_id.clone(),
                        created_at,
                        state: Some(observation.status.clone()),
                        labels,
                        labels_complete: observation.labels_complete,
                    });
                    observed_by_id
                        .entry(observation.provider_resource_id.clone())
                        .or_insert(observation.observed_at.clone());
                }
                let liveness = match &known {
                    Some(values) => {
                        let in_use: Vec<String> = values.iter().cloned().collect();
                        let unreferenced: Vec<String> = candidates
                            .iter()
                            .filter(|candidate| {
                                !candidate.resource_id.trim().is_empty()
                                    && !values.contains(&candidate.resource_id)
                            })
                            .map(|candidate| candidate.resource_id.clone())
                            .collect();
                        LivenessReport::from_facts(&in_use, &unreferenced)
                    }
                    None => LivenessReport::failed("failed to load known provider resources"),
                };
                let expected_org = organization_id.clone();
                let expected_backend = backend.clone();
                let is_owned = move |candidate: &ReapCandidate| -> bool {
                    let org = candidate.labels.get("organization_id");
                    let observed_backend = candidate.labels.get("backend");
                    org.is_none_or(|value| value == &expected_org)
                        && observed_backend.is_none_or(|value| value == &expected_backend)
                };
                let predicate: &OwnershipPredicate = &is_owned;
                let deletable_states: Vec<String> = PROVIDER_STATUSES
                    .iter()
                    .filter(|status| **status != "unknown")
                    .map(|status| (*status).to_string())
                    .collect();
                let limits = ReapLimits {
                    max_deletes: remaining_deletes.max(0) as usize,
                    ..self.orphan_reap_limits.clone()
                };
                let plan = match plan_reap(
                    &candidates,
                    &liveness,
                    now_utc,
                    None,
                    Some(predicate),
                    &[],
                    Some(&deletable_states),
                    Some(&limits),
                ) {
                    Ok(plan) => plan,
                    Err(_) => continue,
                };
                for candidate in plan.deletes() {
                    if remaining_deletes <= 0 {
                        break;
                    }
                    let resource_id = candidate.resource_id.clone();
                    let Some(observed_at) = observed_by_id.get(&resource_id).cloned() else {
                        continue;
                    };
                    let claim_id = self
                        .store
                        .claim_orphan_cleanup(
                            &organization_id,
                            backend,
                            &resource_id,
                            &observed_at,
                            &timestamp,
                            &stale_before,
                        )
                        .await?;
                    let Some(claim_id) = claim_id else {
                        continue;
                    };
                    if !self
                        .store
                        .renew_orphan_cleanup_claim(
                            backend,
                            &resource_id,
                            &claim_id,
                            &self.now_iso(),
                        )
                        .await?
                    {
                        continue;
                    }
                    remaining_deletes -= 1;
                    let cleanup_status = match invoke_terminator(
                        &terminator,
                        &organization_id,
                        &resource_id,
                    ) {
                        Ok(()) => {
                            self.orphan_first_seen
                                .lock()
                                .expect("orphan first seen")
                                .remove(&(organization_id.clone(), backend.clone(), resource_id.clone()));
                            "deleted"
                        }
                        Err(_) => "failed",
                    };
                    let completed = self
                        .store
                        .complete_orphan_cleanup(
                            backend,
                            &resource_id,
                            &claim_id,
                            cleanup_status,
                            &timestamp,
                        )
                        .await?;
                    if !completed {
                        continue;
                    }
                    if cleanup_status == "deleted" {
                        *result.entry("orphans_deleted".into()).or_insert(0) += 1;
                        continue;
                    }
                    *result.entry("orphan_failures".into()).or_insert(0) += 1;
                    let configuration = self
                        .store
                        .get_alert_configuration(&organization_id)
                        .await?;
                    if configuration.failed_cleanup_enabled {
                        let dedupe_key = format!(
                            "failed_cleanup:orphan:{backend}:{resource_id}:{timestamp}"
                        );
                        let (_, payload_bytes) = build_webhook_payload(
                            &dedupe_key,
                            "failed_cleanup",
                            &organization_id,
                            None,
                            Some(backend),
                            &timestamp,
                            Some(&json!({
                                "provider_resource_id": resource_id,
                                "reason": "orphan_cleanup_failed",
                            })),
                            crate::control_plane::webhooks::WEBHOOK_MAX_PAYLOAD_BYTES,
                        );
                        self.store
                            .record_alert_with_webhooks(
                                &organization_id,
                                "failed_cleanup",
                                "critical",
                                "Orphan provider cleanup failed.",
                                &dedupe_key,
                                &timestamp,
                                &String::from_utf8_lossy(&payload_bytes),
                                Some("provider_resource"),
                                Some(&resource_id),
                            )
                            .await?;
                    }
                }
            }
        }
        if self.lease_coordinator.is_some() {
            lease = self.renew_watchdog_lease(lease).await;
            if lease.is_none() {
                result.insert("lease_lost".into(), 1);
                return Ok(result);
            }
        }
        for organization_id in self.store.list_organization_ids().await? {
            self.evaluate_alerts(&organization_id).await?;
        }
        if self.lease_coordinator.is_some() {
            lease = self.renew_watchdog_lease(lease).await;
            if lease.is_none() {
                result.insert("lease_lost".into(), 1);
                return Ok(result);
            }
        }
        match self
            .dispatch_pending_webhooks(None, &WebhookDispatchOptions::default())
            .await
        {
            Ok(stats) => {
                result.insert(
                    "webhooks_delivered".into(),
                    stats.get("delivered").copied().unwrap_or(0),
                );
                result.insert(
                    "webhooks_retried".into(),
                    stats.get("retried").copied().unwrap_or(0),
                );
                result.insert(
                    "webhooks_dead_lettered".into(),
                    stats.get("dead_lettered").copied().unwrap_or(0),
                );
            }
            Err(_) => {}
        }
        Ok(result)
    }

    /// Destroy a sandbox this supervisor claimed; `false` if cleanup failed.
    async fn supervised_destroy(
        &self,
        record: &SandboxRecord,
        timestamp: &str,
        reason: &str,
    ) -> Result<bool, ControlPlaneError> {
        let idle = reason == "idle_timeout";
        let runtime = self
            .runtimes
            .lock()
            .expect("runtime registry")
            .remove(&record.id);
        self.runtime_attachment_records
            .lock()
            .expect("attachment registry")
            .remove(&record.id);
        if let Some(coordinator) = self.attachment_coordinators.get(&record.backend).cloned() {
            coordinator
                .forget(&record.organization_id, &record.id, runtime.is_none())
                .await;
        }
        let outcome = match (&runtime, record.provider_resource_id.as_deref()) {
            (Some(runtime), _) => runtime.destroy().await,
            (None, Some(resource_id)) => match self.provider_terminators.get(&record.backend) {
                Some(terminator) => {
                    invoke_terminator(terminator, &record.organization_id, resource_id)
                }
                None => Err(SandboxError::with_kind(
                    ErrorKind::Sandbox,
                    "provider terminator is unavailable",
                )),
            },
            (None, None) => Err(SandboxError::with_kind(
                ErrorKind::Sandbox,
                "provider terminator is unavailable",
            )),
        };
        if let Err(failure) = outcome {
            let normalized = normalize_provider_error(failure, &record.backend, "destroy");
            self.store
                .fail_termination(
                    &record.id,
                    timestamp,
                    &provider_error_payload(
                        &normalize_provider_error(
                            SandboxError::with_kind(
                                ErrorKind::Sandbox,
                                "supervised cleanup failed",
                            )
                            .backend(record.backend.clone())
                            .op("destroy"),
                            &record.backend,
                            "destroy",
                        ),
                    ),
                    Some(record.version),
                )
                .await?;
            let _ = normalized;
            let mut retained = false;
            if idle
                && let Some(runtime) = runtime
            {
                // Idle cleanup is retried on a later pass; keep the only handle
                // that can reach the provider without a terminator.
                self.runtimes
                    .lock()
                    .expect("runtime registry")
                    .entry(record.id.clone())
                    .or_insert(runtime);
                retained = true;
            }
            let configuration = self
                .store
                .get_alert_configuration(&record.organization_id)
                .await?;
            if configuration.failed_cleanup_enabled {
                let dedupe_key = if idle {
                    format!("failed_cleanup:sandbox:{}:idle_timeout", record.id)
                } else {
                    format!("failed_cleanup:sandbox:{}:{timestamp}", record.id)
                };
                let (_, payload_bytes) = build_webhook_payload(
                    &dedupe_key,
                    "failed_cleanup",
                    &record.organization_id,
                    Some(&record.id),
                    Some(&record.backend),
                    timestamp,
                    Some(&json!({
                        "provider_resource_id": record.provider_resource_id,
                        "reason": reason,
                    })),
                    crate::control_plane::webhooks::WEBHOOK_MAX_PAYLOAD_BYTES,
                );
                self.store
                    .record_alert_with_webhooks(
                        &record.organization_id,
                        "failed_cleanup",
                        "critical",
                        if idle {
                            "Idle sandbox cleanup failed."
                        } else {
                            "Expired sandbox cleanup failed."
                        },
                        &dedupe_key,
                        timestamp,
                        &String::from_utf8_lossy(&payload_bytes),
                        Some("sandbox"),
                        Some(&record.id),
                    )
                    .await?;
            }
            return Ok(false);
        }
        if let Some(runtime) = runtime {
            runtime.release_transport(None, false);
        }
        self.store
            .mark_lifecycle(&record.id, "destroyed", timestamp, None, Some(reason))
            .await?;
        let final_record = self.store.get_sandbox_internal(&record.id).await?;
        let observation_id = if idle {
            format!(
                "watchdog-idle:{}:{}",
                record.id,
                record.last_activity_at.as_deref().unwrap_or_default()
            )
        } else {
            format!(
                "watchdog-expiry:{}:{}",
                record.id,
                record.expires_at.as_deref().unwrap_or_default()
            )
        };
        self.record_lifecycle_estimate(
            &final_record,
            timestamp,
            &observation_id,
            None,
            None,
        )
        .await?;
        Ok(true)
    }

    async fn evaluate_alerts(&self, organization_id: &str) -> Result<(), ControlPlaneError> {
        let configuration = self.store.get_alert_configuration(organization_id).await?;
        let when = self.now();
        let timestamp = isoformat(when);
        if let Some(threshold) = configuration.budget_threshold_percent {
            self.accrue_organization(organization_id, Some(&timestamp))
                .await?;
            let summary = self
                .store
                .policy_summary(organization_id, Some(&timestamp))
                .await?;
            let policy = summary.get("policy").cloned().unwrap_or_else(|| json!({}));
            let usage = summary.get("usage").cloned().unwrap_or_else(|| json!({}));
            let windows: [(&str, Option<String>, String, String); 2] = [
                (
                    "hourly",
                    policy
                        .get("hourly_spend_limit_usd")
                        .and_then(|value| value.as_str().map(str::to_string)),
                    usage
                        .get("hourly_spend_usd")
                        .and_then(|value| value.as_str().map(str::to_string))
                        .unwrap_or_else(|| "0".into()),
                    when.format("%Y-%m-%dT%H").to_string(),
                ),
                (
                    "daily",
                    policy
                        .get("daily_spend_limit_usd")
                        .and_then(|value| value.as_str().map(str::to_string)),
                    usage
                        .get("daily_spend_usd")
                        .and_then(|value| value.as_str().map(str::to_string))
                        .unwrap_or_else(|| "0".into()),
                    when.format("%Y-%m-%d").to_string(),
                ),
            ];
            for (label, limit, current, bucket) in windows {
                let Some(limit) = limit else { continue };
                let Ok(limit) = limit.parse::<Decimal>() else {
                    continue;
                };
                if limit <= Decimal::ZERO {
                    continue;
                }
                let current: Decimal = current.parse().unwrap_or(Decimal::ZERO);
                let percentage = current / limit * Decimal::from(100);
                if percentage >= Decimal::from(threshold) {
                    let whole: i64 = percentage.trunc().try_into().unwrap_or(0);
                    let title = if label == "hourly" { "Hourly" } else { "Daily" };
                    self.store
                        .record_alert(
                            organization_id,
                            "budget_threshold",
                            "warning",
                            &format!("{title} spend reached {whole}% of its budget."),
                            &format!("budget:{label}:{bucket}"),
                            &timestamp,
                            Some("organization"),
                            Some(organization_id),
                        )
                        .await?;
                }
            }
        }
        if let Some(count) = configuration.repeated_failures_count {
            let since = isoformat(
                when - ChronoDuration::minutes(
                    configuration.repeated_failures_window_minutes as i64,
                ),
            );
            let failures = self
                .store
                .failed_sandbox_count(organization_id, &since)
                .await?;
            if failures >= i64::from(count) {
                self.store
                    .record_alert(
                        organization_id,
                        "repeated_failures",
                        "critical",
                        &format!(
                            "{failures} sandbox failures occurred in the configured window."
                        ),
                        &format!(
                            "failures:{}:{count}",
                            when.format("%Y-%m-%dT%H")
                        ),
                        &timestamp,
                        Some("organization"),
                        Some(organization_id),
                    )
                    .await?;
            }
        }
        if let Some(secs) = configuration.long_running_secs {
            let started_before = isoformat(when - ChronoDuration::seconds(secs));
            for sandbox_id in self
                .store
                .long_running_sandboxes(organization_id, &started_before)
                .await?
            {
                self.store
                    .record_alert(
                        organization_id,
                        "long_running",
                        "warning",
                        "Sandbox exceeded the configured runtime threshold.",
                        &format!("long_running:{sandbox_id}"),
                        &timestamp,
                        Some("sandbox"),
                        Some(&sandbox_id),
                    )
                    .await?;
            }
        }
        if let Some(secs) = configuration.stale_observation_secs {
            let cutoff = isoformat(when - ChronoDuration::seconds(secs));
            for record in self
                .store
                .stale_observation_sandboxes(organization_id, &cutoff)
                .await?
            {
                let last_seen = record
                    .last_provider_observed_at
                    .clone()
                    .or_else(|| record.running_at.clone())
                    .unwrap_or_else(|| record.created_at.clone());
                let dedupe_key =
                    format!("stale_observation:{}:{last_seen}", record.id);
                let (_, payload_bytes) = build_webhook_payload(
                    &dedupe_key,
                    "stale_observation",
                    organization_id,
                    Some(&record.id),
                    Some(&record.backend),
                    &timestamp,
                    Some(&json!({
                        "last_provider_observed_at": record.last_provider_observed_at,
                        "last_seen_at": last_seen,
                        "stale_observation_secs": secs,
                        "status": record.status,
                    })),
                    crate::control_plane::webhooks::WEBHOOK_MAX_PAYLOAD_BYTES,
                );
                self.store
                    .record_alert_with_webhooks(
                        organization_id,
                        "stale_observation",
                        "warning",
                        &format!(
                            "Sandbox {} has no fresh provider observation since {last_seen}.",
                            record.id
                        ),
                        &dedupe_key,
                        &timestamp,
                        &String::from_utf8_lossy(&payload_bytes),
                        Some("sandbox"),
                        Some(&record.id),
                    )
                    .await?;
            }
        }
        if configuration.unexpected_exit_enabled {
            // Retry durable unexpected_exit alert/webhook emission across all
            // pages for confirmed unexpected exits whose immediate write failed.
            let mut offset = 0i64;
            loop {
                let (issues, next_offset) = self
                    .store
                    .list_lifecycle_issues(
                        organization_id,
                        Some("unexpected_exit"),
                        None,
                        None,
                        offset,
                        100,
                    )
                    .await?;
                for issue in &issues {
                    let observed_at = issue
                        .get("last_provider_observed_at")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_string();
                    let observed_status = issue
                        .get("observed_state")
                        .and_then(Value::as_str)
                        .map(str::to_string)
                        .or_else(|| {
                            if issue
                                .get("provider_missing")
                                .and_then(Value::as_bool)
                                .unwrap_or(false)
                            {
                                Some("missing".to_string())
                            } else {
                                None
                            }
                        });
                    let Some(observed_status) = observed_status else {
                        continue;
                    };
                    if observed_at.is_empty()
                        || !matches!(
                            observed_status.as_str(),
                            "failed" | "terminated" | "missing"
                        )
                    {
                        continue;
                    }
                    self.emit_unexpected_exit_alert_and_webhooks(
                        organization_id,
                        issue
                            .get("sandbox_id")
                            .and_then(Value::as_str)
                            .unwrap_or_default(),
                        issue
                            .get("backend")
                            .and_then(Value::as_str)
                            .unwrap_or_default(),
                        issue.get("provider_resource_id").and_then(Value::as_str),
                        &observed_status,
                        &observed_at,
                        issue.get("error_summary").and_then(Value::as_str),
                        &timestamp,
                    )
                    .await?;
                }
                match next_offset {
                    None => break,
                    Some(next) => offset = next,
                }
            }
        }
        Ok(())
    }

    async fn supervision_loop(self: Arc<Self>) {
        let interval = self.supervision_interval_secs;
        if interval <= 0.0 {
            return;
        }
        loop {
            tokio::select! {
                _ = self.supervisor_stop.notified() => break,
                _ = tokio::time::sleep(std::time::Duration::from_secs_f64(interval)) => {
                    if self.supervisor_stopping.load(Ordering::SeqCst) {
                        break;
                    }
                    let _ = self.run_watchdog_once().await;
                }
            }
        }
    }

    fn provider_public_status(&self, backend: &str, stored: Option<&Value>) -> Value {
        let settings = self.provider_settings.get(backend).cloned().unwrap_or_default();
        let configured = Self::provider_is_configured(backend, &settings);
        json!({
            "backend": backend,
            "configured": configured,
            "status": stored
                .and_then(|value| value.get("status"))
                .cloned()
                .unwrap_or_else(|| json!("unknown")),
            "checked_at": stored
                .and_then(|value| value.get("checked_at"))
                .cloned()
                .unwrap_or(Value::Null),
            "message": stored
                .and_then(|value| value.get("message"))
                .cloned()
                .unwrap_or_else(|| json!("Not checked yet.")),
        })
    }

    fn provider_is_configured(backend: &str, settings: &BTreeMap<String, String>) -> bool {
        if LOCAL_BACKENDS.contains(&backend) {
            return true;
        }
        !settings.is_empty() && settings.values().all(|value| !value.is_empty())
    }

    /// Post this sandbox's lifecycle estimate up to `end_at`.
    async fn record_lifecycle_estimate(
        &self,
        record: &SandboxRecord,
        end_at: &str,
        observation_id: &str,
        provider_cost: Option<Decimal>,
        currency: Option<&str>,
    ) -> Result<(), ControlPlaneError> {
        let started = record
            .provisioning_at
            .clone()
            .unwrap_or_else(|| record.created_at.clone());
        let seconds = match (
            crate::control_plane::store::parse_time(end_at),
            crate::control_plane::store::parse_time(&started),
        ) {
            (Some(end), Some(start)) => {
                let micros = (end - start).num_microseconds().unwrap_or(0).max(0);
                Decimal::from(micros) / Decimal::from(1_000_000)
            }
            _ => Decimal::ZERO,
        };
        let rate: Decimal = record
            .hourly_rate_usd
            .parse()
            .unwrap_or(Decimal::ZERO);
        if rate.is_zero() && provider_cost.is_none() {
            return Ok(());
        }
        let estimate = seconds * rate / Decimal::from(3600);
        let currency = currency
            .map(str::to_string)
            .unwrap_or_else(|| record.currency.clone());
        let pricing_source = if provider_cost.is_some() {
            "provider".to_string()
        } else {
            record.pricing_source.clone()
        };
        self.store
            .record_lifecycle_cost(
                &record.organization_id,
                &record.id,
                observation_id,
                seconds,
                estimate,
                provider_cost,
                self.customer_markup,
                &currency,
                &pricing_source,
                end_at,
            )
            .await?;
        Ok(())
    }

    fn retry_status(error: &ControlPlaneError, cleanup_status: Option<&str>) -> &'static str {
        let details = error.details.as_ref();
        let unknown = details
            .and_then(|value| value.get("outcome"))
            .and_then(Value::as_str)
            == Some("unknown");
        if unknown || cleanup_status == Some("unknown") {
            return "blocked_cleanup_unknown";
        }
        if details
            .and_then(|value| value.get("retryable"))
            .and_then(Value::as_bool)
            .unwrap_or(false)
        {
            "retryable"
        } else {
            "not_retryable"
        }
    }
}

/// Keyword-only arguments of `set_alert_configuration`.
/// Publication hook that records the created runtime inside the sandbox
/// creation transaction.
struct CreationPublisher {
    coordinator: Arc<AttachmentCoordinator>,
    principal: Principal,
    sandbox_id: String,
    runtime: Arc<dyn SandboxRuntime>,
    binding_id: String,
    remote_workdir: Option<String>,
    incarnation: Option<String>,
    slot: Arc<Mutex<Option<AttachmentRecord>>>,
}

impl PublishHook for CreationPublisher {
    fn publish<'a>(
        self: Box<Self>,
        connection: Connection<'a>,
    ) -> futures::future::BoxFuture<'a, crate::control_plane::store::Result<()>> {
        let this = *self;
        Box::pin(async move {
            let record = this
                .coordinator
                .publish_created_in(
                    connection,
                    &this.principal,
                    &this.sandbox_id,
                    &this.runtime,
                    &this.binding_id,
                    0,
                    this.remote_workdir.as_deref(),
                    this.incarnation.as_deref(),
                    "sandboxes:create",
                )
                .await
                .map_err(attachment_failure)?;
            *this.slot.lock().expect("publication") = Some(record);
            Ok(())
        })
    }
}

#[derive(Debug, Clone)]
pub struct AlertSettings {
    pub budget_threshold_percent: Option<i64>,
    pub repeated_failures_count: Option<i64>,
    pub repeated_failures_window_minutes: i64,
    pub provider_degradation_enabled: bool,
    pub long_running_secs: Option<i64>,
    pub failed_cleanup_enabled: bool,
    pub unexpected_exit_enabled: Option<bool>,
    pub stale_observation_secs: Option<i64>,
    pub preserve_omitted_fields: BTreeSet<String>,
}

impl Default for AlertSettings {
    fn default() -> Self {
        Self {
            budget_threshold_percent: None,
            repeated_failures_count: None,
            repeated_failures_window_minutes: 60,
            provider_degradation_enabled: true,
            long_running_secs: None,
            failed_cleanup_enabled: true,
            unexpected_exit_enabled: None,
            stale_observation_secs: None,
            preserve_omitted_fields: BTreeSet::new(),
        }
    }
}

/// Keyword-only arguments of `dispatch_pending_webhooks`.
#[derive(Debug, Clone)]
pub struct WebhookDispatchOptions {
    pub limit: i64,
    pub max_attempts: i64,
    pub base_backoff_secs: f64,
    pub max_backoff_secs: f64,
    pub lease_ttl_secs: f64,
    pub timeout_secs: f64,
    pub allow_insecure_local: bool,
}

impl Default for WebhookDispatchOptions {
    fn default() -> Self {
        Self {
            limit: 50,
            max_attempts: 5,
            base_backoff_secs: 5.0,
            max_backoff_secs: 300.0,
            lease_ttl_secs: 300.0,
            timeout_secs: 10.0,
            allow_insecure_local: false,
        }
    }
}

fn milliseconds(value: f64) -> ChronoDuration {
    ChronoDuration::milliseconds(value.round() as i64)
}

fn truncate_text(text: &str, max: usize) -> String {
    text.chars().take(max).collect()
}

fn display_option(value: Option<i64>) -> String {
    value.map(|value| value.to_string()).unwrap_or_else(|| "None".into())
}

/// Python's `str(...)` of an optional JSON scalar.
fn display_value(value: Option<&Value>) -> String {
    match value {
        None | Some(Value::Null) => "None".into(),
        Some(Value::String(text)) => text.clone(),
        Some(other) => other.to_string(),
    }
}

/// `secrets.token_hex(bytes)`: lowercase hex from v4 UUID entropy.
fn token_hex(bytes: usize) -> String {
    let mut out = String::with_capacity(bytes * 2 + 32);
    while out.len() < bytes * 2 {
        out.push_str(&Uuid::new_v4().simple().to_string());
    }
    out.truncate(bytes * 2);
    out
}

/// `posixpath.dirname`, defaulting to "." like the reference call sites.
fn posix_dirname(path: &str) -> String {
    let trimmed = path.trim_end_matches('/');
    match trimmed.rfind('/') {
        None => ".".into(),
        Some(0) => "/".into(),
        Some(index) => trimmed[..index].to_string(),
    }
}

/// `posixpath.basename`.
fn posix_basename(path: &str) -> String {
    let trimmed = path.trim_end_matches('/');
    match trimmed.rfind('/') {
        None => trimmed.to_string(),
        Some(index) => trimmed[index + 1..].to_string(),
    }
}

fn redact_details(result: &mut Value) {
    let details = result
        .get("details")
        .cloned()
        .filter(|value| !value.is_null())
        .unwrap_or_else(|| json!({}));
    if let Some(map) = result.as_object_mut() {
        map.insert("details".into(), redact_payload(details));
    }
}

fn attachment_failure(error: AttachmentError) -> ControlPlaneError {
    match error.kind {
        AttachmentErrorKind::Conflict => conflict_error(error.message),
        AttachmentErrorKind::InvalidDescriptor => invalid(error.message),
        AttachmentErrorKind::Attachment => {
            ControlPlaneError::new(500, "attachment", error.message)
        }
    }
}

fn file_too_large(path: &str) -> ControlPlaneError {
    ControlPlaneError::new(413, "file_too_large", format!("file is too large: {path}"))
}

fn string_list(value: Option<&Value>) -> Vec<String> {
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

fn truthy(value: Option<&Value>) -> bool {
    match value {
        Some(Value::Bool(flag)) => *flag,
        Some(Value::Null) | None => false,
        Some(Value::Number(number)) => number.as_f64().unwrap_or(0.0) != 0.0,
        Some(Value::String(text)) => !text.is_empty(),
        Some(Value::Array(items)) => !items.is_empty(),
        Some(Value::Object(map)) => !map.is_empty(),
    }
}

/// Adapter that lets the resource monitor probe a live sandbox runtime.
struct RuntimeSampler(Arc<dyn SandboxRuntime>);

#[async_trait]
impl ResourceSampler for RuntimeSampler {
    async fn resource_usage(&self) -> Value {
        self.0.resource_usage().await
    }
}


#[cfg(test)]
mod tests {
    use super::*;
    use crate::control_plane::test_support::{TestPlane, fetch_all};
    use rust_decimal::prelude::FromStr;
    use serde_json::json;

    fn options(markup: &str, backends: &[&str]) -> ControlPlaneOptions {
        ControlPlaneOptions {
            customer_markup: Decimal::from_str(markup).unwrap(),
            allowed_backends: Some(backends.iter().map(|name| (*name).to_string()).collect()),
            destroy_on_close: false,
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn key_is_hashed_and_secret_authenticates() {
        let plane = TestPlane::open(options("1", &["local"])).await;
        let (organization, secret) = plane.bootstrap("Acme").await;
        let key_id = plane
            .service
            .store
            .authenticate(&secret)
            .await
            .unwrap()
            .api_key_id
            .expect("api key id");
        let rows = fetch_all(
            &plane.path,
            &format!("SELECT key_digest FROM api_keys WHERE id = '{key_id}'"),
        )
        .await;
        assert_eq!(rows.len(), 1);
        let digest = crate::control_plane::test_support::column_text(&rows[0], "key_digest")
            .expect("key digest");
        assert_ne!(digest, secret);
        let principal = plane.service.store.authenticate(&secret).await.unwrap();
        assert_eq!(
            principal.organization_id,
            TestPlane::organization_id(&organization)
        );
        plane.service.close().await;
    }

    #[tokio::test]
    async fn tenant_cannot_read_another_tenants_sandbox() {
        let plane = TestPlane::open(options("1", &["local"])).await;
        let (_, secret) = plane.bootstrap("Acme").await;
        let principal = plane.service.store.authenticate(&secret).await.unwrap();
        let sandbox = plane
            .service
            .create_sandbox(&principal, Some("local"), &json!({"cpu": 2}), None, None, None)
            .await
            .unwrap();
        let (_, other_secret) = plane.bootstrap("Other").await;
        let other = plane
            .service
            .store
            .authenticate(&other_secret)
            .await
            .unwrap();
        let error = plane
            .service
            .get_sandbox(&other, &sandbox.id)
            .await
            .expect_err("cross-tenant read must fail");
        assert_eq!(error.status, 404);
        plane.service.close().await;
    }

    #[tokio::test]
    async fn scoped_key_cannot_create_sandbox() {
        let plane = TestPlane::open(options("1", &["local"])).await;
        let (_, secret) = plane.bootstrap("Acme").await;
        let principal = plane.service.store.authenticate(&secret).await.unwrap();
        let issued = plane
            .service
            .issue_api_key(&principal, "Read only", &["sandboxes:read".to_string()], None)
            .await
            .unwrap();
        let read_only_secret = issued
            .get("secret")
            .and_then(Value::as_str)
            .expect("secret");
        let read_only = plane
            .service
            .store
            .authenticate(read_only_secret)
            .await
            .unwrap();
        let error = plane
            .service
            .create_sandbox(&read_only, Some("local"), &json!({}), None, None, None)
            .await
            .expect_err("read-only key cannot create");
        assert_eq!(error.status, 403);
        plane.service.close().await;
    }

    #[tokio::test]
    async fn execution_is_idempotent_and_metered_once() {
        let plane = TestPlane::open(options("1.5", &["local"])).await;
        let (_, secret) = plane.bootstrap("Acme").await;
        let principal = plane.service.store.authenticate(&secret).await.unwrap();
        let sandbox = plane
            .service
            .create_sandbox(
                &principal,
                Some("local"),
                &json!({"env_vars": {"SECRET": "do-not-store"}}),
                None,
                None,
                None,
            )
            .await
            .unwrap();
        let first = plane
            .service
            .execute(
                &principal,
                &sandbox.id,
                Some("print(1)"),
                "python",
                None,
                None,
                Some("same-request"),
            )
            .await
            .unwrap();
        let second = plane
            .service
            .execute(
                &principal,
                &sandbox.id,
                Some("print(1)"),
                "python",
                None,
                None,
                Some("same-request"),
            )
            .await
            .unwrap();

        assert_eq!(first, second);
        assert_eq!(plane.factory.created()[0].calls(), 1);
        let refreshed = plane
            .service
            .get_sandbox(&principal, &sandbox.id)
            .await
            .unwrap();
        assert!(refreshed.config.get("env_vars").is_none());
        assert_eq!(
            refreshed.config.get("env_var_names"),
            Some(&json!(["SECRET"]))
        );

        let summary = plane
            .service
            .cost_summary(&principal, "backend", None, None)
            .await
            .unwrap();
        assert_eq!(summary.len(), 1);
        assert_eq!(summary[0].get("key"), Some(&json!("local")));
        assert_eq!(
            Decimal::from_str(summary[0]["provider_cost_usd"].as_str().unwrap()).unwrap(),
            Decimal::from_str("0.25").unwrap()
        );
        assert_eq!(
            Decimal::from_str(summary[0]["customer_cost_usd"].as_str().unwrap()).unwrap(),
            Decimal::from_str("0.375").unwrap()
        );
        plane.service.close().await;
    }

    #[tokio::test]
    async fn destroy_on_close_false_preserves_live_sandboxes() {
        let plane = TestPlane::open(options("1", &["daytona"])).await;
        let (_, secret) = plane.bootstrap("Rolling deploy org").await;
        let principal = plane.service.store.authenticate(&secret).await.unwrap();
        let sandbox = plane
            .service
            .create_sandbox(&principal, Some("daytona"), &json!({}), None, None, None)
            .await
            .unwrap();
        assert_eq!(plane.factory.created().len(), 1);

        plane.service.close().await;

        assert!(!plane.factory.created()[0].destroyed());
        assert_eq!(
            plane
                .service
                .store
                .get_sandbox(&principal.organization_id, &sandbox.id)
                .await
                .unwrap()
                .status,
            "running"
        );
        assert!(plane.service.runtimes.lock().unwrap().is_empty());

        // The default still destroys on close.
        let destructive = TestPlane::open(ControlPlaneOptions {
            allowed_backends: Some(vec!["daytona".to_string()]),
            destroy_on_close: true,
            ..Default::default()
        })
        .await;
        let (_, other_secret) = destructive.bootstrap("Rolling deploy org").await;
        let other = destructive
            .service
            .store
            .authenticate(&other_secret)
            .await
            .unwrap();
        let sandbox2 = destructive
            .service
            .create_sandbox(&other, Some("daytona"), &json!({}), None, None, None)
            .await
            .unwrap();
        destructive.service.close().await;
        assert!(destructive.factory.created()[0].destroyed());
        assert_eq!(
            destructive
                .service
                .store
                .get_sandbox(&other.organization_id, &sandbox2.id)
                .await
                .unwrap()
                .status,
            "destroyed"
        );
    }

    #[tokio::test]
    async fn destroy_terminates_runtime() {
        let plane = TestPlane::open(options("1", &["local"])).await;
        let (_, secret) = plane.bootstrap("Acme").await;
        let principal = plane.service.store.authenticate(&secret).await.unwrap();
        let sandbox = plane
            .service
            .create_sandbox(&principal, Some("local"), &json!({}), None, None, None)
            .await
            .unwrap();
        let destroyed = plane
            .service
            .destroy_sandbox(&principal, &sandbox.id, None)
            .await
            .unwrap();
        assert_eq!(destroyed.status, "destroyed");
        assert!(plane.factory.created()[0].destroyed());
        plane.service.close().await;
    }
}
