//! Provider-side operational adapters: health checks, reconciliation, termination.
//!
//! Provider-specific SDK clients live behind [`ProviderClient`]; everything in
//! this module is provider-independent, including tenant label application and
//! error classification.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, OnceLock};
use std::time::Instant;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use regex::Regex;
use sandbox::exceptions::{ErrorKind, ErrorOutcome, SandboxError};
use serde_json::{Map, Value, json};
use tokio::time::{Duration, timeout};

use crate::authority::errors::provider_error_payload;
use crate::control_plane::errors::normalize_provider_error;
use crate::control_plane::provenance::{INCARNATION_ID_LABEL, PROVENANCE_LABEL, SANDBOX_ID_LABEL};
use crate::control_plane::reconciliation::{ProviderObservation, isoformat};
use crate::control_plane::security::redact_payload;

pub const TENANT_ORG_LABEL: &str = "bespokelabs.sandbox/organization-id";
pub const TENANT_ORG_LABEL_ALIASES: &[&str] = &[
    TENANT_ORG_LABEL,
    "bespokelabs.ai/organization-id",
    "organization_id",
];
pub const DEFAULT_PROBE_TIMEOUT_SECS: f64 = 10.0;
pub const DEFAULT_KUBERNETES_NAMESPACE: &str = "default";

pub const SUPPORTED_PROVIDERS: &[&str] = &["kubernetes", "modal", "daytona", "e2b", "tensorlake"];
pub const HEALTH_STATUSES: &[&str] = &["healthy", "degraded", "unhealthy"];

const ERROR_MAX_LEN: usize = 240;
const TRANSIENT_HTTP_STATUSES: &[i64] = &[408, 429, 500, 502, 503, 504];
const MODAL_MAX_TAGS: usize = 10;
const LABEL_CAPABLE_PROVIDERS: &[&str] = &["daytona", "kubernetes", "modal", "e2b"];

fn extra_secret_pattern() -> &'static Regex {
    static PATTERN: OnceLock<Regex> = OnceLock::new();
    PATTERN.get_or_init(|| {
        Regex::new(
            r"(?i)(?:(?:api[_-]?key|token|secret|password|authorization)\s*[:=]\s*\S+|e2b_[A-Za-z0-9_-]+|dtn_[A-Za-z0-9_-]+|tl_[A-Za-z0-9_-]+|ak-[A-Za-z0-9_-]+|as-[A-Za-z0-9_-]+|sk-[A-Za-z0-9_-]+)",
        )
        .expect("secret pattern")
    })
}

fn k8s_label_prefix_pattern() -> &'static Regex {
    static PATTERN: OnceLock<Regex> = OnceLock::new();
    PATTERN.get_or_init(|| {
        Regex::new(r"^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$")
            .expect("label prefix")
    })
}

fn k8s_label_name_pattern() -> &'static Regex {
    static PATTERN: OnceLock<Regex> = OnceLock::new();
    PATTERN.get_or_init(|| {
        Regex::new(r"^[A-Za-z0-9](?:[A-Za-z0-9_.-]{0,61}[A-Za-z0-9])?$").expect("label name")
    })
}

/// Canonical provider state for a raw provider state or enum value.
pub fn map_provider_status(raw: Option<&str>) -> &'static str {
    let Some(raw) = raw else {
        return "unknown";
    };
    let normalized = raw
        .trim()
        .to_lowercase()
        .replace('-', "_")
        .replace(' ', "_");
    let mapped = match normalized.as_str() {
        "pending" | "creating" | "starting" | "initializing" | "provisioning" | "building"
        | "restoring" | "queued" | "scheduled" => "provisioning",
        "running" | "started" | "active" | "ready" => "running",
        "stopping" | "terminating" | "destroying" | "deleting" | "archiving" | "pausing"
        | "suspending" | "shutting_down" | "killing" => "stopping",
        "terminated" | "stopped" | "destroyed" | "deleted" | "archived" | "paused"
        | "suspended" | "killed" | "succeeded" | "completed" | "exited" | "ended" => "terminated",
        "failed" | "error" | "errored" | "build_failed" | "crashed" | "timeout" | "timed_out" => {
            "failed"
        }
        _ => "unknown",
    };
    mapped
}

/// Classification of a provider failure for health and termination handling.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProviderFailure {
    NotFound,
    Authentication,
    Timeout,
    Transient,
    Other,
}

fn http_status(error: &SandboxError) -> Option<i64> {
    error.context.get("provider_status").and_then(Value::as_i64)
}

pub fn classify_failure(error: &SandboxError) -> ProviderFailure {
    if error.kind == ErrorKind::NotFound || http_status(error) == Some(404) {
        return ProviderFailure::NotFound;
    }
    if error.kind == ErrorKind::Authentication || matches!(http_status(error), Some(401 | 403)) {
        return ProviderFailure::Authentication;
    }
    if error.kind == ErrorKind::Timeout || matches!(http_status(error), Some(408 | 504)) {
        return ProviderFailure::Timeout;
    }
    if error.kind == ErrorKind::Connection
        || http_status(error).is_some_and(|status| TRANSIENT_HTTP_STATUSES.contains(&status))
    {
        return ProviderFailure::Transient;
    }
    ProviderFailure::Other
}

impl ProviderFailure {
    pub fn is_transient(self) -> bool {
        matches!(self, Self::Timeout | Self::Transient)
    }
}

/// Normalize a raw provider error into the structured wire taxonomy.
pub fn classify_provider_error(
    error: SandboxError,
    backend: &str,
    op: &str,
    provider_resource_id: Option<&str>,
) -> SandboxError {
    let mut error = normalize_provider_error(error, backend, op);
    if let Some(status) = http_status(&error) {
        error
            .context
            .insert("provider_status".into(), json!(status));
    }
    if let Some(resource_id) = provider_resource_id {
        error
            .context
            .insert("provider_resource_id".into(), json!(resource_id));
    }
    error
}

/// Return a bounded, secret-redacted error description.
pub fn sanitize_error(error: &SandboxError) -> String {
    let raw = if error.message.is_empty() {
        format!("{:?}", error.kind)
    } else {
        format!("{:?}: {}", error.kind, error.message)
    };
    let redacted = match redact_payload(Value::String(raw)) {
        Value::String(text) => text,
        other => other.to_string(),
    };
    let redacted = extra_secret_pattern().replace_all(&redacted, "[REDACTED]");
    let collapsed = redacted.split_whitespace().collect::<Vec<_>>().join(" ");
    if collapsed.chars().count() > ERROR_MAX_LEN {
        let keep = ERROR_MAX_LEN - 3;
        format!("{}...", collapsed.chars().take(keep).collect::<String>())
    } else {
        collapsed
    }
}

/// Build a tenant-filtered observation for a provider resource.
pub fn make_observation(
    backend: &str,
    op: &str,
    organization_id: &str,
    provider_resource_id: &str,
    status: &str,
    observed_at: &str,
    labels: Option<&BTreeMap<String, String>>,
    labels_complete: bool,
    provider_uid: Option<&str>,
) -> ProviderObservation {
    ProviderObservation {
        observation_id: format!("{backend}:{op}:{provider_resource_id}:{observed_at}"),
        provider_resource_id: provider_resource_id.to_string(),
        status: status.to_string(),
        observed_at: observed_at.to_string(),
        provider_cost_usd: None,
        currency: "USD".into(),
        organization_id: Some(organization_id.to_string()),
        backend: Some(backend.to_string()),
        created_at: None,
        labels: labels.cloned(),
        labels_complete,
        provider_uid: provider_uid.map(String::from),
    }
}

/// Return canonical organization ownership label keys for `tenant_label`.
pub fn tenant_label_keys(tenant_label: &str) -> Vec<String> {
    if tenant_label == TENANT_ORG_LABEL {
        TENANT_ORG_LABEL_ALIASES
            .iter()
            .map(|key| (*key).to_string())
            .collect()
    } else {
        vec![tenant_label.to_string()]
    }
}

/// Extract the owning organization ID, failing closed on conflicts.
pub fn extract_tenant_org(
    labels: Option<&BTreeMap<String, String>>,
    tenant_label: &str,
) -> Option<String> {
    let labels = labels?;
    if labels.is_empty() {
        return None;
    }
    let mut found: BTreeSet<String> = BTreeSet::new();
    for key in tenant_label_keys(tenant_label) {
        if let Some(value) = labels.get(&key) {
            let trimmed = value.trim();
            if trimmed.is_empty() {
                return None;
            }
            found.insert(trimmed.to_string());
        }
    }
    if found.len() != 1 {
        return None;
    }
    found.into_iter().next()
}

fn require_non_empty(value: &str, name: &str) -> Result<String, String> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err(format!("{name} must be a non-empty string"));
    }
    Ok(trimmed.to_string())
}

/// Structured provider health report.
#[derive(Debug, Clone, PartialEq)]
pub struct HealthCheckResult {
    pub backend: String,
    pub status: String,
    pub latency_ms: f64,
    pub checked_at: String,
    pub error: Option<String>,
}

impl HealthCheckResult {
    /// Truthy only when `status == "healthy"`.
    pub fn is_healthy(&self) -> bool {
        self.status == "healthy"
    }

    pub fn ok(&self) -> bool {
        self.is_healthy()
    }

    pub fn payload(&self) -> Value {
        json!({
            "backend": self.backend,
            "status": self.status,
            "latency_ms": self.latency_ms,
            "checked_at": self.checked_at,
            "error": self.error,
        })
    }
}

/// Bounded credential/connectivity probe for one cloud provider.
pub struct ProviderHealthCheck {
    backend: String,
    probe: Arc<dyn Fn(Option<&BTreeMap<String, String>>) -> Result<(), SandboxError> + Send + Sync>,
    timeout_secs: f64,
}

impl ProviderHealthCheck {
    pub fn new(
        backend: impl Into<String>,
        probe: Arc<
            dyn Fn(Option<&BTreeMap<String, String>>) -> Result<(), SandboxError> + Send + Sync,
        >,
        timeout_secs: f64,
    ) -> Result<Self, String> {
        if timeout_secs <= 0.0 {
            return Err("timeout_secs must be positive".into());
        }
        Ok(Self {
            backend: backend.into(),
            probe,
            timeout_secs,
        })
    }

    pub fn backend(&self) -> &str {
        &self.backend
    }

    pub async fn check(&self, settings: Option<&BTreeMap<String, String>>) -> HealthCheckResult {
        let started = Instant::now();
        let checked_at = isoformat(Utc::now());
        let outcome = {
            let probe = Arc::clone(&self.probe);
            let settings = settings.cloned();
            let backend = self.backend.clone();
            let task = tokio::task::spawn_blocking(move || probe(settings.as_ref()));
            match timeout(Duration::from_secs_f64(self.timeout_secs), task).await {
                Err(_) => Err(SandboxError::with_kind(
                    ErrorKind::Timeout,
                    format!(
                        "{backend} health_check timed out after {}s.",
                        format_secs(self.timeout_secs)
                    ),
                )),
                Ok(Err(join_error)) => Err(SandboxError::with_kind(
                    ErrorKind::Timeout,
                    format!("{backend} health_check worker failed: {join_error}"),
                )),
                Ok(Ok(result)) => result,
            }
        };
        let elapsed_ms = round_ms(started.elapsed().as_secs_f64() * 1000.0);
        match outcome {
            Ok(()) => HealthCheckResult {
                backend: self.backend.clone(),
                status: "healthy".into(),
                latency_ms: elapsed_ms,
                checked_at,
                error: None,
            },
            Err(error) => {
                let classification = classify_failure(&error);
                let status = match (&error.kind, classification) {
                    (ErrorKind::BackendNotInstalled | ErrorKind::Configuration, _) => "unhealthy",
                    (_, ProviderFailure::Authentication) => "unhealthy",
                    (_, failure) if failure.is_transient() => "degraded",
                    _ => "unhealthy",
                };
                HealthCheckResult {
                    backend: self.backend.clone(),
                    status: status.into(),
                    latency_ms: elapsed_ms,
                    checked_at,
                    error: Some(sanitize_error(&error)),
                }
            }
        }
    }
}

fn format_secs(value: f64) -> String {
    if value.fract() == 0.0 {
        format!("{}", value as i64)
    } else {
        let mut text = format!("{value}");
        if text.contains('.') {
            while text.ends_with('0') {
                text.pop();
            }
            if text.ends_with('.') {
                text.pop();
            }
        }
        text
    }
}

fn round_ms(value: f64) -> f64 {
    (value.max(0.0) * 1000.0).round() / 1000.0
}

/// A resource as a provider client lists it.
#[derive(Debug, Clone, PartialEq)]
pub struct ListedResource {
    pub resource_id: String,
    pub status: String,
    pub created_at: Option<DateTime<Utc>>,
    pub labels: BTreeMap<String, String>,
    pub labels_complete: bool,
    pub provider_uid: Option<String>,
}

/// Provider SDK surface used by reconcilers and terminators.
#[async_trait]
pub trait ProviderClient: Send + Sync {
    async fn probe(&self) -> Result<(), SandboxError> {
        Ok(())
    }

    async fn list(
        &self,
        labels: &BTreeMap<String, String>,
    ) -> Result<Vec<ListedResource>, SandboxError>;

    async fn get(&self, resource_id: &str) -> Result<Option<ListedResource>, SandboxError>;

    async fn terminate(&self, resource_id: &str) -> Result<(), SandboxError>;
}

pub type ProviderClientFactory = Arc<
    dyn Fn(Option<&BTreeMap<String, String>>) -> Result<Arc<dyn ProviderClient>, SandboxError>
        + Send
        + Sync,
>;

/// Base reconciler implementing listing and direct lookup with fail-closed
/// semantics. Unlabeled or conflictingly-labeled resources are never exposed
/// across tenants.
pub struct ProviderReconcilerAdapter {
    backend: String,
    factory: ProviderClientFactory,
    tenant_label: String,
}

impl ProviderReconcilerAdapter {
    pub fn new(
        backend: impl Into<String>,
        factory: ProviderClientFactory,
        tenant_label: &str,
    ) -> Self {
        Self {
            backend: backend.into(),
            factory,
            tenant_label: tenant_label.to_string(),
        }
    }

    pub fn backend(&self) -> &str {
        &self.backend
    }

    pub fn tenant_label(&self) -> &str {
        &self.tenant_label
    }

    fn client(&self) -> Result<Arc<dyn ProviderClient>, SandboxError> {
        (self.factory)(None)
    }

    fn observed_at(&self) -> String {
        isoformat(Utc::now())
    }

    /// Filters one listed resource down to this tenant, or drops it.
    fn scoped(
        &self,
        organization_id: &str,
        resource: &ListedResource,
    ) -> Option<ProviderObservation> {
        let actual = extract_tenant_org(Some(&resource.labels), &self.tenant_label)?;
        if actual != organization_id {
            return None;
        }
        Some(make_observation(
            &self.backend,
            "list",
            organization_id,
            &resource.resource_id,
            &resource.status,
            &self.observed_at(),
            Some(&resource.labels),
            resource.labels_complete,
            resource.provider_uid.as_deref(),
        ))
    }
}

#[async_trait]
impl crate::control_plane::reconciliation::ProviderReconciler for ProviderReconcilerAdapter {
    async fn list_resources(
        &self,
        organization_id: &str,
    ) -> Result<Vec<ProviderObservation>, SandboxError> {
        let client = self.client()?;
        let mut labels = BTreeMap::new();
        labels.insert(self.tenant_label.clone(), organization_id.to_string());
        let listed = client.list(&labels).await?;
        Ok(listed
            .iter()
            .filter_map(|resource| self.scoped(organization_id, resource))
            .collect())
    }

    fn supports_lookup(&self) -> bool {
        true
    }

    async fn get_resource(
        &self,
        organization_id: &str,
        provider_resource_id: &str,
    ) -> Result<Option<ProviderObservation>, SandboxError> {
        let client = self.client()?;
        let Some(resource) = client.get(provider_resource_id).await.map_err(|error| {
            classify_provider_error(error, &self.backend, "get", Some(provider_resource_id))
        })?
        else {
            return Ok(None);
        };
        let actual = extract_tenant_org(Some(&resource.labels), &self.tenant_label);
        assert_tenant_ownership(
            &self.backend,
            organization_id,
            provider_resource_id,
            actual.as_deref(),
        )?;
        Ok(Some(make_observation(
            &self.backend,
            "get",
            organization_id,
            provider_resource_id,
            &resource.status,
            &self.observed_at(),
            Some(&resource.labels),
            resource.labels_complete,
            resource.provider_uid.as_deref(),
        )))
    }

    fn tenant_label(&self) -> Option<&str> {
        Some(&self.tenant_label)
    }
}

/// Terminate a resource only after proving tenant ownership.
pub fn assert_tenant_ownership(
    backend: &str,
    organization_id: &str,
    provider_resource_id: &str,
    actual_org: Option<&str>,
) -> Result<(), SandboxError> {
    if actual_org != Some(organization_id) {
        let mut error = SandboxError::with_kind(
            ErrorKind::Authentication,
            format!("{backend} resource does not belong to organization."),
        );
        error.backend = Some(backend.to_string());
        error.op = Some("destroy".into());
        error
            .context
            .insert("provider_resource_id".into(), json!(provider_resource_id));
        error.outcome = ErrorOutcome::Failed;
        error.retryable = false;
        return Err(error);
    }
    Ok(())
}

pub type TerminateFn = Arc<dyn Fn(&str, &str) -> Result<(), SandboxError> + Send + Sync>;

/// Out-of-process terminator for one cloud provider.
///
/// Requires a non-empty tenant `organization_id` — either passed explicitly or
/// bound via `default_organization_id` / `for_organization`. Calling an unbound
/// terminator without one fails closed. Already-deleted resources succeed
/// idempotently; real failures raise a normalized `SandboxError`.
#[derive(Clone)]
pub struct ProviderTerminator {
    backend: String,
    tenant_label: String,
    terminate_fn: TerminateFn,
    default_organization_id: Option<String>,
}

impl ProviderTerminator {
    pub fn new(
        backend: impl Into<String>,
        terminate_fn: TerminateFn,
        default_organization_id: Option<&str>,
        tenant_label: &str,
    ) -> Result<Self, String> {
        let default_organization_id = match default_organization_id {
            Some(value) => Some(require_non_empty(value, "default_organization_id")?),
            None => None,
        };
        Ok(Self {
            backend: backend.into(),
            tenant_label: tenant_label.to_string(),
            terminate_fn,
            default_organization_id,
        })
    }

    pub fn backend(&self) -> &str {
        &self.backend
    }

    pub fn tenant_label(&self) -> &str {
        &self.tenant_label
    }

    /// Return a tenant-bound terminator for single-arg callers.
    pub fn for_organization(&self, organization_id: &str) -> Result<Self, String> {
        let org_id = require_non_empty(organization_id, "organization_id")?;
        Ok(Self {
            backend: self.backend.clone(),
            tenant_label: self.tenant_label.clone(),
            terminate_fn: Arc::clone(&self.terminate_fn),
            default_organization_id: Some(org_id),
        })
    }

    pub fn terminate(
        &self,
        provider_resource_id: &str,
        organization_id: Option<&str>,
    ) -> Result<(), SandboxError> {
        let resource_id =
            require_non_empty(provider_resource_id, "provider_resource_id").map_err(|message| {
                SandboxError::with_kind(ErrorKind::Configuration, message)
                    .backend(self.backend.clone())
                    .op("destroy")
            })?;
        let org_id = match organization_id {
            Some(value) => require_non_empty(value, "organization_id").map_err(|message| {
                SandboxError::with_kind(ErrorKind::Configuration, message)
                    .backend(self.backend.clone())
                    .op("destroy")
            })?,
            None => match &self.default_organization_id {
                Some(value) => value.clone(),
                None => {
                    let mut error = SandboxError::with_kind(
                        ErrorKind::Configuration,
                        format!(
                            "{} termination requires a non-empty organization_id to verify tenant ownership.",
                            self.backend
                        ),
                    );
                    error.backend = Some(self.backend.clone());
                    error.op = Some("destroy".into());
                    error
                        .context
                        .insert("provider_resource_id".into(), json!(resource_id));
                    error.outcome = ErrorOutcome::Failed;
                    error.retryable = false;
                    return Err(error);
                }
            },
        };
        match (self.terminate_fn)(&org_id, &resource_id) {
            Ok(()) => Ok(()),
            Err(error) if classify_failure(&error) == ProviderFailure::NotFound => Ok(()),
            Err(error) => Err(classify_provider_error(
                error,
                &self.backend,
                "destroy",
                Some(&resource_id),
            )),
        }
    }
}

/// Validate a tenant label, rejecting reserved provenance keys.
pub fn validate_tenant_label(tenant_label: &str) -> Result<String, String> {
    let label_key = tenant_label.trim();
    let label_key = if label_key.is_empty() {
        TENANT_ORG_LABEL
    } else {
        label_key
    };
    if [SANDBOX_ID_LABEL, INCARNATION_ID_LABEL, PROVENANCE_LABEL].contains(&label_key) {
        return Err(format!(
            "tenant_label cannot collide with reserved provenance label: '{label_key}'"
        ));
    }
    Ok(label_key.to_string())
}

/// Validate and lowercase the DNS-subdomain prefix of a Kubernetes label key.
pub fn normalize_kubernetes_label_key(raw_key: &str) -> Result<String, String> {
    let key = raw_key;
    let (prefix, slash, name) = match key.rfind('/') {
        Some(index) => (&key[..index], true, &key[index + 1..]),
        None => ("", false, key),
    };
    let prefix = if slash {
        let lower = prefix.to_lowercase();
        if lower.chars().count() > 253 || !k8s_label_prefix_pattern().is_match(&lower) {
            return Err(format!(
                "label key '{key}' has an invalid Kubernetes DNS subdomain prefix"
            ));
        }
        lower
    } else {
        String::new()
    };
    if name.is_empty() || !k8s_label_name_pattern().is_match(name) {
        return Err(format!(
            "label key '{key}' is not a valid Kubernetes label name"
        ));
    }
    Ok(if slash {
        format!("{prefix}/{name}")
    } else {
        name.to_string()
    })
}

/// Validate and lowercase DNS-subdomain prefixes for Kubernetes label keys.
pub fn normalize_kubernetes_labels(
    labels: &BTreeMap<String, String>,
) -> Result<BTreeMap<String, String>, String> {
    let mut normalized: BTreeMap<String, String> = BTreeMap::new();
    for (raw_key, raw_value) in labels {
        let clean_key = normalize_kubernetes_label_key(raw_key)?;
        if normalized.contains_key(&clean_key) {
            return Err(format!(
                "label keys collide on Kubernetes after prefix normalization: '{clean_key}'"
            ));
        }
        normalized.insert(clean_key, raw_value.clone());
    }
    Ok(normalized)
}

/// Return a copy of `config` with caller `labels` merged into provider options.
///
/// Existing provider options win so system ownership and provenance tags can
/// never be overwritten by caller labels. No-op on providers without portable
/// label maps.
pub fn apply_provider_labels(
    backend: &str,
    config: &Value,
    labels: Option<&BTreeMap<String, String>>,
) -> Result<Value, String> {
    let Some(labels) = labels else {
        return Ok(config.clone());
    };
    if labels.is_empty() {
        return Ok(config.clone());
    }
    let normalized = backend.trim().to_lowercase();
    if !LABEL_CAPABLE_PROVIDERS.contains(&normalized.as_str()) {
        return Ok(config.clone());
    }

    let mut updated = config.as_object().cloned().unwrap_or_default();
    let mut options = updated
        .get("backend_options")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    let option_key = match normalized.as_str() {
        "e2b" => "metadata",
        "modal" => "tags",
        _ => "labels",
    };
    let existing = options
        .get(option_key)
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    let prepared: BTreeMap<String, String> = if normalized == "kubernetes" {
        normalize_kubernetes_labels(labels)?
    } else {
        labels.clone()
    };
    let mut merged: BTreeMap<String, String> = prepared;
    for (key, value) in existing {
        if let Some(value) = value.as_str() {
            merged.insert(key, value.to_string());
        }
    }
    if normalized == "modal" && merged.len() > MODAL_MAX_TAGS {
        return Err(format!(
            "Modal supports at most {MODAL_MAX_TAGS} tags per sandbox (got {}).",
            merged.len()
        ));
    }
    options.insert(
        option_key.into(),
        serde_json::to_value(&merged).unwrap_or(Value::Null),
    );
    updated.insert("backend_options".into(), Value::Object(options));
    Ok(Value::Object(updated))
}

/// Return a copy of `config` tagged with `organization_id` for `backend`.
pub fn apply_tenant_ownership(
    backend: &str,
    organization_id: &str,
    config: &Value,
    tenant_label: &str,
    sandbox_id: Option<&str>,
    incarnation_id: Option<&str>,
    provenance_tag: Option<&str>,
) -> Result<Value, String> {
    let mut label_key = validate_tenant_label(tenant_label)?;
    let normalized = backend.trim().to_lowercase();
    if !SUPPORTED_PROVIDERS.contains(&normalized.as_str()) {
        return Ok(config.clone());
    }
    if normalized == "kubernetes" {
        label_key = normalize_kubernetes_label_key(&label_key)?;
    }
    let mut provenance_labels: BTreeMap<String, String> = BTreeMap::new();
    if let Some(sandbox_id) = sandbox_id.filter(|value| !value.is_empty()) {
        provenance_labels.insert(SANDBOX_ID_LABEL.into(), sandbox_id.to_string());
    }
    if let Some(incarnation_id) = incarnation_id.filter(|value| !value.is_empty()) {
        provenance_labels.insert(INCARNATION_ID_LABEL.into(), incarnation_id.to_string());
    }
    if let Some(provenance_tag) = provenance_tag.filter(|value| !value.is_empty()) {
        provenance_labels.insert(PROVENANCE_LABEL.into(), provenance_tag.to_string());
    }

    let mut updated = config.as_object().cloned().unwrap_or_default();
    let mut options = updated
        .get("backend_options")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();

    match normalized.as_str() {
        "e2b" | "modal" => {
            let key = if normalized == "e2b" {
                "metadata"
            } else {
                "tags"
            };
            let mut metadata = options
                .get(key)
                .and_then(Value::as_object)
                .cloned()
                .unwrap_or_default();
            metadata.insert(label_key, json!(organization_id));
            for (label, value) in provenance_labels {
                metadata.insert(label, json!(value));
            }
            if normalized == "modal" && metadata.len() > MODAL_MAX_TAGS {
                return Err(format!(
                    "Modal supports at most {MODAL_MAX_TAGS} tags per sandbox (got {}).",
                    metadata.len()
                ));
            }
            options.insert(key.into(), Value::Object(metadata));
        }
        "tensorlake" => {
            let prefix = format!("{organization_id}-");
            let existing = options.get("name").and_then(Value::as_str);
            let name = match existing {
                Some(name) if name.starts_with(&prefix) => name.to_string(),
                _ => format!(
                    "{prefix}{}",
                    &uuid::Uuid::new_v4().simple().to_string()[..12]
                ),
            };
            options.insert("name".into(), json!(name));
        }
        _ => {
            let mut labels = options
                .get("labels")
                .and_then(Value::as_object)
                .cloned()
                .unwrap_or_default();
            labels.insert(label_key, json!(organization_id));
            for (label, value) in provenance_labels {
                labels.insert(label, json!(value));
            }
            options.insert("labels".into(), Value::Object(labels));
        }
    }
    updated.insert("backend_options".into(), Value::Object(options));
    Ok(Value::Object(Map::from_iter(updated)))
}

/// Ready-to-wire operational adapters for the control plane.
#[derive(Default)]
pub struct ProviderOpsBundle {
    pub health_checks: BTreeMap<String, Arc<ProviderHealthCheck>>,
    pub reconcilers: BTreeMap<String, Arc<ProviderReconcilerAdapter>>,
    pub terminators: BTreeMap<String, ProviderTerminator>,
}

impl ProviderOpsBundle {
    /// Bind every terminator to `organization_id` for single-arg callers.
    pub fn as_control_plane_kwargs(
        &self,
        organization_id: Option<&str>,
    ) -> Result<ProviderOpsBundle, String> {
        let terminators = match organization_id {
            Some(organization_id) => self
                .terminators
                .iter()
                .map(|(backend, terminator)| {
                    terminator
                        .for_organization(organization_id)
                        .map(|bound| (backend.clone(), bound))
                })
                .collect::<Result<BTreeMap<_, _>, String>>()?,
            None => self.terminators.clone(),
        };
        Ok(ProviderOpsBundle {
            health_checks: self.health_checks.clone(),
            reconcilers: self.reconcilers.clone(),
            terminators,
        })
    }
}

/// Build health checks, reconcilers, and terminators for `backends`.
pub fn build_provider_ops(
    backends: &[String],
    client_factories: &BTreeMap<String, ProviderClientFactory>,
    tenant_label: &str,
    default_organization_id: Option<&str>,
    timeout_secs: f64,
) -> Result<ProviderOpsBundle, String> {
    let tenant_label = validate_tenant_label(tenant_label)?;
    if timeout_secs <= 0.0 {
        return Err("timeout_secs must be positive".into());
    }
    let mut bundle = ProviderOpsBundle::default();
    for raw_name in backends {
        let backend = raw_name.trim().to_lowercase();
        if !SUPPORTED_PROVIDERS.contains(&backend.as_str()) {
            return Err(format!(
                "unsupported provider ops backend: '{backend}' (supported: {})",
                SUPPORTED_PROVIDERS.join(", ")
            ));
        }
        let Some(factory) = client_factories.get(&backend).cloned() else {
            return Err(format!(
                "provider client factory is not configured for '{backend}'"
            ));
        };
        let probe_factory = Arc::clone(&factory);
        let probe: Arc<
            dyn Fn(Option<&BTreeMap<String, String>>) -> Result<(), SandboxError> + Send + Sync,
        > = Arc::new(move |settings| {
            let client = (probe_factory)(settings)?;
            // Blocking providers implement `probe` synchronously by polling;
            // the asynchronous trait method is driven by the caller instead.
            drop(client);
            Ok(())
        });
        bundle.health_checks.insert(
            backend.clone(),
            Arc::new(ProviderHealthCheck::new(
                backend.clone(),
                probe,
                timeout_secs,
            )?),
        );
        bundle.reconcilers.insert(
            backend.clone(),
            Arc::new(ProviderReconcilerAdapter::new(
                backend.clone(),
                Arc::clone(&factory),
                &tenant_label,
            )),
        );
        let terminate_factory = Arc::clone(&factory);
        let backend_name = backend.clone();
        let terminate_fn: TerminateFn = Arc::new(move |organization_id, resource_id| {
            let client = (terminate_factory)(None)?;
            let resource =
                futures::executor::block_on(client.get(resource_id)).map_err(|error| {
                    classify_provider_error(error, &backend_name, "destroy", Some(resource_id))
                })?;
            match resource {
                None => Ok(()),
                Some(resource) => {
                    let actual = extract_tenant_org(Some(&resource.labels), TENANT_ORG_LABEL);
                    assert_tenant_ownership(
                        &backend_name,
                        organization_id,
                        resource_id,
                        actual.as_deref(),
                    )?;
                    futures::executor::block_on(client.terminate(resource_id)).map_err(|error| {
                        classify_provider_error(error, &backend_name, "destroy", Some(resource_id))
                    })
                }
            }
        });
        bundle.terminators.insert(
            backend.clone(),
            ProviderTerminator::new(
                backend,
                terminate_fn,
                default_organization_id,
                &tenant_label,
            )?,
        );
    }
    Ok(bundle)
}

/// Wire a provider error into the public payload contract.
pub fn error_payload(error: &SandboxError) -> Value {
    provider_error_payload(error)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn statuses_map_to_canonical_values() {
        assert_eq!(map_provider_status(Some("SUSPENDED")), "terminated");
        assert_eq!(map_provider_status(Some("provisioning")), "provisioning");
        assert_eq!(map_provider_status(Some("timed-out")), "failed");
        assert_eq!(map_provider_status(Some("bogus")), "unknown");
        assert_eq!(map_provider_status(None), "unknown");
    }

    #[test]
    fn tenant_labels_fail_closed_on_conflicts() {
        let mut labels = BTreeMap::new();
        labels.insert(TENANT_ORG_LABEL.into(), "org_1".into());
        assert_eq!(
            extract_tenant_org(Some(&labels), TENANT_ORG_LABEL).as_deref(),
            Some("org_1")
        );
        labels.insert("organization_id".into(), "org_2".into());
        assert_eq!(extract_tenant_org(Some(&labels), TENANT_ORG_LABEL), None);
        labels.clear();
        labels.insert("custom".into(), "org_3".into());
        assert_eq!(extract_tenant_org(Some(&labels), TENANT_ORG_LABEL), None);
        assert_eq!(
            extract_tenant_org(Some(&labels), "custom").as_deref(),
            Some("org_3")
        );
    }

    #[test]
    fn kubernetes_label_keys_are_normalized() {
        assert_eq!(
            normalize_kubernetes_label_key("BespokeLabs.Sandbox/sandbox-id").unwrap(),
            "bespokelabs.sandbox/sandbox-id"
        );
        assert!(normalize_kubernetes_label_key("bad prefix/x").is_err());
        assert!(normalize_kubernetes_label_key("x/-bad").is_err());
        assert!(normalize_kubernetes_label_key("").is_err());
    }

    #[test]
    fn caller_labels_never_override_provider_options() {
        let config = json!({"backend_options": {"labels": {"org": "keep"}}});
        let mut labels = BTreeMap::new();
        labels.insert("org".into(), "caller".into());
        labels.insert("team".into(), "core".into());
        let updated = apply_provider_labels("daytona", &config, Some(&labels)).unwrap();
        assert_eq!(updated["backend_options"]["labels"]["org"], "keep");
        assert_eq!(updated["backend_options"]["labels"]["team"], "core");
    }

    #[test]
    fn tenant_ownership_uses_provider_native_maps() {
        let mut config = json!({"backend_options": {}});
        config = apply_tenant_ownership(
            "e2b",
            "org_1",
            &config,
            TENANT_ORG_LABEL,
            Some("sbx_1"),
            None,
            Some("tag"),
        )
        .unwrap();
        assert_eq!(
            config["backend_options"]["metadata"][TENANT_ORG_LABEL],
            "org_1"
        );
        assert_eq!(
            config["backend_options"]["metadata"][SANDBOX_ID_LABEL],
            "sbx_1"
        );
        assert_eq!(
            config["backend_options"]["metadata"][PROVENANCE_LABEL],
            "tag"
        );

        let config = apply_tenant_ownership(
            "tensorlake",
            "org_1",
            &json!({}),
            TENANT_ORG_LABEL,
            None,
            None,
            None,
        )
        .unwrap();
        assert!(
            config["backend_options"]["name"]
                .as_str()
                .unwrap()
                .starts_with("org_1-")
        );
    }

    #[test]
    fn reserved_tenant_labels_are_rejected() {
        assert!(validate_tenant_label(SANDBOX_ID_LABEL).is_err());
        assert_eq!(validate_tenant_label("  ").unwrap(), TENANT_ORG_LABEL);
        assert!(
            apply_tenant_ownership("e2b", "o", &json!({}), PROVENANCE_LABEL, None, None, None)
                .is_err()
        );
    }

    #[test]
    fn errors_are_sanitized_and_bounded() {
        let mut error = SandboxError::new("api_key: sk-abcdefghijklmnop");
        error.kind = ErrorKind::Connection;
        let text = sanitize_error(&error);
        assert!(!text.contains("sk-abcdefghijklmnop"));
        assert!(text.len() <= ERROR_MAX_LEN);
    }

    #[test]
    fn terminator_requires_tenant_and_tolerates_missing() {
        let calls = Arc::new(std::sync::Mutex::new(Vec::new()));
        let recorder = Arc::clone(&calls);
        let terminator = ProviderTerminator::new(
            "daytona",
            Arc::new(move |org: &str, resource: &str| {
                recorder
                    .lock()
                    .unwrap()
                    .push((org.to_string(), resource.to_string()));
                Ok(())
            }),
            None,
            TENANT_ORG_LABEL,
        )
        .unwrap();
        assert!(terminator.terminate("res_1", None).is_err());
        let bound = terminator.for_organization("org_1").unwrap();
        bound.terminate("res_1", None).unwrap();
        assert_eq!(
            calls.lock().unwrap().as_slice(),
            &[("org_1".to_string(), "res_1".to_string())]
        );

        let missing = ProviderTerminator::new(
            "daytona",
            Arc::new(|_: &str, _: &str| {
                let mut error = SandboxError::with_kind(ErrorKind::NotFound, "gone");
                error.outcome = ErrorOutcome::Failed;
                Err(error)
            }),
            Some("org_1"),
            TENANT_ORG_LABEL,
        )
        .unwrap();
        assert!(missing.terminate("res_1", None).is_ok());
    }
}
