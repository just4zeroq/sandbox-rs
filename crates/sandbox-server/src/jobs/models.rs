//! Durable hosted-job values and the trusted adapter boundary.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::Arc;

use sandbox::types::{JobSpec, JobStatus};
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const DEFAULT_LOG_TAIL: i32 = 1000;
pub const MAX_LOG_TAIL: i32 = 1000;
pub const MAX_LOG_BYTES: usize = 1024 * 1024;
pub const DEFAULT_STREAM_MAX_DURATION_SECS: f64 = 300.0;
pub const MAX_STREAM_DURATION_SECS: f64 = 300.0;
pub const STREAM_CHUNK_BYTES: usize = 16 * 1024;
pub const MAX_SERVER_WAIT_SECS: f64 = 60.0;
pub const MIN_WAIT_POLL_INTERVAL_SECS: f64 = 0.1;
pub const MAX_WAIT_POLL_INTERVAL_SECS: f64 = 10.0;
pub const DEFAULT_LIST_LIMIT: i32 = 50;
pub const MAX_LIST_LIMIT: i32 = 200;
/// Most failed tasks a multi-task result describes; more set `truncated`.
pub const MAX_TASK_FAILURES: usize = 20;
const MAX_TASKS: i64 = 1 << 31;

pub const COMMON_RESERVED_OPTIONS: &[&str] = &[
    "credentials",
    "binding",
    "binding_id",
    "binding_version",
    "account",
    "job_id",
    "job_id_prefix",
];
pub const DEFAULT_RESERVED_OPTIONS: &[&str] = &["project", "region", "job_id", "job_id_prefix"];
pub const COMMON_FAILURE_REASONS: &[&str] = &[
    "cancelled_before_dispatch",
    "cancelled",
    "timeout",
    "quota_exceeded",
    "capacity_unavailable",
    "exit_code",
];
pub const DEFAULT_FAILURE_REASONS: &[&str] = &[
    "cancelled_before_dispatch",
    "cancelled",
    "timeout",
    "quota_exceeded",
    "capacity_unavailable",
    "exit_code",
    "batch_failed",
    "vm_preempted",
    "vm_lost",
    "vm_rebooted",
    "vm_unresponsive",
    "vm_recreated",
];
const BINDING_KEYS: &[&str] = &[
    "id",
    "version",
    "backend",
    "account",
    "project",
    "region",
    "cluster",
    "namespace",
    "target",
];

fn valid_identifier(value: &str) -> bool {
    !value.is_empty() && value.len() <= 255
}

/// Reserved `backend_options` for this adapter plus the common server keys.
pub fn adapter_reserved_options(
    adapter: &dyn HostedJobAdapter,
) -> Result<BTreeSet<String>, String> {
    let mut set: BTreeSet<String> = COMMON_RESERVED_OPTIONS
        .iter()
        .map(|s| s.to_string())
        .collect();
    match adapter.reserved_options() {
        None => set.extend(DEFAULT_RESERVED_OPTIONS.iter().map(|s| s.to_string())),
        Some(keys) => {
            if keys.iter().any(|key| key.is_empty()) {
                return Err("Invalid adapter reserved_options".into());
            }
            set.extend(keys.iter().map(|s| s.to_string()));
        }
    }
    Ok(set)
}

fn valid_failure_reason(reason: &str) -> bool {
    if reason.is_empty() || reason.len() > 64 {
        return false;
    }
    let mut chars = reason.chars();
    match chars.next() {
        Some(c) if c.is_ascii_lowercase() => {}
        _ => return false,
    }
    chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
}

/// Allowlisted terminal failure reasons for this adapter.
pub fn adapter_failure_reasons(adapter: &dyn HostedJobAdapter) -> Result<BTreeSet<String>, String> {
    let mut set: BTreeSet<String> = COMMON_FAILURE_REASONS
        .iter()
        .map(|s| s.to_string())
        .collect();
    match adapter.known_failure_reasons() {
        None => set.extend(DEFAULT_FAILURE_REASONS.iter().map(|s| s.to_string())),
        Some(reasons) => {
            if !reasons.iter().all(|reason| valid_failure_reason(reason)) {
                return Err("Invalid adapter known_failure_reasons".into());
            }
            set.extend(reasons.iter().map(|s| s.to_string()));
        }
    }
    Ok(set)
}

pub fn bounded_tail(tail: Option<i32>) -> Result<i32, String> {
    match tail {
        None => Ok(DEFAULT_LOG_TAIL),
        Some(t) if t < 0 => Err("Log tail must be a nonnegative integer".into()),
        Some(t) => Ok(t.min(MAX_LOG_TAIL)),
    }
}

pub fn bounded_log_text(value: &str) -> String {
    if value.len() <= MAX_LOG_BYTES {
        return value.to_string();
    }
    let mut end = MAX_LOG_BYTES;
    while end > 0 && !value.is_char_boundary(end) {
        end -= 1;
    }
    value[..end].to_string()
}

/// Rebuild a multi-task summary from allowlisted fields only.
///
/// Returns `None` for a single-task job (no summary) or a malformed one.
pub fn bounded_task_summary(value: &Value, reasons: &BTreeSet<String>) -> Option<Value> {
    let obj = value.as_object()?;
    let mut summary = serde_json::Map::new();
    for key in ["count", "succeeded", "failed", "other"] {
        let number = obj.get(key)?.as_i64()?;
        if !(0..MAX_TASKS).contains(&number) {
            return None;
        }
        summary.insert(key.to_string(), Value::from(number));
    }
    let listed: Vec<&Value> = match obj.get("failures") {
        Some(Value::Array(items)) => items.iter().take(MAX_TASK_FAILURES).collect(),
        _ => Vec::new(),
    };
    let mut failures = Vec::new();
    for entry in &listed {
        let entry = entry.as_object()?;
        let index = entry.get("index")?.as_i64()?;
        if !(0..MAX_TASKS).contains(&index) {
            return None;
        }
        let exit_code = entry
            .get("exit_code")
            .and_then(Value::as_i64)
            .filter(|code| (i32::MIN as i64..=i32::MAX as i64).contains(code))
            .map(Value::from)
            .unwrap_or(Value::Null);
        let reason = entry
            .get("reason")
            .and_then(Value::as_str)
            .filter(|reason| reasons.contains(*reason))
            .map(|reason| Value::String(reason.to_string()))
            .unwrap_or(Value::Null);
        failures.push(serde_json::json!({
            "index": index,
            "exit_code": exit_code,
            "reason": reason,
        }));
    }
    summary.insert("failures".into(), Value::Array(failures));
    let truncated = obj.get("truncated") == Some(&Value::Bool(true))
        || obj
            .get("failures")
            .and_then(Value::as_array)
            .is_some_and(|items| items.len() > MAX_TASK_FAILURES);
    summary.insert("truncated".into(), Value::Bool(truncated));
    Some(Value::Object(summary))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum JobPhase {
    Reserved,
    Submitting,
    Uncertain,
    Active,
    Terminal,
}

impl JobPhase {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Reserved => "reserved",
            Self::Submitting => "submitting",
            Self::Uncertain => "uncertain",
            Self::Active => "active",
            Self::Terminal => "terminal",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "reserved" => Some(Self::Reserved),
            "submitting" => Some(Self::Submitting),
            "uncertain" => Some(Self::Uncertain),
            "active" => Some(Self::Active),
            "terminal" => Some(Self::Terminal),
            _ => None,
        }
    }
}

impl fmt::Display for JobPhase {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ObservationConfidence {
    Unobserved,
    Verified,
    Missing,
    Unavailable,
    OwnershipConflict,
}

impl ObservationConfidence {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Unobserved => "unobserved",
            Self::Verified => "verified",
            Self::Missing => "missing",
            Self::Unavailable => "unavailable",
            Self::OwnershipConflict => "ownership_conflict",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "unobserved" => Some(Self::Unobserved),
            "verified" => Some(Self::Verified),
            "missing" => Some(Self::Missing),
            "unavailable" => Some(Self::Unavailable),
            "ownership_conflict" => Some(Self::OwnershipConflict),
            _ => None,
        }
    }
}

impl fmt::Display for ObservationConfidence {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Non-secret identity of an immutable server-configured credential binding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JobBinding {
    pub id: String,
    pub version: i32,
    pub backend: String,
    pub account: String,
    #[serde(default)]
    pub project: Option<String>,
    #[serde(default)]
    pub region: Option<String>,
    #[serde(default)]
    pub cluster: Option<String>,
    #[serde(default)]
    pub namespace: Option<String>,
    #[serde(default)]
    pub target: Option<String>,
}

impl JobBinding {
    pub fn validate(&self) -> Result<(), String> {
        if !valid_identifier(&self.id)
            || !valid_identifier(&self.backend)
            || !valid_identifier(&self.account)
            || ![
                &self.project,
                &self.region,
                &self.cluster,
                &self.namespace,
                &self.target,
            ]
            .iter()
            .all(|value| value.as_ref().is_none_or(|v| valid_identifier(v)))
            || self.version < 1
        {
            return Err("Invalid hosted-job binding".into());
        }
        Ok(())
    }

    /// Canonical non-null mapping preserving legacy GCP binding_json.
    pub fn to_dict(&self) -> BTreeMap<String, Value> {
        let mut data = BTreeMap::new();
        data.insert("id".into(), Value::String(self.id.clone()));
        data.insert("version".into(), Value::from(self.version));
        data.insert("backend".into(), Value::String(self.backend.clone()));
        data.insert("account".into(), Value::String(self.account.clone()));
        for (key, value) in [
            ("project", &self.project),
            ("region", &self.region),
            ("cluster", &self.cluster),
            ("namespace", &self.namespace),
            ("target", &self.target),
        ] {
            if let Some(value) = value {
                data.insert(key.into(), Value::String(value.clone()));
            }
        }
        data
    }

    pub fn from_dict(data: &serde_json::Map<String, Value>) -> Result<Self, String> {
        if data.keys().any(|key| !BINDING_KEYS.contains(&key.as_str())) {
            return Err("Invalid hosted-job binding".into());
        }
        let binding: Self = serde_json::from_value(Value::Object(data.clone()))
            .map_err(|_| "Invalid hosted-job binding")?;
        binding.validate()?;
        Ok(binding)
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HostedJob {
    pub id: String,
    pub organization_id: String,
    pub binding: JobBinding,
    pub resource_name: String,
    pub ownership_marker: String,
    pub phase: JobPhase,
    pub version: i32,
    pub fingerprint: String,
    #[serde(default)]
    pub uid: Option<String>,
    #[serde(default)]
    pub state: Option<String>,
    #[serde(default = "default_confidence")]
    pub confidence: ObservationConfidence,
    #[serde(default)]
    pub cancel_requested: bool,
    #[serde(default)]
    pub terminal_result: Option<Value>,
    #[serde(default)]
    pub error_code: Option<String>,
    #[serde(default)]
    pub lease_token: Option<String>,
    #[serde(default)]
    pub lease_until: Option<f64>,
    #[serde(default)]
    pub submit_deadline: Option<f64>,
    /// Set at dispatch when the binding chose among regions.
    #[serde(default)]
    pub region: Option<String>,
    /// When the job must be over, if the host set a lifetime.
    #[serde(default)]
    pub deadline: Option<f64>,
    /// Last time an observation of the job was claimed or recorded.
    #[serde(default)]
    pub checked_at: Option<f64>,
    /// Epoch seconds when the job row was reserved (0 for pre-migration rows).
    #[serde(default)]
    pub created_at: Option<f64>,
}

fn default_confidence() -> ObservationConfidence {
    ObservationConfidence::Unobserved
}

/// Where a job about to be dispatched will run, chosen by its adapter.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct JobPlacement {
    pub region: String,
    pub resource_name: String,
    #[serde(default)]
    pub probed: i32,
    #[serde(default)]
    pub unreadable: i32,
    #[serde(default = "default_true")]
    pub has_capacity: bool,
}

fn default_true() -> bool {
    true
}

/// Status whose actual provider ownership labels and UID were verified.
#[derive(Debug, Clone)]
pub struct JobObservation {
    pub status: JobStatus,
    pub uid: String,
}

/// Typed absence, not proof that dispatch failed or cancellation won.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProviderMissing;

/// The resource name is occupied by an unverified incarnation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OwnershipConflict;

/// Configure a bound SDK supporting CancelJob; deletion is never allowed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CancellationUnavailable;

#[derive(Debug, Clone)]
pub enum HostedJobError {
    ProviderMissing,
    OwnershipConflict,
    CancellationUnavailable,
    /// Configuration / request error (maps to 422).
    ValueError(String),
    /// Provider or transport failure.
    Unavailable(String),
}

impl fmt::Display for HostedJobError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ProviderMissing => f.write_str("provider missing"),
            Self::OwnershipConflict => f.write_str("ownership conflict"),
            Self::CancellationUnavailable => f.write_str("cancellation unavailable"),
            Self::ValueError(message) | Self::Unavailable(message) => f.write_str(message),
        }
    }
}

impl std::error::Error for HostedJobError {}

pub type AdapterResult<T> = Result<T, HostedJobError>;

/// Trusted adapter; reserve is local and must not perform provider I/O.
///
/// Observations, cancellation, and logs must verify the reserved ownership
/// marker and the pinned UID against actual provider status details.
#[async_trait::async_trait]
pub trait HostedJobAdapter: Send + Sync {
    fn resource_name(&self, binding: &JobBinding, token: &str) -> String;

    /// Pure local validation, with no client construction or network I/O.
    fn validate(&self, spec: &JobSpec, binding: &JobBinding) -> Result<(), String>;

    /// Choose where a reserved job runs before dispatch is authorized.
    async fn place(
        &self,
        record: &HostedJob,
        spec: &JobSpec,
    ) -> AdapterResult<Option<JobPlacement>> {
        let _ = (record, spec);
        Ok(None)
    }

    async fn submit(&self, record: &HostedJob, spec: &JobSpec) -> AdapterResult<String>;

    async fn observe(&self, record: &HostedJob) -> AdapterResult<JobObservation>;

    async fn cancel(&self, record: &HostedJob) -> AdapterResult<JobObservation>;

    async fn logs(&self, record: &HostedJob, tail: Option<i32>) -> AdapterResult<String>;

    fn reserved_options(&self) -> Option<&[&str]> {
        None
    }

    fn known_failure_reasons(&self) -> Option<&[&str]> {
        None
    }
}

#[derive(Clone)]
pub struct ConfiguredJobBinding {
    pub binding: JobBinding,
    pub organizations: BTreeSet<String>,
    pub adapter_factory: Arc<dyn Fn() -> Result<Box<dyn HostedJobAdapter>, String> + Send + Sync>,
}

impl fmt::Debug for ConfiguredJobBinding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConfiguredJobBinding")
            .field("binding", &self.binding)
            .field("organizations", &self.organizations)
            .finish_non_exhaustive()
    }
}

impl ConfiguredJobBinding {
    pub fn new(
        binding: JobBinding,
        organizations: impl IntoIterator<Item = impl Into<String>>,
        adapter_factory: impl Fn() -> Result<Box<dyn HostedJobAdapter>, String> + Send + Sync + 'static,
    ) -> Result<Self, String> {
        binding.validate()?;
        let organizations: BTreeSet<String> = organizations.into_iter().map(Into::into).collect();
        if organizations
            .iter()
            .any(|org| org.is_empty() || org.len() > 255)
        {
            return Err("Invalid hosted-job binding configuration".into());
        }
        Ok(Self {
            binding,
            organizations,
            adapter_factory: Arc::new(adapter_factory),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn binding_round_trips_canonically() {
        let binding = JobBinding {
            id: "gcp".into(),
            version: 2,
            backend: "gcp_batch".into(),
            account: "prod".into(),
            project: Some("proj".into()),
            region: None,
            cluster: None,
            namespace: None,
            target: None,
        };
        assert!(binding.validate().is_ok());
        let dict = binding.to_dict();
        assert_eq!(dict.len(), 5);
        assert!(!dict.contains_key("region"));
        let map = serde_json::to_value(&dict).unwrap();
        let parsed = JobBinding::from_dict(map.as_object().unwrap()).unwrap();
        assert_eq!(parsed, binding);
    }

    #[test]
    fn binding_rejects_unknown_keys() {
        let value = serde_json::json!({"id": "a", "version": 1, "backend": "b", "account": "c", "extra": "x"});
        assert!(JobBinding::from_dict(value.as_object().unwrap()).is_err());
    }

    #[test]
    fn task_summary_is_allowlisted() {
        let reasons: BTreeSet<String> = DEFAULT_FAILURE_REASONS
            .iter()
            .map(|s| s.to_string())
            .collect();
        let value = serde_json::json!({
            "count": 3, "succeeded": 2, "failed": 1, "other": 0,
            "failures": [{"index": 2, "exit_code": 1, "reason": "exit_code", "secret": "x"}],
            "truncated": false,
        });
        let summary = bounded_task_summary(&value, &reasons).unwrap();
        assert_eq!(summary["count"], 3);
        assert!(summary["failures"][0].get("secret").is_none());
        assert_eq!(summary["truncated"], false);
    }

    #[test]
    fn malformed_task_summary_is_rejected() {
        let reasons: BTreeSet<String> = DEFAULT_FAILURE_REASONS
            .iter()
            .map(|s| s.to_string())
            .collect();
        let value = serde_json::json!({"count": "3", "succeeded": 2, "failed": 1, "other": 0});
        assert!(bounded_task_summary(&value, &reasons).is_none());
    }

    #[test]
    fn tail_is_bounded() {
        assert_eq!(bounded_tail(None).unwrap(), DEFAULT_LOG_TAIL);
        assert_eq!(bounded_tail(Some(5000)).unwrap(), MAX_LOG_TAIL);
        assert!(bounded_tail(Some(-1)).is_err());
    }
}
