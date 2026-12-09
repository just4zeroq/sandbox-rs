//! Hosted ownership checks around the Kubernetes `batch/v1` Jobs backend.
//!
//! Cluster access is supplied exclusively by a trusted lazy client factory.
//! This module never loads a kubeconfig on its own and never performs network
//! I/O during import, resource naming, or `validate()`.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use async_trait::async_trait;
use regex::Regex;
use sandbox::types::{JobSpec, JobState, JobStatus};
use serde_json::Value;

use super::super::models::{
    AdapterResult, COMMON_FAILURE_REASONS, CancellationUnavailable, HostedJob, HostedJobAdapter,
    HostedJobError, JobBinding, JobObservation, JobPlacement, OwnershipConflict, ProviderMissing,
    bounded_log_text, bounded_tail,
};
use super::{ClientFactory, HostedJobClient};

pub const OWNERSHIP_LABEL: &str = "hosted-job-owner";
pub const CONTAINER_NAME: &str = "job";
pub const MANAGED_BY_LABEL: &str = "app.kubernetes.io/managed-by";
pub const KIND_LABEL: &str = "bespokelabs.sandbox/kind";
pub const ID_LABEL: &str = "bespokelabs.sandbox/id";
pub const EGRESS_LABEL: &str = "bespokelabs.sandbox/egress";
const RESERVED_OPTIONS: &[&str] = &["context", "namespace", "job_id", "job_id_prefix"];
const KNOWN_FAILURE_REASONS: &[&str] = &[
    "cancelled_before_dispatch",
    "cancelled",
    "timeout",
    "quota_exceeded",
    "capacity_unavailable",
    "exit_code",
    "pod_failed",
    "out_of_memory",
    "evicted",
    "preempted",
    "image_pull_failed",
    "job_failed",
];

fn namespace_re() -> &'static Regex {
    static RE: std::sync::LazyLock<Regex> =
        std::sync::LazyLock::new(|| Regex::new(r"^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$").unwrap());
    &RE
}

fn job_name_re() -> &'static Regex {
    static RE: std::sync::LazyLock<Regex> =
        std::sync::LazyLock::new(|| Regex::new(r"^[a-z]([a-z0-9-]{0,61}[a-z0-9])?$").unwrap());
    &RE
}

fn context_re() -> &'static Regex {
    static RE: std::sync::LazyLock<Regex> =
        std::sync::LazyLock::new(|| Regex::new(r"^[\x21-\x7e]{1,255}$").unwrap());
    &RE
}

fn marker_re() -> &'static Regex {
    static RE: std::sync::LazyLock<Regex> =
        std::sync::LazyLock::new(|| Regex::new(r"^[a-f0-9]{32}$").unwrap());
    &RE
}

fn job_id_re() -> &'static Regex {
    static RE: std::sync::LazyLock<Regex> = std::sync::LazyLock::new(|| {
        Regex::new(
            r"^(?P<namespace>[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?)/(?P<name>[a-z]([a-z0-9-]{0,61}[a-z0-9])?)$",
        )
        .unwrap()
    });
    &RE
}

fn label_prefix_re() -> &'static Regex {
    static RE: std::sync::LazyLock<Regex> = std::sync::LazyLock::new(|| {
        Regex::new(r"^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$").unwrap()
    });
    &RE
}

/// Split a job id into `(namespace, Job name)`.
pub fn parse_job_id(job_id: &str) -> Option<(String, String)> {
    let captures = job_id_re().captures(job_id)?;
    Some((
        captures.name("namespace")?.as_str().to_string(),
        captures.name("name")?.as_str().to_string(),
    ))
}

/// Fit text into a label name or value: 63 chars, alphanumeric ends.
fn label_name(text: &str) -> String {
    let cleaned: String = text
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' || c == '.' || c == '-' {
                c
            } else {
                '-'
            }
        })
        .take(63)
        .collect();
    cleaned
        .trim_matches(|c| c == '-' || c == '_' || c == '.')
        .to_string()
}

/// Return labels as valid Kubernetes labels.
pub fn sanitize_labels(
    labels: &BTreeMap<String, String>,
) -> Result<BTreeMap<String, String>, String> {
    let mut clean = BTreeMap::new();
    for (key, value) in labels {
        let (prefix, slash, name) = match key.rfind('/') {
            Some(index) => (&key[..index], true, &key[index + 1..]),
            None => ("", false, key.as_str()),
        };
        let prefix = if slash {
            prefix.to_lowercase()
        } else {
            String::new()
        };
        let name = label_name(name);
        if slash && !label_prefix_re().is_match(&prefix) {
            return Err(format!("Label key {key:?} has an invalid prefix"));
        }
        if name.is_empty() || prefix.len() > 253 {
            return Err(format!("Label key {key:?} is not a valid label name"));
        }
        let clean_key = if slash {
            format!("{prefix}/{name}")
        } else {
            name.clone()
        };
        if clean.contains_key(&clean_key) {
            return Err(format!(
                "Label keys collide after sanitizing: {clean_key:?}"
            ));
        }
        clean.insert(clean_key, label_name(value));
    }
    Ok(clean)
}

fn reserved_labels() -> BTreeSet<&'static str> {
    BTreeSet::from([
        OWNERSHIP_LABEL,
        MANAGED_BY_LABEL,
        KIND_LABEL,
        ID_LABEL,
        EGRESS_LABEL,
    ])
}

/// Pure local validation of the manifest inputs the backend would build.
fn validate_manifest_inputs(spec: &JobSpec) -> Result<(), String> {
    let Some(image) = &spec.image else {
        return Err("JobSpec.image is required on kubernetes".into());
    };
    if image.trim().is_empty() {
        return Err("JobSpec.image is required on kubernetes".into());
    }
    if spec.memory_mb <= 0 || spec.cpu <= 0.0 || spec.timeout_secs <= 0 {
        return Err("Invalid Kubernetes job options".into());
    }
    for key in [
        "max_retry_count",
        "ttl_seconds_after_finished",
        "task_count",
        "parallelism",
    ] {
        if let Some(value) = spec.backend_options.get(key) {
            match value.as_i64() {
                Some(number) if number >= 0 => {}
                _ => return Err("Invalid Kubernetes job options".into()),
            }
        }
    }
    Ok(())
}

/// `HostedJobAdapter` for Kubernetes `batch/v1` Jobs.
pub struct KubernetesHostedJobAdapter {
    binding: JobBinding,
    factory: ClientFactory,
    context: Option<String>,
}

impl KubernetesHostedJobAdapter {
    pub fn new(
        binding: JobBinding,
        factory: ClientFactory,
        context: Option<String>,
    ) -> Result<Self, String> {
        let Some(namespace) = binding.namespace.as_deref() else {
            return Err("Invalid Kubernetes job binding".into());
        };
        if binding.backend != "kubernetes" || !namespace_re().is_match(namespace) {
            return Err("Invalid Kubernetes job binding".into());
        }
        if binding
            .cluster
            .as_deref()
            .is_some_and(|cluster| !context_re().is_match(cluster))
        {
            return Err("Invalid Kubernetes job binding".into());
        }
        if context
            .as_deref()
            .is_some_and(|value| !context_re().is_match(value))
        {
            return Err("Invalid Kubernetes context".into());
        }
        Ok(Self {
            binding,
            factory,
            context,
        })
    }

    pub fn binding(&self) -> &JobBinding {
        &self.binding
    }

    pub fn context(&self) -> Option<&str> {
        self.context.as_deref()
    }

    fn resource_for(&self, binding: &JobBinding, token: &str) -> AdapterResult<String> {
        if binding != &self.binding || !job_name_re().is_match(token) {
            return Err(HostedJobError::OwnershipConflict);
        }
        Ok(format!(
            "{}/{}",
            binding.namespace.clone().unwrap_or_default(),
            token
        ))
    }

    fn check_record(&self, record: &HostedJob) -> AdapterResult<(String, String)> {
        if record.binding != self.binding || !marker_re().is_match(&record.ownership_marker) {
            return Err(HostedJobError::OwnershipConflict);
        }
        let Some((namespace, name)) = parse_job_id(&record.resource_name) else {
            return Err(HostedJobError::OwnershipConflict);
        };
        if Some(namespace.as_str()) != self.binding.namespace.as_deref()
            || record.resource_name != self.resource_for(&self.binding, &name)?
        {
            return Err(HostedJobError::OwnershipConflict);
        }
        Ok((namespace, name))
    }

    fn verified(&self, record: &HostedJob, status: &JobStatus) -> AdapterResult<JobObservation> {
        self.check_record(record)?;
        if status.state == JobState::Unknown {
            return Err(HostedJobError::ProviderMissing);
        }
        let uid = status.details.get("uid").and_then(Value::as_str);
        let labels = status.details.get("labels").and_then(Value::as_object);
        if status.job_id != record.resource_name
            || uid.is_none_or(str::is_empty)
            || labels.is_none()
            || labels
                .and_then(|labels| labels.get(OWNERSHIP_LABEL))
                .and_then(Value::as_str)
                != Some(record.ownership_marker.as_str())
            || record
                .uid
                .as_deref()
                .is_some_and(|stored| Some(stored) != uid)
        {
            return Err(HostedJobError::OwnershipConflict);
        }
        Ok(JobObservation {
            status: status.clone(),
            uid: uid.unwrap_or_default().to_string(),
        })
    }

    async fn read_status(&self, record: &HostedJob) -> AdapterResult<JobStatus> {
        (self.factory)()
            .job_status(&record.resource_name)
            .await
            .map_err(|error| {
                if error.code.as_str() == "not_found" {
                    HostedJobError::ProviderMissing
                } else {
                    HostedJobError::Unavailable(error.message)
                }
            })
    }
}

#[async_trait]
impl HostedJobAdapter for KubernetesHostedJobAdapter {
    fn resource_name(&self, binding: &JobBinding, token: &str) -> String {
        self.resource_for(binding, token).unwrap_or_default()
    }

    fn validate(&self, spec: &JobSpec, binding: &JobBinding) -> Result<(), String> {
        if binding != &self.binding {
            return Err("Hosted resource routing is server-controlled".into());
        }
        if spec
            .backend_options
            .keys()
            .any(|key| RESERVED_OPTIONS.contains(&key.as_str()))
        {
            return Err("Hosted resource routing is server-controlled".into());
        }
        let sanitized = sanitize_labels(&spec.labels)
            .map_err(|_| "Invalid Kubernetes job options".to_string())?;
        for key in sanitized.keys() {
            if reserved_labels().contains(key.as_str()) || key.to_lowercase() == OWNERSHIP_LABEL {
                return Err("Hosted ownership labels are server-controlled".into());
            }
        }
        validate_manifest_inputs(spec).map_err(|_| "Invalid Kubernetes job options".to_string())?;
        Ok(())
    }

    async fn place(
        &self,
        record: &HostedJob,
        _spec: &JobSpec,
    ) -> AdapterResult<Option<JobPlacement>> {
        self.check_record(record)?;
        Ok(None)
    }

    async fn submit(&self, record: &HostedJob, spec: &JobSpec) -> AdapterResult<String> {
        let (namespace, name) = self.check_record(record)?;
        self.validate(spec, &record.binding)
            .map_err(HostedJobError::ValueError)?;
        let mut options = spec.backend_options.clone();
        options.insert("namespace".into(), Value::String(namespace));
        options.insert("job_id".into(), Value::String(name));
        if let Some(context) = &self.context {
            options.insert("context".into(), Value::String(context.clone()));
        }
        let mut labels = spec.labels.clone();
        labels.insert(OWNERSHIP_LABEL.into(), record.ownership_marker.clone());
        let runtime_spec = JobSpec {
            backend_options: options,
            labels,
            ..spec.clone()
        };
        let accepted = (self.factory)()
            .submit_job(&runtime_spec)
            .await
            .map_err(|error| {
                if error.code.as_str() == "not_found" {
                    HostedJobError::ProviderMissing
                } else {
                    HostedJobError::Unavailable(error.message)
                }
            })?;
        if accepted != record.resource_name {
            return Err(HostedJobError::OwnershipConflict);
        }
        Ok(accepted)
    }

    async fn observe(&self, record: &HostedJob) -> AdapterResult<JobObservation> {
        self.check_record(record)?;
        let status = self.read_status(record).await?;
        self.verified(record, &status)
    }

    async fn cancel(&self, record: &HostedJob) -> AdapterResult<JobObservation> {
        self.check_record(record)?;
        if record.uid.is_none() || !record.cancel_requested {
            return Err(HostedJobError::OwnershipConflict);
        }
        let before = self.verified(record, &self.read_status(record).await?)?;
        if before.status.done() {
            return Ok(before);
        }
        match (self.factory)()
            .cancel_job(&record.resource_name, Some(&before.uid))
            .await
        {
            Ok(_) => {}
            Err(error) if error.message == "not_implemented" => {
                return Err(HostedJobError::CancellationUnavailable);
            }
            Err(error) if error.code.as_str() == "not_found" => {
                return Err(HostedJobError::ProviderMissing);
            }
            Err(error) => return Err(HostedJobError::Unavailable(error.message)),
        }
        let after = self.verified(record, &self.read_status(record).await?)?;
        Ok(after)
    }

    async fn logs(&self, record: &HostedJob, tail: Option<i32>) -> AdapterResult<String> {
        let tail = bounded_tail(tail).map_err(HostedJobError::ValueError)?;
        self.check_record(record)?;
        if record.uid.is_none() {
            return Err(HostedJobError::OwnershipConflict);
        }
        self.verified(record, &self.read_status(record).await?)?;
        if tail == 0 {
            return Ok(String::new());
        }
        let raw = (self.factory)()
            .job_logs(&record.resource_name, Some(tail))
            .await
            .map_err(|error| {
                if error.code.as_str() == "not_found" {
                    HostedJobError::ProviderMissing
                } else {
                    HostedJobError::Unavailable(error.message)
                }
            })?;
        let text = bounded_log_text(&raw);
        self.verified(record, &self.read_status(record).await?)?;
        Ok(text)
    }

    fn reserved_options(&self) -> Option<&[&str]> {
        Some(RESERVED_OPTIONS)
    }

    fn known_failure_reasons(&self) -> Option<&[&str]> {
        let _ = COMMON_FAILURE_REASONS;
        Some(KNOWN_FAILURE_REASONS)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn label_sanitizing_matches_kubernetes_rules() {
        let mut labels = BTreeMap::new();
        labels.insert("a b".to_string(), "x/y".to_string());
        let clean = sanitize_labels(&labels).unwrap();
        assert_eq!(clean.get("a-b"), Some(&"x-y".to_string()));
    }

    #[test]
    fn job_id_parses_namespace_and_name() {
        assert_eq!(
            parse_job_id("default/my-job"),
            Some(("default".into(), "my-job".into()))
        );
        assert_eq!(parse_job_id("default/My-Job"), None);
    }
}
