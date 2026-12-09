//! Hosted ownership checks around the public native Cloud Batch API.
//!
//! Credentials are exclusively supplied by a trusted lazy client factory.
//! This module never falls back to ambient ADC.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use async_trait::async_trait;
use regex::Regex;
use sandbox::exceptions::SandboxError;
use sandbox::types::{JobSpec, JobState, JobStatus};
use serde_json::Value;

use super::super::models::{
    AdapterResult, CancellationUnavailable, DEFAULT_FAILURE_REASONS, HostedJob, HostedJobAdapter,
    HostedJobError, JobBinding, JobObservation, JobPlacement, MAX_LOG_BYTES, MAX_LOG_TAIL,
    OwnershipConflict, ProviderMissing, bounded_log_text, bounded_tail,
};
use super::{ClientFactory, HostedJobClient};

pub const OWNERSHIP_LABEL: &str = "hosted-job-owner";
const RESERVED_OPTIONS: &[&str] = &["project", "region", "job_id", "job_id_prefix"];
const MAX_LOG_PAGES: usize = 20;
const MAX_REGIONS: usize = 32;
const MAX_QUOTA: f64 = 1e12;

fn region_re() -> &'static Regex {
    static RE: std::sync::LazyLock<Regex> =
        std::sync::LazyLock::new(|| Regex::new(r"^[a-zA-Z0-9_.:-]+$").unwrap());
    &RE
}

fn job_token_re() -> &'static Regex {
    static RE: std::sync::LazyLock<Regex> =
        std::sync::LazyLock::new(|| Regex::new(r"^[a-z]([a-z0-9-]{0,61}[a-z0-9])?$").unwrap());
    &RE
}

fn marker_re() -> &'static Regex {
    static RE: std::sync::LazyLock<Regex> =
        std::sync::LazyLock::new(|| Regex::new(r"^[a-f0-9]{32}$").unwrap());
    &RE
}

/// One region a binding may run jobs in, with its VM network if it has one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegionCandidate {
    pub region: String,
    pub network: Option<String>,
    pub subnetwork: Option<String>,
}

/// Copy a quota requirement, or `None` when it is not one.
fn quota(value: &Value) -> Option<BTreeMap<String, f64>> {
    let obj = value.as_object()?;
    if obj.len() > MAX_REGIONS {
        return None;
    }
    let metric_re = Regex::new(r"^[A-Za-z0-9_]{1,128}$").unwrap();
    let mut out = BTreeMap::new();
    for (metric, amount) in obj {
        if !metric_re.is_match(metric) {
            return None;
        }
        let amount = amount.as_f64()?;
        if !(0.0..=MAX_QUOTA).contains(&amount) {
            return None;
        }
        out.insert(metric.clone(), amount);
    }
    Some(out)
}

/// One region's available quota metrics; `None` means the read failed.
#[derive(Debug, Clone)]
pub struct RegionQuota {
    pub region: String,
    pub available: Option<BTreeMap<String, f64>>,
}

/// One region choice made from capacity reads.
#[derive(Debug, Clone)]
pub struct RegionChoice {
    pub region: String,
    pub has_capacity: bool,
}

/// Reads Compute quota for candidate regions.
#[async_trait]
pub trait RegionQuotaProbe: Send + Sync {
    async fn probe(&self, project: &str, regions: &[String]) -> Result<Vec<RegionQuota>, String>;
}

/// The public GAPIC logging client surface used for job logs.
#[async_trait]
pub trait LoggingClient: Send + Sync {
    async fn list_log_entries(
        &self,
        project: &str,
        uid: &str,
        page_size: i32,
        page_token: &str,
    ) -> Result<LogPage, String>;
}

#[derive(Debug, Clone, Default)]
pub struct LogPage {
    pub entries: Vec<String>,
    pub next_page_token: String,
}

/// Choose the first region, in order, whose available quota satisfies the
/// requirement, else the first candidate with `has_capacity = false`.
pub fn select_region(quotas: &[RegionQuota], requirement: &BTreeMap<String, f64>) -> RegionChoice {
    let mut fallback = None;
    for quota in quotas {
        match &quota.available {
            None => {
                if fallback.is_none() {
                    fallback = Some(quota.region.clone());
                }
            }
            Some(available) => {
                let fits = requirement
                    .iter()
                    .all(|(metric, required)| available.get(metric).is_some_and(|v| v >= required));
                if fits {
                    return RegionChoice {
                        region: quota.region.clone(),
                        has_capacity: true,
                    };
                }
            }
        }
    }
    RegionChoice {
        region: fallback
            .or_else(|| quotas.first().map(|q| q.region.clone()))
            .unwrap_or_default(),
        has_capacity: false,
    }
}

/// Extract `projects/<project>/secrets/<name>` secret project.
pub fn secret_project(resource: &str) -> Option<String> {
    let parts: Vec<&str> = resource.split('/').collect();
    if parts.len() >= 2 && parts[0] == "projects" {
        Some(parts[1].to_string())
    } else {
        None
    }
}

/// Return `secret_env_vars` references from the request.
pub fn secret_env_vars(spec: &JobSpec) -> BTreeMap<String, String> {
    spec.backend_options
        .get("secret_env_vars")
        .and_then(Value::as_object)
        .map(|obj| {
            obj.iter()
                .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string())))
                .collect()
        })
        .unwrap_or_default()
}

/// Pure option validation mirroring the public backend's checks.
pub fn validate_options(spec: &JobSpec) -> Result<(), String> {
    for key in spec.backend_options.keys() {
        if RESERVED_OPTIONS.contains(&key.as_str()) {
            return Err("Hosted resource routing is server-controlled".into());
        }
    }
    if let Some(regions) = spec.backend_options.get("regions") {
        if !regions.is_array() {
            return Err("Hosted regions are limited to the binding's".into());
        }
    }
    Ok(())
}

/// Hosted adapter for one binding.
pub struct GcpBatchHostedAdapter {
    binding: JobBinding,
    factory: ClientFactory,
    cancel_factory: Option<Arc<dyn Fn() -> Arc<dyn CancelClient> + Send + Sync>>,
    logging_factory: Option<Arc<dyn Fn() -> Arc<dyn LoggingClient> + Send + Sync>>,
    candidates: BTreeMap<String, RegionCandidate>,
    region_quota: BTreeMap<String, f64>,
    quota_factory: Option<Arc<dyn Fn() -> Arc<dyn RegionQuotaProbe> + Send + Sync>>,
}

/// The official CancelJob RPC surface.
#[async_trait]
pub trait CancelClient: Send + Sync {
    async fn cancel_job(&self, name: &str) -> Result<(), String>;
}

impl GcpBatchHostedAdapter {
    pub fn new(binding: JobBinding, factory: ClientFactory) -> Result<Self, String> {
        Self::with_options(binding, factory, Vec::new(), None, None, None, None)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn with_options(
        binding: JobBinding,
        factory: ClientFactory,
        regions: Vec<RegionCandidate>,
        region_quota: Option<BTreeMap<String, f64>>,
        quota_factory: Option<Arc<dyn Fn() -> Arc<dyn RegionQuotaProbe> + Send + Sync>>,
        cancel_factory: Option<Arc<dyn Fn() -> Arc<dyn CancelClient> + Send + Sync>>,
        logging_factory: Option<Arc<dyn Fn() -> Arc<dyn LoggingClient> + Send + Sync>>,
    ) -> Result<Self, String> {
        if binding.backend != "gcp_batch"
            || ![binding.project.as_deref(), binding.region.as_deref()]
                .iter()
                .all(|part| part.is_some_and(|value| region_re().is_match(value)))
        {
            return Err("Invalid Cloud Batch binding".into());
        }
        let mut names = Vec::new();
        for candidate in &regions {
            names.push(candidate.region.clone());
        }
        let unique: BTreeSet<&String> = names.iter().collect();
        if names.len() != unique.len()
            || names.len() > MAX_REGIONS
            || (!names.is_empty() && Some(&names[0]) != binding.region.as_ref())
            || regions.iter().any(|candidate| {
                !region_re().is_match(&candidate.region)
                    || [&candidate.network, &candidate.subnetwork]
                        .iter()
                        .any(|value| match value {
                            None => false,
                            Some(text) => {
                                text.is_empty()
                                    || text.len() > 1024
                                    || text.chars().any(char::is_whitespace)
                            }
                        })
            })
        {
            return Err("Invalid Cloud Batch binding regions".into());
        }
        let region_quota = region_quota.unwrap_or_default();
        Ok(Self {
            binding,
            factory,
            cancel_factory,
            logging_factory,
            candidates: regions
                .into_iter()
                .map(|candidate| (candidate.region.clone(), candidate))
                .collect(),
            region_quota,
            quota_factory,
        })
    }

    pub fn binding(&self) -> &JobBinding {
        &self.binding
    }

    fn resource_for(
        &self,
        binding: &JobBinding,
        token: &str,
        region: Option<&str>,
    ) -> AdapterResult<String> {
        let region = region.or(binding.region.as_deref()).unwrap_or_default();
        if binding != &self.binding
            || (Some(region) != binding.region.as_deref() && !self.candidates.contains_key(region))
            || !job_token_re().is_match(token)
        {
            return Err(HostedJobError::OwnershipConflict);
        }
        Ok(format!(
            "projects/{}/locations/{region}/jobs/{token}",
            binding.project.clone().unwrap_or_default()
        ))
    }

    fn check_record(&self, record: &HostedJob) -> AdapterResult<()> {
        let token = record.resource_name.rsplit('/').next().unwrap_or_default();
        let expected = self.resource_for(&self.binding, token, record.region.as_deref())?;
        if record.binding != self.binding
            || record.resource_name != expected
            || !marker_re().is_match(&record.ownership_marker)
        {
            return Err(HostedJobError::OwnershipConflict);
        }
        Ok(())
    }

    /// Return the regions and quota a request asks for, within the binding's.
    fn requested(&self, spec: &JobSpec) -> Result<(Vec<String>, BTreeMap<String, f64>), String> {
        let allowed: Vec<String> = if self.candidates.is_empty() {
            vec![self.binding.region.clone().unwrap_or_default()]
        } else {
            self.candidates.keys().cloned().collect()
        };
        let regions = match spec.backend_options.get("regions") {
            None | Some(Value::Null) => allowed.clone(),
            Some(Value::Array(items)) => {
                let requested: Option<Vec<String>> = items
                    .iter()
                    .map(|item| item.as_str().map(String::from))
                    .collect();
                let Some(requested) = requested else {
                    return Err("Hosted regions are limited to the binding's".into());
                };
                let unique: BTreeSet<&String> = requested.iter().collect();
                if requested.is_empty()
                    || unique.len() != requested.len()
                    || requested.iter().any(|region| !allowed.contains(region))
                {
                    return Err("Hosted regions are limited to the binding's".into());
                }
                requested
            }
            Some(_) => return Err("Hosted regions are limited to the binding's".into()),
        };
        let quota = match spec.backend_options.get("region_quota") {
            None | Some(Value::Null) => self.region_quota.clone(),
            Some(value) => {
                quota(value).ok_or_else(|| "Invalid Cloud Batch region quota".to_string())?
            }
        };
        Ok((regions, quota))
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
}

#[async_trait]
impl HostedJobAdapter for GcpBatchHostedAdapter {
    fn resource_name(&self, binding: &JobBinding, token: &str) -> String {
        self.resource_for(binding, token, None).unwrap_or_default()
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
        self.requested(spec)?;
        validate_options(spec).map_err(|_| "Invalid Cloud Batch job options".to_string())?;
        let secrets = secret_env_vars(spec);
        let project = self.binding.project.clone().unwrap_or_default();
        if secrets
            .values()
            .any(|resource| secret_project(resource).as_deref() != Some(project.as_str()))
        {
            return Err("Hosted secret references are server-scoped".into());
        }
        let instance_labels = spec
            .backend_options
            .get("instance_labels")
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default();
        for key in spec
            .labels
            .keys()
            .map(String::as_str)
            .chain(instance_labels.keys().map(String::as_str))
        {
            if normalize_label(key) == OWNERSHIP_LABEL {
                return Err("Hosted ownership labels are server-controlled".into());
            }
        }
        Ok(())
    }

    async fn place(
        &self,
        record: &HostedJob,
        spec: &JobSpec,
    ) -> AdapterResult<Option<JobPlacement>> {
        self.check_record(record)?;
        if self.candidates.len() < 2 {
            return Ok(None);
        }
        let (regions, region_quota) = self.requested(spec).map_err(HostedJobError::ValueError)?;
        let mut region = regions[0].clone();
        let mut probed = 0;
        let mut unreadable = 0;
        let mut has_capacity = true;
        if !region_quota.is_empty() && regions.len() > 1 {
            probed = regions.len() as i32;
            match &self.quota_factory {
                None => {
                    unreadable = probed;
                    has_capacity = false;
                }
                Some(factory) => {
                    let probe = factory();
                    match probe
                        .probe(
                            self.binding.project.as_deref().unwrap_or_default(),
                            &regions,
                        )
                        .await
                    {
                        Ok(quotas) => {
                            let choice = select_region(&quotas, &region_quota);
                            region = choice.region;
                            has_capacity = choice.has_capacity;
                            unreadable = quotas
                                .iter()
                                .filter(|quota| quota.available.is_none())
                                .count() as i32;
                        }
                        Err(_) => {
                            unreadable = probed;
                            has_capacity = false;
                        }
                    }
                }
            }
        }
        let token = record.resource_name.rsplit('/').next().unwrap_or_default();
        Ok(Some(JobPlacement {
            region: region.clone(),
            resource_name: self.resource_for(&self.binding, token, Some(&region))?,
            probed,
            unreadable,
            has_capacity,
        }))
    }

    async fn submit(&self, record: &HostedJob, spec: &JobSpec) -> AdapterResult<String> {
        self.check_record(record)?;
        self.validate(spec, &record.binding)
            .map_err(HostedJobError::ValueError)?;
        let mut options = spec.backend_options.clone();
        options.remove("regions");
        options.remove("region_quota");
        let region = record
            .region
            .clone()
            .or_else(|| self.binding.region.clone())
            .unwrap_or_default();
        if let Some(candidate) = self.candidates.get(&region) {
            if let Some(network) = &candidate.network {
                options.insert("network".into(), Value::String(network.clone()));
            }
            if let Some(subnetwork) = &candidate.subnetwork {
                options.insert("subnetwork".into(), Value::String(subnetwork.clone()));
            }
        }
        options.insert(
            "project".into(),
            Value::String(self.binding.project.clone().unwrap_or_default()),
        );
        options.insert("region".into(), Value::String(region));
        options.insert(
            "job_id".into(),
            Value::String(
                record
                    .resource_name
                    .rsplit('/')
                    .next()
                    .unwrap_or_default()
                    .to_string(),
            ),
        );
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
            .map_err(adapter_error)?;
        if accepted != record.resource_name {
            return Err(HostedJobError::OwnershipConflict);
        }
        Ok(accepted)
    }

    async fn observe(&self, record: &HostedJob) -> AdapterResult<JobObservation> {
        self.check_record(record)?;
        let status = (self.factory)()
            .job_status(&record.resource_name)
            .await
            .map_err(|error| {
                if is_not_found(&error) {
                    HostedJobError::ProviderMissing
                } else {
                    HostedJobError::Unavailable(error.message.clone())
                }
            })?;
        self.verified(record, &status)
    }

    async fn cancel(&self, record: &HostedJob) -> AdapterResult<JobObservation> {
        self.check_record(record)?;
        if record.uid.is_none() || !record.cancel_requested {
            return Err(HostedJobError::OwnershipConflict);
        }
        let client = (self.factory)();
        let before = client
            .job_status(&record.resource_name)
            .await
            .map_err(|error| {
                if is_not_found(&error) {
                    HostedJobError::ProviderMissing
                } else {
                    HostedJobError::Unavailable(error.message.clone())
                }
            })?;
        let before = self.verified(record, &before)?;
        if before.status.done() {
            return Ok(before);
        }
        let Some(cancel_factory) = &self.cancel_factory else {
            return Err(HostedJobError::CancellationUnavailable);
        };
        match cancel_factory().cancel_job(&record.resource_name).await {
            Ok(()) => {}
            Err(message) if message == "not_found" => return Err(HostedJobError::ProviderMissing),
            Err(message) if message == "not_implemented" => {
                return Err(HostedJobError::CancellationUnavailable);
            }
            Err(message) => return Err(HostedJobError::Unavailable(message)),
        }
        let after = client
            .job_status(&record.resource_name)
            .await
            .map_err(|error| HostedJobError::Unavailable(error.message.clone()))?;
        self.verified(record, &after)
    }

    async fn logs(&self, record: &HostedJob, tail: Option<i32>) -> AdapterResult<String> {
        let tail = bounded_tail(tail).map_err(HostedJobError::ValueError)?;
        self.check_record(record)?;
        let Some(uid) = record.uid.clone() else {
            return Err(HostedJobError::OwnershipConflict);
        };
        let client = (self.factory)();
        let status = client
            .job_status(&record.resource_name)
            .await
            .map_err(|error| {
                if is_not_found(&error) {
                    HostedJobError::ProviderMissing
                } else {
                    HostedJobError::Unavailable(error.message.clone())
                }
            })?;
        self.verified(record, &status)?;
        if tail == 0 {
            return Ok(String::new());
        }
        let Some(logging_factory) = &self.logging_factory else {
            return Err(HostedJobError::Unavailable(
                "An explicit bound logging factory is required".into(),
            ));
        };
        let logging = logging_factory();
        let mut remaining = tail;
        let mut token = String::new();
        let mut text = String::new();
        for _ in 0..MAX_LOG_PAGES {
            let page = logging
                .list_log_entries(
                    self.binding.project.as_deref().unwrap_or_default(),
                    &uid,
                    remaining.min(MAX_LOG_TAIL),
                    &token,
                )
                .await
                .map_err(HostedJobError::Unavailable)?;
            if page.entries.len() as i32 > remaining {
                return Err(HostedJobError::Unavailable(
                    "Logging response exceeds requested budget".into(),
                ));
            }
            let consumed = page.entries.len() as i32;
            for line in page.entries {
                let mut line = bounded_log_text(&line);
                line.truncate(MAX_LOG_BYTES);
                if !line.ends_with('\n') {
                    line.push('\n');
                }
                let mut combined = line;
                combined.push_str(&text);
                text = bounded_log_text(&combined);
            }
            remaining -= consumed;
            token = page.next_page_token;
            if remaining == 0 || token.is_empty() {
                break;
            }
        }
        let status = client
            .job_status(&record.resource_name)
            .await
            .map_err(|error| HostedJobError::Unavailable(error.message.clone()))?;
        self.verified(record, &status)?;
        Ok(text)
    }

    fn reserved_options(&self) -> Option<&[&str]> {
        Some(RESERVED_OPTIONS)
    }

    fn known_failure_reasons(&self) -> Option<&[&str]> {
        Some(DEFAULT_FAILURE_REASONS)
    }
}

fn is_not_found(error: &SandboxError) -> bool {
    error.code.as_str() == "not_found"
}

fn adapter_error(error: SandboxError) -> HostedJobError {
    if is_not_found(&error) {
        HostedJobError::ProviderMissing
    } else {
        HostedJobError::Unavailable(error.message)
    }
}

/// Match the public backend's label normalization.
fn normalize_label(key: &str) -> String {
    let mut normalized: String = key
        .to_lowercase()
        .chars()
        .map(|c| {
            if c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-' {
                c
            } else {
                '_'
            }
        })
        .take(63)
        .collect();
    let first_alpha = normalized
        .chars()
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic());
    if normalized.is_empty() || !first_alpha {
        normalized = format!("l_{normalized}");
        normalized.truncate(63);
    }
    normalized
}
