//! Tenant-authorized durable native jobs, independent of HTTP wiring.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use chrono::{DateTime, TimeZone, Utc};
use sandbox::types::{JobSpec, JobState, JobStatus};
use serde_json::{Value, json};

use crate::authority::errors::ControlPlaneError;
use crate::authority::interfaces::AuthorityStore;
use crate::authority::models::{AuditEvent, Principal};

use super::interfaces::{Cursor, JobRepository};
use super::models::{
    AdapterResult, CancellationUnavailable, ConfiguredJobBinding, DEFAULT_FAILURE_REASONS,
    DEFAULT_LIST_LIMIT, HostedJob, HostedJobAdapter, HostedJobError, JobObservation, JobPhase,
    JobPlacement, ObservationConfidence, OwnershipConflict, ProviderMissing,
    adapter_failure_reasons, adapter_reserved_options, bounded_log_text, bounded_tail,
    bounded_task_summary,
};
use super::store::python_json_len;

const MAX_CONCURRENT_LOG_STREAMS: usize = 64;

fn terminal(state: JobState) -> bool {
    matches!(
        state,
        JobState::Succeeded | JobState::Failed | JobState::Cancelled
    )
}

/// Split text so each chunk's JSON-encoded SSE payload fits in `max_bytes`.
pub fn chunk_log_text(text: &str, max_bytes: usize) -> Vec<String> {
    let budget = max_bytes.saturating_sub(32).max(16);
    let mut chunks = Vec::new();
    let mut pos = 0usize;
    while pos < text.len() {
        let mut end = (pos + budget).min(text.len());
        while end > pos && !text.is_char_boundary(end) {
            end -= 1;
        }
        if end == pos {
            end = pos + text[pos..].chars().next().map(char::len_utf8).unwrap_or(1);
        }
        let mut piece = &text[pos..end];
        while python_json_len(piece) > budget && piece.len() > 1 {
            let mut next = pos + ((end - pos) / 2).max(1);
            while next > pos && !text.is_char_boundary(next) {
                next -= 1;
            }
            if next == pos {
                next = pos + text[pos..].chars().next().map(char::len_utf8).unwrap_or(1);
            }
            end = next;
            piece = &text[pos..end];
        }
        chunks.push(piece.to_string());
        pos = end;
    }
    chunks
}

/// Called like `AuthorityStore::record_audit`; a failure never changes the
/// outcome of the job operation that reported it.
#[async_trait]
pub trait JobAuditSink: Send + Sync {
    async fn record(&self, event: AuditEvent);
}

pub type ClockFn = Arc<dyn Fn() -> f64 + Send + Sync>;

pub struct HostedJobOptions {
    pub clock: Option<ClockFn>,
    pub observation_lease_secs: f64,
    pub submit_timeout_secs: f64,
    pub audit: Option<Arc<dyn JobAuditSink>>,
    pub job_lifetime: Option<Arc<dyn Fn(&JobSpec) -> Option<f64> + Send + Sync>>,
}

impl Default for HostedJobOptions {
    fn default() -> Self {
        Self {
            clock: None,
            observation_lease_secs: 30.0,
            submit_timeout_secs: 60.0,
            audit: None,
            job_lifetime: None,
        }
    }
}

pub struct HostedJobService {
    pub repository: Arc<dyn JobRepository>,
    bindings: BTreeMap<(String, i32), ConfiguredJobBinding>,
    clock: ClockFn,
    lease_secs: f64,
    submit_timeout_secs: f64,
    audit: Option<Arc<dyn JobAuditSink>>,
    job_lifetime: Option<Arc<dyn Fn(&JobSpec) -> Option<f64> + Send + Sync>>,
    sweeper_stop: Arc<AtomicBool>,
    sweeper: Mutex<Option<tokio::task::JoinHandle<()>>>,
    stream_slots: Arc<tokio::sync::Semaphore>,
}

impl HostedJobService {
    pub fn new(
        repository: Arc<dyn JobRepository>,
        bindings: Vec<ConfiguredJobBinding>,
        options: HostedJobOptions,
    ) -> Result<Self, String> {
        if !(options.observation_lease_secs > 0.0 && options.observation_lease_secs.is_finite()) {
            return Err("Observation lease must be positive and finite".into());
        }
        if !(options.submit_timeout_secs > 0.0 && options.submit_timeout_secs.is_finite()) {
            return Err("Submit timeout must be positive and finite".into());
        }
        let mut map = BTreeMap::new();
        for configured in bindings {
            let key = (configured.binding.id.clone(), configured.binding.version);
            if map.contains_key(&key) {
                return Err("Duplicate hosted-job binding version".into());
            }
            map.insert(key, configured);
        }
        Ok(Self {
            repository,
            bindings: map,
            clock: options
                .clock
                .unwrap_or_else(|| Arc::new(|| super::store::now_secs())),
            lease_secs: options.observation_lease_secs,
            submit_timeout_secs: options.submit_timeout_secs,
            audit: options.audit,
            job_lifetime: options.job_lifetime,
            sweeper_stop: Arc::new(AtomicBool::new(false)),
            sweeper: Mutex::new(None),
            stream_slots: Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_LOG_STREAMS)),
        })
    }

    fn now(&self) -> f64 {
        (self.clock)()
    }

    async fn record_audit(&self, record: &HostedJob, action: &str, outcome: &str, details: Value) {
        let Some(audit) = &self.audit else {
            return;
        };
        let created_at = Utc
            .timestamp_opt(self.now() as i64, 0)
            .single()
            .unwrap_or_else(Utc::now);
        audit
            .record(AuditEvent {
                organization_id: record.organization_id.clone(),
                action: action.to_string(),
                outcome: outcome.to_string(),
                api_key_id: None,
                session_id: None,
                resource_type: Some("hosted_job".to_string()),
                resource_id: Some(record.id.clone()),
                details,
                created_at,
            })
            .await;
    }

    async fn report_placement(&self, record: &HostedJob, placement: &JobPlacement) {
        if placement.probed == 0 {
            return;
        }
        let details = json!({
            "region": placement.region,
            "probed": placement.probed,
            "unreadable": placement.unreadable,
            "has_capacity": placement.has_capacity,
        });
        if placement.unreadable > 0 || !placement.has_capacity {
            tracing::warn!(
                "hosted job {} region choice degraded: {}",
                record.id,
                details
            );
        }
        self.record_audit(
            record,
            "job.place",
            if placement.unreadable > 0 {
                "failure"
            } else {
                "success"
            },
            details,
        )
        .await;
    }

    /// Explicit job scopes only; no expansion from sandbox legacy scopes.
    fn authorize(principal: &Principal, operation: &str) -> Result<(), ControlPlaneError> {
        let required = format!("jobs:{operation}");
        let allowed = principal
            .scopes
            .iter()
            .any(|scope| scope.as_str() == "*" || scope.as_str() == required);
        if allowed {
            Ok(())
        } else {
            Err(ControlPlaneError::new(
                403,
                "forbidden",
                "Hosted-job scope required",
            ))
        }
    }

    fn adapter(
        &self,
        principal: &Principal,
        record: &HostedJob,
    ) -> Result<Box<dyn HostedJobAdapter>, HostedJobError> {
        let configured = self
            .bindings
            .get(&(record.binding.id.clone(), record.binding.version));
        let Some(configured) = configured else {
            return Err(HostedJobError::Unavailable(
                "Hosted-job binding is unavailable".into(),
            ));
        };
        if configured.binding != record.binding
            || !configured
                .organizations
                .contains(&principal.organization_id)
        {
            return Err(HostedJobError::Unavailable(
                "Hosted-job binding is unavailable".into(),
            ));
        }
        (configured.adapter_factory)()
            .map_err(|_| HostedJobError::Unavailable("Hosted-job provider is unavailable".into()))
    }

    fn adapter_or_conflict(
        &self,
        principal: &Principal,
        record: &HostedJob,
    ) -> Result<Box<dyn HostedJobAdapter>, ControlPlaneError> {
        self.adapter(principal, record).map_err(|_| {
            ControlPlaneError::new(409, "conflict", "Hosted-job binding is unavailable")
        })
    }

    /// Return the allowlisted terminal failure reasons for `record`.
    pub fn failure_reasons_for(
        &self,
        principal: &Principal,
        record: &HostedJob,
    ) -> BTreeSet<String> {
        let configured = self
            .bindings
            .get(&(record.binding.id.clone(), record.binding.version));
        let fallback = || {
            DEFAULT_FAILURE_REASONS
                .iter()
                .map(|s| s.to_string())
                .collect()
        };
        let Some(configured) = configured else {
            return fallback();
        };
        if configured.binding != record.binding
            || !configured
                .organizations
                .contains(&principal.organization_id)
        {
            return fallback();
        }
        match (configured.adapter_factory)() {
            Ok(adapter) => adapter_failure_reasons(adapter.as_ref()).unwrap_or_else(|_| fallback()),
            Err(_) => fallback(),
        }
    }

    pub async fn submit(
        &self,
        principal: &Principal,
        spec: &JobSpec,
        idempotency_key: &str,
        binding_id: &str,
        binding_version: i32,
    ) -> Result<HostedJob, ControlPlaneError> {
        Self::authorize(principal, "submit")?;
        if idempotency_key.is_empty() || idempotency_key.len() > 512 {
            return Err(ControlPlaneError::new(
                422,
                "invalid_request",
                "A bounded nonempty idempotency key is required",
            ));
        }
        let configured = self
            .bindings
            .get(&(binding_id.to_string(), binding_version));
        let Some(configured) = configured else {
            return Err(ControlPlaneError::new(
                403,
                "forbidden",
                "Hosted-job binding not allowed",
            ));
        };
        if !configured
            .organizations
            .contains(&principal.organization_id)
        {
            return Err(ControlPlaneError::new(
                403,
                "forbidden",
                "Hosted-job binding not allowed",
            ));
        }
        let spec_value = serde_json::to_value(spec).map_err(|_| {
            ControlPlaneError::new(422, "invalid_request", "Invalid hosted-job request")
        })?;
        let fingerprint = self.repository.digest(
            "submit-payload",
            &json!({
                "binding": Value::Object(configured.binding.to_dict().into_iter().collect()),
                "spec": spec_value,
            }),
        )?;
        let adapter = (configured.adapter_factory)().map_err(|_| {
            ControlPlaneError::new(502, "unavailable", "Hosted-job provider is unavailable")
        })?;
        let token = format!("hosted-{}", uuid::Uuid::new_v4().simple());
        let resource_name = adapter.resource_name(&configured.binding, &token);
        let reserved = adapter_reserved_options(adapter.as_ref())
            .map_err(|message| ControlPlaneError::new(422, "invalid_request", message))?;
        if spec
            .backend_options
            .keys()
            .any(|key| reserved.contains(key))
        {
            return Err(ControlPlaneError::new(
                422,
                "invalid_request",
                "Hosted resource routing is server-controlled",
            ));
        }
        adapter
            .validate(spec, &configured.binding)
            .map_err(|message| ControlPlaneError::new(422, "invalid_request", message))?;

        let record = self
            .repository
            .reserve(
                &principal.organization_id,
                idempotency_key,
                &fingerprint,
                &configured.binding,
                &resource_name,
                &uuid::Uuid::new_v4().simple().to_string(),
            )
            .await?;

        let mut placement = None;
        if record.phase == JobPhase::Reserved && !record.cancel_requested {
            placement = adapter.place(&record, spec).await.map_err(|_| {
                ControlPlaneError::new(502, "unavailable", "Hosted-job provider is unavailable")
            })?;
        }
        let mut deadline = None;
        if record.phase == JobPhase::Reserved {
            if let Some(lifetime_fn) = &self.job_lifetime {
                if let Some(lifetime) = lifetime_fn(spec) {
                    if !(lifetime > 0.0 && lifetime.is_finite()) {
                        return Err(ControlPlaneError::new(
                            502,
                            "unavailable",
                            "Hosted-job lifetime policy is unavailable",
                        ));
                    }
                    deadline = Some(self.now() + lifetime);
                }
            }
        }
        if record.phase == JobPhase::Reserved
            && self
                .repository
                .start_dispatch(
                    &record,
                    self.now(),
                    self.submit_timeout_secs,
                    placement.as_ref(),
                    deadline,
                )
                .await?
        {
            if let Some(placement) = &placement {
                self.report_placement(&record, placement).await;
            }
            let record = self
                .repository
                .get(&principal.organization_id, &record.id)
                .await?;
            match adapter.submit(&record, spec).await {
                Ok(accepted) if accepted == record.resource_name => {}
                _ => {
                    self.repository
                        .dispatch_unconfirmed(&principal.organization_id, &record.id)
                        .await?;
                }
            }
        }
        let record = self
            .repository
            .get(&principal.organization_id, &record.id)
            .await?;
        self.refresh(principal, record, None).await
    }

    pub async fn get(
        &self,
        principal: &Principal,
        job_id: &str,
    ) -> Result<HostedJob, ControlPlaneError> {
        Self::authorize(principal, "read")?;
        let record = self
            .repository
            .get(&principal.organization_id, job_id)
            .await?;
        self.refresh(principal, record, None).await
    }

    /// Return the job this organization submitted under a key.
    pub async fn find(
        &self,
        principal: &Principal,
        idempotency_key: &str,
    ) -> Result<HostedJob, ControlPlaneError> {
        Self::authorize(principal, "read")?;
        if idempotency_key.is_empty() || idempotency_key.len() > 512 {
            return Err(ControlPlaneError::new(
                422,
                "invalid_request",
                "A bounded nonempty idempotency key is required",
            ));
        }
        let record = self
            .repository
            .find(&principal.organization_id, idempotency_key)
            .await?;
        self.refresh(principal, record, None).await
    }

    /// List durable jobs for the caller's organization without provider RPCs.
    pub async fn list(
        &self,
        principal: &Principal,
        phase: Option<JobPhase>,
        state: Option<&str>,
        backend: Option<&str>,
        limit: i32,
        cursor: Option<Cursor>,
    ) -> Result<(Vec<HostedJob>, Option<Cursor>), ControlPlaneError> {
        Self::authorize(principal, "read")?;
        if let Some(state) = state {
            let valid = [
                JobState::Pending,
                JobState::Running,
                JobState::Succeeded,
                JobState::Failed,
                JobState::Cancelled,
                JobState::Unknown,
            ]
            .iter()
            .any(|s| s.as_str() == state);
            if !valid {
                return Err(ControlPlaneError::new(
                    422,
                    "invalid_state",
                    "Invalid hosted-job state",
                ));
            }
        }
        let limit = if limit == 0 {
            DEFAULT_LIST_LIMIT
        } else {
            limit
        };
        self.repository
            .list(
                &principal.organization_id,
                phase,
                state,
                backend,
                limit,
                cursor,
            )
            .await
    }

    /// Poll `refresh` until the job reaches TERMINAL or the deadline.
    pub async fn wait(
        &self,
        principal: &Principal,
        job_id: &str,
        timeout_secs: f64,
        poll_interval_secs: f64,
    ) -> Result<HostedJob, ControlPlaneError> {
        Self::authorize(principal, "read")?;
        if !(timeout_secs >= 0.0 && timeout_secs.is_finite()) {
            return Err(ControlPlaneError::new(
                422,
                "invalid_request",
                "Wait timeout must be nonnegative and finite",
            ));
        }
        if !(poll_interval_secs > 0.0 && poll_interval_secs.is_finite()) {
            return Err(ControlPlaneError::new(
                422,
                "invalid_request",
                "Wait poll interval must be positive and finite",
            ));
        }
        let effective_timeout = timeout_secs.min(super::models::MAX_SERVER_WAIT_SECS);
        let deadline = self.now() + effective_timeout;
        let record = self
            .repository
            .get(&principal.organization_id, job_id)
            .await?;
        let mut record = self.refresh(principal, record, None).await?;
        while record.phase != JobPhase::Terminal {
            let remaining = deadline - self.now();
            if remaining <= 0.0 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_secs_f64(
                poll_interval_secs.min(remaining),
            ))
            .await;
            let current = self
                .repository
                .get(&principal.organization_id, job_id)
                .await?;
            record = self.refresh(principal, current, None).await?;
        }
        Ok(record)
    }

    pub async fn cancel(
        &self,
        principal: &Principal,
        job_id: &str,
    ) -> Result<HostedJob, ControlPlaneError> {
        Self::authorize(principal, "cancel")?;
        let record = self
            .repository
            .request_cancel(&principal.organization_id, job_id)
            .await?;
        self.refresh(principal, record, None).await
    }

    pub async fn result(
        &self,
        principal: &Principal,
        job_id: &str,
    ) -> Result<Option<Value>, ControlPlaneError> {
        Self::authorize(principal, "result")?;
        let record = self
            .repository
            .get(&principal.organization_id, job_id)
            .await?;
        let record = self.refresh(principal, record, None).await?;
        Ok(if record.phase == JobPhase::Terminal {
            record.terminal_result.clone()
        } else {
            None
        })
    }

    pub async fn logs(
        &self,
        principal: &Principal,
        job_id: &str,
        tail: Option<i32>,
    ) -> Result<String, ControlPlaneError> {
        Self::authorize(principal, "logs")?;
        let record = self
            .repository
            .get(&principal.organization_id, job_id)
            .await?;
        let tail = bounded_tail(tail)
            .map_err(|message| ControlPlaneError::new(422, "invalid_tail", message))?;
        let record = self.refresh(principal, record, None).await?;
        if record.uid.is_none() {
            return Err(ControlPlaneError::new(
                409,
                "conflict",
                "Hosted-job identity is not yet verified",
            ));
        }
        let adapter = self.adapter_or_conflict(principal, &record)?;
        match adapter.logs(&record, Some(tail)).await {
            Ok(text) => Ok(bounded_log_text(&text)),
            Err(HostedJobError::ProviderMissing) => {
                self.record_access_error(
                    &record,
                    ObservationConfidence::Missing,
                    "provider_missing",
                )
                .await;
                Err(ControlPlaneError::new(
                    502,
                    "unavailable",
                    "Hosted-job logs are unavailable",
                ))
            }
            Err(HostedJobError::OwnershipConflict) => {
                self.record_access_error(
                    &record,
                    ObservationConfidence::OwnershipConflict,
                    "ownership_conflict",
                )
                .await;
                Err(ControlPlaneError::new(
                    502,
                    "unavailable",
                    "Hosted-job logs are unavailable",
                ))
            }
            Err(_) => Err(ControlPlaneError::new(
                502,
                "unavailable",
                "Hosted-job logs are unavailable",
            )),
        }
    }

    /// Stream log chunks for a verified job, bounded by bytes and duration.
    pub async fn stream_logs(
        &self,
        principal: &Principal,
        job_id: &str,
        tail: Option<i32>,
        follow: bool,
        max_bytes: usize,
        max_duration_secs: f64,
    ) -> Result<Vec<String>, ControlPlaneError> {
        Self::authorize(principal, "logs")?;
        let bounded_tail_value = bounded_tail(tail)
            .map_err(|message| ControlPlaneError::new(422, "invalid_tail", message))?;
        if max_bytes == 0 || max_bytes > super::models::MAX_LOG_BYTES {
            return Err(ControlPlaneError::new(
                422,
                "invalid_request",
                format!(
                    "Log max_bytes must be between 1 and {}",
                    super::models::MAX_LOG_BYTES
                ),
            ));
        }
        if !(max_duration_secs > 0.0 && max_duration_secs.is_finite()) {
            return Err(ControlPlaneError::new(
                422,
                "invalid_request",
                "Log max_duration_secs must be positive and finite",
            ));
        }
        let effective_duration = max_duration_secs.min(super::models::MAX_STREAM_DURATION_SECS);
        let record = self
            .repository
            .get(&principal.organization_id, job_id)
            .await?;
        let record = self.refresh(principal, record, None).await?;
        if record.uid.is_none() {
            return Err(ControlPlaneError::new(
                409,
                "conflict",
                "Hosted-job identity is not yet verified",
            ));
        }
        let adapter = self.adapter_or_conflict(principal, &record)?;
        let _permit = self.stream_slots.try_acquire().map_err(|_| {
            ControlPlaneError::new(
                429,
                "too_many_streams",
                "Too many concurrent hosted-job log streams",
            )
        })?;

        let mut chunks = Vec::new();
        let mut emitted = 0usize;
        let started = self.now();
        let _ = (follow, started, effective_duration);
        match adapter.logs(&record, Some(bounded_tail_value)).await {
            Ok(text) => {
                for piece in chunk_log_text(&text, super::models::STREAM_CHUNK_BYTES) {
                    if emitted >= max_bytes {
                        break;
                    }
                    let size = piece.len();
                    if emitted + size > max_bytes {
                        let clipped = bounded_log_text(&piece[..max_bytes - emitted]);
                        if !clipped.is_empty() {
                            chunks.push(clipped);
                        }
                        break;
                    }
                    emitted += size;
                    chunks.push(piece);
                }
            }
            Err(err) => {
                self.handle_stream_error(&record, err).await;
                return Err(ControlPlaneError::new(
                    502,
                    "unavailable",
                    "Hosted-job logs are unavailable",
                ));
            }
        }
        Ok(chunks)
    }

    async fn handle_stream_error(&self, record: &HostedJob, error: HostedJobError) {
        match error {
            HostedJobError::ProviderMissing => {
                self.record_access_error(
                    record,
                    ObservationConfidence::Missing,
                    "provider_missing",
                )
                .await;
            }
            HostedJobError::OwnershipConflict => {
                self.record_access_error(
                    record,
                    ObservationConfidence::OwnershipConflict,
                    "ownership_conflict",
                )
                .await;
            }
            _ => {}
        }
    }

    async fn record_access_error(
        &self,
        record: &HostedJob,
        confidence: ObservationConfidence,
        code: &str,
    ) {
        let claimed = self
            .repository
            .claim_observation(record, self.now(), self.lease_secs)
            .await
            .ok()
            .flatten();
        if let Some(claimed) = claimed {
            let _ = self
                .repository
                .complete_observation(
                    &claimed,
                    self.now(),
                    None,
                    None,
                    None,
                    confidence,
                    Some(code),
                )
                .await;
        }
    }

    fn verify(record: &HostedJob, observation: &JobObservation) -> AdapterResult<()> {
        if observation.status.job_id != record.resource_name
            || observation.uid.is_empty()
            || record
                .uid
                .as_deref()
                .is_some_and(|uid| uid != observation.uid)
        {
            return Err(HostedJobError::OwnershipConflict);
        }
        if observation.status.state == JobState::Unknown {
            return Err(HostedJobError::ProviderMissing);
        }
        Ok(())
    }

    /// Advance dispatched jobs that nothing has polled recently.
    pub async fn sweep_once(
        &self,
        stale_after_secs: f64,
        limit: i32,
    ) -> Result<BTreeMap<String, i64>, ControlPlaneError> {
        if !(stale_after_secs >= 0.0 && stale_after_secs.is_finite()) {
            return Err(ControlPlaneError::new(
                422,
                "invalid_request",
                "Sweep staleness must be nonnegative and finite",
            ));
        }
        if limit < 1 {
            return Err(ControlPlaneError::new(
                422,
                "invalid_request",
                "Sweep limit must be a positive integer",
            ));
        }
        let mut result: BTreeMap<String, i64> = [
            ("claimed", 0),
            ("terminal", 0),
            ("active", 0),
            ("uncertain", 0),
            ("submitting", 0),
            ("deadline_cancellations", 0),
            ("failed", 0),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_string(), v))
        .collect();
        let stale_before = self.now() - stale_after_secs;
        let mut seen: BTreeSet<String> = BTreeSet::new();
        for _ in 0..limit {
            if self.sweeper_stop.load(Ordering::SeqCst) {
                break;
            }
            let now = self.now();
            let claimed = self
                .repository
                .claim_stale(now, stale_before, self.lease_secs)
                .await?;
            let Some(claimed) = claimed else {
                break;
            };
            if seen.contains(&claimed.id) {
                let _ = self.repository.release_observation(&claimed).await;
                break;
            }
            seen.insert(claimed.id.clone());
            *result.entry("claimed".into()).or_insert(0) += 1;
            match self.sweep(claimed.clone(), now).await {
                Ok((record, deadline_cancelled)) => {
                    if deadline_cancelled {
                        *result.entry("deadline_cancellations".into()).or_insert(0) += 1;
                    }
                    *result.entry(record.phase.as_str().to_string()).or_insert(0) += 1;
                }
                Err(err) => {
                    *result.entry("failed".into()).or_insert(0) += 1;
                    self.sweep_failed(&claimed, &err).await;
                }
            }
        }
        tracing::info!("hosted-job sweep: {:?}", result);
        Ok(result)
    }

    async fn sweep(
        &self,
        claimed: HostedJob,
        now: f64,
    ) -> Result<(HostedJob, bool), ControlPlaneError> {
        let mut principal = Principal::new(claimed.organization_id.clone());
        principal.api_key_id = Some("sweeper".into());
        let mut claimed = claimed;
        let mut deadline_cancelled = false;
        if claimed.deadline.is_some_and(|deadline| deadline <= now) && !claimed.cancel_requested {
            self.repository
                .request_cancel(&claimed.organization_id, &claimed.id)
                .await?;
            let leased = self
                .repository
                .get(&claimed.organization_id, &claimed.id)
                .await?;
            if leased.lease_token != claimed.lease_token {
                return Ok((leased, false));
            }
            claimed = leased;
            deadline_cancelled = true;
            self.record_audit(
                &claimed,
                "job.deadline",
                "success",
                json!({"deadline": claimed.deadline}),
            )
            .await;
        }
        let record = self
            .refresh(&principal, claimed.clone(), Some(claimed))
            .await?;
        Ok((record, deadline_cancelled))
    }

    async fn sweep_failed(&self, claimed: &HostedJob, err: &ControlPlaneError) {
        tracing::warn!("hosted-job sweep of {} failed: {}", claimed.id, err.code);
        self.record_audit(claimed, "job.sweep", "failure", json!({"error": err.code}))
            .await;
        if let Ok(current) = self
            .repository
            .get(&claimed.organization_id, &claimed.id)
            .await
        {
            if current.lease_token == claimed.lease_token {
                let _ = self.repository.release_observation(&current).await;
            }
        }
    }

    /// Run `sweep_once` on a task every interval while the server is up.
    pub fn start_sweeper(
        self: &Arc<Self>,
        interval_secs: f64,
        stale_after_secs: f64,
        limit: i32,
    ) -> Result<(), String> {
        if !(interval_secs > 0.0 && interval_secs.is_finite()) {
            return Err("Sweep interval must be positive and finite".into());
        }
        let mut guard = self.sweeper.lock().unwrap();
        if guard.is_some() {
            return Ok(());
        }
        self.sweeper_stop.store(false, Ordering::SeqCst);
        let service = Arc::clone(self);
        let handle = tokio::spawn(async move {
            loop {
                tokio::time::sleep(std::time::Duration::from_secs_f64(interval_secs)).await;
                if service.sweeper_stop.load(Ordering::SeqCst) {
                    break;
                }
                if let Err(err) = service.sweep_once(stale_after_secs, limit).await {
                    tracing::warn!("hosted-job sweep failed: {}", err.code);
                }
            }
        });
        *guard = Some(handle);
        Ok(())
    }

    /// Stop the sweeper and wait for the job it is on to finish.
    pub async fn stop_sweeper(&self) {
        self.sweeper_stop.store(true, Ordering::SeqCst);
        let handle = self.sweeper.lock().unwrap().take();
        if let Some(handle) = handle {
            let _ = handle.await;
        }
    }

    /// Observe `record`; `claimed` is a lease on it already held.
    async fn refresh(
        &self,
        principal: &Principal,
        record: HostedJob,
        claimed: Option<HostedJob>,
    ) -> Result<HostedJob, ControlPlaneError> {
        if matches!(record.phase, JobPhase::Reserved | JobPhase::Terminal) {
            return Ok(record);
        }
        let adapter = self.adapter_or_conflict(principal, &record)?;
        let mut record = record;
        let mut claimed = claimed;
        for _ in 0..2 {
            let current_claim = match claimed.take() {
                Some(value) => Some(value),
                None => {
                    self.repository
                        .claim_observation(&record, self.now(), self.lease_secs)
                        .await?
                }
            };
            let Some(claimed_now) = current_claim else {
                break;
            };
            let mut applied = false;
            match adapter.observe(&claimed_now).await {
                Ok(observation) => {
                    if Self::verify(&claimed_now, &observation).is_ok() {
                        let safe_reasons = adapter_failure_reasons(adapter.as_ref())
                            .unwrap_or_else(|_| {
                                DEFAULT_FAILURE_REASONS
                                    .iter()
                                    .map(|s| s.to_string())
                                    .collect()
                            });
                        applied = self.save(&claimed_now, &observation, &safe_reasons).await?;
                        record = self
                            .repository
                            .get(&principal.organization_id, &record.id)
                            .await?;
                        if !applied
                            && terminal(observation.status.state)
                            && record.cancel_requested
                            && !claimed_now.cancel_requested
                            && record.version == claimed_now.version + 1
                        {
                            let mut rebased = record.clone();
                            rebased.version = claimed_now.version;
                            rebased.cancel_requested = claimed_now.cancel_requested;
                            if rebased == claimed_now {
                                applied = self.save(&record, &observation, &safe_reasons).await?;
                                record = self
                                    .repository
                                    .get(&principal.organization_id, &record.id)
                                    .await?;
                            }
                        }
                        if applied && record.cancel_requested && record.phase != JobPhase::Terminal
                        {
                            return self
                                .cancel_verified(principal, adapter.as_ref(), record)
                                .await;
                        }
                    } else {
                        let error = Self::verify(&claimed_now, &observation).unwrap_err();
                        applied = self.complete_error(&claimed_now, &error).await?;
                    }
                }
                Err(error) => {
                    applied = self.complete_error(&claimed_now, &error).await?;
                }
            }
            let _ = applied;
            let current = self
                .repository
                .get(&principal.organization_id, &claimed_now.id)
                .await?;
            if current.lease_token == claimed_now.lease_token {
                let _ = self.repository.release_observation(&current).await;
            }
            record = self
                .repository
                .get(&principal.organization_id, &record.id)
                .await?;
            if record.phase == JobPhase::Terminal || record.version == claimed_now.version + 1 {
                break;
            }
            claimed = None;
        }
        self.repository
            .get(&principal.organization_id, &record.id)
            .await
    }

    async fn complete_error(
        &self,
        record: &HostedJob,
        error: &HostedJobError,
    ) -> Result<bool, ControlPlaneError> {
        let (confidence, code) = match error {
            HostedJobError::ProviderMissing => (ObservationConfidence::Missing, "provider_missing"),
            HostedJobError::OwnershipConflict => (
                ObservationConfidence::OwnershipConflict,
                "ownership_conflict",
            ),
            _ => (ObservationConfidence::Unavailable, "provider_unavailable"),
        };
        self.repository
            .complete_observation(record, self.now(), None, None, None, confidence, Some(code))
            .await
    }

    async fn save(
        &self,
        record: &HostedJob,
        observation: &JobObservation,
        safe_reasons: &BTreeSet<String>,
    ) -> Result<bool, ControlPlaneError> {
        let status = &observation.status;
        let mut result = None;
        if terminal(status.state) {
            let mut provider_reasons = safe_reasons.clone();
            provider_reasons.remove("cancelled_before_dispatch");
            let reason = status
                .reason
                .as_deref()
                .filter(|reason| provider_reasons.contains(*reason))
                .map(|reason| Value::String(reason.to_string()))
                .unwrap_or(Value::Null);
            let mut map = serde_json::Map::new();
            map.insert("state".into(), Value::String(status.state.as_str().into()));
            map.insert(
                "exit_code".into(),
                status.exit_code.map(Value::from).unwrap_or(Value::Null),
            );
            map.insert("reason".into(), reason);
            map.insert(
                "started_at".into(),
                status
                    .started_at
                    .map(|value| Value::String(value.to_rfc3339()))
                    .unwrap_or(Value::Null),
            );
            map.insert(
                "finished_at".into(),
                status
                    .finished_at
                    .map(|value| Value::String(value.to_rfc3339()))
                    .unwrap_or(Value::Null),
            );
            if let Some(tasks) = bounded_task_summary(
                status.details.get("tasks").unwrap_or(&Value::Null),
                &provider_reasons,
            ) {
                map.insert("tasks".into(), tasks);
            }
            result = Some(Value::Object(map));
        }
        self.repository
            .complete_observation(
                record,
                self.now(),
                Some(&observation.uid),
                Some(status.state.as_str()),
                result.as_ref(),
                ObservationConfidence::Verified,
                None,
            )
            .await
    }

    async fn cancel_verified(
        &self,
        principal: &Principal,
        adapter: &dyn HostedJobAdapter,
        record: HostedJob,
    ) -> Result<HostedJob, ControlPlaneError> {
        let claimed = self
            .repository
            .claim_observation(&record, self.now(), self.lease_secs)
            .await?;
        let Some(claimed) = claimed else {
            return self
                .repository
                .get(&principal.organization_id, &record.id)
                .await;
        };
        match adapter.cancel(&claimed).await {
            Ok(observation) => {
                if let Err(error) = Self::verify(&claimed, &observation) {
                    let _ = self.complete_cancel_error(&claimed, &error).await;
                } else {
                    let safe_reasons = adapter_failure_reasons(adapter).unwrap_or_else(|_| {
                        DEFAULT_FAILURE_REASONS
                            .iter()
                            .map(|s| s.to_string())
                            .collect()
                    });
                    let _ = self.save(&claimed, &observation, &safe_reasons).await;
                }
            }
            Err(error) => {
                let _ = self.complete_cancel_error(&claimed, &error).await;
            }
        }
        let current = self
            .repository
            .get(&principal.organization_id, &record.id)
            .await?;
        if current.lease_token == claimed.lease_token {
            let _ = self.repository.release_observation(&current).await;
        }
        self.repository
            .get(&principal.organization_id, &record.id)
            .await
    }

    async fn complete_cancel_error(
        &self,
        record: &HostedJob,
        error: &HostedJobError,
    ) -> Result<bool, ControlPlaneError> {
        let (confidence, code) = match error {
            HostedJobError::ProviderMissing => (ObservationConfidence::Missing, "provider_missing"),
            HostedJobError::OwnershipConflict => (
                ObservationConfidence::OwnershipConflict,
                "ownership_conflict",
            ),
            HostedJobError::CancellationUnavailable => {
                (ObservationConfidence::Unavailable, "cancel_unavailable")
            }
            _ => (ObservationConfidence::Unavailable, "cancel_unconfirmed"),
        };
        self.repository
            .complete_observation(record, self.now(), None, None, None, confidence, Some(code))
            .await
    }
}

/// Python-compatible helper: `datetime.fromtimestamp(value, timezone.utc)`.
pub fn from_timestamp(value: f64) -> DateTime<Utc> {
    let seconds = value.trunc() as i64;
    let nanos = ((value - value.trunc()) * 1_000_000_000.0).round() as u32;
    Utc.timestamp_opt(seconds, nanos.min(999_999_999))
        .single()
        .unwrap_or_else(Utc::now)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chunking_respects_budget() {
        let text = "a".repeat(100);
        let chunks = chunk_log_text(&text, 48);
        assert!(chunks.len() > 1);
        for chunk in &chunks {
            assert!(python_json_len(chunk) <= 48);
        }
        assert_eq!(chunks.concat(), text);
    }
}
