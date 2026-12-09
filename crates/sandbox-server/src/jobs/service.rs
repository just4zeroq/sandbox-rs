//! Hosted-jobs service layer.

use std::collections::BTreeMap;
use std::sync::Arc;

use chrono::Utc;
use sandbox::types::{JobSpec, JobState};
use serde_json::{Value, json};

use crate::authority::errors::ControlPlaneError;
use crate::authority::interfaces::AuthorityStore;
use crate::authority::models::{AuditEvent, Principal, Scope};
use crate::jobs::models::{
    JobRecord, JobResult, bounded_log_text, bounded_tail, validate_reserved_options,
};
use crate::jobs::store::JobStore;

pub struct JobService {
    pub store: JobStore,
    pub authority: Arc<dyn AuthorityStore>,
}

impl JobService {
    pub fn new(store: JobStore, authority: Arc<dyn AuthorityStore>) -> Self {
        Self { store, authority }
    }

    async fn audit(&self, principal: &Principal, action: &str, job_id: &str) {
        let _ = self
            .authority
            .record_audit(AuditEvent {
                organization_id: principal.organization_id.clone(),
                action: action.to_string(),
                outcome: "success".to_string(),
                api_key_id: principal.api_key_id.clone(),
                session_id: None,
                resource_type: Some("job".to_string()),
                resource_id: Some(job_id.to_string()),
                details: json!({}),
                created_at: Utc::now(),
            })
            .await;
    }

    pub async fn submit(
        &self,
        principal: &Principal,
        spec: &JobSpec,
        idempotency_key: Option<&str>,
        labels: Option<&BTreeMap<String, String>>,
        backend: Option<&str>,
    ) -> Result<JobRecord, ControlPlaneError> {
        if !principal.allows(Scope::JobsWrite) && !principal.allows(Scope::Admin) {
            return Err(ControlPlaneError::new(
                403,
                "forbidden",
                "Missing jobs:write scope",
            ));
        }
        spec.validate()
            .map_err(|e| ControlPlaneError::new(400, "invalid_job", e.message))?;
        let options: BTreeMap<String, Value> = spec
            .backend_options
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        validate_reserved_options(&options)
            .map_err(|message| ControlPlaneError::new(400, "reserved_option", message))?;

        if let Some(key) = idempotency_key {
            if let Some(existing) = self
                .store
                .find_by_idempotency(&principal.organization_id, key)
                .await?
            {
                return Ok(existing);
            }
        }

        let now = Utc::now().to_rfc3339();
        let job = JobRecord {
            job_id: JobStore::new_job_id().await,
            organization_id: principal.organization_id.clone(),
            backend: backend.unwrap_or("local").to_string(),
            state: JobState::Pending,
            spec: serde_json::to_value(spec).unwrap_or_default(),
            request: json!({}),
            provider_job_id: None,
            idempotency_key: idempotency_key.map(String::from),
            labels: labels.cloned().unwrap_or_default(),
            exit_code: None,
            reason: None,
            tasks: None,
            created_at: now.clone(),
            updated_at: now,
            started_at: None,
            finished_at: None,
            version: 1,
            details: json!({}),
        };
        self.store.insert(&job).await?;
        self.audit(principal, "job.submit", &job.job_id).await;
        Ok(job)
    }

    pub async fn get(
        &self,
        principal: &Principal,
        job_id: &str,
    ) -> Result<JobRecord, ControlPlaneError> {
        self.store
            .get(&principal.organization_id, job_id)
            .await?
            .ok_or_else(|| ControlPlaneError::new(404, "not_found", "Job not found"))
    }

    pub async fn list(
        &self,
        principal: &Principal,
        limit: i32,
    ) -> Result<Vec<JobRecord>, ControlPlaneError> {
        self.store.list(&principal.organization_id, limit).await
    }

    pub async fn result(
        &self,
        principal: &Principal,
        job_id: &str,
    ) -> Result<Option<JobResult>, ControlPlaneError> {
        let job = self.get(principal, job_id).await?;
        if !job.state.is_terminal() {
            return Ok(None);
        }
        Ok(Some(JobResult {
            job_id: job.job_id,
            stdout: String::new(),
            stderr: String::new(),
            exit_code: job.exit_code,
            usage: None,
            artifacts: Vec::new(),
            tasks: job.tasks,
        }))
    }

    pub async fn logs(
        &self,
        principal: &Principal,
        job_id: &str,
        tail: Option<i32>,
    ) -> Result<String, ControlPlaneError> {
        let tail =
            bounded_tail(tail).map_err(|m| ControlPlaneError::new(400, "invalid_tail", m))?;
        let text = self
            .store
            .logs(&principal.organization_id, job_id, tail)
            .await?;
        Ok(bounded_log_text(&text))
    }

    pub async fn append_logs(
        &self,
        principal: &Principal,
        job_id: &str,
        text: &str,
    ) -> Result<(), ControlPlaneError> {
        self.store
            .append_logs(&principal.organization_id, job_id, text)
            .await
    }

    pub async fn cancel(
        &self,
        principal: &Principal,
        job_id: &str,
    ) -> Result<JobRecord, ControlPlaneError> {
        let mut job = self.get(principal, job_id).await?;
        if job.state.is_terminal() {
            return Ok(job);
        }
        job.state = JobState::Cancelled;
        job.reason = Some("cancelled".into());
        job.finished_at = Some(Utc::now().to_rfc3339());
        job.updated_at = Utc::now().to_rfc3339();
        job.version += 1;
        self.store
            .update(&principal.organization_id, job_id, &job)
            .await?;
        self.audit(principal, "job.cancel", job_id).await;
        Ok(job)
    }

    pub async fn transition(
        &self,
        principal: &Principal,
        job_id: &str,
        state: JobState,
        reason: Option<&str>,
        exit_code: Option<i32>,
    ) -> Result<JobRecord, ControlPlaneError> {
        let mut job = self.get(principal, job_id).await?;
        job.state = state;
        job.reason = reason.map(String::from);
        job.exit_code = exit_code;
        job.updated_at = Utc::now().to_rfc3339();
        if state == JobState::Running && job.started_at.is_none() {
            job.started_at = Some(job.updated_at.clone());
        }
        if state.is_terminal() {
            job.finished_at = Some(job.updated_at.clone());
        }
        job.version += 1;
        self.store
            .update(&principal.organization_id, job_id, &job)
            .await?;
        Ok(job)
    }
}
