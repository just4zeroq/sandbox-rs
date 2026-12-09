//! Storage interfaces the hosted-job path depends on.

use async_trait::async_trait;
use serde_json::Value;

use crate::authority::errors::ControlPlaneError;

use super::models::{HostedJob, JobBinding, JobPhase, JobPlacement, ObservationConfidence};

pub type Cursor = (f64, String);

/// Durable hosted-job rows with compare-and-swap transitions.
///
/// Every mutating method takes the caller's snapshot and applies only if the
/// stored row still matches its version, lease, UID, binding, and phase.
#[async_trait]
pub trait JobRepository: Send + Sync {
    fn digest(&self, domain: &str, value: &Value) -> Result<String, ControlPlaneError>;

    async fn get(
        &self,
        organization_id: &str,
        job_id: &str,
    ) -> Result<HostedJob, ControlPlaneError>;

    /// Return the job this organization reserved under `key`.
    async fn find(&self, organization_id: &str, key: &str) -> Result<HostedJob, ControlPlaneError>;

    /// Return a keyset-paginated page of durable jobs, newest first.
    async fn list(
        &self,
        organization_id: &str,
        phase: Option<JobPhase>,
        state: Option<&str>,
        backend: Option<&str>,
        limit: i32,
        cursor: Option<Cursor>,
    ) -> Result<(Vec<HostedJob>, Option<Cursor>), ControlPlaneError>;

    /// Return the one job for this key, or conflict on another request.
    async fn reserve(
        &self,
        organization_id: &str,
        key: &str,
        fingerprint: &str,
        binding: &JobBinding,
        resource_name: &str,
        marker: &str,
    ) -> Result<HostedJob, ControlPlaneError>;

    /// Authorize the one dispatch, moving the job to `placement` if given.
    async fn start_dispatch(
        &self,
        record: &HostedJob,
        now: f64,
        duration: f64,
        placement: Option<&JobPlacement>,
        deadline: Option<f64>,
    ) -> Result<bool, ControlPlaneError>;

    async fn request_cancel(
        &self,
        organization_id: &str,
        job_id: &str,
    ) -> Result<HostedJob, ControlPlaneError>;

    async fn claim_observation(
        &self,
        record: &HostedJob,
        now: f64,
        duration: f64,
    ) -> Result<Option<HostedJob>, ControlPlaneError>;

    async fn dispatch_unconfirmed(
        &self,
        organization_id: &str,
        job_id: &str,
    ) -> Result<(), ControlPlaneError>;

    async fn complete_observation(
        &self,
        record: &HostedJob,
        now: f64,
        uid: Option<&str>,
        state: Option<&str>,
        result: Option<&Value>,
        confidence: ObservationConfidence,
        error_code: Option<&str>,
    ) -> Result<bool, ControlPlaneError>;

    async fn release_observation(&self, record: &HostedJob) -> Result<bool, ControlPlaneError>;

    /// Lease one dispatched, unfinished job that is due for a sweep.
    async fn claim_stale(
        &self,
        now: f64,
        stale_before: f64,
        duration: f64,
    ) -> Result<Option<HostedJob>, ControlPlaneError>;
}
