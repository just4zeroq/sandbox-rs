//! Hosted-job provider adapters.

use std::sync::Arc;

use async_trait::async_trait;
use sandbox::exceptions::SandboxError;
use sandbox::types::{JobSpec, JobStatus};

pub mod gcp_batch;
pub mod gcp_batch_client;
pub mod kubernetes;
pub mod kubernetes_client;

pub use gcp_batch::{GcpBatchHostedAdapter, RegionCandidate};
pub use gcp_batch_client::GcpBatchJobClient;
pub use kubernetes::KubernetesHostedJobAdapter;
pub use kubernetes_client::KubernetesJobClient;

/// The native job client operations a hosted adapter may use.
#[async_trait]
pub trait HostedJobClient: Send + Sync {
    async fn submit_job(&self, spec: &JobSpec) -> Result<String, SandboxError>;
    async fn job_status(&self, job_id: &str) -> Result<JobStatus, SandboxError>;
    async fn job_logs(&self, job_id: &str, tail: Option<i32>) -> Result<String, SandboxError>;
    async fn cancel_job(&self, job_id: &str, uid: Option<&str>) -> Result<JobStatus, SandboxError>;
}

pub type ClientFactory = Arc<dyn Fn() -> Arc<dyn HostedJobClient> + Send + Sync>;

pub fn adapter_names() -> Vec<&'static str> {
    vec!["gcp_batch", "kubernetes"]
}
