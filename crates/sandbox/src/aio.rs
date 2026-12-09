//! Async sandbox and sandbox-client APIs.
//!
//! The Rust SDK is async-native, so `AsyncSandbox` and `AsyncSandboxClient`
//! are thin adapters over `Sandbox` and `SandboxClient` that preserve the
//! Python API names for callers porting code.

use std::collections::BTreeMap;

use crate::callbacks::ExternalFunctions;
use crate::exceptions::SandboxError;
use crate::sandbox::{Sandbox, SandboxClient, SandboxOptions};
use crate::types::{
    AppListing, AppStopResult, ImageBuildSpec, ImageInfo, JobSpec, JobStatus, SandboxListing,
    SandboxResult, SandboxSessionState, SnapshotInfo,
};

/// Async wrapper around `Sandbox`. All methods are async in the Rust SDK.
pub struct AsyncSandbox {
    inner: Sandbox,
}

impl AsyncSandbox {
    pub fn new(sandbox: Sandbox) -> Self {
        Self { inner: sandbox }
    }

    pub async fn create(backend: &str, options: SandboxOptions) -> Result<Self, SandboxError> {
        Ok(Self::new(Sandbox::create(backend, options).await?))
    }

    pub async fn resume(state: &SandboxSessionState) -> Result<Self, SandboxError> {
        Ok(Self::new(Sandbox::resume(state).await?))
    }

    pub fn inner(&self) -> &Sandbox {
        &self.inner
    }

    pub async fn execute_code_with_callbacks(
        &self,
        code: &str,
        language: &str,
        callbacks: &ExternalFunctions,
    ) -> Result<SandboxResult, SandboxError> {
        self.inner
            .execute_code_with_callbacks(code, language, callbacks)
            .await
    }

    pub async fn destroy(&self) -> Result<(), SandboxError> {
        self.inner.destroy().await
    }

    pub async fn aclose(&self) -> Result<(), SandboxError> {
        self.destroy().await
    }
}

/// Async wrapper around `SandboxClient`.
pub struct AsyncSandboxClient {
    inner: SandboxClient,
}

impl AsyncSandboxClient {
    pub fn new(backend: &str) -> Result<Self, SandboxError> {
        Ok(Self {
            inner: SandboxClient::new(backend)?,
        })
    }

    pub fn from_client(client: SandboxClient) -> Self {
        Self { inner: client }
    }

    pub fn backend_name(&self) -> &str {
        self.inner.backend_name()
    }

    pub async fn create(&self, options: SandboxOptions) -> Result<AsyncSandbox, SandboxError> {
        Ok(AsyncSandbox::new(self.inner.create(options).await?))
    }

    pub async fn resume(&self, state: &SandboxSessionState) -> Result<AsyncSandbox, SandboxError> {
        Ok(AsyncSandbox::new(self.inner.resume(state).await?))
    }

    pub async fn aclose(&self) -> Result<(), SandboxError> {
        self.inner.close().await
    }

    pub async fn list_sandboxes(
        &self,
        labels: &BTreeMap<String, String>,
    ) -> Result<Vec<SandboxListing>, SandboxError> {
        self.inner.list_sandboxes(labels).await
    }

    pub async fn create_snapshot(
        &self,
        name: &str,
        image: Option<&str>,
        cpu: Option<i32>,
        memory_mb: Option<i32>,
        disk_mb: Option<i32>,
        entrypoint: Option<&[String]>,
        backend_options: Option<&serde_json::Map<String, serde_json::Value>>,
    ) -> Result<SnapshotInfo, SandboxError> {
        self.inner
            .create_snapshot(
                name,
                image,
                cpu,
                memory_mb,
                disk_mb,
                entrypoint,
                backend_options,
            )
            .await
    }

    pub async fn get_snapshot(&self, id: &str) -> Result<SnapshotInfo, SandboxError> {
        self.inner.get_snapshot(id).await
    }

    pub async fn list_snapshots(&self) -> Result<Vec<SnapshotInfo>, SandboxError> {
        self.inner.list_snapshots().await
    }

    pub async fn delete_snapshot(&self, id: &str) -> Result<(), SandboxError> {
        self.inner.delete_snapshot(id).await
    }

    pub async fn stop_app(
        &self,
        name: &str,
        timeout_secs: f64,
        allow_default_app: bool,
    ) -> Result<AppStopResult, SandboxError> {
        self.inner
            .stop_app(name, timeout_secs, allow_default_app)
            .await
    }

    pub async fn list_apps(&self, timeout_secs: f64) -> Result<Vec<AppListing>, SandboxError> {
        self.inner.list_apps(timeout_secs).await
    }

    pub async fn build_image(&self, spec: &ImageBuildSpec) -> Result<ImageInfo, SandboxError> {
        self.inner.build_image(spec).await
    }

    pub async fn publish_image(
        &self,
        spec_or_id: &str,
        name: &str,
        app_name: Option<&str>,
        enable_output: bool,
    ) -> Result<ImageInfo, SandboxError> {
        self.inner
            .publish_image(spec_or_id, name, app_name, enable_output)
            .await
    }

    pub async fn list_images(&self, prefix: Option<&str>) -> Result<Vec<ImageInfo>, SandboxError> {
        self.inner.list_images(prefix).await
    }

    pub async fn control(&self) -> Result<Box<dyn crate::protocols::SandboxControl>, SandboxError> {
        self.inner.control().await
    }

    pub async fn submit_job(&self, spec: &JobSpec) -> Result<String, SandboxError> {
        self.inner.submit_job(spec).await
    }

    pub async fn job_status(&self, id: &str) -> Result<JobStatus, SandboxError> {
        self.inner.job_status(id).await
    }

    pub async fn job_logs(&self, id: &str, tail: Option<i32>) -> Result<String, SandboxError> {
        self.inner.job_logs(id, tail).await
    }

    pub async fn cancel_job(&self, id: &str) -> Result<JobStatus, SandboxError> {
        self.inner.cancel_job(id).await
    }

    pub async fn wait_job(
        &self,
        id: &str,
        timeout_secs: Option<f64>,
        poll_secs: f64,
        on_poll: Option<std::sync::Arc<dyn Fn(&JobStatus) + Send + Sync>>,
    ) -> Result<JobStatus, SandboxError> {
        self.inner
            .wait_job(id, timeout_secs, poll_secs, on_poll)
            .await
    }
}
