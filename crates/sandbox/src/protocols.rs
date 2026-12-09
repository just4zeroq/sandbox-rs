//! Protocols implemented by sandbox backend clients and sessions.

use std::collections::BTreeSet;
use std::sync::Arc;

use async_trait::async_trait;

use crate::callbacks::ExternalFunctions;
use crate::exceptions::{SandboxError, constructors};
use crate::types::{
    AppListing, AppStopResult, BackendCapabilities, ExposedPort, FileInfo, ImageBuildSpec,
    ImageInfo, JobSpec, JobStatus, NetworkPolicy, SandboxConfig, SandboxListing, SandboxResult,
    SnapshotInfo, SnapshotKind,
};

/// A live sandbox instance on one backend.
#[async_trait]
pub trait SandboxBackendSession: Send + Sync {
    fn provider_resource_id(&self) -> Option<String> {
        None
    }

    /// The provider SDK's own object. Not portable; backends without one
    /// return `FeatureNotSupportedError`.
    fn native(&self) -> Result<serde_json::Value, SandboxError> {
        Err(constructors::feature(
            "Backend does not expose a provider object",
        ))
    }

    async fn execute_code(&self, code: &str, language: &str)
    -> Result<SandboxResult, SandboxError>;
    async fn execute_command(
        &self,
        command: &str,
        args: Option<&[String]>,
    ) -> Result<SandboxResult, SandboxError>;
    async fn list_files(&self, path: &str) -> Result<Vec<FileInfo>, SandboxError>;
    async fn read_file(&self, path: &str) -> Result<Vec<u8>, SandboxError>;
    async fn write_file(&self, path: &str, content: &[u8]) -> Result<(), SandboxError>;
    async fn upload_file(&self, local_path: &str, remote_path: &str) -> Result<(), SandboxError>;
    async fn download_file(&self, remote_path: &str, local_path: &str) -> Result<(), SandboxError>;
    async fn snapshot(&self, kind: SnapshotKind) -> Result<SnapshotInfo, SandboxError>;
    fn session_state(&self) -> Result<serde_json::Map<String, serde_json::Value>, SandboxError>;
    async fn destroy(&self) -> Result<(), SandboxError>;

    /// Expose a port to the outside. Overridden by backends with
    /// `BackendCapabilities::expose_port`.
    async fn expose_port(&self, _port: i32) -> Result<ExposedPort, SandboxError> {
        Err(constructors::feature(
            "This backend does not support exposing ports",
        ))
    }

    /// Update the outbound network policy.
    async fn set_network(&self, _policy: &NetworkPolicy) -> Result<(), SandboxError> {
        Err(constructors::feature(
            "This backend does not support updating network policy",
        ))
    }

    /// Suspend a running sandbox.
    async fn suspend(&self) -> Result<(), SandboxError> {
        Err(constructors::feature(
            "This backend does not support suspend/wake",
        ))
    }

    /// Wake a suspended sandbox.
    async fn wake(&self) -> Result<(), SandboxError> {
        Err(constructors::feature(
            "This backend does not support suspend/wake",
        ))
    }

    async fn execute_code_with_callbacks(
        &self,
        code: &str,
        language: &str,
        _callbacks: &ExternalFunctions,
    ) -> Result<SandboxResult, SandboxError> {
        let _ = (code, language);
        Err(constructors::feature(
            "external_functions is supported only by local Monty executions",
        ))
    }
}

/// A live sandbox session that can expose a port to the outside.
#[async_trait]
pub trait SandboxPortBackend: Send + Sync {
    async fn expose_port(&self, port: i32) -> Result<ExposedPort, SandboxError>;
}

/// A live sandbox session whose outbound network policy can be updated.
#[async_trait]
pub trait SandboxNetworkBackend: Send + Sync {
    async fn set_network(&self, policy: &NetworkPolicy) -> Result<(), SandboxError>;
}

/// A live sandbox session that can be suspended and woken.
#[async_trait]
pub trait SandboxSuspendBackend: Send + Sync {
    async fn suspend(&self) -> Result<(), SandboxError>;
    async fn wake(&self) -> Result<(), SandboxError>;
}

/// Factory for sandbox sessions on one backend.
#[async_trait]
pub trait SandboxBackendClient: Send + Sync {
    fn capabilities(&self) -> BackendCapabilities;
    fn backend_name(&self) -> &str;

    async fn create(
        &self,
        config: &SandboxConfig,
    ) -> Result<Box<dyn SandboxBackendSession>, SandboxError>;

    async fn resume(
        &self,
        data: &serde_json::Map<String, serde_json::Value>,
    ) -> Result<Box<dyn SandboxBackendSession>, SandboxError>;

    async fn close(&self) -> Result<(), SandboxError> {
        Ok(())
    }

    // Optional provider capabilities. Defaults mirror Python's protocol
    // checks: callers see FeatureNotSupportedError when the backend lacks them.

    async fn list_sandboxes(
        &self,
        _labels: &std::collections::BTreeMap<String, String>,
    ) -> Result<Vec<SandboxListing>, SandboxError> {
        Err(constructors::feature(
            "Backend cannot list sandboxes by label",
        ))
    }

    async fn create_snapshot(
        &self,
        _name: &str,
        _image: Option<&str>,
        _cpu: Option<i32>,
        _memory_mb: Option<i32>,
        _disk_mb: Option<i32>,
        _entrypoint: Option<&[String]>,
        _backend_options: Option<&serde_json::Map<String, serde_json::Value>>,
    ) -> Result<SnapshotInfo, SandboxError> {
        Err(constructors::feature("Backend cannot create snapshots"))
    }

    async fn get_snapshot(&self, _snapshot_id: &str) -> Result<SnapshotInfo, SandboxError> {
        Err(constructors::feature("Backend cannot get snapshots"))
    }

    async fn list_snapshots(&self) -> Result<Vec<SnapshotInfo>, SandboxError> {
        Err(constructors::feature("Backend cannot list snapshots"))
    }

    async fn delete_snapshot(&self, _snapshot_id: &str) -> Result<(), SandboxError> {
        Err(constructors::feature("Backend cannot delete snapshots"))
    }

    async fn stop_app(
        &self,
        _app_name: &str,
        _timeout_secs: f64,
        _allow_default_app: bool,
    ) -> Result<AppStopResult, SandboxError> {
        Err(constructors::feature("Backend has no apps to stop"))
    }

    async fn list_apps(&self, _timeout_secs: f64) -> Result<Vec<AppListing>, SandboxError> {
        Err(constructors::feature("Backend has no apps to list"))
    }

    async fn build_image(&self, _spec: &ImageBuildSpec) -> Result<ImageInfo, SandboxError> {
        Err(constructors::feature("Backend cannot build images"))
    }

    async fn publish_image(
        &self,
        _spec_or_image_id: &str,
        _name: &str,
        _app_name: Option<&str>,
        _enable_output: bool,
    ) -> Result<ImageInfo, SandboxError> {
        Err(constructors::feature("Backend cannot publish images"))
    }

    async fn list_images(&self, _prefix: Option<&str>) -> Result<Vec<ImageInfo>, SandboxError> {
        Err(constructors::feature("Backend cannot list images"))
    }

    async fn control(&self) -> Result<Box<dyn SandboxControl>, SandboxError> {
        Err(constructors::feature(
            "Backend does not support bounded control",
        ))
    }

    async fn submit_job(&self, _spec: &JobSpec) -> Result<String, SandboxError> {
        Err(constructors::feature("Backend does not support jobs"))
    }

    async fn job_status(&self, _job_id: &str) -> Result<JobStatus, SandboxError> {
        Err(constructors::feature("Backend does not support jobs"))
    }

    async fn job_logs(&self, _job_id: &str, _tail: Option<i32>) -> Result<String, SandboxError> {
        Err(constructors::feature("Backend does not support jobs"))
    }

    async fn cancel_job(&self, _job_id: &str) -> Result<JobStatus, SandboxError> {
        Err(constructors::feature("Backend does not support jobs"))
    }
}

pub type BackendClient = Arc<dyn SandboxBackendClient>;

/// A backend client that runs detached jobs natively.
#[async_trait]
pub trait SandboxJobBackend: Send + Sync {
    async fn submit_job(&self, spec: &JobSpec) -> Result<String, SandboxError>;
    async fn job_status(&self, job_id: &str) -> Result<JobStatus, SandboxError>;
    async fn job_logs(&self, job_id: &str, tail: Option<i32>) -> Result<String, SandboxError>;
    async fn cancel_job(&self, job_id: &str) -> Result<JobStatus, SandboxError>;
}

/// A backend client that can list its running sandboxes by label.
#[async_trait]
pub trait SandboxListingBackend: Send + Sync {
    async fn list_sandboxes(
        &self,
        labels: &std::collections::BTreeMap<String, String>,
    ) -> Result<Vec<SandboxListing>, SandboxError>;
}

/// A backend client that can list and delete its saved snapshots.
#[async_trait]
pub trait SandboxSnapshotBackend: Send + Sync {
    async fn list_snapshots(&self) -> Result<Vec<SnapshotInfo>, SandboxError>;
    async fn delete_snapshot(&self, snapshot_id: &str) -> Result<(), SandboxError>;
}

/// A backend client supporting full snapshot CRUD.
#[async_trait]
pub trait SandboxSnapshotManagementBackend: SandboxSnapshotBackend {
    async fn create_snapshot(
        &self,
        name: &str,
        image: Option<&str>,
        cpu: Option<i32>,
        memory_mb: Option<i32>,
        disk_mb: Option<i32>,
        entrypoint: Option<&[String]>,
        backend_options: Option<&serde_json::Map<String, serde_json::Value>>,
    ) -> Result<SnapshotInfo, SandboxError>;
    async fn get_snapshot(&self, snapshot_id: &str) -> Result<SnapshotInfo, SandboxError>;
}

/// A backend client whose sandboxes are grouped into named apps (Modal).
#[async_trait]
pub trait SandboxAppBackend: Send + Sync {
    async fn stop_app(
        &self,
        app_name: &str,
        timeout_secs: f64,
        allow_default_app: bool,
    ) -> Result<AppStopResult, SandboxError>;
    async fn list_apps(&self, timeout_secs: f64) -> Result<Vec<AppListing>, SandboxError>;
}

/// A backend client that can build, publish, and list provider images.
#[async_trait]
pub trait SandboxImageBackend: Send + Sync {
    async fn build_image(&self, spec: &ImageBuildSpec) -> Result<ImageInfo, SandboxError>;
    async fn publish_image(
        &self,
        spec_or_image_id: &str,
        name: &str,
        app_name: Option<&str>,
        enable_output: bool,
    ) -> Result<ImageInfo, SandboxError>;
    async fn list_images(&self, prefix: Option<&str>) -> Result<Vec<ImageInfo>, SandboxError>;
}

/// Synchronous bounded control plane for direct sandbox operations.
#[async_trait]
pub trait SandboxControl: Send + Sync {
    async fn read_file(
        &self,
        sandbox_id: &str,
        path: &str,
        timeout: f64,
    ) -> Result<Vec<u8>, SandboxError>;
    async fn write_file(
        &self,
        sandbox_id: &str,
        path: &str,
        data: &[u8],
        timeout: f64,
    ) -> Result<(), SandboxError>;
    async fn list_files(
        &self,
        sandbox_id: &str,
        path: &str,
        timeout: f64,
    ) -> Result<Vec<String>, SandboxError>;
    async fn execute_command(
        &self,
        sandbox_id: &str,
        command: &str,
        args: Option<&[String]>,
        timeout: f64,
        capture_output: bool,
        wait: bool,
    ) -> Result<SandboxResult, SandboxError>;
    async fn terminate(
        &self,
        sandbox_id: &str,
        timeout: f64,
        wait: bool,
    ) -> Result<(), SandboxError>;
    async fn poll(&self, sandbox_id: &str, timeout: f64) -> Result<Option<i32>, SandboxError>;
    async fn is_scheduled(
        &self,
        sandbox_id: &str,
        timeout: f64,
        probe_timeout: f64,
    ) -> Result<Option<bool>, SandboxError>;
}

/// Rust is async-native, so the async control protocol is the same object.
pub trait AsyncSandboxControl: SandboxControl {}
impl<T: SandboxControl + ?Sized> AsyncSandboxControl for T {}

const LEGACY_IMAGE_BACKENDS: &[&str] = &["docker", "daytona", "modal", "tensorlake", "kubernetes"];
const LEGACY_RESOURCE_USAGE_BACKENDS: &[&str] = &[
    "docker",
    "daytona",
    "e2b",
    "modal",
    "runpod",
    "tensorlake",
    "boxd",
    "kubernetes",
    "maritime",
];

/// Return the `BackendCapabilities` for a backend client, falling back to
/// legacy attribute-based detection for third-party backends.
pub fn get_backend_capabilities(
    client: Option<&dyn SandboxBackendClient>,
    backend: Option<&str>,
) -> BackendCapabilities {
    match client {
        Some(client) => client.capabilities(),
        None => {
            let normalized = backend.map(|b| b.trim().to_lowercase());
            BackendCapabilities::builder()
                .resource_usage(
                    normalized
                        .as_deref()
                        .is_some_and(|b| LEGACY_RESOURCE_USAGE_BACKENDS.contains(&b)),
                )
                .image_based(
                    normalized
                        .as_deref()
                        .is_some_and(|b| LEGACY_IMAGE_BACKENDS.contains(&b)),
                )
                .build()
        }
    }
}

/// Capability sets for third-party backends that expose legacy attributes.
pub fn capabilities_from_legacy(
    supports_commands: bool,
    supports_cpu_limits: bool,
    supports_dockerfile: bool,
    supports_sessions: bool,
    supports_directory_transfer: bool,
    network_modes: BTreeSet<String>,
    network_option_keys: BTreeSet<String>,
    snapshot_kinds: BTreeSet<String>,
    backend: Option<&str>,
) -> BackendCapabilities {
    let normalized = backend.map(|b| b.trim().to_lowercase());
    BackendCapabilities::builder()
        .commands(supports_commands)
        .cpu_limits(supports_cpu_limits)
        .dockerfile(supports_dockerfile)
        .sessions(supports_sessions)
        .directory_transfer(supports_directory_transfer)
        .network_modes(network_modes)
        .network_option_keys(network_option_keys)
        .snapshot_kinds(snapshot_kinds)
        .resource_usage(
            normalized
                .as_deref()
                .is_some_and(|b| LEGACY_RESOURCE_USAGE_BACKENDS.contains(&b)),
        )
        .image_based(
            normalized
                .as_deref()
                .is_some_and(|b| LEGACY_IMAGE_BACKENDS.contains(&b)),
        )
        .build()
}
