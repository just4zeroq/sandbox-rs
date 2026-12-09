//! Universal sandbox interface for code and agents across sandbox providers.
//!
//! Rust port of `bespokelabs-sandbox`. One API for code and agents across
//! Local, Safehouse, Docker, Ray, Daytona, Tensorlake, Modal, RunPod, E2B,
//! Novita, boxd, Maritime, Kubernetes and GCP Batch backends.

pub mod callbacks;
pub mod exceptions;
pub mod presets;
pub mod pricing;
pub mod protocols;
pub mod remote;
pub mod remote_jobs;
pub mod telemetry;
pub mod types;

pub mod _agent_runtime;
pub mod _jobs;
pub mod _transfer;
pub mod _usage;
pub mod agents;
pub mod aio;
pub mod backends;
pub mod sandbox;
pub mod workspace;

pub use agents::{
    AgentContext, AgentRunner, AgentSandbox, AgentSession, AgentSpec, AgentSpecKind,
    InsideAgentSpec, OutsideAgentSpec,
};
pub use aio::{AsyncSandbox, AsyncSandboxClient};
pub use callbacks::{
    Callback, CallbackScope, ExternalFunctions, FunctionCall, HostCallback, is_valid_identifier,
};
pub use exceptions::{
    ErrorCode, ErrorKind, ErrorOutcome, SandboxError, constructors as error_constructors,
};
pub use presets::{SandboxPreset, get_preset, register_preset};
pub use remote::{
    RemoteAgentRunResult, RemoteSandbox, RemoteSandboxClient, RemoteSandboxError,
    RemoteSandboxResult,
};
pub use remote_jobs::{
    RemoteJobClient, RemoteJobResult, RemoteJobStatus, RemoteJobTaskFailure, RemoteJobTasks,
};
pub use sandbox::{Sandbox, SandboxClient, SandboxOptions};
pub use types::{
    AgentRunResult, BackendCapabilities, FileInfo, JobSpec, JobState, JobStatus, NetworkMode,
    NetworkPolicy, SandboxConfig, SandboxResult, SandboxSessionState, SnapshotInfo, SnapshotKind,
    Usage,
};
pub use workspace::{File, GitRepo, LocalDir, LocalFile, Manifest, WorkspaceEntry};

// These modules are added as the port progresses.
// pub mod authority;
// pub mod common;
// pub mod control_plane;
// pub mod jobs;
// pub mod sandboxes;

pub type JobClient = RemoteJobClient;
pub type RemoteJobError = RemoteSandboxError;
