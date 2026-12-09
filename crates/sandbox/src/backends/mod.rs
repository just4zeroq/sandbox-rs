//! Sandbox backend adapters.

pub mod _prelude;
pub mod cloud;
pub mod docker;
pub mod local;
pub mod local_family;

use std::sync::Arc;

use crate::exceptions::{SandboxError, constructors};
use crate::protocols::BackendClient;

/// All built-in backend names, in the same order as the Python registry.
pub const BACKENDS: &[&str] = &[
    "local",
    "safehouse",
    "docker",
    "ray",
    "monty",
    "daytona",
    "tensorlake",
    "modal",
    "runpod",
    "e2b",
    "novita",
    "boxd",
    "maritime",
    "gcp_batch",
    "kubernetes",
];

/// Build a backend client by name.
pub fn create_backend_client(backend: &str) -> Result<BackendClient, SandboxError> {
    let name = backend.trim().to_lowercase();
    let client: BackendClient = match name.as_str() {
        "local" => Arc::new(local::LocalClient::new()),
        "safehouse" => Arc::new(local_family::SafehouseClient::new()),
        "ray" => Arc::new(local_family::RayClient::new()),
        "monty" => Arc::new(local_family::MontyClient::new()),
        "docker" => Arc::new(docker::DockerClient::new()),
        name if cloud::provider_for(name).is_some() => Arc::new(cloud::CloudClient::new(name)?),
        _ => {
            return Err(constructors::config(format!(
                "Unknown backend '{name}'. Choose from: {}",
                BACKENDS.join(", ")
            ))
            .context("backend", name));
        }
    };
    Ok(client)
}

/// Whether a name is a registered built-in backend.
pub fn is_backend(name: &str) -> bool {
    BACKENDS.contains(&name.trim().to_lowercase().as_str())
}
