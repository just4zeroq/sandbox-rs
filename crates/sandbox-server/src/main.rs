//! Self-hosted sandbox control plane and hosted-jobs service.
//!
//! Configuration comes from the environment; see `control_plane::cli`.

mod authority;
mod common;
mod control_plane;
mod jobs;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();
    control_plane::cli::main().await
}
