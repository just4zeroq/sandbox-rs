//! Jobs-only HTTP application: the hosted-job routes and nothing else.
//!
//! The app holds no state of its own, so several instances can serve one
//! database. It builds no sandbox control plane, mounts no dashboard, and
//! exposes no organization or key administration. Its only background task is
//! the job sweeper, and only when the host sets `sweep_interval_secs`.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use axum::extract::State;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use serde_json::json;

use crate::authority::interfaces::AuthorityStore;

use super::api::{HostedJobConfiguration, create_app as create_jobs_app};
use super::interfaces::JobRepository;

const READINESS_PROBE_ID: &str = "readiness-probe";

pub type ReadinessCheck =
    Arc<dyn Fn() -> Pin<Box<dyn Future<Output = Result<(), String>> + Send>> + Send + Sync>;

pub struct JobAppOptions {
    pub readiness_check: Option<ReadinessCheck>,
    pub readiness_timeout_secs: f64,
    /// A positive interval runs `sweep_once` that often while up.
    pub sweep_interval_secs: f64,
    pub sweep_stale_after_secs: f64,
    pub sweep_limit: i32,
}

impl Default for JobAppOptions {
    fn default() -> Self {
        Self {
            readiness_check: None,
            readiness_timeout_secs: 5.0,
            sweep_interval_secs: 0.0,
            sweep_stale_after_secs: 60.0,
            sweep_limit: 100,
        }
    }
}

#[derive(Clone)]
struct HealthState {
    readiness_check: ReadinessCheck,
    readiness_timeout_secs: f64,
}

/// Create the hosted-jobs API over caller-owned stores.
///
/// `repository` must be built with `hosted_job_hmac(configuration.hmac_secret)`
/// on the database `authority` uses. `readiness_check` replaces the default
/// database round trip behind `/readyz`; it must error when not ready.
pub fn create_job_app(
    authority: Arc<dyn AuthorityStore>,
    repository: Arc<dyn JobRepository>,
    configuration: HostedJobConfiguration,
    options: JobAppOptions,
) -> Result<Router, String> {
    configuration.validate()?;
    let (jobs, service) = create_jobs_app(
        Arc::clone(&authority),
        Arc::clone(&repository),
        configuration,
    )?;
    if options.sweep_interval_secs > 0.0 {
        service.start_sweeper(
            options.sweep_interval_secs,
            options.sweep_stale_after_secs,
            options.sweep_limit,
        )?;
    }
    let readiness: ReadinessCheck = match options.readiness_check {
        Some(check) => check,
        None => {
            let repo = Arc::clone(&repository);
            Arc::new(move || {
                let repo = Arc::clone(&repo);
                Box::pin(async move {
                    // The storage protocol has no ping; a lookup that cannot
                    // match still proves a connection was obtained.
                    match repo.get(READINESS_PROBE_ID, READINESS_PROBE_ID).await {
                        Ok(_) => Ok(()),
                        Err(error) if error.status == 404 => Ok(()),
                        Err(error) => Err(error.message),
                    }
                })
            })
        }
    };
    let health_state = HealthState {
        readiness_check: readiness,
        readiness_timeout_secs: options.readiness_timeout_secs,
    };
    Ok(jobs.merge(
        Router::new()
            .route("/healthz", get(health))
            .route("/readyz", get(ready))
            .with_state(health_state),
    ))
}

async fn health() -> Json<serde_json::Value> {
    Json(json!({"status": "ok"}))
}

async fn ready(State(state): State<HealthState>) -> Response {
    let timeout = std::time::Duration::from_secs_f64(state.readiness_timeout_secs.max(0.001));
    let check = (state.readiness_check)();
    match tokio::time::timeout(timeout, check).await {
        Ok(Ok(())) => {
            (axum::http::StatusCode::OK, Json(json!({"status": "ready"}))).into_response()
        }
        _ => (
            axum::http::StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({"status": "unavailable"})),
        )
            .into_response(),
    }
}
