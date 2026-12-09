//! Hosted-jobs HTTP API.

use std::collections::BTreeMap;
use std::sync::Arc;

use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::authority::errors::ControlPlaneError;
use crate::authority::models::Principal;
use crate::common::http::{add_security_headers, bearer, control_plane_error_response};
use crate::jobs::models::{DEFAULT_LIST_LIMIT, MAX_LIST_LIMIT};
use crate::jobs::service::JobService;

#[derive(Clone)]
pub struct ApiState {
    pub service: Arc<JobService>,
}

#[derive(Debug, Deserialize)]
pub struct ListQuery {
    #[serde(default)]
    pub limit: Option<i32>,
    #[serde(default)]
    pub labels: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct WaitQuery {
    #[serde(default = "default_wait")]
    pub timeout_secs: f64,
    #[serde(default = "default_poll")]
    pub poll_secs: f64,
}

fn default_wait() -> f64 {
    60.0
}
fn default_poll() -> f64 {
    1.0
}

#[derive(Debug, Deserialize)]
pub struct LogsQuery {
    #[serde(default)]
    pub tail: Option<i32>,
}

pub fn router(service: Arc<JobService>) -> Router {
    let state = ApiState { service };
    Router::new()
        .route("/v1/jobs", post(submit).get(list))
        .route("/v1/jobs/find", get(find))
        .route("/v1/jobs/{job_id}/wait", get(wait))
        .route("/v1/jobs/{job_id}/logs/stream", get(stream_logs))
        .route("/v1/jobs/{job_id}/result", get(result))
        .route("/v1/jobs/{job_id}/logs", get(logs))
        .route("/v1/jobs/{job_id}/cancel", post(cancel))
        .route("/v1/jobs/{job_id}", get(status))
        .with_state(state)
}

async fn principal(headers: &HeaderMap, state: &ApiState) -> Result<Principal, Response> {
    let token = bearer(headers).ok_or_else(|| {
        (
            StatusCode::UNAUTHORIZED,
            Json(json!({"code": "authentication_required", "message": "Bearer token required"})),
        )
            .into_response()
    })?;
    state
        .service
        .authority
        .authenticate(token)
        .await
        .map_err(|err| control_plane_error_response(&err))
}

fn ok(value: Value) -> Response {
    add_security_headers(Json(value).into_response())
}
fn error(err: ControlPlaneError) -> Response {
    add_security_headers(control_plane_error_response(&err))
}

async fn submit(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    let p = match principal(&headers, &state).await {
        Ok(p) => p,
        Err(e) => return e,
    };
    let spec: sandbox::types::JobSpec = match serde_json::from_value(body.clone()) {
        Ok(s) => s,
        Err(e) => return error(ControlPlaneError::new(400, "invalid_job", e.to_string())),
    };
    let idempotency_key = headers.get("idempotency-key").and_then(|v| v.to_str().ok());
    let labels: BTreeMap<String, String> = body
        .get("labels")
        .and_then(Value::as_object)
        .map(|obj| {
            obj.iter()
                .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string())))
                .collect()
        })
        .unwrap_or_default();
    match state
        .service
        .submit(
            &p,
            &spec,
            idempotency_key,
            Some(&labels),
            body.get("backend").and_then(Value::as_str),
        )
        .await
    {
        Ok(job) => add_security_headers((StatusCode::ACCEPTED, Json(json!(job))).into_response()),
        Err(e) => error(e),
    }
}

async fn list(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Query(query): Query<ListQuery>,
) -> Response {
    let p = match principal(&headers, &state).await {
        Ok(p) => p,
        Err(e) => return e,
    };
    let limit = query
        .limit
        .unwrap_or(DEFAULT_LIST_LIMIT)
        .clamp(1, MAX_LIST_LIMIT);
    match state.service.list(&p, limit).await {
        Ok(jobs) => ok(json!({"jobs": jobs, "limit": limit})),
        Err(e) => error(e),
    }
}

async fn find(State(state): State<ApiState>, headers: HeaderMap) -> Response {
    let p = match principal(&headers, &state).await {
        Ok(p) => p,
        Err(e) => return e,
    };
    let Some(key) = headers.get("idempotency-key").and_then(|v| v.to_str().ok()) else {
        return error(ControlPlaneError::new(
            400,
            "missing_idempotency_key",
            "Idempotency-Key header required",
        ));
    };
    match state
        .service
        .store
        .find_by_idempotency(&p.organization_id, key)
        .await
    {
        Ok(Some(job)) => ok(json!(job)),
        Ok(None) => ok(Value::Null),
        Err(e) => error(e),
    }
}

async fn status(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Path(job_id): Path<String>,
) -> Response {
    let p = match principal(&headers, &state).await {
        Ok(p) => p,
        Err(e) => return e,
    };
    match state.service.get(&p, &job_id).await {
        Ok(job) => ok(json!(job)),
        Err(e) => error(e),
    }
}

async fn result(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Path(job_id): Path<String>,
) -> Response {
    let p = match principal(&headers, &state).await {
        Ok(p) => p,
        Err(e) => return e,
    };
    match state.service.result(&p, &job_id).await {
        Ok(r) => ok(json!(r)),
        Err(e) => error(e),
    }
}

async fn logs(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Path(job_id): Path<String>,
    Query(query): Query<LogsQuery>,
) -> Response {
    let p = match principal(&headers, &state).await {
        Ok(p) => p,
        Err(e) => return e,
    };
    match state.service.logs(&p, &job_id, query.tail).await {
        Ok(text) => ok(json!({"logs": text, "job_id": job_id})),
        Err(e) => error(e),
    }
}

async fn stream_logs(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Path(job_id): Path<String>,
    Query(query): Query<LogsQuery>,
) -> Response {
    logs(State(state), headers, Path(job_id), Query(query)).await
}

async fn wait(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Path(job_id): Path<String>,
    Query(query): Query<WaitQuery>,
) -> Response {
    let p = match principal(&headers, &state).await {
        Ok(p) => p,
        Err(e) => return e,
    };
    let start = std::time::Instant::now();
    loop {
        let job = match state.service.get(&p, &job_id).await {
            Ok(j) => j,
            Err(e) => return error(e),
        };
        if job.state.is_terminal() {
            return ok(json!(job));
        }
        if start.elapsed().as_secs_f64() >= query.timeout_secs {
            return error(ControlPlaneError::new(
                408,
                "wait_timeout",
                "Timed out waiting for job",
            ));
        }
        tokio::time::sleep(std::time::Duration::from_secs_f64(query.poll_secs.max(0.1))).await;
    }
}

async fn cancel(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Path(job_id): Path<String>,
) -> Response {
    let p = match principal(&headers, &state).await {
        Ok(p) => p,
        Err(e) => return e,
    };
    match state.service.cancel(&p, &job_id).await {
        Ok(job) => ok(json!(job)),
        Err(e) => error(e),
    }
}
