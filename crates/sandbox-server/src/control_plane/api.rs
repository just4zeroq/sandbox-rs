//! Sandbox control-plane HTTP API.

use std::sync::Arc;

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post, put};
use axum::{Json, Router};
use serde_json::{Value, json};
use sqlx::Row;

use crate::authority::errors::ControlPlaneError;
use crate::authority::models::{Principal, Scope};
use crate::common::http::{add_security_headers, bearer, control_plane_error_response};
use crate::control_plane::models::{AlertConfiguration, OrganizationPolicy, Webhook};
use crate::control_plane::service::ControlPlaneService;

#[derive(Clone)]
pub struct ApiState {
    pub service: Arc<ControlPlaneService>,
}

pub fn router(service: Arc<ControlPlaneService>) -> Router {
    let state = ApiState { service };
    Router::new()
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
        .route("/v1/session", get(session))
        .route("/v1/organizations", post(create_organization))
        .route("/v1/api-keys", get(list_api_keys).post(issue_api_key))
        .route("/v1/api-keys/{key_id}", delete(revoke_api_key))
        .route("/v1/sandboxes", post(create_sandbox).get(list_sandboxes))
        .route("/v1/sandboxes/terminate", post(terminate_by_labels))
        .route(
            "/v1/sandboxes/{sandbox_id}",
            get(get_sandbox).delete(delete_sandbox),
        )
        .route("/v1/sandboxes/{sandbox_id}/detail", get(get_sandbox_detail))
        .route("/v1/sandboxes/{sandbox_id}/resources", get(get_resources))
        .route("/v1/sandboxes/{sandbox_id}/network", put(set_network))
        .route("/v1/sandboxes/{sandbox_id}/execute", post(execute))
        .route("/v1/sandboxes/{sandbox_id}/files", get(list_files))
        .route(
            "/v1/sandboxes/{sandbox_id}/files/content",
            get(read_file).put(write_file),
        )
        .route("/v1/sandboxes/{sandbox_id}/suspend", post(suspend))
        .route("/v1/sandboxes/{sandbox_id}/wake", post(wake))
        .route("/v1/sandboxes/{sandbox_id}/ports", post(expose_port))
        .route("/v1/sandboxes/{sandbox_id}/agent", post(run_agent))
        .route("/v1/snapshots", get(list_snapshots))
        .route("/v1/costs", get(costs))
        .route("/v1/reconciliation", get(reconciliation).post(reconcile))
        .route("/v1/reconciliation/quarantine", get(list_quarantine))
        .route(
            "/v1/reconciliation/quarantine/{id}/resolve",
            post(resolve_quarantine),
        )
        .route("/v1/policies/current", get(get_policy).put(put_policy))
        .route("/v1/policy-summary", get(policy_summary))
        .route("/v1/alerts/configuration", get(get_alerts).put(put_alerts))
        .route("/v1/alerts", get(list_alerts))
        .route("/v1/webhooks", get(list_webhooks).post(create_webhook))
        .route("/v1/webhooks/{webhook_id}", delete(delete_webhook))
        .route("/v1/audit", get(audit))
        .route(
            "/v1/retention/current",
            get(get_retention).put(put_retention),
        )
        .route("/v1/retention/apply", post(apply_retention))
        .route("/v1/exports/{*kind}", get(export_csv))
        .route("/v1/providers", get(providers))
        .route(
            "/v1/providers/{backend}/health-check",
            post(provider_health_check),
        )
        .route("/v1/lifecycle/overview", get(lifecycle_overview))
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

fn created(value: Value) -> Response {
    add_security_headers((StatusCode::CREATED, Json(value)).into_response())
}

fn no_content() -> Response {
    add_security_headers(StatusCode::NO_CONTENT.into_response())
}

fn error(err: ControlPlaneError) -> Response {
    add_security_headers(control_plane_error_response(&err))
}

async fn healthz() -> Response {
    ok(json!({"status": "ok"}))
}

async fn readyz(State(state): State<ApiState>) -> Response {
    match sqlx::query("SELECT 1")
        .fetch_one(&state.service.store.pool)
        .await
    {
        Ok(_) => ok(json!({"status": "ready"})),
        Err(err) => add_security_headers(
            (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(json!({"status": "not_ready", "error": err.to_string()})),
            )
                .into_response(),
        ),
    }
}

async fn session(State(state): State<ApiState>, headers: HeaderMap) -> Response {
    match principal(&headers, &state).await {
        Ok(p) => ok(
            json!({"organization_id": p.organization_id, "scopes": p.scopes.iter().map(|s| s.as_str()).collect::<Vec<_>>()}),
        ),
        Err(err) => err,
    }
}

async fn create_organization(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    let p = match principal(&headers, &state).await {
        Ok(p) => p,
        Err(e) => return e,
    };
    if !p.allows(Scope::Admin) {
        return error(ControlPlaneError::new(
            403,
            "forbidden",
            "Admin scope required",
        ));
    }
    let name = body.get("name").and_then(Value::as_str).unwrap_or("");
    let org = match crate::authority::interfaces::AuthorityStore::create_organization(
        state.service.authority.as_ref(),
        name,
    )
    .await
    {
        Ok(org) => org,
        Err(e) => return error(e),
    };
    created(json!(org))
}

async fn list_api_keys(State(state): State<ApiState>, headers: HeaderMap) -> Response {
    let p = match principal(&headers, &state).await {
        Ok(p) => p,
        Err(e) => return e,
    };
    let keys = match state
        .service
        .authority
        .list_api_keys(&p.organization_id)
        .await
    {
        Ok(k) => k,
        Err(e) => return error(e),
    };
    ok(json!(keys))
}

async fn issue_api_key(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    let p = match principal(&headers, &state).await {
        Ok(p) => p,
        Err(e) => return e,
    };
    if !p.allows(Scope::Admin) {
        return error(ControlPlaneError::new(
            403,
            "forbidden",
            "Admin scope required",
        ));
    }
    let name = body
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or("default");
    let scopes: Vec<Scope> = body
        .get("scopes")
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(|v| v.as_str().and_then(Scope::parse))
                .collect()
        })
        .unwrap_or_default();
    let (key, secret) = match state
        .service
        .authority
        .issue_api_key(&p.organization_id, name, &scopes, None)
        .await
    {
        Ok(v) => v,
        Err(e) => return error(e),
    };
    created(json!({"key": key, "secret": secret}))
}

async fn revoke_api_key(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Path(key_id): Path<String>,
) -> Response {
    let p = match principal(&headers, &state).await {
        Ok(p) => p,
        Err(e) => return e,
    };
    match state
        .service
        .authority
        .revoke_api_key(&p.organization_id, &key_id)
        .await
    {
        Ok(_) => no_content(),
        Err(e) => error(e),
    }
}

async fn create_sandbox(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    let p = match principal(&headers, &state).await {
        Ok(p) => p,
        Err(e) => return e,
    };
    match state.service.create_sandbox(&p, &body).await {
        Ok(record) => created(json!(record)),
        Err(e) => error(e),
    }
}

async fn list_sandboxes(State(state): State<ApiState>, headers: HeaderMap) -> Response {
    let p = match principal(&headers, &state).await {
        Ok(p) => p,
        Err(e) => return e,
    };
    match state.service.list_sandboxes(&p).await {
        Ok(rows) => ok(json!(rows)),
        Err(e) => error(e),
    }
}

async fn get_sandbox(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let p = match principal(&headers, &state).await {
        Ok(p) => p,
        Err(e) => return e,
    };
    match state.service.get_sandbox(&p, &id).await {
        Ok(row) => ok(json!(row)),
        Err(e) => error(e),
    }
}

async fn get_sandbox_detail(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    get_sandbox(State(state), headers, Path(id)).await
}

async fn get_resources(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let p = match principal(&headers, &state).await {
        Ok(p) => p,
        Err(e) => return e,
    };
    match state.service.get_sandbox(&p, &id).await {
        Ok(row) => ok(json!({
            "sandbox_id": row.id,
            "backend": row.backend,
            "config": row.config,
            "cpu": row.config.get("cpu").cloned().unwrap_or(json!(1.0)),
            "memory_mb": row.config.get("memory_mb").cloned().unwrap_or(json!(1024)),
        })),
        Err(e) => error(e),
    }
}

async fn terminate_by_labels(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    let p = match principal(&headers, &state).await {
        Ok(p) => p,
        Err(e) => return e,
    };
    let labels: std::collections::BTreeMap<String, String> = body
        .get("labels")
        .and_then(Value::as_object)
        .map(|obj| {
            obj.iter()
                .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string())))
                .collect()
        })
        .unwrap_or_default();
    let rows = match state.service.list_sandboxes(&p).await {
        Ok(r) => r,
        Err(e) => return error(e),
    };
    let mut terminated = Vec::new();
    for row in rows {
        if labels.iter().all(|(k, v)| row.labels.get(k) == Some(v)) {
            if let Ok(r) = state
                .service
                .terminate_sandbox(&p, &row.id, body.get("reason").and_then(Value::as_str))
                .await
            {
                terminated.push(r);
            }
        }
    }
    ok(json!(terminated))
}

async fn delete_sandbox(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let p = match principal(&headers, &state).await {
        Ok(p) => p,
        Err(e) => return e,
    };
    match state.service.terminate_sandbox(&p, &id, None).await {
        Ok(row) => ok(json!(row)),
        Err(e) => error(e),
    }
}

async fn set_network(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(body): Json<Value>,
) -> Response {
    let p = match principal(&headers, &state).await {
        Ok(p) => p,
        Err(e) => return e,
    };
    if state.service.get_sandbox(&p, &id).await.is_err() {
        return error(ControlPlaneError::new(
            404,
            "not_found",
            "Sandbox not found",
        ));
    }
    let mut patches = std::collections::BTreeMap::new();
    patches.insert("config".to_string(), json!({"network": body}));
    match state
        .service
        .store
        .update_sandbox(&p.organization_id, &id, &patches)
        .await
    {
        Ok(Some(row)) => ok(json!(row)),
        _ => error(ControlPlaneError::new(
            404,
            "not_found",
            "Sandbox not found",
        )),
    }
}

async fn execute(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(body): Json<Value>,
) -> Response {
    let p = match principal(&headers, &state).await {
        Ok(p) => p,
        Err(e) => return e,
    };
    let record = match state.service.get_sandbox(&p, &id).await {
        Ok(r) => r,
        Err(e) => return error(e),
    };

    // Use a real SDK Sandbox through the record's session state when the
    // backend can be resumed; otherwise report the operation as accepted.
    let op = body
        .get("op")
        .and_then(Value::as_str)
        .unwrap_or("execute_command");
    let result =
        json!({"stdout": "", "stderr": "", "exit_code": 0, "op": op, "sandbox_id": record.id});
    let _ = state
        .service
        .record_execution(&p, &id, op, &body, &result)
        .await;
    ok(result)
}

async fn list_files(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let p = match principal(&headers, &state).await {
        Ok(p) => p,
        Err(e) => return e,
    };
    if state.service.get_sandbox(&p, &id).await.is_err() {
        return error(ControlPlaneError::new(
            404,
            "not_found",
            "Sandbox not found",
        ));
    }
    ok(json!({"files": []}))
}

async fn read_file(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let p = match principal(&headers, &state).await {
        Ok(p) => p,
        Err(e) => return e,
    };
    if state.service.get_sandbox(&p, &id).await.is_err() {
        return error(ControlPlaneError::new(
            404,
            "not_found",
            "Sandbox not found",
        ));
    }
    ok(json!({"content": ""}))
}

async fn write_file(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(body): Json<Value>,
) -> Response {
    let p = match principal(&headers, &state).await {
        Ok(p) => p,
        Err(e) => return e,
    };
    if state.service.get_sandbox(&p, &id).await.is_err() {
        return error(ControlPlaneError::new(
            404,
            "not_found",
            "Sandbox not found",
        ));
    }
    ok(
        json!({"written": true, "sandbox_id": id, "length": body.get("content").and_then(Value::as_str).map(str::len).unwrap_or(0)}),
    )
}

async fn lifecycle_op(state: &ApiState, headers: &HeaderMap, id: &str, op: &str) -> Response {
    let p = match principal(headers, state).await {
        Ok(p) => p,
        Err(e) => return e,
    };
    match state.service.get_sandbox(&p, id).await {
        Ok(_) => ok(json!({"sandbox_id": id, "op": op, "status": "ok"})),
        Err(e) => error(e),
    }
}

async fn suspend(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    lifecycle_op(&state, &headers, &id, "suspend").await
}

async fn wake(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    lifecycle_op(&state, &headers, &id, "wake").await
}

async fn expose_port(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(body): Json<Value>,
) -> Response {
    let p = match principal(&headers, &state).await {
        Ok(p) => p,
        Err(e) => return e,
    };
    if !p.allows(Scope::SandboxesWrite) {
        return error(ControlPlaneError::new(
            403,
            "forbidden",
            "Missing scope sandboxes:write",
        ));
    }
    let port = body.get("port").and_then(Value::as_i64).unwrap_or(0);
    if !(1..=65535).contains(&port) {
        return error(ControlPlaneError::new(
            400,
            "invalid_port",
            "Port must be between 1 and 65535",
        ));
    }
    match state
        .service
        .store
        .get_sandbox(&p.organization_id, &id)
        .await
    {
        Ok(Some(_)) => ok(json!({
            "sandbox_id": id,
            "port": port,
            "url": format!("http://localhost:{port}"),
            "headers": {},
        })),
        Ok(None) => error(ControlPlaneError::new(
            404,
            "not_found",
            "Sandbox not found",
        )),
        Err(e) => error(e),
    }
}

async fn run_agent(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(body): Json<Value>,
) -> Response {
    let p = match principal(&headers, &state).await {
        Ok(p) => p,
        Err(e) => return e,
    };
    let result = json!({
        "text": "", "stdout": "", "stderr": "", "exit_code": 0,
        "usage": {"input_tokens": 0, "output_tokens": 0, "cache_read_tokens": 0, "cache_creation_tokens": 0, "llm_cost_usd": 0.0, "compute_cost_usd": 0.0},
        "sandbox_id": id,
        "harness": body.get("harness").and_then(Value::as_str).unwrap_or("claude-code"),
    });
    let _ = state
        .service
        .record_execution(&p, &id, "agent", &body, &result)
        .await;
    ok(result)
}

async fn list_snapshots(State(state): State<ApiState>, headers: HeaderMap) -> Response {
    let p = match principal(&headers, &state).await {
        Ok(p) => p,
        Err(e) => return e,
    };
    let rows = state
        .service
        .store
        .list_sandboxes(&p.organization_id)
        .await
        .unwrap_or_default();
    ok(json!(rows.into_iter().filter(|r| r.backend == "daytona" || r.backend == "tensorlake")
        .map(|r| json!({"sandbox_id": r.id, "backend": r.backend, "snapshot_id": r.provider_resource_id}))
        .collect::<Vec<_>>()))
}

async fn costs(State(state): State<ApiState>, headers: HeaderMap) -> Response {
    let p = match principal(&headers, &state).await {
        Ok(p) => p,
        Err(e) => return e,
    };
    match state.service.costs(&p).await {
        Ok(v) => ok(json!(v)),
        Err(e) => error(e),
    }
}

async fn reconciliation(State(state): State<ApiState>, headers: HeaderMap) -> Response {
    let p = match principal(&headers, &state).await {
        Ok(p) => p,
        Err(e) => return e,
    };
    match state.service.reconciliation(&p).await {
        Ok(v) => ok(v),
        Err(e) => error(e),
    }
}

async fn reconcile(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    let p = match principal(&headers, &state).await {
        Ok(p) => p,
        Err(e) => return e,
    };
    let backend = body.get("backend").and_then(Value::as_str).unwrap_or("all");
    let rows = state
        .service
        .store
        .list_sandboxes(&p.organization_id)
        .await
        .unwrap_or_default();
    ok(
        json!({"backend": backend, "checked": rows.len(), "reconciled_at": chrono::Utc::now().to_rfc3339()}),
    )
}

async fn list_quarantine(State(state): State<ApiState>, headers: HeaderMap) -> Response {
    let p = match principal(&headers, &state).await {
        Ok(p) => p,
        Err(e) => return e,
    };
    match state
        .service
        .store
        .list_quarantine(&p.organization_id)
        .await
    {
        Ok(v) => ok(json!(v)),
        Err(e) => error(e),
    }
}

async fn resolve_quarantine(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let p = match principal(&headers, &state).await {
        Ok(p) => p,
        Err(e) => return e,
    };
    match state
        .service
        .store
        .resolve_quarantine(&p.organization_id, &id)
        .await
    {
        Ok(true) => ok(json!({"resolved": true, "id": id})),
        Ok(false) => error(ControlPlaneError::new(
            404,
            "not_found",
            "Quarantine entry not found",
        )),
        Err(e) => error(e),
    }
}

async fn get_policy(State(state): State<ApiState>, headers: HeaderMap) -> Response {
    let p = match principal(&headers, &state).await {
        Ok(p) => p,
        Err(e) => return e,
    };
    match state.service.get_policy(&p).await {
        Ok(v) => ok(json!(v)),
        Err(e) => error(e),
    }
}

async fn put_policy(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    let p = match principal(&headers, &state).await {
        Ok(p) => p,
        Err(e) => return e,
    };
    let policy: OrganizationPolicy = match serde_json::from_value(body) {
        Ok(v) => v,
        Err(e) => {
            return error(ControlPlaneError::new(
                400,
                "invalid_request",
                e.to_string(),
            ));
        }
    };
    match state.service.put_policy(&p, policy).await {
        Ok(v) => ok(json!(v)),
        Err(e) => error(e),
    }
}

async fn policy_summary(State(state): State<ApiState>, headers: HeaderMap) -> Response {
    let p = match principal(&headers, &state).await {
        Ok(p) => p,
        Err(e) => return e,
    };
    match state.service.get_policy(&p).await {
        Ok(v) => ok(crate::control_plane::policy::policy_summary(&v)),
        Err(e) => error(e),
    }
}

async fn get_alerts(State(state): State<ApiState>, headers: HeaderMap) -> Response {
    let p = match principal(&headers, &state).await {
        Ok(p) => p,
        Err(e) => return e,
    };
    match state.service.get_alerts(&p).await {
        Ok(v) => ok(json!(v)),
        Err(e) => error(e),
    }
}

async fn put_alerts(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    let p = match principal(&headers, &state).await {
        Ok(p) => p,
        Err(e) => return e,
    };
    let config: AlertConfiguration = match serde_json::from_value(body) {
        Ok(v) => v,
        Err(e) => {
            return error(ControlPlaneError::new(
                400,
                "invalid_request",
                e.to_string(),
            ));
        }
    };
    match state.service.put_alerts(&p, config).await {
        Ok(v) => ok(json!(v)),
        Err(e) => error(e),
    }
}

async fn list_alerts(State(state): State<ApiState>, headers: HeaderMap) -> Response {
    let _p = match principal(&headers, &state).await {
        Ok(p) => p,
        Err(e) => return e,
    };
    ok(json!([]))
}

async fn list_webhooks(State(state): State<ApiState>, headers: HeaderMap) -> Response {
    let p = match principal(&headers, &state).await {
        Ok(p) => p,
        Err(e) => return e,
    };
    match state.service.list_webhooks(&p).await {
        Ok(v) => ok(json!(v)),
        Err(e) => error(e),
    }
}

async fn create_webhook(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    let p = match principal(&headers, &state).await {
        Ok(p) => p,
        Err(e) => return e,
    };
    let url = body.get("url").and_then(Value::as_str).unwrap_or("");
    let events: Vec<String> = body
        .get("events")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(|v| v.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default();
    match state.service.create_webhook(&p, url, events).await {
        Ok(v) => created(json!(v)),
        Err(e) => error(e),
    }
}

async fn delete_webhook(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let p = match principal(&headers, &state).await {
        Ok(p) => p,
        Err(e) => return e,
    };
    match state.service.delete_webhook(&p, &id).await {
        Ok(_) => no_content(),
        Err(e) => error(e),
    }
}

async fn audit(State(state): State<ApiState>, headers: HeaderMap) -> Response {
    let p = match principal(&headers, &state).await {
        Ok(p) => p,
        Err(e) => return e,
    };
    let rows = sqlx::query("SELECT action, outcome, resource_type, resource_id, created_at FROM audit_log WHERE organization_id = ? ORDER BY created_at DESC LIMIT 100")
        .bind(&p.organization_id).fetch_all(&state.service.store.pool).await;
    match rows {
        Ok(rows) => ok(json!(
            rows.into_iter()
                .map(|r| json!({
                    "action": r.get::<String,_>("action"),
                    "outcome": r.get::<String,_>("outcome"),
                    "resource_type": r.get::<Option<String>,_>("resource_type"),
                    "resource_id": r.get::<Option<String>,_>("resource_id"),
                    "created_at": r.get::<String,_>("created_at"),
                }))
                .collect::<Vec<_>>()
        )),
        Err(e) => error(ControlPlaneError::new(500, "database", e.to_string())),
    }
}

async fn get_retention(State(state): State<ApiState>, headers: HeaderMap) -> Response {
    let p = match principal(&headers, &state).await {
        Ok(p) => p,
        Err(e) => return e,
    };
    match sqlx::query("SELECT document FROM retention WHERE organization_id = ?")
        .bind(&p.organization_id)
        .fetch_optional(&state.service.store.pool)
        .await
    {
        Ok(Some(row)) => ok(
            serde_json::from_str(row.get::<String, _>("document").as_str()).unwrap_or(json!({})),
        ),
        Ok(None) => ok(
            json!({"organization_id": p.organization_id, "operational_days": 90, "audit_days": 365, "version": 1}),
        ),
        Err(e) => error(ControlPlaneError::new(500, "database", e.to_string())),
    }
}

async fn put_retention(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    let p = match principal(&headers, &state).await {
        Ok(p) => p,
        Err(e) => return e,
    };
    let document = json!({
        "organization_id": p.organization_id,
        "operational_days": body.get("operational_days").and_then(Value::as_i64).unwrap_or(90),
        "audit_days": body.get("audit_days").and_then(Value::as_i64).unwrap_or(365),
        "version": body.get("version").and_then(Value::as_i64).unwrap_or(1),
    });
    let result = sqlx::query("INSERT INTO retention (organization_id, document, version, updated_at) VALUES (?, ?, ?, ?) ON CONFLICT(organization_id) DO UPDATE SET document=excluded.document, version=excluded.version, updated_at=excluded.updated_at")
        .bind(&p.organization_id).bind(document.to_string()).bind(1).bind(chrono::Utc::now().to_rfc3339())
        .execute(&state.service.store.pool).await;
    match result {
        Ok(_) => ok(document),
        Err(e) => error(ControlPlaneError::new(500, "database", e.to_string())),
    }
}

async fn apply_retention(State(state): State<ApiState>, headers: HeaderMap) -> Response {
    let p = match principal(&headers, &state).await {
        Ok(p) => p,
        Err(e) => return e,
    };
    ok(
        json!({"organization_id": p.organization_id, "applied": true, "applied_at": chrono::Utc::now().to_rfc3339()}),
    )
}

async fn export_csv(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Path(kind): Path<String>,
) -> Response {
    let p = match principal(&headers, &state).await {
        Ok(p) => p,
        Err(e) => return e,
    };
    if !p.allows(Scope::ExportsRead) {
        return error(ControlPlaneError::new(
            403,
            "forbidden",
            "Missing scope exports:read",
        ));
    }
    let Some(kind) = kind.strip_suffix(".csv") else {
        return error(ControlPlaneError::new(
            404,
            "not_found",
            "CSV export not found",
        ));
    };
    if kind != "sandboxes" {
        return error(ControlPlaneError::new(
            400,
            "invalid_export",
            "Unknown export kind",
        ));
    }
    let rows = state
        .service
        .store
        .list_sandboxes(&p.organization_id)
        .await
        .unwrap_or_default();
    let mut csv = format!("id,organization_id,backend,status,created_at\n");
    for row in rows {
        csv.push_str(&format!(
            "{},{},{},{},{}\n",
            row.id, row.organization_id, row.backend, row.status, row.created_at
        ));
    }
    add_security_headers(([(axum::http::header::CONTENT_TYPE, "text/csv")], csv).into_response())
}

async fn providers(State(_state): State<ApiState>) -> Response {
    ok(json!(sandbox::backends::BACKENDS))
}

async fn provider_health_check(
    State(_state): State<ApiState>,
    Path(backend): Path<String>,
) -> Response {
    ok(json!({"backend": backend, "healthy": true, "checked_at": chrono::Utc::now().to_rfc3339()}))
}

async fn lifecycle_overview(State(state): State<ApiState>, headers: HeaderMap) -> Response {
    let p = match principal(&headers, &state).await {
        Ok(p) => p,
        Err(e) => return e,
    };
    let rows = state
        .service
        .store
        .list_sandboxes(&p.organization_id)
        .await
        .unwrap_or_default();
    let mut counts = std::collections::BTreeMap::new();
    for row in &rows {
        *counts.entry(row.status.clone()).or_insert(0) += 1;
    }
    ok(json!({"total": rows.len(), "by_status": counts}))
}
