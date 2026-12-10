//! Sandbox control-plane HTTP API.
//!
//! A faithful port of `control_plane/api.py`: FastAPI becomes axum, Pydantic
//! models become `serde` request types with the same bounds, the HTTP
//! middleware becomes one `from_fn_with_state` layer, and `run_in_threadpool`
//! disappears because every control-plane call is already asynchronous.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::Body;
use axum::extract::{Path, Query, Request, State};
use axum::http::{HeaderMap, Method, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::{delete, get, post, put};
use axum::{Extension, Json, Router};
use futures::FutureExt;
use futures::future::FusedFuture;
use serde::Deserialize;
use serde_json::{Map, Value, json};

use sandbox::types::{NetworkMode, NetworkPolicy, SnapshotKind};

use crate::authority::errors::ControlPlaneError;
use crate::authority::models::{Principal, Scope};
use crate::common::http::{add_security_headers, audit_outcome, bearer};
use crate::control_plane::labels::{MAX_LABELS, validate_labels};
use crate::control_plane::models::SandboxRecord;
use crate::control_plane::runtime::AgentOptions;
use crate::control_plane::security::{decode_cursor, encode_cursor};
use crate::control_plane::service::{AlertSettings, ControlPlaneService};
use crate::control_plane::store;

/// Largest file one read or write request may carry.
pub const DASHBOARD_HTML: &str = include_str!("../../static/dashboard.html");
const DASHBOARD_CSS: &str = include_str!("../../static/dashboard.css");
const DASHBOARD_JS: &str = include_str!("../../static/dashboard.js");

const MAX_FILE_BYTES: usize = 16 * 1024 * 1024;

const AUDITED_READS: &[&str] = &["sandbox.list_files", "sandbox.read_file"];

const CSV_FORMULA_PREFIXES: &[char] = &['=', '+', '-', '@', '\t', '\r', '\n'];
const CSV_NUMERIC_COLUMNS: &[&str] = &[
    "quantity",
    "provider_cost_usd",
    "customer_cost_usd",
    "billable_seconds",
    "estimated_cost_usd",
    "provider_reported_cost_usd",
    "effective_cost_usd",
    "runtime_seconds",
    "provider_delta_usd",
    "customer_delta_usd",
];

/// Asynchronous readiness probe, defaulting to `ControlPlaneStore::ping`.
pub type ReadinessCheck =
    Arc<dyn Fn() -> futures::future::BoxFuture<'static, Result<(), String>> + Send + Sync>;

/// Shutdown hook run after the control plane closes, e.g. to close a pool.
pub type ShutdownHook = Arc<dyn Fn() + Send + Sync>;

/// Deployment knobs of `create_app`.
pub struct ApiOptions {
    pub admin_token: Option<String>,
    pub session_cookie_secure: bool,
    pub enable_local_dashboard_login: bool,
    pub session_ttl_seconds: i64,
    pub max_file_bytes: usize,
    pub readiness_check: Option<ReadinessCheck>,
    pub readiness_timeout_secs: f64,
    pub on_shutdown: Option<ShutdownHook>,
}

impl Default for ApiOptions {
    fn default() -> Self {
        Self {
            admin_token: None,
            session_cookie_secure: true,
            enable_local_dashboard_login: false,
            session_ttl_seconds: 8 * 60 * 60,
            max_file_bytes: MAX_FILE_BYTES,
            readiness_check: None,
            readiness_timeout_secs: 5.0,
            on_shutdown: None,
        }
    }
}

impl std::fmt::Debug for ApiOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ApiOptions")
            .field("admin_token", &self.admin_token.is_some())
            .field("session_cookie_secure", &self.session_cookie_secure)
            .field(
                "enable_local_dashboard_login",
                &self.enable_local_dashboard_login,
            )
            .field("session_ttl_seconds", &self.session_ttl_seconds)
            .field("max_file_bytes", &self.max_file_bytes)
            .field("readiness_check", &self.readiness_check.is_some())
            .field("readiness_timeout_secs", &self.readiness_timeout_secs)
            .field("on_shutdown", &self.on_shutdown.is_some())
            .finish()
    }
}

/// One in-flight readiness probe shared by every waiting caller.
type SharedProbe = futures::future::Shared<futures::future::BoxFuture<'static, Result<(), String>>>;

#[derive(Clone)]
pub struct ApiState {
    pub service: Arc<ControlPlaneService>,
    pub options: Arc<ApiOptions>,
    pub readiness_probe: Arc<Mutex<Option<SharedProbe>>>,
}

/// Auth resolved by the security middleware for the current request.
#[derive(Clone, Default)]
pub struct RequestAuth {
    pub principal: Option<Principal>,
    pub session_id: Option<String>,
}

// -- request models ---------------------------------------------------------

#[derive(Debug, Deserialize)]
pub struct OrganizationCreate {
    pub name: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct APIKeyCreate {
    pub name: Option<String>,
    #[serde(default)]
    pub scopes: Option<Vec<String>>,
    #[serde(default)]
    pub expires_at: Option<String>,
}

/// Validated JSON representation of the SDK egress policy.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkPolicyRequest {
    #[serde(default = "default_network_mode")]
    pub mode: String,
    #[serde(default)]
    pub domains: Vec<String>,
    #[serde(default)]
    pub cidrs: Vec<String>,
}

fn default_network_mode() -> String {
    "public".into()
}

impl NetworkPolicyRequest {
    fn to_policy(&self) -> Result<NetworkPolicy, ControlPlaneError> {
        let mode = match self.mode.trim() {
            "public" => NetworkMode::Public,
            "none" => NetworkMode::None,
            "allowlist" => NetworkMode::Allowlist,
            other => {
                return Err(invalid(format!(
                    "network mode must be public, none, or allowlist: {other}"
                )));
            }
        };
        Ok(NetworkPolicy {
            mode,
            domains: self.domains.clone(),
            cidrs: self.cidrs.clone(),
        })
    }
}

#[derive(Debug, Default, Deserialize)]
pub struct SandboxCreate {
    #[serde(default)]
    pub backend: Option<String>,
    #[serde(default)]
    pub placement: Option<Value>,
    #[serde(default)]
    pub preset: Option<String>,
    #[serde(default)]
    pub cpu: Option<f64>,
    #[serde(default)]
    pub memory_mb: Option<i64>,
    #[serde(default)]
    pub disk_mb: Option<i64>,
    #[serde(default)]
    pub gpu: Option<String>,
    #[serde(default)]
    pub timeout_secs: Option<i64>,
    #[serde(default)]
    pub idle_timeout_secs: Option<i64>,
    #[serde(default)]
    pub image: Option<String>,
    #[serde(default)]
    pub env_vars: Option<BTreeMap<String, String>>,
    #[serde(default)]
    pub allow_internet: Option<bool>,
    #[serde(default)]
    pub network: Option<NetworkPolicyRequest>,
    #[serde(default)]
    pub app_name: Option<String>,
    #[serde(default)]
    pub template: Option<String>,
    #[serde(default)]
    pub snapshot_id: Option<String>,
    #[serde(default)]
    pub workdir: Option<String>,
    #[serde(default)]
    pub docker: Option<bool>,
    #[serde(default)]
    pub git_repo: Option<String>,
    #[serde(default)]
    pub git_ref: Option<String>,
    #[serde(default)]
    pub labels: Option<BTreeMap<String, String>>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LabelSelector {
    pub labels: BTreeMap<String, String>,
}

#[derive(Debug, Default, Deserialize)]
pub struct OrganizationPolicyUpdate {
    #[serde(default)]
    pub max_concurrent_sandboxes: Option<i64>,
    #[serde(default)]
    pub hourly_spend_limit_usd: Option<String>,
    #[serde(default)]
    pub daily_spend_limit_usd: Option<String>,
    #[serde(default)]
    pub allowed_backends: Option<Vec<String>>,
    #[serde(default)]
    pub allowed_gpu_types: Option<Vec<String>>,
    #[serde(default)]
    pub max_sandbox_lifetime_secs: Option<i64>,
}

#[derive(Debug, Deserialize)]
pub struct DashboardLogin {
    pub api_key: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct AlertConfigurationUpdate {
    #[serde(default)]
    pub budget_threshold_percent: Option<i64>,
    #[serde(default)]
    pub repeated_failures_count: Option<i64>,
    #[serde(default)]
    pub repeated_failures_window_minutes: Option<i64>,
    #[serde(default)]
    pub provider_degradation_enabled: Option<bool>,
    #[serde(default)]
    pub long_running_secs: Option<i64>,
    #[serde(default)]
    pub failed_cleanup_enabled: Option<bool>,
    #[serde(default)]
    pub unexpected_exit_enabled: Option<bool>,
    #[serde(default)]
    pub stale_observation_secs: Option<i64>,
    /// Fields the caller omitted, which the store must preserve.
    #[serde(skip)]
    pub omitted: BTreeSet<String>,
}

#[derive(Debug, Deserialize)]
pub struct WebhookCreateRequest {
    pub url: Option<String>,
    #[serde(default)]
    pub event_types: Option<Vec<String>>,
}

#[derive(Debug, Deserialize)]
pub struct RetentionPolicyUpdate {
    #[serde(default)]
    pub operational_days: Option<i64>,
    #[serde(default)]
    pub audit_days: Option<i64>,
}

#[derive(Debug, Deserialize)]
pub struct AgentRequest {
    pub prompt: Option<String>,
    #[serde(default)]
    pub harness: Option<String>,
    #[serde(default)]
    pub model: Option<String>,
    #[serde(default)]
    pub command: Option<String>,
    #[serde(default)]
    pub extra_args: Option<Vec<String>>,
    #[serde(default)]
    pub resume: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecuteRequest {
    #[serde(default)]
    pub code: Option<String>,
    #[serde(default)]
    pub language: Option<String>,
    #[serde(default)]
    pub command: Option<String>,
    #[serde(default)]
    pub args: Option<Vec<String>>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnapshotCreate {
    #[serde(default)]
    pub kind: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PortExpose {
    pub port: Option<i64>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResolveQuarantineRequest {
    pub action: Option<String>,
    pub evidence: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
pub struct CursorQuery {
    #[serde(default)]
    pub cursor: Option<String>,
    #[serde(default)]
    pub limit: Option<i64>,
}

#[derive(Debug, Default, Deserialize)]
pub struct LifecycleQuery {
    #[serde(default)]
    pub issue_type: Option<String>,
    #[serde(default)]
    pub backend: Option<String>,
    #[serde(default)]
    pub stale_secs: Option<i64>,
    #[serde(default)]
    pub cursor: Option<String>,
    #[serde(default)]
    pub limit: Option<i64>,
}

#[derive(Debug, Default, Deserialize)]
pub struct SandboxListQuery {
    #[serde(default)]
    pub label: Option<Vec<String>>,
}

#[derive(Debug, Default, Deserialize)]
pub struct FileQuery {
    #[serde(default)]
    pub path: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
pub struct CostQuery {
    #[serde(default)]
    pub group_by: Option<String>,
    #[serde(default)]
    pub start: Option<String>,
    #[serde(default)]
    pub end: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
pub struct QuarantineQuery {
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub backend: Option<String>,
    #[serde(default)]
    pub limit: Option<i64>,
    #[serde(default)]
    pub offset: Option<i64>,
}

// -- router -----------------------------------------------------------------

pub fn router(service: Arc<ControlPlaneService>, options: ApiOptions) -> Router {
    let state = ApiState {
        service,
        options: Arc::new(options),
        readiness_probe: Arc::new(Mutex::new(None)),
    };
    let router: Router<ApiState> = Router::new()
        .route("/", get(root_redirect))
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
        .route("/dashboard", get(dashboard_page))
        .route("/dashboard/local", get(local_dashboard_page))
        .route("/dashboard/assets/{file}", get(dashboard_asset))
        .route("/v1/dashboard/session", post(create_dashboard_session))
        .route("/v1/dashboard/session", delete(delete_dashboard_session))
        .route("/v1/session", get(session))
        .route("/v1/policies/current", get(get_policy))
        .route("/v1/policies/current", put(set_policy))
        .route("/v1/policy-summary", get(policy_summary))
        .route("/v1/providers", get(provider_summary))
        .route(
            "/v1/providers/{backend}/health-check",
            post(check_provider_health),
        )
        .route("/v1/alerts/configuration", get(get_alert_configuration))
        .route("/v1/alerts/configuration", put(set_alert_configuration))
        .route("/v1/alerts", get(list_alerts))
        .route("/v1/lifecycle/overview", get(lifecycle_overview))
        .route("/v1/webhooks", post(create_webhook))
        .route("/v1/webhooks", get(list_webhooks))
        .route("/v1/webhooks/{webhook_id}", delete(delete_webhook))
        .route("/v1/audit", get(list_audit))
        .route("/v1/retention/current", get(get_retention_policy))
        .route("/v1/retention/current", put(set_retention_policy))
        .route("/v1/retention/apply", post(apply_retention))
        .route("/v1/exports/{file}", get(export_csv))
        .route("/v1/organizations", post(create_organization))
        .route("/v1/api-keys", get(list_api_keys))
        .route("/v1/api-keys", post(issue_api_key))
        .route("/v1/api-keys/{key_id}", delete(revoke_api_key))
        .route("/v1/sandboxes", post(create_sandbox))
        .route("/v1/sandboxes", get(list_sandboxes))
        .route(
            "/v1/sandboxes/terminate",
            post(terminate_sandboxes_by_labels),
        )
        .route("/v1/sandboxes/{sandbox_id}", get(get_sandbox))
        .route("/v1/sandboxes/{sandbox_id}", delete(destroy_sandbox))
        .route("/v1/sandboxes/{sandbox_id}/detail", get(sandbox_detail))
        .route("/v1/sandboxes/{sandbox_id}/resources", get(resource_usage))
        .route("/v1/sandboxes/{sandbox_id}/network", put(set_network))
        .route("/v1/sandboxes/{sandbox_id}/attach", post(attach_sandbox))
        .route("/v1/sandboxes/{sandbox_id}/execute", post(execute))
        .route("/v1/sandboxes/{sandbox_id}/files", get(list_files))
        .route("/v1/sandboxes/{sandbox_id}/files/content", get(read_file))
        .route("/v1/sandboxes/{sandbox_id}/files/content", put(write_file))
        .route(
            "/v1/sandboxes/{sandbox_id}/snapshots",
            post(create_snapshot),
        )
        .route("/v1/snapshots", get(list_snapshots))
        .route("/v1/sandboxes/{sandbox_id}/suspend", post(suspend_sandbox))
        .route("/v1/sandboxes/{sandbox_id}/wake", post(wake_sandbox))
        .route("/v1/sandboxes/{sandbox_id}/ports", post(expose_port))
        .route("/v1/sandboxes/{sandbox_id}/agent", post(run_agent))
        .route("/v1/costs", get(costs))
        .route("/v1/reconciliation", get(reconciliation_summary))
        .route(
            "/v1/reconciliation/quarantine",
            get(list_quarantined_resources),
        )
        .route(
            "/v1/reconciliation/quarantine/{quarantine_id}/resolve",
            post(resolve_quarantined_resource),
        )
        .route("/v1/reconciliation/{backend}", post(reconcile))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            security_middleware,
        ));
    router.with_state(state)
}

// -- middleware -------------------------------------------------------------

fn cookie_value(headers: &HeaderMap, name: &str) -> Option<String> {
    let raw = headers.get(header::COOKIE)?.to_str().ok()?;
    raw.split(';')
        .filter_map(|part| part.trim().split_once('='))
        .find(|(key, _)| *key == name)
        .map(|(_, value)| value.trim().to_string())
}

fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut diff = 0u8;
    for (a, b) in left.iter().zip(right.iter()) {
        diff |= a ^ b;
    }
    diff == 0
}

async fn root_redirect() -> Response {
    // The reference redirect is a 307, preserving the method and path.
    Redirect::temporary("/dashboard").into_response()
}

async fn dashboard_page() -> Response {
    (
        [(axum::http::header::CONTENT_TYPE, "text/html; charset=utf-8")],
        DASHBOARD_HTML,
    )
        .into_response()
}

async fn local_dashboard_page(State(state): State<ApiState>) -> Response {
    if !state.options.enable_local_dashboard_login {
        return detail_response(StatusCode::NOT_FOUND, "local dashboard login is disabled");
    }
    dashboard_page().await
}

async fn dashboard_asset(Path(file): Path<String>) -> Response {
    let (content_type, body) = match file.as_str() {
        "dashboard.css" => ("text/css; charset=utf-8", DASHBOARD_CSS),
        "dashboard.js" => ("application/javascript; charset=utf-8", DASHBOARD_JS),
        "dashboard.html" => ("text/html; charset=utf-8", DASHBOARD_HTML),
        _ => {
            return detail_response(StatusCode::NOT_FOUND, "asset not found");
        }
    };
    ([(axum::http::header::CONTENT_TYPE, content_type)], body).into_response()
}

async fn healthz() -> Response {
    ok(json!({"status": "ok"}))
}

/// Readiness probe shared by every caller.
///
/// A database that accepts a statement and never answers would otherwise park a
/// task per probe, so one in-flight check is shared and each caller stops
/// waiting at the deadline.
async fn readyz(State(state): State<ApiState>) -> Response {
    let probe = {
        let mut slot = state.readiness_probe.lock().expect("readiness probe");
        let reusable = slot
            .as_ref()
            .filter(|shared| !shared.is_terminated())
            .cloned();
        match reusable {
            Some(shared) => shared,
            None => {
                let check: futures::future::BoxFuture<'static, Result<(), String>> = match &state
                    .options
                    .readiness_check
                {
                    Some(check) => check(),
                    None => {
                        let store = state.service.store.clone();
                        Box::pin(async move { store.ping().await.map_err(|error| error.message) })
                    }
                };
                let shared = check.shared();
                *slot = Some(shared.clone());
                shared
            }
        }
    };
    let timeout = Duration::from_secs_f64(state.options.readiness_timeout_secs.max(0.0));
    match tokio::time::timeout(timeout, probe).await {
        Ok(Ok(())) => ok(json!({"status": "ready"})),
        _ => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({"status": "unavailable"})),
        )
            .into_response(),
    }
}

fn detail_response(status: StatusCode, detail: impl Into<String>) -> Response {
    add_security_headers((status, Json(json!({"detail": detail.into()}))).into_response())
}

async fn security_middleware(
    State(state): State<ApiState>,
    mut request: Request,
    next: Next,
) -> Response {
    let method = request.method().clone();
    let path = request.uri().path().to_string();
    let headers = request.headers().clone();
    let mut auth = RequestAuth::default();
    if let Some(cookie) = cookie_value(&headers, "bespoke_dashboard_session") {
        let timestamp = state.service.now_iso();
        match state
            .service
            .store
            .authenticate_web_session(&cookie, Some(&timestamp))
            .await
        {
            Ok((principal, session_id)) => {
                auth.principal = Some(principal);
                auth.session_id = Some(session_id);
            }
            Err(_) => {}
        }
    }
    let is_login = method == Method::POST && path == "/v1/dashboard/session";
    let supplied_admin = headers
        .get("x-control-plane-admin")
        .and_then(|value| value.to_str().ok());
    // Only organization bootstrap authenticates with the legacy admin token.
    let admin_authenticated = method == Method::POST
        && path == "/v1/organizations"
        && state
            .options
            .admin_token
            .as_deref()
            .zip(supplied_admin)
            .is_some_and(|(expected, supplied)| {
                constant_time_eq(supplied.as_bytes(), expected.as_bytes())
            });
    let unsafe_method = matches!(
        method,
        Method::POST | Method::PUT | Method::PATCH | Method::DELETE
    );
    if let Some(session_id) = auth.session_id.clone()
        && bearer(&headers).is_none()
        && !admin_authenticated
        && unsafe_method
        && !is_login
    {
        let csrf = headers
            .get("x-csrf-token")
            .and_then(|value| value.to_str().ok());
        let valid = state
            .service
            .store
            .validate_session_csrf(&session_id, csrf)
            .await
            .unwrap_or(false);
        if !valid {
            let mut response =
                detail_response(StatusCode::FORBIDDEN, "CSRF token is missing or invalid");
            if path.starts_with("/v1/jobs") {
                response = with_no_store(response);
            }
            return response;
        }
    }
    request.extensions_mut().insert(auth.clone());
    let mut response = next.run(request).await;
    if path.starts_with("/v1/jobs") {
        response = with_no_store(response);
    }
    let should_audit = path.starts_with("/v1/")
        && (unsafe_method
            || path.starts_with("/v1/exports/")
            || path.starts_with("/v1/jobs")
            || AUDITED_READS.contains(&audit_action(method.as_str(), &path).as_str()));
    if let Some(principal) = auth.principal.clone()
        && should_audit
        && !is_login
    {
        let action = audit_action(method.as_str(), &path);
        let resource_id = if path.starts_with("/v1/jobs") {
            action.clone()
        } else {
            path.chars().take(255).collect()
        };
        let _ = state
            .service
            .record_audit(
                &principal,
                &action,
                audit_outcome(response.status().as_u16()),
                auth.session_id.as_deref(),
                Some("http_route"),
                Some(&resource_id),
                Some(json!({"status_code": response.status().as_u16()})),
            )
            .await;
    }
    add_security_headers(response)
}

fn with_no_store(mut response: Response) -> Response {
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, "no-store".parse().expect("static"));
    response
}

/// Route templates whose audit action differs from `"<method> <template>"`.
const ROUTE_ACTIONS: &[(&str, &str, &str)] = &[
    ("POST", "/v1/sandboxes", "sandbox.create"),
    ("DELETE", "/v1/sandboxes/*", "sandbox.terminate"),
    (
        "POST",
        "/v1/sandboxes/terminate",
        "sandbox.terminate_by_labels",
    ),
    ("POST", "/v1/sandboxes/*/execute", "sandbox.execute"),
    ("POST", "/v1/sandboxes/*/attach", "sandbox.attach"),
    ("GET", "/v1/sandboxes/*/files", "sandbox.list_files"),
    ("GET", "/v1/sandboxes/*/files/content", "sandbox.read_file"),
    ("PUT", "/v1/sandboxes/*/files/content", "sandbox.write_file"),
    ("POST", "/v1/sandboxes/*/snapshots", "sandbox.snapshot"),
    ("POST", "/v1/sandboxes/*/suspend", "sandbox.suspend"),
    ("POST", "/v1/sandboxes/*/wake", "sandbox.wake"),
    ("POST", "/v1/sandboxes/*/ports", "sandbox.expose_port"),
    ("PUT", "/v1/sandboxes/*/network", "sandbox.set_network"),
    ("PUT", "/v1/policies/current", "policy.update"),
    (
        "POST",
        "/v1/providers/*/health-check",
        "provider.health_check",
    ),
    ("POST", "/v1/reconciliation/*", "provider.reconcile"),
    ("POST", "/v1/api-keys", "api_key.create"),
    ("DELETE", "/v1/api-keys/*", "api_key.revoke"),
    ("PUT", "/v1/alerts/configuration", "alerts.configure"),
    ("PUT", "/v1/retention/current", "retention.configure"),
    ("POST", "/v1/retention/apply", "retention.apply"),
];

fn template_matches(template: &str, path: &str) -> bool {
    let wanted: Vec<&str> = template.split('/').collect();
    let actual: Vec<&str> = path.split('/').collect();
    if wanted.len() != actual.len() {
        return false;
    }
    wanted
        .iter()
        .zip(actual.iter())
        .all(|(pattern, segment)| *pattern == "*" || pattern == segment)
}

fn audit_action(method: &str, path: &str) -> String {
    for (name_method, template, action) in ROUTE_ACTIONS {
        if *name_method == method && template_matches(template, path) {
            return (*action).to_string();
        }
    }
    format!("{} {path}", method.to_lowercase())
}

// -- helpers ----------------------------------------------------------------

fn invalid(message: impl Into<String>) -> ControlPlaneError {
    ControlPlaneError::new(400, "invalid_request", message)
}

fn forbidden(message: impl Into<String>) -> ControlPlaneError {
    ControlPlaneError::new(403, "forbidden", message)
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

/// Map a control-plane failure to the reference `{"detail": ...}` envelope.
///
/// Structured provider and policy payloads become objects; every other failure
/// is reported as its plain message, matching the exception handlers.
fn problem(err: ControlPlaneError) -> Response {
    let status = StatusCode::from_u16(err.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let detail = match err.details.clone() {
        Some(details) => details,
        None => json!(err.message),
    };
    add_security_headers((status, Json(json!({ "detail": detail }))).into_response())
}

fn require_scope(principal: &Principal, scope: Scope, name: &str) -> Result<(), ControlPlaneError> {
    if principal.allows(scope) {
        Ok(())
    } else {
        Err(forbidden(format!("Missing scope {name}")))
    }
}

async fn current_principal(
    state: &ApiState,
    auth: &RequestAuth,
    headers: &HeaderMap,
) -> Result<Principal, ControlPlaneError> {
    if let Some(token) = bearer(headers) {
        return state.service.authority.authenticate(token).await;
    }
    auth.principal
        .clone()
        .ok_or_else(|| store::authentication("Bearer API key or dashboard session required"))
}

async fn authenticate(
    state: &ApiState,
    auth: &RequestAuth,
    headers: &HeaderMap,
    scope: Scope,
    name: &str,
) -> Result<Principal, ControlPlaneError> {
    let principal = current_principal(state, auth, headers).await?;
    require_scope(&principal, scope, name)?;
    Ok(principal)
}

/// Remove the tenant id and never echo a provider's error text.
fn sandbox_value(mut value: Value) -> Value {
    if let Some(map) = value.as_object_mut() {
        map.remove("organization_id");
        if map
            .get("error")
            .and_then(Value::as_str)
            .is_some_and(|text| !text.is_empty())
        {
            map.insert("error".into(), json!("Sandbox operation failed."));
        }
    }
    value
}

fn sandbox_response(record: &SandboxRecord) -> Value {
    sandbox_value(serde_json::to_value(record).unwrap_or_else(|_| json!({})))
}

fn if_match_version(value: Option<&str>) -> Result<Option<i32>, ControlPlaneError> {
    let Some(value) = value else {
        return Ok(None);
    };
    let normalized = value.trim();
    let normalized = normalized.strip_prefix("W/").unwrap_or(normalized);
    let normalized = normalized.trim_matches('"');
    let version: i32 = normalized
        .parse()
        .map_err(|_| invalid("If-Match must contain a sandbox version"))?;
    if version < 1 {
        return Err(invalid("If-Match must contain a positive sandbox version"));
    }
    Ok(Some(version))
}

fn limit_of(query: Option<i64>, default: i64, max: i64) -> Result<i64, ControlPlaneError> {
    let value = query.unwrap_or(default);
    if !(1..=max).contains(&value) {
        return Err(invalid(format!("limit must be between 1 and {max}")));
    }
    Ok(value)
}

fn cursor_offset(cursor: Option<&str>) -> Result<i64, ControlPlaneError> {
    decode_cursor(cursor).map_err(invalid)
}

fn spreadsheet_safe_csv_rows(columns: &[String], rows: &[Value]) -> Vec<Map<String, Value>> {
    let mut safe_rows = Vec::with_capacity(rows.len());
    for row in rows {
        let mut safe_row = row.as_object().cloned().unwrap_or_default();
        for column in columns {
            let Some(Value::String(text)) = safe_row.get(column).cloned() else {
                continue;
            };
            if !CSV_NUMERIC_COLUMNS.contains(&column.as_str())
                && text.starts_with(CSV_FORMULA_PREFIXES)
            {
                safe_row.insert(column.clone(), json!(format!("'{text}")));
            }
        }
        safe_rows.push(safe_row);
    }
    safe_rows
}

fn csv_field(value: Option<&Value>) -> String {
    let text = match value {
        None | Some(Value::Null) => String::new(),
        Some(Value::String(text)) => text.clone(),
        Some(other) => other.to_string(),
    };
    if text.contains(',') || text.contains('"') || text.contains('\n') || text.contains('\r') {
        format!("\"{}\"", text.replace('"', "\"\""))
    } else {
        text
    }
}

fn csv_document(columns: &[String], rows: &[Map<String, Value>]) -> String {
    let mut out = String::new();
    out.push_str(&columns.join(","));
    out.push_str("\r\n");
    for row in rows {
        let fields: Vec<String> = columns
            .iter()
            .map(|column| csv_field(row.get(column)))
            .collect();
        out.push_str(&fields.join(","));
        out.push_str("\r\n");
    }
    out
}

// -- session ----------------------------------------------------------------

async fn create_dashboard_session(
    State(state): State<ApiState>,
    Json(body): Json<DashboardLogin>,
) -> Response {
    let Some(api_key) = body.api_key else {
        return detail_response(StatusCode::UNPROCESSABLE_ENTITY, "api_key is required");
    };
    if api_key.is_empty() || api_key.chars().count() > 512 {
        return detail_response(
            StatusCode::UNPROCESSABLE_ENTITY,
            "api_key must be 1 to 512 characters",
        );
    }
    let timestamp = state.service.now_iso();
    let session = state
        .service
        .store
        .create_web_session(
            &api_key,
            state.options.session_ttl_seconds,
            Some(&timestamp),
        )
        .await;
    let (token, csrf_token, session_id, principal) = match session {
        Ok(value) => value,
        Err(error) => return problem(error),
    };
    let _ = state
        .service
        .record_audit(
            &principal,
            "dashboard.login",
            "success",
            Some(&session_id),
            Some("dashboard_session"),
            Some(&session_id),
            None,
        )
        .await;
    let cookie = format!(
        "bespoke_dashboard_session={token}; Max-Age={}; Path=/; HttpOnly; SameSite=Strict{}",
        state.options.session_ttl_seconds,
        if state.options.session_cookie_secure {
            "; Secure"
        } else {
            ""
        }
    );
    let mut response = add_security_headers(
        Json(json!({
            "authenticated": true,
            "csrf_token": csrf_token,
            "expires_in": state.options.session_ttl_seconds,
        }))
        .into_response(),
    );
    response.headers_mut().insert(
        header::SET_COOKIE,
        cookie.parse().expect("cookie is header-safe"),
    );
    response
}

async fn delete_dashboard_session(
    State(state): State<ApiState>,
    Extension(auth): Extension<RequestAuth>,
    headers: HeaderMap,
) -> Response {
    let principal = match current_principal(&state, &auth, &headers).await {
        Ok(principal) => principal,
        Err(error) => return problem(error),
    };
    let Some(session_id) = auth.session_id.clone() else {
        return problem(invalid("dashboard session is not active"));
    };
    let timestamp = state.service.now_iso();
    if let Err(error) = state
        .service
        .store
        .revoke_web_session(&session_id, Some(&timestamp))
        .await
    {
        return problem(error);
    }
    let _ = state
        .service
        .record_audit(
            &principal,
            "dashboard.logout",
            "success",
            Some(&session_id),
            Some("dashboard_session"),
            Some(&session_id),
            None,
        )
        .await;
    let cookie = format!(
        "bespoke_dashboard_session=; Max-Age=0; Path=/; HttpOnly; SameSite=Strict{}",
        if state.options.session_cookie_secure {
            "; Secure"
        } else {
            ""
        }
    );
    let mut response = no_content();
    response.headers_mut().insert(
        header::SET_COOKIE,
        cookie.parse().expect("cookie is header-safe"),
    );
    response
}

async fn session(
    State(state): State<ApiState>,
    Extension(auth): Extension<RequestAuth>,
    headers: HeaderMap,
) -> Response {
    let principal = match current_principal(&state, &auth, &headers).await {
        Ok(principal) => principal,
        Err(error) => return problem(error),
    };
    let role = if principal.allows(Scope::PoliciesWrite) && principal.allows(Scope::ProvidersWrite)
    {
        "administrator"
    } else if principal.allows(Scope::SandboxesTerminate) {
        "operator"
    } else {
        "observer"
    };
    let mut result = Map::new();
    result.insert("api_key_id".into(), json!(principal.api_key_id));
    result.insert(
        "scopes".into(),
        json!(
            principal
                .scopes
                .iter()
                .map(|scope| scope.as_str())
                .collect::<Vec<_>>()
        ),
    );
    result.insert("role".into(), json!(role));
    result.insert(
        "can_terminate".into(),
        json!(principal.allows(Scope::SandboxesTerminate)),
    );
    result.insert(
        "can_view_policy".into(),
        json!(principal.allows(Scope::PoliciesRead) && principal.allows(Scope::UsageRead)),
    );
    result.insert(
        "can_manage_policy".into(),
        json!(principal.allows(Scope::PoliciesWrite)),
    );
    result.insert(
        "can_view_providers".into(),
        json!(principal.allows(Scope::ProvidersRead)),
    );
    result.insert(
        "can_manage_providers".into(),
        json!(principal.allows(Scope::ProvidersWrite)),
    );
    result.insert(
        "can_create".into(),
        json!(principal.allows(Scope::SandboxesCreate)),
    );
    result.insert(
        "can_view_usage".into(),
        json!(principal.allows(Scope::UsageRead)),
    );
    result.insert(
        "can_view_alerts".into(),
        json!(principal.allows(Scope::AlertsRead)),
    );
    result.insert(
        "can_view_audit".into(),
        json!(principal.allows(Scope::AuditRead)),
    );
    result.insert(
        "can_export".into(),
        json!(principal.allows(Scope::ExportsRead)),
    );
    result.insert(
        "auth_mode".into(),
        json!(if auth.session_id.is_some() {
            "session"
        } else {
            "api_key"
        }),
    );
    if let Some(session_id) = auth.session_id.as_deref() {
        if let Ok(token) = state.service.store.session_csrf_token(session_id).await {
            result.insert("csrf_token".into(), json!(token));
        }
    }
    ok(Value::Object(result))
}

// -- policy and providers ---------------------------------------------------

fn policy_value(policy: &crate::control_plane::models::OrganizationPolicy) -> Value {
    let mut value = serde_json::to_value(policy).unwrap_or_else(|_| json!({}));
    if let Some(map) = value.as_object_mut() {
        map.remove("organization_id");
    }
    value
}

async fn get_policy(
    State(state): State<ApiState>,
    Extension(auth): Extension<RequestAuth>,
    headers: HeaderMap,
) -> Response {
    let principal = match authenticate(
        &state,
        &auth,
        &headers,
        Scope::PoliciesRead,
        "policies:read",
    )
    .await
    {
        Ok(principal) => principal,
        Err(error) => return problem(error),
    };
    match state.service.get_policy(&principal).await {
        Ok(policy) => ok(policy_value(&policy)),
        Err(error) => problem(error),
    }
}

async fn set_policy(
    State(state): State<ApiState>,
    Extension(auth): Extension<RequestAuth>,
    headers: HeaderMap,
    Json(body): Json<OrganizationPolicyUpdate>,
) -> Response {
    let principal = match authenticate(
        &state,
        &auth,
        &headers,
        Scope::PoliciesWrite,
        "policies:write",
    )
    .await
    {
        Ok(principal) => principal,
        Err(error) => return problem(error),
    };
    if let Some(value) = body.max_concurrent_sandboxes
        && value < 0
    {
        return detail_response(
            StatusCode::UNPROCESSABLE_ENTITY,
            "max_concurrent_sandboxes must be non-negative",
        );
    }
    if let Some(value) = body.max_sandbox_lifetime_secs
        && value <= 0
    {
        return detail_response(
            StatusCode::UNPROCESSABLE_ENTITY,
            "max_sandbox_lifetime_secs must be positive",
        );
    }
    for (name, value) in [
        ("hourly_spend_limit_usd", &body.hourly_spend_limit_usd),
        ("daily_spend_limit_usd", &body.daily_spend_limit_usd),
    ] {
        if let Some(text) = value
            && text.trim().parse::<f64>().is_err()
        {
            return detail_response(
                StatusCode::UNPROCESSABLE_ENTITY,
                format!("{name} must be a decimal amount"),
            );
        }
    }
    let update = crate::control_plane::store::PolicyUpdate {
        actor_api_key_id: principal.api_key_id.clone(),
        max_concurrent_sandboxes: body.max_concurrent_sandboxes,
        hourly_spend_limit_usd: body.hourly_spend_limit_usd,
        daily_spend_limit_usd: body.daily_spend_limit_usd,
        allowed_backends: body.allowed_backends,
        allowed_gpu_types: body.allowed_gpu_types,
        max_sandbox_lifetime_secs: body.max_sandbox_lifetime_secs,
        timestamp: None,
    };
    match state.service.set_policy(&principal, update).await {
        Ok(policy) => ok(policy_value(&policy)),
        Err(error) => problem(error),
    }
}

async fn policy_summary(
    State(state): State<ApiState>,
    Extension(auth): Extension<RequestAuth>,
    headers: HeaderMap,
) -> Response {
    let principal = match authenticate(
        &state,
        &auth,
        &headers,
        Scope::PoliciesRead,
        "policies:read",
    )
    .await
    {
        Ok(principal) => principal,
        Err(error) => return problem(error),
    };
    match state.service.policy_summary(&principal).await {
        Ok(mut summary) => {
            if let Some(map) = summary.as_object_mut()
                && let Some(policy) = map.get_mut("policy")
                && let Some(policy) = policy.as_object_mut()
            {
                policy.remove("organization_id");
            }
            ok(summary)
        }
        Err(error) => problem(error),
    }
}

async fn provider_summary(
    State(state): State<ApiState>,
    Extension(auth): Extension<RequestAuth>,
    headers: HeaderMap,
) -> Response {
    let principal = match authenticate(
        &state,
        &auth,
        &headers,
        Scope::ProvidersRead,
        "providers:read",
    )
    .await
    {
        Ok(principal) => principal,
        Err(error) => return problem(error),
    };
    match state.service.provider_summary(&principal).await {
        Ok(items) => ok(json!({"items": items})),
        Err(error) => problem(error),
    }
}

async fn check_provider_health(
    State(state): State<ApiState>,
    Extension(auth): Extension<RequestAuth>,
    headers: HeaderMap,
    Path(backend): Path<String>,
) -> Response {
    let principal = match authenticate(
        &state,
        &auth,
        &headers,
        Scope::ProvidersWrite,
        "providers:write",
    )
    .await
    {
        Ok(principal) => principal,
        Err(error) => return problem(error),
    };
    match state
        .service
        .check_provider_health(&principal, &backend)
        .await
    {
        Ok(value) => ok(value),
        Err(error) => problem(error),
    }
}

// -- alerts -----------------------------------------------------------------

fn alert_value(configuration: &crate::control_plane::models::AlertConfiguration) -> Value {
    let mut value = serde_json::to_value(configuration).unwrap_or_else(|_| json!({}));
    if let Some(map) = value.as_object_mut() {
        map.remove("organization_id");
    }
    value
}

async fn get_alert_configuration(
    State(state): State<ApiState>,
    Extension(auth): Extension<RequestAuth>,
    headers: HeaderMap,
) -> Response {
    let principal =
        match authenticate(&state, &auth, &headers, Scope::AlertsRead, "alerts:read").await {
            Ok(principal) => principal,
            Err(error) => return problem(error),
        };
    match state.service.get_alert_configuration(&principal).await {
        Ok(configuration) => ok(alert_value(&configuration)),
        Err(error) => problem(error),
    }
}

async fn set_alert_configuration(
    State(state): State<ApiState>,
    Extension(auth): Extension<RequestAuth>,
    headers: HeaderMap,
    Json(body): Json<AlertConfigurationUpdate>,
) -> Response {
    let principal =
        match authenticate(&state, &auth, &headers, Scope::AlertsWrite, "alerts:write").await {
            Ok(principal) => principal,
            Err(error) => return problem(error),
        };
    // Pydantic's defaults are supplied only when the field was omitted, so an
    // omitted unexpected/exit or stale threshold must not overwrite state.
    let mut omitted: BTreeSet<String> = BTreeSet::new();
    if body.unexpected_exit_enabled.is_none() {
        omitted.insert("unexpected_exit_enabled".into());
    }
    if body.stale_observation_secs.is_none() {
        omitted.insert("stale_observation_secs".into());
    }
    let settings = AlertSettings {
        budget_threshold_percent: body.budget_threshold_percent,
        repeated_failures_count: body.repeated_failures_count,
        repeated_failures_window_minutes: body.repeated_failures_window_minutes.unwrap_or(60),
        provider_degradation_enabled: body.provider_degradation_enabled.unwrap_or(true),
        long_running_secs: body.long_running_secs,
        failed_cleanup_enabled: body.failed_cleanup_enabled.unwrap_or(true),
        unexpected_exit_enabled: body.unexpected_exit_enabled.or(Some(true)),
        stale_observation_secs: body.stale_observation_secs,
        preserve_omitted_fields: omitted,
    };
    match state
        .service
        .set_alert_configuration(&principal, settings)
        .await
    {
        Ok(configuration) => ok(alert_value(&configuration)),
        Err(error) => problem(error),
    }
}

async fn list_alerts(
    State(state): State<ApiState>,
    Extension(auth): Extension<RequestAuth>,
    headers: HeaderMap,
    Query(query): Query<CursorQuery>,
) -> Response {
    let principal =
        match authenticate(&state, &auth, &headers, Scope::AlertsRead, "alerts:read").await {
            Ok(principal) => principal,
            Err(error) => return problem(error),
        };
    let limit = match limit_of(query.limit, 50, 200) {
        Ok(limit) => limit,
        Err(error) => return problem(error),
    };
    let offset = match cursor_offset(query.cursor.as_deref()) {
        Ok(offset) => offset,
        Err(error) => return problem(error),
    };
    match state.service.alert_history(&principal, offset, limit).await {
        Ok((items, next)) => ok(json!({
            "items": items,
            "next_cursor": encode_cursor(next.unwrap_or(0)),
        })),
        Err(error) => problem(error),
    }
}

async fn lifecycle_overview(
    State(state): State<ApiState>,
    Extension(auth): Extension<RequestAuth>,
    headers: HeaderMap,
    Query(query): Query<LifecycleQuery>,
) -> Response {
    let principal = match authenticate(
        &state,
        &auth,
        &headers,
        Scope::SandboxesRead,
        "sandboxes:read",
    )
    .await
    {
        Ok(principal) => principal,
        Err(error) => return problem(error),
    };
    let limit = match limit_of(query.limit, 50, 200) {
        Ok(limit) => limit,
        Err(error) => return problem(error),
    };
    if query.stale_secs.is_some_and(|value| value < 1) {
        return detail_response(
            StatusCode::UNPROCESSABLE_ENTITY,
            "stale_secs must be greater than or equal to 1",
        );
    }
    let offset = match cursor_offset(query.cursor.as_deref()) {
        Ok(offset) => offset,
        Err(error) => return problem(error),
    };
    match state
        .service
        .lifecycle_overview(
            &principal,
            query.issue_type.as_deref(),
            query.backend.as_deref(),
            query.stale_secs,
            offset,
            limit,
        )
        .await
    {
        Ok((items, next)) => ok(json!({
            "items": items,
            "next_cursor": encode_cursor(next.unwrap_or(0)),
        })),
        Err(error) => problem(error),
    }
}

// -- webhooks ---------------------------------------------------------------

async fn create_webhook(
    State(state): State<ApiState>,
    Extension(auth): Extension<RequestAuth>,
    headers: HeaderMap,
    Json(body): Json<WebhookCreateRequest>,
) -> Response {
    let principal =
        match authenticate(&state, &auth, &headers, Scope::AlertsWrite, "alerts:write").await {
            Ok(principal) => principal,
            Err(error) => return problem(error),
        };
    let Some(url) = body.url else {
        return detail_response(StatusCode::UNPROCESSABLE_ENTITY, "url is required");
    };
    if url.is_empty() || url.chars().count() > 2048 {
        return detail_response(
            StatusCode::UNPROCESSABLE_ENTITY,
            "url must be 1 to 2048 characters",
        );
    }
    match state
        .service
        .create_webhook(&principal, &url, body.event_types, None, false)
        .await
    {
        Ok(value) => ok(value),
        Err(error) => problem(error),
    }
}

async fn list_webhooks(
    State(state): State<ApiState>,
    Extension(auth): Extension<RequestAuth>,
    headers: HeaderMap,
) -> Response {
    let principal =
        match authenticate(&state, &auth, &headers, Scope::AlertsRead, "alerts:read").await {
            Ok(principal) => principal,
            Err(error) => return problem(error),
        };
    match state.service.list_webhooks(&principal).await {
        Ok(items) => ok(json!({"items": items})),
        Err(error) => problem(error),
    }
}

async fn delete_webhook(
    State(state): State<ApiState>,
    Extension(auth): Extension<RequestAuth>,
    headers: HeaderMap,
    Path(webhook_id): Path<String>,
) -> Response {
    let principal =
        match authenticate(&state, &auth, &headers, Scope::AlertsWrite, "alerts:write").await {
            Ok(principal) => principal,
            Err(error) => return problem(error),
        };
    match state.service.delete_webhook(&principal, &webhook_id).await {
        Ok(()) => ok(json!({"deleted": true, "id": webhook_id})),
        Err(error) => problem(error),
    }
}

// -- audit and retention ----------------------------------------------------

async fn list_audit(
    State(state): State<ApiState>,
    Extension(auth): Extension<RequestAuth>,
    headers: HeaderMap,
    Query(query): Query<CursorQuery>,
) -> Response {
    let principal =
        match authenticate(&state, &auth, &headers, Scope::AuditRead, "audit:read").await {
            Ok(principal) => principal,
            Err(error) => return problem(error),
        };
    let limit = match limit_of(query.limit, 50, 200) {
        Ok(limit) => limit,
        Err(error) => return problem(error),
    };
    let offset = match cursor_offset(query.cursor.as_deref()) {
        Ok(offset) => offset,
        Err(error) => return problem(error),
    };
    match state.service.audit_history(&principal, offset, limit).await {
        Ok((items, next)) => ok(json!({
            "items": items,
            "next_cursor": encode_cursor(next.unwrap_or(0)),
        })),
        Err(error) => problem(error),
    }
}

fn retention_value(policy: &crate::control_plane::models::RetentionPolicy) -> Value {
    let mut value = serde_json::to_value(policy).unwrap_or_else(|_| json!({}));
    if let Some(map) = value.as_object_mut() {
        map.remove("organization_id");
    }
    value
}

async fn get_retention_policy(
    State(state): State<ApiState>,
    Extension(auth): Extension<RequestAuth>,
    headers: HeaderMap,
) -> Response {
    let principal = match authenticate(
        &state,
        &auth,
        &headers,
        Scope::RetentionRead,
        "retention:read",
    )
    .await
    {
        Ok(principal) => principal,
        Err(error) => return problem(error),
    };
    match state.service.get_retention_policy(&principal).await {
        Ok(policy) => ok(retention_value(&policy)),
        Err(error) => problem(error),
    }
}

async fn set_retention_policy(
    State(state): State<ApiState>,
    Extension(auth): Extension<RequestAuth>,
    headers: HeaderMap,
    Json(body): Json<RetentionPolicyUpdate>,
) -> Response {
    let principal = match authenticate(
        &state,
        &auth,
        &headers,
        Scope::RetentionWrite,
        "retention:write",
    )
    .await
    {
        Ok(principal) => principal,
        Err(error) => return problem(error),
    };
    let operational = body.operational_days.unwrap_or(90);
    let audit = body.audit_days.unwrap_or(365);
    if !(1..=3650).contains(&operational) || !(1..=3650).contains(&audit) {
        return detail_response(
            StatusCode::UNPROCESSABLE_ENTITY,
            "retention days must be between 1 and 3650",
        );
    }
    match state
        .service
        .set_retention_policy(&principal, operational, audit)
        .await
    {
        Ok(policy) => ok(retention_value(&policy)),
        Err(error) => problem(error),
    }
}

async fn apply_retention(
    State(state): State<ApiState>,
    Extension(auth): Extension<RequestAuth>,
    headers: HeaderMap,
) -> Response {
    let principal = match authenticate(
        &state,
        &auth,
        &headers,
        Scope::RetentionWrite,
        "retention:write",
    )
    .await
    {
        Ok(principal) => principal,
        Err(error) => return problem(error),
    };
    match state.service.apply_retention(&principal).await {
        Ok(deleted) => ok(json!(deleted)),
        Err(error) => problem(error),
    }
}

async fn export_csv(
    State(state): State<ApiState>,
    Extension(auth): Extension<RequestAuth>,
    headers: HeaderMap,
    Path(file): Path<String>,
    Query(query): Query<CursorQuery>,
) -> Response {
    let principal =
        match authenticate(&state, &auth, &headers, Scope::ExportsRead, "exports:read").await {
            Ok(principal) => principal,
            Err(error) => return problem(error),
        };
    let Some(kind) = file.strip_suffix(".csv") else {
        return detail_response(StatusCode::NOT_FOUND, "Not Found");
    };
    let limit = match limit_of(query.limit, 500, 1000) {
        Ok(limit) => limit,
        Err(error) => return problem(error),
    };
    let offset = match cursor_offset(query.cursor.as_deref()) {
        Ok(offset) => offset,
        Err(error) => return problem(error),
    };
    let (columns, rows, next) = match state
        .service
        .export_rows(&principal, kind, offset, limit)
        .await
    {
        Ok(value) => value,
        Err(error) => return problem(error),
    };
    let safe_rows = spreadsheet_safe_csv_rows(&columns, &rows);
    let body = csv_document(&columns, &safe_rows);
    let mut response = add_security_headers(
        (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "text/csv; charset=utf-8")],
            body,
        )
            .into_response(),
    );
    response.headers_mut().insert(
        header::CONTENT_DISPOSITION,
        format!("attachment; filename=\"bespoke-{kind}.csv\"")
            .parse()
            .expect("filename is header-safe"),
    );
    if let Some(next) = next
        && let Some(cursor) = encode_cursor(next)
    {
        if let Ok(value) = cursor.parse() {
            response.headers_mut().insert("x-next-cursor", value);
        }
    }
    response
}

// -- organizations and keys -------------------------------------------------

async fn create_organization(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Json(body): Json<OrganizationCreate>,
) -> Response {
    let Some(expected) = state.options.admin_token.clone() else {
        return detail_response(
            StatusCode::SERVICE_UNAVAILABLE,
            "organization bootstrap is disabled",
        );
    };
    let supplied = headers
        .get("x-control-plane-admin")
        .and_then(|value| value.to_str().ok());
    let Some(supplied) = supplied else {
        return detail_response(
            StatusCode::UNAUTHORIZED,
            "invalid control-plane admin token",
        );
    };
    if !constant_time_eq(supplied.as_bytes(), expected.as_bytes()) {
        return detail_response(
            StatusCode::UNAUTHORIZED,
            "invalid control-plane admin token",
        );
    }
    let name = body.name.unwrap_or_default();
    if name.is_empty() || name.chars().count() > 200 {
        return detail_response(
            StatusCode::UNPROCESSABLE_ENTITY,
            "name must be 1 to 200 characters",
        );
    }
    // The admin header is the only credential here: bootstrap must not go
    // through `issue_api_key`, which requires the very scope it is creating.
    match state.service.bootstrap_organization(&name).await {
        Ok((organization, api_key)) => created(json!({
            "organization": organization,
            "api_key": api_key,
        })),
        Err(error) => problem(error),
    }
}

async fn list_api_keys(
    State(state): State<ApiState>,
    Extension(auth): Extension<RequestAuth>,
    headers: HeaderMap,
) -> Response {
    let principal =
        match authenticate(&state, &auth, &headers, Scope::KeysWrite, "keys:write").await {
            Ok(principal) => principal,
            Err(error) => return problem(error),
        };
    match state
        .service
        .store
        .list_api_keys(&principal.organization_id)
        .await
    {
        Ok(keys) => ok(json!(keys)),
        Err(error) => problem(error),
    }
}

async fn issue_api_key(
    State(state): State<ApiState>,
    Extension(auth): Extension<RequestAuth>,
    headers: HeaderMap,
    Json(body): Json<APIKeyCreate>,
) -> Response {
    let principal =
        match authenticate(&state, &auth, &headers, Scope::KeysWrite, "keys:write").await {
            Ok(principal) => principal,
            Err(error) => return problem(error),
        };
    let name = body.name.unwrap_or_default();
    if name.is_empty() || name.chars().count() > 200 {
        return detail_response(
            StatusCode::UNPROCESSABLE_ENTITY,
            "name must be 1 to 200 characters",
        );
    }
    let scopes = body.scopes.unwrap_or_else(|| vec!["*".to_string()]);
    match state
        .service
        .issue_api_key(&principal, &name, &scopes, body.expires_at.as_deref())
        .await
    {
        Ok(issued) => created(issued),
        Err(error) => problem(error),
    }
}

async fn revoke_api_key(
    State(state): State<ApiState>,
    Extension(auth): Extension<RequestAuth>,
    headers: HeaderMap,
    Path(key_id): Path<String>,
) -> Response {
    let principal =
        match authenticate(&state, &auth, &headers, Scope::KeysWrite, "keys:write").await {
            Ok(principal) => principal,
            Err(error) => return problem(error),
        };
    match state
        .service
        .store
        .revoke_api_key(&principal.organization_id, &key_id)
        .await
    {
        Ok(()) => no_content(),
        Err(error) => problem(error),
    }
}

// -- sandboxes --------------------------------------------------------------

async fn create_sandbox(
    State(state): State<ApiState>,
    Extension(auth): Extension<RequestAuth>,
    headers: HeaderMap,
    Json(body): Json<SandboxCreate>,
) -> Response {
    let principal = match authenticate(
        &state,
        &auth,
        &headers,
        Scope::SandboxesCreate,
        "sandboxes:create",
    )
    .await
    {
        Ok(principal) => principal,
        Err(error) => return problem(error),
    };
    if let Some(cpu) = body.cpu
        && cpu <= 0.0
    {
        return detail_response(StatusCode::UNPROCESSABLE_ENTITY, "cpu must be > 0");
    }
    for (name, value) in [
        ("memory_mb", body.memory_mb),
        ("disk_mb", body.disk_mb),
        ("timeout_secs", body.timeout_secs),
    ] {
        if value.is_some_and(|value| value <= 0) {
            return detail_response(
                StatusCode::UNPROCESSABLE_ENTITY,
                format!("{name} must be > 0"),
            );
        }
    }
    if body.idle_timeout_secs.is_some_and(|value| value < 60) {
        return detail_response(
            StatusCode::UNPROCESSABLE_ENTITY,
            "idle_timeout_secs must be >= 60",
        );
    }
    if let Err(message) = validate_labels(body.labels.as_ref(), false) {
        return detail_response(StatusCode::UNPROCESSABLE_ENTITY, message);
    }
    let mut values = Map::new();
    let mut push = |key: &str, value: Option<Value>| {
        if let Some(value) = value {
            values.insert(key.to_string(), value);
        }
    };
    push("preset", body.preset.map(Value::String));
    push(
        "cpu",
        body.cpu
            .and_then(serde_json::Number::from_f64)
            .map(Value::Number),
    );
    push("memory_mb", body.memory_mb.map(|value| json!(value)));
    push("disk_mb", body.disk_mb.map(|value| json!(value)));
    push("gpu", body.gpu.map(Value::String));
    push("timeout_secs", body.timeout_secs.map(|value| json!(value)));
    push(
        "idle_timeout_secs",
        body.idle_timeout_secs.map(|value| json!(value)),
    );
    push("image", body.image.map(Value::String));
    push("env_vars", body.env_vars.map(|value| json!(value)));
    push(
        "allow_internet",
        body.allow_internet.map(|value| json!(value)),
    );
    push("app_name", body.app_name.map(Value::String));
    push("template", body.template.map(Value::String));
    push("snapshot_id", body.snapshot_id.map(Value::String));
    push("workdir", body.workdir.map(Value::String));
    push("docker", body.docker.map(|value| json!(value)));
    push("git_repo", body.git_repo.map(Value::String));
    push("git_ref", body.git_ref.map(Value::String));
    if let Some(network) = &body.network {
        match network.to_policy() {
            Ok(policy) => {
                values.insert(
                    "network".into(),
                    json!({
                        "mode": policy.mode.as_str(),
                        "domains": policy.domains,
                        "cidrs": policy.cidrs,
                    }),
                );
            }
            Err(error) => return problem(error),
        }
    }
    let config = Value::Object(values);
    let idempotency_key = headers
        .get("idempotency-key")
        .and_then(|value| value.to_str().ok());
    match state
        .service
        .create_sandbox(
            &principal,
            body.backend.as_deref(),
            &config,
            idempotency_key,
            body.labels.as_ref(),
            body.placement.as_ref(),
        )
        .await
    {
        Ok(record) => created(sandbox_response(&record)),
        Err(error) => problem(error),
    }
}

async fn list_sandboxes(
    State(state): State<ApiState>,
    Extension(auth): Extension<RequestAuth>,
    headers: HeaderMap,
    Query(query): Query<SandboxListQuery>,
) -> Response {
    let principal = match authenticate(
        &state,
        &auth,
        &headers,
        Scope::SandboxesRead,
        "sandboxes:read",
    )
    .await
    {
        Ok(principal) => principal,
        Err(error) => return problem(error),
    };
    let selector =
        match crate::control_plane::labels::parse_label_selector(query.label.as_deref(), true) {
            Ok(selector) => selector,
            Err(message) => return detail_response(StatusCode::UNPROCESSABLE_ENTITY, message),
        };
    if selector.len() > MAX_LABELS {
        return detail_response(
            StatusCode::UNPROCESSABLE_ENTITY,
            format!("at most {MAX_LABELS} labels are allowed"),
        );
    }
    match state
        .service
        .list_sandboxes(&principal, Some(&selector))
        .await
    {
        Ok(records) => ok(json!(
            records.iter().map(sandbox_response).collect::<Vec<_>>()
        )),
        Err(error) => problem(error),
    }
}

async fn terminate_sandboxes_by_labels(
    State(state): State<ApiState>,
    Extension(auth): Extension<RequestAuth>,
    headers: HeaderMap,
    Json(body): Json<LabelSelector>,
) -> Response {
    let principal = match authenticate(
        &state,
        &auth,
        &headers,
        Scope::SandboxesTerminate,
        "sandboxes:terminate",
    )
    .await
    {
        Ok(principal) => principal,
        Err(error) => return problem(error),
    };
    if body.labels.is_empty() {
        return detail_response(StatusCode::UNPROCESSABLE_ENTITY, "labels must not be empty");
    }
    if let Err(message) = validate_labels(Some(&body.labels), true) {
        return detail_response(StatusCode::UNPROCESSABLE_ENTITY, message);
    }
    match state
        .service
        .terminate_sandboxes_by_labels(&principal, &body.labels)
        .await
    {
        Ok(items) => ok(json!({"items": items})),
        Err(error) => problem(error),
    }
}

async fn get_sandbox(
    State(state): State<ApiState>,
    Extension(auth): Extension<RequestAuth>,
    headers: HeaderMap,
    Path(sandbox_id): Path<String>,
) -> Response {
    let principal = match authenticate(
        &state,
        &auth,
        &headers,
        Scope::SandboxesRead,
        "sandboxes:read",
    )
    .await
    {
        Ok(principal) => principal,
        Err(error) => return problem(error),
    };
    match state.service.get_sandbox(&principal, &sandbox_id).await {
        Ok(record) => ok(sandbox_response(&record)),
        Err(error) => problem(error),
    }
}

async fn sandbox_detail(
    State(state): State<ApiState>,
    Extension(auth): Extension<RequestAuth>,
    headers: HeaderMap,
    Path(sandbox_id): Path<String>,
) -> Response {
    let principal = match authenticate(
        &state,
        &auth,
        &headers,
        Scope::SandboxesRead,
        "sandboxes:read",
    )
    .await
    {
        Ok(principal) => principal,
        Err(error) => return problem(error),
    };
    match state.service.sandbox_detail(&principal, &sandbox_id).await {
        Ok(mut detail) => {
            if let Some(map) = detail.as_object_mut() {
                if let Some(sandbox) = map.remove("sandbox") {
                    map.insert("sandbox".into(), sandbox_value(sandbox));
                }
                if let Some(Value::Array(attempts)) = map.get_mut("attempts") {
                    for attempt in attempts {
                        if let Some(attempt) = attempt.as_object_mut() {
                            attempt.remove("error_json");
                        }
                    }
                }
                if let Some(Value::Array(executions)) = map.get_mut("executions") {
                    for execution in executions {
                        if let Some(execution) = execution.as_object_mut() {
                            execution.remove("response_json");
                        }
                    }
                }
            }
            ok(detail)
        }
        Err(error) => problem(error),
    }
}

async fn resource_usage(
    State(state): State<ApiState>,
    Extension(auth): Extension<RequestAuth>,
    headers: HeaderMap,
    Path(sandbox_id): Path<String>,
) -> Response {
    let principal =
        match authenticate(&state, &auth, &headers, Scope::UsageRead, "usage:read").await {
            Ok(principal) => principal,
            Err(error) => return problem(error),
        };
    match state.service.resource_usage(&principal, &sandbox_id).await {
        Ok(value) => ok(value),
        Err(error) => problem(error),
    }
}

async fn set_network(
    State(state): State<ApiState>,
    Extension(auth): Extension<RequestAuth>,
    headers: HeaderMap,
    Path(sandbox_id): Path<String>,
    Json(body): Json<NetworkPolicyRequest>,
) -> Response {
    let principal = match authenticate(
        &state,
        &auth,
        &headers,
        Scope::SandboxesNetwork,
        "sandboxes:network",
    )
    .await
    {
        Ok(principal) => principal,
        Err(error) => return problem(error),
    };
    let policy = match body.to_policy() {
        Ok(policy) => policy,
        Err(error) => return problem(error),
    };
    match state
        .service
        .set_network(&principal, &sandbox_id, &policy)
        .await
    {
        Ok(record) => ok(sandbox_response(&record)),
        Err(error) => problem(error),
    }
}

async fn attach_sandbox(
    State(state): State<ApiState>,
    Extension(auth): Extension<RequestAuth>,
    headers: HeaderMap,
    Path(sandbox_id): Path<String>,
    request: Request,
) -> Response {
    let principal = match authenticate(
        &state,
        &auth,
        &headers,
        Scope::SandboxesExecute,
        "sandboxes:execute",
    )
    .await
    {
        Ok(principal) => principal,
        Err(error) => return problem(error),
    };
    let has_query = request.uri().query().is_some();
    let body = request.into_body();
    let bytes = axum::body::to_bytes(body, state.options.max_file_bytes)
        .await
        .unwrap_or_default();
    if has_query || !bytes.is_empty() {
        // Do not echo rejected provider documents or credential values in
        // validation responses. The path is the entire attachment request.
        return problem(invalid("Attachment accepts only a hosted sandbox ID."));
    }
    match state.service.attach_sandbox(&principal, &sandbox_id).await {
        Ok(record) => ok(sandbox_response(&record)),
        Err(error) => problem(error),
    }
}

async fn execute(
    State(state): State<ApiState>,
    Extension(auth): Extension<RequestAuth>,
    headers: HeaderMap,
    Path(sandbox_id): Path<String>,
    Json(body): Json<ExecuteRequest>,
) -> Response {
    let principal = match authenticate(
        &state,
        &auth,
        &headers,
        Scope::SandboxesExecute,
        "sandboxes:execute",
    )
    .await
    {
        Ok(principal) => principal,
        Err(error) => return problem(error),
    };
    if body.code.is_none() == body.command.is_none() {
        return problem(invalid("provide exactly one of code or command"));
    }
    let idempotency_key = headers
        .get("idempotency-key")
        .and_then(|value| value.to_str().ok());
    match state
        .service
        .execute(
            &principal,
            &sandbox_id,
            body.code.as_deref(),
            body.language.as_deref().unwrap_or("python"),
            body.command.as_deref(),
            body.args.as_deref(),
            idempotency_key,
        )
        .await
    {
        Ok(value) => ok(value),
        Err(error) => problem(error),
    }
}

fn too_large_response(max_file_bytes: usize) -> Response {
    detail_response(
        StatusCode::PAYLOAD_TOO_LARGE,
        format!("file exceeds the {max_file_bytes}-byte limit for one hosted file request"),
    )
}

async fn list_files(
    State(state): State<ApiState>,
    Extension(auth): Extension<RequestAuth>,
    headers: HeaderMap,
    Path(sandbox_id): Path<String>,
    Query(query): Query<FileQuery>,
) -> Response {
    let principal = match authenticate(
        &state,
        &auth,
        &headers,
        Scope::SandboxesExecute,
        "sandboxes:execute",
    )
    .await
    {
        Ok(principal) => principal,
        Err(error) => return problem(error),
    };
    let path = query.path.unwrap_or_else(|| "/".into());
    if path.is_empty() || path.chars().count() > 4096 {
        return detail_response(
            StatusCode::UNPROCESSABLE_ENTITY,
            "path must be 1 to 4096 characters",
        );
    }
    match state
        .service
        .list_files(&principal, &sandbox_id, &path)
        .await
    {
        Ok(items) => ok(json!({"items": items})),
        Err(error) => problem(error),
    }
}

async fn read_file(
    State(state): State<ApiState>,
    Extension(auth): Extension<RequestAuth>,
    headers: HeaderMap,
    Path(sandbox_id): Path<String>,
    Query(query): Query<FileQuery>,
) -> Response {
    let principal = match authenticate(
        &state,
        &auth,
        &headers,
        Scope::SandboxesExecute,
        "sandboxes:execute",
    )
    .await
    {
        Ok(principal) => principal,
        Err(error) => return problem(error),
    };
    let Some(path) = query.path else {
        return detail_response(StatusCode::UNPROCESSABLE_ENTITY, "path is required");
    };
    if path.is_empty() || path.chars().count() > 4096 {
        return detail_response(
            StatusCode::UNPROCESSABLE_ENTITY,
            "path must be 1 to 4096 characters",
        );
    }
    let max_file_bytes = state.options.max_file_bytes;
    match state
        .service
        .read_file(&principal, &sandbox_id, &path, Some(max_file_bytes as i64))
        .await
    {
        Ok(content) => {
            let mut response = add_security_headers(
                (
                    StatusCode::OK,
                    [(header::CONTENT_TYPE, "application/octet-stream")],
                    content,
                )
                    .into_response(),
            );
            response = with_no_store(response);
            response
        }
        Err(error) if error.status == 413 => too_large_response(max_file_bytes),
        Err(error) => problem(error),
    }
}

async fn write_file(
    State(state): State<ApiState>,
    Extension(auth): Extension<RequestAuth>,
    headers: HeaderMap,
    Path(sandbox_id): Path<String>,
    Query(query): Query<FileQuery>,
    body: Body,
) -> Response {
    let principal = match authenticate(
        &state,
        &auth,
        &headers,
        Scope::SandboxesExecute,
        "sandboxes:execute",
    )
    .await
    {
        Ok(principal) => principal,
        Err(error) => return problem(error),
    };
    let Some(path) = query.path else {
        return detail_response(StatusCode::UNPROCESSABLE_ENTITY, "path is required");
    };
    if path.is_empty() || path.chars().count() > 4096 {
        return detail_response(
            StatusCode::UNPROCESSABLE_ENTITY,
            "path must be 1 to 4096 characters",
        );
    }
    let max_file_bytes = state.options.max_file_bytes;
    if let Some(declared) = headers
        .get(header::CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<usize>().ok())
        && declared > max_file_bytes
    {
        return too_large_response(max_file_bytes);
    }
    let bytes = match axum::body::to_bytes(body, max_file_bytes).await {
        Ok(bytes) => bytes,
        Err(_) => return too_large_response(max_file_bytes),
    };
    match state
        .service
        .write_file(&principal, &sandbox_id, &path, &bytes)
        .await
    {
        Ok(()) => ok(json!({"path": path, "size": bytes.len()})),
        Err(error) => problem(error),
    }
}

async fn create_snapshot(
    State(state): State<ApiState>,
    Extension(auth): Extension<RequestAuth>,
    headers: HeaderMap,
    Path(sandbox_id): Path<String>,
    body: Option<Json<SnapshotCreate>>,
) -> Response {
    let principal = match authenticate(
        &state,
        &auth,
        &headers,
        Scope::SandboxesSnapshot,
        "sandboxes:snapshot",
    )
    .await
    {
        Ok(principal) => principal,
        Err(error) => return problem(error),
    };
    let kind = match body.and_then(|Json(body)| body.kind) {
        None => None,
        Some(kind) => match kind.as_str() {
            "filesystem" => Some(SnapshotKind::Filesystem),
            "memory" => Some(SnapshotKind::Memory),
            _ => {
                return detail_response(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "kind must be filesystem or memory",
                );
            }
        },
    };
    match state
        .service
        .snapshot_sandbox(&principal, &sandbox_id, kind)
        .await
    {
        Ok(value) => created(value),
        Err(error) => problem(error),
    }
}

async fn list_snapshots(
    State(state): State<ApiState>,
    Extension(auth): Extension<RequestAuth>,
    headers: HeaderMap,
) -> Response {
    let principal = match authenticate(
        &state,
        &auth,
        &headers,
        Scope::SandboxesRead,
        "sandboxes:read",
    )
    .await
    {
        Ok(principal) => principal,
        Err(error) => return problem(error),
    };
    match state.service.list_snapshots(&principal).await {
        Ok(items) => ok(json!({"items": items})),
        Err(error) => problem(error),
    }
}

async fn suspend_sandbox(
    State(state): State<ApiState>,
    Extension(auth): Extension<RequestAuth>,
    headers: HeaderMap,
    Path(sandbox_id): Path<String>,
) -> Response {
    let principal = match authenticate(
        &state,
        &auth,
        &headers,
        Scope::SandboxesExecute,
        "sandboxes:execute",
    )
    .await
    {
        Ok(principal) => principal,
        Err(error) => return problem(error),
    };
    match state.service.suspend_sandbox(&principal, &sandbox_id).await {
        Ok(record) => ok(sandbox_response(&record)),
        Err(error) => problem(error),
    }
}

async fn wake_sandbox(
    State(state): State<ApiState>,
    Extension(auth): Extension<RequestAuth>,
    headers: HeaderMap,
    Path(sandbox_id): Path<String>,
) -> Response {
    let principal = match authenticate(
        &state,
        &auth,
        &headers,
        Scope::SandboxesExecute,
        "sandboxes:execute",
    )
    .await
    {
        Ok(principal) => principal,
        Err(error) => return problem(error),
    };
    match state.service.wake_sandbox(&principal, &sandbox_id).await {
        Ok(record) => ok(sandbox_response(&record)),
        Err(error) => problem(error),
    }
}

async fn expose_port(
    State(state): State<ApiState>,
    Extension(auth): Extension<RequestAuth>,
    headers: HeaderMap,
    Path(sandbox_id): Path<String>,
    Json(body): Json<PortExpose>,
) -> Response {
    let principal = match authenticate(
        &state,
        &auth,
        &headers,
        Scope::SandboxesNetwork,
        "sandboxes:network",
    )
    .await
    {
        Ok(principal) => principal,
        Err(error) => return problem(error),
    };
    let Some(port) = body.port else {
        return detail_response(StatusCode::UNPROCESSABLE_ENTITY, "port is required");
    };
    if !(1..=65535).contains(&port) {
        return detail_response(
            StatusCode::UNPROCESSABLE_ENTITY,
            "port must be between 1 and 65535",
        );
    }
    match state
        .service
        .expose_port(&principal, &sandbox_id, port as i32)
        .await
    {
        // The headers can hold a per-port access token.
        Ok(value) => with_no_store(ok(value)),
        Err(error) => problem(error),
    }
}

async fn run_agent(
    State(state): State<ApiState>,
    Extension(auth): Extension<RequestAuth>,
    headers: HeaderMap,
    Path(sandbox_id): Path<String>,
    Json(body): Json<AgentRequest>,
) -> Response {
    let principal = match authenticate(
        &state,
        &auth,
        &headers,
        Scope::SandboxesExecute,
        "sandboxes:execute",
    )
    .await
    {
        Ok(principal) => principal,
        Err(error) => return problem(error),
    };
    let Some(prompt) = body.prompt else {
        return detail_response(StatusCode::UNPROCESSABLE_ENTITY, "prompt is required");
    };
    if prompt.is_empty() {
        return detail_response(StatusCode::UNPROCESSABLE_ENTITY, "prompt must not be empty");
    }
    let harness = body.harness.unwrap_or_else(|| "claude-code".into());
    if !["claude-code", "opencode", "grok", "codex", "antigravity"].contains(&harness.as_str()) {
        return detail_response(
            StatusCode::UNPROCESSABLE_ENTITY,
            "harness is not a supported value",
        );
    }
    let options = AgentOptions {
        harness,
        model: body.model,
        command: body.command,
        extra_args: body.extra_args,
        resume: body.resume,
    };
    let idempotency_key = headers
        .get("idempotency-key")
        .and_then(|value| value.to_str().ok());
    match state
        .service
        .run_agent(&principal, &sandbox_id, &prompt, &options, idempotency_key)
        .await
    {
        Ok(value) => ok(value),
        Err(error) => problem(error),
    }
}

async fn destroy_sandbox(
    State(state): State<ApiState>,
    Extension(auth): Extension<RequestAuth>,
    headers: HeaderMap,
    Path(sandbox_id): Path<String>,
) -> Response {
    let principal = match authenticate(
        &state,
        &auth,
        &headers,
        Scope::SandboxesTerminate,
        "sandboxes:terminate",
    )
    .await
    {
        Ok(principal) => principal,
        Err(error) => return problem(error),
    };
    let expected_version = match if_match_version(
        headers
            .get(header::IF_MATCH)
            .and_then(|value| value.to_str().ok()),
    ) {
        Ok(version) => version,
        Err(error) => return problem(error),
    };
    match state
        .service
        .destroy_sandbox(&principal, &sandbox_id, expected_version)
        .await
    {
        Ok(record) => ok(sandbox_response(&record)),
        Err(error) => problem(error),
    }
}

// -- costs and reconciliation ----------------------------------------------

async fn costs(
    State(state): State<ApiState>,
    Extension(auth): Extension<RequestAuth>,
    headers: HeaderMap,
    Query(query): Query<CostQuery>,
) -> Response {
    let principal =
        match authenticate(&state, &auth, &headers, Scope::UsageRead, "usage:read").await {
            Ok(principal) => principal,
            Err(error) => return problem(error),
        };
    let group_by = query.group_by.unwrap_or_else(|| "sandbox".into());
    if !matches!(group_by.as_str(), "sandbox" | "backend" | "day") {
        return detail_response(
            StatusCode::UNPROCESSABLE_ENTITY,
            "group_by must be sandbox, backend, or day",
        );
    }
    match state
        .service
        .cost_summary(
            &principal,
            &group_by,
            query.start.as_deref(),
            query.end.as_deref(),
        )
        .await
    {
        Ok(items) => ok(json!({"group_by": group_by, "items": items})),
        Err(error) => problem(error),
    }
}

async fn reconciliation_summary(
    State(state): State<ApiState>,
    Extension(auth): Extension<RequestAuth>,
    headers: HeaderMap,
) -> Response {
    let principal = match authenticate(
        &state,
        &auth,
        &headers,
        Scope::SandboxesRead,
        "sandboxes:read",
    )
    .await
    {
        Ok(principal) => principal,
        Err(error) => return problem(error),
    };
    match state.service.reconciliation_summary(&principal).await {
        Ok(value) => ok(value),
        Err(error) => problem(error),
    }
}

async fn list_quarantined_resources(
    State(state): State<ApiState>,
    Extension(auth): Extension<RequestAuth>,
    headers: HeaderMap,
    Query(query): Query<QuarantineQuery>,
) -> Response {
    let principal = match authenticate(
        &state,
        &auth,
        &headers,
        Scope::ProvidersReconcile,
        "providers:reconcile",
    )
    .await
    {
        Ok(principal) => principal,
        Err(error) => return problem(error),
    };
    let limit = match limit_of(query.limit, 100, 500) {
        Ok(limit) => limit,
        Err(error) => return problem(error),
    };
    let offset = query.offset.unwrap_or(0);
    if offset < 0 {
        return detail_response(
            StatusCode::UNPROCESSABLE_ENTITY,
            "offset must be non-negative",
        );
    }
    match state
        .service
        .list_quarantined_resources(
            &principal,
            query.status.as_deref(),
            query.backend.as_deref(),
            limit,
            offset,
        )
        .await
    {
        Ok(items) => ok(json!({"items": items})),
        Err(error) => problem(error),
    }
}

async fn resolve_quarantined_resource(
    State(state): State<ApiState>,
    Extension(auth): Extension<RequestAuth>,
    headers: HeaderMap,
    Path(quarantine_id): Path<String>,
    Json(body): Json<ResolveQuarantineRequest>,
) -> Response {
    let principal = match authenticate(
        &state,
        &auth,
        &headers,
        Scope::ProvidersReconcile,
        "providers:reconcile",
    )
    .await
    {
        Ok(principal) => principal,
        Err(error) => return problem(error),
    };
    let Some(action) = body.action else {
        return detail_response(StatusCode::UNPROCESSABLE_ENTITY, "action is required");
    };
    if !matches!(action.as_str(), "terminate" | "dismiss") {
        return detail_response(
            StatusCode::UNPROCESSABLE_ENTITY,
            "action must be terminate or dismiss",
        );
    }
    let Some(evidence) = body.evidence else {
        return detail_response(StatusCode::UNPROCESSABLE_ENTITY, "evidence is required");
    };
    if evidence.is_empty() || evidence.chars().count() > 2000 {
        return detail_response(
            StatusCode::UNPROCESSABLE_ENTITY,
            "evidence must be 1 to 2000 characters",
        );
    }
    match state
        .service
        .resolve_quarantined_resource(&principal, &quarantine_id, &action, &evidence)
        .await
    {
        Ok(value) => ok(value),
        Err(error) => problem(error),
    }
}

async fn reconcile(
    State(state): State<ApiState>,
    Extension(auth): Extension<RequestAuth>,
    headers: HeaderMap,
    Path(backend): Path<String>,
) -> Response {
    let principal = match authenticate(
        &state,
        &auth,
        &headers,
        Scope::ProvidersReconcile,
        "providers:reconcile",
    )
    .await
    {
        Ok(principal) => principal,
        Err(error) => return problem(error),
    };
    match state.service.reconcile(&principal, &backend).await {
        Ok(value) => ok(value),
        Err(error) => problem(error),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::control_plane::test_support::{Behaviour, TestPlane, fetch_all};
    use axum::body::Body;
    use http_body_util::BodyExt;
    use sqlx::Row;
    use std::collections::BTreeMap;
    use tower::ServiceExt;

    fn options() -> crate::control_plane::ControlPlaneOptions {
        crate::control_plane::ControlPlaneOptions {
            allowed_backends: Some(
                ["daytona", "docker", "local", "runpod"]
                    .iter()
                    .map(|name| (*name).to_string())
                    .collect(),
            ),
            destroy_on_close: false,
            ..Default::default()
        }
    }

    struct Lifecycle {
        plane: TestPlane,
        app: Router,
        secret: String,
    }

    impl Lifecycle {
        async fn open() -> Self {
            let plane = TestPlane::open(options()).await;
            let (_, secret) = plane.bootstrap("Acme").await;
            let app = router(Arc::clone(&plane.service), ApiOptions::default());
            Self { plane, app, secret }
        }

        async fn open_with_pepper(pepper: &str) -> Self {
            let plane = TestPlane::open_with_pepper(options(), pepper).await;
            let (_, secret) = plane.bootstrap("Acme").await;
            let app = router(Arc::clone(&plane.service), ApiOptions::default());
            Self { plane, app, secret }
        }

        async fn call(
            &self,
            method: &str,
            uri: &str,
            body: Option<Value>,
            headers: &[(&str, &str)],
            authenticated: bool,
        ) -> (u16, Value, String) {
            let mut builder = Request::builder().method(method).uri(uri);
            if authenticated {
                builder = builder.header("authorization", format!("Bearer {}", self.secret));
            }
            for (name, value) in headers {
                builder = builder.header(*name, *value);
            }
            let request = match body {
                Some(value) => builder
                    .header("content-type", "application/json")
                    .body(Body::from(value.to_string()))
                    .expect("request"),
                None => builder.body(Body::empty()).expect("request"),
            };
            let response = self.app.clone().oneshot(request).await.expect("response");
            let status = response.status().as_u16();
            let bytes = response
                .into_body()
                .collect()
                .await
                .expect("body")
                .to_bytes();
            let text = String::from_utf8_lossy(&bytes).to_string();
            let value = serde_json::from_str(&text).unwrap_or(Value::Null);
            (status, value, text)
        }

        /// Send a request authenticated as a specific API key.
        async fn call_as(
            &self,
            method: &str,
            uri: &str,
            body: Option<Value>,
            secret: &str,
        ) -> (u16, Value, String) {
            let builder = Request::builder()
                .method(method)
                .uri(uri)
                .header("authorization", format!("Bearer {secret}"));
            let request = match body {
                Some(value) => builder
                    .header("content-type", "application/json")
                    .body(Body::from(value.to_string()))
                    .expect("request"),
                None => builder.body(Body::empty()).expect("request"),
            };
            let response = self.app.clone().oneshot(request).await.expect("response");
            let status = response.status().as_u16();
            let bytes = response
                .into_body()
                .collect()
                .await
                .expect("body")
                .to_bytes();
            let text = String::from_utf8_lossy(&bytes).to_string();
            let value = serde_json::from_str(&text).unwrap_or(Value::Null);
            (status, value, text)
        }

        async fn post(
            &self,
            uri: &str,
            body: Value,
            headers: &[(&str, &str)],
        ) -> (u16, Value, String) {
            self.call("POST", uri, Some(body), headers, true).await
        }

        async fn get(&self, uri: &str) -> (u16, Value, String) {
            self.call("GET", uri, None, &[], true).await
        }

        /// Unauthenticated request that keeps the raw headers and body.
        async fn raw(&self, method: &str, uri: &str) -> (u16, axum::http::HeaderMap, String) {
            let request = Request::builder()
                .method(method)
                .uri(uri)
                .body(Body::empty())
                .expect("request");
            let response = self.app.clone().oneshot(request).await.expect("response");
            let status = response.status().as_u16();
            let headers = response.headers().clone();
            let bytes = response
                .into_body()
                .collect()
                .await
                .expect("body")
                .to_bytes();
            (status, headers, String::from_utf8_lossy(&bytes).to_string())
        }
    }

    #[tokio::test]
    async fn health_and_readiness_report_status() {
        let lifecycle = Lifecycle::open().await;
        let (health_status, _, health_body) = lifecycle.raw("GET", "/healthz").await;
        assert_eq!(health_status, 200);
        assert_eq!(
            serde_json::from_str::<Value>(&health_body).expect("health json"),
            json!({"status": "ok"})
        );

        let (ready_status, _, ready_body) = lifecycle.raw("GET", "/readyz").await;
        assert_eq!(ready_status, 200);
        assert_eq!(
            serde_json::from_str::<Value>(&ready_body).expect("ready json"),
            json!({"status": "ready"})
        );
        lifecycle.plane.service.close().await;
    }

    #[tokio::test]
    async fn readiness_deadline_reports_unavailable() {
        let plane = TestPlane::open(options()).await;
        let (_, secret) = plane.bootstrap("Acme").await;
        drop(secret);
        let app = router(
            Arc::clone(&plane.service),
            ApiOptions {
                readiness_check: Some(Arc::new(|| {
                    Box::pin(std::future::pending::<Result<(), String>>())
                })),
                readiness_timeout_secs: 0.01,
                ..ApiOptions::default()
            },
        );
        let request = Request::builder()
            .method("GET")
            .uri("/readyz")
            .body(Body::empty())
            .expect("request");
        let response = app.oneshot(request).await.expect("response");
        assert_eq!(response.status().as_u16(), 503);
        let bytes = response
            .into_body()
            .collect()
            .await
            .expect("body")
            .to_bytes();
        assert_eq!(
            serde_json::from_slice::<Value>(&bytes).expect("json"),
            json!({"status": "unavailable"})
        );
        plane.service.close().await;
    }

    #[tokio::test]
    async fn dashboard_routes_match_the_reference() {
        let lifecycle = Lifecycle::open().await;
        let (root_status, root_headers, _) = lifecycle.raw("GET", "/").await;
        assert_eq!(root_status, 307);
        assert_eq!(
            root_headers
                .get("location")
                .and_then(|value| value.to_str().ok()),
            Some("/dashboard")
        );

        let (page_status, page_headers, page) = lifecycle.raw("GET", "/dashboard").await;
        assert_eq!(page_status, 200);
        assert!(page.contains("dashboard"));
        assert!(
            page_headers
                .get("content-type")
                .and_then(|value| value.to_str().ok())
                .unwrap_or_default()
                .starts_with("text/html")
        );

        // Local dashboard login is disabled by default.
        let (local_status, _, _) = lifecycle.raw("GET", "/dashboard/local").await;
        assert_eq!(local_status, 404);

        let (asset_status, asset_headers, asset) =
            lifecycle.raw("GET", "/dashboard/assets/dashboard.js").await;
        assert_eq!(asset_status, 200);
        assert!(!asset.is_empty());
        assert!(
            asset_headers
                .get("content-type")
                .and_then(|value| value.to_str().ok())
                .unwrap_or_default()
                .starts_with("application/javascript")
        );

        let (missing_status, _, _) = lifecycle.raw("GET", "/dashboard/assets/missing.js").await;
        assert_eq!(missing_status, 404);
        lifecycle.plane.service.close().await;
    }

    #[tokio::test]
    async fn create_idempotency_returns_one_logical_and_provider_sandbox() {
        let lifecycle = Lifecycle::open().await;
        let headers = [("idempotency-key", "launch-42")];
        let first = lifecycle
            .post(
                "/v1/sandboxes",
                json!({"backend": "local", "cpu": 2}),
                &headers,
            )
            .await;
        let second = lifecycle
            .post(
                "/v1/sandboxes",
                json!({"backend": "local", "cpu": 2}),
                &headers,
            )
            .await;

        assert_eq!(first.0, 201);
        assert_eq!(second.0, 201);
        assert_eq!(first.1, second.1);
        assert_eq!(lifecycle.plane.factory.created().len(), 1);
        let body = &first.1;
        assert_eq!(body["attempt_count"], json!(1));
        assert_eq!(body["retry_status"], json!("not_applicable"));
        assert_eq!(body["provider_resource_id"], json!("provider-1"));
        assert!(body.get("latest_error").is_some());
        assert!(body.get("cleanup_status").is_some());
        let rows = fetch_all(
            &lifecycle.plane.path,
            "SELECT status FROM sandbox_creation_attempts",
        )
        .await;
        assert_eq!(rows.len(), 1);
        assert_eq!(
            crate::control_plane::test_support::column_text(&rows[0], "status").as_deref(),
            Some("succeeded")
        );
        lifecycle.plane.service.close().await;
    }

    #[tokio::test]
    async fn same_idempotency_key_rejects_a_different_request() {
        let lifecycle = Lifecycle::open().await;
        let headers = [("idempotency-key", "launch-42")];
        let first = lifecycle
            .post(
                "/v1/sandboxes",
                json!({"backend": "local", "cpu": 1}),
                &headers,
            )
            .await;
        let second = lifecycle
            .post(
                "/v1/sandboxes",
                json!({"backend": "local", "cpu": 2}),
                &headers,
            )
            .await;

        assert_eq!(first.0, 201);
        assert_eq!(second.0, 409);
        assert_eq!(lifecycle.plane.factory.created().len(), 1);
        lifecycle.plane.service.close().await;
    }

    #[tokio::test]
    async fn lifecycle_and_reconciliation_summaries_are_authenticated() {
        let lifecycle = Lifecycle::open().await;
        let (status, created, _) = lifecycle
            .post("/v1/sandboxes", json!({"backend": "local"}), &[])
            .await;
        assert_eq!(status, 201);

        assert!(created["requested_at"].is_string());
        assert!(created["provisioning_at"].is_string());
        assert!(created["running_at"].is_string());
        assert_eq!(created["currency"], json!("USD"));
        assert_eq!(created["cost_state"], json!("estimated"));
        let (summary_status, summary, _) = lifecycle.get("/v1/reconciliation").await;
        let (denied_status, _, _) = lifecycle
            .call("GET", "/v1/reconciliation", None, &[], false)
            .await;

        assert_eq!(summary_status, 200);
        assert_eq!(summary["total"], json!(1));
        assert!(summary.get("unreconciled").is_some());
        assert_eq!(denied_status, 401);
        lifecycle.plane.service.close().await;
    }

    #[tokio::test]
    async fn docker_and_runpod_resource_ids_persist_in_hosted_records() {
        let lifecycle = Lifecycle::open().await;
        let mut ids = BTreeMap::new();
        ids.insert("docker".to_string(), "container-hosted".to_string());
        ids.insert("runpod".to_string(), "pod-hosted".to_string());
        lifecycle
            .plane
            .factory
            .set_behaviour(Behaviour::ResourceIds(ids));

        let docker = lifecycle
            .post(
                "/v1/sandboxes",
                json!({"backend": "docker"}),
                &[("idempotency-key", "docker-id")],
            )
            .await;
        let runpod = lifecycle
            .post(
                "/v1/sandboxes",
                json!({"backend": "runpod"}),
                &[("idempotency-key", "runpod-id")],
            )
            .await;

        assert_eq!(docker.0, 201);
        assert_eq!(runpod.0, 201);
        assert_eq!(docker.1["provider_resource_id"], json!("container-hosted"));
        assert_eq!(runpod.1["provider_resource_id"], json!("pod-hosted"));
        lifecycle.plane.service.close().await;
    }

    #[tokio::test]
    async fn timeout_is_structured_persisted_redacted_and_cleaned() {
        let lifecycle = Lifecycle::open().await;
        lifecycle
            .plane
            .factory
            .set_behaviour(Behaviour::TimeoutAfterCreate);
        let (status, response, text) = lifecycle
            .post(
                "/v1/sandboxes",
                json!({"backend": "daytona"}),
                &[("idempotency-key", "timeout-1")],
            )
            .await;

        assert_eq!(status, 504);
        let detail = &response["detail"];
        let keys: BTreeMap<&str, ()> = detail
            .as_object()
            .expect("detail object")
            .keys()
            .map(|key| (key.as_str(), ()))
            .collect();
        assert_eq!(
            keys.keys().copied().collect::<Vec<_>>(),
            vec![
                "backend",
                "code",
                "context",
                "message",
                "op",
                "outcome",
                "retryable"
            ]
        );
        assert_eq!(detail["code"], json!("timeout"));
        assert_eq!(detail["backend"], json!("daytona"));
        assert_eq!(detail["op"], json!("create"));
        assert_eq!(detail["retryable"], json!(true));
        assert_eq!(detail["outcome"], json!("failed"));
        assert_eq!(detail["context"]["cleanup_status"], json!("deleted"));
        assert!(detail["context"].get("credential").is_none());
        assert!(!text.contains("do-not-leak"));
        assert!(lifecycle.plane.factory.live().is_empty());

        let (_, sandboxes, _) = lifecycle.get("/v1/sandboxes").await;
        assert_eq!(sandboxes.as_array().expect("sandboxes").len(), 1);
        let record = &sandboxes[0];
        assert_eq!(record["status"], json!("failed"));
        assert_eq!(record["attempt_count"], json!(1));
        assert_eq!(&record["latest_error"], detail);
        assert_eq!(record["retry_status"], json!("retryable"));
        assert_eq!(record["cleanup_status"], json!("deleted"));
        assert_eq!(record["provider_resource_id"], json!("daytona-1"));

        let rows = fetch_all(
            &lifecycle.plane.path,
            "SELECT latest_error_json, error FROM sandboxes",
        )
        .await;
        let stored = format!(
            "{} {}",
            crate::control_plane::test_support::column_text(&rows[0], "latest_error_json")
                .unwrap_or_default(),
            crate::control_plane::test_support::column_text(&rows[0], "error").unwrap_or_default()
        );
        assert!(!stored.contains("do-not-leak"));
        let attempts = fetch_all(
            &lifecycle.plane.path,
            "SELECT status, error_json, retry_status, cleanup_status,
                    provider_resource_id, completed_at
             FROM sandbox_creation_attempts",
        )
        .await;
        let attempt = &attempts[0];
        let text_of = |column: &str| {
            crate::control_plane::test_support::column_text(attempt, column).unwrap_or_default()
        };
        assert_eq!(text_of("status"), "failed");
        assert_eq!(
            serde_json::from_str::<Value>(&text_of("error_json")).expect("error json"),
            *detail
        );
        assert_eq!(text_of("retry_status"), "retryable");
        assert_eq!(text_of("cleanup_status"), "deleted");
        assert_eq!(text_of("provider_resource_id"), "daytona-1");
        assert!(crate::control_plane::test_support::column_text(attempt, "completed_at").is_some());
        lifecycle.plane.service.close().await;
    }

    #[tokio::test]
    async fn ambiguous_create_is_never_reported_safe_to_retry() {
        let lifecycle = Lifecycle::open().await;
        lifecycle
            .plane
            .factory
            .set_behaviour(Behaviour::AmbiguousTimeout);
        let headers = [("idempotency-key", "ambiguous-1")];
        let (status, response, text) = lifecycle
            .post("/v1/sandboxes", json!({"backend": "daytona"}), &headers)
            .await;

        assert_eq!(status, 504);
        let detail = &response["detail"];
        assert_eq!(detail["outcome"], json!("unknown"));
        assert_eq!(detail["retryable"], json!(false));
        assert_eq!(detail["context"], json!({"cleanup_status": "unknown"}));
        assert!(!text.contains("SUPER_SECRET"));

        let (_, sandboxes, _) = lifecycle.get("/v1/sandboxes").await;
        let record = &sandboxes[0];
        assert_eq!(record["retry_status"], json!("blocked_cleanup_unknown"));
        assert_eq!(record["cleanup_status"], json!("unknown"));
        assert_eq!(record["attempt_count"], json!(1));
        assert_eq!(
            lifecycle.plane.factory.live(),
            vec!["possibly-live-daytona-resource".to_string()]
        );

        let (replay_status, replay, _) = lifecycle
            .post("/v1/sandboxes", json!({"backend": "daytona"}), &headers)
            .await;
        assert_eq!(replay_status, 201);
        assert_eq!(replay["id"], record["id"]);
        assert_eq!(lifecycle.plane.factory.calls(), 1);
        lifecycle.plane.service.close().await;
    }

    #[tokio::test]
    async fn execution_error_is_structured_and_redacted() {
        let lifecycle = Lifecycle::open().await;
        lifecycle
            .plane
            .factory
            .set_behaviour(Behaviour::FailingExecution);
        let (_, sandbox, _) = lifecycle
            .post("/v1/sandboxes", json!({"backend": "local"}), &[])
            .await;
        let sandbox_id = sandbox["id"].as_str().expect("sandbox id").to_string();

        let (status, response, text) = lifecycle
            .post(
                &format!("/v1/sandboxes/{sandbox_id}/execute"),
                json!({"code": "raise SystemExit"}),
                &[],
            )
            .await;

        assert_eq!(status, 502);
        let detail = &response["detail"];
        assert_eq!(detail["code"], json!("execution_failed"));
        assert_eq!(detail["backend"], json!("local"));
        assert_eq!(detail["op"], json!("execute"));
        assert_eq!(detail["context"], json!({"exit_code": 17}));
        assert!(!text.contains("SUPER_SECRET"));
        assert_eq!(lifecycle.plane.factory.created().len(), 1);
        let rows = fetch_all(&lifecycle.plane.path, "SELECT error FROM executions").await;
        let stored =
            crate::control_plane::test_support::column_text(&rows[0], "error").unwrap_or_default();
        assert!(!stored.contains("SUPER_SECRET"));
        lifecycle.plane.service.close().await;
    }

    #[tokio::test]
    async fn organization_bootstrap_works_over_http_without_an_api_key() {
        let plane = TestPlane::open(options()).await;
        let app = router(
            Arc::clone(&plane.service),
            ApiOptions {
                admin_token: Some("admin".to_string()),
                ..Default::default()
            },
        );

        let request = Request::builder()
            .method("POST")
            .uri("/v1/organizations")
            .header("content-type", "application/json")
            .header("x-control-plane-admin", "admin")
            .body(Body::from(json!({"name": "Fresh"}).to_string()))
            .expect("request");
        let response = app.clone().oneshot(request).await.expect("response");
        assert_eq!(response.status(), StatusCode::CREATED);
        let bytes = response
            .into_body()
            .collect()
            .await
            .expect("body")
            .to_bytes();
        let payload: Value = serde_json::from_slice(&bytes).expect("json");
        let secret = payload["api_key"]["secret"]
            .as_str()
            .expect("initial key secret")
            .to_string();

        let session = Request::builder()
            .uri("/v1/session")
            .header("authorization", format!("Bearer {secret}"))
            .body(Body::empty())
            .expect("request");
        let response = app.oneshot(session).await.expect("response");
        assert_eq!(response.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn issue_api_key_prevents_scope_escalation() {
        let lifecycle = Lifecycle::open().await;
        let admin_key = lifecycle.secret.clone();
        let admin = lifecycle
            .plane
            .service
            .store
            .authenticate(&admin_key)
            .await
            .unwrap();

        let key_writer_only = lifecycle
            .plane
            .service
            .issue_api_key(&admin, "KeyWriter", &["keys:write".to_string()], None)
            .await
            .expect("admin mints a scoped key");
        let limited_secret = key_writer_only["secret"].as_str().expect("secret");
        let limited = lifecycle
            .plane
            .service
            .store
            .authenticate(limited_secret)
            .await
            .unwrap();

        let wildcard = lifecycle
            .plane
            .service
            .issue_api_key(&limited, "EscalatedWildcard", &["*".to_string()], None)
            .await
            .expect_err("wildcard escalation must fail");
        assert_eq!(wildcard.status, 403);
        let create = lifecycle
            .plane
            .service
            .issue_api_key(
                &limited,
                "EscalatedCreate",
                &["keys:write".to_string(), "sandboxes:create".to_string()],
                None,
            )
            .await
            .expect_err("scope escalation must fail");
        assert_eq!(create.status, 403);

        // A subset of the caller's scopes is allowed.
        let reader_writer = lifecycle
            .plane
            .service
            .issue_api_key(
                &admin,
                "ReaderKeyWriter",
                &["keys:write".to_string(), "sandboxes:read".to_string()],
                None,
            )
            .await
            .expect("subset of admin scopes");
        let reader_writer_principal = lifecycle
            .plane
            .service
            .store
            .authenticate(reader_writer["secret"].as_str().unwrap())
            .await
            .unwrap();
        let delegated = lifecycle
            .plane
            .service
            .issue_api_key(
                &reader_writer_principal,
                "DelegatedReader",
                &["sandboxes:read".to_string()],
                None,
            )
            .await
            .expect("delegated subset");
        assert_eq!(delegated["scopes"], json!(["sandboxes:read"]));

        // `sandboxes:write` still implies `sandboxes:create`.
        let legacy_writer = lifecycle
            .plane
            .service
            .issue_api_key(
                &admin,
                "LegacyWriter",
                &["keys:write".to_string(), "sandboxes:write".to_string()],
                None,
            )
            .await
            .expect("legacy writer");
        let legacy_principal = lifecycle
            .plane
            .service
            .store
            .authenticate(legacy_writer["secret"].as_str().unwrap())
            .await
            .unwrap();
        let sub_creator = lifecycle
            .plane
            .service
            .issue_api_key(
                &legacy_principal,
                "CreatorOnly",
                &["sandboxes:create".to_string()],
                None,
            )
            .await
            .expect("implied create scope");
        assert_eq!(sub_creator["scopes"], json!(["sandboxes:create"]));

        // The HTTP endpoint answers 403 on an escalation attempt.
        let (status, _, _) = lifecycle
            .call_as(
                "POST",
                "/v1/api-keys",
                Some(json!({"name": "AdminEscalation", "scopes": ["*"]})),
                limited_secret,
            )
            .await;
        assert_eq!(status, 403);
        lifecycle.plane.service.close().await;
    }

    #[tokio::test]
    async fn fresh_database_has_phase5_schema_and_defaults() {
        let lifecycle = Lifecycle::open_with_pepper("fresh-migration").await;
        let organization = lifecycle
            .plane
            .service
            .store
            .create_organization("Fresh")
            .await
            .expect("organization");
        let organization_id = organization
            .get("id")
            .and_then(Value::as_str)
            .expect("organization id")
            .to_string();
        let alerts = lifecycle
            .plane
            .service
            .store
            .get_alert_configuration(&organization_id)
            .await
            .expect("alerts");
        let retention = lifecycle
            .plane
            .service
            .store
            .get_retention_policy(&organization_id)
            .await
            .expect("retention");
        let rows = fetch_all(
            &lifecycle.plane.path,
            "SELECT version FROM schema_migrations ORDER BY version",
        )
        .await;

        let versions: Vec<i64> = rows
            .iter()
            .map(|row| row.try_get::<i64, _>("version").expect("version"))
            .collect();
        assert_eq!(versions, (1..=16).collect::<Vec<i64>>());
        assert!(alerts.budget_threshold_percent.is_none());
        assert!(alerts.provider_degradation_enabled);
        assert_eq!(retention.operational_days, 90);
        assert_eq!(retention.audit_days, 365);
        lifecycle.plane.service.close().await;
    }
}
