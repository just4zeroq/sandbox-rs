//! Explicitly enabled hosted-job HTTP plugin.
//!
//! No adapter or provider SDK is imported or selected here. Admission is
//! mandatory, server-owned, and fail-closed.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::sse::{Event, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::Engine;
use futures::stream;
use regex::Regex;
use serde_json::{Value, json};
use std::time::Duration;

use crate::authority::errors::ControlPlaneError;
use crate::authority::interfaces::AuthorityStore;
use crate::authority::models::Principal;
use crate::common::http::{add_security_headers, bearer, control_plane_error_response};
use sandbox::types::{JobSpec, JobState};

use super::interfaces::JobRepository;
use super::models::{
    COMMON_RESERVED_OPTIONS, ConfiguredJobBinding, DEFAULT_FAILURE_REASONS, DEFAULT_LIST_LIMIT,
    HostedJob, JobBinding, JobPhase, MAX_LIST_LIMIT, MAX_SERVER_WAIT_SECS,
    MAX_WAIT_POLL_INTERVAL_SECS, MIN_WAIT_POLL_INTERVAL_SECS, bounded_task_summary,
};
use super::service::{HostedJobOptions, HostedJobService};

const MAX_REQUEST_BYTES: usize = 64 * 1024;
const SAFE_ERRORS: &[&str] = &[
    "submit_unconfirmed",
    "provider_missing",
    "ownership_conflict",
    "provider_unavailable",
    "cancel_unavailable",
    "cancel_unconfirmed",
];

/// Trusted server configuration, never accepted from an HTTP request.
pub struct HostedJobConfiguration {
    pub bindings: Vec<ConfiguredJobBinding>,
    pub submit_bindings: BTreeMap<String, i32>,
    pub hmac_secret: Vec<u8>,
    pub admit: Arc<dyn Fn(&Principal, &JobBinding, &JobSpec) -> bool + Send + Sync>,
    pub job_lifetime: Option<Arc<dyn Fn(&JobSpec) -> Option<f64> + Send + Sync>>,
    /// Return each verified job's provider resource name to its own
    /// organization, as `provider_resource_id`.
    pub expose_provider_resource_id: bool,
}

impl HostedJobConfiguration {
    pub fn validate(&self) -> Result<(), String> {
        if self.hmac_secret.len() < 32 {
            return Err("Invalid hosted-job server configuration".into());
        }
        let versions: BTreeSet<(String, i32)> = self
            .bindings
            .iter()
            .map(|b| (b.binding.id.clone(), b.binding.version))
            .collect();
        if versions.len() != self.bindings.len() {
            return Err("Invalid hosted-job server configuration".into());
        }
        for (id, version) in &self.submit_bindings {
            if id.is_empty() || !versions.contains(&(id.clone(), *version)) {
                return Err("Invalid hosted-job submission binding versions".into());
            }
        }
        Ok(())
    }
}

fn base64_urlsafe_encode(raw: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(raw)
}

fn encode_cursor(cursor: &(f64, String)) -> String {
    let payload = json!({"created_at": cursor.0, "id": cursor.1});
    base64_urlsafe_encode(
        serde_json::to_string(&payload)
            .unwrap_or_default()
            .as_bytes(),
    )
}

fn decode_cursor(raw: &str) -> Result<(f64, String), ControlPlaneError> {
    let valid = Regex::new(r"^[A-Za-z0-9_-]{1,256}$").unwrap();
    if !valid.is_match(raw) {
        return Err(invalid_cursor());
    }
    let decoded = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(raw)
        .map_err(|_| invalid_cursor())?;
    let text = String::from_utf8(decoded).map_err(|_| invalid_cursor())?;
    let payload: Value = serde_json::from_str(&text).map_err(|_| invalid_cursor())?;
    let obj = payload.as_object().ok_or_else(invalid_cursor)?;
    if obj.len() != 2 || !obj.contains_key("created_at") || !obj.contains_key("id") {
        return Err(invalid_cursor());
    }
    let created_at = obj
        .get("created_at")
        .and_then(Value::as_f64)
        .ok_or_else(invalid_cursor)?;
    if !created_at.is_finite() {
        return Err(invalid_cursor());
    }
    let id = obj
        .get("id")
        .and_then(Value::as_str)
        .ok_or_else(invalid_cursor)?;
    if id.len() > 255 || !Regex::new(r"^[A-Za-z0-9_-]{1,255}$").unwrap().is_match(id) {
        return Err(invalid_cursor());
    }
    let cursor = (created_at, id.to_string());
    if encode_cursor(&cursor) != raw {
        return Err(invalid_cursor());
    }
    Ok(cursor)
}

fn invalid_cursor() -> ControlPlaneError {
    ControlPlaneError::new(422, "invalid_cursor", "Invalid pagination cursor")
}

fn result_response(result: Option<&Value>, safe_reasons: &BTreeSet<String>) -> Option<Value> {
    let result = result?.as_object()?;
    let states = ["succeeded", "failed", "cancelled"];
    let state = result
        .get("state")
        .and_then(Value::as_str)
        .filter(|value| states.contains(value))
        .map(|value| Value::String(value.to_string()))
        .unwrap_or(Value::Null);
    let exit_code = result
        .get("exit_code")
        .and_then(Value::as_i64)
        .filter(|code| (i32::MIN as i64..=i32::MAX as i64).contains(code))
        .map(Value::from)
        .unwrap_or(Value::Null);
    let reason = result
        .get("reason")
        .and_then(Value::as_str)
        .filter(|value| safe_reasons.contains(*value))
        .map(|value| Value::String(value.to_string()))
        .unwrap_or(Value::Null);
    let mut response = serde_json::Map::new();
    response.insert("state".into(), state);
    response.insert("exit_code".into(), exit_code);
    response.insert("reason".into(), reason);
    for key in ["started_at", "finished_at"] {
        let mut parsed_value = Value::Null;
        if let Some(text) = result.get(key).and_then(Value::as_str) {
            if text.len() <= 64 {
                if let Ok(parsed) = chrono::DateTime::parse_from_rfc3339(text) {
                    parsed_value = Value::String(parsed.to_rfc3339());
                }
            }
        }
        response.insert(key.into(), parsed_value);
    }
    if let Some(tasks) =
        bounded_task_summary(result.get("tasks").unwrap_or(&Value::Null), safe_reasons)
    {
        response.insert("tasks".into(), tasks);
    }
    Some(Value::Object(response))
}

fn job_response(
    record: &HostedJob,
    expose_resource: bool,
    safe_reasons: &BTreeSet<String>,
) -> Value {
    let valid_states: Vec<&str> = [
        JobState::Pending,
        JobState::Running,
        JobState::Succeeded,
        JobState::Failed,
        JobState::Cancelled,
        JobState::Unknown,
    ]
    .iter()
    .map(|state| state.as_str())
    .collect();
    let state = record
        .state
        .as_deref()
        .filter(|state| valid_states.contains(state))
        .map(|state| Value::String(state.to_string()))
        .unwrap_or(Value::Null);
    let error_code = record
        .error_code
        .as_deref()
        .filter(|code| SAFE_ERRORS.contains(code))
        .map(|code| Value::String(code.to_string()))
        .unwrap_or(Value::Null);
    let mut response = serde_json::Map::new();
    response.insert("id".into(), Value::String(record.id.clone()));
    response.insert(
        "backend".into(),
        Value::String(record.binding.backend.clone()),
    );
    response.insert("phase".into(), Value::String(record.phase.as_str().into()));
    response.insert("state".into(), state);
    response.insert(
        "confidence".into(),
        Value::String(record.confidence.as_str().into()),
    );
    response.insert(
        "cancel_requested".into(),
        Value::Bool(record.cancel_requested),
    );
    response.insert("error_code".into(), error_code);
    response.insert(
        "result".into(),
        if record.phase == JobPhase::Terminal {
            result_response(record.terminal_result.as_ref(), safe_reasons).unwrap_or(Value::Null)
        } else {
            Value::Null
        },
    );
    if let Some(region) = record.region.as_deref() {
        if Regex::new(r"^[a-zA-Z0-9_.:-]{1,255}$")
            .unwrap()
            .is_match(region)
        {
            response.insert("region".into(), Value::String(region.to_string()));
        }
    }
    if expose_resource && record.uid.is_some() {
        if Regex::new(r"^[A-Za-z0-9_.:/-]{1,1024}$")
            .unwrap()
            .is_match(&record.resource_name)
        {
            response.insert(
                "provider_resource_id".into(),
                Value::String(record.resource_name.clone()),
            );
        }
    }
    Value::Object(response)
}

/// Maps a service error onto the sanitized HTTP contract.
fn invoke_error(err: ControlPlaneError) -> Response {
    let message = match err.status {
        403 => "Hosted-job access denied",
        404 => "Hosted job not found",
        409 => "Hosted-job operation conflicts with current state",
        413 => "Hosted-job request is too large",
        422 => "Invalid hosted-job request",
        429 => "Too many concurrent hosted-job log streams",
        _ => "Hosted-job operation unavailable",
    };
    let status = StatusCode::from_u16(err.status).unwrap_or(StatusCode::BAD_GATEWAY);
    if err.status == 401 {
        return add_security_headers(control_plane_error_response(&err));
    }
    add_security_headers((status, Json(json!({"detail": message}))).into_response())
}

fn ok(value: Value, status: StatusCode) -> Response {
    add_security_headers((status, Json(value)).into_response())
}

#[derive(Clone)]
pub struct JobApiState {
    pub service: Arc<HostedJobService>,
    pub repository: Arc<dyn JobRepository>,
    pub configuration: Arc<HostedJobConfiguration>,
    pub authority: Arc<dyn AuthorityStore>,
}

pub fn router(state: JobApiState) -> Router {
    Router::new()
        .route("/v1/jobs", post(submit).get(find_or_list))
        .route("/v1/jobs/{job_id}/wait", get(wait))
        .route("/v1/jobs/{job_id}/logs/stream", get(stream_logs))
        .route("/v1/jobs/{job_id}", get(get_job))
        .route("/v1/jobs/{job_id}/result", get(result))
        .route("/v1/jobs/{job_id}/logs", get(logs))
        .route("/v1/jobs/{job_id}/cancel", post(cancel))
        .layer(axum::extract::DefaultBodyLimit::max(MAX_REQUEST_BYTES))
        .with_state(state)
}

async fn authenticate(
    headers: &HeaderMap,
    state: &JobApiState,
    scope: &str,
) -> Result<Principal, Response> {
    let token = bearer(headers).ok_or_else(|| {
        invoke_error(ControlPlaneError::new(
            401,
            "authentication_required",
            "Bearer token required",
        ))
    })?;
    let principal = state
        .authority
        .authenticate(token)
        .await
        .map_err(|err| control_plane_error_response(&err))?;
    if !principal.allows_str(scope) {
        return Err(invoke_error(ControlPlaneError::new(
            403,
            "forbidden",
            format!("API key requires scope: {scope}"),
        )));
    }
    Ok(principal)
}

fn idempotency_key(headers: &HeaderMap) -> Option<String> {
    headers
        .get("idempotency-key")
        .and_then(|value| value.to_str().ok())
        .map(String::from)
}

fn valid_idempotency_key(key: &str) -> bool {
    !key.is_empty() && key.len() <= 512 && key.chars().all(|c| (0x21..=0x7e).contains(&(c as u32)))
}

fn validate_spec(value: &Value) -> Result<JobSpec, ControlPlaneError> {
    let obj = value.as_object().ok_or_else(|| invalid_request())?;
    let allowed: BTreeSet<&str> = [
        "command",
        "image",
        "env_vars",
        "cpu",
        "memory_mb",
        "disk_mb",
        "gpu",
        "timeout_secs",
        "allow_internet",
        "labels",
        "workdir",
        "backend_options",
    ]
    .into_iter()
    .collect();
    if obj.keys().any(|key| !allowed.contains(key.as_str())) {
        return Err(invalid_request());
    }
    let command = obj.get("command").ok_or_else(|| invalid_request())?;
    let valid_command = match command {
        Value::String(_) => true,
        Value::Array(items) => items.iter().all(Value::is_string),
        _ => false,
    };
    if !valid_command {
        return Err(invalid_request());
    }
    if let Some(image) = obj.get("image") {
        if !(image.is_null() || image.as_str().is_some_and(|value| value.len() <= 2048)) {
            return Err(invalid_request());
        }
    }
    if let Some(cpu) = obj.get("cpu") {
        let cpu = cpu.as_f64().ok_or_else(invalid_request)?;
        if !(cpu > 0.0 && cpu <= 256.0) {
            return Err(invalid_request());
        }
    }
    if let Some(memory) = obj.get("memory_mb") {
        let memory = memory.as_i64().ok_or_else(invalid_request)?;
        if !(memory > 0 && memory <= 1_048_576) {
            return Err(invalid_request());
        }
    }
    if let Some(disk) = obj.get("disk_mb") {
        if !disk.is_null() {
            let disk = disk.as_i64().ok_or_else(invalid_request)?;
            if !(disk > 0 && disk <= 16_777_216) {
                return Err(invalid_request());
            }
        }
    }
    if let Some(timeout) = obj.get("timeout_secs") {
        let timeout = timeout.as_i64().ok_or_else(invalid_request)?;
        if !(timeout > 0 && timeout <= 604_800) {
            return Err(invalid_request());
        }
    }
    if let Some(gpu) = obj.get("gpu") {
        if !(gpu.is_null() || gpu.as_str().is_some_and(|value| value.len() <= 128)) {
            return Err(invalid_request());
        }
    }
    if let Some(workdir) = obj.get("workdir") {
        if !(workdir.is_null() || workdir.as_str().is_some_and(|value| value.len() <= 4096)) {
            return Err(invalid_request());
        }
    }
    for key in ["env_vars", "labels", "backend_options"] {
        if let Some(map) = obj.get(key) {
            if !map.is_null() && !map.is_object() {
                return Err(invalid_request());
            }
        }
    }
    if let Some(labels) = obj.get("labels").and_then(Value::as_object) {
        if labels.len() > 64 {
            return Err(invalid_request());
        }
    }
    if let Some(options) = obj.get("backend_options").and_then(Value::as_object) {
        if options.len() > 64 {
            return Err(invalid_request());
        }
    }
    if let Some(env_vars) = obj.get("env_vars").and_then(Value::as_object) {
        if env_vars.len() > 256 || env_vars.values().any(|value| value.as_str().is_none()) {
            return Err(invalid_request());
        }
    }
    let spec: JobSpec = serde_json::from_value(value.clone()).map_err(|_| invalid_request())?;
    spec.validate().map_err(|_| invalid_request())?;
    Ok(spec)
}

fn invalid_request() -> ControlPlaneError {
    ControlPlaneError::new(422, "invalid_request", "Invalid hosted-job request")
}

async fn submit(
    State(state): State<JobApiState>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    let principal = match authenticate(&headers, &state, "jobs:submit").await {
        Ok(p) => p,
        Err(e) => return e,
    };
    let Some(key) = idempotency_key(&headers) else {
        return invoke_error(ControlPlaneError::new(
            422,
            "invalid_request",
            "A bounded Idempotency-Key header is required",
        ));
    };
    if !valid_idempotency_key(&key) {
        return invoke_error(ControlPlaneError::new(
            422,
            "invalid_request",
            "A bounded Idempotency-Key header is required",
        ));
    }
    let parsed: Value = match serde_json::from_slice(&body) {
        Ok(value) => value,
        Err(_) => return invoke_error(invalid_request()),
    };
    let Some(obj) = parsed.as_object() else {
        return invoke_error(invalid_request());
    };
    let allowed: BTreeSet<&str> = ["binding_id", "binding_version", "spec"]
        .into_iter()
        .collect();
    if obj.keys().any(|key| !allowed.contains(key.as_str())) {
        return invoke_error(invalid_request());
    }
    let Some(binding_id) = obj.get("binding_id").and_then(Value::as_str) else {
        return invoke_error(invalid_request());
    };
    if binding_id.is_empty() || binding_id.len() > 255 {
        return invoke_error(invalid_request());
    }
    let binding_id = binding_id.to_string();
    let binding_version = match obj.get("binding_version") {
        None | Some(Value::Null) => None,
        Some(value) => match value.as_i64() {
            Some(version) if version >= 1 && version <= i32::MAX as i64 => Some(version as i32),
            _ => return invoke_error(invalid_request()),
        },
    };
    let spec_value = match obj.get("spec") {
        Some(value) => value,
        None => return invoke_error(invalid_request()),
    };
    let spec = match validate_spec(spec_value) {
        Ok(spec) => spec,
        Err(err) => return invoke_error(err),
    };
    if spec
        .backend_options
        .keys()
        .any(|key| COMMON_RESERVED_OPTIONS.contains(&key.as_str()))
    {
        return invoke_error(invalid_request());
    }

    let configuration = Arc::clone(&state.configuration);
    let configured: BTreeMap<(String, i32), ConfiguredJobBinding> = configuration
        .bindings
        .iter()
        .cloned()
        .map(|b| ((b.binding.id.clone(), b.binding.version), b))
        .collect();
    let active_version = configuration.submit_bindings.get(&binding_id).copied();
    let mut pinned_replay = false;
    let version = if binding_version.is_none() || binding_version == active_version {
        match active_version {
            Some(version) => version,
            None => {
                return invoke_error(ControlPlaneError::new(
                    403,
                    "forbidden",
                    "Hosted-job binding not allowed",
                ));
            }
        }
    } else {
        let version = binding_version.unwrap();
        if !configured.contains_key(&(binding_id.clone(), version)) {
            return invoke_error(invalid_request());
        }
        pinned_replay = true;
        version
    };
    let Some(binding) = configured.get(&(binding_id.clone(), version)) else {
        return invoke_error(ControlPlaneError::new(
            403,
            "forbidden",
            "Hosted-job binding not allowed",
        ));
    };
    if !binding.organizations.contains(&principal.organization_id) {
        return invoke_error(ControlPlaneError::new(
            403,
            "forbidden",
            "Hosted-job binding not allowed",
        ));
    }

    if pinned_replay {
        match state
            .repository
            .find(&principal.organization_id, &key)
            .await
        {
            Ok(existing) => {
                if existing.binding.id != binding_id || existing.binding.version != version {
                    return invoke_error(ControlPlaneError::new(
                        409,
                        "conflict",
                        "Idempotency key has a different request",
                    ));
                }
            }
            Err(_) => {
                return invoke_error(invalid_request());
            }
        }
    }

    let allowed = (configuration.admit)(&principal, &binding.binding, &spec);
    if !allowed {
        return invoke_error(ControlPlaneError::new(
            403,
            "forbidden",
            "Hosted-job access denied",
        ));
    }

    match state
        .service
        .submit(&principal, &spec, &key, &binding_id, version)
        .await
    {
        Ok(record) => {
            let reasons = state.service.failure_reasons_for(&principal, &record);
            let body = job_response(&record, configuration.expose_provider_resource_id, &reasons);
            ok(body, StatusCode::ACCEPTED)
        }
        Err(err) => invoke_error(err),
    }
}

async fn find_or_list(
    State(state): State<JobApiState>,
    headers: HeaderMap,
    Query(query): Query<BTreeMap<String, String>>,
) -> Response {
    let principal = match authenticate(&headers, &state, "jobs:read").await {
        Ok(p) => p,
        Err(e) => return e,
    };
    if headers.contains_key("idempotency-key") {
        let Some(key) = idempotency_key(&headers) else {
            return invoke_error(invalid_request());
        };
        if !valid_idempotency_key(&key) {
            return invoke_error(invalid_request());
        }
        return match state.service.find(&principal, &key).await {
            Ok(record) => {
                let reasons = state.service.failure_reasons_for(&principal, &record);
                ok(
                    job_response(
                        &record,
                        state.configuration.expose_provider_resource_id,
                        &reasons,
                    ),
                    StatusCode::OK,
                )
            }
            Err(err) => invoke_error(err),
        };
    }
    let allowed: BTreeSet<&str> = ["phase", "state", "backend", "cursor", "limit"]
        .into_iter()
        .collect();
    if query.keys().any(|key| !allowed.contains(key.as_str())) {
        return invoke_error(invalid_request());
    }
    let phase = match query.get("phase") {
        Some(raw) => match JobPhase::parse(raw) {
            Some(phase) => Some(phase),
            None => {
                return invoke_error(ControlPlaneError::new(
                    422,
                    "invalid_phase",
                    "Invalid hosted-job phase",
                ));
            }
        },
        None => None,
    };
    let state_filter = query.get("state").map(String::as_str);
    if let Some(state_filter) = state_filter {
        let valid = [
            JobState::Pending,
            JobState::Running,
            JobState::Succeeded,
            JobState::Failed,
            JobState::Cancelled,
            JobState::Unknown,
        ]
        .iter()
        .any(|s| s.as_str() == state_filter);
        if !valid {
            return invoke_error(ControlPlaneError::new(
                422,
                "invalid_state",
                "Invalid hosted-job state",
            ));
        }
    }
    let backend = query.get("backend").map(String::as_str);
    if let Some(backend) = backend {
        if !Regex::new(r"^[A-Za-z0-9_.-]{1,255}$")
            .unwrap()
            .is_match(backend)
        {
            return invoke_error(ControlPlaneError::new(
                422,
                "invalid_backend",
                "Invalid hosted-job backend",
            ));
        }
    }
    let default_limit = DEFAULT_LIST_LIMIT.to_string();
    let raw_limit = query
        .get("limit")
        .map(String::as_str)
        .unwrap_or(default_limit.as_str());
    let limit = if Regex::new(r"^[0-9]{1,3}$").unwrap().is_match(raw_limit) {
        raw_limit.parse::<i32>().unwrap_or(0)
    } else {
        0
    };
    if !(1..=MAX_LIST_LIMIT).contains(&limit) {
        return invoke_error(ControlPlaneError::new(
            422,
            "invalid_limit",
            format!("List limit must be between 1 and {MAX_LIST_LIMIT}"),
        ));
    }
    let cursor = match query.get("cursor") {
        Some(raw) => match decode_cursor(raw) {
            Ok(cursor) => Some(cursor),
            Err(err) => return invoke_error(err),
        },
        None => None,
    };
    match state
        .service
        .list(&principal, phase, state_filter, backend, limit, cursor)
        .await
    {
        Ok((items, next)) => {
            let expose = state.configuration.expose_provider_resource_id;
            let items: Vec<Value> = items
                .iter()
                .map(|record| {
                    let reasons = state.service.failure_reasons_for(&principal, record);
                    job_response(record, expose, &reasons)
                })
                .collect();
            ok(
                json!({
                    "items": items,
                    "next_cursor": next.as_ref().map(encode_cursor),
                }),
                StatusCode::OK,
            )
        }
        Err(err) => invoke_error(err),
    }
}

fn parse_bounded_float(
    raw: &str,
    minimum: f64,
    maximum: f64,
    message: &str,
) -> Result<f64, ControlPlaneError> {
    if raw.len() > 32 {
        return Err(ControlPlaneError::new(422, "invalid_query", message));
    }
    let value: f64 = raw
        .parse()
        .map_err(|_| ControlPlaneError::new(422, "invalid_query", message))?;
    if !value.is_finite() || value < minimum || value > maximum {
        return Err(ControlPlaneError::new(422, "invalid_query", message));
    }
    Ok(value)
}

async fn wait(
    State(state): State<JobApiState>,
    headers: HeaderMap,
    Path(job_id): Path<String>,
    Query(query): Query<BTreeMap<String, String>>,
) -> Response {
    let principal = match authenticate(&headers, &state, "jobs:read").await {
        Ok(p) => p,
        Err(e) => return e,
    };
    let allowed: BTreeSet<&str> = ["timeout_secs", "poll_interval_secs"].into_iter().collect();
    if query.keys().any(|key| !allowed.contains(key.as_str())) {
        return invoke_error(invalid_request());
    }
    let timeout_secs = match parse_bounded_float(
        query
            .get("timeout_secs")
            .map(String::as_str)
            .unwrap_or("30"),
        0.0,
        MAX_SERVER_WAIT_SECS,
        &format!(
            "timeout_secs must be between 0 and {}",
            MAX_SERVER_WAIT_SECS as i64
        ),
    ) {
        Ok(value) => value,
        Err(err) => return invoke_error(err),
    };
    let poll_interval_secs = match parse_bounded_float(
        query
            .get("poll_interval_secs")
            .map(String::as_str)
            .unwrap_or("1"),
        MIN_WAIT_POLL_INTERVAL_SECS,
        MAX_WAIT_POLL_INTERVAL_SECS,
        &format!(
            "poll_interval_secs must be between {MIN_WAIT_POLL_INTERVAL_SECS} and {MAX_WAIT_POLL_INTERVAL_SECS}"
        ),
    ) {
        Ok(value) => value,
        Err(err) => return invoke_error(err),
    };
    match state
        .service
        .wait(&principal, &job_id, timeout_secs, poll_interval_secs)
        .await
    {
        Ok(record) => {
            let reasons = state.service.failure_reasons_for(&principal, &record);
            ok(
                job_response(
                    &record,
                    state.configuration.expose_provider_resource_id,
                    &reasons,
                ),
                StatusCode::OK,
            )
        }
        Err(err) => invoke_error(err),
    }
}

fn parse_tail(raw: &str) -> Option<i32> {
    if !Regex::new(r"^[0-9]{1,4}$").unwrap().is_match(raw) {
        return None;
    }
    let value: i32 = raw.parse().ok()?;
    if value > 1000 {
        return None;
    }
    Some(value)
}

async fn stream_logs(
    State(state): State<JobApiState>,
    headers: HeaderMap,
    Path(job_id): Path<String>,
    Query(query): Query<BTreeMap<String, String>>,
) -> Response {
    let principal = match authenticate(&headers, &state, "jobs:logs").await {
        Ok(p) => p,
        Err(e) => return e,
    };
    let allowed: BTreeSet<&str> = ["tail", "follow"].into_iter().collect();
    if query.keys().any(|key| !allowed.contains(key.as_str())) {
        return invoke_error(invalid_request());
    }
    let tail = match parse_tail(query.get("tail").map(String::as_str).unwrap_or("1000")) {
        Some(tail) => tail,
        None => {
            return invoke_error(ControlPlaneError::new(
                422,
                "invalid_tail",
                "Log tail must be between 0 and 1000",
            ));
        }
    };
    let follow = match query
        .get("follow")
        .map(|value| value.to_lowercase())
        .as_deref()
    {
        None | Some("false") | Some("0") => false,
        Some("true") | Some("1") => true,
        _ => {
            return invoke_error(ControlPlaneError::new(
                422,
                "invalid_query",
                "Log follow must be a boolean",
            ));
        }
    };
    let chunks = match state
        .service
        .stream_logs(
            &principal,
            &job_id,
            Some(tail),
            follow,
            super::models::MAX_LOG_BYTES,
            super::models::DEFAULT_STREAM_MAX_DURATION_SECS,
        )
        .await
    {
        Ok(chunks) => chunks,
        Err(err) => return invoke_error(err),
    };
    let mut events: Vec<Result<Event, std::convert::Infallible>> = chunks
        .into_iter()
        .map(|chunk| Ok(Event::default().data(json!({"chunk": chunk}).to_string())))
        .collect();
    events.push(Ok(Event::default()
        .event("done")
        .data(json!({"done": true}).to_string())));
    let response = Sse::new(stream::iter(events))
        .keep_alive(axum::response::sse::KeepAlive::new().interval(Duration::from_secs(15)))
        .into_response();
    let mut response = response;
    let headers_mut = response.headers_mut();
    headers_mut.insert(header::CACHE_CONTROL, "no-store".parse().unwrap());
    headers_mut.insert("x-accel-buffering", "no".parse().unwrap());
    add_security_headers(response)
}

async fn get_job(
    State(state): State<JobApiState>,
    headers: HeaderMap,
    Path(job_id): Path<String>,
) -> Response {
    let principal = match authenticate(&headers, &state, "jobs:read").await {
        Ok(p) => p,
        Err(e) => return e,
    };
    match state.service.get(&principal, &job_id).await {
        Ok(record) => {
            let reasons = state.service.failure_reasons_for(&principal, &record);
            ok(
                job_response(
                    &record,
                    state.configuration.expose_provider_resource_id,
                    &reasons,
                ),
                StatusCode::OK,
            )
        }
        Err(err) => invoke_error(err),
    }
}

async fn result(
    State(state): State<JobApiState>,
    headers: HeaderMap,
    Path(job_id): Path<String>,
) -> Response {
    let principal = match authenticate(&headers, &state, "jobs:result").await {
        Ok(p) => p,
        Err(e) => return e,
    };
    match state.service.result(&principal, &job_id).await {
        Ok(None) => ok(json!({"result": null}), StatusCode::OK),
        Ok(Some(terminal)) => {
            let record = match state
                .repository
                .get(&principal.organization_id, &job_id)
                .await
            {
                Ok(record) => record,
                Err(err) => return invoke_error(err),
            };
            let reasons = state.service.failure_reasons_for(&principal, &record);
            ok(
                json!({"result": result_response(Some(&terminal), &reasons)}),
                StatusCode::OK,
            )
        }
        Err(err) => invoke_error(err),
    }
}

async fn logs(
    State(state): State<JobApiState>,
    headers: HeaderMap,
    Path(job_id): Path<String>,
    Query(query): Query<BTreeMap<String, String>>,
) -> Response {
    let principal = match authenticate(&headers, &state, "jobs:logs").await {
        Ok(p) => p,
        Err(e) => return e,
    };
    let tail = match parse_tail(query.get("tail").map(String::as_str).unwrap_or("1000")) {
        Some(tail) => tail,
        None => {
            return invoke_error(ControlPlaneError::new(
                422,
                "invalid_tail",
                "Log tail must be between 0 and 1000",
            ));
        }
    };
    match state.service.logs(&principal, &job_id, Some(tail)).await {
        Ok(text) => ok(json!({"logs": text}), StatusCode::OK),
        Err(err) => invoke_error(err),
    }
}

async fn cancel(
    State(state): State<JobApiState>,
    headers: HeaderMap,
    Path(job_id): Path<String>,
) -> Response {
    let principal = match authenticate(&headers, &state, "jobs:cancel").await {
        Ok(p) => p,
        Err(e) => return e,
    };
    match state.service.cancel(&principal, &job_id).await {
        Ok(record) => {
            let reasons = state.service.failure_reasons_for(&principal, &record);
            ok(
                job_response(
                    &record,
                    state.configuration.expose_provider_resource_id,
                    &reasons,
                ),
                StatusCode::OK,
            )
        }
        Err(err) => invoke_error(err),
    }
}

/// Build the hosted-jobs router and the service behind it.
pub fn create_app(
    authority: Arc<dyn AuthorityStore>,
    repository: Arc<dyn JobRepository>,
    configuration: HostedJobConfiguration,
) -> Result<(Router, Arc<HostedJobService>), String> {
    configuration.validate()?;
    let service = Arc::new(HostedJobService::new(
        Arc::clone(&repository),
        configuration.bindings.clone(),
        HostedJobOptions {
            clock: None,
            observation_lease_secs: 30.0,
            submit_timeout_secs: 60.0,
            audit: Some(Arc::new(AuthorityAudit(Arc::clone(&authority)))),
            job_lifetime: configuration.job_lifetime.clone(),
        },
    )?);
    let state = JobApiState {
        service: Arc::clone(&service),
        repository,
        configuration: Arc::new(configuration),
        authority,
    };
    Ok((router(state), service))
}

struct AuthorityAudit(Arc<dyn AuthorityStore>);

#[async_trait::async_trait]
impl super::service::JobAuditSink for AuthorityAudit {
    async fn record(&self, event: crate::authority::models::AuditEvent) {
        let _ = self.0.record_audit(event).await;
    }
}

/// Default failure reasons used by clients that cannot resolve an adapter.
pub fn default_failure_reasons() -> BTreeSet<String> {
    DEFAULT_FAILURE_REASONS
        .iter()
        .map(|s| s.to_string())
        .collect()
}
