//! SQLite persistence for API keys, sandbox metadata, and usage ledgers.
//!
//! A faithful port of `control_plane/store.py`: the schema is the result of
//! applying every migration in the reference implementation, and each write
//! path keeps the same fencing rules (write reservation before read, CAS on
//! `version`/`generation`, claims hand one row to one caller).

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use chrono::Timelike;
use chrono::{DateTime, Duration, SecondsFormat, Utc};
use hmac::{Hmac, Mac};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use sqlx::sqlite::{SqliteConnection, SqlitePool, SqliteRow};
use sqlx::{Column, Connection, Row, Sqlite, Transaction};
use uuid::Uuid;

use crate::authority::errors::{ControlPlaneError, PolicyDeniedError};
use crate::authority::models::{Principal, Scope};
use crate::control_plane::executions::{
    replay_cached_execution, replay_claimed_execution, summarize_agent_runs,
};
use crate::control_plane::models::{
    AlertConfiguration, OrganizationPolicy, RetentionPolicy, SandboxRecord,
};

type HmacSha256 = Hmac<Sha256>;

pub type Result<T> = std::result::Result<T, ControlPlaneError>;

/// Publication callback that runs inside the creation transaction.
///
/// The hook performs local bookkeeping only, sharing the caller's connection so
/// a failure rolls the running lifecycle back with the rest of the creation.
pub trait PublishHook: Send {
    #[allow(clippy::type_complexity)]
    fn publish<'a>(
        self: Box<Self>,
        connection: &'a mut SqliteConnection,
    ) -> futures::future::BoxFuture<'a, Result<()>>;
}

pub(crate) fn db(err: sqlx::Error) -> ControlPlaneError {
    ControlPlaneError::new(500, "database", err.to_string())
}

pub fn invalid(message: impl Into<String>) -> ControlPlaneError {
    ControlPlaneError::new(400, "invalid_request", message)
}

pub fn conflict(message: impl Into<String>) -> ControlPlaneError {
    ControlPlaneError::new(409, "conflict", message)
}

pub fn not_found(message: impl Into<String>) -> ControlPlaneError {
    ControlPlaneError::new(404, "not_found", message)
}

pub fn authentication(message: impl Into<String>) -> ControlPlaneError {
    ControlPlaneError::new(401, "authentication", message)
}

fn policy_denied(err: PolicyDeniedError) -> ControlPlaneError {
    let payload = err.payload();
    ControlPlaneError::new(403, "policy_denied", err.message).with_details(payload)
}

/// `datetime.now(timezone.utc).isoformat()`
pub fn now() -> String {
    Utc::now().to_rfc3339_opts(SecondsFormat::Micros, false)
}

/// `<prefix>_<uuid4 hex>`
pub fn new_id(prefix: &str) -> String {
    format!("{prefix}_{}", Uuid::new_v4().simple())
}

pub(crate) fn parse_time(value: &str) -> Option<DateTime<Utc>> {
    let normalized = if value.ends_with('Z') {
        format!("{}+00:00", &value[..value.len() - 1])
    } else {
        value.to_string()
    };
    DateTime::parse_from_rfc3339(&normalized)
        .ok()
        .map(|value| value.with_timezone(&Utc))
}

fn normalize_expiration(value: Option<&str>) -> Result<Option<String>> {
    let Some(value) = value else {
        return Ok(None);
    };
    let parsed = DateTime::parse_from_rfc3339(value)
        .map_err(|_| invalid("expires_at must be an ISO-8601 timestamp"))?;
    Ok(Some(
        parsed
            .with_timezone(&Utc)
            .to_rfc3339_opts(SecondsFormat::Micros, false),
    ))
}

/// `json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)`
pub fn canonical(value: &Value) -> String {
    let mut out = String::new();
    write_canonical(value, &mut out);
    out
}

fn write_canonical(value: &Value, out: &mut String) {
    match value {
        Value::Object(map) => {
            out.push('{');
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            for (index, key) in keys.into_iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                write_json_string(key, out);
                out.push(':');
                write_canonical(&map[key], out);
            }
            out.push('}');
        }
        Value::Array(items) => {
            out.push('[');
            for (index, item) in items.iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                write_canonical(item, out);
            }
            out.push(']');
        }
        Value::String(text) => write_json_string(text, out),
        other => out.push_str(&other.to_string()),
    }
}

fn write_json_string(text: &str, out: &mut String) {
    out.push('"');
    for ch in text.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c if (c as u32) < 0x7f => out.push(c),
            c => {
                let mut buffer = [0u16; 2];
                for unit in c.encode_utf16(&mut buffer) {
                    out.push_str(&format!("\\u{unit:04x}"));
                }
            }
        }
    }
    out.push('"');
}

fn digest(pepper: &[u8], secret: &str) -> String {
    let mut mac = HmacSha256::new_from_slice(pepper).expect("HMAC accepts any key length");
    mac.update(secret.as_bytes());
    hex::encode(mac.finalize().into_bytes())
}

/// Stable CSRF token derived from a dashboard session, for every store.
pub fn session_csrf_value(pepper: &[u8], session_id: &str) -> String {
    let mut mac = HmacSha256::new_from_slice(pepper).expect("HMAC accepts any key length");
    mac.update(format!("dashboard-csrf:{session_id}").as_bytes());
    format!("csrf_{}", hex::encode(mac.finalize().into_bytes()))
}

/// Keyed digest of a canonical request, for every store.
pub fn request_fingerprint(pepper: &[u8], payload: &Value) -> String {
    let mut mac = HmacSha256::new_from_slice(pepper).expect("HMAC accepts any key length");
    mac.update(canonical(payload).as_bytes());
    hex::encode(mac.finalize().into_bytes())
}

/// Hex-encoded SHA-256 of arbitrary bytes.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

pub fn token_urlsafe(bytes: usize) -> String {
    use rand::RngCore;
    let mut buffer = vec![0u8; bytes];
    rand::rng().fill_bytes(&mut buffer);
    base64_url(&buffer)
}

fn base64_url(bytes: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

const SCHEMA: &[&str] = &[
    "CREATE TABLE IF NOT EXISTS organizations (
        id TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        created_at TEXT NOT NULL
    )",
    "CREATE TABLE IF NOT EXISTS api_keys (
        id TEXT PRIMARY KEY,
        organization_id TEXT NOT NULL REFERENCES organizations(id),
        name TEXT NOT NULL,
        key_prefix TEXT NOT NULL,
        key_digest TEXT NOT NULL UNIQUE,
        scopes_json TEXT NOT NULL,
        created_at TEXT NOT NULL,
        last_used_at TEXT,
        expires_at TEXT,
        revoked_at TEXT
    )",
    "CREATE INDEX IF NOT EXISTS api_keys_org_idx ON api_keys(organization_id)",
    "CREATE TABLE IF NOT EXISTS sandboxes (
        id TEXT PRIMARY KEY,
        organization_id TEXT NOT NULL REFERENCES organizations(id),
        backend TEXT NOT NULL,
        status TEXT NOT NULL,
        config_json TEXT NOT NULL,
        created_at TEXT NOT NULL,
        destroyed_at TEXT,
        error TEXT,
        idempotency_key TEXT,
        request_fingerprint TEXT,
        provider_resource_id TEXT,
        latest_error_json TEXT,
        retry_status TEXT NOT NULL DEFAULT 'not_applicable',
        cleanup_status TEXT,
        requested_at TEXT,
        provisioning_at TEXT,
        running_at TEXT,
        stopping_at TEXT,
        terminated_at TEXT,
        failed_at TEXT,
        last_provider_observed_at TEXT,
        hourly_rate_usd TEXT NOT NULL DEFAULT '0',
        currency TEXT NOT NULL DEFAULT 'USD',
        pricing_source TEXT NOT NULL DEFAULT 'bundled',
        cost_state TEXT NOT NULL DEFAULT 'estimated',
        provider_missing INTEGER NOT NULL DEFAULT 0,
        creator_api_key_id TEXT REFERENCES api_keys(id),
        version INTEGER NOT NULL DEFAULT 1,
        expires_at TEXT,
        terminated_by_api_key_id TEXT REFERENCES api_keys(id),
        termination_reason TEXT,
        supervision_owner TEXT,
        supervision_claimed_at TEXT,
        resource_hold INTEGER NOT NULL DEFAULT 0 CHECK(resource_hold IN (0, 1)),
        last_activity_at TEXT,
        idle_timeout_secs INTEGER,
        supervision_reason TEXT,
        labels_json TEXT NOT NULL DEFAULT '{}',
        provider_uid TEXT,
        desired_state TEXT NOT NULL DEFAULT 'running',
        observed_state TEXT,
        incarnation_id TEXT
    )",
    "CREATE INDEX IF NOT EXISTS sandboxes_org_idx ON sandboxes(organization_id, created_at)",
    "CREATE UNIQUE INDEX IF NOT EXISTS sandboxes_org_idempotency_idx
        ON sandboxes(organization_id, idempotency_key)
        WHERE idempotency_key IS NOT NULL",
    "CREATE INDEX IF NOT EXISTS sandboxes_org_status_idx
        ON sandboxes(organization_id, status, created_at)",
    "CREATE INDEX IF NOT EXISTS sandboxes_expiry_idx ON sandboxes(expires_at, status)",
    "CREATE TABLE IF NOT EXISTS sandbox_creation_attempts (
        id TEXT PRIMARY KEY,
        sandbox_id TEXT NOT NULL REFERENCES sandboxes(id),
        attempt_number INTEGER NOT NULL,
        status TEXT NOT NULL,
        error_json TEXT,
        retry_status TEXT NOT NULL,
        cleanup_status TEXT,
        provider_resource_id TEXT,
        started_at TEXT NOT NULL,
        completed_at TEXT,
        incarnation_id TEXT,
        UNIQUE(sandbox_id, attempt_number)
    )",
    "CREATE INDEX IF NOT EXISTS sandbox_creation_attempts_sandbox_idx
        ON sandbox_creation_attempts(sandbox_id, attempt_number)",
    "CREATE INDEX IF NOT EXISTS sandbox_creation_attempts_incarnation_idx
        ON sandbox_creation_attempts(incarnation_id)",
    "CREATE TABLE IF NOT EXISTS executions (
        id TEXT PRIMARY KEY,
        organization_id TEXT NOT NULL REFERENCES organizations(id),
        sandbox_id TEXT NOT NULL REFERENCES sandboxes(id),
        request_id TEXT NOT NULL,
        status TEXT NOT NULL,
        response_json TEXT,
        error TEXT,
        created_at TEXT NOT NULL,
        completed_at TEXT,
        request_fingerprint TEXT,
        UNIQUE(organization_id, sandbox_id, request_id)
    )",
    "CREATE TABLE IF NOT EXISTS usage_events (
        id TEXT PRIMARY KEY,
        organization_id TEXT NOT NULL REFERENCES organizations(id),
        sandbox_id TEXT NOT NULL REFERENCES sandboxes(id),
        execution_id TEXT REFERENCES executions(id),
        request_id TEXT NOT NULL,
        metric TEXT NOT NULL,
        quantity TEXT NOT NULL,
        unit TEXT NOT NULL,
        provider_cost_usd TEXT NOT NULL,
        customer_cost_usd TEXT NOT NULL,
        created_at TEXT NOT NULL,
        UNIQUE(organization_id, sandbox_id, request_id, metric)
    )",
    "CREATE INDEX IF NOT EXISTS usage_events_org_idx ON usage_events(organization_id, created_at)",
    "CREATE TABLE IF NOT EXISTS ledger_entries (
        id TEXT PRIMARY KEY,
        organization_id TEXT NOT NULL REFERENCES organizations(id),
        sandbox_id TEXT NOT NULL REFERENCES sandboxes(id),
        usage_event_id TEXT NOT NULL REFERENCES usage_events(id),
        kind TEXT NOT NULL,
        amount_usd TEXT NOT NULL,
        price_version TEXT NOT NULL,
        created_at TEXT NOT NULL,
        UNIQUE(usage_event_id, kind)
    )",
    "CREATE INDEX IF NOT EXISTS ledger_entries_org_created_idx
        ON ledger_entries(organization_id, created_at)",
    "CREATE TABLE IF NOT EXISTS lifecycle_costs (
        sandbox_id TEXT PRIMARY KEY REFERENCES sandboxes(id),
        organization_id TEXT NOT NULL,
        billable_seconds TEXT NOT NULL,
        estimated_cost_usd TEXT NOT NULL,
        provider_reported_cost_usd TEXT,
        effective_cost_usd TEXT NOT NULL,
        customer_cost_usd TEXT NOT NULL,
        currency TEXT NOT NULL,
        pricing_source TEXT NOT NULL,
        cost_state TEXT NOT NULL,
        updated_at TEXT NOT NULL
    )",
    "CREATE TABLE IF NOT EXISTS lifecycle_ledger_entries (
        id TEXT PRIMARY KEY,
        organization_id TEXT NOT NULL,
        sandbox_id TEXT NOT NULL REFERENCES sandboxes(id),
        observation_id TEXT NOT NULL,
        provider_delta_usd TEXT NOT NULL,
        customer_delta_usd TEXT NOT NULL,
        cost_state TEXT NOT NULL,
        created_at TEXT NOT NULL,
        billable_seconds_delta TEXT NOT NULL DEFAULT '0',
        UNIQUE(sandbox_id, observation_id)
    )",
    "CREATE INDEX IF NOT EXISTS lifecycle_ledger_org_idx
        ON lifecycle_ledger_entries(organization_id, created_at)",
    "CREATE TABLE IF NOT EXISTS lifecycle_observations (
        sandbox_id TEXT NOT NULL REFERENCES sandboxes(id),
        observation_id TEXT NOT NULL,
        PRIMARY KEY(sandbox_id, observation_id)
    )",
    "CREATE TABLE IF NOT EXISTS provider_observations (
        id TEXT PRIMARY KEY,
        organization_id TEXT NOT NULL,
        sandbox_id TEXT NOT NULL REFERENCES sandboxes(id),
        observation_id TEXT NOT NULL,
        provider_resource_id TEXT,
        status TEXT NOT NULL,
        observed_at TEXT NOT NULL,
        provider_cost_usd TEXT,
        currency TEXT,
        missing INTEGER NOT NULL DEFAULT 0,
        UNIQUE(sandbox_id, observation_id)
    )",
    "CREATE INDEX IF NOT EXISTS provider_observations_sandbox_idx
        ON provider_observations(sandbox_id, observed_at)",
    "CREATE TABLE IF NOT EXISTS organization_policies (
        organization_id TEXT PRIMARY KEY REFERENCES organizations(id),
        max_concurrent_sandboxes INTEGER,
        hourly_spend_limit_usd TEXT,
        daily_spend_limit_usd TEXT,
        allowed_backends_json TEXT,
        allowed_gpu_types_json TEXT,
        max_sandbox_lifetime_secs INTEGER,
        version INTEGER NOT NULL DEFAULT 1,
        updated_at TEXT NOT NULL,
        updated_by_api_key_id TEXT REFERENCES api_keys(id)
    )",
    "CREATE TABLE IF NOT EXISTS policy_denials (
        id TEXT PRIMARY KEY,
        organization_id TEXT NOT NULL REFERENCES organizations(id),
        api_key_id TEXT REFERENCES api_keys(id),
        policy TEXT NOT NULL,
        message TEXT NOT NULL,
        backend TEXT,
        gpu TEXT,
        requested_timeout_secs INTEGER,
        current_value TEXT,
        limit_value TEXT,
        created_at TEXT NOT NULL
    )",
    "CREATE INDEX IF NOT EXISTS policy_denials_org_created_idx
        ON policy_denials(organization_id, created_at)",
    "CREATE TABLE IF NOT EXISTS provider_health (
        backend TEXT PRIMARY KEY,
        status TEXT NOT NULL,
        checked_at TEXT NOT NULL,
        message TEXT NOT NULL,
        checked_by_api_key_id TEXT REFERENCES api_keys(id)
    )",
    "CREATE TABLE IF NOT EXISTS orphan_cleanups (
        backend TEXT NOT NULL,
        provider_resource_id TEXT NOT NULL,
        organization_id TEXT NOT NULL REFERENCES organizations(id),
        status TEXT NOT NULL,
        observed_at TEXT NOT NULL,
        completed_at TEXT,
        claimed_at TEXT,
        claim_id TEXT,
        PRIMARY KEY(backend, provider_resource_id)
    )",
    "CREATE TABLE IF NOT EXISTS web_sessions (
        id TEXT PRIMARY KEY,
        organization_id TEXT NOT NULL REFERENCES organizations(id),
        api_key_id TEXT NOT NULL REFERENCES api_keys(id),
        token_digest TEXT NOT NULL UNIQUE,
        csrf_digest TEXT NOT NULL,
        created_at TEXT NOT NULL,
        last_used_at TEXT NOT NULL,
        expires_at TEXT NOT NULL,
        revoked_at TEXT
    )",
    "CREATE INDEX IF NOT EXISTS web_sessions_org_expiry_idx
        ON web_sessions(organization_id, expires_at)",
    "CREATE TABLE IF NOT EXISTS alert_configurations (
        organization_id TEXT PRIMARY KEY REFERENCES organizations(id),
        budget_threshold_percent INTEGER,
        repeated_failures_count INTEGER,
        repeated_failures_window_minutes INTEGER NOT NULL DEFAULT 60,
        provider_degradation_enabled INTEGER NOT NULL DEFAULT 1,
        long_running_secs INTEGER,
        failed_cleanup_enabled INTEGER NOT NULL DEFAULT 1,
        version INTEGER NOT NULL DEFAULT 1,
        updated_at TEXT NOT NULL,
        updated_by_api_key_id TEXT REFERENCES api_keys(id),
        unexpected_exit_enabled INTEGER NOT NULL DEFAULT 1,
        stale_observation_secs INTEGER
    )",
    "CREATE TABLE IF NOT EXISTS alert_events (
        id TEXT PRIMARY KEY,
        organization_id TEXT NOT NULL REFERENCES organizations(id),
        alert_type TEXT NOT NULL,
        severity TEXT NOT NULL,
        message TEXT NOT NULL,
        resource_type TEXT,
        resource_id TEXT,
        dedupe_key TEXT NOT NULL,
        created_at TEXT NOT NULL,
        UNIQUE(organization_id, dedupe_key)
    )",
    "CREATE INDEX IF NOT EXISTS alert_events_org_created_idx
        ON alert_events(organization_id, created_at DESC)",
    "CREATE TABLE IF NOT EXISTS audit_log (
        id TEXT PRIMARY KEY,
        organization_id TEXT NOT NULL REFERENCES organizations(id),
        api_key_id TEXT REFERENCES api_keys(id),
        session_id TEXT REFERENCES web_sessions(id),
        action TEXT NOT NULL,
        resource_type TEXT,
        resource_id TEXT,
        outcome TEXT NOT NULL,
        details_json TEXT NOT NULL,
        created_at TEXT NOT NULL
    )",
    "CREATE INDEX IF NOT EXISTS audit_log_org_created_idx
        ON audit_log(organization_id, created_at DESC)",
    "CREATE TABLE IF NOT EXISTS retention_policies (
        organization_id TEXT PRIMARY KEY REFERENCES organizations(id),
        operational_days INTEGER NOT NULL DEFAULT 90,
        audit_days INTEGER NOT NULL DEFAULT 365,
        version INTEGER NOT NULL DEFAULT 1,
        updated_at TEXT NOT NULL,
        updated_by_api_key_id TEXT REFERENCES api_keys(id)
    )",
    "CREATE TABLE IF NOT EXISTS agent_usage (
        execution_id TEXT PRIMARY KEY REFERENCES executions(id),
        organization_id TEXT NOT NULL REFERENCES organizations(id),
        sandbox_id TEXT NOT NULL REFERENCES sandboxes(id),
        usage_json TEXT NOT NULL,
        created_at TEXT NOT NULL
    )",
    "CREATE INDEX IF NOT EXISTS agent_usage_org_created_idx
        ON agent_usage(organization_id, created_at)",
    "CREATE TABLE IF NOT EXISTS resource_samples (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        organization_id TEXT NOT NULL REFERENCES organizations(id),
        sandbox_id TEXT NOT NULL REFERENCES sandboxes(id),
        collected_at TEXT NOT NULL,
        sample_json TEXT NOT NULL
    )",
    "CREATE INDEX IF NOT EXISTS resource_samples_sandbox_idx
        ON resource_samples(organization_id, sandbox_id, id)",
    "CREATE INDEX IF NOT EXISTS resource_samples_time_idx ON resource_samples(collected_at)",
    "CREATE TABLE IF NOT EXISTS sandbox_snapshots (
        backend TEXT NOT NULL,
        snapshot_id TEXT NOT NULL,
        organization_id TEXT NOT NULL REFERENCES organizations(id),
        sandbox_id TEXT NOT NULL REFERENCES sandboxes(id),
        kind TEXT,
        created_at TEXT NOT NULL,
        PRIMARY KEY(backend, snapshot_id)
    )",
    "CREATE INDEX IF NOT EXISTS sandbox_snapshots_org_idx
        ON sandbox_snapshots(organization_id, created_at)",
    "CREATE TABLE IF NOT EXISTS orphan_quarantine (
        id TEXT PRIMARY KEY,
        organization_id TEXT NOT NULL REFERENCES organizations(id),
        backend TEXT NOT NULL,
        provider_resource_id TEXT NOT NULL,
        classification TEXT NOT NULL
            CHECK(classification IN ('verified_orphan', 'response_loss', 'ambiguous')),
        reason TEXT NOT NULL,
        sandbox_id TEXT,
        incarnation_id TEXT,
        provenance_status TEXT NOT NULL,
        status TEXT NOT NULL DEFAULT 'quarantined'
            CHECK(status IN ('quarantined', 'terminating', 'resolved_terminated', 'resolved_dismissed')),
        first_seen_at TEXT NOT NULL,
        last_seen_at TEXT NOT NULL,
        operator_evidence TEXT,
        resolved_by_api_key_id TEXT REFERENCES api_keys(id),
        resolved_at TEXT,
        claim_token TEXT,
        UNIQUE(backend, provider_resource_id)
    )",
    "CREATE INDEX IF NOT EXISTS orphan_quarantine_org_status_idx
        ON orphan_quarantine(organization_id, status, last_seen_at)",
    "CREATE TABLE IF NOT EXISTS webhook_subscriptions (
        id TEXT PRIMARY KEY,
        organization_id TEXT NOT NULL REFERENCES organizations(id),
        url TEXT NOT NULL,
        signing_secret TEXT NOT NULL,
        event_types_json TEXT NOT NULL,
        enabled INTEGER NOT NULL DEFAULT 1,
        created_at TEXT NOT NULL,
        created_by_api_key_id TEXT REFERENCES api_keys(id),
        deleted_at TEXT
    )",
    "CREATE INDEX IF NOT EXISTS webhook_subscriptions_org_idx
        ON webhook_subscriptions(organization_id, enabled, created_at)",
    "CREATE TABLE IF NOT EXISTS webhook_deliveries (
        id TEXT PRIMARY KEY,
        subscription_id TEXT NOT NULL REFERENCES webhook_subscriptions(id),
        organization_id TEXT NOT NULL REFERENCES organizations(id),
        event_id TEXT NOT NULL,
        event_type TEXT NOT NULL,
        payload_json TEXT NOT NULL,
        status TEXT NOT NULL
            CHECK(status IN ('pending', 'delivering', 'delivered', 'dead_letter')),
        attempt_count INTEGER NOT NULL DEFAULT 0,
        next_attempt_at TEXT NOT NULL,
        claim_token TEXT,
        claimed_at TEXT,
        lease_expires_at TEXT,
        last_status_code INTEGER,
        last_error TEXT,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        UNIQUE(subscription_id, event_id)
    )",
    "CREATE INDEX IF NOT EXISTS webhook_deliveries_due_idx
        ON webhook_deliveries(status, next_attempt_at, created_at)",
    "CREATE INDEX IF NOT EXISTS webhook_deliveries_org_idx
        ON webhook_deliveries(organization_id, created_at)",
    "CREATE TABLE IF NOT EXISTS cp_runtime_attachments_v1 (
        organization_id TEXT NOT NULL,
        sandbox_id TEXT NOT NULL,
        generation INTEGER NOT NULL CHECK(generation > 0),
        version INTEGER NOT NULL CHECK(version > 0),
        descriptor_json TEXT,
        PRIMARY KEY (organization_id, sandbox_id)
    )",
    "CREATE TABLE IF NOT EXISTS cp_provider_bindings_v1 (
        id TEXT PRIMARY KEY,
        version INTEGER NOT NULL,
        backend TEXT NOT NULL,
        account_scope TEXT NOT NULL,
        metadata_digest TEXT NOT NULL,
        state TEXT NOT NULL CHECK(state IN ('active', 'revoked'))
    )",
    "CREATE TABLE IF NOT EXISTS schema_migrations (
        version INTEGER PRIMARY KEY,
        applied_at TEXT NOT NULL
    )",
];

/// `SELECT s.*, ...attempt_count, ...api key names FROM sandboxes s`
const SANDBOX_SELECT: &str = "SELECT s.*,
    (SELECT COUNT(*) FROM sandbox_creation_attempts a WHERE a.sandbox_id = s.id) AS attempt_count,
    (SELECT name FROM api_keys k WHERE k.id = s.creator_api_key_id) AS creator_api_key_name,
    (SELECT name FROM api_keys k WHERE k.id = s.terminated_by_api_key_id) AS terminated_by_api_key_name
    FROM sandboxes s";

const LATEST_SCHEMA_VERSION: i64 = 16;

#[derive(Clone)]
pub struct ControlPlaneStore {
    pub pool: SqlitePool,
    pepper: Vec<u8>,
}

impl ControlPlaneStore {
    pub fn new(pool: SqlitePool) -> Self {
        let pepper = std::env::var("SANDBOX_KEY_PEPPER").unwrap_or_else(|_| "dev-pepper".into());
        Self {
            pool,
            pepper: pepper.into_bytes(),
        }
    }

    pub fn with_pepper(pool: SqlitePool, key_pepper: impl Into<String>) -> Self {
        Self {
            pool,
            pepper: key_pepper.into().into_bytes(),
        }
    }

    pub fn pool(&self) -> &SqlitePool {
        &self.pool
    }

    pub fn pepper(&self) -> &[u8] {
        &self.pepper
    }

    pub(crate) async fn immediate(&self) -> Result<sqlx::pool::PoolConnection<Sqlite>> {
        self.pool.acquire().await.map_err(db)
    }

    async fn begin<'a>(
        &self,
        conn: &'a mut sqlx::pool::PoolConnection<Sqlite>,
    ) -> Result<Transaction<'a, Sqlite>> {
        (&mut **conn)
            .begin_with("BEGIN IMMEDIATE")
            .await
            .map_err(db)
    }

    pub async fn migrate(&self) -> Result<()> {
        for statement in SCHEMA {
            sqlx::query(statement)
                .execute(&self.pool)
                .await
                .map_err(db)?;
        }
        let applied: BTreeSet<i64> = sqlx::query("SELECT version FROM schema_migrations")
            .fetch_all(&self.pool)
            .await
            .map_err(db)?
            .iter()
            .map(|row| row.get::<i64, _>("version"))
            .collect();
        if applied.len() as i64 >= LATEST_SCHEMA_VERSION {
            return Ok(());
        }
        let mut conn = self.immediate().await?;
        let mut tx = self.begin(&mut conn).await?;
        let stamp = now();
        for version in 1..=LATEST_SCHEMA_VERSION {
            if applied.contains(&version) {
                continue;
            }
            sqlx::query("INSERT INTO schema_migrations(version, applied_at) VALUES (?, ?)")
                .bind(version)
                .bind(&stamp)
                .execute(&mut *tx)
                .await
                .map_err(db)?;
        }
        tx.commit().await.map_err(db)?;
        Ok(())
    }

    pub async fn ping(&self) -> Result<()> {
        sqlx::query("SELECT 1")
            .fetch_one(&self.pool)
            .await
            .map_err(db)?;
        Ok(())
    }

    /// Tombstone the runtime attachment inside the caller's transaction.
    async fn invalidate_attachment(
        &self,
        tx: &mut Transaction<'_, Sqlite>,
        sandbox_id: &str,
    ) -> Result<()> {
        self.invalidate_attachment_conn(&mut *tx, sandbox_id).await
    }

    /// Tombstone the runtime attachment on a raw connection handle.
    pub(crate) async fn invalidate_attachment_conn(
        &self,
        tx: &mut sqlx::sqlite::SqliteConnection,
        sandbox_id: &str,
    ) -> Result<()> {
        let row = sqlx::query("SELECT organization_id FROM sandboxes WHERE id = ?")
            .bind(sandbox_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(db)?;
        let Some(row) = row else {
            return Ok(());
        };
        let organization_id: String = row.get("organization_id");
        let current = sqlx::query(
            "SELECT generation, version FROM cp_runtime_attachments_v1
             WHERE organization_id = ? AND sandbox_id = ?",
        )
        .bind(&organization_id)
        .bind(sandbox_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(db)?;
        let (generation, version) = match current {
            Some(row) => (
                row.get::<i64, _>("generation"),
                row.get::<i64, _>("version"),
            ),
            None => (0, 0),
        };
        sqlx::query(
            "INSERT INTO cp_runtime_attachments_v1 VALUES (?, ?, ?, ?, NULL)
             ON CONFLICT(organization_id, sandbox_id) DO UPDATE SET
             generation = excluded.generation, version = excluded.version,
             descriptor_json = NULL",
        )
        .bind(&organization_id)
        .bind(sandbox_id)
        .bind(generation + 1)
        .bind(version + 1)
        .execute(&mut *tx)
        .await
        .map_err(db)?;
        Ok(())
    }

    // -- Organizations, API keys, dashboard sessions ------------------------

    pub async fn create_organization(&self, name: &str) -> Result<Value> {
        let name = name.trim();
        if name.is_empty() {
            return Err(invalid("organization name must not be empty"));
        }
        let organization_id = new_id("org");
        let created_at = now();
        sqlx::query("INSERT INTO organizations(id, name, created_at) VALUES (?, ?, ?)")
            .bind(&organization_id)
            .bind(name)
            .bind(&created_at)
            .execute(&self.pool)
            .await
            .map_err(db)?;
        Ok(json!({"id": organization_id, "name": name, "created_at": created_at}))
    }

    /// Return the oldest organization with this name, creating it if absent.
    pub async fn ensure_organization(&self, name: &str) -> Result<Value> {
        let name = name.trim();
        if name.is_empty() {
            return Err(invalid("organization name must not be empty"));
        }
        let mut conn = self.immediate().await?;
        let mut tx = self.begin(&mut conn).await?;
        let existing = sqlx::query(
            "SELECT id, name, created_at FROM organizations
             WHERE name = ? ORDER BY created_at, id LIMIT 1",
        )
        .bind(name)
        .fetch_optional(&mut *tx)
        .await
        .map_err(db)?;
        let organization = match existing {
            Some(row) => json!({
                "id": row.get::<String, _>("id"),
                "name": row.get::<String, _>("name"),
                "created_at": row.get::<String, _>("created_at"),
            }),
            None => {
                let organization = json!({
                    "id": new_id("org"),
                    "name": name,
                    "created_at": now(),
                });
                sqlx::query("INSERT INTO organizations(id, name, created_at) VALUES (?, ?, ?)")
                    .bind(organization["id"].as_str().unwrap_or_default())
                    .bind(name)
                    .bind(organization["created_at"].as_str().unwrap_or_default())
                    .execute(&mut *tx)
                    .await
                    .map_err(db)?;
                organization
            }
        };
        tx.commit().await.map_err(db)?;
        Ok(organization)
    }

    pub async fn issue_api_key(
        &self,
        organization_id: &str,
        name: &str,
        scopes: &[String],
        expires_at: Option<&str>,
    ) -> Result<Value> {
        let name = name.trim();
        if name.is_empty() {
            return Err(invalid("API-key name must not be empty"));
        }
        let mut normalized: Vec<String> = scopes.to_vec();
        normalized.sort();
        normalized.dedup();
        if normalized.is_empty() {
            return Err(invalid("at least one API-key scope is required"));
        }
        let secret = format!("bsk_live_{}", token_urlsafe(32));
        let prefix: String = secret.chars().take(17).collect();
        let key_id = new_id("key");
        let created_at = now();
        let expires_at = normalize_expiration(expires_at)?;
        let scopes_json = Value::Array(normalized.iter().cloned().map(Value::String).collect());
        let inserted = sqlx::query(
            "INSERT INTO api_keys(id, organization_id, name, key_prefix, key_digest,
                scopes_json, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(&key_id)
        .bind(organization_id)
        .bind(name)
        .bind(&prefix)
        .bind(digest(&self.pepper, &secret))
        .bind(canonical(&scopes_json))
        .bind(&created_at)
        .bind(&expires_at)
        .execute(&self.pool)
        .await;
        match inserted {
            Ok(_) => {}
            Err(sqlx::Error::Database(err)) if err.is_foreign_key_violation() => {
                return Err(not_found("organization not found"));
            }
            Err(err) => return Err(db(err)),
        }
        Ok(json!({
            "id": key_id,
            "organization_id": organization_id,
            "name": name,
            "prefix": prefix,
            "scopes": normalized,
            "secret": secret,
            "created_at": created_at,
        }))
    }

    pub async fn authenticate(&self, secret: &str) -> Result<Principal> {
        if !secret.starts_with("bsk_live_") {
            return Err(authentication("invalid API key"));
        }
        let row = sqlx::query(
            "SELECT id, organization_id, scopes_json, expires_at, revoked_at
             FROM api_keys WHERE key_digest = ?",
        )
        .bind(digest(&self.pepper, secret))
        .fetch_optional(&self.pool)
        .await
        .map_err(db)?;
        let Some(row) = row else {
            return Err(authentication("invalid API key"));
        };
        if row.get::<Option<String>, _>("revoked_at").is_some() {
            return Err(authentication("invalid API key"));
        }
        if let Some(expires_at) = row.get::<Option<String>, _>("expires_at") {
            if expires_at <= now() {
                return Err(authentication("API key has expired"));
            }
        }
        let key_id: String = row.get("id");
        sqlx::query("UPDATE api_keys SET last_used_at = ? WHERE id = ?")
            .bind(now())
            .bind(&key_id)
            .execute(&self.pool)
            .await
            .map_err(db)?;
        let scopes: Vec<String> =
            serde_json::from_str(row.get::<String, _>("scopes_json").as_str()).unwrap_or_default();
        Ok(Principal {
            organization_id: row.get("organization_id"),
            api_key_id: Some(key_id),
            scopes: scopes
                .iter()
                .filter_map(|scope| Scope::parse(scope))
                .collect::<BTreeSet<_>>(),
            session_id: None,
        })
    }

    pub async fn revoke_api_key(&self, organization_id: &str, key_id: &str) -> Result<()> {
        let result = sqlx::query(
            "UPDATE api_keys SET revoked_at = ?
             WHERE id = ? AND organization_id = ? AND revoked_at IS NULL",
        )
        .bind(now())
        .bind(key_id)
        .bind(organization_id)
        .execute(&self.pool)
        .await
        .map_err(db)?;
        if result.rows_affected() == 0 {
            return Err(not_found("API key not found"));
        }
        Ok(())
    }

    pub async fn list_api_keys(&self, organization_id: &str) -> Result<Vec<Value>> {
        let rows = sqlx::query(
            "SELECT id, name, key_prefix, scopes_json, created_at,
                last_used_at, expires_at, revoked_at
             FROM api_keys WHERE organization_id = ? ORDER BY created_at",
        )
        .bind(organization_id)
        .fetch_all(&self.pool)
        .await
        .map_err(db)?;
        Ok(rows
            .into_iter()
            .map(|row| {
                json!({
                    "id": row.get::<String, _>("id"),
                    "name": row.get::<String, _>("name"),
                    "prefix": row.get::<String, _>("key_prefix"),
                    "scopes": serde_json::from_str::<Value>(
                        row.get::<String, _>("scopes_json").as_str())
                        .unwrap_or_else(|_| json!([])),
                    "created_at": row.get::<String, _>("created_at"),
                    "last_used_at": row.get::<Option<String>, _>("last_used_at"),
                    "expires_at": row.get::<Option<String>, _>("expires_at"),
                    "revoked_at": row.get::<Option<String>, _>("revoked_at"),
                })
            })
            .collect())
    }

    /// Exchange an API key for an opaque, hashed browser session.
    pub async fn create_web_session(
        &self,
        secret: &str,
        ttl_seconds: i64,
        timestamp: Option<&str>,
    ) -> Result<(String, String, String, Principal)> {
        if ttl_seconds < 1 {
            return Err(invalid("session lifetime must be positive"));
        }
        let principal = self.authenticate(secret).await?;
        let created_at = timestamp.map(str::to_string).unwrap_or_else(now);
        let created = parse_time(&created_at).ok_or_else(|| invalid("invalid timestamp"))?;
        let expires_at = (created + Duration::seconds(ttl_seconds))
            .to_rfc3339_opts(SecondsFormat::Micros, false);
        let session_id = new_id("ses");
        let token = format!("bss_{}", token_urlsafe(32));
        let csrf_token = session_csrf_value(&self.pepper, &session_id);
        sqlx::query(
            "INSERT INTO web_sessions(id, organization_id, api_key_id, token_digest,
                csrf_digest, created_at, last_used_at, expires_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(&session_id)
        .bind(&principal.organization_id)
        .bind(principal.api_key_id.as_deref())
        .bind(digest(&self.pepper, &token))
        .bind(digest(&self.pepper, &csrf_token))
        .bind(&created_at)
        .bind(&created_at)
        .bind(&expires_at)
        .execute(&self.pool)
        .await
        .map_err(db)?;
        Ok((token, csrf_token, session_id, principal))
    }

    /// Authenticate a non-revoked browser session and its source key.
    pub async fn authenticate_web_session(
        &self,
        token: &str,
        timestamp: Option<&str>,
    ) -> Result<(Principal, String)> {
        let when = timestamp.map(str::to_string).unwrap_or_else(now);
        let row = sqlx::query(
            "SELECT s.id AS session_id, s.organization_id, s.api_key_id,
                s.expires_at AS session_expires_at,
                s.revoked_at AS session_revoked_at, k.scopes_json,
                k.expires_at AS key_expires_at, k.revoked_at AS key_revoked_at
             FROM web_sessions s JOIN api_keys k ON k.id = s.api_key_id
             WHERE s.token_digest = ?",
        )
        .bind(digest(&self.pepper, token))
        .fetch_optional(&self.pool)
        .await
        .map_err(db)?;
        let Some(row) = row else {
            return Err(authentication("invalid dashboard session"));
        };
        let expired = row.get::<Option<String>, _>("session_revoked_at").is_some()
            || row.get::<Option<String>, _>("key_revoked_at").is_some()
            || row.get::<String, _>("session_expires_at") <= when
            || row
                .get::<Option<String>, _>("key_expires_at")
                .is_some_and(|value| value <= when);
        if expired {
            return Err(authentication("invalid dashboard session"));
        }
        let session_id: String = row.get("session_id");
        sqlx::query("UPDATE web_sessions SET last_used_at = ? WHERE id = ?")
            .bind(&when)
            .bind(&session_id)
            .execute(&self.pool)
            .await
            .map_err(db)?;
        let scopes: Vec<String> =
            serde_json::from_str(row.get::<String, _>("scopes_json").as_str()).unwrap_or_default();
        Ok((
            Principal {
                organization_id: row.get("organization_id"),
                api_key_id: row.get("api_key_id"),
                scopes: scopes.iter().filter_map(|s| Scope::parse(s)).collect(),
                session_id: Some(session_id.clone()),
            },
            session_id,
        ))
    }

    pub async fn validate_session_csrf(
        &self,
        session_id: &str,
        token: Option<&str>,
    ) -> Result<bool> {
        let Some(token) = token else {
            return Ok(false);
        };
        let row = sqlx::query("SELECT csrf_digest FROM web_sessions WHERE id = ?")
            .bind(session_id)
            .fetch_optional(&self.pool)
            .await
            .map_err(db)?;
        let Some(row) = row else {
            return Ok(false);
        };
        let stored: String = row.get("csrf_digest");
        Ok(constant_time_eq(&stored, &digest(&self.pepper, token)))
    }

    /// Return the stable, pepper-derived token for an active session.
    pub async fn session_csrf_token(&self, session_id: &str) -> Result<String> {
        let token = session_csrf_value(&self.pepper, session_id);
        let result = sqlx::query(
            "UPDATE web_sessions SET csrf_digest = ?
             WHERE id = ? AND revoked_at IS NULL",
        )
        .bind(digest(&self.pepper, &token))
        .bind(session_id)
        .execute(&self.pool)
        .await
        .map_err(db)?;
        if result.rows_affected() == 0 {
            return Err(authentication("invalid dashboard session"));
        }
        Ok(token)
    }

    pub async fn revoke_web_session(
        &self,
        session_id: &str,
        timestamp: Option<&str>,
    ) -> Result<()> {
        let when = timestamp.map(str::to_string).unwrap_or_else(now);
        sqlx::query("UPDATE web_sessions SET revoked_at = COALESCE(revoked_at, ?) WHERE id = ?")
            .bind(when)
            .bind(session_id)
            .execute(&self.pool)
            .await
            .map_err(db)?;
        Ok(())
    }

    pub fn fingerprint_execution_request(&self, payload: &Value) -> String {
        request_fingerprint(&self.pepper, payload)
    }
}

fn constant_time_eq(left: &str, right: &str) -> bool {
    if left.len() != right.len() {
        return false;
    }
    left.bytes()
        .zip(right.bytes())
        .fold(0u8, |acc, (a, b)| acc | (a ^ b))
        == 0
}

/// Directory creation helper matching `Path(path).parent.mkdir(parents=True)`.
pub fn ensure_parent(path: &str) -> std::io::Result<()> {
    if let Some(parent) = Path::new(path).parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    Ok(())
}

#[allow(dead_code)]
fn sqlite_row_to_map(row: &SqliteRow) -> Map<String, Value> {
    let mut map = Map::new();
    for column in row.columns() {
        let name = column.name();
        if let Ok(value) = row.try_get::<Option<String>, _>(name) {
            map.insert(
                name.to_string(),
                value.map(Value::String).unwrap_or(Value::Null),
            );
        } else if let Ok(value) = row.try_get::<Option<i64>, _>(name) {
            map.insert(
                name.to_string(),
                value.map(|v| json!(v)).unwrap_or(Value::Null),
            );
        } else if let Ok(value) = row.try_get::<Option<f64>, _>(name) {
            map.insert(
                name.to_string(),
                value.map(|v| json!(v)).unwrap_or(Value::Null),
            );
        }
    }
    map
}

// -- Policies, alert configuration, retention ---------------------------------

/// Keyword-only arguments of `set_policy`.
#[derive(Debug, Clone, Default)]
pub struct PolicyUpdate {
    pub actor_api_key_id: Option<String>,
    pub max_concurrent_sandboxes: Option<i64>,
    pub hourly_spend_limit_usd: Option<String>,
    pub daily_spend_limit_usd: Option<String>,
    pub allowed_backends: Option<Vec<String>>,
    pub allowed_gpu_types: Option<Vec<String>>,
    pub max_sandbox_lifetime_secs: Option<i64>,
    pub timestamp: Option<String>,
}

/// Keyword-only arguments of `set_alert_configuration`.
#[derive(Debug, Clone)]
pub struct AlertUpdate {
    pub actor_api_key_id: Option<String>,
    pub budget_threshold_percent: Option<i64>,
    pub repeated_failures_count: Option<i64>,
    pub repeated_failures_window_minutes: i64,
    pub provider_degradation_enabled: bool,
    pub long_running_secs: Option<i64>,
    pub failed_cleanup_enabled: bool,
    pub unexpected_exit_enabled: bool,
    pub stale_observation_secs: Option<i64>,
    pub update_unexpected_exit_enabled: bool,
    pub update_stale_observation_secs: bool,
    pub timestamp: Option<String>,
}

/// Keyword-only arguments of `set_retention_policy`.
#[derive(Debug, Clone)]
pub struct RetentionUpdate {
    pub actor_api_key_id: Option<String>,
    pub operational_days: i64,
    pub audit_days: i64,
    pub timestamp: Option<String>,
}

fn normalized_policy_values(values: Option<&Vec<String>>) -> Option<Vec<String>> {
    let mut values: Vec<String> = values?
        .iter()
        .map(|value| value.trim().to_lowercase())
        .filter(|value| !value.is_empty())
        .collect();
    values.sort();
    values.dedup();
    if values.is_empty() {
        None
    } else {
        Some(values)
    }
}

fn policy_from_row(row: &SqliteRow) -> OrganizationPolicy {
    OrganizationPolicy {
        organization_id: row.get("organization_id"),
        max_concurrent_sandboxes: row.get("max_concurrent_sandboxes"),
        hourly_spend_limit_usd: row.get("hourly_spend_limit_usd"),
        daily_spend_limit_usd: row.get("daily_spend_limit_usd"),
        allowed_backends: row
            .get::<Option<String>, _>("allowed_backends_json")
            .and_then(|value| serde_json::from_str(&value).ok()),
        allowed_gpu_types: row
            .get::<Option<String>, _>("allowed_gpu_types_json")
            .and_then(|value| serde_json::from_str(&value).ok()),
        max_sandbox_lifetime_secs: row.get("max_sandbox_lifetime_secs"),
        version: row.get("version"),
        updated_at: row.get("updated_at"),
        updated_by_api_key_id: row.get("updated_by_api_key_id"),
    }
}

impl ControlPlaneStore {
    pub async fn get_policy(&self, organization_id: &str) -> Result<OrganizationPolicy> {
        let row = sqlx::query("SELECT * FROM organization_policies WHERE organization_id = ?")
            .bind(organization_id)
            .fetch_optional(&self.pool)
            .await
            .map_err(db)?;
        Ok(row
            .as_ref()
            .map(policy_from_row)
            .unwrap_or_else(|| OrganizationPolicy::new(organization_id)))
    }

    pub async fn set_policy(
        &self,
        organization_id: &str,
        update: &PolicyUpdate,
    ) -> Result<OrganizationPolicy> {
        let updated_at = update.timestamp.clone().unwrap_or_else(now);
        let backends = normalized_policy_values(update.allowed_backends.as_ref());
        let gpus = normalized_policy_values(update.allowed_gpu_types.as_ref());
        let mut conn = self.immediate().await?;
        let mut tx = self.begin(&mut conn).await?;
        sqlx::query(
            "INSERT INTO organization_policies(
                organization_id, max_concurrent_sandboxes, hourly_spend_limit_usd,
                daily_spend_limit_usd, allowed_backends_json, allowed_gpu_types_json,
                max_sandbox_lifetime_secs, version, updated_at, updated_by_api_key_id
             ) VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?, ?)
             ON CONFLICT(organization_id) DO UPDATE SET
                max_concurrent_sandboxes = excluded.max_concurrent_sandboxes,
                hourly_spend_limit_usd = excluded.hourly_spend_limit_usd,
                daily_spend_limit_usd = excluded.daily_spend_limit_usd,
                allowed_backends_json = excluded.allowed_backends_json,
                allowed_gpu_types_json = excluded.allowed_gpu_types_json,
                max_sandbox_lifetime_secs = excluded.max_sandbox_lifetime_secs,
                version = organization_policies.version + 1,
                updated_at = excluded.updated_at,
                updated_by_api_key_id = excluded.updated_by_api_key_id",
        )
        .bind(organization_id)
        .bind(update.max_concurrent_sandboxes)
        .bind(&update.hourly_spend_limit_usd)
        .bind(&update.daily_spend_limit_usd)
        .bind(backends.map(|values| canonical(&json!(values))))
        .bind(gpus.map(|values| canonical(&json!(values))))
        .bind(update.max_sandbox_lifetime_secs)
        .bind(&updated_at)
        .bind(update.actor_api_key_id.as_deref())
        .execute(&mut *tx)
        .await
        .map_err(db)?;
        tx.commit().await.map_err(db)?;
        self.get_policy(organization_id).await
    }

    async fn spend_between(
        &self,
        executor: &mut Transaction<'_, Sqlite>,
        organization_id: &str,
        start: &str,
        end: &str,
    ) -> Result<String> {
        let lifecycle = sqlx::query(
            "SELECT customer_delta_usd FROM lifecycle_ledger_entries
             WHERE organization_id = ? AND created_at >= ? AND created_at <= ?",
        )
        .bind(organization_id)
        .bind(start)
        .bind(end)
        .fetch_all(&mut **executor)
        .await
        .map_err(db)?;
        let legacy = sqlx::query(
            "SELECT u.customer_cost_usd FROM usage_events u
             WHERE u.organization_id = ? AND u.created_at >= ? AND u.created_at <= ?
             AND NOT EXISTS (SELECT 1 FROM lifecycle_costs lc WHERE lc.sandbox_id = u.sandbox_id)",
        )
        .bind(organization_id)
        .bind(start)
        .bind(end)
        .fetch_all(&mut **executor)
        .await
        .map_err(db)?;
        let mut amounts: Vec<String> = lifecycle
            .iter()
            .map(|row| row.get::<String, _>("customer_delta_usd"))
            .collect();
        amounts.extend(
            legacy
                .iter()
                .map(|row| row.get::<String, _>("customer_cost_usd")),
        );
        Ok(sum_amounts(amounts.iter().map(String::as_str)))
    }

    async fn count_active(
        &self,
        executor: &mut Transaction<'_, Sqlite>,
        organization_id: &str,
    ) -> Result<i64> {
        let row = sqlx::query(
            "SELECT COUNT(*) AS total FROM sandboxes WHERE organization_id = ?
             AND (status IN ('creating', 'running', 'stopping') OR resource_hold = 1)",
        )
        .bind(organization_id)
        .fetch_one(&mut **executor)
        .await
        .map_err(db)?;
        Ok(row.get::<i64, _>("total"))
    }

    pub async fn policy_summary(
        &self,
        organization_id: &str,
        timestamp: Option<&str>,
    ) -> Result<Value> {
        let when =
            parse_time(timestamp.unwrap_or(&now())).ok_or_else(|| invalid("invalid timestamp"))?;
        let hour_start = when.format("%Y-%m-%dT%H:00:00").to_string();
        let hour_start = parse_time(&format!("{hour_start}+00:00")).unwrap_or(when);
        let day_start =
            parse_time(&format!("{}+00:00", when.format("%Y-%m-%dT00:00:00"))).unwrap_or(when);
        let policy = self.get_policy(organization_id).await?;
        let mut conn = self.immediate().await?;
        let mut tx = self.begin(&mut conn).await?;
        let active = self.count_active(&mut tx, organization_id).await?;
        let hourly = self
            .spend_between(
                &mut tx,
                organization_id,
                &hour_start.to_rfc3339_opts(SecondsFormat::Micros, false),
                &when.to_rfc3339_opts(SecondsFormat::Micros, false),
            )
            .await?;
        let daily = self
            .spend_between(
                &mut tx,
                organization_id,
                &day_start.to_rfc3339_opts(SecondsFormat::Micros, false),
                &when.to_rfc3339_opts(SecondsFormat::Micros, false),
            )
            .await?;
        let denials = sqlx::query(
            "SELECT d.policy, d.message, d.backend, d.gpu, d.requested_timeout_secs,
                d.current_value, d.limit_value, d.created_at, d.api_key_id,
                (SELECT k.name FROM api_keys k WHERE k.id = d.api_key_id) AS api_key_name
             FROM policy_denials d WHERE d.organization_id = ?
             ORDER BY d.created_at DESC LIMIT 20",
        )
        .bind(organization_id)
        .fetch_all(&mut *tx)
        .await
        .map_err(db)?;
        tx.commit().await.map_err(db)?;
        Ok(json!({
            "policy": policy,
            "usage": {
                "active_sandboxes": active,
                "hourly_spend_usd": hourly,
                "daily_spend_usd": daily,
            },
            "denials": denials.iter().map(sqlite_row_to_map).collect::<Vec<_>>(),
        }))
    }

    pub async fn get_alert_configuration(
        &self,
        organization_id: &str,
    ) -> Result<AlertConfiguration> {
        let row = sqlx::query("SELECT * FROM alert_configurations WHERE organization_id = ?")
            .bind(organization_id)
            .fetch_optional(&self.pool)
            .await
            .map_err(db)?;
        let Some(row) = row else {
            return Ok(AlertConfiguration::new(organization_id));
        };
        Ok(AlertConfiguration {
            organization_id: row.get("organization_id"),
            budget_threshold_percent: row
                .get::<Option<i64>, _>("budget_threshold_percent")
                .map(|v| v as i32),
            repeated_failures_count: row
                .get::<Option<i64>, _>("repeated_failures_count")
                .map(|v| v as i32),
            repeated_failures_window_minutes: row.get::<i64, _>("repeated_failures_window_minutes")
                as i32,
            provider_degradation_enabled: row.get::<i64, _>("provider_degradation_enabled") != 0,
            long_running_secs: row.get("long_running_secs"),
            failed_cleanup_enabled: row.get::<i64, _>("failed_cleanup_enabled") != 0,
            unexpected_exit_enabled: row.get::<i64, _>("unexpected_exit_enabled") != 0,
            stale_observation_secs: row.get("stale_observation_secs"),
            version: row.get::<i64, _>("version") as i32,
            updated_at: row.get("updated_at"),
            updated_by_api_key_id: row.get("updated_by_api_key_id"),
        })
    }

    pub async fn set_alert_configuration(
        &self,
        organization_id: &str,
        update: &AlertUpdate,
    ) -> Result<AlertConfiguration> {
        let updated_at = update.timestamp.clone().unwrap_or_else(now);
        let mut conn = self.immediate().await?;
        let mut tx = self.begin(&mut conn).await?;
        sqlx::query(
            "INSERT INTO alert_configurations(
                organization_id, budget_threshold_percent, repeated_failures_count,
                repeated_failures_window_minutes, provider_degradation_enabled,
                long_running_secs, failed_cleanup_enabled, unexpected_exit_enabled,
                stale_observation_secs, version, updated_at, updated_by_api_key_id
             ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?)
             ON CONFLICT(organization_id) DO UPDATE SET
                budget_threshold_percent = excluded.budget_threshold_percent,
                repeated_failures_count = excluded.repeated_failures_count,
                repeated_failures_window_minutes = excluded.repeated_failures_window_minutes,
                provider_degradation_enabled = excluded.provider_degradation_enabled,
                long_running_secs = excluded.long_running_secs,
                failed_cleanup_enabled = excluded.failed_cleanup_enabled,
                unexpected_exit_enabled = CASE WHEN ? THEN excluded.unexpected_exit_enabled
                    ELSE alert_configurations.unexpected_exit_enabled END,
                stale_observation_secs = CASE WHEN ? THEN excluded.stale_observation_secs
                    ELSE alert_configurations.stale_observation_secs END,
                version = alert_configurations.version + 1,
                updated_at = excluded.updated_at,
                updated_by_api_key_id = excluded.updated_by_api_key_id",
        )
        .bind(organization_id)
        .bind(update.budget_threshold_percent)
        .bind(update.repeated_failures_count)
        .bind(update.repeated_failures_window_minutes)
        .bind(i64::from(update.provider_degradation_enabled))
        .bind(update.long_running_secs)
        .bind(i64::from(update.failed_cleanup_enabled))
        .bind(i64::from(update.unexpected_exit_enabled))
        .bind(update.stale_observation_secs)
        .bind(&updated_at)
        .bind(update.actor_api_key_id.as_deref())
        .bind(i64::from(update.update_unexpected_exit_enabled))
        .bind(i64::from(update.update_stale_observation_secs))
        .execute(&mut *tx)
        .await
        .map_err(db)?;
        tx.commit().await.map_err(db)?;
        self.get_alert_configuration(organization_id).await
    }

    pub async fn record_alert(
        &self,
        organization_id: &str,
        alert_type: &str,
        severity: &str,
        message: &str,
        dedupe_key: &str,
        created_at: &str,
        resource_type: Option<&str>,
        resource_id: Option<&str>,
    ) -> Result<bool> {
        let result = sqlx::query(
            "INSERT OR IGNORE INTO alert_events(
                id, organization_id, alert_type, severity, message,
                resource_type, resource_id, dedupe_key, created_at
             ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(new_id("alt"))
        .bind(organization_id)
        .bind(alert_type)
        .bind(severity)
        .bind(message)
        .bind(resource_type)
        .bind(resource_id)
        .bind(dedupe_key)
        .bind(created_at)
        .execute(&self.pool)
        .await
        .map_err(db)?;
        Ok(result.rows_affected() == 1)
    }

    pub async fn record_alert_with_webhooks(
        &self,
        organization_id: &str,
        alert_type: &str,
        severity: &str,
        message: &str,
        dedupe_key: &str,
        created_at: &str,
        webhook_payload_json: &str,
        resource_type: Option<&str>,
        resource_id: Option<&str>,
    ) -> Result<bool> {
        let mut conn = self.immediate().await?;
        let mut tx = self.begin(&mut conn).await?;
        let inserted = sqlx::query(
            "INSERT OR IGNORE INTO alert_events(
                id, organization_id, alert_type, severity, message,
                resource_type, resource_id, dedupe_key, created_at
             ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(new_id("alt"))
        .bind(organization_id)
        .bind(alert_type)
        .bind(severity)
        .bind(message)
        .bind(resource_type)
        .bind(resource_id)
        .bind(dedupe_key)
        .bind(created_at)
        .execute(&mut *tx)
        .await
        .map_err(db)?;
        if inserted.rows_affected() != 1 {
            return Ok(false);
        }
        let rows = sqlx::query(
            "SELECT id, event_types_json FROM webhook_subscriptions
             WHERE organization_id = ? AND enabled = 1 AND deleted_at IS NULL",
        )
        .bind(organization_id)
        .fetch_all(&mut *tx)
        .await
        .map_err(db)?;
        for row in rows {
            let subscribed: Vec<String> =
                serde_json::from_str(row.get::<String, _>("event_types_json").as_str())
                    .unwrap_or_default();
            if !subscribed.iter().any(|value| value == alert_type) {
                continue;
            }
            sqlx::query(
                "INSERT OR IGNORE INTO webhook_deliveries(
                    id, subscription_id, organization_id, event_id, event_type,
                    payload_json, status, attempt_count, next_attempt_at,
                    claim_token, claimed_at, lease_expires_at, last_status_code,
                    last_error, created_at, updated_at
                 ) VALUES (?, ?, ?, ?, ?, ?, 'pending', 0, ?, NULL, NULL, NULL,
                    NULL, NULL, ?, ?)",
            )
            .bind(new_id("whd"))
            .bind(row.get::<String, _>("id"))
            .bind(organization_id)
            .bind(dedupe_key)
            .bind(alert_type)
            .bind(webhook_payload_json)
            .bind(created_at)
            .bind(created_at)
            .bind(created_at)
            .execute(&mut *tx)
            .await
            .map_err(db)?;
        }
        tx.commit().await.map_err(db)?;
        Ok(true)
    }

    pub async fn list_alerts(
        &self,
        organization_id: &str,
        offset: i64,
        limit: i64,
    ) -> Result<(Vec<Value>, Option<i64>)> {
        let rows = sqlx::query(
            "SELECT id, alert_type, severity, message, resource_type, resource_id, created_at
             FROM alert_events WHERE organization_id = ?
             ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?",
        )
        .bind(organization_id)
        .bind(limit + 1)
        .bind(offset)
        .fetch_all(&self.pool)
        .await
        .map_err(db)?;
        let has_more = rows.len() as i64 > limit;
        Ok((
            rows.iter()
                .take(limit as usize)
                .map(sqlite_row_to_map)
                .map(Value::Object)
                .collect(),
            if has_more { Some(offset + limit) } else { None },
        ))
    }

    pub async fn get_retention_policy(&self, organization_id: &str) -> Result<RetentionPolicy> {
        let row = sqlx::query("SELECT * FROM retention_policies WHERE organization_id = ?")
            .bind(organization_id)
            .fetch_optional(&self.pool)
            .await
            .map_err(db)?;
        let Some(row) = row else {
            return Ok(RetentionPolicy {
                organization_id: organization_id.to_string(),
                operational_days: 90,
                audit_days: 365,
                version: 1,
                updated_at: None,
                updated_by_api_key_id: None,
            });
        };
        Ok(RetentionPolicy {
            organization_id: row.get("organization_id"),
            operational_days: row.get::<i64, _>("operational_days") as i32,
            audit_days: row.get::<i64, _>("audit_days") as i32,
            version: row.get::<i64, _>("version") as i32,
            updated_at: row.get("updated_at"),
            updated_by_api_key_id: row.get("updated_by_api_key_id"),
        })
    }

    pub async fn set_retention_policy(
        &self,
        organization_id: &str,
        update: &RetentionUpdate,
    ) -> Result<RetentionPolicy> {
        let updated_at = update.timestamp.clone().unwrap_or_else(now);
        sqlx::query(
            "INSERT INTO retention_policies(
                organization_id, operational_days, audit_days, version, updated_at,
                updated_by_api_key_id
             ) VALUES (?, ?, ?, 1, ?, ?)
             ON CONFLICT(organization_id) DO UPDATE SET
                operational_days = excluded.operational_days,
                audit_days = excluded.audit_days,
                version = retention_policies.version + 1,
                updated_at = excluded.updated_at,
                updated_by_api_key_id = excluded.updated_by_api_key_id",
        )
        .bind(organization_id)
        .bind(update.operational_days)
        .bind(update.audit_days)
        .bind(&updated_at)
        .bind(update.actor_api_key_id.as_deref())
        .execute(&self.pool)
        .await
        .map_err(db)?;
        self.get_retention_policy(organization_id).await
    }

    pub async fn apply_retention(
        &self,
        organization_id: &str,
        timestamp: &str,
    ) -> Result<BTreeMap<String, i64>> {
        let policy = self.get_retention_policy(organization_id).await?;
        let when = parse_time(timestamp)
            .ok_or_else(|| invalid("timestamp must be an ISO-8601 timestamp"))?;
        let operational_before = (when - Duration::days(policy.operational_days as i64))
            .to_rfc3339_opts(SecondsFormat::Micros, false);
        let audit_before = (when - Duration::days(policy.audit_days as i64))
            .to_rfc3339_opts(SecondsFormat::Micros, false);
        let statements: Vec<(&str, &str, &str)> = vec![
            (
                "alerts_deleted",
                "DELETE FROM alert_events WHERE organization_id = ? AND created_at < ?",
                &operational_before,
            ),
            (
                "denials_deleted",
                "DELETE FROM policy_denials WHERE organization_id = ? AND created_at < ?",
                &operational_before,
            ),
            (
                "observations_deleted",
                "DELETE FROM provider_observations WHERE organization_id = ? AND observed_at < ?",
                &operational_before,
            ),
            (
                "audit_deleted",
                "DELETE FROM audit_log WHERE organization_id = ? AND created_at < ?",
                &audit_before,
            ),
        ];
        let mut deleted = BTreeMap::new();
        let mut conn = self.immediate().await?;
        let mut tx = self.begin(&mut conn).await?;
        for (name, statement, cutoff) in statements {
            let result = sqlx::query(statement)
                .bind(organization_id)
                .bind(cutoff)
                .execute(&mut *tx)
                .await
                .map_err(db)?;
            deleted.insert(name.to_string(), result.rows_affected() as i64);
        }
        tx.commit().await.map_err(db)?;
        Ok(deleted)
    }

    pub async fn record_audit(
        &self,
        organization_id: &str,
        action: &str,
        outcome: &str,
        created_at: &str,
        api_key_id: Option<&str>,
        session_id: Option<&str>,
        resource_type: Option<&str>,
        resource_id: Option<&str>,
        details: Option<&Value>,
    ) -> Result<String> {
        let audit_id = new_id("aud");
        let safe = crate::control_plane::security::redact_payload(
            details.cloned().unwrap_or_else(|| json!({})),
        );
        sqlx::query(
            "INSERT INTO audit_log(id, organization_id, api_key_id, session_id, action,
                resource_type, resource_id, outcome, details_json, created_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(&audit_id)
        .bind(organization_id)
        .bind(api_key_id)
        .bind(session_id)
        .bind(action)
        .bind(resource_type)
        .bind(resource_id)
        .bind(outcome)
        .bind(canonical(&safe))
        .bind(created_at)
        .execute(&self.pool)
        .await
        .map_err(db)?;
        Ok(audit_id)
    }

    pub async fn list_audit(
        &self,
        organization_id: &str,
        offset: i64,
        limit: i64,
    ) -> Result<(Vec<Value>, Option<i64>)> {
        let rows = sqlx::query(
            "SELECT a.id, a.action, a.resource_type, a.resource_id, a.outcome,
                a.details_json, a.created_at, a.api_key_id,
                (SELECT k.name FROM api_keys k WHERE k.id = a.api_key_id) AS api_key_name
             FROM audit_log a WHERE a.organization_id = ?
             ORDER BY a.created_at DESC, a.id DESC LIMIT ? OFFSET ?",
        )
        .bind(organization_id)
        .bind(limit + 1)
        .bind(offset)
        .fetch_all(&self.pool)
        .await
        .map_err(db)?;
        let has_more = rows.len() as i64 > limit;
        let items = rows
            .iter()
            .take(limit as usize)
            .map(|row| {
                let mut map = sqlite_row_to_map(row);
                let details = map
                    .remove("details_json")
                    .and_then(|value| match value {
                        Value::String(text) => serde_json::from_str(&text).ok(),
                        other => Some(other),
                    })
                    .unwrap_or_else(|| json!({}));
                map.insert("details".into(), details);
                Value::Object(map)
            })
            .collect();
        Ok((items, if has_more { Some(offset + limit) } else { None }))
    }

    pub async fn record_provider_health(
        &self,
        backend: &str,
        status: &str,
        checked_at: &str,
        message: &str,
        actor_api_key_id: Option<&str>,
    ) -> Result<bool> {
        if !matches!(
            status,
            "healthy" | "degraded" | "unchecked" | "unconfigured"
        ) {
            return Err(invalid("invalid provider health status"));
        }
        let result = sqlx::query(
            "INSERT INTO provider_health(backend, status, checked_at, message,
                checked_by_api_key_id) VALUES (?, ?, ?, ?, ?)
             ON CONFLICT(backend) DO UPDATE SET
                status = excluded.status, checked_at = excluded.checked_at,
                message = excluded.message,
                checked_by_api_key_id = excluded.checked_by_api_key_id
             WHERE provider_health.checked_at <= excluded.checked_at",
        )
        .bind(backend)
        .bind(status)
        .bind(checked_at)
        .bind(message)
        .bind(actor_api_key_id)
        .execute(&self.pool)
        .await
        .map_err(db)?;
        Ok(result.rows_affected() == 1)
    }

    pub async fn list_provider_health(&self) -> Result<BTreeMap<String, Value>> {
        let rows = sqlx::query(
            "SELECT backend, status, checked_at, message FROM provider_health ORDER BY backend",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(db)?;
        Ok(rows
            .into_iter()
            .map(|row| {
                let backend: String = row.get("backend");
                (backend, Value::Object(sqlite_row_to_map(&row)))
            })
            .collect())
    }
}

/// `sum_amounts` for decimal strings: integer-scaled addition without floats.
pub fn sum_amounts<'a>(values: impl Iterator<Item = &'a str>) -> String {
    let mut total_micros: i128 = 0;
    for value in values {
        total_micros += decimal_micros(value);
    }
    let negative = total_micros < 0;
    let absolute = total_micros.abs();
    let whole = absolute / 1_000_000;
    let fraction = absolute % 1_000_000;
    let mut text = format!("{whole}");
    if fraction != 0 {
        let mut digits = format!("{fraction:06}");
        while digits.ends_with('0') {
            digits.pop();
        }
        text.push('.');
        text.push_str(&digits);
    }
    if negative {
        text.insert(0, '-');
    }
    text
}

fn decimal_micros(value: &str) -> i128 {
    let trimmed = value.trim();
    let (negative, unsigned) = match trimmed.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, trimmed),
    };
    let (whole, fraction) = match unsigned.split_once('.') {
        Some((whole, fraction)) => (whole, fraction),
        None => (unsigned, ""),
    };
    let whole: i128 = whole.parse().unwrap_or(0);
    let mut scaled = String::from(fraction);
    while scaled.len() < 6 {
        scaled.push('0');
    }
    scaled.truncate(6);
    let fraction: i128 = scaled.parse().unwrap_or(0);
    let total = whole.saturating_mul(1_000_000) + fraction;
    if negative { -total } else { total }
}

fn spend_windows(timestamp: &str) -> Option<(DateTime<Utc>, DateTime<Utc>, DateTime<Utc>)> {
    let when = parse_time(timestamp)?;
    let hour_start = when
        .with_minute(0)
        .and_then(|value| value.with_second(0))
        .and_then(|value| value.with_nanosecond(0))?;
    let day_start = hour_start.with_hour(0)?;
    Some((when, hour_start, day_start))
}

pub(crate) fn sandbox_from_row(row: &SqliteRow) -> SandboxRecord {
    SandboxRecord {
        id: row.get("id"),
        organization_id: row.get("organization_id"),
        backend: row.get("backend"),
        status: row.get("status"),
        config: row
            .get::<String, _>("config_json")
            .pipe(|text| serde_json::from_str(&text).unwrap_or_else(|_| json!({}))),
        created_at: row.get("created_at"),
        destroyed_at: row.get("destroyed_at"),
        error: row.get("error"),
        attempt_count: row.get::<Option<i64>, _>("attempt_count").unwrap_or(0) as i32,
        latest_error: row
            .get::<Option<String>, _>("latest_error_json")
            .and_then(|text| serde_json::from_str(&text).ok()),
        retry_status: row.get("retry_status"),
        cleanup_status: row.get("cleanup_status"),
        provider_resource_id: row.get("provider_resource_id"),
        requested_at: row.get("requested_at"),
        provisioning_at: row.get("provisioning_at"),
        running_at: row.get("running_at"),
        stopping_at: row.get("stopping_at"),
        terminated_at: row.get("terminated_at"),
        failed_at: row.get("failed_at"),
        last_provider_observed_at: row.get("last_provider_observed_at"),
        hourly_rate_usd: row.get("hourly_rate_usd"),
        currency: row.get("currency"),
        pricing_source: row.get("pricing_source"),
        cost_state: row.get("cost_state"),
        provider_missing: row.get::<Option<i64>, _>("provider_missing").unwrap_or(0) != 0,
        creator_api_key_id: row.get("creator_api_key_id"),
        creator_api_key_name: row.get("creator_api_key_name"),
        version: row.get::<Option<i64>, _>("version").unwrap_or(1) as i32,
        expires_at: row.get("expires_at"),
        terminated_by_api_key_id: row.get("terminated_by_api_key_id"),
        terminated_by_api_key_name: row.get("terminated_by_api_key_name"),
        termination_reason: row.get("termination_reason"),
        last_activity_at: row.get("last_activity_at"),
        idle_timeout_secs: row.get("idle_timeout_secs"),
        labels: row
            .get::<Option<String>, _>("labels_json")
            .and_then(|text| serde_json::from_str(&text).ok())
            .unwrap_or_default(),
        provider_uid: row.get("provider_uid"),
        desired_state: row
            .get::<Option<String>, _>("desired_state")
            .unwrap_or_else(|| "running".into()),
        observed_state: row.get("observed_state"),
        incarnation_id: row.get("incarnation_id"),
        resource_hold: row.get::<Option<i64>, _>("resource_hold").unwrap_or(0) != 0,
    }
}

/// Small extension so the row decoder reads top to bottom.
trait Pipe: Sized {
    fn pipe<T>(self, f: impl FnOnce(Self) -> T) -> T {
        f(self)
    }
}
impl<T> Pipe for T {}

const LIFECYCLE_ISSUE_TYPES: [&str; 5] = [
    "unexpected_exit",
    "stale_observation",
    "failed_cleanup",
    "provider_missing",
    "resource_hold",
];

fn classify_lifecycle_issues(record: &SandboxRecord, stale_before: Option<&str>) -> Vec<String> {
    let mut issues = Vec::new();
    if (record.running_at.is_some() || record.last_provider_observed_at.is_some())
        && matches!(
            record.status.as_str(),
            "failed" | "terminated" | "destroyed"
        )
        && record.terminated_by_api_key_id.is_none()
        && record.termination_reason.is_none()
        && record.desired_state == "running"
    {
        issues.push("unexpected_exit".to_string());
    }
    if let Some(stale_before) = stale_before {
        if matches!(record.status.as_str(), "creating" | "running" | "stopping") {
            let last_seen = record
                .last_provider_observed_at
                .as_deref()
                .or(record.running_at.as_deref())
                .unwrap_or(&record.created_at);
            if last_seen < stale_before {
                issues.push("stale_observation".to_string());
            }
        }
    }
    if record.cleanup_status.as_deref() == Some("failed")
        || (record.status == "failed" && record.stopping_at.is_some())
    {
        issues.push("failed_cleanup".to_string());
    }
    if record.provider_missing {
        issues.push("provider_missing".to_string());
    }
    if record.resource_hold {
        issues.push("resource_hold".to_string());
    }
    issues
}

fn redacted_error_summary(record: &SandboxRecord) -> Option<String> {
    let raw = record.error.clone().or_else(|| {
        record
            .latest_error
            .as_ref()
            .and_then(|value| value.get("message").or_else(|| value.get("error")))
            .and_then(Value::as_str)
            .map(String::from)
    })?;
    let redacted = crate::control_plane::security::redact_payload(Value::String(raw));
    Some(
        redacted
            .as_str()
            .unwrap_or_default()
            .chars()
            .take(500)
            .collect(),
    )
}

fn lifecycle_issue_item(
    record: &SandboxRecord,
    issues: &[String],
    selected: Option<&str>,
) -> Value {
    let primary = match selected {
        Some(value) if issues.iter().any(|issue| issue == value) => value.to_string(),
        _ => issues.first().cloned().unwrap_or_default(),
    };
    json!({
        "sandbox_id": record.id,
        "backend": record.backend,
        "status": record.status,
        "desired_state": record.desired_state,
        "observed_state": record.observed_state,
        "provider_resource_id": record.provider_resource_id,
        "issue_type": primary,
        "issue_types": issues,
        "provider_missing": record.provider_missing,
        "resource_hold": record.resource_hold,
        "cleanup_status": record.cleanup_status,
        "last_provider_observed_at": record.last_provider_observed_at,
        "created_at": record.created_at,
        "error_summary": redacted_error_summary(record),
    })
}

impl ControlPlaneStore {
    /// Atomically claim a logical create and its first provider attempt.
    #[allow(clippy::too_many_arguments)]
    pub async fn claim_sandbox_creation(
        &self,
        organization_id: &str,
        backend: &str,
        config: &Value,
        idempotency_key: Option<&str>,
        request_payload: Option<&Value>,
        timestamp: Option<&str>,
        hourly_rate_usd: &str,
        currency: &str,
        pricing_source: &str,
        creator_api_key_id: Option<&str>,
        enforce_policy: bool,
        labels: &BTreeMap<String, String>,
        incarnation_id: Option<&str>,
    ) -> Result<(SandboxRecord, bool)> {
        let timestamp = timestamp.map(str::to_string).unwrap_or_else(now);
        let incarnation_token = incarnation_id
            .map(str::to_string)
            .unwrap_or_else(|| new_id("inc"));
        let sandbox_id = new_id("sbx");
        let fingerprint = request_fingerprint(
            &self.pepper,
            request_payload.unwrap_or(&json!({"backend": backend, "config": config})),
        );
        let idle_timeout_secs = config.get("idle_timeout_secs").and_then(Value::as_i64);
        let requested_timeout = config.get("timeout_secs").and_then(Value::as_i64);
        let expires_at = requested_timeout.and_then(|seconds| {
            parse_time(&timestamp).map(|value| {
                (value + Duration::seconds(seconds)).to_rfc3339_opts(SecondsFormat::Micros, false)
            })
        });

        let mut existing_id: Option<String> = None;
        let mut denied: Option<PolicyDeniedError> = None;
        let mut conn = self.immediate().await?;
        let mut tx = self.begin(&mut conn).await?;
        if let Some(key) = idempotency_key {
            let existing = sqlx::query(
                "SELECT id, request_fingerprint FROM sandboxes
                 WHERE organization_id = ? AND idempotency_key = ?",
            )
            .bind(organization_id)
            .bind(key)
            .fetch_optional(&mut *tx)
            .await
            .map_err(db)?;
            if let Some(row) = existing {
                let stored: Option<String> = row.get("request_fingerprint");
                if stored.as_deref() != Some(fingerprint.as_str()) {
                    return Err(conflict(
                        "idempotency key was already used with a different request",
                    ));
                }
                existing_id = Some(row.get("id"));
            }
        }
        if existing_id.is_none() && enforce_policy {
            denied = self
                .policy_violation(
                    &mut tx,
                    organization_id,
                    backend,
                    config.get("gpu"),
                    requested_timeout,
                    &timestamp,
                )
                .await?;
            if let Some(denied) = &denied {
                sqlx::query(
                    "INSERT INTO policy_denials(id, organization_id, api_key_id, policy,
                        message, backend, gpu, requested_timeout_secs, current_value,
                        limit_value, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                )
                .bind(new_id("deny"))
                .bind(organization_id)
                .bind(creator_api_key_id)
                .bind(&denied.policy)
                .bind(&denied.message)
                .bind(backend)
                .bind(config.get("gpu").and_then(Value::as_str))
                .bind(requested_timeout)
                .bind(Some(denied.current.to_string()))
                .bind(Some(denied.limit.to_string()))
                .bind(&timestamp)
                .execute(&mut *tx)
                .await
                .map_err(db)?;
            }
        }
        if existing_id.is_none() && denied.is_none() {
            sqlx::query(
                "INSERT INTO sandboxes(
                    id, organization_id, backend, status, config_json, created_at,
                    idempotency_key, request_fingerprint, requested_at, provisioning_at,
                    hourly_rate_usd, currency, pricing_source, creator_api_key_id,
                    expires_at, last_activity_at, idle_timeout_secs, labels_json,
                    desired_state, incarnation_id
                 ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'running', ?)",
            )
            .bind(&sandbox_id)
            .bind(organization_id)
            .bind(backend)
            .bind("creating")
            .bind(canonical(config))
            .bind(&timestamp)
            .bind(idempotency_key)
            .bind(&fingerprint)
            .bind(&timestamp)
            .bind(&timestamp)
            .bind(hourly_rate_usd)
            .bind(currency)
            .bind(pricing_source)
            .bind(creator_api_key_id)
            .bind(&expires_at)
            .bind(&timestamp)
            .bind(idle_timeout_secs)
            .bind(canonical(&json!(labels)))
            .bind(&incarnation_token)
            .execute(&mut *tx)
            .await
            .map_err(db)?;
            sqlx::query(
                "INSERT INTO sandbox_creation_attempts(
                    id, sandbox_id, attempt_number, status, retry_status, started_at,
                    incarnation_id
                 ) VALUES (?, ?, 1, 'creating', 'not_applicable', ?, ?)",
            )
            .bind(new_id("att"))
            .bind(&sandbox_id)
            .bind(&timestamp)
            .bind(&incarnation_token)
            .execute(&mut *tx)
            .await
            .map_err(db)?;
        }
        tx.commit().await.map_err(db)?;
        if let Some(existing_id) = existing_id {
            return Ok((
                self.get_sandbox(organization_id, &existing_id).await?,
                false,
            ));
        }
        if let Some(denied) = denied {
            return Err(policy_denied(denied));
        }
        Ok((self.get_sandbox(organization_id, &sandbox_id).await?, true))
    }

    async fn policy_violation(
        &self,
        tx: &mut Transaction<'_, Sqlite>,
        organization_id: &str,
        backend: &str,
        gpu: Option<&Value>,
        requested_timeout_secs: Option<i64>,
        timestamp: &str,
    ) -> Result<Option<PolicyDeniedError>> {
        let row = sqlx::query("SELECT * FROM organization_policies WHERE organization_id = ?")
            .bind(organization_id)
            .fetch_optional(&mut **tx)
            .await
            .map_err(db)?;
        let Some(row) = row else {
            return Ok(None);
        };
        let policy = policy_from_row(&row);
        let deny = |message: &str, name: &str, current: Value, limit: Value| {
            Some(PolicyDeniedError {
                message: message.to_string(),
                policy: name.to_string(),
                current,
                limit,
            })
        };
        if let Some(allowed) = &policy.allowed_backends {
            if !allowed.iter().any(|value| value == backend) {
                return Ok(deny(
                    &format!("Backend {backend} is not allowed by organization policy."),
                    "allowed_backends",
                    json!(backend),
                    json!(allowed.join(",")),
                ));
            }
        }
        if let Some(gpu) = gpu {
            if let Some(allowed) = &policy.allowed_gpu_types {
                let gpu_text = gpu
                    .as_str()
                    .map(str::to_string)
                    .unwrap_or_else(|| gpu.to_string());
                if !allowed.iter().any(|value| value == &gpu_text) {
                    return Ok(deny(
                        &format!("GPU type {gpu_text} is not allowed by organization policy."),
                        "allowed_gpu_types",
                        json!(gpu_text),
                        json!(allowed.join(",")),
                    ));
                }
            }
        }
        if let Some(max_lifetime) = policy.max_sandbox_lifetime_secs {
            let Some(requested) = requested_timeout_secs else {
                return Ok(deny(
                    "A sandbox lifetime is required by organization policy.",
                    "max_sandbox_lifetime_secs",
                    Value::Null,
                    json!(max_lifetime),
                ));
            };
            if requested > max_lifetime {
                return Ok(deny(
                    "Requested sandbox lifetime exceeds organization policy.",
                    "max_sandbox_lifetime_secs",
                    json!(requested),
                    json!(max_lifetime),
                ));
            }
        }
        if let Some(max_concurrent) = policy.max_concurrent_sandboxes {
            let active = self.count_active(tx, organization_id).await?;
            if active >= max_concurrent {
                return Ok(deny(
                    "Concurrent sandbox limit has been reached.",
                    "max_concurrent_sandboxes",
                    json!(active),
                    json!(max_concurrent),
                ));
            }
        }
        let Some((when, hour_start, day_start)) = spend_windows(timestamp) else {
            return Ok(None);
        };
        let windows = [
            (
                "hourly_spend_limit_usd",
                policy.hourly_spend_limit_usd.clone(),
                hour_start,
            ),
            (
                "daily_spend_limit_usd",
                policy.daily_spend_limit_usd.clone(),
                day_start,
            ),
        ];
        for (name, limit, start) in windows {
            let Some(limit) = limit else {
                continue;
            };
            let current = self
                .spend_between(
                    tx,
                    organization_id,
                    &start.to_rfc3339_opts(SecondsFormat::Micros, false),
                    &when.to_rfc3339_opts(SecondsFormat::Micros, false),
                )
                .await?;
            if decimal_micros(&current) >= decimal_micros(&limit) {
                let label = name.replace('_', " ");
                let label = format!("{}{}", label[..1].to_uppercase(), &label[1..]);
                return Ok(deny(
                    &format!("{label} has been reached."),
                    name,
                    json!(current),
                    json!(limit),
                ));
            }
        }
        Ok(None)
    }

    pub async fn find_idempotent_sandbox(
        &self,
        organization_id: &str,
        idempotency_key: &str,
        request_payload: &Value,
    ) -> Result<Option<SandboxRecord>> {
        let fingerprint = request_fingerprint(&self.pepper, request_payload);
        let existing = sqlx::query(
            "SELECT id, request_fingerprint FROM sandboxes
             WHERE organization_id = ? AND idempotency_key = ?",
        )
        .bind(organization_id)
        .bind(idempotency_key)
        .fetch_optional(&self.pool)
        .await
        .map_err(db)?;
        let Some(row) = existing else {
            return Ok(None);
        };
        let stored: Option<String> = row.get("request_fingerprint");
        if stored.as_deref() != Some(fingerprint.as_str()) {
            return Err(conflict(
                "idempotency key was already used with a different request",
            ));
        }
        Ok(Some(
            self.get_sandbox(organization_id, &row.get::<String, _>("id"))
                .await?,
        ))
    }

    /// Record a failed attempt and switch the sandbox to `next_backend`.
    #[allow(clippy::too_many_arguments)]
    pub async fn advance_sandbox_creation_failover(
        &self,
        sandbox_id: &str,
        next_backend: &str,
        next_hourly_rate_usd: &str,
        error: Option<&Value>,
        retry_status: &str,
        cleanup_status: Option<&str>,
        timestamp: Option<&str>,
        next_incarnation_id: Option<&str>,
    ) -> Result<()> {
        let now_text = timestamp.map(str::to_string).unwrap_or_else(now);
        let incarnation = next_incarnation_id
            .map(str::to_string)
            .unwrap_or_else(|| new_id("inc"));
        let error_json = error.map(canonical);
        let mut conn = self.immediate().await?;
        let mut tx = self.begin(&mut conn).await?;
        let current = sqlx::query("SELECT status FROM sandboxes WHERE id = ?")
            .bind(sandbox_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(db)?;
        match current {
            Some(row) if row.get::<String, _>("status") == "creating" => {}
            _ => return Err(conflict("sandbox creation is no longer active")),
        }
        let latest = sqlx::query(
            "SELECT COALESCE(MAX(attempt_number), 0) AS latest
             FROM sandbox_creation_attempts WHERE sandbox_id = ?",
        )
        .bind(sandbox_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(db)?
        .get::<i64, _>("latest");
        sqlx::query(
            "UPDATE sandbox_creation_attempts SET status = 'failed', error_json = ?,
                retry_status = ?, cleanup_status = ?, completed_at = ?
             WHERE sandbox_id = ? AND attempt_number = ?",
        )
        .bind(&error_json)
        .bind(retry_status)
        .bind(cleanup_status)
        .bind(&now_text)
        .bind(sandbox_id)
        .bind(latest)
        .execute(&mut *tx)
        .await
        .map_err(db)?;
        sqlx::query(
            "INSERT INTO sandbox_creation_attempts(id, sandbox_id, attempt_number,
                status, retry_status, started_at, incarnation_id)
             VALUES (?, ?, ?, 'creating', 'not_applicable', ?, ?)",
        )
        .bind(new_id("att"))
        .bind(sandbox_id)
        .bind(latest + 1)
        .bind(&now_text)
        .bind(&incarnation)
        .execute(&mut *tx)
        .await
        .map_err(db)?;
        sqlx::query(
            "UPDATE sandboxes SET backend = ?, hourly_rate_usd = ?, latest_error_json = ?,
                retry_status = ?, cleanup_status = ?, incarnation_id = ?, version = version + 1
             WHERE id = ?",
        )
        .bind(next_backend)
        .bind(next_hourly_rate_usd)
        .bind(&error_json)
        .bind(retry_status)
        .bind(cleanup_status)
        .bind(&incarnation)
        .bind(sandbox_id)
        .execute(&mut *tx)
        .await
        .map_err(db)?;
        tx.commit().await.map_err(db)?;
        Ok(())
    }

    /// Finish creation, publishing optional metadata in the same transaction.
    #[allow(clippy::too_many_arguments)]
    pub async fn complete_sandbox_creation(
        &self,
        sandbox_id: &str,
        status: &str,
        error: Option<&Value>,
        retry_status: &str,
        cleanup_status: Option<&str>,
        provider_resource_id: Option<&str>,
        provider_uid: Option<&str>,
        timestamp: Option<&str>,
        hourly_rate_usd: Option<&str>,
        publish: Option<Box<dyn PublishHook>>,
    ) -> Result<()> {
        let completed_at = timestamp.map(str::to_string).unwrap_or_else(now);
        let error_json = error.map(canonical);
        let attempt_status = if status == "running" {
            "succeeded"
        } else {
            status
        };
        let resource_hold = status == "failed"
            && (cleanup_status == Some("unknown")
                || retry_status == "blocked_cleanup_unknown"
                || (provider_resource_id.is_some()
                    && !matches!(cleanup_status, Some("deleted") | Some("not_found"))));
        let mut conn = self.immediate().await?;
        let mut tx = self.begin(&mut conn).await?;
        let current = sqlx::query("SELECT status FROM sandboxes WHERE id = ?")
            .bind(sandbox_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(db)?;
        let current_status = match &current {
            Some(row) => row.get::<String, _>("status"),
            None => return Err(conflict("sandbox creation is no longer active")),
        };
        if current_status != "creating"
            && !(status == "failed"
                && matches!(current_status.as_str(), "stopping" | "failed" | "destroyed"))
        {
            return Err(conflict("sandbox creation is no longer active"));
        }
        sqlx::query(
            "UPDATE sandbox_creation_attempts
             SET status = ?, error_json = ?, retry_status = ?, cleanup_status = ?,
                 provider_resource_id = ?, completed_at = ?
             WHERE sandbox_id = ?
               AND attempt_number = (SELECT MAX(attempt_number) FROM sandbox_creation_attempts
                                     WHERE sandbox_id = ?)",
        )
        .bind(attempt_status)
        .bind(&error_json)
        .bind(retry_status)
        .bind(cleanup_status)
        .bind(provider_resource_id)
        .bind(&completed_at)
        .bind(sandbox_id)
        .bind(sandbox_id)
        .execute(&mut *tx)
        .await
        .map_err(db)?;
        if current_status != "creating" {
            sqlx::query(
                "UPDATE sandboxes SET provider_resource_id = COALESCE(provider_resource_id, ?),
                    provider_uid = COALESCE(provider_uid, ?), latest_error_json = ?,
                    retry_status = ?, cleanup_status = ?, version = version + 1
                 WHERE id = ?",
            )
            .bind(provider_resource_id)
            .bind(provider_uid)
            .bind(&error_json)
            .bind(retry_status)
            .bind(cleanup_status)
            .bind(sandbox_id)
            .execute(&mut *tx)
            .await
            .map_err(db)?;
            self.invalidate_attachment(&mut tx, sandbox_id).await?;
            tx.commit().await.map_err(db)?;
            return Ok(());
        }
        sqlx::query(
            "UPDATE sandboxes SET status = ?, latest_error_json = ?, retry_status = ?,
                cleanup_status = ?, provider_resource_id = ?,
                provider_uid = COALESCE(?, provider_uid), error = NULL,
                hourly_rate_usd = COALESCE(?, hourly_rate_usd),
                running_at = CASE WHEN ? = 'running' THEN ? ELSE running_at END,
                last_activity_at = CASE WHEN ? = 'running' THEN ? ELSE last_activity_at END,
                failed_at = CASE WHEN ? = 'failed' THEN ? ELSE failed_at END,
                resource_hold = ?, version = version + 1
             WHERE id = ?",
        )
        .bind(status)
        .bind(&error_json)
        .bind(retry_status)
        .bind(cleanup_status)
        .bind(provider_resource_id)
        .bind(provider_uid)
        .bind(hourly_rate_usd)
        .bind(status)
        .bind(&completed_at)
        .bind(status)
        .bind(&completed_at)
        .bind(status)
        .bind(&completed_at)
        .bind(i64::from(resource_hold))
        .bind(sandbox_id)
        .execute(&mut *tx)
        .await
        .map_err(db)?;
        if status != "running" {
            self.invalidate_attachment(&mut tx, sandbox_id).await?;
        }
        // Runtime publication joins this transaction: a failure rolls the
        // running lifecycle back instead of leaving an unrecorded sandbox.
        if let Some(publish) = publish {
            publish.publish(&mut *tx).await?;
        }
        tx.commit().await.map_err(db)?;
        Ok(())
    }

    pub async fn mark_lifecycle(
        &self,
        sandbox_id: &str,
        status: &str,
        timestamp: &str,
        actor_api_key_id: Option<&str>,
        reason: Option<&str>,
    ) -> Result<()> {
        let column = match status {
            "stopping" => "stopping_at",
            "destroyed" => "terminated_at",
            "failed" => "failed_at",
            _ => return Err(invalid("unsupported lifecycle status")),
        };
        let mut conn = self.immediate().await?;
        let mut tx = self.begin(&mut conn).await?;
        let current = sqlx::query("SELECT status, resource_hold FROM sandboxes WHERE id = ?")
            .bind(sandbox_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(db)?;
        let Some(current) = current else {
            return Ok(());
        };
        let current_status: String = current.get("status");
        let held = current.get::<Option<i64>, _>("resource_hold").unwrap_or(0) != 0;
        if matches!(current_status.as_str(), "destroyed" | "failed") && !held {
            return Ok(());
        }
        let statement = format!(
            "UPDATE sandboxes SET status = ?, {column} = ?,
                desired_state = CASE WHEN ? IN ('stopping', 'destroyed') THEN 'terminated'
                    ELSE desired_state END,
                resource_hold = CASE WHEN ? IN ('destroyed', 'failed') THEN 0 ELSE resource_hold END,
                terminated_by_api_key_id = CASE WHEN ? = 'destroyed' THEN ?
                    ELSE terminated_by_api_key_id END,
                termination_reason = CASE WHEN ? = 'destroyed' THEN ? ELSE termination_reason END,
                supervision_owner = NULL, supervision_claimed_at = NULL,
                version = version + 1
             WHERE id = ?"
        );
        sqlx::query(&statement)
            .bind(status)
            .bind(timestamp)
            .bind(status)
            .bind(status)
            .bind(status)
            .bind(actor_api_key_id)
            .bind(status)
            .bind(reason)
            .bind(sandbox_id)
            .execute(&mut *tx)
            .await
            .map_err(db)?;
        self.invalidate_attachment(&mut tx, sandbox_id).await?;
        tx.commit().await.map_err(db)?;
        Ok(())
    }

    /// Atomically move a sandbox to stopping with optional revision check.
    pub async fn begin_termination(
        &self,
        organization_id: &str,
        sandbox_id: &str,
        timestamp: &str,
        expected_version: Option<i32>,
    ) -> Result<SandboxRecord> {
        let mut conn = self.immediate().await?;
        let mut tx = self.begin(&mut conn).await?;
        let row = sqlx::query(
            "SELECT status, version, resource_hold FROM sandboxes
             WHERE id = ? AND organization_id = ?",
        )
        .bind(sandbox_id)
        .bind(organization_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(db)?;
        let Some(row) = row else {
            return Err(not_found("sandbox not found"));
        };
        let status: String = row.get("status");
        let version: i64 = row.get("version");
        let held = row.get::<Option<i64>, _>("resource_hold").unwrap_or(0) != 0;
        if status == "destroyed" || (status == "failed" && !held) {
            return Err(conflict("sandbox is already terminal"));
        }
        if let Some(expected) = expected_version {
            if version != expected as i64 {
                return Err(conflict("sandbox changed; refresh before terminating"));
            }
        }
        if status == "stopping" {
            return Err(conflict("sandbox termination is already in progress"));
        }
        sqlx::query(
            "UPDATE sandboxes SET status = 'stopping', desired_state = 'terminated',
                stopping_at = ?, version = version + 1
             WHERE id = ? AND organization_id = ?",
        )
        .bind(timestamp)
        .bind(sandbox_id)
        .bind(organization_id)
        .execute(&mut *tx)
        .await
        .map_err(db)?;
        self.invalidate_attachment(&mut tx, sandbox_id).await?;
        tx.commit().await.map_err(db)?;
        self.get_sandbox(organization_id, sandbox_id).await
    }

    /// Claim expired resources, deferring active in-process lifecycle work.
    pub async fn claim_expired_sandboxes(
        &self,
        timestamp: &str,
        owner: &str,
        stale_before: &str,
        exclude_ids: &[String],
    ) -> Result<Vec<SandboxRecord>> {
        let mut conn = self.immediate().await?;
        let mut tx = self.begin(&mut conn).await?;
        let rows = sqlx::query(
            "SELECT id FROM sandboxes
             WHERE expires_at IS NOT NULL AND expires_at <= ?
             AND ((status IN ('creating', 'running')
                   AND (supervision_claimed_at IS NULL OR supervision_claimed_at < ?))
                  OR (status = 'stopping'
                      AND COALESCE(supervision_claimed_at, stopping_at, expires_at) < ?))
             ORDER BY expires_at",
        )
        .bind(timestamp)
        .bind(stale_before)
        .bind(stale_before)
        .fetch_all(&mut *tx)
        .await
        .map_err(db)?;
        let ids: Vec<String> = rows
            .iter()
            .map(|row| row.get::<String, _>("id"))
            .filter(|id| !exclude_ids.contains(id))
            .collect();
        for sandbox_id in &ids {
            sqlx::query(
                "UPDATE sandboxes SET status = 'stopping', desired_state = 'terminated',
                    stopping_at = COALESCE(stopping_at, ?), supervision_owner = ?,
                    supervision_claimed_at = ?, supervision_reason = NULL,
                    version = version + 1
                 WHERE id = ?",
            )
            .bind(timestamp)
            .bind(owner)
            .bind(timestamp)
            .bind(sandbox_id)
            .execute(&mut *tx)
            .await
            .map_err(db)?;
            self.invalidate_attachment(&mut tx, sandbox_id).await?;
        }
        tx.commit().await.map_err(db)?;
        let mut records = Vec::with_capacity(ids.len());
        for sandbox_id in &ids {
            records.push(self.get_sandbox_internal(sandbox_id).await?);
        }
        Ok(records)
    }

    /// Record activity without moving the client-visible revision backwards.
    pub async fn touch_sandbox_activity(
        &self,
        sandbox_ids: &[String],
        timestamp: &str,
    ) -> Result<()> {
        for sandbox_id in sandbox_ids {
            sqlx::query(
                "UPDATE sandboxes SET last_activity_at = ?
                 WHERE id = ? AND status = 'running'
                 AND (last_activity_at IS NULL OR last_activity_at < ?)",
            )
            .bind(timestamp)
            .bind(sandbox_id)
            .bind(timestamp)
            .execute(&self.pool)
            .await
            .map_err(db)?;
        }
        Ok(())
    }

    /// Claim running sandboxes unused for longer than their idle timeout.
    pub async fn claim_idle_sandboxes(
        &self,
        timestamp: &str,
        owner: &str,
        stale_before: &str,
        default_idle_timeout_secs: Option<f64>,
        exclude_ids: &[String],
    ) -> Result<Vec<SandboxRecord>> {
        let now_value = parse_time(timestamp).ok_or_else(|| invalid("invalid timestamp"))?;
        let mut conn = self.immediate().await?;
        let mut tx = self.begin(&mut conn).await?;
        let rows = sqlx::query(
            "SELECT id, status, last_activity_at, idle_timeout_secs FROM sandboxes
             WHERE (status = 'running' AND last_activity_at IS NOT NULL)
             OR (supervision_reason = 'idle_timeout' AND terminated_at IS NULL
                 AND destroyed_at IS NULL
                 AND ((status = 'stopping'
                       AND COALESCE(supervision_claimed_at, stopping_at) < ?)
                      OR (status = 'failed' AND resource_hold = 1
                          AND COALESCE(failed_at, supervision_claimed_at) < ?)))
             ORDER BY last_activity_at",
        )
        .bind(stale_before)
        .bind(stale_before)
        .fetch_all(&mut *tx)
        .await
        .map_err(db)?;
        let mut ids = Vec::new();
        for row in &rows {
            let sandbox_id: String = row.get("id");
            if exclude_ids.contains(&sandbox_id) {
                continue;
            }
            if row.get::<String, _>("status") == "running" {
                let timeout = row
                    .get::<Option<i64>, _>("idle_timeout_secs")
                    .map(|value| value as f64)
                    .or(default_idle_timeout_secs);
                let Some(timeout) = timeout else {
                    continue;
                };
                if timeout <= 0.0 {
                    continue;
                }
                let Some(last_activity) = row
                    .get::<Option<String>, _>("last_activity_at")
                    .and_then(|value| parse_time(&value))
                else {
                    continue;
                };
                let idle_for = (now_value - last_activity).num_milliseconds() as f64 / 1000.0;
                if idle_for < timeout {
                    continue;
                }
            }
            ids.push(sandbox_id);
        }
        for sandbox_id in &ids {
            sqlx::query(
                "UPDATE sandboxes SET status = 'stopping', desired_state = 'terminated',
                    stopping_at = COALESCE(stopping_at, ?), supervision_owner = ?,
                    supervision_claimed_at = ?, supervision_reason = 'idle_timeout',
                    version = version + 1
                 WHERE id = ?",
            )
            .bind(timestamp)
            .bind(owner)
            .bind(timestamp)
            .bind(sandbox_id)
            .execute(&mut *tx)
            .await
            .map_err(db)?;
            self.invalidate_attachment(&mut tx, sandbox_id).await?;
        }
        tx.commit().await.map_err(db)?;
        let mut records = Vec::with_capacity(ids.len());
        for sandbox_id in &ids {
            records.push(self.get_sandbox_internal(sandbox_id).await?);
        }
        Ok(records)
    }

    /// Record the organization that owns a snapshot; never reassign one.
    pub async fn record_snapshot(
        &self,
        organization_id: &str,
        backend: &str,
        snapshot_id: &str,
        sandbox_id: &str,
        kind: Option<&str>,
        created_at: &str,
    ) -> Result<Value> {
        let mut conn = self.immediate().await?;
        let mut tx = self.begin(&mut conn).await?;
        sqlx::query(
            "INSERT OR IGNORE INTO sandbox_snapshots(
                backend, snapshot_id, organization_id, sandbox_id, kind, created_at)
             VALUES (?, ?, ?, ?, ?, ?)",
        )
        .bind(backend)
        .bind(snapshot_id)
        .bind(organization_id)
        .bind(sandbox_id)
        .bind(kind)
        .bind(created_at)
        .execute(&mut *tx)
        .await
        .map_err(db)?;
        let row = sqlx::query(
            "SELECT snapshot_id, backend, organization_id, sandbox_id, kind, created_at
             FROM sandbox_snapshots WHERE backend = ? AND snapshot_id = ?",
        )
        .bind(backend)
        .bind(snapshot_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(db)?;
        tx.commit().await.map_err(db)?;
        snapshot_from_row(&row, organization_id)
    }

    pub async fn snapshot_owner(&self, backend: &str, snapshot_id: &str) -> Result<Option<String>> {
        let row = sqlx::query(
            "SELECT organization_id FROM sandbox_snapshots
             WHERE backend = ? AND snapshot_id = ?",
        )
        .bind(backend)
        .bind(snapshot_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(db)?;
        Ok(row.map(|row| row.get("organization_id")))
    }

    pub async fn list_snapshots(&self, organization_id: &str) -> Result<Vec<Value>> {
        let rows = sqlx::query(
            "SELECT snapshot_id, backend, organization_id, sandbox_id, kind, created_at
             FROM sandbox_snapshots WHERE organization_id = ?
             ORDER BY created_at DESC, snapshot_id",
        )
        .bind(organization_id)
        .fetch_all(&self.pool)
        .await
        .map_err(db)?;
        rows.iter()
            .map(|row| snapshot_from_row(row, organization_id))
            .collect()
    }

    pub async fn list_organization_ids(&self) -> Result<Vec<String>> {
        let rows = sqlx::query("SELECT id FROM organizations ORDER BY id")
            .fetch_all(&self.pool)
            .await
            .map_err(db)?;
        Ok(rows.iter().map(|row| row.get::<String, _>("id")).collect())
    }

    pub async fn known_provider_resource_ids(
        &self,
        organization_id: &str,
        backend: &str,
    ) -> Result<BTreeSet<String>> {
        let rows = sqlx::query(
            "SELECT provider_resource_id FROM sandboxes
             WHERE organization_id = ? AND backend = ? AND provider_resource_id IS NOT NULL",
        )
        .bind(organization_id)
        .bind(backend)
        .fetch_all(&self.pool)
        .await
        .map_err(db)?;
        Ok(rows
            .iter()
            .map(|row| row.get::<String, _>("provider_resource_id"))
            .collect())
    }

    pub async fn claim_orphan_cleanup(
        &self,
        organization_id: &str,
        backend: &str,
        provider_resource_id: &str,
        observed_at: &str,
        claimed_at: &str,
        stale_before: &str,
    ) -> Result<Option<String>> {
        let claim_id = new_id("clm");
        let mut conn = self.immediate().await?;
        let mut tx = self.begin(&mut conn).await?;
        let existing = sqlx::query(
            "SELECT status, claimed_at FROM orphan_cleanups
             WHERE backend = ? AND provider_resource_id = ?",
        )
        .bind(backend)
        .bind(provider_resource_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(db)?;
        if let Some(row) = existing {
            let status: String = row.get("status");
            let claimed: Option<String> = row.get("claimed_at");
            let is_stale_claim = status == "claimed"
                && claimed
                    .as_deref()
                    .map(|value| value < stale_before)
                    .unwrap_or(true);
            if status != "failed" && !is_stale_claim {
                return Ok(None);
            }
            sqlx::query(
                "UPDATE orphan_cleanups SET status = 'claimed', organization_id = ?,
                    observed_at = ?, claimed_at = ?, claim_id = ?, completed_at = NULL
                 WHERE backend = ? AND provider_resource_id = ?",
            )
            .bind(organization_id)
            .bind(observed_at)
            .bind(claimed_at)
            .bind(&claim_id)
            .bind(backend)
            .bind(provider_resource_id)
            .execute(&mut *tx)
            .await
            .map_err(db)?;
            tx.commit().await.map_err(db)?;
            return Ok(Some(claim_id));
        }
        sqlx::query(
            "INSERT INTO orphan_cleanups(backend, provider_resource_id, organization_id,
                status, observed_at, claimed_at, claim_id)
             VALUES (?, ?, ?, 'claimed', ?, ?, ?)",
        )
        .bind(backend)
        .bind(provider_resource_id)
        .bind(organization_id)
        .bind(observed_at)
        .bind(claimed_at)
        .bind(&claim_id)
        .execute(&mut *tx)
        .await
        .map_err(db)?;
        tx.commit().await.map_err(db)?;
        Ok(Some(claim_id))
    }

    pub async fn renew_orphan_cleanup_claim(
        &self,
        backend: &str,
        provider_resource_id: &str,
        claim_id: &str,
        claimed_at: &str,
    ) -> Result<bool> {
        let result = sqlx::query(
            "UPDATE orphan_cleanups SET claimed_at = ?
             WHERE backend = ? AND provider_resource_id = ?
             AND status = 'claimed' AND claim_id = ?",
        )
        .bind(claimed_at)
        .bind(backend)
        .bind(provider_resource_id)
        .bind(claim_id)
        .execute(&self.pool)
        .await
        .map_err(db)?;
        Ok(result.rows_affected() == 1)
    }

    pub async fn complete_orphan_cleanup(
        &self,
        backend: &str,
        provider_resource_id: &str,
        claim_id: &str,
        status: &str,
        completed_at: &str,
    ) -> Result<bool> {
        if !matches!(status, "deleted" | "failed") {
            return Err(invalid("invalid orphan cleanup status"));
        }
        let result = sqlx::query(
            "UPDATE orphan_cleanups SET status = ?, completed_at = ?
             WHERE backend = ? AND provider_resource_id = ?
             AND status = 'claimed' AND claim_id = ?",
        )
        .bind(status)
        .bind(completed_at)
        .bind(backend)
        .bind(provider_resource_id)
        .bind(claim_id)
        .execute(&self.pool)
        .await
        .map_err(db)?;
        Ok(result.rows_affected() == 1)
    }

    pub async fn find_creation_attempt_by_incarnation(
        &self,
        organization_id: &str,
        incarnation_id: &str,
    ) -> Result<Option<Value>> {
        if incarnation_id.is_empty() {
            return Ok(None);
        }
        let row = sqlx::query(
            "SELECT a.id, a.sandbox_id, a.attempt_number, a.status,
                a.provider_resource_id, a.incarnation_id, s.backend,
                s.status AS sandbox_status
             FROM sandbox_creation_attempts a
             JOIN sandboxes s ON s.id = a.sandbox_id
             WHERE s.organization_id = ? AND a.incarnation_id = ?
             ORDER BY a.attempt_number DESC LIMIT 1",
        )
        .bind(organization_id)
        .bind(incarnation_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(db)?;
        Ok(row.map(|row| Value::Object(sqlite_row_to_map(&row))))
    }

    /// Record or refresh an ambiguous or response-loss provider resource.
    #[allow(clippy::too_many_arguments)]
    pub async fn upsert_quarantined_resource(
        &self,
        organization_id: &str,
        backend: &str,
        provider_resource_id: &str,
        classification: &str,
        reason: &str,
        observed_at: &str,
        sandbox_id: Option<&str>,
        incarnation_id: Option<&str>,
        provenance_status: &str,
    ) -> Result<Value> {
        if !matches!(
            classification,
            "verified_orphan" | "response_loss" | "ambiguous"
        ) {
            return Err(invalid(format!(
                "invalid quarantine classification: {classification}"
            )));
        }
        let mut conn = self.immediate().await?;
        let mut tx = self.begin(&mut conn).await?;
        sqlx::query(
            "INSERT INTO orphan_quarantine(
                id, organization_id, backend, provider_resource_id, classification,
                reason, sandbox_id, incarnation_id, provenance_status, status,
                first_seen_at, last_seen_at
             ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'quarantined', ?, ?)
             ON CONFLICT(backend, provider_resource_id) DO UPDATE SET
                last_seen_at = CASE WHEN orphan_quarantine.status = 'terminating'
                    THEN orphan_quarantine.last_seen_at ELSE excluded.last_seen_at END,
                classification = CASE WHEN orphan_quarantine.status = 'quarantined'
                    THEN excluded.classification ELSE orphan_quarantine.classification END,
                reason = CASE WHEN orphan_quarantine.status = 'quarantined'
                    THEN excluded.reason ELSE orphan_quarantine.reason END,
                sandbox_id = COALESCE(orphan_quarantine.sandbox_id, excluded.sandbox_id),
                incarnation_id = COALESCE(orphan_quarantine.incarnation_id,
                    excluded.incarnation_id),
                provenance_status = CASE WHEN orphan_quarantine.status = 'quarantined'
                    THEN excluded.provenance_status ELSE orphan_quarantine.provenance_status END",
        )
        .bind(new_id("qur"))
        .bind(organization_id)
        .bind(backend)
        .bind(provider_resource_id)
        .bind(classification)
        .bind(reason)
        .bind(sandbox_id)
        .bind(incarnation_id)
        .bind(provenance_status)
        .bind(observed_at)
        .bind(observed_at)
        .execute(&mut *tx)
        .await
        .map_err(db)?;
        let row = sqlx::query(
            "SELECT * FROM orphan_quarantine WHERE backend = ? AND provider_resource_id = ?",
        )
        .bind(backend)
        .bind(provider_resource_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(db)?;
        tx.commit().await.map_err(db)?;
        Ok(Value::Object(sqlite_row_to_map(&row)))
    }

    pub async fn list_quarantined_resources(
        &self,
        organization_id: &str,
        status: Option<&str>,
        backend: Option<&str>,
        limit: i64,
        offset: i64,
    ) -> Result<Vec<Value>> {
        let mut clauses = vec!["organization_id = ?"];
        if status.is_some() {
            clauses.push("status = ?");
        }
        if backend.is_some() {
            clauses.push("backend = ?");
        }
        let query = format!(
            "SELECT * FROM orphan_quarantine WHERE {} \
             ORDER BY last_seen_at DESC, id DESC LIMIT ? OFFSET ?",
            clauses.join(" AND ")
        );
        let mut statement = sqlx::query(&query).bind(organization_id);
        if let Some(status) = status {
            statement = statement.bind(status);
        }
        if let Some(backend) = backend {
            statement = statement.bind(backend);
        }
        let rows = statement
            .bind(limit)
            .bind(offset)
            .fetch_all(&self.pool)
            .await
            .map_err(db)?;
        Ok(rows
            .iter()
            .map(sqlite_row_to_map)
            .map(Value::Object)
            .collect())
    }

    pub async fn get_quarantined_resource(
        &self,
        organization_id: &str,
        quarantine_id: &str,
    ) -> Result<Value> {
        let row =
            sqlx::query("SELECT * FROM orphan_quarantine WHERE id = ? AND organization_id = ?")
                .bind(quarantine_id)
                .bind(organization_id)
                .fetch_optional(&self.pool)
                .await
                .map_err(db)?;
        let Some(row) = row else {
            return Err(not_found("quarantined resource not found"));
        };
        Ok(Value::Object(sqlite_row_to_map(&row)))
    }

    /// Atomically claim a quarantined or stale-terminating entry before RPC.
    pub async fn claim_quarantine_termination(
        &self,
        organization_id: &str,
        quarantine_id: &str,
        claimed_at: &str,
        stale_before: &str,
        claim_token: &str,
    ) -> Result<Value> {
        let mut conn = self.immediate().await?;
        let mut tx = self.begin(&mut conn).await?;
        let row = sqlx::query(
            "SELECT status, last_seen_at FROM orphan_quarantine
             WHERE id = ? AND organization_id = ?",
        )
        .bind(quarantine_id)
        .bind(organization_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(db)?;
        let Some(row) = row else {
            return Err(not_found("quarantined resource not found"));
        };
        let status: String = row.get("status");
        let last_seen: String = row.get("last_seen_at");
        let is_stale_terminating = status == "terminating" && last_seen.as_str() <= stale_before;
        if status != "quarantined" && !is_stale_terminating {
            return Err(conflict(
                "quarantined resource is already resolved or terminating",
            ));
        }
        sqlx::query(
            "UPDATE orphan_quarantine SET status = 'terminating', last_seen_at = ?,
                claim_token = ?
             WHERE id = ? AND organization_id = ?
               AND (status = 'quarantined'
                    OR (status = 'terminating' AND last_seen_at <= ?))",
        )
        .bind(claimed_at)
        .bind(claim_token)
        .bind(quarantine_id)
        .bind(organization_id)
        .bind(stale_before)
        .execute(&mut *tx)
        .await
        .map_err(db)?;
        let claimed =
            sqlx::query("SELECT * FROM orphan_quarantine WHERE id = ? AND organization_id = ?")
                .bind(quarantine_id)
                .bind(organization_id)
                .fetch_one(&mut *tx)
                .await
                .map_err(db)?;
        tx.commit().await.map_err(db)?;
        Ok(Value::Object(sqlite_row_to_map(&claimed)))
    }

    pub async fn release_quarantine_termination(
        &self,
        organization_id: &str,
        quarantine_id: &str,
        claim_token: &str,
    ) -> Result<bool> {
        let result = sqlx::query(
            "UPDATE orphan_quarantine SET status = 'quarantined', claim_token = NULL
             WHERE id = ? AND organization_id = ?
             AND status = 'terminating' AND claim_token = ?",
        )
        .bind(quarantine_id)
        .bind(organization_id)
        .bind(claim_token)
        .execute(&self.pool)
        .await
        .map_err(db)?;
        Ok(result.rows_affected() == 1)
    }

    /// Mark a quarantined resource resolved with operator evidence.
    #[allow(clippy::too_many_arguments)]
    pub async fn resolve_quarantined_resource(
        &self,
        organization_id: &str,
        quarantine_id: &str,
        status: &str,
        evidence: &str,
        actor_api_key_id: Option<&str>,
        resolved_at: &str,
        expected_claim_token: Option<&str>,
    ) -> Result<Value> {
        if !matches!(status, "resolved_terminated" | "resolved_dismissed") {
            return Err(invalid(format!(
                "invalid quarantine resolution status: {status}"
            )));
        }
        let cleaned = evidence.trim();
        if cleaned.is_empty() {
            return Err(invalid("operator evidence must not be empty"));
        }
        let allowed_from: &[&str] = if status == "resolved_terminated" {
            &["quarantined", "terminating"]
        } else {
            &["quarantined"]
        };
        let mut conn = self.immediate().await?;
        let mut tx = self.begin(&mut conn).await?;
        let row = sqlx::query(
            "SELECT status, claim_token FROM orphan_quarantine
             WHERE id = ? AND organization_id = ?",
        )
        .bind(quarantine_id)
        .bind(organization_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(db)?;
        let Some(row) = row else {
            return Err(not_found("quarantined resource not found"));
        };
        let current_status: String = row.get("status");
        let current_token: Option<String> = row.get("claim_token");
        match expected_claim_token {
            Some(expected) => {
                if current_status != "terminating" || current_token.as_deref() != Some(expected) {
                    return Err(conflict(
                        "quarantined resource termination claim was superseded",
                    ));
                }
            }
            None => {
                if !allowed_from.contains(&current_status.as_str()) {
                    return Err(conflict("quarantined resource is already resolved"));
                }
            }
        }
        sqlx::query(
            "UPDATE orphan_quarantine SET status = ?, operator_evidence = ?,
                resolved_by_api_key_id = ?, resolved_at = ?, claim_token = NULL
             WHERE id = ? AND organization_id = ?",
        )
        .bind(status)
        .bind(cleaned)
        .bind(actor_api_key_id)
        .bind(resolved_at)
        .bind(quarantine_id)
        .bind(organization_id)
        .execute(&mut *tx)
        .await
        .map_err(db)?;
        let updated =
            sqlx::query("SELECT * FROM orphan_quarantine WHERE id = ? AND organization_id = ?")
                .bind(quarantine_id)
                .bind(organization_id)
                .fetch_one(&mut *tx)
                .await
                .map_err(db)?;
        tx.commit().await.map_err(db)?;
        Ok(Value::Object(sqlite_row_to_map(&updated)))
    }
}

fn snapshot_from_row(row: &SqliteRow, organization_id: &str) -> Result<Value> {
    let owner: String = row.get("organization_id");
    if owner != organization_id {
        return Err(conflict("snapshot is recorded for another organization"));
    }
    Ok(json!({
        "snapshot_id": row.get::<String, _>("snapshot_id"),
        "backend": row.get::<String, _>("backend"),
        "sandbox_id": row.get::<String, _>("sandbox_id"),
        "kind": row.get::<Option<String>, _>("kind"),
        "created_at": row.get::<String, _>("created_at"),
    }))
}

impl ControlPlaneStore {
    pub async fn get_sandbox(
        &self,
        organization_id: &str,
        sandbox_id: &str,
    ) -> Result<SandboxRecord> {
        let query = format!("{SANDBOX_SELECT} WHERE s.id = ? AND s.organization_id = ?");
        let row = sqlx::query(&query)
            .bind(sandbox_id)
            .bind(organization_id)
            .fetch_optional(&self.pool)
            .await
            .map_err(db)?;
        match row {
            Some(row) => Ok(sandbox_from_row(&row)),
            None => Err(not_found("sandbox not found")),
        }
    }

    /// Load a sandbox for trusted lifecycle workers without tenant input.
    pub async fn get_sandbox_internal(&self, sandbox_id: &str) -> Result<SandboxRecord> {
        let query = format!("{SANDBOX_SELECT} WHERE s.id = ?");
        let row = sqlx::query(&query)
            .bind(sandbox_id)
            .fetch_optional(&self.pool)
            .await
            .map_err(db)?;
        match row {
            Some(row) => Ok(sandbox_from_row(&row)),
            None => Err(not_found("sandbox not found")),
        }
    }

    /// List a tenant's sandboxes, optionally only those with all `labels`.
    pub async fn list_sandboxes(
        &self,
        organization_id: &str,
        labels: Option<&BTreeMap<String, String>>,
    ) -> Result<Vec<SandboxRecord>> {
        let query =
            format!("{SANDBOX_SELECT} WHERE s.organization_id = ? ORDER BY s.created_at DESC");
        let rows = sqlx::query(&query)
            .bind(organization_id)
            .fetch_all(&self.pool)
            .await
            .map_err(db)?;
        let records: Vec<SandboxRecord> = rows.iter().map(sandbox_from_row).collect();
        let Some(labels) = labels else {
            return Ok(records);
        };
        if labels.is_empty() {
            return Ok(records);
        }
        Ok(records
            .into_iter()
            .filter(|record| {
                labels
                    .iter()
                    .all(|(key, value)| record.labels.get(key) == Some(value))
            })
            .collect())
    }

    /// Return only sandboxes whose lifecycle cost still needs accrual.
    pub async fn list_accruable_sandboxes(
        &self,
        organization_id: &str,
    ) -> Result<Vec<SandboxRecord>> {
        let query = format!(
            "{SANDBOX_SELECT} WHERE s.organization_id = ?
             AND (s.status IN ('creating', 'running', 'stopping') OR s.resource_hold = 1)
             ORDER BY s.created_at DESC"
        );
        let rows = sqlx::query(&query)
            .bind(organization_id)
            .fetch_all(&self.pool)
            .await
            .map_err(db)?;
        Ok(rows.iter().map(sandbox_from_row).collect())
    }

    pub async fn failed_sandbox_count(&self, organization_id: &str, since: &str) -> Result<i64> {
        let row = sqlx::query(
            "SELECT COUNT(*) AS total FROM sandboxes WHERE organization_id = ?
             AND failed_at IS NOT NULL AND failed_at >= ?",
        )
        .bind(organization_id)
        .bind(since)
        .fetch_one(&self.pool)
        .await
        .map_err(db)?;
        Ok(row.get::<i64, _>("total"))
    }

    pub async fn long_running_sandboxes(
        &self,
        organization_id: &str,
        started_before: &str,
    ) -> Result<Vec<String>> {
        let rows = sqlx::query(
            "SELECT s.id FROM sandboxes s WHERE s.organization_id = ?
             AND s.status IN ('creating', 'running', 'stopping') AND s.created_at <= ?
             ORDER BY s.created_at",
        )
        .bind(organization_id)
        .bind(started_before)
        .fetch_all(&self.pool)
        .await
        .map_err(db)?;
        Ok(rows.iter().map(|row| row.get::<String, _>("id")).collect())
    }

    pub async fn stale_observation_sandboxes(
        &self,
        organization_id: &str,
        observed_before: &str,
    ) -> Result<Vec<SandboxRecord>> {
        let query = format!(
            "{SANDBOX_SELECT} WHERE s.organization_id = ?
             AND s.status IN ('creating', 'running', 'stopping')
             AND COALESCE(s.last_provider_observed_at, s.running_at, s.created_at) < ?
             ORDER BY COALESCE(s.last_provider_observed_at, s.running_at, s.created_at), s.id"
        );
        let rows = sqlx::query(&query)
            .bind(organization_id)
            .bind(observed_before)
            .fetch_all(&self.pool)
            .await
            .map_err(db)?;
        Ok(rows.iter().map(sandbox_from_row).collect())
    }

    pub async fn list_lifecycle_issues(
        &self,
        organization_id: &str,
        issue_type: Option<&str>,
        backend: Option<&str>,
        stale_before: Option<&str>,
        offset: i64,
        limit: i64,
    ) -> Result<(Vec<Value>, Option<i64>)> {
        if let Some(issue_type) = issue_type {
            if !LIFECYCLE_ISSUE_TYPES.contains(&issue_type) {
                return Err(invalid(format!(
                    "unsupported lifecycle issue_type: {issue_type}"
                )));
            }
        }
        let normalized_backend = backend.map(|value| value.trim().to_lowercase());
        let mut clauses = vec!["s.organization_id = ?"];
        if normalized_backend.is_some() {
            clauses.push("s.backend = ?");
        }
        let query = format!(
            "{SANDBOX_SELECT} WHERE {}
             ORDER BY COALESCE(s.last_provider_observed_at, s.failed_at,
                 s.terminated_at, s.created_at) DESC, s.id DESC",
            clauses.join(" AND ")
        );
        let mut statement = sqlx::query(&query).bind(organization_id);
        if let Some(backend) = normalized_backend.as_deref() {
            statement = statement.bind(backend);
        }
        let rows = statement.fetch_all(&self.pool).await.map_err(db)?;
        let mut matched = Vec::new();
        for row in &rows {
            let record = sandbox_from_row(row);
            let issues = classify_lifecycle_issues(&record, stale_before);
            if issues.is_empty() {
                continue;
            }
            if let Some(issue_type) = issue_type {
                if !issues.iter().any(|issue| issue == issue_type) {
                    continue;
                }
            }
            matched.push(lifecycle_issue_item(&record, &issues, issue_type));
        }
        let start = offset.max(0) as usize;
        let take = limit.max(0) as usize;
        let page: Vec<Value> = matched.iter().skip(start).take(take).cloned().collect();
        let next = if matched.len() > start + take {
            Some(offset + limit)
        } else {
            None
        };
        Ok((page, next))
    }

    /// Persist the last applied policy without changing the create fingerprint.
    pub async fn update_sandbox_network(
        &self,
        organization_id: &str,
        sandbox_id: &str,
        network: &Value,
    ) -> Result<()> {
        let mut conn = self.immediate().await?;
        let mut tx = self.begin(&mut conn).await?;
        let row = sqlx::query(
            "SELECT config_json, status FROM sandboxes WHERE id = ? AND organization_id = ?",
        )
        .bind(sandbox_id)
        .bind(organization_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(db)?;
        let Some(row) = row else {
            return Err(not_found("sandbox not found"));
        };
        let status: String = row.get("status");
        if status != "running" {
            return Err(conflict(format!("sandbox is {status}")));
        }
        let mut config: Value = serde_json::from_str(row.get::<String, _>("config_json").as_str())
            .unwrap_or_else(|_| json!({}));
        if let Value::Object(map) = &mut config {
            map.insert("network".into(), network.clone());
            map.remove("allow_internet");
        }
        sqlx::query(
            "UPDATE sandboxes SET config_json = ?, version = version + 1
             WHERE id = ? AND organization_id = ?",
        )
        .bind(canonical(&config))
        .bind(sandbox_id)
        .bind(organization_id)
        .execute(&mut *tx)
        .await
        .map_err(db)?;
        tx.commit().await.map_err(db)?;
        Ok(())
    }

    pub async fn update_sandbox_status(
        &self,
        sandbox_id: &str,
        status: &str,
        error: Option<&str>,
    ) -> Result<()> {
        let destroyed_at = if status == "destroyed" {
            Some(now())
        } else {
            None
        };
        let mut conn = self.immediate().await?;
        let mut tx = self.begin(&mut conn).await?;
        sqlx::query(
            "UPDATE sandboxes SET status = ?, error = ?,
                destroyed_at = COALESCE(?, destroyed_at), version = version + 1
             WHERE id = ?",
        )
        .bind(status)
        .bind(error)
        .bind(&destroyed_at)
        .bind(sandbox_id)
        .execute(&mut *tx)
        .await
        .map_err(db)?;
        if status != "running" {
            self.invalidate_attachment(&mut tx, sandbox_id).await?;
        }
        tx.commit().await.map_err(db)?;
        Ok(())
    }

    /// Accounting uncertainty, never attachment or cleanup authority.
    pub async fn resource_is_held(&self, sandbox_id: &str) -> Result<bool> {
        let row = sqlx::query("SELECT resource_hold FROM sandboxes WHERE id = ?")
            .bind(sandbox_id)
            .fetch_optional(&self.pool)
            .await
            .map_err(db)?;
        Ok(row
            .map(|row| row.get::<Option<i64>, _>("resource_hold").unwrap_or(0) != 0)
            .unwrap_or(false))
    }

    /// An RPC error is not proof of termination, regardless of error code.
    pub async fn fail_termination(
        &self,
        sandbox_id: &str,
        timestamp: &str,
        error: &Value,
        expected_version: Option<i32>,
    ) -> Result<()> {
        let mut conn = self.immediate().await?;
        let mut tx = self.begin(&mut conn).await?;
        let result = sqlx::query(
            "UPDATE sandboxes SET status = 'failed', failed_at = ?, latest_error_json = ?,
                retry_status = 'not_retryable', resource_hold = 1, version = version + 1
             WHERE id = ?
               AND (status IN ('creating', 'running', 'stopping') OR resource_hold = 1)
               AND terminated_at IS NULL AND destroyed_at IS NULL
               AND (? IS NULL OR version = ?)",
        )
        .bind(timestamp)
        .bind(canonical(error))
        .bind(sandbox_id)
        .bind(expected_version)
        .bind(expected_version)
        .execute(&mut *tx)
        .await
        .map_err(db)?;
        if result.rows_affected() > 0 {
            self.invalidate_attachment(&mut tx, sandbox_id).await?;
        }
        tx.commit().await.map_err(db)?;
        Ok(())
    }

    /// Return tenant-scoped operational history for a sandbox.
    pub async fn sandbox_detail(&self, organization_id: &str, sandbox_id: &str) -> Result<Value> {
        let sandbox = self.get_sandbox(organization_id, sandbox_id).await?;
        let attempts = sqlx::query(
            "SELECT attempt_number, status, error_json, retry_status, cleanup_status,
                provider_resource_id, started_at, completed_at
             FROM sandbox_creation_attempts WHERE sandbox_id = ? ORDER BY attempt_number",
        )
        .bind(sandbox_id)
        .fetch_all(&self.pool)
        .await
        .map_err(db)?;
        let executions = sqlx::query(
            "SELECT id, request_id, status, response_json, error, created_at, completed_at
             FROM executions WHERE sandbox_id = ? AND organization_id = ?
             ORDER BY created_at DESC",
        )
        .bind(sandbox_id)
        .bind(organization_id)
        .fetch_all(&self.pool)
        .await
        .map_err(db)?;
        let cost = sqlx::query(
            "SELECT billable_seconds, estimated_cost_usd, provider_reported_cost_usd,
                effective_cost_usd, customer_cost_usd, currency, pricing_source,
                cost_state, updated_at
             FROM lifecycle_costs WHERE sandbox_id = ? AND organization_id = ?",
        )
        .bind(sandbox_id)
        .bind(organization_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(db)?;
        let observations = sqlx::query(
            "SELECT observation_id, provider_resource_id, status, observed_at,
                provider_cost_usd, currency, missing
             FROM provider_observations
             WHERE sandbox_id = ? AND organization_id = ? ORDER BY observed_at DESC",
        )
        .bind(sandbox_id)
        .bind(organization_id)
        .fetch_all(&self.pool)
        .await
        .map_err(db)?;
        Ok(json!({
            "sandbox": sandbox,
            "attempts": attempts.iter().map(|row| {
                let mut map = sqlite_row_to_map(row);
                if let Some(Value::String(text)) = map.get("error_json") {
                    map.insert("error".into(), serde_json::from_str(text).unwrap_or(Value::Null));
                }
                Value::Object(map)
            }).collect::<Vec<_>>(),
            "executions": executions.iter().map(|row| {
                let mut map = sqlite_row_to_map(row);
                if let Some(Value::String(text)) = map.get("response_json") {
                    map.insert("response".into(), serde_json::from_str(text).unwrap_or(Value::Null));
                }
                Value::Object(map)
            }).collect::<Vec<_>>(),
            "cost": cost.as_ref().map(sqlite_row_to_map).map(Value::Object),
            "observations": observations.iter().map(sqlite_row_to_map).collect::<Vec<_>>(),
        }))
    }

    // -- Executions ---------------------------------------------------------

    pub async fn begin_execution(
        &self,
        organization_id: &str,
        sandbox_id: &str,
        request_id: &str,
        request_fingerprint: Option<&str>,
    ) -> Result<(String, Option<Value>)> {
        let execution_id = new_id("exe");
        let inserted = sqlx::query(
            "INSERT INTO executions(id, organization_id, sandbox_id, request_id, status,
                created_at, request_fingerprint) VALUES (?, ?, ?, ?, 'running', ?, ?)",
        )
        .bind(&execution_id)
        .bind(organization_id)
        .bind(sandbox_id)
        .bind(request_id)
        .bind(now())
        .bind(request_fingerprint)
        .execute(&self.pool)
        .await;
        if inserted.is_ok() {
            return Ok((execution_id, None));
        }
        let row = sqlx::query(
            "SELECT id, status, response_json, error, request_fingerprint FROM executions
             WHERE organization_id = ? AND sandbox_id = ? AND request_id = ?",
        )
        .bind(organization_id)
        .bind(sandbox_id)
        .bind(request_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(db)?;
        let Some(row) = row else {
            return Err(db(inserted.err().unwrap_or(sqlx::Error::RowNotFound)));
        };
        let map = sqlite_row_to_map(&row);
        let replay = replay_claimed_execution(&map, request_fingerprint)?;
        Ok((row.get::<String, _>("id"), Some(replay)))
    }

    pub async fn finish_execution(
        &self,
        execution_id: &str,
        response: &Value,
        agent_usage: Option<&Value>,
    ) -> Result<()> {
        let persisted = crate::control_plane::security::sanitize_execution_response(
            response,
            crate::control_plane::security::MAX_PERSISTED_STREAM_BYTES,
        );
        sqlx::query(
            "UPDATE executions SET status = 'completed', response_json = ?, completed_at = ?
             WHERE id = ?",
        )
        .bind(serde_json::to_string(&persisted).unwrap_or_default())
        .bind(now())
        .bind(execution_id)
        .execute(&self.pool)
        .await
        .map_err(db)?;
        if let Some(usage) = agent_usage {
            self.insert_agent_usage(execution_id, usage).await?;
        }
        Ok(())
    }

    pub async fn fail_execution(
        &self,
        execution_id: &str,
        error: &str,
        agent_usage: Option<&Value>,
    ) -> Result<()> {
        sqlx::query(
            "UPDATE executions SET status = 'failed', error = ?, completed_at = ? WHERE id = ?",
        )
        .bind(error)
        .bind(now())
        .bind(execution_id)
        .execute(&self.pool)
        .await
        .map_err(db)?;
        if let Some(usage) = agent_usage {
            self.insert_agent_usage(execution_id, usage).await?;
        }
        Ok(())
    }

    async fn insert_agent_usage(&self, execution_id: &str, usage: &Value) -> Result<()> {
        sqlx::query(
            "INSERT INTO agent_usage
             SELECT id, organization_id, sandbox_id, ?, ? FROM executions WHERE id = ?
             ON CONFLICT(execution_id) DO NOTHING",
        )
        .bind(serde_json::to_string(usage).unwrap_or_default())
        .bind(now())
        .bind(execution_id)
        .execute(&self.pool)
        .await
        .map_err(db)?;
        Ok(())
    }

    /// Replay a verified result without needing a live sandbox runtime.
    pub async fn cached_execution(
        &self,
        organization_id: &str,
        sandbox_id: &str,
        request_id: &str,
        fingerprint: &str,
    ) -> Result<Option<Value>> {
        self.cached_execution_inner(organization_id, sandbox_id, request_id, fingerprint, false)
            .await
    }

    /// Replay completed agent requests even after runtime shutdown/restart.
    pub async fn cached_agent_execution(
        &self,
        organization_id: &str,
        sandbox_id: &str,
        request_id: &str,
        fingerprint: &str,
    ) -> Result<Option<Value>> {
        self.cached_execution_inner(organization_id, sandbox_id, request_id, fingerprint, true)
            .await
    }

    async fn cached_execution_inner(
        &self,
        organization_id: &str,
        sandbox_id: &str,
        request_id: &str,
        fingerprint: &str,
        agent: bool,
    ) -> Result<Option<Value>> {
        let row = sqlx::query(
            "SELECT status, response_json, error, request_fingerprint FROM executions
             WHERE organization_id = ? AND sandbox_id = ? AND request_id = ?",
        )
        .bind(organization_id)
        .bind(sandbox_id)
        .bind(request_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(db)?;
        let map = row.as_ref().map(|row| sqlite_row_to_map(row));
        replay_cached_execution(map.as_ref(), fingerprint, agent)
    }

    // -- Resource samples ---------------------------------------------------

    /// Keep the latest 240 observations, excluding terminated sandboxes.
    pub async fn record_resource_sample(
        &self,
        organization_id: &str,
        sandbox_id: &str,
        sample: &Value,
    ) -> Result<()> {
        let collected_at = sample
            .get("collected_at")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        sqlx::query(
            "INSERT INTO resource_samples(organization_id, sandbox_id, collected_at, sample_json)
             SELECT organization_id, id, ?, ? FROM sandboxes
             WHERE organization_id = ? AND id = ? AND status = 'running'",
        )
        .bind(&collected_at)
        .bind(serde_json::to_string(sample).unwrap_or_default())
        .bind(organization_id)
        .bind(sandbox_id)
        .execute(&self.pool)
        .await
        .map_err(db)?;
        sqlx::query(
            "DELETE FROM resource_samples WHERE organization_id = ? AND sandbox_id = ?
             AND id NOT IN (SELECT id FROM resource_samples
                            WHERE organization_id = ? AND sandbox_id = ?
                            ORDER BY id DESC LIMIT 240)",
        )
        .bind(organization_id)
        .bind(sandbox_id)
        .bind(organization_id)
        .bind(sandbox_id)
        .execute(&self.pool)
        .await
        .map_err(db)?;
        Ok(())
    }

    /// Return bounded, tenant-scoped history in chronological order.
    pub async fn resource_samples(
        &self,
        organization_id: &str,
        sandbox_id: &str,
    ) -> Result<Vec<Value>> {
        let rows = sqlx::query(
            "SELECT sample_json FROM resource_samples
             WHERE organization_id = ? AND sandbox_id = ? ORDER BY id DESC LIMIT 240",
        )
        .bind(organization_id)
        .bind(sandbox_id)
        .fetch_all(&self.pool)
        .await
        .map_err(db)?;
        Ok(rows
            .iter()
            .rev()
            .map(|row| {
                serde_json::from_str(row.get::<String, _>("sample_json").as_str())
                    .unwrap_or(Value::Null)
            })
            .collect())
    }

    /// Expire telemetry independently of billing/audit retention.
    pub async fn prune_resource_samples(&self, before: &str) -> Result<()> {
        sqlx::query("DELETE FROM resource_samples WHERE collected_at < ?")
            .bind(before)
            .execute(&self.pool)
            .await
            .map_err(db)?;
        Ok(())
    }

    /// Read durable, tenant-scoped run usage; timestamps use `[start, end)`.
    pub async fn agent_runs(
        &self,
        organization_id: &str,
        sandbox_id: Option<&str>,
        start: Option<&str>,
        end: Option<&str>,
    ) -> Result<Vec<Value>> {
        let start_at = start
            .map(|value| {
                parse_time(value).ok_or_else(|| invalid("start must be an ISO-8601 timestamp"))
            })
            .transpose()?;
        let end_at = end
            .map(|value| {
                parse_time(value).ok_or_else(|| invalid("end must be an ISO-8601 timestamp"))
            })
            .transpose()?;
        if let (Some(start_at), Some(end_at)) = (start_at, end_at) {
            if start_at >= end_at {
                return Err(invalid("start must be before end"));
            }
        }
        let mut clauses = vec!["a.organization_id = ?"];
        let mut binds: Vec<String> = Vec::new();
        if let Some(sandbox_id) = sandbox_id {
            clauses.push("a.sandbox_id = ?");
            binds.push(sandbox_id.to_string());
        }
        if let Some(start_at) = start_at {
            clauses.push("a.created_at >= ?");
            binds.push(start_at.to_rfc3339_opts(SecondsFormat::Micros, false));
        }
        if let Some(end_at) = end_at {
            clauses.push("a.created_at < ?");
            binds.push(end_at.to_rfc3339_opts(SecondsFormat::Micros, false));
        }
        let query = format!(
            "SELECT a.*, s.backend FROM agent_usage a JOIN sandboxes s ON s.id = a.sandbox_id
             WHERE {} ORDER BY a.created_at DESC, a.execution_id",
            clauses.join(" AND ")
        );
        let mut statement = sqlx::query(&query).bind(organization_id);
        for value in &binds {
            statement = statement.bind(value);
        }
        let rows = statement.fetch_all(&self.pool).await.map_err(db)?;
        let mut runs = Vec::with_capacity(rows.len());
        for row in &rows {
            let mut map = sqlite_row_to_map(row);
            if let Some(Value::String(text)) = map.get("usage_json").cloned() {
                map.insert(
                    "usage".into(),
                    serde_json::from_str(&text).unwrap_or(Value::Null),
                );
            }
            runs.push(crate::control_plane::executions::agent_run_from_row(&map)?);
        }
        Ok(runs)
    }

    pub async fn summarize_agent_usage(
        &self,
        organization_id: &str,
        group_by: &str,
        start: Option<&str>,
        end: Option<&str>,
    ) -> Result<BTreeMap<String, Value>> {
        let _ =
            crate::control_plane::executions::validate_agent_grouping(group_by).map_err(invalid)?;
        let runs = self.agent_runs(organization_id, None, start, end).await?;
        summarize_agent_runs(&runs, group_by).map_err(invalid)
    }

    /// Add a runtime usage event and its provider/customer ledger entries.
    #[allow(clippy::too_many_arguments)]
    pub async fn record_runtime_usage(
        &self,
        organization_id: &str,
        sandbox_id: &str,
        execution_id: Option<&str>,
        request_id: &str,
        runtime_seconds: &str,
        provider_cost_usd: &str,
        customer_cost_usd: &str,
        price_version: &str,
    ) -> Result<bool> {
        let event_id = new_id("use");
        let created_at = now();
        let mut conn = self.immediate().await?;
        let mut tx = self.begin(&mut conn).await?;
        let inserted = sqlx::query(
            "INSERT INTO usage_events(id, organization_id, sandbox_id, execution_id,
                request_id, metric, quantity, unit, provider_cost_usd,
                customer_cost_usd, created_at)
             VALUES (?, ?, ?, ?, ?, 'runtime_seconds', ?, 'second', ?, ?, ?)",
        )
        .bind(&event_id)
        .bind(organization_id)
        .bind(sandbox_id)
        .bind(execution_id)
        .bind(request_id)
        .bind(runtime_seconds)
        .bind(provider_cost_usd)
        .bind(customer_cost_usd)
        .bind(&created_at)
        .execute(&mut *tx)
        .await;
        match inserted {
            Ok(_) => {}
            Err(sqlx::Error::Database(err)) if err.is_unique_violation() => return Ok(false),
            Err(err) => return Err(db(err)),
        }
        for (kind, amount) in [
            ("provider_cost", provider_cost_usd),
            ("customer_cost", customer_cost_usd),
        ] {
            sqlx::query(
                "INSERT INTO ledger_entries(id, organization_id, sandbox_id,
                    usage_event_id, kind, amount_usd, price_version, created_at)
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            )
            .bind(new_id("led"))
            .bind(organization_id)
            .bind(sandbox_id)
            .bind(&event_id)
            .bind(kind)
            .bind(amount)
            .bind(price_version)
            .bind(&created_at)
            .execute(&mut *tx)
            .await
            .map_err(db)?;
        }
        tx.commit().await.map_err(db)?;
        Ok(true)
    }

    pub async fn summarize_costs(
        &self,
        organization_id: &str,
        group_by: &str,
        start: Option<&str>,
        end: Option<&str>,
    ) -> Result<Vec<Value>> {
        if !matches!(group_by, "sandbox" | "backend" | "day") {
            return Err(invalid("group_by must be sandbox, backend, or day"));
        }
        let start_at = start
            .map(|value| {
                parse_time(value).ok_or_else(|| invalid("start must be an ISO-8601 timestamp"))
            })
            .transpose()?;
        let end_at = end
            .map(|value| {
                parse_time(value).ok_or_else(|| invalid("end must be an ISO-8601 timestamp"))
            })
            .transpose()?;
        if let (Some(start_at), Some(end_at)) = (start_at, end_at) {
            if start_at >= end_at {
                return Err(invalid("start must be before end"));
            }
        }
        let mut clauses = vec!["u.organization_id = ?"];
        let mut binds = Vec::new();
        if let Some(start_at) = start_at {
            clauses.push("u.created_at >= ?");
            binds.push(start_at.to_rfc3339_opts(SecondsFormat::Micros, false));
        }
        if let Some(end_at) = end_at {
            clauses.push("u.created_at < ?");
            binds.push(end_at.to_rfc3339_opts(SecondsFormat::Micros, false));
        }
        let usage_query = format!(
            "SELECT u.sandbox_id, s.backend, u.created_at, u.quantity,
                u.provider_cost_usd, u.customer_cost_usd
             FROM usage_events u JOIN sandboxes s ON s.id = u.sandbox_id
             WHERE {} AND NOT EXISTS (SELECT 1 FROM lifecycle_costs lc
                                      WHERE lc.sandbox_id = u.sandbox_id)
             ORDER BY u.created_at",
            clauses.join(" AND ")
        );
        let mut statement = sqlx::query(&usage_query).bind(organization_id);
        for value in &binds {
            statement = statement.bind(value);
        }
        let usage_rows = statement.fetch_all(&self.pool).await.map_err(db)?;
        let lifecycle_rows = sqlx::query(
            "SELECT l.sandbox_id, s.backend, l.created_at,
                l.billable_seconds_delta AS quantity,
                l.provider_delta_usd AS provider_cost_usd,
                l.customer_delta_usd AS customer_cost_usd
             FROM lifecycle_ledger_entries l JOIN sandboxes s ON s.id = l.sandbox_id
             WHERE l.organization_id = ?",
        )
        .bind(organization_id)
        .fetch_all(&self.pool)
        .await
        .map_err(db)?;
        let mut totals: BTreeMap<String, (String, String, String, String)> = BTreeMap::new();
        let mut accumulate = |sandbox_id: String,
                              backend: String,
                              created_at: String,
                              quantity: String,
                              provider: String,
                              customer: String| {
            let key = match group_by {
                "sandbox" => sandbox_id,
                "backend" => backend.clone(),
                _ => created_at.chars().take(10).collect(),
            };
            let entry = totals
                .entry(key)
                .or_insert_with(|| (String::new(), String::new(), String::new(), backend.clone()));
            entry.0 = sum_amounts([entry.0.as_str(), quantity.as_str()].into_iter());
            entry.1 = sum_amounts([entry.1.as_str(), provider.as_str()].into_iter());
            entry.2 = sum_amounts([entry.2.as_str(), customer.as_str()].into_iter());
        };
        for row in &usage_rows {
            accumulate(
                row.get("sandbox_id"),
                row.get("backend"),
                row.get("created_at"),
                row.get::<String, _>("quantity"),
                row.get::<String, _>("provider_cost_usd"),
                row.get::<String, _>("customer_cost_usd"),
            );
        }
        for row in &lifecycle_rows {
            let created_at: String = row.get("created_at");
            let created = parse_time(&created_at);
            if let (Some(start_at), Some(created)) = (start_at, created) {
                if created < start_at {
                    continue;
                }
            }
            if let (Some(end_at), Some(created)) = (end_at, created) {
                if created >= end_at {
                    continue;
                }
            }
            accumulate(
                row.get("sandbox_id"),
                row.get("backend"),
                created_at,
                row.get("billable_seconds_delta"),
                row.get("provider_delta_usd"),
                row.get("customer_delta_usd"),
            );
        }
        Ok(totals
            .into_iter()
            .map(|(key, (seconds, provider, customer, backend))| {
                json!({
                    "key": key,
                    "backend": backend,
                    "runtime_seconds": seconds,
                    "provider_cost_usd": provider,
                    "customer_cost_usd": customer,
                })
            })
            .collect())
    }

    /// Read one tenant-scoped page for a stable CSV export contract.
    pub async fn export_rows(
        &self,
        organization_id: &str,
        kind: &str,
        offset: i64,
        limit: i64,
    ) -> Result<(Vec<String>, Vec<Value>, Option<i64>)> {
        let (columns, query): (Vec<&str>, &str) = match kind {
            "usage" => (
                vec![
                    "id",
                    "sandbox_id",
                    "request_id",
                    "metric",
                    "quantity",
                    "unit",
                    "provider_cost_usd",
                    "customer_cost_usd",
                    "created_at",
                ],
                "SELECT id, sandbox_id, request_id, metric, quantity, unit,
                    provider_cost_usd, customer_cost_usd, created_at
                 FROM usage_events WHERE organization_id = ?
                 ORDER BY created_at, id LIMIT ? OFFSET ?",
            ),
            "costs" => (
                vec![
                    "sandbox_id",
                    "backend",
                    "billable_seconds",
                    "estimated_cost_usd",
                    "provider_reported_cost_usd",
                    "effective_cost_usd",
                    "customer_cost_usd",
                    "currency",
                    "pricing_source",
                    "cost_state",
                    "updated_at",
                ],
                "SELECT c.sandbox_id, s.backend, c.billable_seconds, c.estimated_cost_usd,
                    c.provider_reported_cost_usd, c.effective_cost_usd, c.customer_cost_usd,
                    c.currency, c.pricing_source, c.cost_state, c.updated_at
                 FROM lifecycle_costs c JOIN sandboxes s ON s.id = c.sandbox_id
                 WHERE c.organization_id = ? ORDER BY c.updated_at, c.sandbox_id
                 LIMIT ? OFFSET ?",
            ),
            "ledger" => (
                vec![
                    "id",
                    "sandbox_id",
                    "kind",
                    "reference_id",
                    "runtime_seconds",
                    "provider_delta_usd",
                    "customer_delta_usd",
                    "cost_state",
                    "created_at",
                ],
                "SELECT id, sandbox_id, kind, reference_id, runtime_seconds,
                    provider_delta_usd, customer_delta_usd, cost_state, created_at FROM (
                      SELECT id, organization_id, sandbox_id, kind,
                        usage_event_id AS reference_id, '0' AS runtime_seconds,
                        CASE WHEN kind = 'provider_cost' THEN amount_usd ELSE '0' END
                            AS provider_delta_usd,
                        CASE WHEN kind = 'customer_cost' THEN amount_usd ELSE '0' END
                            AS customer_delta_usd,
                        'execution' AS cost_state, created_at
                      FROM ledger_entries
                      UNION ALL
                      SELECT id, organization_id, sandbox_id, 'lifecycle' AS kind,
                        observation_id AS reference_id,
                        billable_seconds_delta AS runtime_seconds,
                        provider_delta_usd, customer_delta_usd, cost_state, created_at
                      FROM lifecycle_ledger_entries
                    ) WHERE organization_id = ? ORDER BY created_at, id LIMIT ? OFFSET ?",
            ),
            _ => return Err(invalid("unsupported export kind")),
        };
        let rows = sqlx::query(query)
            .bind(organization_id)
            .bind(limit + 1)
            .bind(offset)
            .fetch_all(&self.pool)
            .await
            .map_err(db)?;
        let has_more = rows.len() as i64 > limit;
        let items = rows
            .iter()
            .take(limit as usize)
            .map(|row| Value::Object(sqlite_row_to_map(row)))
            .collect();
        Ok((
            columns.iter().map(|value| value.to_string()).collect(),
            items,
            if has_more { Some(offset + limit) } else { None },
        ))
    }
}

impl ControlPlaneStore {
    pub async fn create_webhook_subscription(
        &self,
        organization_id: &str,
        url: &str,
        signing_secret: &str,
        event_types: &[String],
        actor_api_key_id: Option<&str>,
        created_at: Option<&str>,
    ) -> Result<Value> {
        let webhook_id = new_id("whk");
        let now_text = created_at.map(str::to_string).unwrap_or_else(now);
        let mut events: Vec<String> = event_types.to_vec();
        events.sort();
        events.dedup();
        sqlx::query(
            "INSERT INTO webhook_subscriptions(
                id, organization_id, url, signing_secret, event_types_json,
                enabled, created_at, created_by_api_key_id, deleted_at)
             VALUES (?, ?, ?, ?, ?, 1, ?, ?, NULL)",
        )
        .bind(&webhook_id)
        .bind(organization_id)
        .bind(url)
        .bind(signing_secret)
        .bind(canonical(&json!(events)))
        .bind(&now_text)
        .bind(actor_api_key_id)
        .execute(&self.pool)
        .await
        .map_err(db)?;
        Ok(json!({
            "id": webhook_id,
            "url": url,
            "event_types": events,
            "enabled": true,
            "signing_secret": signing_secret,
            "created_at": now_text,
        }))
    }

    pub async fn list_webhook_subscriptions(&self, organization_id: &str) -> Result<Vec<Value>> {
        let rows = sqlx::query(
            "SELECT id, url, event_types_json, enabled, created_at
             FROM webhook_subscriptions
             WHERE organization_id = ? AND deleted_at IS NULL
             ORDER BY created_at DESC, id DESC",
        )
        .bind(organization_id)
        .fetch_all(&self.pool)
        .await
        .map_err(db)?;
        Ok(rows
            .iter()
            .map(|row| {
                json!({
                    "id": row.get::<String, _>("id"),
                    "url": row.get::<String, _>("url"),
                    "event_types": serde_json::from_str::<Value>(
                        row.get::<String, _>("event_types_json").as_str())
                        .unwrap_or_else(|_| json!([])),
                    "enabled": row.get::<i64, _>("enabled") != 0,
                    "created_at": row.get::<String, _>("created_at"),
                })
            })
            .collect())
    }

    pub async fn delete_webhook_subscription(
        &self,
        organization_id: &str,
        webhook_id: &str,
        deleted_at: Option<&str>,
    ) -> Result<bool> {
        let now_text = deleted_at.map(str::to_string).unwrap_or_else(now);
        let result = sqlx::query(
            "UPDATE webhook_subscriptions SET enabled = 0, deleted_at = ?
             WHERE id = ? AND organization_id = ? AND deleted_at IS NULL",
        )
        .bind(now_text)
        .bind(webhook_id)
        .bind(organization_id)
        .execute(&self.pool)
        .await
        .map_err(db)?;
        Ok(result.rows_affected() == 1)
    }

    pub async fn enqueue_webhook_events(
        &self,
        organization_id: &str,
        event_id: &str,
        event_type: &str,
        payload_json: &str,
        created_at: &str,
    ) -> Result<i64> {
        let mut inserted = 0;
        let rows = sqlx::query(
            "SELECT id, event_types_json FROM webhook_subscriptions
             WHERE organization_id = ? AND enabled = 1 AND deleted_at IS NULL",
        )
        .bind(organization_id)
        .fetch_all(&self.pool)
        .await
        .map_err(db)?;
        for row in rows {
            let subscribed: Vec<String> =
                serde_json::from_str(row.get::<String, _>("event_types_json").as_str())
                    .unwrap_or_default();
            if !subscribed.iter().any(|value| value == event_type) {
                continue;
            }
            let result = sqlx::query(
                "INSERT OR IGNORE INTO webhook_deliveries(
                    id, subscription_id, organization_id, event_id, event_type,
                    payload_json, status, attempt_count, next_attempt_at,
                    last_status_code, last_error, created_at, updated_at)
                 VALUES (?, ?, ?, ?, ?, ?, 'pending', 0, ?, NULL, NULL, ?, ?)",
            )
            .bind(new_id("whd"))
            .bind(row.get::<String, _>("id"))
            .bind(organization_id)
            .bind(event_id)
            .bind(event_type)
            .bind(payload_json)
            .bind(created_at)
            .bind(created_at)
            .bind(created_at)
            .execute(&self.pool)
            .await
            .map_err(db)?;
            if result.rows_affected() == 1 {
                inserted += 1;
            }
        }
        Ok(inserted)
    }

    pub async fn claim_due_webhook_deliveries(
        &self,
        now_text: &str,
        claim_token: &str,
        lease_expires_at: &str,
        max_attempts: i64,
        limit: i64,
    ) -> Result<Vec<Value>> {
        let mut claimed = Vec::new();
        let mut conn = self.immediate().await?;
        let mut tx = self.begin(&mut conn).await?;
        sqlx::query(
            "UPDATE webhook_deliveries
             SET status = 'dead_letter', claim_token = NULL, claimed_at = NULL,
                 lease_expires_at = NULL,
                 last_error = COALESCE(last_error, 'delivery lease expired after max attempts'),
                 updated_at = ?
             WHERE status = 'delivering'
               AND (lease_expires_at IS NULL OR lease_expires_at <= ?)
               AND attempt_count >= ?",
        )
        .bind(now_text)
        .bind(now_text)
        .bind(max_attempts)
        .execute(&mut *tx)
        .await
        .map_err(db)?;
        let rows = sqlx::query(
            "SELECT d.id AS delivery_id, d.subscription_id, d.organization_id,
                d.event_id, d.event_type, d.payload_json, d.attempt_count,
                s.url, s.signing_secret
             FROM webhook_deliveries d
             JOIN webhook_subscriptions s ON s.id = d.subscription_id
             WHERE d.attempt_count < ?
               AND ((d.status = 'pending' AND d.next_attempt_at <= ?)
                    OR (d.status = 'delivering'
                        AND (d.lease_expires_at IS NULL OR d.lease_expires_at <= ?)))
               AND s.enabled = 1 AND s.deleted_at IS NULL
             ORDER BY d.next_attempt_at, d.created_at, d.id LIMIT ?",
        )
        .bind(max_attempts)
        .bind(now_text)
        .bind(now_text)
        .bind(limit)
        .fetch_all(&mut *tx)
        .await
        .map_err(db)?;
        for row in &rows {
            let result = sqlx::query(
                "UPDATE webhook_deliveries
                 SET status = 'delivering', attempt_count = attempt_count + 1,
                     claim_token = ?, claimed_at = ?, lease_expires_at = ?, updated_at = ?
                 WHERE id = ? AND attempt_count < ?
                   AND ((status = 'pending' AND next_attempt_at <= ?)
                        OR (status = 'delivering'
                            AND (lease_expires_at IS NULL OR lease_expires_at <= ?)))",
            )
            .bind(claim_token)
            .bind(now_text)
            .bind(lease_expires_at)
            .bind(now_text)
            .bind(row.get::<String, _>("delivery_id"))
            .bind(max_attempts)
            .bind(now_text)
            .bind(now_text)
            .execute(&mut *tx)
            .await
            .map_err(db)?;
            if result.rows_affected() == 1 {
                let mut map = sqlite_row_to_map(row);
                map.insert(
                    "attempt_count".into(),
                    json!(row.get::<i64, _>("attempt_count") + 1),
                );
                map.insert("claim_token".into(), json!(claim_token));
                claimed.push(Value::Object(map));
            }
        }
        tx.commit().await.map_err(db)?;
        Ok(claimed)
    }

    pub async fn update_webhook_delivery(
        &self,
        delivery_id: &str,
        expected_claim_token: &str,
        status: &str,
        attempt_count: i64,
        next_attempt_at: &str,
        last_status_code: Option<i64>,
        last_error: Option<&str>,
        updated_at: &str,
    ) -> Result<bool> {
        let result = sqlx::query(
            "UPDATE webhook_deliveries
             SET status = ?, attempt_count = ?, next_attempt_at = ?, claim_token = NULL,
                 claimed_at = NULL, lease_expires_at = NULL, last_status_code = ?,
                 last_error = ?, updated_at = ?
             WHERE id = ? AND status = 'delivering' AND claim_token = ?",
        )
        .bind(status)
        .bind(attempt_count)
        .bind(next_attempt_at)
        .bind(last_status_code)
        .bind(last_error)
        .bind(updated_at)
        .bind(delivery_id)
        .bind(expected_claim_token)
        .execute(&self.pool)
        .await
        .map_err(db)?;
        Ok(result.rows_affected() == 1)
    }

    pub async fn list_webhook_deliveries(
        &self,
        organization_id: &str,
        subscription_id: Option<&str>,
        limit: i64,
    ) -> Result<Vec<Value>> {
        let mut clauses = vec!["organization_id = ?"];
        if subscription_id.is_some() {
            clauses.push("subscription_id = ?");
        }
        let query = format!(
            "SELECT id, subscription_id, event_id, event_type, status, attempt_count,
                next_attempt_at, last_status_code, last_error, created_at, updated_at
             FROM webhook_deliveries WHERE {}
             ORDER BY created_at DESC, id DESC LIMIT ?",
            clauses.join(" AND ")
        );
        let mut statement = sqlx::query(&query).bind(organization_id);
        if let Some(subscription_id) = subscription_id {
            statement = statement.bind(subscription_id);
        }
        let rows = statement
            .bind(limit)
            .fetch_all(&self.pool)
            .await
            .map_err(db)?;
        Ok(rows
            .iter()
            .map(sqlite_row_to_map)
            .map(Value::Object)
            .collect())
    }
}

/// The control-plane store is the single source of tenant identity.
///
/// In the reference implementation one `SQLiteStore` satisfies both the
/// control-plane and the authority interfaces; the Rust port keeps exactly the
/// same schema so the hosted-jobs service and the control plane agree on
/// organizations, API keys, and audit rows.
#[async_trait::async_trait]
impl crate::authority::interfaces::AuthorityStore for ControlPlaneStore {
    async fn create_organization(
        &self,
        name: &str,
    ) -> Result<crate::authority::models::Organization> {
        let value = ControlPlaneStore::create_organization(self, name).await?;
        Ok(organization_from_value(&value))
    }

    async fn get_organization(
        &self,
        id: &str,
    ) -> Result<Option<crate::authority::models::Organization>> {
        let row = sqlx::query("SELECT id, name, created_at FROM organizations WHERE id = ?")
            .bind(id)
            .fetch_optional(&self.pool)
            .await
            .map_err(db)?;
        Ok(row.map(|row| crate::authority::models::Organization {
            id: row.get::<String, _>("id"),
            name: row.get::<String, _>("name"),
            created_at: parse_time(&row.get::<String, _>("created_at")).unwrap_or_else(Utc::now),
        }))
    }

    async fn issue_api_key(
        &self,
        organization_id: &str,
        name: &str,
        scopes: &[crate::authority::models::Scope],
        expires_at: Option<DateTime<Utc>>,
    ) -> Result<(crate::authority::models::IssuedAPIKey, String)> {
        let requested: Vec<String> = scopes.iter().map(|scope| scope.as_str().to_string()).collect();
        let expires_at_text = expires_at.map(|value| value.to_rfc3339_opts(SecondsFormat::Micros, true));
        let value = ControlPlaneStore::issue_api_key(
            self,
            organization_id,
            name,
            &requested,
            expires_at_text.as_deref(),
        )
        .await?;
        let key = crate::authority::models::IssuedAPIKey {
            id: value_text(&value, "id"),
            organization_id: organization_id.to_string(),
            name: name.trim().to_string(),
            key_prefix: value_text(&value, "prefix"),
            scopes: scopes.to_vec(),
            created_at: parse_time(&value_text(&value, "created_at")).unwrap_or_else(Utc::now),
            expires_at,
            revoked_at: None,
        };
        let secret = value_text(&value, "secret");
        Ok((key, secret))
    }

    async fn authenticate(
        &self,
        secret: &str,
    ) -> Result<crate::authority::models::Principal> {
        ControlPlaneStore::authenticate(self, secret).await
    }

    async fn revoke_api_key(&self, organization_id: &str, key_id: &str) -> Result<()> {
        ControlPlaneStore::revoke_api_key(self, organization_id, key_id).await
    }

    async fn list_api_keys(
        &self,
        organization_id: &str,
    ) -> Result<Vec<crate::authority::models::IssuedAPIKey>> {
        let values = ControlPlaneStore::list_api_keys(self, organization_id).await?;
        Ok(values
            .iter()
            .map(|value| crate::authority::models::IssuedAPIKey {
                id: value_text(value, "id"),
                organization_id: organization_id.to_string(),
                name: value_text(value, "name"),
                key_prefix: value_text(value, "prefix"),
                scopes: value
                    .get("scopes")
                    .and_then(Value::as_array)
                    .map(|items| {
                        items
                            .iter()
                            .filter_map(Value::as_str)
                            .filter_map(crate::authority::models::Scope::parse)
                            .collect()
                    })
                    .unwrap_or_default(),
                created_at: parse_time(&value_text(value, "created_at")).unwrap_or_else(Utc::now),
                expires_at: value
                    .get("expires_at")
                    .and_then(Value::as_str)
                    .and_then(parse_time),
                revoked_at: value
                    .get("revoked_at")
                    .and_then(Value::as_str)
                    .and_then(parse_time),
            })
            .collect())
    }

    async fn record_audit(&self, event: crate::authority::models::AuditEvent) -> Result<()> {
        ControlPlaneStore::record_audit(
            self,
            &event.organization_id,
            &event.action,
            &event.outcome,
            &event
                .created_at
                .to_rfc3339_opts(SecondsFormat::Micros, true),
            event.api_key_id.as_deref(),
            event.session_id.as_deref(),
            event.resource_type.as_deref(),
            event.resource_id.as_deref(),
            Some(&event.details),
        )
        .await
        .map(|_| ())
    }
}

fn organization_from_value(value: &Value) -> crate::authority::models::Organization {
    crate::authority::models::Organization {
        id: value_text(value, "id"),
        name: value_text(value, "name"),
        created_at: parse_time(&value_text(value, "created_at")).unwrap_or_else(Utc::now),
    }
}

fn value_text(value: &Value, key: &str) -> String {
    value
        .get(key)
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string()
}
