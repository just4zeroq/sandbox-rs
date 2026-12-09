//! Hosted-job repository rules shared by SQLite and PostgreSQL.
//!
//! `HostedJobTransitions` carries the reference's `HostedJobRepositoryBase`:
//! every transition is written once against `get` and a fenced `update`. The
//! SQLite repository below adds the row shape and the SQL; the PostgreSQL one
//! in `store_postgres` does the same with its own statements.
//!
//! The caller supplies a stable, server-secret HMAC function. No file paths,
//! credentials, commands, or environment values are retained here. Dispatch
//! authorization is an irreversible compare-and-swap.

use std::collections::BTreeMap;
use std::sync::Arc;

use async_trait::async_trait;
use hmac::{Hmac, Mac};
use regex::Regex;
use serde_json::Value;
use sha2::Sha256;
use sqlx::sqlite::SqlitePool;
use sqlx::{Row, Sqlite};
use uuid::Uuid;

use crate::authority::errors::ControlPlaneError;

use super::interfaces::{Cursor, JobRepository};
use super::models::{
    HostedJob, JobBinding, JobPhase, JobPlacement, MAX_LIST_LIMIT, ObservationConfidence,
};

const SCHEMA: &[&str] = &[
    "CREATE TABLE IF NOT EXISTS hosted_jobs_schema_migrations (
        version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL
    )",
    "CREATE TABLE IF NOT EXISTS hosted_jobs (
        id TEXT PRIMARY KEY,
        organization_id TEXT NOT NULL REFERENCES organizations(id),
        operation TEXT NOT NULL CHECK(operation = 'submit'),
        key_digest TEXT NOT NULL,
        fingerprint TEXT NOT NULL,
        binding_json TEXT NOT NULL,
        backend TEXT NOT NULL,
        account TEXT NOT NULL,
        resource_name TEXT NOT NULL,
        ownership_marker TEXT NOT NULL,
        phase TEXT NOT NULL CHECK(phase IN
            ('reserved','submitting','uncertain','active','terminal')),
        version INTEGER NOT NULL DEFAULT 1,
        uid TEXT,
        state TEXT,
        confidence TEXT NOT NULL DEFAULT 'unobserved',
        cancel_requested INTEGER NOT NULL DEFAULT 0,
        terminal_result TEXT,
        error_code TEXT,
        lease_token TEXT,
        lease_until REAL,
        submit_deadline REAL,
        region TEXT,
        deadline REAL,
        checked_at REAL,
        created_at REAL NOT NULL DEFAULT 0,
        UNIQUE(organization_id, operation, key_digest),
        UNIQUE(backend, account, resource_name)
    )",
    "CREATE INDEX IF NOT EXISTS hosted_jobs_unfinished
        ON hosted_jobs(checked_at)
        WHERE phase IN ('submitting','uncertain','active')",
    "CREATE INDEX IF NOT EXISTS hosted_jobs_org_created
        ON hosted_jobs(organization_id, created_at DESC, id DESC)",
];

/// One due job, oldest check first. Parameters: now, stale_before, now.
const STALE_JOB: &str = "SELECT id FROM hosted_jobs \
    WHERE phase IN ('submitting','uncertain','active') \
    AND (lease_until IS NULL OR lease_until <= ?) \
    AND (COALESCE(checked_at, 0) < ? \
    OR (deadline <= ? AND cancel_requested = 0)) \
    ORDER BY COALESCE(checked_at, 0), id LIMIT 1";

static COLUMN_NAME: std::sync::LazyLock<Regex> =
    std::sync::LazyLock::new(|| Regex::new(r"^[a-z_]+$").unwrap());

/// Python-style `json.dumps(..., sort_keys=True, separators=(",", ":"),
/// allow_nan=False)`: compact JSON with sorted keys and ASCII-only escapes.
pub fn canonical(value: &Value) -> String {
    let mut out = String::new();
    write_canonical(value, &mut out);
    out
}

fn write_canonical(value: &Value, out: &mut String) {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(true) => out.push_str("true"),
        Value::Bool(false) => out.push_str("false"),
        Value::Number(number) => out.push_str(&number.to_string()),
        Value::String(text) => out.push_str(&python_json_string(text)),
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
        Value::Object(map) => {
            out.push('{');
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            for (index, key) in keys.iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                out.push_str(&python_json_string(key));
                out.push(':');
                write_canonical(&map[*key], out);
            }
            out.push('}');
        }
    }
}

/// Length of `json.dumps(text)` with the default `ensure_ascii=True`.
pub(crate) fn python_json_len(text: &str) -> usize {
    python_json_string(text).len()
}

/// `json.dumps` with the default `ensure_ascii=True`.
fn python_json_string(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 2);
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
                let mut units = [0u16; 2];
                for unit in c.encode_utf16(&mut units) {
                    out.push_str(&format!("\\u{unit:04x}"));
                }
            }
        }
    }
    out.push('"');
    out
}

pub type DigestFn = Arc<dyn Fn(&[u8]) -> String + Send + Sync>;

/// The base class's keyed digest, used by both repositories.
pub(crate) fn digest_value(
    hmac: &DigestFn,
    domain: &str,
    value: &Value,
) -> Result<String, ControlPlaneError> {
    let payload = serde_json::json!(["hosted-jobs-v1", domain, value]);
    let text = canonical(&payload);
    let digest = hmac(text.as_bytes());
    if !Regex::new(r"^[a-f0-9]{64}$").unwrap().is_match(&digest) {
        return Err(ControlPlaneError::new(
            500,
            "invalid_digest",
            "HMAC function must return a SHA-256 hex digest",
        ));
    }
    Ok(digest)
}

/// The keyed SHA-256 function every repository on a database shares.
pub fn hosted_job_hmac(secret: &[u8]) -> DigestFn {
    let secret = secret.to_vec();
    Arc::new(move |payload: &[u8]| {
        let mut mac = Hmac::<Sha256>::new_from_slice(&secret).expect("HMAC accepts any key length");
        mac.update(payload);
        hex::encode(mac.finalize().into_bytes())
    })
}

/// One column change on a hosted-job row, bound by the backend.
///
/// The reference's `_update` takes a plain `dict`; the same three JSON-shaped
/// value classes cover every mutable column, so a backend can bind them
/// without inspecting the record.
pub(crate) enum JobValue {
    Int(Option<i64>),
    Real(Option<f64>),
    Text(Option<String>),
}

pub struct SQLiteJobRepository {
    pool: SqlitePool,
    hmac: DigestFn,
}

impl SQLiteJobRepository {
    pub async fn new(pool: SqlitePool, hmac: DigestFn) -> Result<Self, ControlPlaneError> {
        let exists: Option<(i64,)> = sqlx::query_as(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='organizations'",
        )
        .fetch_optional(&pool)
        .await
        .map_err(db_error)?;
        if exists.is_none() {
            return Err(ControlPlaneError::new(
                500,
                "database",
                "Hosted jobs require the organization authority database",
            ));
        }
        for statement in SCHEMA {
            sqlx::query(statement)
                .execute(&pool)
                .await
                .map_err(db_error)?;
        }
        sqlx::query(
            "INSERT OR IGNORE INTO hosted_jobs_schema_migrations VALUES (1, CURRENT_TIMESTAMP)",
        )
        .execute(&pool)
        .await
        .map_err(db_error)?;
        Ok(Self { pool, hmac })
    }

    pub fn pool(&self) -> &SqlitePool {
        &self.pool
    }

    fn decode(row: &sqlx::sqlite::SqliteRow) -> Result<HostedJob, ControlPlaneError> {
        let binding_json: String = row.get("binding_json");
        let binding_value: Value =
            serde_json::from_str(&binding_json).map_err(|e| invalid_row(e.to_string()))?;
        let binding = binding_value
            .as_object()
            .ok_or_else(|| invalid_row("Invalid hosted-job binding"))
            .and_then(|map| JobBinding::from_dict(map).map_err(invalid_row))?;
        let phase = JobPhase::parse(row.get::<String, _>("phase").as_str())
            .ok_or_else(|| invalid_row("Invalid hosted-job phase"))?;
        let confidence = ObservationConfidence::parse(row.get::<String, _>("confidence").as_str())
            .ok_or_else(|| invalid_row("Invalid hosted-job confidence"))?;
        let terminal_result = row
            .get::<Option<String>, _>("terminal_result")
            .map(|raw| serde_json::from_str::<Value>(&raw).map_err(|e| invalid_row(e.to_string())))
            .transpose()?;
        Ok(HostedJob {
            id: row.get("id"),
            organization_id: row.get("organization_id"),
            binding,
            resource_name: row.get("resource_name"),
            ownership_marker: row.get("ownership_marker"),
            phase,
            version: row.get("version"),
            fingerprint: row.get("fingerprint"),
            uid: row.get("uid"),
            state: row.get("state"),
            confidence,
            cancel_requested: row.get::<i64, _>("cancel_requested") != 0,
            terminal_result,
            error_code: row.get("error_code"),
            lease_token: row.get("lease_token"),
            lease_until: row.get("lease_until"),
            submit_deadline: row.get("submit_deadline"),
            region: row.get("region"),
            deadline: row.get("deadline"),
            checked_at: row.get("checked_at"),
            created_at: row.get("created_at"),
        })
    }
}

fn db_error(error: sqlx::Error) -> ControlPlaneError {
    ControlPlaneError::new(500, "database", error.to_string())
}

fn invalid_row(message: impl Into<String>) -> ControlPlaneError {
    ControlPlaneError::new(500, "invalid_row", message.into())
}

fn not_found() -> ControlPlaneError {
    ControlPlaneError::new(404, "not_found", "Hosted job not found")
}

#[async_trait]
impl JobRepository for SQLiteJobRepository {
    fn digest(&self, domain: &str, value: &Value) -> Result<String, ControlPlaneError> {
        digest_value(&self.hmac, domain, value)
    }

    async fn get(
        &self,
        organization_id: &str,
        job_id: &str,
    ) -> Result<HostedJob, ControlPlaneError> {
        let row = sqlx::query("SELECT * FROM hosted_jobs WHERE organization_id=? AND id=?")
            .bind(organization_id)
            .bind(job_id)
            .fetch_optional(&self.pool)
            .await
            .map_err(db_error)?
            .ok_or_else(not_found)?;
        Self::decode(&row)
    }

    async fn find(&self, organization_id: &str, key: &str) -> Result<HostedJob, ControlPlaneError> {
        let digest = self.digest("submit-key", &Value::String(key.to_string()))?;
        let row = sqlx::query(
            "SELECT * FROM hosted_jobs WHERE organization_id=? AND operation='submit' AND key_digest=?",
        )
        .bind(organization_id)
        .bind(digest)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_error)?
        .ok_or_else(not_found)?;
        Self::decode(&row)
    }

    async fn list(
        &self,
        organization_id: &str,
        phase: Option<JobPhase>,
        state: Option<&str>,
        backend: Option<&str>,
        limit: i32,
        cursor: Option<Cursor>,
    ) -> Result<(Vec<HostedJob>, Option<Cursor>), ControlPlaneError> {
        let (_phase, state, backend, limit, keyset) =
            validate_list_args(phase, state, backend, limit, cursor)
                .map_err(|message| ControlPlaneError::new(422, "invalid_list", message))?;

        let mut clauses = vec!["organization_id=?".to_string()];
        let mut params: Vec<String> = vec![organization_id.to_string()];
        if let Some(phase) = phase {
            clauses.push("phase=?".into());
            params.push(phase.as_str().to_string());
        }
        if let Some(state) = &state {
            clauses.push("state=?".into());
            params.push(state.clone());
        }
        if let Some(backend) = &backend {
            clauses.push("backend=?".into());
            params.push(backend.clone());
        }
        if keyset.is_some() {
            clauses.push("(created_at < ? OR (created_at = ? AND id < ?))".into());
        }
        let where_clause = clauses.join(" AND ");
        let sql = format!(
            "SELECT * FROM hosted_jobs WHERE {where_clause} ORDER BY created_at DESC, id DESC LIMIT ?"
        );
        let mut query: sqlx::query::Query<'_, Sqlite, _> = sqlx::query(&sql);
        for param in &params {
            query = query.bind(param.clone());
        }
        if let Some((ts, id)) = keyset {
            query = query.bind(ts).bind(ts).bind(id);
        }
        query = query.bind(limit + 1);
        let rows = query.fetch_all(&self.pool).await.map_err(db_error)?;
        let has_more = rows.len() as i32 > limit;
        let items = rows
            .iter()
            .take(limit as usize)
            .map(Self::decode)
            .collect::<Result<Vec<_>, _>>()?;
        let next_cursor = if has_more {
            items
                .last()
                .map(|item| (item.created_at.unwrap_or(0.0), item.id.clone()))
        } else {
            None
        };
        Ok((items, next_cursor))
    }

    async fn reserve(
        &self,
        organization_id: &str,
        key: &str,
        fingerprint: &str,
        binding: &JobBinding,
        resource_name: &str,
        marker: &str,
    ) -> Result<HostedJob, ControlPlaneError> {
        let key_digest = self.digest("submit-key", &Value::String(key.to_string()))?;
        let binding_json = canonical(&Value::Object(binding.to_dict().into_iter().collect()));
        let mut tx = self.pool.begin().await.map_err(db_error)?;
        let organization: Option<(String,)> =
            sqlx::query_as("SELECT id FROM organizations WHERE id=?")
                .bind(organization_id)
                .fetch_optional(&mut *tx)
                .await
                .map_err(db_error)?;
        if organization.is_none() {
            return Err(ControlPlaneError::new(
                404,
                "not_found",
                "Organization not found",
            ));
        }
        let existing = sqlx::query(
            "SELECT * FROM hosted_jobs WHERE organization_id=? AND operation='submit' AND key_digest=?",
        )
        .bind(organization_id)
        .bind(&key_digest)
        .fetch_optional(&mut *tx)
        .await
        .map_err(db_error)?;
        if let Some(row) = existing {
            let stored_fingerprint: String = row.get("fingerprint");
            let stored_binding: String = row.get("binding_json");
            if stored_fingerprint != fingerprint || stored_binding != binding_json {
                return Err(ControlPlaneError::new(
                    409,
                    "conflict",
                    "Idempotency key has a different request",
                ));
            }
            let record = Self::decode(&row)?;
            tx.commit().await.map_err(db_error)?;
            return Ok(record);
        }
        let job_id = format!("hjob_{}", Uuid::new_v4().simple());
        sqlx::query(
            "INSERT INTO hosted_jobs
             (id, organization_id, operation, key_digest, fingerprint,
              binding_json, backend, account, resource_name, ownership_marker,
              phase, created_at)
             VALUES (?, ?, 'submit', ?, ?, ?, ?, ?, ?, ?, 'reserved', ?)",
        )
        .bind(&job_id)
        .bind(organization_id)
        .bind(&key_digest)
        .bind(fingerprint)
        .bind(&binding_json)
        .bind(&binding.backend)
        .bind(&binding.account)
        .bind(resource_name)
        .bind(marker)
        .bind(now_secs())
        .execute(&mut *tx)
        .await
        .map_err(db_error)?;
        let row = sqlx::query("SELECT * FROM hosted_jobs WHERE id=?")
            .bind(&job_id)
            .fetch_one(&mut *tx)
            .await
            .map_err(db_error)?;
        let record = Self::decode(&row)?;
        tx.commit().await.map_err(db_error)?;
        Ok(record)
    }

    async fn start_dispatch(
        &self,
        record: &HostedJob,
        now: f64,
        duration: f64,
        placement: Option<&JobPlacement>,
        deadline: Option<f64>,
    ) -> Result<bool, ControlPlaneError> {
        HostedJobTransitions::start_dispatch(self, record, now, duration, placement, deadline).await
    }

    async fn request_cancel(
        &self,
        organization_id: &str,
        job_id: &str,
    ) -> Result<HostedJob, ControlPlaneError> {
        HostedJobTransitions::request_cancel(self, organization_id, job_id).await
    }

    async fn claim_observation(
        &self,
        record: &HostedJob,
        now: f64,
        duration: f64,
    ) -> Result<Option<HostedJob>, ControlPlaneError> {
        HostedJobTransitions::claim_observation(self, record, now, duration).await
    }

    async fn dispatch_unconfirmed(
        &self,
        organization_id: &str,
        job_id: &str,
    ) -> Result<(), ControlPlaneError> {
        HostedJobTransitions::dispatch_unconfirmed(self, organization_id, job_id).await
    }

    async fn complete_observation(
        &self,
        record: &HostedJob,
        now: f64,
        uid: Option<&str>,
        state: Option<&str>,
        result: Option<&Value>,
        confidence: ObservationConfidence,
        error_code: Option<&str>,
    ) -> Result<bool, ControlPlaneError> {
        HostedJobTransitions::complete_observation(
            self, record, now, uid, state, result, confidence, error_code,
        )
        .await
    }

    async fn release_observation(&self, record: &HostedJob) -> Result<bool, ControlPlaneError> {
        HostedJobTransitions::release_observation(self, record).await
    }

    async fn claim_stale(
        &self,
        now: f64,
        stale_before: f64,
        duration: f64,
    ) -> Result<Option<HostedJob>, ControlPlaneError> {
        let mut tx = self.pool.begin().await.map_err(db_error)?;
        let row = sqlx::query(STALE_JOB)
            .bind(now)
            .bind(stale_before)
            .bind(now)
            .fetch_optional(&mut *tx)
            .await
            .map_err(db_error)?;
        let Some(row) = row else {
            return Ok(None);
        };
        let id: String = row.get("id");
        sqlx::query(
            "UPDATE hosted_jobs SET lease_token=?, lease_until=?, checked_at=?, version=version+1 WHERE id=?",
        )
        .bind(Uuid::new_v4().simple().to_string())
        .bind(now + duration)
        .bind(now)
        .bind(&id)
        .execute(&mut *tx)
        .await
        .map_err(db_error)?;
        let claimed = sqlx::query("SELECT * FROM hosted_jobs WHERE id=?")
            .bind(&id)
            .fetch_one(&mut *tx)
            .await
            .map_err(db_error)?;
        let record = Self::decode(&claimed)?;
        tx.commit().await.map_err(db_error)?;
        Ok(Some(record))
    }
}

/// The reference's `HostedJobRepositoryBase`: one transition set for both
/// backends, written only against `get` and the fenced `update` primitive.
#[async_trait]
impl HostedJobTransitions for SQLiteJobRepository {
    async fn update(
        &self,
        record: &HostedJob,
        changes: Vec<(&'static str, JobValue)>,
    ) -> Result<bool, ControlPlaneError> {
        for (key, _) in &changes {
            if !COLUMN_NAME.is_match(key) {
                return Err(ControlPlaneError::new(
                    500,
                    "invalid_column",
                    format!("not a hosted_jobs column name: {key:?}"),
                ));
            }
        }
        let assignments = changes
            .iter()
            .map(|(key, _)| format!("{key}=?"))
            .collect::<Vec<_>>()
            .join(", ");
        let sql = format!(
            "UPDATE hosted_jobs SET {assignments}, version=version+1 \
             WHERE id=? AND organization_id=? AND version=? AND uid IS ? \
             AND lease_token IS ? AND binding_json=? AND resource_name=? \
             AND phase=? AND phase != 'terminal'"
        );
        let mut query = sqlx::query(&sql);
        for (_, value) in &changes {
            query = match value {
                JobValue::Int(v) => query.bind(*v),
                JobValue::Real(v) => query.bind(*v),
                JobValue::Text(v) => query.bind(v.clone()),
            };
        }
        query = query
            .bind(&record.id)
            .bind(&record.organization_id)
            .bind(record.version)
            .bind(record.uid.clone())
            .bind(record.lease_token.clone())
            .bind(canonical(&Value::Object(
                record.binding.to_dict().into_iter().collect(),
            )))
            .bind(&record.resource_name)
            .bind(record.phase.as_str());
        let result = query.execute(&self.pool).await.map_err(db_error)?;
        Ok(result.rows_affected() == 1)
    }
}

#[async_trait]
pub(crate) trait HostedJobTransitions: JobRepository {
    /// Apply `changes` only while the stored row still matches `record`.
    /// Apply `changes` only while the stored row still matches `record`.
    async fn update(
        &self,
        record: &HostedJob,
        changes: Vec<(&'static str, JobValue)>,
    ) -> Result<bool, ControlPlaneError>;

    async fn start_dispatch(
        &self,
        record: &HostedJob,
        now: f64,
        duration: f64,
        placement: Option<&JobPlacement>,
        deadline: Option<f64>,
    ) -> Result<bool, ControlPlaneError> {
        if record.phase != JobPhase::Reserved || record.cancel_requested {
            return Ok(false);
        }
        let mut changes = vec![
            (
                "phase",
                JobValue::Text(Some(JobPhase::Submitting.as_str().into())),
            ),
            ("submit_deadline", JobValue::Real(Some(now + duration))),
            ("deadline", JobValue::Real(deadline)),
            ("checked_at", JobValue::Real(Some(now))),
        ];
        if let Some(placement) = placement {
            changes.push((
                "resource_name",
                JobValue::Text(Some(placement.resource_name.clone())),
            ));
            changes.push(("region", JobValue::Text(Some(placement.region.clone()))));
        }
        self.update(record, changes).await
    }

    async fn request_cancel(
        &self,
        organization_id: &str,
        job_id: &str,
    ) -> Result<HostedJob, ControlPlaneError> {
        loop {
            let record = self.get(organization_id, job_id).await?;
            if record.cancel_requested || record.phase == JobPhase::Terminal {
                return Ok(record);
            }
            let mut changes = vec![("cancel_requested", JobValue::Int(Some(1)))];
            if record.phase == JobPhase::Reserved {
                changes.push((
                    "phase",
                    JobValue::Text(Some(JobPhase::Terminal.as_str().into())),
                ));
                changes.push(("state", JobValue::Text(Some("cancelled".into()))));
                changes.push((
                    "confidence",
                    JobValue::Text(Some(ObservationConfidence::Verified.as_str().into())),
                ));
                changes.push((
                    "terminal_result",
                    JobValue::Text(Some(canonical(&serde_json::json!({
                        "state": "cancelled",
                        "exit_code": Value::Null,
                        "reason": "cancelled_before_dispatch",
                    })))),
                ));
            }
            if self.update(&record, changes).await? {
                return self.get(organization_id, job_id).await;
            }
        }
    }

    async fn claim_observation(
        &self,
        record: &HostedJob,
        now: f64,
        duration: f64,
    ) -> Result<Option<HostedJob>, ControlPlaneError> {
        if matches!(record.phase, JobPhase::Reserved | JobPhase::Terminal) {
            return Ok(None);
        }
        if record.lease_until.is_some_and(|until| until > now) {
            return Ok(None);
        }
        let token = Uuid::new_v4().simple().to_string();
        let applied = self
            .update(
                record,
                vec![
                    ("lease_token", JobValue::Text(Some(token.clone()))),
                    ("lease_until", JobValue::Real(Some(now + duration))),
                    ("checked_at", JobValue::Real(Some(now))),
                ],
            )
            .await?;
        if !applied {
            return Ok(None);
        }
        let claimed = self.get(&record.organization_id, &record.id).await?;
        if claimed.lease_token.as_deref() == Some(token.as_str()) {
            Ok(Some(claimed))
        } else {
            Ok(None)
        }
    }

    async fn dispatch_unconfirmed(
        &self,
        organization_id: &str,
        job_id: &str,
    ) -> Result<(), ControlPlaneError> {
        loop {
            let record = self.get(organization_id, job_id).await?;
            if record.phase != JobPhase::Submitting {
                return Ok(());
            }
            if self
                .update(
                    &record,
                    vec![
                        (
                            "phase",
                            JobValue::Text(Some(JobPhase::Uncertain.as_str().into())),
                        ),
                        (
                            "confidence",
                            JobValue::Text(Some(
                                ObservationConfidence::Unavailable.as_str().into(),
                            )),
                        ),
                        (
                            "error_code",
                            JobValue::Text(Some("submit_unconfirmed".into())),
                        ),
                    ],
                )
                .await?
            {
                return Ok(());
            }
        }
    }

    async fn complete_observation(
        &self,
        record: &HostedJob,
        now: f64,
        uid: Option<&str>,
        state: Option<&str>,
        result: Option<&Value>,
        confidence: ObservationConfidence,
        error_code: Option<&str>,
    ) -> Result<bool, ControlPlaneError> {
        if record.lease_until.is_none_or(|until| until <= now) {
            return Ok(false);
        }
        if let (Some(stored), Some(observed)) = (record.uid.as_deref(), uid) {
            if stored != observed {
                return Ok(false);
            }
        }
        // A later provider read must not regress an observed running job.
        let state = if record.state.as_deref() == Some("running") && state == Some("pending") {
            Some("running")
        } else {
            state
        };
        let pending_submit = record.phase == JobPhase::Submitting
            && record
                .submit_deadline
                .is_some_and(|deadline| now < deadline)
            && matches!(
                confidence,
                ObservationConfidence::Missing | ObservationConfidence::Unavailable
            );
        let phase = if pending_submit {
            JobPhase::Submitting
        } else if result.is_some() {
            JobPhase::Terminal
        } else if confidence == ObservationConfidence::Verified {
            JobPhase::Active
        } else {
            JobPhase::Uncertain
        };
        let confidence_value = if pending_submit {
            record.confidence
        } else {
            confidence
        };
        let error_value = if pending_submit {
            record.error_code.clone()
        } else {
            error_code.map(String::from)
        };
        self.update(
            record,
            vec![
                ("phase", JobValue::Text(Some(phase.as_str().into()))),
                (
                    "uid",
                    JobValue::Text(uid.map(String::from).or_else(|| record.uid.clone())),
                ),
                (
                    "state",
                    JobValue::Text(state.map(String::from).or_else(|| record.state.clone())),
                ),
                ("terminal_result", JobValue::Text(result.map(canonical))),
                (
                    "confidence",
                    JobValue::Text(Some(confidence_value.as_str().into())),
                ),
                ("error_code", JobValue::Text(error_value)),
                ("lease_token", JobValue::Text(None)),
                ("lease_until", JobValue::Real(None)),
            ],
        )
        .await
    }

    async fn release_observation(&self, record: &HostedJob) -> Result<bool, ControlPlaneError> {
        self.update(
            record,
            vec![
                ("lease_token", JobValue::Text(None)),
                ("lease_until", JobValue::Real(None)),
            ],
        )
        .await
    }
}

pub fn now_secs() -> f64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

/// Validate pagination and filter arguments shared by SQLite and Postgres.
pub fn validate_list_args(
    phase: Option<JobPhase>,
    state: Option<&str>,
    backend: Option<&str>,
    limit: i32,
    cursor: Option<Cursor>,
) -> Result<
    (
        Option<String>,
        Option<String>,
        Option<String>,
        i32,
        Option<Cursor>,
    ),
    String,
> {
    if let Some(state) = state {
        if state.is_empty() || state.len() > 64 {
            return Err("Invalid hosted-job state".into());
        }
    }
    if let Some(backend) = backend {
        if backend.is_empty() || backend.len() > 255 {
            return Err("Invalid hosted-job backend".into());
        }
    }
    if !(1..=MAX_LIST_LIMIT).contains(&limit) {
        return Err(format!(
            "List limit must be an integer between 1 and {MAX_LIST_LIMIT}"
        ));
    }
    if let Some((ts, id)) = &cursor {
        if !ts.is_finite() || id.is_empty() || id.len() > 255 {
            return Err("Invalid hosted-job cursor".into());
        }
    }
    Ok((
        phase.map(|p| p.as_str().to_string()),
        state.map(String::from),
        backend.map(String::from),
        limit,
        cursor,
    ))
}

/// Reject any update key that is not a plain lower-case identifier.
pub fn check_column_names(changes: &BTreeMap<String, Value>) -> Result<(), String> {
    for key in changes.keys() {
        if !COLUMN_NAME.is_match(key) {
            return Err(format!("not a hosted_jobs column name: {key:?}"));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_sorts_keys_and_escapes_ascii() {
        let value = serde_json::json!({"b": 1, "a": ["x", "y"]});
        assert_eq!(canonical(&value), r#"{"a":["x","y"],"b":1}"#);
        assert_eq!(canonical(&Value::String("héllo".into())), "\"h\\u00e9llo\"");
        assert_eq!(canonical(&Value::String("a\nb".into())), "\"a\\nb\"");
    }

    #[test]
    fn hmac_digest_is_sha256_hex() {
        let digest = hosted_job_hmac(b"secret-secret-secret-secret");
        let hex = digest(b"payload");
        assert_eq!(hex.len(), 64);
        assert!(hex.chars().all(|c| c.is_ascii_hexdigit()));
    }
}
