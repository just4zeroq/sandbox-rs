//! SQLite store for the sandbox control plane.

use std::collections::BTreeMap;

use chrono::Utc;
use sqlx::{Row, SqlitePool};
use uuid::Uuid;

use crate::authority::errors::ControlPlaneError;
use crate::control_plane::models::{
    AlertConfiguration, OrganizationPolicy, SandboxRecord, Webhook,
};

#[derive(Clone)]
pub struct ControlPlaneStore {
    pub pool: SqlitePool,
}

impl ControlPlaneStore {
    pub fn new(pool: SqlitePool) -> Self {
        Self { pool }
    }

    pub async fn migrate(&self) -> Result<(), ControlPlaneError> {
        let ddl = [
            "CREATE TABLE IF NOT EXISTS sandboxes (
                id TEXT PRIMARY KEY,
                organization_id TEXT NOT NULL,
                backend TEXT NOT NULL,
                status TEXT NOT NULL,
                config TEXT NOT NULL,
                created_at TEXT NOT NULL,
                destroyed_at TEXT,
                error TEXT,
                attempt_count INTEGER NOT NULL DEFAULT 0,
                latest_error TEXT,
                retry_status TEXT NOT NULL DEFAULT 'not_applicable',
                cleanup_status TEXT,
                provider_resource_id TEXT,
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
                creator_api_key_id TEXT,
                creator_api_key_name TEXT,
                version INTEGER NOT NULL DEFAULT 1,
                expires_at TEXT,
                terminated_by_api_key_id TEXT,
                terminated_by_api_key_name TEXT,
                termination_reason TEXT,
                last_activity_at TEXT,
                idle_timeout_secs INTEGER,
                labels TEXT NOT NULL DEFAULT '{}',
                provider_uid TEXT,
                desired_state TEXT NOT NULL DEFAULT 'running',
                observed_state TEXT,
                incarnation_id TEXT,
                resource_hold INTEGER NOT NULL DEFAULT 0
            )",
            "CREATE INDEX IF NOT EXISTS idx_sandboxes_org ON sandboxes(organization_id)",
            "CREATE INDEX IF NOT EXISTS idx_sandboxes_status ON sandboxes(status)",
            "CREATE TABLE IF NOT EXISTS policies (
                organization_id TEXT PRIMARY KEY,
                document TEXT NOT NULL,
                version INTEGER NOT NULL DEFAULT 1,
                updated_at TEXT NOT NULL
            )",
            "CREATE TABLE IF NOT EXISTS alerts (
                organization_id TEXT PRIMARY KEY,
                document TEXT NOT NULL,
                version INTEGER NOT NULL DEFAULT 1,
                updated_at TEXT NOT NULL
            )",
            "CREATE TABLE IF NOT EXISTS retention (
                organization_id TEXT PRIMARY KEY,
                document TEXT NOT NULL,
                version INTEGER NOT NULL DEFAULT 1,
                updated_at TEXT NOT NULL
            )",
            "CREATE TABLE IF NOT EXISTS webhooks (
                id TEXT PRIMARY KEY,
                organization_id TEXT NOT NULL,
                document TEXT NOT NULL,
                created_at TEXT NOT NULL
            )",
            "CREATE TABLE IF NOT EXISTS executions (
                id TEXT PRIMARY KEY,
                organization_id TEXT NOT NULL,
                sandbox_id TEXT NOT NULL,
                op TEXT NOT NULL,
                status TEXT NOT NULL,
                request TEXT,
                response TEXT,
                created_at TEXT NOT NULL
            )",
            "CREATE TABLE IF NOT EXISTS lifecycle_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                organization_id TEXT NOT NULL,
                sandbox_id TEXT NOT NULL,
                event TEXT NOT NULL,
                details TEXT NOT NULL,
                created_at TEXT NOT NULL
            )",
            "CREATE TABLE IF NOT EXISTS agent_usage (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                organization_id TEXT NOT NULL,
                sandbox_id TEXT,
                document TEXT NOT NULL,
                created_at TEXT NOT NULL
            )",
            "CREATE TABLE IF NOT EXISTS provider_observations (
                id TEXT PRIMARY KEY,
                organization_id TEXT NOT NULL,
                sandbox_id TEXT NOT NULL,
                document TEXT NOT NULL,
                observed_at TEXT NOT NULL
            )",
            "CREATE TABLE IF NOT EXISTS quarantine (
                id TEXT PRIMARY KEY,
                organization_id TEXT NOT NULL,
                backend TEXT NOT NULL,
                provider_resource_id TEXT NOT NULL,
                state TEXT NOT NULL,
                details TEXT NOT NULL,
                created_at TEXT NOT NULL
            )",
        ];
        for statement in ddl {
            sqlx::query(statement)
                .execute(&self.pool)
                .await
                .map_err(|e| ControlPlaneError::new(500, "database", e.to_string()))?;
        }
        Ok(())
    }

    pub async fn insert_sandbox(&self, record: &SandboxRecord) -> Result<(), ControlPlaneError> {
        sqlx::query(
            "INSERT INTO sandboxes (
                id, organization_id, backend, status, config, created_at, destroyed_at, error,
                attempt_count, latest_error, retry_status, cleanup_status, provider_resource_id,
                requested_at, provisioning_at, running_at, stopping_at, terminated_at, failed_at,
                last_provider_observed_at, hourly_rate_usd, currency, pricing_source, cost_state,
                provider_missing, creator_api_key_id, creator_api_key_name, version, expires_at,
                terminated_by_api_key_id, terminated_by_api_key_name, termination_reason,
                last_activity_at, idle_timeout_secs, labels, provider_uid, desired_state,
                observed_state, incarnation_id, resource_hold
            ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        )
        .bind(&record.id)
        .bind(&record.organization_id)
        .bind(&record.backend)
        .bind(&record.status)
        .bind(record.config.to_string())
        .bind(&record.created_at)
        .bind(&record.destroyed_at)
        .bind(&record.error)
        .bind(record.attempt_count)
        .bind(record.latest_error.as_ref().map(ToString::to_string))
        .bind(&record.retry_status)
        .bind(&record.cleanup_status)
        .bind(&record.provider_resource_id)
        .bind(&record.requested_at)
        .bind(&record.provisioning_at)
        .bind(&record.running_at)
        .bind(&record.stopping_at)
        .bind(&record.terminated_at)
        .bind(&record.failed_at)
        .bind(&record.last_provider_observed_at)
        .bind(&record.hourly_rate_usd)
        .bind(&record.currency)
        .bind(&record.pricing_source)
        .bind(&record.cost_state)
        .bind(record.provider_missing as i32)
        .bind(&record.creator_api_key_id)
        .bind(&record.creator_api_key_name)
        .bind(record.version)
        .bind(&record.expires_at)
        .bind(&record.terminated_by_api_key_id)
        .bind(&record.terminated_by_api_key_name)
        .bind(&record.termination_reason)
        .bind(&record.last_activity_at)
        .bind(record.idle_timeout_secs)
        .bind(serde_json::to_string(&record.labels).unwrap_or_else(|_| "{}".into()))
        .bind(&record.provider_uid)
        .bind(&record.desired_state)
        .bind(&record.observed_state)
        .bind(&record.incarnation_id)
        .bind(record.resource_hold as i32)
        .execute(&self.pool)
        .await
        .map_err(|e| ControlPlaneError::new(500, "database", e.to_string()))?;
        Ok(())
    }

    pub async fn get_sandbox(
        &self,
        organization_id: &str,
        sandbox_id: &str,
    ) -> Result<Option<SandboxRecord>, ControlPlaneError> {
        let row = sqlx::query("SELECT * FROM sandboxes WHERE organization_id = ? AND id = ?")
            .bind(organization_id)
            .bind(sandbox_id)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| ControlPlaneError::new(500, "database", e.to_string()))?;
        Ok(row.map(row_to_sandbox))
    }

    pub async fn list_sandboxes(
        &self,
        organization_id: &str,
    ) -> Result<Vec<SandboxRecord>, ControlPlaneError> {
        let rows = sqlx::query(
            "SELECT * FROM sandboxes WHERE organization_id = ? ORDER BY created_at DESC",
        )
        .bind(organization_id)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| ControlPlaneError::new(500, "database", e.to_string()))?;
        Ok(rows.into_iter().map(row_to_sandbox).collect())
    }

    pub async fn update_sandbox(
        &self,
        organization_id: &str,
        sandbox_id: &str,
        patches: &BTreeMap<String, serde_json::Value>,
    ) -> Result<Option<SandboxRecord>, ControlPlaneError> {
        let existing = self.get_sandbox(organization_id, sandbox_id).await?;
        let Some(mut record) = existing else {
            return Ok(None);
        };
        for (key, value) in patches {
            apply_patch(&mut record, key, value);
        }
        record.version += 1;
        sqlx::query(
            "UPDATE sandboxes SET status=?, destroyed_at=?, error=?, cleanup_status=?,
             provider_resource_id=?, running_at=?, terminated_at=?, failed_at=?,
             last_provider_observed_at=?, cost_state=?, provider_missing=?, version=?,
             expires_at=?, termination_reason=?, last_activity_at=?, observed_state=?,
             desired_state=?, resource_hold=?, labels=?, incarnation_id=?
             WHERE organization_id=? AND id=?",
        )
        .bind(&record.status)
        .bind(&record.destroyed_at)
        .bind(&record.error)
        .bind(&record.cleanup_status)
        .bind(&record.provider_resource_id)
        .bind(&record.running_at)
        .bind(&record.terminated_at)
        .bind(&record.failed_at)
        .bind(&record.last_provider_observed_at)
        .bind(&record.cost_state)
        .bind(record.provider_missing as i32)
        .bind(record.version)
        .bind(&record.expires_at)
        .bind(&record.termination_reason)
        .bind(&record.last_activity_at)
        .bind(&record.observed_state)
        .bind(&record.desired_state)
        .bind(record.resource_hold as i32)
        .bind(serde_json::to_string(&record.labels).unwrap_or_else(|_| "{}".into()))
        .bind(&record.incarnation_id)
        .bind(organization_id)
        .bind(sandbox_id)
        .execute(&self.pool)
        .await
        .map_err(|e| ControlPlaneError::new(500, "database", e.to_string()))?;
        Ok(Some(record))
    }

    pub async fn delete_sandbox(
        &self,
        organization_id: &str,
        sandbox_id: &str,
    ) -> Result<bool, ControlPlaneError> {
        let result = sqlx::query("DELETE FROM sandboxes WHERE organization_id = ? AND id = ?")
            .bind(organization_id)
            .bind(sandbox_id)
            .execute(&self.pool)
            .await
            .map_err(|e| ControlPlaneError::new(500, "database", e.to_string()))?;
        Ok(result.rows_affected() > 0)
    }

    pub async fn get_policy(
        &self,
        organization_id: &str,
    ) -> Result<OrganizationPolicy, ControlPlaneError> {
        let row = sqlx::query("SELECT document FROM policies WHERE organization_id = ?")
            .bind(organization_id)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| ControlPlaneError::new(500, "database", e.to_string()))?;
        match row {
            Some(row) => serde_json::from_str(row.get::<String, _>("document").as_str())
                .map_err(|e| ControlPlaneError::new(500, "database", e.to_string())),
            None => Ok(OrganizationPolicy::new(organization_id)),
        }
    }

    pub async fn put_policy(
        &self,
        organization_id: &str,
        policy: &OrganizationPolicy,
    ) -> Result<(), ControlPlaneError> {
        sqlx::query(
            "INSERT INTO policies (organization_id, document, version, updated_at) VALUES (?, ?, ?, ?)
             ON CONFLICT(organization_id) DO UPDATE SET document=excluded.document, version=excluded.version, updated_at=excluded.updated_at",
        )
        .bind(organization_id)
        .bind(policy.version)
        .bind(Utc::now().to_rfc3339())
        .bind(serde_json::to_string(policy).unwrap_or_default())
        .execute(&self.pool)
        .await
        .map_err(|e| ControlPlaneError::new(500, "database", e.to_string()))?;
        Ok(())
    }

    pub async fn get_alerts(
        &self,
        organization_id: &str,
    ) -> Result<AlertConfiguration, ControlPlaneError> {
        let row = sqlx::query("SELECT document FROM alerts WHERE organization_id = ?")
            .bind(organization_id)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| ControlPlaneError::new(500, "database", e.to_string()))?;
        match row {
            Some(row) => serde_json::from_str(row.get::<String, _>("document").as_str())
                .map_err(|e| ControlPlaneError::new(500, "database", e.to_string())),
            None => Ok(AlertConfiguration::new(organization_id)),
        }
    }

    pub async fn put_alerts(
        &self,
        organization_id: &str,
        config: &AlertConfiguration,
    ) -> Result<(), ControlPlaneError> {
        sqlx::query(
            "INSERT INTO alerts (organization_id, document, version, updated_at) VALUES (?, ?, ?, ?)
             ON CONFLICT(organization_id) DO UPDATE SET document=excluded.document, version=excluded.version, updated_at=excluded.updated_at",
        )
        .bind(organization_id)
        .bind(config.version)
        .bind(Utc::now().to_rfc3339())
        .bind(serde_json::to_string(config).unwrap_or_default())
        .execute(&self.pool)
        .await
        .map_err(|e| ControlPlaneError::new(500, "database", e.to_string()))?;
        Ok(())
    }

    pub async fn insert_webhook(&self, webhook: &Webhook) -> Result<(), ControlPlaneError> {
        sqlx::query(
            "INSERT INTO webhooks (id, organization_id, document, created_at) VALUES (?, ?, ?, ?)",
        )
        .bind(&webhook.id)
        .bind(&webhook.organization_id)
        .bind(serde_json::to_string(webhook).unwrap_or_default())
        .bind(Utc::now().to_rfc3339())
        .execute(&self.pool)
        .await
        .map_err(|e| ControlPlaneError::new(500, "database", e.to_string()))?;
        Ok(())
    }

    pub async fn list_webhooks(
        &self,
        organization_id: &str,
    ) -> Result<Vec<Webhook>, ControlPlaneError> {
        let rows = sqlx::query("SELECT document FROM webhooks WHERE organization_id = ?")
            .bind(organization_id)
            .fetch_all(&self.pool)
            .await
            .map_err(|e| ControlPlaneError::new(500, "database", e.to_string()))?;
        Ok(rows
            .into_iter()
            .filter_map(|row| serde_json::from_str(row.get::<String, _>("document").as_str()).ok())
            .collect())
    }

    pub async fn delete_webhook(
        &self,
        organization_id: &str,
        id: &str,
    ) -> Result<bool, ControlPlaneError> {
        let result = sqlx::query("DELETE FROM webhooks WHERE organization_id = ? AND id = ?")
            .bind(organization_id)
            .bind(id)
            .execute(&self.pool)
            .await
            .map_err(|e| ControlPlaneError::new(500, "database", e.to_string()))?;
        Ok(result.rows_affected() > 0)
    }

    pub async fn record_execution(
        &self,
        organization_id: &str,
        sandbox_id: &str,
        op: &str,
        request: &serde_json::Value,
    ) -> Result<String, ControlPlaneError> {
        let id = Uuid::new_v4().to_string();
        sqlx::query("INSERT INTO executions (id, organization_id, sandbox_id, op, status, request, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)")
            .bind(&id).bind(organization_id).bind(sandbox_id).bind(op)
            .bind("running").bind(request.to_string()).bind(Utc::now().to_rfc3339())
            .execute(&self.pool).await
            .map_err(|e| ControlPlaneError::new(500, "database", e.to_string()))?;
        Ok(id)
    }

    pub async fn finish_execution(
        &self,
        id: &str,
        response: &serde_json::Value,
    ) -> Result<(), ControlPlaneError> {
        sqlx::query("UPDATE executions SET status = ?, response = ? WHERE id = ?")
            .bind(
                if response.get("exit_code").and_then(|v| v.as_i64()) == Some(0) {
                    "succeeded"
                } else {
                    "failed"
                },
            )
            .bind(response.to_string())
            .bind(id)
            .execute(&self.pool)
            .await
            .map_err(|e| ControlPlaneError::new(500, "database", e.to_string()))?;
        Ok(())
    }

    pub async fn record_lifecycle_event(
        &self,
        organization_id: &str,
        sandbox_id: &str,
        event: &str,
        details: &serde_json::Value,
    ) -> Result<(), ControlPlaneError> {
        sqlx::query("INSERT INTO lifecycle_events (organization_id, sandbox_id, event, details, created_at) VALUES (?, ?, ?, ?, ?)")
            .bind(organization_id).bind(sandbox_id).bind(event).bind(details.to_string()).bind(Utc::now().to_rfc3339())
            .execute(&self.pool).await
            .map_err(|e| ControlPlaneError::new(500, "database", e.to_string()))?;
        Ok(())
    }

    pub async fn record_agent_usage(
        &self,
        organization_id: &str,
        sandbox_id: Option<&str>,
        document: &serde_json::Value,
    ) -> Result<(), ControlPlaneError> {
        sqlx::query("INSERT INTO agent_usage (organization_id, sandbox_id, document, created_at) VALUES (?, ?, ?, ?)")
            .bind(organization_id).bind(sandbox_id).bind(document.to_string()).bind(Utc::now().to_rfc3339())
            .execute(&self.pool).await
            .map_err(|e| ControlPlaneError::new(500, "database", e.to_string()))?;
        Ok(())
    }

    pub async fn insert_quarantine(
        &self,
        organization_id: &str,
        backend: &str,
        provider_resource_id: &str,
        details: &serde_json::Value,
    ) -> Result<String, ControlPlaneError> {
        let id = Uuid::new_v4().to_string();
        sqlx::query("INSERT INTO quarantine (id, organization_id, backend, provider_resource_id, state, details, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)")
            .bind(&id).bind(organization_id).bind(backend).bind(provider_resource_id)
            .bind("quarantined").bind(details.to_string()).bind(Utc::now().to_rfc3339())
            .execute(&self.pool).await
            .map_err(|e| ControlPlaneError::new(500, "database", e.to_string()))?;
        Ok(id)
    }

    pub async fn list_quarantine(
        &self,
        organization_id: &str,
    ) -> Result<Vec<serde_json::Value>, ControlPlaneError> {
        let rows = sqlx::query("SELECT id, backend, provider_resource_id, state, details, created_at FROM quarantine WHERE organization_id = ?")
            .bind(organization_id).fetch_all(&self.pool).await
            .map_err(|e| ControlPlaneError::new(500, "database", e.to_string()))?;
        Ok(rows.into_iter().map(|row| serde_json::json!({
            "id": row.get::<String, _>("id"),
            "backend": row.get::<String, _>("backend"),
            "provider_resource_id": row.get::<String, _>("provider_resource_id"),
            "state": row.get::<String, _>("state"),
            "details": serde_json::from_str::<serde_json::Value>(row.get::<String, _>("details").as_str()).unwrap_or_default(),
            "created_at": row.get::<String, _>("created_at"),
        })).collect())
    }

    pub async fn resolve_quarantine(
        &self,
        organization_id: &str,
        id: &str,
    ) -> Result<bool, ControlPlaneError> {
        let result = sqlx::query("DELETE FROM quarantine WHERE organization_id = ? AND id = ?")
            .bind(organization_id)
            .bind(id)
            .execute(&self.pool)
            .await
            .map_err(|e| ControlPlaneError::new(500, "database", e.to_string()))?;
        Ok(result.rows_affected() > 0)
    }
}

fn json_string(row: &sqlx::sqlite::SqliteRow, column: &str) -> serde_json::Value {
    serde_json::from_str(row.get::<String, _>(column).as_str()).unwrap_or(serde_json::Value::Null)
}

fn row_to_sandbox(row: sqlx::sqlite::SqliteRow) -> SandboxRecord {
    SandboxRecord {
        id: row.get("id"),
        organization_id: row.get("organization_id"),
        backend: row.get("backend"),
        status: row.get("status"),
        config: json_string(&row, "config"),
        created_at: row.get("created_at"),
        destroyed_at: row.get("destroyed_at"),
        error: row.get("error"),
        attempt_count: row.get("attempt_count"),
        latest_error: row
            .get::<Option<String>, _>("latest_error")
            .and_then(|s| serde_json::from_str(&s).ok()),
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
        provider_missing: row.get::<i32, _>("provider_missing") != 0,
        creator_api_key_id: row.get("creator_api_key_id"),
        creator_api_key_name: row.get("creator_api_key_name"),
        version: row.get("version"),
        expires_at: row.get("expires_at"),
        terminated_by_api_key_id: row.get("terminated_by_api_key_id"),
        terminated_by_api_key_name: row.get("terminated_by_api_key_name"),
        termination_reason: row.get("termination_reason"),
        last_activity_at: row.get("last_activity_at"),
        idle_timeout_secs: row.get("idle_timeout_secs"),
        labels: serde_json::from_str(row.get::<String, _>("labels").as_str()).unwrap_or_default(),
        provider_uid: row.get("provider_uid"),
        desired_state: row.get("desired_state"),
        observed_state: row.get("observed_state"),
        incarnation_id: row.get("incarnation_id"),
        resource_hold: row.get::<i32, _>("resource_hold") != 0,
    }
}

fn apply_patch(record: &mut SandboxRecord, key: &str, value: &serde_json::Value) {
    match key {
        "status" => record.status = value.as_str().unwrap_or(&record.status).to_string(),
        "destroyed_at" => record.destroyed_at = value.as_str().map(String::from),
        "error" => record.error = value.as_str().map(String::from),
        "cleanup_status" => record.cleanup_status = value.as_str().map(String::from),
        "provider_resource_id" => record.provider_resource_id = value.as_str().map(String::from),
        "running_at" => record.running_at = value.as_str().map(String::from),
        "terminated_at" => record.terminated_at = value.as_str().map(String::from),
        "failed_at" => record.failed_at = value.as_str().map(String::from),
        "last_provider_observed_at" => {
            record.last_provider_observed_at = value.as_str().map(String::from)
        }
        "cost_state" => {
            record.cost_state = value.as_str().unwrap_or(&record.cost_state).to_string()
        }
        "provider_missing" => record.provider_missing = value.as_bool().unwrap_or(false),
        "expires_at" => record.expires_at = value.as_str().map(String::from),
        "termination_reason" => record.termination_reason = value.as_str().map(String::from),
        "last_activity_at" => record.last_activity_at = value.as_str().map(String::from),
        "observed_state" => record.observed_state = value.as_str().map(String::from),
        "desired_state" => {
            record.desired_state = value.as_str().unwrap_or(&record.desired_state).to_string()
        }
        "resource_hold" => record.resource_hold = value.as_bool().unwrap_or(false),
        "incarnation_id" => record.incarnation_id = value.as_str().map(String::from),
        "labels" => {
            if let Ok(labels) = serde_json::from_value(value.clone()) {
                record.labels = labels;
            }
        }
        _ => {}
    }
}
