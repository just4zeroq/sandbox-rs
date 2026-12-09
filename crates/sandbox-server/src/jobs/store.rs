//! SQLite store for hosted jobs.

use sqlx::{Row, SqlitePool};
use uuid::Uuid;

use crate::authority::errors::ControlPlaneError;
use crate::jobs::models::JobRecord;

#[derive(Clone)]
pub struct JobStore {
    pub pool: SqlitePool,
}

impl JobStore {
    pub fn new(pool: SqlitePool) -> Self {
        Self { pool }
    }

    pub async fn migrate(&self) -> Result<(), ControlPlaneError> {
        sqlx::query(
            "CREATE TABLE IF NOT EXISTS jobs (
                job_id TEXT PRIMARY KEY,
                organization_id TEXT NOT NULL,
                backend TEXT NOT NULL,
                state TEXT NOT NULL,
                document TEXT NOT NULL,
                idempotency_key TEXT,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )",
        )
        .execute(&self.pool)
        .await
        .map_err(|e| ControlPlaneError::new(500, "database", e.to_string()))?;
        sqlx::query("CREATE UNIQUE INDEX IF NOT EXISTS idx_jobs_idempotency ON jobs(organization_id, idempotency_key) WHERE idempotency_key IS NOT NULL")
            .execute(&self.pool).await
            .map_err(|e| ControlPlaneError::new(500, "database", e.to_string()))?;
        sqlx::query(
            "CREATE TABLE IF NOT EXISTS job_logs (
                job_id TEXT NOT NULL,
                organization_id TEXT NOT NULL,
                line_no INTEGER NOT NULL,
                text TEXT NOT NULL
            )",
        )
        .execute(&self.pool)
        .await
        .map_err(|e| ControlPlaneError::new(500, "database", e.to_string()))?;
        Ok(())
    }

    pub async fn insert(&self, job: &JobRecord) -> Result<(), ControlPlaneError> {
        sqlx::query(
            "INSERT INTO jobs (job_id, organization_id, backend, state, document, idempotency_key, created_at, updated_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(&job.job_id)
        .bind(&job.organization_id)
        .bind(&job.backend)
        .bind(job.state.as_str())
        .bind(serde_json::to_string(job).unwrap_or_default())
        .bind(&job.idempotency_key)
        .bind(&job.created_at)
        .bind(&job.updated_at)
        .execute(&self.pool)
        .await
        .map_err(|e| {
            if e.to_string().contains("UNIQUE") {
                ControlPlaneError::new(409, "idempotency_conflict", "Idempotency key already used")
            } else {
                ControlPlaneError::new(500, "database", e.to_string())
            }
        })?;
        Ok(())
    }

    pub async fn get(
        &self,
        organization_id: &str,
        job_id: &str,
    ) -> Result<Option<JobRecord>, ControlPlaneError> {
        let row = sqlx::query("SELECT document FROM jobs WHERE organization_id = ? AND job_id = ?")
            .bind(organization_id)
            .bind(job_id)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| ControlPlaneError::new(500, "database", e.to_string()))?;
        Ok(
            row.and_then(|row| {
                serde_json::from_str(row.get::<String, _>("document").as_str()).ok()
            }),
        )
    }

    pub async fn find_by_idempotency(
        &self,
        organization_id: &str,
        key: &str,
    ) -> Result<Option<JobRecord>, ControlPlaneError> {
        let row = sqlx::query(
            "SELECT document FROM jobs WHERE organization_id = ? AND idempotency_key = ?",
        )
        .bind(organization_id)
        .bind(key)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| ControlPlaneError::new(500, "database", e.to_string()))?;
        Ok(
            row.and_then(|row| {
                serde_json::from_str(row.get::<String, _>("document").as_str()).ok()
            }),
        )
    }

    pub async fn update(
        &self,
        organization_id: &str,
        job_id: &str,
        job: &JobRecord,
    ) -> Result<(), ControlPlaneError> {
        sqlx::query(
            "UPDATE jobs SET state = ?, document = ?, updated_at = ? WHERE organization_id = ? AND job_id = ?",
        )
        .bind(job.state.as_str())
        .bind(serde_json::to_string(job).unwrap_or_default())
        .bind(&job.updated_at)
        .bind(organization_id)
        .bind(job_id)
        .execute(&self.pool)
        .await
        .map_err(|e| ControlPlaneError::new(500, "database", e.to_string()))?;
        Ok(())
    }

    pub async fn list(
        &self,
        organization_id: &str,
        limit: i32,
    ) -> Result<Vec<JobRecord>, ControlPlaneError> {
        let rows = sqlx::query(
            "SELECT document FROM jobs WHERE organization_id = ? ORDER BY created_at DESC LIMIT ?",
        )
        .bind(organization_id)
        .bind(limit as i64)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| ControlPlaneError::new(500, "database", e.to_string()))?;
        Ok(rows
            .into_iter()
            .filter_map(|row| serde_json::from_str(row.get::<String, _>("document").as_str()).ok())
            .collect())
    }

    pub async fn append_logs(
        &self,
        organization_id: &str,
        job_id: &str,
        text: &str,
    ) -> Result<(), ControlPlaneError> {
        for (index, line) in text.lines().enumerate() {
            sqlx::query(
                "INSERT INTO job_logs (job_id, organization_id, line_no, text) VALUES (?, ?, ?, ?)",
            )
            .bind(job_id)
            .bind(organization_id)
            .bind(index as i64)
            .bind(line)
            .execute(&self.pool)
            .await
            .map_err(|e| ControlPlaneError::new(500, "database", e.to_string()))?;
        }
        Ok(())
    }

    pub async fn logs(
        &self,
        organization_id: &str,
        job_id: &str,
        tail: i32,
    ) -> Result<String, ControlPlaneError> {
        let rows = sqlx::query("SELECT text FROM job_logs WHERE organization_id = ? AND job_id = ? ORDER BY line_no DESC LIMIT ?")
            .bind(organization_id).bind(job_id).bind(tail as i64)
            .fetch_all(&self.pool).await
            .map_err(|e| ControlPlaneError::new(500, "database", e.to_string()))?;
        let mut lines: Vec<String> = rows.into_iter().map(|row| row.get("text")).collect();
        lines.reverse();
        Ok(lines.join("\n"))
    }

    pub async fn new_job_id() -> String {
        Uuid::new_v4().to_string()
    }
}
