//! Fenced lease coordination.

use std::collections::BTreeMap;
use std::sync::Mutex;
use std::time::Duration;

use async_trait::async_trait;
use chrono::Utc;
use sqlx::{Row, SqlitePool};

use crate::authority::errors::ControlPlaneError;

#[derive(Debug, Clone)]
pub struct Lease {
    pub name: String,
    pub owner_id: String,
    pub fencing_token: i64,
    pub expires_at: chrono::DateTime<Utc>,
}

#[async_trait]
pub trait LeaseCoordinator: Send + Sync {
    async fn try_acquire(
        &self,
        name: &str,
        owner_id: &str,
        ttl_secs: u64,
    ) -> Result<Option<Lease>, ControlPlaneError>;
    async fn renew(
        &self,
        name: &str,
        owner_id: &str,
        fencing_token: i64,
        ttl_secs: u64,
    ) -> Result<Option<Lease>, ControlPlaneError>;
    async fn release(
        &self,
        name: &str,
        owner_id: &str,
        fencing_token: i64,
    ) -> Result<bool, ControlPlaneError>;
    async fn current(&self, name: &str) -> Result<Option<Lease>, ControlPlaneError>;
}

fn validate(name: &str, owner: &str, ttl: u64) -> Result<(), ControlPlaneError> {
    if name.trim().is_empty() {
        return Err(ControlPlaneError::new(
            400,
            "invalid_argument",
            "Lease name must be non-empty",
        ));
    }
    if owner.trim().is_empty() {
        return Err(ControlPlaneError::new(
            400,
            "invalid_argument",
            "Owner id must be non-empty",
        ));
    }
    if ttl == 0 {
        return Err(ControlPlaneError::new(
            400,
            "invalid_argument",
            "Lease ttl must be positive",
        ));
    }
    Ok(())
}

#[derive(Default)]
pub struct LocalLeaseCoordinator {
    leases: Mutex<BTreeMap<String, Lease>>,
    counter: Mutex<i64>,
}

impl LocalLeaseCoordinator {
    pub fn new() -> Self {
        Self::default()
    }

    fn next_token(&self) -> i64 {
        let mut guard = self.counter.lock().unwrap();
        *guard += 1;
        *guard
    }
}

#[async_trait]
impl LeaseCoordinator for LocalLeaseCoordinator {
    async fn try_acquire(
        &self,
        name: &str,
        owner_id: &str,
        ttl_secs: u64,
    ) -> Result<Option<Lease>, ControlPlaneError> {
        validate(name, owner_id, ttl_secs)?;
        let mut guard = self.leases.lock().unwrap();
        if let Some(existing) = guard.get(name) {
            if existing.expires_at > Utc::now() {
                return Ok(None);
            }
        }
        let lease = Lease {
            name: name.to_string(),
            owner_id: owner_id.to_string(),
            fencing_token: self.next_token(),
            expires_at: Utc::now() + chrono::Duration::seconds(ttl_secs as i64),
        };
        guard.insert(name.to_string(), lease.clone());
        Ok(Some(lease))
    }

    async fn renew(
        &self,
        name: &str,
        owner_id: &str,
        fencing_token: i64,
        ttl_secs: u64,
    ) -> Result<Option<Lease>, ControlPlaneError> {
        validate(name, owner_id, ttl_secs)?;
        if fencing_token <= 0 {
            return Err(ControlPlaneError::new(
                400,
                "invalid_argument",
                "Fencing token must be positive",
            ));
        }
        let mut guard = self.leases.lock().unwrap();
        let lease = guard.get_mut(name);
        match lease {
            Some(lease)
                if lease.owner_id == owner_id
                    && lease.fencing_token == fencing_token
                    && lease.expires_at > Utc::now() =>
            {
                lease.expires_at = Utc::now() + chrono::Duration::seconds(ttl_secs as i64);
                Ok(Some(lease.clone()))
            }
            _ => Ok(None),
        }
    }

    async fn release(
        &self,
        name: &str,
        owner_id: &str,
        fencing_token: i64,
    ) -> Result<bool, ControlPlaneError> {
        let mut guard = self.leases.lock().unwrap();
        let matches = guard
            .get(name)
            .is_some_and(|l| l.owner_id == owner_id && l.fencing_token == fencing_token);
        if matches {
            guard.remove(name);
        }
        Ok(matches)
    }

    async fn current(&self, name: &str) -> Result<Option<Lease>, ControlPlaneError> {
        Ok(self
            .leases
            .lock()
            .unwrap()
            .get(name)
            .filter(|l| l.expires_at > Utc::now())
            .cloned())
    }
}

pub struct SQLiteLeaseCoordinator {
    pool: SqlitePool,
}

impl SQLiteLeaseCoordinator {
    pub fn new(pool: SqlitePool) -> Self {
        Self { pool }
    }

    pub async fn initialize(&self) -> Result<(), ControlPlaneError> {
        sqlx::query(
            "CREATE TABLE IF NOT EXISTS leases (
                name TEXT PRIMARY KEY,
                owner_id TEXT NOT NULL,
                fencing_token INTEGER NOT NULL,
                expires_at TEXT NOT NULL
            )",
        )
        .execute(&self.pool)
        .await
        .map_err(|e| ControlPlaneError::new(500, "database", e.to_string()))?;
        Ok(())
    }
}

fn row_to_lease(row: sqlx::sqlite::SqliteRow) -> Lease {
    Lease {
        name: row.get("name"),
        owner_id: row.get("owner_id"),
        fencing_token: row.get("fencing_token"),
        expires_at: chrono::DateTime::parse_from_rfc3339(
            row.get::<String, _>("expires_at").as_str(),
        )
        .map(|d| d.with_timezone(&Utc))
        .unwrap_or_else(|_| Utc::now()),
    }
}

#[async_trait]
impl LeaseCoordinator for SQLiteLeaseCoordinator {
    async fn try_acquire(
        &self,
        name: &str,
        owner_id: &str,
        ttl_secs: u64,
    ) -> Result<Option<Lease>, ControlPlaneError> {
        validate(name, owner_id, ttl_secs)?;
        let now = Utc::now().to_rfc3339();
        sqlx::query("DELETE FROM leases WHERE name = ? AND expires_at <= ?")
            .bind(name)
            .bind(&now)
            .execute(&self.pool)
            .await
            .map_err(|e| ControlPlaneError::new(500, "database", e.to_string()))?;
        let existing = sqlx::query("SELECT fencing_token FROM leases WHERE name = ?")
            .bind(name)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| ControlPlaneError::new(500, "database", e.to_string()))?;
        if existing.is_some() {
            return Ok(None);
        }
        let token: i64 = sqlx::query("SELECT COALESCE(MAX(fencing_token), 0) + 1 FROM leases")
            .fetch_one(&self.pool)
            .await
            .map_err(|e| ControlPlaneError::new(500, "database", e.to_string()))?
            .get(0);
        let expires = (Utc::now() + chrono::Duration::seconds(ttl_secs as i64)).to_rfc3339();
        sqlx::query("INSERT OR REPLACE INTO leases (name, owner_id, fencing_token, expires_at) VALUES (?, ?, ?, ?)")
            .bind(name).bind(owner_id).bind(token).bind(&expires)
            .execute(&self.pool).await
            .map_err(|e| ControlPlaneError::new(500, "database", e.to_string()))?;
        Ok(Some(Lease {
            name: name.to_string(),
            owner_id: owner_id.to_string(),
            fencing_token: token,
            expires_at: Utc::now() + chrono::Duration::seconds(ttl_secs as i64),
        }))
    }

    async fn renew(
        &self,
        name: &str,
        owner_id: &str,
        fencing_token: i64,
        ttl_secs: u64,
    ) -> Result<Option<Lease>, ControlPlaneError> {
        validate(name, owner_id, ttl_secs)?;
        let now = Utc::now().to_rfc3339();
        let expires = (Utc::now() + chrono::Duration::seconds(ttl_secs as i64)).to_rfc3339();
        let result = sqlx::query(
            "UPDATE leases SET expires_at = ? WHERE name = ? AND owner_id = ? AND fencing_token = ? AND expires_at > ?",
        )
        .bind(&expires).bind(name).bind(owner_id).bind(fencing_token).bind(&now)
        .execute(&self.pool).await
        .map_err(|e| ControlPlaneError::new(500, "database", e.to_string()))?;
        if result.rows_affected() == 0 {
            return Ok(None);
        }
        self.current(name).await
    }

    async fn release(
        &self,
        name: &str,
        owner_id: &str,
        fencing_token: i64,
    ) -> Result<bool, ControlPlaneError> {
        let result =
            sqlx::query("DELETE FROM leases WHERE name = ? AND owner_id = ? AND fencing_token = ?")
                .bind(name)
                .bind(owner_id)
                .bind(fencing_token)
                .execute(&self.pool)
                .await
                .map_err(|e| ControlPlaneError::new(500, "database", e.to_string()))?;
        Ok(result.rows_affected() > 0)
    }

    async fn current(&self, name: &str) -> Result<Option<Lease>, ControlPlaneError> {
        let row = sqlx::query("SELECT name, owner_id, fencing_token, expires_at FROM leases WHERE name = ? AND expires_at > ?")
            .bind(name).bind(Utc::now().to_rfc3339())
            .fetch_optional(&self.pool).await
            .map_err(|e| ControlPlaneError::new(500, "database", e.to_string()))?;
        Ok(row.map(row_to_lease))
    }
}

pub fn lease_ttl_from_env() -> Duration {
    let secs = std::env::var("SANDBOX_LEASE_TTL_SECS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(60);
    Duration::from_secs(secs)
}
