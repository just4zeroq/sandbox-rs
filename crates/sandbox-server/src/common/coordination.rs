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

/// PostgreSQL-backed coordinator for multi-replica deployments.
///
/// The lease row is the lock: a `RETURNING` upsert decides whether this call
/// owns the name, and the sequence hands out strictly increasing fencing
/// tokens even across restarts.
pub struct PostgresLeaseCoordinator {
    pool: sqlx::PgPool,
}

const POSTGRES_LEASE_JOURNAL: &str = "coordination_schema_migrations";

const POSTGRES_LEASE_MIGRATIONS: &[crate::common::postgres::Migration] = &[
    crate::common::postgres::Migration {
        version: 1,
        statements: &["CREATE TABLE IF NOT EXISTS service_leases (
                name TEXT PRIMARY KEY,
                owner_id TEXT NOT NULL,
                fencing_token BIGINT NOT NULL,
                expires_at DOUBLE PRECISION NOT NULL,
                updated_at DOUBLE PRECISION NOT NULL
            )"],
    },
    crate::common::postgres::Migration {
        version: 2,
        statements: &[
            "CREATE SEQUENCE IF NOT EXISTS service_leases_token_seq \
             START WITH 1 INCREMENT BY 1",
            "SELECT setval(
                'service_leases_token_seq',
                GREATEST(
                    (SELECT COALESCE(MAX(fencing_token), 0) FROM service_leases),
                    1
                ),
                (SELECT COUNT(*) > 0 FROM service_leases)
            )",
        ],
    },
];

impl PostgresLeaseCoordinator {
    pub async fn new(
        pool: sqlx::PgPool,
    ) -> std::result::Result<Self, crate::common::postgres::PostgresError> {
        crate::common::postgres::apply_migrations(
            &pool,
            POSTGRES_LEASE_JOURNAL,
            POSTGRES_LEASE_MIGRATIONS,
            None,
            "",
        )
        .await?;
        Ok(Self { pool })
    }
}

fn epoch_seconds() -> f64 {
    Utc::now().timestamp_micros() as f64 / 1_000_000.0
}

fn postgres_error(error: sqlx::Error) -> ControlPlaneError {
    ControlPlaneError::new(500, "database", error.to_string())
}

fn postgres_lease(row: &sqlx::postgres::PgRow) -> Lease {
    let expires_at: f64 = row.get("expires_at");
    Lease {
        name: row.get("name"),
        owner_id: row.get("owner_id"),
        fencing_token: row.get("fencing_token"),
        expires_at: chrono::DateTime::from_timestamp_micros(
            (expires_at * 1_000_000.0).round() as i64
        )
        .unwrap_or_else(Utc::now),
    }
}

#[async_trait]
impl LeaseCoordinator for PostgresLeaseCoordinator {
    async fn try_acquire(
        &self,
        name: &str,
        owner_id: &str,
        ttl_secs: u64,
    ) -> Result<Option<Lease>, ControlPlaneError> {
        validate(name, owner_id, ttl_secs)?;
        let now = epoch_seconds();
        let expires_at = now + ttl_secs as f64;
        let row = sqlx::query(
            "INSERT INTO service_leases
             (name, owner_id, fencing_token, expires_at, updated_at)
             VALUES ($1, $2, nextval('service_leases_token_seq'), $3, $4)
             ON CONFLICT (name) DO UPDATE SET
                 owner_id = EXCLUDED.owner_id,
                 fencing_token = GREATEST(
                     EXCLUDED.fencing_token, service_leases.fencing_token + 1
                 ),
                 expires_at = EXCLUDED.expires_at,
                 updated_at = EXCLUDED.updated_at
             WHERE service_leases.owner_id = ''
                OR service_leases.expires_at <= $4
                OR service_leases.owner_id = $2
             RETURNING name, owner_id, fencing_token, expires_at",
        )
        .bind(name)
        .bind(owner_id)
        .bind(expires_at)
        .bind(now)
        .fetch_optional(&self.pool)
        .await
        .map_err(postgres_error)?;
        Ok(row.as_ref().map(postgres_lease))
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
        let now = epoch_seconds();
        let row = sqlx::query(
            "UPDATE service_leases
             SET expires_at = $1, updated_at = $2
             WHERE name = $3 AND owner_id = $4
               AND fencing_token = $5 AND expires_at > $2
             RETURNING name, owner_id, fencing_token, expires_at",
        )
        .bind(now + ttl_secs as f64)
        .bind(now)
        .bind(name)
        .bind(owner_id)
        .bind(fencing_token)
        .fetch_optional(&self.pool)
        .await
        .map_err(postgres_error)?;
        Ok(row.as_ref().map(postgres_lease))
    }

    async fn release(
        &self,
        name: &str,
        owner_id: &str,
        fencing_token: i64,
    ) -> Result<bool, ControlPlaneError> {
        let result = sqlx::query(
            "UPDATE service_leases
             SET owner_id = '', expires_at = 0.0, updated_at = $1
             WHERE name = $2 AND owner_id = $3 AND fencing_token = $4",
        )
        .bind(epoch_seconds())
        .bind(name)
        .bind(owner_id)
        .bind(fencing_token)
        .execute(&self.pool)
        .await
        .map_err(postgres_error)?;
        Ok(result.rows_affected() > 0)
    }

    async fn current(&self, name: &str) -> Result<Option<Lease>, ControlPlaneError> {
        let row = sqlx::query(
            "SELECT name, owner_id, fencing_token, expires_at
             FROM service_leases
             WHERE name = $1 AND owner_id != '' AND expires_at > $2",
        )
        .bind(name)
        .bind(epoch_seconds())
        .fetch_optional(&self.pool)
        .await
        .map_err(postgres_error)?;
        Ok(row.as_ref().map(postgres_lease))
    }
}

#[cfg(test)]
mod postgres_tests {
    use super::*;
    use crate::common::postgres::test_support::{TestDatabase, test_database};

    async fn coordinator() -> Option<(PostgresLeaseCoordinator, TestDatabase)> {
        let database = test_database().await?;
        let coordinator = PostgresLeaseCoordinator::new(database.pool.clone())
            .await
            .expect("coordinator");
        Some((coordinator, database))
    }

    #[tokio::test]
    #[ignore = "needs SANDBOX_TEST_DATABASE_URL pointing at a disposable database"]
    async fn a_lease_is_exclusive_and_renews_with_its_token() {
        let Some((coordinator, _guard)) = coordinator().await else {
            return;
        };
        let lease = coordinator
            .try_acquire("watchdog", "owner-1", 60)
            .await
            .expect("acquire")
            .expect("free lease");
        assert_eq!(lease.owner_id, "owner-1");
        assert!(lease.fencing_token > 0);
        // Another owner cannot take it while it is live.
        assert!(
            coordinator
                .try_acquire("watchdog", "owner-2", 60)
                .await
                .expect("second acquire")
                .is_none()
        );
        // A stale token cannot renew or release it.
        assert!(
            coordinator
                .renew("watchdog", "owner-1", lease.fencing_token + 1, 60)
                .await
                .expect("stale renew")
                .is_none()
        );
        assert!(
            !coordinator
                .release("watchdog", "owner-2", lease.fencing_token)
                .await
                .expect("stale release")
        );
        let renewed = coordinator
            .renew("watchdog", "owner-1", lease.fencing_token, 60)
            .await
            .expect("renew")
            .expect("active lease");
        assert_eq!(renewed.fencing_token, lease.fencing_token);
        assert!(renewed.expires_at > lease.expires_at);
        let current = coordinator
            .current("watchdog")
            .await
            .expect("current")
            .expect("live lease");
        assert_eq!(current.owner_id, "owner-1");
        assert!(
            coordinator
                .release("watchdog", "owner-1", lease.fencing_token)
                .await
                .expect("release")
        );
        assert!(
            coordinator
                .current("watchdog")
                .await
                .expect("current")
                .is_none()
        );
    }

    #[tokio::test]
    #[ignore = "needs SANDBOX_TEST_DATABASE_URL pointing at a disposable database"]
    async fn fencing_tokens_never_go_backwards() {
        let Some((coordinator, _guard)) = coordinator().await else {
            return;
        };
        let mut last = 0;
        for owner in ["a", "b", "c"] {
            let lease = coordinator
                .try_acquire("watchdog", owner, 60)
                .await
                .expect("acquire")
                .expect("free lease");
            assert!(lease.fencing_token > last);
            last = lease.fencing_token;
            coordinator
                .release("watchdog", owner, lease.fencing_token)
                .await
                .expect("release");
        }
        // The sequence is what hands out tokens, so a re-acquire by a new owner
        // cannot reuse one that an older owner held.
        let again = coordinator
            .try_acquire("watchdog", "d", 60)
            .await
            .expect("acquire")
            .expect("free lease");
        assert!(again.fencing_token > last);
    }
}
