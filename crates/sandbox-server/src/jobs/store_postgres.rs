//! PostgreSQL hosted-job repository, safe for several service instances.
//!
//! The caller supplies a pool for the database that owns the `organizations`
//! table and the same server-secret HMAC function every instance uses. The
//! transitions are the shared ones from `store`; only the SQL differs.
//! Connections are expected at the default READ COMMITTED level.

use std::sync::Arc;

use async_trait::async_trait;
use serde_json::Value;
use sqlx::PgPool;
use sqlx::postgres::PgRow;
use sqlx::{Row, postgres::PgQueryResult};
use uuid::Uuid;

use crate::authority::errors::ControlPlaneError;
use crate::common::postgres::{Migration, apply_migrations};

use super::interfaces::{Cursor, JobRepository};
use super::models::{HostedJob, JobBinding, JobPhase, JobPlacement, ObservationConfidence};
use super::store::{
    DigestFn, HostedJobTransitions, JobValue, canonical, digest_value, validate_list_args,
};

const JOURNAL: &str = "hosted_jobs_schema_migrations";

const MIGRATIONS: &[Migration] = &[
    Migration {
        version: 1,
        statements: &["CREATE TABLE hosted_jobs (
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
            version BIGINT NOT NULL DEFAULT 1,
            uid TEXT,
            state TEXT,
            confidence TEXT NOT NULL DEFAULT 'unobserved',
            cancel_requested INTEGER NOT NULL DEFAULT 0,
            terminal_result TEXT,
            error_code TEXT,
            lease_token TEXT,
            lease_until DOUBLE PRECISION,
            submit_deadline DOUBLE PRECISION,
            UNIQUE(organization_id, operation, key_digest),
            UNIQUE(backend, account, resource_name)
        )"],
    },
    Migration {
        version: 2,
        statements: &["ALTER TABLE hosted_jobs ADD COLUMN region TEXT"],
    },
    Migration {
        version: 3,
        statements: &[
            "ALTER TABLE hosted_jobs ADD COLUMN deadline DOUBLE PRECISION",
            "ALTER TABLE hosted_jobs ADD COLUMN checked_at DOUBLE PRECISION",
            // The sweeper's scan stays proportional to unfinished jobs.
            "CREATE INDEX hosted_jobs_unfinished ON hosted_jobs(checked_at) \
             WHERE phase IN ('submitting','uncertain','active')",
        ],
    },
    Migration {
        version: 4,
        statements: &[
            "ALTER TABLE hosted_jobs \
             ADD COLUMN created_at DOUBLE PRECISION NOT NULL DEFAULT 0",
            "CREATE INDEX hosted_jobs_org_created \
             ON hosted_jobs(organization_id, created_at DESC, id DESC)",
        ],
    },
];

/// Pick one due job, oldest check first. Parameters: now, stale_before, now.
const STALE_JOB: &str = "SELECT id FROM hosted_jobs \
    WHERE phase IN ('submitting','uncertain','active') \
    AND (lease_until IS NULL OR lease_until <= $4) \
    AND (COALESCE(checked_at, 0) < $5 \
    OR (deadline <= $6 AND cancel_requested = 0)) \
    ORDER BY COALESCE(checked_at, 0), id LIMIT 1 FOR UPDATE SKIP LOCKED";

pub struct PostgresHostedJobRepository {
    pool: PgPool,
    hmac: DigestFn,
}

impl PostgresHostedJobRepository {
    pub async fn new(pool: PgPool, hmac: DigestFn) -> Result<Self, ControlPlaneError> {
        apply_migrations(
            &pool,
            JOURNAL,
            MIGRATIONS,
            Some("organizations"),
            "Hosted jobs require the organization authority database",
        )
        .await
        .map_err(|error| ControlPlaneError::new(500, "database", error.to_string()))?;
        Ok(Self { pool, hmac })
    }

    fn decode(row: &PgRow) -> Result<HostedJob, ControlPlaneError> {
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
            version: row.get::<i64, _>("version") as i32,
            fingerprint: row.get("fingerprint"),
            uid: row.get("uid"),
            state: row.get("state"),
            confidence,
            cancel_requested: row.get::<i32, _>("cancel_requested") != 0,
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

fn conflict(message: &str) -> ControlPlaneError {
    ControlPlaneError::new(409, "conflict", message)
}

#[async_trait]
impl HostedJobTransitions for PostgresHostedJobRepository {
    /// Fence version, lease, UID and the whole binding in one statement.
    ///
    /// A concurrent writer of the same row waits here and then rechecks the
    /// predicate, so at most one of two racing updates applies.
    async fn update(
        &self,
        record: &HostedJob,
        changes: Vec<(&'static str, JobValue)>,
    ) -> Result<bool, ControlPlaneError> {
        let mut assignments = Vec::with_capacity(changes.len());
        for (index, (key, _)) in changes.iter().enumerate() {
            if !key
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte == b'_')
                || key.is_empty()
            {
                return Err(ControlPlaneError::new(
                    500,
                    "invalid_column",
                    format!("not a hosted_jobs column name: {key:?}"),
                ));
            }
            assignments.push(format!("{key}=${}", index + 1));
        }
        let offset = changes.len();
        let sql = format!(
            "UPDATE hosted_jobs SET {}, version=version+1 \
             WHERE id=${} AND organization_id=${} AND version=${} \
             AND uid IS NOT DISTINCT FROM ${} \
             AND lease_token IS NOT DISTINCT FROM ${} \
             AND binding_json=${} AND resource_name=${} \
             AND phase=${} AND phase != 'terminal'",
            assignments.join(", "),
            offset + 1,
            offset + 2,
            offset + 3,
            offset + 4,
            offset + 5,
            offset + 6,
            offset + 7,
            offset + 8,
        );
        let mut query = sqlx::query(&sql);
        for (_, value) in &changes {
            query = match value {
                JobValue::Int(value) => query.bind(*value),
                JobValue::Real(value) => query.bind(*value),
                JobValue::Text(value) => query.bind(value.clone()),
            };
        }
        let result: PgQueryResult = query
            .bind(&record.id)
            .bind(&record.organization_id)
            .bind(record.version as i64)
            .bind(record.uid.clone())
            .bind(record.lease_token.clone())
            .bind(canonical(&Value::Object(
                record.binding.to_dict().into_iter().collect(),
            )))
            .bind(&record.resource_name)
            .bind(record.phase.as_str())
            .execute(&self.pool)
            .await
            .map_err(db_error)?;
        Ok(result.rows_affected() == 1)
    }
}

#[async_trait]
impl JobRepository for PostgresHostedJobRepository {
    fn digest(&self, domain: &str, value: &Value) -> Result<String, ControlPlaneError> {
        digest_value(&self.hmac, domain, value)
    }

    async fn get(
        &self,
        organization_id: &str,
        job_id: &str,
    ) -> Result<HostedJob, ControlPlaneError> {
        let row = sqlx::query("SELECT * FROM hosted_jobs WHERE organization_id=$1 AND id=$2")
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
            "SELECT * FROM hosted_jobs WHERE organization_id=$1 \
             AND operation='submit' AND key_digest=$2",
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
        let (phase, state, backend, limit, keyset) =
            validate_list_args(phase, state, backend, limit, cursor)
                .map_err(|message| ControlPlaneError::new(422, "invalid_list", message))?;
        let mut clauses = vec!["organization_id=$1".to_string()];
        let mut index = 2;
        if phase.is_some() {
            clauses.push(format!("phase=${index}"));
            index += 1;
        }
        if state.is_some() {
            clauses.push(format!("state=${index}"));
            index += 1;
        }
        if backend.is_some() {
            clauses.push(format!("backend=${index}"));
            index += 1;
        }
        if keyset.is_some() {
            clauses.push(format!(
                "(created_at < ${index} OR (created_at = ${} AND id < ${}))",
                index + 1,
                index + 2
            ));
            index += 3;
        }
        let sql = format!(
            "SELECT * FROM hosted_jobs WHERE {} ORDER BY created_at DESC, id DESC LIMIT ${index}",
            clauses.join(" AND ")
        );
        let mut query = sqlx::query(&sql).bind(organization_id);
        if let Some(phase) = phase {
            query = query.bind(phase);
        }
        if let Some(state) = state {
            query = query.bind(state);
        }
        if let Some(backend) = backend {
            query = query.bind(backend);
        }
        if let Some((ts, id)) = keyset {
            query = query.bind(ts).bind(ts).bind(id);
        }
        let rows = query
            .bind(limit + 1)
            .fetch_all(&self.pool)
            .await
            .map_err(db_error)?;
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
        // The reference relies on the INSERT blocking behind the winner's
        // uncommitted key. Make that explicit: without it PostgreSQL may
        // report the resource-name unique constraint before it reaches the
        // ON CONFLICT target, turning an idempotent replay into a 500.
        sqlx::query("SELECT pg_advisory_xact_lock(hashtext($1))")
            .bind(&key_digest)
            .execute(&mut *tx)
            .await
            .map_err(db_error)?;
        let organization: Option<(String,)> =
            sqlx::query_as("SELECT id FROM organizations WHERE id=$1")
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
        // A concurrent reservation of this key blocks here until the other
        // transaction ends, then inserts nothing; the read below runs in a
        // new statement snapshot and so sees the winner's committed row.
        sqlx::query(
            "INSERT INTO hosted_jobs
             (id, organization_id, operation, key_digest, fingerprint,
              binding_json, backend, account, resource_name, ownership_marker,
              phase, created_at)
             VALUES ($1, $2, 'submit', $3, $4, $5, $6, $7, $8, $9, 'reserved', $10)
             ON CONFLICT (organization_id, operation, key_digest) DO NOTHING",
        )
        .bind(format!("hjob_{}", Uuid::new_v4().simple()))
        .bind(organization_id)
        .bind(&key_digest)
        .bind(fingerprint)
        .bind(&binding_json)
        .bind(&binding.backend)
        .bind(&binding.account)
        .bind(resource_name)
        .bind(marker)
        .bind(super::store::now_secs())
        .execute(&mut *tx)
        .await
        .map_err(db_error)?;
        let row = sqlx::query(
            "SELECT * FROM hosted_jobs WHERE organization_id=$1 \
             AND operation='submit' AND key_digest=$2",
        )
        .bind(organization_id)
        .bind(&key_digest)
        .fetch_optional(&mut *tx)
        .await
        .map_err(db_error)?
        .ok_or_else(|| conflict("Hosted-job reservation is not visible"))?;
        let stored_fingerprint: String = row.get("fingerprint");
        let stored_binding: String = row.get("binding_json");
        if stored_fingerprint != fingerprint || stored_binding != binding_json {
            return Err(conflict("Idempotency key has a different request"));
        }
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
        // SKIP LOCKED: a row another sweeper is leasing right now is passed
        // over instead of waited for, so concurrent sweepers take different
        // jobs. Once that sweeper commits, its lease excludes the row.
        let token = Uuid::new_v4().simple().to_string();
        let row = sqlx::query(&format!(
            "UPDATE hosted_jobs SET lease_token=$1, lease_until=$2, \
             checked_at=$3, version=version+1 \
             WHERE id = ({STALE_JOB}) RETURNING *"
        ))
        .bind(&token)
        .bind(now + duration)
        .bind(now)
        .bind(now)
        .bind(stale_before)
        .bind(now)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_error)?;
        row.as_ref().map(Self::decode).transpose()
    }
}

#[cfg(test)]
mod postgres_tests {
    use std::sync::Arc;

    use serde_json::json;
    use tokio::task::JoinSet;

    use super::*;
    use crate::common::postgres::test_support::{TestDatabase, test_database};

    async fn repository() -> Option<(PostgresHostedJobRepository, PgPool, TestDatabase)> {
        let database = test_database().await?;
        let pool = database.pool.clone();
        sqlx::query("CREATE TABLE organizations (id TEXT PRIMARY KEY)")
            .execute(&pool)
            .await
            .expect("organizations");
        sqlx::query("INSERT INTO organizations(id) VALUES ('org_1'), ('org_2')")
            .execute(&pool)
            .await
            .expect("organization rows");
        let repository = PostgresHostedJobRepository::new(pool.clone(), test_hmac())
            .await
            .expect("repository");
        Some((repository, pool, database))
    }

    fn test_hmac() -> DigestFn {
        super::super::store::hosted_job_hmac(b"01234567890123456789012345678901")
    }

    fn binding(backend: &str, account: &str, id: &str) -> JobBinding {
        JobBinding {
            id: id.into(),
            version: 1,
            backend: backend.into(),
            account: account.into(),
            project: None,
            region: None,
            cluster: None,
            namespace: None,
            target: None,
        }
    }

    async fn reserve(repository: &dyn JobRepository, key: &str, backend: &str) -> HostedJob {
        repository
            .reserve(
                "org_1",
                key,
                "fingerprint",
                &binding(backend, "account", "binding"),
                &format!("resource-{key}"),
                "marker",
            )
            .await
            .expect("reserve")
    }

    #[tokio::test]
    #[ignore = "needs SANDBOX_TEST_DATABASE_URL pointing at a disposable database"]
    async fn migrations_journal_and_need_the_authority() {
        let Some(database) = test_database().await else {
            return;
        };
        let error = PostgresHostedJobRepository::new(database.pool.clone(), test_hmac())
            .await
            .err()
            .expect("no organizations table");
        assert!(
            error
                .message
                .contains("Hosted jobs require the organization authority database")
        );

        sqlx::query("CREATE TABLE organizations (id TEXT PRIMARY KEY)")
            .execute(&database.pool)
            .await
            .expect("organizations");
        let first = PostgresHostedJobRepository::new(database.pool.clone(), test_hmac())
            .await
            .expect("first start");
        let second = PostgresHostedJobRepository::new(database.pool.clone(), test_hmac())
            .await
            .expect("second start");
        let versions: Vec<i32> = sqlx::query_scalar(
            "SELECT version FROM hosted_jobs_schema_migrations ORDER BY version",
        )
        .fetch_all(&database.pool)
        .await
        .expect("journal");
        assert_eq!(versions, vec![1, 2, 3, 4]);
        drop((first, second));
    }

    #[tokio::test]
    #[ignore = "needs SANDBOX_TEST_DATABASE_URL pointing at a disposable database"]
    async fn reservation_is_idempotent_and_tenant_scoped() {
        let Some((repository, pool, _database)) = repository().await else {
            return;
        };
        let first = reserve(&repository, "key-1", "modal").await;
        let again = reserve(&repository, "key-1", "modal").await;
        assert_eq!(first.id, again.id);
        assert_eq!(first.version, again.version);
        assert_eq!(
            repository.find("org_1", "key-1").await.expect("find").id,
            first.id
        );

        let different = repository
            .reserve(
                "org_1",
                "key-1",
                "another-fingerprint",
                &binding("modal", "account", "binding"),
                "resource-1",
                "marker",
            )
            .await
            .expect_err("different request");
        assert_eq!(different.status, 409);
        assert_eq!(different.message, "Idempotency key has a different request");

        let other_tenant = repository
            .find("org_2", "key-1")
            .await
            .expect_err("other tenant");
        assert_eq!(other_tenant.status, 404);
        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM hosted_jobs")
            .fetch_one(&pool)
            .await
            .expect("count");
        assert_eq!(count, 1);
    }

    #[tokio::test]
    #[ignore = "needs SANDBOX_TEST_DATABASE_URL pointing at a disposable database"]
    async fn list_orders_filters_and_paginates_newest_first() {
        let Some((repository, pool, _database)) = repository().await else {
            return;
        };
        let first = reserve(&repository, "old", "modal").await;
        let second = reserve(&repository, "new", "daytona").await;
        sqlx::query("UPDATE hosted_jobs SET created_at=$1 WHERE id=$2")
            .bind(100.0)
            .bind(&first.id)
            .execute(&pool)
            .await
            .expect("old timestamp");
        sqlx::query("UPDATE hosted_jobs SET created_at=$1 WHERE id=$2")
            .bind(200.0)
            .bind(&second.id)
            .execute(&pool)
            .await
            .expect("new timestamp");

        let (page, next) = repository
            .list("org_1", None, None, None, 1, None)
            .await
            .expect("page one");
        assert_eq!(page.len(), 1);
        assert_eq!(page[0].id, second.id);
        assert!(next.is_some());
        let (last, done) = repository
            .list("org_1", None, None, None, 1, next)
            .await
            .expect("page two");
        assert_eq!(last[0].id, first.id);
        assert!(done.is_none());

        let (filtered, _) = repository
            .list("org_1", None, None, Some("modal"), 10, None)
            .await
            .expect("filtered");
        assert_eq!(filtered.len(), 1);
        assert_eq!(filtered[0].id, first.id);
        let (other, _) = repository
            .list("org_2", None, None, None, 10, None)
            .await
            .expect("other tenant");
        assert!(other.is_empty());
        assert!(
            repository
                .list("org_1", None, None, None, 0, None)
                .await
                .is_err()
        );
    }

    #[tokio::test]
    #[ignore = "needs SANDBOX_TEST_DATABASE_URL pointing at a disposable database"]
    async fn racing_reservations_of_one_key_yield_one_job() {
        let Some((repository, _pool, _database)) = repository().await else {
            return;
        };
        let shared: Arc<dyn JobRepository> = Arc::new(repository);
        let mut racers = JoinSet::new();
        for _ in 0..8 {
            let repository = Arc::clone(&shared);
            racers.spawn(async move {
                repository
                    .reserve(
                        "org_1",
                        "raced",
                        "fingerprint",
                        &binding("modal", "account", "binding"),
                        "resource-1",
                        "marker",
                    )
                    .await
                    .expect("reserve")
                    .id
            });
        }
        let mut ids = Vec::new();
        while let Some(result) = racers.join_next().await {
            ids.push(result.expect("racer"));
        }
        ids.sort();
        ids.dedup();
        assert_eq!(ids.len(), 1);
    }

    #[tokio::test]
    #[ignore = "needs SANDBOX_TEST_DATABASE_URL pointing at a disposable database"]
    async fn sweepers_lease_disjoint_jobs_and_fenced_updates_fail_on_stale_snapshots() {
        let Some((repository, _pool, _database)) = repository().await else {
            return;
        };
        let first = reserve(&repository, "one", "modal").await;
        let second = reserve(&repository, "two", "modal").await;
        let now = super::super::store::now_secs();
        assert!(
            JobRepository::start_dispatch(&repository, &first, now, 60.0, None, None)
                .await
                .expect("dispatch")
        );
        assert!(
            JobRepository::start_dispatch(&repository, &second, now, 60.0, None, None)
                .await
                .expect("dispatch")
        );
        // The dispatch stamped `checked_at`; backdate both rows so they are
        // due for the sweeper, exactly as a long-gone provider response is.
        let stale = now - 10.0;
        sqlx::query("UPDATE hosted_jobs SET checked_at=$1")
            .bind(stale - 1.0)
            .execute(&_pool)
            .await
            .expect("backdate checked_at");
        let one = repository
            .claim_stale(now, stale, 60.0)
            .await
            .expect("first claim")
            .expect("one due job");
        let two = repository
            .claim_stale(now, stale, 60.0)
            .await
            .expect("second claim")
            .expect("another due job");
        assert_ne!(one.id, two.id);
        assert!(
            repository
                .claim_stale(now, stale, 60.0)
                .await
                .expect("third claim")
                .is_none()
        );

        // The sweeper's lease has to lapse before an observer can take over.
        let observing = now + 61.0;
        let original = repository.get("org_1", &one.id).await.expect("get");
        let observed = JobRepository::claim_observation(&repository, &original, observing, 60.0)
            .await
            .expect("claim observation")
            .expect("lease");
        assert!(
            !JobRepository::complete_observation(
                &repository,
                &original,
                observing,
                None,
                Some("running"),
                None,
                ObservationConfidence::Verified,
                None
            )
            .await
            .expect("stale update")
        );
        assert!(
            JobRepository::complete_observation(
                &repository,
                &observed,
                observing,
                None,
                Some("running"),
                Some(&json!({"ok": true})),
                ObservationConfidence::Verified,
                None
            )
            .await
            .expect("fresh update")
        );
        let terminal = repository.get("org_1", &one.id).await.expect("terminal");
        assert_eq!(terminal.phase, JobPhase::Terminal);
        assert_eq!(terminal.state.as_deref(), Some("running"));
        assert_eq!(terminal.lease_token, None);
    }
}
