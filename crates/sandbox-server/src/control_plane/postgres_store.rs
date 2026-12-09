//! The PostgreSQL store the control plane runs on.
//!
//! A faithful port of `control_plane/store_postgres.py`: the authority, the
//! sandbox records, the attachment repository and everything else the
//! `SandboxStore` protocol needs, on one database. The rules are the shared
//! ones (`policy.rs`, `costs.rs`, `accounting.rs`); only the SQL and the
//! locking are this module's.

// The binary selects this store once the PostgreSQL lease and job repository
// are ported; until then only the tests reach it.
#![allow(dead_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use async_trait::async_trait;
use chrono::{DateTime, Duration, SecondsFormat, Utc};
use rust_decimal::Decimal;
use serde_json::{Value, json};
use sqlx::Row;
use sqlx::postgres::{PgConnection, PgPool, PgRow};

use crate::authority::errors::{ControlPlaneError, PolicyDeniedError};
use crate::authority::models::{Principal, Scope};
use crate::common::postgres::{Migration, PostgresError, apply_migrations};
use crate::control_plane::accounting::{Accounting, CostRow, CostWrite, LedgerEntry, SandboxRow};
use crate::control_plane::attachments::{
    AttachmentDescriptor, AttachmentError, AttachmentRecord, SandboxAuthority, StoredBinding,
};
use crate::control_plane::connections::{Connection, OwnedConnection};
use crate::control_plane::interfaces::{AttachmentStorage, SandboxRecordStore, SandboxStore};
use crate::control_plane::models::{
    AlertConfiguration, OrganizationPolicy, RetentionPolicy, SandboxRecord,
};
use crate::control_plane::policy::{
    PolicyQueries, PolicyRow, policy_from_row, policy_violation, spend_window_starts,
};
use crate::control_plane::reconciliation::ProviderObservation;
use crate::control_plane::rows::StoredRow;
use crate::control_plane::store::{
    AlertUpdate, PolicyUpdate, PublishHook, RetentionUpdate, authentication, canonical, conflict,
    digest, invalid, new_id, not_found, now, parse_time, request_fingerprint, session_csrf_value,
    sum_amounts, token_urlsafe,
};
use crate::control_plane::store_postgres::{
    PostgresAuthorityStore, PostgresSandboxRecordStore, SandboxPolicySource, authority_error,
    sandbox_from_pg_row, store_error,
};

type Result<T> = std::result::Result<T, ControlPlaneError>;

const CONTROL_PLANE_JOURNAL: &str = "control_plane_schema_migrations";

/// The control plane's own tables: everything that is neither authority nor a
/// sandbox record. Versions are the reference's, statement for statement.
const CONTROL_PLANE_MIGRATIONS: &[Migration] = &[
    Migration {
        version: 1,
        statements: &[
            r#"CREATE TABLE web_sessions (
                id TEXT PRIMARY KEY,
                organization_id TEXT NOT NULL REFERENCES organizations(id),
                api_key_id TEXT NOT NULL REFERENCES api_keys(id),
                token_digest TEXT NOT NULL UNIQUE,
                csrf_digest TEXT NOT NULL,
                created_at TEXT COLLATE "C" NOT NULL,
                last_used_at TEXT COLLATE "C" NOT NULL,
                expires_at TEXT COLLATE "C" NOT NULL,
                revoked_at TEXT COLLATE "C"
            )"#,
            "CREATE INDEX web_sessions_org_expiry_idx \
             ON web_sessions(organization_id, expires_at)",
            r#"CREATE TABLE alert_configurations (
                organization_id TEXT PRIMARY KEY REFERENCES organizations(id),
                budget_threshold_percent INTEGER,
                repeated_failures_count INTEGER,
                repeated_failures_window_minutes INTEGER NOT NULL DEFAULT 60,
                provider_degradation_enabled INTEGER NOT NULL DEFAULT 1,
                long_running_secs INTEGER,
                failed_cleanup_enabled INTEGER NOT NULL DEFAULT 1,
                version BIGINT NOT NULL DEFAULT 1,
                updated_at TEXT COLLATE "C" NOT NULL,
                updated_by_api_key_id TEXT REFERENCES api_keys(id)
            )"#,
            r#"CREATE TABLE alert_events (
                id TEXT PRIMARY KEY,
                organization_id TEXT NOT NULL REFERENCES organizations(id),
                alert_type TEXT NOT NULL,
                severity TEXT NOT NULL,
                message TEXT NOT NULL,
                resource_type TEXT,
                resource_id TEXT,
                dedupe_key TEXT NOT NULL,
                created_at TEXT COLLATE "C" NOT NULL,
                UNIQUE(organization_id, dedupe_key)
            )"#,
            "CREATE INDEX alert_events_org_created_idx \
             ON alert_events(organization_id, created_at DESC)",
            r#"CREATE TABLE retention_policies (
                organization_id TEXT PRIMARY KEY REFERENCES organizations(id),
                operational_days INTEGER NOT NULL DEFAULT 90,
                audit_days INTEGER NOT NULL DEFAULT 365,
                version BIGINT NOT NULL DEFAULT 1,
                updated_at TEXT COLLATE "C" NOT NULL,
                updated_by_api_key_id TEXT REFERENCES api_keys(id)
            )"#,
            r#"CREATE TABLE provider_health (
                backend TEXT PRIMARY KEY,
                status TEXT NOT NULL,
                checked_at TEXT COLLATE "C" NOT NULL,
                message TEXT NOT NULL,
                checked_by_api_key_id TEXT REFERENCES api_keys(id)
            )"#,
            // Written by policy enforcement and by reconciliation, which are
            // not stored here yet; retention already purges both.
            r#"CREATE TABLE policy_denials (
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
                created_at TEXT COLLATE "C" NOT NULL
            )"#,
            "CREATE INDEX policy_denials_org_created_idx \
             ON policy_denials(organization_id, created_at)",
            r#"CREATE TABLE provider_observations (
                id TEXT PRIMARY KEY,
                organization_id TEXT NOT NULL REFERENCES organizations(id),
                sandbox_id TEXT NOT NULL REFERENCES sandboxes(id),
                observation_id TEXT NOT NULL,
                provider_resource_id TEXT,
                status TEXT NOT NULL,
                observed_at TEXT COLLATE "C" NOT NULL,
                provider_cost_usd TEXT,
                currency TEXT,
                missing INTEGER NOT NULL DEFAULT 0,
                UNIQUE(sandbox_id, observation_id)
            )"#,
            "CREATE INDEX provider_observations_sandbox_idx \
             ON provider_observations(sandbox_id, observed_at)",
        ],
    },
    Migration {
        version: 2,
        statements: &[r#"CREATE TABLE organization_policies (
                organization_id TEXT PRIMARY KEY REFERENCES organizations(id),
                max_concurrent_sandboxes INTEGER,
                hourly_spend_limit_usd TEXT,
                daily_spend_limit_usd TEXT,
                allowed_backends_json TEXT,
                allowed_gpu_types_json TEXT,
                max_sandbox_lifetime_secs INTEGER,
                version BIGINT NOT NULL DEFAULT 1,
                updated_at TEXT COLLATE "C" NOT NULL,
                updated_by_api_key_id TEXT REFERENCES api_keys(id)
            )"#],
    },
    Migration {
        version: 3,
        statements: &[
            r#"CREATE TABLE executions (
                id TEXT PRIMARY KEY,
                organization_id TEXT NOT NULL REFERENCES organizations(id),
                sandbox_id TEXT NOT NULL REFERENCES sandboxes(id),
                request_id TEXT NOT NULL,
                status TEXT NOT NULL,
                response_json TEXT,
                error TEXT,
                created_at TEXT COLLATE "C" NOT NULL,
                completed_at TEXT COLLATE "C",
                request_fingerprint TEXT,
                UNIQUE(organization_id, sandbox_id, request_id)
            )"#,
            r#"CREATE TABLE usage_events (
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
                created_at TEXT COLLATE "C" NOT NULL,
                UNIQUE(organization_id, sandbox_id, request_id, metric)
            )"#,
            "CREATE INDEX usage_events_org_idx ON usage_events(organization_id, created_at)",
            r#"CREATE TABLE ledger_entries (
                id TEXT PRIMARY KEY,
                organization_id TEXT NOT NULL REFERENCES organizations(id),
                sandbox_id TEXT NOT NULL REFERENCES sandboxes(id),
                usage_event_id TEXT NOT NULL REFERENCES usage_events(id),
                kind TEXT NOT NULL,
                amount_usd TEXT NOT NULL,
                price_version TEXT NOT NULL,
                created_at TEXT COLLATE "C" NOT NULL,
                UNIQUE(usage_event_id, kind)
            )"#,
            "CREATE INDEX ledger_entries_org_created_idx \
             ON ledger_entries(organization_id, created_at)",
            r#"CREATE TABLE agent_usage (
                execution_id TEXT PRIMARY KEY REFERENCES executions(id),
                organization_id TEXT NOT NULL REFERENCES organizations(id),
                sandbox_id TEXT NOT NULL REFERENCES sandboxes(id),
                usage_json TEXT NOT NULL,
                created_at TEXT COLLATE "C" NOT NULL
            )"#,
            "CREATE INDEX agent_usage_org_created_idx \
             ON agent_usage(organization_id, created_at)",
            r#"CREATE TABLE resource_samples (
                id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
                organization_id TEXT NOT NULL REFERENCES organizations(id),
                sandbox_id TEXT NOT NULL REFERENCES sandboxes(id),
                collected_at TEXT COLLATE "C" NOT NULL,
                sample_json TEXT NOT NULL
            )"#,
            "CREATE INDEX resource_samples_sandbox_idx \
             ON resource_samples(organization_id, sandbox_id, id)",
            "CREATE INDEX resource_samples_time_idx ON resource_samples(collected_at)",
        ],
    },
    Migration {
        version: 4,
        statements: &[
            r#"CREATE TABLE lifecycle_costs (
                sandbox_id TEXT PRIMARY KEY REFERENCES sandboxes(id),
                organization_id TEXT NOT NULL REFERENCES organizations(id),
                billable_seconds TEXT NOT NULL,
                estimated_cost_usd TEXT NOT NULL,
                provider_reported_cost_usd TEXT,
                effective_cost_usd TEXT NOT NULL,
                customer_cost_usd TEXT NOT NULL,
                currency TEXT NOT NULL,
                pricing_source TEXT NOT NULL,
                cost_state TEXT NOT NULL,
                updated_at TEXT COLLATE "C" NOT NULL
            )"#,
            r#"CREATE TABLE lifecycle_ledger_entries (
                id TEXT PRIMARY KEY,
                organization_id TEXT NOT NULL REFERENCES organizations(id),
                sandbox_id TEXT NOT NULL REFERENCES sandboxes(id),
                observation_id TEXT NOT NULL,
                provider_delta_usd TEXT NOT NULL,
                customer_delta_usd TEXT NOT NULL,
                cost_state TEXT NOT NULL,
                created_at TEXT COLLATE "C" NOT NULL,
                billable_seconds_delta TEXT NOT NULL DEFAULT '0',
                UNIQUE(sandbox_id, observation_id)
            )"#,
            "CREATE INDEX lifecycle_ledger_org_idx \
             ON lifecycle_ledger_entries(organization_id, created_at)",
            r#"CREATE TABLE lifecycle_observations (
                sandbox_id TEXT NOT NULL REFERENCES sandboxes(id),
                observation_id TEXT NOT NULL,
                PRIMARY KEY(sandbox_id, observation_id)
            )"#,
        ],
    },
    Migration {
        version: 5,
        statements: &[
            "ALTER TABLE alert_configurations \
             ADD COLUMN IF NOT EXISTS unexpected_exit_enabled INTEGER NOT NULL DEFAULT 1",
            "ALTER TABLE alert_configurations \
             ADD COLUMN IF NOT EXISTS stale_observation_secs INTEGER",
            r#"CREATE TABLE IF NOT EXISTS webhook_subscriptions (
                id TEXT PRIMARY KEY,
                organization_id TEXT NOT NULL REFERENCES organizations(id),
                url TEXT NOT NULL,
                signing_secret TEXT NOT NULL,
                event_types_json TEXT NOT NULL,
                enabled INTEGER NOT NULL DEFAULT 1,
                created_at TEXT COLLATE "C" NOT NULL,
                created_by_api_key_id TEXT REFERENCES api_keys(id),
                deleted_at TEXT COLLATE "C"
            )"#,
            "CREATE INDEX IF NOT EXISTS webhook_subscriptions_org_idx \
             ON webhook_subscriptions(organization_id, enabled, created_at)",
            r#"CREATE TABLE IF NOT EXISTS webhook_deliveries (
                id TEXT PRIMARY KEY,
                subscription_id TEXT NOT NULL REFERENCES webhook_subscriptions(id),
                organization_id TEXT NOT NULL REFERENCES organizations(id),
                event_id TEXT NOT NULL,
                event_type TEXT NOT NULL,
                payload_json TEXT NOT NULL,
                status TEXT NOT NULL
                    CHECK(status IN ('pending', 'delivering', 'delivered', 'dead_letter')),
                attempt_count INTEGER NOT NULL DEFAULT 0,
                next_attempt_at TEXT COLLATE "C" NOT NULL,
                claim_token TEXT,
                claimed_at TEXT COLLATE "C",
                lease_expires_at TEXT COLLATE "C",
                last_status_code INTEGER,
                last_error TEXT,
                created_at TEXT COLLATE "C" NOT NULL,
                updated_at TEXT COLLATE "C" NOT NULL,
                UNIQUE(subscription_id, event_id)
            )"#,
            "CREATE INDEX IF NOT EXISTS webhook_deliveries_due_idx \
             ON webhook_deliveries(status, next_attempt_at, created_at)",
            "CREATE INDEX IF NOT EXISTS webhook_deliveries_org_idx \
             ON webhook_deliveries(organization_id, created_at)",
        ],
    },
];

/// One PostgreSQL database for organizations, keys, audit and sandboxes.
///
/// It shares the `organizations`, `api_keys` and `audit_log` tables with the
/// authority store and the sandbox tables with the record store, so a service
/// instance can run `ControlPlane` on it unchanged.
pub struct PostgresStore {
    pub(crate) pool: PgPool,
    pepper: Vec<u8>,
    pub(crate) authority: PostgresAuthorityStore,
    pub(crate) records: PostgresSandboxRecordStore,
}

impl PostgresStore {
    /// Apply every migration and return one store on the caller's pool.
    pub async fn connect(
        pool: PgPool,
        key_pepper: &str,
    ) -> std::result::Result<Self, PostgresError> {
        let authority = PostgresAuthorityStore::connect(pool.clone(), key_pepper).await?;
        let records = PostgresSandboxRecordStore::connect(pool.clone(), key_pepper)
            .await?
            .with_policy_source(Arc::new(PostgresPolicySource::new(pool.clone())));
        apply_migrations(
            &pool,
            CONTROL_PLANE_JOURNAL,
            CONTROL_PLANE_MIGRATIONS,
            Some("sandboxes"),
            "The control plane requires the sandbox records",
        )
        .await?;
        Ok(Self {
            pool,
            pepper: key_pepper.as_bytes().to_vec(),
            authority,
            records,
        })
    }

    pub fn pool(&self) -> &PgPool {
        &self.pool
    }

    pub fn records(&self) -> &PostgresSandboxRecordStore {
        &self.records
    }

    fn digest(&self, secret: &str) -> String {
        digest(&self.pepper, secret)
    }

    async fn connection(&self) -> Result<OwnedConnection> {
        let connection = self.pool.acquire().await.map_err(store_error)?;
        Ok(OwnedConnection::postgres(connection))
    }
}

/// The policy decision the record store asks for.
///
/// A separate value rather than the store itself: the record store is built
/// before the composite exists, and the decision needs nothing but the
/// database.
pub struct PostgresPolicySource {
    pool: PgPool,
}

impl PostgresPolicySource {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

fn policy_from_pg_row(row: &PgRow) -> OrganizationPolicy {
    policy_from_row(PolicyRow {
        organization_id: row.get("organization_id"),
        max_concurrent_sandboxes: row.get("max_concurrent_sandboxes"),
        hourly_spend_limit_usd: row.get("hourly_spend_limit_usd"),
        daily_spend_limit_usd: row.get("daily_spend_limit_usd"),
        allowed_backends_json: row.get("allowed_backends_json"),
        allowed_gpu_types_json: row.get("allowed_gpu_types_json"),
        max_sandbox_lifetime_secs: row.get("max_sandbox_lifetime_secs"),
        version: row.get::<i64, _>("version") as i32,
        updated_at: row.get("updated_at"),
        updated_by_api_key_id: row.get("updated_by_api_key_id"),
    })
}

/// The policy decision's two queries, read on the caller's transaction.
struct PgPolicyQueries<'a> {
    connection: &'a mut PgConnection,
    organization_id: &'a str,
}

#[async_trait]
impl PolicyQueries for PgPolicyQueries<'_> {
    async fn count_active(&mut self) -> Result<i64> {
        count_active_on(&mut *self.connection, self.organization_id).await
    }

    async fn spend_between(&mut self, start: &str, end: &str) -> Result<String> {
        spend_between_on(&mut *self.connection, self.organization_id, start, end).await
    }
}

async fn count_active_on(connection: &mut PgConnection, organization_id: &str) -> Result<i64> {
    let row = sqlx::query(
        "SELECT COUNT(*) AS active FROM sandboxes
         WHERE organization_id=$1
         AND (status IN ('creating', 'running', 'stopping') OR resource_hold=1)",
    )
    .bind(organization_id)
    .fetch_one(&mut *connection)
    .await
    .map_err(store_error)?;
    Ok(row.get::<i64, _>("active"))
}

/// Customer spend posted in `[start, end]`, as the reference sums it.
async fn spend_between_on(
    connection: &mut PgConnection,
    organization_id: &str,
    start: &str,
    end: &str,
) -> Result<String> {
    let lifecycle = sqlx::query(
        "SELECT customer_delta_usd AS amount FROM lifecycle_ledger_entries
         WHERE organization_id=$1 AND created_at>=$2 AND created_at<=$3",
    )
    .bind(organization_id)
    .bind(start)
    .bind(end)
    .fetch_all(&mut *connection)
    .await
    .map_err(store_error)?;
    let legacy = sqlx::query(
        "SELECT u.customer_cost_usd AS amount FROM usage_events u
         WHERE u.organization_id=$1
         AND u.created_at>=$2 AND u.created_at<=$3
         AND NOT EXISTS (SELECT 1 FROM lifecycle_costs lc
                         WHERE lc.sandbox_id=u.sandbox_id)",
    )
    .bind(organization_id)
    .bind(start)
    .bind(end)
    .fetch_all(&mut *connection)
    .await
    .map_err(store_error)?;
    let mut amounts: Vec<String> = lifecycle
        .iter()
        .map(|row| row.get::<String, _>("amount"))
        .collect();
    amounts.extend(legacy.iter().map(|row| row.get::<String, _>("amount")));
    Ok(sum_amounts(amounts.iter().map(String::as_str)))
}

/// Apply the shared policy rules, recording a denial in the claim.
async fn policy_denial_on(
    connection: &mut PgConnection,
    organization_id: &str,
    backend: &str,
    gpu: Option<&Value>,
    requested_timeout_secs: Option<i64>,
    timestamp: &str,
    api_key_id: Option<&str>,
) -> Result<Option<PolicyDeniedError>> {
    let row = sqlx::query("SELECT * FROM organization_policies WHERE organization_id=$1")
        .bind(organization_id)
        .fetch_optional(&mut *connection)
        .await
        .map_err(store_error)?;
    let Some(row) = row else {
        return Ok(None);
    };
    let policy = policy_from_pg_row(&row);
    let mut queries = PgPolicyQueries {
        connection: &mut *connection,
        organization_id,
    };
    let denied = policy_violation(
        &policy,
        backend,
        gpu,
        requested_timeout_secs,
        timestamp,
        &mut queries,
    )
    .await?;
    let Some(denied) = denied else {
        return Ok(None);
    };
    let gpu_text = gpu.map(|value| {
        value
            .as_str()
            .map(str::to_string)
            .unwrap_or_else(|| value.to_string())
    });
    sqlx::query(
        "INSERT INTO policy_denials(
           id, organization_id, api_key_id, policy, message,
           backend, gpu, requested_timeout_secs, current_value,
           limit_value, created_at
         ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)",
    )
    .bind(new_id("deny"))
    .bind(organization_id)
    .bind(api_key_id)
    .bind(&denied.policy)
    .bind(&denied.message)
    .bind(backend)
    .bind(gpu_text)
    .bind(requested_timeout_secs)
    .bind(
        denied
            .current
            .as_str()
            .map(str::to_string)
            .or_else(|| (!denied.current.is_null()).then(|| denied.current.to_string())),
    )
    .bind(
        denied
            .limit
            .as_str()
            .map(str::to_string)
            .or_else(|| (!denied.limit.is_null()).then(|| denied.limit.to_string())),
    )
    .bind(timestamp)
    .execute(&mut *connection)
    .await
    .map_err(store_error)?;
    Ok(Some(denied))
}

#[async_trait]
impl SandboxPolicySource for PostgresPolicySource {
    #[allow(clippy::too_many_arguments)]
    async fn denial(
        &self,
        connection: &mut PgConnection,
        organization_id: &str,
        backend: &str,
        gpu: Option<&Value>,
        requested_timeout_secs: Option<i64>,
        timestamp: &str,
        api_key_id: Option<&str>,
    ) -> Result<Option<PolicyDeniedError>> {
        policy_denial_on(
            connection,
            organization_id,
            backend,
            gpu,
            requested_timeout_secs,
            timestamp,
            api_key_id,
        )
        .await
    }
}

fn sandbox_row_from_pg(row: &PgRow) -> SandboxRow {
    SandboxRow {
        backend: row.get("backend"),
        status: row.get("status"),
        provider_resource_id: row.get("provider_resource_id"),
        provider_uid: row.get("provider_uid"),
        resource_hold: row.get::<i32, _>("resource_hold") != 0,
        provider_missing: row.get::<i32, _>("provider_missing") != 0,
        last_provider_observed_at: row.get("last_provider_observed_at"),
        provisioning_at: row.get("provisioning_at"),
        created_at: row.get("created_at"),
        hourly_rate_usd: row.get("hourly_rate_usd"),
        pricing_source: row.get("pricing_source"),
        failed_at: row.get("failed_at"),
        terminated_at: row.get("terminated_at"),
        destroyed_at: row.get("destroyed_at"),
    }
}

#[async_trait]
impl Accounting for PostgresStore {
    async fn begin_accounting(&self, immediate: bool) -> Result<OwnedConnection> {
        let mut owned = self.connection().await?;
        if immediate {
            owned.begin_immediate().await.map_err(store_error)?;
        } else {
            owned.begin().await.map_err(store_error)?;
        }
        Ok(owned)
    }

    async fn sandbox_row(
        &self,
        conn: &mut Connection<'_>,
        organization_id: &str,
        sandbox_id: &str,
    ) -> Result<Option<SandboxRow>> {
        // The row lock is this store's write lock: every lifecycle transition
        // and every accounting write for the sandbox takes it, so what is
        // decided from this row cannot be overtaken before commit.
        let connection = postgres(conn)?;
        let row =
            sqlx::query("SELECT * FROM sandboxes WHERE id=$1 AND organization_id=$2 FOR UPDATE")
                .bind(sandbox_id)
                .bind(organization_id)
                .fetch_optional(&mut *connection)
                .await
                .map_err(store_error)?;
        Ok(row.as_ref().map(sandbox_row_from_pg))
    }

    async fn provider_observations(
        &self,
        conn: &mut Connection<'_>,
        sandbox_id: &str,
    ) -> Result<Vec<(String, String)>> {
        let connection = postgres(conn)?;
        let rows = sqlx::query(
            "SELECT status, observed_at FROM provider_observations WHERE sandbox_id=$1",
        )
        .bind(sandbox_id)
        .fetch_all(&mut *connection)
        .await
        .map_err(store_error)?;
        Ok(rows
            .iter()
            .map(|row| {
                (
                    row.get::<String, _>("status"),
                    row.get::<String, _>("observed_at"),
                )
            })
            .collect())
    }

    async fn observation_identity_used(
        &self,
        conn: &mut Connection<'_>,
        sandbox_id: &str,
        observation_id: &str,
    ) -> Result<bool> {
        let connection = postgres(conn)?;
        let row = sqlx::query(
            "SELECT 1 FROM provider_observations
             WHERE sandbox_id=$1 AND observation_id=$2
             UNION ALL
             SELECT 1 FROM lifecycle_observations
             WHERE sandbox_id=$1 AND observation_id=$2",
        )
        .bind(sandbox_id)
        .bind(observation_id)
        .fetch_optional(&mut *connection)
        .await
        .map_err(store_error)?;
        Ok(row.is_some())
    }

    #[allow(clippy::type_complexity)]
    async fn insert_provider_observation(
        &self,
        conn: &mut Connection<'_>,
        values: (
            &str,
            &str,
            &str,
            Option<&str>,
            &str,
            &str,
            Option<&str>,
            &str,
            bool,
        ),
    ) -> Result<bool> {
        let (
            organization_id,
            sandbox_id,
            observation_id,
            provider_resource_id,
            status,
            observed_at,
            provider_cost_usd,
            currency,
            missing,
        ) = values;
        let connection = postgres(conn)?;
        // The reference wraps the insert in a savepoint so a refused row does
        // not abort the caller's transaction. `ON CONFLICT DO NOTHING` is the
        // same guarantee here: the only way this insert is refused is the
        // `(sandbox_id, observation_id)` identity, and nothing else aborts.
        let inserted = sqlx::query(
            "INSERT INTO provider_observations(
               id, organization_id, sandbox_id, observation_id,
               provider_resource_id, status, observed_at,
               provider_cost_usd, currency, missing
             ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
             ON CONFLICT DO NOTHING",
        )
        .bind(new_id("obs"))
        .bind(organization_id)
        .bind(sandbox_id)
        .bind(observation_id)
        .bind(provider_resource_id)
        .bind(status)
        .bind(observed_at)
        .bind(provider_cost_usd)
        .bind(currency)
        .bind(i32::from(missing))
        .execute(&mut *connection)
        .await
        .map_err(store_error)?;
        Ok(inserted.rows_affected() == 1)
    }

    #[allow(clippy::too_many_arguments)]
    async fn update_observed_lifecycle(
        &self,
        conn: &mut Connection<'_>,
        organization_id: &str,
        sandbox_id: &str,
        observed_at: &str,
        missing: bool,
        normalized: Option<&str>,
        observed_state: Option<&str>,
        provider_uid: Option<&str>,
    ) -> Result<i64> {
        let connection = postgres(conn)?;
        let result = sqlx::query(
            "UPDATE sandboxes SET last_provider_observed_at=$1,
                   provider_missing=$2,
                   status=COALESCE($3::text, status),
                   observed_state=COALESCE($4::text, observed_state),
                   provider_uid=COALESCE(provider_uid, $5::text),
                   resource_hold=CASE
                       WHEN $3::text IN ('destroyed', 'failed') THEN 0
                       ELSE resource_hold END,
                   provisioning_at=CASE WHEN $3::text = 'creating'
                       THEN COALESCE(provisioning_at, $1)
                       ELSE provisioning_at END,
                   running_at=CASE WHEN $3::text = 'running'
                       THEN COALESCE(running_at, $1) ELSE running_at END,
                   stopping_at=CASE WHEN $3::text = 'stopping'
                       THEN COALESCE(stopping_at, $1) ELSE stopping_at END,
                   failed_at=CASE WHEN $3::text = 'failed'
                       THEN $1 ELSE failed_at END,
                   terminated_at=CASE WHEN $3::text = 'destroyed'
                       THEN $1 ELSE terminated_at END,
                   version=version+1
               WHERE id=$6 AND organization_id=$7",
        )
        .bind(observed_at)
        .bind(i32::from(missing))
        .bind(normalized)
        .bind(observed_state)
        .bind(provider_uid)
        .bind(sandbox_id)
        .bind(organization_id)
        .execute(&mut *connection)
        .await
        .map_err(store_error)?;
        Ok(result.rows_affected() as i64)
    }

    async fn invalidate_attachment(
        &self,
        conn: &mut Connection<'_>,
        sandbox_id: &str,
    ) -> Result<()> {
        let connection = postgres(conn)?;
        self.records
            .invalidate_attachment(connection, sandbox_id)
            .await
    }

    async fn lifecycle_cost_row(
        &self,
        conn: &mut Connection<'_>,
        organization_id: &str,
        sandbox_id: &str,
    ) -> Result<Option<CostRow>> {
        let connection = postgres(conn)?;
        let row = sqlx::query(
            "SELECT billable_seconds, estimated_cost_usd,
                    provider_reported_cost_usd, effective_cost_usd,
                    customer_cost_usd, currency, pricing_source, cost_state,
                    updated_at
             FROM lifecycle_costs
             WHERE sandbox_id=$1 AND organization_id=$2",
        )
        .bind(sandbox_id)
        .bind(organization_id)
        .fetch_optional(&mut *connection)
        .await
        .map_err(store_error)?;
        Ok(row.as_ref().map(cost_row_from_pg))
    }

    async fn claim_lifecycle_observation(
        &self,
        conn: &mut Connection<'_>,
        sandbox_id: &str,
        observation_id: &str,
    ) -> Result<bool> {
        let connection = postgres(conn)?;
        let inserted = sqlx::query(
            "INSERT INTO lifecycle_observations(sandbox_id, observation_id)
             VALUES ($1, $2) ON CONFLICT DO NOTHING",
        )
        .bind(sandbox_id)
        .bind(observation_id)
        .execute(&mut *connection)
        .await
        .map_err(store_error)?;
        Ok(inserted.rows_affected() == 1)
    }

    async fn write_lifecycle_cost(
        &self,
        conn: &mut Connection<'_>,
        organization_id: &str,
        sandbox_id: &str,
        entries: &[LedgerEntry],
        cost: &CostWrite,
    ) -> Result<()> {
        let connection = postgres(conn)?;
        for entry in entries {
            sqlx::query(
                "INSERT INTO lifecycle_ledger_entries(
                   id, organization_id, sandbox_id, observation_id,
                   provider_delta_usd, customer_delta_usd, cost_state,
                   created_at, billable_seconds_delta
                 ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
            )
            .bind(new_id("lcl"))
            .bind(organization_id)
            .bind(sandbox_id)
            .bind(&entry.observation_id)
            .bind(&entry.provider_delta_usd)
            .bind(&entry.customer_delta_usd)
            .bind(&entry.cost_state)
            .bind(&entry.created_at)
            .bind(&entry.billable_seconds_delta)
            .execute(&mut *connection)
            .await
            .map_err(store_error)?;
        }
        sqlx::query(
            "INSERT INTO lifecycle_costs(
               sandbox_id, organization_id, billable_seconds,
               estimated_cost_usd, provider_reported_cost_usd,
               effective_cost_usd, customer_cost_usd, currency,
               pricing_source, cost_state, updated_at
             ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
             ON CONFLICT (sandbox_id) DO UPDATE SET
               billable_seconds=excluded.billable_seconds,
               estimated_cost_usd=excluded.estimated_cost_usd,
               provider_reported_cost_usd=excluded.provider_reported_cost_usd,
               effective_cost_usd=excluded.effective_cost_usd,
               customer_cost_usd=excluded.customer_cost_usd,
               currency=excluded.currency,
               pricing_source=excluded.pricing_source,
               cost_state=excluded.cost_state,
               updated_at=excluded.updated_at",
        )
        .bind(sandbox_id)
        .bind(organization_id)
        .bind(&cost.billable_seconds)
        .bind(&cost.estimated_cost_usd)
        .bind(&cost.provider_reported_cost_usd)
        .bind(&cost.effective_cost_usd)
        .bind(&cost.customer_cost_usd)
        .bind(&cost.currency)
        .bind(&cost.pricing_source)
        .bind(&cost.cost_state)
        .bind(&cost.updated_at)
        .execute(&mut *connection)
        .await
        .map_err(store_error)?;
        sqlx::query(
            "UPDATE sandboxes SET cost_state=$1, currency=$2,
               pricing_source=$3 WHERE id=$4",
        )
        .bind(&cost.cost_state)
        .bind(&cost.currency)
        .bind(&cost.pricing_source)
        .bind(sandbox_id)
        .execute(&mut *connection)
        .await
        .map_err(store_error)?;
        Ok(())
    }
}

fn cost_row_from_pg(row: &PgRow) -> CostRow {
    CostRow {
        billable_seconds: row.get("billable_seconds"),
        estimated_cost_usd: row.get("estimated_cost_usd"),
        provider_reported_cost_usd: row.get("provider_reported_cost_usd"),
        effective_cost_usd: row.get("effective_cost_usd"),
        customer_cost_usd: row.get("customer_cost_usd"),
        currency: row.get("currency"),
        pricing_source: row.get("pricing_source"),
        cost_state: row.get("cost_state"),
        updated_at: row.get("updated_at"),
    }
}

fn postgres<'a, 'b>(connection: &'a mut Connection<'b>) -> Result<&'a mut PgConnection> {
    connection
        .reborrow()
        .into_postgres()
        .map_err(|error| ControlPlaneError::new(500, "connection_mismatch", error.to_string()))
}

fn isoformat(value: DateTime<Utc>) -> String {
    value.to_rfc3339_opts(SecondsFormat::Micros, false)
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

impl PostgresStore {
    // -- Authority ----------------------------------------------------------

    pub async fn ping(&self) -> Result<()> {
        sqlx::query("SELECT 1")
            .fetch_one(&self.pool)
            .await
            .map(|_| ())
            .map_err(store_error)
    }

    pub async fn create_organization(&self, name: &str) -> Result<Value> {
        let organization = self
            .authority
            .create_organization(name.trim())
            .await
            .map_err(authority_error)?;
        Ok(json!({
            "id": organization.id,
            "name": organization.name,
            "created_at": isoformat(organization.created_at),
        }))
    }

    pub async fn issue_api_key(
        &self,
        organization_id: &str,
        name: &str,
        scopes: &[String],
        expires_at: Option<&str>,
    ) -> Result<Value> {
        let (key, secret) = self
            .authority
            .issue_api_key(organization_id, name, scopes, expires_at)
            .await
            .map_err(|error| match error {
                // A key that cannot be attached is a missing organization,
                // exactly as the reference's IntegrityError path says.
                PostgresError::Invalid(message) if message.contains("organization not found") => {
                    not_found(message)
                }
                other => authority_error(other),
            })?;
        let scopes: Vec<String> = key
            .scopes
            .iter()
            .map(|scope| scope.as_str().into())
            .collect();
        Ok(json!({
            "id": key.id,
            "organization_id": key.organization_id,
            "name": key.name,
            "prefix": key.key_prefix,
            "scopes": scopes,
            "secret": secret,
            "created_at": isoformat(key.created_at),
        }))
    }

    pub async fn authenticate(&self, secret: &str) -> Result<Principal> {
        self.authority
            .authenticate(secret)
            .await
            .map_err(|error| match error {
                PostgresError::Invalid(message) => authentication(message),
                other => authority_error(other),
            })
    }

    pub async fn revoke_api_key(&self, organization_id: &str, key_id: &str) -> Result<()> {
        self.authority
            .revoke_api_key(organization_id, key_id)
            .await
            .map_err(|error| match error {
                PostgresError::Invalid(message) => not_found(message),
                other => authority_error(other),
            })
    }

    pub async fn list_api_keys(&self, organization_id: &str) -> Result<Vec<Value>> {
        let rows = sqlx::query(
            "SELECT id, name, key_prefix, scopes_json, created_at,
                    last_used_at, expires_at, revoked_at
             FROM api_keys WHERE organization_id=$1 ORDER BY created_at",
        )
        .bind(organization_id)
        .fetch_all(&self.pool)
        .await
        .map_err(store_error)?;
        Ok(rows
            .iter()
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
        self.authority
            .record_audit(
                organization_id,
                action,
                outcome,
                created_at,
                api_key_id,
                session_id,
                resource_type,
                resource_id,
                details,
            )
            .await
            .map_err(authority_error)
    }

    pub async fn list_audit(
        &self,
        organization_id: &str,
        offset: i64,
        limit: i64,
    ) -> Result<(Vec<Value>, Option<i64>)> {
        let rows = sqlx::query(
            r#"SELECT a.id, a.action, a.resource_type, a.resource_id,
                      a.outcome, a.details_json, a.created_at, a.api_key_id,
                      (SELECT k.name FROM api_keys k
                       WHERE k.id=a.api_key_id) AS api_key_name
               FROM audit_log a WHERE a.organization_id=$1
               ORDER BY a.created_at COLLATE "C" DESC, a.id DESC
               LIMIT $2 OFFSET $3"#,
        )
        .bind(organization_id)
        .bind(limit + 1)
        .bind(offset)
        .fetch_all(&self.pool)
        .await
        .map_err(store_error)?;
        let has_more = rows.len() as i64 > limit;
        let items = rows
            .iter()
            .take(limit as usize)
            .map(|row| {
                let mut map = row.to_map();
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

    // -- Web sessions -------------------------------------------------------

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
        let expires_at = isoformat(created + Duration::seconds(ttl_seconds));
        let session_id = new_id("ses");
        let token = format!("bss_{}", token_urlsafe(32));
        let csrf_token = session_csrf_value(&self.pepper, &session_id);
        sqlx::query(
            "INSERT INTO web_sessions(
               id, organization_id, api_key_id, token_digest,
               csrf_digest, created_at, last_used_at, expires_at
             ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
        )
        .bind(&session_id)
        .bind(&principal.organization_id)
        .bind(principal.api_key_id.as_deref())
        .bind(self.digest(&token))
        .bind(self.digest(&csrf_token))
        .bind(&created_at)
        .bind(&created_at)
        .bind(&expires_at)
        .execute(&self.pool)
        .await
        .map_err(store_error)?;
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
            "SELECT s.id AS session_id, s.organization_id,
                    s.api_key_id, s.expires_at AS session_expires_at,
                    s.revoked_at AS session_revoked_at, k.scopes_json,
                    k.expires_at AS key_expires_at,
                    k.revoked_at AS key_revoked_at
             FROM web_sessions s JOIN api_keys k ON k.id=s.api_key_id
             WHERE s.token_digest=$1",
        )
        .bind(self.digest(token))
        .fetch_optional(&self.pool)
        .await
        .map_err(store_error)?;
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
        sqlx::query("UPDATE web_sessions SET last_used_at=$1 WHERE id=$2")
            .bind(&when)
            .bind(&session_id)
            .execute(&self.pool)
            .await
            .map_err(store_error)?;
        let scopes: Vec<String> =
            serde_json::from_str(row.get::<String, _>("scopes_json").as_str()).unwrap_or_default();
        Ok((
            Principal {
                organization_id: row.get("organization_id"),
                api_key_id: row.get("api_key_id"),
                scopes: scopes
                    .iter()
                    .filter_map(|value| Scope::parse(value))
                    .collect::<BTreeSet<_>>(),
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
        let row = sqlx::query("SELECT csrf_digest FROM web_sessions WHERE id=$1")
            .bind(session_id)
            .fetch_optional(&self.pool)
            .await
            .map_err(store_error)?;
        let Some(row) = row else {
            return Ok(false);
        };
        let stored: String = row.get("csrf_digest");
        Ok(constant_time_eq(&stored, &self.digest(token)))
    }

    /// Return the stable, pepper-derived token for an active session.
    pub async fn session_csrf_token(&self, session_id: &str) -> Result<String> {
        let token = session_csrf_value(&self.pepper, session_id);
        let result = sqlx::query(
            "UPDATE web_sessions SET csrf_digest=$1
             WHERE id=$2 AND revoked_at IS NULL",
        )
        .bind(self.digest(&token))
        .bind(session_id)
        .execute(&self.pool)
        .await
        .map_err(store_error)?;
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
        sqlx::query("UPDATE web_sessions SET revoked_at=COALESCE(revoked_at, $1) WHERE id=$2")
            .bind(when)
            .bind(session_id)
            .execute(&self.pool)
            .await
            .map_err(store_error)?;
        Ok(())
    }

    // -- Policies -----------------------------------------------------------

    pub async fn get_policy(&self, organization_id: &str) -> Result<OrganizationPolicy> {
        let row = sqlx::query("SELECT * FROM organization_policies WHERE organization_id=$1")
            .bind(organization_id)
            .fetch_optional(&self.pool)
            .await
            .map_err(store_error)?;
        Ok(row
            .as_ref()
            .map(policy_from_pg_row)
            .unwrap_or_else(|| OrganizationPolicy::new(organization_id)))
    }

    pub async fn set_policy(
        &self,
        organization_id: &str,
        update: &PolicyUpdate,
    ) -> Result<OrganizationPolicy> {
        let updated_at = update.timestamp.clone().unwrap_or_else(now);
        let backends = crate::control_plane::policy::normalized_policy_values(
            update.allowed_backends.as_deref(),
        );
        let gpus = crate::control_plane::policy::normalized_policy_values(
            update.allowed_gpu_types.as_deref(),
        );
        let mut owned = self.connection().await?;
        owned.begin_immediate().await.map_err(store_error)?;
        let written = {
            let mut handle = owned.handle();
            let connection = postgres(&mut handle)?;
            // Not while a creation is being checked against the old policy.
            sqlx::query("SELECT pg_advisory_xact_lock($1)")
                .bind(crate::control_plane::store_postgres::policy_lock_key(
                    organization_id,
                ))
                .execute(&mut *connection)
                .await
                .map_err(store_error)?;
            sqlx::query(
                "INSERT INTO organization_policies AS p (
                   organization_id, max_concurrent_sandboxes,
                   hourly_spend_limit_usd, daily_spend_limit_usd,
                   allowed_backends_json, allowed_gpu_types_json,
                   max_sandbox_lifetime_secs, version, updated_at,
                   updated_by_api_key_id
                 ) VALUES ($1, $2, $3, $4, $5, $6, $7, 1, $8, $9)
                 ON CONFLICT (organization_id) DO UPDATE SET
                   max_concurrent_sandboxes=excluded.max_concurrent_sandboxes,
                   hourly_spend_limit_usd=excluded.hourly_spend_limit_usd,
                   daily_spend_limit_usd=excluded.daily_spend_limit_usd,
                   allowed_backends_json=excluded.allowed_backends_json,
                   allowed_gpu_types_json=excluded.allowed_gpu_types_json,
                   max_sandbox_lifetime_secs=excluded.max_sandbox_lifetime_secs,
                   version=p.version+1,
                   updated_at=excluded.updated_at,
                   updated_by_api_key_id=excluded.updated_by_api_key_id",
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
            .execute(&mut *connection)
            .await
            .map_err(store_error)
        };
        written?;
        owned.commit().await.map_err(store_error)?;
        self.get_policy(organization_id).await
    }

    pub async fn policy_summary(
        &self,
        organization_id: &str,
        timestamp: Option<&str>,
    ) -> Result<Value> {
        let (when, hour_start, day_start) = spend_window_starts(timestamp.unwrap_or(&now()))
            .ok_or_else(|| invalid("invalid timestamp"))?;
        let policy = self.get_policy(organization_id).await?;
        let mut owned = self.connection().await?;
        owned.begin().await.map_err(store_error)?;
        let summary = {
            let mut handle = owned.handle();
            let connection = postgres(&mut handle)?;
            let active = count_active_on(&mut *connection, organization_id).await?;
            let hourly = spend_between_on(
                &mut *connection,
                organization_id,
                &isoformat(hour_start),
                &isoformat(when),
            )
            .await?;
            let daily = spend_between_on(
                &mut *connection,
                organization_id,
                &isoformat(day_start),
                &isoformat(when),
            )
            .await?;
            let denials = sqlx::query(
                "SELECT d.policy, d.message, d.backend, d.gpu,
                        d.requested_timeout_secs, d.current_value,
                        d.limit_value, d.created_at, d.api_key_id,
                        (SELECT k.name FROM api_keys k
                         WHERE k.id=d.api_key_id) AS api_key_name
                 FROM policy_denials d WHERE d.organization_id=$1
                 ORDER BY d.created_at DESC LIMIT 20",
            )
            .bind(organization_id)
            .fetch_all(&mut *connection)
            .await
            .map_err(store_error)?;
            json!({
                "policy": policy,
                "usage": {
                    "active_sandboxes": active,
                    "hourly_spend_usd": hourly,
                    "daily_spend_usd": daily,
                },
                "denials": denials.iter().map(|row| Value::Object(row.to_map())).collect::<Vec<_>>(),
            })
        };
        owned.commit().await.map_err(store_error)?;
        Ok(summary)
    }

    // -- Alerts, retention, provider health ---------------------------------

    pub async fn get_alert_configuration(
        &self,
        organization_id: &str,
    ) -> Result<AlertConfiguration> {
        let row = sqlx::query("SELECT * FROM alert_configurations WHERE organization_id=$1")
            .bind(organization_id)
            .fetch_optional(&self.pool)
            .await
            .map_err(store_error)?;
        let Some(row) = row else {
            return Ok(AlertConfiguration::new(organization_id));
        };
        Ok(AlertConfiguration {
            organization_id: row.get("organization_id"),
            budget_threshold_percent: row.get::<Option<i32>, _>("budget_threshold_percent"),
            repeated_failures_count: row.get::<Option<i32>, _>("repeated_failures_count"),
            repeated_failures_window_minutes: row.get::<i32, _>("repeated_failures_window_minutes"),
            provider_degradation_enabled: row.get::<i32, _>("provider_degradation_enabled") != 0,
            long_running_secs: row.get("long_running_secs"),
            failed_cleanup_enabled: row.get::<i32, _>("failed_cleanup_enabled") != 0,
            unexpected_exit_enabled: row.get::<i32, _>("unexpected_exit_enabled") != 0,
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
        // One statement: concurrent updates each add one to the version.
        sqlx::query(
            "INSERT INTO alert_configurations AS c (
               organization_id, budget_threshold_percent,
               repeated_failures_count,
               repeated_failures_window_minutes,
               provider_degradation_enabled, long_running_secs,
               failed_cleanup_enabled, unexpected_exit_enabled,
               stale_observation_secs, version, updated_at,
               updated_by_api_key_id
             ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, 1, $10, $11)
             ON CONFLICT (organization_id) DO UPDATE SET
               budget_threshold_percent=excluded.budget_threshold_percent,
               repeated_failures_count=excluded.repeated_failures_count,
               repeated_failures_window_minutes=excluded.repeated_failures_window_minutes,
               provider_degradation_enabled=excluded.provider_degradation_enabled,
               long_running_secs=excluded.long_running_secs,
               failed_cleanup_enabled=excluded.failed_cleanup_enabled,
               unexpected_exit_enabled=CASE
                   WHEN $12 THEN excluded.unexpected_exit_enabled
                   ELSE c.unexpected_exit_enabled
               END,
               stale_observation_secs=CASE
                   WHEN $13 THEN excluded.stale_observation_secs
                   ELSE c.stale_observation_secs
               END,
               version=c.version+1,
               updated_at=excluded.updated_at,
               updated_by_api_key_id=excluded.updated_by_api_key_id",
        )
        .bind(organization_id)
        .bind(update.budget_threshold_percent.map(|value| value as i32))
        .bind(update.repeated_failures_count.map(|value| value as i32))
        .bind(update.repeated_failures_window_minutes as i32)
        .bind(i32::from(update.provider_degradation_enabled))
        .bind(update.long_running_secs)
        .bind(i32::from(update.failed_cleanup_enabled))
        .bind(i32::from(update.unexpected_exit_enabled))
        .bind(update.stale_observation_secs)
        .bind(&updated_at)
        .bind(update.actor_api_key_id.as_deref())
        .bind(update.update_unexpected_exit_enabled)
        .bind(update.update_stale_observation_secs)
        .execute(&self.pool)
        .await
        .map_err(store_error)?;
        self.get_alert_configuration(organization_id).await
    }

    /// Record an alert once per dedupe key, whichever instance raises it.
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
        let inserted = sqlx::query(
            "INSERT INTO alert_events(
               id, organization_id, alert_type, severity, message,
               resource_type, resource_id, dedupe_key, created_at
             ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
             ON CONFLICT (organization_id, dedupe_key) DO NOTHING",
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
        .map_err(store_error)?;
        Ok(inserted.rows_affected() == 1)
    }

    /// Atomically record a deduped alert and enqueue matching webhooks.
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
        let mut owned = self.connection().await?;
        owned.begin_immediate().await.map_err(store_error)?;
        let recorded = {
            let mut handle = owned.handle();
            let connection = postgres(&mut handle)?;
            let inserted = sqlx::query(
                "INSERT INTO alert_events(
                   id, organization_id, alert_type, severity, message,
                   resource_type, resource_id, dedupe_key, created_at
                 ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
                 ON CONFLICT (organization_id, dedupe_key) DO NOTHING",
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
            .execute(&mut *connection)
            .await
            .map_err(store_error)?;
            if inserted.rows_affected() != 1 {
                Ok(false)
            } else {
                let rows = sqlx::query(
                    "SELECT id, event_types_json FROM webhook_subscriptions
                     WHERE organization_id=$1 AND enabled=1
                       AND deleted_at IS NULL",
                )
                .bind(organization_id)
                .fetch_all(&mut *connection)
                .await
                .map_err(store_error)?;
                for row in rows {
                    let subscribed: Vec<String> =
                        serde_json::from_str(row.get::<String, _>("event_types_json").as_str())
                            .unwrap_or_default();
                    if !subscribed.iter().any(|value| value == alert_type) {
                        continue;
                    }
                    sqlx::query(
                        "INSERT INTO webhook_deliveries(
                           id, subscription_id, organization_id, event_id,
                           event_type, payload_json, status, attempt_count,
                           next_attempt_at, claim_token, claimed_at,
                           lease_expires_at, last_status_code, last_error,
                           created_at, updated_at
                         ) VALUES ($1, $2, $3, $4, $5, $6, 'pending', 0,
                                   $7, NULL, NULL, NULL, NULL, NULL, $8, $9)
                         ON CONFLICT (subscription_id, event_id) DO NOTHING",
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
                    .execute(&mut *connection)
                    .await
                    .map_err(store_error)?;
                }
                Ok(true)
            }
        };
        match recorded {
            Ok(value) => {
                owned.commit().await.map_err(store_error)?;
                Ok(value)
            }
            Err(err) => {
                let _ = owned.rollback().await;
                Err(err)
            }
        }
    }

    pub async fn list_alerts(
        &self,
        organization_id: &str,
        offset: i64,
        limit: i64,
    ) -> Result<(Vec<Value>, Option<i64>)> {
        let rows = sqlx::query(
            "SELECT id, alert_type, severity, message, resource_type,
                    resource_id, created_at FROM alert_events
             WHERE organization_id=$1 ORDER BY created_at DESC, id DESC
             LIMIT $2 OFFSET $3",
        )
        .bind(organization_id)
        .bind(limit + 1)
        .bind(offset)
        .fetch_all(&self.pool)
        .await
        .map_err(store_error)?;
        let has_more = rows.len() as i64 > limit;
        Ok((
            rows.iter()
                .take(limit as usize)
                .map(|row| Value::Object(row.to_map()))
                .collect(),
            if has_more { Some(offset + limit) } else { None },
        ))
    }

    pub async fn get_retention_policy(&self, organization_id: &str) -> Result<RetentionPolicy> {
        let row = sqlx::query("SELECT * FROM retention_policies WHERE organization_id=$1")
            .bind(organization_id)
            .fetch_optional(&self.pool)
            .await
            .map_err(store_error)?;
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
            operational_days: row.get::<i32, _>("operational_days"),
            audit_days: row.get::<i32, _>("audit_days"),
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
            "INSERT INTO retention_policies AS r (
               organization_id, operational_days, audit_days, version,
               updated_at, updated_by_api_key_id
             ) VALUES ($1, $2, $3, 1, $4, $5)
             ON CONFLICT (organization_id) DO UPDATE SET
               operational_days=excluded.operational_days,
               audit_days=excluded.audit_days,
               version=r.version+1,
               updated_at=excluded.updated_at,
               updated_by_api_key_id=excluded.updated_by_api_key_id",
        )
        .bind(organization_id)
        .bind(update.operational_days as i32)
        .bind(update.audit_days as i32)
        .bind(&updated_at)
        .bind(update.actor_api_key_id.as_deref())
        .execute(&self.pool)
        .await
        .map_err(store_error)?;
        self.get_retention_policy(organization_id).await
    }

    /// Delete one tenant's aged history, all in one transaction.
    pub async fn apply_retention(
        &self,
        organization_id: &str,
        timestamp: &str,
    ) -> Result<BTreeMap<String, i64>> {
        let policy = self.get_retention_policy(organization_id).await?;
        let when = parse_time(timestamp)
            .ok_or_else(|| invalid("timestamp must be an ISO-8601 timestamp"))?;
        let operational_before = isoformat(when - Duration::days(policy.operational_days as i64));
        let audit_before = isoformat(when - Duration::days(policy.audit_days as i64));
        let statements: Vec<(&str, &str, &str)> = vec![
            (
                "alerts_deleted",
                "DELETE FROM alert_events WHERE organization_id=$1 AND created_at<$2",
                &operational_before,
            ),
            (
                "denials_deleted",
                "DELETE FROM policy_denials WHERE organization_id=$1 AND created_at<$2",
                &operational_before,
            ),
            (
                "observations_deleted",
                "DELETE FROM provider_observations WHERE organization_id=$1 AND observed_at<$2",
                &operational_before,
            ),
            (
                "audit_deleted",
                "DELETE FROM audit_log WHERE organization_id=$1 \
                 AND created_at COLLATE \"C\" < $2",
                &audit_before,
            ),
        ];
        let mut deleted = BTreeMap::new();
        let mut owned = self.connection().await?;
        owned.begin_immediate().await.map_err(store_error)?;
        let outcome = {
            let mut handle = owned.handle();
            let connection = postgres(&mut handle)?;
            let mut counts = BTreeMap::new();
            for (name, statement, cutoff) in &statements {
                let result = sqlx::query(statement)
                    .bind(organization_id)
                    .bind(*cutoff)
                    .execute(&mut *connection)
                    .await
                    .map_err(store_error)?;
                counts.insert((*name).to_string(), result.rows_affected() as i64);
            }
            Ok::<_, ControlPlaneError>(counts)
        };
        match outcome {
            Ok(counts) => {
                owned.commit().await.map_err(store_error)?;
                deleted.extend(counts);
            }
            Err(err) => {
                let _ = owned.rollback().await;
                return Err(err);
            }
        }
        Ok(deleted)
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
            "INSERT INTO provider_health AS h (
               backend, status, checked_at, message,
               checked_by_api_key_id) VALUES ($1, $2, $3, $4, $5)
             ON CONFLICT (backend) DO UPDATE SET
               status=excluded.status, checked_at=excluded.checked_at,
               message=excluded.message,
               checked_by_api_key_id=excluded.checked_by_api_key_id
             WHERE h.checked_at <= excluded.checked_at",
        )
        .bind(backend)
        .bind(status)
        .bind(checked_at)
        .bind(message)
        .bind(actor_api_key_id)
        .execute(&self.pool)
        .await
        .map_err(store_error)?;
        Ok(result.rows_affected() == 1)
    }

    pub async fn list_provider_health(&self) -> Result<BTreeMap<String, Value>> {
        let rows = sqlx::query(
            "SELECT backend, status, checked_at, message
             FROM provider_health ORDER BY backend",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(store_error)?;
        Ok(rows
            .iter()
            .map(|row| {
                let backend: String = row.get("backend");
                (backend, Value::Object(row.to_map()))
            })
            .collect())
    }
}

/// The sandbox columns plus the two derived ones every listing carries.
const SANDBOX_SELECT: &str = r#"
    SELECT s.*,
           (SELECT COUNT(*) FROM sandbox_creation_attempts a
            WHERE a.sandbox_id = s.id) AS attempt_count,
           (SELECT name FROM api_keys k
            WHERE k.id = s.creator_api_key_id) AS creator_api_key_name,
           (SELECT name FROM api_keys k
            WHERE k.id = s.terminated_by_api_key_id) AS terminated_by_api_key_name
    FROM sandboxes s
"#;

impl PostgresStore {
    // -- Sandbox reads ------------------------------------------------------

    pub async fn failed_sandbox_count(&self, organization_id: &str, since: &str) -> Result<i64> {
        let row = sqlx::query(
            "SELECT COUNT(*) AS failed FROM sandboxes
             WHERE organization_id=$1
             AND failed_at IS NOT NULL AND failed_at>=$2",
        )
        .bind(organization_id)
        .bind(since)
        .fetch_one(&self.pool)
        .await
        .map_err(store_error)?;
        Ok(row.get::<i64, _>("failed"))
    }

    pub async fn long_running_sandboxes(
        &self,
        organization_id: &str,
        started_before: &str,
    ) -> Result<Vec<String>> {
        let rows = sqlx::query(
            "SELECT s.id FROM sandboxes s WHERE s.organization_id=$1
             AND s.status IN ('creating', 'running', 'stopping')
             AND s.created_at<=$2 ORDER BY s.created_at",
        )
        .bind(organization_id)
        .bind(started_before)
        .fetch_all(&self.pool)
        .await
        .map_err(store_error)?;
        Ok(rows.iter().map(|row| row.get::<String, _>("id")).collect())
    }

    pub async fn stale_observation_sandboxes(
        &self,
        organization_id: &str,
        observed_before: &str,
    ) -> Result<Vec<SandboxRecord>> {
        let query = format!(
            "{SANDBOX_SELECT} WHERE s.organization_id=$1
             AND s.status IN ('creating', 'running', 'stopping')
             AND COALESCE(
                 s.last_provider_observed_at,
                 s.running_at,
                 s.created_at
             ) < $2
             ORDER BY COALESCE(
                 s.last_provider_observed_at,
                 s.running_at,
                 s.created_at
             ), s.id"
        );
        let rows = sqlx::query(&query)
            .bind(organization_id)
            .bind(observed_before)
            .fetch_all(&self.pool)
            .await
            .map_err(store_error)?;
        Ok(rows.iter().map(sandbox_from_pg_row).collect())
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
            if !crate::control_plane::store::LIFECYCLE_ISSUE_TYPES.contains(&issue_type) {
                return Err(invalid(format!(
                    "unsupported lifecycle issue_type: {issue_type}"
                )));
            }
        }
        let normalized_backend = backend.map(|value| value.trim().to_lowercase());
        let mut clauses = vec!["s.organization_id=$1".to_string()];
        if let Some(_backend) = normalized_backend.as_deref() {
            clauses.push("s.backend=$2".to_string());
        }
        let query = format!(
            "{SANDBOX_SELECT} WHERE {}
             ORDER BY COALESCE(
                 s.last_provider_observed_at,
                 s.failed_at,
                 s.terminated_at,
                 s.created_at
             ) DESC, s.id DESC",
            clauses.join(" AND ")
        );
        let mut statement = sqlx::query(&query).bind(organization_id);
        if let Some(backend) = normalized_backend.as_deref() {
            statement = statement.bind(backend);
        }
        let rows = statement.fetch_all(&self.pool).await.map_err(store_error)?;
        let mut matched = Vec::new();
        for row in &rows {
            let record = sandbox_from_pg_row(row);
            let issues =
                crate::control_plane::store::classify_lifecycle_issues(&record, stale_before);
            if issues.is_empty() {
                continue;
            }
            if let Some(issue_type) = issue_type {
                if !issues.iter().any(|issue| issue == issue_type) {
                    continue;
                }
            }
            matched.push(crate::control_plane::store::lifecycle_issue_item(
                &record, &issues, issue_type,
            ));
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

    /// Return tenant-scoped operational history for a sandbox.
    pub async fn sandbox_detail(&self, organization_id: &str, sandbox_id: &str) -> Result<Value> {
        let mut owned = self.connection().await?;
        let detail = {
            let mut handle = owned.handle();
            let connection = postgres(&mut handle)?;
            let sandbox = self
                .records
                .load(&mut *connection, sandbox_id, Some(organization_id))
                .await?;
            let attempts = sqlx::query(
                "SELECT attempt_number, status, error_json, retry_status,
                        cleanup_status, provider_resource_id, started_at,
                        completed_at
                 FROM sandbox_creation_attempts WHERE sandbox_id=$1
                 ORDER BY attempt_number",
            )
            .bind(sandbox_id)
            .fetch_all(&mut *connection)
            .await
            .map_err(store_error)?;
            let executions = sqlx::query(
                "SELECT id, request_id, status, response_json, error,
                        created_at, completed_at FROM executions
                 WHERE sandbox_id=$1 AND organization_id=$2
                 ORDER BY created_at DESC",
            )
            .bind(sandbox_id)
            .bind(organization_id)
            .fetch_all(&mut *connection)
            .await
            .map_err(store_error)?;
            let cost = sqlx::query(
                "SELECT billable_seconds, estimated_cost_usd,
                        provider_reported_cost_usd, effective_cost_usd,
                        customer_cost_usd, currency, pricing_source,
                        cost_state, updated_at FROM lifecycle_costs
                 WHERE sandbox_id=$1 AND organization_id=$2",
            )
            .bind(sandbox_id)
            .bind(organization_id)
            .fetch_optional(&mut *connection)
            .await
            .map_err(store_error)?;
            let observations = sqlx::query(
                "SELECT observation_id, provider_resource_id, status,
                        observed_at, provider_cost_usd, currency, missing
                 FROM provider_observations
                 WHERE sandbox_id=$1 AND organization_id=$2
                 ORDER BY observed_at DESC",
            )
            .bind(sandbox_id)
            .bind(organization_id)
            .fetch_all(&mut *connection)
            .await
            .map_err(store_error)?;
            crate::control_plane::costs::sandbox_detail_from_rows(
                &sandbox,
                &attempts
                    .iter()
                    .map(|row| Value::Object(row.to_map()))
                    .collect::<Vec<_>>(),
                &executions
                    .iter()
                    .map(|row| Value::Object(row.to_map()))
                    .collect::<Vec<_>>(),
                cost.as_ref()
                    .map(|row| Value::Object(row.to_map()))
                    .as_ref(),
                &observations
                    .iter()
                    .map(|row| Value::Object(row.to_map()))
                    .collect::<Vec<_>>(),
            )
        };
        owned.commit().await.map_err(store_error)?;
        Ok(detail)
    }

    // -- Executions ---------------------------------------------------------

    pub fn fingerprint_execution_request(&self, payload: &Value) -> String {
        request_fingerprint(&self.pepper, payload)
    }

    /// Claim a request ID once, whichever instances receive it.
    pub async fn begin_execution(
        &self,
        organization_id: &str,
        sandbox_id: &str,
        request_id: &str,
        request_fingerprint: Option<&str>,
    ) -> Result<(String, Option<Value>)> {
        let execution_id = new_id("exe");
        let inserted = sqlx::query(
            "INSERT INTO executions(
               id, organization_id, sandbox_id, request_id, status,
               created_at, request_fingerprint
             ) VALUES ($1, $2, $3, $4, 'running', $5, $6)
             ON CONFLICT (organization_id, sandbox_id, request_id)
             DO NOTHING",
        )
        .bind(&execution_id)
        .bind(organization_id)
        .bind(sandbox_id)
        .bind(request_id)
        .bind(now())
        .bind(request_fingerprint)
        .execute(&self.pool)
        .await
        .map_err(store_error)?;
        if inserted.rows_affected() == 1 {
            return Ok((execution_id, None));
        }
        let row = sqlx::query(
            "SELECT id, status, response_json, error,
                    request_fingerprint FROM executions
             WHERE organization_id=$1 AND sandbox_id=$2
                   AND request_id=$3",
        )
        .bind(organization_id)
        .bind(sandbox_id)
        .bind(request_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(store_error)?;
        let Some(row) = row else {
            // Only reachable above READ COMMITTED; never invent a result.
            return Err(conflict("execution claim is not visible"));
        };
        let map = row.to_map();
        let replay =
            crate::control_plane::executions::replay_claimed_execution(&map, request_fingerprint)?;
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
        let mut owned = self.connection().await?;
        owned.begin_immediate().await.map_err(store_error)?;
        let written = {
            let mut handle = owned.handle();
            let connection = postgres(&mut handle)?;
            sqlx::query(
                "UPDATE executions
                 SET status='completed', response_json=$1, completed_at=$2
                 WHERE id=$3",
            )
            .bind(serde_json::to_string(&persisted).unwrap_or_default())
            .bind(now())
            .bind(execution_id)
            .execute(&mut *connection)
            .await
            .map_err(store_error)?;
            match agent_usage {
                Some(usage) => insert_agent_usage_on(&mut *connection, execution_id, usage).await,
                None => Ok(()),
            }
        };
        match written {
            Ok(()) => owned.commit().await.map_err(store_error),
            Err(err) => {
                let _ = owned.rollback().await;
                Err(err)
            }
        }
    }

    pub async fn fail_execution(
        &self,
        execution_id: &str,
        error: &str,
        agent_usage: Option<&Value>,
    ) -> Result<()> {
        let mut owned = self.connection().await?;
        owned.begin_immediate().await.map_err(store_error)?;
        let written = {
            let mut handle = owned.handle();
            let connection = postgres(&mut handle)?;
            sqlx::query(
                "UPDATE executions
                 SET status='failed', error=$1, completed_at=$2
                 WHERE id=$3",
            )
            .bind(error)
            .bind(now())
            .bind(execution_id)
            .execute(&mut *connection)
            .await
            .map_err(store_error)?;
            match agent_usage {
                Some(usage) => insert_agent_usage_on(&mut *connection, execution_id, usage).await,
                None => Ok(()),
            }
        };
        match written {
            Ok(()) => owned.commit().await.map_err(store_error),
            Err(err) => {
                let _ = owned.rollback().await;
                Err(err)
            }
        }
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
            "SELECT status, response_json, error, request_fingerprint
             FROM executions
             WHERE organization_id=$1 AND sandbox_id=$2 AND request_id=$3",
        )
        .bind(organization_id)
        .bind(sandbox_id)
        .bind(request_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(store_error)?;
        let map = row.as_ref().map(|row| row.to_map());
        crate::control_plane::executions::replay_cached_execution(map.as_ref(), fingerprint, agent)
    }
}

/// One usage row per execution, atomic with its completion.
async fn insert_agent_usage_on(
    connection: &mut PgConnection,
    execution_id: &str,
    usage: &Value,
) -> Result<()> {
    sqlx::query(
        "INSERT INTO agent_usage(
           execution_id, organization_id, sandbox_id, usage_json, created_at)
         SELECT id, organization_id, sandbox_id, $1, $2
         FROM executions WHERE id=$3
         ON CONFLICT (execution_id) DO NOTHING",
    )
    .bind(serde_json::to_string(usage).unwrap_or_default())
    .bind(now())
    .bind(execution_id)
    .execute(&mut *connection)
    .await
    .map_err(store_error)?;
    Ok(())
}

impl PostgresStore {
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
        let mut owned = self.connection().await?;
        owned.begin_immediate().await.map_err(store_error)?;
        let written = {
            let mut handle = owned.handle();
            let connection = postgres(&mut handle)?;
            // One writer per sandbox at a time: two that trimmed from the
            // same snapshot would each leave their own row over the cap.
            sqlx::query("SELECT pg_advisory_xact_lock($1)")
                .bind(crate::control_plane::store_postgres::lock_key(
                    "samples",
                    organization_id,
                    sandbox_id,
                ))
                .execute(&mut *connection)
                .await
                .map_err(store_error)?;
            sqlx::query(
                "INSERT INTO resource_samples(
                   organization_id, sandbox_id, collected_at, sample_json)
                 SELECT organization_id, id, $1, $2 FROM sandboxes
                 WHERE organization_id=$3 AND id=$4 AND status='running'",
            )
            .bind(&collected_at)
            .bind(serde_json::to_string(sample).unwrap_or_default())
            .bind(organization_id)
            .bind(sandbox_id)
            .execute(&mut *connection)
            .await
            .map_err(store_error)?;
            sqlx::query(
                "DELETE FROM resource_samples
                 WHERE organization_id=$1 AND sandbox_id=$2
                 AND id NOT IN (
                     SELECT id FROM resource_samples
                     WHERE organization_id=$1 AND sandbox_id=$2
                     ORDER BY id DESC LIMIT 240)",
            )
            .bind(organization_id)
            .bind(sandbox_id)
            .execute(&mut *connection)
            .await
            .map_err(store_error)?;
            Ok::<_, ControlPlaneError>(())
        };
        match written {
            Ok(()) => owned.commit().await.map_err(store_error),
            Err(err) => {
                let _ = owned.rollback().await;
                Err(err)
            }
        }
    }

    /// Return bounded, tenant-scoped history in chronological order.
    pub async fn resource_samples(
        &self,
        organization_id: &str,
        sandbox_id: &str,
    ) -> Result<Vec<Value>> {
        let rows = sqlx::query(
            "SELECT sample_json FROM resource_samples
             WHERE organization_id=$1 AND sandbox_id=$2
             ORDER BY id DESC LIMIT 240",
        )
        .bind(organization_id)
        .bind(sandbox_id)
        .fetch_all(&self.pool)
        .await
        .map_err(store_error)?;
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
        sqlx::query("DELETE FROM resource_samples WHERE collected_at<$1")
            .bind(before)
            .execute(&self.pool)
            .await
            .map_err(store_error)?;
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
        let mut clauses = vec!["a.organization_id=$1".to_string()];
        let mut binds: Vec<String> = Vec::new();
        if let Some(sandbox_id) = sandbox_id {
            binds.push(sandbox_id.to_string());
            clauses.push(format!("a.sandbox_id=${}", binds.len() + 1));
        }
        if let Some(start_at) = start_at {
            binds.push(isoformat(start_at));
            clauses.push(format!("a.created_at>=${}", binds.len() + 1));
        }
        if let Some(end_at) = end_at {
            binds.push(isoformat(end_at));
            clauses.push(format!("a.created_at<${}", binds.len() + 1));
        }
        let query = format!(
            "SELECT a.*, s.backend FROM agent_usage a
             JOIN sandboxes s ON s.id=a.sandbox_id
             WHERE {} ORDER BY a.created_at DESC, a.execution_id",
            clauses.join(" AND ")
        );
        let mut statement = sqlx::query(&query).bind(organization_id);
        for value in &binds {
            statement = statement.bind(value);
        }
        let rows = statement.fetch_all(&self.pool).await.map_err(store_error)?;
        let mut runs = Vec::with_capacity(rows.len());
        for row in &rows {
            let mut map = row.to_map();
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
        // Before the read, so an invalid grouping is reported first.
        crate::control_plane::executions::validate_agent_grouping(group_by).map_err(invalid)?;
        let runs = self.agent_runs(organization_id, None, start, end).await?;
        crate::control_plane::executions::summarize_agent_runs(&runs, group_by).map_err(invalid)
    }

    /// Meter a request once: one usage event and its two ledger entries.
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
        let mut owned = self.connection().await?;
        owned.begin_immediate().await.map_err(store_error)?;
        let written = {
            let mut handle = owned.handle();
            let connection = postgres(&mut handle)?;
            let inserted = sqlx::query(
                "INSERT INTO usage_events(
                   id, organization_id, sandbox_id, execution_id,
                   request_id, metric, quantity, unit,
                   provider_cost_usd, customer_cost_usd, created_at
                 ) VALUES ($1, $2, $3, $4, $5, 'runtime_seconds', $6,
                           'second', $7, $8, $9)
                 ON CONFLICT (organization_id, sandbox_id, request_id,
                              metric) DO NOTHING",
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
            .execute(&mut *connection)
            .await
            .map_err(store_error)?;
            if inserted.rows_affected() != 1 {
                Ok(false)
            } else {
                for (kind, amount) in [
                    ("provider_cost", provider_cost_usd),
                    ("customer_cost", customer_cost_usd),
                ] {
                    sqlx::query(
                        "INSERT INTO ledger_entries(
                           id, organization_id, sandbox_id,
                           usage_event_id, kind, amount_usd,
                           price_version, created_at
                         ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
                    )
                    .bind(new_id("led"))
                    .bind(organization_id)
                    .bind(sandbox_id)
                    .bind(&event_id)
                    .bind(kind)
                    .bind(amount)
                    .bind(price_version)
                    .bind(&created_at)
                    .execute(&mut *connection)
                    .await
                    .map_err(store_error)?;
                }
                Ok(true)
            }
        };
        match written {
            Ok(value) => {
                owned.commit().await.map_err(store_error)?;
                Ok(value)
            }
            Err(err) => {
                let _ = owned.rollback().await;
                Err(err)
            }
        }
    }

    pub async fn summarize_costs(
        &self,
        organization_id: &str,
        group_by: &str,
        start: Option<&str>,
        end: Option<&str>,
    ) -> Result<Vec<Value>> {
        if let Some(message) = crate::control_plane::costs::validate_cost_grouping(group_by) {
            return Err(invalid(message));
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
        let mut clauses = vec!["u.organization_id=$1".to_string()];
        let mut binds = Vec::new();
        if let Some(start_at) = start_at {
            binds.push(isoformat(start_at));
            clauses.push(format!("u.created_at >= ${}", binds.len() + 1));
        }
        if let Some(end_at) = end_at {
            binds.push(isoformat(end_at));
            clauses.push(format!("u.created_at < ${}", binds.len() + 1));
        }
        let usage_query = format!(
            "SELECT u.sandbox_id, s.backend, u.created_at, u.quantity,
                    u.provider_cost_usd, u.customer_cost_usd
             FROM usage_events u
             JOIN sandboxes s ON s.id = u.sandbox_id
             WHERE {}
               AND NOT EXISTS (SELECT 1 FROM lifecycle_costs lc
                               WHERE lc.sandbox_id = u.sandbox_id)
             ORDER BY u.created_at",
            clauses.join(" AND ")
        );
        let mut statement = sqlx::query(&usage_query).bind(organization_id);
        for value in &binds {
            statement = statement.bind(value);
        }
        let usage_rows = statement.fetch_all(&self.pool).await.map_err(store_error)?;
        let lifecycle_rows = sqlx::query(
            "SELECT l.sandbox_id, s.backend, l.created_at,
                    l.billable_seconds_delta AS quantity,
                    l.provider_delta_usd AS provider_cost_usd,
                    l.customer_delta_usd AS customer_cost_usd
             FROM lifecycle_ledger_entries l
             JOIN sandboxes s ON s.id = l.sandbox_id
             WHERE l.organization_id=$1",
        )
        .bind(organization_id)
        .fetch_all(&self.pool)
        .await
        .map_err(store_error)?;
        let usage = usage_rows
            .iter()
            .map(|row| row.cost_row())
            .collect::<Vec<crate::control_plane::costs::CostRow>>();
        let lifecycle = lifecycle_rows
            .iter()
            .map(|row| row.cost_row())
            .collect::<Vec<crate::control_plane::costs::CostRow>>();
        Ok(crate::control_plane::costs::summarize_cost_rows(
            &usage, &lifecycle, group_by, start_at, end_at,
        )
        .into_iter()
        .map(|summary| {
            json!({
                "key": summary.key,
                "runtime_seconds": summary.runtime_seconds,
                "provider_cost_usd": summary.provider_cost_usd,
                "customer_cost_usd": summary.customer_cost_usd,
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
                r#"SELECT id, sandbox_id, request_id, metric, quantity, unit,
                          provider_cost_usd, customer_cost_usd, created_at
                   FROM usage_events WHERE organization_id=$1
                   ORDER BY created_at, id COLLATE "C" LIMIT $2 OFFSET $3"#,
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
                r#"SELECT c.sandbox_id, s.backend, c.billable_seconds,
                          c.estimated_cost_usd, c.provider_reported_cost_usd,
                          c.effective_cost_usd, c.customer_cost_usd, c.currency,
                          c.pricing_source, c.cost_state, c.updated_at
                   FROM lifecycle_costs c JOIN sandboxes s ON s.id=c.sandbox_id
                   WHERE c.organization_id=$1
                   ORDER BY c.updated_at, c.sandbox_id COLLATE "C"
                   LIMIT $2 OFFSET $3"#,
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
                r#"SELECT id, sandbox_id, kind, reference_id, runtime_seconds,
                          provider_delta_usd, customer_delta_usd, cost_state,
                          created_at FROM (
                       SELECT id, organization_id, sandbox_id, kind,
                              usage_event_id AS reference_id,
                              '0' AS runtime_seconds,
                              CASE WHEN kind='provider_cost'
                                  THEN amount_usd ELSE '0' END AS provider_delta_usd,
                              CASE WHEN kind='customer_cost'
                                  THEN amount_usd ELSE '0' END AS customer_delta_usd,
                              'execution' AS cost_state, created_at
                       FROM ledger_entries
                       UNION ALL
                       SELECT id, organization_id, sandbox_id, 'lifecycle' AS kind,
                              observation_id AS reference_id,
                              billable_seconds_delta AS runtime_seconds,
                              provider_delta_usd, customer_delta_usd, cost_state,
                              created_at FROM lifecycle_ledger_entries
                   ) AS entries WHERE organization_id=$1
                   ORDER BY created_at COLLATE "C", id COLLATE "C"
                   LIMIT $2 OFFSET $3"#,
            ),
            _ => return Err(invalid("unsupported export kind")),
        };
        let rows = sqlx::query(query)
            .bind(organization_id)
            .bind(limit + 1)
            .bind(offset)
            .fetch_all(&self.pool)
            .await
            .map_err(store_error)?;
        let has_more = rows.len() as i64 > limit;
        let items = rows
            .iter()
            .take(limit as usize)
            .map(|row| Value::Object(row.to_map()))
            .collect();
        Ok((
            columns.iter().map(|value| value.to_string()).collect(),
            items,
            if has_more { Some(offset + limit) } else { None },
        ))
    }

    // -- Webhooks -----------------------------------------------------------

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
               id, organization_id, url, signing_secret,
               event_types_json, enabled, created_at,
               created_by_api_key_id, deleted_at
             ) VALUES ($1, $2, $3, $4, $5, 1, $6, $7, NULL)",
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
        .map_err(store_error)?;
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
             WHERE organization_id=$1 AND deleted_at IS NULL
             ORDER BY created_at DESC, id DESC",
        )
        .bind(organization_id)
        .fetch_all(&self.pool)
        .await
        .map_err(store_error)?;
        Ok(rows
            .iter()
            .map(|row| {
                json!({
                    "id": row.get::<String, _>("id"),
                    "url": row.get::<String, _>("url"),
                    "event_types": serde_json::from_str::<Value>(
                        row.get::<String, _>("event_types_json").as_str())
                        .unwrap_or_else(|_| json!([])),
                    "enabled": row.get::<i32, _>("enabled") != 0,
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
            "UPDATE webhook_subscriptions
             SET enabled=0, deleted_at=$1
             WHERE id=$2 AND organization_id=$3 AND deleted_at IS NULL",
        )
        .bind(now_text)
        .bind(webhook_id)
        .bind(organization_id)
        .execute(&self.pool)
        .await
        .map_err(store_error)?;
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
        let mut owned = self.connection().await?;
        owned.begin_immediate().await.map_err(store_error)?;
        let outcome = {
            let mut handle = owned.handle();
            let connection = postgres(&mut handle)?;
            let rows = sqlx::query(
                "SELECT id, event_types_json FROM webhook_subscriptions
                 WHERE organization_id=$1 AND enabled=1
                   AND deleted_at IS NULL",
            )
            .bind(organization_id)
            .fetch_all(&mut *connection)
            .await
            .map_err(store_error)?;
            let mut count = 0;
            for row in rows {
                let subscribed: Vec<String> =
                    serde_json::from_str(row.get::<String, _>("event_types_json").as_str())
                        .unwrap_or_default();
                if !subscribed.iter().any(|value| value == event_type) {
                    continue;
                }
                let insert = sqlx::query(
                    "INSERT INTO webhook_deliveries(
                       id, subscription_id, organization_id, event_id,
                       event_type, payload_json, status, attempt_count,
                       next_attempt_at, last_status_code, last_error,
                       created_at, updated_at
                     ) VALUES ($1, $2, $3, $4, $5, $6, 'pending', 0,
                               $7, NULL, NULL, $8, $9)
                     ON CONFLICT (subscription_id, event_id) DO NOTHING",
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
                .execute(&mut *connection)
                .await
                .map_err(store_error)?;
                if insert.rows_affected() == 1 {
                    count += 1;
                }
            }
            Ok::<_, ControlPlaneError>(count)
        };
        match outcome {
            Ok(count) => {
                owned.commit().await.map_err(store_error)?;
                inserted += count;
            }
            Err(err) => {
                let _ = owned.rollback().await;
                return Err(err);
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
        let mut owned = self.connection().await?;
        owned.begin_immediate().await.map_err(store_error)?;
        let outcome = {
            let mut handle = owned.handle();
            let connection = postgres(&mut handle)?;
            sqlx::query(
                "UPDATE webhook_deliveries
                 SET status='dead_letter',
                     claim_token=NULL,
                     claimed_at=NULL,
                     lease_expires_at=NULL,
                     last_error=COALESCE(
                         last_error,
                         'delivery lease expired after max attempts'
                     ),
                     updated_at=$1
                 WHERE status='delivering'
                   AND (lease_expires_at IS NULL OR lease_expires_at<=$1)
                   AND attempt_count>=$2",
            )
            .bind(now_text)
            .bind(max_attempts)
            .execute(&mut *connection)
            .await
            .map_err(store_error)?;
            let rows = sqlx::query(
                "WITH due AS (
                     SELECT d.id
                     FROM webhook_deliveries d
                     JOIN webhook_subscriptions s ON s.id = d.subscription_id
                     WHERE d.attempt_count<$1
                       AND (
                           (d.status='pending' AND d.next_attempt_at<=$2)
                           OR (
                               d.status='delivering'
                               AND (d.lease_expires_at IS NULL OR d.lease_expires_at<=$2)
                           )
                       )
                       AND s.enabled=1
                       AND s.deleted_at IS NULL
                     ORDER BY d.next_attempt_at, d.created_at, d.id
                     FOR UPDATE OF d SKIP LOCKED
                     LIMIT $3
                 )
                 UPDATE webhook_deliveries d
                 SET status='delivering',
                     attempt_count=d.attempt_count+1,
                     claim_token=$4,
                     claimed_at=$2,
                     lease_expires_at=$5,
                     updated_at=$2
                 FROM due, webhook_subscriptions s
                 WHERE d.id = due.id AND s.id = d.subscription_id
                 RETURNING d.id AS delivery_id, d.subscription_id,
                           d.organization_id, d.event_id, d.event_type,
                           d.payload_json, d.attempt_count,
                           d.claim_token, s.url, s.signing_secret",
            )
            .bind(max_attempts)
            .bind(now_text)
            .bind(limit)
            .bind(claim_token)
            .bind(lease_expires_at)
            .fetch_all(&mut *connection)
            .await
            .map_err(store_error)?;
            Ok::<_, ControlPlaneError>(
                rows.iter()
                    .map(|row| Value::Object(row.to_map()))
                    .collect::<Vec<_>>(),
            )
        };
        match outcome {
            Ok(claimed) => {
                owned.commit().await.map_err(store_error)?;
                Ok(claimed)
            }
            Err(err) => {
                let _ = owned.rollback().await;
                Err(err)
            }
        }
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
             SET status=$1, attempt_count=$2, next_attempt_at=$3,
                 claim_token=NULL, claimed_at=NULL, lease_expires_at=NULL,
                 last_status_code=$4, last_error=$5, updated_at=$6
             WHERE id=$7 AND status='delivering' AND claim_token=$8",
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
        .map_err(store_error)?;
        Ok(result.rows_affected() == 1)
    }

    pub async fn list_webhook_deliveries(
        &self,
        organization_id: &str,
        subscription_id: Option<&str>,
        limit: i64,
    ) -> Result<Vec<Value>> {
        let mut clauses = vec!["organization_id=$1".to_string()];
        if subscription_id.is_some() {
            clauses.push("subscription_id=$2".to_string());
        }
        let query = format!(
            "SELECT id, subscription_id, event_id, event_type, status,
                    attempt_count, next_attempt_at, last_status_code,
                    last_error, created_at, updated_at
             FROM webhook_deliveries
             WHERE {}
             ORDER BY created_at DESC, id DESC
             LIMIT ${}",
            clauses.join(" AND "),
            clauses.len() + 1
        );
        let mut statement = sqlx::query(&query).bind(organization_id);
        if let Some(subscription_id) = subscription_id {
            statement = statement.bind(subscription_id);
        }
        let rows = statement
            .bind(limit)
            .fetch_all(&self.pool)
            .await
            .map_err(store_error)?;
        Ok(rows.iter().map(|row| Value::Object(row.to_map())).collect())
    }
}

#[async_trait]
impl AttachmentStorage for PostgresStore {
    async fn transaction(&self) -> std::result::Result<OwnedConnection, AttachmentError> {
        self.records.attachment_repository().transaction().await
    }

    async fn load_authority(
        &self,
        connection: Connection<'_>,
        organization_id: &str,
        sandbox_id: &str,
    ) -> std::result::Result<SandboxAuthority, AttachmentError> {
        self.records
            .attachment_repository()
            .load_authority(connection, organization_id, sandbox_id)
            .await
    }

    async fn load(
        &self,
        connection: Connection<'_>,
        organization_id: &str,
        sandbox_id: &str,
    ) -> std::result::Result<AttachmentRecord, AttachmentError> {
        self.records
            .attachment_repository()
            .load(connection, organization_id, sandbox_id)
            .await
    }

    async fn publish(
        &self,
        connection: Connection<'_>,
        organization_id: &str,
        sandbox_id: &str,
        descriptor: &AttachmentDescriptor,
        expected_generation: i64,
    ) -> std::result::Result<AttachmentRecord, AttachmentError> {
        self.records
            .attachment_repository()
            .publish(
                connection,
                organization_id,
                sandbox_id,
                descriptor,
                expected_generation,
            )
            .await
    }

    async fn invalidate(
        &self,
        connection: Connection<'_>,
        organization_id: &str,
        sandbox_id: &str,
        expected_generation: Option<i64>,
    ) -> std::result::Result<bool, AttachmentError> {
        self.records
            .attachment_repository()
            .invalidate(connection, organization_id, sandbox_id, expected_generation)
            .await
    }

    async fn load_binding(
        &self,
        connection: Connection<'_>,
        binding_id: &str,
    ) -> std::result::Result<Option<StoredBinding>, AttachmentError> {
        self.records
            .attachment_repository()
            .load_binding(connection, binding_id)
            .await
    }

    async fn save_binding(
        &self,
        connection: Connection<'_>,
        binding_id: &str,
        metadata: &(i64, String, String, String),
    ) -> std::result::Result<(), AttachmentError> {
        self.records
            .attachment_repository()
            .save_binding(connection, binding_id, metadata)
            .await
    }

    async fn revoke_binding(
        &self,
        connection: Connection<'_>,
        binding_id: &str,
    ) -> std::result::Result<(), AttachmentError> {
        self.records
            .attachment_repository()
            .revoke_binding(connection, binding_id)
            .await
    }
}

#[async_trait::async_trait]
#[async_trait]
impl SandboxRecordStore for PostgresStore {
    async fn claim_sandbox_creation(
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
        PostgresSandboxRecordStore::claim_sandbox_creation(
            &self.records,
            organization_id,
            backend,
            config,
            idempotency_key,
            request_payload,
            timestamp,
            hourly_rate_usd,
            currency,
            pricing_source,
            creator_api_key_id,
            enforce_policy,
            labels,
            incarnation_id,
        )
        .await
    }

    async fn find_idempotent_sandbox(
        &self,
        organization_id: &str,
        idempotency_key: &str,
        request_payload: &Value,
    ) -> Result<Option<SandboxRecord>> {
        PostgresSandboxRecordStore::find_idempotent_sandbox(
            &self.records,
            organization_id,
            idempotency_key,
            request_payload,
        )
        .await
    }

    async fn advance_sandbox_creation_failover(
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
        PostgresSandboxRecordStore::advance_sandbox_creation_failover(
            &self.records,
            sandbox_id,
            next_backend,
            next_hourly_rate_usd,
            error,
            retry_status,
            cleanup_status,
            timestamp,
            next_incarnation_id,
        )
        .await
    }

    async fn complete_sandbox_creation(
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
        PostgresSandboxRecordStore::complete_sandbox_creation(
            &self.records,
            sandbox_id,
            status,
            error,
            retry_status,
            cleanup_status,
            provider_resource_id,
            provider_uid,
            timestamp,
            hourly_rate_usd,
            publish,
        )
        .await
    }

    async fn get_sandbox(&self, organization_id: &str, sandbox_id: &str) -> Result<SandboxRecord> {
        PostgresSandboxRecordStore::get_sandbox(&self.records, organization_id, sandbox_id).await
    }

    async fn get_sandbox_internal(&self, sandbox_id: &str) -> Result<SandboxRecord> {
        PostgresSandboxRecordStore::get_sandbox_internal(&self.records, sandbox_id).await
    }

    async fn list_sandboxes(
        &self,
        organization_id: &str,
        labels: Option<&BTreeMap<String, String>>,
    ) -> Result<Vec<SandboxRecord>> {
        PostgresSandboxRecordStore::list_sandboxes(&self.records, organization_id, labels).await
    }

    async fn list_accruable_sandboxes(&self, organization_id: &str) -> Result<Vec<SandboxRecord>> {
        PostgresSandboxRecordStore::list_accruable_sandboxes(&self.records, organization_id).await
    }

    async fn update_sandbox_network(
        &self,
        organization_id: &str,
        sandbox_id: &str,
        network: &Value,
    ) -> Result<()> {
        PostgresSandboxRecordStore::update_sandbox_network(
            &self.records,
            organization_id,
            sandbox_id,
            network,
        )
        .await
    }

    async fn touch_sandbox_activity(&self, sandbox_ids: &[String], timestamp: &str) -> Result<()> {
        PostgresSandboxRecordStore::touch_sandbox_activity(&self.records, sandbox_ids, timestamp)
            .await
    }

    async fn begin_termination(
        &self,
        organization_id: &str,
        sandbox_id: &str,
        timestamp: &str,
        expected_version: Option<i32>,
    ) -> Result<SandboxRecord> {
        PostgresSandboxRecordStore::begin_termination(
            &self.records,
            organization_id,
            sandbox_id,
            timestamp,
            expected_version,
        )
        .await
    }

    async fn fail_termination(
        &self,
        sandbox_id: &str,
        timestamp: &str,
        error: &Value,
        expected_version: Option<i32>,
    ) -> Result<()> {
        PostgresSandboxRecordStore::fail_termination(
            &self.records,
            sandbox_id,
            timestamp,
            error,
            expected_version,
        )
        .await
    }

    async fn mark_lifecycle(
        &self,
        sandbox_id: &str,
        status: &str,
        timestamp: &str,
        actor_api_key_id: Option<&str>,
        reason: Option<&str>,
    ) -> Result<()> {
        PostgresSandboxRecordStore::mark_lifecycle(
            &self.records,
            sandbox_id,
            status,
            timestamp,
            actor_api_key_id,
            reason,
        )
        .await
    }

    async fn resource_is_held(&self, sandbox_id: &str) -> Result<bool> {
        PostgresSandboxRecordStore::resource_is_held(&self.records, sandbox_id).await
    }

    async fn claim_expired_sandboxes(
        &self,
        timestamp: &str,
        owner: &str,
        stale_before: &str,
        exclude_ids: &[String],
    ) -> Result<Vec<SandboxRecord>> {
        PostgresSandboxRecordStore::claim_expired_sandboxes(
            &self.records,
            timestamp,
            owner,
            stale_before,
            exclude_ids,
        )
        .await
    }

    async fn claim_idle_sandboxes(
        &self,
        timestamp: &str,
        owner: &str,
        stale_before: &str,
        default_idle_timeout_secs: Option<f64>,
        exclude_ids: &[String],
    ) -> Result<Vec<SandboxRecord>> {
        PostgresSandboxRecordStore::claim_idle_sandboxes(
            &self.records,
            timestamp,
            owner,
            stale_before,
            default_idle_timeout_secs,
            exclude_ids,
        )
        .await
    }

    async fn list_organization_ids(&self) -> Result<Vec<String>> {
        PostgresSandboxRecordStore::list_organization_ids(&self.records).await
    }

    async fn known_provider_resource_ids(
        &self,
        organization_id: &str,
        backend: &str,
    ) -> Result<BTreeSet<String>> {
        PostgresSandboxRecordStore::known_provider_resource_ids(
            &self.records,
            organization_id,
            backend,
        )
        .await
    }

    async fn claim_orphan_cleanup(
        &self,
        organization_id: &str,
        backend: &str,
        provider_resource_id: &str,
        observed_at: &str,
        claimed_at: &str,
        stale_before: &str,
    ) -> Result<Option<String>> {
        PostgresSandboxRecordStore::claim_orphan_cleanup(
            &self.records,
            organization_id,
            backend,
            provider_resource_id,
            observed_at,
            claimed_at,
            stale_before,
        )
        .await
    }

    async fn renew_orphan_cleanup_claim(
        &self,
        backend: &str,
        provider_resource_id: &str,
        claim_id: &str,
        claimed_at: &str,
    ) -> Result<bool> {
        PostgresSandboxRecordStore::renew_orphan_cleanup_claim(
            &self.records,
            backend,
            provider_resource_id,
            claim_id,
            claimed_at,
        )
        .await
    }

    async fn complete_orphan_cleanup(
        &self,
        backend: &str,
        provider_resource_id: &str,
        claim_id: &str,
        status: &str,
        completed_at: &str,
    ) -> Result<bool> {
        PostgresSandboxRecordStore::complete_orphan_cleanup(
            &self.records,
            backend,
            provider_resource_id,
            claim_id,
            status,
            completed_at,
        )
        .await
    }

    async fn record_snapshot(
        &self,
        organization_id: &str,
        backend: &str,
        snapshot_id: &str,
        sandbox_id: &str,
        kind: Option<&str>,
        created_at: &str,
    ) -> Result<Value> {
        PostgresSandboxRecordStore::record_snapshot(
            &self.records,
            organization_id,
            backend,
            snapshot_id,
            sandbox_id,
            kind,
            created_at,
        )
        .await
    }

    async fn snapshot_owner(&self, backend: &str, snapshot_id: &str) -> Result<Option<String>> {
        PostgresSandboxRecordStore::snapshot_owner(&self.records, backend, snapshot_id).await
    }

    async fn list_snapshots(&self, organization_id: &str) -> Result<Vec<Value>> {
        PostgresSandboxRecordStore::list_snapshots(&self.records, organization_id).await
    }

    async fn find_creation_attempt_by_incarnation(
        &self,
        organization_id: &str,
        incarnation_id: &str,
    ) -> Result<Option<Value>> {
        PostgresSandboxRecordStore::find_creation_attempt_by_incarnation(
            &self.records,
            organization_id,
            incarnation_id,
        )
        .await
    }

    async fn upsert_quarantined_resource(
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
        PostgresSandboxRecordStore::upsert_quarantined_resource(
            &self.records,
            organization_id,
            backend,
            provider_resource_id,
            classification,
            reason,
            observed_at,
            sandbox_id,
            incarnation_id,
            provenance_status,
        )
        .await
    }

    async fn list_quarantined_resources(
        &self,
        organization_id: &str,
        status: Option<&str>,
        backend: Option<&str>,
        limit: i64,
        offset: i64,
    ) -> Result<Vec<Value>> {
        PostgresSandboxRecordStore::list_quarantined_resources(
            &self.records,
            organization_id,
            status,
            backend,
            limit,
            offset,
        )
        .await
    }

    async fn get_quarantined_resource(
        &self,
        organization_id: &str,
        quarantine_id: &str,
    ) -> Result<Value> {
        PostgresSandboxRecordStore::get_quarantined_resource(
            &self.records,
            organization_id,
            quarantine_id,
        )
        .await
    }

    async fn claim_quarantine_termination(
        &self,
        organization_id: &str,
        quarantine_id: &str,
        claimed_at: &str,
        stale_before: &str,
        claim_token: &str,
    ) -> Result<Value> {
        PostgresSandboxRecordStore::claim_quarantine_termination(
            &self.records,
            organization_id,
            quarantine_id,
            claimed_at,
            stale_before,
            claim_token,
        )
        .await
    }

    async fn release_quarantine_termination(
        &self,
        organization_id: &str,
        quarantine_id: &str,
        claim_token: &str,
    ) -> Result<bool> {
        PostgresSandboxRecordStore::release_quarantine_termination(
            &self.records,
            organization_id,
            quarantine_id,
            claim_token,
        )
        .await
    }

    async fn resolve_quarantined_resource(
        &self,
        organization_id: &str,
        quarantine_id: &str,
        status: &str,
        evidence: &str,
        actor_api_key_id: Option<&str>,
        resolved_at: &str,
        expected_claim_token: Option<&str>,
    ) -> Result<Value> {
        PostgresSandboxRecordStore::resolve_quarantined_resource(
            &self.records,
            organization_id,
            quarantine_id,
            status,
            evidence,
            actor_api_key_id,
            resolved_at,
            expected_claim_token,
        )
        .await
    }
}

#[async_trait::async_trait]
#[async_trait]
impl SandboxStore for PostgresStore {
    fn attachment_repository(&self) -> Arc<dyn AttachmentStorage> {
        self.records.attachment_repository()
    }

    async fn ping(&self) -> Result<()> {
        PostgresStore::ping(self).await
    }

    async fn create_organization(&self, name: &str) -> Result<Value> {
        PostgresStore::create_organization(self, name).await
    }

    async fn issue_api_key(
        &self,
        organization_id: &str,
        name: &str,
        scopes: &[String],
        expires_at: Option<&str>,
    ) -> Result<Value> {
        PostgresStore::issue_api_key(self, organization_id, name, scopes, expires_at).await
    }

    async fn authenticate(&self, secret: &str) -> Result<Principal> {
        PostgresStore::authenticate(self, secret).await
    }

    async fn revoke_api_key(&self, organization_id: &str, key_id: &str) -> Result<()> {
        PostgresStore::revoke_api_key(self, organization_id, key_id).await
    }

    async fn list_api_keys(&self, organization_id: &str) -> Result<Vec<Value>> {
        PostgresStore::list_api_keys(self, organization_id).await
    }

    async fn create_web_session(
        &self,
        secret: &str,
        ttl_seconds: i64,
        timestamp: Option<&str>,
    ) -> Result<(String, String, String, Principal)> {
        PostgresStore::create_web_session(self, secret, ttl_seconds, timestamp).await
    }

    async fn authenticate_web_session(
        &self,
        token: &str,
        timestamp: Option<&str>,
    ) -> Result<(Principal, String)> {
        PostgresStore::authenticate_web_session(self, token, timestamp).await
    }

    async fn validate_session_csrf(&self, session_id: &str, token: Option<&str>) -> Result<bool> {
        PostgresStore::validate_session_csrf(self, session_id, token).await
    }

    async fn session_csrf_token(&self, session_id: &str) -> Result<String> {
        PostgresStore::session_csrf_token(self, session_id).await
    }

    async fn revoke_web_session(&self, session_id: &str, timestamp: Option<&str>) -> Result<()> {
        PostgresStore::revoke_web_session(self, session_id, timestamp).await
    }

    async fn record_audit(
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
        PostgresStore::record_audit(
            self,
            organization_id,
            action,
            outcome,
            created_at,
            api_key_id,
            session_id,
            resource_type,
            resource_id,
            details,
        )
        .await
    }

    async fn list_audit(
        &self,
        organization_id: &str,
        offset: i64,
        limit: i64,
    ) -> Result<(Vec<Value>, Option<i64>)> {
        PostgresStore::list_audit(self, organization_id, offset, limit).await
    }

    async fn get_policy(&self, organization_id: &str) -> Result<OrganizationPolicy> {
        PostgresStore::get_policy(self, organization_id).await
    }

    async fn set_policy(
        &self,
        organization_id: &str,
        update: &PolicyUpdate,
    ) -> Result<OrganizationPolicy> {
        PostgresStore::set_policy(self, organization_id, update).await
    }

    async fn policy_summary(
        &self,
        organization_id: &str,
        timestamp: Option<&str>,
    ) -> Result<Value> {
        PostgresStore::policy_summary(self, organization_id, timestamp).await
    }

    async fn get_alert_configuration(&self, organization_id: &str) -> Result<AlertConfiguration> {
        PostgresStore::get_alert_configuration(self, organization_id).await
    }

    async fn set_alert_configuration(
        &self,
        organization_id: &str,
        update: &AlertUpdate,
    ) -> Result<AlertConfiguration> {
        PostgresStore::set_alert_configuration(self, organization_id, update).await
    }

    async fn record_alert(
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
        PostgresStore::record_alert(
            self,
            organization_id,
            alert_type,
            severity,
            message,
            dedupe_key,
            created_at,
            resource_type,
            resource_id,
        )
        .await
    }

    async fn record_alert_with_webhooks(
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
        PostgresStore::record_alert_with_webhooks(
            self,
            organization_id,
            alert_type,
            severity,
            message,
            dedupe_key,
            created_at,
            webhook_payload_json,
            resource_type,
            resource_id,
        )
        .await
    }

    async fn list_alerts(
        &self,
        organization_id: &str,
        offset: i64,
        limit: i64,
    ) -> Result<(Vec<Value>, Option<i64>)> {
        PostgresStore::list_alerts(self, organization_id, offset, limit).await
    }

    async fn failed_sandbox_count(&self, organization_id: &str, since: &str) -> Result<i64> {
        PostgresStore::failed_sandbox_count(self, organization_id, since).await
    }

    async fn long_running_sandboxes(
        &self,
        organization_id: &str,
        started_before: &str,
    ) -> Result<Vec<String>> {
        PostgresStore::long_running_sandboxes(self, organization_id, started_before).await
    }

    async fn stale_observation_sandboxes(
        &self,
        organization_id: &str,
        observed_before: &str,
    ) -> Result<Vec<SandboxRecord>> {
        PostgresStore::stale_observation_sandboxes(self, organization_id, observed_before).await
    }

    async fn list_lifecycle_issues(
        &self,
        organization_id: &str,
        issue_type: Option<&str>,
        backend: Option<&str>,
        stale_before: Option<&str>,
        offset: i64,
        limit: i64,
    ) -> Result<(Vec<Value>, Option<i64>)> {
        PostgresStore::list_lifecycle_issues(
            self,
            organization_id,
            issue_type,
            backend,
            stale_before,
            offset,
            limit,
        )
        .await
    }

    async fn create_webhook_subscription(
        &self,
        organization_id: &str,
        url: &str,
        signing_secret: &str,
        event_types: &[String],
        actor_api_key_id: Option<&str>,
        created_at: Option<&str>,
    ) -> Result<Value> {
        PostgresStore::create_webhook_subscription(
            self,
            organization_id,
            url,
            signing_secret,
            event_types,
            actor_api_key_id,
            created_at,
        )
        .await
    }

    async fn list_webhook_subscriptions(&self, organization_id: &str) -> Result<Vec<Value>> {
        PostgresStore::list_webhook_subscriptions(self, organization_id).await
    }

    async fn delete_webhook_subscription(
        &self,
        organization_id: &str,
        webhook_id: &str,
        deleted_at: Option<&str>,
    ) -> Result<bool> {
        PostgresStore::delete_webhook_subscription(self, organization_id, webhook_id, deleted_at)
            .await
    }

    async fn enqueue_webhook_events(
        &self,
        organization_id: &str,
        event_id: &str,
        event_type: &str,
        payload_json: &str,
        created_at: &str,
    ) -> Result<i64> {
        PostgresStore::enqueue_webhook_events(
            self,
            organization_id,
            event_id,
            event_type,
            payload_json,
            created_at,
        )
        .await
    }

    async fn claim_due_webhook_deliveries(
        &self,
        now_text: &str,
        claim_token: &str,
        lease_expires_at: &str,
        max_attempts: i64,
        limit: i64,
    ) -> Result<Vec<Value>> {
        PostgresStore::claim_due_webhook_deliveries(
            self,
            now_text,
            claim_token,
            lease_expires_at,
            max_attempts,
            limit,
        )
        .await
    }

    async fn update_webhook_delivery(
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
        PostgresStore::update_webhook_delivery(
            self,
            delivery_id,
            expected_claim_token,
            status,
            attempt_count,
            next_attempt_at,
            last_status_code,
            last_error,
            updated_at,
        )
        .await
    }

    async fn list_webhook_deliveries(
        &self,
        organization_id: &str,
        subscription_id: Option<&str>,
        limit: i64,
    ) -> Result<Vec<Value>> {
        PostgresStore::list_webhook_deliveries(self, organization_id, subscription_id, limit).await
    }

    async fn get_retention_policy(&self, organization_id: &str) -> Result<RetentionPolicy> {
        PostgresStore::get_retention_policy(self, organization_id).await
    }

    async fn set_retention_policy(
        &self,
        organization_id: &str,
        update: &RetentionUpdate,
    ) -> Result<RetentionPolicy> {
        PostgresStore::set_retention_policy(self, organization_id, update).await
    }

    async fn apply_retention(
        &self,
        organization_id: &str,
        timestamp: &str,
    ) -> Result<BTreeMap<String, i64>> {
        PostgresStore::apply_retention(self, organization_id, timestamp).await
    }

    async fn record_provider_health(
        &self,
        backend: &str,
        status: &str,
        checked_at: &str,
        message: &str,
        actor_api_key_id: Option<&str>,
    ) -> Result<bool> {
        PostgresStore::record_provider_health(
            self,
            backend,
            status,
            checked_at,
            message,
            actor_api_key_id,
        )
        .await
    }

    async fn list_provider_health(&self) -> Result<BTreeMap<String, Value>> {
        PostgresStore::list_provider_health(self).await
    }

    async fn record_lifecycle_cost(
        &self,
        organization_id: &str,
        sandbox_id: &str,
        observation_id: &str,
        billable_seconds: Decimal,
        estimated_cost_usd: Decimal,
        provider_reported_cost_usd: Option<Decimal>,
        customer_markup: Decimal,
        currency: &str,
        pricing_source: &str,
        timestamp: &str,
    ) -> Result<bool> {
        Accounting::record_lifecycle_cost(
            self,
            organization_id,
            sandbox_id,
            observation_id,
            billable_seconds,
            estimated_cost_usd,
            provider_reported_cost_usd,
            customer_markup,
            currency,
            pricing_source,
            timestamp,
        )
        .await
    }

    async fn reconcile_provider_observation(
        &self,
        organization_id: &str,
        sandbox_id: &str,
        backend: &str,
        observation: &ProviderObservation,
        customer_markup: Decimal,
        now: Option<DateTime<Utc>>,
        diagnostics: &mut BTreeMap<String, bool>,
    ) -> Result<bool> {
        Accounting::reconcile_provider_observation(
            self,
            organization_id,
            sandbox_id,
            backend,
            observation,
            customer_markup,
            now,
            diagnostics,
        )
        .await
    }

    async fn sandbox_detail(&self, organization_id: &str, sandbox_id: &str) -> Result<Value> {
        PostgresStore::sandbox_detail(self, organization_id, sandbox_id).await
    }

    fn fingerprint_execution_request(&self, payload: &Value) -> String {
        PostgresStore::fingerprint_execution_request(self, payload)
    }

    async fn begin_execution(
        &self,
        organization_id: &str,
        sandbox_id: &str,
        request_id: &str,
        request_fingerprint: Option<&str>,
    ) -> Result<(String, Option<Value>)> {
        PostgresStore::begin_execution(
            self,
            organization_id,
            sandbox_id,
            request_id,
            request_fingerprint,
        )
        .await
    }

    async fn finish_execution(
        &self,
        execution_id: &str,
        response: &Value,
        agent_usage: Option<&Value>,
    ) -> Result<()> {
        PostgresStore::finish_execution(self, execution_id, response, agent_usage).await
    }

    async fn fail_execution(
        &self,
        execution_id: &str,
        error: &str,
        agent_usage: Option<&Value>,
    ) -> Result<()> {
        PostgresStore::fail_execution(self, execution_id, error, agent_usage).await
    }

    async fn cached_execution(
        &self,
        organization_id: &str,
        sandbox_id: &str,
        request_id: &str,
        fingerprint: &str,
    ) -> Result<Option<Value>> {
        PostgresStore::cached_execution(self, organization_id, sandbox_id, request_id, fingerprint)
            .await
    }

    async fn cached_agent_execution(
        &self,
        organization_id: &str,
        sandbox_id: &str,
        request_id: &str,
        fingerprint: &str,
    ) -> Result<Option<Value>> {
        PostgresStore::cached_agent_execution(
            self,
            organization_id,
            sandbox_id,
            request_id,
            fingerprint,
        )
        .await
    }

    async fn record_runtime_usage(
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
        PostgresStore::record_runtime_usage(
            self,
            organization_id,
            sandbox_id,
            execution_id,
            request_id,
            runtime_seconds,
            provider_cost_usd,
            customer_cost_usd,
            price_version,
        )
        .await
    }

    async fn record_resource_sample(
        &self,
        organization_id: &str,
        sandbox_id: &str,
        sample: &Value,
    ) -> Result<()> {
        PostgresStore::record_resource_sample(self, organization_id, sandbox_id, sample).await
    }

    async fn resource_samples(
        &self,
        organization_id: &str,
        sandbox_id: &str,
    ) -> Result<Vec<Value>> {
        PostgresStore::resource_samples(self, organization_id, sandbox_id).await
    }

    async fn prune_resource_samples(&self, before: &str) -> Result<()> {
        PostgresStore::prune_resource_samples(self, before).await
    }

    async fn agent_runs(
        &self,
        organization_id: &str,
        sandbox_id: Option<&str>,
        start: Option<&str>,
        end: Option<&str>,
    ) -> Result<Vec<Value>> {
        PostgresStore::agent_runs(self, organization_id, sandbox_id, start, end).await
    }

    async fn summarize_agent_usage(
        &self,
        organization_id: &str,
        group_by: &str,
        start: Option<&str>,
        end: Option<&str>,
    ) -> Result<BTreeMap<String, Value>> {
        PostgresStore::summarize_agent_usage(self, organization_id, group_by, start, end).await
    }

    async fn summarize_costs(
        &self,
        organization_id: &str,
        group_by: &str,
        start: Option<&str>,
        end: Option<&str>,
    ) -> Result<Vec<Value>> {
        PostgresStore::summarize_costs(self, organization_id, group_by, start, end).await
    }

    async fn export_rows(
        &self,
        organization_id: &str,
        kind: &str,
        offset: i64,
        limit: i64,
    ) -> Result<(Vec<String>, Vec<Value>, Option<i64>)> {
        PostgresStore::export_rows(self, organization_id, kind, offset, limit).await
    }
}

#[cfg(test)]
mod postgres_tests {
    use std::collections::BTreeMap;

    use serde_json::json;

    use super::*;
    use crate::common::postgres::test_support::{TestDatabase, test_database};
    use crate::control_plane::interfaces::{SandboxRecordStore, SandboxStore};

    /// The test database is shared with the other PostgreSQL suites, so each
    /// test starts from an empty schema and holds the lock until it ends.
    async fn store() -> Option<(PostgresStore, TestDatabase)> {
        let database = test_database().await?;
        let store = PostgresStore::connect(database.pool.clone(), "pepper")
            .await
            .expect("build the store");
        Some((store, database))
    }

    async fn organization(store: &PostgresStore) -> String {
        store
            .create_organization("Acme")
            .await
            .expect("organization")["id"]
            .as_str()
            .expect("id")
            .to_string()
    }

    async fn running_sandbox(
        store: &PostgresStore,
        organization_id: &str,
        backend: &str,
        resource_id: &str,
        rate: &str,
    ) -> String {
        let (record, _) = store
            .claim_sandbox_creation(
                organization_id,
                backend,
                &json!({}),
                None,
                None,
                None,
                rate,
                "USD",
                "provider",
                None,
                true,
                &BTreeMap::new(),
                None,
            )
            .await
            .expect("claim");
        store
            .complete_sandbox_creation(
                &record.id,
                "running",
                None,
                "not_applicable",
                None,
                Some(resource_id),
                None,
                None,
                None,
                None,
            )
            .await
            .expect("complete");
        record.id
    }

    #[tokio::test]
    #[ignore = "needs SANDBOX_TEST_DATABASE_URL pointing at a disposable database"]
    async fn a_policy_denial_is_recorded_and_summarized() {
        let Some((store, _guard)) = store().await else {
            return;
        };
        let organization = organization(&store).await;
        store
            .set_policy(
                &organization,
                &PolicyUpdate {
                    allowed_backends: Some(vec!["e2b".into()]),
                    ..Default::default()
                },
            )
            .await
            .expect("policy");
        let denied = store
            .claim_sandbox_creation(
                &organization,
                "modal",
                &json!({}),
                None,
                None,
                None,
                "1.00",
                "USD",
                "provider",
                None,
                true,
                &BTreeMap::new(),
                None,
            )
            .await
            .expect_err("modal is not allowed");
        assert_eq!(denied.status, 403);
        assert_eq!(denied.code, "policy_denied");
        let summary = store
            .policy_summary(&organization, None)
            .await
            .expect("summary");
        assert_eq!(summary["denials"].as_array().map(Vec::len), Some(1));
        assert_eq!(summary["denials"][0]["policy"], "allowed_backends");
        assert_eq!(summary["usage"]["active_sandboxes"], 0);
        // The denial is one row, whichever instance asks for the summary.
        let stored: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM policy_denials")
            .fetch_one(&store.pool)
            .await
            .expect("count");
        assert_eq!(stored, 1);
    }

    #[tokio::test]
    #[ignore = "needs SANDBOX_TEST_DATABASE_URL pointing at a disposable database"]
    async fn a_browser_session_is_hashed_expires_and_carries_csrf() {
        let Some((store, _guard)) = store().await else {
            return;
        };
        let organization = organization(&store).await;
        let key = store
            .issue_api_key(&organization, "dashboard", &["sandboxes:read".into()], None)
            .await
            .expect("key");
        let secret = key["secret"].as_str().expect("secret");
        let (token, csrf, session_id, principal) = store
            .create_web_session(secret, 3600, None)
            .await
            .expect("session");
        assert_eq!(principal.organization_id, organization);
        // Only the digest is stored.
        let stored: String =
            sqlx::query_scalar("SELECT token_digest FROM web_sessions WHERE id=$1")
                .bind(&session_id)
                .fetch_one(&store.pool)
                .await
                .expect("digest");
        assert_ne!(stored, token);

        let (authenticated, returned) = store
            .authenticate_web_session(&token, None)
            .await
            .expect("authenticate");
        assert_eq!(returned, session_id);
        assert_eq!(
            authenticated.session_id.as_deref(),
            Some(session_id.as_str())
        );
        assert!(
            store
                .validate_session_csrf(&session_id, Some(&csrf))
                .await
                .expect("csrf")
        );
        assert!(
            !store
                .validate_session_csrf(&session_id, Some("wrong"))
                .await
                .expect("wrong csrf")
        );
        assert_eq!(
            store.session_csrf_token(&session_id).await.expect("stable"),
            csrf
        );
        store
            .revoke_web_session(&session_id, None)
            .await
            .expect("revoke");
        let refused = store.authenticate_web_session(&token, None).await;
        assert_eq!(refused.expect_err("revoked").status, 401);

        // An expired session is refused too.
        let (token, _, _, _) = store
            .create_web_session(secret, 60, Some("2020-01-01T00:00:00+00:00"))
            .await
            .expect("old session");
        let expired = store
            .authenticate_web_session(&token, Some("2020-01-02T00:00:00+00:00"))
            .await;
        assert_eq!(expired.expect_err("expired").status, 401);
    }

    #[tokio::test]
    #[ignore = "needs SANDBOX_TEST_DATABASE_URL pointing at a disposable database"]
    async fn alerts_dedupe_and_enqueue_matching_webhooks() {
        let Some((store, _guard)) = store().await else {
            return;
        };
        let organization = organization(&store).await;
        store
            .create_webhook_subscription(
                &organization,
                "https://example.test/hook",
                "secret",
                &["budget_exceeded".into()],
                None,
                Some("2026-01-01T00:00:00.000000+00:00"),
            )
            .await
            .expect("subscription");
        let first = store
            .record_alert_with_webhooks(
                &organization,
                "budget_exceeded",
                "warning",
                "spend",
                "org:budget",
                "2026-01-01T00:00:00.000000+00:00",
                "{\"alert\":\"budget\"}",
                None,
                None,
            )
            .await
            .expect("record");
        assert!(first);
        let duplicate = store
            .record_alert_with_webhooks(
                &organization,
                "budget_exceeded",
                "warning",
                "spend",
                "org:budget",
                "2026-01-01T00:00:01.000000+00:00",
                "{\"alert\":\"budget\"}",
                None,
                None,
            )
            .await
            .expect("duplicate");
        assert!(!duplicate);
        let (alerts, next) = store
            .list_alerts(&organization, 0, 10)
            .await
            .expect("alerts");
        assert_eq!(alerts.len(), 1);
        assert_eq!(next, None);

        let claimed = store
            .claim_due_webhook_deliveries(
                "2026-01-01T00:00:02.000000+00:00",
                "token-1",
                "2026-01-01T00:01:00.000000+00:00",
                5,
                10,
            )
            .await
            .expect("claim");
        assert_eq!(claimed.len(), 1);
        assert_eq!(claimed[0]["event_type"], "budget_exceeded");
        assert_eq!(claimed[0]["attempt_count"], 1);
        // The same claim cannot be taken twice.
        let again = store
            .claim_due_webhook_deliveries(
                "2026-01-01T00:00:03.000000+00:00",
                "token-2",
                "2026-01-01T00:01:00.000000+00:00",
                5,
                10,
            )
            .await
            .expect("claim again");
        assert!(again.is_empty());
        let delivery_id = claimed[0]["delivery_id"].as_str().expect("id");
        let updated = store
            .update_webhook_delivery(
                delivery_id,
                "token-1",
                "delivered",
                1,
                "2026-01-01T00:00:04.000000+00:00",
                Some(200),
                None,
                "2026-01-01T00:00:04.000000+00:00",
            )
            .await
            .expect("update");
        assert!(updated);
        let stale = store
            .update_webhook_delivery(
                delivery_id,
                "token-1",
                "delivered",
                1,
                "2026-01-01T00:00:05.000000+00:00",
                Some(200),
                None,
                "2026-01-01T00:00:05.000000+00:00",
            )
            .await
            .expect("stale");
        assert!(!stale);
        let deliveries = store
            .list_webhook_deliveries(&organization, None, 10)
            .await
            .expect("deliveries");
        assert_eq!(deliveries.len(), 1);
        assert_eq!(deliveries[0]["status"], "delivered");
    }

    #[tokio::test]
    #[ignore = "needs SANDBOX_TEST_DATABASE_URL pointing at a disposable database"]
    async fn executions_claim_once_and_replay_completed_results() {
        let Some((store, _guard)) = store().await else {
            return;
        };
        let organization = organization(&store).await;
        let sandbox_id = running_sandbox(&store, &organization, "e2b", "vm-1", "3.60").await;
        let payload = json!({"command": "ls"});
        let fingerprint = store.fingerprint_execution_request(&payload);
        let (execution_id, replay) = store
            .begin_execution(&organization, &sandbox_id, "req-1", Some(&fingerprint))
            .await
            .expect("claim");
        assert!(replay.is_none());
        // A key that is still running is a conflict, not a replay.
        let in_flight = store
            .begin_execution(&organization, &sandbox_id, "req-1", Some(&fingerprint))
            .await;
        let error = in_flight.expect_err("the first claim is still running");
        assert_eq!(error.status, 409);
        assert_eq!(error.message, "execution is already in progress");

        store
            .finish_execution(&execution_id, &json!({"stdout": "ok"}), None)
            .await
            .expect("finish");
        let cached = store
            .cached_execution(&organization, &sandbox_id, "req-1", &fingerprint)
            .await
            .expect("cached")
            .expect("a completed execution replays");
        assert_eq!(cached["stdout"], "ok");
        // A different request under the same key is a conflict.
        let other = store
            .cached_execution(&organization, &sandbox_id, "req-1", "different")
            .await;
        assert_eq!(other.expect_err("fingerprint mismatch").status, 409);

        let failed_id = {
            let (id, _) = store
                .begin_execution(&organization, &sandbox_id, "req-2", None)
                .await
                .expect("claim");
            store
                .fail_execution(&id, "boom", Some(&json!({"tokens": 3})))
                .await
                .expect("fail");
            id
        };
        let runs = store
            .agent_runs(&organization, Some(&sandbox_id), None, None)
            .await
            .expect("runs");
        assert_eq!(runs.len(), 1);
        assert_eq!(runs[0]["execution_id"], Value::String(failed_id));
        let usage = store
            .summarize_agent_usage(&organization, "sandbox", None, None)
            .await
            .expect("summary");
        assert!(usage.contains_key(&sandbox_id));
    }

    #[tokio::test]
    #[ignore = "needs SANDBOX_TEST_DATABASE_URL pointing at a disposable database"]
    async fn runtime_usage_is_metered_once_and_summarized() {
        let Some((store, _guard)) = store().await else {
            return;
        };
        let organization = organization(&store).await;
        let sandbox_id = running_sandbox(&store, &organization, "e2b", "vm-1", "3.60").await;
        let first = store
            .record_runtime_usage(
                &organization,
                &sandbox_id,
                None,
                "req-1",
                "3600",
                "3.6",
                "3.6",
                "v1",
            )
            .await
            .expect("usage");
        assert!(first);
        let replay = store
            .record_runtime_usage(
                &organization,
                &sandbox_id,
                None,
                "req-1",
                "3600",
                "3.6",
                "3.6",
                "v1",
            )
            .await
            .expect("replay");
        assert!(!replay);

        let rows = store
            .summarize_costs(&organization, "sandbox", None, None)
            .await
            .expect("costs");
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["key"], Value::String(sandbox_id.clone()));
        assert_eq!(rows[0]["runtime_seconds"], "3600");
        assert_eq!(rows[0]["customer_cost_usd"], "3.6");

        let (columns, page, next) = store
            .export_rows(&organization, "usage", 0, 10)
            .await
            .expect("export");
        assert_eq!(columns.len(), 9);
        assert_eq!(page.len(), 1);
        assert_eq!(next, None);
        let (_, ledger, _) = store
            .export_rows(&organization, "ledger", 0, 10)
            .await
            .expect("ledger");
        assert_eq!(ledger.len(), 2);
    }

    #[tokio::test]
    #[ignore = "needs SANDBOX_TEST_DATABASE_URL pointing at a disposable database"]
    async fn resource_samples_and_details_follow_the_lifecycle() {
        let Some((store, _guard)) = store().await else {
            return;
        };
        let organization = organization(&store).await;
        let sandbox_id = running_sandbox(&store, &organization, "e2b", "vm-1", "1.00").await;
        let started = store
            .get_sandbox_internal(&sandbox_id)
            .await
            .expect("record")
            .created_at;
        let observed_at = crate::control_plane::reconciliation::isoformat(
            crate::control_plane::store::parse_time(&started).expect("time")
                + chrono::Duration::seconds(10),
        );
        let mut diagnostics = BTreeMap::new();
        let applied = Accounting::reconcile_provider_observation(
            &store,
            &organization,
            &sandbox_id,
            "e2b",
            &crate::control_plane::reconciliation::ProviderObservation {
                observation_id: format!("vm-1:terminated:{observed_at}"),
                provider_resource_id: "vm-1".into(),
                status: "terminated".into(),
                observed_at: observed_at.clone(),
                provider_cost_usd: Some("0.5".into()),
                currency: "USD".into(),
                organization_id: None,
                backend: None,
                created_at: None,
                labels: None,
                labels_complete: true,
                provider_uid: None,
            },
            Decimal::ONE,
            None,
            &mut diagnostics,
        )
        .await
        .expect("reconcile");
        assert!(applied);

        let detail = store
            .sandbox_detail(&organization, &sandbox_id)
            .await
            .expect("detail");
        assert_eq!(detail["sandbox"]["status"], "destroyed");
        assert_eq!(detail["cost"]["cost_state"], "reconciled");
        assert_eq!(
            detail["provider_observations"].as_array().map(Vec::len),
            Some(1)
        );

        // A terminated sandbox keeps no new telemetry.
        store
            .record_resource_sample(
                &organization,
                &sandbox_id,
                &json!({"collected_at": observed_at}),
            )
            .await
            .expect("sample");
        let samples = store
            .resource_samples(&organization, &sandbox_id)
            .await
            .expect("samples");
        assert!(samples.is_empty());
        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM resource_samples")
            .fetch_one(&store.pool)
            .await
            .expect("count");
        assert_eq!(count, 0);
    }
}

/// The composite is also the authority: the jobs API takes one of these.
#[async_trait]
impl crate::authority::interfaces::AuthorityStore for PostgresStore {
    async fn create_organization(
        &self,
        name: &str,
    ) -> std::result::Result<crate::authority::models::Organization, ControlPlaneError> {
        self.authority
            .create_organization(name)
            .await
            .map_err(authority_error)
    }

    async fn get_organization(
        &self,
        id: &str,
    ) -> std::result::Result<Option<crate::authority::models::Organization>, ControlPlaneError>
    {
        self.authority
            .get_organization(id)
            .await
            .map_err(authority_error)
    }

    async fn issue_api_key(
        &self,
        organization_id: &str,
        name: &str,
        scopes: &[Scope],
        expires_at: Option<DateTime<Utc>>,
    ) -> std::result::Result<(crate::authority::models::IssuedAPIKey, String), ControlPlaneError>
    {
        let scopes: Vec<String> = scopes.iter().map(|scope| scope.as_str().into()).collect();
        let expires_at = expires_at.map(isoformat);
        self.authority
            .issue_api_key(organization_id, name, &scopes, expires_at.as_deref())
            .await
            .map_err(authority_error)
    }

    async fn authenticate(
        &self,
        secret: &str,
    ) -> std::result::Result<Principal, ControlPlaneError> {
        self.authority
            .authenticate(secret)
            .await
            .map_err(authority_error)
    }

    async fn revoke_api_key(
        &self,
        organization_id: &str,
        key_id: &str,
    ) -> std::result::Result<(), ControlPlaneError> {
        self.authority
            .revoke_api_key(organization_id, key_id)
            .await
            .map_err(authority_error)
    }

    async fn list_api_keys(
        &self,
        organization_id: &str,
    ) -> std::result::Result<Vec<crate::authority::models::IssuedAPIKey>, ControlPlaneError> {
        self.authority
            .list_api_keys(organization_id)
            .await
            .map_err(authority_error)
    }

    async fn record_audit(
        &self,
        event: crate::authority::models::AuditEvent,
    ) -> std::result::Result<(), ControlPlaneError> {
        crate::authority::interfaces::AuthorityStore::record_audit(&self.authority, event).await
    }
}

#[async_trait]
impl crate::authority::interfaces::SeedableAuthorityStore for PostgresStore {
    async fn ensure_organization(
        &self,
        name: &str,
    ) -> std::result::Result<crate::authority::models::Organization, ControlPlaneError> {
        self.authority
            .ensure_organization(name)
            .await
            .map_err(authority_error)
    }
}
