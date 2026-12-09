//! PostgreSQL stores shared by several service instances.
//!
//! `PostgresAuthorityStore` holds organizations, API keys, and audit records:
//! the part of the control-plane store the hosted-job path needs. Key digests
//! and request fingerprints use the same keyed scheme as the SQLite store, so
//! a deployment keeps its pepper when it changes databases.
//!
//! Timestamps are ISO-8601 text, as in the SQLite store, and are compared as
//! text. That is also why the sandbox tables carry `COLLATE "C"`: bytewise
//! ordering is what makes those comparisons correct whatever the database's
//! locale.

// The sandbox-record and attachment halves are the next ports; until the
// PostgreSQL application entry point exists nothing here is reachable from the
// binary. Remove this once `create_postgres_app` is wired up.
#![allow(dead_code)]

use async_trait::async_trait;
use chrono::{DateTime, SecondsFormat, Utc};
use serde_json::{Value, json};
use sqlx::Row;
use sqlx::postgres::{PgPool, PgRow};

use crate::authority::crypto::api_key_digest;
use crate::authority::interfaces::{AuthorityStore, SeedableAuthorityStore};
use crate::authority::models::{AuditEvent, IssuedAPIKey, Organization, Principal, Scope};
use crate::common::postgres::{ConnectionSource, Migration, PostgresError, apply_migrations};
use crate::control_plane::store::{authentication, canonical, invalid, new_id, not_found, now};

const AUTHORITY_JOURNAL: &str = "authority_schema_migrations";

/// Names are not unique, so concurrent `ensure_organization` callers serialize
/// on this fixed key rather than on a row that does not exist yet.
const ORGANIZATION_LOCK: i64 = 0x6F72_675F_7365_6564;

const AUTHORITY_MIGRATIONS: &[Migration] = &[Migration {
    version: 1,
    statements: &[
        r#"CREATE TABLE organizations (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                created_at TEXT NOT NULL
            )"#,
        r#"CREATE TABLE api_keys (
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
            )"#,
        r#"CREATE INDEX api_keys_org_idx ON api_keys(organization_id)"#,
        r#"CREATE TABLE audit_log (
                id TEXT PRIMARY KEY,
                organization_id TEXT NOT NULL REFERENCES organizations(id),
                api_key_id TEXT REFERENCES api_keys(id),
                session_id TEXT,
                action TEXT NOT NULL,
                resource_type TEXT,
                resource_id TEXT,
                outcome TEXT NOT NULL,
                details_json TEXT NOT NULL,
                created_at TEXT NOT NULL
            )"#,
        r#"CREATE INDEX audit_log_org_created_idx ON audit_log(organization_id, created_at DESC)"#,
    ],
}];

/// Organization and API-key authority shared by every service instance.
#[derive(Clone)]
pub struct PostgresAuthorityStore {
    pool: PgPool,
    pepper: Vec<u8>,
}

impl PostgresAuthorityStore {
    /// Apply the authority migrations and return a store on the caller's pool.
    pub async fn connect(pool: PgPool, key_pepper: &str) -> Result<Self, PostgresError> {
        if key_pepper.is_empty() {
            return Err(PostgresError::Invalid(
                "key_pepper must not be empty".into(),
            ));
        }
        apply_migrations(&pool, AUTHORITY_JOURNAL, AUTHORITY_MIGRATIONS, None, "").await?;
        Ok(Self {
            pool,
            pepper: key_pepper.as_bytes().to_vec(),
        })
    }

    pub fn pool(&self) -> &ConnectionSource {
        &self.pool
    }

    /// Verify database readiness with a lightweight read query.
    pub async fn ping(&self) -> Result<(), PostgresError> {
        let _: i32 = sqlx::query_scalar("SELECT 1").fetch_one(&self.pool).await?;
        Ok(())
    }

    /// Build an organization and return it; the name is trimmed, never empty.
    pub async fn create_organization(&self, name: &str) -> Result<Organization, PostgresError> {
        let name = name.trim();
        if name.is_empty() {
            return Err(PostgresError::Invalid(
                "organization name must not be empty".into(),
            ));
        }
        let organization = Organization {
            id: new_id("org"),
            name: name.to_string(),
            created_at: Utc::now(),
        };
        let mut tx = crate::common::postgres::transaction(&self.pool).await?;
        sqlx::query("INSERT INTO organizations(id, name, created_at) VALUES ($1, $2, $3)")
            .bind(&organization.id)
            .bind(&organization.name)
            .bind(timestamp(organization.created_at))
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(organization)
    }

    /// Return the oldest organization with this name, creating it if absent.
    pub async fn ensure_organization(&self, name: &str) -> Result<Organization, PostgresError> {
        let name = name.trim();
        if name.is_empty() {
            return Err(PostgresError::Invalid(
                "organization name must not be empty".into(),
            ));
        }
        let mut tx = crate::common::postgres::transaction(&self.pool).await?;
        sqlx::query("SELECT pg_advisory_xact_lock($1)")
            .bind(ORGANIZATION_LOCK)
            .execute(&mut *tx)
            .await?;
        let existing = sqlx::query(
            "SELECT id, name, created_at FROM organizations
             WHERE name = $1 ORDER BY created_at, id LIMIT 1",
        )
        .bind(name)
        .fetch_optional(&mut *tx)
        .await?;
        if let Some(row) = existing {
            let organization = organization_from_row(&row);
            tx.commit().await?;
            return Ok(organization);
        }
        let organization = Organization {
            id: new_id("org"),
            name: name.to_string(),
            created_at: Utc::now(),
        };
        sqlx::query("INSERT INTO organizations(id, name, created_at) VALUES ($1, $2, $3)")
            .bind(&organization.id)
            .bind(&organization.name)
            .bind(timestamp(organization.created_at))
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(organization)
    }

    pub async fn get_organization(
        &self,
        organization_id: &str,
    ) -> Result<Option<Organization>, PostgresError> {
        let row = sqlx::query("SELECT id, name, created_at FROM organizations WHERE id = $1")
            .bind(organization_id)
            .fetch_optional(&self.pool)
            .await?;
        Ok(row.as_ref().map(organization_from_row))
    }

    /// Issue a key; the secret is returned once and never stored.
    pub async fn issue_api_key(
        &self,
        organization_id: &str,
        name: &str,
        scopes: &[String],
        expires_at: Option<&str>,
    ) -> Result<(IssuedAPIKey, String), PostgresError> {
        let name = name.trim();
        if name.is_empty() {
            return Err(PostgresError::Invalid(
                "API-key name must not be empty".into(),
            ));
        }
        let mut normalized: Vec<String> = scopes.to_vec();
        normalized.sort();
        normalized.dedup();
        if normalized.is_empty() {
            return Err(PostgresError::Invalid(
                "at least one API-key scope is required".into(),
            ));
        }
        let secret = format!("bsk_live_{}", crate::control_plane::store::token_urlsafe(32));
        let prefix: String = secret.chars().take(17).collect();
        let key_id = new_id("key");
        let created_at = Utc::now();
        let expires_at = expires_at.map(parse_expiration).transpose()?;
        let scopes_json = json!(normalized);
        let inserted = sqlx::query(
            "INSERT INTO api_keys(id, organization_id, name, key_prefix, key_digest,
                scopes_json, created_at, expires_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
        )
        .bind(&key_id)
        .bind(organization_id)
        .bind(name)
        .bind(&prefix)
        .bind(api_key_digest(
            std::str::from_utf8(&self.pepper).unwrap_or_default(),
            &secret,
        ))
        .bind(canonical(&scopes_json))
        .bind(timestamp(created_at))
        .bind(expires_at.map(timestamp))
        .execute(&self.pool)
        .await;
        match inserted {
            Ok(_) => {}
            Err(sqlx::Error::Database(err)) if err.is_foreign_key_violation() => {
                return Err(PostgresError::Invalid("organization not found".into()));
            }
            Err(err) => return Err(err.into()),
        }
        let key = IssuedAPIKey {
            id: key_id,
            organization_id: organization_id.to_string(),
            name: name.to_string(),
            key_prefix: prefix,
            scopes: normalized
                .iter()
                .filter_map(|value| Scope::parse(value))
                .collect(),
            created_at,
            expires_at,
            revoked_at: None,
        };
        Ok((key, secret))
    }

    /// List key metadata for one organization; secrets are never stored.
    pub async fn list_api_keys(
        &self,
        organization_id: &str,
    ) -> Result<Vec<IssuedAPIKey>, PostgresError> {
        let rows = sqlx::query(
            "SELECT id, name, key_prefix, scopes_json, created_at,
                last_used_at, expires_at, revoked_at FROM api_keys
             WHERE organization_id = $1 ORDER BY created_at",
        )
        .bind(organization_id)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows.iter().map(|row| key_from_row(row, organization_id)).collect())
    }

    pub async fn revoke_api_key(
        &self,
        organization_id: &str,
        key_id: &str,
    ) -> Result<(), PostgresError> {
        let revoked = sqlx::query(
            "UPDATE api_keys SET revoked_at=$1
             WHERE id=$2 AND organization_id=$3 AND revoked_at IS NULL",
        )
        .bind(timestamp(Utc::now()))
        .bind(key_id)
        .bind(organization_id)
        .execute(&self.pool)
        .await?;
        if revoked.rows_affected() == 0 {
            return Err(PostgresError::Invalid("API key not found".into()));
        }
        Ok(())
    }

    pub async fn authenticate(&self, secret: &str) -> Result<Principal, PostgresError> {
        if !secret.starts_with("bsk_live_") {
            return Err(PostgresError::Invalid("invalid API key".into()));
        }
        let row = sqlx::query(
            "SELECT id, organization_id, scopes_json, expires_at, revoked_at
             FROM api_keys WHERE key_digest = $1",
        )
        .bind(api_key_digest(
            std::str::from_utf8(&self.pepper).unwrap_or_default(),
            secret,
        ))
        .fetch_optional(&self.pool)
        .await?;
        let Some(row) = row else {
            return Err(PostgresError::Invalid("invalid API key".into()));
        };
        if row.get::<Option<String>, _>("revoked_at").is_some() {
            return Err(PostgresError::Invalid("invalid API key".into()));
        }
        if let Some(expires_at) = row.get::<Option<String>, _>("expires_at") {
            if expires_at <= now() {
                return Err(PostgresError::Invalid("API key has expired".into()));
            }
        }
        let key_id: String = row.get("id");
        sqlx::query("UPDATE api_keys SET last_used_at = $1 WHERE id = $2")
            .bind(now())
            .bind(&key_id)
            .execute(&self.pool)
            .await?;
        let scopes: Vec<String> =
            serde_json::from_str(row.get::<String, _>("scopes_json").as_str()).unwrap_or_default();
        let mut principal = Principal::new(row.get::<String, _>("organization_id"));
        principal.api_key_id = Some(key_id);
        principal.scopes = scopes
            .iter()
            .filter_map(|value| Scope::parse(value))
            .collect();
        Ok(principal)
    }

    /// Append a redacted audit record; no update API is exposed.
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
    ) -> Result<String, PostgresError> {
        let audit_id = new_id("aud");
        let safe_details = crate::control_plane::security::redact_payload(
            details.cloned().unwrap_or_else(|| json!({})),
        );
        sqlx::query(
            "INSERT INTO audit_log(
               id, organization_id, api_key_id, session_id, action,
               resource_type, resource_id, outcome, details_json, created_at)
               VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
        )
        .bind(&audit_id)
        .bind(organization_id)
        .bind(api_key_id)
        .bind(session_id)
        .bind(action)
        .bind(resource_type)
        .bind(resource_id)
        .bind(outcome)
        .bind(canonical(&safe_details))
        .bind(created_at)
        .execute(&self.pool)
        .await?;
        Ok(audit_id)
    }
}

#[async_trait]
impl AuthorityStore for PostgresAuthorityStore {
    async fn create_organization(
        &self,
        name: &str,
    ) -> Result<Organization, crate::authority::errors::ControlPlaneError> {
        PostgresAuthorityStore::create_organization(self, name)
            .await
            .map_err(authority_error)
    }

    async fn get_organization(
        &self,
        id: &str,
    ) -> Result<Option<Organization>, crate::authority::errors::ControlPlaneError> {
        PostgresAuthorityStore::get_organization(self, id)
            .await
            .map_err(authority_error)
    }

    async fn issue_api_key(
        &self,
        organization_id: &str,
        name: &str,
        scopes: &[Scope],
        expires_at: Option<DateTime<Utc>>,
    ) -> Result<(IssuedAPIKey, String), crate::authority::errors::ControlPlaneError> {
        let requested: Vec<String> = scopes.iter().map(|scope| scope.as_str().to_string()).collect();
        let expires_at_text = expires_at.map(timestamp);
        PostgresAuthorityStore::issue_api_key(
            self,
            organization_id,
            name,
            &requested,
            expires_at_text.as_deref(),
        )
        .await
        .map_err(authority_error)
    }

    async fn authenticate(
        &self,
        secret: &str,
    ) -> Result<Principal, crate::authority::errors::ControlPlaneError> {
        PostgresAuthorityStore::authenticate(self, secret)
            .await
            .map_err(|err| match err {
                PostgresError::Invalid(message) => authentication(message),
                other => authority_error(other),
            })
    }

    async fn revoke_api_key(
        &self,
        organization_id: &str,
        key_id: &str,
    ) -> Result<(), crate::authority::errors::ControlPlaneError> {
        PostgresAuthorityStore::revoke_api_key(self, organization_id, key_id)
            .await
            .map_err(|err| match err {
                PostgresError::Invalid(message) if message == "API key not found" => {
                    not_found(message)
                }
                other => authority_error(other),
            })
    }

    async fn list_api_keys(
        &self,
        organization_id: &str,
    ) -> Result<Vec<IssuedAPIKey>, crate::authority::errors::ControlPlaneError> {
        PostgresAuthorityStore::list_api_keys(self, organization_id)
            .await
            .map_err(authority_error)
    }

    async fn record_audit(
        &self,
        event: AuditEvent,
    ) -> Result<(), crate::authority::errors::ControlPlaneError> {
        PostgresAuthorityStore::record_audit(
            self,
            &event.organization_id,
            &event.action,
            &event.outcome,
            &timestamp(event.created_at),
            event.api_key_id.as_deref(),
            event.session_id.as_deref(),
            event.resource_type.as_deref(),
            event.resource_id.as_deref(),
            Some(&event.details),
        )
        .await
        .map(|_| ())
        .map_err(authority_error)
    }
}

#[async_trait]
impl SeedableAuthorityStore for PostgresAuthorityStore {
    async fn ensure_organization(
        &self,
        name: &str,
    ) -> Result<Organization, crate::authority::errors::ControlPlaneError> {
        PostgresAuthorityStore::ensure_organization(self, name)
            .await
            .map_err(authority_error)
    }
}

/// `datetime.now(timezone.utc).isoformat()`, the text the tables store.
fn timestamp(value: DateTime<Utc>) -> String {
    value.to_rfc3339_opts(SecondsFormat::Micros, false)
}

/// Validate an expiry the way the SQLite store does, keeping microseconds.
fn parse_expiration(value: &str) -> Result<DateTime<Utc>, PostgresError> {
    let parsed = DateTime::parse_from_rfc3339(value)
        .map_err(|_| PostgresError::Invalid("expires_at must be an ISO-8601 timestamp".into()))?;
    Ok(parsed.with_timezone(&Utc))
}

fn organization_from_row(row: &PgRow) -> Organization {
    Organization {
        id: row.get("id"),
        name: row.get("name"),
        created_at: crate::control_plane::store::parse_time(&row.get::<String, _>("created_at"))
            .unwrap_or_else(Utc::now),
    }
}

fn key_from_row(row: &PgRow, organization_id: &str) -> IssuedAPIKey {
    let scopes: Vec<String> =
        serde_json::from_str(row.get::<String, _>("scopes_json").as_str()).unwrap_or_default();
    IssuedAPIKey {
        id: row.get("id"),
        organization_id: organization_id.to_string(),
        name: row.get("name"),
        key_prefix: row.get("key_prefix"),
        scopes: scopes
            .iter()
            .filter_map(|value| Scope::parse(value))
            .collect(),
        created_at: crate::control_plane::store::parse_time(&row.get::<String, _>("created_at"))
            .unwrap_or_else(Utc::now),
        expires_at: row
            .get::<Option<String>, _>("expires_at")
            .and_then(|value| crate::control_plane::store::parse_time(&value)),
        revoked_at: row
            .get::<Option<String>, _>("revoked_at")
            .and_then(|value| crate::control_plane::store::parse_time(&value)),
    }
}

fn authority_error(err: PostgresError) -> crate::authority::errors::ControlPlaneError {
    match err {
        PostgresError::Database(err) => {
            crate::authority::errors::ControlPlaneError::new(500, "database", err.to_string())
        }
        PostgresError::Invalid(message) => invalid(message),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_organization_lock_is_the_reference_constant() {
        assert_eq!(ORGANIZATION_LOCK, 0x6F72675F73656564);
    }

    #[test]
    fn timestamps_keep_microseconds_and_a_utc_offset() {
        let when = DateTime::parse_from_rfc3339("2026-01-01T00:00:00.123456Z")
            .expect("timestamp")
            .with_timezone(&Utc);
        assert_eq!(timestamp(when), "2026-01-01T00:00:00.123456+00:00");
        assert_eq!(
            parse_expiration("2026-01-01T00:00:00.123456Z").expect("parsed"),
            when
        );
        assert!(parse_expiration("not-a-time").is_err());
    }

    #[test]
    fn the_authority_migration_shares_one_version() {
        assert_eq!(AUTHORITY_MIGRATIONS.len(), 1);
        assert_eq!(AUTHORITY_MIGRATIONS[0].version, 1);
        let statements = AUTHORITY_MIGRATIONS[0].statements;
        assert!(statements.iter().any(|sql| sql.contains("organizations")));
        assert!(statements.iter().any(|sql| sql.contains("api_keys")));
        assert!(statements.iter().any(|sql| sql.contains("audit_log")));
    }
}
