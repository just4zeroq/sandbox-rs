//! PostgreSQL stores shared by several service instances.
//!
//! `PostgresAuthorityStore` holds organizations, API keys, and audit records:
//! the part of the control-plane store the hosted-job path needs.
//! `PostgresAttachmentRepository` holds the runtime descriptors and binding
//! versions, on the same database as the sandboxes they describe. Key digests
//! and request fingerprints use the same keyed scheme as the SQLite store, so
//! a deployment keeps its pepper when it changes databases.
//!
//! Timestamps are ISO-8601 text, as in the SQLite store, and are compared as
//! text. That is also why the sandbox tables carry `COLLATE "C"`: bytewise
//! ordering is what makes those comparisons correct whatever the database's
//! locale.

// The sandbox-record half is the next port; until the PostgreSQL application
// entry point exists nothing here is reachable from the binary. Remove this
// once `create_postgres_app` is wired up.
#![allow(dead_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use async_trait::async_trait;
use chrono::{DateTime, Duration, SecondsFormat, Utc};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::PgConnection;
use sqlx::Row;
use sqlx::postgres::{PgPool, PgRow};

use crate::authority::crypto::api_key_digest;
use crate::authority::errors::{ControlPlaneError, PolicyDeniedError};
use crate::authority::interfaces::{AuthorityStore, SeedableAuthorityStore};
use crate::authority::models::{AuditEvent, IssuedAPIKey, Organization, Principal, Scope};
use crate::common::postgres::{ConnectionSource, Migration, PostgresError, apply_migrations};
use crate::control_plane::attachments::{
    AttachmentDescriptor, AttachmentError, AttachmentRecord, SandboxAuthority, StoredBinding,
};
use crate::control_plane::connections::{Connection, OwnedConnection};
use crate::control_plane::interfaces::{AttachmentStorage, SandboxRecordStore};
use crate::control_plane::labels::labels_match;
use crate::control_plane::models::SandboxRecord;
use crate::control_plane::rows::StoredRow;
use crate::control_plane::store::{
    authentication, canonical, creation_fingerprint_payload, invalid, new_id, not_found, now,
    parse_time, request_fingerprint,
};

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
        let secret = format!(
            "bsk_live_{}",
            crate::control_plane::store::token_urlsafe(32)
        );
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
        Ok(rows
            .iter()
            .map(|row| key_from_row(row, organization_id))
            .collect())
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
        let requested: Vec<String> = scopes
            .iter()
            .map(|scope| scope.as_str().to_string())
            .collect();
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

// -- Runtime attachments -------------------------------------------------------

const ATTACHMENT_JOURNAL: &str = "attachment_schema_migrations";

/// The attachment tables, as the SQLite store creates them.
///
/// Generations and versions are `BIGINT` here where SQLite has `INTEGER`; the
/// difference never reaches a caller because both read back as `i64`.
const ATTACHMENT_MIGRATIONS: &[Migration] = &[Migration {
    version: 1,
    statements: &[
        r#"CREATE TABLE cp_runtime_attachments_v1 (
                organization_id TEXT NOT NULL,
                sandbox_id TEXT NOT NULL,
                generation BIGINT NOT NULL CHECK(generation > 0),
                version BIGINT NOT NULL CHECK(version > 0),
                descriptor_json TEXT,
                PRIMARY KEY (organization_id, sandbox_id)
            )"#,
        r#"CREATE TABLE cp_provider_bindings_v1 (
                id TEXT PRIMARY KEY,
                version BIGINT NOT NULL,
                backend TEXT NOT NULL,
                account_scope TEXT NOT NULL,
                metadata_digest TEXT NOT NULL,
                state TEXT NOT NULL CHECK(state IN ('active', 'revoked'))
            )"#,
    ],
}];

/// PostgreSQL `AttachmentStorage`, on the database that holds sandboxes.
///
/// The handle is a connection inside one transaction. SQLite gets its
/// consistency from a database-wide write lock; here each read takes the lock
/// that keeps what it read from changing until the transaction ends:
///
/// - [`load_authority`](Self::load_authority) share-locks the sandbox row, so
///   no lifecycle transition (all of which lock that row) can commit in
///   between;
/// - [`load`](Self::load), [`publish`](Self::publish) and
///   [`invalidate`](Self::invalidate) take a transaction-scoped advisory lock
///   for the sandbox, which serializes them even before an attachment row
///   exists;
/// - [`load_binding`](Self::load_binding) share-locks the binding row against
///   revocation and replacement.
///
/// Locks are always taken in that order. A deadlock, serialization failure or
/// lock timeout is reported as a conflict, like a busy SQLite database.
pub struct PostgresAttachmentRepository {
    pool: PgPool,
}

impl PostgresAttachmentRepository {
    /// Apply the attachment migrations on the caller's pool.
    ///
    /// The tables describe sandboxes, so the sandbox tables must already be
    /// there; a deployment that points this at the wrong database is told so
    /// before anything is created.
    pub async fn connect(pool: PgPool) -> Result<Self, PostgresError> {
        apply_migrations(
            &pool,
            ATTACHMENT_JOURNAL,
            ATTACHMENT_MIGRATIONS,
            Some("sandboxes"),
            "Runtime attachments require the sandbox record database",
        )
        .await?;
        Ok(Self { pool })
    }

    pub fn pool(&self) -> &ConnectionSource {
        &self.pool
    }

    /// Open the write transaction the caller keeps.
    pub async fn transaction(&self) -> Result<OwnedConnection, AttachmentError> {
        let mut connection = OwnedConnection::postgres(self.pool.acquire().await.map_err(db)?);
        connection.begin().await.map_err(db)?;
        Ok(connection)
    }

    /// Load the authoritative sandbox row and hold it against transitions.
    pub async fn load_authority(
        &self,
        connection: Connection<'_>,
        organization_id: &str,
        sandbox_id: &str,
    ) -> Result<SandboxAuthority, AttachmentError> {
        let tx = postgres(connection)?;
        let row = sqlx::query(
            "SELECT organization_id, id, backend, status, version, provider_resource_id
             FROM sandboxes WHERE organization_id = $1 AND id = $2 FOR SHARE",
        )
        .bind(organization_id)
        .bind(sandbox_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(db)?;
        let Some(row) = row else {
            return Err(AttachmentError::attachment(
                "Sandbox is unavailable for this scope.",
            ));
        };
        Ok(SandboxAuthority {
            organization_id: row.get("organization_id"),
            sandbox_id: row.get("id"),
            backend: row.get("backend"),
            status: row.get("status"),
            version: row.get("version"),
            provider_resource_id: row.get("provider_resource_id"),
        })
    }

    /// Return `(version, backend, account_scope, digest, state)`.
    pub async fn load_binding(
        &self,
        connection: Connection<'_>,
        binding_id: &str,
    ) -> Result<Option<StoredBinding>, AttachmentError> {
        let tx = postgres(connection)?;
        let row = sqlx::query(
            "SELECT version, backend, account_scope, metadata_digest, state
             FROM cp_provider_bindings_v1 WHERE id = $1 FOR SHARE",
        )
        .bind(binding_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(db)?;
        Ok(row.map(|row| StoredBinding {
            version: row.get("version"),
            backend: row.get("backend"),
            account_scope: row.get("account_scope"),
            metadata_digest: row.get("metadata_digest"),
            state: row.get("state"),
        }))
    }

    /// Record a binding as active; never accept an older or altered one.
    ///
    /// One statement decides, so instances that configure the same binding at
    /// the same time cannot replace a newer version with an older one.
    pub async fn save_binding(
        &self,
        connection: Connection<'_>,
        binding_id: &str,
        metadata: &(i64, String, String, String),
    ) -> Result<(), AttachmentError> {
        let tx = postgres(connection)?;
        let written = sqlx::query(
            "INSERT INTO cp_provider_bindings_v1 AS b
                 (id, version, backend, account_scope, metadata_digest, state)
             VALUES ($1, $2, $3, $4, $5, 'active')
             ON CONFLICT (id) DO UPDATE SET version=excluded.version,
                 backend=excluded.backend,
                 account_scope=excluded.account_scope,
                 metadata_digest=excluded.metadata_digest, state='active'
             WHERE b.version < excluded.version
                OR (b.version = excluded.version
                    AND b.backend = excluded.backend
                    AND b.account_scope = excluded.account_scope
                    AND b.metadata_digest = excluded.metadata_digest
                    AND b.state = 'active')",
        )
        .bind(binding_id)
        .bind(metadata.0)
        .bind(&metadata.1)
        .bind(&metadata.2)
        .bind(&metadata.3)
        .execute(&mut *tx)
        .await
        .map_err(db)?;
        if written.rows_affected() != 1 {
            return Err(AttachmentError::attachment(
                "Binding authority requires a newer version.",
            ));
        }
        Ok(())
    }

    pub async fn revoke_binding(
        &self,
        connection: Connection<'_>,
        binding_id: &str,
    ) -> Result<(), AttachmentError> {
        let tx = postgres(connection)?;
        sqlx::query("UPDATE cp_provider_bindings_v1 SET state='revoked' WHERE id = $1")
            .bind(binding_id)
            .execute(&mut *tx)
            .await
            .map_err(db)?;
        Ok(())
    }

    pub async fn load(
        &self,
        connection: Connection<'_>,
        organization_id: &str,
        sandbox_id: &str,
    ) -> Result<AttachmentRecord, AttachmentError> {
        let tx = postgres(connection)?;
        lock(tx, organization_id, sandbox_id).await?;
        let row = sqlx::query(
            "SELECT generation, version, descriptor_json
             FROM cp_runtime_attachments_v1
             WHERE organization_id = $1 AND sandbox_id = $2",
        )
        .bind(organization_id)
        .bind(sandbox_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(db)?;
        let Some(row) = row else {
            return Ok(AttachmentRecord {
                organization_id: organization_id.to_string(),
                sandbox_id: sandbox_id.to_string(),
                generation: 0,
                version: 0,
                descriptor: None,
            });
        };
        let descriptor_json: Option<String> = row.get("descriptor_json");
        let descriptor = match descriptor_json {
            Some(text) => Some(AttachmentDescriptor::from_json(&text)?),
            None => None,
        };
        Ok(AttachmentRecord {
            organization_id: organization_id.to_string(),
            sandbox_id: sandbox_id.to_string(),
            generation: row.get("generation"),
            version: row.get("version"),
            descriptor,
        })
    }

    pub async fn publish(
        &self,
        connection: Connection<'_>,
        organization_id: &str,
        sandbox_id: &str,
        descriptor: &AttachmentDescriptor,
        expected_generation: i64,
    ) -> Result<AttachmentRecord, AttachmentError> {
        let tx = postgres(connection)?;
        if expected_generation < 0 {
            return Err(AttachmentError::conflict(
                "Invalid expected attachment generation.",
            ));
        }
        let encoded = descriptor.to_json();
        // Round-trip validation rejects accidental non-descriptor documents.
        AttachmentDescriptor::from_json(&encoded)?;
        let current = self
            .load(Connection::Postgres(&mut *tx), organization_id, sandbox_id)
            .await?;
        if current.generation != expected_generation {
            return Err(AttachmentError::conflict("Attachment generation changed."));
        }
        if current.descriptor.as_ref() == Some(descriptor) {
            return Ok(current);
        }
        let generation = current.generation + 1;
        let version = current.version + 1;
        write(
            tx,
            organization_id,
            sandbox_id,
            generation,
            version,
            Some(&encoded),
        )
        .await?;
        Ok(AttachmentRecord {
            organization_id: organization_id.to_string(),
            sandbox_id: sandbox_id.to_string(),
            generation,
            version,
            descriptor: Some(descriptor.clone()),
        })
    }

    /// Tombstone in the lifecycle transaction, optionally generation-CAS.
    pub async fn invalidate(
        &self,
        connection: Connection<'_>,
        organization_id: &str,
        sandbox_id: &str,
        expected_generation: Option<i64>,
    ) -> Result<bool, AttachmentError> {
        let tx = postgres(connection)?;
        if expected_generation.is_some_and(|generation| generation < 0) {
            return Err(AttachmentError::conflict(
                "Invalid expected attachment generation.",
            ));
        }
        lock(tx, organization_id, sandbox_id).await?;
        // Invalidation must work even if a descriptor was corrupted. Read only
        // CAS metadata, never decode a soon-to-be-discarded document.
        let row = sqlx::query(
            "SELECT generation, version FROM cp_runtime_attachments_v1
             WHERE organization_id = $1 AND sandbox_id = $2",
        )
        .bind(organization_id)
        .bind(sandbox_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(db)?;
        let (generation, version) = match row {
            Some(row) => (
                row.get::<i64, _>("generation"),
                row.get::<i64, _>("version"),
            ),
            None => (0, 0),
        };
        if let Some(expected) = expected_generation
            && generation != expected
        {
            return Ok(false);
        }
        write(
            tx,
            organization_id,
            sandbox_id,
            generation + 1,
            version + 1,
            None,
        )
        .await?;
        Ok(true)
    }
}

/// Write one attachment row, replacing whatever was there.
async fn write(
    tx: &mut PgConnection,
    organization_id: &str,
    sandbox_id: &str,
    generation: i64,
    version: i64,
    descriptor_json: Option<&str>,
) -> Result<(), AttachmentError> {
    sqlx::query(
        "INSERT INTO cp_runtime_attachments_v1
             (organization_id, sandbox_id, generation, version, descriptor_json)
         VALUES ($1, $2, $3, $4, $5)
         ON CONFLICT (organization_id, sandbox_id) DO UPDATE SET
             generation=excluded.generation, version=excluded.version,
             descriptor_json=excluded.descriptor_json",
    )
    .bind(organization_id)
    .bind(sandbox_id)
    .bind(generation)
    .bind(version)
    .bind(descriptor_json)
    .execute(&mut *tx)
    .await
    .map_err(db)?;
    Ok(())
}

/// Serialize attachment reads and writes for one sandbox.
///
/// A row lock would not do: the first publish has no row to lock. The key is
/// the same one the reference derives, so a Rust instance and a Python one
/// starting against the same database exclude each other.
async fn lock(
    tx: &mut PgConnection,
    organization_id: &str,
    sandbox_id: &str,
) -> Result<(), AttachmentError> {
    sqlx::query("SELECT pg_advisory_xact_lock($1)")
        .bind(lock_key("attachment", organization_id, sandbox_id))
        .execute(&mut *tx)
        .await
        .map_err(db)?;
    Ok(())
}

/// The signed 64-bit advisory-lock key for `(namespace, organization, id)`.
pub(crate) fn lock_key(namespace: &str, organization_id: &str, sandbox_id: &str) -> i64 {
    let mut digest = Sha256::new();
    digest.update(namespace.as_bytes());
    digest.update([0]);
    digest.update(organization_id.as_bytes());
    digest.update([0]);
    digest.update(sandbox_id.as_bytes());
    let bytes = digest.finalize();
    let mut head = [0u8; 8];
    head.copy_from_slice(&bytes[..8]);
    i64::from_be_bytes(head)
}

/// Take the PostgreSQL handle out of a borrowed transaction, or refuse it.
fn postgres(connection: Connection<'_>) -> Result<&mut PgConnection, AttachmentError> {
    connection.into_postgres().map_err(|error| {
        tracing::error!("attachment repository received the wrong backend: {error}");
        AttachmentError::attachment("Attachment storage is unavailable.")
    })
}

/// A failed statement, reported the way the reference reports it.
///
/// A deadlock, a serialization failure or an unavailable lock means another
/// transaction got in the way, exactly like a busy SQLite database, so the
/// caller is told to retry rather than that storage is broken.
fn db(error: sqlx::Error) -> AttachmentError {
    if let sqlx::Error::Database(failure) = &error
        && let Some(code) = failure.code()
        && matches!(code.as_ref(), "40P01" | "40001" | "55P03")
    {
        return AttachmentError::conflict("Attachment transaction must be retried.");
    }
    tracing::error!("attachment repository error: {error}");
    AttachmentError::attachment("Attachment storage is unavailable.")
}

#[async_trait]
impl AttachmentStorage for PostgresAttachmentRepository {
    async fn transaction(&self) -> Result<OwnedConnection, AttachmentError> {
        PostgresAttachmentRepository::transaction(self).await
    }

    async fn load_authority(
        &self,
        connection: Connection<'_>,
        organization_id: &str,
        sandbox_id: &str,
    ) -> Result<SandboxAuthority, AttachmentError> {
        PostgresAttachmentRepository::load_authority(self, connection, organization_id, sandbox_id)
            .await
    }

    async fn load(
        &self,
        connection: Connection<'_>,
        organization_id: &str,
        sandbox_id: &str,
    ) -> Result<AttachmentRecord, AttachmentError> {
        PostgresAttachmentRepository::load(self, connection, organization_id, sandbox_id).await
    }

    async fn publish(
        &self,
        connection: Connection<'_>,
        organization_id: &str,
        sandbox_id: &str,
        descriptor: &AttachmentDescriptor,
        expected_generation: i64,
    ) -> Result<AttachmentRecord, AttachmentError> {
        PostgresAttachmentRepository::publish(
            self,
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
    ) -> Result<bool, AttachmentError> {
        PostgresAttachmentRepository::invalidate(
            self,
            connection,
            organization_id,
            sandbox_id,
            expected_generation,
        )
        .await
    }

    async fn load_binding(
        &self,
        connection: Connection<'_>,
        binding_id: &str,
    ) -> Result<Option<StoredBinding>, AttachmentError> {
        PostgresAttachmentRepository::load_binding(self, connection, binding_id).await
    }

    async fn save_binding(
        &self,
        connection: Connection<'_>,
        binding_id: &str,
        metadata: &(i64, String, String, String),
    ) -> Result<(), AttachmentError> {
        PostgresAttachmentRepository::save_binding(self, connection, binding_id, metadata).await
    }

    async fn revoke_binding(
        &self,
        connection: Connection<'_>,
        binding_id: &str,
    ) -> Result<(), AttachmentError> {
        PostgresAttachmentRepository::revoke_binding(self, connection, binding_id).await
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

pub(crate) fn authority_error(err: PostgresError) -> crate::authority::errors::ControlPlaneError {
    match err {
        PostgresError::Database(err) => {
            crate::authority::errors::ControlPlaneError::new(500, "database", err.to_string())
        }
        PostgresError::Invalid(message) => invalid(message),
    }
}

// -- Sandbox records -----------------------------------------------------------

const SANDBOX_JOURNAL: &str = "sandbox_schema_migrations";

/// The sandbox tables, as the reference creates them in PostgreSQL.
///
/// Timestamps are ISO-8601 text and are compared as text. `COLLATE "C"` makes
/// that comparison bytewise whatever the database's locale, which is what
/// orders them correctly.
const SANDBOX_MIGRATIONS: &[Migration] = &[
    Migration {
        version: 1,
        statements: &[
            r#"CREATE TABLE sandboxes (
                id TEXT PRIMARY KEY,
                organization_id TEXT NOT NULL REFERENCES organizations(id),
                backend TEXT NOT NULL,
                status TEXT NOT NULL,
                config_json TEXT NOT NULL,
                labels_json TEXT NOT NULL DEFAULT '{}',
                created_at TEXT COLLATE "C" NOT NULL,
                destroyed_at TEXT COLLATE "C",
                error TEXT,
                idempotency_key TEXT,
                request_fingerprint TEXT,
                provider_resource_id TEXT,
                latest_error_json TEXT,
                retry_status TEXT NOT NULL DEFAULT 'not_applicable',
                cleanup_status TEXT,
                requested_at TEXT COLLATE "C",
                provisioning_at TEXT COLLATE "C",
                running_at TEXT COLLATE "C",
                stopping_at TEXT COLLATE "C",
                terminated_at TEXT COLLATE "C",
                failed_at TEXT COLLATE "C",
                last_provider_observed_at TEXT COLLATE "C",
                hourly_rate_usd TEXT NOT NULL DEFAULT '0',
                currency TEXT NOT NULL DEFAULT 'USD',
                pricing_source TEXT NOT NULL DEFAULT 'bundled',
                cost_state TEXT NOT NULL DEFAULT 'estimated',
                provider_missing INTEGER NOT NULL DEFAULT 0,
                creator_api_key_id TEXT REFERENCES api_keys(id),
                version BIGINT NOT NULL DEFAULT 1,
                expires_at TEXT COLLATE "C",
                terminated_by_api_key_id TEXT REFERENCES api_keys(id),
                termination_reason TEXT,
                supervision_owner TEXT,
                supervision_claimed_at TEXT COLLATE "C",
                supervision_reason TEXT,
                resource_hold INTEGER NOT NULL DEFAULT 0
                    CHECK(resource_hold IN (0, 1)),
                last_activity_at TEXT COLLATE "C",
                idle_timeout_secs INTEGER,
                UNIQUE(organization_id, idempotency_key)
            )"#,
            r#"CREATE INDEX sandboxes_org_status_idx
               ON sandboxes(organization_id, status, created_at)"#,
            r#"CREATE INDEX sandboxes_expiry_idx ON sandboxes(expires_at, status)"#,
            r#"CREATE TABLE sandbox_creation_attempts (
                id TEXT PRIMARY KEY,
                sandbox_id TEXT NOT NULL REFERENCES sandboxes(id),
                attempt_number INTEGER NOT NULL,
                status TEXT NOT NULL,
                error_json TEXT,
                retry_status TEXT NOT NULL,
                cleanup_status TEXT,
                provider_resource_id TEXT,
                started_at TEXT COLLATE "C" NOT NULL,
                completed_at TEXT COLLATE "C",
                UNIQUE(sandbox_id, attempt_number)
            )"#,
            r#"CREATE TABLE orphan_cleanups (
                backend TEXT NOT NULL,
                provider_resource_id TEXT NOT NULL,
                organization_id TEXT NOT NULL REFERENCES organizations(id),
                status TEXT NOT NULL,
                observed_at TEXT COLLATE "C" NOT NULL,
                completed_at TEXT COLLATE "C",
                claimed_at TEXT COLLATE "C",
                claim_id TEXT,
                PRIMARY KEY(backend, provider_resource_id)
            )"#,
        ],
    },
    Migration {
        version: 2,
        statements: &[
            r#"CREATE TABLE sandbox_snapshots (
                backend TEXT NOT NULL,
                snapshot_id TEXT NOT NULL,
                organization_id TEXT NOT NULL REFERENCES organizations(id),
                sandbox_id TEXT NOT NULL REFERENCES sandboxes(id),
                kind TEXT,
                created_at TEXT COLLATE "C" NOT NULL,
                PRIMARY KEY(backend, snapshot_id)
            )"#,
            r#"CREATE INDEX sandbox_snapshots_org_idx
               ON sandbox_snapshots(organization_id, created_at)"#,
        ],
    },
    Migration {
        version: 3,
        statements: &[
            "ALTER TABLE sandboxes ADD COLUMN IF NOT EXISTS provider_uid TEXT",
            r#"ALTER TABLE sandboxes ADD COLUMN IF NOT EXISTS desired_state TEXT NOT NULL DEFAULT 'running'"#,
            r#"UPDATE sandboxes SET desired_state = 'terminated'
               WHERE status IN ('stopping', 'destroyed', 'terminated')
               OR (status = 'failed' AND stopping_at IS NOT NULL)"#,
            "ALTER TABLE sandboxes ADD COLUMN IF NOT EXISTS observed_state TEXT",
            "ALTER TABLE sandboxes ADD COLUMN IF NOT EXISTS incarnation_id TEXT",
            "ALTER TABLE sandbox_creation_attempts ADD COLUMN IF NOT EXISTS incarnation_id TEXT",
            r#"CREATE INDEX IF NOT EXISTS sandbox_creation_attempts_incarnation_idx
               ON sandbox_creation_attempts(incarnation_id)"#,
            r#"CREATE TABLE IF NOT EXISTS orphan_quarantine (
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
                first_seen_at TEXT COLLATE "C" NOT NULL,
                last_seen_at TEXT COLLATE "C" NOT NULL,
                operator_evidence TEXT,
                resolved_by_api_key_id TEXT REFERENCES api_keys(id),
                resolved_at TEXT COLLATE "C",
                claim_token TEXT,
                UNIQUE(backend, provider_resource_id)
            )"#,
            r#"CREATE INDEX IF NOT EXISTS orphan_quarantine_org_status_idx
               ON orphan_quarantine(organization_id, status, last_seen_at)"#,
        ],
    },
];

// Complete statements, repeated rather than assembled from parts.
const SANDBOX_BY_ID: &str = r#"
    SELECT s.*,
           (SELECT COUNT(*) FROM sandbox_creation_attempts a
            WHERE a.sandbox_id = s.id) AS attempt_count,
           (SELECT name FROM api_keys k
            WHERE k.id = s.creator_api_key_id) AS creator_api_key_name,
           (SELECT name FROM api_keys k
            WHERE k.id = s.terminated_by_api_key_id) AS terminated_by_api_key_name
    FROM sandboxes s
    WHERE s.id=$1
"#;

const SANDBOX_BY_TENANT_AND_ID: &str = r#"
    SELECT s.*,
           (SELECT COUNT(*) FROM sandbox_creation_attempts a
            WHERE a.sandbox_id = s.id) AS attempt_count,
           (SELECT name FROM api_keys k
            WHERE k.id = s.creator_api_key_id) AS creator_api_key_name,
           (SELECT name FROM api_keys k
            WHERE k.id = s.terminated_by_api_key_id) AS terminated_by_api_key_name
    FROM sandboxes s
    WHERE s.id=$1 AND s.organization_id=$2
"#;

const SANDBOXES_BY_TENANT: &str = r#"
    SELECT s.*,
           (SELECT COUNT(*) FROM sandbox_creation_attempts a
            WHERE a.sandbox_id = s.id) AS attempt_count,
           (SELECT name FROM api_keys k
            WHERE k.id = s.creator_api_key_id) AS creator_api_key_name,
           (SELECT name FROM api_keys k
            WHERE k.id = s.terminated_by_api_key_id) AS terminated_by_api_key_name
    FROM sandboxes s
    WHERE s.organization_id=$1 ORDER BY s.created_at DESC
"#;

const ACCRUABLE_SANDBOXES_BY_TENANT: &str = r#"
    SELECT s.*,
           (SELECT COUNT(*) FROM sandbox_creation_attempts a
            WHERE a.sandbox_id = s.id) AS attempt_count,
           (SELECT name FROM api_keys k
            WHERE k.id = s.creator_api_key_id) AS creator_api_key_name,
           (SELECT name FROM api_keys k
            WHERE k.id = s.terminated_by_api_key_id) AS terminated_by_api_key_name
    FROM sandboxes s
    WHERE s.organization_id=$1
      AND (
          s.status IN ('creating', 'running', 'stopping')
          OR s.resource_hold = 1
      )
    ORDER BY s.created_at DESC
"#;

/// The suffix the reference appends to an unimplemented store operation.
pub(crate) fn not_ported(what: &str) -> ControlPlaneError {
    ControlPlaneError::new(
        501,
        "not_implemented",
        format!("{what} not stored in PostgreSQL yet; see docs/CONTROL_PLANE_OPERATIONS.md"),
    )
}

pub(crate) fn store_error(error: sqlx::Error) -> ControlPlaneError {
    crate::control_plane::store::db(error)
}

fn policy_denied(error: PolicyDeniedError) -> ControlPlaneError {
    let payload = error.payload();
    ControlPlaneError::new(403, "policy_denied", error.message).with_details(payload)
}

fn attachment_error(error: AttachmentError) -> ControlPlaneError {
    match error.kind {
        crate::control_plane::attachments::AttachmentErrorKind::Conflict => {
            crate::control_plane::store::conflict(error.message)
        }
        crate::control_plane::attachments::AttachmentErrorKind::InvalidDescriptor => {
            invalid(error.message)
        }
        crate::control_plane::attachments::AttachmentErrorKind::Attachment => {
            ControlPlaneError::new(500, "attachment", error.message)
        }
    }
}

/// A store result, spelled out so the `Result` alias of the SQLite module does
/// not have to be imported and shadow `std::result::Result`.
type StoreResult<T> = std::result::Result<T, ControlPlaneError>;

/// The policy decision a composite store supplies to the record store.
///
/// The reference keeps the decision in a method subclass overrides and gates it
/// with `_stores_policies`; here the record store is handed a source when a
/// store that also owns the policy tables builds it. Without one,
/// `enforce_policy` is refused instead of silently ignored.
#[async_trait]
pub trait SandboxPolicySource: Send + Sync {
    /// Return why the creation is denied, recording the denial in this
    /// transaction, or `None` when it is allowed.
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
    ) -> StoreResult<Option<PolicyDeniedError>>;
}

/// Sandbox records and supervision claims, safe for several instances.
///
/// Every transition is one transaction that locks the sandbox's row, so
/// instances never apply conflicting transitions, and a claim skips rows
/// another instance is deciding (`FOR UPDATE SKIP LOCKED`), so two instances
/// never claim the same sandbox. Connections are expected at the default READ
/// COMMITTED level.
pub struct PostgresSandboxRecordStore {
    pool: PgPool,
    pepper: Vec<u8>,
    attachments: Arc<PostgresAttachmentRepository>,
    policy_source: Option<Arc<dyn SandboxPolicySource>>,
}

impl PostgresSandboxRecordStore {
    /// Apply the sandbox migrations and return a store on the caller's pool.
    ///
    /// The sandbox tables reference the organization authority tables, so the
    /// authority database must be in place first.
    pub async fn connect(pool: PgPool, key_pepper: &str) -> Result<Self, PostgresError> {
        if key_pepper.is_empty() {
            return Err(PostgresError::Invalid(
                "key_pepper must not be empty".into(),
            ));
        }
        apply_migrations(
            &pool,
            SANDBOX_JOURNAL,
            SANDBOX_MIGRATIONS,
            Some("organizations"),
            "Sandbox records require the organization authority database",
        )
        .await?;
        let attachments = PostgresAttachmentRepository::connect(pool.clone()).await?;
        Ok(Self {
            pool,
            pepper: key_pepper.as_bytes().to_vec(),
            attachments: Arc::new(attachments),
            policy_source: None,
        })
    }

    /// Supply the policy rules; only a store that owns them passes one.
    pub fn with_policy_source(mut self, source: Arc<dyn SandboxPolicySource>) -> Self {
        self.policy_source = Some(source);
        self
    }

    pub fn pool(&self) -> &ConnectionSource {
        &self.pool
    }

    /// The attachment repository on the same database as the records.
    pub fn attachment_repository(&self) -> Arc<dyn AttachmentStorage> {
        let repository: Arc<dyn AttachmentStorage> = self.attachments.clone();
        repository
    }

    /// Tombstone the descriptor in the transition's own transaction.
    pub(crate) async fn invalidate_attachment(
        &self,
        connection: &mut PgConnection,
        sandbox_id: &str,
    ) -> StoreResult<()> {
        let row = sqlx::query("SELECT organization_id FROM sandboxes WHERE id=$1")
            .bind(sandbox_id)
            .fetch_optional(&mut *connection)
            .await
            .map_err(store_error)?;
        if let Some(row) = row {
            let organization_id: String = row.get("organization_id");
            self.attachments
                .invalidate(
                    Connection::Postgres(&mut *connection),
                    &organization_id,
                    sandbox_id,
                    None,
                )
                .await
                .map_err(attachment_error)?;
        }
        Ok(())
    }

    /// Load one record, tenant-scoped when an organization is given.
    pub(crate) async fn load(
        &self,
        connection: &mut PgConnection,
        sandbox_id: &str,
        organization_id: Option<&str>,
    ) -> StoreResult<SandboxRecord> {
        let row = match organization_id {
            None => {
                sqlx::query(SANDBOX_BY_ID)
                    .bind(sandbox_id)
                    .fetch_optional(&mut *connection)
                    .await
            }
            Some(organization_id) => {
                sqlx::query(SANDBOX_BY_TENANT_AND_ID)
                    .bind(sandbox_id)
                    .bind(organization_id)
                    .fetch_optional(&mut *connection)
                    .await
            }
        }
        .map_err(store_error)?;
        row.map(|row| sandbox_from_pg_row(&row))
            .ok_or_else(|| not_found("sandbox not found"))
    }

    /// Mark rows this transaction has locked as claimed by `owner`.
    async fn claim(
        &self,
        connection: &mut PgConnection,
        sandbox_ids: &[String],
        timestamp: &str,
        owner: &str,
        reason: Option<&str>,
    ) -> StoreResult<Vec<SandboxRecord>> {
        sqlx::query(
            r#"UPDATE sandboxes SET status='stopping',
               desired_state='terminated',
               stopping_at=COALESCE(stopping_at, $1),
               supervision_owner=$2, supervision_claimed_at=$3,
               supervision_reason=$4, version=version+1
               WHERE id = ANY($5)"#,
        )
        .bind(timestamp)
        .bind(owner)
        .bind(timestamp)
        .bind(reason)
        .bind(sandbox_ids)
        .execute(&mut *connection)
        .await
        .map_err(store_error)?;
        // Sorted, so two transactions never take these locks in a cycle.
        let mut order: Vec<&String> = sandbox_ids.iter().collect();
        order.sort();
        for sandbox_id in order {
            self.invalidate_attachment(&mut *connection, sandbox_id)
                .await?;
        }
        let mut records = Vec::with_capacity(sandbox_ids.len());
        for sandbox_id in sandbox_ids {
            records.push(self.load(&mut *connection, sandbox_id, None).await?);
        }
        Ok(records)
    }

    /// One creation at a time per organization, on every instance.
    ///
    /// The limits a policy checks are counts, and nothing else may change them
    /// before this transaction ends.
    async fn lock_organization_policy(
        &self,
        connection: &mut PgConnection,
        organization_id: &str,
    ) -> StoreResult<()> {
        sqlx::query("SELECT pg_advisory_xact_lock($1)")
            .bind(policy_lock_key(organization_id))
            .execute(&mut *connection)
            .await
            .map_err(store_error)?;
        Ok(())
    }
}

/// The signed 64-bit advisory-lock key for one organization's policy checks.
pub(crate) fn policy_lock_key(organization_id: &str) -> i64 {
    let mut digest = Sha256::new();
    digest.update(b"policy");
    digest.update([0]);
    digest.update(organization_id.as_bytes());
    let bytes = digest.finalize();
    let mut head = [0u8; 8];
    head.copy_from_slice(&bytes[..8]);
    i64::from_be_bytes(head)
}

#[async_trait]
impl SandboxRecordStore for PostgresSandboxRecordStore {
    #[allow(clippy::too_many_arguments)]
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
    ) -> StoreResult<(SandboxRecord, bool)> {
        if enforce_policy && self.policy_source.is_none() {
            // Also for a replayed key: never claim to have enforced a policy.
            return Err(not_ported("Organization policies are"));
        }
        let timestamp = timestamp.map(str::to_string).unwrap_or_else(now);
        let mut sandbox_id = new_id("sbx");
        let incarnation_token = incarnation_id
            .map(str::to_string)
            .unwrap_or_else(|| new_id("inc"));
        let payload = request_payload
            .cloned()
            .unwrap_or_else(|| creation_fingerprint_payload(backend, config));
        let fingerprint = request_fingerprint(&self.pepper, &payload);
        let idle_timeout_secs = config
            .get("idle_timeout_secs")
            .and_then(Value::as_i64)
            .map(|value| value as i32);
        let requested_timeout = config.get("timeout_secs").and_then(Value::as_i64);
        let expires_at = requested_timeout.and_then(|seconds| {
            parse_time(&timestamp).map(|value| {
                (value + Duration::seconds(seconds)).to_rfc3339_opts(SecondsFormat::Micros, false)
            })
        });

        let mut tx = crate::common::postgres::transaction(&self.pool)
            .await
            .map_err(authority_error)?;
        let organization = sqlx::query("SELECT 1 FROM organizations WHERE id=$1")
            .bind(organization_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(store_error)?;
        if organization.is_none() {
            return Err(not_found("organization not found"));
        }
        let mut denied: Option<PolicyDeniedError> = None;
        if enforce_policy {
            // One creation at a time per organization, on every instance: the
            // limits below are checked against a count that cannot change
            // before this transaction ends.
            self.lock_organization_policy(&mut tx, organization_id)
                .await?;
            let mut replayed = false;
            if let Some(key) = idempotency_key {
                let existing = sqlx::query(
                    "SELECT 1 FROM sandboxes
                     WHERE organization_id=$1 AND idempotency_key=$2",
                )
                .bind(organization_id)
                .bind(key)
                .fetch_optional(&mut *tx)
                .await
                .map_err(store_error)?;
                replayed = existing.is_some();
            }
            if !replayed {
                let source = self.policy_source.as_ref().expect("checked above");
                denied = source
                    .denial(
                        &mut tx,
                        organization_id,
                        backend,
                        config.get("gpu"),
                        requested_timeout,
                        &timestamp,
                        creator_api_key_id,
                    )
                    .await?;
            }
        }
        let mut claimed = false;
        let mut record: Option<SandboxRecord> = None;
        if denied.is_none() {
            // A concurrent claim of this key blocks here until the other
            // transaction ends, then inserts nothing; the read below runs in a
            // new statement snapshot and so sees the winner's committed row.
            let inserted = sqlx::query(
                r#"INSERT INTO sandboxes(
                       id, organization_id, backend, status, config_json,
                       created_at, idempotency_key, request_fingerprint,
                       requested_at, provisioning_at, hourly_rate_usd,
                       currency, pricing_source, creator_api_key_id,
                       expires_at, last_activity_at, idle_timeout_secs,
                       labels_json, desired_state, incarnation_id
                   ) VALUES ($1, $2, $3, 'creating', $4, $5, $6, $7, $8, $9,
                             $10, $11, $12, $13, $14, $15, $16, $17, 'running', $18)
                   ON CONFLICT (organization_id, idempotency_key) DO NOTHING"#,
            )
            .bind(&sandbox_id)
            .bind(organization_id)
            .bind(backend)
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
            .map_err(store_error)?;
            claimed = inserted.rows_affected() == 1;
            if claimed {
                sqlx::query(
                    "INSERT INTO sandbox_creation_attempts(
                         id, sandbox_id, attempt_number, status,
                         retry_status, started_at, incarnation_id
                     ) VALUES ($1, $2, 1, 'creating', 'not_applicable', $3, $4)",
                )
                .bind(new_id("att"))
                .bind(&sandbox_id)
                .bind(&timestamp)
                .bind(&incarnation_token)
                .execute(&mut *tx)
                .await
                .map_err(store_error)?;
            } else {
                let existing = sqlx::query(
                    "SELECT id, request_fingerprint FROM sandboxes
                     WHERE organization_id=$1 AND idempotency_key=$2",
                )
                .bind(organization_id)
                .bind(idempotency_key)
                .fetch_optional(&mut *tx)
                .await
                .map_err(store_error)?;
                let Some(existing) = existing else {
                    // Only reachable above READ COMMITTED; never invent one.
                    return Err(crate::control_plane::store::conflict(
                        "sandbox creation claim is not visible",
                    ));
                };
                let stored: Option<String> = existing.get("request_fingerprint");
                if stored.as_deref() != Some(fingerprint.as_str()) {
                    return Err(crate::control_plane::store::conflict(
                        "idempotency key was already used with a different request",
                    ));
                }
                sandbox_id = existing.get("id");
            }
            record = Some(
                self.load(&mut tx, &sandbox_id, Some(organization_id))
                    .await?,
            );
        }
        tx.commit().await.map_err(store_error)?;
        if let Some(denied) = denied {
            // Raised after the transaction, so the denial record is kept.
            return Err(policy_denied(denied));
        }
        Ok((
            record.expect("a creation that was not denied loaded its row"),
            claimed,
        ))
    }

    async fn find_idempotent_sandbox(
        &self,
        organization_id: &str,
        idempotency_key: &str,
        request_payload: &Value,
    ) -> StoreResult<Option<SandboxRecord>> {
        let fingerprint = request_fingerprint(&self.pepper, request_payload);
        let mut tx = crate::common::postgres::transaction(&self.pool)
            .await
            .map_err(authority_error)?;
        let existing = sqlx::query(
            "SELECT id, request_fingerprint FROM sandboxes
             WHERE organization_id=$1 AND idempotency_key=$2",
        )
        .bind(organization_id)
        .bind(idempotency_key)
        .fetch_optional(&mut *tx)
        .await
        .map_err(store_error)?;
        let Some(existing) = existing else {
            return Ok(None);
        };
        let stored: Option<String> = existing.get("request_fingerprint");
        if stored.as_deref() != Some(fingerprint.as_str()) {
            return Err(crate::control_plane::store::conflict(
                "idempotency key was already used with a different request",
            ));
        }
        let record = self
            .load(
                &mut tx,
                &existing.get::<String, _>("id"),
                Some(organization_id),
            )
            .await?;
        tx.commit().await.map_err(store_error)?;
        Ok(Some(record))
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
    ) -> StoreResult<()> {
        let now_text = timestamp.map(str::to_string).unwrap_or_else(now);
        let incarnation = next_incarnation_id
            .map(str::to_string)
            .unwrap_or_else(|| new_id("inc"));
        let error_json = error.map(canonical);
        let mut tx = crate::common::postgres::transaction(&self.pool)
            .await
            .map_err(authority_error)?;
        let current = sqlx::query("SELECT status FROM sandboxes WHERE id=$1 FOR UPDATE")
            .bind(sandbox_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(store_error)?;
        let active = current
            .as_ref()
            .map(|row| row.get::<String, _>("status") == "creating")
            .unwrap_or(false);
        if !active {
            return Err(crate::control_plane::store::conflict(
                "sandbox creation is no longer active",
            ));
        }
        let latest = sqlx::query(
            "SELECT COALESCE(MAX(attempt_number), 0) AS latest
             FROM sandbox_creation_attempts WHERE sandbox_id=$1",
        )
        .bind(sandbox_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(store_error)?
        .get::<i32, _>("latest");
        sqlx::query(
            r#"UPDATE sandbox_creation_attempts
               SET status = 'failed', error_json = $1, retry_status = $2,
                   cleanup_status = $3, completed_at = $4
               WHERE sandbox_id = $5 AND attempt_number = $6"#,
        )
        .bind(&error_json)
        .bind(retry_status)
        .bind(cleanup_status)
        .bind(&now_text)
        .bind(sandbox_id)
        .bind(latest)
        .execute(&mut *tx)
        .await
        .map_err(store_error)?;
        sqlx::query(
            r#"INSERT INTO sandbox_creation_attempts(
                   id, sandbox_id, attempt_number, status,
                   retry_status, started_at, incarnation_id
               ) VALUES ($1, $2, $3, 'creating', 'not_applicable', $4, $5)"#,
        )
        .bind(new_id("att"))
        .bind(sandbox_id)
        .bind(latest + 1)
        .bind(&now_text)
        .bind(&incarnation)
        .execute(&mut *tx)
        .await
        .map_err(store_error)?;
        sqlx::query(
            r#"UPDATE sandboxes
               SET backend = $1, hourly_rate_usd = $2,
                   latest_error_json = $3, retry_status = $4,
                   cleanup_status = $5, incarnation_id = $6, version = version + 1
               WHERE id = $7"#,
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
        .map_err(store_error)?;
        tx.commit().await.map_err(store_error)?;
        Ok(())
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
        publish: Option<Box<dyn crate::control_plane::store::PublishHook>>,
    ) -> StoreResult<()> {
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
        let mut tx = crate::common::postgres::transaction(&self.pool)
            .await
            .map_err(authority_error)?;
        let current = sqlx::query("SELECT status FROM sandboxes WHERE id=$1 FOR UPDATE")
            .bind(sandbox_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(store_error)?;
        let current_status = match &current {
            Some(row) => row.get::<String, _>("status"),
            None => {
                return Err(crate::control_plane::store::conflict(
                    "sandbox creation is no longer active",
                ));
            }
        };
        if current_status != "creating"
            && !(status == "failed"
                && matches!(current_status.as_str(), "stopping" | "failed" | "destroyed"))
        {
            return Err(crate::control_plane::store::conflict(
                "sandbox creation is no longer active",
            ));
        }
        sqlx::query(
            r#"UPDATE sandbox_creation_attempts
               SET status=$1, error_json=$2, retry_status=$3,
                   cleanup_status=$4, provider_resource_id=$5,
                   completed_at=$6
               WHERE sandbox_id=$7
                 AND attempt_number=(
                     SELECT COALESCE(MAX(attempt_number), 1)
                     FROM sandbox_creation_attempts
                     WHERE sandbox_id=$8
                 )"#,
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
        .map_err(store_error)?;
        if current_status != "creating" {
            // A late allocation/failure must not reverse a stop or terminal
            // observation, but its known identity still needs durable cleanup
            // metadata. Never overwrite an authoritative identity.
            sqlx::query(
                r#"UPDATE sandboxes SET
                   provider_resource_id=COALESCE(provider_resource_id, $1),
                   provider_uid=COALESCE(provider_uid, $2),
                   latest_error_json=$3, retry_status=$4,
                   cleanup_status=$5, version=version+1 WHERE id=$6"#,
            )
            .bind(provider_resource_id)
            .bind(provider_uid)
            .bind(&error_json)
            .bind(retry_status)
            .bind(cleanup_status)
            .bind(sandbox_id)
            .execute(&mut *tx)
            .await
            .map_err(store_error)?;
            self.invalidate_attachment(&mut tx, sandbox_id).await?;
            tx.commit().await.map_err(store_error)?;
            return Ok(());
        }
        sqlx::query(
            r#"UPDATE sandboxes
               SET status=$1, latest_error_json=$2, retry_status=$3,
                   cleanup_status=$4, provider_resource_id=$5,
                   provider_uid=COALESCE($6, provider_uid), error=NULL,
                   hourly_rate_usd=COALESCE($7, hourly_rate_usd),
                   running_at=COALESCE($8, running_at),
                   last_activity_at=COALESCE($9, last_activity_at),
                   failed_at=COALESCE($10, failed_at),
                   resource_hold=$11, version=version+1
               WHERE id=$12"#,
        )
        .bind(status)
        .bind(&error_json)
        .bind(retry_status)
        .bind(cleanup_status)
        .bind(provider_resource_id)
        .bind(provider_uid)
        .bind(hourly_rate_usd)
        .bind(if status == "running" {
            Some(completed_at.clone())
        } else {
            None
        })
        .bind(if status == "running" {
            Some(completed_at.clone())
        } else {
            None
        })
        .bind(if status == "failed" {
            Some(completed_at.clone())
        } else {
            None
        })
        .bind(i32::from(resource_hold))
        .bind(sandbox_id)
        .execute(&mut *tx)
        .await
        .map_err(store_error)?;
        if status != "running" {
            self.invalidate_attachment(&mut tx, sandbox_id).await?;
        }
        // Runtime publication joins this transaction: a failure rolls the
        // running lifecycle back instead of leaving an unrecorded sandbox.
        if let Some(publish) = publish {
            publish
                .publish(Connection::Postgres(&mut *tx))
                .await
                .map_err(|error| ControlPlaneError::new(500, "database", error.to_string()))?;
        }
        tx.commit().await.map_err(store_error)?;
        Ok(())
    }

    async fn get_sandbox(
        &self,
        organization_id: &str,
        sandbox_id: &str,
    ) -> StoreResult<SandboxRecord> {
        let mut tx = crate::common::postgres::transaction(&self.pool)
            .await
            .map_err(authority_error)?;
        let record = self
            .load(&mut tx, sandbox_id, Some(organization_id))
            .await?;
        tx.commit().await.map_err(store_error)?;
        Ok(record)
    }

    async fn get_sandbox_internal(&self, sandbox_id: &str) -> StoreResult<SandboxRecord> {
        let mut tx = crate::common::postgres::transaction(&self.pool)
            .await
            .map_err(authority_error)?;
        let record = self.load(&mut tx, sandbox_id, None).await?;
        tx.commit().await.map_err(store_error)?;
        Ok(record)
    }

    async fn list_sandboxes(
        &self,
        organization_id: &str,
        labels: Option<&BTreeMap<String, String>>,
    ) -> StoreResult<Vec<SandboxRecord>> {
        let mut tx = crate::common::postgres::transaction(&self.pool)
            .await
            .map_err(authority_error)?;
        let rows = sqlx::query(SANDBOXES_BY_TENANT)
            .bind(organization_id)
            .fetch_all(&mut *tx)
            .await
            .map_err(store_error)?;
        tx.commit().await.map_err(store_error)?;
        let records: Vec<SandboxRecord> = rows.iter().map(sandbox_from_pg_row).collect();
        let Some(selector) = labels else {
            return Ok(records);
        };
        Ok(records
            .into_iter()
            .filter(|record| labels_match(&record.labels, selector))
            .collect())
    }

    async fn list_accruable_sandboxes(
        &self,
        organization_id: &str,
    ) -> StoreResult<Vec<SandboxRecord>> {
        let mut tx = crate::common::postgres::transaction(&self.pool)
            .await
            .map_err(authority_error)?;
        let rows = sqlx::query(ACCRUABLE_SANDBOXES_BY_TENANT)
            .bind(organization_id)
            .fetch_all(&mut *tx)
            .await
            .map_err(store_error)?;
        tx.commit().await.map_err(store_error)?;
        Ok(rows.iter().map(sandbox_from_pg_row).collect())
    }

    async fn update_sandbox_network(
        &self,
        organization_id: &str,
        sandbox_id: &str,
        network: &Value,
    ) -> StoreResult<()> {
        let mut tx = crate::common::postgres::transaction(&self.pool)
            .await
            .map_err(authority_error)?;
        let row = sqlx::query(
            "SELECT config_json, status FROM sandboxes
             WHERE id=$1 AND organization_id=$2 FOR UPDATE",
        )
        .bind(sandbox_id)
        .bind(organization_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(store_error)?;
        let Some(row) = row else {
            return Err(not_found("sandbox not found"));
        };
        let status: String = row.get("status");
        if status != "running" {
            return Err(crate::control_plane::store::conflict(format!(
                "sandbox is {status}"
            )));
        }
        let text: String = row.get("config_json");
        let mut config: Value = serde_json::from_str(&text).unwrap_or_else(|_| json!({}));
        if let Value::Object(map) = &mut config {
            map.insert("network".into(), network.clone());
            map.remove("allow_internet");
        }
        sqlx::query(
            "UPDATE sandboxes SET config_json=$1, version=version+1
             WHERE id=$2 AND organization_id=$3",
        )
        .bind(canonical(&config))
        .bind(sandbox_id)
        .bind(organization_id)
        .execute(&mut *tx)
        .await
        .map_err(store_error)?;
        tx.commit().await.map_err(store_error)?;
        Ok(())
    }

    async fn touch_sandbox_activity(
        &self,
        sandbox_ids: &[String],
        timestamp: &str,
    ) -> StoreResult<()> {
        let mut tx = crate::common::postgres::transaction(&self.pool)
            .await
            .map_err(authority_error)?;
        // One fixed order, so two instances touching the same sandboxes cannot
        // wait on each other's row locks in a cycle. The record version is
        // unchanged so activity does not invalidate a client's `If-Match`.
        let mut order: Vec<&String> = sandbox_ids
            .iter()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        order.sort();
        for sandbox_id in order {
            sqlx::query(
                "UPDATE sandboxes SET last_activity_at=$1
                 WHERE id=$2 AND status='running'
                 AND (last_activity_at IS NULL OR last_activity_at < $1)",
            )
            .bind(timestamp)
            .bind(sandbox_id)
            .execute(&mut *tx)
            .await
            .map_err(store_error)?;
        }
        tx.commit().await.map_err(store_error)?;
        Ok(())
    }

    async fn begin_termination(
        &self,
        organization_id: &str,
        sandbox_id: &str,
        timestamp: &str,
        expected_version: Option<i32>,
    ) -> StoreResult<SandboxRecord> {
        let mut tx = crate::common::postgres::transaction(&self.pool)
            .await
            .map_err(authority_error)?;
        let row = sqlx::query(
            "SELECT status, version, resource_hold FROM sandboxes
             WHERE id=$1 AND organization_id=$2 FOR UPDATE",
        )
        .bind(sandbox_id)
        .bind(organization_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(store_error)?;
        let Some(row) = row else {
            return Err(not_found("sandbox not found"));
        };
        let status: String = row.get("status");
        let version: i64 = row.get("version");
        let held = row
            .try_get::<Option<i32>, _>("resource_hold")
            .ok()
            .flatten()
            .unwrap_or(0)
            != 0;
        if status == "destroyed" || (status == "failed" && !held) {
            return Err(crate::control_plane::store::conflict(
                "sandbox is already terminal",
            ));
        }
        if let Some(expected) = expected_version {
            if version != i64::from(expected) {
                return Err(crate::control_plane::store::conflict(
                    "sandbox changed; refresh before terminating",
                ));
            }
        }
        if status == "stopping" {
            return Err(crate::control_plane::store::conflict(
                "sandbox termination is already in progress",
            ));
        }
        sqlx::query(
            "UPDATE sandboxes SET status='stopping', desired_state='terminated',
                stopping_at=$1, version=version+1 WHERE id=$2 AND organization_id=$3",
        )
        .bind(timestamp)
        .bind(sandbox_id)
        .bind(organization_id)
        .execute(&mut *tx)
        .await
        .map_err(store_error)?;
        self.invalidate_attachment(&mut tx, sandbox_id).await?;
        let record = self
            .load(&mut tx, sandbox_id, Some(organization_id))
            .await?;
        tx.commit().await.map_err(store_error)?;
        Ok(record)
    }

    async fn fail_termination(
        &self,
        sandbox_id: &str,
        timestamp: &str,
        error: &Value,
        expected_version: Option<i32>,
    ) -> StoreResult<()> {
        // An RPC error is not proof of termination, regardless of error code or
        // message. Fence late callbacks against both closure and newer attempts.
        let expected = expected_version.map(i64::from);
        let mut tx = crate::common::postgres::transaction(&self.pool)
            .await
            .map_err(authority_error)?;
        let updated = sqlx::query(
            r#"UPDATE sandboxes SET status='failed', failed_at=$1,
               latest_error_json=$2, retry_status='not_retryable',
               resource_hold=1, version=version+1
               WHERE id=$3 AND (status IN ('creating', 'running', 'stopping')
                                OR resource_hold=1)
               AND terminated_at IS NULL AND destroyed_at IS NULL
               AND ($4::bigint IS NULL OR version=$4)"#,
        )
        .bind(timestamp)
        .bind(canonical(error))
        .bind(sandbox_id)
        .bind(expected)
        .execute(&mut *tx)
        .await
        .map_err(store_error)?;
        if updated.rows_affected() > 0 {
            self.invalidate_attachment(&mut tx, sandbox_id).await?;
        }
        tx.commit().await.map_err(store_error)?;
        Ok(())
    }

    async fn mark_lifecycle(
        &self,
        sandbox_id: &str,
        status: &str,
        timestamp: &str,
        actor_api_key_id: Option<&str>,
        reason: Option<&str>,
    ) -> StoreResult<()> {
        let column = match status {
            "stopping" => "stopping_at",
            "destroyed" => "terminated_at",
            "failed" => "failed_at",
            _ => return Err(invalid("unsupported lifecycle status")),
        };
        let terminal = matches!(status, "destroyed" | "failed");
        let stopping_or_destroyed = matches!(status, "stopping" | "destroyed");
        let destroyed = status == "destroyed";
        let mut tx = crate::common::postgres::transaction(&self.pool)
            .await
            .map_err(authority_error)?;
        let current =
            sqlx::query("SELECT status, resource_hold FROM sandboxes WHERE id=$1 FOR UPDATE")
                .bind(sandbox_id)
                .fetch_optional(&mut *tx)
                .await
                .map_err(store_error)?;
        let Some(current) = current else {
            return Ok(());
        };
        let current_status: String = current.get("status");
        let held = current
            .try_get::<Option<i32>, _>("resource_hold")
            .ok()
            .flatten()
            .unwrap_or(0)
            != 0;
        if matches!(current_status.as_str(), "destroyed" | "failed") && !held {
            return Ok(());
        }
        let statement = format!(
            r#"UPDATE sandboxes SET status=$1, {column}=$2,
               desired_state=CASE WHEN $3 THEN 'terminated' ELSE desired_state END,
               resource_hold=CASE WHEN $4 THEN 0 ELSE resource_hold END,
               terminated_by_api_key_id=CASE WHEN $5
                   THEN $6 ELSE terminated_by_api_key_id END,
               termination_reason=CASE WHEN $7
                   THEN $8 ELSE termination_reason END,
               supervision_owner=NULL, supervision_claimed_at=NULL,
               version=version+1 WHERE id=$9"#
        );
        sqlx::query(&statement)
            .bind(status)
            .bind(timestamp)
            .bind(stopping_or_destroyed)
            .bind(terminal)
            .bind(destroyed)
            .bind(actor_api_key_id)
            .bind(destroyed)
            .bind(reason)
            .bind(sandbox_id)
            .execute(&mut *tx)
            .await
            .map_err(store_error)?;
        self.invalidate_attachment(&mut tx, sandbox_id).await?;
        tx.commit().await.map_err(store_error)?;
        Ok(())
    }

    async fn resource_is_held(&self, sandbox_id: &str) -> StoreResult<bool> {
        // Accounting uncertainty, never attachment or cleanup authority.
        let row = sqlx::query("SELECT resource_hold FROM sandboxes WHERE id=$1")
            .bind(sandbox_id)
            .fetch_optional(&self.pool)
            .await
            .map_err(store_error)?;
        Ok(row
            .and_then(|row| {
                row.try_get::<Option<i32>, _>("resource_hold")
                    .ok()
                    .flatten()
            })
            .unwrap_or(0)
            != 0)
    }

    async fn claim_expired_sandboxes(
        &self,
        timestamp: &str,
        owner: &str,
        stale_before: &str,
        exclude_ids: &[String],
    ) -> StoreResult<Vec<SandboxRecord>> {
        let excluded: Vec<String> = exclude_ids
            .iter()
            .cloned()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let mut tx = crate::common::postgres::transaction(&self.pool)
            .await
            .map_err(authority_error)?;
        // Rows another instance has locked, because it is claiming or changing
        // them right now, are skipped and left to that instance.
        let rows = sqlx::query(
            r#"SELECT id FROM sandboxes
               WHERE expires_at IS NOT NULL AND expires_at <= $1
               AND ((status IN ('creating', 'running')
                     AND (supervision_claimed_at IS NULL
                          OR supervision_claimed_at < $2))
                    OR (status='stopping'
                        AND COALESCE(supervision_claimed_at,
                                     stopping_at, expires_at) < $3))
               AND NOT (id = ANY($4))
               ORDER BY expires_at
               FOR UPDATE SKIP LOCKED"#,
        )
        .bind(timestamp)
        .bind(stale_before)
        .bind(stale_before)
        .bind(&excluded)
        .fetch_all(&mut *tx)
        .await
        .map_err(store_error)?;
        let ids: Vec<String> = rows.iter().map(|row| row.get("id")).collect();
        let records = self.claim(&mut tx, &ids, timestamp, owner, None).await?;
        tx.commit().await.map_err(store_error)?;
        Ok(records)
    }

    async fn claim_idle_sandboxes(
        &self,
        timestamp: &str,
        owner: &str,
        stale_before: &str,
        default_idle_timeout_secs: Option<f64>,
        exclude_ids: &[String],
    ) -> StoreResult<Vec<SandboxRecord>> {
        let now_value = parse_time(timestamp).ok_or_else(|| invalid("invalid timestamp"))?;
        let excluded: Vec<String> = exclude_ids
            .iter()
            .cloned()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let mut tx = crate::common::postgres::transaction(&self.pool)
            .await
            .map_err(authority_error)?;
        // A sandbox's own timeout wins over the service default; with neither it
        // is never claimed, and neither is a row whose last activity is unknown
        // or unreadable. An idle claim that stalled, or whose provider cleanup
        // was recorded as failed, is claimed again once stale.
        let rows = sqlx::query(
            r#"SELECT id, status, last_activity_at, idle_timeout_secs
               FROM sandboxes
               WHERE ((status='running' AND last_activity_at IS NOT NULL)
               OR (supervision_reason='idle_timeout'
                   AND terminated_at IS NULL AND destroyed_at IS NULL
                   AND ((status='stopping'
                         AND COALESCE(supervision_claimed_at,
                                      stopping_at) < $1)
                        OR (status='failed' AND resource_hold=1
                            AND COALESCE(failed_at,
                                         supervision_claimed_at) < $2))))
               AND NOT (id = ANY($3))
               ORDER BY last_activity_at
               FOR UPDATE SKIP LOCKED"#,
        )
        .bind(stale_before)
        .bind(stale_before)
        .bind(&excluded)
        .fetch_all(&mut *tx)
        .await
        .map_err(store_error)?;
        let mut ids = Vec::new();
        for row in &rows {
            let sandbox_id: String = row.get("id");
            if row.get::<String, _>("status") == "running" {
                let timeout = row
                    .try_get::<Option<i32>, _>("idle_timeout_secs")
                    .ok()
                    .flatten()
                    .map(f64::from)
                    .or(default_idle_timeout_secs);
                let Some(timeout) = timeout else {
                    continue;
                };
                if timeout <= 0.0 {
                    continue;
                }
                let Some(last_activity) = row
                    .try_get::<Option<String>, _>("last_activity_at")
                    .ok()
                    .flatten()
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
        let records = self
            .claim(&mut tx, &ids, timestamp, owner, Some("idle_timeout"))
            .await?;
        tx.commit().await.map_err(store_error)?;
        Ok(records)
    }

    async fn list_organization_ids(&self) -> StoreResult<Vec<String>> {
        let rows = sqlx::query("SELECT id FROM organizations ORDER BY id")
            .fetch_all(&self.pool)
            .await
            .map_err(store_error)?;
        Ok(rows.iter().map(|row| row.get::<String, _>("id")).collect())
    }

    async fn known_provider_resource_ids(
        &self,
        organization_id: &str,
        backend: &str,
    ) -> StoreResult<BTreeSet<String>> {
        let rows = sqlx::query(
            r#"SELECT provider_resource_id FROM sandboxes
               WHERE organization_id=$1 AND backend=$2
               AND provider_resource_id IS NOT NULL"#,
        )
        .bind(organization_id)
        .bind(backend)
        .fetch_all(&self.pool)
        .await
        .map_err(store_error)?;
        Ok(rows
            .iter()
            .map(|row| row.get::<String, _>("provider_resource_id"))
            .collect())
    }

    async fn claim_orphan_cleanup(
        &self,
        organization_id: &str,
        backend: &str,
        provider_resource_id: &str,
        observed_at: &str,
        claimed_at: &str,
        stale_before: &str,
    ) -> StoreResult<Option<String>> {
        // Each statement decides atomically, so of two instances that see the
        // same resource exactly one gets a claim.
        let claim_id = new_id("clm");
        let mut tx = crate::common::postgres::transaction(&self.pool)
            .await
            .map_err(authority_error)?;
        let inserted = sqlx::query(
            r#"INSERT INTO orphan_cleanups(
                   backend, provider_resource_id, organization_id,
                   status, observed_at, claimed_at, claim_id)
               VALUES ($1, $2, $3, 'claimed', $4, $5, $6)
               ON CONFLICT (backend, provider_resource_id) DO NOTHING"#,
        )
        .bind(backend)
        .bind(provider_resource_id)
        .bind(organization_id)
        .bind(observed_at)
        .bind(claimed_at)
        .bind(&claim_id)
        .execute(&mut *tx)
        .await
        .map_err(store_error)?;
        if inserted.rows_affected() == 1 {
            tx.commit().await.map_err(store_error)?;
            return Ok(Some(claim_id));
        }
        let updated = sqlx::query(
            r#"UPDATE orphan_cleanups SET status='claimed',
                   organization_id=$1, observed_at=$2, claimed_at=$3,
                   claim_id=$4, completed_at=NULL
               WHERE backend=$5 AND provider_resource_id=$6
               AND (status='failed'
                    OR (status='claimed'
                        AND (claimed_at IS NULL OR claimed_at < $7)))"#,
        )
        .bind(organization_id)
        .bind(observed_at)
        .bind(claimed_at)
        .bind(&claim_id)
        .bind(backend)
        .bind(provider_resource_id)
        .bind(stale_before)
        .execute(&mut *tx)
        .await
        .map_err(store_error)?;
        tx.commit().await.map_err(store_error)?;
        Ok(if updated.rows_affected() == 1 {
            Some(claim_id)
        } else {
            None
        })
    }

    async fn renew_orphan_cleanup_claim(
        &self,
        backend: &str,
        provider_resource_id: &str,
        claim_id: &str,
        claimed_at: &str,
    ) -> StoreResult<bool> {
        // Renew a still-current claim immediately before provider deletion.
        let updated = sqlx::query(
            r#"UPDATE orphan_cleanups SET claimed_at=$1
               WHERE backend=$2 AND provider_resource_id=$3
               AND status='claimed' AND claim_id=$4"#,
        )
        .bind(claimed_at)
        .bind(backend)
        .bind(provider_resource_id)
        .bind(claim_id)
        .execute(&self.pool)
        .await
        .map_err(store_error)?;
        Ok(updated.rows_affected() == 1)
    }

    async fn complete_orphan_cleanup(
        &self,
        backend: &str,
        provider_resource_id: &str,
        claim_id: &str,
        status: &str,
        completed_at: &str,
    ) -> StoreResult<bool> {
        if !matches!(status, "deleted" | "failed") {
            return Err(invalid("invalid orphan cleanup status"));
        }
        let updated = sqlx::query(
            r#"UPDATE orphan_cleanups SET status=$1, completed_at=$2
               WHERE backend=$3 AND provider_resource_id=$4
               AND status='claimed' AND claim_id=$5"#,
        )
        .bind(status)
        .bind(completed_at)
        .bind(backend)
        .bind(provider_resource_id)
        .bind(claim_id)
        .execute(&self.pool)
        .await
        .map_err(store_error)?;
        Ok(updated.rows_affected() == 1)
    }

    async fn record_snapshot(
        &self,
        organization_id: &str,
        backend: &str,
        snapshot_id: &str,
        sandbox_id: &str,
        kind: Option<&str>,
        created_at: &str,
    ) -> StoreResult<Value> {
        let mut tx = crate::common::postgres::transaction(&self.pool)
            .await
            .map_err(authority_error)?;
        // A concurrent record of this snapshot blocks here, then inserts
        // nothing; the read below sees whichever row was committed.
        sqlx::query(
            r#"INSERT INTO sandbox_snapshots(
                   backend, snapshot_id, organization_id, sandbox_id,
                   kind, created_at)
               VALUES ($1, $2, $3, $4, $5, $6)
               ON CONFLICT (backend, snapshot_id) DO NOTHING"#,
        )
        .bind(backend)
        .bind(snapshot_id)
        .bind(organization_id)
        .bind(sandbox_id)
        .bind(kind)
        .bind(created_at)
        .execute(&mut *tx)
        .await
        .map_err(store_error)?;
        let row = sqlx::query(
            r#"SELECT snapshot_id, backend, organization_id, sandbox_id,
                      kind, created_at
               FROM sandbox_snapshots WHERE backend=$1 AND snapshot_id=$2"#,
        )
        .bind(backend)
        .bind(snapshot_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(store_error)?;
        tx.commit().await.map_err(store_error)?;
        snapshot_from_pg_row(&row, organization_id)
    }

    async fn snapshot_owner(
        &self,
        backend: &str,
        snapshot_id: &str,
    ) -> StoreResult<Option<String>> {
        let row = sqlx::query(
            r#"SELECT organization_id FROM sandbox_snapshots
               WHERE backend=$1 AND snapshot_id=$2"#,
        )
        .bind(backend)
        .bind(snapshot_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(store_error)?;
        Ok(row.map(|row| row.get("organization_id")))
    }

    async fn list_snapshots(&self, organization_id: &str) -> StoreResult<Vec<Value>> {
        let rows = sqlx::query(
            r#"SELECT snapshot_id, backend, organization_id, sandbox_id,
                      kind, created_at
               FROM sandbox_snapshots WHERE organization_id=$1
               ORDER BY created_at DESC, snapshot_id"#,
        )
        .bind(organization_id)
        .fetch_all(&self.pool)
        .await
        .map_err(store_error)?;
        rows.iter()
            .map(|row| snapshot_from_pg_row(row, organization_id))
            .collect()
    }

    async fn find_creation_attempt_by_incarnation(
        &self,
        organization_id: &str,
        incarnation_id: &str,
    ) -> StoreResult<Option<Value>> {
        if incarnation_id.is_empty() {
            return Ok(None);
        }
        let row = sqlx::query(
            r#"SELECT a.id, a.sandbox_id, a.attempt_number, a.status,
                      a.provider_resource_id, a.incarnation_id,
                      s.backend, s.status AS sandbox_status
               FROM sandbox_creation_attempts a
               JOIN sandboxes s ON s.id = a.sandbox_id
               WHERE s.organization_id = $1 AND a.incarnation_id = $2
               ORDER BY a.attempt_number DESC
               LIMIT 1"#,
        )
        .bind(organization_id)
        .bind(incarnation_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(store_error)?;
        Ok(row.map(|row| Value::Object(row.to_map())))
    }

    #[allow(clippy::too_many_arguments)]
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
    ) -> StoreResult<Value> {
        if !matches!(
            classification,
            "verified_orphan" | "response_loss" | "ambiguous"
        ) {
            return Err(invalid(format!(
                "invalid quarantine classification: {classification}"
            )));
        }
        let mut tx = crate::common::postgres::transaction(&self.pool)
            .await
            .map_err(authority_error)?;
        sqlx::query(
            r#"INSERT INTO orphan_quarantine(
                   id, organization_id, backend, provider_resource_id,
                   classification, reason, sandbox_id, incarnation_id,
                   provenance_status, status, first_seen_at, last_seen_at
               ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, 'quarantined', $10, $11)
               ON CONFLICT (backend, provider_resource_id) DO UPDATE SET
                   last_seen_at = CASE
                       WHEN orphan_quarantine.status = 'terminating'
                       THEN orphan_quarantine.last_seen_at
                       ELSE EXCLUDED.last_seen_at
                   END,
                   classification = CASE
                       WHEN orphan_quarantine.status = 'quarantined'
                       THEN EXCLUDED.classification
                       ELSE orphan_quarantine.classification
                   END,
                   reason = CASE
                       WHEN orphan_quarantine.status = 'quarantined'
                       THEN EXCLUDED.reason
                       ELSE orphan_quarantine.reason
                   END,
                   sandbox_id = COALESCE(
                       orphan_quarantine.sandbox_id, EXCLUDED.sandbox_id
                   ),
                   incarnation_id = COALESCE(
                       orphan_quarantine.incarnation_id,
                       EXCLUDED.incarnation_id
                   ),
                   provenance_status = CASE
                       WHEN orphan_quarantine.status = 'quarantined'
                       THEN EXCLUDED.provenance_status
                       ELSE orphan_quarantine.provenance_status
                   END"#,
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
        .map_err(store_error)?;
        let row = sqlx::query(
            r#"SELECT * FROM orphan_quarantine
               WHERE backend = $1 AND provider_resource_id = $2"#,
        )
        .bind(backend)
        .bind(provider_resource_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(store_error)?;
        tx.commit().await.map_err(store_error)?;
        Ok(Value::Object(row.to_map()))
    }

    async fn list_quarantined_resources(
        &self,
        organization_id: &str,
        status: Option<&str>,
        backend: Option<&str>,
        limit: i64,
        offset: i64,
    ) -> StoreResult<Vec<Value>> {
        let mut clauses = vec!["organization_id = $1".to_string()];
        let mut index = 2;
        if status.is_some() {
            clauses.push(format!("status = ${index}"));
            index += 1;
        }
        if backend.is_some() {
            clauses.push(format!("backend = ${index}"));
            index += 1;
        }
        let query = format!(
            "SELECT * FROM orphan_quarantine WHERE {} \
             ORDER BY last_seen_at DESC, id DESC LIMIT ${index} OFFSET ${}",
            clauses.join(" AND "),
            index + 1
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
            .map_err(store_error)?;
        Ok(rows.iter().map(|row| Value::Object(row.to_map())).collect())
    }

    async fn get_quarantined_resource(
        &self,
        organization_id: &str,
        quarantine_id: &str,
    ) -> StoreResult<Value> {
        let row = sqlx::query(
            r#"SELECT * FROM orphan_quarantine
               WHERE id = $1 AND organization_id = $2"#,
        )
        .bind(quarantine_id)
        .bind(organization_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(store_error)?;
        let Some(row) = row else {
            return Err(not_found("quarantined resource not found"));
        };
        Ok(Value::Object(row.to_map()))
    }

    async fn claim_quarantine_termination(
        &self,
        organization_id: &str,
        quarantine_id: &str,
        claimed_at: &str,
        stale_before: &str,
        claim_token: &str,
    ) -> StoreResult<Value> {
        let mut tx = crate::common::postgres::transaction(&self.pool)
            .await
            .map_err(authority_error)?;
        let row = sqlx::query(
            r#"SELECT status, last_seen_at FROM orphan_quarantine
               WHERE id = $1 AND organization_id = $2 FOR UPDATE"#,
        )
        .bind(quarantine_id)
        .bind(organization_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(store_error)?;
        let Some(row) = row else {
            return Err(not_found("quarantined resource not found"));
        };
        let status: String = row.get("status");
        let last_seen: String = row.get("last_seen_at");
        let is_stale_terminating = status == "terminating" && last_seen.as_str() <= stale_before;
        if status != "quarantined" && !is_stale_terminating {
            return Err(crate::control_plane::store::conflict(
                "quarantined resource is already resolved or terminating",
            ));
        }
        sqlx::query(
            r#"UPDATE orphan_quarantine
               SET status = 'terminating', last_seen_at = $1,
                   claim_token = $2
               WHERE id = $3 AND organization_id = $4
                 AND (
                     status = 'quarantined'
                     OR (status = 'terminating' AND last_seen_at <= $5)
                 )"#,
        )
        .bind(claimed_at)
        .bind(claim_token)
        .bind(quarantine_id)
        .bind(organization_id)
        .bind(stale_before)
        .execute(&mut *tx)
        .await
        .map_err(store_error)?;
        let claimed = sqlx::query(
            r#"SELECT * FROM orphan_quarantine
               WHERE id = $1 AND organization_id = $2"#,
        )
        .bind(quarantine_id)
        .bind(organization_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(store_error)?;
        tx.commit().await.map_err(store_error)?;
        Ok(Value::Object(claimed.to_map()))
    }

    async fn release_quarantine_termination(
        &self,
        organization_id: &str,
        quarantine_id: &str,
        claim_token: &str,
    ) -> StoreResult<bool> {
        let updated = sqlx::query(
            r#"UPDATE orphan_quarantine
               SET status = 'quarantined', claim_token = NULL
               WHERE id = $1 AND organization_id = $2
                 AND status = 'terminating' AND claim_token = $3"#,
        )
        .bind(quarantine_id)
        .bind(organization_id)
        .bind(claim_token)
        .execute(&self.pool)
        .await
        .map_err(store_error)?;
        Ok(updated.rows_affected() == 1)
    }

    #[allow(clippy::too_many_arguments)]
    async fn resolve_quarantined_resource(
        &self,
        organization_id: &str,
        quarantine_id: &str,
        status: &str,
        evidence: &str,
        actor_api_key_id: Option<&str>,
        resolved_at: &str,
        expected_claim_token: Option<&str>,
    ) -> StoreResult<Value> {
        if !matches!(status, "resolved_terminated" | "resolved_dismissed") {
            return Err(invalid(format!(
                "invalid quarantine resolution status: {status}"
            )));
        }
        let cleaned_evidence = evidence.trim();
        if cleaned_evidence.is_empty() {
            return Err(invalid("operator evidence must not be empty"));
        }
        let allowed_from: &[&str] = if status == "resolved_terminated" {
            &["quarantined", "terminating"]
        } else {
            &["quarantined"]
        };
        let mut tx = crate::common::postgres::transaction(&self.pool)
            .await
            .map_err(authority_error)?;
        let row = sqlx::query(
            r#"SELECT status, claim_token FROM orphan_quarantine
               WHERE id = $1 AND organization_id = $2 FOR UPDATE"#,
        )
        .bind(quarantine_id)
        .bind(organization_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(store_error)?;
        let Some(row) = row else {
            return Err(not_found("quarantined resource not found"));
        };
        let current_status: String = row.get("status");
        let current_token: Option<String> = row.get("claim_token");
        match expected_claim_token {
            Some(expected) => {
                if current_status != "terminating" || current_token.as_deref() != Some(expected) {
                    return Err(crate::control_plane::store::conflict(
                        "quarantined resource termination claim was superseded",
                    ));
                }
            }
            None => {
                if !allowed_from.contains(&current_status.as_str()) {
                    return Err(crate::control_plane::store::conflict(
                        "quarantined resource is already resolved",
                    ));
                }
            }
        }
        sqlx::query(
            r#"UPDATE orphan_quarantine
               SET status = $1, operator_evidence = $2,
                   resolved_by_api_key_id = $3, resolved_at = $4,
                   claim_token = NULL
               WHERE id = $5 AND organization_id = $6"#,
        )
        .bind(status)
        .bind(cleaned_evidence)
        .bind(actor_api_key_id)
        .bind(resolved_at)
        .bind(quarantine_id)
        .bind(organization_id)
        .execute(&mut *tx)
        .await
        .map_err(store_error)?;
        let updated = sqlx::query(
            r#"SELECT * FROM orphan_quarantine
               WHERE id = $1 AND organization_id = $2"#,
        )
        .bind(quarantine_id)
        .bind(organization_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(store_error)?;
        tx.commit().await.map_err(store_error)?;
        Ok(Value::Object(updated.to_map()))
    }
}

fn pg_text(row: &PgRow, column: &str) -> String {
    row.try_get::<String, _>(column).unwrap_or_default()
}

fn pg_optional_text(row: &PgRow, column: &str) -> Option<String> {
    row.try_get::<Option<String>, _>(column).ok().flatten()
}

/// `INTEGER` columns read as `i32`; a `BIGINT` asked for `i32` is a mismatch,
/// so only the counters that are `INTEGER` in the schema come through here.
fn pg_flag(row: &PgRow, column: &str) -> bool {
    row.try_get::<Option<i32>, _>(column)
        .ok()
        .flatten()
        .unwrap_or(0)
        != 0
}

/// Decode a sandbox row, including the two correlated name columns.
pub(crate) fn sandbox_from_pg_row(row: &PgRow) -> SandboxRecord {
    SandboxRecord {
        id: pg_text(row, "id"),
        organization_id: pg_text(row, "organization_id"),
        backend: pg_text(row, "backend"),
        status: pg_text(row, "status"),
        config: pg_optional_text(row, "config_json")
            .and_then(|text| serde_json::from_str(&text).ok())
            .unwrap_or_else(|| json!({})),
        created_at: pg_text(row, "created_at"),
        destroyed_at: pg_optional_text(row, "destroyed_at"),
        error: pg_optional_text(row, "error"),
        attempt_count: row
            .try_get::<Option<i64>, _>("attempt_count")
            .ok()
            .flatten()
            .unwrap_or(0) as i32,
        latest_error: pg_optional_text(row, "latest_error_json")
            .and_then(|text| serde_json::from_str(&text).ok()),
        retry_status: pg_text(row, "retry_status"),
        cleanup_status: pg_optional_text(row, "cleanup_status"),
        provider_resource_id: pg_optional_text(row, "provider_resource_id"),
        requested_at: pg_optional_text(row, "requested_at"),
        provisioning_at: pg_optional_text(row, "provisioning_at"),
        running_at: pg_optional_text(row, "running_at"),
        stopping_at: pg_optional_text(row, "stopping_at"),
        terminated_at: pg_optional_text(row, "terminated_at"),
        failed_at: pg_optional_text(row, "failed_at"),
        last_provider_observed_at: pg_optional_text(row, "last_provider_observed_at"),
        hourly_rate_usd: pg_text(row, "hourly_rate_usd"),
        currency: pg_text(row, "currency"),
        pricing_source: pg_text(row, "pricing_source"),
        cost_state: pg_text(row, "cost_state"),
        provider_missing: pg_flag(row, "provider_missing"),
        creator_api_key_id: pg_optional_text(row, "creator_api_key_id"),
        creator_api_key_name: pg_optional_text(row, "creator_api_key_name"),
        version: row
            .try_get::<Option<i64>, _>("version")
            .ok()
            .flatten()
            .unwrap_or(1) as i32,
        expires_at: pg_optional_text(row, "expires_at"),
        terminated_by_api_key_id: pg_optional_text(row, "terminated_by_api_key_id"),
        terminated_by_api_key_name: pg_optional_text(row, "terminated_by_api_key_name"),
        termination_reason: pg_optional_text(row, "termination_reason"),
        last_activity_at: pg_optional_text(row, "last_activity_at"),
        idle_timeout_secs: row
            .try_get::<Option<i32>, _>("idle_timeout_secs")
            .ok()
            .flatten()
            .map(i64::from),
        labels: pg_optional_text(row, "labels_json")
            .and_then(|text| serde_json::from_str(&text).ok())
            .unwrap_or_default(),
        provider_uid: pg_optional_text(row, "provider_uid"),
        desired_state: pg_optional_text(row, "desired_state").unwrap_or_else(|| "running".into()),
        observed_state: pg_optional_text(row, "observed_state"),
        incarnation_id: pg_optional_text(row, "incarnation_id"),
        resource_hold: pg_flag(row, "resource_hold"),
    }
}

fn snapshot_from_pg_row(row: &PgRow, organization_id: &str) -> StoreResult<Value> {
    let owner = pg_text(row, "organization_id");
    if owner != organization_id {
        return Err(crate::control_plane::store::conflict(
            "snapshot is recorded for another organization",
        ));
    }
    Ok(json!({
        "snapshot_id": pg_text(row, "snapshot_id"),
        "backend": pg_text(row, "backend"),
        "sandbox_id": pg_text(row, "sandbox_id"),
        "kind": pg_optional_text(row, "kind"),
        "created_at": pg_text(row, "created_at"),
    }))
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

    /// Two deployments, one Rust and one Python, must agree on the key or they
    /// would not exclude each other. These values come from the reference's own
    /// derivation: `int.from_bytes(sha256(...).digest()[:8], "big", signed=True)`.
    #[test]
    fn the_attachment_lock_key_is_derived_the_reference_way() {
        assert_eq!(
            lock_key("attachment", "org_1", "sbx_1"),
            2_383_550_042_504_413_011
        );
        assert_eq!(
            lock_key("attachment", "org_000000000000", "sbx_000000000000"),
            7_029_376_978_656_447_088
        );
        // The namespace is part of the input, not a prefix of the result.
        assert_ne!(
            lock_key("attachment", "org_1", "sbx_1"),
            lock_key("bindings", "org_1", "sbx_1")
        );
    }

    #[test]
    fn the_attachment_migration_matches_the_sqlite_schema() {
        assert_eq!(ATTACHMENT_MIGRATIONS.len(), 1);
        assert_eq!(ATTACHMENT_MIGRATIONS[0].version, 1);
        let statements = ATTACHMENT_MIGRATIONS[0].statements;
        assert!(
            statements
                .iter()
                .any(|sql| sql.contains("cp_runtime_attachments_v1"))
        );
        assert!(
            statements
                .iter()
                .any(|sql| sql.contains("cp_provider_bindings_v1"))
        );
        // Wide enough for the generators SQLite increments without a bound.
        assert!(
            statements
                .iter()
                .any(|sql| sql.contains("generation BIGINT"))
        );
        assert!(statements.iter().any(|sql| sql.contains("version BIGINT")));
    }

    #[test]
    fn the_sandbox_migrations_are_the_three_reference_versions() {
        assert_eq!(SANDBOX_MIGRATIONS.len(), 3);
        let versions: Vec<i32> = SANDBOX_MIGRATIONS.iter().map(|m| m.version).collect();
        assert_eq!(versions, [1, 2, 3]);

        let first = SANDBOX_MIGRATIONS[0].statements;
        for table in [
            "CREATE TABLE sandboxes",
            "CREATE TABLE sandbox_creation_attempts",
            "CREATE TABLE orphan_cleanups",
        ] {
            assert!(
                first.iter().any(|sql| sql.contains(table)),
                "{table} is missing"
            );
        }
        // Text comparison is only correct if the columns sort bytewise.
        assert!(
            first
                .iter()
                .any(|sql| sql.contains(r#"COLLATE "C" NOT NULL"#))
        );

        assert!(
            SANDBOX_MIGRATIONS[1]
                .statements
                .iter()
                .any(|sql| sql.contains("sandbox_snapshots"))
        );
        let third = SANDBOX_MIGRATIONS[2].statements;
        for change in [
            "ADD COLUMN IF NOT EXISTS provider_uid",
            "ADD COLUMN IF NOT EXISTS desired_state",
            "ADD COLUMN IF NOT EXISTS observed_state",
            "ADD COLUMN IF NOT EXISTS incarnation_id",
            "CREATE TABLE IF NOT EXISTS orphan_quarantine",
        ] {
            assert!(
                third.iter().any(|sql| sql.contains(change)),
                "{change} is missing"
            );
        }
    }

    /// `int.from_bytes(sha256(f"policy\0{org}").digest()[:8], "big", signed=True)`.
    #[test]
    fn the_policy_lock_key_is_derived_the_reference_way() {
        assert_eq!(policy_lock_key("org_1"), 6_343_456_816_054_725_579);
        assert_eq!(policy_lock_key("org_000000000000"), 286_962_332_434_314_494);
        assert_ne!(
            policy_lock_key("org_1"),
            lock_key("attachment", "org_1", "sbx_1"),
            "a policy check must not exclude an attachment publish"
        );
    }

    /// The request a creation is fingerprinted against when none is supplied,
    /// and the one the policy check is asked about, is `{"backend": b, **config}`
    /// — the config wins on a clash, as the reference's spread does.
    #[test]
    fn a_default_request_payload_spreads_the_config() {
        let payload = creation_fingerprint_payload(
            "modal",
            &json!({"timeout_secs": 60, "backend": "e2b", "gpu": "a100"}),
        );
        assert_eq!(payload["backend"], "e2b");
        assert_eq!(payload["timeout_secs"], 60);
        assert_eq!(payload["gpu"], "a100");
        assert_eq!(payload.as_object().map(|map| map.len()), Some(3));
    }
}

/// Checks that need a real server, because the SQL is the thing under test.
///
/// Run against a disposable database:
///
/// ```text
/// SANDBOX_TEST_DATABASE_URL=postgres://user:pass@127.0.0.1:5432/db \
///     cargo test -p bespokelabs-sandbox-server postgres_tests -- --ignored
/// ```
///
/// The test drops and recreates the tables it needs, so point it at nothing
/// that matters.
#[cfg(test)]
mod postgres_tests {
    use sqlx::postgres::PgPoolOptions;

    use std::collections::BTreeMap;

    use serde_json::json;

    use super::{
        ATTACHMENT_JOURNAL, ATTACHMENT_MIGRATIONS, AttachmentDescriptor,
        PostgresAttachmentRepository, PostgresSandboxRecordStore, SANDBOX_JOURNAL,
        apply_migrations,
    };
    use crate::control_plane::interfaces::SandboxRecordStore;
    use crate::control_plane::store::creation_fingerprint_payload;

    /// These tests recreate the same tables, so they run one at a time.
    static TEST_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    async fn pool() -> Option<(sqlx::PgPool, tokio::sync::MutexGuard<'static, ()>)> {
        let url = std::env::var("SANDBOX_TEST_DATABASE_URL").ok()?;
        let guard = TEST_LOCK.lock().await;
        let pool = PgPoolOptions::new()
            .max_connections(2)
            .connect(&url)
            .await
            .expect("connect to the test database");
        Some((pool, guard))
    }

    async fn repository(pool: &sqlx::PgPool) -> PostgresAttachmentRepository {
        for table in [
            ATTACHMENT_JOURNAL,
            "cp_runtime_attachments_v1",
            "cp_provider_bindings_v1",
        ] {
            sqlx::query(&format!("DROP TABLE IF EXISTS {table} CASCADE"))
                .execute(pool)
                .await
                .expect("drop");
        }
        // The reference refuses to create the attachment tables unless the
        // sandbox tables are already there; the same requirement holds here.
        for table in ["sandboxes"] {
            sqlx::query(&format!("DROP TABLE IF EXISTS {table} CASCADE"))
                .execute(pool)
                .await
                .expect("drop");
        }
        sqlx::query(
            "CREATE TABLE sandboxes (
                 id TEXT PRIMARY KEY,
                 organization_id TEXT NOT NULL,
                 backend TEXT NOT NULL,
                 status TEXT NOT NULL,
                 version BIGINT NOT NULL DEFAULT 1,
                 provider_resource_id TEXT
             )",
        )
        .execute(pool)
        .await
        .expect("sandboxes");
        sqlx::query(
            "INSERT INTO sandboxes(id, organization_id, backend, status)
             VALUES ('sbx_1', 'org_1', 'docker', 'running')",
        )
        .execute(pool)
        .await
        .expect("sandbox row");
        PostgresAttachmentRepository::connect(pool.clone())
            .await
            .expect("attachment migrations")
    }

    /// `remote_workdir` is only meaningful on the backends that expose a
    /// filesystem, so a descriptor with one has to name one of those.
    fn descriptor(workdir: Option<&str>) -> AttachmentDescriptor {
        let backend = if workdir.is_some() {
            "daytona"
        } else {
            "modal"
        };
        AttachmentDescriptor::new(
            backend,
            "binding_1",
            1,
            "container_1",
            workdir.map(str::to_string),
            None,
        )
        .expect("descriptor")
    }

    #[tokio::test]
    #[ignore = "needs SANDBOX_TEST_DATABASE_URL pointing at a disposable database"]
    async fn a_descriptor_round_trips_through_the_attachment_tables() {
        let Some((pool, _guard)) = pool().await else {
            return;
        };
        let repository = repository(&pool).await;

        {
            let mut connection = repository.transaction().await.expect("transaction");
            let published = repository
                .publish(connection.handle(), "org_1", "sbx_1", &descriptor(None), 0)
                .await
                .expect("first publish");
            assert_eq!((published.generation, published.version), (1, 1));
            connection.commit().await.expect("commit");
        }

        // Publishing the same descriptor again is a no-op, not a new version.
        {
            let mut connection = repository.transaction().await.expect("transaction");
            let again = repository
                .publish(connection.handle(), "org_1", "sbx_1", &descriptor(None), 1)
                .await
                .expect("repeat publish");
            assert_eq!((again.generation, again.version), (1, 1));
            connection.commit().await.expect("commit");
        }

        // A stale generation loses the compare-and-set.
        {
            let mut connection = repository.transaction().await.expect("transaction");
            let conflict = repository
                .publish(connection.handle(), "org_1", "sbx_1", &descriptor(None), 0)
                .await
                .expect_err("stale generation");
            assert_eq!(conflict.message, "Attachment generation changed.");
            connection.rollback().await.expect("rollback");
        }

        // A changed descriptor stamps a new generation.
        {
            let mut connection = repository.transaction().await.expect("transaction");
            let changed = repository
                .publish(
                    connection.handle(),
                    "org_1",
                    "sbx_1",
                    &descriptor(Some("/work")),
                    1,
                )
                .await
                .expect("second publish");
            assert_eq!((changed.generation, changed.version), (2, 2));
            connection.commit().await.expect("commit");
        }

        let mut connection = repository.transaction().await.expect("transaction");
        let loaded = repository
            .load(connection.handle(), "org_1", "sbx_1")
            .await
            .expect("load");
        assert_eq!(loaded.generation, 2);
        assert_eq!(loaded.descriptor, Some(descriptor(Some("/work"))));
        connection.commit().await.expect("commit");
    }

    #[tokio::test]
    #[ignore = "needs SANDBOX_TEST_DATABASE_URL pointing at a disposable database"]
    async fn invalidation_tombstones_and_keeps_the_generation_counting() {
        let Some((pool, _guard)) = pool().await else {
            return;
        };
        let repository = repository(&pool).await;

        {
            let mut connection = repository.transaction().await.expect("transaction");
            let stale = repository
                .invalidate(connection.handle(), "org_1", "sbx_1", Some(1))
                .await
                .expect("stale invalidation");
            assert!(!stale, "no row yet, so generation 1 cannot match");
            connection.commit().await.expect("commit");
        }
        {
            let mut connection = repository.transaction().await.expect("transaction");
            repository
                .publish(connection.handle(), "org_1", "sbx_1", &descriptor(None), 0)
                .await
                .expect("publish");
            connection.commit().await.expect("commit");
        }
        {
            let mut connection = repository.transaction().await.expect("transaction");
            let invalidated = repository
                .invalidate(connection.handle(), "org_1", "sbx_1", Some(1))
                .await
                .expect("invalidate");
            assert!(invalidated);
            connection.commit().await.expect("commit");
        }

        let mut connection = repository.transaction().await.expect("transaction");
        let loaded = repository
            .load(connection.handle(), "org_1", "sbx_1")
            .await
            .expect("load");
        assert_eq!(loaded.generation, 2);
        assert_eq!(loaded.descriptor, None);
        connection.commit().await.expect("commit");
    }

    #[tokio::test]
    #[ignore = "needs SANDBOX_TEST_DATABASE_URL pointing at a disposable database"]
    async fn a_binding_only_advances_to_a_newer_version() {
        let Some((pool, _guard)) = pool().await else {
            return;
        };
        let repository = repository(&pool).await;
        let v1 = (1, "modal".to_string(), "acct".to_string(), "d1".to_string());
        let v2 = (2, "modal".to_string(), "acct".to_string(), "d2".to_string());

        {
            let mut connection = repository.transaction().await.expect("transaction");
            repository
                .save_binding(connection.handle(), "binding_1", &v1)
                .await
                .expect("first version");
            // Repeating the same active version is accepted; a different digest
            // at the same version is not.
            repository
                .save_binding(connection.handle(), "binding_1", &v1)
                .await
                .expect("same version repeats");
            let tampered = (
                1,
                "modal".to_string(),
                "acct".to_string(),
                "other".to_string(),
            );
            assert!(
                repository
                    .save_binding(connection.handle(), "binding_1", &tampered)
                    .await
                    .is_err()
            );
            // And an older version never replaces a newer one.
            repository
                .save_binding(connection.handle(), "binding_1", &v2)
                .await
                .expect("second version");
            assert!(
                repository
                    .save_binding(connection.handle(), "binding_1", &v1)
                    .await
                    .is_err()
            );
            connection.commit().await.expect("commit");
        }

        {
            let mut connection = repository.transaction().await.expect("transaction");
            let stored = repository
                .load_binding(connection.handle(), "binding_1")
                .await
                .expect("load binding")
                .expect("binding exists");
            assert_eq!(stored.version, 2);
            assert_eq!(stored.metadata_digest, "d2");
            assert_eq!(stored.state, "active");
            connection.commit().await.expect("commit");
        }

        // Revocation blocks the same version from coming back.
        {
            let mut connection = repository.transaction().await.expect("transaction");
            repository
                .revoke_binding(connection.handle(), "binding_1")
                .await
                .expect("revoke");
            connection.commit().await.expect("commit");
        }
        let mut connection = repository.transaction().await.expect("transaction");
        assert!(
            repository
                .save_binding(connection.handle(), "binding_1", &v2)
                .await
                .is_err()
        );
        let stored = repository
            .load_binding(connection.handle(), "binding_1")
            .await
            .expect("load binding")
            .expect("binding exists");
        assert_eq!(stored.state, "revoked");
        connection.commit().await.expect("commit");
    }

    #[tokio::test]
    #[ignore = "needs SANDBOX_TEST_DATABASE_URL pointing at a disposable database"]
    async fn authority_is_tenant_scoped_and_never_names_the_sandbox() {
        let Some((pool, _guard)) = pool().await else {
            return;
        };
        let repository = repository(&pool).await;

        let mut connection = repository.transaction().await.expect("transaction");
        let authority = repository
            .load_authority(connection.handle(), "org_1", "sbx_1")
            .await
            .expect("authority");
        assert_eq!(authority.status, "running");
        assert_eq!(authority.version, 1);
        let error = repository
            .load_authority(connection.handle(), "org_other", "sbx_1")
            .await
            .expect_err("cross-tenant read");
        assert!(!error.message.contains("sbx_1"));
        connection.commit().await.expect("commit");
    }

    /// The journal must be readable by the store's own migrations and refuse to
    /// run when the sandbox tables are missing.
    #[tokio::test]
    #[ignore = "needs SANDBOX_TEST_DATABASE_URL pointing at a disposable database"]
    async fn the_sandbox_tables_are_a_prerequisite() {
        let Some((pool, _guard)) = pool().await else {
            return;
        };
        sqlx::query("DROP TABLE IF EXISTS sandboxes CASCADE")
            .execute(&pool)
            .await
            .expect("drop");
        let refused = apply_migrations(
            &pool,
            "attachment_schema_migrations_probe",
            ATTACHMENT_MIGRATIONS,
            Some("sandboxes"),
            "Runtime attachments require the sandbox record database",
        )
        .await;
        assert!(refused.is_err());
    }

    // -- Sandbox records -------------------------------------------------------

    const T0: &str = "2026-01-01T00:00:00.000000+00:00";
    const T1: &str = "2026-01-01T01:00:00.000000+00:00";
    const T2: &str = "2026-01-01T02:00:00.000000+00:00";

    /// The record store's own migrations refuse to run without the authority
    /// tables, so those are created here before the store connects.
    async fn record_store(pool: &sqlx::PgPool) -> PostgresSandboxRecordStore {
        for table in [
            SANDBOX_JOURNAL,
            ATTACHMENT_JOURNAL,
            "sandboxes",
            "sandbox_creation_attempts",
            "orphan_cleanups",
            "sandbox_snapshots",
            "orphan_quarantine",
            "cp_runtime_attachments_v1",
            "cp_provider_bindings_v1",
            "organizations",
            "api_keys",
        ] {
            sqlx::query(&format!("DROP TABLE IF EXISTS {table} CASCADE"))
                .execute(pool)
                .await
                .expect("drop");
        }
        sqlx::query("CREATE TABLE organizations (id TEXT PRIMARY KEY, created_at TEXT NOT NULL)")
            .execute(pool)
            .await
            .expect("organizations");
        sqlx::query("CREATE TABLE api_keys (id TEXT PRIMARY KEY, name TEXT NOT NULL)")
            .execute(pool)
            .await
            .expect("api_keys");
        sqlx::query("INSERT INTO organizations(id, created_at) VALUES ('org_1', $1)")
            .bind(T0)
            .execute(pool)
            .await
            .expect("organization");
        PostgresSandboxRecordStore::connect(pool.clone(), "pepper")
            .await
            .expect("sandbox migrations")
    }

    #[tokio::test]
    #[ignore = "needs SANDBOX_TEST_DATABASE_URL pointing at a disposable database"]
    async fn a_creation_is_claimed_once_per_idempotency_key() {
        let Some((pool, _guard)) = pool().await else {
            return;
        };
        let store = record_store(&pool).await;
        let labels = BTreeMap::new();
        let config = json!({"timeout_secs": 600});

        let (record, claimed) = store
            .claim_sandbox_creation(
                "org_1",
                "docker",
                &config,
                Some("key-1"),
                None,
                Some(T0),
                "0.5",
                "USD",
                "bundled",
                None,
                false,
                &labels,
                None,
            )
            .await
            .expect("claim");
        assert!(claimed);
        assert_eq!(record.status, "creating");
        assert_eq!(record.desired_state, "running");
        assert_eq!(record.attempt_count, 1);
        assert_eq!(record.hourly_rate_usd, "0.5");
        assert_eq!(
            record.expires_at.as_deref(),
            Some("2026-01-01T00:10:00.000000+00:00")
        );
        assert!(record.incarnation_id.is_some());

        // The same key with the same payload returns the winner, never a second
        // attempt.
        let (again, claimed) = store
            .claim_sandbox_creation(
                "org_1",
                "docker",
                &config,
                Some("key-1"),
                None,
                Some(T1),
                "0.5",
                "USD",
                "bundled",
                None,
                false,
                &labels,
                None,
            )
            .await
            .expect("replay");
        assert!(!claimed);
        assert_eq!(again.id, record.id);
        assert_eq!(again.attempt_count, 1);

        // The same key with a different request is a conflict.
        let conflict = store
            .claim_sandbox_creation(
                "org_1",
                "docker",
                &json!({"timeout_secs": 900}),
                Some("key-1"),
                None,
                Some(T1),
                "0.5",
                "USD",
                "bundled",
                None,
                false,
                &labels,
                None,
            )
            .await
            .expect_err("different request");
        assert_eq!(conflict.code, "conflict");

        // An unknown tenant is a 404, not a foreign sandbox.
        let missing = store
            .claim_sandbox_creation(
                "org_other",
                "docker",
                &config,
                None,
                None,
                Some(T1),
                "0.5",
                "USD",
                "bundled",
                None,
                false,
                &labels,
                None,
            )
            .await
            .expect_err("unknown organization");
        assert_eq!(missing.status, 404);

        // The policy rules are not stored by the record store alone, so asking
        // it to enforce them is refused instead of silently ignored.
        let unsupported = store
            .claim_sandbox_creation(
                "org_1",
                "docker",
                &config,
                Some("key-2"),
                None,
                Some(T1),
                "0.5",
                "USD",
                "bundled",
                None,
                true,
                &labels,
                None,
            )
            .await
            .expect_err("policy enforcement");
        assert_eq!(unsupported.status, 501);
    }

    #[tokio::test]
    #[ignore = "needs SANDBOX_TEST_DATABASE_URL pointing at a disposable database"]
    async fn a_stop_is_not_reversed_by_a_late_allocation() {
        let Some((pool, _guard)) = pool().await else {
            return;
        };
        let store = record_store(&pool).await;
        let labels = BTreeMap::new();
        let (record, claimed) = store
            .claim_sandbox_creation(
                "org_1",
                "modal",
                &json!({}),
                Some("key-stop"),
                None,
                Some(T0),
                "1.25",
                "USD",
                "bundled",
                None,
                false,
                &labels,
                None,
            )
            .await
            .expect("claim");
        assert!(claimed);

        store
            .complete_sandbox_creation(
                &record.id,
                "running",
                None,
                "not_applicable",
                None,
                Some("vm-1"),
                Some("uid-1"),
                Some(T0),
                Some("2.50"),
                None,
            )
            .await
            .expect("running");
        let running = store.get_sandbox("org_1", &record.id).await.expect("load");
        assert_eq!(running.status, "running");
        assert_eq!(running.provider_resource_id.as_deref(), Some("vm-1"));
        assert_eq!(running.provider_uid.as_deref(), Some("uid-1"));
        assert_eq!(running.running_at.as_deref(), Some(T0));
        assert_eq!(running.last_activity_at.as_deref(), Some(T0));
        assert_eq!(running.hourly_rate_usd, "2.50");
        assert_eq!(running.version, 2);

        let stopping = store
            .begin_termination("org_1", &record.id, T1, None)
            .await
            .expect("begin termination");
        assert_eq!(stopping.status, "stopping");
        assert_eq!(stopping.desired_state, "terminated");
        assert_eq!(stopping.stopping_at.as_deref(), Some(T1));
        assert_eq!(stopping.version, 3);

        // A failure arriving after the stop only records cleanup metadata; it
        // must not move the sandbox back out of stopping.
        store
            .complete_sandbox_creation(
                &record.id,
                "failed",
                Some(&json!({"message": "late"})),
                "not_retryable",
                Some("unknown"),
                Some("vm-2"),
                None,
                Some(T2),
                None,
                None,
            )
            .await
            .expect("late failure");
        let late = store.get_sandbox("org_1", &record.id).await.expect("load");
        assert_eq!(late.status, "stopping");
        assert_eq!(late.provider_resource_id.as_deref(), Some("vm-1"));
        assert!(late.latest_error.is_some());

        store
            .mark_lifecycle(&record.id, "destroyed", T2, None, None)
            .await
            .expect("destroyed");
        let destroyed = store.get_sandbox("org_1", &record.id).await.expect("load");
        assert_eq!(destroyed.status, "destroyed");
        assert_eq!(destroyed.terminated_at.as_deref(), Some(T2));
        assert!(!destroyed.resource_hold);

        let terminal = store
            .begin_termination("org_1", &record.id, T2, None)
            .await
            .expect_err("already terminal");
        assert_eq!(terminal.message, "sandbox is already terminal");
    }

    #[tokio::test]
    #[ignore = "needs SANDBOX_TEST_DATABASE_URL pointing at a disposable database"]
    async fn supervision_claims_expired_and_idle_sandboxes_once() {
        let Some((pool, _guard)) = pool().await else {
            return;
        };
        let store = record_store(&pool).await;
        let labels = BTreeMap::new();

        // Expired: a 60-second lifetime, claimed long before the sweep.
        store
            .claim_sandbox_creation(
                "org_1",
                "docker",
                &json!({"timeout_secs": 60}),
                Some("expiring"),
                None,
                Some(T0),
                "1",
                "USD",
                "bundled",
                None,
                false,
                &labels,
                None,
            )
            .await
            .expect("expiring sandbox");

        // Idle: running, last used at T0, with a one-minute idle timeout.
        let (idle, _) = store
            .claim_sandbox_creation(
                "org_1",
                "docker",
                &json!({"idle_timeout_secs": 60}),
                Some("idle"),
                None,
                Some(T0),
                "1",
                "USD",
                "bundled",
                None,
                false,
                &labels,
                None,
            )
            .await
            .expect("idle sandbox");
        store
            .complete_sandbox_creation(
                &idle.id,
                "running",
                None,
                "not_applicable",
                None,
                Some("vm-idle"),
                None,
                Some(T0),
                None,
                None,
            )
            .await
            .expect("running");

        let expired = store
            .claim_expired_sandboxes(T2, "worker-1", T1, &[])
            .await
            .expect("expired");
        assert_eq!(expired.len(), 1);
        assert_eq!(expired[0].status, "stopping");
        // The supervisor's identity is recorded on the row, not in the record
        // the API returns.
        let owner: Option<String> =
            sqlx::query_scalar("SELECT supervision_owner FROM sandboxes WHERE id=$1")
                .bind(&expired[0].id)
                .fetch_one(&pool)
                .await
                .expect("supervision owner");
        assert_eq!(owner.as_deref(), Some("worker-1"));

        let claimed_idle = store
            .claim_idle_sandboxes(T2, "worker-2", T1, None, &[])
            .await
            .expect("idle");
        assert_eq!(claimed_idle.len(), 1);
        assert_eq!(claimed_idle[0].id, idle.id);
        assert_eq!(claimed_idle[0].status, "stopping");
        let reason: Option<String> =
            sqlx::query_scalar("SELECT supervision_reason FROM sandboxes WHERE id=$1")
                .bind(&claimed_idle[0].id)
                .fetch_one(&pool)
                .await
                .expect("supervision reason");
        assert_eq!(reason.as_deref(), Some("idle_timeout"));

        // Both are now stopping and freshly claimed, so a second sweep leaves
        // them to the workers that own them.
        assert!(
            store
                .claim_expired_sandboxes(T2, "worker-3", T1, &[])
                .await
                .expect("expired again")
                .is_empty()
        );
        assert!(
            store
                .claim_idle_sandboxes(T2, "worker-3", T1, None, &[])
                .await
                .expect("idle again")
                .is_empty()
        );
    }

    #[tokio::test]
    #[ignore = "needs SANDBOX_TEST_DATABASE_URL pointing at a disposable database"]
    async fn orphan_cleanup_and_quarantine_claims_are_fenced() {
        let Some((pool, _guard)) = pool().await else {
            return;
        };
        let store = record_store(&pool).await;
        let labels = BTreeMap::new();
        let (record, _) = store
            .claim_sandbox_creation(
                "org_1",
                "e2b",
                &json!({}),
                None,
                None,
                Some(T0),
                "1",
                "USD",
                "bundled",
                None,
                false,
                &labels,
                None,
            )
            .await
            .expect("sandbox");

        let claim = store
            .claim_orphan_cleanup("org_1", "e2b", "vm-orphan", T0, T2, T1)
            .await
            .expect("claim");
        let claim = claim.expect("first claim wins");
        // A claim taken at T2 is newer than the T1 staleness bound, so a second
        // instance leaves it alone.
        assert!(
            store
                .claim_orphan_cleanup("org_1", "e2b", "vm-orphan", T0, T2, T1)
                .await
                .expect("second claim")
                .is_none()
        );
        assert!(
            store
                .renew_orphan_cleanup_claim("e2b", "vm-orphan", &claim, T1)
                .await
                .expect("renew")
        );
        assert!(
            store
                .complete_orphan_cleanup("e2b", "vm-orphan", &claim, "deleted", T2)
                .await
                .expect("complete")
        );
        assert!(
            !store
                .complete_orphan_cleanup("e2b", "vm-orphan", &claim, "deleted", T2)
                .await
                .expect("second completion")
        );

        // A repeated observation of the same resource keeps one entry.
        let first = store
            .upsert_quarantined_resource(
                "org_1",
                "e2b",
                "vm-orphan",
                "response_loss",
                "no answer",
                T0,
                Some(&record.id),
                None,
                "missing",
            )
            .await
            .expect("quarantine");
        let second = store
            .upsert_quarantined_resource(
                "org_1",
                "e2b",
                "vm-orphan",
                "ambiguous",
                "still no answer",
                T1,
                None,
                None,
                "unknown",
            )
            .await
            .expect("requarantine");
        assert_eq!(first["id"], second["id"]);
        assert_eq!(second["classification"], "ambiguous");
        assert_eq!(second["last_seen_at"], T1);
        assert_eq!(second["first_seen_at"], T0);

        let quarantine_id = second["id"].as_str().expect("id").to_string();
        let claimed = store
            .claim_quarantine_termination("org_1", &quarantine_id, T2, T1, "token-1")
            .await
            .expect("claim termination");
        assert_eq!(claimed["status"], "terminating");
        assert_eq!(claimed["claim_token"], "token-1");

        // A second claim while the first is live is a conflict.
        let busy = store
            .claim_quarantine_termination("org_1", &quarantine_id, T2, T1, "token-2")
            .await
            .expect_err("already terminating");
        assert_eq!(busy.code, "conflict");

        assert!(
            store
                .release_quarantine_termination("org_1", &quarantine_id, "token-1")
                .await
                .expect("release")
        );
        let released = store
            .get_quarantined_resource("org_1", &quarantine_id)
            .await
            .expect("load");
        assert_eq!(released["status"], "quarantined");
        assert!(released["claim_token"].is_null());

        let resolved = store
            .resolve_quarantined_resource(
                "org_1",
                &quarantine_id,
                "resolved_dismissed",
                "confirmed gone from the console",
                None,
                T2,
                None,
            )
            .await
            .expect("resolve");
        assert_eq!(resolved["status"], "resolved_dismissed");
        assert_eq!(
            resolved["operator_evidence"],
            "confirmed gone from the console"
        );
    }

    #[tokio::test]
    #[ignore = "needs SANDBOX_TEST_DATABASE_URL pointing at a disposable database"]
    async fn the_remaining_record_paths_follow_the_reference() {
        let Some((pool, _guard)) = pool().await else {
            return;
        };
        let store = record_store(&pool).await;
        sqlx::query("INSERT INTO organizations(id, created_at) VALUES ('org_other', $1)")
            .bind(T0)
            .execute(&pool)
            .await
            .expect("second organization");
        let mut labels = BTreeMap::new();
        labels.insert("team".to_string(), "core".to_string());
        let config = json!({"idle_timeout_secs": 600});

        let (record, _) = store
            .claim_sandbox_creation(
                "org_1",
                "docker",
                &config,
                Some("failover"),
                None,
                Some(T0),
                "1",
                "USD",
                "bundled",
                None,
                false,
                &labels,
                None,
            )
            .await
            .expect("claim");
        assert_eq!(record.labels.get("team").map(String::as_str), Some("core"));

        // Labels select a subset of the tenant's sandboxes, not a new result
        // shape.
        let selected = store
            .list_sandboxes("org_1", Some(&labels))
            .await
            .expect("list");
        assert_eq!(selected.len(), 1);
        let mut other = BTreeMap::new();
        other.insert("team".to_string(), "other".to_string());
        assert!(
            store
                .list_sandboxes("org_1", Some(&other))
                .await
                .expect("list")
                .is_empty()
        );

        // The same key with the same payload finds the record; another payload
        // is a conflict.
        let same = store
            .find_idempotent_sandbox(
                "org_1",
                "failover",
                &creation_fingerprint_payload("docker", &config),
            )
            .await
            .expect("idempotent")
            .expect("row");
        assert_eq!(same.id, record.id);
        let changed = store
            .find_idempotent_sandbox("org_1", "failover", &json!({"backend": "docker"}))
            .await
            .expect_err("changed payload");
        assert_eq!(changed.code, "conflict");
        assert!(
            store
                .find_idempotent_sandbox("org_1", "absent", &json!({}))
                .await
                .expect("absent")
                .is_none()
        );

        // A failover records the failed attempt and opens the next one.
        store
            .advance_sandbox_creation_failover(
                &record.id,
                "e2b",
                "2.5",
                Some(&json!({"message": "boom"})),
                "safe_to_retry",
                Some("deleted"),
                Some(T1),
                None,
            )
            .await
            .expect("failover");
        let moved = store.get_sandbox("org_1", &record.id).await.expect("load");
        assert_eq!(moved.backend, "e2b");
        assert_eq!(moved.attempt_count, 2);
        assert_eq!(moved.retry_status, "safe_to_retry");
        assert_eq!(moved.cleanup_status.as_deref(), Some("deleted"));
        assert_eq!(moved.hourly_rate_usd, "2.5");
        assert_eq!(moved.version, 2);
        assert!(moved.latest_error.is_some());

        let incarnation = moved.incarnation_id.clone().expect("incarnation");
        let attempt = store
            .find_creation_attempt_by_incarnation("org_1", &incarnation)
            .await
            .expect("attempt")
            .expect("attempt row");
        assert_eq!(attempt["sandbox_id"], json!(record.id));
        assert_eq!(attempt["attempt_number"], 2);
        assert_eq!(attempt["backend"], "e2b");

        // The network is only writable while running.
        let network = json!({"allow": ["api.example.com"]});
        let refused = store
            .update_sandbox_network("org_1", &record.id, &network)
            .await
            .expect_err("creating sandbox");
        assert_eq!(refused.code, "conflict");
        store
            .complete_sandbox_creation(
                &record.id,
                "running",
                None,
                "not_applicable",
                None,
                Some("vm-net"),
                None,
                Some(T1),
                None,
                None,
            )
            .await
            .expect("running");
        store
            .update_sandbox_network("org_1", &record.id, &network)
            .await
            .expect("network");
        let updated = store.get_sandbox("org_1", &record.id).await.expect("load");
        assert_eq!(updated.config["network"], network);
        assert!(updated.config.get("allow_internet").is_none());

        // Activity moves forward only, and never bumps the client revision.
        store
            .touch_sandbox_activity(std::slice::from_ref(&record.id), T2)
            .await
            .expect("touch");
        store
            .touch_sandbox_activity(std::slice::from_ref(&record.id), T1)
            .await
            .expect("older touch");
        let touched = store.get_sandbox("org_1", &record.id).await.expect("load");
        assert_eq!(touched.last_activity_at.as_deref(), Some(T2));
        assert_eq!(touched.version, updated.version);

        let known = store
            .known_provider_resource_ids("org_1", "e2b")
            .await
            .expect("known");
        assert!(known.contains("vm-net"));
        assert_eq!(
            store.list_organization_ids().await.expect("organizations"),
            ["org_1", "org_other"]
        );

        // A snapshot belongs to the organization that recorded it first.
        let snapshot = store
            .record_snapshot("org_1", "e2b", "snap-1", &record.id, Some("pause"), T2)
            .await
            .expect("snapshot");
        assert_eq!(snapshot["snapshot_id"], "snap-1");
        assert_eq!(snapshot["kind"], "pause");
        assert_eq!(
            store
                .snapshot_owner("e2b", "snap-1")
                .await
                .expect("owner")
                .as_deref(),
            Some("org_1")
        );
        let foreign = store
            .record_snapshot("org_other", "e2b", "snap-1", &record.id, None, T2)
            .await
            .expect_err("another organization");
        assert_eq!(
            foreign.message,
            "snapshot is recorded for another organization"
        );
        let snapshots = store.list_snapshots("org_1").await.expect("snapshots");
        assert_eq!(snapshots.len(), 1);
        assert_eq!(snapshots[0]["kind"], "pause");

        // A failed termination is not proof of termination: the resource stays
        // held until a later observation settles it.
        store
            .fail_termination(&record.id, T2, &json!({"message": "rpc"}), None)
            .await
            .expect("fail termination");
        assert!(store.resource_is_held(&record.id).await.expect("held"));
        let failed = store.get_sandbox("org_1", &record.id).await.expect("load");
        assert_eq!(failed.status, "failed");
        assert!(failed.resource_hold);
        assert_eq!(failed.failed_at.as_deref(), Some(T2));

        let accruable = store
            .list_accruable_sandboxes("org_1")
            .await
            .expect("accruable");
        assert_eq!(accruable.len(), 1);
        assert_eq!(accruable[0].id, record.id);
    }
}
