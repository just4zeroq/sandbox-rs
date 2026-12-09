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

use async_trait::async_trait;
use chrono::{DateTime, SecondsFormat, Utc};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::PgConnection;
use sqlx::Row;
use sqlx::postgres::{PgPool, PgRow};

use crate::authority::crypto::api_key_digest;
use crate::authority::interfaces::{AuthorityStore, SeedableAuthorityStore};
use crate::authority::models::{AuditEvent, IssuedAPIKey, Organization, Principal, Scope};
use crate::common::postgres::{ConnectionSource, Migration, PostgresError, apply_migrations};
use crate::control_plane::attachments::{
    AttachmentDescriptor, AttachmentError, AttachmentRecord, SandboxAuthority, StoredBinding,
};
use crate::control_plane::connections::{Connection, OwnedConnection};
use crate::control_plane::interfaces::AttachmentStorage;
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
fn lock_key(namespace: &str, organization_id: &str, sandbox_id: &str) -> i64 {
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

    use super::{
        ATTACHMENT_JOURNAL, ATTACHMENT_MIGRATIONS, AttachmentDescriptor,
        PostgresAttachmentRepository, apply_migrations,
    };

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
}
