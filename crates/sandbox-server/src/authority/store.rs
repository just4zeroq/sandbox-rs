//! Authority stores: in-memory and SQLite.

use std::collections::BTreeMap;
use std::sync::Mutex;

use async_trait::async_trait;
use chrono::Utc;
use sqlx::{Row, SqlitePool};
use uuid::Uuid;

use crate::authority::crypto::api_key_digest;
use crate::authority::errors::ControlPlaneError;
use crate::authority::interfaces::{AuthorityStore, SeedableAuthorityStore};
use crate::authority::models::{AuditEvent, IssuedAPIKey, Organization, Principal, Scope};

#[derive(Default)]
pub struct InMemoryAuthorityStore {
    inner: Mutex<Inner>,
}

#[derive(Default)]
struct Inner {
    organizations: BTreeMap<String, Organization>,
    keys: BTreeMap<String, IssuedAPIKey>,
    digests: BTreeMap<String, String>,
    audit: Vec<AuditEvent>,
}

impl InMemoryAuthorityStore {
    pub fn new() -> Self {
        Self::default()
    }
}

#[async_trait]
impl AuthorityStore for InMemoryAuthorityStore {
    async fn create_organization(&self, name: &str) -> Result<Organization, ControlPlaneError> {
        let mut guard = self.inner.lock().unwrap();
        if guard.organizations.values().any(|o| o.name == name) {
            return Err(ControlPlaneError::new(
                409,
                "conflict",
                format!("Organization '{name}' already exists"),
            ));
        }
        let org = Organization {
            id: Uuid::new_v4().to_string(),
            name: name.to_string(),
            created_at: Utc::now(),
        };
        guard.organizations.insert(org.id.clone(), org.clone());
        Ok(org)
    }

    async fn get_organization(&self, id: &str) -> Result<Option<Organization>, ControlPlaneError> {
        Ok(self.inner.lock().unwrap().organizations.get(id).cloned())
    }

    async fn issue_api_key(
        &self,
        organization_id: &str,
        name: &str,
        scopes: &[Scope],
        expires_at: Option<chrono::DateTime<Utc>>,
    ) -> Result<(IssuedAPIKey, String), ControlPlaneError> {
        let mut guard = self.inner.lock().unwrap();
        if !guard.organizations.contains_key(organization_id) {
            return Err(ControlPlaneError::new(
                404,
                "not_found",
                "Organization not found",
            ));
        }
        let secret = format!("sbx_{}", uuid::Uuid::new_v4().simple());
        let prefix = secret.chars().take(12).collect::<String>();
        let pepper = std::env::var("SANDBOX_API_KEY_PEPPER").unwrap_or_default();
        let digest = api_key_digest(&pepper, &secret);
        let key = IssuedAPIKey {
            id: Uuid::new_v4().to_string(),
            organization_id: organization_id.to_string(),
            name: name.to_string(),
            key_prefix: prefix,
            scopes: scopes.to_vec(),
            created_at: Utc::now(),
            expires_at,
            revoked_at: None,
        };
        guard.digests.insert(digest, key.id.clone());
        guard.keys.insert(key.id.clone(), key.clone());
        Ok((key, secret))
    }

    async fn authenticate(&self, secret: &str) -> Result<Principal, ControlPlaneError> {
        let pepper = std::env::var("SANDBOX_API_KEY_PEPPER").unwrap_or_default();
        let digest = api_key_digest(&pepper, secret);
        let guard = self.inner.lock().unwrap();
        let key_id = guard.digests.get(&digest).ok_or_else(|| {
            ControlPlaneError::new(401, "authentication_failed", "Invalid API key")
        })?;
        let key = guard.keys.get(key_id).ok_or_else(|| {
            ControlPlaneError::new(401, "authentication_failed", "Invalid API key")
        })?;
        if key.revoked_at.is_some() || key.expires_at.is_some_and(|exp| exp < Utc::now()) {
            return Err(ControlPlaneError::new(
                401,
                "authentication_failed",
                "API key revoked or expired",
            ));
        }
        Ok(Principal {
            organization_id: key.organization_id.clone(),
            api_key_id: Some(key.id.clone()),
            scopes: key.scopes.iter().cloned().collect(),
            session_id: None,
        })
    }

    async fn revoke_api_key(
        &self,
        organization_id: &str,
        key_id: &str,
    ) -> Result<(), ControlPlaneError> {
        let mut guard = self.inner.lock().unwrap();
        let key = guard
            .keys
            .get_mut(key_id)
            .ok_or_else(|| ControlPlaneError::new(404, "not_found", "API key not found"))?;
        if key.organization_id != organization_id {
            return Err(ControlPlaneError::new(
                404,
                "not_found",
                "API key not found",
            ));
        }
        key.revoked_at = Some(Utc::now());
        Ok(())
    }

    async fn list_api_keys(
        &self,
        organization_id: &str,
    ) -> Result<Vec<IssuedAPIKey>, ControlPlaneError> {
        Ok(self
            .inner
            .lock()
            .unwrap()
            .keys
            .values()
            .filter(|k| k.organization_id == organization_id)
            .cloned()
            .collect())
    }

    async fn record_audit(&self, event: AuditEvent) -> Result<(), ControlPlaneError> {
        self.inner.lock().unwrap().audit.push(event);
        Ok(())
    }
}

#[async_trait]
impl SeedableAuthorityStore for InMemoryAuthorityStore {
    async fn ensure_organization(&self, name: &str) -> Result<Organization, ControlPlaneError> {
        if let Ok(org) = self.create_organization(name).await {
            return Ok(org);
        }
        let guard = self.inner.lock().unwrap();
        guard
            .organizations
            .values()
            .find(|o| o.name == name)
            .cloned()
            .ok_or_else(|| ControlPlaneError::new(500, "internal", "Organization missing"))
    }
}

pub struct SQLiteAuthorityStore {
    pub pool: SqlitePool,
}

impl SQLiteAuthorityStore {
    pub fn new(pool: SqlitePool) -> Self {
        Self { pool }
    }

    pub async fn migrate(&self) -> Result<(), ControlPlaneError> {
        sqlx::query(
            "CREATE TABLE IF NOT EXISTS organizations (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL UNIQUE,
                created_at TEXT NOT NULL
            )",
        )
        .execute(&self.pool)
        .await
        .map_err(|e| ControlPlaneError::new(500, "database", e.to_string()))?;
        sqlx::query(
            "CREATE TABLE IF NOT EXISTS api_keys (
                id TEXT PRIMARY KEY,
                organization_id TEXT NOT NULL,
                name TEXT NOT NULL,
                key_prefix TEXT NOT NULL,
                digest TEXT NOT NULL UNIQUE,
                scopes TEXT NOT NULL,
                created_at TEXT NOT NULL,
                expires_at TEXT,
                revoked_at TEXT
            )",
        )
        .execute(&self.pool)
        .await
        .map_err(|e| ControlPlaneError::new(500, "database", e.to_string()))?;
        sqlx::query(
            "CREATE TABLE IF NOT EXISTS audit_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                organization_id TEXT NOT NULL,
                action TEXT NOT NULL,
                outcome TEXT NOT NULL,
                api_key_id TEXT,
                session_id TEXT,
                resource_type TEXT,
                resource_id TEXT,
                details TEXT NOT NULL,
                created_at TEXT NOT NULL
            )",
        )
        .execute(&self.pool)
        .await
        .map_err(|e| ControlPlaneError::new(500, "database", e.to_string()))?;
        Ok(())
    }
}

#[async_trait]
impl AuthorityStore for SQLiteAuthorityStore {
    async fn create_organization(&self, name: &str) -> Result<Organization, ControlPlaneError> {
        let org = Organization {
            id: Uuid::new_v4().to_string(),
            name: name.to_string(),
            created_at: Utc::now(),
        };
        sqlx::query("INSERT INTO organizations (id, name, created_at) VALUES (?, ?, ?)")
            .bind(&org.id)
            .bind(&org.name)
            .bind(org.created_at.to_rfc3339())
            .execute(&self.pool)
            .await
            .map_err(|e| ControlPlaneError::new(409, "conflict", e.to_string()))?;
        Ok(org)
    }

    async fn get_organization(&self, id: &str) -> Result<Option<Organization>, ControlPlaneError> {
        let row = sqlx::query("SELECT id, name, created_at FROM organizations WHERE id = ?")
            .bind(id)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| ControlPlaneError::new(500, "database", e.to_string()))?;
        Ok(row.map(|row| Organization {
            id: row.get("id"),
            name: row.get("name"),
            created_at: chrono::DateTime::parse_from_rfc3339(
                row.get::<String, _>("created_at").as_str(),
            )
            .map(|d| d.with_timezone(&Utc))
            .unwrap_or_else(|_| Utc::now()),
        }))
    }

    async fn issue_api_key(
        &self,
        organization_id: &str,
        name: &str,
        scopes: &[Scope],
        expires_at: Option<chrono::DateTime<Utc>>,
    ) -> Result<(IssuedAPIKey, String), ControlPlaneError> {
        let secret = format!("sbx_{}", uuid::Uuid::new_v4().simple());
        let prefix = secret.chars().take(12).collect::<String>();
        let pepper = std::env::var("SANDBOX_API_KEY_PEPPER").unwrap_or_default();
        let digest = api_key_digest(&pepper, &secret);
        let key = IssuedAPIKey {
            id: Uuid::new_v4().to_string(),
            organization_id: organization_id.to_string(),
            name: name.to_string(),
            key_prefix: prefix,
            scopes: scopes.to_vec(),
            created_at: Utc::now(),
            expires_at,
            revoked_at: None,
        };
        let scopes_json = serde_json::to_string(&scopes).unwrap_or_default();
        sqlx::query(
            "INSERT INTO api_keys (id, organization_id, name, key_prefix, digest, scopes, created_at, expires_at, revoked_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(&key.id)
        .bind(&key.organization_id)
        .bind(&key.name)
        .bind(&key.key_prefix)
        .bind(&digest)
        .bind(scopes_json)
        .bind(key.created_at.to_rfc3339())
        .bind(expires_at.map(|d| d.to_rfc3339()))
        .bind(Option::<String>::None)
        .execute(&self.pool)
        .await
        .map_err(|e| ControlPlaneError::new(500, "database", e.to_string()))?;
        Ok((key, secret))
    }

    async fn authenticate(&self, secret: &str) -> Result<Principal, ControlPlaneError> {
        let pepper = std::env::var("SANDBOX_API_KEY_PEPPER").unwrap_or_default();
        let digest = api_key_digest(&pepper, secret);
        let row = sqlx::query(
            "SELECT id, organization_id, scopes, expires_at, revoked_at FROM api_keys WHERE digest = ?",
        )
        .bind(digest)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| ControlPlaneError::new(500, "database", e.to_string()))?
        .ok_or_else(|| ControlPlaneError::new(401, "authentication_failed", "Invalid API key"))?;
        let expires: Option<String> = row.get("expires_at");
        let revoked: Option<String> = row.get("revoked_at");
        if revoked.is_some()
            || expires
                .as_deref()
                .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
                .is_some_and(|d| d.with_timezone(&Utc) < Utc::now())
        {
            return Err(ControlPlaneError::new(
                401,
                "authentication_failed",
                "API key revoked or expired",
            ));
        }
        let scopes: Vec<Scope> =
            serde_json::from_str(row.get::<String, _>("scopes").as_str()).unwrap_or_default();
        Ok(Principal {
            organization_id: row.get("organization_id"),
            api_key_id: Some(row.get("id")),
            scopes: scopes.into_iter().collect(),
            session_id: None,
        })
    }

    async fn revoke_api_key(
        &self,
        organization_id: &str,
        key_id: &str,
    ) -> Result<(), ControlPlaneError> {
        sqlx::query("UPDATE api_keys SET revoked_at = ? WHERE id = ? AND organization_id = ?")
            .bind(Utc::now().to_rfc3339())
            .bind(key_id)
            .bind(organization_id)
            .execute(&self.pool)
            .await
            .map_err(|e| ControlPlaneError::new(500, "database", e.to_string()))?;
        Ok(())
    }

    async fn list_api_keys(
        &self,
        organization_id: &str,
    ) -> Result<Vec<IssuedAPIKey>, ControlPlaneError> {
        let rows = sqlx::query(
            "SELECT id, organization_id, name, key_prefix, scopes, created_at, expires_at, revoked_at FROM api_keys WHERE organization_id = ?",
        )
        .bind(organization_id)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| ControlPlaneError::new(500, "database", e.to_string()))?;
        Ok(rows
            .into_iter()
            .map(|row| IssuedAPIKey {
                id: row.get("id"),
                organization_id: row.get("organization_id"),
                name: row.get("name"),
                key_prefix: row.get("key_prefix"),
                scopes: serde_json::from_str(row.get::<String, _>("scopes").as_str())
                    .unwrap_or_default(),
                created_at: chrono::DateTime::parse_from_rfc3339(
                    row.get::<String, _>("created_at").as_str(),
                )
                .map(|d| d.with_timezone(&Utc))
                .unwrap_or_else(|_| Utc::now()),
                expires_at: row.get::<Option<String>, _>("expires_at").and_then(|s| {
                    chrono::DateTime::parse_from_rfc3339(&s)
                        .ok()
                        .map(|d| d.with_timezone(&Utc))
                }),
                revoked_at: row.get::<Option<String>, _>("revoked_at").and_then(|s| {
                    chrono::DateTime::parse_from_rfc3339(&s)
                        .ok()
                        .map(|d| d.with_timezone(&Utc))
                }),
            })
            .collect())
    }

    async fn record_audit(&self, event: AuditEvent) -> Result<(), ControlPlaneError> {
        sqlx::query(
            "INSERT INTO audit_log (organization_id, action, outcome, api_key_id, session_id, resource_type, resource_id, details, created_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(event.organization_id)
        .bind(event.action)
        .bind(event.outcome)
        .bind(event.api_key_id)
        .bind(event.session_id)
        .bind(event.resource_type)
        .bind(event.resource_id)
        .bind(event.details.to_string())
        .bind(event.created_at.to_rfc3339())
        .execute(&self.pool)
        .await
        .map_err(|e| ControlPlaneError::new(500, "database", e.to_string()))?;
        Ok(())
    }
}

#[async_trait]
impl SeedableAuthorityStore for SQLiteAuthorityStore {
    async fn ensure_organization(&self, name: &str) -> Result<Organization, ControlPlaneError> {
        if let Ok(org) = self.create_organization(name).await {
            return Ok(org);
        }
        let row = sqlx::query("SELECT id, name, created_at FROM organizations WHERE name = ?")
            .bind(name)
            .fetch_one(&self.pool)
            .await
            .map_err(|e| ControlPlaneError::new(500, "database", e.to_string()))?;
        Ok(Organization {
            id: row.get("id"),
            name: row.get("name"),
            created_at: Utc::now(),
        })
    }
}
