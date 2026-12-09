//! Strict durable runtime handles and tenant-authorized, lazy reconnection.
//!
//! This module is opt-in: importing it does not import optional provider SDKs.
//! Descriptors are not SDK session-state payloads and are never accepted as such.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, OnceLock};

use async_trait::async_trait;
use regex::Regex;
use sandbox::exceptions::SandboxError;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::sqlite::SqlitePool;
use sqlx::{Row, SqliteConnection};

use crate::authority::models::Principal;
use crate::control_plane::connections::{Connection, OwnedConnection};
use crate::control_plane::interfaces::AttachmentStorage;
use crate::control_plane::runtime::{Custody, SandboxRuntime};
use crate::control_plane::store::canonical;

pub const SUPPORTED_BACKENDS: &[&str] = &["modal", "e2b", "daytona", "tensorlake"];

fn identifier_pattern() -> &'static Regex {
    static PATTERN: OnceLock<Regex> = OnceLock::new();
    PATTERN.get_or_init(|| Regex::new(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,254}$").expect("identifier"))
}

fn workdir_pattern() -> &'static Regex {
    static PATTERN: OnceLock<Regex> = OnceLock::new();
    PATTERN.get_or_init(|| Regex::new(r"^/[A-Za-z0-9_./-]*$").expect("workdir"))
}

/// Safe public attachment failure; messages never include input values.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttachmentErrorKind {
    /// Generic attachment failure.
    Attachment,
    /// Descriptor is not a supported, strictly allowlisted document.
    InvalidDescriptor,
    /// Lifecycle or attachment changed; caller must reload durable authority.
    Conflict,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttachmentError {
    pub kind: AttachmentErrorKind,
    pub message: &'static str,
}

impl AttachmentError {
    pub const fn attachment(message: &'static str) -> Self {
        Self {
            kind: AttachmentErrorKind::Attachment,
            message,
        }
    }

    pub const fn invalid(message: &'static str) -> Self {
        Self {
            kind: AttachmentErrorKind::InvalidDescriptor,
            message,
        }
    }

    pub const fn conflict(message: &'static str) -> Self {
        Self {
            kind: AttachmentErrorKind::Conflict,
            message,
        }
    }
}

impl std::fmt::Display for AttachmentError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.message)
    }
}

impl std::error::Error for AttachmentError {}

fn is_identifier(value: &str) -> bool {
    identifier_pattern().is_match(value)
}

fn is_positive(value: i64) -> bool {
    value > 0
}

/// Versioned public identity only, with no credential or endpoint fields.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttachmentDescriptor {
    pub backend: String,
    pub binding_id: String,
    pub binding_version: i64,
    pub provider_resource_id: String,
    #[serde(default)]
    pub remote_workdir: Option<String>,
    #[serde(default)]
    pub incarnation: Option<String>,
    #[serde(default = "default_schema_version")]
    pub schema_version: i64,
}

fn default_schema_version() -> i64 {
    1
}

impl AttachmentDescriptor {
    pub fn new(
        backend: impl Into<String>,
        binding_id: impl Into<String>,
        binding_version: i64,
        provider_resource_id: impl Into<String>,
        remote_workdir: Option<String>,
        incarnation: Option<String>,
    ) -> Result<Self, AttachmentError> {
        let descriptor = Self {
            backend: backend.into(),
            binding_id: binding_id.into(),
            binding_version,
            provider_resource_id: provider_resource_id.into(),
            remote_workdir,
            incarnation,
            schema_version: 1,
        };
        descriptor.validate()?;
        Ok(descriptor)
    }

    fn validate(&self) -> Result<(), AttachmentError> {
        if !SUPPORTED_BACKENDS.contains(&self.backend.as_str()) {
            return Err(AttachmentError::invalid(
                "Backend does not support durable attachment.",
            ));
        }
        if self.schema_version != 1 {
            return Err(AttachmentError::invalid(
                "Unsupported attachment schema version.",
            ));
        }
        if !is_identifier(&self.binding_id)
            || !is_identifier(&self.provider_resource_id)
            || !is_positive(self.binding_version)
        {
            return Err(AttachmentError::invalid("Invalid attachment identity."));
        }
        if self
            .incarnation
            .as_deref()
            .is_some_and(|value| !is_identifier(value))
        {
            return Err(AttachmentError::invalid("Invalid attachment incarnation."));
        }
        if let Some(workdir) = &self.remote_workdir {
            let invalid = workdir.chars().count() > 512
                || !workdir_pattern().is_match(workdir)
                || workdir.split('/').any(|part| part == "." || part == "..")
                || workdir.contains("//")
                || !matches!(self.backend.as_str(), "daytona" | "tensorlake");
            if invalid {
                return Err(AttachmentError::invalid(
                    "Invalid remote working directory.",
                ));
            }
        }
        Ok(())
    }

    pub fn to_json(&self) -> String {
        canonical(&serde_json::to_value(self).unwrap_or(Value::Null))
    }

    /// Parse a strictly allowlisted document, rejecting duplicates and extras.
    pub fn from_json(text: &str) -> Result<Self, AttachmentError> {
        if text.chars().count() > 4096 {
            return Err(AttachmentError::invalid("Invalid attachment document."));
        }
        if has_duplicate_top_level_keys(text) {
            return Err(AttachmentError::invalid("Duplicate attachment fields."));
        }
        let parsed: Value = serde_json::from_str(text)
            .map_err(|_| AttachmentError::invalid("Invalid attachment document."))?;
        let Value::Object(map) = parsed else {
            return Err(AttachmentError::invalid("Invalid attachment fields."));
        };
        const FIELDS: &[&str] = &[
            "schema_version",
            "backend",
            "binding_id",
            "binding_version",
            "provider_resource_id",
            "remote_workdir",
            "incarnation",
        ];
        const REQUIRED: &[&str] = &[
            "schema_version",
            "backend",
            "binding_id",
            "binding_version",
            "provider_resource_id",
        ];
        if REQUIRED.iter().any(|field| !map.contains_key(*field))
            || map.keys().any(|key| !FIELDS.contains(&key.as_str()))
        {
            return Err(AttachmentError::invalid("Invalid attachment fields."));
        }
        let text_field = |name: &str, optional: bool| -> Result<Option<String>, AttachmentError> {
            match map.get(name) {
                Some(Value::String(value)) => Ok(Some(value.clone())),
                Some(Value::Null) if optional => Ok(None),
                None if optional => Ok(None),
                _ => Err(AttachmentError::invalid("Invalid attachment fields.")),
            }
        };
        let backend = text_field("backend", false)?.unwrap_or_default();
        let binding_id = text_field("binding_id", false)?.unwrap_or_default();
        let provider_resource_id = text_field("provider_resource_id", false)?.unwrap_or_default();
        let schema_version = map
            .get("schema_version")
            .and_then(Value::as_i64)
            .ok_or(AttachmentError::invalid("Invalid attachment fields."))?;
        let binding_version = map
            .get("binding_version")
            .and_then(Value::as_i64)
            .ok_or(AttachmentError::invalid("Invalid attachment fields."))?;
        let descriptor = Self {
            backend,
            binding_id,
            binding_version,
            provider_resource_id,
            remote_workdir: text_field("remote_workdir", true)?,
            incarnation: text_field("incarnation", true)?,
            schema_version,
        };
        descriptor.validate()?;
        Ok(descriptor)
    }
}

/// Detect duplicate top-level object keys, which `serde_json` would collapse.
fn has_duplicate_top_level_keys(text: &str) -> bool {
    let mut keys: BTreeSet<String> = BTreeSet::new();
    let bytes = text.as_bytes();
    let mut index = 0usize;
    let mut depth = 0i32;
    while index < bytes.len() {
        match bytes[index] {
            b'"' => {
                let start = index + 1;
                let mut cursor = start;
                let mut escaped = false;
                while cursor < bytes.len() {
                    match bytes[cursor] {
                        b'\\' if !escaped => escaped = true,
                        b'"' if !escaped => break,
                        _ => escaped = false,
                    }
                    cursor += 1;
                }
                if depth == 1 {
                    // A key is a string at depth 1 immediately followed by ':'.
                    let mut probe = cursor + 1;
                    while probe < bytes.len() && bytes[probe].is_ascii_whitespace() {
                        probe += 1;
                    }
                    if probe < bytes.len() && bytes[probe] == b':' {
                        let raw = &text[start..cursor];
                        let key = serde_json::from_str::<String>(&format!("\"{raw}\""))
                            .unwrap_or_default();
                        if !keys.insert(key) {
                            return true;
                        }
                    }
                }
                index = cursor + 1;
            }
            b'{' | b'[' => {
                depth += 1;
                index += 1;
            }
            b'}' | b']' => {
                depth -= 1;
                index += 1;
            }
            _ => index += 1,
        }
    }
    false
}

/// Server configuration, never populated from a request or a DB record.
///
/// `account_scope` identifies the configured provider account. Operators must
/// bump `version` whenever credentials, account, or settings change.
/// Organization membership is checked on every use, including cache hits.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderBinding {
    pub id: String,
    pub version: i64,
    pub backend: String,
    pub account_scope: String,
    pub organization_ids: BTreeSet<String>,
    #[serde(skip)]
    pub credentials: BTreeMap<String, String>,
    #[serde(default)]
    pub settings: BTreeMap<String, String>,
}

fn credential_keys(backend: &str) -> Option<BTreeSet<&'static str>> {
    match backend {
        "modal" => Some(BTreeSet::from(["token_id", "token_secret"])),
        "e2b" | "daytona" | "tensorlake" => Some(BTreeSet::from(["api_key"])),
        _ => None,
    }
}

fn setting_keys(backend: &str) -> Option<BTreeSet<&'static str>> {
    match backend {
        "modal" => Some(BTreeSet::from(["server_url"])),
        "e2b" => Some(BTreeSet::new()),
        "daytona" => Some(BTreeSet::from(["api_url", "target"])),
        "tensorlake" => Some(BTreeSet::from([
            "api_url",
            "proxy_url",
            "organization_id",
            "project_id",
            "namespace",
        ])),
        _ => None,
    }
}

fn valid_routing_endpoint(value: &str) -> bool {
    if value.chars().any(char::is_whitespace) {
        return false;
    }
    let Ok(url) = reqwest::Url::parse(value) else {
        return false;
    };
    url.scheme() == "https"
        && url.host_str().is_some_and(|host| !host.is_empty())
        && url.username().is_empty()
        && url.password().is_none()
        && url.query().is_none()
        && url.fragment().is_none()
        && url.port() != Some(0)
}

impl ProviderBinding {
    pub fn new(
        id: impl Into<String>,
        version: i64,
        backend: impl Into<String>,
        account_scope: impl Into<String>,
        organization_ids: impl IntoIterator<Item = String>,
        credentials: BTreeMap<String, String>,
        settings: BTreeMap<String, String>,
    ) -> Result<Self, AttachmentError> {
        let id = id.into();
        let backend = backend.into();
        let account_scope = account_scope.into();
        let organization_ids: BTreeSet<String> = organization_ids.into_iter().collect();
        let Some(expected_credentials) = credential_keys(&backend) else {
            return Err(AttachmentError::attachment("Invalid provider binding."));
        };
        if !is_identifier(&id)
            || !is_positive(version)
            || !is_identifier(&account_scope)
            || organization_ids.is_empty()
            || organization_ids.iter().any(|org| !is_identifier(org))
        {
            return Err(AttachmentError::attachment("Invalid provider binding."));
        }
        let Some(expected_settings) = setting_keys(&backend) else {
            return Err(AttachmentError::attachment("Invalid provider binding."));
        };
        let credential_key_set: BTreeSet<&str> = credentials.keys().map(String::as_str).collect();
        let setting_key_set: BTreeSet<&str> = settings.keys().map(String::as_str).collect();
        if credential_key_set != expected_credentials
            || setting_key_set != expected_settings
            || credentials.values().any(|value| value.is_empty())
            || settings.values().any(|value| value.is_empty())
        {
            return Err(AttachmentError::attachment(
                "Invalid provider binding configuration.",
            ));
        }
        for (key, value) in &settings {
            if key.ends_with("_url") {
                if !valid_routing_endpoint(value) {
                    return Err(AttachmentError::attachment(
                        "Invalid binding routing endpoint.",
                    ));
                }
            } else if !is_identifier(value) {
                return Err(AttachmentError::attachment(
                    "Invalid binding routing scope.",
                ));
            }
        }
        Ok(Self {
            id,
            version,
            backend,
            account_scope,
            organization_ids,
            credentials,
            settings,
        })
    }
}

/// Non-secret binding metadata: `(version, backend, account_scope, digest)`.
///
/// Deliberately excludes credentials, including hashes of credentials.
fn binding_metadata(binding: &ProviderBinding) -> (i64, String, String, String) {
    let metadata = serde_json::json!({
        "settings": binding.settings,
        "organization_ids": binding.organization_ids.iter().cloned().collect::<Vec<_>>(),
    });
    let digest = {
        use sha2::{Digest, Sha256};
        let mut hasher = Sha256::new();
        hasher.update(canonical(&metadata).as_bytes());
        hex::encode(hasher.finalize())
    };
    (
        binding.version,
        binding.backend.clone(),
        binding.account_scope.clone(),
        digest,
    )
}

/// SQLite attachment storage with injected connections and CAS tombstones.
///
/// The transaction handle is a [`Connection`]; nothing outside this class runs
/// SQL on it. A caller-supplied handle remains caller-owned: no begin, commit,
/// rollback or close.
#[derive(Clone)]
pub struct AttachmentRepository {
    pool: SqlitePool,
}

fn db(error: sqlx::Error) -> AttachmentError {
    tracing::error!("attachment repository error: {error}");
    AttachmentError::attachment("Attachment storage is unavailable.")
}

/// Take the SQLite handle out of a borrowed transaction, or refuse it.
///
/// The store that opened the transaction already knows which backend it belongs
/// to, so a mismatch is a wiring mistake rather than a caller error; it is
/// reported as an ordinary storage failure so nothing above has to know.
fn sqlite(connection: Connection<'_>) -> Result<&mut SqliteConnection, AttachmentError> {
    connection.into_sqlite().map_err(|error| {
        tracing::error!("attachment repository received the wrong backend: {error}");
        AttachmentError::attachment("Attachment storage is unavailable.")
    })
}

impl AttachmentRepository {
    pub fn new(pool: SqlitePool) -> Self {
        Self { pool }
    }

    /// Open the write transaction the reference's `transaction()` context
    /// manager would open, and hand back the handle it would yield.
    pub async fn transaction(&self) -> Result<OwnedConnection, AttachmentError> {
        let mut connection = OwnedConnection::sqlite(self.pool.acquire().await.map_err(db)?);
        connection
            .begin_immediate()
            .await
            .map_err(|_| AttachmentError::conflict("Attachment transaction must be retried."))?;
        Ok(connection)
    }

    /// Load the authoritative sandbox row in the caller's transaction.
    pub async fn load_authority(
        &self,
        connection: Connection<'_>,
        organization_id: &str,
        sandbox_id: &str,
    ) -> Result<SandboxAuthority, AttachmentError> {
        let tx = sqlite(connection)?;
        let row = sqlx::query(
            "SELECT organization_id, id, backend, status, version, provider_resource_id
             FROM sandboxes WHERE organization_id = ? AND id = ?",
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
        let tx = sqlite(connection)?;
        let row = sqlx::query(
            "SELECT version, backend, account_scope, metadata_digest, state
             FROM cp_provider_bindings_v1 WHERE id = ?",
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
    pub async fn save_binding(
        &self,
        connection: Connection<'_>,
        binding_id: &str,
        metadata: &(i64, String, String, String),
    ) -> Result<(), AttachmentError> {
        let tx = sqlite(connection)?;
        let existing = self
            .load_binding(Connection::Sqlite(&mut *tx), binding_id)
            .await?;
        if let Some(row) = existing {
            let same_active = row.version == metadata.0
                && row.backend == metadata.1
                && row.account_scope == metadata.2
                && row.metadata_digest == metadata.3
                && row.state == "active";
            if row.version > metadata.0 || (row.version == metadata.0 && !same_active) {
                return Err(AttachmentError::attachment(
                    "Binding authority requires a newer version.",
                ));
            }
        }
        sqlx::query(
            "INSERT INTO cp_provider_bindings_v1 VALUES (?, ?, ?, ?, ?, 'active')
             ON CONFLICT(id) DO UPDATE SET version=excluded.version,
             backend=excluded.backend, account_scope=excluded.account_scope,
             metadata_digest=excluded.metadata_digest, state='active'",
        )
        .bind(binding_id)
        .bind(metadata.0)
        .bind(&metadata.1)
        .bind(&metadata.2)
        .bind(&metadata.3)
        .execute(&mut *tx)
        .await
        .map_err(db)?;
        Ok(())
    }

    pub async fn revoke_binding(
        &self,
        connection: Connection<'_>,
        binding_id: &str,
    ) -> Result<(), AttachmentError> {
        let tx = sqlite(connection)?;
        sqlx::query("UPDATE cp_provider_bindings_v1 SET state='revoked' WHERE id = ?")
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
        let tx = sqlite(connection)?;
        let row = sqlx::query(
            "SELECT generation, version, descriptor_json
             FROM cp_runtime_attachments_v1
             WHERE organization_id = ? AND sandbox_id = ?",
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
        let tx = sqlite(connection)?;
        if expected_generation < 0 {
            return Err(AttachmentError::conflict(
                "Invalid expected attachment generation.",
            ));
        }
        let encoded = descriptor.to_json();
        // Round-trip validation rejects accidental non-descriptor documents.
        AttachmentDescriptor::from_json(&encoded)?;
        let current = self
            .load(Connection::Sqlite(&mut *tx), organization_id, sandbox_id)
            .await?;
        if current.generation != expected_generation {
            return Err(AttachmentError::conflict("Attachment generation changed."));
        }
        if current.descriptor.as_ref() == Some(descriptor) {
            return Ok(current);
        }
        let generation = current.generation + 1;
        let version = current.version + 1;
        sqlx::query(
            "INSERT INTO cp_runtime_attachments_v1 VALUES (?, ?, ?, ?, ?)
             ON CONFLICT(organization_id, sandbox_id) DO UPDATE SET
             generation=excluded.generation, version=excluded.version,
             descriptor_json=excluded.descriptor_json",
        )
        .bind(organization_id)
        .bind(sandbox_id)
        .bind(generation)
        .bind(version)
        .bind(&encoded)
        .execute(&mut *tx)
        .await
        .map_err(db)?;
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
        let tx = sqlite(connection)?;
        if expected_generation.is_some_and(|generation| generation < 0) {
            return Err(AttachmentError::conflict(
                "Invalid expected attachment generation.",
            ));
        }
        // Invalidation must work even if a descriptor was corrupted. Read only
        // CAS metadata, never decode a soon-to-be-discarded document.
        let row = sqlx::query(
            "SELECT generation, version FROM cp_runtime_attachments_v1
             WHERE organization_id = ? AND sandbox_id = ?",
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
        sqlx::query(
            "INSERT INTO cp_runtime_attachments_v1 VALUES (?, ?, ?, ?, NULL)
             ON CONFLICT(organization_id, sandbox_id) DO UPDATE SET
             generation=excluded.generation, version=excluded.version,
             descriptor_json=NULL",
        )
        .bind(organization_id)
        .bind(sandbox_id)
        .bind(generation + 1)
        .bind(version + 1)
        .execute(&mut *tx)
        .await
        .map_err(db)?;
        Ok(true)
    }
}

#[derive(Debug, Clone)]
pub struct StoredBinding {
    pub version: i64,
    pub backend: String,
    pub account_scope: String,
    pub metadata_digest: String,
    pub state: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttachmentRecord {
    pub organization_id: String,
    pub sandbox_id: String,
    pub generation: i64,
    pub version: i64,
    pub descriptor: Option<AttachmentDescriptor>,
}

/// Minimal tenant-owned lifecycle snapshot loaded in the same transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxAuthority {
    pub organization_id: String,
    pub sandbox_id: String,
    pub backend: String,
    pub status: String,
    pub version: i64,
    pub provider_resource_id: Option<String>,
}

/// Memory-only secrets with optional shared, nonsecret version authority.
///
/// Without `attach_repository` revocation is explicitly process-local.
/// Hosted services always attach their ownership repository before use.
pub struct BindingRegistry {
    state: tokio::sync::Mutex<RegistryState>,
}

struct RegistryState {
    bindings: BTreeMap<String, Arc<ProviderBinding>>,
    versions: BTreeMap<String, i64>,
    repository: Option<Arc<dyn AttachmentStorage>>,
}

impl Default for BindingRegistry {
    fn default() -> Self {
        Self {
            state: tokio::sync::Mutex::new(RegistryState {
                bindings: BTreeMap::new(),
                versions: BTreeMap::new(),
                repository: None,
            }),
        }
    }
}

impl BindingRegistry {
    pub fn new(bindings: Vec<ProviderBinding>) -> Result<Self, AttachmentError> {
        let registry = Self::default();
        for binding in bindings {
            futures::executor::block_on(registry.configure(binding))?;
        }
        Ok(registry)
    }

    pub async fn attach_repository(
        &self,
        repository: Arc<dyn AttachmentStorage>,
    ) -> Result<(), AttachmentError> {
        let mut state = self.state.lock().await;
        if state.repository.is_some() {
            return Err(AttachmentError::attachment(
                "Binding authority is already attached.",
            ));
        }
        let bindings: Vec<Arc<ProviderBinding>> = state.bindings.values().cloned().collect();
        let mut connection = repository.transaction().await?;
        for binding in bindings {
            repository
                .save_binding(
                    connection.handle(),
                    &binding.id,
                    &binding_metadata(&binding),
                )
                .await?;
        }
        connection.commit().await.map_err(db)?;
        state.repository = Some(repository);
        Ok(())
    }

    pub async fn configure(&self, binding: ProviderBinding) -> Result<(), AttachmentError> {
        let mut state = self.state.lock().await;
        if binding.version <= state.versions.get(&binding.id).copied().unwrap_or(0) {
            return Err(AttachmentError::attachment(
                "Binding updates require a newer version.",
            ));
        }
        if let Some(repository) = state.repository.clone() {
            let mut connection = repository.transaction().await?;
            repository
                .save_binding(
                    connection.handle(),
                    &binding.id,
                    &binding_metadata(&binding),
                )
                .await?;
            connection.commit().await.map_err(db)?;
        }
        state.versions.insert(binding.id.clone(), binding.version);
        state.bindings.insert(binding.id.clone(), Arc::new(binding));
        Ok(())
    }

    pub async fn revoke(&self, binding_id: &str) -> Result<(), AttachmentError> {
        let mut state = self.state.lock().await;
        if let Some(repository) = state.repository.clone() {
            let mut connection = repository.transaction().await?;
            repository
                .revoke_binding(connection.handle(), binding_id)
                .await?;
            connection.commit().await.map_err(db)?;
        }
        state.bindings.remove(binding_id);
        Ok(())
    }

    /// Look up a binding, checking durable authority when a transaction is given.
    pub async fn resolve(
        &self,
        organization_id: &str,
        descriptor: &AttachmentDescriptor,
        connection: Option<Connection<'_>>,
    ) -> Result<Arc<ProviderBinding>, AttachmentError> {
        let state = self.state.lock().await;
        let Some(binding) = state.bindings.get(&descriptor.binding_id).cloned() else {
            return Err(unavailable_binding());
        };
        if binding.version != descriptor.binding_version
            || binding.backend != descriptor.backend
            || !binding.organization_ids.contains(organization_id)
        {
            return Err(unavailable_binding());
        }
        if let Some(connection) = connection {
            let repository = state.repository.clone().ok_or_else(unavailable_binding)?;
            let stored = repository.load_binding(connection, &binding.id).await?;
            let metadata = binding_metadata(&binding);
            let matches = stored.is_some_and(|stored| {
                stored.version == metadata.0
                    && stored.backend == metadata.1
                    && stored.account_scope == metadata.2
                    && stored.metadata_digest == metadata.3
                    && stored.state == "active"
            });
            if !matches {
                return Err(unavailable_binding());
            }
        }
        Ok(binding)
    }

    /// Binding lookup by id for creation publication.
    pub async fn binding_for(
        &self,
        organization_id: &str,
        binding_id: &str,
    ) -> Result<Arc<ProviderBinding>, AttachmentError> {
        let state = self.state.lock().await;
        match state.bindings.get(binding_id) {
            Some(binding) if binding.organization_ids.contains(organization_id) => {
                Ok(Arc::clone(binding))
            }
            _ => Err(unavailable_binding()),
        }
    }

    pub async fn get(&self, binding_id: &str) -> Option<Arc<ProviderBinding>> {
        let state = self.state.lock().await;
        state.bindings.get(binding_id).cloned()
    }
}

fn unavailable_binding() -> AttachmentError {
    AttachmentError::attachment("Provider binding is unavailable for this scope.")
}

/// Allowlisted extraction and SDK-backed reuse, never creation or probing.
#[async_trait]
pub trait AttachmentAdapter: Send + Sync {
    /// Creation adapters must verify server-recorded runtime/account provenance.
    ///
    /// Verification must use local server evidence only: no provider I/O or
    /// nested transaction, since publication holds the lifecycle transaction.
    /// The reconnection-only stock adapter cannot certify creation.
    fn verify_created(
        &self,
        _runtime: &Arc<dyn SandboxRuntime>,
        _binding: &ProviderBinding,
    ) -> Result<(), AttachmentError> {
        Err(AttachmentError::attachment(
            "Bound creation provenance is unavailable.",
        ))
    }

    /// Bound-runtime creation. `None` means creation is not configured.
    fn create(
        &self,
        _binding: &ProviderBinding,
        _config: serde_json::Value,
    ) -> Option<
        futures::future::BoxFuture<
            'static,
            Result<Arc<dyn SandboxRuntime>, sandbox::exceptions::SandboxError>,
        >,
    > {
        None
    }

    fn describe(
        &self,
        runtime: &Arc<dyn SandboxRuntime>,
        binding: &ProviderBinding,
        remote_workdir: Option<&str>,
        incarnation: Option<&str>,
    ) -> Result<AttachmentDescriptor, AttachmentError>;

    async fn reconnect(
        &self,
        _descriptor: &AttachmentDescriptor,
        _binding: &ProviderBinding,
    ) -> Result<Arc<dyn SandboxRuntime>, AttachmentError> {
        Err(AttachmentError::attachment(
            "Provider SDK unavailable or runtime reconnect failed.",
        ))
    }
}

/// Stock adapter: allowlisted extraction only, no creation certification.
pub struct SdkAttachmentAdapter;

impl AttachmentAdapter for SdkAttachmentAdapter {
    fn describe(
        &self,
        runtime: &Arc<dyn SandboxRuntime>,
        binding: &ProviderBinding,
        remote_workdir: Option<&str>,
        incarnation: Option<&str>,
    ) -> Result<AttachmentDescriptor, AttachmentError> {
        // Only these public properties are read. Never call session_state().
        if runtime.backend_name() != binding.backend {
            return Err(AttachmentError::attachment(
                "Runtime backend does not match its binding.",
            ));
        }
        let Some(provider_resource_id) = runtime.provider_resource_id() else {
            return Err(AttachmentError::invalid("Invalid attachment identity."));
        };
        AttachmentDescriptor::new(
            binding.backend.clone(),
            binding.id.clone(),
            binding.version,
            provider_resource_id,
            remote_workdir.map(String::from),
            incarnation.map(String::from),
        )
    }
}

#[derive(Clone)]
struct CachedRuntime {
    record: AttachmentRecord,
    authority: SandboxAuthority,
    binding: Arc<ProviderBinding>,
    runtime: Arc<dyn SandboxRuntime>,
    custody: Arc<Custody>,
}

/// Small creation/execute/termination hooks; no reaper or shutdown behavior.
///
/// Every cache lookup first reads durable tenant authority. Reconnect runs
/// outside a transaction; installation then rechecks lifecycle, authority
/// version, attachment generation/version and current server binding.
pub struct AttachmentCoordinator {
    repository: Arc<dyn AttachmentStorage>,
    bindings: Arc<BindingRegistry>,
    adapter: Arc<dyn AttachmentAdapter>,
    cache: tokio::sync::Mutex<BTreeMap<(String, String), CachedRuntime>>,
}

/// Bookkeeping performed under the final authority transaction.
///
/// The callback must perform local bookkeeping only, without provider I/O or
/// database commits. This closes the resolve-to-install termination gap.
pub type InstallFn<'a> =
    dyn Fn(&Arc<dyn SandboxRuntime>, &AttachmentRecord, &Arc<ProviderBinding>) + Send + Sync + 'a;

impl AttachmentCoordinator {
    pub fn new(
        repository: Arc<dyn AttachmentStorage>,
        bindings: Arc<BindingRegistry>,
        adapter: Option<Arc<dyn AttachmentAdapter>>,
    ) -> Self {
        Self {
            repository,
            bindings,
            adapter: adapter.unwrap_or_else(|| Arc::new(SdkAttachmentAdapter)),
            cache: tokio::sync::Mutex::new(BTreeMap::new()),
        }
    }

    fn require(principal: &Principal, scope: &str) -> Result<(), AttachmentError> {
        if scope.is_empty() || !principal.allows_str(scope) {
            return Err(AttachmentError::attachment(
                "Runtime attachment scope is required.",
            ));
        }
        Ok(())
    }

    async fn authority(
        &self,
        connection: Connection<'_>,
        organization_id: &str,
        sandbox_id: &str,
    ) -> Result<SandboxAuthority, AttachmentError> {
        let authority = self
            .repository
            .load_authority(connection, organization_id, sandbox_id)
            .await?;
        if authority.organization_id != organization_id
            || authority.sandbox_id != sandbox_id
            || authority.status != "running"
            || !SUPPORTED_BACKENDS.contains(&authority.backend.as_str())
            || !is_positive(authority.version)
        {
            return Err(AttachmentError::conflict("Sandbox is not attachable."));
        }
        Ok(authority)
    }

    fn match_authority(
        authority: &SandboxAuthority,
        descriptor: &AttachmentDescriptor,
    ) -> Result<(), AttachmentError> {
        if authority.backend != descriptor.backend
            || authority.provider_resource_id.as_deref()
                != Some(descriptor.provider_resource_id.as_str())
        {
            return Err(AttachmentError::conflict(
                "Attachment does not match sandbox authority.",
            ));
        }
        Ok(())
    }

    /// Publish a trusted created runtime after its running lifecycle write.
    ///
    /// Does not cache the handle: caller transactions can still roll back.
    pub async fn publish_created(
        &self,
        principal: &Principal,
        sandbox_id: &str,
        runtime: &Arc<dyn SandboxRuntime>,
        binding_id: &str,
        expected_generation: i64,
        remote_workdir: Option<&str>,
        incarnation: Option<&str>,
        scope: &str,
    ) -> Result<AttachmentRecord, AttachmentError> {
        Self::require(principal, scope)?;
        let mut connection = self.repository.transaction().await?;
        let record = self
            .publish_created_in(
                connection.handle(),
                principal,
                sandbox_id,
                runtime,
                binding_id,
                expected_generation,
                remote_workdir,
                incarnation,
                scope,
            )
            .await?;
        connection.commit().await.map_err(db)?;
        Ok(record)
    }

    /// Publication body inside a caller's transaction.
    #[allow(clippy::too_many_arguments)]
    pub async fn publish_created_in(
        &self,
        mut connection: Connection<'_>,
        principal: &Principal,
        sandbox_id: &str,
        runtime: &Arc<dyn SandboxRuntime>,
        binding_id: &str,
        expected_generation: i64,
        remote_workdir: Option<&str>,
        incarnation: Option<&str>,
        scope: &str,
    ) -> Result<AttachmentRecord, AttachmentError> {
        Self::require(principal, scope)?;
        let binding = self
            .bindings
            .binding_for(&principal.organization_id, binding_id)
            .await?;
        let authority = self
            .authority(
                connection.reborrow(),
                &principal.organization_id,
                sandbox_id,
            )
            .await?;
        self.adapter.verify_created(runtime, &binding)?;
        let descriptor = self
            .adapter
            .describe(runtime, &binding, remote_workdir, incarnation)?;
        self.bindings
            .resolve(
                &principal.organization_id,
                &descriptor,
                Some(connection.reborrow()),
            )
            .await?;
        Self::match_authority(&authority, &descriptor)?;
        self.repository
            .publish(
                connection,
                &principal.organization_id,
                sandbox_id,
                &descriptor,
                expected_generation,
            )
            .await
    }

    /// Resolve and optionally install under the final authority transaction.
    pub async fn resolve(
        &self,
        principal: &Principal,
        sandbox_id: &str,
        scope: &str,
        install: Option<&InstallFn<'_>>,
    ) -> Result<Arc<dyn SandboxRuntime>, AttachmentError> {
        Self::require(principal, scope)?;
        let key = (principal.organization_id.clone(), sandbox_id.to_string());
        let initial = { self.cache.lock().await.get(&key).cloned() };

        let mut state = ResolveState::default();
        let outcome = self.resolve_inner(&key, install, &mut state).await;
        let error = match outcome {
            Ok(runtime) => {
                state.release(&key).await;
                return Ok(runtime);
            }
            Err(error) => error,
        };

        // Rollback includes cancellation/interrupts as well as SQL errors.
        // Never evict a concurrently published winner when this reconnect
        // loses its final authority check (or install/commit fails).
        {
            let mut cache = self.cache.lock().await;
            if let Some(cached) = cache.get(&key).cloned() {
                let evict = (state.initial_is(&initial) && !state.protected)
                    || (state.retained
                        && state
                            .runtime
                            .as_ref()
                            .is_some_and(|runtime| Arc::ptr_eq(runtime, &cached.runtime)));
                if evict {
                    cache.remove(&key);
                    if !state
                        .runtime
                        .as_ref()
                        .is_some_and(|runtime| Arc::ptr_eq(runtime, &cached.runtime))
                        || state.custody.is_none()
                    {
                        state.displaced = Some(cached);
                    }
                }
            }
        }
        state.retained = false;
        state.release(&key).await;
        Err(error)
    }

    async fn resolve_inner(
        &self,
        key: &(String, String),
        install: Option<&InstallFn<'_>>,
        state: &mut ResolveState,
    ) -> Result<Arc<dyn SandboxRuntime>, AttachmentError> {
        let (organization_id, sandbox_id) = key;
        // Phase 1: durable authority + cached runtime.
        let (authority, record, binding) = {
            let mut connection = self.repository.transaction().await?;
            let authority = self
                .authority(connection.handle(), organization_id, sandbox_id)
                .await?;
            let record = self
                .repository
                .load(connection.handle(), organization_id, sandbox_id)
                .await?;
            let Some(descriptor) = record.descriptor.clone() else {
                return Err(AttachmentError::attachment(
                    "Sandbox has no runtime attachment.",
                ));
            };
            Self::match_authority(&authority, &descriptor)?;
            let binding = self
                .bindings
                .resolve(organization_id, &descriptor, Some(connection.handle()))
                .await?;
            connection.commit().await.map_err(db)?;
            (authority, record, binding)
        };

        {
            let cache = self.cache.lock().await;
            if let Some(cached) = cache.get(key)
                && cached.record == record
                && cached.authority == authority
                && Arc::ptr_eq(&cached.binding, &binding)
            {
                if let Some(install) = install {
                    install(&cached.runtime, &record, &binding);
                }
                return Ok(Arc::clone(&cached.runtime));
            }
        }

        let descriptor = record
            .descriptor
            .clone()
            .ok_or(AttachmentError::attachment(
                "Sandbox has no runtime attachment.",
            ))?;
        let runtime = self.adapter.reconnect(&descriptor, &binding).await?;
        state.runtime = Some(Arc::clone(&runtime));
        if runtime.backend_name() != descriptor.backend
            || runtime.provider_resource_id().as_deref()
                != Some(descriptor.provider_resource_id.as_str())
        {
            return Err(AttachmentError::attachment(
                "Provider returned an unexpected resource.",
            ));
        }

        // Phase 2: recheck authority, then install under the cache lock.
        let mut connection = self.repository.transaction().await?;
        let current_authority = self
            .authority(connection.handle(), organization_id, sandbox_id)
            .await?;
        let current_record = self
            .repository
            .load(connection.handle(), organization_id, sandbox_id)
            .await?;
        let current_binding = self
            .bindings
            .resolve(organization_id, &descriptor, Some(connection.handle()))
            .await?;
        if current_authority != authority
            || current_record != record
            || !Arc::ptr_eq(&current_binding, &binding)
        {
            // Never destroy a discarded handle: it names a shared resource.
            return Err(AttachmentError::conflict(
                "Sandbox changed during runtime reconnect.",
            ));
        }

        // Lock order stays DB -> binding -> cache. Reconnect has completed.
        let mut cache = self.cache.lock().await;
        if let Some(cached) = cache.get(key).cloned()
            && cached.record == record
            && cached.authority == authority
            && Arc::ptr_eq(&cached.binding, &binding)
        {
            state.protected = true;
            if let Some(install) = install {
                install(&cached.runtime, &record, &binding);
            }
            drop(cache);
            connection.commit().await.map_err(db)?;
            return Ok(cached.runtime);
        }
        let custody = Arc::new(Custody::new());
        if !custody.claim() {
            return Err(AttachmentError::conflict(
                "Owned transport cannot be republished or shared across caches.",
            ));
        }
        if let Some(install) = install {
            install(&runtime, &record, &binding);
        }
        let candidate = CachedRuntime {
            record: record.clone(),
            authority: authority.clone(),
            binding: Arc::clone(&binding),
            runtime: Arc::clone(&runtime),
            custody: Arc::clone(&custody),
        };
        let displaced = cache.insert(key.clone(), candidate);
        state.custody = Some(custody);
        state.retained = true;
        if let Some(displaced) = displaced
            && !Arc::ptr_eq(&displaced.runtime, &runtime)
        {
            state.displaced = Some(displaced);
        }
        drop(cache);
        connection.commit().await.map_err(db)?;
        Ok(runtime)
    }

    /// Discard local custody, or transfer it to the existing destroy path.
    pub async fn forget(&self, organization_id: &str, sandbox_id: &str, release_transport: bool) {
        let cached = {
            let mut cache = self.cache.lock().await;
            cache.remove(&(organization_id.to_string(), sandbox_id.to_string()))
        };
        if let Some(cached) = cached
            && release_transport
        {
            cached
                .runtime
                .release_transport(Some(&cached.custody), false);
        }
    }
}

#[derive(Default)]
struct ResolveState {
    runtime: Option<Arc<dyn SandboxRuntime>>,
    custody: Option<Arc<Custody>>,
    retained: bool,
    protected: bool,
    initial: Option<CachedRuntime>,
    displaced: Option<CachedRuntime>,
}

impl ResolveState {
    fn initial_is(&self, initial: &Option<CachedRuntime>) -> bool {
        match (&self.initial, initial) {
            (Some(left), Some(right)) => Arc::ptr_eq(&left.runtime, &right.runtime),
            (None, None) => true,
            _ => false,
        }
    }

    async fn release(&mut self, _key: &(String, String)) {
        if let Some(runtime) = self.runtime.clone()
            && !self.retained
        {
            // Atomic session claim, not an unlocked cache-presence check:
            // same-generation/cross-cache aliases cannot close a winner.
            runtime.release_transport(
                self.custody.as_ref().map(|custody| custody.as_ref()),
                self.custody.is_none(),
            );
        }
        if let Some(displaced) = self.displaced.take() {
            displaced
                .runtime
                .release_transport(Some(&displaced.custody), false);
        }
    }
}

/// Read a runtime's resource usage through the shared runtime trait.
pub async fn runtime_resource_usage(runtime: &Arc<dyn SandboxRuntime>) -> Value {
    runtime.resource_usage().await
}

/// Provider error carried by attachment reconnection, kept opaque on purpose.
pub fn opaque_reconnect_error() -> SandboxError {
    SandboxError::new("Provider SDK unavailable or runtime reconnect failed.")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn descriptor() -> AttachmentDescriptor {
        AttachmentDescriptor::new("daytona", "bind_1", 2, "sbx_1", None, None).unwrap()
    }

    #[test]
    fn descriptors_validate_fields_strictly() {
        assert_eq!(descriptor().schema_version, 1);
        assert!(AttachmentDescriptor::new("docker", "b", 1, "s", None, None).is_err());
        assert!(AttachmentDescriptor::new("e2b", "", 1, "s", None, None).is_err());
        assert!(AttachmentDescriptor::new("e2b", "b", 0, "s", None, None).is_err());
        assert!(
            AttachmentDescriptor::new("e2b", "b", 1, "s", Some("/tmp".into()), None).is_err(),
            "workdir is only allowed for daytona and tensorlake"
        );
        assert!(
            AttachmentDescriptor::new("daytona", "b", 1, "s", Some("/work/../x".into()), None)
                .is_err()
        );
    }

    #[test]
    fn descriptor_round_trips_and_rejects_duplicates() {
        let json = descriptor().to_json();
        assert_eq!(
            json,
            r#"{"backend":"daytona","binding_id":"bind_1","binding_version":2,"incarnation":null,"provider_resource_id":"sbx_1","remote_workdir":null,"schema_version":1}"#
        );
        assert_eq!(
            AttachmentDescriptor::from_json(&json).unwrap(),
            descriptor()
        );
        assert!(
            AttachmentDescriptor::from_json(
                r#"{"backend":"daytona","backend":"daytona","binding_id":"b","binding_version":1,"provider_resource_id":"s","schema_version":1}"#
            )
            .is_err()
        );
        assert!(
            AttachmentDescriptor::from_json(
                r#"{"backend":"daytona","binding_id":"b","binding_version":1,"provider_resource_id":"s","schema_version":1,"extra":1}"#
            )
            .is_err()
        );
        assert!(AttachmentDescriptor::from_json("not json").is_err());
    }

    #[test]
    fn bindings_enforce_backend_key_sets() {
        let credentials = BTreeMap::from([("api_key".to_string(), "k".to_string())]);
        let binding = ProviderBinding::new(
            "bind_1",
            1,
            "e2b",
            "acct_1",
            ["org_1".to_string()],
            credentials.clone(),
            BTreeMap::new(),
        );
        assert!(binding.is_ok());

        assert!(
            ProviderBinding::new(
                "bind_1",
                1,
                "e2b",
                "acct_1",
                ["org_1".to_string()],
                BTreeMap::from([("token_id".to_string(), "x".to_string())]),
                BTreeMap::new(),
            )
            .is_err()
        );
        assert!(
            ProviderBinding::new(
                "bind_1",
                1,
                "modal",
                "acct_1",
                ["org_1".to_string()],
                BTreeMap::from([
                    ("token_id".to_string(), "x".to_string()),
                    ("token_secret".to_string(), "y".to_string()),
                ]),
                BTreeMap::from([("server_url".to_string(), "http://insecure".to_string())]),
            )
            .is_err()
        );
    }

    #[tokio::test]
    async fn registry_requires_newer_versions_and_org_membership() {
        let registry = BindingRegistry::default();
        let binding = ProviderBinding::new(
            "bind_1",
            1,
            "e2b",
            "acct_1",
            ["org_1".to_string()],
            BTreeMap::from([("api_key".to_string(), "k".to_string())]),
            BTreeMap::new(),
        )
        .unwrap();
        registry.configure(binding.clone()).await.unwrap();
        assert!(registry.configure(binding.clone()).await.is_err());
        let e2b = |version: i64| {
            AttachmentDescriptor::new("e2b", "bind_1", version, "sbx_1", None, None).unwrap()
        };
        assert!(registry.resolve("org_2", &e2b(1), None).await.is_err());
        let mut bumped = binding.clone();
        bumped.version = 2;
        registry.configure(bumped).await.unwrap();
        assert!(registry.resolve("org_1", &e2b(1), None).await.is_err());
        let resolved = registry.resolve("org_1", &e2b(2), None).await.unwrap();
        assert_eq!(resolved.version, 2);
    }

    #[tokio::test]
    async fn attaching_a_repository_writes_durable_binding_authority() {
        use crate::control_plane::interfaces::SandboxStore;

        fn binding(version: i64) -> ProviderBinding {
            ProviderBinding::new(
                "bind_1",
                version,
                "e2b",
                "acct_1",
                ["org_1".to_string()],
                BTreeMap::from([("api_key".to_string(), "k".to_string())]),
                BTreeMap::new(),
            )
            .unwrap()
        }

        let store = crate::control_plane::test_support::open_store("test-pepper").await;
        let repository: Arc<dyn AttachmentStorage> = store.attachment_repository();
        let registry = BindingRegistry::new(vec![]).unwrap();
        registry.configure(binding(1)).await.expect("configure");
        registry
            .attach_repository(Arc::clone(&repository))
            .await
            .expect("attach");

        let mut connection = repository.transaction().await.expect("transaction");
        let stored = repository
            .load_binding(connection.handle(), "bind_1")
            .await
            .expect("load binding");
        connection.commit().await.expect("commit");

        // Without the attach step the durable version would be missing and every
        // publication would be refused for want of stored authority.
        let stored = stored.expect("the in-memory binding reached the store");
        assert_eq!(stored.version, 1);
        assert_eq!(stored.backend, "e2b");
        assert_eq!(stored.state, "active");
    }
}
