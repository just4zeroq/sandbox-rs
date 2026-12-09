//! Storage interfaces the hosted sandbox service depends on.
//!
//! `ControlPlaneService` and its HTTP routes call only the methods listed here,
//! so a store that implements them can replace the SQLite one. The methods are
//! split the way they can be moved to another database: [`SandboxRecordStore`]
//! is the sandbox rows and the claims several service instances race for, and
//! [`SandboxStore`] adds everything else the service needs. Nothing here
//! imports a database driver.
//!
//! Two reference constructs have no direct Rust equivalent and are represented
//! by their effect rather than their syntax. `AttachmentStorage.transaction()`
//! yields an opaque handle that callers pass back as `connection`; here the
//! handle *is* [`Connection`], so every method takes it explicitly and joins the
//! caller's transaction. `AttachmentStorage.initialize()` is folded into
//! `ControlPlaneStore::migrate`, which creates the attachment tables in the
//! same schema. `SandboxStore.attachment_repository` is a getter, because Rust
//! cannot inherit a trait and then re-declare its methods with different return
//! types the way the reference shadows `AuthorityStore`.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use chrono::{DateTime, Utc};
use rust_decimal::Decimal;
use serde_json::Value;

use crate::control_plane::accounting::Accounting;
use crate::control_plane::attachments::{
    AttachmentDescriptor, AttachmentError, AttachmentRecord, AttachmentRepository,
    SandboxAuthority, StoredBinding,
};
use crate::control_plane::connections::{Connection, OwnedConnection};
use crate::control_plane::models::{
    AlertConfiguration, OrganizationPolicy, RetentionPolicy, SandboxRecord,
};
use crate::control_plane::reconciliation::ProviderObservation;
// The reference re-exports the authority interfaces from this module so a
// store author imports one file.
#[allow(unused_imports)]
pub use crate::authority::interfaces::{AuthorityStore, SeedableAuthorityStore};

use crate::authority::models::Principal;
use crate::control_plane::store::{
    AlertUpdate, ControlPlaneStore, PolicyUpdate, PublishHook, Result, RetentionUpdate,
};

/// Durable runtime-attachment descriptors and binding versions. `transaction()`
/// yields an opaque handle. Callers pass it back as `connection` and never run
/// statements on it themselves; only the storage knows what it is. Given a
/// handle, `transaction(handle)` joins the caller's open transaction instead of
/// starting one, and leaves commit and rollback to the caller. Within one
/// transaction the sandbox authority, the attachment row and the binding
/// version read are consistent with each other and cannot be changed by another
/// writer before it ends. A transaction that lost a race for that raises
/// `AttachmentConflict`.
///
/// `transaction()` yields a [`Connection`] in Rust rather than a database
/// handle: callers pass it into each method to join their open transaction, and
/// keep commit and rollback.
// The full reference surface is declared even where the coordinator reaches the
// repository through its composite helpers, so an alternate storage backend can
// be dropped in without widening this trait later.
#[allow(dead_code)]
#[async_trait::async_trait]
pub trait AttachmentStorage: Send + Sync {
    /// Open the write transaction the caller keeps, or join the one it holds.
    async fn transaction(&self) -> std::result::Result<OwnedConnection, AttachmentError>;

    /// Load the tenant-scoped sandbox row; raise if it is not visible.
    async fn load_authority(
        &self,
        connection: Connection<'_>,
        organization_id: &str,
        sandbox_id: &str,
    ) -> std::result::Result<SandboxAuthority, AttachmentError>;

    async fn load(
        &self,
        connection: Connection<'_>,
        organization_id: &str,
        sandbox_id: &str,
    ) -> std::result::Result<AttachmentRecord, AttachmentError>;

    async fn publish(
        &self,
        connection: Connection<'_>,
        organization_id: &str,
        sandbox_id: &str,
        descriptor: &AttachmentDescriptor,
        expected_generation: i64,
    ) -> std::result::Result<AttachmentRecord, AttachmentError>;

    /// Tombstone in the lifecycle transaction, optionally generation-CAS.
    async fn invalidate(
        &self,
        connection: Connection<'_>,
        organization_id: &str,
        sandbox_id: &str,
        expected_generation: Option<i64>,
    ) -> std::result::Result<bool, AttachmentError>;

    /// Return `(version, backend, account_scope, digest, state)`.
    async fn load_binding(
        &self,
        connection: Connection<'_>,
        binding_id: &str,
    ) -> std::result::Result<Option<StoredBinding>, AttachmentError>;

    /// Record a binding as active; never accept an older or altered one.
    async fn save_binding(
        &self,
        connection: Connection<'_>,
        binding_id: &str,
        metadata: &(i64, String, String, String),
    ) -> std::result::Result<(), AttachmentError>;

    async fn revoke_binding(
        &self,
        connection: Connection<'_>,
        binding_id: &str,
    ) -> std::result::Result<(), AttachmentError>;
}

/// Sandbox records, their lifecycle transitions, and supervision claims. Every
/// transition is atomic and fenced by the row's current state, and where the
/// caller passes one, by its `version`. A claim hands each sandbox or orphaned
/// resource to exactly one caller at a time.
#[async_trait::async_trait]
pub trait SandboxRecordStore: Send + Sync {
    /// Atomically claim a logical create and its first provider attempt.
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
    ) -> Result<(SandboxRecord, bool)>;

    /// Return an existing sandbox for *idempotency_key* or raise on conflict.
    async fn find_idempotent_sandbox(
        &self,
        organization_id: &str,
        idempotency_key: &str,
        request_payload: &Value,
    ) -> Result<Option<SandboxRecord>>;

    /// Record a failed attempt and atomically switch to *next_backend*.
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
    ) -> Result<()>;

    /// Finish creation, publishing optional metadata in the same transaction.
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
    ) -> Result<()>;

    async fn get_sandbox(&self, organization_id: &str, sandbox_id: &str) -> Result<SandboxRecord>;

    /// Load a sandbox for trusted lifecycle workers without tenant input.
    async fn get_sandbox_internal(&self, sandbox_id: &str) -> Result<SandboxRecord>;

    /// List a tenant's sandboxes, optionally only those with all *labels*.
    async fn list_sandboxes(
        &self,
        organization_id: &str,
        labels: Option<&BTreeMap<String, String>>,
    ) -> Result<Vec<SandboxRecord>>;

    /// Return only sandboxes whose lifecycle cost still needs accrual.
    async fn list_accruable_sandboxes(&self, organization_id: &str) -> Result<Vec<SandboxRecord>>;

    /// Persist the last applied policy without changing the create fingerprint.
    async fn update_sandbox_network(
        &self,
        organization_id: &str,
        sandbox_id: &str,
        network: &Value,
    ) -> Result<()>;

    /// Record that running sandboxes were used at `timestamp`.
    async fn touch_sandbox_activity(&self, sandbox_ids: &[String], timestamp: &str) -> Result<()>;

    /// Atomically move a sandbox to stopping with optional revision check.
    async fn begin_termination(
        &self,
        organization_id: &str,
        sandbox_id: &str,
        timestamp: &str,
        expected_version: Option<i32>,
    ) -> Result<SandboxRecord>;

    async fn fail_termination(
        &self,
        sandbox_id: &str,
        timestamp: &str,
        error: &Value,
        expected_version: Option<i32>,
    ) -> Result<()>;

    async fn mark_lifecycle(
        &self,
        sandbox_id: &str,
        status: &str,
        timestamp: &str,
        actor_api_key_id: Option<&str>,
        reason: Option<&str>,
    ) -> Result<()>;

    /// Accounting uncertainty, never attachment or cleanup authority.
    async fn resource_is_held(&self, sandbox_id: &str) -> Result<bool>;

    /// Claim expired resources, deferring active in-process lifecycle work.
    async fn claim_expired_sandboxes(
        &self,
        timestamp: &str,
        owner: &str,
        stale_before: &str,
        exclude_ids: &[String],
    ) -> Result<Vec<SandboxRecord>>;

    /// Claim running sandboxes unused for longer than their idle timeout.
    async fn claim_idle_sandboxes(
        &self,
        timestamp: &str,
        owner: &str,
        stale_before: &str,
        default_idle_timeout_secs: Option<f64>,
        exclude_ids: &[String],
    ) -> Result<Vec<SandboxRecord>>;

    async fn list_organization_ids(&self) -> Result<Vec<String>>;

    async fn known_provider_resource_ids(
        &self,
        organization_id: &str,
        backend: &str,
    ) -> Result<BTreeSet<String>>;

    async fn claim_orphan_cleanup(
        &self,
        organization_id: &str,
        backend: &str,
        provider_resource_id: &str,
        observed_at: &str,
        claimed_at: &str,
        stale_before: &str,
    ) -> Result<Option<String>>;

    /// Renew a still-current claim immediately before provider deletion.
    async fn renew_orphan_cleanup_claim(
        &self,
        backend: &str,
        provider_resource_id: &str,
        claim_id: &str,
        claimed_at: &str,
    ) -> Result<bool>;

    async fn complete_orphan_cleanup(
        &self,
        backend: &str,
        provider_resource_id: &str,
        claim_id: &str,
        status: &str,
        completed_at: &str,
    ) -> Result<bool>;

    /// Record the organization that owns a snapshot; never reassign one.
    async fn record_snapshot(
        &self,
        organization_id: &str,
        backend: &str,
        snapshot_id: &str,
        sandbox_id: &str,
        kind: Option<&str>,
        created_at: &str,
    ) -> Result<Value>;

    /// Return the organization that owns a recorded snapshot, if any.
    async fn snapshot_owner(&self, backend: &str, snapshot_id: &str) -> Result<Option<String>>;

    /// List a tenant's recorded snapshots, newest first.
    async fn list_snapshots(&self, organization_id: &str) -> Result<Vec<Value>>;

    /// Look up a creation attempt by its incarnation token within a tenant.
    async fn find_creation_attempt_by_incarnation(
        &self,
        organization_id: &str,
        incarnation_id: &str,
    ) -> Result<Option<Value>>;

    /// Record or refresh an ambiguous or response-loss provider resource.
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
    ) -> Result<Value>;

    /// List tenant-scoped quarantined provider resources.
    async fn list_quarantined_resources(
        &self,
        organization_id: &str,
        status: Option<&str>,
        backend: Option<&str>,
        limit: i64,
        offset: i64,
    ) -> Result<Vec<Value>>;

    /// Load one tenant-scoped quarantined resource or raise NotFoundError.
    async fn get_quarantined_resource(
        &self,
        organization_id: &str,
        quarantine_id: &str,
    ) -> Result<Value>;

    /// Atomically claim a quarantined or stale-terminating entry before RPC.
    async fn claim_quarantine_termination(
        &self,
        organization_id: &str,
        quarantine_id: &str,
        claimed_at: &str,
        stale_before: &str,
        claim_token: &str,
    ) -> Result<Value>;

    /// Return a terminating quarantine entry to quarantined if token matches.
    async fn release_quarantine_termination(
        &self,
        organization_id: &str,
        quarantine_id: &str,
        claim_token: &str,
    ) -> Result<bool>;

    /// Mark a quarantined resource resolved with operator evidence.
    async fn resolve_quarantined_resource(
        &self,
        organization_id: &str,
        quarantine_id: &str,
        status: &str,
        evidence: &str,
        actor_api_key_id: Option<&str>,
        resolved_at: &str,
        expected_claim_token: Option<&str>,
    ) -> Result<Value>;
}

/// Everything `ControlPlane` and the sandboxes API ask of a store. Besides
/// sandbox records: organizations and API keys, dashboard sessions, audit,
/// policies, alerts, retention, provider health and reconciliation, executions
/// and their usage, lifecycle cost, resource samples, and exports.
///
/// The reference also inherits `AuthorityStore` and shadows several of its
/// methods with store-facing return types. Rust cannot re-declare a supertrait
/// method, so those methods appear here with the signatures the control plane
/// calls; `ControlPlaneStore` implements `AuthorityStore` separately.
#[async_trait::async_trait]
pub trait SandboxStore: SandboxRecordStore + AttachmentStorage + Send + Sync {
    /// The attachment repository exposed on this store.
    fn attachment_repository(&self) -> Arc<dyn AttachmentStorage>;

    /// Verify database readiness with a lightweight read query.
    async fn ping(&self) -> Result<()>;

    async fn create_organization(&self, name: &str) -> Result<Value>;

    async fn issue_api_key(
        &self,
        organization_id: &str,
        name: &str,
        scopes: &[String],
        expires_at: Option<&str>,
    ) -> Result<Value>;

    async fn authenticate(&self, secret: &str) -> Result<Principal>;

    async fn revoke_api_key(&self, organization_id: &str, key_id: &str) -> Result<()>;

    async fn list_api_keys(&self, organization_id: &str) -> Result<Vec<Value>>;

    /// Exchange an API key for an opaque, hashed browser session.
    async fn create_web_session(
        &self,
        secret: &str,
        ttl_seconds: i64,
        timestamp: Option<&str>,
    ) -> Result<(String, String, String, Principal)>;

    /// Authenticate a non-revoked browser session and its source key.
    async fn authenticate_web_session(
        &self,
        token: &str,
        timestamp: Option<&str>,
    ) -> Result<(Principal, String)>;

    async fn validate_session_csrf(&self, session_id: &str, token: Option<&str>) -> Result<bool>;

    /// Return the stable, pepper-derived token for an active session.
    async fn session_csrf_token(&self, session_id: &str) -> Result<String>;

    async fn revoke_web_session(&self, session_id: &str, timestamp: Option<&str>) -> Result<()>;

    /// Append a redacted audit record; no update API is exposed.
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
    ) -> Result<String>;

    async fn list_audit(
        &self,
        organization_id: &str,
        offset: i64,
        limit: i64,
    ) -> Result<(Vec<Value>, Option<i64>)>;

    async fn get_policy(&self, organization_id: &str) -> Result<OrganizationPolicy>;

    async fn set_policy(
        &self,
        organization_id: &str,
        update: &PolicyUpdate,
    ) -> Result<OrganizationPolicy>;

    async fn policy_summary(&self, organization_id: &str, timestamp: Option<&str>)
    -> Result<Value>;

    async fn get_alert_configuration(&self, organization_id: &str) -> Result<AlertConfiguration>;

    async fn set_alert_configuration(
        &self,
        organization_id: &str,
        update: &AlertUpdate,
    ) -> Result<AlertConfiguration>;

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
    ) -> Result<bool>;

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
    ) -> Result<bool>;

    async fn list_alerts(
        &self,
        organization_id: &str,
        offset: i64,
        limit: i64,
    ) -> Result<(Vec<Value>, Option<i64>)>;

    async fn failed_sandbox_count(&self, organization_id: &str, since: &str) -> Result<i64>;

    async fn long_running_sandboxes(
        &self,
        organization_id: &str,
        started_before: &str,
    ) -> Result<Vec<String>>;

    async fn stale_observation_sandboxes(
        &self,
        organization_id: &str,
        observed_before: &str,
    ) -> Result<Vec<SandboxRecord>>;

    async fn list_lifecycle_issues(
        &self,
        organization_id: &str,
        issue_type: Option<&str>,
        backend: Option<&str>,
        stale_before: Option<&str>,
        offset: i64,
        limit: i64,
    ) -> Result<(Vec<Value>, Option<i64>)>;

    async fn create_webhook_subscription(
        &self,
        organization_id: &str,
        url: &str,
        signing_secret: &str,
        event_types: &[String],
        actor_api_key_id: Option<&str>,
        created_at: Option<&str>,
    ) -> Result<Value>;

    async fn list_webhook_subscriptions(&self, organization_id: &str) -> Result<Vec<Value>>;

    async fn delete_webhook_subscription(
        &self,
        organization_id: &str,
        webhook_id: &str,
        deleted_at: Option<&str>,
    ) -> Result<bool>;

    async fn enqueue_webhook_events(
        &self,
        organization_id: &str,
        event_id: &str,
        event_type: &str,
        payload_json: &str,
        created_at: &str,
    ) -> Result<i64>;

    async fn claim_due_webhook_deliveries(
        &self,
        now_text: &str,
        claim_token: &str,
        lease_expires_at: &str,
        max_attempts: i64,
        limit: i64,
    ) -> Result<Vec<Value>>;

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
    ) -> Result<bool>;

    async fn list_webhook_deliveries(
        &self,
        organization_id: &str,
        subscription_id: Option<&str>,
        limit: i64,
    ) -> Result<Vec<Value>>;

    async fn get_retention_policy(&self, organization_id: &str) -> Result<RetentionPolicy>;

    async fn set_retention_policy(
        &self,
        organization_id: &str,
        update: &RetentionUpdate,
    ) -> Result<RetentionPolicy>;

    async fn apply_retention(
        &self,
        organization_id: &str,
        timestamp: &str,
    ) -> Result<BTreeMap<String, i64>>;

    /// Keep the newest check; return whether this one was kept.
    async fn record_provider_health(
        &self,
        backend: &str,
        status: &str,
        checked_at: &str,
        message: &str,
        actor_api_key_id: Option<&str>,
    ) -> Result<bool>;

    async fn list_provider_health(&self) -> Result<BTreeMap<String, Value>>;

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
    ) -> Result<bool>;

    /// Atomically fence identity/order, persist evidence, and meter its window.
    async fn reconcile_provider_observation(
        &self,
        organization_id: &str,
        sandbox_id: &str,
        backend: &str,
        observation: &ProviderObservation,
        customer_markup: Decimal,
        now: Option<DateTime<Utc>>,
        diagnostics: &mut BTreeMap<String, bool>,
    ) -> Result<bool>;

    /// Return tenant-scoped operational history for a sandbox.
    async fn sandbox_detail(&self, organization_id: &str, sandbox_id: &str) -> Result<Value>;

    /// Key an ordinary execution's canonical request digest with the store pepper.
    fn fingerprint_execution_request(&self, payload: &Value) -> String;

    async fn begin_execution(
        &self,
        organization_id: &str,
        sandbox_id: &str,
        request_id: &str,
        request_fingerprint: Option<&str>,
    ) -> Result<(String, Option<Value>)>;

    async fn finish_execution(
        &self,
        execution_id: &str,
        response: &Value,
        agent_usage: Option<&Value>,
    ) -> Result<()>;

    async fn fail_execution(
        &self,
        execution_id: &str,
        error: &str,
        agent_usage: Option<&Value>,
    ) -> Result<()>;

    /// Replay a verified result without needing a live sandbox runtime.
    async fn cached_execution(
        &self,
        organization_id: &str,
        sandbox_id: &str,
        request_id: &str,
        fingerprint: &str,
    ) -> Result<Option<Value>>;

    /// Replay completed agent requests even after runtime shutdown/restart.
    async fn cached_agent_execution(
        &self,
        organization_id: &str,
        sandbox_id: &str,
        request_id: &str,
        fingerprint: &str,
    ) -> Result<Option<Value>>;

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
    ) -> Result<bool>;

    /// Keep the latest 240 observations, excluding terminated sandboxes.
    async fn record_resource_sample(
        &self,
        organization_id: &str,
        sandbox_id: &str,
        sample: &Value,
    ) -> Result<()>;

    /// Return bounded, tenant-scoped history in chronological order.
    async fn resource_samples(&self, organization_id: &str, sandbox_id: &str)
    -> Result<Vec<Value>>;

    /// Expire telemetry independently of billing/audit retention.
    async fn prune_resource_samples(&self, before: &str) -> Result<()>;

    /// Read durable, tenant-scoped run usage; timestamps use [start, end).
    async fn agent_runs(
        &self,
        organization_id: &str,
        sandbox_id: Option<&str>,
        start: Option<&str>,
        end: Option<&str>,
    ) -> Result<Vec<Value>>;

    async fn summarize_agent_usage(
        &self,
        organization_id: &str,
        group_by: &str,
        start: Option<&str>,
        end: Option<&str>,
    ) -> Result<BTreeMap<String, Value>>;

    async fn summarize_costs(
        &self,
        organization_id: &str,
        group_by: &str,
        start: Option<&str>,
        end: Option<&str>,
    ) -> Result<Vec<Value>>;

    /// Read one tenant-scoped page for a stable CSV export contract.
    async fn export_rows(
        &self,
        organization_id: &str,
        kind: &str,
        offset: i64,
        limit: i64,
    ) -> Result<(Vec<String>, Vec<Value>, Option<i64>)>;
}

#[async_trait::async_trait]
impl AttachmentStorage for AttachmentRepository {
    async fn transaction(&self) -> std::result::Result<OwnedConnection, AttachmentError> {
        AttachmentRepository::transaction(self).await
    }

    async fn load_authority(
        &self,
        connection: Connection<'_>,
        organization_id: &str,
        sandbox_id: &str,
    ) -> std::result::Result<SandboxAuthority, AttachmentError> {
        AttachmentRepository::load_authority(self, connection, organization_id, sandbox_id).await
    }

    async fn load(
        &self,
        connection: Connection<'_>,
        organization_id: &str,
        sandbox_id: &str,
    ) -> std::result::Result<AttachmentRecord, AttachmentError> {
        AttachmentRepository::load(self, connection, organization_id, sandbox_id).await
    }

    async fn publish(
        &self,
        connection: Connection<'_>,
        organization_id: &str,
        sandbox_id: &str,
        descriptor: &AttachmentDescriptor,
        expected_generation: i64,
    ) -> std::result::Result<AttachmentRecord, AttachmentError> {
        AttachmentRepository::publish(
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
    ) -> std::result::Result<bool, AttachmentError> {
        AttachmentRepository::invalidate(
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
    ) -> std::result::Result<Option<StoredBinding>, AttachmentError> {
        AttachmentRepository::load_binding(self, connection, binding_id).await
    }

    async fn save_binding(
        &self,
        connection: Connection<'_>,
        binding_id: &str,
        metadata: &(i64, String, String, String),
    ) -> std::result::Result<(), AttachmentError> {
        AttachmentRepository::save_binding(self, connection, binding_id, metadata).await
    }

    async fn revoke_binding(
        &self,
        connection: Connection<'_>,
        binding_id: &str,
    ) -> std::result::Result<(), AttachmentError> {
        AttachmentRepository::revoke_binding(self, connection, binding_id).await
    }
}

#[async_trait::async_trait]
impl AttachmentStorage for ControlPlaneStore {
    async fn transaction(&self) -> std::result::Result<OwnedConnection, AttachmentError> {
        self.attachment_repository().transaction().await
    }

    async fn load_authority(
        &self,
        connection: Connection<'_>,
        organization_id: &str,
        sandbox_id: &str,
    ) -> std::result::Result<SandboxAuthority, AttachmentError> {
        self.attachment_repository()
            .load_authority(connection, organization_id, sandbox_id)
            .await
    }

    async fn load(
        &self,
        connection: Connection<'_>,
        organization_id: &str,
        sandbox_id: &str,
    ) -> std::result::Result<AttachmentRecord, AttachmentError> {
        self.attachment_repository()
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
        self.attachment_repository()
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
        self.attachment_repository()
            .invalidate(connection, organization_id, sandbox_id, expected_generation)
            .await
    }

    async fn load_binding(
        &self,
        connection: Connection<'_>,
        binding_id: &str,
    ) -> std::result::Result<Option<StoredBinding>, AttachmentError> {
        self.attachment_repository()
            .load_binding(connection, binding_id)
            .await
    }

    async fn save_binding(
        &self,
        connection: Connection<'_>,
        binding_id: &str,
        metadata: &(i64, String, String, String),
    ) -> std::result::Result<(), AttachmentError> {
        self.attachment_repository()
            .save_binding(connection, binding_id, metadata)
            .await
    }

    async fn revoke_binding(
        &self,
        connection: Connection<'_>,
        binding_id: &str,
    ) -> std::result::Result<(), AttachmentError> {
        self.attachment_repository()
            .revoke_binding(connection, binding_id)
            .await
    }
}

#[async_trait::async_trait]
impl SandboxRecordStore for ControlPlaneStore {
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
        ControlPlaneStore::claim_sandbox_creation(
            self,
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
        ControlPlaneStore::find_idempotent_sandbox(
            self,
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
        ControlPlaneStore::advance_sandbox_creation_failover(
            self,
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
        ControlPlaneStore::complete_sandbox_creation(
            self,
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
        ControlPlaneStore::get_sandbox(self, organization_id, sandbox_id).await
    }

    async fn get_sandbox_internal(&self, sandbox_id: &str) -> Result<SandboxRecord> {
        ControlPlaneStore::get_sandbox_internal(self, sandbox_id).await
    }

    async fn list_sandboxes(
        &self,
        organization_id: &str,
        labels: Option<&BTreeMap<String, String>>,
    ) -> Result<Vec<SandboxRecord>> {
        ControlPlaneStore::list_sandboxes(self, organization_id, labels).await
    }

    async fn list_accruable_sandboxes(&self, organization_id: &str) -> Result<Vec<SandboxRecord>> {
        ControlPlaneStore::list_accruable_sandboxes(self, organization_id).await
    }

    async fn update_sandbox_network(
        &self,
        organization_id: &str,
        sandbox_id: &str,
        network: &Value,
    ) -> Result<()> {
        ControlPlaneStore::update_sandbox_network(self, organization_id, sandbox_id, network).await
    }

    async fn touch_sandbox_activity(&self, sandbox_ids: &[String], timestamp: &str) -> Result<()> {
        ControlPlaneStore::touch_sandbox_activity(self, sandbox_ids, timestamp).await
    }

    async fn begin_termination(
        &self,
        organization_id: &str,
        sandbox_id: &str,
        timestamp: &str,
        expected_version: Option<i32>,
    ) -> Result<SandboxRecord> {
        ControlPlaneStore::begin_termination(
            self,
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
        ControlPlaneStore::fail_termination(self, sandbox_id, timestamp, error, expected_version)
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
        ControlPlaneStore::mark_lifecycle(
            self,
            sandbox_id,
            status,
            timestamp,
            actor_api_key_id,
            reason,
        )
        .await
    }

    async fn resource_is_held(&self, sandbox_id: &str) -> Result<bool> {
        ControlPlaneStore::resource_is_held(self, sandbox_id).await
    }

    async fn claim_expired_sandboxes(
        &self,
        timestamp: &str,
        owner: &str,
        stale_before: &str,
        exclude_ids: &[String],
    ) -> Result<Vec<SandboxRecord>> {
        ControlPlaneStore::claim_expired_sandboxes(
            self,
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
        ControlPlaneStore::claim_idle_sandboxes(
            self,
            timestamp,
            owner,
            stale_before,
            default_idle_timeout_secs,
            exclude_ids,
        )
        .await
    }

    async fn list_organization_ids(&self) -> Result<Vec<String>> {
        ControlPlaneStore::list_organization_ids(self).await
    }

    async fn known_provider_resource_ids(
        &self,
        organization_id: &str,
        backend: &str,
    ) -> Result<BTreeSet<String>> {
        ControlPlaneStore::known_provider_resource_ids(self, organization_id, backend).await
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
        ControlPlaneStore::claim_orphan_cleanup(
            self,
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
        ControlPlaneStore::renew_orphan_cleanup_claim(
            self,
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
        ControlPlaneStore::complete_orphan_cleanup(
            self,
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
        ControlPlaneStore::record_snapshot(
            self,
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
        ControlPlaneStore::snapshot_owner(self, backend, snapshot_id).await
    }

    async fn list_snapshots(&self, organization_id: &str) -> Result<Vec<Value>> {
        ControlPlaneStore::list_snapshots(self, organization_id).await
    }

    async fn find_creation_attempt_by_incarnation(
        &self,
        organization_id: &str,
        incarnation_id: &str,
    ) -> Result<Option<Value>> {
        ControlPlaneStore::find_creation_attempt_by_incarnation(
            self,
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
        ControlPlaneStore::upsert_quarantined_resource(
            self,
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
        ControlPlaneStore::list_quarantined_resources(
            self,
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
        ControlPlaneStore::get_quarantined_resource(self, organization_id, quarantine_id).await
    }

    async fn claim_quarantine_termination(
        &self,
        organization_id: &str,
        quarantine_id: &str,
        claimed_at: &str,
        stale_before: &str,
        claim_token: &str,
    ) -> Result<Value> {
        ControlPlaneStore::claim_quarantine_termination(
            self,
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
        ControlPlaneStore::release_quarantine_termination(
            self,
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
        ControlPlaneStore::resolve_quarantined_resource(
            self,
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
impl SandboxStore for ControlPlaneStore {
    fn attachment_repository(&self) -> Arc<dyn AttachmentStorage> {
        Arc::new(AttachmentRepository::new(self.pool().clone()))
    }

    async fn ping(&self) -> Result<()> {
        ControlPlaneStore::ping(self).await
    }

    async fn create_organization(&self, name: &str) -> Result<Value> {
        ControlPlaneStore::create_organization(self, name).await
    }

    async fn issue_api_key(
        &self,
        organization_id: &str,
        name: &str,
        scopes: &[String],
        expires_at: Option<&str>,
    ) -> Result<Value> {
        ControlPlaneStore::issue_api_key(self, organization_id, name, scopes, expires_at).await
    }

    async fn authenticate(&self, secret: &str) -> Result<Principal> {
        ControlPlaneStore::authenticate(self, secret).await
    }

    async fn revoke_api_key(&self, organization_id: &str, key_id: &str) -> Result<()> {
        ControlPlaneStore::revoke_api_key(self, organization_id, key_id).await
    }

    async fn list_api_keys(&self, organization_id: &str) -> Result<Vec<Value>> {
        ControlPlaneStore::list_api_keys(self, organization_id).await
    }

    async fn create_web_session(
        &self,
        secret: &str,
        ttl_seconds: i64,
        timestamp: Option<&str>,
    ) -> Result<(String, String, String, Principal)> {
        ControlPlaneStore::create_web_session(self, secret, ttl_seconds, timestamp).await
    }

    async fn authenticate_web_session(
        &self,
        token: &str,
        timestamp: Option<&str>,
    ) -> Result<(Principal, String)> {
        ControlPlaneStore::authenticate_web_session(self, token, timestamp).await
    }

    async fn validate_session_csrf(&self, session_id: &str, token: Option<&str>) -> Result<bool> {
        ControlPlaneStore::validate_session_csrf(self, session_id, token).await
    }

    async fn session_csrf_token(&self, session_id: &str) -> Result<String> {
        ControlPlaneStore::session_csrf_token(self, session_id).await
    }

    async fn revoke_web_session(&self, session_id: &str, timestamp: Option<&str>) -> Result<()> {
        ControlPlaneStore::revoke_web_session(self, session_id, timestamp).await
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
        ControlPlaneStore::record_audit(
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
        ControlPlaneStore::list_audit(self, organization_id, offset, limit).await
    }

    async fn get_policy(&self, organization_id: &str) -> Result<OrganizationPolicy> {
        ControlPlaneStore::get_policy(self, organization_id).await
    }

    async fn set_policy(
        &self,
        organization_id: &str,
        update: &PolicyUpdate,
    ) -> Result<OrganizationPolicy> {
        ControlPlaneStore::set_policy(self, organization_id, update).await
    }

    async fn policy_summary(
        &self,
        organization_id: &str,
        timestamp: Option<&str>,
    ) -> Result<Value> {
        ControlPlaneStore::policy_summary(self, organization_id, timestamp).await
    }

    async fn get_alert_configuration(&self, organization_id: &str) -> Result<AlertConfiguration> {
        ControlPlaneStore::get_alert_configuration(self, organization_id).await
    }

    async fn set_alert_configuration(
        &self,
        organization_id: &str,
        update: &AlertUpdate,
    ) -> Result<AlertConfiguration> {
        ControlPlaneStore::set_alert_configuration(self, organization_id, update).await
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
        ControlPlaneStore::record_alert(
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
        ControlPlaneStore::record_alert_with_webhooks(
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
        ControlPlaneStore::list_alerts(self, organization_id, offset, limit).await
    }

    async fn failed_sandbox_count(&self, organization_id: &str, since: &str) -> Result<i64> {
        ControlPlaneStore::failed_sandbox_count(self, organization_id, since).await
    }

    async fn long_running_sandboxes(
        &self,
        organization_id: &str,
        started_before: &str,
    ) -> Result<Vec<String>> {
        ControlPlaneStore::long_running_sandboxes(self, organization_id, started_before).await
    }

    async fn stale_observation_sandboxes(
        &self,
        organization_id: &str,
        observed_before: &str,
    ) -> Result<Vec<SandboxRecord>> {
        ControlPlaneStore::stale_observation_sandboxes(self, organization_id, observed_before).await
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
        ControlPlaneStore::list_lifecycle_issues(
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
        ControlPlaneStore::create_webhook_subscription(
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
        ControlPlaneStore::list_webhook_subscriptions(self, organization_id).await
    }

    async fn delete_webhook_subscription(
        &self,
        organization_id: &str,
        webhook_id: &str,
        deleted_at: Option<&str>,
    ) -> Result<bool> {
        ControlPlaneStore::delete_webhook_subscription(
            self,
            organization_id,
            webhook_id,
            deleted_at,
        )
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
        ControlPlaneStore::enqueue_webhook_events(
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
        ControlPlaneStore::claim_due_webhook_deliveries(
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
        ControlPlaneStore::update_webhook_delivery(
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
        ControlPlaneStore::list_webhook_deliveries(self, organization_id, subscription_id, limit)
            .await
    }

    async fn get_retention_policy(&self, organization_id: &str) -> Result<RetentionPolicy> {
        ControlPlaneStore::get_retention_policy(self, organization_id).await
    }

    async fn set_retention_policy(
        &self,
        organization_id: &str,
        update: &RetentionUpdate,
    ) -> Result<RetentionPolicy> {
        ControlPlaneStore::set_retention_policy(self, organization_id, update).await
    }

    async fn apply_retention(
        &self,
        organization_id: &str,
        timestamp: &str,
    ) -> Result<BTreeMap<String, i64>> {
        ControlPlaneStore::apply_retention(self, organization_id, timestamp).await
    }

    async fn record_provider_health(
        &self,
        backend: &str,
        status: &str,
        checked_at: &str,
        message: &str,
        actor_api_key_id: Option<&str>,
    ) -> Result<bool> {
        ControlPlaneStore::record_provider_health(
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
        ControlPlaneStore::list_provider_health(self).await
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
        ControlPlaneStore::sandbox_detail(self, organization_id, sandbox_id).await
    }

    fn fingerprint_execution_request(&self, payload: &Value) -> String {
        ControlPlaneStore::fingerprint_execution_request(self, payload)
    }

    async fn begin_execution(
        &self,
        organization_id: &str,
        sandbox_id: &str,
        request_id: &str,
        request_fingerprint: Option<&str>,
    ) -> Result<(String, Option<Value>)> {
        ControlPlaneStore::begin_execution(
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
        ControlPlaneStore::finish_execution(self, execution_id, response, agent_usage).await
    }

    async fn fail_execution(
        &self,
        execution_id: &str,
        error: &str,
        agent_usage: Option<&Value>,
    ) -> Result<()> {
        ControlPlaneStore::fail_execution(self, execution_id, error, agent_usage).await
    }

    async fn cached_execution(
        &self,
        organization_id: &str,
        sandbox_id: &str,
        request_id: &str,
        fingerprint: &str,
    ) -> Result<Option<Value>> {
        ControlPlaneStore::cached_execution(
            self,
            organization_id,
            sandbox_id,
            request_id,
            fingerprint,
        )
        .await
    }

    async fn cached_agent_execution(
        &self,
        organization_id: &str,
        sandbox_id: &str,
        request_id: &str,
        fingerprint: &str,
    ) -> Result<Option<Value>> {
        ControlPlaneStore::cached_agent_execution(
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
        ControlPlaneStore::record_runtime_usage(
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
        ControlPlaneStore::record_resource_sample(self, organization_id, sandbox_id, sample).await
    }

    async fn resource_samples(
        &self,
        organization_id: &str,
        sandbox_id: &str,
    ) -> Result<Vec<Value>> {
        ControlPlaneStore::resource_samples(self, organization_id, sandbox_id).await
    }

    async fn prune_resource_samples(&self, before: &str) -> Result<()> {
        ControlPlaneStore::prune_resource_samples(self, before).await
    }

    async fn agent_runs(
        &self,
        organization_id: &str,
        sandbox_id: Option<&str>,
        start: Option<&str>,
        end: Option<&str>,
    ) -> Result<Vec<Value>> {
        ControlPlaneStore::agent_runs(self, organization_id, sandbox_id, start, end).await
    }

    async fn summarize_agent_usage(
        &self,
        organization_id: &str,
        group_by: &str,
        start: Option<&str>,
        end: Option<&str>,
    ) -> Result<BTreeMap<String, Value>> {
        ControlPlaneStore::summarize_agent_usage(self, organization_id, group_by, start, end).await
    }

    async fn summarize_costs(
        &self,
        organization_id: &str,
        group_by: &str,
        start: Option<&str>,
        end: Option<&str>,
    ) -> Result<Vec<Value>> {
        ControlPlaneStore::summarize_costs(self, organization_id, group_by, start, end).await
    }

    async fn export_rows(
        &self,
        organization_id: &str,
        kind: &str,
        offset: i64,
        limit: i64,
    ) -> Result<(Vec<String>, Vec<Value>, Option<i64>)> {
        ControlPlaneStore::export_rows(self, organization_id, kind, offset, limit).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::control_plane::attachments::AttachmentErrorKind;
    use crate::control_plane::test_support::open_store;
    use serde_json::json;
    use std::sync::Arc;

    async fn store() -> Arc<dyn SandboxStore> {
        Arc::new(open_store("interfaces-pepper").await)
    }

    fn assert_object_safe<T: SandboxStore + 'static>() {}

    /// Everything the service needs is reachable through the trait object.
    ///
    /// The reference suites take the protocols as their only dependency, so a
    /// replacement store can be dropped in. This walks a full tenant and
    /// sandbox lifecycle without ever naming the concrete store.
    #[tokio::test]
    async fn the_protocol_covers_a_full_sandbox_lifecycle() {
        assert_object_safe::<ControlPlaneStore>();
        let store = store().await;
        store.ping().await.expect("ping");

        let organization = store
            .create_organization("Acme")
            .await
            .expect("organization");
        let organization_id = organization["id"].as_str().expect("id").to_string();
        let issued = store
            .issue_api_key(&organization_id, "CI", &["*".to_string()], None)
            .await
            .expect("key");
        let secret = issued["secret"].as_str().expect("secret");
        let principal = store.authenticate(secret).await.expect("principal");
        assert_eq!(principal.organization_id, organization_id);

        let labels = BTreeMap::new();
        let (record, fresh) = store
            .claim_sandbox_creation(
                &organization_id,
                "local",
                &json!({"cpu": 2}),
                Some("launch-1"),
                Some(&json!({"backend": "local"})),
                None,
                "0.25",
                "USD",
                "bundled",
                principal.api_key_id.as_deref(),
                false,
                &labels,
                None,
            )
            .await
            .expect("claim");
        assert!(fresh);
        store
            .complete_sandbox_creation(
                &record.id,
                "running",
                None,
                "not_applicable",
                None,
                Some("provider-1"),
                None,
                None,
                None,
                None,
            )
            .await
            .expect("complete");

        let loaded = store
            .get_sandbox(&organization_id, &record.id)
            .await
            .expect("sandbox");
        assert_eq!(loaded.status, "running");
        assert_eq!(loaded.provider_resource_id.as_deref(), Some("provider-1"));
        assert_eq!(
            store
                .list_sandboxes(&organization_id, None)
                .await
                .expect("list")
                .len(),
            1
        );
        assert_eq!(store.list_organization_ids().await.expect("orgs").len(), 1);

        store
            .record_runtime_usage(
                &organization_id,
                &record.id,
                None,
                "request-1",
                "1.0",
                "0.25",
                "0.25",
                "v1",
            )
            .await
            .expect("usage");
        let costs = store
            .summarize_costs(&organization_id, "backend", None, None)
            .await
            .expect("costs");
        assert_eq!(costs.len(), 1);
        assert_eq!(costs[0]["key"], json!("local"));

        let (columns, rows, cursor) = store
            .export_rows(&organization_id, "usage", 0, 10)
            .await
            .expect("export");
        assert!(columns.contains(&"request_id".to_string()));
        assert_eq!(rows.len(), 1);
        assert!(cursor.is_none());

        store
            .record_audit(
                &organization_id,
                "sandbox.create",
                "success",
                "2026-01-01T00:00:00+00:00",
                principal.api_key_id.as_deref(),
                None,
                Some("sandbox"),
                Some(&record.id),
                None,
            )
            .await
            .expect("audit");
        let (audit, _) = store
            .list_audit(&organization_id, 0, 10)
            .await
            .expect("audit list");
        assert_eq!(audit.len(), 1);
        assert_eq!(audit[0]["action"], json!("sandbox.create"));
        assert!(!audit[0]["details"]["secret"].is_string());
    }

    /// The attachment storage surface travels with the store.
    #[tokio::test]
    async fn attachment_storage_is_reachable_through_the_protocol() {
        fn assert_storage<T: AttachmentStorage + 'static>() {}
        assert_storage::<AttachmentRepository>();
        assert_storage::<ControlPlaneStore>();

        let store = store().await;
        let organization = store
            .create_organization("Acme")
            .await
            .expect("organization");
        let organization_id = organization["id"].as_str().expect("id").to_string();
        let labels = BTreeMap::new();
        let (record, _) = store
            .claim_sandbox_creation(
                &organization_id,
                "local",
                &json!({}),
                None,
                None,
                None,
                "0",
                "USD",
                "bundled",
                None,
                false,
                &labels,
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
                None,
                None,
                None,
                None,
                None,
            )
            .await
            .expect("complete");

        let repository = store.attachment_repository();
        let mut connection = store.transaction().await.expect("transaction");
        let authority = repository
            .load_authority(connection.handle(), &organization_id, &record.id)
            .await
            .expect("authority");
        connection.commit().await.expect("commit");
        assert_eq!(authority.organization_id, organization_id);
        assert_eq!(authority.sandbox_id, record.id);
        assert_eq!(authority.status, "running");

        // A sandbox in another tenant is not visible, even to the store.
        let other = store
            .create_organization("Other")
            .await
            .expect("organization");
        let other_id = other["id"].as_str().expect("id").to_string();
        let mut connection = store.transaction().await.expect("transaction");
        let error = repository
            .load_authority(connection.handle(), &other_id, &record.id)
            .await
            .expect_err("cross-tenant load");
        connection.commit().await.expect("commit");
        assert_eq!(error.kind, AttachmentErrorKind::Attachment);
        assert!(!error.message.contains(&record.id));
    }
}
