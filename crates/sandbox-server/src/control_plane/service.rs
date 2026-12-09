//! Sandbox control-plane service layer.

use std::collections::BTreeMap;
use std::sync::Arc;

use chrono::Utc;
use serde_json::{Value, json};
use uuid::Uuid;

use crate::authority::errors::{ControlPlaneError, PolicyDeniedError};
use crate::authority::interfaces::AuthorityStore;
use crate::authority::models::{AuditEvent, Principal, Scope};
use crate::common::coordination::{LeaseCoordinator, lease_ttl_from_env};
use crate::control_plane::labels::{labels_from_value, validate_labels};
use crate::control_plane::models::{
    AlertConfiguration, OrganizationPolicy, SandboxRecord, Webhook,
};
use crate::control_plane::policy::evaluate_create;
use crate::control_plane::router::{BackendRouter, PlacementConstraints};
use crate::control_plane::store::ControlPlaneStore;

pub struct ControlPlaneService {
    pub store: ControlPlaneStore,
    pub authority: Arc<dyn AuthorityStore>,
    pub router: Arc<tokio::sync::RwLock<BackendRouter>>,
    pub coordinator: Arc<dyn LeaseCoordinator>,
}

impl ControlPlaneService {
    pub fn new(
        store: ControlPlaneStore,
        authority: Arc<dyn AuthorityStore>,
        coordinator: Arc<dyn LeaseCoordinator>,
    ) -> Self {
        Self {
            store,
            authority,
            router: Arc::new(tokio::sync::RwLock::new(BackendRouter::new())),
            coordinator,
        }
    }

    pub async fn audit(
        &self,
        principal: &Principal,
        action: &str,
        outcome: &str,
        resource_type: Option<&str>,
        resource_id: Option<&str>,
        details: Value,
    ) {
        let _ = self
            .authority
            .record_audit(AuditEvent {
                organization_id: principal.organization_id.clone(),
                action: action.to_string(),
                outcome: outcome.to_string(),
                api_key_id: principal.api_key_id.clone(),
                session_id: principal.session_id.clone(),
                resource_type: resource_type.map(String::from),
                resource_id: resource_id.map(String::from),
                details,
                created_at: Utc::now(),
            })
            .await;
    }

    pub fn require(principal: &Principal, scope: Scope) -> Result<(), ControlPlaneError> {
        if principal.allows(scope.clone()) {
            Ok(())
        } else {
            Err(ControlPlaneError::new(
                403,
                "forbidden",
                format!("Missing scope {scope}"),
            ))
        }
    }

    pub async fn check_create_policy(
        &self,
        principal: &Principal,
        backend: &str,
        config: &Value,
    ) -> Result<(), ControlPlaneError> {
        let policy = self.store.get_policy(&principal.organization_id).await?;
        evaluate_create(&policy, backend, config)
            .map_err(|message| ControlPlaneError::new(403, "policy_denied", message))?;
        if let Some(max) = policy.max_concurrent_sandboxes {
            let records = self
                .store
                .list_sandboxes(&principal.organization_id)
                .await?;
            let active = records.iter().filter(|r| r.status == "running").count() as i64;
            if active >= max {
                let denied = PolicyDeniedError {
                    message: "Concurrent sandbox limit reached".into(),
                    policy: "max_concurrent_sandboxes".into(),
                    current: json!(active),
                    limit: json!(max),
                };
                return Err(ControlPlaneError::new(403, "policy_denied", denied.message));
            }
        }
        Ok(())
    }

    pub async fn create_sandbox(
        &self,
        principal: &Principal,
        request: &Value,
    ) -> Result<SandboxRecord, ControlPlaneError> {
        Self::require(principal, Scope::SandboxesWrite)?;
        let backend = request
            .get("backend")
            .and_then(Value::as_str)
            .unwrap_or("local")
            .to_string();
        let config = request
            .get("config")
            .cloned()
            .or_else(|| {
                let mut obj = request.clone().as_object()?.clone();
                obj.remove("backend");
                obj.remove("labels");
                Some(Value::Object(obj))
            })
            .unwrap_or_else(|| json!({}));

        let placement = PlacementConstraints {
            preferred_backends: request
                .get("placement")
                .and_then(|p| p.get("preferred_backends"))
                .and_then(Value::as_array)
                .map(|items| {
                    items
                        .iter()
                        .filter_map(|v| v.as_str().map(String::from))
                        .collect()
                })
                .unwrap_or_default(),
            excluded_backends: request
                .get("placement")
                .and_then(|p| p.get("excluded_backends"))
                .and_then(Value::as_array)
                .map(|items| {
                    items
                        .iter()
                        .filter_map(|v| v.as_str().map(String::from))
                        .collect()
                })
                .unwrap_or_default(),
            strategy: crate::control_plane::router::PlacementStrategy::parse(
                request
                    .get("placement")
                    .and_then(|p| p.get("strategy"))
                    .and_then(Value::as_str)
                    .unwrap_or("balanced"),
            ),
            ..Default::default()
        };

        let all_records = self
            .store
            .list_sandboxes(&principal.organization_id)
            .await?;
        let decision = {
            let router = self.router.read().await;
            router.place(Some(&backend), &placement, &all_records)?
        };
        let backend = decision.backend;
        self.check_create_policy(principal, &backend, &config)
            .await?;

        let labels = labels_from_value(request.get("labels"));
        validate_labels(&labels)
            .map_err(|message| ControlPlaneError::new(400, "invalid_labels", message))?;

        // Acquire a lease to serialize provisioning for this tenant.
        let _lease = self
            .coordinator
            .try_acquire(
                &format!("provision:{}", principal.organization_id),
                &Uuid::new_v4().to_string(),
                lease_ttl_from_env().as_secs(),
            )
            .await
            .ok()
            .flatten();

        let now = Utc::now().to_rfc3339();
        let record = SandboxRecord {
            id: Uuid::new_v4().to_string(),
            organization_id: principal.organization_id.clone(),
            backend,
            status: "creating".into(),
            config,
            created_at: now.clone(),
            requested_at: Some(now.clone()),
            creator_api_key_id: principal.api_key_id.clone(),
            creator_api_key_name: request
                .get("creator_api_key_name")
                .and_then(Value::as_str)
                .map(String::from),
            labels,
            ..SandboxRecord {
                id: String::new(),
                organization_id: String::new(),
                backend: String::new(),
                status: String::new(),
                config: Value::Null,
                created_at: String::new(),
                destroyed_at: None,
                error: None,
                attempt_count: 0,
                latest_error: None,
                retry_status: String::new(),
                cleanup_status: None,
                provider_resource_id: None,
                requested_at: None,
                provisioning_at: None,
                running_at: None,
                stopping_at: None,
                terminated_at: None,
                failed_at: None,
                last_provider_observed_at: None,
                hourly_rate_usd: String::new(),
                currency: String::new(),
                pricing_source: String::new(),
                cost_state: String::new(),
                provider_missing: false,
                creator_api_key_id: None,
                creator_api_key_name: None,
                version: 0,
                expires_at: None,
                terminated_by_api_key_id: None,
                terminated_by_api_key_name: None,
                termination_reason: None,
                last_activity_at: None,
                idle_timeout_secs: None,
                labels: BTreeMap::new(),
                provider_uid: None,
                desired_state: String::new(),
                observed_state: None,
                incarnation_id: None,
                resource_hold: false,
            }
        };
        self.store.insert_sandbox(&record).await?;
        self.store
            .record_lifecycle_event(
                &principal.organization_id,
                &record.id,
                "requested",
                &json!({"backend": record.backend}),
            )
            .await?;
        self.audit(
            principal,
            "sandbox.create",
            "success",
            Some("sandbox"),
            Some(&record.id),
            json!({"backend": record.backend}),
        )
        .await;
        Ok(record)
    }

    pub async fn get_sandbox(
        &self,
        principal: &Principal,
        sandbox_id: &str,
    ) -> Result<SandboxRecord, ControlPlaneError> {
        Self::require(principal, Scope::SandboxesRead)?;
        self.store
            .get_sandbox(&principal.organization_id, sandbox_id)
            .await?
            .ok_or_else(|| ControlPlaneError::new(404, "not_found", "Sandbox not found"))
    }

    pub async fn list_sandboxes(
        &self,
        principal: &Principal,
    ) -> Result<Vec<SandboxRecord>, ControlPlaneError> {
        Self::require(principal, Scope::SandboxesRead)?;
        self.store.list_sandboxes(&principal.organization_id).await
    }

    pub async fn mark_running(
        &self,
        principal: &Principal,
        sandbox_id: &str,
        provider_resource_id: Option<&str>,
    ) -> Result<SandboxRecord, ControlPlaneError> {
        let mut patches = BTreeMap::new();
        patches.insert("status".to_string(), json!("running"));
        patches.insert("running_at".to_string(), json!(Utc::now().to_rfc3339()));
        patches.insert("observed_state".to_string(), json!("running"));
        if let Some(id) = provider_resource_id {
            patches.insert("provider_resource_id".to_string(), json!(id));
        }
        self.store
            .update_sandbox(&principal.organization_id, sandbox_id, &patches)
            .await?
            .ok_or_else(|| ControlPlaneError::new(404, "not_found", "Sandbox not found"))
    }

    pub async fn terminate_sandbox(
        &self,
        principal: &Principal,
        sandbox_id: &str,
        reason: Option<&str>,
    ) -> Result<SandboxRecord, ControlPlaneError> {
        Self::require(principal, Scope::SandboxesWrite)?;
        let mut patches = BTreeMap::new();
        let now = Utc::now().to_rfc3339();
        patches.insert("status".to_string(), json!("terminated"));
        patches.insert("destroyed_at".to_string(), json!(now));
        patches.insert("terminated_at".to_string(), json!(now));
        patches.insert("cleanup_status".to_string(), json!("completed"));
        patches.insert("termination_reason".to_string(), json!(reason));
        patches.insert(
            "terminated_by_api_key_id".to_string(),
            json!(principal.api_key_id),
        );
        let record = self
            .store
            .update_sandbox(&principal.organization_id, sandbox_id, &patches)
            .await?
            .ok_or_else(|| ControlPlaneError::new(404, "not_found", "Sandbox not found"))?;
        self.store
            .record_lifecycle_event(
                &principal.organization_id,
                sandbox_id,
                "terminated",
                &json!({"reason": reason}),
            )
            .await?;
        self.audit(
            principal,
            "sandbox.terminate",
            "success",
            Some("sandbox"),
            Some(sandbox_id),
            json!({}),
        )
        .await;
        Ok(record)
    }

    pub async fn record_execution(
        &self,
        principal: &Principal,
        sandbox_id: &str,
        op: &str,
        request: &Value,
        response: &Value,
    ) -> Result<(), ControlPlaneError> {
        let id = self
            .store
            .record_execution(&principal.organization_id, sandbox_id, op, request)
            .await?;
        self.store.finish_execution(&id, response).await?;
        if let Some(usage) = response.get("usage") {
            self.store
                .record_agent_usage(&principal.organization_id, Some(sandbox_id), usage)
                .await?;
        }
        Ok(())
    }

    pub async fn get_policy(
        &self,
        principal: &Principal,
    ) -> Result<OrganizationPolicy, ControlPlaneError> {
        Self::require(principal, Scope::Admin)?;
        self.store.get_policy(&principal.organization_id).await
    }

    pub async fn put_policy(
        &self,
        principal: &Principal,
        policy: OrganizationPolicy,
    ) -> Result<OrganizationPolicy, ControlPlaneError> {
        Self::require(principal, Scope::Admin)?;
        let mut policy = policy;
        policy.organization_id = principal.organization_id.clone();
        policy.version += 1;
        policy.updated_at = Some(Utc::now().to_rfc3339());
        policy.updated_by_api_key_id = principal.api_key_id.clone();
        self.store
            .put_policy(&policy.organization_id, &policy)
            .await?;
        Ok(policy)
    }

    pub async fn get_alerts(
        &self,
        principal: &Principal,
    ) -> Result<AlertConfiguration, ControlPlaneError> {
        self.store.get_alerts(&principal.organization_id).await
    }

    pub async fn put_alerts(
        &self,
        principal: &Principal,
        config: AlertConfiguration,
    ) -> Result<AlertConfiguration, ControlPlaneError> {
        let mut config = config;
        config.organization_id = principal.organization_id.clone();
        config.version += 1;
        config.updated_at = Some(Utc::now().to_rfc3339());
        self.store
            .put_alerts(&config.organization_id, &config)
            .await?;
        Ok(config)
    }

    pub async fn create_webhook(
        &self,
        principal: &Principal,
        url: &str,
        events: Vec<String>,
    ) -> Result<Webhook, ControlPlaneError> {
        Self::require(principal, Scope::Admin)?;
        let webhook = Webhook {
            id: Uuid::new_v4().to_string(),
            organization_id: principal.organization_id.clone(),
            url: url.to_string(),
            events,
            enabled: true,
            created_at: Some(Utc::now().to_rfc3339()),
            last_delivery_at: None,
            failure_count: 0,
        };
        self.store.insert_webhook(&webhook).await?;
        Ok(webhook)
    }

    pub async fn list_webhooks(
        &self,
        principal: &Principal,
    ) -> Result<Vec<Webhook>, ControlPlaneError> {
        self.store.list_webhooks(&principal.organization_id).await
    }

    pub async fn delete_webhook(
        &self,
        principal: &Principal,
        id: &str,
    ) -> Result<(), ControlPlaneError> {
        if !self
            .store
            .delete_webhook(&principal.organization_id, id)
            .await?
        {
            return Err(ControlPlaneError::new(
                404,
                "not_found",
                "Webhook not found",
            ));
        }
        Ok(())
    }

    pub async fn costs(&self, principal: &Principal) -> Result<Vec<Value>, ControlPlaneError> {
        let records = self
            .store
            .list_sandboxes(&principal.organization_id)
            .await?;
        Ok(records
            .into_iter()
            .map(|r| {
                let rate: f64 = r.hourly_rate_usd.parse().unwrap_or(0.0);
                json!({
                    "sandbox_id": r.id,
                    "backend": r.backend,
                    "currency": r.currency,
                    "hourly_rate_usd": rate,
                    "cost_state": r.cost_state,
                    "provider_cost_usd": 0.0,
                })
            })
            .collect())
    }

    pub async fn reconciliation(&self, principal: &Principal) -> Result<Value, ControlPlaneError> {
        let records = self
            .store
            .list_sandboxes(&principal.organization_id)
            .await?;
        let missing = records
            .iter()
            .filter(|r| r.provider_missing)
            .map(|r| json!({"sandbox_id": r.id, "backend": r.backend}))
            .collect::<Vec<_>>();
        Ok(json!({
            "reported_at": Utc::now().to_rfc3339(),
            "sandboxes_checked": records.len(),
            "missing": missing,
            "quarantine": self.store.list_quarantine(&principal.organization_id).await?,
        }))
    }
}
