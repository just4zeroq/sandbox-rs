//! Sandbox control-plane service layer.

use std::collections::BTreeMap;
use std::sync::Arc;

use chrono::Utc;
use serde_json::{Value, json};
use uuid::Uuid;

use crate::authority::errors::ControlPlaneError;
use crate::authority::interfaces::AuthorityStore;
use crate::authority::models::{AuditEvent, Principal, Scope};
use crate::common::coordination::{LeaseCoordinator, lease_ttl_from_env};
use crate::control_plane::labels::{labels_from_value, validate_labels};
use crate::control_plane::models::{
    AlertConfiguration, OrganizationPolicy, SandboxRecord, Webhook,
};
use crate::control_plane::router::{BackendRouter, PlacementRequest, PlacementStrategy};
use crate::control_plane::store::{AlertUpdate, ControlPlaneStore, PolicyUpdate, RetentionUpdate};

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
            router: Arc::new(tokio::sync::RwLock::new(BackendRouter::default())),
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

    pub async fn create_sandbox(
        &self,
        principal: &Principal,
        request: &Value,
    ) -> Result<SandboxRecord, ControlPlaneError> {
        Self::require(principal, Scope::SandboxesCreate)?;
        let requested_backend = request
            .get("backend")
            .and_then(Value::as_str)
            .map(String::from);
        let config = request
            .get("config")
            .cloned()
            .or_else(|| {
                let mut obj = request.as_object()?.clone();
                for key in ["backend", "labels", "placement", "idempotency_key"] {
                    obj.remove(key);
                }
                Some(Value::Object(obj))
            })
            .unwrap_or_else(|| json!({}));

        let placement = request
            .get("placement")
            .cloned()
            .unwrap_or_else(|| json!({}));
        let mut placement_request = PlacementRequest {
            preferred_backends: placement
                .get("preferred_backends")
                .and_then(Value::as_array)
                .map(|items| {
                    items
                        .iter()
                        .filter_map(|v| v.as_str().map(String::from))
                        .collect()
                })
                .unwrap_or_default(),
            excluded_backends: placement
                .get("excluded_backends")
                .and_then(Value::as_array)
                .map(|items| {
                    items
                        .iter()
                        .filter_map(|v| v.as_str().map(String::from))
                        .collect()
                })
                .unwrap_or_default(),
            ..Default::default()
        };
        if let Some(strategy) = placement
            .get("strategy")
            .and_then(Value::as_str)
            .and_then(PlacementStrategy::parse)
        {
            placement_request.strategy = strategy;
        }
        let placement_request = placement_request
            .normalized()
            .map_err(|message| ControlPlaneError::new(400, "invalid_placement", message))?;

        let decision = {
            let allowed: Vec<String> = sandbox::backends::BACKENDS
                .iter()
                .map(|name| (*name).to_string())
                .collect();
            let router = self.router.read().await;
            router.select(&placement_request, &allowed, None, None)?
        };
        let backend = decision.selected_backend.clone();

        let labels = labels_from_value(request.get("labels"));
        validate_labels(Some(&labels), false)
            .map_err(|message| ControlPlaneError::new(400, "invalid_labels", message))?;

        // Serialize provisioning for this tenant.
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

        let idempotency_key = request.get("idempotency_key").and_then(Value::as_str);
        let (record, claimed) = self
            .store
            .claim_sandbox_creation(
                &principal.organization_id,
                &backend,
                &config,
                idempotency_key,
                Some(request),
                None,
                "0",
                "USD",
                "bundled",
                principal.api_key_id.as_deref(),
                true,
                &labels,
                None,
            )
            .await?;
        if claimed {
            self.audit(
                principal,
                "sandbox.create",
                "success",
                Some("sandbox"),
                Some(&record.id),
                json!({"backend": record.backend}),
            )
            .await;
        }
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
            .await
    }

    pub async fn list_sandboxes(
        &self,
        principal: &Principal,
    ) -> Result<Vec<SandboxRecord>, ControlPlaneError> {
        Self::require(principal, Scope::SandboxesRead)?;
        self.store
            .list_sandboxes(&principal.organization_id, None)
            .await
    }

    pub async fn mark_running(
        &self,
        principal: &Principal,
        sandbox_id: &str,
        provider_resource_id: Option<&str>,
    ) -> Result<SandboxRecord, ControlPlaneError> {
        self.store
            .complete_sandbox_creation(
                sandbox_id,
                "running",
                None,
                "not_applicable",
                None,
                provider_resource_id,
                None,
                None,
                None,
            )
            .await?;
        self.store
            .get_sandbox(&principal.organization_id, sandbox_id)
            .await
    }

    pub async fn terminate_sandbox(
        &self,
        principal: &Principal,
        sandbox_id: &str,
        reason: Option<&str>,
    ) -> Result<SandboxRecord, ControlPlaneError> {
        Self::require(principal, Scope::SandboxesTerminate)?;
        let timestamp = Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Micros, false);
        self.store
            .begin_termination(&principal.organization_id, sandbox_id, &timestamp, None)
            .await?;
        self.store
            .mark_lifecycle(
                sandbox_id,
                "destroyed",
                &timestamp,
                principal.api_key_id.as_deref(),
                reason,
            )
            .await?;
        self.audit(
            principal,
            "sandbox.terminate",
            "success",
            Some("sandbox"),
            Some(sandbox_id),
            json!({"reason": reason}),
        )
        .await;
        self.store
            .get_sandbox(&principal.organization_id, sandbox_id)
            .await
    }

    pub async fn record_execution(
        &self,
        principal: &Principal,
        sandbox_id: &str,
        op: &str,
        request: &Value,
        response: &Value,
    ) -> Result<(), ControlPlaneError> {
        let fingerprint = self.store.fingerprint_execution_request(&json!({
            "op": op,
            "request": request,
        }));
        let (id, _) = self
            .store
            .begin_execution(
                &principal.organization_id,
                sandbox_id,
                &format!("{op}:{}", Uuid::new_v4()),
                Some(&fingerprint),
            )
            .await?;
        self.store
            .finish_execution(&id, response, response.get("usage"))
            .await
    }

    pub async fn get_policy(
        &self,
        principal: &Principal,
    ) -> Result<OrganizationPolicy, ControlPlaneError> {
        Self::require(principal, Scope::PoliciesRead)?;
        self.store.get_policy(&principal.organization_id).await
    }

    pub async fn put_policy(
        &self,
        principal: &Principal,
        policy: OrganizationPolicy,
    ) -> Result<OrganizationPolicy, ControlPlaneError> {
        Self::require(principal, Scope::PoliciesWrite)?;
        let update = PolicyUpdate {
            actor_api_key_id: principal.api_key_id.clone().unwrap_or_default(),
            max_concurrent_sandboxes: policy.max_concurrent_sandboxes,
            hourly_spend_limit_usd: policy.hourly_spend_limit_usd,
            daily_spend_limit_usd: policy.daily_spend_limit_usd,
            allowed_backends: policy.allowed_backends,
            allowed_gpu_types: policy.allowed_gpu_types,
            max_sandbox_lifetime_secs: policy.max_sandbox_lifetime_secs,
            timestamp: None,
        };
        self.store
            .set_policy(&principal.organization_id, &update)
            .await
    }

    pub async fn policy_summary(&self, principal: &Principal) -> Result<Value, ControlPlaneError> {
        self.store
            .policy_summary(&principal.organization_id, None)
            .await
    }

    pub async fn get_retention(
        &self,
        principal: &Principal,
    ) -> Result<crate::control_plane::models::RetentionPolicy, ControlPlaneError> {
        self.store
            .get_retention_policy(&principal.organization_id)
            .await
    }

    pub async fn put_retention(
        &self,
        principal: &Principal,
        operational_days: i64,
        audit_days: i64,
    ) -> Result<crate::control_plane::models::RetentionPolicy, ControlPlaneError> {
        Self::require(principal, Scope::Admin)?;
        self.store
            .set_retention_policy(
                &principal.organization_id,
                &RetentionUpdate {
                    actor_api_key_id: principal.api_key_id.clone().unwrap_or_default(),
                    operational_days,
                    audit_days,
                    timestamp: None,
                },
            )
            .await
    }

    pub async fn get_alerts(
        &self,
        principal: &Principal,
    ) -> Result<AlertConfiguration, ControlPlaneError> {
        Self::require(principal, Scope::AlertsRead)?;
        self.store
            .get_alert_configuration(&principal.organization_id)
            .await
    }

    pub async fn put_alerts(
        &self,
        principal: &Principal,
        config: AlertConfiguration,
    ) -> Result<AlertConfiguration, ControlPlaneError> {
        Self::require(principal, Scope::AlertsRead)?;
        let update = AlertUpdate {
            actor_api_key_id: principal.api_key_id.clone().unwrap_or_default(),
            budget_threshold_percent: config.budget_threshold_percent.map(i64::from),
            repeated_failures_count: config.repeated_failures_count.map(i64::from),
            repeated_failures_window_minutes: config.repeated_failures_window_minutes as i64,
            provider_degradation_enabled: config.provider_degradation_enabled,
            long_running_secs: config.long_running_secs,
            failed_cleanup_enabled: config.failed_cleanup_enabled,
            unexpected_exit_enabled: config.unexpected_exit_enabled,
            stale_observation_secs: config.stale_observation_secs,
            update_unexpected_exit_enabled: true,
            update_stale_observation_secs: true,
            timestamp: None,
        };
        self.store
            .set_alert_configuration(&principal.organization_id, &update)
            .await
    }

    pub async fn create_webhook(
        &self,
        principal: &Principal,
        url: &str,
        events: Vec<String>,
    ) -> Result<Webhook, ControlPlaneError> {
        Self::require(principal, Scope::Admin)?;
        let subscription = self
            .store
            .create_webhook_subscription(
                &principal.organization_id,
                url,
                "",
                &events,
                principal.api_key_id.as_deref(),
                None,
            )
            .await?;
        Ok(webhook_from_value(&subscription))
    }

    pub async fn list_webhooks(
        &self,
        principal: &Principal,
    ) -> Result<Vec<Webhook>, ControlPlaneError> {
        let subscriptions = self
            .store
            .list_webhook_subscriptions(&principal.organization_id)
            .await?;
        Ok(subscriptions.iter().map(webhook_from_value).collect())
    }

    pub async fn delete_webhook(
        &self,
        principal: &Principal,
        id: &str,
    ) -> Result<(), ControlPlaneError> {
        if !self
            .store
            .delete_webhook_subscription(&principal.organization_id, id, None)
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
        self.store
            .summarize_costs(&principal.organization_id, "sandbox", None, None)
            .await
    }

    pub async fn reconciliation(&self, principal: &Principal) -> Result<Value, ControlPlaneError> {
        let records = self
            .store
            .list_sandboxes(&principal.organization_id, None)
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
            "quarantine": self
                .store
                .list_quarantined_resources(&principal.organization_id, None, None, 100, 0)
                .await?,
        }))
    }

    pub async fn list_quarantine(
        &self,
        principal: &Principal,
    ) -> Result<Vec<Value>, ControlPlaneError> {
        self.store
            .list_quarantined_resources(&principal.organization_id, None, None, 100, 0)
            .await
    }

    pub async fn resolve_quarantine(
        &self,
        principal: &Principal,
        quarantine_id: &str,
        status: &str,
        evidence: &str,
    ) -> Result<Value, ControlPlaneError> {
        self.store
            .resolve_quarantined_resource(
                &principal.organization_id,
                quarantine_id,
                status,
                evidence,
                principal.api_key_id.as_deref(),
                &Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Micros, false),
                None,
            )
            .await
    }

    pub fn labels_of(request: &Value) -> BTreeMap<String, String> {
        labels_from_value(request.get("labels"))
    }
}

fn webhook_from_value(value: &Value) -> Webhook {
    Webhook {
        id: value
            .get("id")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string(),
        organization_id: value
            .get("organization_id")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string(),
        url: value
            .get("url")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string(),
        events: value
            .get("event_types")
            .and_then(Value::as_array)
            .map(|items| {
                items
                    .iter()
                    .filter_map(|item| item.as_str().map(String::from))
                    .collect()
            })
            .unwrap_or_default(),
        enabled: value
            .get("enabled")
            .and_then(Value::as_bool)
            .unwrap_or(true),
        created_at: value
            .get("created_at")
            .and_then(Value::as_str)
            .map(String::from),
        last_delivery_at: None,
        failure_count: 0,
    }
}
