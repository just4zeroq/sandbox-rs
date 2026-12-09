//! Value objects used by the sandbox control plane.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SandboxRecord {
    pub id: String,
    pub organization_id: String,
    pub backend: String,
    pub status: String,
    pub config: Value,
    pub created_at: String,
    #[serde(default)]
    pub destroyed_at: Option<String>,
    #[serde(default)]
    pub error: Option<String>,
    #[serde(default)]
    pub attempt_count: i32,
    #[serde(default)]
    pub latest_error: Option<Value>,
    #[serde(default = "default_retry_status")]
    pub retry_status: String,
    #[serde(default)]
    pub cleanup_status: Option<String>,
    #[serde(default)]
    pub provider_resource_id: Option<String>,
    #[serde(default)]
    pub requested_at: Option<String>,
    #[serde(default)]
    pub provisioning_at: Option<String>,
    #[serde(default)]
    pub running_at: Option<String>,
    #[serde(default)]
    pub stopping_at: Option<String>,
    #[serde(default)]
    pub terminated_at: Option<String>,
    #[serde(default)]
    pub failed_at: Option<String>,
    #[serde(default)]
    pub last_provider_observed_at: Option<String>,
    #[serde(default = "default_zero_string")]
    pub hourly_rate_usd: String,
    #[serde(default = "default_usd")]
    pub currency: String,
    #[serde(default = "default_bundled")]
    pub pricing_source: String,
    #[serde(default = "default_estimated")]
    pub cost_state: String,
    #[serde(default)]
    pub provider_missing: bool,
    #[serde(default)]
    pub creator_api_key_id: Option<String>,
    #[serde(default)]
    pub creator_api_key_name: Option<String>,
    #[serde(default = "default_version")]
    pub version: i32,
    #[serde(default)]
    pub expires_at: Option<String>,
    #[serde(default)]
    pub terminated_by_api_key_id: Option<String>,
    #[serde(default)]
    pub terminated_by_api_key_name: Option<String>,
    #[serde(default)]
    pub termination_reason: Option<String>,
    #[serde(default)]
    pub last_activity_at: Option<String>,
    #[serde(default)]
    pub idle_timeout_secs: Option<i64>,
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
    #[serde(default)]
    pub provider_uid: Option<String>,
    #[serde(default = "default_running_state")]
    pub desired_state: String,
    #[serde(default)]
    pub observed_state: Option<String>,
    #[serde(default)]
    pub incarnation_id: Option<String>,
    #[serde(default)]
    pub resource_hold: bool,
}

fn default_retry_status() -> String {
    "not_applicable".into()
}
fn default_zero_string() -> String {
    "0".into()
}
fn default_usd() -> String {
    "USD".into()
}
fn default_bundled() -> String {
    "bundled".into()
}
fn default_estimated() -> String {
    "estimated".into()
}
fn default_version() -> i32 {
    1
}
fn default_running_state() -> String {
    "running".into()
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OrganizationPolicy {
    pub organization_id: String,
    #[serde(default)]
    pub max_concurrent_sandboxes: Option<i64>,
    #[serde(default)]
    pub hourly_spend_limit_usd: Option<String>,
    #[serde(default)]
    pub daily_spend_limit_usd: Option<String>,
    #[serde(default)]
    pub allowed_backends: Option<Vec<String>>,
    #[serde(default)]
    pub allowed_gpu_types: Option<Vec<String>>,
    #[serde(default)]
    pub max_sandbox_lifetime_secs: Option<i64>,
    #[serde(default = "default_version")]
    pub version: i32,
    #[serde(default)]
    pub updated_at: Option<String>,
    #[serde(default)]
    pub updated_by_api_key_id: Option<String>,
}

impl OrganizationPolicy {
    pub fn new(organization_id: impl Into<String>) -> Self {
        Self {
            organization_id: organization_id.into(),
            max_concurrent_sandboxes: None,
            hourly_spend_limit_usd: None,
            daily_spend_limit_usd: None,
            allowed_backends: None,
            allowed_gpu_types: None,
            max_sandbox_lifetime_secs: None,
            version: 1,
            updated_at: None,
            updated_by_api_key_id: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AlertConfiguration {
    pub organization_id: String,
    #[serde(default)]
    pub budget_threshold_percent: Option<i32>,
    #[serde(default)]
    pub repeated_failures_count: Option<i32>,
    #[serde(default = "default_window")]
    pub repeated_failures_window_minutes: i32,
    #[serde(default = "default_true")]
    pub provider_degradation_enabled: bool,
    #[serde(default)]
    pub long_running_secs: Option<i64>,
    #[serde(default = "default_true")]
    pub failed_cleanup_enabled: bool,
    #[serde(default = "default_true")]
    pub unexpected_exit_enabled: bool,
    #[serde(default)]
    pub stale_observation_secs: Option<i64>,
    #[serde(default = "default_version")]
    pub version: i32,
    #[serde(default)]
    pub updated_at: Option<String>,
    #[serde(default)]
    pub updated_by_api_key_id: Option<String>,
}

fn default_window() -> i32 {
    60
}
fn default_true() -> bool {
    true
}

impl AlertConfiguration {
    pub fn new(organization_id: impl Into<String>) -> Self {
        Self {
            organization_id: organization_id.into(),
            budget_threshold_percent: None,
            repeated_failures_count: None,
            repeated_failures_window_minutes: 60,
            provider_degradation_enabled: true,
            long_running_secs: None,
            failed_cleanup_enabled: true,
            unexpected_exit_enabled: true,
            stale_observation_secs: None,
            version: 1,
            updated_at: None,
            updated_by_api_key_id: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RetentionPolicy {
    pub organization_id: String,
    #[serde(default = "default_operational_days")]
    pub operational_days: i32,
    #[serde(default = "default_audit_days")]
    pub audit_days: i32,
    #[serde(default = "default_version")]
    pub version: i32,
    #[serde(default)]
    pub updated_at: Option<String>,
    #[serde(default)]
    pub updated_by_api_key_id: Option<String>,
}

fn default_operational_days() -> i32 {
    90
}
fn default_audit_days() -> i32 {
    365
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CostSummary {
    pub key: String,
    pub runtime_seconds: String,
    pub provider_cost_usd: String,
    pub customer_cost_usd: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Webhook {
    pub id: String,
    pub organization_id: String,
    pub url: String,
    pub events: Vec<String>,
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub created_at: Option<String>,
    #[serde(default)]
    pub last_delivery_at: Option<String>,
    #[serde(default)]
    pub failure_count: i32,
}
