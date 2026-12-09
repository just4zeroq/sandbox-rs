//! Organization policy evaluation helpers.
use crate::control_plane::models::OrganizationPolicy;
use serde_json::{Value, json};

pub fn evaluate_create(
    policy: &OrganizationPolicy,
    backend: &str,
    config: &Value,
) -> Result<(), String> {
    if let Some(allowed) = &policy.allowed_backends {
        if !allowed.iter().any(|b| b == backend) {
            return Err(format!("Backend '{backend}' is not allowed"));
        }
    }
    if let Some(gpu) = config.get("gpu").and_then(Value::as_str) {
        if let Some(allowed) = &policy.allowed_gpu_types {
            if !allowed.iter().any(|g| g == gpu) {
                return Err(format!("GPU '{gpu}' is not allowed"));
            }
        }
    }
    Ok(())
}

pub fn policy_summary(policy: &OrganizationPolicy) -> Value {
    json!({
        "version": policy.version,
        "allowed_backends": policy.allowed_backends,
        "max_concurrent_sandboxes": policy.max_concurrent_sandboxes,
        "hourly_spend_limit_usd": policy.hourly_spend_limit_usd,
        "daily_spend_limit_usd": policy.daily_spend_limit_usd,
    })
}
