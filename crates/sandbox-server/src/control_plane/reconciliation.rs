//! Provider reconciliation helpers.
use crate::control_plane::models::SandboxRecord;
use serde_json::{Value, json};

pub fn reconcile_summary(records: &[SandboxRecord]) -> Value {
    let missing: Vec<Value> = records.iter().filter(|r| r.provider_missing)
        .map(|r| json!({"sandbox_id": r.id, "backend": r.backend, "provider_resource_id": r.provider_resource_id}))
        .collect();
    json!({
        "checked": records.len(),
        "missing_count": missing.len(),
        "missing": missing,
        "reported_at": chrono::Utc::now().to_rfc3339(),
    })
}

pub fn should_quarantine(record: &SandboxRecord) -> bool {
    record.provider_missing && record.observed_state.is_none()
}
