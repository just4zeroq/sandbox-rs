//! Webhook delivery helpers.
use serde_json::{Value, json};

pub fn event_payload(event: &str, organization_id: &str, resource_id: &str) -> Value {
    json!({
        "event": event,
        "organization_id": organization_id,
        "resource_id": resource_id,
        "created_at": chrono::Utc::now().to_rfc3339(),
    })
}

pub fn should_deliver(events: &[String], event: &str) -> bool {
    events.iter().any(|e| e == event || e == "*")
}
