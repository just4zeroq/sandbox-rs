//! Lifecycle cost accounting.
use serde_json::{Value, json};

pub fn observation_id(sandbox_id: &str, observed_at: &str) -> String {
    format!("{sandbox_id}:{observed_at}")
}

pub fn lifecycle_cost_payload(seconds: f64, cost: f64, state: &str) -> Value {
    json!({
        "billable_seconds": seconds,
        "estimated_cost_usd": cost,
        "cost_state": state,
        "currency": "USD",
    })
}
