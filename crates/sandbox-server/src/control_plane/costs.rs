//! Cost estimation helpers.
use serde_json::{Value, json};

pub fn estimate_cost(backend: &str, cpu: f64, memory_mb: i64, seconds: f64) -> f64 {
    sandbox::pricing::cost_per_second(backend, cpu, memory_mb as f64 / 1024.0) * seconds
}

pub fn cost_row(sandbox_id: &str, backend: &str, seconds: f64, cost: f64) -> Value {
    json!({
        "sandbox_id": sandbox_id,
        "backend": backend,
        "runtime_seconds": seconds,
        "provider_cost_usd": cost,
        "currency": "USD",
    })
}
