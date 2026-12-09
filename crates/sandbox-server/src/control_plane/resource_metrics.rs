//! Resource metric helpers.
use serde_json::{Value, json};

pub fn metrics_payload(cpu: f64, memory_mb: i64, gpu: Option<&str>) -> Value {
    json!({"cpu": cpu, "memory_mb": memory_mb, "gpu": gpu})
}

pub fn utilization(running: i64, total: i64) -> f64 {
    if total == 0 {
        0.0
    } else {
        running as f64 / total as f64
    }
}
