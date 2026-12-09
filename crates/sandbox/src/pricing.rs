//! Pricing data for sandbox backends.

use std::collections::BTreeMap;
use std::sync::OnceLock;

use serde::Deserialize;
use serde_json::Value;

const PRICING_JSON: &str = include_str!("pricing.json");

#[derive(Debug, Clone, Deserialize)]
pub struct PricingData {
    #[serde(default)]
    pub last_updated: String,
    #[serde(default)]
    pub note: String,
    pub backends: BTreeMap<String, Value>,
}

fn pricing() -> &'static PricingData {
    static PRICING: OnceLock<PricingData> = OnceLock::new();
    PRICING.get_or_init(|| {
        serde_json::from_str(PRICING_JSON).expect("bundled pricing.json is valid JSON")
    })
}

/// Return the full pricing structure.
pub fn get_pricing() -> &'static PricingData {
    pricing()
}

/// Return pricing info for a single backend, or None if not found.
pub fn get_backend_pricing(backend: &str) -> Option<&'static Value> {
    pricing().backends.get(backend)
}

fn number(info: &Value, key: &str) -> f64 {
    info.get(key).and_then(Value::as_f64).unwrap_or(0.0)
}

/// Estimated cost per second for a backend at the given resource level.
/// Returns 0.0 for free/local backends or unknown backends.
pub fn cost_per_second(backend: &str, vcpu: f64, ram_gib: f64) -> f64 {
    let Some(info) = get_backend_pricing(backend) else {
        return 0.0;
    };
    let vcpu_per_sec = number(info, "vcpu_per_hour_usd") / 3600.0;
    let ram_per_sec = number(info, "ram_gib_per_hour_usd") / 3600.0;
    vcpu_per_sec * vcpu + ram_per_sec * ram_gib
}

/// Return the list of backends with pricing data.
pub fn list_backends() -> Vec<String> {
    pricing().backends.keys().cloned().collect()
}
