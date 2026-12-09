//! Agent usage aggregation.
use sandbox::types::Usage;
use serde_json::Value;
use std::collections::BTreeMap;

pub fn empty_summary() -> Usage {
    Usage::default()
}

pub fn add_usage(total: &mut Usage, record: &Value) {
    if let Some(usage) = record.get("usage") {
        if let Ok(value) = serde_json::from_value::<Usage>(usage.clone()) {
            *total += value;
        }
    }
}

pub fn summary_map(usage: Usage) -> BTreeMap<String, Value> {
    let mut map = BTreeMap::new();
    map.insert("input_tokens".into(), usage.input_tokens.into());
    map.insert("output_tokens".into(), usage.output_tokens.into());
    map.insert("cache_read_tokens".into(), usage.cache_read_tokens.into());
    map.insert(
        "cache_creation_tokens".into(),
        usage.cache_creation_tokens.into(),
    );
    map.insert("llm_cost_usd".into(), usage.llm_cost_usd.into());
    map.insert("compute_cost_usd".into(), usage.compute_cost_usd.into());
    map
}
