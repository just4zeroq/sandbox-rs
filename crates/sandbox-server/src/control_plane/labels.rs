//! Portable sandbox label handling.
use serde_json::Value;
use std::collections::BTreeMap;

pub const MAX_LABELS: usize = 64;
pub const MAX_KEY_LEN: usize = 63;
pub const MAX_VALUE_LEN: usize = 256;

pub fn validate_labels(labels: &BTreeMap<String, String>) -> Result<(), String> {
    if labels.len() > MAX_LABELS {
        return Err(format!("At most {MAX_LABELS} labels are allowed"));
    }
    for (key, value) in labels {
        if key.is_empty() || key.len() > MAX_KEY_LEN {
            return Err(format!("Invalid label key: {key}"));
        }
        if value.len() > MAX_VALUE_LEN {
            return Err(format!("Label value for {key} is too long"));
        }
    }
    Ok(())
}

pub fn labels_from_value(value: Option<&Value>) -> BTreeMap<String, String> {
    value
        .and_then(Value::as_object)
        .map(|obj| {
            obj.iter()
                .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string())))
                .collect()
        })
        .unwrap_or_default()
}
