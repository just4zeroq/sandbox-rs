//! Validation for caller-supplied sandbox labels and label selectors.

use std::collections::BTreeMap;
use std::sync::OnceLock;

use regex::Regex;
use serde_json::Value;

pub const MAX_LABELS: usize = 64;
pub const MAX_LABEL_KEY_LENGTH: usize = 63;
pub const MAX_LABEL_VALUE_LENGTH: usize = 255;

pub const RESERVED_LABEL_PREFIXES: &[&str] = &["bespokelabs.sandbox/"];
pub const RESERVED_LABEL_KEYS: &[&str] = &["bespokelabs.ai/organization-id", "organization_id"];

fn label_key_pattern() -> &'static Regex {
    static PATTERN: OnceLock<Regex> = OnceLock::new();
    PATTERN.get_or_init(|| {
        Regex::new(r"^[A-Za-z0-9](?:[A-Za-z0-9_./-]{0,61}[A-Za-z0-9])?$")
            .expect("valid label key pattern")
    })
}

fn label_value_pattern() -> &'static Regex {
    static PATTERN: OnceLock<Regex> = OnceLock::new();
    PATTERN
        .get_or_init(|| Regex::new(r"^[A-Za-z0-9_.:/@=+ -]*$").expect("valid label value pattern"))
}

/// Return whether `key` is reserved for system ownership or provenance.
pub fn is_reserved_label_key(key: &str) -> bool {
    let lowered = key.to_lowercase();
    RESERVED_LABEL_KEYS.contains(&lowered.as_str())
        || RESERVED_LABEL_PREFIXES
            .iter()
            .any(|prefix| lowered.starts_with(prefix))
}

/// Return a copy of valid labels or an error message.
///
/// Reserved system label keys are rejected by default (for sandbox creation)
/// and allowed when `allow_reserved` (for read/terminate selectors matching
/// legacy records).
pub fn validate_labels(
    labels: Option<&BTreeMap<String, String>>,
    allow_reserved: bool,
) -> Result<BTreeMap<String, String>, String> {
    let Some(labels) = labels else {
        return Ok(BTreeMap::new());
    };
    if labels.len() > MAX_LABELS {
        return Err(format!("at most {MAX_LABELS} labels are allowed"));
    }
    for (key, value) in labels {
        if !label_key_pattern().is_match(key) {
            return Err("label keys must be 1 to 63 letters, digits, '_', '.', '/' \
                        or '-', starting and ending with a letter or digit"
                .to_string());
        }
        if !allow_reserved && is_reserved_label_key(key) {
            return Err(format!("label key '{key}' is reserved"));
        }
        if value.chars().count() > MAX_LABEL_VALUE_LENGTH || !label_value_pattern().is_match(value)
        {
            return Err(
                "label values must be at most 255 letters, digits, spaces or \
                        any of '_.:/@=+-'"
                    .to_string(),
            );
        }
    }
    Ok(labels.clone())
}

/// Parse repeated `key:value` filters into labels that must all match.
pub fn parse_label_selector(
    items: Option<&[String]>,
    allow_reserved: bool,
) -> Result<BTreeMap<String, String>, String> {
    let mut selector: BTreeMap<String, String> = BTreeMap::new();
    for item in items.unwrap_or_default() {
        let Some((key, value)) = item.split_once(':') else {
            return Err("label filters must be written as key:value".to_string());
        };
        match selector.get(key) {
            Some(existing) if existing != value => {
                return Err("label filters name the same key twice".to_string());
            }
            _ => {
                selector.insert(key.to_string(), value.to_string());
            }
        }
    }
    validate_labels(Some(&selector), allow_reserved)
}

/// Return whether `labels` carry every key and value of `selector`.
pub fn labels_match(
    labels: &BTreeMap<String, String>,
    selector: &BTreeMap<String, String>,
) -> bool {
    selector
        .iter()
        .all(|(key, value)| labels.get(key) == Some(value))
}

/// Accept a JSON object of string labels from an API request body.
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

#[cfg(test)]
mod tests {
    use super::*;

    fn map(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    #[test]
    fn accepts_valid_labels() {
        let labels = map(&[("team", "core"), ("env", "prod-1")]);
        assert_eq!(validate_labels(Some(&labels), false).unwrap(), labels);
    }

    #[test]
    fn rejects_bad_keys_and_values() {
        assert!(validate_labels(Some(&map(&[("-bad", "v")])), false).is_err());
        let long_key = "a".repeat(MAX_LABEL_KEY_LENGTH + 1);
        assert!(validate_labels(Some(&map(&[(long_key.as_str(), "v")])), false).is_err());
        assert!(validate_labels(Some(&map(&[("ok", "bad\n")])), false).is_err());
        let long_value = "x".repeat(MAX_LABEL_VALUE_LENGTH + 1);
        assert!(validate_labels(Some(&map(&[("ok", long_value.as_str())])), false).is_err());
    }

    #[test]
    fn reserved_prefixes_are_case_insensitive() {
        assert!(is_reserved_label_key("BespokeLabs.Sandbox/sandbox-id"));
        assert!(is_reserved_label_key("organization_id"));
        assert!(!is_reserved_label_key("team"));
        assert!(validate_labels(Some(&map(&[("bespokelabs.sandbox/x", "1")])), false).is_err());
        assert!(validate_labels(Some(&map(&[("bespokelabs.sandbox/x", "1")])), true).is_ok());
    }

    #[test]
    fn selector_parsing_rejects_conflicts() {
        let items = vec!["team:core".to_string(), "env:prod".to_string()];
        let selector = parse_label_selector(Some(&items), true).unwrap();
        assert_eq!(selector["team"], "core");
        assert!(parse_label_selector(Some(&["team".to_string()]), true).is_err());
        assert!(
            parse_label_selector(Some(&["team:a".to_string(), "team:b".to_string()]), true)
                .is_err()
        );
        assert!(
            parse_label_selector(Some(&["team:a".to_string(), "team:a".to_string()]), true).is_ok()
        );
    }

    #[test]
    fn matching_requires_every_pair() {
        let labels = map(&[("team", "core"), ("env", "prod")]);
        assert!(labels_match(&labels, &map(&[("team", "core")])));
        assert!(!labels_match(&labels, &map(&[("team", "web")])));
    }
}
