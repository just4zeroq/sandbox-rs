//! Execution replay and agent-usage rules shared by every store.
//!
//! A store supplies the stored `executions` or `agent_usage` row; what a
//! repeated idempotency key may return is decided here, so SQLite and
//! PostgreSQL cannot drift apart.

use std::collections::BTreeMap;

use serde_json::{Map, Value, json};

use crate::authority::errors::ControlPlaneError;

use super::agent_usage::{add_agent_usage, empty_agent_summary};

fn conflict(message: &str) -> ControlPlaneError {
    ControlPlaneError::new(409, "conflict", message)
}

/// Return the saved response for a key that was already claimed.
///
/// Errors with 409 unless the earlier request was the same one and completed.
pub fn replay_claimed_execution(
    row: &Map<String, Value>,
    request_fingerprint: Option<&str>,
) -> Result<Value, ControlPlaneError> {
    let stored = row.get("request_fingerprint").and_then(Value::as_str);
    let Some(stored) = stored else {
        return Err(conflict(
            "execution has no request fingerprint; the prior payload \
             cannot be verified and this key will not rerun it",
        ));
    };
    if Some(stored) != request_fingerprint {
        return Err(conflict("idempotency key was used for a different request"));
    }
    if row.get("status").and_then(Value::as_str) == Some("completed") {
        return parse_response(row);
    }
    let detail = row
        .get("error")
        .and_then(Value::as_str)
        .unwrap_or("execution is already in progress");
    Err(conflict(detail))
}

/// Return a completed execution's response, or `None` if never run.
pub fn replay_cached_execution(
    row: Option<&Map<String, Value>>,
    fingerprint: &str,
    agent: bool,
) -> Result<Option<Value>, ControlPlaneError> {
    let Some(row) = row else {
        return Ok(None);
    };
    let stored = row.get("request_fingerprint").and_then(Value::as_str);
    if !agent && stored.is_none() {
        return Err(conflict(
            "execution has no request fingerprint; the prior payload \
             cannot be verified and this key will not rerun it",
        ));
    }
    if stored != Some(fingerprint) {
        return Err(conflict("idempotency key was used for a different request"));
    }
    if row.get("status").and_then(Value::as_str) != Some("completed") {
        if !agent {
            let detail = row
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or("execution is already in progress");
            return Err(conflict(detail));
        }
        return Err(conflict(
            "agent execution has no saved result (in progress, interrupted, \
             or failed); this key will not rerun it. Inspect the sandbox \
             and verify the prior run has stopped before deliberately \
             submitting a new request with a new idempotency key",
        ));
    }
    parse_response(row).map(Some)
}

fn parse_response(row: &Map<String, Value>) -> Result<Value, ControlPlaneError> {
    match row.get("response_json").and_then(Value::as_str) {
        Some(text) => serde_json::from_str(text)
            .map_err(|_| ControlPlaneError::new(500, "invalid_row", "Invalid stored response")),
        None => Ok(Value::Null),
    }
}

/// Build one agent run from an `agent_usage` row joined to its backend.
pub fn agent_run_from_row(row: &Map<String, Value>) -> Result<Value, ControlPlaneError> {
    let usage = match row.get("usage_json").and_then(Value::as_str) {
        Some(text) => serde_json::from_str::<Value>(text).map_err(|_| {
            ControlPlaneError::new(500, "invalid_row", "Invalid stored agent usage")
        })?,
        None => Value::Object(Map::new()),
    };
    let mut run = Map::new();
    run.insert(
        "execution_id".into(),
        row.get("execution_id").cloned().unwrap_or(Value::Null),
    );
    run.insert(
        "sandbox_id".into(),
        row.get("sandbox_id").cloned().unwrap_or(Value::Null),
    );
    run.insert(
        "backend".into(),
        row.get("backend").cloned().unwrap_or(Value::Null),
    );
    run.insert(
        "created_at".into(),
        row.get("created_at").cloned().unwrap_or(Value::Null),
    );
    if let Value::Object(usage) = usage {
        for (key, value) in usage {
            run.insert(key, value);
        }
    }
    Ok(Value::Object(run))
}

pub fn validate_agent_grouping(group_by: &str) -> Result<(), String> {
    match group_by {
        "sandbox" | "backend" | "day" => Ok(()),
        _ => Err("group_by must be sandbox, backend, or day".into()),
    }
}

/// Total agent usage per sandbox, backend or UTC day.
pub fn summarize_agent_runs(
    runs: &[Value],
    group_by: &str,
) -> Result<BTreeMap<String, Value>, String> {
    validate_agent_grouping(group_by)?;
    let mut totals: BTreeMap<String, Value> = BTreeMap::new();
    for run in runs {
        let key = match group_by {
            "sandbox" => run.get("sandbox_id").and_then(Value::as_str),
            "backend" => run.get("backend").and_then(Value::as_str),
            _ => run
                .get("created_at")
                .and_then(Value::as_str)
                .map(|value| &value[..value.len().min(10)]),
        }
        .unwrap_or_default()
        .to_string();
        let entry = totals
            .entry(key)
            .or_insert_with(|| Value::Object(empty_agent_summary()));
        if let Value::Object(map) = entry {
            if let Some(run) = run.as_object() {
                add_agent_usage(map, run);
            }
        }
    }
    Ok(totals)
}

/// Convenience for stores that store rows as JSON objects.
pub fn row_from_json(value: &Value) -> Option<&Map<String, Value>> {
    value.as_object()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replay_requires_the_same_fingerprint() {
        let row = json!({
            "request_fingerprint": "abc",
            "status": "completed",
            "response_json": "{\"ok\":true}",
        });
        let row = row.as_object().unwrap();
        assert_eq!(
            replay_claimed_execution(row, Some("abc")).unwrap(),
            json!({"ok": true})
        );
        let error = replay_claimed_execution(row, Some("other")).unwrap_err();
        assert_eq!(error.status, 409);
    }

    #[test]
    fn agent_replay_requires_a_saved_result() {
        let row = json!({
            "request_fingerprint": "abc",
            "status": "running",
        });
        let error = replay_cached_execution(row.as_object(), "abc", true).unwrap_err();
        assert_eq!(error.status, 409);
    }

    #[test]
    fn grouping_is_validated() {
        assert!(validate_agent_grouping("day").is_ok());
        assert!(validate_agent_grouping("week").is_err());
    }
}
