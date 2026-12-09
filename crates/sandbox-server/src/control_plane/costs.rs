//! Cost summaries and sandbox detail shaping shared by every store.
//!
//! A store supplies the stored rows; proration, grouping and the shape of the
//! result are decided here, so SQLite and PostgreSQL cannot drift apart.

use std::collections::BTreeMap;

use chrono::{DateTime, Duration, SecondsFormat, Utc};
use rust_decimal::Decimal;
use rust_decimal::prelude::ToPrimitive;
use serde_json::{Map, Value, json};

use crate::control_plane::models::{CostSummary, SandboxRecord};

/// One usage or lifecycle-ledger row, however a store reads it.
#[derive(Debug, Clone, Default)]
pub struct CostRow {
    pub sandbox_id: String,
    pub backend: String,
    pub created_at: String,
    pub quantity: String,
    pub provider_cost_usd: String,
    pub customer_cost_usd: String,
}

/// Whether `group_by` names one of the supported groupings.
pub fn validate_cost_grouping(group_by: &str) -> Option<&'static str> {
    if matches!(group_by, "sandbox" | "backend" | "day") {
        None
    } else {
        Some("group_by must be sandbox, backend, or day")
    }
}

/// Total usage and lifecycle ledger rows per sandbox, backend or day.
///
/// `rows` are legacy usage events already bounded by the query. A lifecycle
/// entry covers an interval, so only its overlap with `[start_at, end_at)` is
/// counted, with its cost prorated.
pub fn summarize_cost_rows(
    rows: &[CostRow],
    lifecycle_rows: &[CostRow],
    group_by: &str,
    start_at: Option<DateTime<Utc>>,
    end_at: Option<DateTime<Utc>>,
) -> Vec<CostSummary> {
    let mut bounded: Vec<CostRow> = Vec::with_capacity(lifecycle_rows.len());
    for source in lifecycle_rows {
        let mut row = source.clone();
        let quantity = decimal(&row.quantity);
        let created_at = parse_time(&row.created_at).unwrap_or_else(Utc::now);
        if quantity > Decimal::ZERO {
            let micros = (quantity * Decimal::from(1_000_000)).to_i64().unwrap_or(0);
            let interval_end = created_at + Duration::microseconds(micros);
            let overlap_start = match start_at {
                Some(start) => created_at.max(start),
                None => created_at,
            };
            let overlap_end = match end_at {
                Some(end) => interval_end.min(end),
                None => interval_end,
            };
            if overlap_start >= overlap_end {
                continue;
            }
            let overlap_micros = (overlap_end - overlap_start)
                .num_microseconds()
                .unwrap_or(0);
            let overlap_seconds = Decimal::from(overlap_micros) / Decimal::from(1_000_000);
            let ratio = overlap_seconds / quantity;
            row.created_at = rfc3339(&overlap_start);
            row.quantity = decimal_text(overlap_seconds);
            row.provider_cost_usd = decimal_text(decimal(&row.provider_cost_usd) * ratio);
            row.customer_cost_usd = decimal_text(decimal(&row.customer_cost_usd) * ratio);
        } else if (start_at.is_some() && created_at < start_at.unwrap())
            || (end_at.is_some() && created_at >= end_at.unwrap())
        {
            continue;
        }
        bounded.push(row);
    }

    let mut totals: BTreeMap<String, [Decimal; 3]> = BTreeMap::new();
    for row in rows.iter().chain(bounded.iter()) {
        let key = match group_by {
            "sandbox" => row.sandbox_id.clone(),
            "backend" => row.backend.clone(),
            _ => row.created_at.chars().take(10).collect(),
        };
        let values = totals.entry(key).or_insert([Decimal::ZERO; 3]);
        values[0] += decimal(&row.quantity);
        values[1] += decimal(&row.provider_cost_usd);
        values[2] += decimal(&row.customer_cost_usd);
    }
    totals
        .into_iter()
        .map(|(key, values)| CostSummary {
            key,
            runtime_seconds: decimal_text(values[0]),
            provider_cost_usd: decimal_text(values[1]),
            customer_cost_usd: decimal_text(values[2]),
        })
        .collect()
}

/// Shape a sandbox's operational history from its stored rows.
pub fn sandbox_detail_from_rows(
    sandbox: &SandboxRecord,
    attempts: &[Value],
    executions: &[Value],
    cost: Option<&Value>,
    observations: &[Value],
) -> Value {
    let attempts: Vec<Value> = attempts
        .iter()
        .map(|row| {
            let mut map = object_of(row);
            let error = decoded(map.get("error_json"));
            map.remove("error_json");
            map.insert("error".into(), error);
            Value::Object(map)
        })
        .collect();
    let executions: Vec<Value> = executions
        .iter()
        .map(|row| {
            let mut map = object_of(row);
            let response = decoded(map.get("response_json"));
            let error = decoded(map.get("error"));
            map.remove("response_json");
            map.remove("error");
            map.insert("response".into(), response);
            map.insert("error".into(), error);
            Value::Object(map)
        })
        .collect();
    let observations: Vec<Value> = observations
        .iter()
        .map(|row| {
            let mut map = object_of(row);
            let missing = truthy(map.get("missing"));
            map.insert("missing".into(), Value::Bool(missing));
            Value::Object(map)
        })
        .collect();
    json!({
        "sandbox": sandbox,
        "attempts": attempts,
        "executions": executions,
        "cost": cost.cloned(),
        "provider_observations": observations,
    })
}

fn object_of(value: &Value) -> Map<String, Value> {
    value.as_object().cloned().unwrap_or_default()
}

/// A stored JSON document, or the opaque failure the reference reports for
/// text that no longer parses.
fn decoded(value: Option<&Value>) -> Value {
    let Some(Value::String(text)) = value else {
        return Value::Null;
    };
    if text.is_empty() {
        return Value::Null;
    }
    match serde_json::from_str::<Value>(text) {
        Ok(Value::Object(map)) => Value::Object(map),
        Ok(_) => Value::Null,
        Err(_) => json!({"message": "Sandbox operation failed."}),
    }
}

fn truthy(value: Option<&Value>) -> bool {
    match value {
        Some(Value::Bool(flag)) => *flag,
        Some(Value::Number(number)) => number.as_i64().is_some_and(|value| value != 0),
        Some(Value::String(text)) => matches!(text.as_str(), "1" | "true" | "True"),
        _ => false,
    }
}

fn decimal(value: &str) -> Decimal {
    crate::control_plane::policy::decimal(value)
}

fn decimal_text(value: Decimal) -> String {
    crate::control_plane::policy::decimal_text(value)
}

fn parse_time(value: &str) -> Option<DateTime<Utc>> {
    let normalized = if value.ends_with('Z') {
        format!("{}+00:00", &value[..value.len() - 1])
    } else {
        value.to_string()
    };
    DateTime::parse_from_rfc3339(&normalized)
        .ok()
        .map(|value| value.with_timezone(&Utc))
}

fn rfc3339(value: &DateTime<Utc>) -> String {
    value.to_rfc3339_opts(SecondsFormat::Micros, false)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(created_at: &str, quantity: &str, provider: &str, customer: &str) -> CostRow {
        CostRow {
            sandbox_id: "sbx_1".into(),
            backend: "docker".into(),
            created_at: created_at.into(),
            quantity: quantity.into(),
            provider_cost_usd: provider.into(),
            customer_cost_usd: customer.into(),
        }
    }

    #[test]
    fn a_lifecycle_entry_is_prorated_to_the_requested_window() {
        let lifecycle = vec![row("2026-01-01T00:00:00+00:00", "3600", "1.00", "2.00")];
        let summary = summarize_cost_rows(
            &[],
            &lifecycle,
            "sandbox",
            Some(parse_time("2026-01-01T00:30:00+00:00").unwrap()),
            Some(parse_time("2026-01-01T01:00:00+00:00").unwrap()),
        );
        assert_eq!(summary.len(), 1);
        assert_eq!(summary[0].runtime_seconds, "1800");
        assert_eq!(summary[0].provider_cost_usd, "0.5000");
        assert_eq!(summary[0].customer_cost_usd, "1.0000");
    }

    #[test]
    fn legacy_usage_events_are_totalled_by_key() {
        let rows = vec![
            row("2026-01-01T00:00:00+00:00", "10", "0.1", "0.2"),
            row("2026-01-01T00:00:00+00:00", "20", "0.2", "0.4"),
        ];
        let summary = summarize_cost_rows(&rows, &[], "day", None, None);
        assert_eq!(summary[0].key, "2026-01-01");
        assert_eq!(summary[0].runtime_seconds, "30");
        assert_eq!(summary[0].provider_cost_usd, "0.3");
        assert_eq!(summary[0].customer_cost_usd, "0.6");
    }

    #[test]
    fn detail_hides_raw_documents_behind_decoded_fields() {
        let sandbox = SandboxRecord {
            id: "sbx_1".into(),
            organization_id: "org_1".into(),
            backend: "docker".into(),
            status: "running".into(),
            config: json!({}),
            created_at: "2026-01-01T00:00:00+00:00".into(),
            destroyed_at: None,
            error: None,
            attempt_count: 0,
            latest_error: None,
            retry_status: "not_applicable".into(),
            cleanup_status: None,
            provider_resource_id: None,
            requested_at: None,
            provisioning_at: None,
            running_at: None,
            stopping_at: None,
            terminated_at: None,
            failed_at: None,
            last_provider_observed_at: None,
            hourly_rate_usd: "0".into(),
            currency: "USD".into(),
            pricing_source: "bundled".into(),
            cost_state: "estimated".into(),
            provider_missing: false,
            creator_api_key_id: None,
            creator_api_key_name: None,
            version: 1,
            expires_at: None,
            terminated_by_api_key_id: None,
            terminated_by_api_key_name: None,
            termination_reason: None,
            last_activity_at: None,
            idle_timeout_secs: None,
            labels: Default::default(),
            provider_uid: None,
            desired_state: "running".into(),
            observed_state: None,
            incarnation_id: None,
            resource_hold: false,
        };
        let attempts = vec![json!({"attempt_number": 1, "error_json": "{\"code\":\"x\"}"})];
        let executions = vec![json!({
            "id": "exe_1",
            "response_json": "{\"exit_code\":0}",
            "error": "{\"code\":\"y\"}"
        })];
        let observations = vec![json!({"observation_id": "obs_1", "missing": 1})];
        let detail =
            sandbox_detail_from_rows(&sandbox, &attempts, &executions, None, &observations);
        assert_eq!(detail["attempts"][0]["error"]["code"], "x");
        assert!(detail["attempts"][0].get("error_json").is_none());
        assert_eq!(detail["executions"][0]["response"]["exit_code"], 0);
        assert!(detail["executions"][0].get("response_json").is_none());
        assert_eq!(detail["provider_observations"][0]["missing"], true);
        assert!(detail.get("observations").is_none());
    }
}
