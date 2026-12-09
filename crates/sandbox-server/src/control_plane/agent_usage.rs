//! Persistable agent usage and explicitly labeled Codex API-cost estimates.
//!
//! Antigravity CLI reports tokens but no dollar cost, so its runs record
//! token usage with an unavailable cost.

use std::collections::BTreeMap;

use sandbox::types::{AgentRunResult, Usage};
use serde_json::{Map, Value, json};

/// Standard, short-context API rates, USD per million tokens. This is a dated
/// baseline estimate, not a subscription charge or an invoice.
pub const PRICE_SOURCE: &str = "https://developers.openai.com/api/docs/pricing";
pub const PRICE_AS_OF: &str = "2026-11-07";
pub const TOKEN_FIELDS: &[&str] = &[
    "input_tokens",
    "output_tokens",
    "cache_read_tokens",
    "cache_creation_tokens",
];

pub fn codex_rates() -> BTreeMap<&'static str, (&'static str, &'static str, &'static str)> {
    BTreeMap::from([
        ("gpt-5.3-codex", ("1.75", "0.175", "14")),
        ("gpt-6-astra", ("10", "1", "50")),
        ("gpt-6.1-sol", ("2", "0.10", "10")),
        ("gpt-6.1-terra", ("1", "0.05", "5")),
        ("gpt-6-luna", ("0.10", "0.01", "0.50")),
    ])
}

/// Return an additive summary that distinguishes unknown from zero.
pub fn empty_agent_summary() -> Map<String, Value> {
    let mut map = Map::new();
    for field in TOKEN_FIELDS {
        map.insert((*field).into(), Value::from(0));
    }
    map.insert("total_tokens".into(), Value::from(0));
    map.insert("runs".into(), Value::from(0));
    map.insert("unknown_usage_runs".into(), Value::from(0));
    map.insert("incomplete_usage_runs".into(), Value::from(0));
    map.insert("reported_cost_usd".into(), Value::from("0"));
    map.insert("estimated_cost_usd".into(), Value::from("0"));
    map.insert("reported_cost_runs".into(), Value::from(0));
    map.insert("estimated_cost_runs".into(), Value::from(0));
    map.insert("unknown_cost_runs".into(), Value::from(0));
    map
}

fn int_field(map: &Map<String, Value>, key: &str) -> i64 {
    map.get(key).and_then(Value::as_i64).unwrap_or(0)
}

fn decimal_string(map: &Map<String, Value>, key: &str) -> f64 {
    map.get(key)
        .and_then(Value::as_str)
        .and_then(|value| value.parse::<f64>().ok())
        .unwrap_or(0.0)
}

/// Accumulate one persisted run without combining reported and estimates.
pub fn add_agent_usage(summary: &mut Map<String, Value>, usage: &Map<String, Value>) {
    *summary.get_mut("runs").unwrap() = Value::from(int_field(summary, "runs") + 1);
    for field in TOKEN_FIELDS.iter().copied().chain(["total_tokens"]) {
        let value = int_field(summary, field) + int_field(usage, field);
        summary.insert(field.into(), Value::from(value));
    }
    let unknown_usage = int_field(summary, "unknown_usage_runs")
        + i64::from(
            !usage
                .get("tokens_known")
                .and_then(Value::as_bool)
                .unwrap_or(false),
        );
    summary.insert("unknown_usage_runs".into(), Value::from(unknown_usage));
    let incomplete = int_field(summary, "incomplete_usage_runs")
        + i64::from(
            usage
                .get("usage_is_incomplete")
                .and_then(Value::as_bool)
                .unwrap_or(false),
        );
    summary.insert("incomplete_usage_runs".into(), Value::from(incomplete));
    let state = usage
        .get("cost_state")
        .and_then(Value::as_str)
        .unwrap_or_default();
    if state == "reported" || state == "estimated" {
        let field = format!("{state}_cost_usd");
        let total = decimal_string(summary, &field) + decimal_string(usage, "cost_usd");
        summary.insert(field, Value::from(format_decimal(total)));
        let runs_field = format!("{state}_cost_runs");
        let runs = int_field(summary, &runs_field) + 1;
        summary.insert(runs_field, Value::from(runs));
    } else {
        let unknown = int_field(summary, "unknown_cost_runs") + 1;
        summary.insert("unknown_cost_runs".into(), Value::from(unknown));
    }
}

/// `str(Decimal(...))`: plain decimal text without an exponent.
fn format_decimal(value: f64) -> String {
    if value == 0.0 {
        return "0".into();
    }
    let text = format!("{value:.12}");
    let trimmed = text.trim_end_matches('0').trim_end_matches('.');
    trimmed.to_string()
}

fn valid_number(value: &Value) -> bool {
    value
        .as_f64()
        .is_some_and(|number| number.is_finite() && number >= 0.0)
}

fn token_block(value: Option<&Value>, opencode: bool) -> bool {
    let Some(obj) = value.and_then(Value::as_object) else {
        return false;
    };
    let fields = if opencode {
        ["input", "output"]
    } else {
        ["input_tokens", "output_tokens"]
    };
    fields
        .iter()
        .all(|field| valid_number(obj.get(*field).unwrap_or(&Value::Null)))
}

fn has_tokens(record: &Map<String, Value>, harness: &str) -> bool {
    let events: Vec<Value> = match record.get("events") {
        Some(Value::Array(items)) => items.clone(),
        _ => vec![Value::Object(record.clone())],
    };
    let events: Vec<Value> = if harness == "antigravity" {
        events
            .into_iter()
            .map(|event| {
                let Some(obj) = event.as_object() else {
                    return event;
                };
                match obj.get("event").and_then(Value::as_str) {
                    Some(name) => obj.get(name).cloned().unwrap_or(event),
                    None => event,
                }
            })
            .collect()
    } else {
        events
    };
    for event in &events {
        let Some(obj) = event.as_object() else {
            continue;
        };
        if harness == "opencode" {
            if obj.get("type").and_then(Value::as_str) == Some("step_finish") {
                if let Some(part) = obj.get("part").and_then(Value::as_object) {
                    if token_block(part.get("tokens"), true) {
                        return true;
                    }
                }
            }
        } else if token_block(obj.get("usage"), false) {
            return true;
        } else if let Some(message) = obj.get("message").and_then(Value::as_object) {
            if token_block(message.get("usage"), false) {
                return true;
            }
        }
    }
    false
}

/// Describe reported spend, or estimate Codex from an explicit priced model.
pub fn agent_usage_record(
    result: &AgentRunResult,
    harness: &str,
    model: Option<&str>,
    extra_args: Option<&[String]>,
) -> Map<String, Value> {
    let raw = result.raw.clone().unwrap_or_else(|| json!({}));
    let raw_obj = raw.as_object().cloned().unwrap_or_default();
    let events: Vec<Value> = match raw.get("events") {
        Some(Value::Array(items)) => items.clone().into_iter().filter(Value::is_object).collect(),
        _ => Vec::new(),
    };
    let mut sources: Vec<Map<String, Value>> = vec![raw_obj.clone()];
    for event in &events {
        if let Some(obj) = event.as_object() {
            sources.push(obj.clone());
        }
    }
    let mut incomplete = sources
        .iter()
        .any(|source| source.get("usage_is_incomplete").and_then(Value::as_bool) == Some(true));
    if harness == "opencode" {
        incomplete = incomplete
            || result.exit_code != 0
            || events
                .iter()
                .any(|event| event.get("type").and_then(Value::as_str) == Some("error"));
    } else if harness == "antigravity" && !events.is_empty() {
        let finals: Vec<&Value> = events
            .iter()
            .filter(|event| {
                let obj = event.as_object();
                obj.is_some_and(|obj| {
                    (obj.get("event").is_none() && obj.get("status").is_some_and(Value::is_string))
                        || (obj.get("event").and_then(Value::as_str) == Some("result")
                            && obj.get("result").is_some_and(Value::is_object))
                })
            })
            .collect();
        let final_value = finals
            .last()
            .map(|event| match event.get("event") {
                None => (*event).clone(),
                Some(_) => event.get("result").cloned().unwrap_or(Value::Null),
            })
            .unwrap_or(Value::Null);
        let status = final_value.get("status").and_then(Value::as_str);
        let finished = final_value
            .get("finished_reason")
            .map(|value| !value.is_null())
            .unwrap_or(false);
        incomplete = incomplete || status != Some("SUCCESS") || finished;
    }
    let partial_cost = sources
        .iter()
        .any(|source| source.get("cost_is_partial").and_then(Value::as_bool) == Some(true));
    let known = has_tokens(&raw_obj, harness);
    if !events.is_empty() && known {
        if harness == "codex" {
            let boundaries: Vec<&str> = events
                .iter()
                .filter_map(|event| event.get("type").and_then(Value::as_str))
                .filter(|kind| matches!(*kind, "turn.started" | "turn.completed" | "turn.failed"))
                .collect();
            incomplete =
                incomplete || boundaries.is_empty() || boundaries.last() != Some(&"turn.completed");
        } else if harness == "grok" {
            let terminal = events.iter().any(|event| {
                matches!(
                    event.get("type").and_then(Value::as_str),
                    Some("end") | Some("result") | Some("error")
                ) || event.get("text").is_some()
            });
            incomplete = incomplete || !terminal;
        }
    }
    let mut record = Map::new();
    record.insert("harness".into(), Value::from(harness));
    record.insert(
        "model".into(),
        model.map(Value::from).unwrap_or(Value::Null),
    );
    for field in TOKEN_FIELDS {
        let value = match *field {
            "input_tokens" => result.usage.input_tokens,
            "output_tokens" => result.usage.output_tokens,
            "cache_read_tokens" => result.usage.cache_read_tokens,
            _ => result.usage.cache_creation_tokens,
        };
        record.insert((*field).into(), Value::from(value));
    }
    record.insert(
        "total_tokens".into(),
        Value::from(result.usage.total_tokens()),
    );
    record.insert("tokens_known".into(), Value::Bool(known));
    record.insert("usage_is_incomplete".into(), Value::Bool(incomplete));
    record.insert("cost_usd".into(), Value::Null);
    record.insert("cost_state".into(), Value::from("unavailable"));
    record.insert(
        "cost_reason".into(),
        Value::from("The CLI did not report a complete dollar cost."),
    );
    record.insert("pricing_source".into(), Value::Null);
    record.insert("pricing_as_of".into(), Value::Null);
    record.insert("rates_per_million".into(), Value::Null);

    let cost = raw.get("total_cost_usd").cloned().unwrap_or(Value::Null);
    let mut reported = valid_number(&cost);
    if !events.is_empty() && (harness == "grok" || harness == "codex") {
        let costs: Vec<&Value> = events
            .iter()
            .filter_map(|event| event.get("total_cost_usd"))
            .collect();
        reported = reported && !costs.is_empty() && costs.iter().all(|value| valid_number(value));
    }
    if harness == "opencode" {
        let steps: Vec<&Value> = events
            .iter()
            .filter(|event| event.get("type").and_then(Value::as_str) == Some("step_finish"))
            .filter_map(|event| event.get("part"))
            .collect();
        reported = !steps.is_empty()
            && steps.iter().all(|part| {
                part.as_object()
                    .and_then(|obj| obj.get("cost"))
                    .is_some_and(valid_number)
            });
    }
    if reported && !incomplete && !partial_cost {
        record.insert(
            "cost_usd".into(),
            Value::from(cost.as_f64().unwrap_or(0.0).to_string()),
        );
        record.insert("cost_state".into(), Value::from("reported"));
        record.insert("cost_reason".into(), Value::Null);
        return record;
    }
    if harness != "codex" {
        return record;
    }
    let overrides = [
        "--model",
        "-m",
        "--config",
        "-c",
        "--profile",
        "-p",
        "--oss",
        "--local-provider",
    ];
    if extra_args.unwrap_or_default().iter().any(|arg| {
        let head = arg.split('=').next().unwrap_or(arg);
        overrides.contains(&head)
            || (arg.starts_with("-m") || arg.starts_with("-c") || arg.starts_with("-p"))
                && !arg.starts_with("--")
    }) {
        record.insert(
            "cost_reason".into(),
            Value::from("CLI model/provider overrides prevent a reliable estimate."),
        );
        return record;
    }
    let rates = codex_rates();
    let Some((input_rate, cache_rate, output_rate)) = model.and_then(|m| rates.get(m).copied())
    else {
        record.insert(
            "cost_reason".into(),
            Value::from("Pass an explicit model with a published rate to estimate Codex cost."),
        );
        return record;
    };
    if !known || incomplete || result.usage.cache_creation_tokens != 0 {
        record.insert(
            "cost_reason".into(),
            Value::from("Complete, priceable token usage was not reported."),
        );
        return record;
    }
    let input_rate: f64 = input_rate.parse().unwrap_or(0.0);
    let cache_rate: f64 = cache_rate.parse().unwrap_or(0.0);
    let output_rate: f64 = output_rate.parse().unwrap_or(0.0);
    let estimate = (result.usage.input_tokens as f64 * input_rate
        + result.usage.cache_read_tokens as f64 * cache_rate
        + result.usage.output_tokens as f64 * output_rate)
        / 1_000_000.0;
    record.insert("cost_usd".into(), Value::from(format_decimal(estimate)));
    record.insert("cost_state".into(), Value::from("estimated"));
    record.insert(
        "cost_reason".into(),
        Value::from(
            "Standard short-context API-rate estimate; excludes fast/long-context premiums, tools, regional charges, and subscription billing.",
        ),
    );
    record.insert("pricing_source".into(), Value::from(PRICE_SOURCE));
    record.insert("pricing_as_of".into(), Value::from(PRICE_AS_OF));
    record.insert(
        "rates_per_million".into(),
        json!({
            "input": format_decimal(input_rate),
            "cached_input": format_decimal(cache_rate),
            "output": format_decimal(output_rate),
        }),
    );
    record
}

// -- Legacy SDK helpers -------------------------------------------------------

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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn summary_distinguishes_unknown_from_zero() {
        let mut summary = empty_agent_summary();
        let usage = json!({
            "input_tokens": 10, "output_tokens": 5, "cache_read_tokens": 2,
            "cache_creation_tokens": 0, "total_tokens": 17,
            "tokens_known": false, "usage_is_incomplete": true,
            "cost_state": "unavailable", "cost_usd": null,
        });
        add_agent_usage(&mut summary, usage.as_object().unwrap());
        assert_eq!(summary["runs"], 1);
        assert_eq!(summary["unknown_usage_runs"], 1);
        assert_eq!(summary["unknown_cost_runs"], 1);
    }
}
