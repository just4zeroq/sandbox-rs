//! Parse agent CLI output into a normalized `Usage`.

use serde_json::{Map, Value};

use crate::types::Usage;

type Record = Map<String, Value>;

fn int(value: Option<&Value>) -> i64 {
    match value {
        Some(Value::Number(n)) => {
            let v = n.as_f64().unwrap_or(0.0);
            if v.is_finite() && v > 0.0 {
                v as i64
            } else {
                0
            }
        }
        _ => 0,
    }
}

fn float(value: Option<&Value>) -> f64 {
    match value {
        Some(Value::Number(n)) => {
            let v = n.as_f64().unwrap_or(0.0);
            if v.is_finite() { v } else { 0.0 }
        }
        _ => 0.0,
    }
}

fn json_records(stdout: &str) -> Vec<Record> {
    if let Ok(Value::Object(obj)) = serde_json::from_str::<Value>(stdout.trim()) {
        return vec![obj];
    }
    if let Ok(Value::Array(items)) = serde_json::from_str::<Value>(stdout.trim()) {
        return items
            .into_iter()
            .filter_map(|v| v.as_object().cloned())
            .collect();
    }
    stdout
        .lines()
        .filter_map(|line| serde_json::from_str::<Value>(line.trim()).ok())
        .filter_map(|v| v.as_object().cloned())
        .collect()
}

fn looks_like_result(record: &Record) -> bool {
    record.get("type").and_then(Value::as_str) == Some("result")
        || record.contains_key("total_cost_usd")
        || record.contains_key("usage")
}

pub fn parse_claude_result(stdout: &str) -> Option<Record> {
    let text = stdout.trim();
    if text.is_empty() {
        return None;
    }
    match serde_json::from_str::<Value>(text) {
        Ok(Value::Object(obj)) => return Some(obj),
        Ok(Value::Array(items)) => {
            for item in items.into_iter().rev() {
                if let Value::Object(obj) = item {
                    if looks_like_result(&obj) {
                        return Some(obj);
                    }
                }
            }
            return None;
        }
        _ => {}
    }
    let mut result = None;
    for line in text.lines() {
        if let Ok(Value::Object(obj)) = serde_json::from_str::<Value>(line.trim()) {
            if looks_like_result(&obj) {
                result = Some(obj);
            }
        }
    }
    result
}

pub fn usage_from_result(record: Option<&Record>) -> Option<Usage> {
    let record = record?;
    let usage = record.get("usage").and_then(Value::as_object);
    if usage.is_none() && !record.contains_key("total_cost_usd") {
        return None;
    }
    let usage = usage.cloned().unwrap_or_default();
    Some(Usage {
        input_tokens: int(usage.get("input_tokens")),
        output_tokens: int(usage.get("output_tokens")),
        cache_read_tokens: int(usage.get("cache_read_input_tokens")),
        cache_creation_tokens: int(usage.get("cache_creation_input_tokens")),
        llm_cost_usd: float(record.get("total_cost_usd")),
        compute_cost_usd: 0.0,
    })
}

pub fn parse_claude_usage(stdout: &str) -> Option<Usage> {
    usage_from_result(parse_claude_result(stdout).as_ref())
}

fn normalized_result(text: &str, usage: Usage, events: Vec<Record>) -> Record {
    let mut record = Map::new();
    record.insert("result".into(), Value::String(text.to_string()));
    let mut usage_obj = Map::new();
    usage_obj.insert("input_tokens".into(), usage.input_tokens.into());
    usage_obj.insert("output_tokens".into(), usage.output_tokens.into());
    usage_obj.insert(
        "cache_read_input_tokens".into(),
        usage.cache_read_tokens.into(),
    );
    usage_obj.insert(
        "cache_creation_input_tokens".into(),
        usage.cache_creation_tokens.into(),
    );
    record.insert("usage".into(), Value::Object(usage_obj));
    record.insert(
        "events".into(),
        Value::Array(events.into_iter().map(Value::Object).collect()),
    );
    record
}

pub fn parse_codex_result(stdout: &str) -> Option<Record> {
    const TYPES: &[&str] = &[
        "thread.started",
        "turn.started",
        "turn.completed",
        "turn.failed",
        "item.started",
        "item.updated",
        "item.completed",
        "error",
    ];
    let events: Vec<Record> = json_records(stdout)
        .into_iter()
        .filter(|e| {
            e.get("type")
                .and_then(Value::as_str)
                .is_some_and(|t| TYPES.contains(&t))
        })
        .collect();
    if events.is_empty() {
        return None;
    }
    let mut text = String::new();
    let mut turns: Vec<(i32, Record)> = Vec::new();
    let mut turn = 0;
    let mut thread_id = None;
    for event in &events {
        match event.get("type").and_then(Value::as_str) {
            Some("thread.started") => {
                thread_id = event
                    .get("thread_id")
                    .and_then(Value::as_str)
                    .map(String::from)
            }
            Some("turn.started") => turn += 1,
            Some("item.completed") => {
                if let Some(item) = event.get("item").and_then(Value::as_object) {
                    if item.get("type").and_then(Value::as_str) == Some("agent_message") {
                        if let Some(t) = item.get("text").and_then(Value::as_str) {
                            text = t.to_string();
                        }
                    }
                }
            }
            Some("turn.completed") | Some("turn.failed") => {
                if event.get("usage").and_then(Value::as_object).is_some()
                    || event.contains_key("total_cost_usd")
                {
                    turns.retain(|(t, _)| *t != turn);
                    turns.push((turn, event.clone()));
                }
            }
            _ => {}
        }
    }
    let mut usage = Usage::default();
    for (_, event) in &turns {
        let tokens = event.get("usage").and_then(Value::as_object);
        let total_input = int(tokens.and_then(|t| t.get("input_tokens")));
        let cached = int(tokens.and_then(|t| t.get("cached_input_tokens"))).min(total_input);
        usage += Usage {
            input_tokens: total_input - cached,
            cache_read_tokens: cached,
            output_tokens: int(tokens.and_then(|t| t.get("output_tokens"))),
            llm_cost_usd: float(event.get("total_cost_usd")),
            ..Usage::default()
        };
    }
    let mut record = normalized_result(&text, usage, events);
    if turns.iter().any(|(_, e)| e.contains_key("total_cost_usd")) {
        record.insert("total_cost_usd".into(), usage.llm_cost_usd.into());
    }
    if let Some(id) = thread_id {
        record.insert("thread_id".into(), Value::String(id));
    }
    Some(record)
}

pub fn parse_grok_result(stdout: &str) -> Option<Record> {
    let events = json_records(stdout);
    if events.is_empty() {
        return None;
    }
    let mut terminal: Option<Record> = None;
    let mut spend: Option<Record> = None;
    let mut texts: Vec<String> = Vec::new();
    let mut responses: Vec<Record> = Vec::new();
    let mut recognized = false;

    for (index, event) in events.iter().enumerate() {
        let kind = event.get("type").and_then(Value::as_str);
        match kind {
            Some("end") | Some("result") | Some("error") => {
                recognized = true;
                terminal = Some(event.clone());
                if event.get("usage").and_then(Value::as_object).is_some()
                    || event.contains_key("total_cost_usd")
                {
                    spend = Some(event.clone());
                }
            }
            None if event.get("text").and_then(Value::as_str).is_some() => {
                recognized = true;
                terminal = Some(event.clone());
            }
            Some("text") => {
                if let Some(data) = event.get("data").and_then(Value::as_str) {
                    recognized = true;
                    texts.push(data.to_string());
                }
            }
            Some("usage") => {
                recognized = true;
                responses.push(event.clone());
            }
            Some("assistant") => {
                if let Some(message) = event.get("message").and_then(Value::as_object) {
                    recognized = true;
                    if event.get("parent_tool_use_id").is_none() {
                        responses.push(message.clone());
                        if let Some(content) = message.get("content").and_then(Value::as_array) {
                            texts = content
                                .iter()
                                .filter_map(|b| b.as_object())
                                .filter(|b| b.get("type").and_then(Value::as_str) == Some("text"))
                                .filter_map(|b| b.get("text").and_then(Value::as_str))
                                .map(String::from)
                                .collect();
                        }
                    }
                }
            }
            _ => {
                let _ = index;
            }
        }
    }
    if !recognized {
        return None;
    }
    let mut usage = Usage::default();
    if let Some(spend) = &spend {
        usage += usage_from_result(Some(spend)).unwrap_or_default();
    } else {
        for response in &responses {
            usage += usage_from_result(Some(response)).unwrap_or_default();
        }
    }
    let terminal = terminal.unwrap_or_default();
    let text = terminal
        .get("result")
        .or_else(|| terminal.get("text"))
        .and_then(Value::as_str)
        .map(String::from)
        .unwrap_or_else(|| texts.concat());
    let mut record = terminal;
    record.extend(normalized_result(&text, usage, events));
    record.remove("total_cost_usd");
    let has_incomplete = [&spend, &Some(record.clone())]
        .into_iter()
        .flatten()
        .any(|source| {
            source.get("cost_is_partial").and_then(Value::as_bool) == Some(true)
                || source.get("usage_is_incomplete").and_then(Value::as_bool) == Some(true)
        });
    if let Some(spend) = spend {
        if spend.contains_key("total_cost_usd") && !has_incomplete {
            record.insert("total_cost_usd".into(), usage.llm_cost_usd.into());
        }
    }
    Some(record)
}

pub fn parse_antigravity_result(stdout: &str) -> Option<Record> {
    let mut events = Vec::new();
    let mut terminal: Option<Record> = None;
    let mut steps: Vec<(String, Record)> = Vec::new();
    let mut answers: Vec<(String, String)> = Vec::new();

    for (index, event) in json_records(stdout).into_iter().enumerate() {
        let kind = event.get("event").and_then(Value::as_str);
        let payload = kind.and_then(|k| event.get(k)).and_then(Value::as_object);
        if kind.is_none() && event.get("status").and_then(Value::as_str).is_some() {
            terminal = Some(event.clone());
        } else if kind == Some("result") {
            if let Some(payload) = payload {
                terminal = Some(payload.clone());
            }
        } else if kind == Some("step_update") {
            if let Some(payload) = payload {
                let key = payload
                    .get("step_index")
                    .and_then(Value::as_i64)
                    .map(|i| i.to_string())
                    .unwrap_or_else(|| index.to_string());
                if let Some(tokens) = payload.get("usage").and_then(Value::as_object) {
                    steps.retain(|(k, _)| k != &key);
                    steps.push((key.clone(), tokens.clone()));
                }
                if payload.get("step_type").and_then(Value::as_str) == Some("agent_response") {
                    if let Some(delta) = payload.get("text_delta").and_then(Value::as_str) {
                        answers.push((key.clone(), delta.to_string()));
                    }
                }
            }
        } else if !(kind == Some("init") && payload.is_some()) {
            continue;
        }
        events.push(event);
    }
    if events.is_empty() {
        return None;
    }
    let reports = if let Some(t) = &terminal {
        t.get("usage")
            .and_then(Value::as_object)
            .cloned()
            .map(|v| vec![v])
    } else {
        None
    }
    .unwrap_or_else(|| steps.into_iter().map(|(_, v)| v).collect());

    let mut usage = Usage::default();
    for tokens in reports {
        usage += Usage {
            input_tokens: int(tokens.get("input_tokens")),
            output_tokens: int(tokens.get("output_tokens")),
            cache_read_tokens: int(tokens.get("cache_read_tokens")),
            ..Usage::default()
        };
    }
    let mut record = terminal.unwrap_or_default();
    let text = record
        .get("response")
        .and_then(Value::as_str)
        .map(String::from)
        .unwrap_or_else(|| answers.last().map(|(_, s)| s.clone()).unwrap_or_default());
    record.extend(normalized_result(&text, usage, events));
    record.remove("total_cost_usd");
    Some(record)
}

pub fn parse_opencode_result(stdout: &str) -> Option<Record> {
    const TYPES: &[&str] = &[
        "step_start",
        "step_finish",
        "text",
        "tool_use",
        "reasoning",
        "error",
    ];
    let mut events = Vec::new();
    let mut parts: Vec<(String, usize, Record)> = Vec::new();
    for line in stdout.lines() {
        let Ok(Value::Object(event)) = serde_json::from_str::<Value>(line.trim()) else {
            continue;
        };
        let _kind = match event.get("type").and_then(Value::as_str) {
            Some(k) if TYPES.contains(&k) => k.to_string(),
            _ => continue,
        };
        let index = events.len();
        if let Some(part) = event.get("part").and_then(Value::as_object) {
            let key = part
                .get("id")
                .and_then(Value::as_str)
                .map(String::from)
                .unwrap_or_default();
            parts.retain(|(k, _, _)| !(k == &key));
            parts.push((key, index, part.clone()));
        }
        events.push(event);
    }
    if events.is_empty() {
        return None;
    }
    let mut usage = Usage::default();
    let mut texts = Vec::new();
    for (key, index, part) in &parts {
        let kind = events
            .get(*index)
            .and_then(|e| e.get("type"))
            .and_then(Value::as_str)
            .unwrap_or(key);
        if kind == "text" {
            if let Some(t) = part.get("text").and_then(Value::as_str) {
                texts.push(t.to_string());
            }
        }
        if kind != "step_finish" {
            continue;
        }
        let tokens = part.get("tokens").and_then(Value::as_object);
        let cache = tokens
            .and_then(|t| t.get("cache"))
            .and_then(Value::as_object);
        usage += Usage {
            input_tokens: int(tokens.and_then(|t| t.get("input"))),
            output_tokens: int(tokens.and_then(|t| t.get("output")))
                + int(tokens.and_then(|t| t.get("reasoning"))),
            cache_read_tokens: int(cache.and_then(|c| c.get("read"))),
            cache_creation_tokens: int(cache.and_then(|c| c.get("write"))),
            llm_cost_usd: float(part.get("cost")),
            ..Usage::default()
        };
    }
    let mut record = Map::new();
    record.insert("result".into(), Value::String(texts.join("\n\n")));
    record.insert("total_cost_usd".into(), usage.llm_cost_usd.into());
    record.extend(normalized_result(&texts.join("\n\n"), usage, events));
    Some(record)
}

pub fn result_text(record: Option<&Record>) -> Option<String> {
    record
        .and_then(|r| r.get("result"))
        .and_then(Value::as_str)
        .map(String::from)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn claude_usage() {
        let stdout = r#"{"type":"result","result":"hi","usage":{"input_tokens":10,"output_tokens":5,"cache_read_input_tokens":2},"total_cost_usd":0.01}"#;
        let record = parse_claude_result(stdout).unwrap();
        let usage = usage_from_result(Some(&record)).unwrap();
        assert_eq!(usage.input_tokens, 10);
        assert_eq!(usage.cache_read_tokens, 2);
        assert_eq!(usage.total_tokens(), 17);
        assert_eq!(result_text(Some(&record)).as_deref(), Some("hi"));
    }

    #[test]
    fn codex_splits_cached_input() {
        let stdout = "{\"type\":\"thread.started\",\"thread_id\":\"t\"}\n{\"type\":\"turn.started\"}\n{\"type\":\"turn.completed\",\"usage\":{\"input_tokens\":100,\"cached_input_tokens\":30,\"output_tokens\":20}}";
        let record = parse_codex_result(stdout).unwrap();
        assert_eq!(record.get("thread_id").unwrap(), "t");
        let usage = usage_from_result(Some(&record)).unwrap();
        assert_eq!(usage.input_tokens, 70);
        assert_eq!(usage.cache_read_tokens, 30);
        assert_eq!(usage.output_tokens, 20);
    }
}
