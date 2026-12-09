//! Bounded, best-effort resource sampling independent of lifecycle supervision.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use futures::future::BoxFuture;
use serde_json::{Map, Value, json};
use tokio::sync::Mutex;
use tokio::task::JoinHandle;

use crate::control_plane::models::SandboxRecord;

pub const STALE_SECONDS: i64 = 45;

/// Candidate runtimes the monitor may probe.
#[async_trait]
pub trait ResourceSampler: Send + Sync {
    async fn resource_usage(&self) -> Value;
}

pub type TargetList = Arc<
    dyn Fn() -> BoxFuture<'static, Vec<(SandboxRecord, Arc<dyn ResourceSampler>)>>
        + Send
        + Sync,
>;
pub type SampleSink = Arc<dyn Fn(String, String, Value) -> BoxFuture<'static, ()> + Send + Sync>;
pub type Clock = Arc<dyn Fn() -> chrono::DateTime<chrono::Utc> + Send + Sync>;

/// Validate untrusted provider telemetry before persistence or charting.
pub fn number(value: Option<&Value>, maximum: Option<f64>) -> Option<f64> {
    let value = value?.as_f64()?;
    if !value.is_finite() || value < 0.0 {
        return None;
    }
    if let Some(maximum) = maximum
        && value > maximum
    {
        return None;
    }
    Some(value)
}

fn number_at(raw: &Map<String, Value>, key: &str, maximum: Option<f64>) -> Option<f64> {
    number(raw.get(key), maximum)
}

/// Convert cumulative CPU counters into percent of effective CPU capacity.
pub fn normalize(raw: &Value, previous: Option<&Value>) -> Value {
    let empty = Map::new();
    let raw = raw.as_object().unwrap_or(&empty);
    let mut cpu: Option<f64> = None;
    let capacity = number_at(raw, "cpu_capacity", Some(65536.0));
    let mut elapsed: Option<f64> = None;
    if let Some(previous) = previous.and_then(Value::as_object)
        && let (Some(counter_id), Some(previous_counter_id)) =
            (raw.get("counter_id"), previous.get("counter_id"))
        && counter_id == previous_counter_id
        && capacity == number_at(previous, "cpu_capacity", Some(65536.0))
    {
        let current = number_at(raw, "cpu_seconds", None);
        let before = number_at(previous, "cpu_seconds", None);
        let timestamp = number_at(raw, "monotonic_seconds", None);
        let prior_time = number_at(previous, "monotonic_seconds", None);
        if let (Some(current), Some(before), Some(timestamp), Some(prior_time), Some(capacity)) =
            (current, before, timestamp, prior_time, capacity)
        {
            let window = timestamp - prior_time;
            if window > 0.0 && window <= 60.0 && current >= before {
                elapsed = Some(window);
                cpu = Some(((current - before) / window / capacity * 100.0).min(100.0));
            }
        }
    }

    let mut gpus: Vec<Value> = Vec::new();
    let mut seen: BTreeSet<String> = BTreeSet::new();
    if let Some(items) = raw.get("gpus").and_then(Value::as_array) {
        for gpu in items.iter().take(16) {
            let Some(gpu) = gpu.as_object() else {
                continue;
            };
            let Some(id) = gpu.get("id").and_then(Value::as_str) else {
                continue;
            };
            let identity: String = id.chars().take(100).collect();
            if !seen.insert(identity.clone()) {
                continue;
            }
            let name: String = match gpu.get("name") {
                Some(Value::String(text)) => text.chars().take(100).collect(),
                Some(other) if other.is_number() || other.is_boolean() => {
                    other.to_string().chars().take(100).collect()
                }
                Some(Value::Null) | None => "GPU".to_string(),
                Some(other) => other.to_string().chars().take(100).collect(),
            };
            gpus.push(json!({
                "id": identity,
                "name": name,
                "utilization_percent": number_at(gpu, "utilization_percent", Some(100.0)),
                "memory_used_bytes": number_at(gpu, "memory_used_bytes", Some(1_152_921_504_606_846_976.0)),
                "memory_total_bytes": number_at(gpu, "memory_total_bytes", Some(1_152_921_504_606_846_976.0)),
            }));
        }
    }

    let memory = number_at(raw, "memory_used_bytes", Some(1_152_921_504_606_846_976.0));
    let available = cpu.is_some()
        || memory.is_some()
        || gpus.iter().any(|gpu| {
            gpu.get("utilization_percent")
                .map(|value| !value.is_null())
                .unwrap_or(false)
                || gpu
                    .get("memory_used_bytes")
                    .map(|value| !value.is_null())
                    .unwrap_or(false)
        });
    let status = if cpu.is_some() && memory.is_some() {
        "available"
    } else if available {
        "partial"
    } else {
        "unavailable"
    };
    let message = if available {
        "CPU needs two consecutive samples; missing counters or devices are unavailable."
    } else {
        "Resource counters are unavailable for this runtime or image."
    };
    json!({
        "cpu_percent": cpu,
        "cpu_capacity_cores": capacity,
        "cpu_window_seconds": if cpu.is_some() { elapsed } else { None },
        "memory_used_bytes": memory,
        "memory_limit_bytes": number_at(raw, "memory_limit_bytes", Some(1_152_921_504_606_846_976.0)),
        "gpus": gpus,
        "status": status,
        "message": message,
    })
}

fn monotonic() -> f64 {
    static EPOCH: OnceLock<Instant> = OnceLock::new();
    EPOCH.get_or_init(Instant::now).elapsed().as_secs_f64()
}

struct ProbeJob {
    started: f64,
    expired: bool,
    record: SandboxRecord,
}

/// Limit probes to four workers, never overlapping one sandbox.
///
/// Slow calls become unavailable after ten seconds. A timed-out worker retains
/// its slot until it returns, preventing unbounded tasks or overlapping execs.
/// Neither HTTP reads nor the lifecycle watchdog wait on these provider calls.
pub struct ResourceMonitor {
    targets: TargetList,
    save: SampleSink,
    now: Clock,
    interval: f64,
    inner: Arc<Mutex<MonitorState>>,
    stop: Arc<tokio::sync::Notify>,
    task: Mutex<Option<JoinHandle<()>>>,
}

#[derive(Default)]
struct MonitorState {
    stopped: bool,
    active: BTreeMap<String, ProbeJob>,
    last: BTreeMap<String, f64>,
    previous: BTreeMap<String, Value>,
    cached_targets: Vec<(SandboxRecord, Arc<dyn ResourceSampler>)>,
    targets_checked_at: Option<f64>,
}

impl ResourceMonitor {
    pub fn new(targets: TargetList, save: SampleSink, now: Clock, interval: f64) -> Self {
        Self {
            targets,
            save,
            now,
            interval,
            inner: Arc::new(Mutex::new(MonitorState::default())),
            stop: Arc::new(tokio::sync::Notify::new()),
            task: Mutex::new(None),
        }
    }

    pub async fn start(&self) {
        if self.interval <= 0.0 {
            return;
        }
        let mut task = self.task.lock().await;
        if task.as_ref().is_some_and(|handle| !handle.is_finished()) {
            return;
        }
        {
            let mut state = self.inner.lock().await;
            state.stopped = false;
            state.targets_checked_at = None;
            state.active.clear();
            state.last.clear();
            state.previous.clear();
        }
        let inner = Arc::clone(&self.inner);
        let stop = Arc::clone(&self.stop);
        let targets = Arc::clone(&self.targets);
        let save = Arc::clone(&self.save);
        let now = Arc::clone(&self.now);
        let interval = self.interval;
        *task = Some(tokio::spawn(async move {
            loop {
                {
                    let state = inner.lock().await;
                    if state.stopped {
                        break;
                    }
                }
                tick(&inner, &targets, &save, &now, interval).await;
                tokio::select! {
                    _ = stop.notified() => break,
                    _ = tokio::time::sleep(Duration::from_secs(1)) => {}
                }
            }
        }));
    }

    pub async fn stop(&self) {
        self.stop.notify_waiters();
        {
            let mut state = self.inner.lock().await;
            state.stopped = true;
        }
        if let Some(handle) = self.task.lock().await.take() {
            let _ = tokio::time::timeout(Duration::from_secs(2), handle).await;
        }
    }
}

async fn tick(
    inner: &Arc<Mutex<MonitorState>>,
    targets: &TargetList,
    save: &SampleSink,
    now: &Clock,
    interval: f64,
) {
    let mut due: Vec<(SandboxRecord, Arc<dyn ResourceSampler>)> = Vec::new();
    let mut expired_records: Vec<SandboxRecord> = Vec::new();
    {
        let mut state = inner.lock().await;
        if state.stopped {
            return;
        }
        let current = monotonic();
        let needs_discovery = match state.targets_checked_at {
            None => true,
            Some(checked) => current - checked >= interval,
        };
        if needs_discovery {
            state.cached_targets = targets().await;
            state.targets_checked_at = Some(current);
        }
        let ids: BTreeSet<String> = state
            .cached_targets
            .iter()
            .map(|(record, _)| record.id.clone())
            .collect();
        state.last.retain(|key, _| ids.contains(key));
        state.previous.retain(|key, _| ids.contains(key));

        let mutable_ids: Vec<String> = state.active.keys().cloned().collect();
        for sandbox_id in mutable_ids {
            let should_expire = state
                .active
                .get(&sandbox_id)
                .is_some_and(|job| current - job.started >= 10.0 && !job.expired);
            if should_expire {
                let record = {
                    let job = state.active.get_mut(&sandbox_id).expect("active job");
                    job.expired = true;
                    job.record.clone()
                };
                state.previous.remove(&sandbox_id);
                expired_records.push(record);
            }
        }

        let mut sorted: Vec<(SandboxRecord, Arc<dyn ResourceSampler>)> = state
            .cached_targets
            .iter()
            .map(|(record, runtime)| (record.clone(), Arc::clone(runtime)))
            .collect();
        sorted.sort_by(|a, b| {
            let left = state.last.get(&a.0.id).copied().unwrap_or(0.0);
            let right = state.last.get(&b.0.id).copied().unwrap_or(0.0);
            left.partial_cmp(&right)
                .unwrap_or(std::cmp::Ordering::Equal)
        });
        for (record, runtime) in sorted {
            if state.active.len() >= 4 {
                break;
            }
            if state.active.contains_key(&record.id)
                || current - state.last.get(&record.id).copied().unwrap_or(-interval) < interval
            {
                continue;
            }
            state.last.insert(record.id.clone(), current);
            state.active.insert(
                record.id.clone(),
                ProbeJob {
                    started: current,
                    expired: false,
                    record: record.clone(),
                },
            );
            due.push((record.clone(), runtime));
        }
    }

    for record in expired_records {
        let mut sample = normalize(&json!({}), None);
        if let Some(map) = sample.as_object_mut() {
            map.insert(
                "message".into(),
                json!("Resource probe timed out; waiting for the provider call to finish."),
            );
            map.insert("collected_at".into(), json!(iso_now(now)));
        }
        save(record.organization_id.clone(), record.id.clone(), sample).await;
    }

    for (record, runtime) in due {
        let inner = Arc::clone(inner);
        let save = Arc::clone(save);
        let now = Arc::clone(now);
        tokio::spawn(async move {
            probe(inner, save, now, record, runtime).await;
        });
    }
}

fn iso_now(now: &Clock) -> String {
    now().to_rfc3339_opts(chrono::SecondsFormat::Micros, false)
}

async fn probe(
    inner: Arc<Mutex<MonitorState>>,
    save: SampleSink,
    now: Clock,
    record: SandboxRecord,
    runtime: Arc<dyn ResourceSampler>,
) {
    let raw = runtime.resource_usage().await;
    let raw = if raw.is_object() { raw } else { json!({}) };

    let mut sample: Option<Value> = None;
    {
        let mut state = inner.lock().await;
        let skip = state.stopped
            || state
                .active
                .get(&record.id)
                .is_none_or(|job| job.expired || monotonic() - job.started >= 10.0);
        if !skip {
            let previous = state.previous.get(&record.id).cloned();
            sample = Some(normalize(&raw, previous.as_ref()));
            state.previous.insert(record.id.clone(), raw.clone());
        }
    }

    if let Some(mut sample) = sample {
        if let Some(map) = sample.as_object_mut() {
            map.insert("collected_at".into(), json!(iso_now(&now)));
        }
        save(record.organization_id.clone(), record.id.clone(), sample).await;
    }

    let mut state = inner.lock().await;
    state.active.remove(&record.id);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn number_rejects_bools_negatives_and_overflow() {
        assert_eq!(number(Some(&json!(true)), None), None);
        assert_eq!(number(Some(&json!(-1)), None), None);
        assert_eq!(number(Some(&json!(5)), Some(4.0)), None);
        assert_eq!(number(Some(&json!(5)), Some(5.0)), Some(5.0));
        assert_eq!(number(Some(&json!("5")), None), None);
    }

    #[test]
    fn unavailable_without_counters() {
        let sample = normalize(&json!({}), None);
        assert_eq!(sample["status"], "unavailable");
        assert!(sample["cpu_percent"].is_null());
        assert_eq!(sample["gpus"], json!([]));
    }

    #[test]
    fn cpu_percent_needs_two_samples() {
        let previous = json!({"counter_id": "c1", "cpu_capacity": 4, "cpu_seconds": 100.0, "monotonic_seconds": 10.0});
        let raw = json!({"counter_id": "c1", "cpu_capacity": 4, "cpu_seconds": 106.0, "monotonic_seconds": 12.0});
        let sample = normalize(&raw, Some(&previous));
        assert_eq!(sample["cpu_percent"], json!(75.0));
        assert_eq!(sample["cpu_window_seconds"], json!(2.0));
        assert_eq!(sample["status"], "partial");
    }

    #[test]
    fn gpus_are_deduped_and_bounded() {
        let raw = json!({"gpus": [
            {"id": "gpu-1", "name": "H100", "utilization_percent": 50},
            {"id": "gpu-1", "name": "dup"},
            {"id": 5},
            {"id": "gpu-2", "utilization_percent": 150}
        ]});
        let sample = normalize(&raw, None);
        let gpus = sample["gpus"].as_array().unwrap();
        assert_eq!(gpus.len(), 2);
        assert_eq!(gpus[0]["name"], json!("H100"));
        assert!(gpus[1]["utilization_percent"].is_null());
        assert_eq!(sample["status"], "partial");
    }
}
