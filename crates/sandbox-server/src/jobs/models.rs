//! Durable hosted-job values.

use std::collections::BTreeMap;

use sandbox::types::JobState;
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const DEFAULT_LOG_TAIL: i32 = 1000;
pub const MAX_LOG_TAIL: i32 = 1000;
pub const MAX_LOG_BYTES: usize = 1024 * 1024;
pub const DEFAULT_LIST_LIMIT: i32 = 50;
pub const MAX_LIST_LIMIT: i32 = 200;
pub const MAX_TASK_FAILURES: usize = 20;

pub const COMMON_RESERVED_OPTIONS: &[&str] = &[
    "credentials",
    "binding",
    "binding_id",
    "binding_version",
    "account",
    "job_id",
    "job_id_prefix",
];
pub const DEFAULT_RESERVED_OPTIONS: &[&str] = &["project", "region", "job_id", "job_id_prefix"];

pub const COMMON_FAILURE_REASONS: &[&str] = &[
    "cancelled_before_dispatch",
    "cancelled",
    "timeout",
    "quota_exceeded",
    "capacity_unavailable",
    "exit_code",
];
pub const DEFAULT_FAILURE_REASONS: &[&str] = &[
    "cancelled_before_dispatch",
    "cancelled",
    "timeout",
    "quota_exceeded",
    "capacity_unavailable",
    "exit_code",
    "batch_failed",
    "vm_preempted",
    "vm_lost",
    "vm_rebooted",
    "vm_unresponsive",
    "vm_recreated",
];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JobTaskSummary {
    #[serde(default)]
    pub total: i32,
    #[serde(default)]
    pub succeeded: i32,
    #[serde(default)]
    pub failed: i32,
    #[serde(default)]
    pub running: i32,
    #[serde(default)]
    pub pending: i32,
    #[serde(default)]
    pub failures: Vec<Value>,
    #[serde(default)]
    pub truncated: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JobRecord {
    pub job_id: String,
    pub organization_id: String,
    pub backend: String,
    pub state: JobState,
    pub spec: Value,
    #[serde(default)]
    pub request: Value,
    #[serde(default)]
    pub provider_job_id: Option<String>,
    #[serde(default)]
    pub idempotency_key: Option<String>,
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
    #[serde(default)]
    pub exit_code: Option<i32>,
    #[serde(default)]
    pub reason: Option<String>,
    #[serde(default)]
    pub tasks: Option<JobTaskSummary>,
    #[serde(default)]
    pub created_at: String,
    #[serde(default)]
    pub updated_at: String,
    #[serde(default)]
    pub started_at: Option<String>,
    #[serde(default)]
    pub finished_at: Option<String>,
    #[serde(default)]
    pub version: i32,
    #[serde(default)]
    pub details: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct JobResult {
    #[serde(default)]
    pub job_id: String,
    #[serde(default)]
    pub stdout: String,
    #[serde(default)]
    pub stderr: String,
    #[serde(default)]
    pub exit_code: Option<i32>,
    #[serde(default)]
    pub usage: Option<Value>,
    #[serde(default)]
    pub artifacts: Vec<String>,
    #[serde(default)]
    pub tasks: Option<JobTaskSummary>,
}

pub fn bounded_tail(tail: Option<i32>) -> Result<i32, String> {
    match tail {
        None => Ok(DEFAULT_LOG_TAIL),
        Some(t) if t < 0 => Err("Log tail must be a nonnegative integer".into()),
        Some(t) => Ok(t.min(MAX_LOG_TAIL)),
    }
}

pub fn bounded_log_text(value: &str) -> String {
    if value.len() <= MAX_LOG_BYTES {
        return value.to_string();
    }
    let mut end = MAX_LOG_BYTES;
    while end > 0 && !value.is_char_boundary(end) {
        end -= 1;
    }
    value[..end].to_string()
}

pub fn validate_reserved_options(options: &BTreeMap<String, Value>) -> Result<(), String> {
    for key in COMMON_RESERVED_OPTIONS
        .iter()
        .chain(DEFAULT_RESERVED_OPTIONS.iter())
    {
        if options.contains_key(*key) {
            return Err(format!("backend_options.{key} is reserved by the server"));
        }
    }
    Ok(())
}
