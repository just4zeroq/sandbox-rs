//! Hosted-job provider adapters.

use std::collections::BTreeMap;

use sandbox::types::JobSpec;
use serde_json::Value;

use crate::jobs::models::{
    COMMON_RESERVED_OPTIONS, DEFAULT_FAILURE_REASONS, DEFAULT_RESERVED_OPTIONS,
};

#[async_trait::async_trait]
pub trait HostedJobAdapter: Send + Sync {
    fn name(&self) -> &str;
    fn reserved_options(&self) -> Vec<String> {
        COMMON_RESERVED_OPTIONS
            .iter()
            .chain(DEFAULT_RESERVED_OPTIONS.iter())
            .map(|s| s.to_string())
            .collect()
    }
    fn known_failure_reasons(&self) -> Vec<String> {
        DEFAULT_FAILURE_REASONS
            .iter()
            .map(|s| s.to_string())
            .collect()
    }
    async fn submit(&self, spec: &JobSpec) -> Result<String, String>;
    async fn status(&self, job_id: &str) -> Result<sandbox::types::JobStatus, String>;
    async fn logs(&self, job_id: &str, tail: Option<i32>) -> Result<String, String>;
    async fn cancel(&self, job_id: &str) -> Result<sandbox::types::JobStatus, String>;
}

pub fn adapter_names() -> Vec<&'static str> {
    vec!["gcp_batch", "kubernetes"]
}

pub fn supported_options(backend: &str) -> BTreeMap<String, Value> {
    let mut map = BTreeMap::new();
    match backend {
        "gcp_batch" => {
            map.insert("project".into(), Value::Null);
            map.insert("region".into(), Value::Null);
            map.insert("service_account".into(), Value::Null);
        }
        "kubernetes" => {
            map.insert("namespace".into(), Value::Null);
            map.insert("context".into(), Value::Null);
            map.insert("service_account".into(), Value::Null);
        }
        _ => {}
    }
    map
}
