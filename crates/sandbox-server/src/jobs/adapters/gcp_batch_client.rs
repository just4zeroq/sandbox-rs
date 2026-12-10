//! Real Google Cloud Batch REST client for the hosted GCP Batch adapter.
//!
//! The adapter owns ownership checks; this module only talks to the public
//! Batch, Cloud Logging and Compute REST APIs. Credentials come from
//! `GOOGLE_OAUTH_ACCESS_TOKEN`, `GOOGLE_OAUTH_TOKEN_FILE`, or the attached
//! service account through the GCE metadata server. Service-account JSON
//! signing (local ADC) is deliberately not implemented: pass an explicit
//! access token instead.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration as StdDuration, Instant};

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use regex::Regex;
use reqwest::Method;
use sandbox::exceptions::{ErrorCode, ErrorKind, SandboxError, constructors};
use sandbox::types::{JobSpec, JobState, JobStatus};
use serde_json::{Value, json};
use sha2::Digest;
use tokio::sync::Mutex;

use super::gcp_batch::{CancelClient, LogPage, LoggingClient, RegionQuota, RegionQuotaProbe};
use super::{ClientFactory, HostedJobClient};

pub const FINGERPRINT_ANNOTATION: &str = "bespokelabs.sandbox/spec-sha256";

const DEFAULT_BATCH_URL: &str = "https://batch.googleapis.com/v1";
const DEFAULT_LOGGING_URL: &str = "https://logging.googleapis.com/v2";
const DEFAULT_COMPUTE_URL: &str = "https://compute.googleapis.com/compute/v1";
const DEFAULT_METADATA_HOST: &str = "http://metadata.google.internal";
const TOKEN_PATH: &str = "/computeMetadata/v1/instance/service-accounts/default/token";
const MAX_TASKS: usize = 10_000;
const TASK_PAGE_SIZE: i32 = 1000;
const MAX_FAILURES: usize = 20;
const MAX_RETRY_CODES: usize = 16;
const MAX_LABELS: usize = 64;

fn job_name_re() -> &'static Regex {
    static RE: std::sync::LazyLock<Regex> = std::sync::LazyLock::new(|| {
        Regex::new(r"^projects/([^/]+)/locations/([^/]+)/jobs/([^/]+)$").unwrap()
    });
    &RE
}

fn job_id_re() -> &'static Regex {
    static RE: std::sync::LazyLock<Regex> =
        std::sync::LazyLock::new(|| Regex::new(r"^[a-z]([a-z0-9-]{0,61}[a-z0-9])?$").unwrap());
    &RE
}

fn label_re() -> &'static Regex {
    static RE: std::sync::LazyLock<Regex> =
        std::sync::LazyLock::new(|| Regex::new(r"[^a-z0-9_-]").unwrap());
    &RE
}

fn env_name_re() -> &'static Regex {
    static RE: std::sync::LazyLock<Regex> =
        std::sync::LazyLock::new(|| Regex::new(r"^[A-Za-z_][A-Za-z0-9_]*$").unwrap());
    &RE
}

fn secret_re() -> &'static Regex {
    static RE: std::sync::LazyLock<Regex> = std::sync::LazyLock::new(|| {
        Regex::new(
            r"^projects/([A-Za-z0-9][A-Za-z0-9.:-]*)/secrets/[A-Za-z0-9_-]{1,255}/versions/[A-Za-z0-9_-]{1,255}$",
        )
        .unwrap()
    });
    &RE
}

fn quota_re() -> &'static Regex {
    static RE: std::sync::LazyLock<Regex> =
        std::sync::LazyLock::new(|| Regex::new(r"QUOTA_EXCEEDED|inadequate quotas").unwrap());
    &RE
}

fn capacity_re() -> &'static Regex {
    static RE: std::sync::LazyLock<Regex> = std::sync::LazyLock::new(|| {
        Regex::new(r"RESOURCE_POOL_EXHAUSTED|STOCKOUT|does not have enough resources available")
            .unwrap()
    });
    &RE
}

/// A client speaking the public REST APIs. Cloneable; the cached access token
/// is shared between clones.
#[derive(Clone)]
pub struct GcpBatchJobClient {
    http: reqwest::Client,
    batch_url: String,
    logging_url: String,
    compute_url: String,
    metadata_host: String,
    token: Option<String>,
    cached_token: Arc<Mutex<Option<(String, Instant)>>>,
}

impl GcpBatchJobClient {
    pub fn new(
        batch_url: impl Into<String>,
        logging_url: impl Into<String>,
        compute_url: impl Into<String>,
        token: Option<String>,
    ) -> Result<Self, String> {
        let normalize = |value: String, label: &str| -> Result<String, String> {
            let value = value.trim_end_matches('/').to_string();
            if !value.starts_with("http://") && !value.starts_with("https://") {
                return Err(format!("Invalid {label} URL"));
            }
            Ok(value)
        };
        let http = reqwest::Client::builder()
            .timeout(StdDuration::from_secs(120))
            .build()
            .map_err(|error| error.to_string())?;
        Ok(Self {
            http,
            batch_url: normalize(batch_url.into(), "Cloud Batch")?,
            logging_url: normalize(logging_url.into(), "Cloud Logging")?,
            compute_url: normalize(compute_url.into(), "Compute")?,
            metadata_host: DEFAULT_METADATA_HOST.to_string(),
            token: token.filter(|value| !value.trim().is_empty()),
            cached_token: Arc::new(Mutex::new(None)),
        })
    }

    /// Build a client from the process environment.
    pub fn from_environment() -> Result<Self, String> {
        Self::from_map(&std::env::vars().collect())
    }

    /// Build a client from an explicit environment map. No request is made.
    pub fn from_map(environ: &BTreeMap<String, String>) -> Result<Self, String> {
        let token = environ
            .get("GOOGLE_OAUTH_ACCESS_TOKEN")
            .filter(|value| !value.trim().is_empty())
            .cloned()
            .or_else(|| {
                environ
                    .get("GOOGLE_OAUTH_TOKEN_FILE")
                    .filter(|path| !path.trim().is_empty())
                    .and_then(|path| std::fs::read_to_string(path).ok())
                    .map(|value| value.trim().to_string())
                    .filter(|value| !value.is_empty())
            });
        let mut client = Self::new(
            environ
                .get("BESPOKE_GCP_BATCH_API_URL")
                .filter(|value| !value.trim().is_empty())
                .cloned()
                .unwrap_or_else(|| DEFAULT_BATCH_URL.to_string()),
            environ
                .get("BESPOKE_GCP_LOGGING_API_URL")
                .filter(|value| !value.trim().is_empty())
                .cloned()
                .unwrap_or_else(|| DEFAULT_LOGGING_URL.to_string()),
            environ
                .get("BESPOKE_GCP_COMPUTE_API_URL")
                .filter(|value| !value.trim().is_empty())
                .cloned()
                .unwrap_or_else(|| DEFAULT_COMPUTE_URL.to_string()),
            token,
        )?;
        if let Some(host) = environ
            .get("GOOGLE_GCE_METADATA_HOST")
            .filter(|value| !value.trim().is_empty())
        {
            client.metadata_host = host.trim_end_matches('/').to_string();
        }
        Ok(client)
    }

    pub fn with_metadata_host(mut self, host: impl Into<String>) -> Self {
        self.metadata_host = host.into().trim_end_matches('/').to_string();
        self
    }

    pub fn client_factory(&self) -> ClientFactory {
        let client: Arc<dyn HostedJobClient> = Arc::new(self.clone());
        Arc::new(move || Arc::clone(&client))
    }

    pub fn cancel_factory(&self) -> Arc<dyn Fn() -> Arc<dyn CancelClient> + Send + Sync> {
        let client: Arc<dyn CancelClient> = Arc::new(self.clone());
        Arc::new(move || Arc::clone(&client))
    }

    pub fn logging_factory(&self) -> Arc<dyn Fn() -> Arc<dyn LoggingClient> + Send + Sync> {
        let client: Arc<dyn LoggingClient> = Arc::new(self.clone());
        Arc::new(move || Arc::clone(&client))
    }

    pub fn quota_factory(&self) -> Arc<dyn Fn() -> Arc<dyn RegionQuotaProbe> + Send + Sync> {
        let client: Arc<dyn RegionQuotaProbe> = Arc::new(self.clone());
        Arc::new(move || Arc::clone(&client))
    }

    async fn access_token(&self) -> Result<String, SandboxError> {
        if let Some(token) = &self.token {
            return Ok(token.clone());
        }
        let mut cached = self.cached_token.lock().await;
        if let Some((token, until)) = cached.as_ref() {
            if Instant::now() < *until {
                return Ok(token.clone());
            }
        }
        let url = format!("{}{TOKEN_PATH}", self.metadata_host);
        let response = self
            .http
            .get(&url)
            .header("Metadata-Flavor", "Google")
            .send()
            .await
            .map_err(|error| {
                SandboxError::with_kind(
                    ErrorKind::Authentication,
                    format!(
                        "Could not read a Google access token from the metadata server: {error}"
                    ),
                )
                .backend("gcp_batch")
            })?;
        let text = response.text().await.unwrap_or_default();
        let value: Value = serde_json::from_str(&text).map_err(|_| {
            SandboxError::with_kind(
                ErrorKind::Authentication,
                "Invalid token response from the metadata server",
            )
            .backend("gcp_batch")
        })?;
        let token = value
            .get("access_token")
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty())
            .ok_or_else(|| {
                SandboxError::with_kind(
                    ErrorKind::Authentication,
                    "Metadata server returned no access token",
                )
                .backend("gcp_batch")
            })?
            .to_string();
        let lifetime = value
            .get("expires_in")
            .and_then(Value::as_i64)
            .unwrap_or(3600)
            .clamp(60, 86_400) as u64;
        *cached = Some((
            token.clone(),
            Instant::now() + StdDuration::from_secs(lifetime),
        ));
        Ok(token)
    }

    async fn send(
        &self,
        method: Method,
        base: &str,
        path: &str,
        query: &[(&str, String)],
        body: Option<&Value>,
    ) -> Result<Value, SandboxError> {
        let token = self.access_token().await?;
        let url = format!("{base}{path}");
        let mut request = self
            .http
            .request(method, &url)
            .header("Authorization", format!("Bearer {token}"));
        if !query.is_empty() {
            request = request.query(query);
        }
        if let Some(body) = body {
            request = request.json(body);
        }
        let response = request.send().await.map_err(|error| {
            constructors::connection(format!("Could not reach Google Cloud: {error}"))
                .backend("gcp_batch")
        })?;
        let status = response.status().as_u16();
        let text = response.text().await.unwrap_or_default();
        if !(200..300).contains(&status) {
            return Err(api_error(status, &text));
        }
        if text.is_empty() {
            return Ok(Value::Null);
        }
        serde_json::from_str(&text).map_err(|_| {
            constructors::execution("Invalid JSON from Google Cloud").backend("gcp_batch")
        })
    }

    async fn cancel_rpc(&self, name: &str) -> Result<(), SandboxError> {
        let path = format!("/{name}:cancel");
        self.send(Method::POST, &self.batch_url, &path, &[], Some(&json!({})))
            .await
            .map(|_| ())
    }
}

fn api_error(status: u16, text: &str) -> SandboxError {
    let message = serde_json::from_str::<Value>(text)
        .ok()
        .and_then(|value| {
            value
                .get("error")
                .and_then(|error| error.get("message"))
                .and_then(Value::as_str)
                .or_else(|| value.get("message").and_then(Value::as_str))
                .map(str::to_string)
        })
        .unwrap_or_else(|| format!("Google Cloud API HTTP {status}"));
    let message: String = message.chars().take(512).collect();
    let lower = message.to_ascii_lowercase();
    let error = match status {
        401 | 403 => {
            if lower.contains("quota") || lower.contains("rate") {
                SandboxError::with_kind(ErrorKind::Quota, message)
            } else {
                SandboxError::with_kind(ErrorKind::Authentication, message)
            }
        }
        404 => constructors::not_found(message),
        409 => {
            let mut error = constructors::config(message);
            error.code = ErrorCode::Conflict;
            error
        }
        400 | 422 => constructors::config(message),
        408 | 504 => constructors::timeout(message),
        429 => SandboxError::with_kind(ErrorKind::RateLimited, message),
        501 => SandboxError::with_kind(ErrorKind::FeatureNotSupported, "not_implemented"),
        500..=599 => {
            if lower.contains("capacity") || lower.contains("stockout") {
                SandboxError::with_kind(ErrorKind::Capacity, message)
            } else {
                constructors::connection(message)
            }
        }
        _ => constructors::execution(message),
    };
    error.backend("gcp_batch")
}

fn parse_job_id(job_id: &str) -> Result<(String, String, String), SandboxError> {
    let captures = job_name_re().captures(job_id).ok_or_else(|| {
        constructors::config("Not a Cloud Batch job name")
            .backend("gcp_batch")
            .op("decode_job_id")
    })?;
    Ok((
        captures[1].to_string(),
        captures[2].to_string(),
        captures[3].to_string(),
    ))
}

fn string_option(spec: &JobSpec, key: &str) -> Option<String> {
    spec.backend_options
        .get(key)
        .and_then(Value::as_str)
        .map(str::to_string)
}

fn flag(spec: &JobSpec, key: &str) -> Result<Option<bool>, String> {
    match spec.backend_options.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Bool(value)) => Ok(Some(*value)),
        Some(_) => Err(format!("backend_options[{key}] must be a boolean")),
    }
}

fn count(spec: &JobSpec, key: &str, maximum: i64) -> Result<Option<i64>, String> {
    match spec.backend_options.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(value) => {
            let number = value
                .as_i64()
                .ok_or_else(|| format!("backend_options[{key}] must be an integer"))?;
            if number < 1 || number > maximum {
                return Err(format!("backend_options[{key}] is out of range"));
            }
            Ok(Some(number))
        }
    }
}

fn task_counts(spec: &JobSpec) -> Result<(i64, Option<i64>), String> {
    let tasks = count(spec, "task_count", MAX_TASKS as i64)?.unwrap_or(1);
    let parallelism = count(spec, "parallelism", 5000)?;
    if parallelism.is_some_and(|value| value > tasks) {
        return Err("backend_options[parallelism] cannot exceed task_count".into());
    }
    Ok((tasks, parallelism))
}

fn retry_codes(spec: &JobSpec) -> Result<Vec<i64>, String> {
    let Some(value) = spec.backend_options.get("retry_exit_codes") else {
        return Ok(Vec::new());
    };
    let codes = value
        .as_array()
        .ok_or_else(|| "backend_options[retry_exit_codes] must be a list".to_string())?;
    if codes.is_empty() || codes.len() > MAX_RETRY_CODES {
        return Err("backend_options[retry_exit_codes] has an invalid length".into());
    }
    let mut out = Vec::new();
    for code in codes {
        let number = code
            .as_i64()
            .ok_or_else(|| "retry_exit_codes must contain integers".to_string())?;
        if !(1..i32::MAX as i64).contains(&number) || out.contains(&number) {
            return Err("retry_exit_codes must be distinct positive codes".into());
        }
        out.push(number);
    }
    if count(spec, "max_retry_count", i64::MAX)?.unwrap_or(0) < 1 {
        return Err("retry_exit_codes needs max_retry_count of at least 1".into());
    }
    Ok(out)
}

fn secret_variables(spec: &JobSpec) -> Result<BTreeMap<String, String>, String> {
    let Some(value) = spec.backend_options.get("secret_env_vars") else {
        return Ok(BTreeMap::new());
    };
    let object = value
        .as_object()
        .ok_or_else(|| "secret_env_vars must map names to secret versions".to_string())?;
    let mut out = BTreeMap::new();
    for (name, resource) in object {
        let resource = resource.as_str().ok_or_else(|| {
            "secret_env_vars values must be Secret Manager resource names".to_string()
        })?;
        if !env_name_re().is_match(name) || secret_re().captures(resource).is_none() {
            return Err(format!("Invalid secret_env_vars entry {name}"));
        }
        if spec.env_vars.contains_key(name) {
            return Err(format!("{name} is in both env_vars and secret_env_vars"));
        }
        out.insert(name.clone(), resource.to_string());
    }
    Ok(out)
}

fn label_value(value: &str) -> String {
    label_re()
        .replace_all(&value.to_ascii_lowercase(), "_")
        .chars()
        .take(63)
        .collect()
}

fn label_key(value: &str) -> String {
    let cleaned = label_value(value);
    if cleaned
        .chars()
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic())
    {
        cleaned
    } else {
        format!("l_{cleaned}").chars().take(63).collect()
    }
}

fn job_labels(spec: &JobSpec) -> Result<BTreeMap<String, String>, String> {
    let mut out = BTreeMap::new();
    let mut sources = BTreeMap::new();
    for (key, value) in &spec.labels {
        let clean = label_key(key);
        if out.len() >= MAX_LABELS {
            return Err("Too many job labels".into());
        }
        if let Some(previous) = sources.get(&clean) {
            return Err(format!("Labels {previous} and {key} collide as {clean}"));
        }
        sources.insert(clean.clone(), key.clone());
        out.insert(clean, label_value(value));
    }
    Ok(out)
}

fn instance_labels(spec: &JobSpec) -> Result<BTreeMap<String, String>, String> {
    let Some(value) = spec.backend_options.get("instance_labels") else {
        return Ok(BTreeMap::new());
    };
    let object = value
        .as_object()
        .ok_or_else(|| "instance_labels must map names to strings".to_string())?;
    let mut extra = BTreeMap::new();
    for (key, value) in object {
        let value = value
            .as_str()
            .ok_or_else(|| "instance_labels must map names to strings".to_string())?;
        extra.insert(label_key(key), label_value(value));
    }
    if flag(spec, "job_labels_on_instances")? != Some(false) {
        for key in job_labels(spec)?.keys() {
            if extra.contains_key(key) {
                return Err(format!("instance_labels repeats the job label {key}"));
            }
        }
    }
    Ok(extra)
}

fn parse_gpu(gpu: &str) -> Result<(String, i64), String> {
    let (name, count) = match gpu.trim().split_once(':') {
        Some((name, count)) => (name, count.parse::<i64>().unwrap_or(0)),
        None => (gpu.trim(), 1),
    };
    if count < 1 {
        return Err(format!("Invalid GPU request {gpu}"));
    }
    let key = name.trim_end_matches('!').to_ascii_uppercase();
    let aliases: BTreeMap<&str, &str> = BTreeMap::from([
        ("T4", "nvidia-tesla-t4"),
        ("P4", "nvidia-tesla-p4"),
        ("P100", "nvidia-tesla-p100"),
        ("V100", "nvidia-tesla-v100"),
        ("L4", "nvidia-l4"),
        ("A100", "nvidia-tesla-a100"),
        ("A100-40GB", "nvidia-tesla-a100"),
        ("A100-80GB", "nvidia-a100-80gb"),
        ("H100", "nvidia-h100-80gb"),
        ("H200", "nvidia-h200-141gb"),
        ("B200", "nvidia-b200"),
    ]);
    if let Some(accelerator) = aliases.get(key.as_str()) {
        return Ok(((*accelerator).to_string(), count));
    }
    if name.to_ascii_lowercase().starts_with("nvidia-") {
        return Ok((name.to_ascii_lowercase(), count));
    }
    Err(format!("Unknown GPU type {name}"))
}

const N1_GPUS: &[&str] = &[
    "nvidia-tesla-t4",
    "nvidia-tesla-p4",
    "nvidia-tesla-p100",
    "nvidia-tesla-v100",
];

fn machine_type_for(
    accelerator: &str,
    count: i64,
    cpu: f64,
    memory_mb: i64,
) -> Result<String, String> {
    let fits = |vcpus: f64, gb: f64| vcpus >= cpu && gb * 1024.0 * 0.9 >= memory_mb as f64;
    if N1_GPUS.contains(&accelerator) {
        for family in ["n1-standard", "n1-highmem"] {
            for vcpus in [1, 2, 4, 8, 16, 32, 64, 96] {
                if family == "n1-highmem" && vcpus == 1 {
                    continue;
                }
                let gb = vcpus as f64 * if family == "n1-highmem" { 6.5 } else { 3.75 };
                if fits(vcpus as f64, gb) {
                    return Ok(format!("{family}-{vcpus}"));
                }
            }
        }
        return Err(format!("No N1 machine fits {accelerator}"));
    }
    let machines: &[(&str, i64, i64, i64)] = match accelerator {
        "nvidia-l4" => &[
            ("g2-standard-4", 1, 4, 16),
            ("g2-standard-8", 1, 8, 32),
            ("g2-standard-12", 1, 12, 48),
            ("g2-standard-16", 1, 16, 64),
            ("g2-standard-32", 1, 32, 128),
            ("g2-standard-24", 2, 24, 96),
            ("g2-standard-48", 4, 48, 192),
            ("g2-standard-96", 8, 96, 384),
        ],
        "nvidia-tesla-a100" => &[
            ("a2-highgpu-1g", 1, 12, 85),
            ("a2-highgpu-2g", 2, 24, 170),
            ("a2-highgpu-4g", 4, 48, 340),
            ("a2-highgpu-8g", 8, 96, 680),
            ("a2-megagpu-16g", 16, 96, 1360),
        ],
        "nvidia-a100-80gb" => &[
            ("a2-ultragpu-1g", 1, 12, 170),
            ("a2-ultragpu-2g", 2, 24, 340),
            ("a2-ultragpu-4g", 4, 48, 680),
            ("a2-ultragpu-8g", 8, 96, 1360),
        ],
        "nvidia-h100-80gb" => &[
            ("a3-highgpu-1g", 1, 26, 234),
            ("a3-highgpu-2g", 2, 52, 468),
            ("a3-highgpu-4g", 4, 104, 936),
            ("a3-highgpu-8g", 8, 208, 1872),
        ],
        "nvidia-h200-141gb" => &[("a3-ultragpu-8g", 8, 224, 2952)],
        "nvidia-b200" => &[("a4-highgpu-8g", 8, 224, 3968)],
        _ => return Err(format!("No machine type is known for {accelerator}")),
    };
    let candidates: Vec<&(&str, i64, i64, i64)> = machines
        .iter()
        .filter(|machine| machine.1 == count)
        .collect();
    if candidates.is_empty() {
        return Err(format!("{accelerator} does not come in a count of {count}"));
    }
    for machine in candidates {
        if fits(machine.2 as f64, machine.3 as f64) {
            return Ok(machine.0.to_string());
        }
    }
    Err(format!("No {accelerator} machine fits this task"))
}

fn build_job(spec: &JobSpec) -> Result<Value, String> {
    let runnable = string_option(spec, "runnable").unwrap_or_else(|| "container".into());
    if runnable != "container" && runnable != "script" {
        return Err("runnable must be 'container' or 'script'".into());
    }
    let script = runnable == "script";
    if script {
        if spec.image.is_some() || !matches!(spec.command, sandbox::types::JobCommand::Shell(_)) {
            return Err("A script job needs shell command text and no image".into());
        }
        if spec.workdir.is_some() || spec.backend_options.contains_key("container_options") {
            return Err("workdir and container_options apply to containers only".into());
        }
    }
    let runnable = if script {
        json!({"script": {"text": spec.command.argv().last().cloned().unwrap_or_default()}})
    } else {
        let image = spec
            .image
            .as_deref()
            .filter(|value| !value.trim().is_empty())
            .ok_or_else(|| "JobSpec.image is required on gcp_batch".to_string())?;
        let argv = spec.command.argv();
        let mut container = json!({
            "imageUri": image,
            "entrypoint": argv.first().cloned().unwrap_or_default(),
            "commands": &argv[1..],
            "blockExternalNetwork": !spec.allow_internet,
        });
        let mut options = Vec::new();
        if let Some(workdir) = &spec.workdir {
            if workdir.chars().any(char::is_whitespace) {
                return Err("gcp_batch workdir cannot contain whitespace".into());
            }
            options.push(format!("--workdir={workdir}"));
        }
        if let Some(extra) = string_option(spec, "container_options") {
            options.push(extra);
        }
        if !options.is_empty() {
            container["options"] = json!(options.join(" "));
        }
        json!({"container": container})
    };
    let secrets = secret_variables(spec)?;
    let mut task = json!({
        "runnables": [runnable],
        "computeResource": {
            "cpuMilli": (spec.cpu * 1000.0).ceil() as i64,
            "memoryMib": spec.memory_mb,
        },
        "maxRunDuration": format!("{}s", spec.timeout_secs),
        "maxRetryCount": count(spec, "max_retry_count", i64::MAX)?.unwrap_or(0),
    });
    let codes = retry_codes(spec)?;
    if !codes.is_empty() {
        task["lifecyclePolicies"] = json!([{
            "action": "RETRY_TASK",
            "actionCondition": {"exitCodes": codes},
        }]);
    }
    if !spec.env_vars.is_empty() || !secrets.is_empty() {
        task["environment"] = json!({"variables": spec.env_vars});
        if !secrets.is_empty() {
            task["environment"]["secretVariables"] = json!(secrets);
        }
    }
    let (tasks, parallelism) = task_counts(spec)?;
    let mut group = json!({"taskSpec": task, "taskCount": tasks});
    if let Some(parallelism) = parallelism {
        group["parallelism"] = json!(parallelism);
    }

    let mut policy = json!({});
    let mut install_drivers = false;
    let mut machine_type = string_option(spec, "machine_type");
    if let Some(gpu) = &spec.gpu {
        let (accelerator, count) = parse_gpu(gpu)?;
        let driver = string_option(spec, "gpu_driver_version");
        if N1_GPUS.contains(&accelerator.as_str()) || driver.is_some() {
            let mut accel = json!({"type": accelerator, "count": count});
            if let Some(driver) = driver {
                accel["driverVersion"] = json!(driver);
            }
            policy["accelerators"] = json!([accel]);
        }
        install_drivers = true;
        if machine_type.is_none() {
            machine_type = Some(machine_type_for(
                &accelerator,
                count,
                spec.cpu,
                spec.memory_mb,
            )?);
        }
    }
    if flag(spec, "install_gpu_drivers")?.is_some() {
        install_drivers = flag(spec, "install_gpu_drivers")?.unwrap();
    }
    if install_drivers
        && spec.gpu.is_none()
        && !machine_type.as_deref().is_some_and(|value| {
            ["a2-", "a3-", "a4-", "a4x-", "g2-", "g4-"]
                .iter()
                .any(|prefix| value.starts_with(prefix))
        })
    {
        return Err("install_gpu_drivers needs a GPU or an accelerator machine type".into());
    }
    if let Some(machine_type) = machine_type {
        policy["machineType"] = json!(machine_type);
    }
    let mut disk = json!({});
    if let Some(disk_mb) = spec.disk_mb {
        if disk_mb > 0 {
            disk["sizeGb"] = json!((disk_mb + 1023) / 1024);
        }
    }
    for (option, field) in [("boot_disk_image", "image"), ("boot_disk_type", "type")] {
        if let Some(value) = string_option(spec, option) {
            if value.is_empty() || value.chars().any(char::is_whitespace) {
                return Err(format!("{option} must be a non-empty string"));
            }
            disk[field] = json!(value);
        }
    }
    if !disk.as_object().is_some_and(|object| object.is_empty()) {
        policy["bootDisk"] = disk;
    }
    if let Some(model) = string_option(spec, "provisioning_model") {
        let model = model.to_ascii_uppercase();
        if !["STANDARD", "SPOT", "PREEMPTIBLE", "FLEX_START"].contains(&model.as_str()) {
            return Err(format!("Unknown provisioning_model {model}"));
        }
        policy["provisioningModel"] = json!(model);
    }
    let instance = json!({"policy": policy, "installGpuDrivers": install_drivers});
    let mut allocation = json!({"instances": [instance]});
    let labels = job_labels(spec)?;
    if !labels.is_empty() {
        allocation["labels"] = json!(labels);
    }
    let mut vm_labels = instance_labels(spec)?;
    if flag(spec, "job_labels_on_instances")? != Some(false) {
        for (key, value) in &labels {
            vm_labels
                .entry(key.clone())
                .or_insert_with(|| value.clone());
        }
    }
    if !vm_labels.is_empty() {
        allocation["labels"] = json!(vm_labels);
    }
    if let Some(email) = string_option(spec, "service_account") {
        let mut account = json!({"email": email});
        if let Some(scopes) = spec.backend_options.get("service_account_scopes") {
            account["scopes"] = scopes.clone();
        }
        allocation["serviceAccount"] = account;
    } else if spec.backend_options.contains_key("service_account_scopes") {
        return Err("service_account_scopes needs service_account".into());
    }
    if let Some(locations) = spec.backend_options.get("allowed_locations") {
        allocation["location"] = json!({"allowedLocations": locations});
    }
    if spec.backend_options.contains_key("network")
        || spec.backend_options.contains_key("subnetwork")
        || spec.backend_options.contains_key("no_external_ip")
    {
        let mut interface = json!({
            "noExternalIpAddress": flag(spec, "no_external_ip")?.unwrap_or(false)
        });
        if let Some(network) = string_option(spec, "network") {
            interface["network"] = json!(network);
        }
        if let Some(subnetwork) = string_option(spec, "subnetwork") {
            interface["subnetwork"] = json!(subnetwork);
        }
        allocation["network"] = json!({"networkInterfaces": [interface]});
    }
    let mut job = json!({
        "taskGroups": [group],
        "allocationPolicy": allocation,
        "logsPolicy": {"destination": "CLOUD_LOGGING"},
    });
    if !labels.is_empty() {
        job["labels"] = json!(labels);
    }
    let fingerprint = crate::control_plane::store::canonical(&job);
    job["annotations"] = json!({
        FINGERPRINT_ANNOTATION: hex::encode(sha2::Sha256::digest(fingerprint.as_bytes()))
    });
    Ok(job)
}

fn timestamp(value: Option<&str>) -> Option<DateTime<Utc>> {
    value
        .and_then(|text| DateTime::parse_from_rfc3339(text).ok())
        .map(|time| time.with_timezone(&Utc))
}

fn enum_name(value: Option<&str>) -> String {
    value.unwrap_or("STATE_UNSPECIFIED").to_string()
}

fn batch_state(state: &str) -> JobState {
    match state {
        "RUNNING" | "CANCELLATION_IN_PROGRESS" | "DELETION_IN_PROGRESS" => JobState::Running,
        "SUCCEEDED" => JobState::Succeeded,
        "FAILED" => JobState::Failed,
        "CANCELLED" => JobState::Cancelled,
        _ => JobState::Pending,
    }
}

fn reserved_reason(code: i64) -> Option<&'static str> {
    match code {
        50001 => Some("vm_preempted"),
        50002 => Some("vm_lost"),
        50003 => Some("vm_rebooted"),
        50004 => Some("vm_unresponsive"),
        50005 => Some("timeout"),
        50006 => Some("vm_recreated"),
        _ => None,
    }
}

struct TaskEvents {
    message: Option<String>,
    exit_code: Option<i32>,
    started_at: Option<DateTime<Utc>>,
    finished_at: Option<DateTime<Utc>>,
    last_state: String,
}

fn task_events(task: &Value) -> TaskEvents {
    let mut events = TaskEvents {
        message: None,
        exit_code: None,
        started_at: None,
        finished_at: None,
        last_state: String::new(),
    };
    let list = task
        .pointer("/status/statusEvents")
        .and_then(Value::as_array);
    let Some(list) = list else {
        return events;
    };
    for event in list {
        let state = enum_name(event.get("taskState").and_then(Value::as_str));
        if let Some(description) = event.get("description").and_then(Value::as_str) {
            events.message = Some(description.to_string());
        }
        if !state.is_empty() {
            events.last_state = state.clone();
        }
        let when = timestamp(event.get("eventTime").and_then(Value::as_str));
        if state == "RUNNING" && events.started_at.is_none() {
            events.started_at = when;
        }
        if state == "SUCCEEDED" || state == "FAILED" {
            events.finished_at = when;
            if let Some(code) = event
                .get("taskExecution")
                .and_then(|value| value.get("exitCode"))
                .and_then(Value::as_i64)
            {
                events.exit_code = Some(code as i32);
            }
        }
    }
    events
}

fn capacity_reason(events: &[Value]) -> Option<&'static str> {
    let mut start = 0usize;
    for (index, event) in events.iter().enumerate() {
        if event
            .get("description")
            .and_then(Value::as_str)
            .is_some_and(|text| text.contains("to RUNNING"))
        {
            start = index + 1;
        }
    }
    for event in events[start..].iter().rev() {
        let text = event
            .get("description")
            .and_then(Value::as_str)
            .unwrap_or("");
        if quota_re().is_match(text) {
            return Some("quota_exceeded");
        }
        if capacity_re().is_match(text) {
            return Some("capacity_unavailable");
        }
    }
    None
}

fn task_index(name: &str) -> Option<i64> {
    name.rsplit('/').next()?.parse().ok()
}

fn task_group(job: &Value) -> (String, i64) {
    let groups = job.get("taskGroups").and_then(Value::as_array);
    let first = groups.and_then(|items| items.first());
    let name = first
        .and_then(|group| group.get("name"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let count = first
        .and_then(|group| group.get("taskCount"))
        .and_then(Value::as_i64)
        .unwrap_or(1)
        .max(1);
    let name = if name.is_empty() {
        let job_name = job.get("name").and_then(Value::as_str).unwrap_or("");
        format!("{job_name}/taskGroups/group0")
    } else {
        name
    };
    (name, count)
}

async fn list_tasks(
    client: &GcpBatchJobClient,
    job_id: &str,
    group: &str,
    page_size: i32,
) -> Result<Vec<Value>, SandboxError> {
    let path = format!("/{job_id}/taskGroups/{group}/tasks");
    let mut tasks = Vec::new();
    let mut token = String::new();
    while tasks.len() < MAX_TASKS {
        let mut query = vec![("pageSize", page_size.to_string())];
        if !token.is_empty() {
            query.push(("pageToken", token));
        }
        let page = match client
            .send(Method::GET, &client.batch_url, &path, &query, None)
            .await
        {
            Ok(page) => page,
            Err(error) if error.code.as_str() == "not_found" => return Ok(tasks),
            Err(error) => return Err(error.op("job_status")),
        };
        let items = page
            .get("tasks")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        if items.is_empty() {
            break;
        }
        tasks.extend(items);
        token = page
            .get("nextPageToken")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        if token.is_empty() {
            break;
        }
    }
    tasks.truncate(MAX_TASKS);
    Ok(tasks)
}

fn status_from_job(
    client: &GcpBatchJobClient,
    job_id: &str,
    job: &Value,
    tasks: Vec<Value>,
    truncated: bool,
) -> JobStatus {
    let state_text = enum_name(job.pointer("/status/state").and_then(Value::as_str));
    let state = batch_state(&state_text);
    let mut status = JobStatus::new(job_id, state);
    let job_events = events_vec(job);
    let last_event = job_events
        .last()
        .and_then(|event| event.get("description"))
        .and_then(Value::as_str)
        .map(str::to_string);
    status.details.insert("backend".into(), json!("gcp_batch"));
    status
        .details
        .insert("batchState".into(), json!(state_text));
    if let Some(uid) = job.get("uid").and_then(Value::as_str) {
        status.details.insert("uid".into(), json!(uid));
    }
    if let Some(labels) = job.get("labels").cloned() {
        status.details.insert("labels".into(), labels);
    }
    if let Some(boot_disk) = job
        .pointer("/allocationPolicy/instances/0/policy/bootDisk/sizeGb")
        .and_then(Value::as_i64)
    {
        status.details.insert("bootDiskGb".into(), json!(boot_disk));
    }
    if let Some(event) = &last_event {
        status.details.insert("lastEvent".into(), json!(event));
    }
    status.started_at = timestamp(job.pointer("/status/startTime").and_then(Value::as_str));
    status.finished_at = timestamp(
        job.pointer("/status/completionTime")
            .and_then(Value::as_str),
    );

    let mut task_message = None;
    let mut task_reason = None;
    let mut exit_code = None;
    let (_, task_count) = task_group(job);
    if state != JobState::Pending {
        if task_count > 1 {
            let mut succeeded = 0i64;
            let mut failures = Vec::new();
            let mut started = Vec::new();
            let mut finished = Vec::new();
            for (position, task) in tasks.iter().enumerate() {
                let events = task_events(task);
                if let Some(when) = events.started_at {
                    started.push(when);
                }
                if let Some(when) = events.finished_at {
                    finished.push(when);
                }
                let task_state = enum_name(task.pointer("/status/state").and_then(Value::as_str));
                let task_state = if task_state == "STATE_UNSPECIFIED" {
                    events.last_state.clone()
                } else {
                    task_state
                };
                if task_state == "SUCCEEDED" {
                    succeeded += 1;
                }
                if task_state != "FAILED" {
                    continue;
                }
                let name = task.get("name").and_then(Value::as_str).unwrap_or("");
                let reason = events
                    .exit_code
                    .and_then(|code| reserved_reason(code as i64))
                    .or_else(|| capacity_reason(&events_vec(task)))
                    .or_else(|| capacity_reason(&job_events))
                    .unwrap_or("batch_failed");
                if failures.len() < MAX_FAILURES {
                    failures.push(json!({
                        "index": task_index(name).unwrap_or(position as i64),
                        "exitCode": events.exit_code,
                        "reason": reason,
                    }));
                }
                if failures.len() == 1 && state == JobState::Failed {
                    exit_code = events.exit_code;
                    task_message = events.message.clone();
                    task_reason = Some(reason.to_string());
                }
            }
            let failed = failures.len() as i64;
            let total = task_count.max(tasks.len() as i64);
            status.details.insert(
                "tasks".into(),
                json!({
                    "count": total,
                    "succeeded": succeeded,
                    "failed": failed,
                    "other": total - succeeded - failed,
                    "failures": failures,
                    "truncated": truncated || failed as usize > MAX_FAILURES,
                }),
            );
            if state != JobState::Succeeded
                && state != JobState::Failed
                && state != JobState::Cancelled
            {
                status.started_at = started.into_iter().min();
            } else {
                status.finished_at = finished.into_iter().max();
            }
        } else if let Some(task) = tasks.first() {
            let events = task_events(task);
            task_message = events.message;
            exit_code = events.exit_code;
            if status.started_at.is_none() {
                status.started_at = events.started_at;
            }
            if status.finished_at.is_none() {
                status.finished_at = events.finished_at;
            }
            if exit_code.is_none() {
                task_reason = capacity_reason(&events_vec(task)).map(str::to_string);
            }
        }
    }
    let message = if state == JobState::Failed && exit_code.is_none() {
        last_event.or(task_message)
    } else {
        task_message.or(last_event)
    };
    if let Some(message) = message {
        status.details.insert("message".into(), json!(message));
    }
    status.exit_code = exit_code;
    if state == JobState::Failed {
        status.reason = Some(
            exit_code
                .and_then(|code| reserved_reason(code as i64))
                .map(str::to_string)
                .or(task_reason)
                .or_else(|| capacity_reason(&job_events).map(str::to_string))
                .unwrap_or_else(|| "batch_failed".into()),
        );
    } else if state == JobState::Cancelled {
        status.reason = Some("cancelled".into());
    } else if state == JobState::Succeeded && exit_code.is_none() {
        status.exit_code = Some(0);
    } else if state_text == "CANCELLATION_IN_PROGRESS" {
        status.reason = Some("cancelling".into());
    } else if state_text == "DELETION_IN_PROGRESS" {
        status.reason = Some("deleting".into());
    }
    let _ = client;
    status
}

fn events_vec(task: &Value) -> Vec<Value> {
    task.pointer("/status/statusEvents")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default()
}

fn entry_text(entry: &Value) -> String {
    if let Some(text) = entry.get("textPayload").and_then(Value::as_str) {
        return text.to_string();
    }
    if let Some(payload) = entry.get("jsonPayload") {
        if let Some(message) = payload.get("message").and_then(Value::as_str) {
            return message.to_string();
        }
        return payload.to_string();
    }
    entry
        .get("protoPayload")
        .map(Value::to_string)
        .unwrap_or_default()
}

#[async_trait]
impl HostedJobClient for GcpBatchJobClient {
    async fn submit_job(&self, spec: &JobSpec) -> Result<String, SandboxError> {
        let project = string_option(spec, "project")
            .filter(|value| !value.is_empty())
            .ok_or_else(|| constructors::config("No GCP project").backend("gcp_batch"))?;
        let region = string_option(spec, "region")
            .filter(|value| !value.is_empty())
            .ok_or_else(|| constructors::config("No Cloud Batch region").backend("gcp_batch"))?;
        let token = string_option(spec, "job_id")
            .unwrap_or_else(|| format!("job-{}", hex::encode(rand::random::<[u8; 8]>())));
        if !job_id_re().is_match(&token) {
            return Err(
                constructors::config(format!("Invalid Batch job id {token}"))
                    .backend("gcp_batch")
                    .op("submit_job"),
            );
        }
        let job = build_job(spec).map_err(|error| {
            constructors::config(error)
                .backend("gcp_batch")
                .op("submit_job")
        })?;
        let parent = format!("projects/{project}/locations/{region}");
        let expected = format!("{parent}/jobs/{token}");
        let path = format!("/{parent}/jobs");
        let query = vec![
            ("jobId", token.clone()),
            ("requestId", uuid::Uuid::new_v4().to_string()),
        ];
        match self
            .send(Method::POST, &self.batch_url, &path, &query, Some(&job))
            .await
        {
            Ok(created) => {
                let name = created
                    .get("name")
                    .and_then(Value::as_str)
                    .unwrap_or(&expected);
                Ok(name.to_string())
            }
            Err(error) if error.code.as_str() == "conflict" => {
                let existing = self
                    .send(
                        Method::GET,
                        &self.batch_url,
                        &format!("/{expected}"),
                        &[],
                        None,
                    )
                    .await?;
                let stored = existing
                    .get(FINGERPRINT_ANNOTATION)
                    .and_then(Value::as_str)
                    .or_else(|| {
                        existing
                            .get("annotations")
                            .and_then(|value| value.get(FINGERPRINT_ANNOTATION))
                            .and_then(Value::as_str)
                    });
                let wanted = job
                    .get(FINGERPRINT_ANNOTATION)
                    .and_then(Value::as_str)
                    .or_else(|| {
                        job.get("annotations")
                            .and_then(|value| value.get(FINGERPRINT_ANNOTATION))
                            .and_then(Value::as_str)
                    });
                if stored != wanted {
                    return Err(constructors::config(
                        "Cloud Batch job already exists with a different spec",
                    )
                    .backend("gcp_batch")
                    .op("submit_job"));
                }
                Ok(expected)
            }
            Err(error) => Err(error.op("submit_job")),
        }
    }

    async fn job_status(&self, job_id: &str) -> Result<JobStatus, SandboxError> {
        let _ = parse_job_id(job_id)?;
        let job = match self
            .send(
                Method::GET,
                &self.batch_url,
                &format!("/{job_id}"),
                &[],
                None,
            )
            .await
        {
            Ok(job) => job,
            Err(error) if error.code.as_str() == "not_found" => {
                let mut status = JobStatus::new(job_id, JobState::Unknown);
                status.reason = Some("job_not_found".into());
                status.details.insert("backend".into(), json!("gcp_batch"));
                return Ok(status);
            }
            Err(error) => return Err(error.op("job_status")),
        };
        let state = batch_state(&enum_name(
            job.pointer("/status/state").and_then(Value::as_str),
        ));
        if state == JobState::Pending {
            return Ok(status_from_job(self, job_id, &job, Vec::new(), false));
        }
        let (group, count) = task_group(&job);
        let page_size = if count > 1 { TASK_PAGE_SIZE } else { 1 };
        let tasks = list_tasks(self, job_id, &group, page_size).await?;
        Ok(status_from_job(self, job_id, &job, tasks, false))
    }

    async fn job_logs(&self, job_id: &str, tail: Option<i32>) -> Result<String, SandboxError> {
        let (project, _, _) = parse_job_id(job_id)?;
        let job = self
            .send(
                Method::GET,
                &self.batch_url,
                &format!("/{job_id}"),
                &[],
                None,
            )
            .await
            .map_err(|error| error.op("job_logs"))?;
        let uid = job.get("uid").and_then(Value::as_str).ok_or_else(|| {
            constructors::not_found("Cloud Batch job has no uid").backend("gcp_batch")
        })?;
        if tail == Some(0) {
            return Ok(String::new());
        }
        let mut remaining = tail.unwrap_or(10_000).clamp(1, 10_000);
        let mut token = String::new();
        let mut lines: Vec<String> = Vec::new();
        while remaining > 0 {
            let page = self
                .list_log_entries(&project, uid, remaining.min(1000), &token)
                .await
                .map_err(|message| constructors::execution(message).backend("gcp_batch"))?;
            let count = page.entries.len() as i32;
            lines.extend(page.entries);
            remaining -= count;
            token = page.next_page_token;
            if token.is_empty() || count == 0 {
                break;
            }
        }
        lines.reverse();
        Ok(lines
            .into_iter()
            .map(|line| {
                if line.ends_with('\n') {
                    line
                } else {
                    format!("{line}\n")
                }
            })
            .collect())
    }

    async fn cancel_job(
        &self,
        job_id: &str,
        _uid: Option<&str>,
    ) -> Result<JobStatus, SandboxError> {
        let before = self.job_status(job_id).await?;
        if before.done() || matches!(before.reason.as_deref(), Some("cancelling" | "deleting")) {
            return Ok(before);
        }
        self.cancel_rpc(job_id)
            .await
            .map_err(|error| error.op("cancel_job"))?;
        let mut after = self.job_status(job_id).await?;
        if after.state == JobState::Running && after.reason.is_none() {
            after.reason = Some("cancelling".into());
        }
        Ok(after)
    }
}

#[async_trait]
impl CancelClient for GcpBatchJobClient {
    async fn cancel_job(&self, name: &str) -> Result<(), String> {
        self.cancel_rpc(name)
            .await
            .map_err(|error| match error.code.as_str() {
                "not_found" => "not_found".to_string(),
                "feature_not_supported" => "not_implemented".to_string(),
                _ => error.message,
            })
    }
}

#[async_trait]
impl LoggingClient for GcpBatchJobClient {
    async fn list_log_entries(
        &self,
        project: &str,
        uid: &str,
        page_size: i32,
        page_token: &str,
    ) -> Result<LogPage, String> {
        let filter = format!(
            "logName=\"projects/{project}/logs/batch_task_logs\" AND labels.job_uid=\"{uid}\""
        );
        let mut body = json!({
            "resourceNames": [format!("projects/{project}")],
            "filter": filter,
            "pageSize": page_size.max(1),
            "orderBy": "timestamp desc",
        });
        if !page_token.is_empty() {
            body["pageToken"] = json!(page_token);
        }
        let response = self
            .send(
                Method::POST,
                &self.logging_url,
                "/entries:list",
                &[],
                Some(&body),
            )
            .await
            .map_err(|error| error.message)?;
        let entries = response
            .get("entries")
            .and_then(Value::as_array)
            .map(|items| items.iter().map(entry_text).collect())
            .unwrap_or_default();
        let next_page_token = response
            .get("nextPageToken")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        Ok(LogPage {
            entries,
            next_page_token,
        })
    }
}

#[async_trait]
impl RegionQuotaProbe for GcpBatchJobClient {
    async fn probe(&self, project: &str, regions: &[String]) -> Result<Vec<RegionQuota>, String> {
        let mut out = Vec::new();
        for region in regions {
            let path = format!("/projects/{project}/regions/{region}");
            match self
                .send(Method::GET, &self.compute_url, &path, &[], None)
                .await
            {
                Ok(value) => {
                    let available = value
                        .get("quotas")
                        .and_then(Value::as_array)
                        .map(|quotas| {
                            quotas
                                .iter()
                                .filter_map(|quota| {
                                    let metric = quota.get("metric")?.as_str()?.to_string();
                                    let limit = quota.get("limit")?.as_f64()?;
                                    let usage =
                                        quota.get("usage").and_then(Value::as_f64).unwrap_or(0.0);
                                    Some((metric, limit - usage))
                                })
                                .collect()
                        })
                        .unwrap_or_default();
                    out.push(RegionQuota {
                        region: region.clone(),
                        available: Some(available),
                    });
                }
                Err(_) => out.push(RegionQuota {
                    region: region.clone(),
                    available: None,
                }),
            }
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sandbox::types::JobCommand;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::mpsc;

    struct Stub {
        base: String,
        requests: mpsc::Receiver<String>,
    }

    fn server(responses: Vec<(u16, &'static str)>) -> Stub {
        let listener = TcpListener::bind("127.0.0.1:0").expect("listener");
        let address = listener.local_addr().expect("address");
        let (sender, receiver) = mpsc::channel();
        std::thread::spawn(move || {
            for (status, body) in responses {
                let (mut stream, _) = listener.accept().expect("accept");
                let mut raw = Vec::new();
                let mut buffer = [0u8; 4096];
                loop {
                    let size = stream.read(&mut buffer).expect("read");
                    if size == 0 {
                        break;
                    }
                    raw.extend_from_slice(&buffer[..size]);
                    let text = String::from_utf8_lossy(&raw);
                    let Some((head, rest)) = text.split_once("\r\n\r\n") else {
                        continue;
                    };
                    let length = head
                        .lines()
                        .find_map(|line| {
                            line.to_ascii_lowercase()
                                .strip_prefix("content-length: ")
                                .and_then(|value| value.trim().parse::<usize>().ok())
                        })
                        .unwrap_or(0);
                    if rest.len() >= length {
                        break;
                    }
                }
                sender
                    .send(String::from_utf8_lossy(&raw).to_string())
                    .expect("send");
                let response = format!(
                    "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                stream.write_all(response.as_bytes()).expect("write");
            }
        });
        Stub {
            base: format!("http://{address}"),
            requests: receiver,
        }
    }

    fn client(stub: &Stub) -> GcpBatchJobClient {
        GcpBatchJobClient::new(
            stub.base.clone(),
            stub.base.clone(),
            stub.base.clone(),
            Some("token".into()),
        )
        .expect("client")
    }

    fn spec() -> JobSpec {
        let mut spec = JobSpec::new(JobCommand::Shell("echo hello".into()));
        spec.image = Some("python:3.12".into());
        spec.backend_options.insert("project".into(), json!("proj"));
        spec.backend_options
            .insert("region".into(), json!("us-central1"));
        spec.backend_options.insert("job_id".into(), json!("job-1"));
        spec
    }

    const JOB_NAME: &str = "projects/proj/locations/us-central1/jobs/job-1";

    #[tokio::test]
    async fn submit_posts_a_batch_job_with_a_fingerprint() {
        let created = format!(r#"{{"name":"{JOB_NAME}"}}"#);
        let stub = server(vec![(200, Box::leak(created.into_boxed_str()))]);
        let accepted = client(&stub).submit_job(&spec()).await.expect("submit");
        assert_eq!(accepted, JOB_NAME);
        let request = stub
            .requests
            .recv_timeout(std::time::Duration::from_secs(3))
            .expect("request");
        assert!(
            request.starts_with(
                "POST /projects/proj/locations/us-central1/jobs?jobId=job-1&requestId="
            ),
            "{request}"
        );
        assert!(request.contains("python:3.12"));
        assert!(request.contains(FINGERPRINT_ANNOTATION));
        assert!(
            request
                .to_ascii_lowercase()
                .contains("authorization: bearer token")
        );
    }

    #[tokio::test]
    async fn status_carries_ownership_and_task_exit_code() {
        let job = r#"{
            "name":"projects/proj/locations/us-central1/jobs/job-1",
            "uid":"uid-1",
            "labels":{"hosted-job-owner":"abc123"},
            "status":{"state":"FAILED","startTime":"2026-01-02T03:04:05Z"}
        }"#;
        let tasks = r#"{"tasks":[{
            "name":"projects/proj/locations/us-central1/jobs/job-1/taskGroups/group0/tasks/0",
            "status":{"state":"FAILED","statusEvents":[
                {"taskState":"RUNNING","eventTime":"2026-01-02T03:04:06Z"},
                {"taskState":"FAILED","eventTime":"2026-01-02T03:05:06Z",
                 "description":"exit 7","taskExecution":{"exitCode":7}}
            ]}
        }]}"#;
        let stub = server(vec![(200, job), (200, tasks)]);
        let status = client(&stub).job_status(JOB_NAME).await.expect("status");
        assert_eq!(status.state, JobState::Failed);
        assert_eq!(status.exit_code, Some(7));
        assert_eq!(status.details["uid"], json!("uid-1"));
        assert_eq!(
            status.details["labels"]["hosted-job-owner"],
            json!("abc123")
        );
        assert!(status.started_at.is_some());
    }

    #[tokio::test]
    async fn cancel_posts_the_cancel_rpc_and_reports_the_outcome() {
        let running = r#"{"uid":"uid-1","status":{"state":"RUNNING"}}"#;
        let empty_tasks = r#"{"tasks":[]}"#;
        let cancelling = r#"{"uid":"uid-1","status":{"state":"CANCELLATION_IN_PROGRESS"}}"#;
        let stub = server(vec![
            (200, running),
            (200, empty_tasks),
            (200, "{}"),
            (200, cancelling),
            (200, empty_tasks),
        ]);
        let api_client = client(&stub);
        let status = HostedJobClient::cancel_job(&api_client, JOB_NAME, Some("uid-1"))
            .await
            .expect("cancel");
        assert_eq!(status.state, JobState::Running);
        assert_eq!(status.reason.as_deref(), Some("cancelling"));
        let mut rpc = None;
        for index in 0..5 {
            let request = stub
                .requests
                .recv_timeout(std::time::Duration::from_secs(3))
                .expect("request");
            if request.starts_with(&format!("POST /{JOB_NAME}:cancel")) {
                rpc = Some(request.clone());
            }
            assert!(
                request.starts_with("GET /projects/proj") || rpc.is_some(),
                "{index}: {request}"
            );
        }
        assert!(rpc.is_some(), "cancel RPC was not sent");
    }

    #[tokio::test]
    async fn logs_query_cloud_logging_by_job_uid() {
        let stub = server(vec![
            (200, r#"{"uid":"uid-1"}"#),
            (
                200,
                r#"{"entries":[{"jsonPayload":{"message":"new"}},{"textPayload":"old\n"}]}"#,
            ),
        ]);
        let logs = client(&stub)
            .job_logs(JOB_NAME, Some(10))
            .await
            .expect("logs");
        assert_eq!(logs, "old\nnew\n");
        let request = stub
            .requests
            .recv_timeout(std::time::Duration::from_secs(3))
            .expect("job");
        assert!(
            request.starts_with(&format!("GET /{JOB_NAME}")),
            "{request}"
        );
        let query = stub
            .requests
            .recv_timeout(std::time::Duration::from_secs(3))
            .expect("logs");
        assert!(query.starts_with("POST /entries:list"), "{query}");
        assert!(query.contains("batch_task_logs"));
        assert!(query.contains("uid-1"));
    }

    #[tokio::test]
    async fn quota_probe_reads_free_compute_quota() {
        let stub = server(vec![(
            200,
            r#"{"quotas":[
            {"metric":"CPUS","limit":24,"usage":8},
            {"metric":"SSD_TOTAL_GB","limit":500,"usage":100}
        ]}"#,
        )]);
        let quotas = client(&stub)
            .probe("proj", &["us-central1".into()])
            .await
            .expect("probe");
        assert_eq!(quotas.len(), 1);
        let available = quotas[0].available.as_ref().expect("available");
        assert_eq!(available["CPUS"], 16.0);
        assert_eq!(available["SSD_TOTAL_GB"], 400.0);
    }

    #[test]
    fn build_job_rejects_an_unknown_gpu() {
        let mut spec = spec();
        spec.gpu = Some("nonexistent:1".into());
        let error = build_job(&spec).expect_err("gpu");
        assert!(error.contains("Unknown GPU type"));
    }
}
