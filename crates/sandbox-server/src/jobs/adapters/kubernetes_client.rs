//! Real `batch/v1` Jobs client for the hosted Kubernetes adapter.
//!
//! The adapter owns ownership checks; this module only talks to the API
//! server. Cluster access comes from `KUBERNETES_API_URL` (or the in-cluster
//! service host/port), a bearer token from `KUBERNETES_TOKEN` (or the pod's
//! service-account token file), and a default namespace from
//! `KUBERNETES_NAMESPACE` (or the service-account namespace file).

use std::collections::BTreeMap;
use std::sync::Arc;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use reqwest::Method;
use sandbox::exceptions::{ErrorKind, SandboxError, constructors};
use sandbox::types::{JobSpec, JobState, JobStatus};
use serde_json::{Value, json};
use sha2::Digest;

use super::{HostedJobClient, kubernetes};

pub const FINGERPRINT_ANNOTATION: &str = "bespokelabs.sandbox/spec-sha256";
pub const CANCELLED_ANNOTATION: &str = "bespokelabs.sandbox/cancelled";
const TOKEN_FILE: &str = "/var/run/secrets/kubernetes.io/serviceaccount/token";
const NAMESPACE_FILE: &str = "/var/run/secrets/kubernetes.io/serviceaccount/namespace";

#[derive(Clone, Debug)]
pub struct KubernetesJobClient {
    http: reqwest::Client,
    base_url: String,
    token: Option<String>,
    namespace: String,
}

impl KubernetesJobClient {
    pub fn new(
        base_url: impl Into<String>,
        token: Option<String>,
        namespace: impl Into<String>,
    ) -> Result<Self, String> {
        let base_url = base_url.into().trim_end_matches('/').to_string();
        if !base_url.starts_with("http://") && !base_url.starts_with("https://") {
            return Err("Invalid Kubernetes API URL".to_string());
        }
        let namespace = namespace.into();
        if namespace.is_empty() {
            return Err("Invalid Kubernetes namespace".to_string());
        }
        let http = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(120))
            .build()
            .map_err(|error| error.to_string())?;
        Ok(Self {
            http,
            base_url,
            token,
            namespace,
        })
    }

    /// Build a client from the process environment.
    pub fn from_environment() -> Result<Self, String> {
        Self::from_map(&std::env::vars().collect())
    }

    /// Build a client from an explicit environment map, falling back to the
    /// pod's own service account. No request is made here.
    pub fn from_map(environ: &BTreeMap<String, String>) -> Result<Self, String> {
        let configured = environ
            .get("KUBERNETES_API_URL")
            .filter(|value| !value.trim().is_empty())
            .cloned();
        let base_url = match configured {
            Some(url) => url,
            None => {
                let host = environ
                    .get("KUBERNETES_SERVICE_HOST")
                    .filter(|value| !value.trim().is_empty())
                    .ok_or_else(|| {
                        "KUBERNETES_API_URL or KUBERNETES_SERVICE_HOST is required".to_string()
                    })?;
                let port = environ
                    .get("KUBERNETES_SERVICE_PORT")
                    .filter(|value| !value.trim().is_empty())
                    .map(String::as_str)
                    .unwrap_or("443");
                format!("https://{host}:{port}")
            }
        };
        let token = environ
            .get("KUBERNETES_TOKEN")
            .filter(|value| !value.trim().is_empty())
            .cloned()
            .or_else(|| std::fs::read_to_string(TOKEN_FILE).ok())
            .map(|value| value.trim().to_string())
            .filter(|value| !value.is_empty());
        let namespace = environ
            .get("KUBERNETES_NAMESPACE")
            .filter(|value| !value.trim().is_empty())
            .cloned()
            .or_else(|| std::fs::read_to_string(NAMESPACE_FILE).ok())
            .map(|value| value.trim().to_string())
            .filter(|value| !value.is_empty())
            .unwrap_or_else(|| "default".to_string());
        Self::new(base_url, token, namespace)
    }

    pub fn client_factory(&self) -> super::ClientFactory {
        let client: Arc<dyn HostedJobClient> = Arc::new(self.clone());
        Arc::new(move || Arc::clone(&client))
    }

    async fn send(
        &self,
        method: Method,
        path: &str,
        query: &[(&str, String)],
        body: Option<&Value>,
        patch: bool,
    ) -> Result<Value, SandboxError> {
        let url = format!("{}{path}", self.base_url);
        let mut request = self.http.request(method, &url);
        if let Some(token) = &self.token {
            request = request.header("Authorization", format!("Bearer {token}"));
        }
        if patch {
            request = request.header("Content-Type", "application/json-patch+json");
        } else if body.is_some() {
            request = request.header("Content-Type", "application/json");
        }
        if !query.is_empty() {
            request = request.query(query);
        }
        if let Some(body) = body {
            request = request.json(body);
        }
        let response = request.send().await.map_err(|error| {
            constructors::connection(format!("Could not reach Kubernetes: {error}"))
                .backend("kubernetes")
        })?;
        let status = response.status().as_u16();
        let text = response.text().await.unwrap_or_default();
        if !(200..300).contains(&status) {
            let message = serde_json::from_str::<Value>(&text)
                .ok()
                .and_then(|value| {
                    value
                        .get("message")
                        .and_then(Value::as_str)
                        .map(str::to_string)
                })
                .unwrap_or_else(|| format!("HTTP {status}"));
            let message: String = message.chars().take(512).collect();
            let error = match status {
                401 | 403 => SandboxError::with_kind(ErrorKind::Authentication, message),
                404 => constructors::not_found(message),
                409 => constructors::config(message).code(sandbox::exceptions::ErrorCode::Conflict),
                _ => constructors::execution(message),
            };
            return Err(error.backend("kubernetes"));
        }
        if text.is_empty() {
            return Ok(Value::Null);
        }
        serde_json::from_str(&text).map_err(|_| {
            constructors::execution("Invalid JSON from Kubernetes").backend("kubernetes")
        })
    }
}

fn string_option(spec: &JobSpec, key: &str) -> Option<String> {
    spec.backend_options
        .get(key)
        .and_then(Value::as_str)
        .map(str::to_string)
}

fn count_option(spec: &JobSpec, key: &str, default: i64, minimum: i64) -> Result<i64, String> {
    match spec.backend_options.get(key) {
        None => Ok(default),
        Some(Value::Null) => Ok(default),
        Some(value) => {
            let number = value
                .as_i64()
                .ok_or_else(|| format!("backend_options[{key}] must be an integer"))?;
            if number < minimum {
                Err(format!("backend_options[{key}] must be at least {minimum}"))
            } else {
                Ok(number)
            }
        }
    }
}

fn job_name(spec: &JobSpec) -> Result<String, String> {
    let name = match string_option(spec, "job_id") {
        Some(name) => name,
        None => {
            let suffix = format!("{:016x}", rand::random::<u64>());
            format!(
                "{}-{}",
                string_option(spec, "job_id_prefix").unwrap_or_else(|| "job".into()),
                suffix
            )
        }
    };
    let valid = name.len() <= 63
        && name.starts_with(|c: char| c.is_ascii_lowercase())
        && name
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        && !name.ends_with('-');
    if !valid {
        return Err(format!("Invalid Kubernetes job id {name}"));
    }
    Ok(name)
}

fn job_manifest(name: &str, spec: &JobSpec) -> Result<Value, String> {
    let image = spec
        .image
        .as_deref()
        .filter(|v| !v.trim().is_empty())
        .ok_or_else(|| "JobSpec.image is required on kubernetes".to_string())?;
    let task_count = count_option(spec, "task_count", 1, 1)?;
    let parallelism = count_option(spec, "parallelism", task_count, 1)?;
    if parallelism > task_count {
        return Err("backend_options[parallelism] cannot exceed task_count".to_string());
    }
    let retries = count_option(spec, "max_retry_count", 0, 0)?;
    let ttl = match spec.backend_options.get("ttl_seconds_after_finished") {
        None | Some(Value::Null) => None,
        Some(value) => Some(value.as_i64().ok_or_else(|| {
            "backend_options[ttl_seconds_after_finished] must be an integer".to_string()
        })?),
    };
    let mut env: Vec<Value> = spec
        .env_vars
        .iter()
        .map(|(key, value)| json!({"name": key, "value": value}))
        .collect();
    env.push(json!({
        "name": "BATCH_TASK_INDEX",
        "valueFrom": {"fieldRef": {"fieldPath": "metadata.annotations['batch.kubernetes.io/job-completion-index']"}}
    }));
    env.push(json!({"name": "BATCH_TASK_COUNT", "value": task_count.to_string()}));

    let mut labels: BTreeMap<String, Value> = spec
        .labels
        .iter()
        .map(|(key, value)| (key.clone(), Value::String(value.clone())))
        .collect();
    labels.insert(
        kubernetes::MANAGED_BY_LABEL.into(),
        Value::String("bespokelabs-sandbox".into()),
    );
    labels.insert(kubernetes::KIND_LABEL.into(), Value::String("job".into()));
    labels.insert(kubernetes::ID_LABEL.into(), Value::String(name.into()));
    let mut pod_labels = labels.clone();
    if !spec.allow_internet {
        pod_labels.insert(
            kubernetes::EGRESS_LABEL.into(),
            Value::String("none".into()),
        );
    }

    let mut job_spec = json!({
        "completionMode": "Indexed",
        "completions": task_count,
        "parallelism": parallelism,
        "backoffLimit": retries,
        "activeDeadlineSeconds": spec.timeout_secs,
        "template": {
            "metadata": {"labels": pod_labels},
            "spec": {
                "restartPolicy": "Never",
                "containers": [{
                    "name": kubernetes::CONTAINER_NAME,
                    "image": image,
                    "command": spec.command.argv(),
                    "env": env
                }]
            }
        }
    });
    if let Some(ttl) = ttl {
        job_spec["ttlSecondsAfterFinished"] = json!(ttl);
    }
    let mut manifest = json!({
        "apiVersion": "batch/v1",
        "kind": "Job",
        "metadata": {"name": name, "labels": labels},
        "spec": job_spec
    });
    let fingerprint = crate::control_plane::store::canonical(&manifest);
    manifest["metadata"]["annotations"] =
        json!({FINGERPRINT_ANNOTATION: hex::encode(sha2::Sha256::digest(fingerprint.as_bytes()))});
    Ok(manifest)
}

fn timestamp(value: Option<&str>) -> Option<DateTime<Utc>> {
    value
        .and_then(|text| DateTime::parse_from_rfc3339(text).ok())
        .map(|time| time.with_timezone(&Utc))
}

fn condition(job: &Value, kind: &str) -> bool {
    job.pointer("/status/conditions")
        .and_then(Value::as_array)
        .is_some_and(|items| {
            items.iter().any(|item| {
                item.get("type").and_then(Value::as_str) == Some(kind)
                    && item.get("status").and_then(Value::as_str) == Some("True")
            })
        })
}

fn job_status(job_id: &str, job: &Value, pods: &[Value]) -> JobStatus {
    let cancelled = job
        .get("metadata")
        .and_then(|value| value.get("annotations"))
        .and_then(|value| value.get(CANCELLED_ANNOTATION))
        .and_then(Value::as_str)
        == Some("true")
        || job.pointer("/spec/suspend") == Some(&Value::Bool(true));
    let failed_pod = pods
        .iter()
        .find(|pod| pod.pointer("/status/phase").and_then(Value::as_str) == Some("Failed"));
    let exit_code = failed_pod
        .and_then(|pod| pod.pointer("/status/containerStatuses"))
        .and_then(Value::as_array)
        .and_then(|statuses| {
            statuses.iter().find_map(|status| {
                status
                    .pointer("/terminated/exitCode")
                    .and_then(Value::as_i64)
                    .map(|code| code as i32)
            })
        });
    let (state, reason) = if condition(job, "Complete") {
        (JobState::Succeeded, None)
    } else if cancelled {
        (JobState::Cancelled, Some("cancelled".to_string()))
    } else if condition(job, "Failed") || failed_pod.is_some() {
        (JobState::Failed, Some("job_failed".to_string()))
    } else if pods
        .iter()
        .any(|pod| pod.pointer("/status/phase").and_then(Value::as_str) == Some("Running"))
    {
        (JobState::Running, None)
    } else {
        (JobState::Pending, None)
    };
    let mut status = JobStatus::new(job_id, state);
    status.exit_code = exit_code;
    status.reason = reason;
    status.started_at = timestamp(job.pointer("/status/startTime").and_then(Value::as_str));
    status.finished_at = timestamp(
        job.pointer("/status/completionTime")
            .and_then(Value::as_str),
    );
    status
        .details
        .insert("backend".into(), Value::String("kubernetes".into()));
    if let Some(uid) = job.pointer("/metadata/uid").and_then(Value::as_str) {
        status
            .details
            .insert("uid".into(), Value::String(uid.into()));
    }
    if let Some(labels) = job.pointer("/metadata/labels").cloned() {
        status.details.insert("labels".into(), labels);
    }
    status
}

fn ordered_pods(mut pods: Vec<Value>) -> Vec<Value> {
    pods.sort_by_key(|pod| {
        pod.get("metadata")
            .and_then(|value| value.get("annotations"))
            .and_then(|value| value.get("batch.kubernetes.io/job-completion-index"))
            .and_then(Value::as_str)
            .and_then(|value| value.parse::<i64>().ok())
            .unwrap_or(0)
    });
    pods
}

#[async_trait]
impl HostedJobClient for KubernetesJobClient {
    async fn submit_job(&self, spec: &JobSpec) -> Result<String, SandboxError> {
        let name = job_name(spec).map_err(constructors::config)?;
        let namespace = string_option(spec, "namespace").unwrap_or_else(|| self.namespace.clone());
        let manifest = job_manifest(&name, spec).map_err(constructors::config)?;
        let path = format!("/apis/batch/v1/namespaces/{namespace}/jobs");
        match self
            .send(Method::POST, &path, &[], Some(&manifest), false)
            .await
        {
            Ok(_) => {}
            Err(error) if error.code.as_str() == "conflict" => {
                let existing = self
                    .send(Method::GET, &format!("{path}/{name}"), &[], None, false)
                    .await?;
                let stored = existing
                    .get("metadata")
                    .and_then(|value| value.get("annotations"))
                    .and_then(|value| value.get(FINGERPRINT_ANNOTATION))
                    .and_then(Value::as_str);
                let expected = manifest
                    .get("metadata")
                    .and_then(|value| value.get("annotations"))
                    .and_then(|value| value.get(FINGERPRINT_ANNOTATION))
                    .and_then(Value::as_str);
                if stored != expected {
                    return Err(constructors::config(
                        "Kubernetes job already exists with a different spec",
                    )
                    .backend("kubernetes")
                    .op("submit_job"));
                }
            }
            Err(error) => return Err(error.op("submit_job")),
        }
        Ok(format!("{namespace}/{name}"))
    }

    async fn job_status(&self, job_id: &str) -> Result<JobStatus, SandboxError> {
        let (namespace, name) = kubernetes::parse_job_id(job_id)
            .ok_or_else(|| constructors::config("Not a Kubernetes job id").backend("kubernetes"))?;
        let job_path = format!("/apis/batch/v1/namespaces/{namespace}/jobs/{name}");
        let job = match self.send(Method::GET, &job_path, &[], None, false).await {
            Ok(job) => job,
            Err(error) if error.code.as_str() == "not_found" => {
                return Ok(JobStatus::new(job_id, JobState::Unknown));
            }
            Err(error) => return Err(error.op("job_status")),
        };
        let selector = format!(
            "{}={},{}",
            kubernetes::ID_LABEL,
            name,
            format!("{}=job", kubernetes::KIND_LABEL)
        );
        let pods = self
            .send(
                Method::GET,
                &format!("/api/v1/namespaces/{namespace}/pods"),
                &[("labelSelector", selector)],
                None,
                false,
            )
            .await
            .map_err(|error| error.op("job_status"))?;
        let pods = pods
            .get("items")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        Ok(job_status(job_id, &job, &pods))
    }

    async fn job_logs(&self, job_id: &str, tail: Option<i32>) -> Result<String, SandboxError> {
        let (namespace, name) = kubernetes::parse_job_id(job_id)
            .ok_or_else(|| constructors::config("Not a Kubernetes job id").backend("kubernetes"))?;
        let selector = format!(
            "{}={},{}",
            kubernetes::ID_LABEL,
            name,
            format!("{}=job", kubernetes::KIND_LABEL)
        );
        let pods = self
            .send(
                Method::GET,
                &format!("/api/v1/namespaces/{namespace}/pods"),
                &[("labelSelector", selector)],
                None,
                false,
            )
            .await
            .map_err(|error| error.op("job_logs"))?;
        let pods = ordered_pods(
            pods.get("items")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default(),
        );
        let mut lines: Vec<String> = Vec::new();
        for pod in pods {
            let Some(pod_name) = pod.pointer("/metadata/name").and_then(Value::as_str) else {
                continue;
            };
            let query = tail
                .filter(|value| *value > 0)
                .map(|value| {
                    vec![
                        ("tailLines", value.to_string()),
                        ("container", kubernetes::CONTAINER_NAME.into()),
                    ]
                })
                .unwrap_or_else(|| vec![("container", kubernetes::CONTAINER_NAME.into())]);
            let response = self
                .send(
                    Method::GET,
                    &format!("/api/v1/namespaces/{namespace}/pods/{pod_name}/log"),
                    &query,
                    None,
                    false,
                )
                .await;
            match response {
                Ok(Value::String(text)) => lines.extend(text.lines().map(str::to_string)),
                Ok(_) => {}
                Err(error) if error.code.as_str() == "not_found" => continue,
                Err(error) => return Err(error.op("job_logs")),
            }
        }
        if let Some(tail) = tail {
            if tail >= 0 && lines.len() > tail as usize {
                lines = lines.split_off(lines.len() - tail as usize);
            }
        }
        Ok(lines.into_iter().map(|line| format!("{line}\n")).collect())
    }

    async fn cancel_job(
        &self,
        job_id: &str,
        _uid: Option<&str>,
    ) -> Result<JobStatus, SandboxError> {
        let (namespace, name) = kubernetes::parse_job_id(job_id)
            .ok_or_else(|| constructors::config("Not a Kubernetes job id").backend("kubernetes"))?;
        let path = format!("/apis/batch/v1/namespaces/{namespace}/jobs/{name}");
        let patch = json!([
            {"op": "add", "path": "/spec/suspend", "value": true},
            {
                "op": "add",
                "path": format!("/metadata/annotations/{}", CANCELLED_ANNOTATION.replace('/', "~1")),
                "value": "true"
            }
        ]);
        match self
            .send(Method::PATCH, &path, &[], Some(&patch), true)
            .await
        {
            Ok(_) => {
                let mut status = JobStatus::new(job_id, JobState::Running);
                status.reason = Some("cancelling".to_string());
                Ok(status)
            }
            Err(error) if error.code.as_str() == "not_found" => {
                let mut status = JobStatus::new(job_id, JobState::Unknown);
                status.reason = Some("job_not_found".to_string());
                Ok(status)
            }
            Err(error) => Err(error.op("cancel_job")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sandbox::types::JobCommand;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::mpsc;

    fn server(responses: Vec<&'static str>) -> (String, mpsc::Receiver<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("listener");
        let address = listener.local_addr().expect("address");
        let (sender, receiver) = mpsc::channel();
        std::thread::spawn(move || {
            for body in responses {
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
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                stream.write_all(response.as_bytes()).expect("write");
            }
        });
        (format!("http://{address}"), receiver)
    }

    fn client(base_url: &str) -> KubernetesJobClient {
        KubernetesJobClient::new(base_url, Some("token".into()), "default").expect("client")
    }

    fn spec() -> JobSpec {
        let mut spec = JobSpec::new(JobCommand::Shell("echo hello".into()));
        spec.image = Some("busybox:latest".into());
        spec.labels
            .insert("hosted-job-owner".into(), "abc123".into());
        spec.backend_options
            .insert("namespace".into(), json!("team"));
        spec.backend_options.insert("job_id".into(), json!("job-1"));
        spec
    }

    #[tokio::test]
    async fn submit_posts_a_manifest_with_a_fingerprint() {
        let (url, requests) = server(vec![r#"{"metadata":{"name":"job-1"}}"#]);
        let accepted = client(&url).submit_job(&spec()).await.expect("submitted");
        assert_eq!(accepted, "team/job-1");
        let request = requests
            .recv_timeout(std::time::Duration::from_secs(3))
            .expect("request");
        assert!(
            request.starts_with("POST /apis/batch/v1/namespaces/team/jobs "),
            "{request}"
        );
        assert!(request.contains("busybox:latest"));
        assert!(request.contains(FINGERPRINT_ANNOTATION));
        assert!(request.contains("BATCH_TASK_COUNT"));
        assert!(
            request
                .to_ascii_lowercase()
                .contains("authorization: bearer token")
        );
    }

    #[tokio::test]
    async fn status_maps_job_conditions_and_carries_ownership() {
        let job = r#"{
            "metadata": {"uid":"uid-1","labels":{"hosted-job-owner":"abc123"}},
            "status": {"startTime":"2026-01-02T03:04:05Z","conditions":[{"type":"Complete","status":"True"}]}
        }"#;
        let pods =
            r#"{"items":[{"metadata":{"name":"job-1-abc"},"status":{"phase":"Succeeded"}}]}"#;
        let (url, _requests) = server(vec![job, pods]);
        let status = client(&url).job_status("team/job-1").await.expect("status");
        assert_eq!(status.state, JobState::Succeeded);
        assert_eq!(status.details["uid"], json!("uid-1"));
        assert_eq!(
            status.details["labels"]["hosted-job-owner"],
            json!("abc123")
        );
        assert!(status.started_at.is_some());
    }

    #[tokio::test]
    async fn cancel_sends_a_json_patch_that_suspends_the_job() {
        let (url, requests) = server(vec![r#"{}"#]);
        let status = client(&url)
            .cancel_job("team/job-1", Some("uid-1"))
            .await
            .expect("cancelled");
        assert_eq!(status.state, JobState::Running);
        assert_eq!(status.reason.as_deref(), Some("cancelling"));
        let request = requests
            .recv_timeout(std::time::Duration::from_secs(3))
            .expect("request");
        assert!(
            request.starts_with("PATCH /apis/batch/v1/namespaces/team/jobs/job-1 "),
            "{request}"
        );
        assert!(request.contains("application/json-patch+json"));
        assert!(request.contains("/spec/suspend"));
    }
}
