//! Remote hosted-jobs HTTP client.

use std::collections::BTreeMap;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::exceptions::SandboxError;
use crate::remote::RemoteSandboxError;
use crate::types::{JobSpec, JobState, Usage};

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct RemoteJobTaskFailure {
    #[serde(default)]
    pub task_id: String,
    #[serde(default)]
    pub index: i32,
    #[serde(default)]
    pub exit_code: Option<i32>,
    #[serde(default)]
    pub message: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct RemoteJobTasks {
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
    pub failures: Vec<RemoteJobTaskFailure>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct RemoteJobResult {
    #[serde(default)]
    pub job_id: String,
    #[serde(default)]
    pub stdout: String,
    #[serde(default)]
    pub stderr: String,
    #[serde(default)]
    pub exit_code: Option<i32>,
    #[serde(default)]
    pub usage: Option<Usage>,
    #[serde(default)]
    pub artifacts: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemoteJobStatus {
    pub job_id: String,
    pub state: JobState,
    #[serde(default)]
    pub created_at: Option<String>,
    #[serde(default)]
    pub updated_at: Option<String>,
    #[serde(default)]
    pub started_at: Option<String>,
    #[serde(default)]
    pub finished_at: Option<String>,
    #[serde(default)]
    pub idempotency_key: Option<String>,
    #[serde(default)]
    pub backend: Option<String>,
    #[serde(default)]
    pub tasks: Option<RemoteJobTasks>,
    #[serde(default)]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct RemoteJobList {
    #[serde(default)]
    pub jobs: Vec<RemoteJobStatus>,
    #[serde(default)]
    pub next_cursor: Option<String>,
}

#[derive(Debug, Clone)]
pub struct RemoteJobClient {
    base_url: String,
    api_key: Option<String>,
    http: reqwest::Client,
}

impl RemoteJobClient {
    pub fn new(base_url: &str, api_key: Option<String>) -> Result<Self, SandboxError> {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(120))
            .build()
            .map_err(|e| crate::exceptions::constructors::connection(e.to_string()))?;
        Ok(Self {
            base_url: base_url.trim_end_matches('/').to_string(),
            api_key,
            http,
        })
    }

    async fn request(
        &self,
        method: reqwest::Method,
        path: &str,
        payload: Option<&Value>,
        extra_headers: Option<&BTreeMap<String, String>>,
    ) -> Result<Value, RemoteSandboxError> {
        let url = format!("{}{path}", self.base_url);
        let mut req = self.http.request(method, &url);
        if let Some(key) = &self.api_key {
            req = req.header("Authorization", format!("Bearer {key}"));
        }
        if let Some(headers) = extra_headers {
            for (key, value) in headers {
                req = req.header(key, value);
            }
        }
        if let Some(payload) = payload {
            req = req.json(payload);
        }
        let response = req.send().await.map_err(|e| RemoteSandboxError {
            message: e.to_string(),
            status: None,
            code: None,
        })?;
        let status = response.status().as_u16();
        let body = response.text().await.unwrap_or_default();
        if !(200..300).contains(&status) {
            return Err(RemoteSandboxError {
                message: format!("HTTP {status}: {body}"),
                status: Some(status),
                code: serde_json::from_str::<Value>(&body)
                    .ok()
                    .and_then(|v| v.get("code").and_then(Value::as_str).map(String::from)),
            });
        }
        if body.is_empty() {
            return Ok(Value::Null);
        }
        serde_json::from_str(&body).map_err(|e| RemoteSandboxError {
            message: e.to_string(),
            status: Some(status),
            code: None,
        })
    }

    pub async fn submit(
        &self,
        spec: &JobSpec,
        idempotency_key: Option<&str>,
        labels: Option<&BTreeMap<String, String>>,
        extra_headers: Option<&BTreeMap<String, String>>,
    ) -> Result<RemoteJobStatus, RemoteSandboxError> {
        spec.validate().map_err(|e| RemoteSandboxError {
            message: e.message,
            status: None,
            code: Some(e.code.as_str().to_string()),
        })?;
        let mut payload = serde_json::to_value(spec).unwrap_or(Value::Null);
        if let Some(labels) = labels {
            if let Some(obj) = payload.as_object_mut() {
                obj.insert(
                    "labels".into(),
                    serde_json::to_value(labels).unwrap_or(Value::Null),
                );
            }
        }
        let mut headers = BTreeMap::new();
        if let Some(key) = idempotency_key {
            headers.insert("Idempotency-Key".to_string(), key.to_string());
        }
        if let Some(extra) = extra_headers {
            headers.extend(extra.clone());
        }
        let value = self
            .request(
                reqwest::Method::POST,
                "/v1/jobs",
                Some(&payload),
                Some(&headers),
            )
            .await?;
        serde_json::from_value(value).map_err(|e| RemoteSandboxError {
            message: e.to_string(),
            status: None,
            code: None,
        })
    }

    pub async fn list(
        &self,
        labels: Option<&BTreeMap<String, String>>,
        cursor: Option<&str>,
        limit: Option<i32>,
    ) -> Result<RemoteJobList, RemoteSandboxError> {
        let mut params = Vec::new();
        if let Some(labels) = labels {
            params.push(format!(
                "labels={}",
                urlencode(&serde_json::to_string(labels).unwrap_or_default())
            ));
        }
        if let Some(cursor) = cursor {
            params.push(format!("cursor={}", urlencode(cursor)));
        }
        if let Some(limit) = limit {
            params.push(format!("limit={limit}"));
        }
        let path = format!(
            "/v1/jobs{}",
            if params.is_empty() {
                String::new()
            } else {
                format!("?{}", params.join("&"))
            }
        );
        let value = self
            .request(reqwest::Method::GET, &path, None, None)
            .await?;
        serde_json::from_value(value).map_err(|e| RemoteSandboxError {
            message: e.to_string(),
            status: None,
            code: None,
        })
    }

    pub async fn find(
        &self,
        idempotency_key: &str,
    ) -> Result<Option<RemoteJobStatus>, RemoteSandboxError> {
        let mut headers = BTreeMap::new();
        headers.insert("Idempotency-Key".to_string(), idempotency_key.to_string());
        let value = self
            .request(reqwest::Method::GET, "/v1/jobs/find", None, Some(&headers))
            .await?;
        if value.is_null() {
            return Ok(None);
        }
        Ok(Some(serde_json::from_value(value).map_err(|e| {
            RemoteSandboxError {
                message: e.to_string(),
                status: None,
                code: None,
            }
        })?))
    }

    pub async fn status(&self, job_id: &str) -> Result<RemoteJobStatus, RemoteSandboxError> {
        let value = self
            .request(
                reqwest::Method::GET,
                &format!("/v1/jobs/{}", urlencode(job_id)),
                None,
                None,
            )
            .await?;
        serde_json::from_value(value).map_err(|e| RemoteSandboxError {
            message: e.to_string(),
            status: None,
            code: None,
        })
    }

    pub async fn result(
        &self,
        job_id: &str,
    ) -> Result<Option<RemoteJobResult>, RemoteSandboxError> {
        let value = self
            .request(
                reqwest::Method::GET,
                &format!("/v1/jobs/{}/result", urlencode(job_id)),
                None,
                None,
            )
            .await?;
        if value.is_null() {
            return Ok(None);
        }
        Ok(Some(serde_json::from_value(value).map_err(|e| {
            RemoteSandboxError {
                message: e.to_string(),
                status: None,
                code: None,
            }
        })?))
    }

    pub async fn logs(&self, job_id: &str, tail: i32) -> Result<String, RemoteSandboxError> {
        let value = self
            .request(
                reqwest::Method::GET,
                &format!("/v1/jobs/{}/logs?tail={}", urlencode(job_id), tail),
                None,
                None,
            )
            .await?;
        Ok(value
            .get("logs")
            .or_else(|| value.get("output"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string())
    }

    pub async fn wait(
        &self,
        job_id: &str,
        timeout_secs: Option<f64>,
        poll_secs: f64,
        on_poll: Option<&dyn Fn(&RemoteJobStatus)>,
    ) -> Result<RemoteJobStatus, RemoteSandboxError> {
        let start = std::time::Instant::now();
        loop {
            let status = self.status(job_id).await?;
            if let Some(callback) = on_poll {
                callback(&status);
            }
            if status.state.is_terminal() {
                return Ok(status);
            }
            if let Some(timeout) = timeout_secs {
                if start.elapsed().as_secs_f64() >= timeout {
                    return Err(RemoteSandboxError {
                        message: format!("Timed out waiting for job '{job_id}'"),
                        status: None,
                        code: Some("timeout".into()),
                    });
                }
            }
            tokio::time::sleep(Duration::from_secs_f64(poll_secs)).await;
        }
    }

    pub async fn cancel(&self, job_id: &str) -> Result<RemoteJobStatus, RemoteSandboxError> {
        let value = self
            .request(
                reqwest::Method::POST,
                &format!("/v1/jobs/{}/cancel", urlencode(job_id)),
                Some(&json!({})),
                None,
            )
            .await?;
        serde_json::from_value(value).map_err(|e| RemoteSandboxError {
            message: e.to_string(),
            status: None,
            code: None,
        })
    }
}

fn urlencode(value: &str) -> String {
    url::form_urlencoded::byte_serialize(value.as_bytes()).collect()
}
