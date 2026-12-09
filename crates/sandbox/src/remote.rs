//! Remote sandbox HTTP client.

use std::collections::BTreeMap;
use std::fmt;
use std::time::Duration;

use serde_json::{Map, Value, json};

use crate::callbacks::ExternalFunctions;
use crate::exceptions::{SandboxError, constructors};
use crate::types::{
    AgentRunResult, ExposedPort, FileInfo, NetworkPolicy, SandboxResult, SnapshotInfo, SnapshotKind,
};

/// Error returned by the remote sandboxes service.
#[derive(Debug, Clone)]
pub struct RemoteSandboxError {
    pub message: String,
    pub status: Option<u16>,
    pub code: Option<String>,
}

impl fmt::Display for RemoteSandboxError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}
impl std::error::Error for RemoteSandboxError {}

#[derive(Debug, Clone, Default)]
pub struct RemoteSandboxResult {
    pub result: SandboxResult,
    pub sandbox_id: String,
}

#[derive(Debug, Clone, Default)]
pub struct RemoteAgentRunResult {
    pub base: RemoteSandboxResult,
    pub run: AgentRunResult,
}

#[derive(Debug, Clone)]
pub struct RemoteSandboxClient {
    base_url: String,
    api_key: Option<String>,
    http: reqwest::Client,
}

impl RemoteSandboxClient {
    pub fn new(base_url: &str, api_key: Option<String>) -> Result<Self, SandboxError> {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(120))
            .build()
            .map_err(|e| constructors::connection(e.to_string()))?;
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
    ) -> Result<Value, RemoteSandboxError> {
        let url = format!("{}{path}", self.base_url);
        let mut req = self.http.request(method, &url);
        if let Some(key) = &self.api_key {
            req = req.header("Authorization", format!("Bearer {key}"));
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
            let code = serde_json::from_str::<Value>(&body).ok().and_then(|v| {
                v.get("code")
                    .or_else(|| v.get("error"))
                    .and_then(Value::as_str)
                    .map(String::from)
            });
            return Err(RemoteSandboxError {
                message: format!("HTTP {status}: {body}"),
                status: Some(status),
                code,
            });
        }
        if body.is_empty() {
            return Ok(Value::Null);
        }
        serde_json::from_str(&body).map_err(|e| RemoteSandboxError {
            message: format!("Invalid response JSON: {e}"),
            status: Some(status),
            code: None,
        })
    }

    pub async fn create(
        &self,
        config: &crate::types::SandboxConfig,
    ) -> Result<RemoteSandbox, RemoteSandboxError> {
        let value = self
            .request(
                reqwest::Method::POST,
                "/v1/sandboxes",
                Some(&serde_json::to_value(config).unwrap_or(Value::Null)),
            )
            .await?;
        let id = value
            .get("id")
            .or_else(|| value.get("sandbox_id"))
            .and_then(Value::as_str)
            .ok_or_else(|| RemoteSandboxError {
                message: "Create response missing sandbox id".into(),
                status: None,
                code: None,
            })?
            .to_string();
        Ok(RemoteSandbox::new(self.clone(), id))
    }

    pub async fn get(&self, sandbox_id: &str) -> Result<Map<String, Value>, RemoteSandboxError> {
        let value = self
            .request(
                reqwest::Method::GET,
                &format!("/v1/sandboxes/{sandbox_id}"),
                None,
            )
            .await?;
        Ok(value.as_object().cloned().unwrap_or_default())
    }

    pub fn attach(&self, sandbox_id: &str) -> RemoteSandbox {
        RemoteSandbox::new(self.clone(), sandbox_id.to_string())
    }

    pub async fn list(
        &self,
        labels: Option<&BTreeMap<String, String>>,
    ) -> Result<Vec<Map<String, Value>>, RemoteSandboxError> {
        let value = self
            .request(reqwest::Method::GET, "/v1/sandboxes", None)
            .await?;
        let mut rows = match value {
            Value::Array(items) => items
                .into_iter()
                .filter_map(|v| v.as_object().cloned())
                .collect::<Vec<_>>(),
            Value::Object(obj) => obj
                .get("sandboxes")
                .and_then(Value::as_array)
                .map(|items| {
                    items
                        .iter()
                        .filter_map(|v| v.as_object().cloned())
                        .collect()
                })
                .unwrap_or_default(),
            _ => Vec::new(),
        };
        if let Some(wanted) = labels {
            rows.retain(|row| {
                let row_labels = row.get("labels").and_then(Value::as_object);
                wanted.iter().all(|(k, v)| {
                    row_labels
                        .and_then(|labels| labels.get(k))
                        .and_then(Value::as_str)
                        == Some(v.as_str())
                })
            });
        }
        Ok(rows)
    }

    pub async fn terminate_by_labels(
        &self,
        labels: &BTreeMap<String, String>,
    ) -> Result<Vec<Map<String, Value>>, RemoteSandboxError> {
        let rows = self.list(Some(labels)).await?;
        for row in &rows {
            if let Some(id) = row.get("id").and_then(Value::as_str) {
                let _ = self
                    .request(
                        reqwest::Method::DELETE,
                        &format!("/v1/sandboxes/{id}"),
                        None,
                    )
                    .await;
            }
        }
        Ok(rows)
    }

    pub async fn list_snapshots(&self) -> Result<Vec<Value>, RemoteSandboxError> {
        let value = self
            .request(reqwest::Method::GET, "/v1/snapshots", None)
            .await?;
        Ok(value.as_array().cloned().unwrap_or_default())
    }

    pub async fn costs(
        &self,
        start: Option<&str>,
        end: Option<&str>,
    ) -> Result<Value, RemoteSandboxError> {
        let mut path = "/v1/costs".to_string();
        let mut params = Vec::new();
        if let Some(start) = start {
            params.push(format!("start={}", urlencode(start)));
        }
        if let Some(end) = end {
            params.push(format!("end={}", urlencode(end)));
        }
        if !params.is_empty() {
            path.push('?');
            path.push_str(&params.join("&"));
        }
        self.request(reqwest::Method::GET, &path, None).await
    }

    pub async fn reconciliation(&self) -> Result<Value, RemoteSandboxError> {
        self.request(reqwest::Method::GET, "/v1/reconciliation", None)
            .await
    }

    pub async fn reconcile(&self, backend: &str) -> Result<Value, RemoteSandboxError> {
        self.request(
            reqwest::Method::POST,
            "/v1/reconciliation",
            Some(&json!({"backend": backend})),
        )
        .await
    }
}

/// A live sandbox managed by a remote control plane.
#[derive(Clone)]
pub struct RemoteSandbox {
    client: RemoteSandboxClient,
    sandbox_id: String,
}

impl RemoteSandbox {
    pub fn new(client: RemoteSandboxClient, sandbox_id: String) -> Self {
        Self { client, sandbox_id }
    }

    pub fn sandbox_id(&self) -> &str {
        &self.sandbox_id
    }

    pub fn is_alive(&self) -> bool {
        true
    }

    pub async fn execute_code(
        &self,
        code: &str,
        language: &str,
    ) -> Result<RemoteSandboxResult, RemoteSandboxError> {
        self.execute("execute_code", json!({"code": code, "language": language}))
            .await
    }

    pub async fn execute_code_with_callbacks(
        &self,
        _code: &str,
        _language: &str,
        _callbacks: &ExternalFunctions,
    ) -> Result<RemoteSandboxResult, RemoteSandboxError> {
        Err(RemoteSandboxError {
            message: "external_functions cannot be sent over HTTP; use local Monty".into(),
            status: None,
            code: Some("feature_not_supported".into()),
        })
    }

    pub async fn execute_command(
        &self,
        command: &str,
        args: Option<&[String]>,
    ) -> Result<RemoteSandboxResult, RemoteSandboxError> {
        self.execute(
            "execute_command",
            json!({"command": command, "args": args.unwrap_or(&[])}),
        )
        .await
    }

    async fn execute(
        &self,
        op: &str,
        payload: Value,
    ) -> Result<RemoteSandboxResult, RemoteSandboxError> {
        let value = self
            .client
            .request(
                reqwest::Method::POST,
                &format!("/v1/sandboxes/{}/{}", self.sandbox_id, op),
                Some(&payload),
            )
            .await?;
        Ok(RemoteSandboxResult {
            result: parse_result(&value),
            sandbox_id: self.sandbox_id.clone(),
        })
    }

    pub async fn run_agent(
        &self,
        prompt: &str,
        harness: &str,
    ) -> Result<RemoteAgentRunResult, RemoteSandboxError> {
        let value = self
            .client
            .request(
                reqwest::Method::POST,
                &format!("/v1/sandboxes/{}/run_agent", self.sandbox_id),
                Some(&json!({"prompt": prompt, "harness": harness})),
            )
            .await?;
        let result = parse_result(&value);
        let usage = value
            .get("usage")
            .and_then(|v| serde_json::from_value(v.clone()).ok())
            .unwrap_or_default();
        Ok(RemoteAgentRunResult {
            base: RemoteSandboxResult {
                result,
                sandbox_id: self.sandbox_id.clone(),
            },
            run: AgentRunResult {
                text: value
                    .get("text")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
                usage,
                raw: value.as_object().map(|o| Value::Object(o.clone())),
                ..AgentRunResult::default()
            },
        })
    }

    pub async fn set_network(&self, policy: &NetworkPolicy) -> Result<(), RemoteSandboxError> {
        self.client
            .request(
                reqwest::Method::PATCH,
                &format!("/v1/sandboxes/{}/network", self.sandbox_id),
                Some(&serde_json::to_value(policy).unwrap_or(Value::Null)),
            )
            .await?;
        Ok(())
    }

    pub async fn list_files(&self, path: &str) -> Result<Vec<FileInfo>, RemoteSandboxError> {
        let value = self
            .client
            .request(
                reqwest::Method::GET,
                &format!(
                    "/v1/sandboxes/{}/files?path={}",
                    self.sandbox_id,
                    urlencode(path)
                ),
                None,
            )
            .await?;
        Ok(parse_files(&value))
    }

    pub async fn read_file(&self, path: &str) -> Result<Vec<u8>, RemoteSandboxError> {
        let value = self
            .client
            .request(
                reqwest::Method::GET,
                &format!(
                    "/v1/sandboxes/{}/files/read?path={}",
                    self.sandbox_id,
                    urlencode(path)
                ),
                None,
            )
            .await?;
        Ok(value
            .get("content")
            .and_then(Value::as_str)
            .map(|s| s.as_bytes().to_vec())
            .unwrap_or_default())
    }

    pub async fn write_file(&self, path: &str, content: &[u8]) -> Result<(), RemoteSandboxError> {
        self.client
            .request(
                reqwest::Method::PUT,
                &format!(
                    "/v1/sandboxes/{}/files/write?path={}",
                    self.sandbox_id,
                    urlencode(path)
                ),
                Some(&json!({"content": String::from_utf8_lossy(content)})),
            )
            .await?;
        Ok(())
    }

    pub async fn upload_file(
        &self,
        local_path: &str,
        remote_path: &str,
    ) -> Result<(), RemoteSandboxError> {
        let content = std::fs::read(local_path).map_err(|e| RemoteSandboxError {
            message: e.to_string(),
            status: None,
            code: None,
        })?;
        self.write_file(remote_path, &content).await
    }

    pub async fn download_file(
        &self,
        remote_path: &str,
        local_path: &str,
    ) -> Result<(), RemoteSandboxError> {
        let content = self.read_file(remote_path).await?;
        std::fs::write(local_path, content).map_err(|e| RemoteSandboxError {
            message: e.to_string(),
            status: None,
            code: None,
        })
    }

    pub async fn snapshot(
        &self,
        kind: Option<SnapshotKind>,
    ) -> Result<SnapshotInfo, RemoteSandboxError> {
        let payload = kind
            .map(|k| json!({"kind": k.as_str()}))
            .unwrap_or(Value::Null);
        let value = self
            .client
            .request(
                reqwest::Method::POST,
                &format!("/v1/sandboxes/{}/snapshot", self.sandbox_id),
                Some(&payload),
            )
            .await?;
        serde_json::from_value(value).map_err(|e| RemoteSandboxError {
            message: e.to_string(),
            status: None,
            code: None,
        })
    }

    pub async fn suspend(&self) -> Result<(), RemoteSandboxError> {
        self.lifecycle("suspend").await
    }

    pub async fn wake(&self) -> Result<(), RemoteSandboxError> {
        self.lifecycle("wake").await
    }

    async fn lifecycle(&self, op: &str) -> Result<(), RemoteSandboxError> {
        self.client
            .request(
                reqwest::Method::POST,
                &format!("/v1/sandboxes/{}/{op}", self.sandbox_id),
                None,
            )
            .await?;
        Ok(())
    }

    pub async fn expose_port(&self, port: i32) -> Result<ExposedPort, RemoteSandboxError> {
        let value = self
            .client
            .request(
                reqwest::Method::POST,
                &format!("/v1/sandboxes/{}/ports", self.sandbox_id),
                Some(&json!({"port": port})),
            )
            .await?;
        serde_json::from_value(value).map_err(|e| RemoteSandboxError {
            message: e.to_string(),
            status: None,
            code: None,
        })
    }

    pub async fn destroy(&self) -> Result<(), RemoteSandboxError> {
        self.client
            .request(
                reqwest::Method::DELETE,
                &format!("/v1/sandboxes/{}", self.sandbox_id),
                None,
            )
            .await?;
        Ok(())
    }
}

fn parse_result(value: &Value) -> SandboxResult {
    SandboxResult {
        stdout: value
            .get("stdout")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
        stderr: value
            .get("stderr")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
        exit_code: value.get("exit_code").and_then(Value::as_i64).unwrap_or(0) as i32,
    }
}

fn parse_files(value: &Value) -> Vec<FileInfo> {
    let array = value
        .as_array()
        .or_else(|| value.get("files").and_then(Value::as_array));
    array
        .map(|items| {
            items
                .iter()
                .filter_map(|item| {
                    Some(FileInfo {
                        path: item.get("path")?.as_str()?.to_string(),
                        is_dir: item.get("is_dir").and_then(Value::as_bool).unwrap_or(false),
                        size: item.get("size").and_then(Value::as_i64),
                    })
                })
                .collect()
        })
        .unwrap_or_default()
}

fn urlencode(value: &str) -> String {
    url::form_urlencoded::byte_serialize(value.as_bytes()).collect()
}
