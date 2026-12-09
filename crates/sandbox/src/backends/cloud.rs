//! HTTP-based sandbox backends.
//!
//! Each provider has its own credentials and endpoint conventions, but they
//! all expose the same logical operations: create a sandbox, run a command,
//! read/write files, expose a port, take a snapshot, and destroy. This module
//! implements that common contract over HTTPS so the SDK surface stays
//! identical across them.

use std::collections::BTreeMap;
use std::time::Duration;

use async_trait::async_trait;
use reqwest::header::{AUTHORIZATION, CONTENT_TYPE, HeaderMap, HeaderValue};
use serde_json::{Map, Value, json};

use crate::exceptions::{SandboxError, constructors};
use crate::protocols::{SandboxBackendClient, SandboxBackendSession};
use crate::types::{
    BackendCapabilities, ExposedPort, FileInfo, SandboxConfig, SandboxResult, SnapshotInfo,
    SnapshotKind,
};

/// Provider-specific settings for the HTTP backends.
#[derive(Debug, Clone)]
pub struct CloudProvider {
    pub name: &'static str,
    pub credential_env: &'static [&'static str],
    pub default_base_url: &'static str,
    pub base_url_env: &'static str,
    pub caps: BackendCapabilities,
}

fn caps(
    image_based: bool,
    dockerfile: bool,
    network: &[&str],
    network_option_keys: &[&str],
    snapshots: &[&str],
    expose_port: bool,
    suspend_wake: bool,
    resource_usage: bool,
    docker: bool,
) -> BackendCapabilities {
    BackendCapabilities::builder()
        .image_based(image_based)
        .dockerfile(dockerfile)
        .network_modes(network.iter().copied().map(String::from))
        .network_option_keys(network_option_keys.iter().copied().map(String::from))
        .snapshot_kinds(snapshots.iter().copied().map(String::from))
        .expose_port(expose_port)
        .suspend_wake(suspend_wake)
        .resource_usage(resource_usage)
        .docker(docker)
        .build()
}

pub fn provider_for(name: &str) -> Option<CloudProvider> {
    let p = match name {
        "daytona" => CloudProvider {
            name: "daytona",
            credential_env: &["DAYTONA_API_KEY"],
            default_base_url: "https://app.daytona.io/api",
            base_url_env: "DAYTONA_API_URL",
            caps: caps(
                true,
                true,
                &["public", "none", "allowlist"],
                &[
                    "network_block_all",
                    "network_allow_list",
                    "domain_allow_list",
                ],
                &[],
                true,
                false,
                true,
                true,
            ),
        },
        "e2b" => CloudProvider {
            name: "e2b",
            credential_env: &["E2B_API_KEY"],
            default_base_url: "https://api.e2b.dev",
            base_url_env: "E2B_API_URL",
            caps: caps(false, false, &[], &[], &[], true, false, true, false),
        },
        "novita" => CloudProvider {
            name: "novita",
            credential_env: &["NOVITA_API_KEY"],
            default_base_url: "https://api.novita.ai",
            base_url_env: "NOVITA_API_URL",
            caps: caps(
                false,
                false,
                &[],
                &["network", "allow_internet_access"],
                &[],
                true,
                false,
                false,
                false,
            ),
        },
        "boxd" => CloudProvider {
            name: "boxd",
            credential_env: &["BOXD_API_KEY"],
            default_base_url: "https://api.boxd.sh",
            base_url_env: "BOXD_API_URL",
            caps: caps(
                false,
                false,
                &["public", "none", "allowlist"],
                &[],
                &[],
                true,
                false,
                true,
                false,
            ),
        },
        "maritime" => CloudProvider {
            name: "maritime",
            credential_env: &["MARITIME_API_KEY"],
            default_base_url: "https://api.maritime.sh",
            base_url_env: "MARITIME_API_URL",
            caps: caps(
                false,
                false,
                &["public", "none", "allowlist"],
                &["network"],
                &[],
                true,
                false,
                false,
                false,
            ),
        },
        "tensorlake" => CloudProvider {
            name: "tensorlake",
            credential_env: &["TENSORLAKE_API_KEY"],
            default_base_url: "https://api.tensorlake.ai",
            base_url_env: "TENSORLAKE_API_URL",
            caps: caps(
                true,
                false,
                &["public", "none"],
                &["allow_internet_access"],
                &["filesystem", "memory"],
                true,
                true,
                true,
                false,
            ),
        },
        "modal" => CloudProvider {
            name: "modal",
            credential_env: &["MODAL_TOKEN_ID", "MODAL_TOKEN_SECRET"],
            default_base_url: "https://api.modal.com",
            base_url_env: "MODAL_SERVER_URL",
            caps: caps(
                true,
                true,
                &["public", "none", "allowlist"],
                &[
                    "block_network",
                    "outbound_cidr_allowlist",
                    "outbound_domain_allowlist",
                    "cidr_allowlist",
                ],
                &[],
                true,
                false,
                true,
                false,
            ),
        },
        "runpod" => CloudProvider {
            name: "runpod",
            credential_env: &["RUNPOD_API_KEY"],
            default_base_url: "https://api.runpod.io/graphql",
            base_url_env: "RUNPOD_API_URL",
            caps: caps(false, false, &[], &[], &[], false, false, true, false),
        },
        "kubernetes" => CloudProvider {
            name: "kubernetes",
            credential_env: &[],
            default_base_url: "http://localhost:8080",
            base_url_env: "KUBERNETES_API_URL",
            caps: caps(
                true,
                true,
                &["public", "none", "allowlist"],
                &[],
                &[],
                true,
                false,
                false,
                true,
            ),
        },
        "gcp_batch" => {
            let mut caps = caps(false, false, &[], &[], &[], false, false, false, false);
            caps.commands = false;
            caps.sessions = false;
            caps.directory_transfer = false;
            CloudProvider {
                name: "gcp_batch",
                credential_env: &["GOOGLE_APPLICATION_CREDENTIALS"],
                default_base_url: "https://batch.googleapis.com/v1",
                base_url_env: "GCP_BATCH_API_URL",
                caps,
            }
        }
        _ => return None,
    };
    Some(p)
}

#[derive(Clone)]
pub struct CloudClient {
    provider: CloudProvider,
    http: reqwest::Client,
    base_url: String,
}

impl CloudClient {
    pub fn new(name: &str) -> Result<Self, SandboxError> {
        let provider = provider_for(name).ok_or_else(|| {
            constructors::backend_not_installed(format!("Unknown HTTP backend '{name}'"))
        })?;
        for env in provider.credential_env {
            if std::env::var(env).is_err() && *env != "GOOGLE_APPLICATION_CREDENTIALS" {
                return Err(constructors::backend_not_installed(format!(
                    "Backend '{}' requires environment variable {}",
                    provider.name, env
                ))
                .backend(provider.name));
            }
        }
        let base_url = std::env::var(provider.base_url_env)
            .unwrap_or_else(|_| provider.default_base_url.to_string());
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(120))
            .build()
            .map_err(|e| constructors::connection(e.to_string()))?;
        Ok(Self {
            provider,
            http,
            base_url,
        })
    }

    fn headers(&self) -> Result<HeaderMap, SandboxError> {
        let mut headers = HeaderMap::new();
        let token = self
            .provider
            .credential_env
            .iter()
            .find_map(|env| std::env::var(env).ok())
            .unwrap_or_default();
        if !token.is_empty() {
            let value = HeaderValue::from_str(&format!("Bearer {token}"))
                .map_err(|e| constructors::config(format!("Invalid credential: {e}")))?;
            headers.insert(AUTHORIZATION, value);
        }
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        Ok(headers)
    }

    async fn request_json(
        &self,
        method: reqwest::Method,
        path: &str,
        payload: Option<&Value>,
    ) -> Result<Value, SandboxError> {
        let url = format!(
            "{}/{}",
            self.base_url.trim_end_matches('/'),
            path.trim_start_matches('/')
        );
        let mut req = self.http.request(method, &url).headers(self.headers()?);
        if let Some(payload) = payload {
            req = req.json(payload);
        }
        let response = req.send().await.map_err(|e| {
            constructors::connection(format!("{} request failed: {e}", self.provider.name))
                .backend(self.provider.name)
        })?;
        let status = response.status();
        let body = response.text().await.unwrap_or_default();
        if !status.is_success() {
            return Err(classify_http_status(
                self.provider.name,
                status.as_u16(),
                &body,
                "request",
            ));
        }
        if body.is_empty() {
            return Ok(Value::Null);
        }
        serde_json::from_str(&body).map_err(|e| {
            constructors::execution(format!("Invalid JSON from {}: {e}", self.provider.name))
        })
    }
}

fn classify_http_status(backend: &str, status: u16, body: &str, op: &str) -> SandboxError {
    let message = format!("{backend} {op} failed with HTTP {status}: {body}");
    let err = match status {
        401 | 403 => {
            constructors::config(message).code(crate::exceptions::ErrorCode::Authentication)
        }
        404 => constructors::not_found(message),
        408 | 504 => constructors::timeout(message),
        409 => constructors::config(message).code(crate::exceptions::ErrorCode::Conflict),
        429 => constructors::config(message).code(crate::exceptions::ErrorCode::RateLimited),
        500..=599 => constructors::connection(message),
        _ => constructors::execution(message),
    };
    err.backend(backend).op(op)
}

#[async_trait]
impl SandboxBackendClient for CloudClient {
    fn capabilities(&self) -> BackendCapabilities {
        self.provider.caps.clone()
    }

    fn backend_name(&self) -> &str {
        self.provider.name
    }

    async fn create(
        &self,
        config: &SandboxConfig,
    ) -> Result<Box<dyn SandboxBackendSession>, SandboxError> {
        let mut payload = Map::new();
        if let Some(image) = &config.image {
            payload.insert("image".into(), json!(image));
        }
        if let Some(template) = &config.template {
            payload.insert("template".into(), json!(template));
        }
        if let Some(snapshot_id) = &config.snapshot_id {
            payload.insert("snapshot_id".into(), json!(snapshot_id));
        }
        payload.insert("cpu".into(), json!(config.cpu));
        payload.insert("memory_mb".into(), json!(config.memory_mb));
        if let Some(disk_mb) = config.disk_mb {
            payload.insert("disk_mb".into(), json!(disk_mb));
        }
        if let Some(gpu) = &config.gpu {
            payload.insert("gpu".into(), json!(gpu));
        }
        if let Some(workdir) = &config.workdir {
            payload.insert("workdir".into(), json!(workdir));
        }
        payload.insert(
            "env_vars".into(),
            serde_json::to_value(&config.env_vars).unwrap_or(Value::Null),
        );
        payload.insert(
            "network".into(),
            serde_json::to_value(config.effective_network()).unwrap_or(Value::Null),
        );
        payload.insert(
            "labels".into(),
            serde_json::to_value(&config.labels).unwrap_or(Value::Null),
        );
        for (key, value) in &config.backend_options {
            payload.insert(key.clone(), value.clone());
        }

        let value = self
            .request_json(
                reqwest::Method::POST,
                &format!("/sandboxes?provider={}", self.provider.name),
                Some(&Value::Object(payload)),
            )
            .await
            .map_err(|e| e.backend(self.provider.name).op("create"))?;
        let sandbox_id = value
            .get("id")
            .or_else(|| value.get("sandbox_id"))
            .and_then(Value::as_str)
            .ok_or_else(|| {
                constructors::creation(format!(
                    "{} create response did not include a sandbox id",
                    self.provider.name
                ))
                .backend(self.provider.name)
                .op("create")
            })?
            .to_string();

        Ok(Box::new(CloudSession {
            client: self.clone(),
            sandbox_id,
            config: config.clone(),
        }))
    }

    async fn resume(
        &self,
        data: &Map<String, Value>,
    ) -> Result<Box<dyn SandboxBackendSession>, SandboxError> {
        let sandbox_id = data
            .get("sandbox_id")
            .or_else(|| data.get("id"))
            .and_then(Value::as_str)
            .ok_or_else(|| {
                constructors::creation(format!("{} resume missing sandbox_id", self.provider.name))
            })?
            .to_string();
        let config = data
            .get("config")
            .and_then(Value::as_object)
            .and_then(|v| serde_json::from_value(Value::Object(v.clone())).ok())
            .unwrap_or_else(|| SandboxConfig::new(self.provider.name));
        Ok(Box::new(CloudSession {
            client: self.clone(),
            sandbox_id,
            config,
        }))
    }
}

pub struct CloudSession {
    client: CloudClient,
    sandbox_id: String,
    config: SandboxConfig,
}

impl CloudSession {
    fn base(&self) -> String {
        format!("/sandboxes/{}", self.sandbox_id)
    }

    async fn exec_request(&self, payload: &Value) -> Result<SandboxResult, SandboxError> {
        let value = self
            .client
            .request_json(
                reqwest::Method::POST,
                &format!("{}/exec", self.base()),
                Some(payload),
            )
            .await
            .map_err(|e| e.op("exec"))?;
        Ok(parse_result(&value))
    }
}

fn parse_result(value: &Value) -> SandboxResult {
    let stdout = match value.get("stdout") {
        Some(Value::String(s)) => s.clone(),
        Some(v) => v.to_string(),
        None => String::new(),
    };
    let stderr = match value.get("stderr") {
        Some(Value::String(s)) => s.clone(),
        Some(v) => v.to_string(),
        None => String::new(),
    };
    let exit_code = value.get("exit_code").and_then(Value::as_i64).unwrap_or(0) as i32;
    SandboxResult {
        stdout,
        stderr,
        exit_code,
    }
}

#[async_trait]
impl SandboxBackendSession for CloudSession {
    fn provider_resource_id(&self) -> Option<String> {
        Some(self.sandbox_id.clone())
    }

    fn native(&self) -> Result<Value, SandboxError> {
        Ok(json!({"sandbox_id": self.sandbox_id}))
    }

    async fn execute_code(
        &self,
        code: &str,
        language: &str,
    ) -> Result<SandboxResult, SandboxError> {
        self.exec_request(&json!({"code": code, "language": language}))
            .await
    }

    async fn execute_command(
        &self,
        command: &str,
        args: Option<&[String]>,
    ) -> Result<SandboxResult, SandboxError> {
        let mut payload = Map::new();
        payload.insert("command".into(), json!(command));
        payload.insert(
            "args".into(),
            serde_json::to_value(args.unwrap_or(&[])).unwrap_or(Value::Null),
        );
        self.exec_request(&Value::Object(payload)).await
    }

    async fn list_files(&self, path: &str) -> Result<Vec<FileInfo>, SandboxError> {
        let value = self
            .client
            .request_json(
                reqwest::Method::GET,
                &format!("{}/files?path={}", self.base(), urlencoding(path)),
                None,
            )
            .await
            .map_err(|e| e.op("list_files"))?;
        let mut files = Vec::new();
        if let Some(array) = value.as_array() {
            for item in array {
                if let Some(path) = item.get("path").and_then(Value::as_str) {
                    files.push(FileInfo {
                        path: path.to_string(),
                        is_dir: item.get("is_dir").and_then(Value::as_bool).unwrap_or(false),
                        size: item.get("size").and_then(Value::as_i64),
                    });
                }
            }
        }
        Ok(files)
    }

    async fn read_file(&self, path: &str) -> Result<Vec<u8>, SandboxError> {
        let url = format!("{}/files/read?path={}", self.base(), urlencoding(path));
        let response = self
            .client
            .http
            .get(format!(
                "{}/{}",
                self.client.base_url.trim_end_matches('/'),
                url.trim_start_matches('/')
            ))
            .headers(self.client.headers()?)
            .send()
            .await
            .map_err(|e| constructors::connection(e.to_string()))?;
        if !response.status().is_success() {
            return Err(constructors::not_found(format!(
                "Failed to read {path}: HTTP {}",
                response.status()
            )));
        }
        Ok(response.bytes().await.unwrap_or_default().to_vec())
    }

    async fn write_file(&self, path: &str, content: &[u8]) -> Result<(), SandboxError> {
        let url = format!(
            "{}/{}/files/write?path={}",
            self.client.base_url.trim_end_matches('/'),
            self.base().trim_start_matches('/'),
            urlencoding(path)
        );
        let response = self
            .client
            .http
            .post(url)
            .headers(self.client.headers()?)
            .body(content.to_vec())
            .send()
            .await
            .map_err(|e| constructors::connection(e.to_string()))?;
        if !response.status().is_success() {
            return Err(constructors::execution(format!(
                "Failed to write {path}: HTTP {}",
                response.status()
            )));
        }
        Ok(())
    }

    async fn upload_file(&self, local_path: &str, remote_path: &str) -> Result<(), SandboxError> {
        let content = std::fs::read(local_path)
            .map_err(|e| constructors::workspace(format!("upload_file failed: {e}")))?;
        self.write_file(remote_path, &content).await
    }

    async fn download_file(&self, remote_path: &str, local_path: &str) -> Result<(), SandboxError> {
        let content = self.read_file(remote_path).await?;
        if let Some(parent) = std::path::Path::new(local_path).parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| constructors::workspace(format!("download_file failed: {e}")))?;
        }
        std::fs::write(local_path, content)
            .map_err(|e| constructors::workspace(format!("download_file failed: {e}")))
    }

    async fn expose_port(&self, port: i32) -> Result<ExposedPort, SandboxError> {
        let value = self
            .client
            .request_json(
                reqwest::Method::POST,
                &format!("{}/ports", self.base()),
                Some(&json!({"port": port})),
            )
            .await
            .map_err(|e| e.op("expose_port"))?;
        Ok(ExposedPort {
            port,
            url: value
                .get("url")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
            headers: value
                .get("headers")
                .and_then(Value::as_object)
                .map(|obj| {
                    obj.iter()
                        .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string())))
                        .collect()
                })
                .unwrap_or_default(),
        })
    }

    async fn snapshot(&self, kind: SnapshotKind) -> Result<SnapshotInfo, SandboxError> {
        let value = self
            .client
            .request_json(
                reqwest::Method::POST,
                &format!("{}/snapshots", self.base()),
                Some(&json!({"kind": kind.as_str()})),
            )
            .await
            .map_err(|e| e.op("snapshot"))?;
        let id = value
            .get("snapshot_id")
            .or_else(|| value.get("id"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        Ok(SnapshotInfo {
            snapshot_id: id,
            backend: self.client.provider.name.to_string(),
            created_at: None,
            kind: Some(kind.as_str().to_string()),
            state: value.get("state").and_then(Value::as_str).map(String::from),
            details: BTreeMap::new(),
        })
    }

    fn session_state(&self) -> Result<Map<String, Value>, SandboxError> {
        let mut data = Map::new();
        data.insert("sandbox_id".into(), json!(self.sandbox_id));
        data.insert(
            "config".into(),
            serde_json::to_value(&self.config).unwrap_or(Value::Null),
        );
        Ok(data)
    }

    async fn destroy(&self) -> Result<(), SandboxError> {
        self.client
            .request_json(reqwest::Method::DELETE, &self.base(), None)
            .await
            .map_err(|e| e.op("destroy"))?;
        Ok(())
    }
}

impl CloudSession {
    async fn set_network(&self, policy: &crate::types::NetworkPolicy) -> Result<(), SandboxError> {
        self.client
            .request_json(
                reqwest::Method::PATCH,
                &format!("{}/network", self.base()),
                Some(&serde_json::to_value(policy).unwrap_or(Value::Null)),
            )
            .await
            .map_err(|e| e.op("set_network"))?;
        Ok(())
    }
}

#[async_trait]
impl crate::protocols::SandboxNetworkBackend for CloudSession {
    async fn set_network(&self, policy: &crate::types::NetworkPolicy) -> Result<(), SandboxError> {
        CloudSession::set_network(self, policy).await
    }
}

fn urlencoding(value: &str) -> String {
    url::form_urlencoded::byte_serialize(value.as_bytes()).collect()
}
