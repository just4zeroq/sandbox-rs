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

use super::provider_semantics::{self, Provider};
use crate::exceptions::{SandboxError, constructors};
use crate::protocols::{SandboxBackendClient, SandboxBackendSession};
use crate::types::{
    BackendCapabilities, ExposedPort, FileInfo, NetworkPolicy, SandboxConfig, SandboxResult,
    SnapshotInfo, SnapshotKind,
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
            credential_env: &["BOXD_ORG"],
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
    semantics: Provider,
    http: reqwest::Client,
    base_url: String,
}

impl CloudClient {
    pub fn new(name: &str) -> Result<Self, SandboxError> {
        let provider = provider_for(name).ok_or_else(|| {
            constructors::backend_not_installed(format!("Unknown HTTP backend '{name}'"))
        })?;
        let semantics = Provider::parse(name).ok_or_else(|| {
            constructors::backend_not_installed(format!("Unknown HTTP backend '{name}'"))
        })?;
        // The reference constructs its clients without contacting the
        // provider and only asks for credentials at operation time.
        let base_url = std::env::var(provider.base_url_env)
            .unwrap_or_else(|_| provider.default_base_url.to_string());
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(120))
            .build()
            .map_err(|e| constructors::connection(e.to_string()))?;
        Ok(Self {
            provider,
            semantics,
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
        // The provider's exception text can carry credentials (a URL with
        // userinfo, a token in a message). The reference never echoes it.
        let response = req.send().await.map_err(|_| {
            constructors::connection(format!("{} request failed", self.provider.name))
                .backend(self.provider.name)
        })?;
        let status = response.status();
        let body = response.text().await.unwrap_or_default();
        if !status.is_success() {
            return Err(classify_http_status(
                self.semantics,
                status.as_u16(),
                &body,
                "request",
            ));
        }
        if body.is_empty() {
            return Ok(Value::Null);
        }
        serde_json::from_str(&body).map_err(|_| {
            constructors::execution(format!("Invalid JSON from {}", self.provider.name))
        })
    }
}

fn classify_http_status(semantics: Provider, status: u16, body: &str, op: &str) -> SandboxError {
    // `body` only decides the error class; it is never included in the
    // message, matching the reference's redaction of provider exceptions.
    let message = format!("{} {} failed with HTTP {}", semantics.as_str(), op, status);
    if status == 409 {
        // A conflict is a transport-level fact, not a provider error name;
        // the reference's classifiers do not override it either.
        return constructors::config(message)
            .code(crate::exceptions::ErrorCode::Conflict)
            .backend(semantics.as_str())
            .op(op);
    }
    provider_semantics::classify(semantics, Some(status), None, body, op, &message)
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
        if let Some(message) = self.semantics.unsupported_create() {
            return Err(constructors::feature(message)
                .backend(self.semantics.as_str())
                .op("create"));
        }
        provider_semantics::require_credentials(self.semantics, "create")?;
        provider_semantics::validate_create(self.semantics, config)?;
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
        let sandbox_id = provider_semantics::resource_id_keys(self.semantics)
            .iter()
            .find_map(|key| value.get(*key).and_then(Value::as_str))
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
        if let Some(message) = self.semantics.unsupported_resume() {
            return Err(constructors::feature(message)
                .backend(self.semantics.as_str())
                .op("resume"));
        }
        provider_semantics::require_credentials(self.semantics, "resume")?;
        provider_semantics::validate_resume_state(self.semantics, data)?;
        let sandbox_id = provider_semantics::state_id_key(self.semantics);
        let sandbox_id = data
            .get(sandbox_id)
            .or_else(|| data.get("sandbox_id"))
            .or_else(|| data.get("id"))
            .and_then(Value::as_str)
            .ok_or_else(|| {
                constructors::creation(format!(
                    "{} resume missing {sandbox_id}",
                    self.provider.name
                ))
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
        if let Some(message) = self.client.semantics.unsupported_native() {
            return Err(constructors::feature(message)
                .backend(self.client.semantics.as_str())
                .op("native"));
        }
        Ok(provider_semantics::native_handle(
            self.client.semantics,
            &self.sandbox_id,
        ))
    }

    async fn execute_code(
        &self,
        code: &str,
        language: &str,
    ) -> Result<SandboxResult, SandboxError> {
        if let Some(languages) = self.client.semantics.code_languages() {
            if !languages.contains(&language) {
                return Err(
                    constructors::feature("Novita execute_code supports Python only")
                        .backend(self.client.semantics.as_str())
                        .op("execute_code"),
                );
            }
        }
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
        if let Some(reserved) = self.client.semantics.reserved_port() {
            if port == reserved {
                return Err(constructors::config(format!(
                    "Tensorlake reserves port {reserved} for sandbox management; it cannot be exposed"
                ))
                .backend(self.client.semantics.as_str())
                .op("expose_port"));
            }
        }
        let value = self
            .client
            .request_json(
                reqwest::Method::POST,
                &format!("{}/ports", self.base()),
                Some(&json!({"port": port})),
            )
            .await
            .map_err(|e| e.op("expose_port"))?;
        let mut headers: BTreeMap<String, String> = value
            .get("headers")
            .and_then(Value::as_object)
            .map(|obj| {
                obj.iter()
                    .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string())))
                    .collect()
            })
            .unwrap_or_default();
        // E2B, Daytona and Novita hand out a traffic/preview token that the
        // caller must send with the request; it is not part of the URL.
        if let Some(header) = provider_semantics::port_header(self.client.semantics) {
            if !headers.contains_key(header) {
                if let Some(token) = value
                    .get("traffic_access_token")
                    .or_else(|| value.get("token"))
                    .and_then(Value::as_str)
                {
                    headers.insert(header.into(), token.into());
                }
            }
        }
        Ok(ExposedPort {
            port,
            url: value
                .get("url")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
            headers,
        })
    }

    async fn snapshot(&self, kind: SnapshotKind) -> Result<SnapshotInfo, SandboxError> {
        if let Some(message) = self.client.semantics.unsupported_snapshot() {
            return Err(constructors::feature(message)
                .backend(self.client.semantics.as_str())
                .op("snapshot"));
        }
        let kinds = provider_semantics::snapshot_kinds(self.client.semantics);
        if !kinds.is_empty() && !kinds.contains(&kind.as_str()) {
            return Err(constructors::feature(format!(
                "{} does not support snapshot kind '{}'; expected one of {}",
                self.client.semantics.as_str(),
                kind.as_str(),
                kinds.join(", ")
            ))
            .backend(self.client.semantics.as_str())
            .op("snapshot"));
        }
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
        data.insert(
            provider_semantics::state_id_key(self.client.semantics).into(),
            json!(self.sandbox_id),
        );
        // The reference carries a few fields in the handle because the remote
        // sandbox does not keep them. Our resume also needs the config, so we
        // keep it alongside those fields.
        for key in provider_semantics::carried_state_keys(self.client.semantics) {
            let value = match *key {
                "workdir" => self.config.workdir.as_ref().map(|v| json!(v)),
                "env_vars" => Some(json!(self.config.env_vars)),
                "timeout" | "timeout_secs" => Some(json!(self.config.timeout_secs)),
                _ => self.config.backend_options.get(*key).cloned(),
            };
            if let Some(value) = value {
                data.insert((*key).into(), value);
            }
        }
        data.insert(
            "config".into(),
            serde_json::to_value(&self.config).unwrap_or(Value::Null),
        );
        Ok(data)
    }

    // `Sandbox` gates these on capabilities, but the session itself must
    // still implement them: the protocol defaults are feature errors and
    // would make every advertised suspend/wake backend a no-op.
    async fn suspend(&self) -> Result<(), SandboxError> {
        self.change_state("suspend", "suspend").await
    }

    async fn wake(&self) -> Result<(), SandboxError> {
        self.change_state("wake", "resume").await
    }

    async fn set_network(&self, policy: &NetworkPolicy) -> Result<(), SandboxError> {
        CloudSession::set_network(self, policy).await
    }

    async fn destroy(&self) -> Result<(), SandboxError> {
        let response = self
            .client
            .request_json(reqwest::Method::DELETE, &self.base(), None)
            .await
            .map_err(|e| e.op("destroy"))?;
        if !self.client.semantics.destroy_confirmed(&response) {
            return Err(constructors::execution(
                "Destroy was not confirmed by the provider; the sandbox is still attached",
            )
            .backend(self.client.semantics.as_str())
            .op("destroy"));
        }
        Ok(())
    }
}

impl CloudSession {
    async fn set_network(&self, policy: &NetworkPolicy) -> Result<(), SandboxError> {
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

    /// Tensorlake's SDK maps `suspend()`/`resume()` onto the sandbox's own
    /// state endpoints. Only providers declaring the capability take this
    /// path; the rest keep the protocol's feature error.
    async fn change_state(&self, op: &str, endpoint: &str) -> Result<(), SandboxError> {
        if !self.client.provider.caps.suspend_wake {
            return Err(
                constructors::feature("This backend does not support suspend/wake")
                    .backend(self.client.provider.name)
                    .op(op),
            );
        }
        self.client
            .request_json(
                reqwest::Method::POST,
                &format!("{}/{endpoint}", self.base()),
                None,
            )
            .await
            .map_err(|e| e.op(op))?;
        Ok(())
    }
}

#[async_trait]
impl crate::protocols::SandboxNetworkBackend for CloudSession {
    async fn set_network(&self, policy: &NetworkPolicy) -> Result<(), SandboxError> {
        CloudSession::set_network(self, policy).await
    }
}

#[async_trait]
impl crate::protocols::SandboxSuspendBackend for CloudSession {
    async fn suspend(&self) -> Result<(), SandboxError> {
        self.change_state("suspend", "suspend").await
    }

    async fn wake(&self) -> Result<(), SandboxError> {
        self.change_state("wake", "resume").await
    }
}

fn urlencoding(value: &str) -> String {
    url::form_urlencoded::byte_serialize(value.as_bytes()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::exceptions::ErrorCode;

    fn client(name: &str) -> CloudClient {
        CloudClient {
            provider: provider_for(name).expect(name),
            semantics: Provider::parse(name).expect(name),
            http: reqwest::Client::new(),
            base_url: "http://127.0.0.1:1".into(),
        }
    }

    fn session(name: &str) -> CloudSession {
        CloudSession {
            client: client(name),
            sandbox_id: "sbx_1".into(),
            config: SandboxConfig::new(name),
        }
    }

    #[test]
    fn capabilities_match_the_reference_declarations() {
        let expected = [
            ("daytona", true, true, true, false, true),
            ("e2b", false, false, false, false, true),
            ("novita", false, false, false, false, false),
            ("boxd", false, false, false, false, true),
            ("maritime", false, false, false, false, false),
            ("tensorlake", true, false, false, true, true),
            ("modal", true, true, false, false, true),
            ("runpod", false, false, false, false, true),
            ("kubernetes", true, true, true, false, false),
            ("gcp_batch", false, false, false, false, false),
        ];
        // (name, image_based, dockerfile, docker, suspend_wake, resource_usage)
        for (name, image, dockerfile, docker, suspend, usage) in expected {
            let caps = provider_for(name).expect(name).caps;
            assert_eq!(caps.image_based, image, "{name} image_based");
            assert_eq!(caps.dockerfile, dockerfile, "{name} dockerfile");
            assert_eq!(caps.docker, docker, "{name} docker");
            assert_eq!(caps.suspend_wake, suspend, "{name} suspend_wake");
            assert_eq!(caps.resource_usage, usage, "{name} resource_usage");
        }
        let gcp = provider_for("gcp_batch").expect("gcp_batch").caps;
        assert!(!gcp.commands && !gcp.sessions && !gcp.directory_transfer);
        let e2b = provider_for("e2b").expect("e2b").caps;
        assert!(e2b.expose_port && e2b.network_modes.is_empty());
        let tensorlake = provider_for("tensorlake").expect("tensorlake").caps;
        assert_eq!(tensorlake.snapshot_kinds.len(), 2);
    }

    #[tokio::test]
    async fn novita_only_runs_python_code() {
        let error = session("novita")
            .execute_code("print(1)", "javascript")
            .await
            .err()
            .expect("non-python");
        assert_eq!(error.code, ErrorCode::FeatureNotSupported);
        assert_eq!(error.message, "Novita execute_code supports Python only");
        assert_eq!(error.op.as_deref(), Some("execute_code"));
    }

    #[tokio::test]
    async fn tensorlake_refuses_its_management_port() {
        let error = session("tensorlake")
            .expose_port(9501)
            .await
            .err()
            .expect("reserved port");
        assert_eq!(error.code, ErrorCode::Configuration);
        assert_eq!(error.op.as_deref(), Some("expose_port"));
    }

    #[tokio::test]
    async fn gcp_batch_refuses_interactive_create_and_resume() {
        let client = client("gcp_batch");
        let created = client
            .create(&SandboxConfig::new("gcp_batch"))
            .await
            .err()
            .expect("detached provider");
        assert_eq!(created.code, ErrorCode::FeatureNotSupported);
        assert_eq!(created.op.as_deref(), Some("create"));
        let resumed = client.resume(&Map::new()).await.err().expect("no resume");
        assert_eq!(resumed.code, ErrorCode::FeatureNotSupported);
        assert_eq!(resumed.op.as_deref(), Some("resume"));
    }

    #[tokio::test]
    async fn providers_without_snapshot_sdk_fail_before_the_request() {
        for name in ["e2b", "daytona", "runpod", "kubernetes", "novita"] {
            let session = session(name);
            let error = session
                .snapshot(SnapshotKind::Filesystem)
                .await
                .err()
                .expect(name);
            assert_eq!(error.code, ErrorCode::FeatureNotSupported, "{name}");
            assert_eq!(error.backend.as_deref(), Some(name));
        }
    }

    #[test]
    fn providers_without_a_native_object_fail_and_others_round_trip() {
        for name in ["runpod", "maritime"] {
            let error = session(name).native().err().expect(name);
            assert_eq!(error.code, ErrorCode::FeatureNotSupported, "{name}");
            assert_eq!(error.op.as_deref(), Some("native"));
        }
        let handle = session("modal").native().expect("modal handle");
        assert_eq!(handle["backend"], "modal");
        assert_eq!(handle["sandbox_id"], "sbx_1");
    }

    #[test]
    fn session_state_uses_the_provider_resource_key() {
        let modal = session("modal").session_state().expect("modal state");
        assert_eq!(modal["sandbox_id"], "sbx_1");
        let boxd = session("boxd").session_state().expect("boxd state");
        assert_eq!(boxd["machine_id"], "sbx_1");
        assert!(boxd.get("sandbox_id").is_none());
        let kubernetes = session("kubernetes").session_state().expect("k8s state");
        assert_eq!(kubernetes["pod_name"], "sbx_1");
    }

    #[test]
    fn status_classification_uses_each_providers_taxonomy() {
        // The reference checks the 429 rate branch before the quota branch.
        let error = classify_http_status(Provider::Modal, 429, "quota exceeded", "create");
        assert_eq!(error.code, ErrorCode::RateLimited);
        let error = provider_semantics::classify(
            Provider::Modal,
            None,
            Some("BillingError"),
            "spending limit reached",
            "create",
            "boom",
        );
        assert_eq!(error.code, ErrorCode::QuotaExceeded);
        let error = classify_http_status(Provider::E2B, 404, "gone", "destroy");
        assert_eq!(error.code, ErrorCode::NotFound);
        let error = classify_http_status(Provider::Daytona, 409, "duplicate", "create");
        assert_eq!(error.code, ErrorCode::Conflict);
        // Provider exception text is never echoed into the public error.
        let error = classify_http_status(
            Provider::Novita,
            401,
            "Bearer secret-token leaked by the provider",
            "create",
        );
        assert!(!error.message.contains("secret-token"));
    }

    #[tokio::test]
    async fn tensorlake_suspend_and_wake_hit_the_state_endpoints() {
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::sync::mpsc;

        let listener = TcpListener::bind("127.0.0.1:0").expect("listener");
        let address = listener.local_addr().expect("address");
        let (sender, receiver) = mpsc::channel();
        std::thread::spawn(move || {
            for _ in 0..2 {
                let (mut stream, _) = listener.accept().expect("accept");
                let mut buffer = [0u8; 4096];
                let size = stream.read(&mut buffer).expect("read");
                sender
                    .send(String::from_utf8_lossy(&buffer[..size]).to_string())
                    .expect("send");
                stream
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}")
                    .expect("write");
            }
        });

        let mut client = client("tensorlake");
        client.base_url = format!("http://{address}");
        let session = CloudSession {
            client,
            sandbox_id: "sbx_9".into(),
            config: SandboxConfig::new("tensorlake"),
        };
        SandboxBackendSession::suspend(&session)
            .await
            .expect("suspend");
        SandboxBackendSession::wake(&session).await.expect("wake");

        let suspend = receiver
            .recv_timeout(Duration::from_secs(3))
            .expect("suspend request");
        let wake = receiver
            .recv_timeout(Duration::from_secs(3))
            .expect("wake request");
        assert!(
            suspend.starts_with("POST /sandboxes/sbx_9/suspend "),
            "{suspend}"
        );
        assert!(wake.starts_with("POST /sandboxes/sbx_9/resume "), "{wake}");
    }

    #[tokio::test]
    async fn providers_without_suspend_keep_the_feature_error() {
        for name in ["e2b", "modal", "novita"] {
            let session = session(name);
            let error = SandboxBackendSession::suspend(&session)
                .await
                .err()
                .expect(name);
            assert_eq!(error.code, ErrorCode::FeatureNotSupported, "{name}");
            assert_eq!(error.op.as_deref(), Some("suspend"));
        }
    }
}
