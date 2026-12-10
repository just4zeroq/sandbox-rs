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
use crate::protocols::{SandboxBackendClient, SandboxBackendSession, SandboxControl};
use crate::types::{
    AppListing, AppStopResult, BackendCapabilities, ExposedPort, FileInfo, ImageBuildSpec,
    ImageInfo, NetworkPolicy, SandboxConfig, SandboxListing, SandboxResult, SandboxSessionState,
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

    /// Raw-body request used by the control client's binary file operations.
    /// Unlike `request_json` the response is returned as bytes and an empty
    /// body is valid (write operations return no content).
    async fn read_bytes_at(
        &self,
        method: reqwest::Method,
        path: &str,
        body: Option<Vec<u8>>,
    ) -> Result<Vec<u8>, SandboxError> {
        let url = format!(
            "{}/{}",
            self.base_url.trim_end_matches('/'),
            path.trim_start_matches('/')
        );
        let mut request = self.http.request(method, &url).headers(self.headers()?);
        if let Some(body) = body {
            request = request.body(body);
        }
        let response = request.send().await.map_err(|_| {
            constructors::connection(format!("{} request failed", self.provider.name))
                .backend(self.provider.name)
        })?;
        let status = response.status();
        let bytes = response.bytes().await.unwrap_or_default();
        if !status.is_success() {
            return Err(classify_http_status(
                self.semantics,
                status.as_u16(),
                &String::from_utf8_lossy(&bytes),
                "request",
            ));
        }
        Ok(bytes.to_vec())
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

    // The HTTP gateway exposes the optional provider capabilities as logical
    // REST endpoints. Each method is gated by provider so an unsupported
    // backend keeps the protocol's FeatureNotSupported error instead of
    // issuing a request the gateway cannot route.

    async fn list_sandboxes(
        &self,
        labels: &std::collections::BTreeMap<String, String>,
    ) -> Result<Vec<SandboxListing>, SandboxError> {
        const SUPPORTED: &[&str] = &["daytona", "kubernetes", "maritime", "modal", "tensorlake"];
        if !SUPPORTED.contains(&self.provider.name) {
            return Err(capability_error("list_sandboxes", self.provider.name));
        }
        let labels_query = labels
            .iter()
            .map(|(key, value)| format!("{}={}", urlencoding(key), urlencoding(value)))
            .collect::<Vec<_>>()
            .join("&");
        let value = self
            .request_json(
                reqwest::Method::GET,
                &format!(
                    "/sandboxes?provider={}&labels={labels_query}",
                    self.provider.name
                ),
                None,
            )
            .await
            .map_err(|e| e.op("list_sandboxes"))?;
        Ok(value
            .as_array()
            .map(|array| {
                array
                    .iter()
                    .map(|item| parse_sandbox_listing(item, self.provider.name))
                    .collect()
            })
            .unwrap_or_default())
    }

    async fn create_snapshot(
        &self,
        name: &str,
        image: Option<&str>,
        cpu: Option<i32>,
        memory_mb: Option<i32>,
        disk_mb: Option<i32>,
        entrypoint: Option<&[String]>,
        backend_options: Option<&Map<String, Value>>,
    ) -> Result<SnapshotInfo, SandboxError> {
        if self.provider.name != "daytona" {
            return Err(capability_error("create_snapshot", self.provider.name));
        }
        let mut payload = Map::new();
        payload.insert("name".into(), json!(name));
        payload.insert("provider".into(), json!(self.provider.name));
        if let Some(image) = image {
            payload.insert("image".into(), json!(image));
        }
        if let Some(cpu) = cpu {
            payload.insert("cpu".into(), json!(cpu));
        }
        if let Some(memory_mb) = memory_mb {
            payload.insert("memory_mb".into(), json!(memory_mb));
        }
        if let Some(disk_mb) = disk_mb {
            payload.insert("disk_mb".into(), json!(disk_mb));
        }
        if let Some(entrypoint) = entrypoint {
            payload.insert("entrypoint".into(), json!(entrypoint));
        }
        if let Some(options) = backend_options {
            payload.insert("backend_options".into(), Value::Object(options.clone()));
        }
        let value = self
            .request_json(
                reqwest::Method::POST,
                "/snapshots",
                Some(&Value::Object(payload)),
            )
            .await
            .map_err(|e| e.op("create_snapshot"))?;
        Ok(parse_snapshot(&value, self.provider.name, None))
    }

    async fn get_snapshot(&self, snapshot_id: &str) -> Result<SnapshotInfo, SandboxError> {
        if self.provider.name != "daytona" {
            return Err(capability_error("get_snapshot", self.provider.name));
        }
        let value = self
            .request_json(
                reqwest::Method::GET,
                &format!("/snapshots/{snapshot_id}"),
                None,
            )
            .await
            .map_err(|e| e.op("get_snapshot"))?;
        Ok(parse_snapshot(&value, self.provider.name, None))
    }

    async fn list_snapshots(&self) -> Result<Vec<SnapshotInfo>, SandboxError> {
        const SUPPORTED: &[&str] = &["daytona", "tensorlake"];
        if !SUPPORTED.contains(&self.provider.name) {
            return Err(capability_error("list_snapshots", self.provider.name));
        }
        let value = self
            .request_json(
                reqwest::Method::GET,
                &format!("/snapshots?provider={}", self.provider.name),
                None,
            )
            .await
            .map_err(|e| e.op("list_snapshots"))?;
        Ok(value
            .as_array()
            .map(|array| {
                array
                    .iter()
                    .map(|item| parse_snapshot(item, self.provider.name, None))
                    .collect()
            })
            .unwrap_or_default())
    }

    async fn delete_snapshot(&self, snapshot_id: &str) -> Result<(), SandboxError> {
        const SUPPORTED: &[&str] = &["daytona", "tensorlake"];
        if !SUPPORTED.contains(&self.provider.name) {
            return Err(capability_error("delete_snapshot", self.provider.name));
        }
        self.request_json(
            reqwest::Method::DELETE,
            &format!("/snapshots/{snapshot_id}"),
            None,
        )
        .await
        .map_err(|e| e.op("delete_snapshot"))?;
        Ok(())
    }

    async fn stop_app(
        &self,
        app_name: &str,
        timeout_secs: f64,
        allow_default_app: bool,
    ) -> Result<AppStopResult, SandboxError> {
        if self.provider.name != "modal" {
            return Err(capability_error("stop_app", self.provider.name));
        }
        check_bounded(timeout_secs, "stop_app")?;
        let value = self
            .request_json(
                reqwest::Method::POST,
                &format!("/apps/{app_name}/stop"),
                Some(&json!({
                    "timeout": timeout_secs,
                    "allow_default_app": allow_default_app,
                })),
            )
            .await
            .map_err(|e| e.op("stop_app"))?;
        Ok(AppStopResult {
            app_name: value
                .get("app_name")
                .and_then(Value::as_str)
                .unwrap_or(app_name)
                .to_string(),
            stopped: value
                .get("stopped")
                .and_then(Value::as_bool)
                .unwrap_or(true),
            app_id: value
                .get("app_id")
                .and_then(Value::as_str)
                .map(String::from),
            reason: value
                .get("reason")
                .and_then(Value::as_str)
                .map(String::from),
        })
    }

    async fn list_apps(&self, timeout_secs: f64) -> Result<Vec<AppListing>, SandboxError> {
        if self.provider.name != "modal" {
            return Err(capability_error("list_apps", self.provider.name));
        }
        check_bounded(timeout_secs, "list_apps")?;
        let value = self
            .request_json(
                reqwest::Method::GET,
                &format!("/apps?provider=modal&timeout={timeout_secs}"),
                None,
            )
            .await
            .map_err(|e| e.op("list_apps"))?;
        Ok(value
            .as_array()
            .map(|array| array.iter().map(parse_app_listing).collect())
            .unwrap_or_default())
    }

    async fn build_image(&self, spec: &ImageBuildSpec) -> Result<ImageInfo, SandboxError> {
        if self.provider.name != "modal" {
            return Err(capability_error("build_image", self.provider.name));
        }
        let mut payload = serde_json::to_value(spec).unwrap_or(Value::Null);
        if let Some(object) = payload.as_object_mut() {
            object.insert("provider".into(), json!("modal"));
        }
        let value = self
            .request_json(reqwest::Method::POST, "/images/build", Some(&payload))
            .await
            .map_err(|e| e.op("build_image"))?;
        Ok(parse_image(&value, self.provider.name))
    }

    async fn publish_image(
        &self,
        spec_or_image_id: &str,
        name: &str,
        app_name: Option<&str>,
        enable_output: bool,
    ) -> Result<ImageInfo, SandboxError> {
        if self.provider.name != "modal" {
            return Err(capability_error("publish_image", self.provider.name));
        }
        let mut body = Map::new();
        body.insert("image".into(), json!(spec_or_image_id));
        body.insert("name".into(), json!(name));
        body.insert("enable_output".into(), json!(enable_output));
        if let Some(app_name) = app_name {
            body.insert("app_name".into(), json!(app_name));
        }
        let value = self
            .request_json(
                reqwest::Method::POST,
                &format!("/images/{}/publish", urlencoding(spec_or_image_id)),
                Some(&Value::Object(body)),
            )
            .await
            .map_err(|e| e.op("publish_image"))?;
        Ok(parse_image(&value, self.provider.name))
    }

    async fn list_images(&self, prefix: Option<&str>) -> Result<Vec<ImageInfo>, SandboxError> {
        if self.provider.name != "modal" {
            return Err(capability_error("list_images", self.provider.name));
        }
        let mut path = "/images?provider=modal".to_string();
        if let Some(prefix) = prefix {
            path.push_str(&format!("&prefix={}", urlencoding(prefix)));
        }
        let value = self
            .request_json(reqwest::Method::GET, &path, None)
            .await
            .map_err(|e| e.op("list_images"))?;
        Ok(value
            .as_array()
            .map(|array| {
                array
                    .iter()
                    .map(|item| parse_image(item, self.provider.name))
                    .collect()
            })
            .unwrap_or_default())
    }

    async fn control(&self) -> Result<Box<dyn SandboxControl>, SandboxError> {
        if self.provider.name != "modal" {
            return Err(
                constructors::feature("Backend does not support bounded control")
                    .backend(self.provider.name)
                    .op("control"),
            );
        }
        Ok(Box::new(CloudControl {
            client: self.clone(),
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

fn capability_error(op: &str, backend: &str) -> SandboxError {
    constructors::feature(format!("Backend '{backend}' does not support {op}"))
        .backend(backend)
        .op(op)
}

/// Modal's control/app operations wrap each call in a bounded wait and reject
/// a non-positive or non-finite timeout before touching the network.
fn check_bounded(timeout: f64, op: &str) -> Result<(), SandboxError> {
    if !timeout.is_finite() || timeout <= 0.0 {
        return Err(
            constructors::config(format!("{op} requires a positive, finite timeout")).op(op),
        );
    }
    Ok(())
}

fn parse_datetime(value: Option<&Value>) -> Option<chrono::DateTime<chrono::Utc>> {
    value
        .and_then(Value::as_str)
        .and_then(|text| chrono::DateTime::parse_from_rfc3339(text).ok())
        .map(|date| date.with_timezone(&chrono::Utc))
}

fn parse_snapshot(value: &Value, backend: &str, kind: Option<&str>) -> SnapshotInfo {
    let mut details = BTreeMap::new();
    if let Some(object) = value.get("details").and_then(Value::as_object) {
        for (key, item) in object {
            details.insert(key.clone(), item.clone());
        }
    }
    SnapshotInfo {
        snapshot_id: value
            .get("snapshot_id")
            .or_else(|| value.get("id"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
        backend: value
            .get("backend")
            .and_then(Value::as_str)
            .unwrap_or(backend)
            .to_string(),
        created_at: value
            .get("created_at")
            .and_then(Value::as_str)
            .map(String::from),
        kind: value
            .get("kind")
            .and_then(Value::as_str)
            .map(String::from)
            .or_else(|| kind.map(String::from)),
        state: value.get("state").and_then(Value::as_str).map(String::from),
        details,
    }
}

fn parse_app_listing(value: &Value) -> AppListing {
    AppListing {
        name: value.get("name").and_then(Value::as_str).map(String::from),
        app_id: value
            .get("app_id")
            .or_else(|| value.get("id"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
        state: value.get("state").and_then(Value::as_str).map(String::from),
        created_at: parse_datetime(value.get("created_at")),
    }
}

fn parse_image(value: &Value, backend: &str) -> ImageInfo {
    let mut details = BTreeMap::new();
    if let Some(object) = value.get("details").and_then(Value::as_object) {
        for (key, item) in object {
            details.insert(key.clone(), item.clone());
        }
    }
    ImageInfo {
        image_id: value
            .get("image_id")
            .or_else(|| value.get("id"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
        backend: value
            .get("backend")
            .and_then(Value::as_str)
            .unwrap_or(backend)
            .to_string(),
        name: value.get("name").and_then(Value::as_str).map(String::from),
        created_at: parse_datetime(value.get("created_at")),
        updated_at: parse_datetime(value.get("updated_at")),
        details,
    }
}

fn parse_sandbox_listing(value: &Value, backend: &str) -> SandboxListing {
    let id = value
        .get("provider_resource_id")
        .or_else(|| value.get("sandbox_id"))
        .or_else(|| value.get("id"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let labels = value
        .get("labels")
        .and_then(Value::as_object)
        .map(|object| {
            object
                .iter()
                .filter_map(|(key, item)| item.as_str().map(|s| (key.clone(), s.to_string())))
                .collect()
        })
        .unwrap_or_default();
    let mut data = Map::new();
    data.insert("sandbox_id".into(), json!(id));
    SandboxListing {
        provider_resource_id: id,
        labels,
        state: value.get("state").and_then(Value::as_str).map(String::from),
        created_at: parse_datetime(value.get("created_at")),
        session_state: SandboxSessionState::new(backend, data),
        labels_complete: value
            .get("labels_complete")
            .and_then(Value::as_bool)
            .unwrap_or(true),
    }
}

/// Bounded, attach-by-id control client. Each operation reuses the gateway's
/// logical sandbox endpoints, addressing the target by `sandbox_id` so no
/// session handle is retained between calls.
pub struct CloudControl {
    client: CloudClient,
}

#[async_trait]
impl SandboxControl for CloudControl {
    async fn read_file(
        &self,
        sandbox_id: &str,
        path: &str,
        timeout: f64,
    ) -> Result<Vec<u8>, SandboxError> {
        check_bounded(timeout, "read_file")?;
        let op = "read_file";
        let bytes = bounded(timeout, op, async {
            self.client
                .read_bytes_at(
                    reqwest::Method::GET,
                    &format!(
                        "/sandboxes/{}/files/read?path={}",
                        urlencoding(sandbox_id),
                        urlencoding(path)
                    ),
                    None,
                )
                .await
                .map_err(|e| e.op(op))
        })
        .await?;
        Ok(bytes)
    }

    async fn write_file(
        &self,
        sandbox_id: &str,
        path: &str,
        data: &[u8],
        timeout: f64,
    ) -> Result<(), SandboxError> {
        check_bounded(timeout, "write_file")?;
        let op = "write_file";
        bounded(timeout, op, async {
            self.client
                .read_bytes_at(
                    reqwest::Method::POST,
                    &format!(
                        "/sandboxes/{}/files/write?path={}",
                        urlencoding(sandbox_id),
                        urlencoding(path)
                    ),
                    Some(data.to_vec()),
                )
                .await
                .map(|_| ())
                .map_err(|e| e.op(op))
        })
        .await
    }

    async fn list_files(
        &self,
        sandbox_id: &str,
        path: &str,
        timeout: f64,
    ) -> Result<Vec<String>, SandboxError> {
        check_bounded(timeout, "list_files")?;
        let op = "list_files";
        let value = bounded(timeout, op, async {
            self.client
                .request_json(
                    reqwest::Method::GET,
                    &format!(
                        "/sandboxes/{}/files?path={}",
                        urlencoding(sandbox_id),
                        urlencoding(path)
                    ),
                    None,
                )
                .await
                .map_err(|e| e.op(op))
        })
        .await?;
        Ok(value
            .as_array()
            .map(|array| {
                array
                    .iter()
                    .filter_map(|item| {
                        item.as_str()
                            .or_else(|| item.get("path").and_then(Value::as_str))
                            .map(String::from)
                    })
                    .collect()
            })
            .unwrap_or_default())
    }

    async fn execute_command(
        &self,
        sandbox_id: &str,
        command: &str,
        args: Option<&[String]>,
        timeout: f64,
        capture_output: bool,
        wait: bool,
    ) -> Result<SandboxResult, SandboxError> {
        check_bounded(timeout, "execute_command")?;
        let op = "execute_command";
        let value = bounded(timeout, op, async {
            self.client
                .request_json(
                    reqwest::Method::POST,
                    &format!("/sandboxes/{}/exec", urlencoding(sandbox_id)),
                    Some(&json!({
                        "command": command,
                        "args": args.unwrap_or(&[]),
                        "capture_output": capture_output,
                        "wait": wait,
                    })),
                )
                .await
                .map_err(|e| e.op(op))
        })
        .await?;
        Ok(parse_result(&value))
    }

    async fn terminate(
        &self,
        sandbox_id: &str,
        timeout: f64,
        wait: bool,
    ) -> Result<(), SandboxError> {
        check_bounded(timeout, "terminate")?;
        let op = "terminate";
        bounded(timeout, op, async {
            self.client
                .request_json(
                    reqwest::Method::DELETE,
                    &format!("/sandboxes/{}?wait={}", urlencoding(sandbox_id), wait),
                    None,
                )
                .await
                .map(|_| ())
                .map_err(|e| e.op(op))
        })
        .await
    }

    async fn poll(&self, sandbox_id: &str, timeout: f64) -> Result<Option<i32>, SandboxError> {
        check_bounded(timeout, "poll")?;
        let op = "poll";
        let value = bounded(timeout, op, async {
            self.client
                .request_json(
                    reqwest::Method::GET,
                    &format!("/sandboxes/{}/poll", urlencoding(sandbox_id)),
                    None,
                )
                .await
                .map_err(|e| e.op(op))
        })
        .await?;
        Ok(value
            .get("exit_code")
            .or_else(|| value.get("returncode"))
            .and_then(Value::as_i64)
            .map(|code| code as i32))
    }

    async fn is_scheduled(
        &self,
        sandbox_id: &str,
        timeout: f64,
        probe_timeout: f64,
    ) -> Result<Option<bool>, SandboxError> {
        check_bounded(timeout, "is_scheduled")?;
        check_bounded(probe_timeout, "is_scheduled")?;
        let op = "is_scheduled";
        let value = bounded(timeout, op, async {
            self.client
                .request_json(
                    reqwest::Method::GET,
                    &format!(
                        "/sandboxes/{}/scheduled?probe_timeout={probe_timeout}",
                        urlencoding(sandbox_id)
                    ),
                    None,
                )
                .await
                .map_err(|e| e.op(op))
        })
        .await?;
        Ok(value
            .get("scheduled")
            .or_else(|| value.get("is_scheduled"))
            .and_then(Value::as_bool))
    }
}

/// Wrap a control operation in the caller's bounded wait. The gateway call
/// itself also has a transport timeout, but this enforces the per-operation
/// budget from the control protocol.
async fn bounded<T, F>(timeout: f64, op: &str, future: F) -> Result<T, SandboxError>
where
    F: std::future::Future<Output = Result<T, SandboxError>>,
{
    match tokio::time::timeout(Duration::from_secs_f64(timeout), future).await {
        Ok(result) => result,
        Err(_) => Err(constructors::timeout(format!(
            "Modal control {op} timed out after {timeout}s"
        ))
        .op(op)),
    }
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

    /// Serve `responses` in order over a local TCP listener and return the
    /// raw request head lines (and bodies) the client sent.
    fn stub_server(
        responses: Vec<&'static str>,
    ) -> (
        String,
        std::sync::mpsc::Receiver<String>,
        std::thread::JoinHandle<()>,
    ) {
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::sync::mpsc;

        let listener = TcpListener::bind("127.0.0.1:0").expect("listener");
        let address = listener.local_addr().expect("address");
        let (sender, receiver) = mpsc::channel();
        let handle = std::thread::spawn(move || {
            for body in responses {
                let (mut stream, _) = listener.accept().expect("accept");
                let mut buffer = [0u8; 8192];
                let size = stream.read(&mut buffer).expect("read");
                sender
                    .send(String::from_utf8_lossy(&buffer[..size]).to_string())
                    .expect("send");
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                stream.write_all(response.as_bytes()).expect("write");
            }
        });
        (format!("http://{address}"), receiver, handle)
    }

    #[tokio::test]
    async fn modal_control_routes_attach_by_id_operations() {
        let (url, requests, handle) = stub_server(vec![
            r#"{"exit_code":7}"#,                           // poll
            r#"["/a.txt","/b.txt"]"#,                       // list_files
            r#"{"stdout":"ok","stderr":"","exit_code":0}"#, // exec
        ]);
        let mut client = client("modal");
        client.base_url = url;
        let control = SandboxBackendClient::control(&client)
            .await
            .expect("modal control");

        assert_eq!(control.poll("sbx_42", 5.0).await.expect("poll"), Some(7));
        assert_eq!(
            control.list_files("sbx_42", "/", 5.0).await.expect("list"),
            vec!["/a.txt", "/b.txt"]
        );
        let result = control
            .execute_command("sbx_42", "echo ok", None, 5.0, true, true)
            .await
            .expect("exec");
        assert_eq!(result.stdout, "ok");
        assert_eq!(result.exit_code, 0);

        let poll = requests
            .recv_timeout(Duration::from_secs(3))
            .expect("poll req");
        let list = requests
            .recv_timeout(Duration::from_secs(3))
            .expect("list req");
        let exec = requests
            .recv_timeout(Duration::from_secs(3))
            .expect("exec req");
        assert!(poll.starts_with("GET /sandboxes/sbx_42/poll "), "{poll}");
        assert!(
            list.starts_with("GET /sandboxes/sbx_42/files?path=%2F "),
            "{list}"
        );
        assert!(exec.starts_with("POST /sandboxes/sbx_42/exec "), "{exec}");
        assert!(exec.contains("\"capture_output\":true"), "{exec}");
        handle.join().expect("server thread");
    }

    #[tokio::test]
    async fn modal_control_read_write_use_binary_body() {
        let (url, requests, handle) = stub_server(vec![
            "file-content", // read_file (raw bytes)
            "{}",           // write_file (empty JSON acknowledged)
        ]);
        let mut client = client("modal");
        client.base_url = url.clone();
        let control = SandboxBackendClient::control(&client)
            .await
            .expect("modal control");
        assert_eq!(
            control.read_file("sbx_1", "/f", 5.0).await.expect("read"),
            b"file-content"
        );
        control
            .write_file("sbx_1", "/f", b"hello", 5.0)
            .await
            .expect("write");

        let read = requests
            .recv_timeout(Duration::from_secs(3))
            .expect("read req");
        let write = requests
            .recv_timeout(Duration::from_secs(3))
            .expect("write req");
        assert!(
            read.starts_with("GET /sandboxes/sbx_1/files/read?path=%2Ff "),
            "{read}"
        );
        assert!(
            write.starts_with("POST /sandboxes/sbx_1/files/write?path=%2Ff "),
            "{write}"
        );
        assert!(write.ends_with("hello"), "{write}");
        handle.join().expect("server thread");
    }

    #[tokio::test]
    async fn control_rejects_unsupported_backends_and_bad_timeouts() {
        for name in ["e2b", "daytona", "tensorlake"] {
            let client = client(name);
            let error = SandboxBackendClient::control(&client)
                .await
                .err()
                .expect(name);
            assert_eq!(error.code, ErrorCode::FeatureNotSupported, "{name}");
            assert_eq!(error.op.as_deref(), Some("control"));
        }
        let control = SandboxBackendClient::control(&client("modal"))
            .await
            .expect("modal control");
        let error = control.poll("sbx_1", 0.0).await.err().expect("timeout");
        assert_eq!(error.code, ErrorCode::Configuration);
        assert_eq!(error.op.as_deref(), Some("poll"));
    }

    #[tokio::test]
    async fn list_and_snapshot_capabilities_are_gated_by_provider() {
        let labels = std::collections::BTreeMap::new();
        // Unsupported providers fail before any request (base_url :1 is unreachable).
        for name in ["e2b", "runpod", "novita"] {
            let client = client(name);
            assert!(
                SandboxBackendClient::list_sandboxes(&client, &labels)
                    .await
                    .is_err()
            );
            assert!(SandboxBackendClient::list_snapshots(&client).await.is_err());
            assert!(
                SandboxBackendClient::delete_snapshot(&client, "s")
                    .await
                    .is_err()
            );
        }
        // create/get snapshots and app/image APIs are Daytona/Modal only.
        let daytona = client("daytona");
        assert!(
            SandboxBackendClient::create_snapshot(
                &daytona, "snap", None, None, None, None, None, None
            )
            .await
            .is_err()
        ); // unreachable host, but not a feature error
        let modal = client("modal");
        let error = SandboxBackendClient::create_snapshot(
            &modal, "snap", None, None, None, None, None, None,
        )
        .await
        .err()
        .expect("modal cannot create snapshots");
        assert_eq!(error.code, ErrorCode::FeatureNotSupported);
        let error = SandboxBackendClient::list_apps(&daytona, 5.0)
            .await
            .err()
            .expect("daytona has no apps");
        assert_eq!(error.code, ErrorCode::FeatureNotSupported);
    }

    #[tokio::test]
    async fn list_sandboxes_parses_labels_and_session_state() {
        let (url, requests, handle) = stub_server(vec![
            r#"[{"provider_resource_id":"sbx_7","labels":{"team":"red"},"state":"running","created_at":"2026-01-02T03:04:05Z"}]"#,
        ]);
        let mut client = client("modal");
        client.base_url = url;
        let mut labels = std::collections::BTreeMap::new();
        labels.insert("team".to_string(), "red".to_string());
        let listed = SandboxBackendClient::list_sandboxes(&client, &labels)
            .await
            .expect("list");
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].provider_resource_id, "sbx_7");
        assert_eq!(
            listed[0].labels.get("team").map(String::as_str),
            Some("red")
        );
        assert_eq!(listed[0].session_state.backend, "modal");
        assert_eq!(listed[0].session_state.data["sandbox_id"], "sbx_7");
        assert!(listed[0].labels_complete);
        let request = requests
            .recv_timeout(Duration::from_secs(3))
            .expect("list req");
        assert!(
            request.starts_with("GET /sandboxes?provider=modal&labels=team=red "),
            "{request}"
        );
        handle.join().expect("server thread");
    }

    #[tokio::test]
    async fn modal_image_and_app_helpers_parse_responses() {
        let (url, requests, handle) = stub_server(vec![
            r#"[{"app_id":"app_1","name":"main","state":"running","created_at":"2026-01-02T03:04:05Z"}]"#,
            r#"[{"image_id":"im_1","name":"base","created_at":"2026-01-02T03:04:05Z"}]"#,
        ]);
        let mut client = client("modal");
        client.base_url = url;
        let apps = SandboxBackendClient::list_apps(&client, 5.0)
            .await
            .expect("apps");
        assert_eq!(apps[0].app_id, "app_1");
        assert!(apps[0].created_at.is_some());
        let images = SandboxBackendClient::list_images(&client, Some("ba"))
            .await
            .expect("images");
        assert_eq!(images[0].image_id, "im_1");
        assert_eq!(images[0].backend, "modal");

        let app_req = requests
            .recv_timeout(Duration::from_secs(3))
            .expect("app req");
        let image_req = requests
            .recv_timeout(Duration::from_secs(3))
            .expect("image req");
        assert!(
            app_req.starts_with("GET /apps?provider=modal&timeout=5 "),
            "{app_req}"
        );
        assert!(
            image_req.starts_with("GET /images?provider=modal&prefix=ba "),
            "{image_req}"
        );
        handle.join().expect("server thread");
    }
}
