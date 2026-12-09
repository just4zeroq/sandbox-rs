//! Docker sandbox backend.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

use async_trait::async_trait;
use serde_json::{Map, Value, json};
use tokio::process::Command;
use tokio::time::timeout;

use crate::exceptions::{SandboxError, constructors};
use crate::protocols::{SandboxBackendClient, SandboxBackendSession};
use crate::types::{
    BackendCapabilities, ExposedPort, FileInfo, SandboxConfig, SandboxResult, SnapshotInfo,
    SnapshotKind,
};

/// Static capability declaration, without constructing a client.
pub fn declared_capabilities() -> BackendCapabilities {
    caps()
}

fn caps() -> BackendCapabilities {
    BackendCapabilities {
        commands: true,
        cpu_limits: true,
        dockerfile: true,
        sessions: true,
        directory_transfer: true,
        network_modes: BTreeSet::from([String::from("public"), String::from("none")]),
        network_option_keys: BTreeSet::from([
            String::from("network_mode"),
            String::from("network"),
            String::from("network_disabled"),
            String::from("networking_config"),
        ]),
        snapshot_kinds: BTreeSet::new(),
        expose_port: true,
        suspend_wake: false,
        resource_usage: true,
        image_based: true,
        docker: false,
    }
}

#[derive(Default)]
pub struct DockerClient {
    docker_bin: String,
}

impl DockerClient {
    pub fn new() -> Self {
        Self {
            docker_bin: std::env::var("DOCKER_BIN").unwrap_or_else(|_| "docker".into()),
        }
    }

    async fn docker(&self, args: &[&str]) -> Result<std::process::Output, SandboxError> {
        let mut cmd = Command::new(&self.docker_bin);
        cmd.args(args)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        timeout(Duration::from_secs(120), cmd.output())
            .await
            .map_err(|_| constructors::timeout("Docker command timed out"))?
            .map_err(|e| {
                constructors::connection(format!("Failed to run docker: {e}")).backend("docker")
            })
    }
}

#[async_trait]
impl SandboxBackendClient for DockerClient {
    fn capabilities(&self) -> BackendCapabilities {
        caps()
    }

    fn backend_name(&self) -> &str {
        "docker"
    }

    async fn create(
        &self,
        config: &SandboxConfig,
    ) -> Result<Box<dyn SandboxBackendSession>, SandboxError> {
        self.docker(&["version"]).await.map_err(|e| {
            constructors::creation(format!("Failed to create Docker sandbox: {e}"))
                .backend("docker")
                .op("create")
        })?;

        let image = if let Some(image) = &config.image {
            image.clone()
        } else if let Some(dockerfile) = &config.dockerfile {
            let tag = format!("sandbox-build-{}", uuid::Uuid::new_v4());
            let context = config.context_dir.as_deref().unwrap_or_else(|| {
                Path::new(dockerfile)
                    .parent()
                    .unwrap_or(Path::new("."))
                    .to_str()
                    .unwrap_or(".")
            });
            self.docker(&["build", "-t", &tag, "-f", dockerfile, context])
                .await
                .map_err(|e| {
                    constructors::creation(format!("Docker build failed: {e}"))
                        .backend("docker")
                        .op("create")
                })?;
            tag
        } else {
            return Err(
                constructors::config("Docker backend requires image= or dockerfile=")
                    .backend("docker"),
            );
        };

        self.docker(&["image", "inspect", &image]).await.ok();

        let mut args: Vec<String> = vec![
            "run".into(),
            "-d".into(),
            "--rm".into(),
            "-w".into(),
            config.workdir.clone().unwrap_or_else(|| "/".into()),
            "--entrypoint".into(),
            "sleep".into(),
        ];
        for (key, value) in &config.env_vars {
            args.push("-e".into());
            args.push(format!("{key}={value}"));
        }
        if !config.allow_internet {
            args.push("--network".into());
            args.push("none".into());
        }
        if config.cpu != 1.0 {
            args.push("--cpus".into());
            args.push(config.cpu.to_string());
        }
        if config.memory_mb != 1024 {
            args.push("--memory".into());
            args.push(format!("{}m", config.memory_mb));
        }
        args.push(image.clone());
        args.push("infinity".into());

        let output = self
            .docker(&args.iter().map(String::as_str).collect::<Vec<_>>())
            .await
            .map_err(|e| {
                constructors::creation(format!("Failed to create Docker container: {e}"))
                    .backend("docker")
                    .op("create")
            })?;
        if !output.status.success() {
            return Err(constructors::creation(format!(
                "Failed to create Docker container: {}",
                String::from_utf8_lossy(&output.stderr)
            ))
            .backend("docker")
            .op("create"));
        }
        let container_id = String::from_utf8_lossy(&output.stdout).trim().to_string();
        Ok(Box::new(DockerSession {
            docker_bin: self.docker_bin.clone(),
            container_id,
            image,
            timeout: config.timeout_secs,
            destroyed: false,
        }))
    }

    async fn resume(
        &self,
        data: &Map<String, Value>,
    ) -> Result<Box<dyn SandboxBackendSession>, SandboxError> {
        let container_id = data
            .get("container_id")
            .and_then(Value::as_str)
            .ok_or_else(|| constructors::creation("Docker resume missing container_id"))?;
        Ok(Box::new(DockerSession {
            docker_bin: self.docker_bin.clone(),
            container_id: container_id.to_string(),
            image: data
                .get("image")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
            timeout: data.get("timeout").and_then(Value::as_i64).unwrap_or(600),
            destroyed: false,
        }))
    }
}

pub struct DockerSession {
    docker_bin: String,
    container_id: String,
    image: String,
    timeout: i64,
    destroyed: bool,
}

impl DockerSession {
    async fn docker(&self, args: &[&str]) -> Result<std::process::Output, SandboxError> {
        let mut cmd = Command::new(&self.docker_bin);
        cmd.args(args)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        timeout(
            Duration::from_secs(self.timeout.max(1) as u64),
            cmd.output(),
        )
        .await
        .map_err(|_| constructors::timeout("Docker command timed out"))?
        .map_err(|e| constructors::connection(e.to_string()).backend("docker"))
    }

    async fn exec(&self, cmd: &[String]) -> Result<SandboxResult, SandboxError> {
        let mut args = vec!["exec", "-i", &self.container_id];
        for part in cmd {
            args.push(part);
        }
        let output = match timeout(
            Duration::from_secs(self.timeout.max(1) as u64),
            self.docker(&args),
        )
        .await
        {
            Ok(result) => result?,
            Err(_) => {
                return Ok(SandboxResult {
                    stdout: String::new(),
                    stderr: format!("Execution timed out after {}s", self.timeout),
                    exit_code: 124,
                });
            }
        };
        Ok(SandboxResult {
            stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
            exit_code: output.status.code().unwrap_or(-1),
        })
    }

    async fn cp(&self, src: &str, dst: &str) -> Result<(), SandboxError> {
        let output = self.docker(&["cp", src, dst]).await?;
        if !output.status.success() {
            return Err(constructors::execution(format!(
                "Docker cp failed: {}",
                String::from_utf8_lossy(&output.stderr)
            ))
            .backend("docker"));
        }
        Ok(())
    }
}

#[async_trait]
impl SandboxBackendSession for DockerSession {
    fn provider_resource_id(&self) -> Option<String> {
        Some(self.container_id.clone())
    }

    fn native(&self) -> Result<Value, SandboxError> {
        Ok(json!({"container_id": self.container_id, "image": self.image}))
    }

    async fn execute_code(
        &self,
        code: &str,
        language: &str,
    ) -> Result<SandboxResult, SandboxError> {
        let interpreter = match language {
            "python" | "python3" => "python3",
            "node" | "javascript" => "node",
            "bash" | "sh" => "bash",
            other => other,
        };
        self.exec(&[interpreter.to_string(), "-c".into(), code.to_string()])
            .await
    }

    async fn execute_command(
        &self,
        command: &str,
        args: Option<&[String]>,
    ) -> Result<SandboxResult, SandboxError> {
        let mut cmd = vec![command.to_string()];
        if let Some(args) = args {
            cmd.extend(args.iter().cloned());
        } else {
            cmd = vec!["sh".into(), "-c".into(), command.to_string()];
        }
        self.exec(&cmd).await
    }

    async fn list_files(&self, path: &str) -> Result<Vec<FileInfo>, SandboxError> {
        let result = self
            .exec(&[
                "sh".into(),
                "-c".into(),
                format!("find {path} -maxdepth 1 -printf '%p\\t%y\\t%s\\n'"),
            ])
            .await?;
        let mut files = Vec::new();
        for line in result.stdout.lines() {
            let mut parts = line.split('\t');
            let path = parts.next().unwrap_or_default().to_string();
            let kind = parts.next().unwrap_or("f");
            let size = parts.next().and_then(|s| s.parse().ok());
            files.push(FileInfo {
                path,
                is_dir: kind == "d",
                size,
            });
        }
        Ok(files)
    }

    async fn read_file(&self, path: &str) -> Result<Vec<u8>, SandboxError> {
        let local = tempfile::NamedTempFile::new()
            .map_err(|e| constructors::execution(format!("Failed to create temp file: {e}")))?;
        self.cp(
            &format!("{}:{path}", self.container_id),
            &local.path().to_string_lossy(),
        )
        .await?;
        std::fs::read(local.path())
            .map_err(|e| constructors::execution(format!("Docker read_file failed: {e}")))
    }

    async fn write_file(&self, path: &str, content: &[u8]) -> Result<(), SandboxError> {
        let local = tempfile::NamedTempFile::new()
            .map_err(|e| constructors::execution(format!("Failed to create temp file: {e}")))?;
        std::fs::write(local.path(), content)
            .map_err(|e| constructors::execution(format!("Docker write_file failed: {e}")))?;
        if let Some(parent) = Path::new(path).parent() {
            let _ = self
                .exec(&[
                    "mkdir".into(),
                    "-p".into(),
                    parent.to_string_lossy().into_owned(),
                ])
                .await;
        }
        self.cp(
            &local.path().to_string_lossy(),
            &format!("{}:{path}", self.container_id),
        )
        .await
    }

    async fn upload_file(&self, local_path: &str, remote_path: &str) -> Result<(), SandboxError> {
        if let Some(parent) = Path::new(remote_path).parent() {
            let _ = self
                .exec(&[
                    "mkdir".into(),
                    "-p".into(),
                    parent.to_string_lossy().into_owned(),
                ])
                .await;
        }
        self.cp(local_path, &format!("{}:{remote_path}", self.container_id))
            .await
    }

    async fn download_file(&self, remote_path: &str, local_path: &str) -> Result<(), SandboxError> {
        self.cp(&format!("{}:{remote_path}", self.container_id), local_path)
            .await
    }

    async fn expose_port(&self, port: i32) -> Result<ExposedPort, SandboxError> {
        let output = self
            .docker(&["port", &self.container_id, &port.to_string()])
            .await?;
        let mapping = String::from_utf8_lossy(&output.stdout).trim().to_string();
        let host_port = mapping
            .split_whitespace()
            .next()
            .and_then(|s| s.rsplit(':').next())
            .unwrap_or(&port.to_string())
            .to_string();
        Ok(ExposedPort {
            port,
            url: format!("http://localhost:{host_port}"),
            headers: BTreeMap::new(),
        })
    }

    async fn snapshot(&self, _kind: SnapshotKind) -> Result<SnapshotInfo, SandboxError> {
        let output = self
            .docker(&[
                "commit",
                &self.container_id,
                &format!("sandbox-snapshot-{}", uuid::Uuid::new_v4()),
            ])
            .await?;
        let image_id = String::from_utf8_lossy(&output.stdout).trim().to_string();
        Ok(SnapshotInfo {
            snapshot_id: image_id.clone(),
            backend: "docker".into(),
            created_at: None,
            kind: Some(SnapshotKind::Filesystem.as_str().into()),
            state: None,
            details: BTreeMap::new(),
        })
    }

    fn session_state(&self) -> Result<Map<String, Value>, SandboxError> {
        let mut data = Map::new();
        data.insert("container_id".into(), json!(self.container_id));
        data.insert("image".into(), json!(self.image));
        data.insert("timeout".into(), json!(self.timeout));
        Ok(data)
    }

    async fn destroy(&self) -> Result<(), SandboxError> {
        if self.destroyed {
            return Ok(());
        }
        let _ = self.docker(&["rm", "-f", &self.container_id]).await;
        Ok(())
    }
}
