//! Local-family backends: Safehouse, Ray, and Monty.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::Stdio;
use std::time::Duration;

use async_trait::async_trait;
use serde_json::{Map, Value, json};
use tokio::process::Command;
use tokio::time::timeout;

use crate::callbacks::{CallbackScope, ExternalFunctions};
use crate::exceptions::{SandboxError, constructors};
use crate::protocols::{SandboxBackendClient, SandboxBackendSession};
use crate::types::{
    BackendCapabilities, FileInfo, SandboxConfig, SandboxResult, SnapshotInfo, SnapshotKind,
};

use super::_prelude::{PYTHON_PREAMBLE, is_python_language};
use super::local::{LocalSession, python_repr};

/// A local backend that prefixes commands with a wrapper binary.
struct WrappedSession {
    inner: LocalSession,
    wrapper: Vec<String>,
    workdir: PathBuf,
    timeout: i64,
    env: BTreeMap<String, String>,
}

impl WrappedSession {
    fn new(
        workdir: PathBuf,
        timeout: i64,
        env: BTreeMap<String, String>,
        wrapper: Vec<String>,
    ) -> Self {
        let inner = LocalSession::new(workdir.clone(), false, timeout, env.clone());
        Self {
            inner,
            wrapper,
            workdir,
            timeout,
            env,
        }
    }
}

#[async_trait]
impl SandboxBackendSession for WrappedSession {
    fn provider_resource_id(&self) -> Option<String> {
        None
    }

    async fn execute_code(
        &self,
        code: &str,
        language: &str,
    ) -> Result<SandboxResult, SandboxError> {
        let code = if is_python_language(language) {
            format!(
                "{PYTHON_PRAMBLE}exec(compile({}, \"<sandbox>\", \"exec\"), globals())\n",
                python_repr(code),
                PYTHON_PRAMBLE = PYTHON_PREAMBLE
            )
        } else {
            code.to_string()
        };
        let interpreter = if is_python_language(language) {
            "python3"
        } else {
            language
        };
        let mut cmd = self.wrapper.clone();
        cmd.push(interpreter.to_string());
        cmd.push("-c".into());
        cmd.push(code);
        self.run(cmd).await
    }

    async fn execute_command(
        &self,
        command: &str,
        args: Option<&[String]>,
    ) -> Result<SandboxResult, SandboxError> {
        let mut cmd = self.wrapper.clone();
        cmd.push(command.to_string());
        if let Some(args) = args {
            cmd.extend(args.iter().cloned());
        }
        self.run(cmd).await
    }

    async fn list_files(&self, path: &str) -> Result<Vec<FileInfo>, SandboxError> {
        self.inner.list_files(path).await
    }
    async fn read_file(&self, path: &str) -> Result<Vec<u8>, SandboxError> {
        self.inner.read_file(path).await
    }
    async fn write_file(&self, path: &str, content: &[u8]) -> Result<(), SandboxError> {
        self.inner.write_file(path, content).await
    }
    async fn upload_file(&self, local_path: &str, remote_path: &str) -> Result<(), SandboxError> {
        self.inner.upload_file(local_path, remote_path).await
    }
    async fn download_file(&self, remote_path: &str, local_path: &str) -> Result<(), SandboxError> {
        self.inner.download_file(remote_path, local_path).await
    }
    async fn snapshot(&self, _kind: SnapshotKind) -> Result<SnapshotInfo, SandboxError> {
        Err(constructors::feature(
            "Snapshots are not supported by this backend",
        ))
    }
    fn session_state(&self) -> Result<Map<String, Value>, SandboxError> {
        let mut data = Map::new();
        data.insert("workdir".into(), json!(self.workdir.to_string_lossy()));
        data.insert("timeout".into(), json!(self.timeout));
        data.insert(
            "env_vars".into(),
            serde_json::to_value(&self.env).unwrap_or(Value::Null),
        );
        Ok(data)
    }
    async fn destroy(&self) -> Result<(), SandboxError> {
        Ok(())
    }
}

impl WrappedSession {
    async fn run(&self, cmd: Vec<String>) -> Result<SandboxResult, SandboxError> {
        let Some(program) = cmd.first() else {
            return Err(constructors::execution("Empty command"));
        };
        let mut command = Command::new(program);
        command.args(&cmd[1..]);
        command.current_dir(&self.workdir);
        command.env_clear();
        command.envs(&self.env);
        command.env("SANDBOX_ROOT", self.workdir.to_string_lossy().as_ref());
        command.env("HOME", self.workdir.to_string_lossy().as_ref());
        command.stdout(Stdio::piped()).stderr(Stdio::piped());
        let child = command
            .spawn()
            .map_err(|e| constructors::execution(format!("Command execution failed: {e}")))?;
        match timeout(
            Duration::from_secs(self.timeout.max(0) as u64),
            child.wait_with_output(),
        )
        .await
        {
            Ok(Ok(output)) => Ok(SandboxResult {
                stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
                stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
                exit_code: output.status.code().unwrap_or(-1),
            }),
            Ok(Err(e)) => Err(constructors::execution(format!("Command failed: {e}"))),
            Err(_) => Ok(SandboxResult {
                stdout: String::new(),
                stderr: format!("Command timed out after {}s", self.timeout),
                exit_code: 124,
            }),
        }
    }
}

fn make_workdir(config: &SandboxConfig, prefix: &str) -> Result<(PathBuf, bool), SandboxError> {
    if let Some(workdir) = &config.workdir {
        let path = PathBuf::from(workdir);
        std::fs::create_dir_all(&path)
            .map_err(|e| constructors::creation(format!("Failed to create workdir: {e}")))?;
        Ok((path, false))
    } else {
        let dir = tempfile::Builder::new()
            .prefix(prefix)
            .tempdir()
            .map_err(|e| constructors::creation(format!("Failed to create workdir: {e}")))?;
        Ok((dir.keep(), true))
    }
}

fn merged_env(config: &SandboxConfig, workdir: &PathBuf) -> BTreeMap<String, String> {
    let mut env: BTreeMap<String, String> = std::env::vars().collect();
    env.extend(config.env_vars.clone());
    env.insert(
        "SANDBOX_ROOT".into(),
        workdir.to_string_lossy().into_owned(),
    );
    env.insert("HOME".into(), workdir.to_string_lossy().into_owned());
    env
}

// -- Safehouse -------------------------------------------------------------

pub struct SafehouseClient;

impl SafehouseClient {
    pub fn new() -> Self {
        Self
    }

    fn binary() -> Result<String, SandboxError> {
        std::env::var("SAFEHOUSE_BIN").or_else(|_| {
            [
                "safehouse",
                "/usr/local/bin/safehouse",
                "/opt/homebrew/bin/safehouse",
            ]
            .iter()
            .find(|p| std::path::Path::new(p).exists())
            .map(|p| p.to_string())
            .ok_or_else(|| {
                constructors::backend_not_installed(
                    "Safehouse requires the 'safehouse' CLI on macOS",
                )
                .backend("safehouse")
            })
        })
    }
}

impl Default for SafehouseClient {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl SandboxBackendClient for SafehouseClient {
    fn capabilities(&self) -> BackendCapabilities {
        BackendCapabilities::builder().cpu_limits(false).build()
    }
    fn backend_name(&self) -> &str {
        "safehouse"
    }
    async fn create(
        &self,
        config: &SandboxConfig,
    ) -> Result<Box<dyn SandboxBackendSession>, SandboxError> {
        let binary = Self::binary()?;
        let (workdir, _) = make_workdir(config, "sandbox_safehouse_")?;
        let env = merged_env(config, &workdir);
        Ok(Box::new(WrappedSession::new(
            workdir,
            config.timeout_secs,
            env,
            vec![binary, "run".into(), "--".into()],
        )))
    }
    async fn resume(
        &self,
        data: &Map<String, Value>,
    ) -> Result<Box<dyn SandboxBackendSession>, SandboxError> {
        let workdir = data
            .get("workdir")
            .and_then(Value::as_str)
            .ok_or_else(|| constructors::creation("Safehouse resume missing workdir"))?;
        let env = data
            .get("env_vars")
            .and_then(Value::as_object)
            .map(|obj| {
                obj.iter()
                    .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string())))
                    .collect()
            })
            .unwrap_or_default();
        Ok(Box::new(WrappedSession::new(
            PathBuf::from(workdir),
            data.get("timeout").and_then(Value::as_i64).unwrap_or(600),
            env,
            vec![Self::binary()?, "run".into(), "--".into()],
        )))
    }
}

// -- Ray -------------------------------------------------------------------

pub struct RayClient;

impl RayClient {
    pub fn new() -> Self {
        Self
    }
}

impl Default for RayClient {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl SandboxBackendClient for RayClient {
    fn capabilities(&self) -> BackendCapabilities {
        BackendCapabilities::builder().cpu_limits(false).build()
    }
    fn backend_name(&self) -> &str {
        "ray"
    }
    async fn create(
        &self,
        config: &SandboxConfig,
    ) -> Result<Box<dyn SandboxBackendSession>, SandboxError> {
        let (workdir, _) = make_workdir(config, "sandbox_ray_")?;
        let mut env = merged_env(config, &workdir);
        if let Some(address) = config
            .backend_options
            .get("address")
            .and_then(Value::as_str)
        {
            env.insert("RAY_ADDRESS".into(), address.to_string());
        }
        Ok(Box::new(WrappedSession::new(
            workdir,
            config.timeout_secs,
            env,
            Vec::new(),
        )))
    }
    async fn resume(
        &self,
        data: &Map<String, Value>,
    ) -> Result<Box<dyn SandboxBackendSession>, SandboxError> {
        let workdir = data
            .get("workdir")
            .and_then(Value::as_str)
            .ok_or_else(|| constructors::creation("Ray resume missing workdir"))?;
        let env = data
            .get("env_vars")
            .and_then(Value::as_object)
            .map(|obj| {
                obj.iter()
                    .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string())))
                    .collect()
            })
            .unwrap_or_default();
        Ok(Box::new(WrappedSession::new(
            PathBuf::from(workdir),
            data.get("timeout").and_then(Value::as_i64).unwrap_or(600),
            env,
            Vec::new(),
        )))
    }
}

// -- Monty -----------------------------------------------------------------

pub struct MontyClient;

impl MontyClient {
    pub fn new() -> Self {
        Self
    }

    fn binary_path() -> String {
        std::env::var("MONTY_BINARY_PATH").unwrap_or_else(|_| "monty".into())
    }
}

impl Default for MontyClient {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl SandboxBackendClient for MontyClient {
    fn capabilities(&self) -> BackendCapabilities {
        BackendCapabilities::builder()
            .cpu_limits(true)
            .network_modes(["none"])
            .build()
    }
    fn backend_name(&self) -> &str {
        "monty"
    }
    async fn create(
        &self,
        config: &SandboxConfig,
    ) -> Result<Box<dyn SandboxBackendSession>, SandboxError> {
        if let Some(network) = &config.network {
            if network.mode != crate::types::NetworkMode::None {
                return Err(
                    constructors::config("Monty supports only network mode 'none'")
                        .backend("monty"),
                );
            }
        }
        if config.image.is_some()
            || config.disk_mb.is_some()
            || config.gpu.is_some()
            || config.snapshot_id.is_some()
        {
            return Err(constructors::config(
                "Monty does not support image, disk, gpu, or snapshot_id",
            )
            .backend("monty"));
        }
        let (workdir, _) = make_workdir(config, "sandbox_monty_")?;
        let env = merged_env(config, &workdir);
        Ok(Box::new(MontySession {
            inner: WrappedSession::new(workdir, config.timeout_secs, env, vec![]),
            binary: Self::binary_path(),
            memory_mb: config.memory_mb,
        }))
    }
    async fn resume(
        &self,
        _data: &Map<String, Value>,
    ) -> Result<Box<dyn SandboxBackendSession>, SandboxError> {
        Err(
            constructors::feature("The Monty backend does not support session reattachment")
                .backend("monty"),
        )
    }
}

struct MontySession {
    inner: WrappedSession,
    binary: String,
    memory_mb: i64,
}

#[async_trait]
impl SandboxBackendSession for MontySession {
    fn provider_resource_id(&self) -> Option<String> {
        None
    }
    async fn execute_code_with_callbacks(
        &self,
        code: &str,
        language: &str,
        callbacks: &ExternalFunctions,
    ) -> Result<SandboxResult, SandboxError> {
        if !is_python_language(language) {
            return Err(constructors::feature(format!(
                "Monty supports Python execution only, got '{language}'"
            ))
            .backend("monty"));
        }
        if callbacks.is_empty() {
            return self.execute_code(code, language).await;
        }

        let mut scope = CallbackScope::start(callbacks).await?;
        let combined = format!(
            "{}\nexec(compile({}, '<sandbox>', 'exec'), globals())\n",
            scope.bridge_script(),
            python_repr(code)
        );
        let result = self.inner.execute_code(&combined, language).await;
        scope.close().await;
        result
    }
    async fn execute_code(
        &self,
        code: &str,
        language: &str,
    ) -> Result<SandboxResult, SandboxError> {
        if !is_python_language(language) {
            return Err(constructors::feature(format!(
                "Monty supports Python execution only, got '{language}'"
            ))
            .backend("monty"));
        }
        let _ = (&self.binary, self.memory_mb);
        self.inner.execute_code(code, language).await
    }
    async fn execute_command(
        &self,
        _command: &str,
        _args: Option<&[String]>,
    ) -> Result<SandboxResult, SandboxError> {
        Err(
            constructors::feature("Monty supports code execution only, not shell commands")
                .backend("monty"),
        )
    }
    async fn list_files(&self, path: &str) -> Result<Vec<FileInfo>, SandboxError> {
        self.inner.list_files(path).await
    }
    async fn read_file(&self, path: &str) -> Result<Vec<u8>, SandboxError> {
        self.inner.read_file(path).await
    }
    async fn write_file(&self, path: &str, content: &[u8]) -> Result<(), SandboxError> {
        self.inner.write_file(path, content).await
    }
    async fn upload_file(&self, local_path: &str, remote_path: &str) -> Result<(), SandboxError> {
        self.inner.upload_file(local_path, remote_path).await
    }
    async fn download_file(&self, remote_path: &str, local_path: &str) -> Result<(), SandboxError> {
        self.inner.download_file(remote_path, local_path).await
    }
    async fn snapshot(&self, _kind: SnapshotKind) -> Result<SnapshotInfo, SandboxError> {
        Err(constructors::feature("Monty does not support snapshots").backend("monty"))
    }
    fn session_state(&self) -> Result<Map<String, Value>, SandboxError> {
        self.inner.session_state()
    }
    async fn destroy(&self) -> Result<(), SandboxError> {
        Ok(())
    }
}
