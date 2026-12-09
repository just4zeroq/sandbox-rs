//! Local subprocess sandbox backend.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

use async_trait::async_trait;
use serde_json::{Map, Value, json};
use tokio::process::Command;
use tokio::time::timeout;

use super::_prelude::{PYTHON_PREAMBLE, SHELL_PRELUDE, is_python_language, rewrite_redirects};
use crate::exceptions::{SandboxError, constructors};
use crate::protocols::{SandboxBackendClient, SandboxBackendSession};
use crate::types::{
    BackendCapabilities, FileInfo, SandboxConfig, SandboxResult, SnapshotInfo, SnapshotKind,
};

pub struct LocalClient;

impl LocalClient {
    pub fn new() -> Self {
        Self
    }
}

impl Default for LocalClient {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl SandboxBackendClient for LocalClient {
    fn capabilities(&self) -> BackendCapabilities {
        BackendCapabilities::builder().cpu_limits(false).build()
    }

    fn backend_name(&self) -> &str {
        "local"
    }

    async fn create(
        &self,
        config: &SandboxConfig,
    ) -> Result<Box<dyn SandboxBackendSession>, SandboxError> {
        let (workdir, owns_workdir) = if let Some(workdir) = &config.workdir {
            let path =
                std::path::absolute(Path::new(workdir)).unwrap_or_else(|_| PathBuf::from(workdir));
            std::fs::create_dir_all(&path).map_err(|e| {
                constructors::creation(format!("Failed to create local sandbox: {e}"))
            })?;
            (path, false)
        } else {
            let dir = tempfile::Builder::new()
                .prefix("sandbox_local_")
                .tempdir()
                .map_err(|e| {
                    constructors::creation(format!("Failed to create local sandbox: {e}"))
                })?;
            (dir.keep(), true)
        };
        Ok(Box::new(LocalSession::new(
            workdir,
            owns_workdir,
            config.timeout_secs,
            config.env_vars.clone(),
        )))
    }

    async fn resume(
        &self,
        data: &Map<String, Value>,
    ) -> Result<Box<dyn SandboxBackendSession>, SandboxError> {
        let workdir = data.get("workdir").and_then(Value::as_str).ok_or_else(|| {
            constructors::creation("Cannot resume local sandbox: workdir 'None' does not exist")
        })?;
        if !Path::new(workdir).is_dir() {
            return Err(constructors::creation(format!(
                "Cannot resume local sandbox: workdir '{workdir}' does not exist"
            )));
        }
        let env_vars = data
            .get("env_vars")
            .and_then(Value::as_object)
            .map(|obj| {
                obj.iter()
                    .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string())))
                    .collect::<BTreeMap<_, _>>()
            })
            .unwrap_or_default();
        Ok(Box::new(LocalSession::new(
            PathBuf::from(workdir),
            data.get("owns_workdir")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            data.get("timeout").and_then(Value::as_i64).unwrap_or(600),
            env_vars,
        )))
    }
}

pub struct LocalSession {
    workdir: Option<PathBuf>,
    owns_workdir: bool,
    timeout: i64,
    env_overlay: BTreeMap<String, String>,
    env: BTreeMap<String, String>,
}

impl LocalSession {
    pub fn new(
        workdir: PathBuf,
        owns_workdir: bool,
        timeout: i64,
        env_overlay: BTreeMap<String, String>,
    ) -> Self {
        let mut env: BTreeMap<String, String> = std::env::vars().collect();
        env.extend(env_overlay.clone());
        env.insert(
            "SANDBOX_ROOT".into(),
            workdir.to_string_lossy().into_owned(),
        );
        env.insert("HOME".into(), workdir.to_string_lossy().into_owned());
        Self {
            workdir: Some(workdir),
            owns_workdir,
            timeout,
            env_overlay,
            env,
        }
    }

    fn root(&self) -> Result<&Path, SandboxError> {
        self.workdir
            .as_deref()
            .ok_or_else(|| constructors::execution("Local sandbox has been destroyed"))
    }

    fn resolve_path(&self, path: &str) -> PathBuf {
        let root = self.workdir.clone().unwrap_or_default();
        let stripped = path.trim_start_matches('/');
        root.join(stripped)
    }

    fn to_sandbox_path(&self, path: &Path) -> String {
        let rel = path
            .strip_prefix(self.workdir.as_deref().unwrap_or(Path::new("")))
            .unwrap_or(path);
        format!("/{}", rel.to_string_lossy().replace('\\', "/"))
    }

    fn resolve_interpreter(&self, language: &str) -> String {
        if language == "python" || language == "python3" {
            let env_path = self
                .env
                .get("PATH")
                .cloned()
                .or_else(|| std::env::var("PATH").ok())
                .unwrap_or_default();
            let alt = if language == "python" {
                "python3"
            } else {
                "python"
            };
            if which(language, &env_path) {
                return language.to_string();
            }
            if which(alt, &env_path) {
                return alt.to_string();
            }
        }
        language.to_string()
    }

    async fn run_command(&self, cmd: Vec<String>) -> Result<SandboxResult, SandboxError> {
        let Some(program) = cmd.first() else {
            return Err(constructors::execution("Empty command"));
        };
        let mut command = Command::new(program);
        command.args(&cmd[1..]);
        command.current_dir(self.root()?);
        command.env_clear();
        command.envs(&self.env);
        command.stdout(std::process::Stdio::piped());
        command.stderr(std::process::Stdio::piped());
        let dur = Duration::from_secs(self.timeout.max(0) as u64);
        let child = command
            .spawn()
            .map_err(|e| constructors::execution(format!("Local command execution failed: {e}")))?;
        match timeout(dur, child.wait_with_output()).await {
            Ok(Ok(output)) => Ok(SandboxResult {
                stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
                stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
                exit_code: output.status.code().unwrap_or(-1),
            }),
            Ok(Err(e)) => Err(constructors::execution(format!(
                "Local command execution failed: {e}"
            ))),
            Err(_) => Ok(SandboxResult {
                stdout: String::new(),
                stderr: format!("Command timed out after {}s", self.timeout),
                exit_code: 124,
            }),
        }
    }
}

fn which(name: &str, path: &str) -> bool {
    if name.contains(std::path::MAIN_SEPARATOR) {
        return Path::new(name).is_file();
    }
    std::env::split_paths(path).any(|dir| {
        let candidate = dir.join(name);
        candidate.is_file()
    })
}

#[async_trait]
impl SandboxBackendSession for LocalSession {
    fn provider_resource_id(&self) -> Option<String> {
        None
    }

    async fn execute_code(
        &self,
        code: &str,
        language: &str,
    ) -> Result<SandboxResult, SandboxError> {
        let resolved = self.resolve_interpreter(language);
        let code = if is_python_language(language) {
            format!(
                "{PYTHON_PREAMBLE}exec(compile({}, \"<sandbox>\", \"exec\"), globals())\n",
                python_repr(code)
            )
        } else {
            code.to_string()
        };
        self.run_command(vec![resolved, "-c".into(), code]).await
    }

    async fn execute_command(
        &self,
        command: &str,
        args: Option<&[String]>,
    ) -> Result<SandboxResult, SandboxError> {
        let cmd = match args {
            Some(args) if !args.is_empty() => {
                if matches!(command, "sh" | "bash" | "zsh") && args.len() >= 2 && args[0] == "-c" {
                    let shell_cmd = rewrite_redirects(&args[1]);
                    let mut cmd = vec![
                        "bash".to_string(),
                        "-c".to_string(),
                        format!("{SHELL_PRELUDE}{shell_cmd}"),
                    ];
                    for arg in &args[2..] {
                        cmd.push(if arg.starts_with('/') {
                            self.resolve_path(arg).to_string_lossy().into_owned()
                        } else {
                            arg.clone()
                        });
                    }
                    cmd
                } else {
                    let mut cmd = vec![command.to_string()];
                    for arg in args {
                        cmd.push(if arg.starts_with('/') {
                            self.resolve_path(arg).to_string_lossy().into_owned()
                        } else {
                            arg.clone()
                        });
                    }
                    cmd
                }
            }
            _ => vec![
                "bash".to_string(),
                "-c".to_string(),
                format!("{SHELL_PRELUDE}{}", rewrite_redirects(command)),
            ],
        };
        self.run_command(cmd).await
    }

    async fn list_files(&self, path: &str) -> Result<Vec<FileInfo>, SandboxError> {
        let resolved = self.resolve_path(path);
        if !resolved.exists() {
            return Err(constructors::execution(format!(
                "Local list_files failed: path '{path}' does not exist"
            )));
        }
        if !resolved.is_dir() {
            return Err(constructors::execution(format!(
                "Local list_files failed: '{path}' is not a directory"
            )));
        }
        let mut entries = std::fs::read_dir(&resolved)
            .map_err(|e| constructors::execution(format!("Local list_files failed: {e}")))?;
        let mut result = Vec::new();
        while let Some(entry) = entries.next() {
            let entry = entry
                .map_err(|e| constructors::execution(format!("Local list_files failed: {e}")))?;
            let path = entry.path();
            result.push(FileInfo {
                path: self.to_sandbox_path(&path),
                is_dir: path.is_dir(),
                size: if path.is_file() {
                    std::fs::metadata(&path).ok().map(|m| m.len() as i64)
                } else {
                    None
                },
            });
        }
        result.sort_by(|a, b| a.path.cmp(&b.path));
        Ok(result)
    }

    async fn read_file(&self, path: &str) -> Result<Vec<u8>, SandboxError> {
        let resolved = self.resolve_path(path);
        std::fs::read(&resolved)
            .map_err(|e| constructors::execution(format!("Local read_file failed: {e}")))
    }

    async fn write_file(&self, path: &str, content: &[u8]) -> Result<(), SandboxError> {
        let resolved = self.resolve_path(path);
        if let Some(parent) = resolved.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| constructors::execution(format!("Local write_file failed: {e}")))?;
        }
        std::fs::write(&resolved, content)
            .map_err(|e| constructors::execution(format!("Local write_file failed: {e}")))
    }

    async fn upload_file(&self, local_path: &str, remote_path: &str) -> Result<(), SandboxError> {
        let dest = self.resolve_path(remote_path);
        if let Some(parent) = dest.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| constructors::execution(format!("Local upload_file failed: {e}")))?;
        }
        std::fs::copy(local_path, &dest)
            .map(|_| ())
            .map_err(|e| constructors::execution(format!("Local upload_file failed: {e}")))
    }

    async fn download_file(&self, remote_path: &str, local_path: &str) -> Result<(), SandboxError> {
        let src = self.resolve_path(remote_path);
        if let Some(parent) = Path::new(local_path).parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| constructors::execution(format!("Local download_file failed: {e}")))?;
        }
        std::fs::copy(src, local_path)
            .map(|_| ())
            .map_err(|e| constructors::execution(format!("Local download_file failed: {e}")))
    }

    async fn snapshot(&self, _kind: SnapshotKind) -> Result<SnapshotInfo, SandboxError> {
        Err(constructors::feature(
            "Snapshots are not supported by the local backend",
        ))
    }

    fn session_state(&self) -> Result<Map<String, Value>, SandboxError> {
        let mut data = Map::new();
        if let Some(workdir) = &self.workdir {
            data.insert("workdir".into(), json!(workdir.to_string_lossy()));
        }
        data.insert("owns_workdir".into(), json!(self.owns_workdir));
        data.insert("timeout".into(), json!(self.timeout));
        data.insert(
            "env_vars".into(),
            serde_json::to_value(&self.env_overlay).unwrap_or(Value::Null),
        );
        Ok(data)
    }

    async fn destroy(&self) -> Result<(), SandboxError> {
        Ok(())
    }
}

impl Drop for LocalSession {
    fn drop(&mut self) {
        if self.owns_workdir {
            if let Some(workdir) = &self.workdir {
                let _ = std::fs::remove_dir_all(workdir);
            }
        }
        self.workdir = None;
    }
}

/// Python-compatible `repr()` for a string literal.
pub(crate) fn python_repr(value: &str) -> String {
    let mut out = String::from("'");
    for c in value.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '\'' => out.push_str("\\'"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => out.push_str(&format!("\\x{:02x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('\'');
    out
}
