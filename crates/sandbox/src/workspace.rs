//! Declarative workspace manifests.

use std::path::{Path, PathBuf};

use crate::exceptions::{SandboxError, constructors};
use crate::types::SandboxResult as ExecResult;

/// The subset of `Sandbox` that workspace entries need.
#[async_trait::async_trait]
pub trait WorkspaceTarget: Send + Sync {
    fn backend_name(&self) -> &str;
    async fn write_file(&self, path: &str, content: &[u8]) -> Result<(), SandboxError>;
    async fn upload_file(&self, local_path: &str, remote_path: &str) -> Result<(), SandboxError>;
    async fn upload_dir(
        &self,
        local_dir: &str,
        remote_dir: &str,
        method: &str,
    ) -> Result<usize, SandboxError>;
    async fn execute_command(
        &self,
        command: &str,
        args: Option<&[String]>,
    ) -> Result<ExecResult, SandboxError>;
}

/// One declarative workspace entry.
#[async_trait::async_trait]
pub trait WorkspaceEntry: Send + Sync {
    async fn materialize(&self, sb: &dyn WorkspaceTarget, dest: &str) -> Result<(), SandboxError>;
}

/// In-memory content written to `dest`.
pub struct File {
    pub content: Vec<u8>,
}

impl File {
    pub fn new(content: impl Into<Vec<u8>>) -> Self {
        Self {
            content: content.into(),
        }
    }
}

#[async_trait::async_trait]
impl WorkspaceEntry for File {
    async fn materialize(&self, sb: &dyn WorkspaceTarget, dest: &str) -> Result<(), SandboxError> {
        sb.write_file(dest, &self.content).await
    }
}

/// A single local file uploaded to `dest` (preserves the executable bit).
pub struct LocalFile {
    pub local_path: String,
}

impl LocalFile {
    pub fn new(local_path: impl Into<String>) -> Self {
        Self {
            local_path: local_path.into(),
        }
    }
}

#[async_trait::async_trait]
impl WorkspaceEntry for LocalFile {
    async fn materialize(&self, sb: &dyn WorkspaceTarget, dest: &str) -> Result<(), SandboxError> {
        let src = expand_home(&self.local_path);
        if !src.is_file() {
            return Err(constructors::config(format!(
                "LocalFile source is not a file: {}",
                src.display()
            ))
            .context("dest", dest)
            .context("source", src.to_string_lossy().into_owned()));
        }
        sb.upload_file(&src.to_string_lossy(), dest).await?;
        #[cfg(unix)]
        let executable = {
            use std::os::unix::fs::PermissionsExt;
            std::fs::metadata(&src)
                .map(|m| m.permissions().mode() & 0o111 != 0)
                .unwrap_or(false)
        };
        #[cfg(not(unix))]
        let executable = false;
        if executable {
            let result = sb
                .execute_command(
                    "sh",
                    Some(&["-c".into(), format!("chmod +x {}", shell_quote(dest))]),
                )
                .await?;
            if result.exit_code != 0 {
                return Err(constructors::workspace(format!(
                    "failed to set executable bit on '{dest}' (exit {})",
                    result.exit_code
                ))
                .backend(sb.backend_name())
                .op("materialize"));
            }
        }
        Ok(())
    }
}

/// A local directory tree uploaded under `dest`.
pub struct LocalDir {
    pub local_path: String,
    pub method: String,
}

impl LocalDir {
    pub fn new(local_path: impl Into<String>) -> Self {
        Self {
            local_path: local_path.into(),
            method: "auto".into(),
        }
    }

    pub fn with_method(mut self, method: impl Into<String>) -> Self {
        self.method = method.into();
        self
    }
}

#[async_trait::async_trait]
impl WorkspaceEntry for LocalDir {
    async fn materialize(&self, sb: &dyn WorkspaceTarget, dest: &str) -> Result<(), SandboxError> {
        let src = expand_home(&self.local_path);
        if !src.is_dir() {
            return Err(constructors::config(format!(
                "LocalDir source is not a directory: {}",
                src.display()
            ))
            .context("dest", dest)
            .context("source", src.to_string_lossy().into_owned()));
        }
        sb.upload_dir(&src.to_string_lossy(), dest, &self.method)
            .await?;
        Ok(())
    }
}

/// A git repository cloned into `dest`.
pub struct GitRepo {
    pub repo: String,
    pub ref_name: Option<String>,
    pub depth: Option<i32>,
}

impl GitRepo {
    pub fn new(repo: impl Into<String>) -> Self {
        Self {
            repo: repo.into(),
            ref_name: None,
            depth: Some(1),
        }
    }

    pub fn reference(mut self, reference: impl Into<String>) -> Self {
        self.ref_name = Some(reference.into());
        self
    }

    pub fn depth(mut self, depth: Option<i32>) -> Self {
        self.depth = depth;
        self
    }
}

#[async_trait::async_trait]
impl WorkspaceEntry for GitRepo {
    async fn materialize(&self, sb: &dyn WorkspaceTarget, dest: &str) -> Result<(), SandboxError> {
        let mut cmd = vec!["git".to_string(), "clone".to_string()];
        if let Some(depth) = self.depth {
            cmd.extend(["--depth".into(), depth.to_string()]);
        }
        if let Some(reference) = &self.ref_name {
            cmd.extend(["--branch".into(), reference.clone()]);
        }
        cmd.push(self.repo.clone());
        cmd.push(dest.to_string());
        let clone = cmd
            .iter()
            .map(|s| shell_quote(s))
            .collect::<Vec<_>>()
            .join(" ");
        let script = format!("mkdir -p \"$(dirname {})\" && {clone}", shell_quote(dest));
        let result = sb
            .execute_command("sh", Some(&["-c".into(), script]))
            .await?;
        if result.exit_code != 0 {
            return Err(constructors::workspace(format!(
                "git clone of '{}' failed (exit {})",
                self.repo, result.exit_code
            ))
            .backend(sb.backend_name())
            .op("materialize")
            .context("dest", dest)
            .context("exit_code", result.exit_code));
        }
        Ok(())
    }
}

/// A declarative description of a sandbox's initial workspace.
pub struct Manifest {
    pub entries: Vec<(String, Box<dyn WorkspaceEntry>)>,
}

impl Default for Manifest {
    fn default() -> Self {
        Self::new()
    }
}

impl Manifest {
    pub fn new() -> Self {
        Self {
            entries: Vec::new(),
        }
    }

    pub fn insert(mut self, dest: impl Into<String>, entry: impl WorkspaceEntry + 'static) -> Self {
        self.entries.push((dest.into(), Box::new(entry)));
        self
    }

    /// Materialize every entry in order. Returns the entry count.
    pub async fn apply(&self, sb: &dyn WorkspaceTarget) -> Result<usize, SandboxError> {
        for (dest, entry) in &self.entries {
            if dest.trim().is_empty() {
                return Err(constructors::config(format!(
                    "Manifest destination must be a non-empty string, got {dest:?}"
                )));
            }
            entry.materialize(sb, dest).await.map_err(|err| {
                if err.is(crate::exceptions::ErrorKind::Sandbox) {
                    err
                } else {
                    constructors::workspace(format!(
                        "Failed to materialize entry at '{dest}': {err}"
                    ))
                    .backend(sb.backend_name())
                    .op("materialize")
                    .context("dest", dest.clone())
                }
            })?;
        }
        Ok(self.entries.len())
    }
}

fn expand_home(path: &str) -> std::path::PathBuf {
    let path = Path::new(path);
    if let Ok(rest) = path.strip_prefix("~") {
        if let Some(home) = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE")) {
            return PathBuf::from(home).join(rest);
        }
    }
    path.to_path_buf()
}

/// POSIX shell quoting.
pub fn shell_quote(value: &str) -> String {
    if !value.is_empty()
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_@%+=:,./-".contains(&b))
    {
        return value.to_string();
    }
    format!("'{}'", value.replace('\'', "'\\''"))
}
