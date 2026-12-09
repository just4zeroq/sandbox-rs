//! Directory transfer helpers.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use crate::exceptions::{SandboxError, constructors};
use crate::types::SandboxResult;

#[async_trait::async_trait]
pub trait Transferable: Send + Sync {
    async fn execute_command(
        &self,
        command: &str,
        args: Option<&[String]>,
    ) -> Result<SandboxResult, SandboxError>;
    async fn write_file(&self, path: &str, content: &[u8]) -> Result<(), SandboxError>;
    async fn upload_file(&self, local_path: &str, remote_path: &str) -> Result<(), SandboxError>;
    async fn download_file(&self, remote_path: &str, local_path: &str) -> Result<(), SandboxError>;
}

/// Walk a local directory and return `remote_path -> local_path` pairs.
/// Symlinks are skipped; directories are included as entries ending in `/`.
pub fn build_files_map(
    local_dir: &str,
    remote_dir: &str,
) -> Result<BTreeMap<String, PathBuf>, SandboxError> {
    let root = Path::new(local_dir);
    if !root.is_dir() {
        return Err(constructors::workspace(format!(
            "Not a directory: {local_dir}"
        )));
    }
    let mut files = BTreeMap::new();
    let base = Path::new(remote_dir)
        .to_string_lossy()
        .trim_end_matches('/')
        .to_string();
    for entry in walkdir::WalkDir::new(root)
        .follow_links(false)
        .into_iter()
        .filter_map(Result::ok)
    {
        let path = entry.path();
        let meta = match std::fs::symlink_metadata(path) {
            Ok(m) => m,
            Err(_) => continue,
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        let rel = match path.strip_prefix(root) {
            Ok(r) => r,
            Err(_) => continue,
        };
        if rel.as_os_str().is_empty() {
            continue;
        }
        let rel_str = rel.to_string_lossy().replace('\\', "/");
        let key = if rel_str.is_empty() {
            base.clone()
        } else {
            format!("{base}/{rel_str}")
        };
        files.insert(key, path.to_path_buf());
    }
    Ok(files)
}

fn tar_available<S: Transferable + ?Sized>(sb: &S) -> bool {
    match futures::executor::block_on(sb.execute_command("tar", Some(&["--version".into()]))) {
        Ok(result) => result.exit_code == 0,
        Err(_) => false,
    }
}

fn pack_tar(files: &BTreeMap<String, PathBuf>, root: &Path) -> Result<Vec<u8>, SandboxError> {
    let mut data = Vec::new();
    {
        let encoder = flate2::write::GzEncoder::new(&mut data, flate2::Compression::default());
        let mut builder = tar::Builder::new(encoder);
        for (remote, local) in files {
            let name = remote.trim_start_matches('/');
            let mut file = File::open(local)
                .map_err(|e| constructors::workspace(format!("Failed to read {local:?}: {e}")))?;
            let mut header = tar::Header::new_gnu();
            let size = file
                .metadata()
                .map(|m| m.len())
                .map_err(|e| constructors::workspace(format!("Failed to stat {local:?}: {e}")))?;
            header.set_size(size);
            header.set_mode(0o644);
            header.set_cksum();
            builder
                .append_data(&mut header, name, &mut file)
                .map_err(|e| {
                    constructors::workspace(format!("Failed to add {local:?} to tar: {e}"))
                })?;
        }
        let encoder = builder
            .into_inner()
            .map_err(|e| constructors::workspace(format!("Failed to finish tar: {e}")))?;
        encoder
            .finish()
            .map_err(|e| constructors::workspace(format!("Failed to finish gzip: {e}")))?;
    }
    let _ = root;
    Ok(data)
}

/// Upload a local directory tree into the sandbox. Returns the file count.
pub async fn upload_dir<S: Transferable + ?Sized>(
    sb: &S,
    local_dir: &str,
    remote_dir: &str,
    method: &str,
) -> Result<usize, SandboxError> {
    let files = build_files_map(local_dir, remote_dir)?;
    if files.is_empty() {
        return Ok(0);
    }
    let use_tar = match method {
        "tar" => true,
        "per_file" => false,
        "auto" => tar_available(sb),
        other => {
            return Err(constructors::config(format!(
                "Unknown transfer method '{other}'; use auto, tar, or per_file"
            )));
        }
    };
    if use_tar {
        let data = pack_tar(&files, Path::new(local_dir))?;
        let archive_remote = format!("/tmp/sandbox-upload-{}.tar.gz", uuid::Uuid::new_v4());
        sb.write_file(&archive_remote, &data).await?;
        let result = sb
            .execute_command(
                "tar",
                Some(&[
                    "-xzf".into(),
                    archive_remote.clone(),
                    "-C".into(),
                    "/".into(),
                ]),
            )
            .await?;
        let _ = sb
            .execute_command("rm", Some(&["-f".into(), archive_remote]))
            .await;
        if result.exit_code != 0 {
            return Err(constructors::workspace(format!(
                "Failed to extract uploaded archive: {}",
                result.stderr
            )));
        }
    } else {
        for (remote, local) in &files {
            if local.is_dir() {
                continue;
            }
            sb.upload_file(&local.to_string_lossy(), remote).await?;
        }
    }
    Ok(files.values().filter(|p| p.is_file()).count())
}

/// Download a directory tree from the sandbox to a local path.
pub async fn download_dir<S: Transferable + ?Sized>(
    sb: &S,
    remote_dir: &str,
    local_dir: &str,
    method: &str,
) -> Result<usize, SandboxError> {
    let use_tar = match method {
        "tar" => true,
        "per_file" => false,
        "auto" => tar_available(sb),
        other => {
            return Err(constructors::config(format!(
                "Unknown transfer method '{other}'; use auto, tar, or per_file"
            )));
        }
    };
    let dest = Path::new(local_dir);
    std::fs::create_dir_all(dest)
        .map_err(|e| constructors::workspace(format!("Failed to create {local_dir}: {e}")))?;
    if use_tar {
        let archive_remote = format!("/tmp/sandbox-download-{}.tar.gz", uuid::Uuid::new_v4());
        let remote = remote_dir.trim_end_matches('/');
        let result = sb
            .execute_command(
                "tar",
                Some(&[
                    "-czf".into(),
                    archive_remote.clone(),
                    "-C".into(),
                    remote.to_string(),
                    ".".into(),
                ]),
            )
            .await?;
        if result.exit_code != 0 {
            return Err(constructors::workspace(format!(
                "Failed to create archive in sandbox: {}",
                result.stderr
            )));
        }
        let local_archive = tempfile::NamedTempFile::new()
            .map_err(|e| constructors::workspace(format!("Failed to create temp file: {e}")))?;
        sb.download_file(&archive_remote, &local_archive.path().to_string_lossy())
            .await?;
        let _ = sb
            .execute_command("rm", Some(&["-f".into(), archive_remote]))
            .await;
        let mut file = File::open(local_archive.path())
            .map_err(|e| constructors::workspace(format!("Failed to open archive: {e}")))?;
        let decoder = flate2::read::GzDecoder::new(&mut file);
        let mut archive = tar::Archive::new(decoder);
        archive
            .unpack(dest)
            .map_err(|e| constructors::workspace(format!("Failed to extract archive: {e}")))?;
    } else {
        let listing = list_remote_files(sb, remote_dir).await?;
        for remote in listing {
            let rel = remote
                .trim_start_matches('/')
                .trim_start_matches(remote_dir.trim_start_matches('/').trim_end_matches('/'))
                .trim_start_matches('/');
            if rel.is_empty() {
                continue;
            }
            let local = dest.join(rel);
            if let Some(parent) = local.parent() {
                std::fs::create_dir_all(parent)
                    .map_err(|e| constructors::workspace(format!("Failed to create dir: {e}")))?;
            }
            sb.download_file(&remote, &local.to_string_lossy()).await?;
        }
    }
    Ok(count_local_files(dest))
}

async fn list_remote_files<S: Transferable + ?Sized>(
    sb: &S,
    remote_dir: &str,
) -> Result<Vec<String>, SandboxError> {
    let result = sb
        .execute_command(
            "find",
            Some(&[remote_dir.to_string(), "-type".into(), "f".into()]),
        )
        .await?;
    if result.exit_code != 0 {
        return Err(constructors::workspace(format!(
            "Failed to list {remote_dir}: {}",
            result.stderr
        )));
    }
    Ok(result
        .stdout
        .lines()
        .map(String::from)
        .filter(|s| !s.is_empty())
        .collect())
}

fn count_local_files(dir: &Path) -> usize {
    walkdir::WalkDir::new(dir)
        .into_iter()
        .filter_map(Result::ok)
        .filter(|e| e.path().is_file())
        .count()
}

/// Ensure a byte buffer written to disk stays flushable (used by tests).
pub fn write_all(path: &Path, data: &[u8]) -> Result<(), SandboxError> {
    let mut file = File::create(path)
        .map_err(|e| constructors::workspace(format!("Failed to create file: {e}")))?;
    file.write_all(data)
        .map_err(|e| constructors::workspace(format!("Failed to write file: {e}")))
}

/// Read a whole file into memory.
pub fn read_all(path: &Path) -> Result<Vec<u8>, SandboxError> {
    let mut file = File::open(path)
        .map_err(|e| constructors::workspace(format!("Failed to open file: {e}")))?;
    let mut data = Vec::new();
    file.read_to_end(&mut data)
        .map_err(|e| constructors::workspace(format!("Failed to read file: {e}")))?;
    Ok(data)
}
