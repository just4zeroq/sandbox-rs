//! Helpers for running agents inside a sandbox.

use std::path::Path;

/// Normalize a sandbox path to an absolute path.
pub fn normalize_sandbox_path(path: &str) -> String {
    if path.starts_with('/') {
        path.to_string()
    } else {
        format!("/{path}")
    }
}

/// Turn a command list into a shell-safe argv list.
pub fn prepare_inside_command(command: &[String]) -> Vec<String> {
    command.to_vec()
}

/// Build the shell script used when an inside agent needs cwd, env, or stdin.
pub fn build_inside_shell_script(
    command: &[String],
    input_mode: &str,
    prompt: &str,
    cwd: Option<&str>,
    env: &std::collections::BTreeMap<String, String>,
    input_path: &str,
) -> String {
    let mut script = String::new();
    script.push_str("set -e\n");
    if let Some(cwd) = cwd {
        script.push_str(&format!("cd {}\n", shell_arg(cwd, false)));
    }
    for (key, value) in env {
        script.push_str(&format!("export {}={}\n", key, shell_arg(value, false)));
    }
    let cmd = command
        .iter()
        .map(|part| shell_arg(part, false))
        .collect::<Vec<_>>()
        .join(" ");
    let input_path = normalize_sandbox_path(input_path);
    match input_mode {
        "stdin" => {
            script.push_str(&format!(
                "printf '%s' {} | {cmd}\n",
                shell_arg(prompt, false)
            ));
        }
        "file" => {
            script.push_str(&format!("{cmd} {}\n", shell_path(&input_path)));
        }
        "argv" => {
            script.push_str(&format!("{cmd} {}\n", shell_arg(prompt, false)));
        }
        "none" => {
            script.push_str(&format!("{cmd}\n"));
        }
        other => {
            script.push_str(&format!("# unsupported input mode: {other}\n{cmd}\n"));
        }
    }
    script
}

/// Build a command that applies a unified diff patch.
pub fn build_patch_apply_command(patch_path: &str, strip: usize) -> String {
    let patch_path = normalize_sandbox_path(patch_path);
    format!(
        "if command -v git >/dev/null 2>&1; then git apply -p{} {}; else patch -p{} -i {}; fi",
        strip,
        shell_path(&patch_path),
        strip,
        shell_path(&patch_path)
    )
}

/// Quote a shell argument. Command-like values keep command substitution.
pub fn shell_arg(value: &str, is_command: bool) -> String {
    if is_command {
        value.to_string()
    } else {
        crate::workspace::shell_quote(value)
    }
}

/// Quote a path for use in a shell script.
pub fn shell_path(path: &str) -> String {
    crate::workspace::shell_quote(&normalize_sandbox_path(path))
}

/// Find the end of shell code within a command prefix.
pub fn shell_code_index(command: &str) -> usize {
    command.find(" -c ").map(|i| i + 4).unwrap_or(0)
}

fn _unused_path_lookup(path: &str) -> bool {
    Path::new(path).is_absolute()
}
