//! Helpers for running agents inside a sandbox.
//!
//! Mirrors `_agent_runtime.py`, including local-style shell path rebasing.

use std::collections::BTreeMap;

use crate::backends::_prelude::{
    PYTHON_PREAMBLE, SHELL_PRELUDE, is_python_language, rewrite_redirects,
};

const SHELL_COMMANDS: &[&str] = &["bash", "sh", "zsh"];

/// POSIX shell quoting equivalent to Python `shlex.quote`.
pub fn shlex_quote(value: &str) -> String {
    if value.is_empty() {
        return "''".to_string();
    }
    if value.chars().all(|c| {
        c.is_ascii_alphanumeric()
            || matches!(c, '_' | '@' | '%' | '+' | '=' | ':' | ',' | '.' | '/' | '-')
    }) {
        return value.to_string();
    }
    format!("'{}'", value.replace('\'', "'\"'\"'"))
}

/// Normalize a sandbox path to an absolute path.
pub fn normalize_sandbox_path(path: &str) -> String {
    if path.starts_with('/') {
        path.to_string()
    } else {
        format!("/{path}")
    }
}

/// Prepare an inside-agent command without mutating the user's spec.
pub fn prepare_inside_command(command: &[String]) -> Vec<String> {
    let mut command = command.to_vec();
    if command.len() < 3 {
        return command;
    }

    let executable = command[0].rsplit('/').next().unwrap_or("");
    if SHELL_COMMANDS.contains(&executable) {
        return _prepare_inline_shell_command(&command);
    }
    if !is_python_language(executable) {
        return command;
    }

    let Some(code_index) = command.iter().position(|arg| arg == "-c") else {
        return command;
    };
    let code_index = code_index + 1;
    if code_index >= command.len() {
        return command;
    }
    command[code_index] = format!("{PYTHON_PREAMBLE}{}", command[code_index]);
    command
}

/// Build the shell script used when an inside agent needs cwd, env, or stdin.
pub fn build_inside_shell_script(
    command: &[String],
    input_mode: &str,
    prompt: &str,
    cwd: Option<&str>,
    env: &BTreeMap<String, String>,
    input_path: &str,
) -> String {
    let command = prepare_inside_command(command);
    let mut lines = vec!["set -e".to_string()];

    for (key, value) in env {
        lines.push(format!("export {key}={}", shlex_quote(value)));
    }
    if let Some(cwd) = cwd {
        lines.push(format!("cd {}", shell_path(cwd)));
    }

    let command_line = command
        .iter()
        .enumerate()
        .map(|(index, part)| shell_arg(part, index == 0))
        .collect::<Vec<_>>()
        .join(" ");
    match input_mode {
        "stdin" => lines.push(format!(
            "printf %s {} | {command_line}",
            shlex_quote(prompt)
        )),
        "argv" => lines.push(format!("{command_line} {}", shlex_quote(prompt))),
        "file" => lines.push(format!("{command_line} {}", shell_path(input_path))),
        "none" => lines.push(command_line),
        other => lines.push(format!("# unsupported input mode: {other}\n{command_line}")),
    }
    lines.join("\n")
}

/// Build a command that applies a unified diff patch.
pub fn build_patch_apply_command(patch_path: &str, strip: usize) -> String {
    format!(
        "patch {} < {}",
        shlex_quote(&format!("-p{strip}")),
        shell_path(patch_path)
    )
}

/// Quote a shell argument. Absolute paths are rebased unless this is the command itself.
pub fn shell_arg(value: &str, is_command: bool) -> String {
    if value.starts_with('/') && !is_command {
        shell_path(value)
    } else {
        shlex_quote(value)
    }
}

/// Quote a path for use in a shell script with local-style `SANDBOX_ROOT` rebasing.
pub fn shell_path(path: &str) -> String {
    if !path.starts_with('/') {
        return shlex_quote(path);
    }
    let escaped = path
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('$', "\\$")
        .replace('`', "\\`");
    format!("\"${{SANDBOX_ROOT:-}}{escaped}\"")
}

/// Find the index of the shell code argument in a command list.
pub fn _shell_code_index(command: &[String]) -> Option<usize> {
    for (index, arg) in command.iter().enumerate().skip(1) {
        let is_code_flag = arg == "-c"
            || (arg.starts_with('-') && !arg.starts_with("--") && arg[1..].contains('c'));
        if !is_code_flag {
            continue;
        }
        let code_index = index + 1;
        return (code_index < command.len()).then_some(code_index);
    }
    None
}

pub fn shell_code_index(command: &[String]) -> Option<usize> {
    _shell_code_index(command)
}

fn _prepare_inline_shell_command(command: &[String]) -> Vec<String> {
    let mut command = command.to_vec();
    let Some(code_index) = _shell_code_index(&command) else {
        return command;
    };
    command[code_index] = format!("{SHELL_PRELUDE}{}", rewrite_redirects(&command[code_index]));
    command
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shlex_quote_matches_python() {
        assert_eq!(shlex_quote(""), "''");
        assert_eq!(shlex_quote("abc"), "abc");
        assert_eq!(shlex_quote("a b"), "'a b'");
        assert_eq!(shlex_quote("a'b"), "'a'\"'\"'b'");
        assert_eq!(shlex_quote("x$y"), "'x$y'");
    }

    #[test]
    fn shell_path_rebases_absolute_paths() {
        assert_eq!(shell_path("abc"), "abc");
        assert_eq!(shell_path("/tmp/x"), "\"${SANDBOX_ROOT:-}/tmp/x\"");
    }

    #[test]
    fn patch_command_matches_python() {
        assert_eq!(
            build_patch_apply_command("/tmp/a.patch", 1),
            "patch -p1 < \"${SANDBOX_ROOT:-}/tmp/a.patch\""
        );
    }

    #[test]
    fn inline_shell_script_matches_python() {
        let mut env = BTreeMap::new();
        env.insert("A".to_string(), "x y".to_string());
        env.insert("B".to_string(), "q'q".to_string());
        let script = build_inside_shell_script(
            &[
                "python3".to_string(),
                "-c".to_string(),
                "print(\"hi\")".to_string(),
            ],
            "stdin",
            "a b",
            Some("/tmp"),
            &env,
            "/tmp/in",
        );
        let prepared_code = format!("{PYTHON_PREAMBLE}print(\"hi\")");
        let expected = format!(
            "set -e\nexport A='x y'\nexport B='q'\"'\"'q'\ncd \"${{SANDBOX_ROOT:-}}/tmp\"\nprintf %s 'a b' | python3 -c {}",
            shlex_quote(&prepared_code)
        );
        assert_eq!(script, expected);
    }

    #[test]
    fn inline_command_prelude_and_rewrite() {
        let command = vec![
            "bash".to_string(),
            "-c".to_string(),
            "echo hi > /tmp/out".to_string(),
        ];
        let prepared = prepare_inside_command(&command);
        assert!(prepared[2].starts_with(SHELL_PRELUDE));
        assert!(prepared[2].contains("${SANDBOX_ROOT}/tmp/out"));
    }
}
