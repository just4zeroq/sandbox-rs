//! Agent specifications, sessions, and sandbox-backed capability helpers.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use serde_json::Value;

use crate::exceptions::{SandboxError, constructors};
use crate::types::{AgentRunResult, FileInfo, SandboxResult};

use crate::_agent_runtime::{
    build_inside_shell_script, build_patch_apply_command, normalize_sandbox_path,
    prepare_inside_command,
};

pub const DEFAULT_AGENT_CAPABILITIES: &[&str] = &["shell", "files"];
const VALID_CAPABILITIES: &[&str] = &["shell", "files", "patch", "ports", "artifacts"];
const VALID_INPUT_MODES: &[&str] = &["stdin", "argv", "file", "none"];

fn validate_name(name: &str) -> Result<(), SandboxError> {
    if name.is_empty() {
        return Err(constructors::config("AgentSpec.name must be non-empty"));
    }
    Ok(())
}

fn normalize_capabilities(capabilities: &[String]) -> Result<Vec<String>, SandboxError> {
    let mut unknown: Vec<&str> = capabilities
        .iter()
        .map(String::as_str)
        .filter(|c| !VALID_CAPABILITIES.contains(c))
        .collect();
    if !unknown.is_empty() {
        unknown.sort_unstable();
        return Err(constructors::config(format!(
            "Unknown agent capabilities: {}",
            unknown.join(", ")
        )));
    }
    Ok(capabilities.to_vec())
}

/// An agent process that runs inside the sandbox.
#[derive(Debug, Clone)]
pub struct InsideAgentSpec {
    pub name: String,
    pub command: Vec<String>,
    pub cwd: Option<String>,
    pub env: BTreeMap<String, String>,
    pub input_mode: String,
    pub input_path: String,
    pub capabilities: Vec<String>,
}

impl InsideAgentSpec {
    pub fn new(name: impl Into<String>, command: Vec<String>) -> Result<Self, SandboxError> {
        let name = name.into();
        validate_name(&name)?;
        if command.is_empty() {
            return Err(constructors::config("Inside agents require a command"));
        }
        if !VALID_INPUT_MODES.contains(&"stdin") {
            unreachable!()
        }
        let env_name_re = regex::Regex::new(r"^[A-Za-z_][A-Za-z0-9_]*$").unwrap();
        for key in &command {
            if key.contains('=') {
                let k = key.split('=').next().unwrap_or("");
                if !env_name_re.is_match(k) {
                    return Err(constructors::config(format!(
                        "Invalid environment variable name: {k}"
                    )));
                }
            }
        }
        Ok(Self {
            name,
            command,
            cwd: None,
            env: BTreeMap::new(),
            input_mode: "stdin".into(),
            input_path: "/tmp/agent-input.txt".into(),
            capabilities: DEFAULT_AGENT_CAPABILITIES
                .iter()
                .map(|s| s.to_string())
                .collect(),
        })
    }

    pub fn with_cwd(mut self, cwd: impl Into<String>) -> Self {
        self.cwd = Some(cwd.into());
        self
    }

    pub fn with_env(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.env.insert(key.into(), value.into());
        self
    }

    pub fn with_input_mode(mut self, mode: impl Into<String>) -> Result<Self, SandboxError> {
        let mode = mode.into();
        if !VALID_INPUT_MODES.contains(&mode.as_str()) {
            return Err(constructors::config(format!(
                "Unknown agent input_mode: {mode}"
            )));
        }
        self.input_mode = mode;
        Ok(self)
    }

    pub fn with_input_path(mut self, path: impl Into<String>) -> Self {
        self.input_path = path.into();
        self
    }

    pub fn with_capabilities(mut self, capabilities: Vec<String>) -> Result<Self, SandboxError> {
        self.capabilities = normalize_capabilities(&capabilities)?;
        Ok(self)
    }
}

/// An outside runner that drives sandbox tools.
pub struct OutsideAgentSpec {
    pub name: String,
    pub capabilities: Vec<String>,
    pub runner: Option<AgentRunner>,
}

pub type AgentRunner =
    Arc<dyn Fn(&AgentContext, &str) -> Result<Value, SandboxError> + Send + Sync>;

impl OutsideAgentSpec {
    pub fn new(name: impl Into<String>, capabilities: Vec<String>) -> Result<Self, SandboxError> {
        let name = name.into();
        validate_name(&name)?;
        Ok(Self {
            name,
            capabilities: normalize_capabilities(&capabilities)?,
            runner: None,
        })
    }

    pub fn with_runner(mut self, runner: AgentRunner) -> Self {
        self.runner = Some(runner);
        self
    }
}

/// Factory namespace for concrete agent specs.
pub struct AgentSpec;

impl AgentSpec {
    pub fn inside(
        name: impl Into<String>,
        command: Vec<String>,
    ) -> Result<InsideAgentSpec, SandboxError> {
        InsideAgentSpec::new(name, command)
    }

    pub fn outside(
        name: impl Into<String>,
        capabilities: Vec<String>,
    ) -> Result<OutsideAgentSpec, SandboxError> {
        OutsideAgentSpec::new(name, capabilities)
    }
}

/// The sandbox interface used by outside agents.
#[async_trait::async_trait]
pub trait AgentSandbox: Send + Sync {
    fn backend_name(&self) -> &str;
    async fn execute_command(
        &self,
        command: &str,
        args: Option<&[String]>,
    ) -> Result<SandboxResult, SandboxError>;
    async fn list_files(&self, path: &str) -> Result<Vec<FileInfo>, SandboxError>;
    async fn read_file(&self, path: &str) -> Result<Vec<u8>, SandboxError>;
    async fn write_file(&self, path: &str, content: &[u8]) -> Result<(), SandboxError>;
}

/// Capability-checked sandbox facade for outside agents.
pub struct AgentContext {
    sandbox: Arc<dyn AgentSandbox>,
    capabilities: BTreeSet<String>,
}

impl AgentContext {
    pub fn new(
        sandbox: Arc<dyn AgentSandbox>,
        capabilities: Option<Vec<String>>,
    ) -> Result<Self, SandboxError> {
        let caps = capabilities.unwrap_or_else(|| {
            DEFAULT_AGENT_CAPABILITIES
                .iter()
                .map(|s| s.to_string())
                .collect()
        });
        Ok(Self {
            sandbox,
            capabilities: normalize_capabilities(&caps)?.into_iter().collect(),
        })
    }

    pub fn sandbox(&self) -> &dyn AgentSandbox {
        self.sandbox.as_ref()
    }

    pub fn capabilities(&self) -> Vec<String> {
        self.capabilities.iter().cloned().collect()
    }

    pub async fn shell(
        &self,
        command: &str,
        args: Option<&[String]>,
    ) -> Result<SandboxResult, SandboxError> {
        self.require("shell")?;
        self.sandbox.execute_command(command, args).await
    }

    pub async fn list_files(&self, path: &str) -> Result<Vec<FileInfo>, SandboxError> {
        self.require("files")?;
        self.sandbox.list_files(path).await
    }

    pub async fn read_file(&self, path: &str) -> Result<Vec<u8>, SandboxError> {
        self.require("files")?;
        self.sandbox.read_file(path).await
    }

    pub async fn write_file(&self, path: &str, content: &[u8]) -> Result<(), SandboxError> {
        self.require("files")?;
        self.sandbox.write_file(path, content).await
    }

    pub async fn apply_patch(
        &self,
        patch: &str,
        strip: usize,
        patch_path: &str,
    ) -> Result<SandboxResult, SandboxError> {
        self.require("patch")?;
        self.sandbox
            .write_file(patch_path, patch.as_bytes())
            .await?;
        self.sandbox
            .execute_command(
                "bash",
                Some(&["-c".into(), build_patch_apply_command(patch_path, strip)]),
            )
            .await
    }

    fn require(&self, capability: &str) -> Result<(), SandboxError> {
        if !self.capabilities.contains(capability) {
            return Err(constructors::sandbox_error(format!(
                "Agent context does not allow '{capability}' capability"
            )));
        }
        Ok(())
    }
}

/// Runnable view of an agent bound to a sandbox.
pub enum AgentSession {
    Inside {
        sandbox: Arc<dyn AgentSandbox>,
        spec: InsideAgentSpec,
        context: Arc<AgentContext>,
    },
    Outside {
        sandbox: Arc<dyn AgentSandbox>,
        spec: OutsideAgentSpec,
        context: Arc<AgentContext>,
    },
}

impl AgentSession {
    pub fn new(sandbox: Arc<dyn AgentSandbox>, spec: AgentSpecKind) -> Result<Self, SandboxError> {
        match spec {
            AgentSpecKind::Inside(spec) => {
                let context = Arc::new(AgentContext::new(
                    sandbox.clone(),
                    Some(spec.capabilities.clone()),
                )?);
                Ok(Self::Inside {
                    sandbox,
                    spec,
                    context,
                })
            }
            AgentSpecKind::Outside(spec) => {
                let context = Arc::new(AgentContext::new(
                    sandbox.clone(),
                    Some(spec.capabilities.clone()),
                )?);
                Ok(Self::Outside {
                    sandbox,
                    spec,
                    context,
                })
            }
        }
    }

    pub fn context(&self) -> &AgentContext {
        match self {
            Self::Inside { context, .. } | Self::Outside { context, .. } => context,
        }
    }

    pub async fn run(&self, prompt: &str) -> Result<Value, SandboxError> {
        match self {
            Self::Outside { spec, context, .. } => {
                let runner = spec.runner.as_ref().ok_or_else(|| {
                    constructors::sandbox_error(
                        "Outside agent spec requires a runner to call run()",
                    )
                })?;
                runner(context, prompt)
            }
            Self::Inside { sandbox, spec, .. } => {
                let result = run_inside(sandbox.as_ref(), spec, prompt).await?;
                Ok(serde_json::to_value(result).unwrap_or(Value::Null))
            }
        }
    }
}

pub enum AgentSpecKind {
    Inside(InsideAgentSpec),
    Outside(OutsideAgentSpec),
}

async fn run_inside(
    sandbox: &dyn AgentSandbox,
    spec: &InsideAgentSpec,
    prompt: &str,
) -> Result<SandboxResult, SandboxError> {
    let command = prepare_inside_command(&spec.command);
    let mode = spec.input_mode.as_str();
    let input_path = normalize_sandbox_path(&spec.input_path);

    if mode == "file" {
        sandbox.write_file(&input_path, prompt.as_bytes()).await?;
    }

    let needs_shell = spec.cwd.is_some() || !spec.env.is_empty() || mode == "stdin";
    if !needs_shell {
        let mut cmd = command;
        match mode {
            "argv" => cmd.push(prompt.to_string()),
            "file" => cmd.push(input_path),
            "none" => {}
            other => {
                return Err(constructors::sandbox_error(format!(
                    "Unsupported inside agent input_mode: {other}"
                )));
            }
        }
        return sandbox.execute_command(&cmd[0], Some(&cmd[1..])).await;
    }

    let script = build_inside_shell_script(
        &spec.command,
        mode,
        prompt,
        spec.cwd.as_deref(),
        &spec.env,
        &spec.input_path,
    );
    sandbox
        .execute_command("bash", Some(&["-c".into(), script]))
        .await
}

pub type AgentRun = AgentRunResult;
