//! Built-in sandbox presets and the preset registration API.

use std::collections::BTreeMap;
use std::sync::{Mutex, OnceLock};

use serde::{Deserialize, Serialize};

use crate::exceptions::{SandboxError, constructors};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SandboxPreset {
    pub name: String,
    pub description: String,
    #[serde(default)]
    pub image: Option<String>,
    #[serde(default)]
    pub tensorlake_image: Option<String>,
    #[serde(default)]
    pub setup_commands: Vec<String>,
    #[serde(default)]
    pub backend_setup_commands: BTreeMap<String, Vec<String>>,
    #[serde(default = "default_cpu")]
    pub cpu: f64,
    #[serde(default = "default_memory")]
    pub memory_mb: i64,
    #[serde(default = "default_timeout")]
    pub timeout_secs: i64,
    #[serde(default)]
    pub env_vars: BTreeMap<String, String>,
    #[serde(default = "default_true")]
    pub allow_internet: bool,
    #[serde(default)]
    pub setup_before_workspace: bool,
}

fn default_cpu() -> f64 {
    1.0
}
fn default_memory() -> i64 {
    1024
}
fn default_timeout() -> i64 {
    600
}
fn default_true() -> bool {
    true
}

impl SandboxPreset {
    pub fn new(name: impl Into<String>, description: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            description: description.into(),
            image: None,
            tensorlake_image: None,
            setup_commands: Vec::new(),
            backend_setup_commands: BTreeMap::new(),
            cpu: 1.0,
            memory_mb: 1024,
            timeout_secs: 600,
            env_vars: BTreeMap::new(),
            allow_internet: true,
            setup_before_workspace: false,
        }
    }

    /// Setup commands for a specific backend, falling back to the generic list.
    pub fn commands_for(&self, backend: &str) -> &[String] {
        self.backend_setup_commands
            .get(backend)
            .unwrap_or(&self.setup_commands)
    }
}

fn registry() -> &'static Mutex<BTreeMap<String, SandboxPreset>> {
    static REGISTRY: OnceLock<Mutex<BTreeMap<String, SandboxPreset>>> = OnceLock::new();
    REGISTRY.get_or_init(|| {
        let mut map = BTreeMap::new();
        for preset in builtins() {
            map.insert(preset.name.clone(), preset);
        }
        Mutex::new(map)
    })
}

fn builtins() -> Vec<SandboxPreset> {
    let mut presets = Vec::new();

    let container_npm_install = |packages: &str| -> Vec<String> {
        let install = format!("npm install -g {packages}");
        let sudo = "sudo -n -E -H";
        vec![
            "(command -v node >/dev/null 2>&1 && command -v npm >/dev/null 2>&1 && command -v git >/dev/null 2>&1) || (s=; [ \"$(id -u)\" -eq 0 ] || s=\"sudo -n\"; $s apt-get update && $s env DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends nodejs npm git)".into(),
            format!(
                "if [ \"$(id -u)\" -ne 0 ] && {sudo} true 2>/dev/null; then {sudo} env PATH=\"$PATH\" npm_config_userconfig=\"$(npm config get userconfig)\" npm_config_prefix=\"$(npm prefix -g)\" {install}; else {install}; fi"
            ),
        ]
    };
    let tensorlake_npm_install = |packages: &str| -> Vec<String> {
        vec![format!(
            "mkdir -p $HOME/.npm-global && npm config set prefix $HOME/.npm-global && npm install -g {packages}"
        )]
    };
    let maritime_claude_install = "set -o pipefail && curl -fsSL https://claude.ai/install.sh | bash && sudo ln -sf \"$HOME/.local/bin/claude\" /usr/local/bin/claude";

    let antigravity_installer_url = "https://antigravity.google/cli/install.sh";
    let antigravity_install = |sudo_link: bool| -> String {
        let link = if sudo_link {
            "command -v agy || sudo -n ln -sf \"$dir/agy\" /usr/local/bin/agy; "
        } else {
            ""
        };
        format!(
            "if command -v agy; then agy --version; else dir=/usr/local/bin; [ -w \"$dir\" ] || dir=\"$HOME/.local/bin\"; installer=$(mktemp) && curl -fsSL {antigravity_installer_url} -o \"$installer\" && bash \"$installer\" --dir \"$dir\"; status=$?; command rm -f \"$installer\"; [ \"$status\" -eq 0 ] || exit \"$status\"; {link}command -v agy || echo \"agy is in $dir, which is not on PATH. Pass command=$dir/agy to run_agent.\" >&2; \"$dir/agy\" --version; fi"
        )
    };
    let antigravity_prereqs = "(command -v curl >/dev/null 2>&1 && command -v git >/dev/null 2>&1) || (s=; [ \"$(id -u)\" -eq 0 ] || s=\"sudo -n\"; $s apt-get update && $s env DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends ca-certificates curl git)";
    let antigravity_settings = "if [ -n \"${GEMINI_API_KEY:-}\" ] && [ -z \"${AGY_ADC_AUTH:-}\" ]; then cd \"$HOME\" && if [ ! -e .gemini/antigravity-cli/settings.json ]; then mkdir -p .gemini/antigravity-cli && printf '%s\\n' '{\"modelProvider\": \"gemini\"}' > .gemini/antigravity-cli/settings.json; fi; fi";

    // grok
    let mut p = SandboxPreset::new("grok", "Sandbox with Grok Build CLI installed");
    p.setup_commands = vec!["npm install -g @xai-official/grok".into()];
    p.backend_setup_commands
        .insert("docker".into(), container_npm_install("@xai-official/grok"));
    p.backend_setup_commands.insert(
        "daytona".into(),
        container_npm_install("@xai-official/grok"),
    );
    p.backend_setup_commands
        .insert("modal".into(), container_npm_install("@xai-official/grok"));
    p.backend_setup_commands.insert(
        "tensorlake".into(),
        tensorlake_npm_install("@xai-official/grok"),
    );
    p.memory_mb = 2048;
    p.timeout_secs = 1800;
    p.setup_before_workspace = true;
    presets.push(p);

    // opencode
    let mut p = SandboxPreset::new(
        "opencode",
        "Sandbox with OpenCode CLI installed (including GLM support)",
    );
    p.setup_commands = vec!["npm install -g opencode-ai".into()];
    p.backend_setup_commands
        .insert("docker".into(), container_npm_install("opencode-ai"));
    p.backend_setup_commands
        .insert("daytona".into(), container_npm_install("opencode-ai"));
    p.backend_setup_commands
        .insert("modal".into(), container_npm_install("opencode-ai"));
    p.backend_setup_commands
        .insert("tensorlake".into(), tensorlake_npm_install("opencode-ai"));
    p.backend_setup_commands
        .insert("boxd".into(), vec!["opencode --version".into()]);
    p.backend_setup_commands.insert(
        "maritime".into(),
        vec!["sudo npm install -g opencode-ai".into()],
    );
    p.memory_mb = 2048;
    p.timeout_secs = 1800;
    p.setup_before_workspace = true;
    presets.push(p);

    // claude-code
    let mut p = SandboxPreset::new(
        "claude-code",
        "Sandbox with Claude Code (Anthropic CLI) installed",
    );
    p.setup_commands = vec!["npm install -g @anthropic-ai/claude-code".into()];
    p.backend_setup_commands.insert(
        "docker".into(),
        container_npm_install("@anthropic-ai/claude-code"),
    );
    p.backend_setup_commands.insert(
        "daytona".into(),
        container_npm_install("@anthropic-ai/claude-code"),
    );
    p.backend_setup_commands.insert(
        "modal".into(),
        container_npm_install("@anthropic-ai/claude-code"),
    );
    p.backend_setup_commands.insert(
        "tensorlake".into(),
        tensorlake_npm_install("@anthropic-ai/claude-code"),
    );
    p.backend_setup_commands
        .insert("boxd".into(), vec!["claude --version".into()]);
    p.backend_setup_commands
        .insert("maritime".into(), vec![maritime_claude_install.into()]);
    p.memory_mb = 2048;
    p.timeout_secs = 1800;
    p.setup_before_workspace = true;
    presets.push(p);

    // codex
    let mut p = SandboxPreset::new("codex", "Sandbox with Codex CLI installed");
    p.setup_commands = vec!["npm install -g @openai/codex".into()];
    p.backend_setup_commands
        .insert("docker".into(), container_npm_install("@openai/codex"));
    p.backend_setup_commands
        .insert("daytona".into(), container_npm_install("@openai/codex"));
    p.backend_setup_commands
        .insert("modal".into(), container_npm_install("@openai/codex"));
    p.backend_setup_commands
        .insert("tensorlake".into(), tensorlake_npm_install("@openai/codex"));
    p.backend_setup_commands
        .insert("boxd".into(), vec!["codex --version".into()]);
    p.backend_setup_commands.insert(
        "maritime".into(),
        vec!["sudo npm install -g @openai/codex".into()],
    );
    p.memory_mb = 2048;
    p.timeout_secs = 1800;
    p.setup_before_workspace = true;
    presets.push(p);

    // antigravity
    let mut p = SandboxPreset::new(
        "antigravity",
        "Sandbox with Google Antigravity CLI (agy) installed",
    );
    p.setup_commands = vec![antigravity_install(false), antigravity_settings.into()];
    for backend in ["docker", "daytona", "modal"] {
        p.backend_setup_commands.insert(
            backend.into(),
            vec![
                antigravity_prereqs.into(),
                antigravity_install(true),
                antigravity_settings.into(),
            ],
        );
    }
    p.memory_mb = 2048;
    p.timeout_secs = 1800;
    p.setup_before_workspace = true;
    presets.push(p);

    // claude-code-codex
    let mut p = SandboxPreset::new(
        "claude-code-codex",
        "Sandbox with Claude Code and Codex CLI installed",
    );
    p.setup_commands = vec!["npm install -g @anthropic-ai/claude-code @openai/codex".into()];
    let both = "@anthropic-ai/claude-code @openai/codex";
    p.backend_setup_commands
        .insert("docker".into(), container_npm_install(both));
    p.backend_setup_commands
        .insert("daytona".into(), container_npm_install(both));
    p.backend_setup_commands
        .insert("modal".into(), container_npm_install(both));
    p.backend_setup_commands
        .insert("tensorlake".into(), tensorlake_npm_install(both));
    p.backend_setup_commands.insert(
        "boxd".into(),
        vec!["claude --version".into(), "codex --version".into()],
    );
    p.backend_setup_commands.insert(
        "maritime".into(),
        vec![
            maritime_claude_install.into(),
            "sudo npm install -g @openai/codex".into(),
        ],
    );
    p.memory_mb = 2048;
    p.timeout_secs = 1800;
    p.setup_before_workspace = true;
    presets.push(p);

    presets
}

/// Register a preset so it can be referenced by name.
pub fn register_preset(preset: SandboxPreset) -> Result<SandboxPreset, SandboxError> {
    let mut guard = registry()
        .lock()
        .map_err(|_| constructors::config("Preset registry poisoned"))?;
    guard.insert(preset.name.clone(), preset.clone());
    Ok(preset)
}

/// Look up a preset by name.
pub fn get_preset(name: &str) -> Result<SandboxPreset, SandboxError> {
    let guard = registry()
        .lock()
        .map_err(|_| constructors::config("Preset registry poisoned"))?;
    guard.get(name).cloned().ok_or_else(|| {
        let available = if guard.is_empty() {
            "(none)".to_string()
        } else {
            guard.keys().cloned().collect::<Vec<_>>().join(", ")
        };
        constructors::config(format!(
            "Unknown preset '{name}'. Available presets: {available}"
        ))
    })
}

pub fn list_presets() -> Result<Vec<String>, SandboxError> {
    let guard = registry()
        .lock()
        .map_err(|_| constructors::config("Preset registry poisoned"))?;
    Ok(guard.keys().cloned().collect())
}

pub fn unregister_preset(name: &str) -> Result<Option<SandboxPreset>, SandboxError> {
    let mut guard = registry()
        .lock()
        .map_err(|_| constructors::config("Preset registry poisoned"))?;
    Ok(guard.remove(name))
}
