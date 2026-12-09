//! Provider-specific rules shared by the HTTP backends.
//!
//! The transport is common, but the reference's provider modules do not map
//! failures, credentials, or optional features the same way. Those rules live
//! here so each backend keeps its own observable behaviour instead of being
//! flattened into one generic HTTP error.

use serde_json::Value;

use crate::exceptions::{ErrorCode, SandboxError, constructors};
use crate::types::SandboxConfig;

/// The HTTP-backed providers, keyed by the registry names of the reference.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Provider {
    Daytona,
    E2B,
    Novita,
    Boxd,
    Maritime,
    Tensorlake,
    Modal,
    Runpod,
    Kubernetes,
    GcpBatch,
}

impl Provider {
    pub fn parse(name: &str) -> Option<Self> {
        Some(match name {
            "daytona" => Self::Daytona,
            "e2b" => Self::E2B,
            "novita" => Self::Novita,
            "boxd" => Self::Boxd,
            "maritime" => Self::Maritime,
            "tensorlake" => Self::Tensorlake,
            "modal" => Self::Modal,
            "runpod" => Self::Runpod,
            "kubernetes" => Self::Kubernetes,
            "gcp_batch" => Self::GcpBatch,
            _ => return None,
        })
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Daytona => "daytona",
            Self::E2B => "e2b",
            Self::Novita => "novita",
            Self::Boxd => "boxd",
            Self::Maritime => "maritime",
            Self::Tensorlake => "tensorlake",
            Self::Modal => "modal",
            Self::Runpod => "runpod",
            Self::Kubernetes => "kubernetes",
            Self::GcpBatch => "gcp_batch",
        }
    }

    /// Environment variables the provider reads itself before any call.
    pub fn required_env(self) -> &'static [&'static str] {
        match self {
            Self::Daytona => &["DAYTONA_API_KEY"],
            Self::E2B => &["E2B_API_KEY"],
            Self::Novita => &["NOVITA_API_KEY"],
            Self::Boxd => &["BOXD_ORG"],
            Self::Maritime => &["MARITIME_API_KEY", "MARITIME_API_URL"],
            Self::Tensorlake => &["TENSORLAKE_API_KEY"],
            Self::Modal => &["MODAL_TOKEN_ID", "MODAL_TOKEN_SECRET"],
            Self::Runpod => &["RUNPOD_API_KEY"],
            Self::Kubernetes => &[],
            Self::GcpBatch => &[],
        }
    }

    /// The reference's message when a provider cannot take interactive work.
    pub fn unsupported_create(self) -> Option<&'static str> {
        match self {
            Self::GcpBatch => {
                Some("gcp_batch runs detached jobs only; use submit_job instead of create_sandbox")
            }
            _ => None,
        }
    }

    /// The reference's message when a provider cannot resume a sandbox.
    pub fn unsupported_resume(self) -> Option<&'static str> {
        match self {
            Self::GcpBatch => {
                Some("gcp_batch runs detached jobs only; there is no sandbox to resume")
            }
            _ => None,
        }
    }

    /// Snapshots the provider SDK does not expose. The messages are the
    /// reference's, including its exact SDK wording.
    pub fn unsupported_snapshot(self) -> Option<&'static str> {
        match self {
            Self::E2B => {
                Some("Snapshots are not directly supported by the E2B code-interpreter SDK")
            }
            Self::Daytona => {
                Some("Snapshots are not supported by the Daytona backend via this SDK")
            }
            Self::Runpod => Some("Filesystem snapshots are not supported by the RunPod backend"),
            Self::Kubernetes => Some("The kubernetes backend cannot snapshot a pod"),
            Self::Novita => Some("Novita snapshots are not supported by this adapter"),
            _ => None,
        }
    }

    /// Whether the provider's destroy response explicitly confirms teardown.
    /// Novita's SDK kill returns a boolean; a missing or false value means the
    /// sandbox stays attached and the caller must retry.
    pub fn destroy_confirmed(self, response: &Value) -> bool {
        match self {
            Provider::Novita => response
                .get("destroyed")
                .or_else(|| response.get("killed"))
                .and_then(Value::as_bool)
                .unwrap_or(false),
            _ => true,
        }
    }

    /// Languages `execute_code` accepts. `None` means any interpreter is
    /// passed through; Novita's SDK only runs Python.
    pub fn code_languages(self) -> Option<&'static [&'static str]> {
        match self {
            Provider::Novita => Some(&["python", "python3"]),
            _ => None,
        }
    }

    /// A port the provider reserves for its own control plane.
    pub fn reserved_port(self) -> Option<i32> {
        match self {
            Provider::Tensorlake => Some(9501),
            _ => None,
        }
    }

    /// A native handle is impossible for providers driven only over REST.
    pub fn unsupported_native(self) -> Option<&'static str> {
        match self {
            Self::Runpod => Some("The runpod backend has no provider object to expose"),
            Self::Maritime => Some("The maritime backend has no provider object to expose"),
            _ => None,
        }
    }

    /// Tokens that mean "authentication" for this provider, in the order the
    /// reference checks them. An empty name means the provider uses only the
    /// HTTP status or the message text.
    fn auth_names(self) -> &'static [&'static str] {
        match self {
            Self::Modal => &["AuthError", "PermissionDeniedError"],
            Self::E2B => &[
                "AuthenticationException",
                "UnauthorizedError",
                "ForbiddenError",
            ],
            Self::GcpBatch => &["PermissionDenied", "Unauthenticated", "Forbidden"],
            Self::Boxd => &["AuthenticationError", "PermissionDeniedError"],
            Self::Daytona => &["DaytonaAuthenticationError", "DaytonaForbiddenError"],
            _ => &[],
        }
    }

    fn auth_tokens(self) -> &'static [&'static str] {
        match self {
            Self::Modal => &[
                "unauthenticated",
                "unauthorized",
                "forbidden",
                "permission denied",
                "insufficient permission",
                "insufficient privilege",
                "token missing",
                "invalid token",
            ],
            Self::E2B => &["unauthorized", "invalid api key", "authentication"],
            Self::GcpBatch => &[],
            _ => &["unauthorized", "invalid api key", "authentication"],
        }
    }

    fn rate_names(self) -> &'static [&'static str] {
        match self {
            Self::Modal => &["RateLimitError", "TooManyRequestsError"],
            Self::E2B => &["RateLimitException", "TooManyRequestsError"],
            Self::GcpBatch => &["TooManyRequests"],
            Self::Boxd => &["RateLimitError"],
            Self::Daytona => &["DaytonaRateLimitError"],
            _ => &[],
        }
    }

    fn quota_names(self) -> &'static [&'static str] {
        match self {
            Self::Modal => &["QuotaExceededError", "BillingError"],
            Self::E2B => &["QuotaExceededException", "QuotaError"],
            Self::GcpBatch => &["ResourceExhausted"],
            _ => &[],
        }
    }

    fn capacity_names(self) -> &'static [&'static str] {
        match self {
            Self::Modal => &["ResourceExhaustedError", "CapacityError"],
            Self::GcpBatch => &["ResourceExhausted"],
            _ => &[],
        }
    }

    fn not_found_names(self) -> &'static [&'static str] {
        match self {
            Self::Modal => &["NotFoundError"],
            Self::E2B => &["NotFoundException", "SandboxNotFoundError"],
            Self::Boxd => &["NotFoundError"],
            Self::Daytona => &["DaytonaNotFoundError"],
            _ => &[],
        }
    }

    fn timeout_names(self) -> &'static [&'static str] {
        match self {
            Self::E2B => &["TimeoutException", "TimeoutError"],
            Self::GcpBatch => &["DeadlineExceeded", "GatewayTimeout"],
            _ => &[],
        }
    }

    fn connection_names(self) -> &'static [&'static str] {
        match self {
            Self::E2B => &["ConnectionError", "ConnectError", "NetworkError"],
            Self::GcpBatch => &["Unavailable", "ServiceUnavailable"],
            _ => &[],
        }
    }
}

fn contains_any(haystack: &str, needles: &[&str]) -> bool {
    needles.iter().any(|needle| haystack.contains(needle))
}

/// Map one provider failure onto the public error taxonomy.
///
/// `status` comes from an HTTP response; `name` is the provider error code
/// when the transport supplies one. The reference's checks are ordered, so a
/// quota message that also mentions capacity stays a quota error.
pub fn classify(
    provider: Provider,
    status: Option<u16>,
    name: Option<&str>,
    body: &str,
    op: &str,
    default_msg: &str,
) -> SandboxError {
    let lower = body.to_lowercase();
    let named = |names: &[&str]| name.is_some_and(|value| names.contains(&value));
    // Some SDKs discard the HTTP response and keep only a numeric prefix on
    // the exception text (Novita's envd RPC does this for 403 as well).
    let status = status.or_else(|| {
        let trimmed = body.trim_start();
        let digits = trimmed
            .bytes()
            .take_while(|b| b.is_ascii_digit())
            .take(3)
            .count();
        if digits == 3 && trimmed.as_bytes().get(3) == Some(&b':') {
            trimmed[..3]
                .parse::<u16>()
                .ok()
                .filter(|code| (100..600).contains(code))
        } else if matches!(provider, Provider::Novita)
            && trimmed.starts_with("Code.permission_denied:")
        {
            Some(403)
        } else {
            None
        }
    });

    let auth = status == Some(401)
        || status == Some(403)
        || named(provider.auth_names())
        || contains_any(&lower, provider.auth_tokens());
    let error = if auth {
        constructors::config(default_msg).code(ErrorCode::Authentication)
    } else if named(provider.not_found_names())
        || status == Some(404)
        || contains_any(&lower, &["not found", "does not exist", "_not_found"])
    {
        constructors::not_found(default_msg)
    } else if status == Some(429)
        || named(provider.rate_names())
        || contains_any(&lower, &["rate limit", "too many requests", "429"])
    {
        constructors::config(default_msg).code(ErrorCode::RateLimited)
    } else if named(provider.quota_names())
        || contains_any(
            &lower,
            &[
                "quota",
                "billing",
                "spending limit",
                "account limit",
                "insufficient funds",
                "insufficient balance",
                "low balance",
                "account balance",
                "zero balance",
                "negative balance",
            ],
        )
    {
        constructors::config(default_msg).code(ErrorCode::QuotaExceeded)
    } else if status == Some(503)
        || named(provider.capacity_names())
        || contains_any(
            &lower,
            &[
                "capacity",
                "no available",
                "no instances",
                "insufficient",
                "stockout",
                "does not have enough resources",
            ],
        )
    {
        constructors::config(default_msg).code(ErrorCode::CapacityUnavailable)
    } else if status == Some(408)
        || status == Some(504)
        || named(provider.timeout_names())
        || contains_any(&lower, &["timed out", "timeout"])
    {
        constructors::timeout(default_msg)
    } else if status == Some(500) || status == Some(502) || named(provider.connection_names()) {
        constructors::connection(default_msg)
    } else {
        match op {
            "create" | "resume" => constructors::creation(default_msg),
            _ => constructors::execution(default_msg),
        }
    };
    let error = error.backend(provider.as_str()).op(op);
    match status {
        Some(status) => error.context("provider_status", status),
        None => error,
    }
}

/// A response header that identifies the caller to the exposed endpoint.
pub fn port_header(provider: Provider) -> Option<&'static str> {
    match provider {
        Provider::E2B => Some("e2b-traffic-access-token"),
        Provider::Daytona => Some("X-Daytona-Preview-Token"),
        Provider::Novita => Some("Sandbox-Traffic-Access-Token"),
        _ => None,
    }
}

/// A JSON string field in a response that carries a provider resource id, in
/// the order the reference reads them. Modal calls the field `object_id`,
/// boxd calls it `machine_id`, and Kubernetes has no single id field.
pub fn resource_id_keys(provider: Provider) -> &'static [&'static str] {
    match provider {
        Provider::Modal => &["object_id", "sandbox_id", "id"],
        Provider::Daytona => &["id", "sandbox_id"],
        Provider::E2B | Provider::Tensorlake | Provider::Novita | Provider::Maritime => {
            &["sandbox_id", "id"]
        }
        Provider::Runpod => &["pod_id", "id"],
        Provider::Boxd => &["machine_id", "id"],
        Provider::Kubernetes => &["pod_name", "id"],
        Provider::GcpBatch => &["job_name", "id"],
    }
}

/// Whether the provider accepts a native snapshot kind in `session_state`.
pub fn snapshot_kinds(provider: Provider) -> &'static [&'static str] {
    match provider {
        Provider::Tensorlake => &["filesystem", "memory"],
        _ => &[],
    }
}

/// The key a session state uses for the provider's resource id.
pub fn state_id_key(provider: Provider) -> &'static str {
    match provider {
        Provider::Modal
        | Provider::E2B
        | Provider::Tensorlake
        | Provider::Daytona
        | Provider::Novita
        | Provider::Maritime => "sandbox_id",
        Provider::Runpod => "pod_id",
        Provider::Boxd => "machine_id",
        Provider::Kubernetes => "pod_name",
        Provider::GcpBatch => "job_name",
    }
}

/// The reference keeps only hostnames in state: userinfo and query strings
/// can carry credentials, so a URL must never be echoed back into an error.
pub fn is_hostname(value: &str) -> bool {
    !value.is_empty()
        && value.split('.').all(|part| {
            !part.is_empty()
                && part.starts_with(|c: char| c.is_ascii_alphanumeric())
                && part.ends_with(|c: char| c.is_ascii_alphanumeric())
                && part.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        })
}

/// Reject session state the reference refuses before contacting the provider.
/// The caller passes the raw map so a rejected value is never echoed.
pub fn validate_resume_state(
    provider: Provider,
    data: &serde_json::Map<String, Value>,
) -> Result<(), SandboxError> {
    let reject = |message: &str| {
        constructors::config(message)
            .backend(provider.as_str())
            .op("resume")
    };
    if let Some(domain) = data.get("domain").and_then(Value::as_str) {
        if !is_hostname(domain) {
            return Err(reject("Novita domain must be a hostname"));
        }
    }
    let id = data
        .get(state_id_key(provider))
        .or_else(|| data.get("sandbox_id"))
        .or_else(|| data.get("id"))
        .and_then(Value::as_str);
    if let Some(id) = id {
        // An id is a single opaque token, never a path or a URL.
        if id.is_empty()
            || id.len() > 256
            || id.chars().any(|c| {
                c.is_whitespace() || c == '/' || c == '\\' || c == ':' || c == '@' || c == '?'
            })
        {
            return Err(reject("Invalid sandbox id in session state"));
        }
    }
    Ok(())
}

/// Reject configurations the reference's provider rejects before it sends a
/// request. Each message is taken verbatim from the reference.
pub fn validate_create(provider: Provider, config: &SandboxConfig) -> Result<(), SandboxError> {
    let fail = |message: String, feature: bool| {
        let error = if feature {
            constructors::feature(message)
        } else {
            constructors::config(message)
        };
        error.backend(provider.as_str()).op("create")
    };

    match provider {
        Provider::Boxd if config.gpu.is_some() => {
            return Err(fail("boxd machines have no GPUs".into(), true));
        }
        Provider::Maritime if config.gpu.is_some() => {
            return Err(fail("Maritime sandboxes have no GPUs".into(), true));
        }
        Provider::Maritime if config.dockerfile.is_some() => {
            return Err(fail(
                "Maritime cannot build a Dockerfile; pass a Maritime template as template=, or a saved snapshot as snapshot_id=".into(),
                true,
            ));
        }
        Provider::Maritime if config.image.is_some() => {
            return Err(fail(
                "Maritime does not boot OCI images; pass a Maritime template (base, code-interpreter, desktop-linux) as template=, or a saved snapshot as snapshot_id=".into(),
                true,
            ));
        }
        Provider::Tensorlake if config.gpu.is_some() => {
            let clash = ["gpu", "gpus", "gpu_model"]
                .into_iter()
                .filter(|key| config.backend_options.contains_key(*key))
                .collect::<Vec<_>>();
            if !clash.is_empty() {
                return Err(fail(
                    format!(
                        "gpu= cannot be combined with backend_options {}",
                        clash.join(", ")
                    ),
                    false,
                ));
            }
        }
        Provider::Modal => {
            let mut tags = config.labels.clone();
            if let Some(option_tags) = config
                .backend_options
                .get("tags")
                .and_then(Value::as_object)
            {
                for (key, value) in option_tags {
                    if let Some(value) = value.as_str() {
                        tags.insert(key.clone(), value.into());
                    }
                }
            }
            if tags.len() > 10 {
                return Err(fail(
                    format!(
                        "Modal supports at most 10 tags per sandbox (got {}).",
                        tags.len()
                    ),
                    false,
                ));
            }
        }
        Provider::Novita => {
            if let Some(domain) = config.backend_options.get("domain") {
                if !domain.as_str().is_some_and(is_hostname) {
                    return Err(fail("Novita domain must be a hostname".into(), false));
                }
            }
        }
        _ => {}
    }
    Ok(())
}

/// Check credentials at operation time, as the reference does. Constructing
/// a client never requires an environment variable; only create/resume do.
/// Most providers raise Authentication; RunPod raises Configuration.
pub fn require_credentials(provider: Provider, op: &str) -> Result<(), SandboxError> {
    for env in provider.required_env() {
        // GCP Batch uses Application Default Credentials from the SDK; the
        // environment variable is optional there.
        if *env == "GOOGLE_APPLICATION_CREDENTIALS" {
            continue;
        }
        // BOXD_ORG is read by boxd's SDK at call time, not by our transport.
        if *env == "BOXD_ORG" {
            continue;
        }
        if std::env::var(env)
            .map(|value| value.is_empty())
            .unwrap_or(true)
        {
            let message = if provider == Provider::Runpod {
                format!("RUNPOD_API_KEY is required for the RunPod backend")
            } else {
                format!("{env} environment variable is not set")
            };
            let error = if provider == Provider::Runpod {
                constructors::config(message)
            } else {
                constructors::config(message).code(ErrorCode::Authentication)
            };
            return Err(error.backend(provider.as_str()).op(op));
        }
    }
    Ok(())
}

/// The session state keys that only exist for some providers. The reference
/// carries these across resume because the remote sandbox does not hold them.
pub fn carried_state_keys(provider: Provider) -> &'static [&'static str] {
    match provider {
        Provider::Daytona | Provider::Boxd | Provider::Maritime | Provider::Tensorlake => {
            &["workdir", "env_vars"]
        }
        Provider::Runpod => &[
            "workdir",
            "timeout_secs",
            "ssh_user",
            "ssh_private_key_path",
            "ssh_connect_timeout_secs",
        ],
        Provider::Kubernetes => &["context", "timeout"],
        _ => &[],
    }
}

/// The provider's own name in a `native` handle, for round-tripping.
pub fn native_handle(provider: Provider, sandbox_id: &str) -> Value {
    serde_json::json!({"backend": provider.as_str(), "sandbox_id": sandbox_id})
}

#[cfg(test)]
mod tests {
    use super::*;

    fn code(error: &SandboxError) -> ErrorCode {
        error.code
    }

    #[test]
    fn every_registry_name_has_semantics() {
        for name in [
            "daytona",
            "e2b",
            "novita",
            "boxd",
            "maritime",
            "tensorlake",
            "modal",
            "runpod",
            "kubernetes",
            "gcp_batch",
        ] {
            let provider = Provider::parse(name).expect(name);
            assert_eq!(provider.as_str(), name);
        }
        assert!(Provider::parse("local").is_none());
    }

    #[test]
    fn e2b_uses_its_own_error_names() {
        let error = classify(
            Provider::E2B,
            None,
            Some("RateLimitException"),
            "slow down",
            "create",
            "boom",
        );
        assert_eq!(code(&error), ErrorCode::RateLimited);
        assert_eq!(error.backend.as_deref(), Some("e2b"));
        assert_eq!(error.op.as_deref(), Some("create"));

        let error = classify(
            Provider::E2B,
            None,
            Some("NotFoundException"),
            "gone",
            "destroy",
            "boom",
        );
        assert_eq!(code(&error), ErrorCode::NotFound);
    }

    #[test]
    fn auth_beats_quota_and_quota_beats_capacity() {
        let error = classify(
            Provider::Modal,
            Some(429),
            Some("AuthError"),
            "quota exceeded",
            "create",
            "boom",
        );
        assert_eq!(code(&error), ErrorCode::Authentication);
        let error = classify(
            Provider::Modal,
            None,
            None,
            "quota exceeded and capacity full",
            "create",
            "boom",
        );
        assert_eq!(code(&error), ErrorCode::QuotaExceeded);
    }

    #[test]
    fn gcp_batch_has_no_interactive_session() {
        assert!(Provider::GcpBatch.unsupported_create().is_some());
        assert!(Provider::E2B.unsupported_snapshot().is_some());
        assert!(Provider::Modal.unsupported_snapshot().is_none());
    }

    #[test]
    fn novita_destroy_requires_explicit_confirmation() {
        assert!(!Provider::Novita.destroy_confirmed(&serde_json::json!({})));
        assert!(!Provider::Novita.destroy_confirmed(&serde_json::json!({"killed": false})));
        assert!(Provider::Novita.destroy_confirmed(&serde_json::json!({"killed": true})));
        assert!(Provider::Modal.destroy_confirmed(&serde_json::json!({})));
    }

    #[test]
    fn credentials_are_required_at_operation_time_not_construction() {
        // Construction never reads the environment.
        assert!(super::super::cloud::provider_for("novita").is_some());
        // SAFETY: no other test in this crate reads NOVITA_API_KEY.
        unsafe { std::env::remove_var("NOVITA_API_KEY") };
        let error = require_credentials(Provider::Novita, "create")
            .err()
            .expect("missing key");
        assert_eq!(error.code, ErrorCode::Authentication);
        assert_eq!(
            error.message,
            "NOVITA_API_KEY environment variable is not set"
        );
        assert_eq!(error.op.as_deref(), Some("create"));

        // SAFETY: no other test in this crate reads RUNPOD_API_KEY.
        unsafe { std::env::remove_var("RUNPOD_API_KEY") };
        let error = require_credentials(Provider::Runpod, "authenticate")
            .err()
            .expect("missing key");
        assert_eq!(error.code, ErrorCode::Configuration);
        assert_eq!(
            error.message,
            "RUNPOD_API_KEY is required for the RunPod backend"
        );
        assert!(require_credentials(Provider::GcpBatch, "create").is_ok());
    }

    #[test]
    fn numeric_prefix_and_envd_permission_denied_recover_the_status() {
        let error = classify(
            Provider::Novita,
            None,
            None,
            "403: secret-placeholder",
            "execute_code",
            "boom",
        );
        assert_eq!(error.code, ErrorCode::Authentication);
        assert_eq!(
            error.context.get("provider_status"),
            Some(&serde_json::json!(403))
        );
        assert!(!error.message.contains("secret-placeholder"));
        let error = classify(
            Provider::Novita,
            None,
            None,
            "Code.permission_denied: user=secret",
            "execute_code",
            "boom",
        );
        assert_eq!(error.code, ErrorCode::Authentication);
        assert_eq!(
            error.context.get("provider_status"),
            Some(&serde_json::json!(403))
        );
    }

    #[test]
    fn resume_rejects_urls_and_path_traversal_without_echoing_them() {
        for data in [
            serde_json::json!({"sandbox_id": "../other"}),
            serde_json::json!({"sandbox_id": "sb-test", "domain": "https://user:secret@example.test"}),
        ] {
            let map = data.as_object().expect("object");
            let error = validate_resume_state(Provider::Novita, map)
                .err()
                .expect("rejected before request");
            assert!(!error.message.contains("secret"), "{}", error.message);
            assert!(!error.message.contains("../other"), "{}", error.message);
        }
        assert!(
            validate_resume_state(
                Provider::Novita,
                serde_json::json!({"sandbox_id": "sb-test"})
                    .as_object()
                    .unwrap()
            )
            .is_ok()
        );
    }

    #[test]
    fn create_validation_follows_each_provider() {
        let mut config = SandboxConfig::new("maritime");
        config.gpu = Some("a100".into());
        let error = validate_create(Provider::Maritime, &config)
            .err()
            .expect("gpu");
        assert_eq!(error.code, ErrorCode::FeatureNotSupported);
        assert_eq!(error.message, "Maritime sandboxes have no GPUs");

        let mut config = SandboxConfig::new("tensorlake");
        config.gpu = Some("a100".into());
        config
            .backend_options
            .insert("gpu_model".into(), Value::String("a100".into()));
        let error = validate_create(Provider::Tensorlake, &config)
            .err()
            .expect("gpu clash");
        assert_eq!(error.code, ErrorCode::Configuration);
        assert_eq!(
            error.message,
            "gpu= cannot be combined with backend_options gpu_model"
        );

        let mut config = SandboxConfig::new("modal");
        for index in 0..11 {
            config.labels.insert(format!("tag-{index}"), String::new());
        }
        let error = validate_create(Provider::Modal, &config)
            .err()
            .expect("tags");
        assert_eq!(
            error.message,
            "Modal supports at most 10 tags per sandbox (got 11)."
        );

        let mut config = SandboxConfig::new("novita");
        config.backend_options.insert(
            "domain".into(),
            Value::String("https://api.novita.ai".into()),
        );
        let error = validate_create(Provider::Novita, &config)
            .err()
            .expect("domain is not a hostname");
        assert_eq!(error.message, "Novita domain must be a hostname");
    }

    #[test]
    fn resource_ids_and_native_handles_follow_the_provider() {
        assert_eq!(resource_id_keys(Provider::Runpod), &["pod_id", "id"]);
        assert_eq!(
            native_handle(Provider::Modal, "sbx_1"),
            serde_json::json!({"backend": "modal", "sandbox_id": "sbx_1"})
        );
        assert_eq!(port_header(Provider::E2B), Some("e2b-traffic-access-token"));
    }
}
