//! Provider reconciliation contracts independent of any provider SDK.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;

use async_trait::async_trait;
use chrono::{DateTime, Duration, SecondsFormat, Utc};
use regex::Regex;
use sandbox::exceptions::{ErrorKind, ErrorOutcome, SandboxError};
use serde::{Deserialize, Serialize};

/// `datetime.fromisoformat` normalizes out-of-range offset minutes/seconds on
/// some Python versions. Require real ISO offset components before parsing.
fn provider_offset_pattern() -> &'static Regex {
    static PATTERN: OnceLock<Regex> = OnceLock::new();
    PATTERN.get_or_init(|| {
        Regex::new(r"(?:Z|[+-](?:[01]\d|2[0-3])(?::?[0-5]\d)?(?::?[0-5]\d(?:[.,]\d+)?)?)$")
            .expect("valid provider offset pattern")
    })
}

pub const PROVIDER_STATUSES: &[&str] = &[
    "provisioning",
    "running",
    "stopping",
    "terminated",
    "failed",
    "unknown",
];

/// A tenant-filtered resource observation, not an inventory completeness claim.
///
/// `unknown` never changes lifecycle state or supplies authoritative cost.
/// `missing` is accepted only from a direct lookup, never from a listing.
/// Optional scope fields are checked when supplied; legacy adapters remain
/// responsible for filtering by the organization passed to them. Costs are
/// cumulative through `observed_at`, which must be timezone-aware.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProviderObservation {
    pub observation_id: String,
    pub provider_resource_id: String,
    pub status: String,
    pub observed_at: String,
    #[serde(default)]
    pub provider_cost_usd: Option<String>,
    #[serde(default = "default_currency")]
    pub currency: String,
    #[serde(default)]
    pub organization_id: Option<String>,
    #[serde(default)]
    pub backend: Option<String>,
    #[serde(default)]
    pub created_at: Option<String>,
    #[serde(default)]
    pub labels: Option<BTreeMap<String, String>>,
    #[serde(default = "default_true")]
    pub labels_complete: bool,
    #[serde(default)]
    pub provider_uid: Option<String>,
}

fn default_currency() -> String {
    "USD".into()
}

fn default_true() -> bool {
    true
}

impl ProviderObservation {
    /// Check explicit scope without breaking tenant-filtered legacy adapters.
    pub fn matches(&self, organization_id: &str, backend: &str) -> bool {
        self.organization_id
            .as_deref()
            .is_none_or(|value| value == organization_id)
            && self.backend.as_deref().is_none_or(|value| value == backend)
    }
}

/// Parse untrusted provider time once, requiring an offset and safe UTC.
pub fn provider_timestamp(value: &str) -> Option<DateTime<Utc>> {
    if !provider_offset_pattern().is_match(value) {
        return None;
    }
    let normalized = if let Some(stripped) = value.strip_suffix('Z') {
        format!("{stripped}+00:00")
    } else {
        value.replace(',', ".")
    };
    let parsed = DateTime::parse_from_rfc3339(&normalized).ok()?;
    Some(parsed.with_timezone(&Utc))
}

/// `datetime.isoformat()` for an aware UTC datetime.
pub fn isoformat(value: DateTime<Utc>) -> String {
    if value.timestamp_subsec_micros() == 0 {
        value.format("%Y-%m-%dT%H:%M:%S+00:00").to_string()
    } else {
        value.to_rfc3339_opts(SecondsFormat::Micros, false)
    }
}

/// Validate a Python `Decimal`-style amount, rejecting non-finite or negative.
fn validate_cost(value: &str) -> Option<String> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return None;
    }
    // Reject the non-finite spellings Decimal accepts.
    let lowered = trimmed.to_ascii_lowercase();
    if lowered.contains("nan") || lowered.contains("inf") {
        return None;
    }
    let mut chars = trimmed.chars().peekable();
    if matches!(chars.peek(), Some('+') | Some('-')) {
        let sign = chars.next();
        if sign == Some('-') {
            // Negative zero is still not a valid cumulative cost here.
            let rest: String = chars.collect();
            if rest
                .chars()
                .any(|c| !matches!(c, '0' | '.' | 'e' | 'E' | '+' | '-'))
            {
                return None;
            }
            if rest.chars().any(|c| c.is_ascii_digit() && c != '0') {
                return None;
            }
            return Some(trimmed.to_string());
        }
    }
    let mut digits = 0usize;
    let mut seen_dot = false;
    let mut seen_exp = false;
    for ch in chars {
        match ch {
            '0'..='9' => digits += 1,
            '.' if !seen_dot && !seen_exp => seen_dot = true,
            'e' | 'E' if !seen_exp && digits > 0 => seen_exp = true,
            '+' | '-' if seen_exp => {}
            _ => return None,
        }
    }
    if digits == 0 {
        return None;
    }
    Some(trimmed.to_string())
}

/// Fail closed at the adapter boundary; never bill or fence in the future.
///
/// Allow at most 30 seconds of provider clock skew, clamped to the request's
/// start time. Larger skew, naive time, invalid offsets and UTC overflows are
/// rejected. Callers treat rejection as uncertainty and retain local accrual.
pub fn normalize_observation(
    observation: &ProviderObservation,
    now: DateTime<Utc>,
) -> Option<ProviderObservation> {
    let normalized_status = observation.status.to_lowercase();
    let normalized_status = normalized_status.trim();
    if !PROVIDER_STATUSES.contains(&normalized_status) && normalized_status != "missing" {
        return None;
    }
    if observation.observation_id.is_empty()
        || observation.provider_resource_id.is_empty()
        || observation.currency.is_empty()
    {
        return None;
    }
    let observed = provider_timestamp(&observation.observed_at)?;
    if observed - now > Duration::seconds(30) {
        return None;
    }
    let cost = match observation.provider_cost_usd.as_deref() {
        Some(value) => Some(validate_cost(value)?),
        None => None,
    };
    let clamped = if observed < now { observed } else { now };
    let mut normalized = observation.clone();
    normalized.status = normalized_status.to_string();
    normalized.observed_at = isoformat(clamped);
    normalized.provider_cost_usd = if normalized.status == "unknown" {
        None
    } else {
        cost
    };
    Some(normalized)
}

/// List resources after applying the provider's tenant label/filter.
///
/// Lists may be partial. Omission is never evidence of resource disappearance.
#[async_trait]
pub trait ProviderReconciler: Send + Sync {
    async fn list_resources(
        &self,
        organization_id: &str,
    ) -> Result<Vec<ProviderObservation>, SandboxError>;

    /// Optional direct lookup capability alongside `list_resources`.
    ///
    /// `Ok(None)` MUST mean authoritative absence for that identity, not a
    /// permission error, incomplete search, or outage. Use an `unknown`
    /// observation or `Err` when existence is uncertain. A returned
    /// observation must refer to the requested resource.
    fn supports_lookup(&self) -> bool {
        false
    }

    async fn get_resource(
        &self,
        _organization_id: &str,
        _provider_resource_id: &str,
    ) -> Result<Option<ProviderObservation>, SandboxError> {
        Err(SandboxError::with_kind(
            ErrorKind::FeatureNotSupported,
            "Resource lookup is not supported.",
        ))
    }

    /// Label key carrying the tenant identity, when the provider uses one.
    fn tenant_label(&self) -> Option<&str> {
        None
    }
}

/// Normalize optional lookup failures; payload validation stays at the boundary.
///
/// Synthetic timestamps are taken BEFORE the request, so a slow missing
/// response cannot outrank a positive observation made while it was in flight.
pub async fn lookup_resource(
    reconciler: &dyn ProviderReconciler,
    organization_id: &str,
    backend: &str,
    provider_resource_id: &str,
    observed_at: &str,
) -> ProviderObservation {
    let mut status = "unknown";
    if reconciler.supports_lookup() {
        match reconciler
            .get_resource(organization_id, provider_resource_id)
            .await
        {
            Ok(Some(observation)) => {
                // Let the caller validate and count malformed or mis-scoped
                // payloads, rather than hiding them inside synthetic unknown.
                return observation;
            }
            Ok(None) => status = "missing",
            Err(error) => {
                // Explicit contradictory scope must not confirm this resource
                // missing.
                let scope_org = error
                    .context
                    .get("organization_id")
                    .and_then(|value| value.as_str())
                    .unwrap_or(organization_id);
                let scope_resource = error
                    .context
                    .get("provider_resource_id")
                    .and_then(|value| value.as_str())
                    .unwrap_or(provider_resource_id);
                if error.kind == ErrorKind::NotFound
                    && error.outcome == ErrorOutcome::Failed
                    && error
                        .backend
                        .as_deref()
                        .is_none_or(|value| value == backend)
                    && scope_org == organization_id
                    && scope_resource == provider_resource_id
                {
                    status = "missing";
                }
            }
        }
    }
    ProviderObservation {
        observation_id: format!("lookup:{provider_resource_id}:{observed_at}:{status}"),
        provider_resource_id: provider_resource_id.to_string(),
        status: status.to_string(),
        observed_at: observed_at.to_string(),
        provider_cost_usd: None,
        currency: default_currency(),
        organization_id: Some(organization_id.to_string()),
        backend: Some(backend.to_string()),
        created_at: None,
        labels: None,
        labels_complete: true,
        provider_uid: None,
    }
}

/// Statuses accepted from a direct lookup in addition to `PROVIDER_STATUSES`.
pub fn known_statuses() -> BTreeSet<String> {
    PROVIDER_STATUSES
        .iter()
        .copied()
        .chain(["missing"])
        .map(String::from)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn observation(status: &str, observed_at: &str) -> ProviderObservation {
        ProviderObservation {
            observation_id: "obs_1".into(),
            provider_resource_id: "res_1".into(),
            status: status.into(),
            observed_at: observed_at.into(),
            provider_cost_usd: Some("1.25".into()),
            currency: "USD".into(),
            organization_id: None,
            backend: None,
            created_at: None,
            labels: None,
            labels_complete: true,
            provider_uid: None,
        }
    }

    #[test]
    fn timestamps_require_an_offset() {
        assert!(provider_timestamp("2026-01-01T00:00:00Z").is_some());
        assert!(provider_timestamp("2026-01-01T00:00:00+02:00").is_some());
        assert!(provider_timestamp("2026-01-01T00:00:00").is_none());
        assert!(provider_timestamp("2026-01-01T00:00:00+99:00").is_none());
        assert!(provider_timestamp("not-a-time").is_none());
    }

    #[test]
    fn normalization_clamps_future_skew_and_drops_unknown_costs() {
        let now = provider_timestamp("2026-01-01T00:00:00Z").unwrap();
        let future = observation("Running", "2026-01-01T00:00:10Z");
        let normalized = normalize_observation(&future, now).unwrap();
        assert_eq!(normalized.status, "running");
        assert_eq!(normalized.observed_at, "2026-01-01T00:00:00+00:00");
        assert_eq!(normalized.provider_cost_usd.as_deref(), Some("1.25"));

        let too_far = observation("running", "2026-01-01T00:01:00Z");
        assert!(normalize_observation(&too_far, now).is_none());

        let unknown = observation("unknown", "2026-01-01T00:00:00Z");
        assert_eq!(
            normalize_observation(&unknown, now)
                .unwrap()
                .provider_cost_usd,
            None
        );
    }

    #[test]
    fn normalization_rejects_bad_status_and_negative_cost() {
        let now = provider_timestamp("2026-01-01T00:00:00Z").unwrap();
        assert!(
            normalize_observation(&observation("bogus", "2026-01-01T00:00:00Z"), now).is_none()
        );
        let mut negative = observation("running", "2026-01-01T00:00:00Z");
        negative.provider_cost_usd = Some("-1.00".into());
        assert!(normalize_observation(&negative, now).is_none());
        let mut nan = observation("running", "2026-01-01T00:00:00Z");
        nan.provider_cost_usd = Some("NaN".into());
        assert!(normalize_observation(&nan, now).is_none());
    }

    #[test]
    fn scope_matching_allows_legacy_unscoped_adapters() {
        let mut scoped = observation("running", "2026-01-01T00:00:00Z");
        assert!(scoped.matches("org_1", "daytona"));
        scoped.organization_id = Some("org_2".into());
        assert!(!scoped.matches("org_1", "daytona"));
        scoped.organization_id = Some("org_1".into());
        scoped.backend = Some("modal".into());
        assert!(!scoped.matches("org_1", "daytona"));
    }
}
