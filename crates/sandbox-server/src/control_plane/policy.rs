//! Organization policy rules shared by every store.
//!
//! A store supplies the rows and the two numbers that need a query (the count
//! of active sandboxes and the spend in a window); the decisions are made
//! here, so SQLite and PostgreSQL cannot drift apart.

use std::str::FromStr;

use async_trait::async_trait;
use chrono::{DateTime, Duration, Timelike, Utc};
use rust_decimal::Decimal;
use serde_json::{Value, json};

use crate::authority::errors::{ControlPlaneError, PolicyDeniedError};
use crate::control_plane::models::OrganizationPolicy;

pub type Result<T> = std::result::Result<T, ControlPlaneError>;

/// The columns of an `organization_policies` row, however a store reads them.
///
/// Each store maps its own row type onto this once; the policy built from it,
/// and every decision taken from that policy, is the same everywhere.
#[derive(Debug, Clone)]
pub struct PolicyRow {
    pub organization_id: String,
    pub max_concurrent_sandboxes: Option<i64>,
    pub hourly_spend_limit_usd: Option<String>,
    pub daily_spend_limit_usd: Option<String>,
    pub allowed_backends_json: Option<String>,
    pub allowed_gpu_types_json: Option<String>,
    pub max_sandbox_lifetime_secs: Option<i64>,
    pub version: i32,
    pub updated_at: Option<String>,
    pub updated_by_api_key_id: Option<String>,
}

/// Build a policy from an `organization_policies` row of any store.
pub fn policy_from_row(row: PolicyRow) -> OrganizationPolicy {
    OrganizationPolicy {
        organization_id: row.organization_id,
        max_concurrent_sandboxes: row.max_concurrent_sandboxes,
        hourly_spend_limit_usd: row.hourly_spend_limit_usd,
        daily_spend_limit_usd: row.daily_spend_limit_usd,
        allowed_backends: decode_list(row.allowed_backends_json),
        allowed_gpu_types: decode_list(row.allowed_gpu_types_json),
        max_sandbox_lifetime_secs: row.max_sandbox_lifetime_secs,
        version: row.version,
        updated_at: row.updated_at,
        updated_by_api_key_id: row.updated_by_api_key_id,
    }
}

fn decode_list(value: Option<String>) -> Option<Vec<String>> {
    value.and_then(|text| serde_json::from_str(&text).ok())
}

/// Sort and deduplicate an allow-list; `None` means unrestricted.
///
/// An empty list is *not* `None`: it stays an empty allow-list, so a policy
/// that allows nothing denies every backend instead of opening the door.
pub fn normalized_policy_values(values: Option<&[String]>) -> Option<Vec<String>> {
    let mut values = values?.to_vec();
    values.sort();
    values.dedup();
    Some(values)
}

/// Return `(when, start of the last hour, start of the UTC day)`.
pub fn spend_window_starts(
    timestamp: &str,
) -> Option<(DateTime<Utc>, DateTime<Utc>, DateTime<Utc>)> {
    let when = parse_time(timestamp)?;
    let hour_start = when - Duration::hours(1);
    let day_start = when
        .with_hour(0)?
        .with_minute(0)?
        .with_second(0)?
        .with_nanosecond(0)?;
    Some((when, hour_start, day_start))
}

fn parse_time(value: &str) -> Option<DateTime<Utc>> {
    let normalized = if value.ends_with('Z') {
        format!("{}+00:00", &value[..value.len() - 1])
    } else {
        value.to_string()
    };
    DateTime::parse_from_rfc3339(&normalized)
        .ok()
        .map(|value| value.with_timezone(&Utc))
}

/// Parse a decimal string; malformed text is zero, like the reference's
/// `Decimal` sum tolerating no such input at all.
pub fn decimal(value: &str) -> Decimal {
    Decimal::from_str(value.trim()).unwrap_or_default()
}

/// Trade-off between a decimal and its text form without float rounding.
pub fn decimal_text(value: Decimal) -> String {
    value.to_string()
}

/// The two numbers a policy decision may need, read in the caller's transaction.
///
/// A store implements this against its own connection, so the rules below ask
/// for exactly the queries they need and nothing else.
#[async_trait]
pub trait PolicyQueries: Send {
    async fn count_active(&mut self) -> Result<i64>;
    async fn spend_between(&mut self, start: &str, end: &str) -> Result<String>;
}

/// Return why a creation is denied, or `None` when it is allowed.
///
/// `queries` is consulted only when the policy sets the matching limit, in the
/// caller's transaction.
pub async fn policy_violation(
    policy: &OrganizationPolicy,
    backend: &str,
    gpu: Option<&Value>,
    requested_timeout_secs: Option<i64>,
    timestamp: &str,
    queries: &mut dyn PolicyQueries,
) -> Result<Option<PolicyDeniedError>> {
    if let Some(allowed) = &policy.allowed_backends {
        if !allowed.iter().any(|value| value == backend) {
            return Ok(deny(
                format!("Backend {backend} is not allowed by organization policy."),
                "allowed_backends",
                json!(backend),
                json!(allowed.join(",")),
            ));
        }
    }
    if let Some(gpu) = gpu {
        if let Some(allowed) = &policy.allowed_gpu_types {
            let gpu_text = gpu
                .as_str()
                .map(str::to_string)
                .unwrap_or_else(|| gpu.to_string());
            if !allowed.iter().any(|value| value == &gpu_text) {
                return Ok(deny(
                    format!("GPU type {gpu_text} is not allowed by organization policy."),
                    "allowed_gpu_types",
                    json!(gpu_text),
                    json!(allowed.join(",")),
                ));
            }
        }
    }
    if let Some(max_lifetime) = policy.max_sandbox_lifetime_secs {
        let Some(requested) = requested_timeout_secs else {
            return Ok(deny(
                "A sandbox lifetime is required by organization policy.".to_string(),
                "max_sandbox_lifetime_secs",
                Value::Null,
                json!(max_lifetime),
            ));
        };
        if requested > max_lifetime {
            return Ok(deny(
                "Requested sandbox lifetime exceeds organization policy.".to_string(),
                "max_sandbox_lifetime_secs",
                json!(requested),
                json!(max_lifetime),
            ));
        }
    }
    if let Some(max_concurrent) = policy.max_concurrent_sandboxes {
        let active = queries.count_active().await?;
        if active >= max_concurrent {
            return Ok(deny(
                "Concurrent sandbox limit has been reached.".to_string(),
                "max_concurrent_sandboxes",
                json!(active),
                json!(max_concurrent),
            ));
        }
    }
    let Some((when, hour_start, day_start)) = spend_window_starts(timestamp) else {
        return Ok(None);
    };
    let windows = [
        (
            "hourly_spend_limit_usd",
            policy.hourly_spend_limit_usd.clone(),
            hour_start,
        ),
        (
            "daily_spend_limit_usd",
            policy.daily_spend_limit_usd.clone(),
            day_start,
        ),
    ];
    for (name, limit, start) in windows {
        let Some(limit) = limit else {
            continue;
        };
        let current = queries
            .spend_between(&rfc3339(&start), &rfc3339(&when))
            .await?;
        if decimal(&current) >= decimal(&limit) {
            let label = name.replace('_', " ");
            let label = format!("{}{}", label[..1].to_uppercase(), &label[1..]);
            return Ok(deny(
                format!("{label} has been reached."),
                name,
                json!(current),
                json!(limit),
            ));
        }
    }
    Ok(None)
}

fn rfc3339(value: &DateTime<Utc>) -> String {
    value.to_rfc3339_opts(chrono::SecondsFormat::Micros, false)
}

fn deny(message: String, policy: &str, current: Value, limit: Value) -> Option<PolicyDeniedError> {
    Some(PolicyDeniedError {
        message,
        policy: policy.to_string(),
        current,
        limit,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Numbers {
        active: i64,
        spend: String,
        asked: Vec<String>,
    }

    #[async_trait]
    impl PolicyQueries for Numbers {
        async fn count_active(&mut self) -> Result<i64> {
            self.asked.push("count".into());
            Ok(self.active)
        }

        async fn spend_between(&mut self, start: &str, end: &str) -> Result<String> {
            self.asked.push(format!("{start}..{end}"));
            Ok(self.spend.clone())
        }
    }

    fn base_policy() -> OrganizationPolicy {
        OrganizationPolicy::new("org_1")
    }

    #[tokio::test]
    async fn an_empty_allow_list_denies_every_backend() {
        let mut policy = base_policy();
        policy.allowed_backends = normalized_policy_values(Some(&[]));
        assert_eq!(policy.allowed_backends, Some(Vec::new()));
        let mut numbers = Numbers {
            active: 0,
            spend: "0".into(),
            asked: Vec::new(),
        };
        let denied = policy_violation(
            &policy,
            "docker",
            None,
            None,
            "2026-01-01T00:00:00+00:00",
            &mut numbers,
        )
        .await
        .expect("decision");
        assert_eq!(
            denied.map(|error| error.policy),
            Some("allowed_backends".into())
        );
    }

    #[tokio::test]
    async fn limits_are_queried_only_when_the_policy_sets_them() {
        let mut policy = base_policy();
        policy.max_concurrent_sandboxes = Some(2);
        let mut numbers = Numbers {
            active: 1,
            spend: "0".into(),
            asked: Vec::new(),
        };
        policy_violation(
            &policy,
            "docker",
            None,
            None,
            "2026-01-01T00:00:00+00:00",
            &mut numbers,
        )
        .await
        .expect("decision");
        assert_eq!(numbers.asked, vec!["count".to_string()]);

        let mut policy = base_policy();
        policy.max_concurrent_sandboxes = Some(2);
        numbers.active = 2;
        let denied = policy_violation(
            &policy,
            "docker",
            None,
            None,
            "2026-01-01T00:00:00+00:00",
            &mut numbers,
        )
        .await
        .expect("decision")
        .expect("denied");
        assert_eq!(denied.current, json!(2));
    }

    #[tokio::test]
    async fn spend_windows_stay_inside_the_utc_hour_and_day() {
        let mut policy = base_policy();
        policy.hourly_spend_limit_usd = Some("1".into());
        let mut numbers = Numbers {
            active: 0,
            spend: "0.5".into(),
            asked: Vec::new(),
        };
        policy_violation(
            &policy,
            "docker",
            None,
            None,
            "2026-01-01T05:30:00+00:00",
            &mut numbers,
        )
        .await
        .expect("decision");
        assert_eq!(
            numbers.asked,
            vec!["2026-01-01T04:30:00.000000+00:00..2026-01-01T05:30:00.000000+00:00".to_string()]
        );

        numbers.spend = "1".into();
        let denied = policy_violation(
            &policy,
            "docker",
            None,
            None,
            "2026-01-01T05:30:00+00:00",
            &mut numbers,
        )
        .await
        .expect("decision")
        .expect("denied");
        assert_eq!(denied.policy, "hourly_spend_limit_usd");
    }

    #[tokio::test]
    async fn a_required_lifetime_denies_a_missing_one() {
        let mut policy = base_policy();
        policy.max_sandbox_lifetime_secs = Some(60);
        let mut numbers = Numbers {
            active: 0,
            spend: "0".into(),
            asked: Vec::new(),
        };
        let denied = policy_violation(
            &policy,
            "docker",
            None,
            None,
            "2026-01-01T00:00:00+00:00",
            &mut numbers,
        )
        .await
        .expect("decision")
        .expect("denied");
        assert_eq!(denied.policy, "max_sandbox_lifetime_secs");
        assert!(numbers.asked.is_empty());
    }
}
