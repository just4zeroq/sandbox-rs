//! Idle sandbox reaper.
use crate::control_plane::models::SandboxRecord;
use chrono::Utc;

pub fn is_idle(record: &SandboxRecord, now: chrono::DateTime<Utc>) -> bool {
    let Some(last) = record
        .last_activity_at
        .as_deref()
        .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
    else {
        return false;
    };
    let Some(timeout) = record.idle_timeout_secs else {
        return false;
    };
    now.signed_duration_since(last.with_timezone(&Utc))
        .num_seconds()
        >= timeout
}

pub fn is_expired(record: &SandboxRecord, now: chrono::DateTime<Utc>) -> bool {
    record
        .expires_at
        .as_deref()
        .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
        .is_some_and(|d| d.with_timezone(&Utc) <= now)
}

pub fn reap_candidates(records: &[SandboxRecord]) -> Vec<String> {
    let now = Utc::now();
    records
        .iter()
        .filter(|r| r.status == "running" && (is_idle(r, now) || is_expired(r, now)))
        .map(|r| r.id.clone())
        .collect()
}
