//! Decide which listed provider resources are safe to delete, then delete them.
//!
//! Reconciliation observes, the planner here decides, and the executor deletes.
//! `plan_reap` is pure: it reads a listing, the caller's facts about what is
//! still in use and a clock, and returns one decision per resource with a
//! machine-readable reason. `execute_reap_plan` applies a plan through a
//! delete callable the caller supplies. Neither knows a provider, and nothing
//! here is wired into the control-plane watchdog.
//!
//! Every guard fails closed: missing, malformed, contradictory or unknown data
//! keeps the resource. A leaked resource costs money until the next run; a
//! wrongly deleted one cannot be brought back.

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Duration, Utc};
use sandbox::exceptions::{ErrorKind, ErrorOutcome, SandboxError};
use sandbox::types::SandboxListing;
use serde::{Deserialize, Serialize};

pub const DEFAULT_MAX_DELETES: usize = 25;
pub const DEFAULT_MIN_REFERENCES: usize = 1;
pub const DEFAULT_MAX_UNREFERENCED_FRACTION: f64 = 0.5;

const ERROR_TEXT_LIMIT: usize = 200;

pub fn default_min_age() -> Duration {
    Duration::hours(1)
}

/// Whether something still uses a resource. Only `NotInUse` permits deletion.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Liveness {
    InUse,
    NotInUse,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReapAction {
    Delete,
    Keep,
}

/// Why a resource was kept, or `Eligible` when every guard passed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReapReason {
    Eligible,
    InvalidId,
    DuplicateListing,
    Protected,
    NotOwned,
    OwnershipUnknown,
    StateUnknown,
    StateNotDeletable,
    AgeUnknown,
    TooYoung,
    InUse,
    LivenessUnknown,
    LivenessSourceFailed,
    ReferenceSetTooSmall,
    UnreferencedFractionExceeded,
    DeleteCapReached,
}

impl ReapReason {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Eligible => "eligible",
            Self::InvalidId => "invalid_id",
            Self::DuplicateListing => "duplicate_listing",
            Self::Protected => "protected",
            Self::NotOwned => "not_owned",
            Self::OwnershipUnknown => "ownership_unknown",
            Self::StateUnknown => "state_unknown",
            Self::StateNotDeletable => "state_not_deletable",
            Self::AgeUnknown => "age_unknown",
            Self::TooYoung => "too_young",
            Self::InUse => "in_use",
            Self::LivenessUnknown => "liveness_unknown",
            Self::LivenessSourceFailed => "liveness_source_failed",
            Self::ReferenceSetTooSmall => "reference_set_too_small",
            Self::UnreferencedFractionExceeded => "unreferenced_fraction_exceeded",
            Self::DeleteCapReached => "delete_cap_reached",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReapOutcomeStatus {
    WouldDelete,
    Deleted,
    AlreadyGone,
    Failed,
    SkippedCap,
}

impl ReapOutcomeStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::WouldDelete => "would_delete",
            Self::Deleted => "deleted",
            Self::AlreadyGone => "already_gone",
            Self::Failed => "failed",
            Self::SkippedCap => "skipped_cap",
        }
    }
}

/// One listed provider resource: a sandbox, a snapshot, or anything alike.
///
/// `created_at` must be timezone-aware to count as a known age.
/// `labels_complete` is `false` when the listing could not read every label
/// back; the resource's ownership is then unknown and it is kept.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ReapCandidate {
    pub resource_id: String,
    #[serde(default)]
    pub created_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub state: Option<String>,
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
    #[serde(default = "default_true")]
    pub labels_complete: bool,
}

fn default_true() -> bool {
    true
}

impl ReapCandidate {
    pub fn new(resource_id: impl Into<String>) -> Self {
        Self {
            resource_id: resource_id.into(),
            created_at: None,
            state: None,
            labels: BTreeMap::new(),
            labels_complete: true,
        }
    }

    /// Build a candidate from a `Sandbox.list_sandboxes` entry.
    pub fn from_listing(listing: &SandboxListing) -> Self {
        Self {
            resource_id: listing.provider_resource_id.clone(),
            created_at: listing.created_at,
            state: listing.state.clone(),
            labels: listing.labels.clone(),
            labels_complete: listing.labels_complete,
        }
    }
}

/// What the caller's source of truth says about which resources are in use.
///
/// Build one with `from_facts` when the source answers per resource, with
/// `from_references` when it is a complete set of the resources something
/// still points at, and with `failed` when the source could not be read.
/// A resource named as both in use and not in use counts as in use.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct LivenessReport {
    #[serde(default)]
    pub in_use: BTreeSet<String>,
    #[serde(default)]
    pub not_in_use: BTreeSet<String>,
    #[serde(default)]
    pub absent_means_unused: bool,
    #[serde(default)]
    pub failure: Option<String>,
}

impl LivenessReport {
    /// Build from per-resource answers. One named in neither set is unknown.
    pub fn from_facts(in_use: &[String], not_in_use: &[String]) -> Self {
        Self {
            in_use: id_set(in_use),
            not_in_use: id_set(not_in_use),
            absent_means_unused: false,
            failure: None,
        }
    }

    /// Build from a complete reference set: an omitted resource is unused.
    ///
    /// The caller must have read every page of the source. A truncated set
    /// makes live resources look unused, so `plan_reap` refuses to delete
    /// when the set is too small or too much of the listing is missing from it.
    pub fn from_references(referenced: &[String]) -> Self {
        Self {
            in_use: id_set(referenced),
            not_in_use: BTreeSet::new(),
            absent_means_unused: true,
            failure: None,
        }
    }

    /// Report an unreadable source. A plan made from this deletes nothing.
    pub fn failed(reason: &str) -> Self {
        Self {
            in_use: BTreeSet::new(),
            not_in_use: BTreeSet::new(),
            absent_means_unused: false,
            failure: Some(if reason.is_empty() {
                "liveness source failed".into()
            } else {
                reason.to_string()
            }),
        }
    }

    pub fn liveness(&self, resource_id: &str) -> Liveness {
        if self.failure.is_some() {
            return Liveness::Unknown;
        }
        if self.in_use.contains(resource_id) {
            return Liveness::InUse;
        }
        if self.absent_means_unused || self.not_in_use.contains(resource_id) {
            return Liveness::NotInUse;
        }
        Liveness::Unknown
    }
}

/// Limits for one planning run. Each default is the conservative choice.
///
/// `min_age` protects a resource that is still being created or was not yet
/// recorded as in use. `max_deletes` bounds the damage of one wrong run.
/// `min_references` and `max_unreferenced_fraction` apply only to a report
/// built with `LivenessReport::from_references`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ReapLimits {
    #[serde(default = "default_min_age")]
    pub min_age: Duration,
    #[serde(default = "default_max_deletes")]
    pub max_deletes: usize,
    #[serde(default = "default_min_references")]
    pub min_references: usize,
    #[serde(default = "default_max_unreferenced_fraction")]
    pub max_unreferenced_fraction: f64,
}

fn default_max_deletes() -> usize {
    DEFAULT_MAX_DELETES
}

fn default_min_references() -> usize {
    DEFAULT_MIN_REFERENCES
}

fn default_max_unreferenced_fraction() -> f64 {
    DEFAULT_MAX_UNREFERENCED_FRACTION
}

impl Default for ReapLimits {
    fn default() -> Self {
        Self {
            min_age: default_min_age(),
            max_deletes: DEFAULT_MAX_DELETES,
            min_references: DEFAULT_MIN_REFERENCES,
            max_unreferenced_fraction: DEFAULT_MAX_UNREFERENCED_FRACTION,
        }
    }
}

impl ReapLimits {
    pub fn validate(&self) -> Result<(), String> {
        if self.min_age < Duration::zero() {
            return Err("min_age must be a non-negative timedelta".into());
        }
        if !(0.0..=1.0).contains(&self.max_unreferenced_fraction)
            || !self.max_unreferenced_fraction.is_finite()
        {
            return Err("max_unreferenced_fraction must be within 0..1".into());
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ReapDecision {
    pub candidate: ReapCandidate,
    pub action: ReapAction,
    pub reason: ReapReason,
}

/// One decision per listed resource, in listing order.
///
/// `refusal` is set when a whole-run guard turned every deletion into a keep;
/// the affected decisions carry the same reason.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ReapPlan {
    pub decisions: Vec<ReapDecision>,
    pub max_deletes: usize,
    #[serde(default)]
    pub refusal: Option<ReapReason>,
    #[serde(default)]
    pub refusal_detail: Option<String>,
}

impl ReapPlan {
    /// Resources to delete, oldest first.
    pub fn deletes(&self) -> Vec<ReapCandidate> {
        let mut chosen: Vec<ReapCandidate> = self
            .decisions
            .iter()
            .filter(|decision| decision.action == ReapAction::Delete)
            .map(|decision| decision.candidate.clone())
            .collect();
        chosen.sort_by(|a, b| oldest_first(a).cmp(&oldest_first(b)));
        chosen
    }

    pub fn kept(&self) -> Vec<ReapDecision> {
        self.decisions
            .iter()
            .filter(|decision| decision.action == ReapAction::Keep)
            .cloned()
            .collect()
    }

    /// Count resources per reason value.
    pub fn counts(&self) -> BTreeMap<String, usize> {
        let mut counts = BTreeMap::new();
        for decision in &self.decisions {
            *counts
                .entry(decision.reason.as_str().to_string())
                .or_insert(0) += 1;
        }
        counts
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ReapOutcome {
    pub candidate: ReapCandidate,
    pub status: ReapOutcomeStatus,
    #[serde(default)]
    pub error: Option<String>,
}

/// What `execute_reap_plan` did with each planned deletion, plus the keeps.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ReapResult {
    pub applied: bool,
    pub outcomes: Vec<ReapOutcome>,
    pub kept: Vec<ReapDecision>,
    #[serde(default)]
    pub refusal: Option<ReapReason>,
}

impl ReapResult {
    pub fn failed(&self) -> Vec<ReapOutcome> {
        self.outcomes
            .iter()
            .filter(|outcome| outcome.status == ReapOutcomeStatus::Failed)
            .cloned()
            .collect()
    }

    /// Count planned deletions per outcome status value.
    pub fn counts(&self) -> BTreeMap<String, usize> {
        let mut counts = BTreeMap::new();
        for outcome in &self.outcomes {
            *counts
                .entry(outcome.status.as_str().to_string())
                .or_insert(0) += 1;
        }
        counts
    }
}

/// Ownership predicate for candidates whose labels do not settle the question.
pub type OwnershipPredicate = dyn Fn(&ReapCandidate) -> bool;

/// Decide, without any I/O, which listed resources are safe to delete.
///
/// A resource is deleted only when all of these hold:
///
/// * its id is a non-empty string listed exactly once and not in
///   `protected_ids`;
/// * it is provably owned: it carries every one of `required_labels` and
///   `is_owned` returns `true` for it (at least one of the two must be
///   given; an `is_owned` that panics, or labels that could not be read
///   back in full, keep the resource);
/// * its state is one of `deletable_states`, when that is given;
/// * its `created_at` is timezone-aware and at least `limits.min_age` old;
/// * `liveness` says it is not in use;
/// * no whole-run guard refused, and it is among the `limits.max_deletes`
///   oldest eligible resources.
///
/// A failed liveness source, or a reference set that is too small or leaves
/// too much of the owned listing unreferenced, refuses the run: the plan then
/// deletes nothing.
pub fn plan_reap(
    candidates: &[ReapCandidate],
    liveness: &LivenessReport,
    now: DateTime<Utc>,
    required_labels: Option<&BTreeMap<String, String>>,
    is_owned: Option<&OwnershipPredicate>,
    protected_ids: &[String],
    deletable_states: Option<&[String]>,
    limits: Option<&ReapLimits>,
) -> Result<ReapPlan, String> {
    let owned_limits = ReapLimits::default();
    let limits = limits.unwrap_or(&owned_limits);
    limits.validate()?;

    let wanted = ownership_labels(required_labels)?;
    if wanted.is_empty() && is_owned.is_none() {
        return Err("plan_reap needs required_labels or is_owned to prove ownership".into());
    }
    let protected = id_set(protected_ids);
    let states = deletable_states.map(state_set);

    let seen = {
        let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
        for candidate in candidates {
            if valid_id(&candidate.resource_id) {
                *counts.entry(candidate.resource_id.as_str()).or_insert(0) += 1;
            }
        }
        counts
    };

    let mut decided: Vec<(ReapCandidate, ReapReason)> = Vec::with_capacity(candidates.len());
    let mut owned = 0usize;
    let mut unreferenced = 0usize;
    for candidate in candidates {
        let mut reason = identity_reason(candidate, &seen, &protected);
        if reason.is_none() {
            reason = ownership_reason(candidate, &wanted, is_owned);
            if reason.is_none() {
                owned += 1;
                if liveness.liveness(&candidate.resource_id) == Liveness::NotInUse {
                    unreferenced += 1;
                }
            }
        }
        if reason.is_none() {
            reason = state_reason(candidate, states.as_ref());
        }
        if reason.is_none() {
            reason = age_reason(candidate, now, limits.min_age);
        }
        if reason.is_none() {
            reason = liveness_reason(candidate, liveness);
        }
        decided.push((candidate.clone(), reason.unwrap_or(ReapReason::Eligible)));
    }

    let (refusal, detail) = run_refusal(liveness, limits, owned, unreferenced);
    let mut eligible: Vec<ReapCandidate> = decided
        .iter()
        .filter(|(_, reason)| *reason == ReapReason::Eligible)
        .map(|(candidate, _)| candidate.clone())
        .collect();
    eligible.sort_by(|a, b| oldest_first(a).cmp(&oldest_first(b)));
    // Ids are unique among eligible candidates: a duplicate is never eligible.
    let chosen: BTreeSet<&str> = eligible
        .iter()
        .take(limits.max_deletes)
        .map(|candidate| candidate.resource_id.as_str())
        .collect();

    let mut decisions = Vec::with_capacity(decided.len());
    for (candidate, reason) in decided {
        if reason != ReapReason::Eligible {
            decisions.push(ReapDecision {
                candidate,
                action: ReapAction::Keep,
                reason,
            });
        } else if let Some(refusal) = refusal {
            decisions.push(ReapDecision {
                candidate,
                action: ReapAction::Keep,
                reason: refusal,
            });
        } else if chosen.contains(candidate.resource_id.as_str()) {
            decisions.push(ReapDecision {
                candidate,
                action: ReapAction::Delete,
                reason,
            });
        } else {
            decisions.push(ReapDecision {
                candidate,
                action: ReapAction::Keep,
                reason: ReapReason::DeleteCapReached,
            });
        }
    }
    Ok(ReapPlan {
        decisions,
        max_deletes: limits.max_deletes,
        refusal,
        refusal_detail: detail,
    })
}

/// Deletes a listed resource; the only effectful operation in this module.
pub type DeleteFn<'a> = dyn FnMut(&ReapCandidate) -> Result<(), SandboxError> + 'a;
pub type AlreadyGonePredicate = dyn Fn(&SandboxError) -> bool;

/// Apply `plan` through `delete` and report what happened to each resource.
///
/// Nothing is deleted unless `apply` is `true`; a dry run reports
/// `would_delete` and never calls `delete`. At most `plan.max_deletes`
/// deletions are attempted (`max_deletes` can lower that, never raise it);
/// failed attempts count, and the rest are reported as `skipped_cap`.
///
/// A `delete` that raises a not-found error with a proven-failed outcome, or
/// an error `is_already_gone` accepts, means the resource is already gone and
/// counts as success. Any other error is recorded as `failed` for that
/// resource and the run continues, so one failure does not strand the rest.
pub fn execute_reap_plan(
    plan: &ReapPlan,
    delete: &mut DeleteFn<'_>,
    apply: bool,
    max_deletes: Option<usize>,
    is_already_gone: Option<&AlreadyGonePredicate>,
) -> ReapResult {
    let mut cap = plan.max_deletes;
    if let Some(limit) = max_deletes {
        cap = cap.min(limit);
    }
    // A plan deserialized or built by hand could carry deletions next to a
    // refusal; a refused run never deletes.
    if plan.refusal.is_some() {
        cap = 0;
    }

    let mut outcomes: Vec<ReapOutcome> = Vec::new();
    for (attempts, candidate) in plan.deletes().into_iter().enumerate() {
        if attempts >= cap {
            outcomes.push(ReapOutcome {
                candidate,
                status: ReapOutcomeStatus::SkippedCap,
                error: None,
            });
        } else if !apply {
            outcomes.push(ReapOutcome {
                candidate,
                status: ReapOutcomeStatus::WouldDelete,
                error: None,
            });
        } else {
            outcomes.push(delete_one(&candidate, delete, is_already_gone));
        }
    }
    ReapResult {
        applied: apply,
        outcomes,
        kept: plan.kept(),
        refusal: plan.refusal,
    }
}

fn delete_one(
    candidate: &ReapCandidate,
    delete: &mut DeleteFn<'_>,
    is_already_gone: Option<&AlreadyGonePredicate>,
) -> ReapOutcome {
    match delete(candidate) {
        Ok(()) => ReapOutcome {
            candidate: candidate.clone(),
            status: ReapOutcomeStatus::Deleted,
            error: None,
        },
        Err(error) if already_gone(&error, is_already_gone) => ReapOutcome {
            candidate: candidate.clone(),
            status: ReapOutcomeStatus::AlreadyGone,
            error: None,
        },
        Err(error) => ReapOutcome {
            candidate: candidate.clone(),
            status: ReapOutcomeStatus::Failed,
            error: Some(error_text(&error)),
        },
    }
}

fn already_gone(error: &SandboxError, is_already_gone: Option<&AlreadyGonePredicate>) -> bool {
    // A not-found whose outcome is unknown does not prove the resource is gone.
    if error.kind == ErrorKind::NotFound && error.outcome == ErrorOutcome::Failed {
        return true;
    }
    match is_already_gone {
        Some(predicate) => predicate(error),
        None => false,
    }
}

fn error_text(error: &SandboxError) -> String {
    let name = match error.kind {
        ErrorKind::NotFound => "SandboxNotFoundError",
        ErrorKind::Creation => "SandboxCreationError",
        ErrorKind::Execution | ErrorKind::CommandFailed => "SandboxExecutionError",
        ErrorKind::Configuration => "SandboxConfigurationError",
        ErrorKind::FeatureNotSupported => "FeatureNotSupportedError",
        _ => "SandboxError",
    };
    let text = if error.message.is_empty() {
        name.to_string()
    } else {
        format!("{name}: {}", error.message)
    };
    text.chars().take(ERROR_TEXT_LIMIT).collect()
}

fn valid_id(value: &str) -> bool {
    !value.trim().is_empty()
}

fn id_set(values: &[String]) -> BTreeSet<String> {
    values
        .iter()
        .filter(|value| valid_id(value))
        .cloned()
        .collect()
}

fn ownership_labels(
    labels: Option<&BTreeMap<String, String>>,
) -> Result<BTreeMap<String, String>, String> {
    let wanted: BTreeMap<String, String> = labels.cloned().unwrap_or_default();
    if wanted
        .iter()
        .any(|(key, value)| key.is_empty() || value.is_empty())
    {
        return Err("required_labels must not contain empty keys or values".into());
    }
    Ok(wanted)
}

fn state_set(states: &[String]) -> BTreeSet<String> {
    states
        .iter()
        .map(|state| state.trim().to_lowercase())
        .collect()
}

/// Sort key: created timestamp (unsorted last), then resource id.
fn oldest_first(candidate: &ReapCandidate) -> (i64, i64, String) {
    match candidate.created_at {
        Some(created) => (0, created.timestamp_micros(), candidate.resource_id.clone()),
        None => (1, 0, candidate.resource_id.clone()),
    }
}

fn identity_reason(
    candidate: &ReapCandidate,
    seen: &BTreeMap<&str, usize>,
    protected: &BTreeSet<String>,
) -> Option<ReapReason> {
    let resource_id = candidate.resource_id.as_str();
    if !valid_id(resource_id) {
        return Some(ReapReason::InvalidId);
    }
    // Two entries for one id cannot both be right about its age and state.
    if seen.get(resource_id).copied().unwrap_or(0) > 1 {
        return Some(ReapReason::DuplicateListing);
    }
    if protected.contains(resource_id) {
        return Some(ReapReason::Protected);
    }
    None
}

fn ownership_reason(
    candidate: &ReapCandidate,
    wanted: &BTreeMap<String, String>,
    is_owned: Option<&OwnershipPredicate>,
) -> Option<ReapReason> {
    let labels = &candidate.labels;
    if wanted
        .iter()
        .any(|(key, value)| labels.get(key) != Some(value))
    {
        return Some(ReapReason::NotOwned);
    }
    // A partial label set is not proof of ownership: a predicate may reason
    // from the absence of a label, and a required label echoed from the query
    // was not read back from the resource.
    if !candidate.labels_complete {
        return Some(ReapReason::OwnershipUnknown);
    }
    let predicate = is_owned?;
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| predicate(candidate))) {
        Ok(true) => None,
        Ok(false) => Some(ReapReason::NotOwned),
        Err(_) => Some(ReapReason::OwnershipUnknown),
    }
}

fn state_reason(
    candidate: &ReapCandidate,
    states: Option<&BTreeSet<String>>,
) -> Option<ReapReason> {
    let states = states?;
    let Some(state) = candidate.state.as_deref() else {
        return Some(ReapReason::StateUnknown);
    };
    if state.trim().is_empty() {
        return Some(ReapReason::StateUnknown);
    }
    if !states.contains(&state.trim().to_lowercase()) {
        return Some(ReapReason::StateNotDeletable);
    }
    None
}

fn age_reason(
    candidate: &ReapCandidate,
    now: DateTime<Utc>,
    min_age: Duration,
) -> Option<ReapReason> {
    // A naive time could be off by a whole UTC offset: not a known age.
    let created = candidate.created_at?;
    let age = now - created;
    // A creation time in the future is younger than any minimum, including zero.
    if age < Duration::zero() || age < min_age {
        return Some(ReapReason::TooYoung);
    }
    None
}

fn liveness_reason(candidate: &ReapCandidate, liveness: &LivenessReport) -> Option<ReapReason> {
    if liveness.failure.is_some() {
        return Some(ReapReason::LivenessSourceFailed);
    }
    match liveness.liveness(&candidate.resource_id) {
        Liveness::InUse => Some(ReapReason::InUse),
        Liveness::NotInUse => None,
        Liveness::Unknown => Some(ReapReason::LivenessUnknown),
    }
}

/// Whole-run guards. A refusal turns every deletion in the plan into a keep.
fn run_refusal(
    liveness: &LivenessReport,
    limits: &ReapLimits,
    owned: usize,
    unreferenced: usize,
) -> (Option<ReapReason>, Option<String>) {
    if let Some(failure) = &liveness.failure {
        return (
            Some(ReapReason::LivenessSourceFailed),
            Some(failure.clone()),
        );
    }
    if !liveness.absent_means_unused {
        return (None, None);
    }
    // Only a set that is too small is dangerous: an empty or truncated
    // reference set marks every listed resource as unused.
    if liveness.in_use.len() < limits.min_references {
        return (
            Some(ReapReason::ReferenceSetTooSmall),
            Some(format!(
                "reference set has {} entries, minimum is {}",
                liveness.in_use.len(),
                limits.min_references
            )),
        );
    }
    if owned > 0 && (unreferenced as f64 / owned as f64) > limits.max_unreferenced_fraction {
        return (
            Some(ReapReason::UnreferencedFractionExceeded),
            Some(format!(
                "{unreferenced} of {owned} owned resources are unreferenced, above the {:.0}% ceiling",
                limits.max_unreferenced_fraction * 100.0
            )),
        );
    }
    (None, None)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn now() -> DateTime<Utc> {
        DateTime::parse_from_rfc3339("2026-01-01T12:00:00Z")
            .unwrap()
            .with_timezone(&Utc)
    }

    fn candidate(id: &str, hours_old: i64) -> ReapCandidate {
        let mut candidate = ReapCandidate::new(id);
        candidate.created_at = Some(now() - Duration::hours(hours_old));
        let mut labels = BTreeMap::new();
        labels.insert("org".to_string(), "org_1".to_string());
        candidate.labels = labels;
        candidate
    }

    fn owned_labels() -> BTreeMap<String, String> {
        let mut labels = BTreeMap::new();
        labels.insert("org".to_string(), "org_1".to_string());
        labels
    }

    #[test]
    fn deletes_only_provably_owned_unused_old_resources() {
        let candidates = vec![candidate("res_1", 2), candidate("res_2", 0)];
        let liveness = LivenessReport::from_facts(&[], &["res_1".to_string(), "res_2".to_string()]);
        let labels = owned_labels();
        let plan = plan_reap(
            &candidates,
            &liveness,
            now(),
            Some(&labels),
            None,
            &[],
            None,
            None,
        )
        .unwrap();
        assert_eq!(plan.deletes().len(), 1);
        assert_eq!(plan.deletes()[0].resource_id, "res_1");
        assert_eq!(plan.counts()["too_young"], 1);
    }

    #[test]
    fn unknown_liveness_keeps_a_resource() {
        let candidates = vec![candidate("res_1", 2)];
        let liveness = LivenessReport::from_facts(&[], &[]);
        let labels = owned_labels();
        let plan = plan_reap(
            &candidates,
            &liveness,
            now(),
            Some(&labels),
            None,
            &[],
            None,
            None,
        )
        .unwrap();
        assert_eq!(plan.counts()["liveness_unknown"], 1);
        assert!(plan.deletes().is_empty());
    }

    #[test]
    fn failed_liveness_refuses_the_whole_run() {
        let candidates = vec![candidate("res_1", 2)];
        let liveness = LivenessReport::failed("boom");
        let labels = owned_labels();
        let plan = plan_reap(
            &candidates,
            &liveness,
            now(),
            Some(&labels),
            None,
            &[],
            None,
            None,
        )
        .unwrap();
        assert_eq!(plan.refusal, Some(ReapReason::LivenessSourceFailed));
        assert!(plan.deletes().is_empty());
        assert_eq!(plan.refusal_detail.as_deref(), Some("boom"));
    }

    #[test]
    fn references_too_small_refuse_the_run() {
        let candidates = vec![candidate("res_1", 2)];
        let liveness = LivenessReport::from_references(&[]);
        let labels = owned_labels();
        let plan = plan_reap(
            &candidates,
            &liveness,
            now(),
            Some(&labels),
            None,
            &[],
            None,
            None,
        )
        .unwrap();
        assert_eq!(plan.refusal, Some(ReapReason::ReferenceSetTooSmall));
    }

    #[test]
    fn ownership_needs_complete_labels() {
        let mut incomplete = candidate("res_1", 2);
        incomplete.labels_complete = false;
        let liveness = LivenessReport::from_facts(&[], &["res_1".to_string()]);
        let labels = owned_labels();
        let plan = plan_reap(
            &[incomplete],
            &liveness,
            now(),
            Some(&labels),
            None,
            &[],
            None,
            None,
        )
        .unwrap();
        assert_eq!(plan.counts()["ownership_unknown"], 1);
    }

    #[test]
    fn duplicates_and_protected_ids_are_kept() {
        let candidates = vec![candidate("res_1", 2), candidate("res_1", 2)];
        let liveness = LivenessReport::from_facts(&[], &["res_1".to_string()]);
        let labels = owned_labels();
        let plan = plan_reap(
            &candidates,
            &liveness,
            now(),
            Some(&labels),
            None,
            &[],
            None,
            None,
        )
        .unwrap();
        assert_eq!(plan.counts()["duplicate_listing"], 2);

        let plan = plan_reap(
            &[candidate("res_1", 2)],
            &liveness,
            now(),
            Some(&labels),
            None,
            &["res_1".to_string()],
            None,
            None,
        )
        .unwrap();
        assert_eq!(plan.counts()["protected"], 1);
    }

    #[test]
    fn delete_cap_keeps_the_newest_eligible() {
        let candidates = vec![
            candidate("old", 5),
            candidate("mid", 3),
            candidate("new", 2),
        ];
        let liveness = LivenessReport::from_facts(
            &[],
            &["old".to_string(), "mid".to_string(), "new".to_string()],
        );
        let labels = owned_labels();
        let limits = ReapLimits {
            max_deletes: 2,
            ..ReapLimits::default()
        };
        let plan = plan_reap(
            &candidates,
            &liveness,
            now(),
            Some(&labels),
            None,
            &[],
            None,
            Some(&limits),
        )
        .unwrap();
        let ids: Vec<String> = plan
            .deletes()
            .iter()
            .map(|candidate| candidate.resource_id.clone())
            .collect();
        assert_eq!(ids, vec!["old".to_string(), "mid".to_string()]);
        assert_eq!(plan.counts()["delete_cap_reached"], 1);
    }

    #[test]
    fn dry_run_never_calls_delete_and_already_gone_counts_as_success() {
        let candidates = vec![candidate("res_1", 2)];
        let liveness = LivenessReport::from_facts(&[], &["res_1".to_string()]);
        let labels = owned_labels();
        let plan = plan_reap(
            &candidates,
            &liveness,
            now(),
            Some(&labels),
            None,
            &[],
            None,
            None,
        )
        .unwrap();

        let mut called = 0;
        let result = execute_reap_plan(
            &plan,
            &mut |_| {
                called += 1;
                Ok(())
            },
            false,
            None,
            None,
        );
        assert_eq!(called, 0);
        assert_eq!(result.counts()["would_delete"], 1);

        let mut delete =
            |_: &ReapCandidate| Err(SandboxError::with_kind(ErrorKind::NotFound, "gone"));
        let result = execute_reap_plan(&plan, &mut delete, true, None, None);
        assert_eq!(result.counts()["already_gone"], 1);
        assert!(result.failed().is_empty());
    }

    #[test]
    fn refusal_blocks_every_deletion() {
        let candidates = vec![candidate("res_1", 2)];
        let liveness = LivenessReport::failed("boom");
        let labels = owned_labels();
        let plan = plan_reap(
            &candidates,
            &liveness,
            now(),
            Some(&labels),
            None,
            &[],
            None,
            None,
        )
        .unwrap();
        let mut called = 0;
        let result = execute_reap_plan(
            &plan,
            &mut |_| {
                called += 1;
                Ok(())
            },
            true,
            None,
            None,
        );
        assert_eq!(called, 0);
        assert!(result.outcomes.is_empty());
        assert_eq!(result.refusal, Some(ReapReason::LivenessSourceFailed));
    }
}
