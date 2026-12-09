//! Lifecycle cost and provider-observation rules shared by every store.
//!
//! A faithful port of `control_plane/accounting.py`: `LifecycleAccounting`
//! decides which evidence is stale, contradictory or a replay, how a sandbox's
//! lifecycle follows it, and how cost is posted to the ledger. The storage
//! primitives are the ones each store supplies (`store.py` for SQLite,
//! `store_postgres.py` for PostgreSQL), each against the transaction handle
//! this module opened, so every backend shares one copy of the billing rules.

use std::collections::BTreeMap;

use async_trait::async_trait;
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use rust_decimal::Decimal;
use sqlx::Row;

use crate::authority::errors::ControlPlaneError;
use crate::control_plane::connections::{Connection, OwnedConnection};
use crate::control_plane::reconciliation::{
    ProviderObservation, isoformat, normalize_observation, provider_timestamp,
};
use crate::control_plane::store::{
    ControlPlaneStore, Result, conflict, db, invalid, new_id, not_found, parse_time,
};

/// `Decimal(<text>)`, failing exactly where Python raises `InvalidOperation`.
fn number(value: &str) -> Result<Decimal> {
    value
        .trim()
        .parse::<Decimal>()
        .map_err(|err| ControlPlaneError::new(500, "invalid_number", format!("{value:?}: {err}")))
}

fn number_or_zero(value: Option<&String>) -> Result<Decimal> {
    match value {
        Some(text) => number(text),
        None => Ok(Decimal::ZERO),
    }
}

/// `(end - start).total_seconds()` as a `Decimal`, never negative.
fn seconds_between(start: &str, end: &str) -> Result<Decimal> {
    let (Some(start), Some(end)) = (parse_time(start), parse_time(end)) else {
        return Ok(Decimal::ZERO);
    };
    Ok(seconds_of(end.signed_duration_since(start)).max(Decimal::ZERO))
}

/// `Decimal(str(duration.total_seconds()))`
fn seconds_of(duration: ChronoDuration) -> Decimal {
    Decimal::from(duration.num_microseconds().unwrap_or(0)) / Decimal::from(1_000_000)
}

#[derive(Debug, Clone)]
pub(crate) struct SandboxRow {
    pub(crate) backend: String,
    pub(crate) status: String,
    pub(crate) provider_resource_id: Option<String>,
    pub(crate) provider_uid: Option<String>,
    pub(crate) resource_hold: bool,
    pub(crate) provider_missing: bool,
    pub(crate) last_provider_observed_at: Option<String>,
    pub(crate) provisioning_at: Option<String>,
    pub(crate) created_at: String,
    pub(crate) hourly_rate_usd: String,
    pub(crate) pricing_source: String,
    pub(crate) failed_at: Option<String>,
    pub(crate) terminated_at: Option<String>,
    pub(crate) destroyed_at: Option<String>,
}

impl SandboxRow {
    fn started_at(&self) -> &str {
        self.provisioning_at.as_deref().unwrap_or(&self.created_at)
    }

    fn is_active(&self) -> bool {
        matches!(self.status.as_str(), "creating" | "running" | "stopping") || self.resource_hold
    }

    fn is_closed(&self) -> bool {
        matches!(self.status.as_str(), "destroyed" | "failed") && !self.resource_hold
    }
}

#[derive(Debug, Clone)]
pub(crate) struct CostRow {
    pub(crate) billable_seconds: String,
    pub(crate) estimated_cost_usd: String,
    pub(crate) provider_reported_cost_usd: Option<String>,
    pub(crate) effective_cost_usd: String,
    pub(crate) customer_cost_usd: String,
    pub(crate) currency: String,
    pub(crate) pricing_source: String,
    pub(crate) cost_state: String,
    pub(crate) updated_at: String,
}

/// One `lifecycle_ledger_entries` row: `(observation_id, provider_delta,
/// customer_delta, cost_state, created_at, billable_seconds_delta)`.
pub(crate) struct LedgerEntry {
    pub(crate) observation_id: String,
    pub(crate) provider_delta_usd: String,
    pub(crate) customer_delta_usd: String,
    pub(crate) cost_state: String,
    pub(crate) created_at: String,
    pub(crate) billable_seconds_delta: String,
}

/// The `lifecycle_costs` row after `sandbox_id` and `organization_id`.
pub(crate) struct CostWrite {
    pub(crate) billable_seconds: String,
    pub(crate) estimated_cost_usd: String,
    pub(crate) provider_reported_cost_usd: Option<String>,
    pub(crate) effective_cost_usd: String,
    pub(crate) customer_cost_usd: String,
    pub(crate) currency: String,
    pub(crate) pricing_source: String,
    pub(crate) cost_state: String,
    pub(crate) updated_at: String,
}

pub(crate) struct CostRequest<'a> {
    pub(crate) organization_id: &'a str,
    pub(crate) sandbox_id: &'a str,
    pub(crate) observation_id: &'a str,
    pub(crate) billable_seconds: Decimal,
    pub(crate) estimated_cost_usd: Decimal,
    pub(crate) provider_reported_cost_usd: Option<Decimal>,
    pub(crate) customer_markup: Decimal,
    pub(crate) currency: &'a str,
    pub(crate) pricing_source: &'a str,
    pub(crate) timestamp: &'a str,
}

/// A connection handle for the other backend is a wiring error, not a request.
fn backend_mismatch(
    error: crate::control_plane::connections::ConnectionMismatch,
) -> ControlPlaneError {
    ControlPlaneError::new(500, "connection_mismatch", error.to_string())
}

#[async_trait]
pub(crate) trait Accounting: Send + Sync {
    // -- storage primitives, one implementation per backend ------------------

    /// Yield a transaction handle, reserving the write lock when `immediate`.
    async fn begin_accounting(&self, immediate: bool) -> Result<OwnedConnection>;

    /// The sandbox row as billing sees it, locked for the transaction.
    async fn sandbox_row(
        &self,
        conn: &mut Connection<'_>,
        organization_id: &str,
        sandbox_id: &str,
    ) -> Result<Option<SandboxRow>>;

    /// `(status, observed_at)` of every stored provider observation.
    async fn provider_observations(
        &self,
        conn: &mut Connection<'_>,
        sandbox_id: &str,
    ) -> Result<Vec<(String, String)>>;

    /// Whether a provider or lifecycle observation has this identity.
    async fn observation_identity_used(
        &self,
        conn: &mut Connection<'_>,
        sandbox_id: &str,
        observation_id: &str,
    ) -> Result<bool>;

    /// Insert one observation; `false` when its identity is taken.
    #[allow(clippy::type_complexity)]
    async fn insert_provider_observation(
        &self,
        conn: &mut Connection<'_>,
        values: (
            &str,
            &str,
            &str,
            Option<&str>,
            &str,
            &str,
            Option<&str>,
            &str,
            bool,
        ),
    ) -> Result<bool>;

    /// Move the watermark and lifecycle; return the rows changed.
    #[allow(clippy::too_many_arguments)]
    async fn update_observed_lifecycle(
        &self,
        conn: &mut Connection<'_>,
        organization_id: &str,
        sandbox_id: &str,
        observed_at: &str,
        missing: bool,
        normalized: Option<&str>,
        observed_state: Option<&str>,
        provider_uid: Option<&str>,
    ) -> Result<i64>;

    /// Tombstone the attachment in this transaction.
    async fn invalidate_attachment(
        &self,
        conn: &mut Connection<'_>,
        sandbox_id: &str,
    ) -> Result<()>;

    /// The `lifecycle_costs` row for a sandbox, if it has one.
    async fn lifecycle_cost_row(
        &self,
        conn: &mut Connection<'_>,
        organization_id: &str,
        sandbox_id: &str,
    ) -> Result<Option<CostRow>>;

    /// Reserve a cost observation identity; `false` when it is taken.
    async fn claim_lifecycle_observation(
        &self,
        conn: &mut Connection<'_>,
        sandbox_id: &str,
        observation_id: &str,
    ) -> Result<bool>;

    /// Post ledger entries, upsert the cost row, stamp the sandbox.
    async fn write_lifecycle_cost(
        &self,
        conn: &mut Connection<'_>,
        organization_id: &str,
        sandbox_id: &str,
        entries: &[LedgerEntry],
        cost: &CostWrite,
    ) -> Result<()>;

    // -- shared rules -------------------------------------------------------

    /// Persist provider evidence without touching lifecycle or billing.
    #[allow(clippy::too_many_arguments)]
    async fn record_provider_observation(
        &self,
        organization_id: &str,
        sandbox_id: &str,
        observation_id: &str,
        provider_resource_id: Option<&str>,
        status: &str,
        observed_at: &str,
        provider_cost_usd: Option<&str>,
        currency: &str,
        missing: bool,
    ) -> Result<bool> {
        let mut owned = self.begin_accounting(false).await?;
        let mut conn = owned.handle();
        let joined = self
            .insert_owned_observation(
                &mut conn,
                organization_id,
                sandbox_id,
                observation_id,
                provider_resource_id,
                status,
                observed_at,
                provider_cost_usd,
                currency,
                missing,
            )
            .await;
        match joined {
            Ok(value) => {
                owned.commit().await.map_err(db)?;
                Ok(value)
            }
            Err(err) => {
                let _ = owned.rollback().await;
                Err(err)
            }
        }
    }

    /// The body of [`Self::record_provider_observation`] inside a caller's
    /// transaction, i.e. the reference's `_connection` join.
    #[allow(clippy::too_many_arguments)]
    async fn insert_owned_observation(
        &self,
        conn: &mut Connection<'_>,
        organization_id: &str,
        sandbox_id: &str,
        observation_id: &str,
        provider_resource_id: Option<&str>,
        status: &str,
        observed_at: &str,
        provider_cost_usd: Option<&str>,
        currency: &str,
        missing: bool,
    ) -> Result<bool> {
        let owner = self.sandbox_row(conn, organization_id, sandbox_id).await?;
        let Some(owner) = owner else {
            return Ok(false);
        };
        if owner.provider_resource_id.as_deref() != provider_resource_id {
            return Ok(false);
        }
        self.insert_provider_observation(
            conn,
            (
                organization_id,
                sandbox_id,
                observation_id,
                provider_resource_id,
                status,
                observed_at,
                provider_cost_usd,
                currency,
                missing,
            ),
        )
        .await
    }

    /// Atomically fence identity/order, persist evidence, and meter its window.
    ///
    /// `false` means no lifecycle/cost update: stale evidence, reused identity
    /// (including exact replay), or a terminal record. Later terminal evidence
    /// is retained for investigation but never revives capacity or billing.
    /// `diagnostics` reports equal-time lifecycle contradictions as unknown even
    /// when immutable identity replay prevents another insert.
    #[allow(clippy::too_many_arguments)]
    async fn reconcile_provider_observation(
        &self,
        organization_id: &str,
        sandbox_id: &str,
        backend: &str,
        observation: &ProviderObservation,
        customer_markup: Decimal,
        now: Option<DateTime<Utc>>,
        diagnostics: &mut BTreeMap<String, bool>,
    ) -> Result<bool> {
        let mut owned = self.begin_accounting(true).await?;
        let mut conn = owned.handle();
        let joined = self
            .reconcile_observation_joined(
                &mut conn,
                organization_id,
                sandbox_id,
                backend,
                observation,
                customer_markup,
                now,
                diagnostics,
            )
            .await;
        match joined {
            Ok(value) => {
                owned.commit().await.map_err(db)?;
                Ok(value)
            }
            Err(err) => {
                let _ = owned.rollback().await;
                Err(err)
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn reconcile_observation_joined(
        &self,
        conn: &mut Connection<'_>,
        organization_id: &str,
        sandbox_id: &str,
        backend: &str,
        observation: &ProviderObservation,
        customer_markup: Decimal,
        now: Option<DateTime<Utc>>,
        diagnostics: &mut BTreeMap<String, bool>,
    ) -> Result<bool> {
        let Some(observation) = normalize_observation(observation, now.unwrap_or_else(Utc::now))
        else {
            return Ok(false);
        };
        let status = observation.status.clone();
        let Some(current) = self.sandbox_row(conn, organization_id, sandbox_id).await? else {
            return Ok(false);
        };
        let uid_mismatch = current.provider_uid.is_some()
            && observation.provider_uid.is_some()
            && current.provider_uid != observation.provider_uid;
        if current.backend != backend
            || current.provider_resource_id != Some(observation.provider_resource_id.clone())
            || uid_mismatch
            || !observation.matches(organization_id, backend)
        {
            return Ok(false);
        }
        // Compare against committed evidence, not just this listing. A terminal
        // snapshot cannot win a tie against a prior live snapshot from another
        // run. In the opposite order retain the closed state, but surface the
        // contradiction without posting any hidden charges.
        let live = ["running", "provisioning", "stopping"];
        let terminal = ["terminated", "failed", "missing"];
        let opposing: &[&str] = if live.contains(&status.as_str()) {
            &terminal
        } else if terminal.contains(&status.as_str()) {
            &live
        } else {
            &[]
        };
        let observed_stamp = provider_timestamp(&observation.observed_at);
        let mut contradiction = false;
        for (stored_status, stored_at) in self.provider_observations(conn, sandbox_id).await? {
            if opposing.contains(&stored_status.as_str())
                && provider_timestamp(&stored_at) == observed_stamp
            {
                contradiction = true;
                break;
            }
        }
        if contradiction {
            diagnostics.insert("unknown".into(), true);
        }
        // Reserve one immutable identity for the entire atomic observation.
        // Check BEFORE touching lifecycle/watermarks. Exact replay is a no-op;
        // a different payload under the same identity is rejected too.
        if self
            .observation_identity_used(conn, sandbox_id, &observation.observation_id)
            .await?
        {
            return Ok(false);
        }
        let missing = status == "missing";
        let observed_cost = observation.provider_cost_usd.as_deref();
        let currency = observation.currency.as_str();
        if contradiction {
            let recorded = self
                .insert_owned_observation(
                    conn,
                    organization_id,
                    sandbox_id,
                    &observation.observation_id,
                    Some(&observation.provider_resource_id),
                    &status,
                    &observation.observed_at,
                    observed_cost,
                    currency,
                    missing,
                )
                .await?;
            if !recorded {
                return Err(conflict("provider observation identity conflict"));
            }
            return Ok(false);
        }
        if current.is_closed() {
            let watermark = provider_timestamp(
                current
                    .last_provider_observed_at
                    .as_deref()
                    .unwrap_or(current.started_at()),
            );
            if let (Some(watermark), Some(observed)) =
                (watermark, parse_time(&observation.observed_at))
            {
                if observed >= watermark {
                    // Authoritative absence is irreversible here. Contradictory
                    // later positives need operator investigation, not blind
                    // resurrection or a second billable lifetime.
                    let _ = self
                        .insert_owned_observation(
                            conn,
                            organization_id,
                            sandbox_id,
                            &observation.observation_id,
                            Some(&observation.provider_resource_id),
                            &status,
                            &observation.observed_at,
                            observed_cost,
                            currency,
                            missing,
                        )
                        .await?;
                }
            }
            return Ok(false);
        }
        if !self
            .apply_observation_joined(
                conn,
                organization_id,
                sandbox_id,
                &status,
                &observation.observed_at,
                missing,
                observation.provider_uid.as_deref(),
            )
            .await?
        {
            return Ok(false);
        }
        let recorded = self
            .insert_owned_observation(
                conn,
                organization_id,
                sandbox_id,
                &observation.observation_id,
                Some(&observation.provider_resource_id),
                &status,
                &observation.observed_at,
                if status != "unknown" {
                    observed_cost
                } else {
                    None
                },
                currency,
                missing,
            )
            .await?;
        if !recorded {
            // Unexpected uniqueness/identity failures roll back lifecycle state
            // too; never commit a watermark without its evidence.
            return Err(conflict("provider observation identity conflict"));
        }
        if status == "unknown" {
            return Ok(true);
        }
        let seconds = seconds_between(current.started_at(), &observation.observed_at)?;
        let rate = number(&current.hourly_rate_usd)?;
        if rate != Decimal::ZERO || observation.provider_cost_usd.is_some() {
            let reported = match observation.provider_cost_usd.as_deref() {
                Some(value) => Some(number(value)?),
                None => None,
            };
            let pricing_source = if observation.provider_cost_usd.is_some() {
                "provider"
            } else {
                current.pricing_source.as_str()
            };
            self.record_lifecycle_cost_joined(
                conn,
                CostRequest {
                    organization_id,
                    sandbox_id,
                    observation_id: &observation.observation_id,
                    billable_seconds: seconds,
                    estimated_cost_usd: seconds * rate / Decimal::from(3600),
                    provider_reported_cost_usd: reported,
                    customer_markup,
                    currency,
                    pricing_source,
                    timestamp: &observation.observed_at,
                },
            )
            .await?;
        }
        Ok(true)
    }

    /// Move a sandbox's lifecycle to follow one provider observation.
    async fn apply_provider_observation(
        &self,
        organization_id: &str,
        sandbox_id: &str,
        status: &str,
        observed_at: &str,
        missing: bool,
        provider_uid: Option<&str>,
    ) -> Result<bool> {
        let mut owned = self.begin_accounting(true).await?;
        let mut conn = owned.handle();
        let joined = self
            .apply_observation_joined(
                &mut conn,
                organization_id,
                sandbox_id,
                status,
                observed_at,
                missing,
                provider_uid,
            )
            .await;
        match joined {
            Ok(value) => {
                owned.commit().await.map_err(db)?;
                Ok(value)
            }
            Err(err) => {
                let _ = owned.rollback().await;
                Err(err)
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn apply_observation_joined(
        &self,
        conn: &mut Connection<'_>,
        organization_id: &str,
        sandbox_id: &str,
        status: &str,
        observed_at: &str,
        missing: bool,
        provider_uid: Option<&str>,
    ) -> Result<bool> {
        let lifecycle_status = status.to_lowercase();
        let lifecycle_status = lifecycle_status.trim();
        let mut normalized: Option<&str> = match lifecycle_status {
            "running" => Some("running"),
            "provisioning" => Some("creating"),
            "stopping" => Some("stopping"),
            "terminated" => Some("destroyed"),
            "failed" => Some("failed"),
            _ => None,
        };
        if missing {
            normalized = Some("failed");
        }
        if normalized.is_none() && lifecycle_status != "unknown" {
            return Err(invalid(format!(
                "unsupported provider lifecycle status: {status}"
            )));
        }
        let Some(current) = self.sandbox_row(conn, organization_id, sandbox_id).await? else {
            return Err(not_found("sandbox not found"));
        };
        let observed = provider_timestamp(observed_at);
        let watermark = provider_timestamp(
            current
                .last_provider_observed_at
                .as_deref()
                .unwrap_or(current.started_at()),
        );
        let (Some(observed), Some(watermark)) = (observed, watermark) else {
            return Ok(false);
        };
        if observed < watermark {
            return Ok(false);
        }
        // A same-time positive is safer than any terminal evidence, not only
        // direct absence. This guard also protects direct store callers.
        if normalized.is_some_and(|value| matches!(value, "destroyed" | "failed"))
            && observed == watermark
            && current.is_active()
            && !current.provider_missing
        {
            return Ok(false);
        }
        if current.is_closed() {
            return Ok(false);
        }
        if lifecycle_status == "unknown" {
            // Local lookup attempts are not provider evidence. Persist the
            // attempt separately, without poisoning the provider watermark.
            return Ok(true);
        }
        // Positive evidence may extend accounting, never restore an executable
        // failed handle or clear its uncertainty hold.
        let mut normalized = normalized.map(String::from);
        if current.resource_hold
            && normalized
                .as_deref()
                .is_some_and(|value| matches!(value, "running" | "creating" | "stopping"))
        {
            normalized = Some(current.status.clone());
            if normalized.as_deref() == Some("failed") {
                normalized = None;
            }
        }
        let changed = self
            .update_observed_lifecycle(
                conn,
                organization_id,
                sandbox_id,
                observed_at,
                missing,
                normalized.as_deref(),
                Some(if missing { "missing" } else { lifecycle_status }),
                provider_uid,
            )
            .await?;
        if changed != 1 {
            return Err(not_found("sandbox not found"));
        }
        if normalized
            .as_deref()
            .is_some_and(|value| matches!(value, "stopping" | "destroyed" | "failed"))
        {
            self.invalidate_attachment(conn, sandbox_id).await?;
        }
        Ok(true)
    }

    /// Post one lifecycle cost observation to the ledger.
    #[allow(clippy::too_many_arguments)]
    async fn record_lifecycle_cost(
        &self,
        organization_id: &str,
        sandbox_id: &str,
        observation_id: &str,
        billable_seconds: Decimal,
        estimated_cost_usd: Decimal,
        provider_reported_cost_usd: Option<Decimal>,
        customer_markup: Decimal,
        currency: &str,
        pricing_source: &str,
        timestamp: &str,
    ) -> Result<bool> {
        let mut owned = self.begin_accounting(true).await?;
        let mut conn = owned.handle();
        let joined = self
            .record_lifecycle_cost_joined(
                &mut conn,
                CostRequest {
                    organization_id,
                    sandbox_id,
                    observation_id,
                    billable_seconds,
                    estimated_cost_usd,
                    provider_reported_cost_usd,
                    customer_markup,
                    currency,
                    pricing_source,
                    timestamp,
                },
            )
            .await;
        match joined {
            Ok(value) => {
                owned.commit().await.map_err(db)?;
                Ok(value)
            }
            Err(err) => {
                let _ = owned.rollback().await;
                Err(err)
            }
        }
    }

    async fn record_lifecycle_cost_joined(
        &self,
        conn: &mut Connection<'_>,
        request: CostRequest<'_>,
    ) -> Result<bool> {
        let CostRequest {
            organization_id,
            sandbox_id,
            observation_id,
            mut billable_seconds,
            mut estimated_cost_usd,
            mut provider_reported_cost_usd,
            customer_markup,
            currency: request_currency,
            pricing_source: request_pricing_source,
            timestamp,
        } = request;
        let mut currency = request_currency.to_string();
        let mut pricing_source = request_pricing_source.to_string();
        let Some(owner) = self.sandbox_row(conn, organization_id, sandbox_id).await? else {
            return Err(not_found("sandbox not found"));
        };
        // The caller may have read an active row before another connection
        // closed it. Fence elapsed time AND the estimated provider tail under
        // the billing write lock; finalization must still fill the closed
        // window, and a real provider adjustment may still increase cost.
        let mut timestamp = timestamp.to_string();
        if owner.is_closed() {
            let closed_at = if owner.status == "failed" {
                owner.failed_at.clone()
            } else {
                owner
                    .terminated_at
                    .clone()
                    .or_else(|| owner.destroyed_at.clone())
            };
            if let Some(closed_at) = closed_at {
                if let (Some(given), Some(closed)) =
                    (parse_time(&timestamp), parse_time(&closed_at))
                {
                    let end = given.min(closed);
                    timestamp = isoformat(end);
                    billable_seconds = seconds_between(owner.started_at(), &timestamp)?;
                    estimated_cost_usd =
                        billable_seconds * number(&owner.hourly_rate_usd)? / Decimal::from(3600);
                }
            }
        }
        let existing = self
            .lifecycle_cost_row(conn, organization_id, sandbox_id)
            .await?;
        let mut cost_updated_at = timestamp.clone();
        if let Some(existing) = &existing {
            if let (Some(given), Some(stored)) =
                (parse_time(&timestamp), parse_time(&existing.updated_at))
            {
                if given < stored {
                    if provider_reported_cost_usd.is_none() {
                        return Ok(false);
                    }
                    // Local estimates may already extend beyond a delayed
                    // provider total. Replace its covered window, retaining the
                    // live tail.
                    cost_updated_at = existing.updated_at.clone();
                }
            }
        }
        let reported_tail = match (&existing, provider_reported_cost_usd) {
            (Some(existing), Some(_)) => {
                (number(&existing.estimated_cost_usd)? - estimated_cost_usd).max(Decimal::ZERO)
            }
            _ => Decimal::ZERO,
        };
        let old_seconds = match &existing {
            Some(existing) => number(&existing.billable_seconds)?,
            None => Decimal::ZERO,
        };
        let old_effective = match &existing {
            Some(existing) => number(&existing.effective_cost_usd)?,
            None => Decimal::ZERO,
        };
        let old_customer = match &existing {
            Some(existing) => number(&existing.customer_cost_usd)?,
            None => Decimal::ZERO,
        };
        if existing.is_some()
            && provider_reported_cost_usd.is_none()
            && billable_seconds <= old_seconds
        {
            return Ok(false);
        }
        billable_seconds = billable_seconds.max(old_seconds);
        estimated_cost_usd = match &existing {
            Some(existing) => estimated_cost_usd.max(number(&existing.estimated_cost_usd)?),
            None => estimated_cost_usd,
        };
        let mut estimated_tail = provider_reported_cost_usd.is_none();
        let state: String;
        let effective: Decimal;
        let customer: Decimal;
        if estimated_tail
            && existing.as_ref().is_some_and(|value| {
                matches!(
                    value.cost_state.as_str(),
                    "provider_reported" | "reconciled"
                )
            })
        {
            let existing = existing.as_ref().expect("checked above");
            provider_reported_cost_usd = Some(number_or_zero(
                existing.provider_reported_cost_usd.as_ref(),
            )?);
            // A provider total covers only its observed billable window. Keep
            // that baseline and estimate the subsequent live tail; the next
            // cumulative provider total replaces both atomically.
            let tail = estimated_cost_usd - number(&existing.estimated_cost_usd)?;
            effective = old_effective + tail;
            customer = old_customer + tail * customer_markup;
            currency = existing.currency.clone();
            pricing_source = existing.pricing_source.clone();
            state = existing.cost_state.clone();
        } else {
            estimated_tail = false;
            state = if provider_reported_cost_usd.is_some() {
                "reconciled".into()
            } else {
                "estimated".into()
            };
            // Cumulative billing is not a refund protocol. Compare the new total
            // PLUS the already accrued uncovered tail with the entire old
            // effective total, not old total plus tail (double billing). A
            // lower/equal-time report must never reduce posted charges;
            // legitimate refunds require a separate explicit adjustment.
            effective = old_effective.max(match provider_reported_cost_usd {
                Some(reported) => reported + reported_tail,
                None => estimated_cost_usd,
            });
            customer = old_customer.max(effective * customer_markup);
        }
        if !self
            .claim_lifecycle_observation(conn, sandbox_id, observation_id)
            .await?
        {
            return Ok(false);
        }
        let seconds_delta = billable_seconds - old_seconds;
        let provider_delta = effective - old_effective;
        let customer_delta = customer - old_customer;
        let mut entries: Vec<LedgerEntry> = Vec::new();
        let mut allocated_provider = Decimal::ZERO;
        let mut allocated_customer = Decimal::ZERO;
        if seconds_delta > Decimal::ZERO {
            let Some(interval_end) = parse_time(&timestamp) else {
                return Err(invalid("timestamp must be an ISO-8601 instant"));
            };
            let micros = (seconds_delta * Decimal::from(1_000_000))
                .trunc()
                .try_into()
                .unwrap_or(0);
            let mut cursor = interval_end - ChronoDuration::microseconds(micros);
            let mut index = 0_u32;
            while cursor < interval_end {
                let midnight = cursor
                    .date_naive()
                    .and_hms_opt(0, 0, 0)
                    .map(|value| DateTime::<Utc>::from_naive_utc_and_offset(value, Utc))
                    .unwrap_or(cursor)
                    + ChronoDuration::days(1);
                let segment_end = midnight.min(interval_end);
                let segment_seconds = seconds_of(segment_end - cursor);
                let (segment_provider, segment_customer) = if estimated_tail {
                    (
                        provider_delta * segment_seconds / seconds_delta,
                        customer_delta * segment_seconds / seconds_delta,
                    )
                } else {
                    (Decimal::ZERO, Decimal::ZERO)
                };
                allocated_provider += segment_provider;
                allocated_customer += segment_customer;
                entries.push(LedgerEntry {
                    observation_id: format!("{observation_id}:time:{index}"),
                    provider_delta_usd: segment_provider.to_string(),
                    customer_delta_usd: segment_customer.to_string(),
                    cost_state: state.clone(),
                    created_at: isoformat(cursor),
                    billable_seconds_delta: segment_seconds.to_string(),
                });
                cursor = segment_end;
                index += 1;
            }
        }
        let remaining_provider = provider_delta - allocated_provider;
        let remaining_customer = customer_delta - allocated_customer;
        if remaining_provider != Decimal::ZERO
            || remaining_customer != Decimal::ZERO
            || entries.is_empty()
        {
            entries.push(LedgerEntry {
                observation_id: format!("{observation_id}:adjustment"),
                provider_delta_usd: remaining_provider.to_string(),
                customer_delta_usd: remaining_customer.to_string(),
                cost_state: state.clone(),
                created_at: timestamp.clone(),
                billable_seconds_delta: "0".into(),
            });
        }
        let write = CostWrite {
            billable_seconds: billable_seconds.to_string(),
            estimated_cost_usd: estimated_cost_usd.to_string(),
            provider_reported_cost_usd: provider_reported_cost_usd.map(|value| value.to_string()),
            effective_cost_usd: effective.to_string(),
            customer_cost_usd: customer.to_string(),
            currency: currency.to_string(),
            pricing_source: pricing_source.to_string(),
            cost_state: state.clone(),
            updated_at: cost_updated_at,
        };
        self.write_lifecycle_cost(conn, organization_id, sandbox_id, &entries, &write)
            .await?;
        Ok(true)
    }
}

#[async_trait]
impl Accounting for ControlPlaneStore {
    /// Acquire a connection and open the accounting transaction on it.
    async fn begin_accounting(&self, immediate: bool) -> Result<OwnedConnection> {
        let mut owned = OwnedConnection::sqlite(self.pool.acquire().await.map_err(db)?);
        if immediate {
            owned.begin_immediate().await.map_err(db)?;
        } else {
            owned.begin().await.map_err(db)?;
        }
        Ok(owned)
    }

    // -- storage primitives -------------------------------------------------

    async fn sandbox_row(
        &self,
        conn: &mut Connection<'_>,
        organization_id: &str,
        sandbox_id: &str,
    ) -> Result<Option<SandboxRow>> {
        let conn = conn.reborrow().into_sqlite().map_err(backend_mismatch)?;
        let row = sqlx::query("SELECT * FROM sandboxes WHERE id = ? AND organization_id = ?")
            .bind(sandbox_id)
            .bind(organization_id)
            .fetch_optional(conn)
            .await
            .map_err(db)?;
        Ok(row.map(|row| SandboxRow {
            backend: row.get("backend"),
            status: row.get("status"),
            provider_resource_id: row.get("provider_resource_id"),
            provider_uid: row.get("provider_uid"),
            resource_hold: row.get::<Option<i64>, _>("resource_hold").unwrap_or(0) != 0,
            provider_missing: row.get::<Option<i64>, _>("provider_missing").unwrap_or(0) != 0,
            last_provider_observed_at: row.get("last_provider_observed_at"),
            provisioning_at: row.get("provisioning_at"),
            created_at: row.get("created_at"),
            hourly_rate_usd: row.get("hourly_rate_usd"),
            pricing_source: row.get("pricing_source"),
            failed_at: row.get("failed_at"),
            terminated_at: row.get("terminated_at"),
            destroyed_at: row.get("destroyed_at"),
        }))
    }

    /// `(status, observed_at)` of every stored provider observation.
    async fn provider_observations(
        &self,
        conn: &mut Connection<'_>,
        sandbox_id: &str,
    ) -> Result<Vec<(String, String)>> {
        let conn = conn.reborrow().into_sqlite().map_err(backend_mismatch)?;
        let rows = sqlx::query(
            "SELECT status, observed_at FROM provider_observations WHERE sandbox_id = ?",
        )
        .bind(sandbox_id)
        .fetch_all(conn)
        .await
        .map_err(db)?;
        Ok(rows
            .iter()
            .map(|row| {
                (
                    row.get::<String, _>("status"),
                    row.get::<String, _>("observed_at"),
                )
            })
            .collect())
    }

    /// Whether a provider or lifecycle observation has this identity.
    async fn observation_identity_used(
        &self,
        conn: &mut Connection<'_>,
        sandbox_id: &str,
        observation_id: &str,
    ) -> Result<bool> {
        let conn = conn.reborrow().into_sqlite().map_err(backend_mismatch)?;
        let provider = sqlx::query(
            "SELECT 1 FROM provider_observations WHERE sandbox_id = ? AND observation_id = ?",
        )
        .bind(sandbox_id)
        .bind(observation_id)
        .fetch_optional(&mut *conn)
        .await
        .map_err(db)?;
        if provider.is_some() {
            return Ok(true);
        }
        let lifecycle = sqlx::query(
            "SELECT 1 FROM lifecycle_observations WHERE sandbox_id = ? AND observation_id = ?",
        )
        .bind(sandbox_id)
        .bind(observation_id)
        .fetch_optional(conn)
        .await
        .map_err(db)?;
        Ok(lifecycle.is_some())
    }

    /// Insert one observation; `false` when its identity is taken.
    #[allow(clippy::type_complexity)]
    async fn insert_provider_observation(
        &self,
        conn: &mut Connection<'_>,
        values: (
            &str,
            &str,
            &str,
            Option<&str>,
            &str,
            &str,
            Option<&str>,
            &str,
            bool,
        ),
    ) -> Result<bool> {
        let conn = conn.reborrow().into_sqlite().map_err(backend_mismatch)?;
        let (
            organization_id,
            sandbox_id,
            observation_id,
            provider_resource_id,
            status,
            observed_at,
            provider_cost_usd,
            currency,
            missing,
        ) = values;
        let id = new_id("obs");
        let inserted = sqlx::query(
            "INSERT INTO provider_observations(
               id, organization_id, sandbox_id, observation_id,
               provider_resource_id, status, observed_at,
               provider_cost_usd, currency, missing
               ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(id)
        .bind(organization_id)
        .bind(sandbox_id)
        .bind(observation_id)
        .bind(provider_resource_id)
        .bind(status)
        .bind(observed_at)
        .bind(provider_cost_usd)
        .bind(currency)
        .bind(i64::from(missing))
        .execute(conn)
        .await;
        match inserted {
            Ok(_) => Ok(true),
            Err(sqlx::Error::Database(err)) if err.is_unique_violation() => Ok(false),
            Err(err) => Err(db(err)),
        }
    }

    /// Move the watermark and lifecycle; return the rows changed.
    #[allow(clippy::too_many_arguments)]
    async fn update_observed_lifecycle(
        &self,
        conn: &mut Connection<'_>,
        organization_id: &str,
        sandbox_id: &str,
        observed_at: &str,
        missing: bool,
        normalized: Option<&str>,
        observed_state: Option<&str>,
        provider_uid: Option<&str>,
    ) -> Result<i64> {
        let conn = conn.reborrow().into_sqlite().map_err(backend_mismatch)?;
        let result = sqlx::query(
            "UPDATE sandboxes SET last_provider_observed_at=?,
               provider_missing=?, status=COALESCE(?, status),
               observed_state=COALESCE(?, observed_state),
               provider_uid=COALESCE(provider_uid, ?),
               resource_hold=CASE WHEN ? IN ('destroyed', 'failed') THEN 0 ELSE resource_hold END,
               provisioning_at=CASE WHEN ? = 'creating' THEN COALESCE(provisioning_at, ?) ELSE provisioning_at END,
               running_at=CASE WHEN ? = 'running' THEN COALESCE(running_at, ?) ELSE running_at END,
               stopping_at=CASE WHEN ? = 'stopping' THEN COALESCE(stopping_at, ?) ELSE stopping_at END,
               failed_at=CASE WHEN ? = 'failed' THEN ? ELSE failed_at END,
               terminated_at=CASE WHEN ? = 'destroyed' THEN ? ELSE terminated_at END,
               version=version+1
               WHERE id=? AND organization_id=?",
        )
        .bind(observed_at)
        .bind(i64::from(missing))
        .bind(normalized)
        .bind(observed_state)
        .bind(provider_uid)
        .bind(normalized)
        .bind(normalized)
        .bind(observed_at)
        .bind(normalized)
        .bind(observed_at)
        .bind(normalized)
        .bind(observed_at)
        .bind(normalized)
        .bind(observed_at)
        .bind(normalized)
        .bind(observed_at)
        .bind(sandbox_id)
        .bind(organization_id)
        .execute(conn)
        .await
        .map_err(db)?;
        Ok(result.rows_affected() as i64)
    }

    async fn lifecycle_cost_row(
        &self,
        conn: &mut Connection<'_>,
        organization_id: &str,
        sandbox_id: &str,
    ) -> Result<Option<CostRow>> {
        let conn = conn.reborrow().into_sqlite().map_err(backend_mismatch)?;
        let row = sqlx::query(
            "SELECT billable_seconds, estimated_cost_usd,
                   provider_reported_cost_usd, effective_cost_usd,
                   customer_cost_usd, currency, pricing_source, cost_state,
                   updated_at
            FROM lifecycle_costs WHERE sandbox_id = ? AND organization_id = ?",
        )
        .bind(sandbox_id)
        .bind(organization_id)
        .fetch_optional(conn)
        .await
        .map_err(db)?;
        Ok(row.map(|row| CostRow {
            billable_seconds: row.get("billable_seconds"),
            estimated_cost_usd: row.get("estimated_cost_usd"),
            provider_reported_cost_usd: row.get("provider_reported_cost_usd"),
            effective_cost_usd: row.get("effective_cost_usd"),
            customer_cost_usd: row.get("customer_cost_usd"),
            currency: row.get("currency"),
            pricing_source: row.get("pricing_source"),
            cost_state: row.get("cost_state"),
            updated_at: row.get("updated_at"),
        }))
    }

    /// Reserve a cost observation identity; `false` when it is taken.
    async fn claim_lifecycle_observation(
        &self,
        conn: &mut Connection<'_>,
        sandbox_id: &str,
        observation_id: &str,
    ) -> Result<bool> {
        let conn = conn.reborrow().into_sqlite().map_err(backend_mismatch)?;
        let inserted = sqlx::query("INSERT INTO lifecycle_observations VALUES (?, ?)")
            .bind(sandbox_id)
            .bind(observation_id)
            .execute(conn)
            .await;
        match inserted {
            Ok(_) => Ok(true),
            Err(sqlx::Error::Database(err)) if err.is_unique_violation() => Ok(false),
            Err(err) => Err(db(err)),
        }
    }

    /// Post ledger entries, upsert the cost row, stamp the sandbox.
    async fn write_lifecycle_cost(
        &self,
        conn: &mut Connection<'_>,
        organization_id: &str,
        sandbox_id: &str,
        entries: &[LedgerEntry],
        cost: &CostWrite,
    ) -> Result<()> {
        let conn = conn.reborrow().into_sqlite().map_err(backend_mismatch)?;
        for entry in entries {
            let id = new_id("lcl");
            sqlx::query(
                "INSERT INTO lifecycle_ledger_entries(
                    id, organization_id, sandbox_id, observation_id,
                    provider_delta_usd, customer_delta_usd, cost_state,
                    created_at, billable_seconds_delta
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            )
            .bind(id)
            .bind(organization_id)
            .bind(sandbox_id)
            .bind(&entry.observation_id)
            .bind(&entry.provider_delta_usd)
            .bind(&entry.customer_delta_usd)
            .bind(&entry.cost_state)
            .bind(&entry.created_at)
            .bind(&entry.billable_seconds_delta)
            .execute(&mut *conn)
            .await
            .map_err(db)?;
        }
        sqlx::query(
            "INSERT INTO lifecycle_costs VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(sandbox_id) DO UPDATE SET
                billable_seconds=excluded.billable_seconds,
                estimated_cost_usd=excluded.estimated_cost_usd,
                provider_reported_cost_usd=excluded.provider_reported_cost_usd,
                effective_cost_usd=excluded.effective_cost_usd,
                customer_cost_usd=excluded.customer_cost_usd,
                currency=excluded.currency, pricing_source=excluded.pricing_source,
                cost_state=excluded.cost_state, updated_at=excluded.updated_at",
        )
        .bind(sandbox_id)
        .bind(organization_id)
        .bind(&cost.billable_seconds)
        .bind(&cost.estimated_cost_usd)
        .bind(&cost.provider_reported_cost_usd)
        .bind(&cost.effective_cost_usd)
        .bind(&cost.customer_cost_usd)
        .bind(&cost.currency)
        .bind(&cost.pricing_source)
        .bind(&cost.cost_state)
        .bind(&cost.updated_at)
        .execute(&mut *conn)
        .await
        .map_err(db)?;
        sqlx::query(
            "UPDATE sandboxes SET cost_state = ?, currency = ?,
               pricing_source = ? WHERE id = ?",
        )
        .bind(&cost.cost_state)
        .bind(&cost.currency)
        .bind(&cost.pricing_source)
        .bind(sandbox_id)
        .execute(&mut *conn)
        .await
        .map_err(db)?;
        Ok(())
    }

    async fn invalidate_attachment(
        &self,
        conn: &mut Connection<'_>,
        sandbox_id: &str,
    ) -> Result<()> {
        let conn = conn.reborrow().into_sqlite().map_err(backend_mismatch)?;
        self.invalidate_attachment_conn(conn, sandbox_id).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::control_plane::reconciliation::ProviderObservation;
    use serde_json::json;

    async fn store() -> (ControlPlaneStore, String) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("accounting.sqlite");
        std::mem::forget(dir);
        let pool = sqlx::sqlite::SqlitePoolOptions::new()
            .max_connections(4)
            .connect_with(
                sqlx::sqlite::SqliteConnectOptions::new()
                    .filename(&path)
                    .create_if_missing(true),
            )
            .await
            .unwrap();
        let store = ControlPlaneStore::with_pepper(pool, "pepper");
        store.migrate().await.unwrap();
        let organization = store
            .create_organization("Acme")
            .await
            .unwrap()
            .get("id")
            .and_then(serde_json::Value::as_str)
            .unwrap()
            .to_string();
        (store, organization)
    }

    async fn sandbox(
        store: &ControlPlaneStore,
        organization_id: &str,
        backend: &str,
        provider_resource_id: &str,
        rate: &str,
    ) -> String {
        let (record, _) = store
            .claim_sandbox_creation(
                organization_id,
                backend,
                &json!({}),
                None,
                None,
                None,
                rate,
                "USD",
                "provider",
                None,
                true,
                &Default::default(),
                None,
            )
            .await
            .unwrap();
        store
            .complete_sandbox_creation(
                &record.id,
                "running",
                None,
                "not_applicable",
                None,
                Some(provider_resource_id),
                None,
                None,
                None,
                None,
            )
            .await
            .unwrap();
        record.id
    }

    fn observation(
        provider_resource_id: &str,
        status: &str,
        observed_at: &str,
    ) -> ProviderObservation {
        ProviderObservation {
            observation_id: format!("{provider_resource_id}:{status}:{observed_at}"),
            provider_resource_id: provider_resource_id.into(),
            status: status.into(),
            observed_at: observed_at.into(),
            provider_cost_usd: None,
            currency: "USD".into(),
            organization_id: None,
            backend: None,
            created_at: None,
            labels: None,
            labels_complete: true,
            provider_uid: None,
        }
    }

    #[tokio::test]
    async fn lifecycle_cost_is_cumulative_and_metered_by_day() {
        let (store, organization) = store().await;
        let sandbox_id = sandbox(&store, &organization, "local", "res-1", "3.60").await;
        let start = store
            .get_sandbox_internal(&sandbox_id)
            .await
            .unwrap()
            .created_at;
        let start_at = parse_time(&start).unwrap();
        let end = start_at + ChronoDuration::hours(30);
        let outcome = store
            .record_lifecycle_cost(
                &organization,
                &sandbox_id,
                "estimate:1",
                Decimal::from(30 * 3600),
                Decimal::from(3) / Decimal::from(1),
                None,
                Decimal::ONE,
                "USD",
                "provider",
                &isoformat(end),
            )
            .await
            .unwrap();
        assert!(outcome);
        let entries: Vec<(String, String)> = sqlx::query(
            "SELECT observation_id, billable_seconds_delta FROM lifecycle_ledger_entries
             WHERE sandbox_id = ? ORDER BY observation_id",
        )
        .bind(&sandbox_id)
        .fetch_all(store.pool())
        .await
        .unwrap()
        .iter()
        .map(|row| {
            (
                row.get::<String, _>("observation_id"),
                row.get::<String, _>("billable_seconds_delta"),
            )
        })
        .collect();
        // The window straddles at most one UTC midnight, so at most two
        // segments plus the adjustment entry.
        assert!(entries.len() >= 2, "{entries:?}");
        let cost: (String, String) = sqlx::query(
            "SELECT effective_cost_usd, customer_cost_usd FROM lifecycle_costs WHERE sandbox_id = ?",
        )
        .bind(&sandbox_id)
        .fetch_one(store.pool())
        .await
        .map(|row| {
            (
                row.get::<String, _>("effective_cost_usd"),
                row.get::<String, _>("customer_cost_usd"),
            )
        })
        .unwrap();
        assert_eq!(cost.0, "3");
        assert_eq!(cost.1, "3");
    }

    #[tokio::test]
    async fn replay_and_regression_are_rejected() {
        let (store, organization) = store().await;
        let sandbox_id = sandbox(&store, &organization, "local", "res-1", "3.60").await;
        let started = store
            .get_sandbox_internal(&sandbox_id)
            .await
            .unwrap()
            .created_at;
        let when = isoformat(parse_time(&started).unwrap() + ChronoDuration::hours(1));
        let first = store
            .record_lifecycle_cost(
                &organization,
                &sandbox_id,
                "obs:1",
                Decimal::from(3600),
                Decimal::ONE,
                None,
                Decimal::ONE,
                "USD",
                "provider",
                &when,
            )
            .await
            .unwrap();
        assert!(first);
        let replay = store
            .record_lifecycle_cost(
                &organization,
                &sandbox_id,
                "obs:1",
                Decimal::from(3600),
                Decimal::ONE,
                None,
                Decimal::ONE,
                "USD",
                "provider",
                &when,
            )
            .await
            .unwrap();
        assert!(!replay);
        let earlier = isoformat(parse_time(&started).unwrap() + ChronoDuration::minutes(30));
        let regression = store
            .record_lifecycle_cost(
                &organization,
                &sandbox_id,
                "obs:2",
                Decimal::from(1800),
                Decimal::ONE,
                None,
                Decimal::ONE,
                "USD",
                "provider",
                &earlier,
            )
            .await
            .unwrap();
        assert!(!regression);
    }

    #[tokio::test]
    async fn provider_observation_moves_lifecycle_and_never_revives() {
        let (store, organization) = store().await;
        let sandbox_id = sandbox(&store, &organization, "local", "res-1", "1.00").await;
        let started = store
            .get_sandbox_internal(&sandbox_id)
            .await
            .unwrap()
            .created_at;
        let observed_at = isoformat(parse_time(&started).unwrap() + ChronoDuration::seconds(10));
        let mut diagnostics = BTreeMap::new();
        let applied = store
            .reconcile_provider_observation(
                &organization,
                &sandbox_id,
                "local",
                &observation("res-1", "terminated", &observed_at),
                Decimal::ONE,
                None,
                &mut diagnostics,
            )
            .await
            .unwrap();
        assert!(applied);
        let record = store.get_sandbox_internal(&sandbox_id).await.unwrap();
        assert_eq!(record.status, "destroyed");
        assert!(record.terminated_at.is_some());
        assert_eq!(record.cost_state, "estimated");
        // A later positive cannot resurrect a terminal resource.
        let later = isoformat(parse_time(&started).unwrap() + ChronoDuration::seconds(20));
        let reviving = store
            .reconcile_provider_observation(
                &organization,
                &sandbox_id,
                "local",
                &observation("res-1", "running", &later),
                Decimal::ONE,
                None,
                &mut diagnostics,
            )
            .await
            .unwrap();
        assert!(!reviving);
        assert_eq!(
            store
                .get_sandbox_internal(&sandbox_id)
                .await
                .unwrap()
                .status,
            "destroyed"
        );
    }

    #[tokio::test]
    async fn terminal_evidence_at_the_watermark_does_not_close_a_live_row() {
        let (store, organization) = store().await;
        let sandbox_id = sandbox(&store, &organization, "local", "res-1", "1.00").await;
        let started = store
            .get_sandbox_internal(&sandbox_id)
            .await
            .unwrap()
            .created_at;
        let mut diagnostics = BTreeMap::new();
        // The watermark equals the provisioning stamp, so an equal-time
        // terminal observation is not authoritative.
        let applied = store
            .reconcile_provider_observation(
                &organization,
                &sandbox_id,
                "local",
                &observation("res-1", "terminated", &started),
                Decimal::ONE,
                None,
                &mut diagnostics,
            )
            .await
            .unwrap();
        assert!(!applied);
        assert_eq!(
            store
                .get_sandbox_internal(&sandbox_id)
                .await
                .unwrap()
                .status,
            "running"
        );
    }
}
