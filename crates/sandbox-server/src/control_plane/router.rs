//! Service-side placement and failover router.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::authority::errors::ControlPlaneError;
use crate::control_plane::models::SandboxRecord;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PlacementStrategy {
    Cost,
    Preference,
    #[default]
    Balanced,
}

impl PlacementStrategy {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Cost => "cost",
            Self::Preference => "preference",
            Self::Balanced => "balanced",
        }
    }

    pub fn parse(value: &str) -> Self {
        match value {
            "cost" => Self::Cost,
            "preference" => Self::Preference,
            _ => Self::Balanced,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PlacementConstraints {
    #[serde(default)]
    pub required_capabilities: Vec<String>,
    #[serde(default)]
    pub gpu_class: Option<String>,
    #[serde(default)]
    pub network_mode: Option<String>,
    #[serde(default)]
    pub preferred_backends: Vec<String>,
    #[serde(default)]
    pub excluded_backends: Vec<String>,
    #[serde(default)]
    pub strategy: PlacementStrategy,
    #[serde(default)]
    pub max_cost_per_hour_usd: Option<f64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct BackendHealth {
    pub backend: String,
    pub healthy: bool,
    pub cost_per_hour_usd: f64,
    pub active_sandboxes: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PlacementDecision {
    pub backend: String,
    pub strategy: PlacementStrategy,
    pub candidates: Vec<String>,
    pub reason: String,
}

#[derive(Default)]
pub struct BackendRouter {
    health: BTreeMap<String, BackendHealth>,
}

impl BackendRouter {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn update_health(&mut self, health: BackendHealth) {
        self.health.insert(health.backend.clone(), health);
    }

    pub fn health(&self, backend: &str) -> Option<&BackendHealth> {
        self.health.get(backend)
    }

    /// Choose the best backend for a create request.
    pub fn place(
        &self,
        requested: Option<&str>,
        constraints: &PlacementConstraints,
        records: &[SandboxRecord],
    ) -> Result<PlacementDecision, ControlPlaneError> {
        let mut candidates: Vec<String> = self
            .health
            .values()
            .filter(|h| h.healthy)
            .map(|h| h.backend.clone())
            .collect();
        if candidates.is_empty() {
            candidates = sandbox::backends::BACKENDS
                .iter()
                .map(|s| s.to_string())
                .collect();
        }
        if let Some(backend) = requested {
            if backend != "auto" {
                candidates.retain(|c| c == backend);
            }
        }
        candidates.retain(|c| !constraints.excluded_backends.contains(c));
        if let Some(cap) = &constraints.gpu_class {
            candidates.retain(|c| backend_supports_gpu(c, cap));
        }
        if let Some(mode) = &constraints.network_mode {
            candidates.retain(|c| backend_supports_network(c, mode));
        }
        for capability in &constraints.required_capabilities {
            candidates.retain(|c| backend_has_capability(c, capability));
        }
        if let Some(max) = constraints.max_cost_per_hour_usd {
            candidates.retain(|c| {
                self.health
                    .get(c)
                    .map(|h| h.cost_per_hour_usd <= max)
                    .unwrap_or(true)
            });
        }
        if candidates.is_empty() {
            return Err(ControlPlaneError::new(
                409,
                "no_backend_available",
                "No backend satisfies the placement constraints",
            ));
        }

        let active: BTreeMap<String, i64> =
            records
                .iter()
                .filter(|r| r.status == "running")
                .fold(BTreeMap::new(), |mut map, r| {
                    *map.entry(r.backend.clone()).or_default() += 1;
                    map
                });

        let pick = match constraints.strategy {
            PlacementStrategy::Preference => constraints
                .preferred_backends
                .iter()
                .find(|b| candidates.contains(b))
                .cloned()
                .or_else(|| candidates.first().cloned()),
            PlacementStrategy::Cost => candidates
                .iter()
                .min_by(|a, b| {
                    self.health
                        .get(*a)
                        .map(|h| h.cost_per_hour_usd)
                        .unwrap_or(f64::MAX)
                        .partial_cmp(
                            &self
                                .health
                                .get(*b)
                                .map(|h| h.cost_per_hour_usd)
                                .unwrap_or(f64::MAX),
                        )
                        .unwrap_or(std::cmp::Ordering::Equal)
                })
                .cloned(),
            PlacementStrategy::Balanced => candidates
                .iter()
                .min_by_key(|c| active.get(*c).copied().unwrap_or(0))
                .cloned(),
        }
        .ok_or_else(|| ControlPlaneError::new(500, "internal", "No candidate backend"))?;

        Ok(PlacementDecision {
            backend: pick,
            strategy: constraints.strategy,
            candidates,
            reason: format!("Selected by {} strategy", constraints.strategy.as_str()),
        })
    }

    /// Whether a provider failure is proven non-mutating and transient.
    pub fn is_retryable_failure(err: &sandbox::exceptions::SandboxError) -> bool {
        err.retryable && err.outcome == sandbox::exceptions::ErrorOutcome::Failed
    }
}

fn backend_supports_gpu(backend: &str, gpu: &str) -> bool {
    matches!(
        backend,
        "modal" | "runpod" | "tensorlake" | "kubernetes" | "gcp_batch"
    ) && !gpu.is_empty()
}

fn backend_supports_network(backend: &str, mode: &str) -> bool {
    match mode {
        "public" => true,
        "none" => !matches!(backend, "e2b" | "novita" | "runpod"),
        "allowlist" => matches!(
            backend,
            "daytona" | "modal" | "boxd" | "kubernetes" | "maritime"
        ),
        _ => false,
    }
}

fn backend_has_capability(backend: &str, capability: &str) -> bool {
    match capability {
        "commands" => !matches!(backend, "gcp_batch"),
        "image" | "image_based" => matches!(
            backend,
            "docker" | "daytona" | "modal" | "tensorlake" | "kubernetes" | "runpod"
        ),
        "snapshots" => matches!(backend, "daytona" | "tensorlake" | "modal" | "docker"),
        "ports" | "expose_port" => matches!(
            backend,
            "daytona" | "e2b" | "modal" | "tensorlake" | "novita" | "boxd" | "kubernetes"
        ),
        "docker" => matches!(backend, "daytona" | "kubernetes"),
        "jobs" => matches!(backend, "gcp_batch" | "kubernetes"),
        _ => true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn placement_respects_exclusions() {
        let mut router = BackendRouter::new();
        for backend in ["local", "docker", "modal"] {
            router.update_health(BackendHealth {
                backend: backend.into(),
                healthy: true,
                cost_per_hour_usd: if backend == "modal" { 1.0 } else { 0.0 },
                active_sandboxes: 0,
            });
        }
        let constraints = PlacementConstraints {
            excluded_backends: vec!["modal".into()],
            strategy: PlacementStrategy::Cost,
            ..Default::default()
        };
        let decision = router.place(Some("auto"), &constraints, &[]).unwrap();
        assert_ne!(decision.backend, "modal");
    }
}
