//! Authority store interfaces.

use std::collections::BTreeMap;
use std::sync::Arc;

use async_trait::async_trait;
use chrono::{DateTime, Utc};

use crate::authority::errors::ControlPlaneError;
use crate::authority::models::{AuditEvent, IssuedAPIKey, Organization, Scope};

#[async_trait]
pub trait AuthorityStore: Send + Sync {
    async fn create_organization(&self, name: &str) -> Result<Organization, ControlPlaneError>;
    async fn get_organization(&self, id: &str) -> Result<Option<Organization>, ControlPlaneError>;
    async fn issue_api_key(
        &self,
        organization_id: &str,
        name: &str,
        scopes: &[Scope],
        expires_at: Option<DateTime<Utc>>,
    ) -> Result<(IssuedAPIKey, String), ControlPlaneError>;
    async fn authenticate(
        &self,
        secret: &str,
    ) -> Result<crate::authority::models::Principal, ControlPlaneError>;
    async fn revoke_api_key(
        &self,
        organization_id: &str,
        key_id: &str,
    ) -> Result<(), ControlPlaneError>;
    async fn list_api_keys(
        &self,
        organization_id: &str,
    ) -> Result<Vec<IssuedAPIKey>, ControlPlaneError>;
    async fn record_audit(&self, event: AuditEvent) -> Result<(), ControlPlaneError>;
}

#[async_trait]
pub trait SeedableAuthorityStore: AuthorityStore {
    async fn ensure_organization(&self, name: &str) -> Result<Organization, ControlPlaneError>;
}

pub type SharedAuthorityStore = Arc<dyn AuthorityStore>;
pub type ScopeSet = BTreeMap<String, Vec<Scope>>;
