//! Operator seeding for a jobs-only deployment, without an HTTP admin route.
//!
//! Run it against the authority store your host module builds, so the key is
//! digested with the same pepper the service uses. This creates access rows
//! only. It does not enable the jobs API or any binding.

use crate::authority::errors::ControlPlaneError;
use crate::authority::interfaces::SeedableAuthorityStore;
use crate::authority::models::{IssuedAPIKey, Scope};

pub const JOB_SCOPES: &[&str] = &[
    "jobs:submit",
    "jobs:read",
    "jobs:result",
    "jobs:logs",
    "jobs:cancel",
];

/// Outcome of seeding. `issued` is `None` when the key already existed.
#[derive(Debug)]
pub struct SeededAccess {
    pub organization_id: String,
    pub api_key_id: String,
    pub issued: Option<(IssuedAPIKey, String)>,
}

/// Ensure one organization and one active API key with this name exist.
///
/// Repeating the call with the same names creates nothing new. A key's secret
/// exists only in the `issued` value of the call that created it; an existing
/// key is reported by ID and its scopes are left unchanged.
pub async fn seed_job_access<A: SeedableAuthorityStore + ?Sized>(
    authority: &A,
    organization: &str,
    key_name: &str,
    scopes: Option<&[String]>,
) -> Result<SeededAccess, ControlPlaneError> {
    let key_name = key_name.trim();
    if key_name.is_empty() {
        return Err(ControlPlaneError::new(
            422,
            "invalid_request",
            "API-key name must not be empty",
        ));
    }
    let organization_id = authority.ensure_organization(organization).await?.id;
    for key in authority.list_api_keys(&organization_id).await? {
        if key.name == key_name && key.revoked_at.is_none() {
            return Ok(SeededAccess {
                organization_id,
                api_key_id: key.id,
                issued: None,
            });
        }
    }
    let parsed_scopes: Vec<Scope> = match scopes {
        Some(scopes) => scopes
            .iter()
            .map(|scope| Scope::parse(scope).unwrap_or_else(|| Scope::Custom(scope.clone())))
            .collect(),
        None => JOB_SCOPES
            .iter()
            .map(|scope| Scope::parse(scope).unwrap_or_else(|| Scope::Custom((*scope).into())))
            .collect(),
    };
    let (issued, secret) = authority
        .issue_api_key(&organization_id, key_name, &parsed_scopes, None)
        .await?;
    Ok(SeededAccess {
        organization_id,
        api_key_id: issued.id.clone(),
        issued: Some((issued, secret)),
    })
}
