//! Authority domain models.

use std::collections::BTreeSet;
use std::fmt;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Scope {
    SandboxesRead,
    SandboxesWrite,
    SandboxesCreate,
    SandboxesExecute,
    SandboxesTerminate,
    SandboxesSnapshot,
    SandboxesNetwork,
    JobsRead,
    JobsWrite,
    PoliciesRead,
    PoliciesWrite,
    ProvidersRead,
    ProvidersWrite,
    ProvidersReconcile,
    UsageRead,
    AlertsRead,
    AlertsWrite,
    AuditRead,
    ExportsRead,
    RetentionRead,
    RetentionWrite,
    KeysWrite,
    Admin,
    Wildcard,
    Custom(String),
}

impl Scope {
    pub fn as_str(&self) -> &str {
        match self {
            Self::SandboxesRead => "sandboxes:read",
            Self::SandboxesWrite => "sandboxes:write",
            Self::SandboxesCreate => "sandboxes:create",
            Self::SandboxesExecute => "sandboxes:execute",
            Self::SandboxesTerminate => "sandboxes:terminate",
            Self::SandboxesSnapshot => "sandboxes:snapshot",
            Self::SandboxesNetwork => "sandboxes:network",
            Self::JobsRead => "jobs:read",
            Self::JobsWrite => "jobs:write",
            Self::PoliciesRead => "policies:read",
            Self::PoliciesWrite => "policies:write",
            Self::ProvidersRead => "providers:read",
            Self::ProvidersWrite => "providers:write",
            Self::ProvidersReconcile => "providers:reconcile",
            Self::UsageRead => "usage:read",
            Self::AlertsRead => "alerts:read",
            Self::AlertsWrite => "alerts:write",
            Self::AuditRead => "audit:read",
            Self::ExportsRead => "exports:read",
            Self::RetentionRead => "retention:read",
            Self::RetentionWrite => "retention:write",
            Self::KeysWrite => "keys:write",
            Self::Admin => "admin",
            Self::Wildcard => "*",
            Self::Custom(value) => value.as_str(),
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        let parsed = match value {
            "sandboxes:read" => Self::SandboxesRead,
            "sandboxes:write" => Self::SandboxesWrite,
            "sandboxes:create" => Self::SandboxesCreate,
            "sandboxes:execute" => Self::SandboxesExecute,
            "sandboxes:terminate" => Self::SandboxesTerminate,
            "sandboxes:snapshot" => Self::SandboxesSnapshot,
            "sandboxes:network" => Self::SandboxesNetwork,
            "jobs:read" => Self::JobsRead,
            "jobs:write" => Self::JobsWrite,
            "policies:read" => Self::PoliciesRead,
            "policies:write" => Self::PoliciesWrite,
            "providers:read" => Self::ProvidersRead,
            "providers:write" => Self::ProvidersWrite,
            "providers:reconcile" => Self::ProvidersReconcile,
            "usage:read" => Self::UsageRead,
            "alerts:read" => Self::AlertsRead,
            "alerts:write" => Self::AlertsWrite,
            "audit:read" => Self::AuditRead,
            "exports:read" => Self::ExportsRead,
            "retention:read" => Self::RetentionRead,
            "retention:write" => Self::RetentionWrite,
            "keys:write" => Self::KeysWrite,
            "admin" => Self::Admin,
            "*" => Self::Wildcard,
            other if !other.trim().is_empty() => Self::Custom(other.to_string()),
            _ => return None,
        };
        Some(parsed)
    }
}

impl Serialize for Scope {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for Scope {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = String::deserialize(deserializer)?;
        Ok(Self::parse(&value).unwrap_or_else(|| Self::Custom(value)))
    }
}

impl fmt::Display for Scope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Principal {
    pub organization_id: String,
    pub api_key_id: Option<String>,
    pub scopes: BTreeSet<Scope>,
    pub session_id: Option<String>,
}

impl Principal {
    pub fn new(organization_id: impl Into<String>) -> Self {
        Self {
            organization_id: organization_id.into(),
            api_key_id: None,
            scopes: BTreeSet::new(),
            session_id: None,
        }
    }

    pub fn allows(&self, scope: Scope) -> bool {
        if self.scopes.contains(&Scope::Wildcard) || self.scopes.contains(&scope) {
            return true;
        }
        let legacy_write_scope = matches!(
            scope,
            Scope::SandboxesCreate
                | Scope::SandboxesExecute
                | Scope::SandboxesTerminate
                | Scope::ProvidersReconcile
        );
        legacy_write_scope && self.scopes.contains(&Scope::SandboxesWrite)
    }

    /// String-scope form used by the hosted-job and control-plane routes.
    pub fn allows_str(&self, scope: &str) -> bool {
        match Scope::parse(scope) {
            Some(parsed) => self.allows(parsed),
            None => false,
        }
    }

    pub fn with_scope(mut self, scope: Scope) -> Self {
        self.scopes.insert(scope);
        self
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IssuedAPIKey {
    pub id: String,
    pub organization_id: String,
    pub name: String,
    pub key_prefix: String,
    pub scopes: Vec<Scope>,
    pub created_at: DateTime<Utc>,
    pub expires_at: Option<DateTime<Utc>>,
    pub revoked_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Organization {
    pub id: String,
    pub name: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct AuditEvent {
    pub organization_id: String,
    pub action: String,
    pub outcome: String,
    pub api_key_id: Option<String>,
    pub session_id: Option<String>,
    pub resource_type: Option<String>,
    pub resource_id: Option<String>,
    pub details: serde_json::Value,
    pub created_at: DateTime<Utc>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scope_round_trip_uses_wire_names() {
        for name in [
            "sandboxes:read",
            "sandboxes:write",
            "policies:read",
            "providers:reconcile",
            "exports:read",
            "*",
        ] {
            let scope = Scope::parse(name).expect("known scope");
            assert_eq!(scope.as_str(), name);
            assert_eq!(
                serde_json::to_string(&scope).unwrap(),
                serde_json::json!(name).to_string()
            );
        }
    }

    #[test]
    fn legacy_write_scopes_are_implied() {
        let principal = Principal::new("org").with_scope(Scope::SandboxesWrite);
        assert!(principal.allows(Scope::SandboxesCreate));
        assert!(principal.allows(Scope::SandboxesExecute));
        assert!(principal.allows(Scope::SandboxesTerminate));
        assert!(principal.allows(Scope::ProvidersReconcile));
        assert!(!principal.allows(Scope::ExportsRead));
    }

    #[test]
    fn wildcard_scope_allows_everything() {
        let principal = Principal::new("org").with_scope(Scope::Wildcard);
        assert!(principal.allows(Scope::ExportsRead));
        assert!(principal.allows(Scope::Admin));
    }
}
