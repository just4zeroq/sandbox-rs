//! Tenant authentication, scopes, and error contracts.

pub mod crypto;
pub mod errors;
pub mod interfaces;
pub mod models;
pub mod store;

pub use crypto::api_key_digest;
pub use errors::{
    AuthenticationError, AuthorizationError, ConflictError, ControlPlaneError, NotFoundError,
    PolicyDeniedError, provider_error_payload,
};
pub use interfaces::{AuthorityStore, SeedableAuthorityStore};
pub use models::{IssuedAPIKey, Principal, Scope};
pub use store::{InMemoryAuthorityStore, SQLiteAuthorityStore};
