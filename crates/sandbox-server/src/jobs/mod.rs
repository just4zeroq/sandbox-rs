//! Durable hosted-jobs service.

pub mod adapters;
pub mod api;
pub mod app;
pub mod interfaces;
pub mod models;
pub mod seed;
pub mod service;
pub mod store;
pub mod store_postgres;

pub use api::{HostedJobConfiguration, create_app};
pub use interfaces::{Cursor, JobRepository};
pub use models::{ConfiguredJobBinding, HostedJob, HostedJobAdapter, JobBinding, JobPhase};
pub use service::HostedJobService;
pub use store::{DigestFn, SQLiteJobRepository, hosted_job_hmac};
pub use store_postgres::PostgresHostedJobRepository;
