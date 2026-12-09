//! Durable hosted-jobs service.

pub mod adapters;
pub mod api;
pub mod models;
pub mod seed;
pub mod service;
pub mod store;

pub use api::router as create_app;
pub use models::{JobRecord, JobResult, JobTaskSummary};
pub use service::JobService;
pub use store::JobStore;
