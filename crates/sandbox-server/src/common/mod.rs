//! Shared platform primitives.

pub mod coordination;
pub mod http;

pub use coordination::{Lease, LeaseCoordinator, LocalLeaseCoordinator, SQLiteLeaseCoordinator};
