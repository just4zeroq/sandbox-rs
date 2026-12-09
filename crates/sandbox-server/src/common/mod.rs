//! Shared platform primitives.

pub mod coordination;
pub mod http;
pub mod postgres;

pub use coordination::{Lease, LeaseCoordinator, LocalLeaseCoordinator, SQLiteLeaseCoordinator};
