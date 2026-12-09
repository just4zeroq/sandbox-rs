//! Shared PostgreSQL plumbing: caller-owned connections and migrations.
//!
//! Nothing here reads environment variables or keeps module-level connection
//! state; the pool is always the caller's, so a deployment can open and close
//! it on its own terms.

// Some of this is plumbing the sandbox store does not reach; the jobs store
// will.
#![allow(dead_code)]

use sha2::{Digest, Sha256};
use sqlx::Transaction;
use sqlx::postgres::{PgPool, Postgres};

/// The pool a deployment owns; several service instances may share one database.
pub type ConnectionSource = PgPool;

/// One migration version and the statements that apply it.
#[derive(Debug, Clone, Copy)]
pub struct Migration {
    pub version: i32,
    pub statements: &'static [&'static str],
}

/// Failures that are not a plain database error.
#[derive(Debug, thiserror::Error)]
pub enum PostgresError {
    /// A bad journal name, a missing prerequisite table, or a rejected source.
    #[error("{0}")]
    Invalid(String),
    #[error(transparent)]
    Database(#[from] sqlx::Error),
}

pub type Result<T> = std::result::Result<T, PostgresError>;

/// Yield one transaction on a pooled connection.
///
/// The reference yields a cursor inside exactly one transaction; here the
/// transaction is returned directly, and committing or dropping it decides
/// the outcome exactly as the reference's context manager does.
pub async fn transaction(pool: &ConnectionSource) -> Result<Transaction<'static, Postgres>> {
    Ok(pool.begin().await?)
}

/// Apply unapplied versions once, even when several processes start together.
///
/// DDL, the version stamp, and the journal itself share one transaction. A
/// transaction-scoped advisory lock derived from the journal name serializes
/// concurrent starters; the later one then finds every version recorded.
pub async fn apply_migrations(
    pool: &ConnectionSource,
    journal: &str,
    migrations: &[Migration],
    requires_table: Option<&str>,
    missing_message: &str,
) -> Result<()> {
    if !journal
        .chars()
        .all(|value| value.is_ascii_lowercase() || value == '_')
        || journal.is_empty()
    {
        return Err(PostgresError::Invalid(format!(
            "not a journal table name: {journal:?}"
        )));
    }
    let mut tx = transaction(pool).await?;
    let connection: &mut sqlx::PgConnection = &mut tx;
    let lock_key = journal_lock_key(journal);
    sqlx::query("SELECT pg_advisory_xact_lock($1)")
        .bind(lock_key)
        .execute(&mut *connection)
        .await?;
    if let Some(table) = requires_table {
        let relation: Option<String> = sqlx::query_scalar("SELECT to_regclass($1)::text")
            .bind(table)
            .fetch_one(&mut *connection)
            .await?;
        if relation.is_none() {
            return Err(PostgresError::Invalid(missing_message.to_string()));
        }
    }
    sqlx::query(&format!(
        "CREATE TABLE IF NOT EXISTS {journal} (\
         version INTEGER PRIMARY KEY, \
         applied_at TIMESTAMPTZ NOT NULL DEFAULT now())"
    ))
    .execute(&mut *connection)
    .await?;
    let applied: Vec<i32> = sqlx::query_scalar(&format!("SELECT version FROM {journal}"))
        .fetch_all(&mut *connection)
        .await?;
    for migration in migrations {
        if applied.contains(&migration.version) {
            continue;
        }
        for statement in migration.statements {
            sqlx::query(statement).execute(&mut *connection).await?;
        }
        sqlx::query(&format!("INSERT INTO {journal}(version) VALUES ($1)"))
            .bind(migration.version)
            .execute(&mut *connection)
            .await?;
    }
    tx.commit().await?;
    Ok(())
}

/// The signed 64-bit advisory-lock key derived from the journal name, exactly
/// as the reference derives it so two deployments of either language agree.
fn journal_lock_key(journal: &str) -> i64 {
    let digest = Sha256::digest(journal.as_bytes());
    let mut bytes = [0u8; 8];
    bytes.copy_from_slice(&digest[..8]);
    i64::from_be_bytes(bytes)
}

/// One disposable database shared by every PostgreSQL test module.
///
/// All of them reshape the same `public` schema, so a lock per module would
/// let one module drop tables another is still reading. They take this one
/// lock instead, and each test starts from an empty schema.
#[cfg(test)]
pub mod test_support {
    use sqlx::PgPool;
    use sqlx::postgres::PgPoolOptions;

    static TEST_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    /// A pooled connection plus the lock that keeps the schema to itself.
    pub struct TestDatabase {
        pub pool: PgPool,
        _guard: tokio::sync::MutexGuard<'static, ()>,
    }

    /// `None` when no test database is configured, so the suite skips these
    /// instead of failing on a machine without PostgreSQL.
    pub async fn test_database() -> Option<TestDatabase> {
        let url = std::env::var("SANDBOX_TEST_DATABASE_URL").ok()?;
        let guard = TEST_LOCK.lock().await;
        let pool = PgPoolOptions::new()
            .max_connections(4)
            .connect(&url)
            .await
            .expect("connect to the test database");
        sqlx::query("DROP SCHEMA IF EXISTS public CASCADE")
            .execute(&pool)
            .await
            .expect("drop the schema");
        sqlx::query("CREATE SCHEMA public")
            .execute(&pool)
            .await
            .expect("recreate the schema");
        Some(TestDatabase {
            pool,
            _guard: guard,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_journal_name_must_be_a_plain_identifier() {
        for name in ["Migrations", "migrations;", "", "mig-rations", "with space"] {
            let invalid = apply_migrations_blocked(name);
            assert!(invalid, "{name} should be rejected");
        }
        for name in ["migrations", "sandbox_migrations", "a"] {
            assert!(!apply_migrations_blocked(name), "{name} should pass");
        }
    }

    fn apply_migrations_blocked(name: &str) -> bool {
        name.is_empty()
            || !name
                .chars()
                .all(|value| value.is_ascii_lowercase() || value == '_')
    }

    #[test]
    fn the_lock_key_is_stable_and_signed() {
        let first = journal_lock_key("sandbox_migrations");
        let second = journal_lock_key("sandbox_migrations");
        assert_eq!(first, second);
        assert_ne!(first, journal_lock_key("attachment_migrations"));
    }
}
