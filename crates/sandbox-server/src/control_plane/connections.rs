//! Backend-neutral connection handles.
//!
//! The stores are written twice, once per backend, because the SQL is not
//! portable: placeholders, upserts and JSON access all differ. What is *not*
//! written twice is the code that has to run inside somebody else's
//! transaction — publishing an attachment while the sandbox row is still being
//! created, and the accounting reads that share that handle. Those call sites
//! are shared, so the handle they pass around has to describe either backend
//! without naming one.
//!
//! [`Connection`] is that borrowed handle. It is a two-variant enum rather than
//! a trait object because each store's implementation needs a concrete
//! `&mut SqliteConnection` or `&mut PgConnection` to hand to `sqlx`, and a trait
//! object could not give one back.
//!
//! [`OwnedConnection`] is the owning counterpart of the reference's
//! `transaction()` context manager: it holds the pool connection, opens and
//! closes the transaction with explicit `BEGIN`/`COMMIT` statements the way the
//! accounting code already does, and lends out a [`Connection`] for the body.
//! Going through statements instead of `sqlx::Transaction` keeps the lifetime
//! of the handle independent of the transaction, which is what lets the body be
//! an ordinary `async` block behind a trait object.

#![allow(dead_code)] // the interfaces take a `Connection` in the next step

use std::fmt;

use sqlx::pool::PoolConnection;
use sqlx::postgres::{PgConnection, Postgres};
use sqlx::sqlite::{Sqlite, SqliteConnection};

/// Which database a handle belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Backend {
    Sqlite,
    Postgres,
}

impl Backend {
    pub fn as_str(self) -> &'static str {
        match self {
            Backend::Sqlite => "sqlite",
            Backend::Postgres => "postgres",
        }
    }
}

impl fmt::Display for Backend {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// A store was handed a handle for the other backend.
///
/// This is a programming error rather than a user-facing failure: the store that
/// opened the transaction always owns the kind of connection its own
/// implementation expects. It is reported instead of panicking so that a
/// mistaken dispatch surfaces as an ordinary error.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConnectionMismatch {
    pub expected: Backend,
    pub actual: Backend,
}

impl fmt::Display for ConnectionMismatch {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "expected a {} connection, but the transaction belongs to {}",
            self.expected, self.actual
        )
    }
}

impl std::error::Error for ConnectionMismatch {}

/// A borrowed handle for whichever backend opened the transaction.
#[derive(Debug)]
pub enum Connection<'a> {
    Sqlite(&'a mut SqliteConnection),
    Postgres(&'a mut PgConnection),
}

impl<'a> Connection<'a> {
    pub fn backend(&self) -> Backend {
        match self {
            Connection::Sqlite(_) => Backend::Sqlite,
            Connection::Postgres(_) => Backend::Postgres,
        }
    }

    /// Borrow the handle again so it can be passed on more than once.
    ///
    /// This is the equivalent of the `&mut *tx` reborrow a caller writes by
    /// hand; a plain consume would leave the callee unable to hand the same
    /// handle to the next step.
    pub fn reborrow(&mut self) -> Connection<'_> {
        match self {
            Connection::Sqlite(connection) => Connection::Sqlite(&mut **connection),
            Connection::Postgres(connection) => Connection::Postgres(&mut **connection),
        }
    }

    /// Take the SQLite handle, or report that this transaction is not SQLite's.
    pub fn into_sqlite(self) -> Result<&'a mut SqliteConnection, ConnectionMismatch> {
        match self {
            Connection::Sqlite(connection) => Ok(connection),
            Connection::Postgres(_) => Err(ConnectionMismatch {
                expected: Backend::Sqlite,
                actual: Backend::Postgres,
            }),
        }
    }

    /// Take the PostgreSQL handle, or report that this transaction is not its.
    pub fn into_postgres(self) -> Result<&'a mut PgConnection, ConnectionMismatch> {
        match self {
            Connection::Postgres(connection) => Ok(connection),
            Connection::Sqlite(_) => Err(ConnectionMismatch {
                expected: Backend::Postgres,
                actual: Backend::Sqlite,
            }),
        }
    }
}

/// A connection taken from a store's pool with a transaction open on it.
#[derive(Debug)]
pub enum OwnedConnection {
    Sqlite(PoolConnection<Sqlite>),
    Postgres(PoolConnection<Postgres>),
}

impl OwnedConnection {
    pub fn backend(&self) -> Backend {
        match self {
            OwnedConnection::Sqlite(_) => Backend::Sqlite,
            OwnedConnection::Postgres(_) => Backend::Postgres,
        }
    }

    /// Lend the handle to a body that expects either backend.
    pub fn handle(&mut self) -> Connection<'_> {
        match self {
            OwnedConnection::Sqlite(connection) => Connection::Sqlite(&mut **connection),
            OwnedConnection::Postgres(connection) => Connection::Postgres(&mut **connection),
        }
    }

    pub async fn begin(&mut self) -> Result<(), sqlx::Error> {
        self.run("BEGIN").await
    }

    /// Open a write transaction, reserving the write lock up front on SQLite.
    ///
    /// PostgreSQL has no equivalent of `BEGIN IMMEDIATE` and needs none: writers
    /// take their row locks as they reach the rows, so the plain `BEGIN` is the
    /// closest statement rather than a weakened one.
    pub async fn begin_immediate(&mut self) -> Result<(), sqlx::Error> {
        let statement = match self {
            OwnedConnection::Sqlite(_) => "BEGIN IMMEDIATE",
            OwnedConnection::Postgres(_) => "BEGIN",
        };
        self.run(statement).await
    }

    pub async fn commit(&mut self) -> Result<(), sqlx::Error> {
        self.run("COMMIT").await
    }

    pub async fn rollback(&mut self) -> Result<(), sqlx::Error> {
        self.run("ROLLBACK").await
    }

    async fn run(&mut self, statement: &str) -> Result<(), sqlx::Error> {
        match self {
            OwnedConnection::Sqlite(connection) => sqlx::query(statement)
                .execute(&mut **connection)
                .await
                .map(|_| ()),
            OwnedConnection::Postgres(connection) => sqlx::query(statement)
                .execute(&mut **connection)
                .await
                .map(|_| ()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sqlx::Row;
    use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};

    async fn sqlite_pool(directory: &tempfile::TempDir) -> sqlx::SqlitePool {
        SqlitePoolOptions::new()
            .max_connections(2)
            .connect_with(
                SqliteConnectOptions::new()
                    .filename(directory.path().join("connections.db"))
                    .create_if_missing(true),
            )
            .await
            .expect("sqlite pool")
    }

    async fn probe_table(pool: &sqlx::SqlitePool) {
        sqlx::query("CREATE TABLE probe (id INTEGER PRIMARY KEY, note TEXT NOT NULL)")
            .execute(pool)
            .await
            .expect("probe table");
    }

    async fn insert(owned: &mut OwnedConnection, id: i64, note: &str) {
        let mut handle = owned.handle();
        sqlx::query("INSERT INTO probe (id, note) VALUES (?, ?)")
            .bind(id)
            .bind(note)
            .execute(&mut *handle.reborrow().into_sqlite().expect("sqlite handle"))
            .await
            .expect("insert");
    }

    #[tokio::test]
    async fn a_borrowed_handle_keeps_its_backend() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let pool = sqlite_pool(&directory).await;
        let mut owned = OwnedConnection::Sqlite(pool.acquire().await.expect("connection"));
        assert_eq!(owned.backend(), Backend::Sqlite);

        let mut handle = owned.handle();
        assert_eq!(handle.backend(), Backend::Sqlite);
        handle
            .reborrow()
            .into_sqlite()
            .expect("the handle is sqlite's");
    }

    #[tokio::test]
    async fn a_mismatched_handle_names_both_backends() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let pool = sqlite_pool(&directory).await;
        let mut owned = OwnedConnection::Sqlite(pool.acquire().await.expect("connection"));

        let mut handle = owned.handle();
        let error = handle
            .reborrow()
            .into_postgres()
            .expect_err("a sqlite transaction has no postgres handle");

        assert_eq!(
            error,
            ConnectionMismatch {
                expected: Backend::Postgres,
                actual: Backend::Sqlite,
            }
        );
        assert_eq!(
            error.to_string(),
            "expected a postgres connection, but the transaction belongs to sqlite"
        );
    }

    #[tokio::test]
    async fn commit_persists_and_rollback_discards() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let pool = sqlite_pool(&directory).await;
        probe_table(&pool).await;

        let mut owned = OwnedConnection::Sqlite(pool.acquire().await.expect("connection"));
        owned.begin().await.expect("begin");
        insert(&mut owned, 1, "kept").await;
        owned.commit().await.expect("commit");

        owned.begin().await.expect("begin");
        insert(&mut owned, 2, "dropped").await;
        owned.rollback().await.expect("rollback");
        drop(owned);

        let notes: Vec<String> = sqlx::query("SELECT note FROM probe ORDER BY id")
            .fetch_all(&pool)
            .await
            .expect("read back")
            .iter()
            .map(|row| row.get::<String, _>("note"))
            .collect();
        assert_eq!(notes, ["kept"]);
    }

    #[tokio::test]
    async fn an_immediate_transaction_still_commits() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let pool = sqlite_pool(&directory).await;
        probe_table(&pool).await;

        let mut owned = OwnedConnection::Sqlite(pool.acquire().await.expect("connection"));
        owned.begin_immediate().await.expect("begin immediate");
        insert(&mut owned, 7, "written").await;
        owned.commit().await.expect("commit");
        drop(owned);

        let stored: i64 = sqlx::query("SELECT COUNT(*) AS total FROM probe")
            .fetch_one(&pool)
            .await
            .expect("count")
            .get("total");
        assert_eq!(stored, 1);
    }
}
