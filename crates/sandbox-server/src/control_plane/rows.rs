//! Reading a stored row without naming its backend.
//!
//! Both stores keep the same column names and store timestamps, money and
//! everywhere-else as `TEXT`, so most reads are common. The integers are not:
//! SQLite hands back a 64-bit integer for every integer column, while
//! PostgreSQL distinguishes `INTEGER` from `BIGINT` and refuses an `INT4` value
//! asked for as `i64`. One probe order therefore cannot serve both, and each
//! backend answers for itself behind [`StoredRow`].
//!
//! The reference builds these documents with `dict(row)`, which keeps every
//! column. Here a column whose value decodes as none of the probed types is
//! dropped rather than reported as null, so a shape change in the schema shows
//! up as a missing key instead of a silently wrong type.

use serde_json::{Map, Value, json};
use sqlx::postgres::PgRow;
use sqlx::sqlite::SqliteRow;
use sqlx::{Column, Row};

use crate::control_plane::costs::CostRow;

/// A row from either store, rendered the way the JSON responses expect.
pub trait StoredRow {
    /// Every readable column as JSON, keyed by column name.
    fn to_map(&self) -> Map<String, Value>;

    /// One `TEXT` column, empty when it is absent or of another type.
    fn text(&self, column: &str) -> String;

    /// The six columns the shared cost rules read.
    ///
    /// All six are `TEXT` in both schemas, so the reads are the same either way.
    fn cost_row(&self) -> CostRow {
        CostRow {
            sandbox_id: self.text("sandbox_id"),
            backend: self.text("backend"),
            created_at: self.text("created_at"),
            quantity: self.text("quantity"),
            provider_cost_usd: self.text("provider_cost_usd"),
            customer_cost_usd: self.text("customer_cost_usd"),
        }
    }
}

impl StoredRow for SqliteRow {
    fn to_map(&self) -> Map<String, Value> {
        let mut map = Map::new();
        for column in self.columns() {
            let name = column.name();
            if let Ok(value) = self.try_get::<Option<String>, _>(name) {
                map.insert(
                    name.to_string(),
                    value.map(Value::String).unwrap_or(Value::Null),
                );
            } else if let Ok(value) = self.try_get::<Option<i64>, _>(name) {
                map.insert(
                    name.to_string(),
                    value.map(|value| json!(value)).unwrap_or(Value::Null),
                );
            } else if let Ok(value) = self.try_get::<Option<f64>, _>(name) {
                map.insert(
                    name.to_string(),
                    value.map(|value| json!(value)).unwrap_or(Value::Null),
                );
            }
        }
        map
    }

    fn text(&self, column: &str) -> String {
        self.try_get::<String, _>(column).unwrap_or_default()
    }
}

impl StoredRow for PgRow {
    fn to_map(&self) -> Map<String, Value> {
        let mut map = Map::new();
        for column in self.columns() {
            let name = column.name();
            // `BIGINT` before `INTEGER`: an `INT8` value also widens into `i64`,
            // and asking an `INT4` for `i64` is the mismatch this order avoids.
            if let Ok(value) = self.try_get::<Option<String>, _>(name) {
                map.insert(
                    name.to_string(),
                    value.map(Value::String).unwrap_or(Value::Null),
                );
            } else if let Ok(value) = self.try_get::<Option<i64>, _>(name) {
                map.insert(
                    name.to_string(),
                    value.map(|value| json!(value)).unwrap_or(Value::Null),
                );
            } else if let Ok(value) = self.try_get::<Option<i32>, _>(name) {
                map.insert(
                    name.to_string(),
                    value.map(|value| json!(value)).unwrap_or(Value::Null),
                );
            } else if let Ok(value) = self.try_get::<Option<f64>, _>(name) {
                map.insert(
                    name.to_string(),
                    value.map(|value| json!(value)).unwrap_or(Value::Null),
                );
            } else if let Ok(value) = self.try_get::<Option<bool>, _>(name) {
                map.insert(
                    name.to_string(),
                    value.map(|value| json!(value)).unwrap_or(Value::Null),
                );
            }
        }
        map
    }

    fn text(&self, column: &str) -> String {
        self.try_get::<String, _>(column).unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use sqlx::sqlite::SqlitePoolOptions;
    use sqlx::{Row, SqlitePool};

    use super::StoredRow;

    async fn pool() -> SqlitePool {
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .expect("in-memory database");
        sqlx::query(
            "CREATE TABLE probe (
                name TEXT, quantity TEXT, provider_cost_usd TEXT,
                count INTEGER, ratio REAL, missing TEXT
            )",
        )
        .execute(&pool)
        .await
        .expect("schema");
        pool
    }

    #[tokio::test]
    async fn a_row_becomes_columns_of_their_own_types() {
        let pool = pool().await;
        sqlx::query(
            "INSERT INTO probe (name, quantity, provider_cost_usd, count, ratio)
             VALUES ('sandbox-1', '60', '0.25', 7, 1.5)",
        )
        .execute(&pool)
        .await
        .expect("insert");

        let row = sqlx::query("SELECT * FROM probe")
            .fetch_one(&pool)
            .await
            .expect("row");
        let map = row.to_map();
        assert_eq!(map["name"], "sandbox-1");
        assert_eq!(map["count"], 7);
        assert_eq!(map["ratio"], 1.5);
        // A NULL column is present and null; an unreadable one is absent.
        assert!(map["missing"].is_null());
    }

    #[tokio::test]
    async fn cost_columns_are_read_as_text() {
        let pool = pool().await;
        sqlx::query(
            "INSERT INTO probe (name, quantity, provider_cost_usd)
             VALUES ('sandbox-1', '60', '0.25')",
        )
        .execute(&pool)
        .await
        .expect("insert");

        let row = sqlx::query(
            "SELECT name AS sandbox_id, 'docker' AS backend,
                    '2026-01-01T00:00:00.000000+00:00' AS created_at,
                    quantity, provider_cost_usd,
                    '0.75' AS customer_cost_usd
             FROM probe",
        )
        .fetch_one(&pool)
        .await
        .expect("row");
        let cost = row.cost_row();
        assert_eq!(cost.sandbox_id, "sandbox-1");
        assert_eq!(cost.backend, "docker");
        assert_eq!(cost.quantity, "60");
        assert_eq!(cost.provider_cost_usd, "0.25");
        assert_eq!(cost.customer_cost_usd, "0.75");
    }

    /// The PostgreSQL half has no database here to read from, so at least hold
    /// the impl in place: dropping it would otherwise go unnoticed until the
    /// first query against a real server.
    #[test]
    fn both_stores_answer_the_same_protocol() {
        fn accepts<T: StoredRow>() {}
        accepts::<sqlx::sqlite::SqliteRow>();
        accepts::<sqlx::postgres::PgRow>();
    }
}
