//! SQLx transactional round-trip used by the `kel-proto-sql` fixture binary.
//!
//! One connection, one explicit transaction: a bound INSERT, a SELECT of the
//! committed table through the same transaction, then COMMIT. The report is
//! built from the decoded row and SQLx's own column metadata, never from the
//! input, so a wrong column type or a lost write is visible to the caller.

use serde::Serialize;
use sqlx::{Column, Connection, PgConnection, Row, TypeInfo};

/// Fixture table owned and created by the collector, never by this crate.
pub const FIXTURE_TABLE: &str = "public.kel_proto_tx";

/// Fixed primary key of the single fixture row.
pub const FIXTURE_ID: i32 = 1;

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct RoundTrip {
    pub rows: Vec<(i32, String)>,
    pub types: Vec<String>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum TokenError {
    Empty,
    TooLong,
    Control,
}

impl std::fmt::Display for TokenError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            TokenError::Empty => "token must not be empty",
            TokenError::TooLong => "token must be at most 128 bytes",
            TokenError::Control => "token must not contain control characters",
        })
    }
}

impl std::error::Error for TokenError {}

/// Reject inputs that cannot be a fixture token before touching the database.
pub fn validate_token(token: &str) -> Result<&str, TokenError> {
    if token.is_empty() {
        Err(TokenError::Empty)
    } else if token.len() > 128 {
        Err(TokenError::TooLong)
    } else if token.chars().any(char::is_control) {
        Err(TokenError::Control)
    } else {
        Ok(token)
    }
}

/// Run the round trip on `conn`. The transaction is rolled back on any error
/// (the guard drops without commit), so a failure leaves no partial row.
pub async fn round_trip(
    conn: &mut PgConnection,
    token: &str,
) -> Result<RoundTrip, Box<dyn std::error::Error + Send + Sync>> {
    let token = validate_token(token)?;
    let mut tx = conn.begin().await?;
    sqlx::query("INSERT INTO public.kel_proto_tx (id, value) VALUES ($1, $2)")
        .bind(FIXTURE_ID)
        .bind(token)
        .execute(&mut *tx)
        .await?;
    let records = sqlx::query("SELECT id, value FROM public.kel_proto_tx ORDER BY id")
        .fetch_all(&mut *tx)
        .await?;
    let first = records.first().ok_or("fixture row missing after insert")?;
    let types = first
        .columns()
        .iter()
        .map(|column| column.type_info().name().to_ascii_lowercase())
        .collect();
    let mut rows = Vec::with_capacity(records.len());
    for record in &records {
        rows.push((
            record.try_get::<i32, _>(0)?,
            record.try_get::<String, _>(1)?,
        ));
    }
    tx.commit().await?;
    Ok(RoundTrip { rows, types })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_validation_rejects_unusable_input() {
        assert_eq!(validate_token("ab12"), Ok("ab12"));
        assert_eq!(validate_token(""), Err(TokenError::Empty));
        assert_eq!(validate_token(&"a".repeat(129)), Err(TokenError::TooLong));
        assert_eq!(validate_token("a\nb"), Err(TokenError::Control));
    }

    #[test]
    fn report_serializes_to_the_collector_shape() {
        let report = RoundTrip {
            rows: vec![(1, "tok".into())],
            types: vec!["int4".into(), "text".into()],
        };
        assert_eq!(
            serde_json::to_string(&report).unwrap(),
            r#"{"rows":[[1,"tok"]],"types":["int4","text"]}"#
        );
    }
}
