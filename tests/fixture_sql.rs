//! SQLx transaction round trip against a real disposable PostgreSQL.
//!
//! Runs only when `KEL_PROTO_TEST_DATABASE_URL` points at a throwaway database
//! (the test creates and drops `public.kel_proto_tx`). Without it the test
//! returns early so `cargo test` stays hermetic in CI; the isolated collector
//! measures the `kel-proto-sql` bin against its own fixture database.

use kelolakelas_identity_service_rust::fixture_sql;
use sqlx::{Connection, PgConnection};

async fn connect() -> Option<PgConnection> {
    let url = std::env::var("KEL_PROTO_TEST_DATABASE_URL")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .or_else(|| {
            std::env::var("TEST_DATABASE_URL")
                .ok()
                .filter(|v| !v.trim().is_empty())
        });
    let Some(url) = url else {
        if std::env::var("CI_REQUIRE_DB_TESTS").as_deref() == Ok("1") {
            panic!(
                "CI_REQUIRE_DB_TESTS=1 but KEL_PROTO_TEST_DATABASE_URL/TEST_DATABASE_URL is not set"
            );
        }
        return None;
    };
    let mut conn = PgConnection::connect(&url).await.expect("test database");
    sqlx::query("DROP TABLE IF EXISTS public.kel_proto_tx")
        .execute(&mut conn)
        .await
        .unwrap();
    sqlx::query("CREATE TABLE public.kel_proto_tx (id int4 PRIMARY KEY, value text NOT NULL)")
        .execute(&mut conn)
        .await
        .unwrap();
    Some(conn)
}

async fn committed(conn: &mut PgConnection) -> Vec<(i32, String)> {
    sqlx::query_as("SELECT id, value FROM public.kel_proto_tx ORDER BY id")
        .fetch_all(conn)
        .await
        .unwrap()
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn round_trip_commits_one_typed_row_and_rolls_back_on_failure() {
    let Some(mut conn) = connect().await else {
        eprintln!("KEL_PROTO_TEST_DATABASE_URL unset; SQLx round trip skipped");
        return;
    };
    let report = fixture_sql::round_trip(&mut conn, "tok-1").await.unwrap();
    assert_eq!(report.rows, vec![(1, "tok-1".to_string())]);
    assert_eq!(report.types, vec!["int4", "text"]);
    assert_eq!(committed(&mut conn).await, vec![(1, "tok-1".to_string())]);

    // Duplicate primary key: the transaction must fail and leave state as-is.
    assert!(fixture_sql::round_trip(&mut conn, "tok-2").await.is_err());
    assert_eq!(committed(&mut conn).await, vec![(1, "tok-1".to_string())]);

    // Invalid input never reaches the database.
    assert!(fixture_sql::round_trip(&mut conn, "").await.is_err());

    sqlx::query("DROP TABLE public.kel_proto_tx")
        .execute(&mut conn)
        .await
        .unwrap();
}
