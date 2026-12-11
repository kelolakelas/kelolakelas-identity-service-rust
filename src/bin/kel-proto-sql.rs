//! `kel-proto-sql <token>`: one SQLx connection, BEGIN / bound INSERT /
//! SELECT / COMMIT against the collector-owned `public.kel_proto_tx`. Prints
//! only `{"rows":[[1,"<token>"]],"types":["int4","text"]}` from the decoded row.

use kelolakelas_identity_service_rust::fixture_sql;
use sqlx::{Connection, PgConnection};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let mut args = std::env::args().skip(1);
    let (Some(token), None) = (args.next(), args.next()) else {
        return Err("usage: kel-proto-sql <token>".into());
    };
    let url = std::env::var("DATABASE_URL").map_err(|_| "DATABASE_URL is required")?;
    let mut conn = PgConnection::connect(&url).await?;
    let report = fixture_sql::round_trip(&mut conn, &token).await?;
    conn.close().await?;
    println!("{}", serde_json::to_string(&report)?);
    Ok(())
}
