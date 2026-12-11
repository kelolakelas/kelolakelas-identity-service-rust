//! `kel-proto-server`: fixture Identity peer for the KEL-249 proto spike.
//!
//! Serves gRPC on `KEL_PROTO_GRPC_LISTEN` and the fixture Axum listener on
//! `KEL_PROTO_HTTP_LISTEN` from one process, backed by `DATABASE_URL`. Runs
//! until SIGINT/SIGTERM.

use kelolakelas_identity_service_rust::{server, store::PgTenantStore};
use sqlx::postgres::PgPoolOptions;
use tokio::{
    net::TcpListener,
    signal::unix::{SignalKind, signal},
};

fn required(name: &str) -> Result<String, String> {
    std::env::var(name).map_err(|_| format!("{name} is required"))
}

async fn shutdown_signal() {
    let mut term = signal(SignalKind::terminate()).expect("install SIGTERM handler");
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        _ = term.recv() => {}
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let grpc_addr = required("KEL_PROTO_GRPC_LISTEN")?;
    let http_addr = required("KEL_PROTO_HTTP_LISTEN")?;
    let database_url = required("DATABASE_URL")?;
    let pool = PgPoolOptions::new()
        .max_connections(4)
        .connect(&database_url)
        .await?;
    let grpc = TcpListener::bind(&grpc_addr).await?;
    let http = TcpListener::bind(&http_addr).await?;
    server::serve(PgTenantStore::new(pool), grpc, http, shutdown_signal()).await
}
