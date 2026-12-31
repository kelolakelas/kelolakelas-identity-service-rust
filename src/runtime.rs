//! Identity runtime core. The KEL-249 fixture executable remains separate.
mod config;
use axum::{
    Json, Router,
    extract::{MatchedPath, Request, State},
    http::StatusCode,
    middleware::{self, Next},
    response::Response,
    routing::get,
};
use config::Config;
use serde_json::{Value, json};
use sqlx::{PgPool, postgres::PgPoolOptions};
use std::{
    sync::{Arc, OnceLock, Weak},
    time::{Duration, Instant},
};
use tokio::{
    net::TcpListener,
    signal::unix::{SignalKind, signal},
    sync::watch,
    time::timeout,
};
use tokio_stream::wrappers::TcpListenerStream;
use tonic_health::{
    pb::{
        HealthCheckRequest, HealthCheckResponse,
        health_server::{Health, HealthServer},
    },
    server::{HealthReporter, HealthService, WatchStream},
};

#[derive(Clone)]
struct Dependencies {
    database: Arc<PgPool>,
    cache: Option<redis::Client>,
}

async fn ready(State(deps): State<Dependencies>) -> (StatusCode, Json<Value>) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(1);
    let db = tokio::time::timeout_at(deadline, sqlx::query("SELECT 1").execute(&*deps.database))
        .await
        .is_ok_and(|r| r.is_ok());
    let redis = if let Some(cache) = deps.cache {
        tokio::time::timeout_at(deadline, async {
            let mut conn = cache.get_multiplexed_async_connection().await?;
            redis::cmd("PING").query_async::<String>(&mut conn).await
        })
        .await
        .is_ok_and(|r| r.is_ok())
    } else {
        false
    };
    let (code, status) = match (db, redis) {
        (false, _) => (StatusCode::SERVICE_UNAVAILABLE, "unavailable"),
        (true, false) => (StatusCode::OK, "degraded"),
        (true, true) => (StatusCode::OK, "healthy"),
    };
    (
        code,
        Json(
            json!({"service":"identity-service","status":status,"components":{
                "database":if db {"healthy"}else{"unavailable"},
                "redis":if redis {"healthy"}else{"degraded"}
            }}),
        ),
    )
}

fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
}

async fn log_http(req: Request, next: Next) -> Response {
    let start = Instant::now();
    let id = req
        .headers()
        .get("x-request-id")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| valid_id(s))
        .map(str::to_owned)
        .unwrap_or_else(|| uuid::Uuid::new_v4().simple().to_string());
    let method = req.method().clone();
    let route = req
        .extensions()
        .get::<MatchedPath>()
        .map(|p| p.as_str().to_owned())
        .unwrap_or_else(|| "unmatched".into());
    let mut response = next.run(req).await;
    if response
        .headers()
        .get("content-type")
        .is_some_and(|v| v == "application/json")
    {
        response.headers_mut().insert(
            "content-type",
            axum::http::HeaderValue::from_static("application/json; charset=utf-8"),
        );
    }
    response
        .headers_mut()
        .insert("x-request-id", id.parse().unwrap());
    println!(
        "{}",
        json!({"msg":"http request","request_id":id,"method":method.as_str(),"route":route,"status":response.status().as_u16(),"duration_ms":start.elapsed().as_millis()})
    );
    response
}

struct LoggedHealth(HealthService);
#[tonic::async_trait]
impl Health for LoggedHealth {
    async fn check(
        &self,
        req: tonic::Request<HealthCheckRequest>,
    ) -> Result<tonic::Response<HealthCheckResponse>, tonic::Status> {
        let start = Instant::now();
        let mut ids = req.metadata().get_all("x-request-id").iter();
        let id = ids
            .next()
            .and_then(|v| v.to_str().ok())
            .filter(|s| valid_id(s) && ids.next().is_none())
            .unwrap_or("")
            .to_owned();
        let result = self.0.check(req).await;
        let code = match &result {
            Ok(_) => "OK",
            Err(_) => "NotFound",
        };
        println!(
            "{}",
            json!({"msg":"grpc request","request_id":id,"method":"/grpc.health.v1.Health/Check","code":code,"duration_ms":start.elapsed().as_millis()})
        );
        result
    }
    type WatchStream = WatchStream;
    async fn watch(
        &self,
        req: tonic::Request<HealthCheckRequest>,
    ) -> Result<tonic::Response<Self::WatchStream>, tonic::Status> {
        self.0.watch(req).await
    }
}

async fn pool(
    options: sqlx::postgres::PgConnectOptions,
    max_connections: u32,
) -> Result<Arc<PgPool>, &'static str> {
    // SQLx has a lifetime and an open limit but no idle-count setting. A weak
    // reference avoids retaining the pool through its own release callback.
    let handle = Arc::new(OnceLock::<Weak<PgPool>>::new());
    let reference = handle.clone();
    let max_idle = 10usize.min(max_connections as usize);
    let db = PgPoolOptions::new()
        .max_connections(max_connections)
        .acquire_timeout(Duration::from_secs(5))
        .idle_timeout(None)
        .max_lifetime(Duration::from_secs(3600))
        .after_release(move |_, _| {
            let keep = reference
                .get()
                .and_then(Weak::upgrade)
                .is_some_and(|p| p.num_idle() < max_idle);
            Box::pin(async move { Ok(keep) })
        })
        .connect_with(options)
        .await
        .map_err(|_| "database unavailable")?;
    let db = Arc::new(db);
    let _ = handle.set(Arc::downgrade(&db));
    sqlx::query("SELECT 1")
        .execute(&*db)
        .await
        .map_err(|_| "database unavailable")?;
    Ok(db)
}

async fn stopped(mut stop: watch::Receiver<bool>) {
    if !*stop.borrow() {
        let _ = stop.changed().await;
    }
}

pub async fn run() -> Result<(), &'static str> {
    let cfg = Config::load()?;
    let database = pool(cfg.database, cfg.db_max_connections).await?;
    let routes = crate::rpc::routes((*database).clone(), cfg.require_tenant);
    let auth = crate::auth::routes((*database).clone(), cfg.cache.clone())?;
    let deps = Dependencies {
        database,
        cache: cfg.cache,
    };
    let app = Router::new()
        .route(
            "/health",
            get(|| async { Json(json!({"service":"identity-service","status":"healthy"})) }),
        )
        .route("/ready", get(ready))
        .with_state(deps)
        .merge(auth)
        .fallback(|| async { (StatusCode::NOT_FOUND, "404 page not found") })
        .layer(middleware::from_fn(log_http));
    let mut term = signal(SignalKind::terminate()).map_err(|_| "signal setup failed")?;
    let mut interrupt = signal(SignalKind::interrupt()).map_err(|_| "signal setup failed")?;
    let grpc_port = std::env::var("GRPC_PORT")
        .ok()
        .filter(|s| !s.is_empty())
        .map(|s| s.parse::<u16>().map_err(|_| "invalid GRPC_PORT"))
        .transpose()?
        .unwrap_or(50051);
    let grpc = TcpListener::bind(("0.0.0.0", grpc_port))
        .await
        .map_err(|_| "gRPC bind failed")?;
    let http = TcpListener::bind(("0.0.0.0", cfg.port))
        .await
        .map_err(|_| "HTTP bind failed")?;
    let (stop, rx) = watch::channel(false);
    let health = LoggedHealth(HealthService::from_health_reporter(HealthReporter::new()));
    let grpc = tonic::transport::Server::builder()
        .add_routes(routes)
        .add_service(HealthServer::new(health))
        .serve_with_incoming_shutdown(TcpListenerStream::new(grpc), stopped(rx.clone()));
    let http = crate::serve::serve(http, app, cfg.limits, stopped(rx));
    tokio::pin!(http, grpc);
    let (http_result, grpc_result) = tokio::select! {
        result=&mut http=>(Some(result),None),
        result=&mut grpc=>(None,Some(result)),
        _=term.recv()=>(None,None),
        _=interrupt.recv()=>(None,None),
    };
    let _ = stop.send(true);
    timeout(cfg.drain, async {
        let (http, grpc) = tokio::join!(
            async {
                match http_result {
                    Some(r) => r,
                    None => http.await,
                }
            },
            async {
                match grpc_result {
                    Some(r) => r,
                    None => grpc.await,
                }
            }
        );
        http?;
        grpc.map_err(|_| "gRPC server failed")
    })
    .await
    .map_err(|_| "shutdown deadline exceeded")?
}

/// Explicit operator recovery invalidates both outstanding challenges and sessions.
pub async fn grant_platform_admin(id: uuid::Uuid) -> Result<(), &'static str> {
    let failed = |_| "platform grant failed";
    let pool = PgPoolOptions::new()
        .connect_with(config::database()?)
        .await
        .map_err(failed)?;
    let mut tx = pool.begin().await.map_err(failed)?;
    sqlx::query("SELECT id FROM users WHERE id=$1 AND deleted_at IS NULL FOR SHARE")
        .bind(id)
        .fetch_one(&mut *tx)
        .await
        .map_err(failed)?;
    sqlx::query("INSERT INTO platform_admin_assignments(user_id,is_active,enrollment_allowed,factor_version)
        VALUES($1,true,true,1) ON CONFLICT(user_id) DO UPDATE SET is_active=true,factor_secret=NULL,
        enrollment_allowed=true,factor_version=platform_admin_assignments.factor_version+1,updated_at=now()")
        .bind(id).execute(&mut *tx).await.map_err(failed)?;
    sqlx::query("DELETE FROM platform_factor_challenges WHERE user_id=$1")
        .bind(id)
        .execute(&mut *tx)
        .await
        .map_err(failed)?;
    tx.commit().await.map_err(failed)
}
