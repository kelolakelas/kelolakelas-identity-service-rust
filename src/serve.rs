//! The HTTP listener: Go `net/http` accept loop and per-connection deadlines.
//!
//! `serve` is the counterpart of Go's `Server.Serve`: accept, spawn a task per
//! connection, and on shutdown stop accepting and wait for the connections that
//! are still running. `connection` wires one accepted socket to hyper with the
//! `Clock` and `track` layer from `limits`, so the four Go timeouts are real
//! socket deadlines rather than handler checks.

use crate::limits::{Clock, Limited, Limits, track};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

/// Serve `app` on `listener` until `shutdown` resolves, then stop accepting,
/// tell every keep-alive connection to close after its current response (Go's
/// `Server.Shutdown` closes idle connections and waits for active ones), and
/// wait for them to finish.
pub async fn serve(
    listener: TcpListener,
    app: axum::Router,
    limits: Limits,
    shutdown: impl std::future::Future<Output = ()> + Send + 'static,
) -> Result<(), &'static str> {
    let (stop, mut stop_rx) = watch::channel(false);
    tokio::spawn(async move {
        shutdown.await;
        let _ = stop.send(true);
    });
    let mut connections = tokio::task::JoinSet::new();
    loop {
        tokio::select! {
            accepted = listener.accept() => {
                let (socket, _) = accepted.map_err(|_| "HTTP accept failed")?;
                let _ = socket.set_nodelay(true);
                let app = app.clone();
                connections.spawn(connection(socket, app, limits, stop_rx.clone()));
            }
            _ = stop_rx.changed() => break,
        }
    }
    drop(listener);
    while connections.join_next().await.is_some() {}
    Ok(())
}

async fn connection(
    socket: TcpStream,
    app: axum::Router,
    limits: Limits,
    mut stop: watch::Receiver<bool>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    use hyper_util::rt::{TokioExecutor, TokioIo};
    use hyper_util::server::conn::auto::Builder;
    use hyper_util::service::TowerToHyperService;

    let clock = Clock::new(limits);
    let io = Limited::new(socket, clock.clone());
    let app = app.layer(axum::middleware::from_fn_with_state(clock, track));
    let mut builder = Builder::new(TokioExecutor::new());
    builder.http1();
    let service = TowerToHyperService::new(app);
    let conn = builder.serve_connection(TokioIo::new(io), service);
    tokio::pin!(conn);
    tokio::select! {
        result = &mut conn => result?,
        _ = async {
            // Already shutting down: stop the keep-alive loop right away.
            if *stop.borrow() { return }
            let _ = stop.changed().await;
        } => {
            // Go's `Server.Shutdown`: idle connections close now, an active one
            // closes after its current response instead of being cut.
            conn.as_mut().graceful_shutdown();
            conn.await?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    async fn request(path: &str, body: &str) -> Vec<u8> {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let app = axum::Router::new()
            .route(
                "/body",
                axum::routing::post(|body: String| async move { body }),
            )
            .route(
                "/slow",
                axum::routing::get(|| async {
                    tokio::time::sleep(Duration::from_millis(350)).await;
                    "late"
                }),
            );
        let limits = Limits {
            read_header: Duration::from_secs(3),
            read: Duration::from_millis(200),
            write: if path == "slow" {
                Duration::from_millis(200)
            } else {
                Duration::from_secs(2)
            },
            idle: Duration::from_secs(3),
        };
        let task = tokio::spawn(serve(listener, app, limits, std::future::pending()));
        let mut socket = TcpStream::connect(address).await.unwrap();
        let head = format!("POST /{path} HTTP/1.1\r\nHost: x\r\nContent-Length: 10\r\n\r\n{body}");
        let head = if path == "slow" {
            "GET /slow HTTP/1.1\r\nHost: x\r\n\r\n"
        } else {
            &head
        };
        socket.write_all(head.as_bytes()).await.unwrap();
        let mut response = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(2), socket.read_to_end(&mut response))
            .await
            .unwrap();
        task.abort();
        response
    }
    #[tokio::test]
    async fn read_deadline_interrupts_partial_body() {
        let data = request("body", "short").await;
        assert!(data.starts_with(b"HTTP/1.1 400"));
    }
    #[tokio::test]
    async fn write_deadline_rejects_late_response() {
        assert!(request("slow", "").await.is_empty());
    }
}
