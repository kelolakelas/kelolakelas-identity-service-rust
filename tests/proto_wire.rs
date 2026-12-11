//! Loopback wire tests for `server::serve`: real HTTP/2 gRPC frames and a real
//! HTTP/1 request against an in-memory store. No database or network egress.

use std::time::Duration;

use kelolakelas_identity_service_rust::{
    server,
    store::MemoryTenantStore,
    tenant::{ValidateTenantRequest, ValidateTenantResponse},
};
use prost_types::{Struct, Value, value::Kind};
use tokio::{net::TcpListener, sync::oneshot};
use tonic::{
    Code, Request, Status,
    client::Grpc,
    codegen::http::uri::PathAndQuery,
    transport::{Channel, Endpoint},
};
use tonic_health::pb::{HealthCheckRequest, health_check_response::ServingStatus, health_client};
use uuid::Uuid;

const ACTIVE: Uuid = Uuid::from_u128(0x1111_1111_1111_4111_8111_1111_1111_1111);
const OTHER: Uuid = Uuid::from_u128(0x3333_3333_3333_4333_8333_3333_3333_3333);
const MEMBER: Uuid = Uuid::from_u128(0x4444_4444_4444_4444_8444_4444_4444_4444);

struct Running {
    channel: Channel,
    http: String,
    stop: Option<oneshot::Sender<()>>,
    task: tokio::task::JoinHandle<()>,
}

async fn start() -> Running {
    let store = MemoryTenantStore::new(
        [(ACTIVE, "active"), (OTHER, "active")],
        [((ACTIVE, MEMBER), true)],
    );
    let grpc = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let http = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let grpc_addr = grpc.local_addr().unwrap();
    let http_addr = http.local_addr().unwrap();
    let (stop, stopped) = oneshot::channel::<()>();
    let task = tokio::spawn(async move {
        server::serve(store, grpc, http, async {
            let _ = stopped.await;
        })
        .await
        .expect("server exits cleanly");
    });
    let channel = Endpoint::from_shared(format!("http://{grpc_addr}"))
        .unwrap()
        .connect_timeout(Duration::from_secs(2))
        .connect()
        .await
        .unwrap();
    Running {
        channel,
        http: format!("http://{http_addr}"),
        stop: Some(stop),
        task,
    }
}

impl Running {
    async fn shutdown(mut self) {
        self.stop.take().unwrap().send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(5), self.task)
            .await
            .expect("graceful shutdown")
            .unwrap();
    }
}

async fn unary<In, Out>(channel: &Channel, path: &'static str, input: In) -> Result<Out, Status>
where
    In: prost::Message + Send + Sync + 'static,
    Out: prost::Message + Default + Send + Sync + 'static,
{
    let mut grpc = Grpc::new(channel.clone());
    grpc.ready()
        .await
        .map_err(|e| Status::unavailable(e.to_string()))?;
    grpc.unary(
        Request::new(input),
        PathAndQuery::from_static(path),
        tonic_prost::ProstCodec::default(),
    )
    .await
    .map(|response| response.into_inner())
}

fn lookup(tenant: Uuid, member: Uuid) -> Struct {
    Struct {
        fields: [("tenant_id", tenant), ("member_id", member)]
            .into_iter()
            .map(|(k, v)| {
                (
                    k.to_string(),
                    Value {
                        kind: Some(Kind::StringValue(v.to_string())),
                    },
                )
            })
            .collect(),
    }
}

#[tokio::test]
async fn grpc_and_http_surfaces_answer_like_the_go_peer() {
    let running = start().await;
    let channel = &running.channel;

    let tenant: ValidateTenantResponse = unary(
        channel,
        "/tenant.TenantService/ValidateTenantStatus",
        ValidateTenantRequest {
            tenant_id: ACTIVE.to_string(),
        },
    )
    .await
    .unwrap();
    assert!(tenant.is_active);
    assert_eq!(tenant.message, "Tenant is active");

    let membership = "/tenant.MembershipService/CheckActiveMembership";
    let own: Struct = unary(channel, membership, lookup(ACTIVE, MEMBER))
        .await
        .unwrap();
    assert_eq!(own.fields["active"].kind, Some(Kind::BoolValue(true)));
    // Tenant isolation over the wire: the same member under another tenant.
    let foreign: Struct = unary(channel, membership, lookup(OTHER, MEMBER))
        .await
        .unwrap();
    assert_eq!(foreign.fields["active"].kind, Some(Kind::BoolValue(false)));

    let empty = unary::<_, Struct>(channel, membership, Struct::default())
        .await
        .unwrap_err();
    assert_eq!(empty.code(), Code::InvalidArgument);

    let unknown = unary::<_, Struct>(
        channel,
        "/tenant.TenantService/GetTenantPublicInfo",
        Struct::default(),
    )
    .await
    .unwrap_err();
    assert_eq!(unknown.code(), Code::Unimplemented);

    let health = health_client::HealthClient::new(channel.clone())
        .check(HealthCheckRequest {
            service: String::new(),
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(health.status, ServingStatus::Serving as i32);

    let http = reqwest::Client::builder().build().unwrap();
    let response = http
        .get(format!("{}/proto/tenant", running.http))
        .query(&[("tenant_id", ACTIVE.to_string())])
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    let body: serde_json::Value = response.json().await.unwrap();
    assert_eq!(
        body,
        serde_json::json!({"is_active": true, "message": "Tenant is active"})
    );

    let missing: serde_json::Value = http
        .get(format!("{}/proto/tenant", running.http))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        missing,
        serde_json::json!({"is_active": false, "message": "Invalid tenant ID format"})
    );

    running.shutdown().await;
}
