//! Identity-side spike server: gRPC (tenant, membership, health) and an Axum
//! fixture listener, both backed by a [`TenantStore`].
//!
//! Handler semantics mirror the Go Identity service
//! (`internal/delivery/grpc/tenant_handler.go` and `membership_service.go`):
//! the same response messages, the same InvalidArgument/Internal statuses and
//! the same tenant-isolation rule (a member of another tenant answers false).

use std::{
    collections::HashMap,
    convert::Infallible,
    future::Future,
    task::{Context, Poll},
};

use axum::{
    Json, Router,
    extract::{Query, State},
    routing::get,
};
use prost_types::{Struct, Value, value::Kind};
use serde::Serialize;
use tokio::net::TcpListener;
use tonic::{
    Request, Response, Status,
    body::Body,
    codegen::{BoxFuture, Service, http},
    server::{Grpc, NamedService, UnaryService},
    transport::{Server, server::TcpIncoming},
};
use uuid::Uuid;

use crate::contract::tenant::{TenantRpc, ValidateTenantRequest, ValidateTenantResponse};
use crate::store::TenantStore;

pub const TENANT_SERVICE: &str = "tenant.TenantService";
pub const MEMBERSHIP_SERVICE: &str = "tenant.MembershipService";
pub const CHECK_ACTIVE_MEMBERSHIP_PATH: &str = "/tenant.MembershipService/CheckActiveMembership";

type BoxError = Box<dyn std::error::Error + Send + Sync>;

/// Go `ValidateTenantStatus`: never an RPC error, the outcome is in the body.
pub async fn validate_tenant<S: TenantStore>(
    store: &S,
    request: ValidateTenantRequest,
) -> ValidateTenantResponse {
    let reply = |is_active: bool, message: String| ValidateTenantResponse { is_active, message };
    let Ok(tenant_id) = Uuid::parse_str(&request.tenant_id) else {
        return reply(false, "Invalid tenant ID format".into());
    };
    match store.tenant_status(tenant_id).await {
        Ok(None) => reply(false, "Tenant not found".into()),
        Err(error) => reply(false, format!("Database error: {error}")),
        Ok(Some(status)) if status != "active" => {
            reply(false, format!("Tenant status is {status}"))
        }
        Ok(Some(_)) => reply(true, "Tenant is active".into()),
    }
}

/// Go `structString`: a missing, non-string or empty value is "required".
pub(crate) fn struct_string<'a>(input: &'a Struct, key: &str) -> Result<&'a str, Status> {
    match input.fields.get(key).and_then(|value| value.kind.as_ref()) {
        Some(Kind::StringValue(value)) if !value.is_empty() => Ok(value),
        _ => Err(Status::invalid_argument(format!("{key} is required"))),
    }
}

fn struct_uuid(input: &Struct, key: &str) -> Result<Uuid, Status> {
    let value = struct_string(input, key)?;
    Uuid::parse_str(value).map_err(|_| Status::invalid_argument(format!("{key} must be a UUID")))
}

/// Go `CheckActiveMembership`: `{tenant_id, member_id}` -> `{active: bool}`.
/// A store failure is Internal so callers fail closed instead of guessing.
pub async fn check_active_membership<S: TenantStore>(
    store: &S,
    input: Struct,
) -> Result<Struct, Status> {
    let tenant_id = struct_uuid(&input, "tenant_id")?;
    let member_id = struct_uuid(&input, "member_id")?;
    let active = store
        .is_active_member(tenant_id, member_id)
        .await
        .map_err(|_| Status::internal("check membership: database error"))?;
    Ok(Struct {
        fields: [(
            "active".to_string(),
            Value {
                kind: Some(Kind::BoolValue(active)),
            },
        )]
        .into_iter()
        .collect(),
    })
}

/// `tenant.TenantService` over the canonical typed messages.
#[derive(Clone)]
pub struct TenantGrpc<S>(pub S);

/// `tenant.MembershipService` over a bare `google.protobuf.Struct`.
#[derive(Clone)]
pub struct MembershipGrpc<S>(pub S);

impl<S> NamedService for TenantGrpc<S> {
    const NAME: &'static str = TENANT_SERVICE;
}

impl<S> NamedService for MembershipGrpc<S> {
    const NAME: &'static str = MEMBERSHIP_SERVICE;
}

#[derive(Clone)]
struct ValidateCall<S>(S);

impl<S: TenantStore> UnaryService<ValidateTenantRequest> for ValidateCall<S> {
    type Response = ValidateTenantResponse;
    type Future = BoxFuture<Response<Self::Response>, Status>;

    fn call(&mut self, request: Request<ValidateTenantRequest>) -> Self::Future {
        let store = self.0.clone();
        Box::pin(async move {
            Ok(Response::new(
                validate_tenant(&store, request.into_inner()).await,
            ))
        })
    }
}

#[derive(Clone)]
struct MembershipCall<S>(S);

impl<S: TenantStore> UnaryService<Struct> for MembershipCall<S> {
    type Response = Struct;
    type Future = BoxFuture<Response<Self::Response>, Status>;

    fn call(&mut self, request: Request<Struct>) -> Self::Future {
        let store = self.0.clone();
        Box::pin(async move {
            check_active_membership(&store, request.into_inner())
                .await
                .map(Response::new)
        })
    }
}

fn unimplemented_method() -> BoxFuture<http::Response<Body>, Infallible> {
    Box::pin(async { Ok(Status::unimplemented("method outside spike").into_http()) })
}

impl<S: TenantStore> Service<http::Request<Body>> for TenantGrpc<S> {
    type Response = http::Response<Body>;
    type Error = Infallible;
    type Future = BoxFuture<Self::Response, Self::Error>;

    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, request: http::Request<Body>) -> Self::Future {
        if request.uri().path() != TenantRpc::ValidateTenantStatus.full_method() {
            // GetTenantPublicInfo is part of the descriptor but not this spike.
            return unimplemented_method();
        }
        let call = ValidateCall(self.0.clone());
        Box::pin(async move {
            Ok(Grpc::new(tonic_prost::ProstCodec::default())
                .unary(call, request)
                .await)
        })
    }
}

impl<S: TenantStore> Service<http::Request<Body>> for MembershipGrpc<S> {
    type Response = http::Response<Body>;
    type Error = Infallible;
    type Future = BoxFuture<Self::Response, Self::Error>;

    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, request: http::Request<Body>) -> Self::Future {
        if request.uri().path() != CHECK_ACTIVE_MEMBERSHIP_PATH {
            return unimplemented_method();
        }
        let call = MembershipCall(self.0.clone());
        Box::pin(async move {
            Ok(Grpc::new(tonic_prost::ProstCodec::default())
                .unary(call, request)
                .await)
        })
    }
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct TenantReply {
    pub is_active: bool,
    pub message: String,
}

async fn tenant_http<S: TenantStore>(
    State(store): State<S>,
    Query(query): Query<HashMap<String, String>>,
) -> Json<TenantReply> {
    let request = ValidateTenantRequest {
        tenant_id: query.get("tenant_id").cloned().unwrap_or_default(),
    };
    let result = validate_tenant(&store, request).await;
    Json(TenantReply {
        is_active: result.is_active,
        message: result.message,
    })
}

async fn health_http() -> &'static str {
    "ok"
}

/// Fixture-only Axum surface; not a production route.
pub fn router<S: TenantStore>(store: S) -> Router {
    Router::new()
        .route("/proto/tenant", get(tenant_http::<S>))
        .route("/health", get(health_http))
        .with_state(store)
}

/// Serve gRPC and Axum from one process until `shutdown` resolves or either
/// listener fails. Health reports the empty service as SERVING, like Go.
pub async fn serve<S, F>(
    store: S,
    grpc_listener: TcpListener,
    http_listener: TcpListener,
    shutdown: F,
) -> Result<(), BoxError>
where
    S: TenantStore,
    F: Future<Output = ()> + Send + 'static,
{
    let (_reporter, health) = tonic_health::server::health_reporter();
    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let wait = |mut rx: tokio::sync::watch::Receiver<bool>| async move {
        let _ = rx.wait_for(|stop| *stop).await;
    };
    let grpc = Server::builder()
        .add_service(health)
        .add_service(TenantGrpc(store.clone()))
        .add_service(MembershipGrpc(store.clone()))
        .serve_with_incoming_shutdown(TcpIncoming::from(grpc_listener), wait(stop_rx.clone()));
    let http = axum::serve(http_listener, router(store)).with_graceful_shutdown(wait(stop_rx));
    let grpc = async move { grpc.await.map_err(BoxError::from) };
    let http = async move { http.await.map_err(BoxError::from) };
    let trigger = async move {
        shutdown.await;
        let _ = stop_tx.send(true);
        Ok::<(), BoxError>(())
    };
    tokio::try_join!(grpc, http, trigger)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::MemoryTenantStore;

    const ACTIVE: Uuid = Uuid::from_u128(0x1111_1111_1111_4111_8111_1111_1111_1111);
    const SUSPENDED: Uuid = Uuid::from_u128(0x2222_2222_2222_4222_8222_2222_2222_2222);
    const OTHER: Uuid = Uuid::from_u128(0x3333_3333_3333_4333_8333_3333_3333_3333);
    const MEMBER: Uuid = Uuid::from_u128(0x4444_4444_4444_4444_8444_4444_4444_4444);
    const INACTIVE_MEMBER: Uuid = Uuid::from_u128(0x5555_5555_5555_4555_8555_5555_5555_5555);

    fn store() -> MemoryTenantStore {
        MemoryTenantStore::new(
            [
                (ACTIVE, "active"),
                (SUSPENDED, "suspended"),
                (OTHER, "active"),
            ],
            [((ACTIVE, MEMBER), true), ((ACTIVE, INACTIVE_MEMBER), false)],
        )
    }

    pub(crate) fn lookup(tenant: &str, member: &str) -> Struct {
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

    fn active_field(reply: &Struct) -> Option<&Kind> {
        reply.fields.get("active").and_then(|v| v.kind.as_ref())
    }

    async fn validate(store: &MemoryTenantStore, id: &str) -> ValidateTenantResponse {
        validate_tenant(
            store,
            ValidateTenantRequest {
                tenant_id: id.into(),
            },
        )
        .await
    }

    #[tokio::test]
    async fn validate_tenant_matches_every_go_branch() {
        let s = store();
        let active = validate(&s, &ACTIVE.to_string()).await;
        assert!(active.is_active);
        assert_eq!(active.message, "Tenant is active");

        let suspended = validate(&s, &SUSPENDED.to_string()).await;
        assert!(!suspended.is_active);
        assert_eq!(suspended.message, "Tenant status is suspended");

        let missing = validate(&s, &Uuid::nil().to_string()).await;
        assert!(!missing.is_active);
        assert_eq!(missing.message, "Tenant not found");

        for malformed in ["", "t-1", "not-a-uuid"] {
            let reply = validate(&s, malformed).await;
            assert!(!reply.is_active);
            assert_eq!(reply.message, "Invalid tenant ID format");
        }

        let failed = validate(&MemoryTenantStore::failing(), &ACTIVE.to_string()).await;
        assert!(!failed.is_active);
        assert!(failed.message.starts_with("Database error: "));
    }

    #[tokio::test]
    async fn membership_is_tenant_scoped_and_never_leaks_other_tenants() {
        let s = store();
        let own = check_active_membership(&s, lookup(&ACTIVE.to_string(), &MEMBER.to_string()))
            .await
            .unwrap();
        assert_eq!(active_field(&own), Some(&Kind::BoolValue(true)));

        for (tenant, member) in [
            (OTHER, MEMBER),           // member of another tenant
            (ACTIVE, INACTIVE_MEMBER), // deactivated member
            (ACTIVE, Uuid::from_u128(0x99)),
        ] {
            let reply =
                check_active_membership(&s, lookup(&tenant.to_string(), &member.to_string()))
                    .await
                    .unwrap();
            assert_eq!(active_field(&reply), Some(&Kind::BoolValue(false)));
        }
    }

    #[tokio::test]
    async fn membership_rejects_invalid_input_with_invalid_argument() {
        let s = store();
        let empty = check_active_membership(&s, Struct::default())
            .await
            .unwrap_err();
        assert_eq!(empty.code(), tonic::Code::InvalidArgument);
        assert_eq!(empty.message(), "tenant_id is required");

        let bad_tenant = check_active_membership(&s, lookup("nope", &MEMBER.to_string()))
            .await
            .unwrap_err();
        assert_eq!(bad_tenant.code(), tonic::Code::InvalidArgument);
        assert_eq!(bad_tenant.message(), "tenant_id must be a UUID");

        let mut no_member = lookup(&ACTIVE.to_string(), "");
        no_member.fields.remove("member_id");
        let missing = check_active_membership(&s, no_member).await.unwrap_err();
        assert_eq!(missing.message(), "member_id is required");

        let mut wrong_type = lookup(&ACTIVE.to_string(), "");
        wrong_type.fields.insert(
            "member_id".into(),
            Value {
                kind: Some(Kind::BoolValue(true)),
            },
        );
        let wrong = check_active_membership(&s, wrong_type).await.unwrap_err();
        assert_eq!(wrong.code(), tonic::Code::InvalidArgument);
    }

    #[tokio::test]
    async fn membership_store_failure_is_internal() {
        let error = check_active_membership(
            &MemoryTenantStore::failing(),
            lookup(&ACTIVE.to_string(), &MEMBER.to_string()),
        )
        .await
        .unwrap_err();
        assert_eq!(error.code(), tonic::Code::Internal);
        assert_eq!(error.message(), "check membership: database error");
    }

    #[test]
    fn pinned_async_families_construct() {
        // reqwest with the pinned rustls-manual-roots stack builds offline;
        // construction (not I/O) is the claim, so no network is touched.
        let _http = reqwest::Client::builder().build().expect("reqwest client");
        // redis client construction only parses the URL; no connection opens.
        let _redis = redis::Client::open("redis://127.0.0.1:6379/").expect("redis client");
        let _health = tonic_health::server::health_reporter();
    }
}
