//! Real PostgreSQL 18 integration tests for Identity HTTP API and gRPC TenantStore.

use std::{
    process::Stdio,
    sync::{Arc, Mutex},
    time::Duration,
};

use axum::{Json as AxumJson, Router, extract::State, http::StatusCode, routing::post};
use kelolakelas_identity_service_rust::{
    server,
    store::PgTenantStore,
    tenant::{ValidateTenantRequest, ValidateTenantResponse},
};
use prost_types::{Struct, Value as ProtoValue, value::Kind};
use reqwest::Client;
use serde_json::{Value, json};
use sqlx::PgPool;
use tokio::{net::TcpListener, process::Command, sync::oneshot, time::timeout};
use tonic::{
    Request, Status,
    client::Grpc,
    codegen::http::uri::PathAndQuery,
    transport::{Channel, Endpoint},
};
use uuid::Uuid;

fn database_url() -> Option<String> {
    if let Ok(url) =
        std::env::var("TEST_DATABASE_URL").or_else(|_| std::env::var("KEL_PROTO_TEST_DATABASE_URL"))
        && !url.trim().is_empty()
    {
        return Some(url);
    }
    if std::env::var("CI_REQUIRE_DB_TESTS").as_deref() == Ok("1") {
        panic!("CI_REQUIRE_DB_TESTS=1 but TEST_DATABASE_URL is not set");
    }
    None
}

async fn free_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    listener.local_addr().unwrap().port()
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
    .map(|r| r.into_inner())
}

fn membership_req(tenant: Uuid, member: Uuid) -> Struct {
    Struct {
        fields: [("tenant_id", tenant), ("member_id", member)]
            .into_iter()
            .map(|(k, v)| {
                (
                    k.to_string(),
                    ProtoValue {
                        kind: Some(Kind::StringValue(v.to_string())),
                    },
                )
            })
            .collect(),
    }
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn pg_tenant_store_and_grpc_validate_against_real_db() {
    let Some(url) = database_url() else {
        return;
    };
    let pool = PgPool::connect(&url).await.expect("connect test postgres");

    let active_tenant = Uuid::new_v4();
    let other_tenant = Uuid::new_v4();
    let suspended_tenant = Uuid::new_v4();
    let user_id = Uuid::new_v4();
    let inactive_user_id = Uuid::new_v4();
    let active_member = Uuid::new_v4();
    let inactive_member = Uuid::new_v4();

    sqlx::query("INSERT INTO tenants(id, name, status) VALUES ($1,$2,'active'), ($3,$4,'active'), ($5,$6,'suspended')")
        .bind(active_tenant)
        .bind(format!("Active-{}", active_tenant.simple()))
        .bind(other_tenant)
        .bind(format!("Other-{}", other_tenant.simple()))
        .bind(suspended_tenant)
        .bind(format!("Suspended-{}", suspended_tenant.simple()))
        .execute(&pool)
        .await
        .unwrap();

    sqlx::query(
        "INSERT INTO users(id, email, password_hash, first_name, last_name)
         VALUES ($1, $2, 'fixture-hash', 'Test', 'User'), ($3, $4, 'fixture-hash', 'Inactive', 'User')",
    )
    .bind(user_id)
    .bind(format!("grpc-{}@example.test", user_id.simple()))
    .bind(inactive_user_id)
    .bind(format!("grpc-inactive-{}@example.test", inactive_user_id.simple()))
    .execute(&pool)
    .await
    .unwrap();

    let role_id: Uuid = sqlx::query_scalar(
        "SELECT id FROM roles WHERE tenant_id IS NULL AND name='Creator' LIMIT 1",
    )
    .fetch_one(&pool)
    .await
    .unwrap();

    sqlx::query(
        "INSERT INTO tenant_members(id, tenant_id, user_id, role_id, is_active)
         VALUES ($1,$2,$3,$4,true), ($5,$2,$6,$4,false)",
    )
    .bind(active_member)
    .bind(active_tenant)
    .bind(user_id)
    .bind(role_id)
    .bind(inactive_member)
    .bind(inactive_user_id)
    .execute(&pool)
    .await
    .unwrap();

    let grpc = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let http = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let grpc_addr = grpc.local_addr().unwrap();
    let (stop, rx) = oneshot::channel::<()>();
    let task = tokio::spawn(async move {
        server::serve(PgTenantStore::new(pool), grpc, http, async {
            let _ = rx.await;
        })
        .await
        .unwrap();
    });

    let channel = Endpoint::from_shared(format!("http://{grpc_addr}"))
        .unwrap()
        .connect_timeout(Duration::from_secs(2))
        .connect()
        .await
        .unwrap();

    let active_res: ValidateTenantResponse = unary(
        &channel,
        "/tenant.TenantService/ValidateTenantStatus",
        ValidateTenantRequest {
            tenant_id: active_tenant.to_string(),
        },
    )
    .await
    .unwrap();
    assert!(active_res.is_active);

    let suspended_res: ValidateTenantResponse = unary(
        &channel,
        "/tenant.TenantService/ValidateTenantStatus",
        ValidateTenantRequest {
            tenant_id: suspended_tenant.to_string(),
        },
    )
    .await
    .unwrap();
    assert!(!suspended_res.is_active);

    let missing_res: ValidateTenantResponse = unary(
        &channel,
        "/tenant.TenantService/ValidateTenantStatus",
        ValidateTenantRequest {
            tenant_id: Uuid::new_v4().to_string(),
        },
    )
    .await
    .unwrap();
    assert!(!missing_res.is_active);

    for (tid, mid, expected) in [
        (active_tenant, active_member, true),
        (other_tenant, active_member, false),
        (active_tenant, inactive_member, false),
    ] {
        let out: Struct = unary(
            &channel,
            "/tenant.MembershipService/CheckActiveMembership",
            membership_req(tid, mid),
        )
        .await
        .unwrap();
        let flag = out
            .fields
            .get("active")
            .and_then(|v| match &v.kind {
                Some(Kind::BoolValue(b)) => Some(*b),
                _ => None,
            })
            .unwrap_or(false);
        assert_eq!(flag, expected, "tenant={tid} member={mid}");
    }

    let _ = stop.send(());
    timeout(Duration::from_secs(5), task)
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn identity_server_auth_lockout_refresh_rbac_and_reset_flow() {
    let Some(url) = database_url() else {
        return;
    };

    // Start loopback Resend sink to capture password reset emails.
    let emails: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
    let emails_ref = emails.clone();
    let sink_app =
        Router::new()
            .route(
                "/emails",
                post(
                    |State(store): State<Arc<Mutex<Vec<Value>>>>,
                     AxumJson(body): AxumJson<Value>| async move {
                        store.lock().unwrap().push(body);
                        (StatusCode::OK, AxumJson(json!({"id": "email-1"})))
                    },
                ),
            )
            .with_state(emails_ref);
    let sink_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let sink_addr = sink_listener.local_addr().unwrap();
    let (sink_stop, sink_rx) = oneshot::channel::<()>();
    tokio::spawn(async move {
        let _ = axum::serve(sink_listener, sink_app)
            .with_graceful_shutdown(async {
                let _ = sink_rx.await;
            })
            .await;
    });

    let port = free_port().await;
    let grpc_port = free_port().await;
    let internal_cred = "identity-test-internal-secret";
    let mut child = Command::new(env!("CARGO_BIN_EXE_identity-server"))
        .env_clear()
        .envs([
            ("PORT", port.to_string()),
            ("GRPC_PORT", grpc_port.to_string()),
            ("DATABASE_URL", url.clone()),
            ("JWT_SECRET", "identity-test-jwt-secret".into()),
            ("PLATFORM_FACTOR_KEY", "a".repeat(64)),
            ("INTERNAL_SERVICE_CREDENTIAL", internal_cred.into()),
            ("LOGIN_FAILURE_THRESHOLD", "3".into()),
            ("LOGIN_LOCKOUT_MINUTES", "5".into()),
            ("RESEND_BASE_URL", format!("http://{sink_addr}")),
            ("RESEND_API_KEY", "re_test_key".into()),
            ("RESEND_FROM_EMAIL", "noreply@example.test".into()),
            ("APP_URL", "http://localhost:3000".into()),
        ])
        .kill_on_drop(true)
        .stderr(Stdio::inherit())
        .spawn()
        .expect("spawn identity-server");

    let base = format!("http://127.0.0.1:{port}");
    let client = Client::builder()
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();

    timeout(Duration::from_secs(10), async {
        loop {
            if let Ok(r) = client.get(format!("{base}/ready")).send().await
                && r.status() == StatusCode::OK
            {
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("identity-server ready");

    // 1. Register user (case-insensitive duplicate rejected 409).
    let email = format!("Creator-{}@Example.Test", Uuid::new_v4().simple());
    let reg = client
        .post(format!("{base}/api/v1/auth/register"))
        .json(&json!({
            "email": email,
            "password": "Password123!",
            "first_name": "Budi",
            "last_name": "Santoso"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(reg.status(), StatusCode::CREATED);

    let dup = client
        .post(format!("{base}/api/v1/auth/register"))
        .json(&json!({
            "email": email.to_lowercase(),
            "password": "Password123!",
            "first_name": "Budi",
            "last_name": "Dupe"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(dup.status(), StatusCode::CONFLICT);

    // 2. Login, refresh token rotation, reuse detection, and /me.
    let login: Value = client
        .post(format!("{base}/api/v1/auth/login"))
        .json(&json!({"email": email.to_lowercase(), "password": "Password123!"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let access_token = login["data"]["token"].as_str().unwrap().to_string();
    let refresh_1 = login["data"]["refresh_token"].as_str().unwrap().to_string();

    let me = client
        .get(format!("{base}/api/v1/auth/me"))
        .bearer_auth(&access_token)
        .send()
        .await
        .unwrap();
    assert_eq!(me.status(), StatusCode::OK);

    let refreshed: Value = client
        .post(format!("{base}/api/v1/auth/refresh"))
        .json(&json!({"refresh_token": refresh_1}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let refresh_2 = refreshed["data"]["refresh_token"]
        .as_str()
        .unwrap()
        .to_string();
    assert_ne!(refresh_1, refresh_2);

    // Reusing rotated token fails 401 and revokes the family.
    let reuse = client
        .post(format!("{base}/api/v1/auth/refresh"))
        .json(&json!({"refresh_token": refresh_1}))
        .send()
        .await
        .unwrap();
    assert_eq!(reuse.status(), StatusCode::UNAUTHORIZED);

    let after_reuse = client
        .post(format!("{base}/api/v1/auth/refresh"))
        .json(&json!({"refresh_token": refresh_2}))
        .send()
        .await
        .unwrap();
    assert_eq!(after_reuse.status(), StatusCode::UNAUTHORIZED);

    // 3. Register tenant with Creator -> login -> list permissions & roles -> invite & revoke -> device push token.
    let creator_email = format!("owner-{}@example.test", Uuid::new_v4().simple());
    let tenant_res = client
        .post(format!("{base}/api/v1/tenants/register"))
        .json(&json!({
            "email": creator_email,
            "password": "Password123!",
            "first_name": "Budi",
            "last_name": "Owner",
            "tenant_name": format!("Bimbel Merdeka {}", Uuid::new_v4().simple())
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(tenant_res.status(), StatusCode::CREATED);
    let tenant_body: Value = tenant_res.json().await.unwrap();
    let tenant_id = tenant_body["data"]["tenant"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    let login_tenant: Value = client
        .post(format!("{base}/api/v1/auth/login"))
        .json(&json!({"email": creator_email, "password": "Password123!"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let tenant_tok = login_tenant["data"]["token"].as_str().unwrap().to_string();
    assert_eq!(login_tenant["data"]["tenant_id"], tenant_id);

    let perms = client
        .get(format!("{base}/api/v1/permissions"))
        .bearer_auth(&tenant_tok)
        .send()
        .await
        .unwrap();
    assert_eq!(perms.status(), StatusCode::OK);

    let roles: Value = client
        .get(format!("{base}/api/v1/roles"))
        .bearer_auth(&tenant_tok)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let teacher_role_id = roles["data"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["name"] == "Teacher")
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();

    // Invite teacher and revoke invitation.
    let inv_res = client
        .post(format!("{base}/api/v1/invitations"))
        .bearer_auth(&tenant_tok)
        .json(&json!({
            "role_id": teacher_role_id,
            "email": format!("teacher-{}@example.test", Uuid::new_v4().simple())
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(inv_res.status(), StatusCode::CREATED);
    let inv_body: Value = inv_res.json().await.unwrap();
    let inv_id = inv_body["data"]["id"].as_str().unwrap();

    let revoke = client
        .delete(format!("{base}/api/v1/invitations/{inv_id}"))
        .bearer_auth(&tenant_tok)
        .send()
        .await
        .unwrap();
    assert_eq!(revoke.status(), StatusCode::NO_CONTENT);

    // 4. Push token upsert + internal query.
    let put_dev = client
        .put(format!("{base}/api/v1/devices/push-token"))
        .bearer_auth(&tenant_tok)
        .json(&json!({
            "device_id": format!("dev-{}", Uuid::new_v4()),
            "platform": "ios",
            "provider": "apns",
            "token": format!("apns-tok-{}", Uuid::new_v4().simple()),
            "app_version": "1.0.0"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(put_dev.status(), StatusCode::OK);

    let q_unauth = client
        .post(format!("{base}/internal/devices/push-tokens/query"))
        .json(&json!({"user_ids": []}))
        .send()
        .await
        .unwrap();
    assert_eq!(q_unauth.status(), StatusCode::UNAUTHORIZED);

    // 5. Password reset sends email to loopback sink and resets password.
    let reset_req = client
        .post(format!("{base}/api/v1/auth/password-reset/request"))
        .json(&json!({"email": email.to_lowercase()}))
        .send()
        .await
        .unwrap();
    assert_eq!(reset_req.status(), StatusCode::OK);

    let captured_token = {
        let guard = emails.lock().unwrap();
        let reset_email = guard
            .iter()
            .find(|e| {
                e["html"]
                    .as_str()
                    .is_some_and(|h| h.contains("reset-password?token="))
            })
            .expect("expected a password reset email");
        let html = reset_email["html"].as_str().unwrap();
        html.split("token=")
            .nth(1)
            .unwrap()
            .split('"')
            .next()
            .unwrap()
            .to_string()
    };

    let confirm = client
        .post(format!("{base}/api/v1/auth/password-reset/confirm"))
        .json(&json!({"token": captured_token, "password": "NewPassword456!"}))
        .send()
        .await
        .unwrap();
    assert_eq!(confirm.status(), StatusCode::OK);

    // Old password rejected, new password accepted.
    let old_login = client
        .post(format!("{base}/api/v1/auth/login"))
        .json(&json!({"email": email.to_lowercase(), "password": "Password123!"}))
        .send()
        .await
        .unwrap();
    assert_eq!(old_login.status(), StatusCode::UNAUTHORIZED);

    let new_login = client
        .post(format!("{base}/api/v1/auth/login"))
        .json(&json!({"email": email.to_lowercase(), "password": "NewPassword456!"}))
        .send()
        .await
        .unwrap();
    assert_eq!(new_login.status(), StatusCode::OK);

    // 6. Lockout after threshold failed attempts (threshold = 3).
    let lockout_email = format!("lock-{}@example.test", Uuid::new_v4().simple());
    let reg_lock = client
        .post(format!("{base}/api/v1/auth/register"))
        .json(&json!({
            "email": lockout_email,
            "password": "ValidPassword1!",
            "first_name": "Lock",
            "last_name": "Test"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(reg_lock.status(), StatusCode::CREATED);

    for _ in 0..3 {
        let bad = client
            .post(format!("{base}/api/v1/auth/login"))
            .json(&json!({"email": lockout_email, "password": "WrongPassword!"}))
            .send()
            .await
            .unwrap();
        assert_eq!(bad.status(), StatusCode::UNAUTHORIZED);
    }
    let locked_out = client
        .post(format!("{base}/api/v1/auth/login"))
        .json(&json!({"email": lockout_email, "password": "ValidPassword1!"}))
        .send()
        .await
        .unwrap();
    assert_eq!(locked_out.status(), StatusCode::UNAUTHORIZED);

    // Clean shutdown.
    let pid = child.id().unwrap().to_string();
    let _ = Command::new("/bin/kill")
        .args(["-TERM", &pid])
        .status()
        .await;
    let status = timeout(Duration::from_secs(10), child.wait())
        .await
        .unwrap()
        .unwrap();
    assert!(status.success(), "exit status: {status}");
    let _ = sink_stop.send(());
}
