use super::*;
use axum::{
    body::Bytes,
    extract::{Extension, Path, Query, Request},
    middleware::{self, Next},
};
use std::collections::HashMap;
mod config;
mod creator;
mod secrets;
type Result<T> = std::result::Result<T, Failure>;
#[derive(Clone, Copy, Debug)]
struct Failure(StatusCode, &'static str);
impl IntoResponse for Failure {
    fn into_response(self) -> Response {
        error(self.0, self.1)
    }
}
fn invalid(message: &'static str) -> Failure {
    Failure(StatusCode::BAD_REQUEST, message)
}
fn created(data: Value) -> Response {
    reply(StatusCode::CREATED, json!({"status":"success","data":data}))
}

pub(super) fn routes(auth: Auth) -> Router<Auth> {
    Router::new()
        .route("/configurations", get(config::inventory))
        .route("/configurations/{app}/{key}/history", get(config::history))
        .route(
            "/configurations/{app}/{key}/versions",
            post(config::version),
        )
        .route("/configurations/reports", post(config::report))
        .route("/secrets", get(secrets::inventory))
        .route("/secrets/{secret_key}/rotations", post(secrets::rotate))
        .route("/secrets/{secret_key}/rollback", post(secrets::rollback))
        .route("/secrets/rotations/{id}/reports", post(secrets::report))
        .route("/registration-policy", get(read))
        .route("/registration-policy/open", post(change))
        .route("/registration-policy/close", post(change))
        .route("/catalog-policy", get(read))
        .route("/catalog-policy/open", post(change))
        .route("/catalog-policy/close", post(change))
        .route("/fee-policy", get(read).post(change))
        .route("/creator-requests", get(creator::list))
        .route("/creator-requests/{id}/approve", post(creator::approve))
        .route("/creator-requests/{id}/reject", post(creator::reject))
        .route_layer(middleware::from_fn_with_state(auth, guard))
}
async fn guard(State(auth): State<Auth>, mut req: Request, next: Next) -> Response {
    match factor::operator(&auth, req.headers()).await {
        Ok(claims) => {
            req.extensions_mut().insert(claims.user_id);
            next.run(req).await
        }
        Err(response) => response,
    }
}

#[derive(Clone, Copy)]
struct Policy {
    app: &'static str,
    key: &'static str,
}
impl Policy {
    fn from_path(path: &str) -> Self {
        if path.contains("/fee-policy") {
            Self {
                app: "billing",
                key: "PLATFORM_FEE_POLICY",
            }
        } else if path.contains("/catalog-policy") {
            Self {
                app: "academic",
                key: "PUBLIC_CATALOG_OPEN",
            }
        } else {
            Self {
                app: "identity",
                key: "TENANT_REGISTRATION_OPEN",
            }
        }
    }
    fn unavailable(self) -> Failure {
        Failure(
            StatusCode::INTERNAL_SERVER_ERROR,
            match self.app {
                "billing" => "Platform fee policy unavailable",
                "academic" => "Public catalog policy unavailable",
                _ => "Registration policy unavailable",
            },
        )
    }
    fn failed(self) -> Failure {
        Failure(
            StatusCode::INTERNAL_SERVER_ERROR,
            match self.app {
                "billing" => "Platform fee policy was not updated",
                "academic" => "Public catalog policy was not updated",
                _ => "Registration policy was not updated",
            },
        )
    }
    fn conflict(self) -> Failure {
        Failure(
            StatusCode::CONFLICT,
            match self.app {
                "billing" => "Platform fee policy changed concurrently; read it again and retry",
                "academic" => "Public catalog policy changed concurrently; read it again and retry",
                _ => "Registration policy changed concurrently; read it again and retry",
            },
        )
    }
    async fn evaluate(self, auth: &Auth) -> Result<Value> {
        let mut conn = auth.db.acquire().await.map_err(|_| self.unavailable())?;
        let (desired, applied) = crate::rpc::applied_policy(&mut conn, self.app, self.key)
            .await
            .map_err(|_| self.unavailable())?;
        let mut data = json!({"application":self.app,"key":self.key,"environment":"platform","desired_version":desired,"applied_version":applied.as_ref().map_or(0,|v|v.0)});
        if self.app == "billing" {
            let (bps, fixed) = match applied {
                None => (0, 0),
                Some((_, ref raw)) => serde_json::from_str::<String>(raw)
                    .ok()
                    .and_then(|s| crate::rpc::parse_fee(&s))
                    .ok_or(self.unavailable())?,
            };
            data["applied"] = json!(desired == 0 || applied.is_some());
            data["percent_bps"] = json!(bps);
            data["fixed_fee"] = json!(fixed);
        } else {
            data["open"] = json!(match applied {
                None => self.app == "identity" || desired == 0,
                Some((_, v)) => serde_json::from_str::<bool>(&v).map_err(|_| self.unavailable())?,
            });
        }
        Ok(data)
    }
}
async fn read(State(auth): State<Auth>, uri: axum::http::Uri) -> Result<Response> {
    Ok(success(
        Policy::from_path(uri.path()).evaluate(&auth).await?,
    ))
}
#[derive(Deserialize)]
struct Fee {
    percent_bps: i64,
    fixed_fee: i64,
}
async fn change(
    State(auth): State<Auth>,
    Extension(actor): Extension<Uuid>,
    uri: axum::http::Uri,
    body: Bytes,
) -> Result<Response> {
    let policy = Policy::from_path(uri.path());
    let value = if policy.app == "billing" {
        let input: Fee = serde_json::from_slice(&body)
            .map_err(|_| invalid("percent_bps and fixed_fee are required integers"))?;
        if !(0..=2000).contains(&input.percent_bps) || !(0..=50000).contains(&input.fixed_fee) {
            return Err(invalid(
                "percent_bps must be 0-2000 and fixed_fee must be 0-50000",
            ));
        }
        json!(format!(
            "percent_bps={},fixed_fee={}",
            input.percent_bps, input.fixed_fee
        ))
    } else {
        json!(uri.path().ends_with("/open"))
    };
    let expected = policy.evaluate(&auth).await.map_err(|_| policy.failed())?["desired_version"]
        .as_i64()
        .ok_or(policy.failed())?;
    let mut tx = auth.db.begin().await.map_err(|_| policy.failed())?;
    config::append(
        &mut tx,
        (policy.app, "platform", policy.key),
        actor,
        expected,
        value,
        None,
    )
    .await
    .map_err(|e| {
        if e.0 == StatusCode::CONFLICT {
            policy.conflict()
        } else {
            policy.failed()
        }
    })?;
    tx.commit().await.map_err(|_| policy.failed())?;
    Ok(success(
        policy.evaluate(&auth).await.map_err(|_| policy.failed())?,
    ))
}
