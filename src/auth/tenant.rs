use super::*;
use axum::{
    extract::{Path, Query},
    routing::{delete, put},
};
use sqlx::PgConnection;
use std::collections::HashMap;
mod creator;
pub(super) mod invitations;
mod members;
mod roles;
mod settings;

pub(super) fn routes() -> Router<Auth> {
    Router::new()
        .route("/tenants/register", post(settings::register))
        .route("/tenants/{id}/public", get(settings::public))
        .route(
            "/tenant/settings",
            get(settings::read).patch(settings::update),
        )
        .route(
            "/tenants/settings",
            get(settings::read).patch(settings::update),
        )
        .route(
            "/tenant/settings/location",
            get(settings::location).put(settings::set_location),
        )
        .route(
            "/creator-requests",
            get(creator::list).post(creator::create),
        )
        .route("/permissions", get(roles::permissions))
        .route("/roles", get(roles::list).post(roles::create))
        .route("/roles/{id}", put(roles::update).delete(roles::remove))
        .route("/members", get(members::list))
        .route("/members/me/membership", get(members::own))
        .route("/members/{id}", get(members::read).delete(members::remove))
        .route("/members/{id}/role", put(members::change))
        .route("/tutors", get(members::tutors))
        .route(
            "/invitations",
            get(invitations::list).post(invitations::create),
        )
        .route("/invitations/{id}", delete(invitations::revoke))
        .route("/invitations/verify", get(invitations::verify))
        .route("/invitations/register", post(invitations::register))
        .route("/invitations/accept", post(invitations::accept))
}

#[derive(Clone, Copy)]
struct Failure(StatusCode, &'static str);
impl IntoResponse for Failure {
    fn into_response(self) -> Response {
        error(self.0, self.1)
    }
}
impl From<sqlx::Error> for Failure {
    fn from(_: sqlx::Error) -> Self {
        Failure(StatusCode::INTERNAL_SERVER_ERROR, "Request failed")
    }
}
type Result<T> = std::result::Result<T, Failure>;
type Payload<T> = std::result::Result<Json<T>, JsonRejection>;
type Params = HashMap<String, String>;
type Tx = sqlx::Transaction<'static, sqlx::Postgres>;
const DENIED: Failure = Failure(StatusCode::FORBIDDEN, "Permission denied");
const INVALID: Failure = Failure(StatusCode::BAD_REQUEST, "Invalid request payload");
const SESSION: Failure = Failure(StatusCode::UNAUTHORIZED, "Invalid session");
const CREATOR: Failure = Failure(
    StatusCode::FORBIDDEN,
    "Creator role requires platform approval",
);
const DUPLICATE: Failure = Failure(StatusCode::CONFLICT, "User with this email already exists");

fn response(message: &str, data: Value) -> Response {
    reply(
        StatusCode::OK,
        json!({"status":"success","message":message,"data":data}),
    )
}
fn created(message: &str, data: Value) -> Response {
    reply(
        StatusCode::CREATED,
        json!({"status":"success","message":message,"data":data}),
    )
}

fn principal(auth: &Auth, headers: &HeaderMap) -> Result<Claims> {
    let claims = Claims::verify_any(
        bearer(headers),
        &auth.secret,
        auth.previous_secret.as_deref(),
    )
    .filter(|c| !c.user_id.is_nil() && c.iat.is_some() && c.exp.is_some())
    .ok_or(SESSION)?;
    if claims.is_parent || claims.is_platform_admin || claims.platform_pending {
        return Err(DENIED);
    }
    Ok(claims)
}

async fn authorize(auth: &Auth, headers: &HeaderMap, permission: &str) -> Result<(Tx, Claims)> {
    let claims = principal(auth, headers)?;
    let mut tx = auth.db.begin().await?;
    // Serialize tenant mutations and recheck the caller's live membership before every grant.
    let mutation = matches!(
        permission,
        "role:create"
            | "role:update"
            | "role:delete"
            | "member:invite"
            | "member:update"
            | "member:delete"
            | "tenant:update"
    );
    if mutation {
        sqlx::query("SELECT id FROM tenants WHERE id=$1 AND deleted_at IS NULL AND status='active' FOR UPDATE")
            .bind(claims.tenant_id).fetch_optional(&mut *tx).await?.ok_or(DENIED)?;
    }
    let row=sqlx::query("SELECT u.session_valid_after,EXISTS(SELECT 1 FROM role_permissions rp JOIN permissions p ON p.id=rp.permission_id
        WHERE rp.role_id=r.id AND p.name=$5) AS permitted
        FROM tenant_members m JOIN users u ON m.user_id=u.id JOIN roles r ON m.role_id=r.id JOIN tenants t ON t.id=m.tenant_id
        WHERE m.tenant_id=$1 AND m.user_id=$2 AND m.id=$3 AND m.role_id=$4 AND m.is_active AND m.deleted_at IS NULL
        AND NOT u.is_parent AND u.deleted_at IS NULL AND t.status='active' AND t.deleted_at IS NULL
        AND (r.tenant_id IS NULL OR r.tenant_id=t.id) FOR SHARE OF u,m,r")
        .bind(claims.tenant_id).bind(claims.user_id).bind(claims.member_id).bind(claims.role_id).bind(permission)
        .fetch_optional(&mut *tx).await?.ok_or(DENIED)?;
    if !claims.valid_after(row.get("session_valid_after")) {
        return Err(SESSION);
    }
    if !permission.is_empty() && !row.get::<bool, _>("permitted") {
        return Err(DENIED);
    }
    Ok((tx, claims))
}

async fn invalidate(auth: &Auth, tenant: Uuid, role: Uuid) {
    let Some(cache) = &auth.cache else { return };
    let _ = tokio::time::timeout(Duration::from_secs(1), async {
        let mut conn = cache.get_multiplexed_async_connection().await?;
        redis::cmd("DEL")
            .arg(format!("tenant:{tenant}:role:{role}:permissions"))
            .query_async::<()>(&mut conn)
            .await
    })
    .await;
}

fn text(value: &str, max: usize) -> bool {
    !value.is_empty() && value.chars().count() <= max
}
fn parse_id(id: &str, message: &'static str) -> Result<Uuid> {
    Uuid::parse_str(id).map_err(|_| Failure(StatusCode::BAD_REQUEST, message))
}
fn json_row(row: PgRow) -> Result<Value> {
    let mut data: Value = serde_json::from_str(row.get::<&str, _>("data")).map_err(|_| {
        Failure(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Invalid database response",
        )
    })?;
    for key in [
        "created_at",
        "updated_at",
        "expires_at",
        "location_updated_at",
        "decided_at",
    ] {
        if let Some(Value::String(stamp)) = data.get_mut(key) {
            stamp.push('Z');
        }
    }
    Ok(data)
}
async fn create_user(
    conn: &mut PgConnection,
    address: &str,
    first: &str,
    last: &str,
    phone: Option<&str>,
    password: &str,
) -> Result<(Uuid, Value)> {
    let row=sqlx::query("INSERT INTO users(email,first_name,last_name,phone,password_hash,is_parent)
        VALUES($1,$2,$3,$4,$5,false) RETURNING id,jsonb_strip_nulls(jsonb_build_object('id',id,'email',email,'first_name',first_name,
        'last_name',last_name,'phone',phone,'is_parent',is_parent,'created_at',created_at,'updated_at',updated_at,'deleted_at',NULL))::text AS data")
        .bind(address).bind(first).bind(last).bind(phone).bind(password).fetch_one(&mut *conn).await
        .map_err(|e|if e.as_database_error().is_some_and(|e|e.is_unique_violation()){DUPLICATE}else{e.into()})?;
    let id = row.get("id");
    sqlx::query("INSERT INTO user_wallets(user_id,balance) VALUES($1,0)")
        .bind(id)
        .execute(conn)
        .await?;
    let mut user = json_row(row)?;
    user["deleted_at"] = Value::Null;
    Ok((id, user))
}

async fn grant(conn: &mut PgConnection, tenant: Uuid, user: Uuid, role: Uuid) -> Result<Uuid> {
    Ok(sqlx::query_scalar("INSERT INTO tenant_members(tenant_id,user_id,role_id,is_active) VALUES($1,$2,$3,true) RETURNING id")
        .bind(tenant).bind(user).bind(role).fetch_one(conn).await?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_and_parse_id_enforce_bounds() {
        assert!(text("hello", 5));
        assert!(!text("", 5));
        assert!(!text("hello!", 5));
        assert!(text("halo", 4));

        let id = Uuid::new_v4();
        assert_eq!(parse_id(&id.to_string(), "bad").ok(), Some(id));
        assert!(parse_id("not-a-uuid", "bad").is_err());
    }
}
