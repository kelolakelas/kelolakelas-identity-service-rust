use super::*;
use sqlx::QueryBuilder;

fn invalid() -> Response {
    reply(
        StatusCode::UNAUTHORIZED,
        json!({"status":"error","message":"Invalid or expired session"}),
    )
}
fn forbidden() -> Response {
    reply(
        StatusCode::FORBIDDEN,
        json!({"status":"error","message":"Active own tenant membership required"}),
    )
}
fn unavailable() -> Response {
    reply(
        StatusCode::SERVICE_UNAVAILABLE,
        json!({"status":"error","message":"Tenant session unavailable"}),
    )
}

pub(super) async fn check(State(auth): State<Auth>, headers: HeaderMap) -> StatusCode {
    let Some(raw) = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
    else {
        return StatusCode::UNAUTHORIZED;
    };
    let Some(claims) = Claims::verify_any(raw, &auth.secret, auth.previous_secret.as_deref())
        .filter(|c| !c.user_id.is_nil() && c.iat.is_some())
    else {
        return StatusCode::UNAUTHORIZED;
    };
    let boundary = sqlx::query_scalar::<_, Option<OffsetDateTime>>(
        "SELECT session_valid_after FROM users WHERE id=$1 AND deleted_at IS NULL",
    )
    .bind(claims.user_id)
    .fetch_one(&auth.db)
    .await;
    let Ok(boundary) = boundary else {
        return StatusCode::SERVICE_UNAVAILABLE;
    };
    if !claims.valid_after(boundary) || claims.platform_pending {
        return StatusCode::UNAUTHORIZED;
    }
    if claims.is_platform_admin {
        match factor::active(&auth, claims.user_id, claims.platform_factor_version).await {
            Ok(true) => (),
            Ok(false) => return StatusCode::UNAUTHORIZED,
            Err(()) => return StatusCode::SERVICE_UNAVAILABLE,
        }
    }
    let Ok(mut conn) = auth.db.acquire().await else {
        return StatusCode::SERVICE_UNAVAILABLE;
    };
    match refresh::session_active(&mut conn, claims.user_id, claims.sid).await {
        Ok(true) => StatusCode::NO_CONTENT,
        Ok(false) => StatusCode::UNAUTHORIZED,
        Err(_) => StatusCode::SERVICE_UNAVAILABLE,
    }
}

pub(super) async fn list(State(auth): State<Auth>, headers: HeaderMap) -> Response {
    memberships(&auth, &headers, None).await
}
#[derive(Deserialize)]
pub(super) struct Switch {
    tenant_id: Uuid,
}
pub(super) async fn switch(
    State(auth): State<Auth>,
    headers: HeaderMap,
    payload: Result<Json<Switch>, JsonRejection>,
) -> Response {
    let tenant = payload
        .ok()
        .map(|value| value.tenant_id)
        .filter(|id| !id.is_nil());
    if tenant.is_none() {
        return reply(
            StatusCode::BAD_REQUEST,
            json!({"status":"error","message":"Valid tenant_id required"}),
        );
    }
    memberships(&auth, &headers, tenant).await
}
async fn memberships(auth: &Auth, headers: &HeaderMap, tenant: Option<Uuid>) -> Response {
    let Some(c) = Claims::verify_any(
        bearer(headers),
        &auth.secret,
        auth.previous_secret.as_deref(),
    )
    .filter(|c| !c.user_id.is_nil() && c.iat.is_some()) else {
        return invalid();
    };
    if c.is_parent || c.is_platform_admin || c.platform_pending {
        return forbidden();
    }
    let Ok(mut tx) = auth.db.begin().await else {
        return unavailable();
    };
    let user=sqlx::query("SELECT email,is_parent,session_valid_after FROM users WHERE id=$1 AND deleted_at IS NULL FOR SHARE")
        .bind(c.user_id).fetch_optional(&mut *tx).await;
    let user = match user {
        Ok(Some(row)) => row,
        Ok(None) => return invalid(),
        Err(_) => return unavailable(),
    };
    let boundary = user.get("session_valid_after");
    if c.exp
        .is_none_or(|exp| exp <= OffsetDateTime::now_utc().unix_timestamp())
        || !c.valid_after(boundary)
    {
        return invalid();
    }
    if user.get::<bool, _>("is_parent") {
        return forbidden();
    }
    match refresh::session_active(&mut tx, c.user_id, c.sid).await {
        Ok(true) => (),
        Ok(false) => return invalid(),
        Err(_) => return unavailable(),
    }
    let mut query=QueryBuilder::new("SELECT tm.tenant_id,t.name AS tenant_name,tm.id AS member_id,tm.role_id,r.name AS role_name
        FROM tenant_members tm JOIN tenants t ON t.id=tm.tenant_id JOIN roles r ON r.id=tm.role_id
        WHERE tm.is_active AND tm.deleted_at IS NULL AND t.status='active' AND t.deleted_at IS NULL
        AND (r.tenant_id IS NULL OR r.tenant_id=tm.tenant_id) AND tm.user_id=");
    query.push_bind(c.user_id);
    if let Some(tenant) = tenant {
        query
            .push(" AND tm.tenant_id=")
            .push_bind(tenant)
            .push(" FOR SHARE");
    } else {
        query.push(" ORDER BY t.name,t.id");
    }
    let Ok(rows) = query.build().fetch_all(&mut *tx).await else {
        return unavailable();
    };
    let choices:Vec<_>=rows.iter().map(|r|json!({"tenant_id":r.get::<Uuid,_>("tenant_id"),"tenant_name":r.get::<String,_>("tenant_name"),
        "member_id":r.get::<Uuid,_>("member_id"),"role_id":r.get::<Uuid,_>("role_id"),"role_name":r.get::<String,_>("role_name")})).collect();
    let value = if tenant.is_some() {
        let Some(row) = rows.first() else {
            return forbidden();
        };
        let mut claims = Claims::new(c.user_id, user.get("email"));
        claims.member_id = row.get("member_id");
        claims.tenant_id = row.get("tenant_id");
        claims.role_id = row.get("role_id");
        claims.sid = c.sid;
        if let Some(sid) = c.sid
            && (sqlx::query(
                "UPDATE auth_sessions SET tenant_id=$1,role_id=$2,member_id=$3,updated_at=now()
                 WHERE id=$4 AND user_id=$5 AND revoked_at IS NULL",
            )
            .bind(claims.tenant_id)
            .bind(claims.role_id)
            .bind(claims.member_id)
            .bind(sid)
            .bind(c.user_id)
            .execute(&mut *tx)
            .await
            .is_err()
                || sqlx::query(
                    "UPDATE user_device_tokens SET tenant_id=$1,updated_at=now()
                     WHERE session_id=$2 AND user_id=$3 AND revoked_at IS NULL",
                )
                .bind(claims.tenant_id)
                .bind(sid)
                .bind(c.user_id)
                .execute(&mut *tx)
                .await
                .is_err())
        {
            return unavailable();
        }
        let (token, access_exp) =
            claims.sign_with_ttl(&auth.secret, boundary, auth.access_ttl_secs);
        json!({
            "token": token,
            "session_id": c.sid,
            "access_expires_at": refresh::format_unix_rfc3339(access_exp),
            "membership": choices[0]
        })
    } else {
        json!(choices)
    };
    if tx.commit().await.is_err() {
        return unavailable();
    }
    ([("cache-control", "no-store")], success(value)).into_response()
}
