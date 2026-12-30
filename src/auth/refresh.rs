use super::*;
use data_encoding::HEXLOWER;
use ring::digest::{SHA256, digest};
use sqlx::PgConnection;

#[derive(Default, Deserialize)]
#[serde(default)]
pub(super) struct RefreshRequest {
    refresh_token: String,
}

#[derive(Default, Deserialize)]
#[serde(default)]
pub(super) struct LogoutRequest {
    all_devices: bool,
}

pub(super) fn hash_token(raw: &str) -> String {
    HEXLOWER.encode(digest(&SHA256, raw.as_bytes()).as_ref())
}

pub(super) fn valid_token_format(raw: &str) -> bool {
    raw.len() == 64 && raw.bytes().all(|b| b.is_ascii_hexdigit())
}

pub(super) fn normalize_device_label(raw: Option<&str>) -> Option<String> {
    raw.map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.chars().take(120).collect())
}

/// Formats a UTC `OffsetDateTime` as RFC 3339 (`YYYY-MM-DDTHH:MM:SSZ`) without
/// requiring the optional `time/formatting` Cargo feature.
pub(super) fn format_rfc3339(ts: OffsetDateTime) -> String {
    let utc = ts.to_offset(time::UtcOffset::UTC);
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        utc.year(),
        u8::from(utc.month()),
        utc.day(),
        utc.hour(),
        utc.minute(),
        utc.second()
    )
}

pub(super) fn format_unix_rfc3339(unix_secs: i64) -> String {
    OffsetDateTime::from_unix_timestamp(unix_secs)
        .map(format_rfc3339)
        .unwrap_or_default()
}

pub(super) fn opt_uuid(id: Uuid) -> Option<Uuid> {
    (!id.is_nil()).then_some(id)
}

fn no_store(response: Response) -> Response {
    ([("cache-control", "no-store")], response).into_response()
}

fn invalid_refresh() -> Response {
    no_store(error(
        StatusCode::UNAUTHORIZED,
        "Invalid or expired refresh token",
    ))
}

fn invalid_session() -> Response {
    no_store(error(
        StatusCode::UNAUTHORIZED,
        "Invalid or expired session",
    ))
}

fn session_unavailable() -> Response {
    no_store(error(
        StatusCode::SERVICE_UNAVAILABLE,
        "Session service unavailable",
    ))
}

/// Creates a new persistent session and its initial rotating refresh token inside
/// the caller's PostgreSQL connection/transaction.
pub(super) async fn issue_session(
    conn: &mut PgConnection,
    user_id: Uuid,
    tenant_id: Uuid,
    role_id: Uuid,
    member_id: Uuid,
    device_label: Option<&str>,
    refresh_ttl_days: i64,
) -> Result<(Uuid, String, OffsetDateTime), sqlx::Error> {
    let session_id = Uuid::new_v4();
    let family_id = Uuid::new_v4();
    let raw_token = HEXLOWER.encode(
        &random::<32>().map_err(|_| sqlx::Error::Protocol("randomness unavailable".into()))?,
    );
    let token_hash = hash_token(&raw_token);
    let expires_at = OffsetDateTime::now_utc() + time::Duration::days(refresh_ttl_days);
    let label = normalize_device_label(device_label);

    sqlx::query(
        "INSERT INTO auth_sessions(id,user_id,family_id,tenant_id,role_id,member_id,device_label,expires_at)
         VALUES($1,$2,$3,$4,$5,$6,$7,$8)",
    )
    .bind(session_id)
    .bind(user_id)
    .bind(family_id)
    .bind(opt_uuid(tenant_id))
    .bind(opt_uuid(role_id))
    .bind(opt_uuid(member_id))
    .bind(label)
    .bind(expires_at)
    .execute(&mut *conn)
    .await?;

    sqlx::query(
        "INSERT INTO auth_refresh_tokens(token_hash,session_id,family_id,user_id,expires_at)
         VALUES($1,$2,$3,$4,$5)",
    )
    .bind(&token_hash)
    .bind(session_id)
    .bind(family_id)
    .bind(user_id)
    .bind(expires_at)
    .execute(&mut *conn)
    .await?;

    Ok((session_id, raw_token, expires_at))
}

/// Checks whether a JWT with an explicit `sid` points to an active, unrevoked,
/// unexpired row in `auth_sessions`. Legacy JWTs without `sid` return `Ok(true)`.
pub(super) async fn session_active(
    conn: &mut PgConnection,
    user_id: Uuid,
    sid: Option<Uuid>,
) -> Result<bool, sqlx::Error> {
    let Some(sid) = sid else {
        return Ok(true);
    };
    sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS(SELECT 1 FROM auth_sessions
         WHERE id=$1 AND user_id=$2 AND revoked_at IS NULL AND expires_at>clock_timestamp())",
    )
    .bind(sid)
    .bind(user_id)
    .fetch_one(conn)
    .await
}

/// Revokes all active sessions and refresh tokens belonging to `user_id` inside
/// an existing transaction (used by password reset and logout-all-devices).
pub(super) async fn revoke_all_for_user(
    conn: &mut PgConnection,
    user_id: Uuid,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE auth_sessions SET revoked_at=COALESCE(revoked_at,now()),updated_at=now()
         WHERE user_id=$1 AND revoked_at IS NULL",
    )
    .bind(user_id)
    .execute(&mut *conn)
    .await?;
    sqlx::query(
        "UPDATE auth_refresh_tokens SET revoked_at=COALESCE(revoked_at,now())
         WHERE user_id=$1 AND revoked_at IS NULL",
    )
    .bind(user_id)
    .execute(&mut *conn)
    .await?;
    sqlx::query(
        "UPDATE user_device_tokens SET revoked_at=COALESCE(revoked_at,now()),updated_at=now()
         WHERE user_id=$1 AND revoked_at IS NULL",
    )
    .bind(user_id)
    .execute(&mut *conn)
    .await?;
    Ok(())
}

async fn revoke_family(conn: &mut PgConnection, family_id: Uuid) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE auth_sessions SET revoked_at=COALESCE(revoked_at,now()),updated_at=now()
         WHERE family_id=$1 AND revoked_at IS NULL",
    )
    .bind(family_id)
    .execute(&mut *conn)
    .await?;
    sqlx::query(
        "UPDATE auth_refresh_tokens SET revoked_at=COALESCE(revoked_at,now())
         WHERE family_id=$1 AND revoked_at IS NULL",
    )
    .bind(family_id)
    .execute(&mut *conn)
    .await?;
    sqlx::query(
        "UPDATE user_device_tokens SET revoked_at=COALESCE(revoked_at,now()),updated_at=now()
         WHERE session_id IN (SELECT id FROM auth_sessions WHERE family_id=$1)
           AND revoked_at IS NULL",
    )
    .bind(family_id)
    .execute(&mut *conn)
    .await?;
    Ok(())
}

async fn revoke_session(conn: &mut PgConnection, session_id: Uuid) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE auth_sessions SET revoked_at=COALESCE(revoked_at,now()),updated_at=now()
         WHERE id=$1 AND revoked_at IS NULL",
    )
    .bind(session_id)
    .execute(&mut *conn)
    .await?;
    sqlx::query(
        "UPDATE auth_refresh_tokens SET revoked_at=COALESCE(revoked_at,now())
         WHERE session_id=$1 AND revoked_at IS NULL",
    )
    .bind(session_id)
    .execute(&mut *conn)
    .await?;
    sqlx::query(
        "UPDATE user_device_tokens SET revoked_at=COALESCE(revoked_at,now()),updated_at=now()
         WHERE session_id=$1 AND revoked_at IS NULL",
    )
    .bind(session_id)
    .execute(&mut *conn)
    .await?;
    Ok(())
}

pub(super) async fn refresh(
    State(auth): State<Auth>,
    payload: Result<Json<RefreshRequest>, JsonRejection>,
) -> Response {
    let Ok(Json(input)) = payload else {
        return no_store(error(StatusCode::BAD_REQUEST, "Invalid refresh payload"));
    };
    if input.refresh_token.is_empty() {
        return no_store(error(StatusCode::BAD_REQUEST, "refresh_token is required"));
    }
    if !valid_token_format(&input.refresh_token) {
        return invalid_refresh();
    }
    let old_hash = hash_token(&input.refresh_token);
    let Ok(mut tx) = auth.db.begin().await else {
        return session_unavailable();
    };
    let row = sqlx::query(
        "SELECT t.token_hash,t.session_id,t.family_id,t.user_id,
                t.expires_at AS token_expires_at,t.used_at,t.revoked_at AS token_revoked_at,
                t.created_at AS token_created_at,
                s.tenant_id,s.role_id,s.member_id,
                s.expires_at AS session_expires_at,s.revoked_at AS session_revoked_at,
                u.email,u.is_parent,u.session_valid_after
         FROM auth_refresh_tokens t
         JOIN auth_sessions s ON s.id=t.session_id
         JOIN users u ON u.id=t.user_id
         WHERE t.token_hash=$1 AND u.deleted_at IS NULL
         FOR UPDATE OF t, s",
    )
    .bind(&old_hash)
    .fetch_optional(&mut *tx)
    .await;
    let row = match row {
        Ok(Some(row)) => row,
        Ok(None) => return invalid_refresh(),
        Err(_) => return session_unavailable(),
    };

    let session_id: Uuid = row.get("session_id");
    let family_id: Uuid = row.get("family_id");
    let user_id: Uuid = row.get("user_id");
    let used_at: Option<OffsetDateTime> = row.get("used_at");
    let token_revoked_at: Option<OffsetDateTime> = row.get("token_revoked_at");
    let session_revoked_at: Option<OffsetDateTime> = row.get("session_revoked_at");

    // Reuse of a rotated token or presentation of a revoked token revokes the
    // entire device family without affecting other devices.
    if used_at.is_some() || token_revoked_at.is_some() || session_revoked_at.is_some() {
        if revoke_family(&mut tx, family_id).await.is_err() || tx.commit().await.is_err() {
            return session_unavailable();
        }
        return invalid_refresh();
    }

    let now = OffsetDateTime::now_utc();
    let token_expires_at: OffsetDateTime = row.get("token_expires_at");
    let session_expires_at: OffsetDateTime = row.get("session_expires_at");
    let token_created_at: OffsetDateTime = row.get("token_created_at");
    let boundary: Option<OffsetDateTime> = row.get("session_valid_after");
    if token_expires_at <= now
        || session_expires_at <= now
        || boundary.is_some_and(|after| token_created_at < after)
    {
        if revoke_session(&mut tx, session_id).await.is_err() || tx.commit().await.is_err() {
            return session_unavailable();
        }
        return invalid_refresh();
    }

    let is_parent: bool = row.get("is_parent");
    let session_tenant: Option<Uuid> = row.get("tenant_id");
    let mut claims = Claims::new(user_id, row.get("email"));
    claims.is_parent = is_parent;
    claims.sid = Some(session_id);

    if !is_parent && let Some(tenant_id) = session_tenant {
        let live_member = sqlx::query(
            "SELECT tm.id,tm.tenant_id,tm.role_id
             FROM tenant_members tm
             JOIN tenants t ON t.id=tm.tenant_id
             JOIN roles r ON r.id=tm.role_id
             WHERE tm.user_id=$1 AND tm.tenant_id=$2
               AND tm.is_active AND tm.deleted_at IS NULL
               AND t.status='active' AND t.deleted_at IS NULL
               AND (r.tenant_id IS NULL OR r.tenant_id=tm.tenant_id)
             ORDER BY tm.id LIMIT 1 FOR SHARE OF tm, r",
        )
        .bind(user_id)
        .bind(tenant_id)
        .fetch_optional(&mut *tx)
        .await;
        match live_member {
            Ok(Some(m)) => {
                claims.tenant_id = m.get("tenant_id");
                claims.role_id = m.get("role_id");
                claims.member_id = m.get("id");
            }
            Ok(None) => {
                if revoke_session(&mut tx, session_id).await.is_err() || tx.commit().await.is_err()
                {
                    return session_unavailable();
                }
                return invalid_refresh();
            }
            Err(_) => return session_unavailable(),
        }
    }

    let Ok(bytes) = random::<32>() else {
        return session_unavailable();
    };
    let new_raw = HEXLOWER.encode(&bytes);
    let new_hash = hash_token(&new_raw);
    let new_expires_at = now + time::Duration::days(auth.refresh_ttl_days);

    let rotated = sqlx::query(
        "UPDATE auth_refresh_tokens SET used_at=clock_timestamp(),replaced_by_hash=$2
         WHERE token_hash=$1 AND used_at IS NULL AND revoked_at IS NULL",
    )
    .bind(&old_hash)
    .bind(&new_hash)
    .execute(&mut *tx)
    .await;
    match rotated {
        Ok(res) if res.rows_affected() == 1 => (),
        Ok(_) => return invalid_refresh(),
        Err(_) => return session_unavailable(),
    }
    if sqlx::query(
        "INSERT INTO auth_refresh_tokens(token_hash,session_id,family_id,user_id,expires_at)
         VALUES($1,$2,$3,$4,$5)",
    )
    .bind(&new_hash)
    .bind(session_id)
    .bind(family_id)
    .bind(user_id)
    .bind(new_expires_at)
    .execute(&mut *tx)
    .await
    .is_err()
    {
        return session_unavailable();
    }
    if sqlx::query(
        "UPDATE auth_sessions SET role_id=$2,member_id=$3,expires_at=$4,
         last_refreshed_at=now(),updated_at=now() WHERE id=$1",
    )
    .bind(session_id)
    .bind(opt_uuid(claims.role_id))
    .bind(opt_uuid(claims.member_id))
    .bind(new_expires_at)
    .execute(&mut *tx)
    .await
    .is_err()
    {
        return session_unavailable();
    }
    if tx.commit().await.is_err() {
        return session_unavailable();
    }

    let tenant = claims.tenant_id;
    let role = claims.role_id;
    if !tenant.is_nil() && !role.is_nil() {
        cache_permissions(&auth, tenant, role).await;
    }
    let (token, access_exp) = claims.sign_with_ttl(&auth.secret, boundary, auth.access_ttl_secs);
    no_store(reply(
        StatusCode::OK,
        json!({
            "status": "success",
            "message": "Token refreshed successfully",
            "data": {
                "token": token,
                "tenant_id": tenant,
                "session_id": session_id,
                "refresh_token": new_raw,
                "access_expires_at": format_unix_rfc3339(access_exp),
                "refresh_expires_at": format_rfc3339(new_expires_at)
            }
        }),
    ))
}

pub(super) async fn logout(
    State(auth): State<Auth>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    let Some(claims) = Claims::verify_any(
        bearer(&headers),
        &auth.secret,
        auth.previous_secret.as_deref(),
    )
    .filter(|c| !c.user_id.is_nil() && c.iat.is_some() && !c.platform_pending) else {
        return invalid_session();
    };
    let req = if body.iter().all(|b| b.is_ascii_whitespace()) {
        LogoutRequest::default()
    } else {
        match serde_json::from_slice::<LogoutRequest>(&body) {
            Ok(parsed) => parsed,
            Err(_) => return no_store(error(StatusCode::BAD_REQUEST, "Invalid logout payload")),
        }
    };
    let Ok(mut tx) = auth.db.begin().await else {
        return session_unavailable();
    };
    let boundary = sqlx::query_scalar::<_, Option<OffsetDateTime>>(
        "SELECT session_valid_after FROM users WHERE id=$1 AND deleted_at IS NULL FOR UPDATE",
    )
    .bind(claims.user_id)
    .fetch_optional(&mut *tx)
    .await;
    let boundary = match boundary {
        Ok(Some(b)) => b,
        Ok(None) => return invalid_session(),
        Err(_) => return session_unavailable(),
    };
    if !claims.valid_after(boundary) {
        return invalid_session();
    }
    match session_active(&mut tx, claims.user_id, claims.sid).await {
        Ok(true) => (),
        Ok(false) => return invalid_session(),
        Err(_) => return session_unavailable(),
    }
    if req.all_devices {
        if sqlx::query(
            "UPDATE users SET updated_at=now(),session_valid_after=GREATEST(
                date_trunc('second',clock_timestamp())+interval '1 second',
                COALESCE(session_valid_after,to_timestamp(0))+interval '1 second')
             WHERE id=$1",
        )
        .bind(claims.user_id)
        .execute(&mut *tx)
        .await
        .is_err()
        {
            return session_unavailable();
        }
        if revoke_all_for_user(&mut tx, claims.user_id).await.is_err() {
            return session_unavailable();
        }
    } else if let Some(sid) = claims.sid
        && revoke_session(&mut tx, sid).await.is_err()
    {
        return session_unavailable();
    }
    if tx.commit().await.is_err() {
        return session_unavailable();
    }
    no_store(reply(
        StatusCode::OK,
        json!({
            "status": "success",
            "message": "Logged out successfully",
            "data": {"revoked_all": req.all_devices}
        }),
    ))
}

pub(super) async fn me(State(auth): State<Auth>, headers: HeaderMap) -> Response {
    let Some(claims) = Claims::verify_any(
        bearer(&headers),
        &auth.secret,
        auth.previous_secret.as_deref(),
    )
    .filter(|c| !c.user_id.is_nil() && c.iat.is_some() && !c.platform_pending) else {
        return invalid_session();
    };
    let user = sqlx::query(
        "SELECT id,email,first_name,last_name,is_parent,session_valid_after
         FROM users WHERE id=$1 AND deleted_at IS NULL",
    )
    .bind(claims.user_id)
    .fetch_optional(&auth.db)
    .await;
    let user = match user {
        Ok(Some(row)) => row,
        Ok(None) => return invalid_session(),
        Err(_) => return session_unavailable(),
    };
    let boundary: Option<OffsetDateTime> = user.get("session_valid_after");
    if !claims.valid_after(boundary) {
        return invalid_session();
    }
    let Ok(mut conn) = auth.db.acquire().await else {
        return session_unavailable();
    };
    match session_active(&mut conn, claims.user_id, claims.sid).await {
        Ok(true) => (),
        Ok(false) => return invalid_session(),
        Err(_) => return session_unavailable(),
    }
    if claims.is_platform_admin {
        match factor::active(&auth, claims.user_id, claims.platform_factor_version).await {
            Ok(true) => (),
            Ok(false) => return invalid_session(),
            Err(()) => return session_unavailable(),
        }
    }
    let is_parent: bool = user.get("is_parent");
    let membership_count: i64 = if !is_parent && !claims.is_platform_admin {
        match sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM tenant_members tm
             JOIN tenants t ON t.id=tm.tenant_id
             JOIN roles r ON r.id=tm.role_id
             WHERE tm.user_id=$1 AND tm.is_active AND tm.deleted_at IS NULL
               AND t.status='active' AND t.deleted_at IS NULL
               AND (r.tenant_id IS NULL OR r.tenant_id=tm.tenant_id)",
        )
        .bind(claims.user_id)
        .fetch_one(&mut *conn)
        .await
        {
            Ok(n) => n,
            Err(_) => return session_unavailable(),
        }
    } else {
        0
    };
    no_store(success(json!({
        "user_id": claims.user_id,
        "email": user.get::<String, _>("email"),
        "first_name": user.get::<String, _>("first_name"),
        "last_name": user.get::<String, _>("last_name"),
        "is_parent": is_parent,
        "is_platform_admin": claims.is_platform_admin,
        "tenant_id": claims.tenant_id,
        "role_id": claims.role_id,
        "member_id": claims.member_id,
        "session_id": claims.sid,
        "membership_count": membership_count,
        "has_multiple_memberships": membership_count > 1
    })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refresh_token_helpers_behave_safely() {
        let raw = "a".repeat(64);
        assert!(valid_token_format(&raw));
        assert!(!valid_token_format("short"));
        assert!(!valid_token_format(&"z".repeat(64)));
        let h1 = hash_token(&raw);
        let h2 = hash_token(&raw);
        assert_eq!(h1, h2);
        assert_eq!(h1.len(), 64);
        assert_ne!(h1, raw);
        assert_eq!(
            normalize_device_label(Some("  iPhone 16 Pro  ")),
            Some("iPhone 16 Pro".into())
        );
        assert_eq!(normalize_device_label(Some("   ")), None);
        let long = "x".repeat(200);
        assert_eq!(normalize_device_label(Some(&long)).unwrap().len(), 120);
        assert_eq!(format_unix_rfc3339(0), "1970-01-01T00:00:00Z");
    }
}
