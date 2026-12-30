use super::*;
use axum::body::Bytes;
use ring::{digest, hmac};
use sqlx::PgConnection;

const INTERNAL_CREDENTIAL: &str = "x-internal-service-credential";
const MAX_TOKEN_LEN: usize = 4096;
const MIN_TOKEN_LEN: usize = 16;
const MAX_APP_VERSION_LEN: usize = 64;
const MAX_BATCH_ITEMS: usize = 200;

#[derive(Deserialize)]
pub(super) struct UpsertRequest {
    token: String,
    platform: String,
    #[serde(default)]
    provider: Option<String>,
    #[serde(default)]
    app_version: Option<String>,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct DeleteRequest {
    token: Option<String>,
}

#[derive(Deserialize)]
pub(super) struct QueryRequest {
    #[serde(default)]
    user_ids: Vec<Uuid>,
    #[serde(default)]
    tenant_id: Option<Uuid>,
    #[serde(default)]
    permission: Option<String>,
    #[serde(default)]
    exclude_user_id: Option<Uuid>,
}

fn allowed_push_permission(raw: &str) -> Option<&'static str> {
    match raw.trim() {
        "chat:manage" => Some("chat:manage"),
        "report:read" => Some("report:read"),
        _ => None,
    }
}

#[derive(Default, Deserialize)]
#[serde(default)]
pub(super) struct PruneRequest {
    tokens: Vec<String>,
    token_ids: Vec<Uuid>,
    reason: Option<String>,
}

fn no_store(response: Response) -> Response {
    ([("cache-control", "no-store")], response).into_response()
}

pub(super) fn normalize_platform(raw: &str) -> Option<&'static str> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "ios" => Some("ios"),
        "android" => Some("android"),
        _ => None,
    }
}

pub(super) fn normalize_provider(raw: Option<&str>) -> Option<&'static str> {
    match raw.map(str::trim).filter(|s| !s.is_empty()) {
        None => Some("fcm"),
        Some(value) => match value.to_ascii_lowercase().as_str() {
            "fcm" => Some("fcm"),
            "apns" => Some("apns"),
            _ => None,
        },
    }
}

pub(super) fn normalize_token(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if !(MIN_TOKEN_LEN..=MAX_TOKEN_LEN).contains(&trimmed.len()) {
        return None;
    }
    if !trimmed.bytes().all(|b| b.is_ascii_graphic()) {
        return None;
    }
    Some(trimmed.to_owned())
}

pub(super) fn normalize_app_version(raw: Option<&str>) -> Result<Option<String>, ()> {
    let Some(trimmed) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    if trimmed.chars().count() > MAX_APP_VERSION_LEN || trimmed.chars().any(char::is_control) {
        return Err(());
    }
    Ok(Some(trimmed.to_owned()))
}

pub(super) fn credential_ok(expected: Option<digest::Digest>, provided: &[u8]) -> bool {
    let Some(expected) = expected else {
        return false;
    };
    let provided = digest::digest(&digest::SHA256, provided);
    let key = hmac::Key::new(hmac::HMAC_SHA256, expected.as_ref());
    let candidate = hmac::Key::new(hmac::HMAC_SHA256, provided.as_ref());
    let message = b"identity-internal-credential";
    let tag = hmac::sign(&candidate, message);
    hmac::verify(&key, message, tag.as_ref()).is_ok()
}

struct DeviceSession {
    user_id: Uuid,
    session_id: Uuid,
    tenant_id: Option<Uuid>,
}

pub(super) fn credential_ok_any(
    expected: Option<digest::Digest>,
    previous: Option<digest::Digest>,
    provided: &[u8],
) -> bool {
    credential_ok(expected, provided) || credential_ok(previous, provided)
}

async fn authenticate_device_session(
    conn: &mut PgConnection,
    auth: &Auth,
    headers: &HeaderMap,
) -> Result<DeviceSession, Response> {
    let Some(claims) = Claims::verify_any(
        bearer(headers),
        &auth.secret,
        auth.previous_secret.as_deref(),
    )
    .filter(|c| !c.user_id.is_nil() && c.iat.is_some()) else {
        return Err(no_store(error(
            StatusCode::UNAUTHORIZED,
            "Invalid or expired session",
        )));
    };
    if claims.platform_pending
        || claims
            .exp
            .is_none_or(|exp| exp <= OffsetDateTime::now_utc().unix_timestamp())
    {
        return Err(no_store(error(
            StatusCode::UNAUTHORIZED,
            "Invalid or expired session",
        )));
    }
    let user = sqlx::query(
        "SELECT is_parent, session_valid_after FROM users WHERE id=$1 AND deleted_at IS NULL FOR SHARE",
    )
    .bind(claims.user_id)
    .fetch_optional(&mut *conn)
    .await;
    let user = match user {
        Ok(Some(row)) => row,
        Ok(None) => {
            return Err(no_store(error(
                StatusCode::UNAUTHORIZED,
                "Invalid or expired session",
            )));
        }
        Err(_) => {
            return Err(no_store(error(
                StatusCode::SERVICE_UNAVAILABLE,
                "Session service unavailable",
            )));
        }
    };
    let boundary: Option<OffsetDateTime> = user.get("session_valid_after");
    if !claims.valid_after(boundary) {
        return Err(no_store(error(
            StatusCode::UNAUTHORIZED,
            "Invalid or expired session",
        )));
    }
    let is_parent: bool = user.get("is_parent");
    let Some(session_id) = claims.sid else {
        return Err(no_store(error(
            StatusCode::CONFLICT,
            "Session ID required; please sign in again",
        )));
    };
    let session = sqlx::query(
        "SELECT tenant_id FROM auth_sessions
         WHERE id=$1 AND user_id=$2 AND revoked_at IS NULL AND expires_at>clock_timestamp()
         FOR SHARE",
    )
    .bind(session_id)
    .bind(claims.user_id)
    .fetch_optional(&mut *conn)
    .await;
    let session = match session {
        Ok(Some(row)) => row,
        Ok(None) => {
            return Err(no_store(error(
                StatusCode::UNAUTHORIZED,
                "Invalid or expired session",
            )));
        }
        Err(_) => {
            return Err(no_store(error(
                StatusCode::SERVICE_UNAVAILABLE,
                "Session service unavailable",
            )));
        }
    };
    let session_tenant_id: Option<Uuid> = session.get("tenant_id");
    let tenant_id = if is_parent {
        None
    } else if claims.is_platform_admin {
        session_tenant_id
    } else {
        match session_tenant_id.filter(|id| !id.is_nil()) {
            Some(id) => Some(id),
            None => {
                return Err(no_store(error(
                    StatusCode::FORBIDDEN,
                    "Active tenant session required",
                )));
            }
        }
    };
    Ok(DeviceSession {
        user_id: claims.user_id,
        session_id,
        tenant_id,
    })
}

pub(super) async fn upsert(
    State(auth): State<Auth>,
    headers: HeaderMap,
    payload: Result<Json<UpsertRequest>, JsonRejection>,
) -> Response {
    let Ok(Json(input)) = payload else {
        return no_store(error(
            StatusCode::BAD_REQUEST,
            "Invalid device token payload",
        ));
    };
    let Some(token) = normalize_token(&input.token) else {
        return no_store(error(StatusCode::BAD_REQUEST, "Invalid device push token"));
    };
    let Some(platform) = normalize_platform(&input.platform) else {
        return no_store(error(
            StatusCode::BAD_REQUEST,
            "platform must be ios or android",
        ));
    };
    let Some(provider) = normalize_provider(input.provider.as_deref()) else {
        return no_store(error(
            StatusCode::BAD_REQUEST,
            "provider must be fcm or apns",
        ));
    };
    let Ok(app_version) = normalize_app_version(input.app_version.as_deref()) else {
        return no_store(error(StatusCode::BAD_REQUEST, "Invalid app_version"));
    };

    let Ok(mut tx) = auth.db.begin().await else {
        return no_store(error(
            StatusCode::SERVICE_UNAVAILABLE,
            "Device token service unavailable",
        ));
    };
    let session = match authenticate_device_session(&mut tx, &auth, &headers).await {
        Ok(session) => session,
        Err(response) => return response,
    };

    let token_hash = refresh::hash_token(&token);
    if sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 304))")
        .bind(&token_hash)
        .execute(&mut *tx)
        .await
        .is_err()
    {
        return no_store(error(
            StatusCode::SERVICE_UNAVAILABLE,
            "Device token service unavailable",
        ));
    }

    let existing = sqlx::query(
        "SELECT id, user_id, session_id FROM user_device_tokens
         WHERE token_hash=$1 AND revoked_at IS NULL FOR UPDATE",
    )
    .bind(&token_hash)
    .fetch_optional(&mut *tx)
    .await;
    let existing = match existing {
        Ok(row) => row,
        Err(_) => {
            return no_store(error(
                StatusCode::SERVICE_UNAVAILABLE,
                "Device token service unavailable",
            ));
        }
    };

    let (id, last_seen_at): (Uuid, OffsetDateTime) = if let Some(ref row) = existing
        && row.get::<Uuid, _>("user_id") == session.user_id
        && row.get::<Uuid, _>("session_id") == session.session_id
    {
        let existing_id: Uuid = row.get("id");
        let updated = sqlx::query_scalar::<_, OffsetDateTime>(
            "UPDATE user_device_tokens
             SET tenant_id=$1, platform=$2, provider=$3, app_version=$4,
                 last_seen_at=now(), updated_at=now()
             WHERE id=$5
             RETURNING last_seen_at",
        )
        .bind(session.tenant_id)
        .bind(platform)
        .bind(provider)
        .bind(&app_version)
        .bind(existing_id)
        .fetch_one(&mut *tx)
        .await;
        match updated {
            Ok(ts) => (existing_id, ts),
            Err(_) => {
                return no_store(error(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "Device token service unavailable",
                ));
            }
        }
    } else {
        if existing.is_some()
            && sqlx::query(
                "UPDATE user_device_tokens
                 SET revoked_at=now(), updated_at=now()
                 WHERE token_hash=$1 AND revoked_at IS NULL",
            )
            .bind(&token_hash)
            .execute(&mut *tx)
            .await
            .is_err()
        {
            return no_store(error(
                StatusCode::SERVICE_UNAVAILABLE,
                "Device token service unavailable",
            ));
        }
        let new_id = Uuid::new_v4();
        let inserted = sqlx::query_scalar::<_, OffsetDateTime>(
            "INSERT INTO user_device_tokens(id, user_id, session_id, tenant_id, platform, provider, token_hash, token, app_version)
             VALUES($1, $2, $3, $4, $5, $6, $7, $8, $9)
             RETURNING last_seen_at",
        )
        .bind(new_id)
        .bind(session.user_id)
        .bind(session.session_id)
        .bind(session.tenant_id)
        .bind(platform)
        .bind(provider)
        .bind(&token_hash)
        .bind(&token)
        .bind(&app_version)
        .fetch_one(&mut *tx)
        .await;
        match inserted {
            Ok(ts) => (new_id, ts),
            Err(_) => {
                return no_store(error(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "Device token service unavailable",
                ));
            }
        }
    };

    if tx.commit().await.is_err() {
        return no_store(error(
            StatusCode::SERVICE_UNAVAILABLE,
            "Device token service unavailable",
        ));
    }
    no_store(success(json!({
        "id": id,
        "session_id": session.session_id,
        "tenant_id": session.tenant_id,
        "platform": platform,
        "provider": provider,
        "app_version": app_version,
        "last_seen_at": refresh::format_rfc3339(last_seen_at),
    })))
}

pub(super) async fn delete(State(auth): State<Auth>, headers: HeaderMap, body: Bytes) -> Response {
    let token_hash = if body.iter().all(u8::is_ascii_whitespace) {
        None
    } else {
        let Ok(input) = serde_json::from_slice::<DeleteRequest>(&body) else {
            return no_store(error(
                StatusCode::BAD_REQUEST,
                "Invalid device token payload",
            ));
        };
        match input.token.as_deref() {
            None => None,
            Some(raw) if raw.trim().is_empty() => None,
            Some(raw) => match normalize_token(raw) {
                Some(token) => Some(refresh::hash_token(&token)),
                None => {
                    return no_store(error(StatusCode::BAD_REQUEST, "Invalid device push token"));
                }
            },
        }
    };

    let Ok(mut tx) = auth.db.begin().await else {
        return no_store(error(
            StatusCode::SERVICE_UNAVAILABLE,
            "Device token service unavailable",
        ));
    };
    let session = match authenticate_device_session(&mut tx, &auth, &headers).await {
        Ok(session) => session,
        Err(response) => return response,
    };

    let result = match token_hash {
        Some(hash) => {
            sqlx::query(
                "UPDATE user_device_tokens
                 SET revoked_at=now(), updated_at=now()
                 WHERE user_id=$1 AND session_id=$2 AND token_hash=$3 AND revoked_at IS NULL",
            )
            .bind(session.user_id)
            .bind(session.session_id)
            .bind(hash)
            .execute(&mut *tx)
            .await
        }
        None => {
            sqlx::query(
                "UPDATE user_device_tokens
                 SET revoked_at=now(), updated_at=now()
                 WHERE user_id=$1 AND session_id=$2 AND revoked_at IS NULL",
            )
            .bind(session.user_id)
            .bind(session.session_id)
            .execute(&mut *tx)
            .await
        }
    };
    let Ok(done) = result else {
        return no_store(error(
            StatusCode::SERVICE_UNAVAILABLE,
            "Device token service unavailable",
        ));
    };
    if tx.commit().await.is_err() {
        return no_store(error(
            StatusCode::SERVICE_UNAVAILABLE,
            "Device token service unavailable",
        ));
    }
    no_store(success(json!({ "revoked_count": done.rows_affected() })))
}

fn require_internal(auth: &Auth, headers: &HeaderMap) -> Result<(), Response> {
    let provided = headers
        .get(INTERNAL_CREDENTIAL)
        .map(|v| v.as_bytes())
        .unwrap_or_default();
    if credential_ok_any(
        auth.internal_credential,
        auth.previous_internal_credential,
        provided,
    ) {
        Ok(())
    } else {
        Err(no_store(error(
            StatusCode::UNAUTHORIZED,
            "Invalid internal service credential",
        )))
    }
}

pub(super) async fn internal_query(
    State(auth): State<Auth>,
    headers: HeaderMap,
    payload: Result<Json<QueryRequest>, JsonRejection>,
) -> Response {
    if let Err(response) = require_internal(&auth, &headers) {
        return response;
    }
    let Ok(Json(input)) = payload else {
        return no_store(error(StatusCode::BAD_REQUEST, "Invalid query payload"));
    };
    if input.tenant_id.is_some_and(|id| id.is_nil())
        || input.exclude_user_id.is_some_and(|id| id.is_nil())
    {
        return no_store(error(
            StatusCode::BAD_REQUEST,
            "Invalid tenant_id or exclude_user_id",
        ));
    }

    let rows = if !input.user_ids.is_empty() {
        if input.user_ids.len() > MAX_BATCH_ITEMS || input.user_ids.iter().any(Uuid::is_nil) {
            return no_store(error(
                StatusCode::BAD_REQUEST,
                "Valid user_ids (1..=200) required",
            ));
        }
        sqlx::query(
            "SELECT d.id, d.user_id, d.session_id, d.tenant_id, d.platform, d.provider, d.token, d.app_version, u.is_parent
             FROM user_device_tokens d
             JOIN auth_sessions s ON s.id=d.session_id
             JOIN users u ON u.id=d.user_id
             WHERE d.user_id = ANY($1)
               AND d.revoked_at IS NULL
               AND s.revoked_at IS NULL
               AND s.expires_at > clock_timestamp()
               AND u.deleted_at IS NULL
               AND ($2::uuid IS NULL OR u.is_parent = true OR d.tenant_id = $2)
               AND ($3::uuid IS NULL OR d.user_id <> $3)
             ORDER BY d.last_seen_at DESC, d.id",
        )
        .bind(&input.user_ids)
        .bind(input.tenant_id)
        .bind(input.exclude_user_id)
        .fetch_all(&auth.db)
        .await
    } else if let (Some(tenant_id), Some(permission)) = (
        input.tenant_id,
        input
            .permission
            .as_deref()
            .and_then(allowed_push_permission),
    ) {
        sqlx::query(
            "SELECT DISTINCT ON (d.id)
                    d.id, d.user_id, d.session_id, d.tenant_id, d.platform, d.provider, d.token, d.app_version, u.is_parent
             FROM user_device_tokens d
             JOIN auth_sessions s ON s.id = d.session_id
             JOIN users u ON u.id = d.user_id
             JOIN tenant_members tm ON tm.user_id = d.user_id AND tm.tenant_id = $1
             JOIN roles r ON r.id = tm.role_id
             JOIN role_permissions rp ON rp.role_id = r.id
             JOIN permissions p ON p.id = rp.permission_id
             WHERE d.revoked_at IS NULL
               AND d.tenant_id = $1
               AND s.revoked_at IS NULL
               AND s.expires_at > clock_timestamp()
               AND u.deleted_at IS NULL
               AND u.is_parent = false
               AND tm.is_active = true
               AND tm.deleted_at IS NULL
               AND (r.tenant_id IS NULL OR r.tenant_id = tm.tenant_id)
               AND p.name = $2
               AND ($3::uuid IS NULL OR d.user_id <> $3)
             ORDER BY d.id, d.last_seen_at DESC",
        )
        .bind(tenant_id)
        .bind(permission)
        .bind(input.exclude_user_id)
        .fetch_all(&auth.db)
        .await
    } else {
        return no_store(error(
            StatusCode::BAD_REQUEST,
            "Provide user_ids (1..=200) or tenant_id with allowed permission",
        ));
    };
    let Ok(rows) = rows else {
        return no_store(error(
            StatusCode::SERVICE_UNAVAILABLE,
            "Device token service unavailable",
        ));
    };

    let tokens: Vec<Value> = rows
        .into_iter()
        .map(|row| {
            json!({
                "id": row.get::<Uuid, _>("id"),
                "user_id": row.get::<Uuid, _>("user_id"),
                "session_id": row.get::<Uuid, _>("session_id"),
                "tenant_id": row.get::<Option<Uuid>, _>("tenant_id"),
                "platform": row.get::<String, _>("platform"),
                "provider": row.get::<String, _>("provider"),
                "token": row.get::<String, _>("token"),
                "app_version": row.get::<Option<String>, _>("app_version"),
                "is_parent": row.get::<bool, _>("is_parent"),
            })
        })
        .collect();
    no_store(success(json!({ "tokens": tokens })))
}

pub(super) async fn internal_prune(
    State(auth): State<Auth>,
    headers: HeaderMap,
    payload: Result<Json<PruneRequest>, JsonRejection>,
) -> Response {
    if let Err(response) = require_internal(&auth, &headers) {
        return response;
    }
    let Ok(Json(input)) = payload else {
        return no_store(error(StatusCode::BAD_REQUEST, "Invalid prune payload"));
    };
    let total = input.tokens.len().saturating_add(input.token_ids.len());
    if total == 0 || total > MAX_BATCH_ITEMS || input.token_ids.iter().any(Uuid::is_nil) {
        return no_store(error(
            StatusCode::BAD_REQUEST,
            "Provide 1..=200 valid tokens or token_ids",
        ));
    }
    let mut token_hashes = Vec::with_capacity(input.tokens.len());
    for raw in &input.tokens {
        let Some(token) = normalize_token(raw) else {
            return no_store(error(StatusCode::BAD_REQUEST, "Invalid device push token"));
        };
        token_hashes.push(refresh::hash_token(&token));
    }
    let _reason = input.reason.as_deref();

    let result = sqlx::query(
        "UPDATE user_device_tokens
         SET revoked_at=COALESCE(revoked_at, now()), updated_at=now()
         WHERE revoked_at IS NULL
           AND (id = ANY($1) OR token_hash = ANY($2))",
    )
    .bind(&input.token_ids)
    .bind(&token_hashes)
    .execute(&auth.db)
    .await;
    let Ok(done) = result else {
        return no_store(error(
            StatusCode::SERVICE_UNAVAILABLE,
            "Device token service unavailable",
        ));
    };
    no_store(success(json!({ "pruned_count": done.rows_affected() })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_platform_provider_token_and_app_version() {
        assert_eq!(normalize_platform("ios"), Some("ios"));
        assert_eq!(normalize_platform(" Android "), Some("android"));
        assert_eq!(normalize_platform("web"), None);

        assert_eq!(normalize_provider(None), Some("fcm"));
        assert_eq!(normalize_provider(Some("   ")), Some("fcm"));
        assert_eq!(normalize_provider(Some("APNS")), Some("apns"));
        assert_eq!(normalize_provider(Some("fcm")), Some("fcm"));
        assert_eq!(normalize_provider(Some("vapid")), None);

        assert!(normalize_token("short").is_none());
        assert!(normalize_token("token with spaces 123456").is_none());
        assert!(normalize_token("token\nnewline1234567890").is_none());
        assert!(normalize_token(&"a".repeat(MAX_TOKEN_LEN + 1)).is_none());
        assert_eq!(
            normalize_token("  abcdef0123456789:XYZ_token-1  ").as_deref(),
            Some("abcdef0123456789:XYZ_token-1")
        );

        assert_eq!(normalize_app_version(None), Ok(None));
        assert_eq!(normalize_app_version(Some("  ")), Ok(None));
        assert_eq!(
            normalize_app_version(Some(" 1.0.0+42 ")),
            Ok(Some("1.0.0+42".into()))
        );
        assert!(normalize_app_version(Some("1.0\n0")).is_err());
        assert!(normalize_app_version(Some(&"1".repeat(MAX_APP_VERSION_LEN + 1))).is_err());
    }

    #[test]
    fn internal_credential_check_matches_exact_digest_only() {
        let expected = Some(digest::digest(&digest::SHA256, b"super-secret-cred"));
        assert!(credential_ok(expected, b"super-secret-cred"));
        assert!(!credential_ok(expected, b"wrong-secret-cred"));
        assert!(!credential_ok(expected, b""));
        assert!(!credential_ok(None, b"super-secret-cred"));
        let prev = Some(digest::digest(&digest::SHA256, b"previous-secret-cred"));
        assert!(credential_ok_any(expected, prev, b"super-secret-cred"));
        assert!(credential_ok_any(expected, prev, b"previous-secret-cred"));
        assert!(!credential_ok_any(expected, prev, b"wrong-secret-cred"));
    }

    #[test]
    fn push_permission_allowlist_accepts_only_chat_scopes() {
        assert_eq!(allowed_push_permission("chat:manage"), Some("chat:manage"));
        assert_eq!(
            allowed_push_permission(" report:read "),
            Some("report:read")
        );
        assert_eq!(allowed_push_permission("billing:read"), None);
        assert_eq!(allowed_push_permission("*"), None);
    }
}
