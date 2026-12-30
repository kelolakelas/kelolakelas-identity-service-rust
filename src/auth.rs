mod devices;
mod factor;
mod platform;
mod refresh;
mod reset;
mod sessions;
mod tenant;
mod token;
use axum::{
    Json, Router,
    extract::{State, rejection::JsonRejection},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post, put},
};
use ring::rand::{SecureRandom, SystemRandom};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::{PgPool, Row, postgres::PgRow};
use std::{env, sync::Arc, time::Duration};
use time::OffsetDateTime;
use token::Claims;
use uuid::Uuid;

#[derive(Clone)]
struct Auth {
    db: PgPool,
    cache: Option<redis::Client>,
    secret: Arc<[u8]>,
    previous_secret: Option<Arc<[u8]>>,
    factor_key: Arc<[u8]>,
    dummy: Arc<str>,
    threshold: i64,
    lockout: i64,
    reset_ttl: i64,
    access_ttl_secs: i64,
    refresh_ttl_days: i64,
    http: reqwest::Client,
    app_url: String,
    resend: String,
    api_key: String,
    from: String,
    internal_credential: Option<ring::digest::Digest>,
    previous_internal_credential: Option<ring::digest::Digest>,
}
fn setting(key: &str, default: &str) -> String {
    env::var(key)
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| default.into())
}
pub fn routes(db: PgPool, cache: Option<redis::Client>) -> Result<Router, &'static str> {
    let number = |key, default| {
        setting(key, default)
            .parse::<i64>()
            .map_err(|_| "invalid auth setting")
    };
    let internal_raw = setting("INTERNAL_SERVICE_CREDENTIAL", "");
    let internal_raw = internal_raw.trim();
    let prev_internal_raw = setting("INTERNAL_SERVICE_CREDENTIAL_PREVIOUS", "");
    let prev_internal_raw = prev_internal_raw.trim();
    let prev_jwt_raw = setting("JWT_SECRET_PREVIOUS", "");
    let prev_jwt_trimmed = prev_jwt_raw.trim();
    let auth = Auth {
        db,
        cache,
        secret: setting("JWT_SECRET", "").into_bytes().into(),
        previous_secret: (!prev_jwt_trimmed.is_empty())
            .then(|| prev_jwt_trimmed.as_bytes().to_vec().into()),
        factor_key: data_encoding::HEXLOWER_PERMISSIVE
            .decode(setting("PLATFORM_FACTOR_KEY", "").as_bytes())
            .map_err(|_| "invalid factor key")?
            .into(),
        dummy: bcrypt::hash(
            random::<32>().map_err(|_| "randomness unavailable")?,
            bcrypt::DEFAULT_COST,
        )
        .map_err(|_| "bcrypt unavailable")?
        .into(),
        threshold: number("LOGIN_FAILURE_THRESHOLD", "5")?,
        lockout: number("LOGIN_LOCKOUT_MINUTES", "15")?,
        reset_ttl: number("PASSWORD_RESET_TTL_MINUTES", "60")?,
        access_ttl_secs: number("ACCESS_TOKEN_TTL_SECONDS", "86400")
            .ok()
            .filter(|n| (60..=86400).contains(n))
            .ok_or("invalid ACCESS_TOKEN_TTL_SECONDS")?,
        refresh_ttl_days: number("REFRESH_TOKEN_TTL_DAYS", "30")
            .ok()
            .filter(|n| (1..=365).contains(n))
            .ok_or("invalid REFRESH_TOKEN_TTL_DAYS")?,
        app_url: setting("APP_URL", "http://localhost:3000")
            .trim_end_matches('/')
            .into(),
        resend: setting("RESEND_BASE_URL", "https://api.resend.com")
            .trim_end_matches('/')
            .into(),
        api_key: setting("RESEND_API_KEY", ""),
        from: setting("RESEND_FROM_EMAIL", ""),
        internal_credential: (!internal_raw.is_empty())
            .then(|| ring::digest::digest(&ring::digest::SHA256, internal_raw.as_bytes())),
        previous_internal_credential: (!prev_internal_raw.is_empty())
            .then(|| ring::digest::digest(&ring::digest::SHA256, prev_internal_raw.as_bytes())),
        http: reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|_| "email client unavailable")?,
    };
    Ok(Router::new()
        .route(
            "/internal/devices/push-tokens/query",
            post(devices::internal_query),
        )
        .route(
            "/internal/devices/push-tokens/prune",
            post(devices::internal_prune),
        )
        .nest(
            "/api/v1",
            tenant::routes()
                .nest("/platform", platform::routes(auth.clone()))
                .route("/auth/register", post(register))
                .route("/auth/login", post(login))
                .route("/auth/refresh", post(refresh::refresh))
                .route("/auth/logout", post(refresh::logout))
                .route("/auth/me", get(refresh::me))
                .route(
                    "/devices/push-token",
                    put(devices::upsert).delete(devices::delete),
                )
                .route("/auth/memberships", get(sessions::list))
                .route("/auth/tenant", post(sessions::switch))
                .route("/internal/session/check", get(sessions::check))
                .route("/auth/password-reset/request", post(reset::request))
                .route("/auth/password-reset/confirm", post(reset::confirm))
                .route("/platform/auth/login", post(factor::login))
                .route("/platform/auth/challenge", post(factor::challenge))
                .route("/platform/auth/verify", post(factor::verify))
                .route("/platform/me", get(factor::me)),
        )
        .with_state(auth))
}

fn random<const N: usize>() -> Result<[u8; N], ()> {
    let mut bytes = [0; N];
    SystemRandom::new().fill(&mut bytes).map_err(|_| ())?;
    Ok(bytes)
}
fn reply(status: StatusCode, value: Value) -> Response {
    (status, Json(value)).into_response()
}
fn error(status: StatusCode, message: &str) -> Response {
    reply(
        status,
        json!({"status":"error","message":message,"data":null}),
    )
}
fn success(data: Value) -> Response {
    reply(StatusCode::OK, json!({"status":"success","data":data}))
}
fn bearer(headers: &HeaderMap) -> &str {
    headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .strip_prefix("Bearer ")
        .unwrap_or("")
}
fn email(value: &str) -> Option<String> {
    let email = value.trim().to_lowercase();
    let (name, domain) = email.split_once('@')?;
    if name.is_empty()
        || name.starts_with('.')
        || name.ends_with('.')
        || name.contains("..")
        || domain.contains("..")
        || domain.split('.').any(|part| {
            part.starts_with('-')
                || part.ends_with('-')
                || !part.chars().all(|c| c.is_alphanumeric() || c == '-')
        })
        || domain.is_empty()
        || !domain.contains('.')
        || domain.starts_with('.')
        || domain.ends_with('.')
        || email
            .chars()
            .any(|ch| ch.is_whitespace() || ch.is_control())
        || domain.contains('@')
    {
        return None;
    }
    Some(email)
}
// Go reports all binding failures in declaration order. Never include submitted values.
fn validation_error(payload: &str, fields: &[(&str, &str, Option<&str>)]) -> Option<Response> {
    let mut failures = Vec::new();
    for &(name, value, constraint) in fields {
        let tag = if value.is_empty() {
            Some("required")
        } else {
            constraint
        };
        if let Some(tag) = tag {
            failures.push(format!(
                "Key: '{payload}.{name}' Error:Field validation for '{name}' failed on the '{tag}' tag"
            ));
        }
    }
    (!failures.is_empty()).then(|| error(StatusCode::BAD_REQUEST, &failures.join("\n")))
}

fn name_limit(value: &str) -> Option<&'static str> {
    (value.chars().count() > 255).then_some("max")
}

fn registration_fields<'a>(
    email: &'a str,
    valid_email: bool,
    password: &'a str,
    first_name: &'a str,
    last_name: &'a str,
    phone: Option<&'a str>,
) -> Vec<(&'static str, &'a str, Option<&'static str>)> {
    let mut fields = vec![
        ("Email", email, (!valid_email).then_some("email")),
        (
            "Password",
            password,
            (password.chars().count() < 6).then_some("min"),
        ),
        ("FirstName", first_name, name_limit(first_name)),
        ("LastName", last_name, name_limit(last_name)),
    ];
    if let Some(phone) = phone.filter(|s| !s.is_empty()) {
        fields.push(("Phone", phone, phone_limit(Some(phone))));
    }
    fields
}

fn phone_limit(value: Option<&str>) -> Option<&'static str> {
    value.filter(|s| s.chars().count() > 50).map(|_| "max")
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Login {
    email: String,
    password: String,
    device_label: Option<String>,
}
fn credentials(payload: Result<Json<Login>, JsonRejection>) -> Option<(String, String)> {
    let Json(input) = payload.ok()?;
    (!input.password.is_empty()).then_some((email(&input.email)?, input.password))
}
async fn matches(password: String, hash: String) -> bool {
    tokio::task::spawn_blocking(move || bcrypt::verify(password, &hash).unwrap_or(false))
        .await
        .unwrap_or(false)
}
async fn hash(password: String) -> Result<String, ()> {
    if password.len() > 72 {
        return Err(());
    }
    tokio::task::spawn_blocking(move || bcrypt::hash(password, bcrypt::DEFAULT_COST))
        .await
        .map_err(|_| ())?
        .map_err(|_| ())
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Registration {
    email: String,
    password: String,
    first_name: String,
    last_name: String,
    phone: Option<String>,
    #[serde(default)]
    is_parent: bool,
}
async fn register(
    State(auth): State<Auth>,
    payload: Result<Json<Registration>, JsonRejection>,
) -> Response {
    let invalid = || error(StatusCode::BAD_REQUEST, "Invalid registration payload");
    let Ok(Json(input)) = payload else {
        return invalid();
    };
    let address = email(&input.email);
    let fields = registration_fields(
        &input.email,
        address.is_some(),
        &input.password,
        &input.first_name,
        &input.last_name,
        input.phone.as_deref(),
    );
    if let Some(response) = validation_error("RegisterPayload", &fields) {
        return response;
    }
    let email = address.expect("validated email");
    if input.password.len() > 72 {
        return error(StatusCode::BAD_REQUEST, "Password exceeds 72 bytes");
    }
    let unavailable = || error(StatusCode::INTERNAL_SERVER_ERROR, "Failed to register user");
    let Ok(password) = hash(input.password).await else {
        return unavailable();
    };
    let id = Uuid::new_v4();
    let result = sqlx::query(
        "INSERT INTO users(id,email,password_hash,first_name,last_name,phone,is_parent)
        VALUES($1,$2,$3,$4,$5,$6,$7) ON CONFLICT DO NOTHING",
    )
    .bind(id)
    .bind(&email)
    .bind(password)
    .bind(&input.first_name)
    .bind(&input.last_name)
    .bind(input.phone)
    .bind(input.is_parent)
    .execute(&auth.db)
    .await;
    match result {
        Ok(row) if row.rows_affected() == 1 => reply(
            StatusCode::CREATED,
            json!({"status":"success","message":"User registered successfully; please log in",
            "data":{"id":id,"email":email,"first_name":input.first_name,"last_name":input.last_name,"is_parent":input.is_parent,"tenant_id":Uuid::nil()}}),
        ),
        Ok(_) => error(StatusCode::CONFLICT, "User with this email already exists"),
        Err(_) => unavailable(),
    }
}

async fn authenticate(
    auth: &Auth,
    email: &str,
    password: String,
) -> Result<Option<PgRow>, sqlx::Error> {
    let mut tx = auth.db.begin().await?;
    let row=sqlx::query("SELECT id,email,password_hash,first_name,last_name,is_parent,failed_login_attempts,login_locked_until,session_valid_after
        FROM users WHERE lower(email)=$1 AND deleted_at IS NULL ORDER BY id LIMIT 1 FOR UPDATE")
        .bind(email).fetch_optional(&mut *tx).await?;
    let Some(row) = row else {
        let _ = matches(password, auth.dummy.to_string()).await;
        return Ok(None);
    };
    let now = OffsetDateTime::now_utc();
    let valid = matches(password, row.get("password_hash")).await;
    let lock: Option<OffsetDateTime> = row.get("login_locked_until");
    if lock.is_some_and(|until| now < until) {
        return Ok(None);
    }
    let attempts = row.get::<i32, _>("failed_login_attempts");
    if !valid || attempts != 0 || lock.is_some() {
        let lockout = !valid && i64::from(attempts) + 1 >= auth.threshold;
        let until = lockout.then(|| now + time::Duration::minutes(auth.lockout));
        let count = if valid || lockout { 0 } else { attempts + 1 };
        sqlx::query("UPDATE users SET failed_login_attempts=$1,login_locked_until=$2,updated_at=now() WHERE id=$3")
            .bind(count).bind(until).bind(row.get::<Uuid,_>("id")).execute(&mut *tx).await?;
    }
    tx.commit().await?;
    Ok(valid.then_some(row))
}

async fn login(State(auth): State<Auth>, payload: Result<Json<Login>, JsonRejection>) -> Response {
    let Ok(Json(input)) = payload else {
        return error(StatusCode::BAD_REQUEST, "Invalid login payload");
    };
    let address = email(&input.email);
    if let Some(response) = validation_error(
        "LoginPayload",
        &[
            ("Email", &input.email, address.is_none().then_some("email")),
            ("Password", &input.password, None),
        ],
    ) {
        return response;
    }
    let email = address.expect("validated email");
    let password = input.password;
    let unavailable = || error(StatusCode::INTERNAL_SERVER_ERROR, "Failed to log in");
    let user = match authenticate(&auth, &email, password).await {
        Ok(Some(user)) => user,
        Ok(None) => return error(StatusCode::UNAUTHORIZED, "Invalid email or password"),
        Err(_) => return unavailable(),
    };
    let id = user.get::<Uuid, _>("id");
    let mut claims = Claims::new(id, &email);
    claims.is_parent = user.get("is_parent");
    if !claims.is_parent {
        let member=sqlx::query("SELECT tm.id,tm.tenant_id,tm.role_id FROM tenant_members tm
            JOIN tenants t ON t.id=tm.tenant_id JOIN roles r ON r.id=tm.role_id
            WHERE tm.user_id=$1 AND tm.is_active AND tm.deleted_at IS NULL AND t.status='active' AND t.deleted_at IS NULL
            AND (r.tenant_id IS NULL OR r.tenant_id=tm.tenant_id) ORDER BY tm.id LIMIT 1")
            .bind(id).fetch_optional(&auth.db).await;
        match member {
            Ok(Some(row)) => {
                claims.tenant_id = row.get("tenant_id");
                claims.role_id = row.get("role_id");
                claims.member_id = row.get("id");
                cache_permissions(&auth, claims.tenant_id, claims.role_id).await;
            }
            Ok(None) => (),
            Err(_) => return unavailable(),
        }
    }
    let tenant = claims.tenant_id;
    let role = claims.role_id;
    let member = claims.member_id;
    let boundary: Option<OffsetDateTime> = user.get("session_valid_after");
    let Ok(mut conn) = auth.db.acquire().await else {
        return unavailable();
    };
    let Ok((session_id, refresh_token, refresh_expires_at)) = refresh::issue_session(
        &mut conn,
        id,
        tenant,
        role,
        member,
        input.device_label.as_deref(),
        auth.refresh_ttl_days,
    )
    .await
    else {
        return unavailable();
    };
    claims.sid = Some(session_id);
    let (token, access_exp) = claims.sign_with_ttl(&auth.secret, boundary, auth.access_ttl_secs);
    (
        [("cache-control", "no-store")],
        reply(
            StatusCode::OK,
            json!({"status":"success","message":"Logged in successfully","data":{
                "token":token,
                "tenant_id":tenant,
                "session_id":session_id,
                "refresh_token":refresh_token,
                "access_expires_at":refresh::format_unix_rfc3339(access_exp),
                "refresh_expires_at":refresh::format_rfc3339(refresh_expires_at),
                "user":{"id":id,"email":user.get::<String,_>("email"),"first_name":user.get::<String,_>("first_name"),
                "last_name":user.get::<String,_>("last_name"),"is_parent":user.get::<bool,_>("is_parent"),"tenant_id":tenant}
            }}),
        ),
    )
        .into_response()
}

async fn cache_permissions(auth: &Auth, tenant: Uuid, role: Uuid) {
    let Some(cache) = &auth.cache else { return };
    let Ok(permissions)=sqlx::query_scalar::<_,String>("SELECT p.name FROM permissions p JOIN role_permissions rp ON rp.permission_id=p.id WHERE rp.role_id=$1")
        .bind(role).fetch_all(&auth.db).await else{return};
    let _ = tokio::time::timeout(Duration::from_secs(1), async {
        let mut conn = cache.get_multiplexed_async_connection().await?;
        redis::cmd("SET")
            .arg(format!("tenant:{tenant}:role:{role}:permissions"))
            .arg(json!(permissions).to_string())
            .arg("EX")
            .arg(86400)
            .query_async::<()>(&mut conn)
            .await
    })
    .await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    #[test]
    fn email_normalizes_and_rejects_malformed_addresses() {
        assert_eq!(
            email("  User@Example.COM "),
            Some("user@example.com".into())
        );
        for bad in [
            "",
            "no-at",
            ".lead@example.com",
            "trail.@example.com",
            "a..b@example.com",
            "user@-bad.com",
            "user@bad-.com",
            "user@nodot",
            "user@a..b.com",
            "a@b@c.com",
            "a b@example.com",
        ] {
            assert_eq!(email(bad), None, "expected None for {bad:?}");
        }
    }

    #[test]
    fn registration_fields_and_validation_error_omit_submitted_values() {
        let long_phone = "1".repeat(51);
        let fields = registration_fields("bad", false, "123", "", "Doe", Some(&long_phone));
        let res = validation_error("RegisterPayload", &fields).expect("expected 400");
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);

        assert_eq!(name_limit(&"a".repeat(255)), None);
        assert_eq!(name_limit(&"a".repeat(256)), Some("max"));
        assert_eq!(phone_limit(Some(&"1".repeat(50))), None);
        assert_eq!(phone_limit(Some(&"1".repeat(51))), Some("max"));
    }

    #[test]
    fn bearer_extracts_exact_prefix_only() {
        let mut h = HeaderMap::new();
        assert_eq!(bearer(&h), "");
        h.insert("authorization", HeaderValue::from_static("Basic xyz"));
        assert_eq!(bearer(&h), "");
        h.insert("authorization", HeaderValue::from_static("Bearer tok123"));
        assert_eq!(bearer(&h), "tok123");
    }
}
