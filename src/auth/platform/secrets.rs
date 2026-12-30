use super::*;
use base64::{Engine, engine::general_purpose::STANDARD as BASE64};
use serde::Serialize;

const FAILED: Failure = Failure(
    StatusCode::INTERNAL_SERVER_ERROR,
    "Secret rotation metadata could not be recorded",
);
const UNAVAILABLE: Failure = Failure(
    StatusCode::SERVICE_UNAVAILABLE,
    "GCP Secret Manager integration is not configured for this environment",
);

#[derive(Clone, Copy, Serialize)]
struct SecretDefinition {
    key: &'static str,
    group: &'static str,
    dual_key_supported: bool,
    consumers: &'static [&'static str],
    description: &'static str,
}

const SECRET_CATALOG: &[SecretDefinition] = &[
    SecretDefinition {
        key: "jwt-secret",
        group: "shared",
        dual_key_supported: true,
        consumers: &[
            "kel-identity",
            "kel-academic-api",
            "kel-academic-worker",
            "kel-billing-api",
            "kel-billing-worker",
            "kel-chat",
            "kel-gateway",
        ],
        description: "Shared HS256 signing and verification key across gateway and Rust services.",
    },
    SecretDefinition {
        key: "internal-service-credential",
        group: "shared",
        dual_key_supported: true,
        consumers: &[
            "kel-identity",
            "kel-academic-api",
            "kel-academic-worker",
            "kel-billing-api",
            "kel-billing-worker",
            "kel-chat",
        ],
        description: "Shared credential for authenticated internal service-to-service calls.",
    },
    SecretDefinition {
        key: "platform-factor-key",
        group: "shared",
        dual_key_supported: false,
        consumers: &["kel-identity"],
        description: "32-byte hex AES-256-GCM key protecting platform admin TOTP secrets.",
    },
    SecretDefinition {
        key: "redis-auth",
        group: "data",
        dual_key_supported: false,
        consumers: &["kel-identity", "kel-gateway"],
        description: "Authentication credential for Redis / Memorystore.",
    },
    SecretDefinition {
        key: "identity-db-runtime",
        group: "data",
        dual_key_supported: false,
        consumers: &["kel-identity"],
        description: "PostgreSQL runtime password for identity_app.",
    },
    SecretDefinition {
        key: "academic-db-runtime",
        group: "data",
        dual_key_supported: false,
        consumers: &["kel-academic-api", "kel-academic-worker"],
        description: "PostgreSQL runtime password for academic_app.",
    },
    SecretDefinition {
        key: "billing-db-runtime",
        group: "data",
        dual_key_supported: false,
        consumers: &["kel-billing-api", "kel-billing-worker"],
        description: "PostgreSQL runtime password for billing_app.",
    },
    SecretDefinition {
        key: "chat-db-runtime",
        group: "data",
        dual_key_supported: false,
        consumers: &["kel-chat"],
        description: "PostgreSQL runtime password for chat_app.",
    },
    SecretDefinition {
        key: "identity-db-migrator",
        group: "data",
        dual_key_supported: false,
        consumers: &["kel-db-migrate-identity"],
        description: "PostgreSQL migrator URL for identity migrations Job.",
    },
    SecretDefinition {
        key: "academic-db-migrator",
        group: "data",
        dual_key_supported: false,
        consumers: &["kel-db-migrate-academic"],
        description: "PostgreSQL migrator URL for academic migrations Job.",
    },
    SecretDefinition {
        key: "billing-db-migrator",
        group: "data",
        dual_key_supported: false,
        consumers: &["kel-db-migrate-billing"],
        description: "PostgreSQL migrator URL for billing migrations Job.",
    },
    SecretDefinition {
        key: "chat-db-migrator",
        group: "data",
        dual_key_supported: false,
        consumers: &["kel-db-migrate-chat"],
        description: "PostgreSQL migrator URL for chat migrations Job.",
    },
    SecretDefinition {
        key: "resend-api-key",
        group: "provider",
        dual_key_supported: false,
        consumers: &[
            "kel-identity",
            "kel-academic-api",
            "kel-academic-worker",
            "kel-billing-api",
            "kel-billing-worker",
        ],
        description: "Resend API key for transactional email delivery.",
    },
    SecretDefinition {
        key: "google-maps-api-key",
        group: "provider",
        dual_key_supported: false,
        consumers: &["kel-identity"],
        description: "Google Maps Geocoding API key for tenant locations.",
    },
    SecretDefinition {
        key: "duitku-api-key",
        group: "provider",
        dual_key_supported: false,
        consumers: &["kel-billing-api", "kel-billing-worker"],
        description: "Duitku payment gateway API key and webhook signature key.",
    },
    SecretDefinition {
        key: "duitku-merchant-code",
        group: "provider",
        dual_key_supported: false,
        consumers: &["kel-billing-api", "kel-billing-worker"],
        description: "Duitku payment gateway merchant identifier.",
    },
    SecretDefinition {
        key: "fcm-service-account",
        group: "provider",
        dual_key_supported: false,
        consumers: &["kel-chat"],
        description: "Firebase Cloud Messaging v1 service account JSON for mobile push notifications.",
    },
];

fn definition(secret_key: &str) -> Result<&'static SecretDefinition> {
    SECRET_CATALOG
        .iter()
        .find(|item| item.key == secret_key)
        .ok_or(invalid("unknown secret key"))
}

fn environment(raw: &str) -> Result<&str> {
    let name = raw.trim();
    if name.is_empty() || name.len() > 64 {
        return Err(invalid(
            "environment is required and must be at most 64 characters",
        ));
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
    {
        return Err(invalid("environment contains invalid characters"));
    }
    Ok(name)
}

fn validate_reason(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().count() > 500 {
        return Err(invalid(
            "reason is required and must be at most 500 characters",
        ));
    }
    Ok(trimmed.to_owned())
}

pub(super) fn validate_secret_value(raw: &str) -> Result<()> {
    if raw.is_empty() {
        return Err(invalid("secret_value is required"));
    }
    if raw.len() > 16384 {
        return Err(invalid("secret_value must be at most 16384 bytes"));
    }
    if raw.ends_with('\n') || raw.ends_with('\r') {
        return Err(invalid("secret_value must not have trailing newline"));
    }
    Ok(())
}

#[derive(Clone, Debug)]
struct SecretManagerConfig {
    project_id: String,
    api_base: String,
    access_token: Option<String>,
}

fn secret_manager_config() -> Option<SecretManagerConfig> {
    let project_id = std::env::var("GCP_SECRET_MANAGER_PROJECT_ID")
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())?;
    let enabled = matches!(
        std::env::var("GCP_SECRET_MANAGER_ENABLED")
            .ok()
            .as_deref()
            .map(str::trim),
        Some("true" | "1" | "TRUE")
    );
    let access_token = std::env::var("GCP_SECRET_MANAGER_ACCESS_TOKEN")
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    if !enabled && access_token.is_none() {
        return None;
    }
    let api_base = std::env::var("GCP_SECRET_MANAGER_API_BASE")
        .ok()
        .map(|s| s.trim().trim_end_matches('/').to_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "https://secretmanager.googleapis.com".to_owned());
    Some(SecretManagerConfig {
        project_id,
        api_base,
        access_token,
    })
}

fn gcp_secret_name(env: &str, key: &str) -> String {
    format!("{env}-{key}")
}

fn extract_version_id(resource_name: &str) -> Option<String> {
    let version = resource_name.rsplit('/').next()?.trim();
    if version.is_empty() || version.len() > 64 {
        return None;
    }
    if !version
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
    {
        return None;
    }
    Some(version.to_owned())
}

async fn add_secret_version(
    http: &reqwest::Client,
    cfg: &SecretManagerConfig,
    secret_name: &str,
    plaintext: &str,
) -> Result<String> {
    let url = format!(
        "{}/v1/projects/{}/secrets/{}:addVersion",
        cfg.api_base, cfg.project_id, secret_name
    );
    let mut req = http.post(url).json(&json!({
        "payload": {
            "data": BASE64.encode(plaintext.as_bytes()),
        }
    }));
    if let Some(ref token) = cfg.access_token {
        req = req.bearer_auth(token);
    }
    let resp = req.send().await.map_err(|_| {
        Failure(
            StatusCode::BAD_GATEWAY,
            "Failed to communicate with GCP Secret Manager",
        )
    })?;
    if !resp.status().is_success() {
        return Err(Failure(
            StatusCode::BAD_GATEWAY,
            "GCP Secret Manager rejected the new secret version",
        ));
    }
    let body: Value = resp.json().await.map_err(|_| {
        Failure(
            StatusCode::BAD_GATEWAY,
            "Invalid response from GCP Secret Manager",
        )
    })?;
    body.get("name")
        .and_then(Value::as_str)
        .and_then(extract_version_id)
        .ok_or(Failure(
            StatusCode::BAD_GATEWAY,
            "GCP Secret Manager did not return a version identifier",
        ))
}

async fn disable_secret_version(
    http: &reqwest::Client,
    cfg: &SecretManagerConfig,
    secret_name: &str,
    version_id: &str,
) -> Result<()> {
    let url = format!(
        "{}/v1/projects/{}/secrets/{}/versions/{}:disable",
        cfg.api_base, cfg.project_id, secret_name, version_id
    );
    let mut req = http.post(url).json(&json!({}));
    if let Some(ref token) = cfg.access_token {
        req = req.bearer_auth(token);
    }
    let resp = req.send().await.map_err(|_| {
        Failure(
            StatusCode::BAD_GATEWAY,
            "Failed to communicate with GCP Secret Manager during rollback",
        )
    })?;
    if !resp.status().is_success() {
        return Err(Failure(
            StatusCode::BAD_GATEWAY,
            "GCP Secret Manager rejected disabling the secret version",
        ));
    }
    Ok(())
}

pub(super) async fn inventory(
    State(auth): State<Auth>,
    Query(params): Query<HashMap<String, String>>,
) -> Result<Response> {
    let env = environment(params.get("environment").map_or("", String::as_str))?;
    let failed = Failure(
        StatusCode::INTERNAL_SERVER_ERROR,
        "Secret inventory unavailable",
    );
    let rows = sqlx::query(
        "SELECT id, secret_key, gcp_secret_name, target_secret_version, previous_secret_version,
                status, reason, deployments::text AS deployments, initiated_by,
                created_at::text AS created_at, updated_at::text AS updated_at
         FROM secret_rotations
         WHERE environment = $1
         ORDER BY id DESC
         LIMIT 200",
    )
    .bind(env)
    .fetch_all(&auth.db)
    .await
    .map_err(|_| failed)?;

    let mut latest: HashMap<String, &sqlx::postgres::PgRow> = HashMap::new();
    let mut history_by_key: HashMap<String, Vec<Value>> = HashMap::new();
    let mut applied_by_key: HashMap<String, String> = HashMap::new();

    for row in &rows {
        let key: String = row.get("secret_key");
        let status: String = row.get("status");
        let target: String = row.get("target_secret_version");
        let deployments: Value =
            serde_json::from_str(row.get("deployments")).unwrap_or_else(|_| json!([]));
        if status == "applied" && !applied_by_key.contains_key(&key) {
            applied_by_key.insert(key.clone(), target.clone());
        }
        latest.entry(key.clone()).or_insert(row);
        let list = history_by_key.entry(key).or_default();
        if list.len() < 10 {
            list.push(json!({
                "id": row.get::<i64, _>("id"),
                "gcp_secret_name": row.get::<String, _>("gcp_secret_name"),
                "target_secret_version": target,
                "previous_secret_version": row.get::<Option<String>, _>("previous_secret_version"),
                "status": status,
                "reason": row.get::<String, _>("reason"),
                "deployments": deployments,
                "initiated_by": row.get::<Uuid, _>("initiated_by"),
                "created_at": row.get::<String, _>("created_at"),
                "updated_at": row.get::<String, _>("updated_at"),
            }));
        }
    }

    let integration_configured = secret_manager_config().is_some();
    let mut secrets = Vec::with_capacity(SECRET_CATALOG.len());
    for def in SECRET_CATALOG {
        let gcp_name = gcp_secret_name(env, def.key);
        let mut item = json!({
            "definition": def,
            "environment": env,
            "gcp_secret_name": gcp_name,
            "status": "not_rotated",
            "desired_secret_version": Value::Null,
            "applied_secret_version": applied_by_key.get(def.key).cloned(),
            "previous_secret_version": Value::Null,
            "latest_rotation_id": Value::Null,
            "reason": "",
            "deployments": [],
            "history": history_by_key.get(def.key).cloned().unwrap_or_default(),
        });
        if let Some(row) = latest.get(def.key) {
            let deployments: Value =
                serde_json::from_str(row.get("deployments")).unwrap_or_else(|_| json!([]));
            item["status"] = json!(row.get::<String, _>("status"));
            item["desired_secret_version"] = json!(row.get::<String, _>("target_secret_version"));
            item["previous_secret_version"] =
                json!(row.get::<Option<String>, _>("previous_secret_version"));
            item["latest_rotation_id"] = json!(row.get::<i64, _>("id"));
            item["reason"] = json!(row.get::<String, _>("reason"));
            item["deployments"] = deployments;
            item["updated_at"] = json!(row.get::<String, _>("updated_at"));
        }
        secrets.push(item);
    }

    Ok(success(json!({
        "environment": env,
        "integration_configured": integration_configured,
        "secrets": secrets,
    })))
}

#[derive(Deserialize)]
struct RotatePayload {
    environment: String,
    reason: String,
    secret_value: String,
}

pub(super) async fn rotate(
    State(auth): State<Auth>,
    Extension(actor): Extension<Uuid>,
    Path(secret_key): Path<String>,
    body: Bytes,
) -> Result<Response> {
    let def = definition(&secret_key)?;
    let input: RotatePayload =
        serde_json::from_slice(&body).map_err(|_| invalid("Invalid secret rotation payload"))?;
    let env = environment(&input.environment)?.to_owned();
    let reason = validate_reason(&input.reason)?;
    validate_secret_value(&input.secret_value)?;

    let cfg = secret_manager_config().ok_or(UNAVAILABLE)?;
    let secret_name = gcp_secret_name(&env, def.key);

    let previous_version: Option<String> = sqlx::query_scalar(
        "SELECT target_secret_version FROM secret_rotations
         WHERE environment = $1 AND secret_key = $2 AND status = 'applied'
         ORDER BY id DESC LIMIT 1",
    )
    .bind(&env)
    .bind(def.key)
    .fetch_optional(&auth.db)
    .await
    .map_err(|_| FAILED)?;

    // Upload new version to GCP Secret Manager without logging or storing plaintext.
    let new_version =
        add_secret_version(&auth.http, &cfg, &secret_name, &input.secret_value).await?;
    drop(input);

    let deployments: Value = def
        .consumers
        .iter()
        .map(|name| json!({ "name": name, "status": "pending" }))
        .collect();

    let row = sqlx::query(
        "INSERT INTO secret_rotations (
            environment, secret_key, gcp_secret_name, target_secret_version,
            previous_secret_version, status, reason, deployments, initiated_by
        )
        VALUES ($1, $2, $3, $4, $5, 'pending', $6, $7::jsonb, $8)
        RETURNING id, updated_at::text AS updated_at",
    )
    .bind(&env)
    .bind(def.key)
    .bind(&secret_name)
    .bind(&new_version)
    .bind(&previous_version)
    .bind(&reason)
    .bind(deployments.to_string())
    .bind(actor)
    .fetch_one(&auth.db)
    .await
    .map_err(|_| FAILED)?;

    Ok(created(json!({
        "id": row.get::<i64, _>("id"),
        "environment": env,
        "secret_key": def.key,
        "gcp_secret_name": secret_name,
        "target_secret_version": new_version,
        "previous_secret_version": previous_version,
        "status": "pending",
        "reason": reason,
        "deployments": deployments,
        "initiated_by": actor,
        "updated_at": row.get::<String, _>("updated_at"),
    })))
}

#[derive(Deserialize)]
struct RollbackPayload {
    environment: String,
    reason: String,
}

pub(super) async fn rollback(
    State(auth): State<Auth>,
    Extension(actor): Extension<Uuid>,
    Path(secret_key): Path<String>,
    body: Bytes,
) -> Result<Response> {
    let def = definition(&secret_key)?;
    let input: RollbackPayload =
        serde_json::from_slice(&body).map_err(|_| invalid("Invalid secret rollback payload"))?;
    let env = environment(&input.environment)?;
    let reason = validate_reason(&input.reason)?;

    let cfg = secret_manager_config().ok_or(UNAVAILABLE)?;

    let row = sqlx::query(
        "SELECT id, gcp_secret_name, target_secret_version, previous_secret_version
         FROM secret_rotations
         WHERE environment = $1 AND secret_key = $2
         ORDER BY id DESC LIMIT 1",
    )
    .bind(env)
    .bind(def.key)
    .fetch_optional(&auth.db)
    .await
    .map_err(|_| FAILED)?
    .ok_or(Failure(
        StatusCode::NOT_FOUND,
        "No secret rotation found to roll back",
    ))?;

    let id: i64 = row.get("id");
    let secret_name: String = row.get("gcp_secret_name");
    let target_version: String = row.get("target_secret_version");
    let previous_version: Option<String> = row.get("previous_secret_version");
    if previous_version.is_none() {
        return Err(invalid(
            "No previous applied secret version is recorded for rollback",
        ));
    }

    disable_secret_version(&auth.http, &cfg, &secret_name, &target_version).await?;

    let updated = sqlx::query(
        "UPDATE secret_rotations
         SET status = 'rolled_back', reason = $2, initiated_by = $3, updated_at = now()
         WHERE id = $1
         RETURNING updated_at::text AS updated_at",
    )
    .bind(id)
    .bind(&reason)
    .bind(actor)
    .fetch_one(&auth.db)
    .await
    .map_err(|_| FAILED)?;

    Ok(success(json!({
        "id": id,
        "environment": env,
        "secret_key": def.key,
        "gcp_secret_name": secret_name,
        "target_secret_version": target_version,
        "previous_secret_version": previous_version,
        "status": "rolled_back",
        "reason": reason,
        "updated_at": updated.get::<String, _>("updated_at"),
    })))
}

#[derive(Deserialize)]
struct ReportPayload {
    status: String,
    #[serde(default)]
    reason: Option<String>,
    #[serde(default)]
    deployments: Option<Value>,
}

pub(super) async fn report(
    State(auth): State<Auth>,
    Path(id): Path<i64>,
    body: Bytes,
) -> Result<Response> {
    if id < 1 {
        return Err(invalid("rotation id must be positive"));
    }
    let input: ReportPayload =
        serde_json::from_slice(&body).map_err(|_| invalid("Invalid secret report payload"))?;
    if !matches!(
        input.status.as_str(),
        "pending" | "partial" | "applied" | "failed" | "rolled_back"
    ) {
        return Err(invalid(
            "status must be pending, partial, applied, failed, or rolled_back",
        ));
    }
    let reason = input
        .reason
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if reason.is_some_and(|s| s.chars().count() > 500) {
        return Err(invalid("reason must be at most 500 characters"));
    }
    let deployments = match input.deployments {
        Some(Value::Array(items)) => Some(Value::Array(items)),
        Some(_) => return Err(invalid("deployments must be an array")),
        None => None,
    };

    let row = sqlx::query(
        "UPDATE secret_rotations
         SET status = $2,
             reason = COALESCE($3, reason),
             deployments = COALESCE($4::jsonb, deployments),
             updated_at = now()
         WHERE id = $1
         RETURNING id, environment, secret_key, gcp_secret_name, target_secret_version,
                   previous_secret_version, status, reason, deployments::text AS deployments,
                   updated_at::text AS updated_at",
    )
    .bind(id)
    .bind(&input.status)
    .bind(reason)
    .bind(deployments.map(|v| v.to_string()))
    .fetch_optional(&auth.db)
    .await
    .map_err(|_| FAILED)?
    .ok_or(Failure(
        StatusCode::NOT_FOUND,
        "Secret rotation record not found",
    ))?;

    let deployments_json: Value =
        serde_json::from_str(row.get("deployments")).unwrap_or_else(|_| json!([]));
    Ok(success(json!({
        "id": row.get::<i64, _>("id"),
        "environment": row.get::<String, _>("environment"),
        "secret_key": row.get::<String, _>("secret_key"),
        "gcp_secret_name": row.get::<String, _>("gcp_secret_name"),
        "target_secret_version": row.get::<String, _>("target_secret_version"),
        "previous_secret_version": row.get::<Option<String>, _>("previous_secret_version"),
        "status": row.get::<String, _>("status"),
        "reason": row.get::<String, _>("reason"),
        "deployments": deployments_json,
        "updated_at": row.get::<String, _>("updated_at"),
    })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_catalog_marks_dual_key_only_for_shared_auth_secrets() {
        assert!(definition("jwt-secret").unwrap().dual_key_supported);
        assert!(
            definition("internal-service-credential")
                .unwrap()
                .dual_key_supported
        );
        assert!(!definition("duitku-api-key").unwrap().dual_key_supported);
        assert!(definition("fcm-service-account").is_ok());
        assert!(definition("unknown-secret").is_err());
    }

    #[test]
    fn secret_value_rejects_empty_and_trailing_newlines() {
        assert!(validate_secret_value("valid-secret-value").is_ok());
        assert!(validate_secret_value("").is_err());
        assert!(validate_secret_value("secret\n").is_err());
        assert!(validate_secret_value("secret\r").is_err());
        assert!(validate_secret_value("secret\r\n").is_err());
        assert!(validate_secret_value(&"a".repeat(16385)).is_err());
    }

    #[test]
    fn extracts_only_version_identifier_from_gcp_resource_name() {
        assert_eq!(
            extract_version_id("projects/12345/secrets/dev-budget-jwt-secret/versions/7"),
            Some("7".to_owned())
        );
        assert_eq!(extract_version_id(""), None);
        assert_eq!(extract_version_id("projects/123/secrets/x/versions/"), None);
    }

    #[test]
    fn gcp_secret_manager_fails_closed_when_unconfigured() {
        // Without GCP_SECRET_MANAGER_* env vars, config must be None.
        assert!(secret_manager_config().is_none());
    }
}
