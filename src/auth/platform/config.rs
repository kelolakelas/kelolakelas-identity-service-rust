use super::*;
use serde_json::value::RawValue;
use std::sync::LazyLock;
static CATALOG: LazyLock<Vec<Value>> = LazyLock::new(|| {
    serde_json::from_str(include_str!("../platform_catalog.json")).expect("pinned Go catalog")
});
const FAILED: Failure = Failure(
    StatusCode::INTERNAL_SERVER_ERROR,
    "Configuration version was not created",
);
const CONFLICT: Failure = Failure(
    StatusCode::CONFLICT,
    "Configuration version conflict; refresh the inventory and retry",
);
const REPORT: Failure = Failure(
    StatusCode::INTERNAL_SERVER_ERROR,
    "Configuration report was not recorded",
);
fn definition(app: &str, key: &str) -> Result<&'static Value> {
    let def = CATALOG
        .iter()
        .find(|v| v["application"] == app && v["key"] == key)
        .ok_or(invalid("unknown application or configuration key"))?;
    if def["sensitive"] == true {
        return Err(invalid(
            "sensitive configuration values are managed outside this control plane",
        ));
    }
    Ok(def)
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
fn validate(def: &Value, v: &Value) -> Result<()> {
    if v.is_null() {
        return Err(invalid("value must be a non-null JSON scalar"));
    }
    let key = def["key"].as_str().unwrap();
    match def["type"].as_str().unwrap() {
        "boolean" if !v.is_boolean() => return Err(invalid("value must be a boolean")),
        "boolean" => (),
        "integer" => {
            let n = v.as_i64().ok_or(invalid("value must be an integer"))?;
            if key == "REDIS_DB" {
                if n < 0 {
                    return Err(invalid("value must be non-negative"));
                }
            } else if n <= 0 {
                return Err(invalid("value must be positive"));
            }
        }
        "platform_fee_policy" => {
            let s = v.as_str().ok_or(invalid(
                r#"value must be a string "percent_bps=<0-2000>,fixed_fee=<0-50000>""#,
            ))?;
            if crate::rpc::parse_fee(s).is_none() {
                return Err(invalid(
                    r#"value must be "percent_bps=<0-2000>,fixed_fee=<0-50000>" with percent_bps 0-2000 and fixed_fee 0-50000"#,
                ));
            }
        }
        "url" => {
            let s = v.as_str().ok_or(invalid("value must be a URL string"))?;
            if s.is_empty() && def["required"] == false {
                return Ok(());
            }
            if s.trim() != s
                || !s.contains("://")
                || s.contains('#')
                || s.chars().any(char::is_control)
                || !url::Url::parse(s).is_ok_and(|u| {
                    matches!(u.scheme(), "http" | "https")
                        && u.has_host()
                        && u.username().is_empty()
                        && u.password().is_none()
                        && !s
                            .split("://")
                            .nth(1)
                            .unwrap_or_default()
                            .split(['/', '?'])
                            .next()
                            .unwrap_or_default()
                            .contains('@')
                })
            {
                return Err(invalid(
                    "value must be an absolute HTTP(S) URL without user information",
                ));
            }
        }
        "string" => {
            let s = v
                .as_str()
                .ok_or(invalid("value must be a non-empty string"))?;
            match key {
                "TRUSTED_CLIENT_IP_HEADER" => {
                    if !s.is_empty() && axum::http::HeaderName::from_bytes(s.as_bytes()).is_err() {
                        return Err(invalid("value must be a valid HTTP header name"));
                    }
                }
                "TRUSTED_PROXY_CIDRS" => {
                    if !s.trim().is_empty() {
                        for entry in s.split(',').map(str::trim) {
                            if entry.is_empty() {
                                return Err(invalid("value contains an empty proxy address"));
                            }
                            if entry.contains('%') && !entry.contains('/') {
                                return Err(invalid("proxy address must not have a zone"));
                            }
                            let (ip, bits) = entry
                                .split_once('/')
                                .map_or((entry, None), |(a, b)| (a, Some(b)));
                            let bad = invalid("value contains an invalid proxy IP or CIDR");
                            let addr = ip.parse::<std::net::IpAddr>().map_err(|_| bad)?;
                            if let Some(bits) = bits {
                                let n = bits.parse::<u8>().map_err(|_| bad)?;
                                if n == 0
                                    || n > if addr.is_ipv4() { 32 } else { 128 }
                                    || n.to_string() != bits
                                {
                                    return Err(bad);
                                }
                            }
                        }
                    }
                }
                _ if s.trim().is_empty() => {
                    return Err(invalid("value must be a non-empty string"));
                }
                _ => (),
            }
        }
        _ => return Err(invalid("configuration key has unsupported value type")),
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
        "Configuration inventory unavailable",
    );
    let rows=sqlx::query("SELECT DISTINCT ON (v.application,v.config_key) v.application,v.config_key,v.version,v.value::text AS value,
 COALESCE((SELECT status FROM configuration_reports WHERE version_id=v.id ORDER BY id DESC LIMIT 1),'requested') AS status,
 (SELECT g.version FROM configuration_versions g JOIN configuration_reports r ON g.id=r.version_id
 WHERE g.application=v.application AND g.environment=v.environment AND g.config_key=v.config_key AND r.status='applied' ORDER BY r.id DESC LIMIT 1) AS good
 FROM configuration_versions v WHERE v.environment=$1 ORDER BY v.application,v.config_key,v.version DESC")
 .bind(env).fetch_all(&auth.db).await.map_err(|_|failed)?;
    let mut states = HashMap::new();
    for row in rows {
        states.insert(
            (
                row.get::<String, _>("application"),
                row.get::<String, _>("config_key"),
            ),
            row,
        );
    }
    let mut items = Vec::with_capacity(CATALOG.len());
    for def in CATALOG.iter() {
        let mut data = json!({"definition":def,"environment":env,"status":"not_configured","latest_version":0});
        if def["sensitive"] == true {
            data["status"] = json!("not_managed")
        } else if let Some(row) = states.get(&(
            def["application"].as_str().unwrap().into(),
            def["key"].as_str().unwrap().into(),
        )) {
            data["status"] = json!(row.get::<String, _>("status"));
            data["latest_version_status"] = data["status"].clone();
            data["latest_version"] = json!(row.get::<i64, _>("version"));
            data["value"] = serde_json::from_str(row.get("value")).map_err(|_| failed)?;
            if let Some(good) = row.get::<Option<i64>, _>("good") {
                data["last_known_good_version"] = json!(good)
            }
        }
        items.push(data)
    }
    Ok(success(json!({"environment":env,"configurations":items})))
}
pub(super) async fn history(
    State(auth): State<Auth>,
    Path((app, key)): Path<(String, String)>,
    Query(params): Query<HashMap<String, String>>,
) -> Result<Response> {
    definition(&app, &key)?;
    let env = environment(params.get("environment").map_or("", String::as_str))?;
    let failed = Failure(
        StatusCode::INTERNAL_SERVER_ERROR,
        "Configuration history unavailable",
    );
    let data:String=sqlx::query_scalar("WITH versions AS (SELECT * FROM configuration_versions WHERE application=$1 AND environment=$2 AND config_key=$3)
 SELECT jsonb_build_object('versions', (SELECT jsonb_agg(jsonb_strip_nulls(to_jsonb(v)-'config_key')||jsonb_build_object('key',v.config_key) ORDER BY v.version DESC) FROM versions v),
 'reports',CASE WHEN EXISTS(SELECT 1 FROM versions) THEN COALESCE((SELECT jsonb_agg(to_jsonb(r) ORDER BY r.id DESC) FROM configuration_reports r JOIN versions v ON r.version_id=v.id),'[]') END)::text")
 .bind(app).bind(env).bind(key).fetch_one(&auth.db).await.map_err(|_|failed)?;
    Ok(success(serde_json::from_str(&data).map_err(|_| failed)?))
}
pub(super) async fn append(
    conn: &mut sqlx::PgConnection,
    scope: (&str, &str, &str),
    actor: Uuid,
    expected: i64,
    value: Value,
    rollback: Option<i64>,
) -> Result<Value> {
    let (app, env, key) = scope;
    let n:i64=sqlx::query_scalar("INSERT INTO configuration_heads(application,environment,config_key,latest_version)
 SELECT $1,$2,$3,1 WHERE $4::bigint=0 OR EXISTS(SELECT 1 FROM configuration_heads WHERE application=$1 AND environment=$2 AND config_key=$3)
 ON CONFLICT(application,environment,config_key) DO UPDATE SET latest_version=configuration_heads.latest_version+1,updated_at=now()
 WHERE configuration_heads.latest_version=$4 RETURNING latest_version")
 .bind(app).bind(env).bind(key).bind(expected).fetch_optional(&mut *conn).await.map_err(|_|FAILED)?.ok_or(CONFLICT)?;
    let data:String=sqlx::query_scalar("INSERT INTO configuration_versions(application,environment,config_key,version,value,created_by,rollback_of_version_id)
 VALUES($1,$2,$3,$4,$5::jsonb,$6,$7) RETURNING jsonb_strip_nulls(to_jsonb(configuration_versions)-'config_key')::text")
 .bind(app).bind(env).bind(key).bind(n).bind(value.to_string()).bind(actor).bind(rollback).fetch_one(conn).await.map_err(|_|FAILED)?;
    let mut data: Value = serde_json::from_str(&data).map_err(|_| FAILED)?;
    data["key"] = json!(key);
    data["status"] = json!("requested");
    Ok(data)
}
// A supplied null is a value and must fail scalar validation, even on rollback.
fn present<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Option<&'de RawValue>, D::Error> {
    <&RawValue>::deserialize(deserializer).map(Some)
}
#[derive(Deserialize)]
struct Version<'a> {
    environment: String,
    expected_version: i64,
    rollback_version_id: Option<i64>,
    #[serde(default, borrow, deserialize_with = "present")]
    value: Option<&'a RawValue>,
}
pub(super) async fn version(
    State(auth): State<Auth>,
    Extension(actor): Extension<Uuid>,
    Path((app, key)): Path<(String, String)>,
    body: Bytes,
) -> Result<Response> {
    let bad = invalid("Invalid configuration version payload");
    let input: Version = serde_json::from_slice(&body).map_err(|_| bad)?;
    if input.value.is_none() && input.rollback_version_id.is_none() {
        return Err(bad);
    }
    let def = definition(&app, &key)?;
    let env = environment(&input.environment)?;
    if input.expected_version < 0 {
        return Err(invalid("expected_version must be non-negative"));
    }
    let mut tx = auth.db.begin().await.map_err(|_| FAILED)?;
    let raw = if let Some(id) = input.rollback_version_id {
        if input.value.is_some() {
            return Err(invalid(
                "value must be omitted when selecting a rollback version",
            ));
        }
        if id < 1 {
            return Err(invalid("rollback_version_id must be positive"));
        }
        sqlx::query("SELECT latest_version FROM configuration_heads WHERE application=$1 AND environment=$2 AND config_key=$3 FOR UPDATE").bind(&app).bind(env).bind(&key).execute(&mut *tx).await.map_err(|_|FAILED)?;
        let (good,raw):(i64,String)=sqlx::query_as("SELECT v.id,v.value::text FROM configuration_versions v JOIN configuration_reports r ON r.version_id=v.id WHERE v.application=$1 AND v.environment=$2 AND v.config_key=$3 AND r.status='applied' ORDER BY r.id DESC LIMIT 1")
 .bind(&app).bind(env).bind(&key).fetch_optional(&mut *tx).await.map_err(|_|FAILED)?.ok_or(invalid("rollback_version_id must be the last-known-good version"))?;
        if id != good {
            return Err(invalid(
                "rollback_version_id must be the last-known-good version",
            ));
        }
        raw
    } else {
        input.value.ok_or(bad)?.get().to_owned()
    };
    if raw.len() > 16384 {
        return Err(invalid(
            "value is required, valid UTF-8, and at most 16384 bytes",
        ));
    }
    let value = serde_json::from_str(&raw).map_err(|_| bad)?;
    validate(def, &value)?;
    let result = append(
        &mut tx,
        (&app, env, &key),
        actor,
        input.expected_version,
        value,
        input.rollback_version_id,
    )
    .await?;
    tx.commit().await.map_err(|_| FAILED)?;
    Ok(created(result))
}
#[derive(Deserialize)]
struct Report {
    version_id: i64,
    status: String,
}
pub(super) async fn report(
    State(auth): State<Auth>,
    Extension(actor): Extension<Uuid>,
    body: Bytes,
) -> Result<Response> {
    let input: Report = serde_json::from_slice(&body)
        .map_err(|_| invalid("Invalid configuration report payload"))?;
    if input.version_id < 1 {
        return Err(invalid("version_id must be positive"));
    }
    if !matches!(input.status.as_str(), "applied" | "failed" | "rollback") {
        return Err(invalid("status must be applied, failed, or rollback"));
    }
    let mut tx = auth.db.begin().await.map_err(|_| REPORT)?;
    let row = sqlx::query(
        "SELECT application,environment,config_key FROM configuration_versions WHERE id=$1",
    )
    .bind(input.version_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|_| REPORT)?
    .ok_or(Failure(
        StatusCode::NOT_FOUND,
        "Configuration version not found",
    ))?;
    sqlx::query("SELECT latest_version FROM configuration_heads WHERE application=$1 AND environment=$2 AND config_key=$3 FOR UPDATE").bind(row.get::<String,_>("application")).bind(row.get::<String,_>("environment")).bind(row.get::<String,_>("config_key")).fetch_one(&mut *tx).await.map_err(|_|REPORT)?;
    let data:String=sqlx::query_scalar("INSERT INTO configuration_reports(version_id,status,reported_by) VALUES($1,$2,$3) RETURNING to_jsonb(configuration_reports)::text")
 .bind(input.version_id).bind(input.status).bind(actor).fetch_one(&mut *tx).await.map_err(|_|REPORT)?;
    tx.commit().await.map_err(|_| REPORT)?;
    Ok(created(serde_json::from_str(&data).map_err(|_| REPORT)?))
}
