use super::*;
const NAME: Failure = Failure(StatusCode::CONFLICT, "Tenant with this name already exists");
const CLOSED: Failure = Failure(
    StatusCode::FORBIDDEN,
    "New tenant registration is currently closed",
);
const MISSING: Failure = Failure(StatusCode::NOT_FOUND, "Tenant not found");
const LOCATION: Failure = Failure(StatusCode::BAD_REQUEST, "Invalid tenant location");

async fn tenant(tx: &mut Tx, id: Uuid) -> Result<Value> {
    let row=sqlx::query("SELECT jsonb_strip_nulls(jsonb_build_object('id',id,'name',name,'phone',phone,'address',address,
        'address_formatted',address_formatted,'latitude',latitude,'longitude',longitude,'google_place_id',google_place_id,
        'location_accuracy_meters',location_accuracy_meters,'location_updated_at',location_updated_at,'about',about,
        'payment_account_id',payment_account_id,'status',status,'created_at',created_at,'updated_at',updated_at))::text AS data FROM tenants WHERE id=$1 AND deleted_at IS NULL")
        .bind(id).fetch_optional(&mut **tx).await?.ok_or(MISSING)?;
    let mut value = json_row(row)?;
    value["deleted_at"] = Value::Null;
    Ok(value)
}
async fn name_available(tx: &mut Tx, name: &str, id: Uuid) -> Result<()> {
    let exists:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM tenants WHERE lower(name)=lower($1) AND id<>$2 AND deleted_at IS NULL)")
        .bind(name).bind(id).fetch_one(&mut **tx).await?;
    if exists {
        return Err(NAME);
    }
    Ok(())
}
fn unique(e: sqlx::Error) -> Failure {
    if e.as_database_error()
        .is_some_and(|e| e.is_unique_violation())
    {
        NAME
    } else {
        e.into()
    }
}
#[derive(Default, Deserialize)]
#[serde(default)]
pub(super) struct Registration {
    email: String,
    password: String,
    first_name: String,
    last_name: String,
    phone: Option<String>,
    tenant_name: String,
    tenant_phone: Option<String>,
    tenant_address: Option<String>,
}
pub(super) async fn register(
    State(auth): State<Auth>,
    payload: Payload<Registration>,
) -> Result<Response> {
    let Json(data) = payload.map_err(|_| INVALID)?;
    let address = email(&data.email);
    let mut fields = registration_fields(
        &data.email,
        address.is_some(),
        &data.password,
        &data.first_name,
        &data.last_name,
        data.phone.as_deref(),
    );
    fields.push((
        "TenantName",
        &data.tenant_name,
        name_limit(&data.tenant_name),
    ));
    if let Some(phone) = data.tenant_phone.as_deref().filter(|s| !s.is_empty()) {
        fields.push(("TenantPhone", phone, phone_limit(Some(phone))));
    }
    if let Some(response) = validation_error("RegisterTenantRequest", &fields) {
        return Ok(response);
    }
    let address = address.ok_or(INVALID)?;
    if data.password.len() > 72 {
        return Err(Failure(
            StatusCode::BAD_REQUEST,
            "Password exceeds 72 bytes",
        ));
    }
    let password = hash(data.password).await.map_err(|_| INVALID)?;
    let mut tx = auth.db.begin().await?;
    sqlx::query("SELECT latest_version FROM configuration_heads WHERE application='identity' AND environment='platform'
        AND config_key='TENANT_REGISTRATION_OPEN' FOR SHARE").fetch_one(&mut *tx).await.map_err(|_|CLOSED)?;
    let (_, applied) = crate::rpc::applied_policy(&mut tx, "identity", "TENANT_REGISTRATION_OPEN")
        .await
        .map_err(|_| CLOSED)?;
    if applied.is_some_and(|(_, v)| v != "true") {
        return Err(CLOSED);
    }
    let id = Uuid::new_v4();
    name_available(&mut tx, &data.tenant_name, id).await?;
    let (user_id, user) = create_user(
        &mut tx,
        &address,
        &data.first_name,
        &data.last_name,
        data.phone.as_deref(),
        &password,
    )
    .await?;
    sqlx::query("INSERT INTO tenants(id,name,phone,address,status) VALUES($1,$2,$3,$4,'active')")
        .bind(id)
        .bind(data.tenant_name)
        .bind(data.tenant_phone)
        .bind(data.tenant_address)
        .execute(&mut *tx)
        .await
        .map_err(unique)?;
    sqlx::query(
        "INSERT INTO tenant_wallets(tenant_id,available_balance,pending_balance) VALUES($1,0,0)",
    )
    .bind(id)
    .execute(&mut *tx)
    .await?;
    let role: Uuid = sqlx::query_scalar(
        "SELECT id FROM roles WHERE name='Creator' AND tenant_id IS NULL FOR SHARE",
    )
    .fetch_one(&mut *tx)
    .await?;
    let member = grant(&mut tx, id, user_id, role).await?;
    let info = tenant(&mut tx, id).await?;
    let (session_id, refresh_token, refresh_expires_at) = refresh::issue_session(
        &mut tx,
        user_id,
        id,
        role,
        member,
        None,
        auth.refresh_ttl_days,
    )
    .await?;
    tx.commit().await?;
    let mut claims = Claims::new(user_id, &address);
    claims.tenant_id = id;
    claims.role_id = role;
    claims.member_id = member;
    claims.sid = Some(session_id);
    let (token, access_exp) = claims.sign_with_ttl(&auth.secret, None, auth.access_ttl_secs);
    cache_permissions(&auth, id, role).await;
    Ok((
        [("cache-control", "no-store")],
        created(
            "Tenant and user registered successfully",
            json!({
                "token": token,
                "user": user,
                "tenant": info,
                "tenant_id": id,
                "session_id": session_id,
                "refresh_token": refresh_token,
                "access_expires_at": refresh::format_unix_rfc3339(access_exp),
                "refresh_expires_at": refresh::format_rfc3339(refresh_expires_at)
            }),
        ),
    )
        .into_response())
}

pub(super) async fn public(State(auth): State<Auth>, Path(id): Path<String>) -> Result<Response> {
    let id = Uuid::parse_str(&id).map_err(|_| MISSING)?;
    let mut tx = auth.db.begin().await?;
    let (desired, applied) = crate::rpc::applied_policy(&mut tx, "academic", "PUBLIC_CATALOG_OPEN")
        .await
        .map_err(|_| {
            Failure(
                StatusCode::SERVICE_UNAVAILABLE,
                "Public catalog unavailable",
            )
        })?;
    if !applied.map_or(desired == 0, |(_, v)| v == "true") {
        return Err(MISSING);
    }
    let row=sqlx::query("SELECT jsonb_strip_nulls(jsonb_build_object('id',id,'name',name,
        'address',coalesce(nullif(address_formatted,''),address),'latitude',latitude,'longitude',longitude))::text AS data
        FROM tenants WHERE id=$1 AND status='active' AND deleted_at IS NULL")
        .bind(id).fetch_optional(&mut *tx).await?.ok_or(MISSING)?;
    Ok(success(json_row(row)?))
}

pub(super) async fn read(State(auth): State<Auth>, headers: HeaderMap) -> Result<Response> {
    let (mut tx, claims) = authorize(&auth, &headers, "tenant:read").await?;
    Ok(response(
        "Tenant settings fetched successfully",
        tenant(&mut tx, claims.tenant_id).await?,
    ))
}

#[derive(Deserialize)]
pub(super) struct Settings {
    name: String,
    phone: Option<String>,
    address: Option<String>,
    about: Option<Value>,
}
pub(super) async fn update(
    State(auth): State<Auth>,
    headers: HeaderMap,
    payload: Payload<Settings>,
) -> Result<Response> {
    let Json(data) = payload.map_err(|_| INVALID)?;
    if !text(&data.name, 255) || data.phone.as_ref().is_some_and(|s| s.chars().count() > 50) {
        return Err(INVALID);
    }
    let (mut tx, claims) = authorize(&auth, &headers, "tenant:update").await?;
    name_available(&mut tx, &data.name, claims.tenant_id).await?;
    sqlx::query("UPDATE tenants SET name=$2,phone=$3,address=$4,about=$5::jsonb,updated_at=now(),
        location_updated_at=CASE WHEN coalesce(address,'')<>coalesce($4,'') THEN now() ELSE location_updated_at END WHERE id=$1")
        .bind(claims.tenant_id).bind(data.name).bind(data.phone).bind(data.address).bind(data.about.map(|v|v.to_string()))
        .execute(&mut *tx).await.map_err(unique)?;
    let value = tenant(&mut tx, claims.tenant_id).await?;
    tx.commit().await?;
    Ok(response("Tenant settings updated successfully", value))
}

async fn coordinates(tx: &mut Tx, id: Uuid) -> Result<Value> {
    let row=sqlx::query("SELECT jsonb_strip_nulls(jsonb_build_object('address',coalesce(address,''),
        'address_formatted',address_formatted,'latitude',latitude,'longitude',longitude,'google_place_id',google_place_id,
        'location_accuracy_meters',location_accuracy_meters,'location_updated_at',location_updated_at))::text AS data FROM tenants WHERE id=$1")
        .bind(id).fetch_one(&mut **tx).await?;
    json_row(row)
}
pub(super) async fn location(State(auth): State<Auth>, headers: HeaderMap) -> Result<Response> {
    let (mut tx, claims) = authorize(&auth, &headers, "tenant:read").await?;
    Ok(response(
        "Tenant location fetched successfully",
        coordinates(&mut tx, claims.tenant_id).await?,
    ))
}

#[derive(Deserialize)]
pub(super) struct Location {
    address: String,
    latitude: Option<f64>,
    longitude: Option<f64>,
    google_place_id: Option<String>,
}
async fn geocode(auth: &Auth, address: &str) -> Result<Value> {
    let key = setting("GOOGLE_MAPS_API_KEY", "");
    let failure = Failure(
        StatusCode::INTERNAL_SERVER_ERROR,
        "Failed to update tenant location",
    );
    if key.is_empty() {
        return Err(failure);
    }
    let endpoint = "https://maps.googleapis.com/maps/api/geocode/json";
    for _ in 0..2 {
        let Ok(reply) = auth
            .http
            .get(endpoint)
            .query(&[("key", key.as_str()), ("address", address)])
            .send()
            .await
        else {
            continue;
        };
        let Ok(data) = reply.json::<Value>().await else {
            continue;
        };
        if data["status"] != "OK" {
            return Err(failure);
        }
        return data["results"].get(0).cloned().ok_or(failure);
    }
    Err(failure)
}
pub(super) async fn set_location(
    State(auth): State<Auth>,
    headers: HeaderMap,
    payload: Payload<Location>,
) -> Result<Response> {
    let Json(mut data) = payload.map_err(|_| LOCATION)?;
    if !text(&data.address, 500)
        || data
            .google_place_id
            .as_ref()
            .is_some_and(|s| s.chars().count() > 255)
    {
        return Err(LOCATION);
    }
    let (mut tx, claims) = authorize(&auth, &headers, "tenant:update").await?;
    let mut formatted = data.address.clone();
    if data.latitude.is_none()
        && data.longitude.is_none()
        && setting("GOOGLE_MAPS_GEOCODING_ENABLED", "false") == "true"
    {
        drop(tx);
        let result = geocode(&auth, &data.address).await?;
        data.latitude = Some(
            result["geometry"]["location"]["lat"]
                .as_f64()
                .ok_or(LOCATION)?,
        );
        data.longitude = Some(
            result["geometry"]["location"]["lng"]
                .as_f64()
                .ok_or(LOCATION)?,
        );
        data.google_place_id = result["place_id"].as_str().map(String::from);
        formatted = result["formatted_address"].as_str().ok_or(LOCATION)?.into();
        tx = authorize(&auth, &headers, "tenant:update").await?.0;
    }
    if data.latitude.is_some() != data.longitude.is_some()
        || data.latitude.is_some_and(|v| v.abs() > 90.)
        || data.longitude.is_some_and(|v| v.abs() > 180.)
    {
        return Err(LOCATION);
    }
    sqlx::query("UPDATE tenants SET address=$2,address_formatted=$3,latitude=$4,longitude=$5,google_place_id=$6,
        location_updated_at=now(),updated_at=now() WHERE id=$1")
        .bind(claims.tenant_id).bind(data.address).bind(formatted).bind(data.latitude).bind(data.longitude)
        .bind(data.google_place_id).execute(&mut *tx).await?;
    let value = coordinates(&mut tx, claims.tenant_id).await?;
    tx.commit().await?;
    Ok(response("Tenant location updated successfully", value))
}
