use super::*;

const MISSING: Failure = Failure(StatusCode::NOT_FOUND, "role not found");
const CONFLICT: Failure = Failure(
    StatusCode::CONFLICT,
    "role with this name already exists in tenant",
);
const PERMISSIONS: &str = "SELECT coalesce(jsonb_agg(jsonb_strip_nulls(jsonb_build_object('id',p.id,'name',p.name,'description',nullif(p.description,''))) ORDER BY p.name),'[]'::jsonb)::text AS data FROM permissions p";
pub(super) async fn permissions(State(auth): State<Auth>, headers: HeaderMap) -> Result<Response> {
    let (mut tx, _) = authorize(&auth, &headers, "").await?;
    let data = json_row(sqlx::query(PERMISSIONS).fetch_one(&mut *tx).await?)?;
    Ok(response("Permissions retrieved successfully", data))
}

const ROLES:&str="SELECT jsonb_strip_nulls(jsonb_build_object('id',r.id,'name',r.name,'description',nullif(r.description,''),
    'tenant_id',r.tenant_id,'is_system_role',r.tenant_id IS NULL,'permissions',
    coalesce((SELECT jsonb_agg(jsonb_strip_nulls(jsonb_build_object('id',p.id,'name',p.name,'description',nullif(p.description,''))) ORDER BY p.name)
        FROM role_permissions rp JOIN permissions p ON p.id=rp.permission_id WHERE rp.role_id=r.id),'[]'::jsonb)))::text AS data
    FROM roles r WHERE (r.tenant_id=$1 OR r.tenant_id IS NULL) AND ($2::uuid IS NULL OR r.id=$2) ORDER BY r.created_at,r.id";

pub(super) async fn list(State(auth): State<Auth>, headers: HeaderMap) -> Result<Response> {
    let (mut tx, claims) = authorize(&auth, &headers, "role:read").await?;
    let data = sqlx::query(ROLES)
        .bind(claims.tenant_id)
        .bind(None::<Uuid>)
        .fetch_all(&mut *tx)
        .await?
        .into_iter()
        .map(json_row)
        .collect::<Result<Vec<_>>>()?;
    Ok(response("Roles retrieved successfully", json!(data)))
}

#[derive(Deserialize)]
pub(super) struct Role {
    name: String,
    #[serde(default)]
    description: String,
    permission_ids: Vec<Uuid>,
}

pub(super) async fn create(
    State(auth): State<Auth>,
    headers: HeaderMap,
    payload: Payload<Role>,
) -> Result<Response> {
    save(auth, headers, None, payload).await
}
pub(super) async fn update(
    State(auth): State<Auth>,
    headers: HeaderMap,
    Path(id): Path<String>,
    payload: Payload<Role>,
) -> Result<Response> {
    save(
        auth,
        headers,
        Some(parse_id(&id, "Invalid role ID format")?),
        payload,
    )
    .await
}

async fn owned(tx: &mut Tx, tenant: Uuid, id: Uuid) -> Result<()> {
    let owner: Option<Uuid> =
        sqlx::query_scalar("SELECT tenant_id FROM roles WHERE id=$1 FOR UPDATE")
            .bind(id)
            .fetch_optional(&mut **tx)
            .await?
            .ok_or(MISSING)?;
    match owner {
        None => Err(Failure(
            StatusCode::FORBIDDEN,
            "system roles cannot be modified",
        )),
        Some(other) if other != tenant => Err(Failure(
            StatusCode::FORBIDDEN,
            "forbidden: role belongs to another tenant",
        )),
        _ => Ok(()),
    }
}

async fn save(
    auth: Auth,
    headers: HeaderMap,
    id: Option<Uuid>,
    payload: Payload<Role>,
) -> Result<Response> {
    let Json(data) = payload.map_err(|_| INVALID)?;
    if !text(&data.name, 255) {
        return Err(INVALID);
    }
    let (mut tx, claims) = authorize(
        &auth,
        &headers,
        if id.is_some() {
            "role:update"
        } else {
            "role:create"
        },
    )
    .await?;
    let tenant = claims.tenant_id;
    if let Some(id) = id {
        owned(&mut tx, tenant, id).await?
    }
    let exists: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM roles WHERE tenant_id=$1 AND name=$2 AND id<>$3)",
    )
    .bind(tenant)
    .bind(&data.name)
    .bind(id.unwrap_or_default())
    .fetch_one(&mut *tx)
    .await?;
    if exists {
        return Err(CONFLICT);
    }
    let role = id.unwrap_or_else(Uuid::new_v4);
    if id.is_some() {
        sqlx::query("UPDATE roles SET name=$2,description=$3,updated_at=now() WHERE id=$1")
            .bind(role)
            .bind(&data.name)
            .bind(&data.description)
            .execute(&mut *tx)
            .await?;
        sqlx::query("DELETE FROM role_permissions WHERE role_id=$1")
            .bind(role)
            .execute(&mut *tx)
            .await?;
    } else {
        sqlx::query("INSERT INTO roles(id,tenant_id,name,description) VALUES($1,$2,$3,$4)")
            .bind(role)
            .bind(tenant)
            .bind(&data.name)
            .bind(&data.description)
            .execute(&mut *tx)
            .await?;
    }
    sqlx::query("INSERT INTO role_permissions(role_id,permission_id) SELECT $1,unnest($2::uuid[])")
        .bind(role)
        .bind(&data.permission_ids)
        .execute(&mut *tx)
        .await?;
    let data = json_row(
        sqlx::query(ROLES)
            .bind(tenant)
            .bind(role)
            .fetch_one(&mut *tx)
            .await?,
    )?;
    tx.commit().await?;
    invalidate(&auth, tenant, role).await;
    Ok(if id.is_some() {
        response("Role updated successfully", data)
    } else {
        created("Role created successfully", data)
    })
}

pub(super) async fn remove(
    State(auth): State<Auth>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Response> {
    let id = parse_id(&id, "Invalid role ID format")?;
    let (mut tx, claims) = authorize(&auth, &headers, "role:delete").await?;
    owned(&mut tx, claims.tenant_id, id).await?;
    let assigned:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM tenant_members WHERE role_id=$1 AND is_active AND deleted_at IS NULL)")
        .bind(id).fetch_one(&mut *tx).await?;
    if assigned {
        return Err(Failure(
            StatusCode::CONFLICT,
            "cannot delete role because it is currently assigned to active members",
        ));
    }
    sqlx::query("DELETE FROM role_permissions WHERE role_id=$1")
        .bind(id)
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM roles WHERE id=$1")
        .bind(id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    invalidate(&auth, claims.tenant_id, id).await;
    Ok(response("Role deleted successfully", Value::Null))
}
