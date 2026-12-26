use super::*;
const MISSING: Failure = Failure(StatusCode::NOT_FOUND, "Member not found");
const ROWS:&str="SELECT jsonb_strip_nulls(jsonb_build_object('id',m.id,'user_id',u.id,'tenant_id',m.tenant_id,
    'first_name',u.first_name,'last_name',u.last_name,'email',u.email,'phone',u.phone,
    'status',CASE WHEN m.is_active THEN 'active' ELSE 'inactive' END,'created_at',m.joined_at,'updated_at',m.updated_at,
    'role',jsonb_build_object('id',r.id,'name',r.name,'is_system_role',r.tenant_id IS NULL,'permissions',
        (SELECT jsonb_agg(jsonb_strip_nulls(jsonb_build_object('id',p.id,'name',p.name,'description',nullif(p.description,''))) ORDER BY p.name)
        FROM permissions p JOIN role_permissions rp ON rp.permission_id=p.id WHERE rp.role_id=r.id))))::text AS data
    FROM tenant_members m JOIN users u ON u.id=m.user_id JOIN roles r ON r.id=m.role_id
    WHERE m.tenant_id=$1 AND m.deleted_at IS NULL AND u.deleted_at IS NULL AND (r.tenant_id IS NULL OR r.tenant_id=m.tenant_id)";

async fn member(tx: &mut Tx, tenant: Uuid, id: Uuid) -> Result<Value> {
    let query = format!("{ROWS} AND m.id=$2");
    let row = sqlx::query(sqlx::AssertSqlSafe(query))
        .bind(tenant)
        .bind(id)
        .fetch_optional(&mut **tx)
        .await?
        .ok_or(MISSING)?;
    let mut data = json_row(row)?;
    if data["role"].get("permissions").is_none() {
        data["role"]["permissions"] = Value::Null
    }
    Ok(data)
}

pub(super) async fn own(State(auth): State<Auth>, headers: HeaderMap) -> Result<Response> {
    let (mut tx, claims) = authorize(&auth, &headers, "").await.map_err(|e| {
        if e.0 == StatusCode::FORBIDDEN {
            Failure(StatusCode::FORBIDDEN, "Active membership is required")
        } else {
            e
        }
    })?;
    let row=sqlx::query("SELECT r.name,ARRAY(SELECT p.name FROM role_permissions rp JOIN permissions p ON p.id=rp.permission_id
        WHERE rp.role_id=r.id ORDER BY p.name) AS permissions FROM roles r WHERE r.id=$1")
        .bind(claims.role_id).fetch_one(&mut *tx).await?;
    Ok(response(
        "Membership fetched successfully",
        json!({"member_id":claims.member_id,"role_id":claims.role_id,
        "role_name":row.get::<String,_>("name"),"permissions":row.get::<Vec<String>,_>("permissions")}),
    ))
}

pub(super) async fn read(
    State(auth): State<Auth>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Response> {
    let id = parse_id(&id, "Invalid member ID")?;
    let (mut tx, claims) = authorize(&auth, &headers, "member:read").await?;
    let mut data = member(&mut tx, claims.tenant_id, id).await?;
    data["role"]["permissions"] = Value::Null;
    Ok(response("Member fetched successfully", data))
}

fn number(params: &Params, name: &str, default: i64, error: &'static str) -> Result<i64> {
    params
        .get(name)
        .filter(|s| !s.is_empty())
        .map_or(Ok(default), |s| {
            s.parse::<i64>()
                .ok()
                .filter(|n| *n > 0)
                .ok_or(Failure(StatusCode::BAD_REQUEST, error))
        })
}

async fn page(auth: Auth, headers: HeaderMap, params: Params, tutors: bool) -> Result<Response> {
    let (mut tx, claims) =
        authorize(&auth, &headers, if tutors { "" } else { "member:read" }).await?;
    let page = number(&params, "page", 1, "Invalid page")?;
    let size = number(&params, "page_size", 20, "Invalid page_size")?;
    let offset = (page - 1)
        .checked_mul(size)
        .filter(|_| size <= 100)
        .ok_or(Failure(StatusCode::BAD_REQUEST, "Invalid page_size"))?;
    let get = |key: &str| params.get(key).map_or("", String::as_str);
    let role = if tutors || get("role_id").is_empty() {
        None
    } else {
        Some(parse_id(get("role_id"), "Invalid role_id format")?)
    };
    let order = if tutors {
        "u.last_name ASC,u.first_name ASC,m.id ASC".into()
    } else {
        let column = match get("sort").trim() {
            "" | "created_at" | "joined_at" => "m.joined_at",
            "updated_at" => "m.updated_at",
            "email" => "u.email",
            "name" => "u.last_name",
            _ => return Err(Failure(StatusCode::BAD_REQUEST, "Invalid sort")),
        };
        let direction = if get("order") == "desc" {
            "DESC"
        } else {
            "ASC"
        };
        format!("{column} {direction},m.id {direction}")
    };
    let filters=" AND ($2::uuid IS NULL OR m.role_id=$2) AND ($3='' OR u.email ILIKE $3 OR u.first_name ILIKE $3 OR u.last_name ILIKE $3)
        AND ($4::bool IS NULL OR m.is_active=$4) AND (NOT $5 OR (m.is_active AND lower(r.name) IN ('teacher','tutor','pengajar')))";
    let status = match get("status") {
        "active" => Some(true),
        "inactive" => Some(false),
        _ => None,
    };
    let search = if get("search").is_empty() {
        String::new()
    } else {
        format!("%{}%", get("search"))
    };
    let query = format!("{ROWS}{filters} ORDER BY {order} LIMIT $6 OFFSET $7");
    let rows = sqlx::query(sqlx::AssertSqlSafe(query))
        .bind(claims.tenant_id)
        .bind(role)
        .bind(&search)
        .bind(status)
        .bind(tutors)
        .bind(size)
        .bind(offset)
        .fetch_all(&mut *tx)
        .await?;
    let count=format!("SELECT count(*) FROM tenant_members m JOIN users u ON u.id=m.user_id JOIN roles r ON r.id=m.role_id
        WHERE m.tenant_id=$1 AND m.deleted_at IS NULL AND u.deleted_at IS NULL AND (r.tenant_id IS NULL OR r.tenant_id=m.tenant_id){filters}");
    let total: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(count))
        .bind(claims.tenant_id)
        .bind(role)
        .bind(search)
        .bind(status)
        .bind(tutors)
        .fetch_one(&mut *tx)
        .await?;
    let mut items = Vec::new();
    for row in rows {
        let mut data = json_row(row)?;
        if tutors {
            data = json!({"id":data["user_id"],"first_name":data["first_name"],"last_name":data["last_name"],
                "email":data["email"],"status":"active"});
        } else if data["role"].get("permissions").is_none() {
            data["role"]["permissions"] = Value::Null;
        }
        items.push(data)
    }
    Ok(response(
        if tutors {
            "Tutors fetched successfully"
        } else {
            "Members fetched successfully"
        },
        json!({"items":items,"pagination":{"page":page,"page_size":size,"total_items":total,"total_pages":(total+size-1)/size}}),
    ))
}
pub(super) async fn list(
    State(auth): State<Auth>,
    headers: HeaderMap,
    Query(params): Query<Params>,
) -> Result<Response> {
    page(auth, headers, params, false).await
}
pub(super) async fn tutors(
    State(auth): State<Auth>,
    headers: HeaderMap,
    Query(params): Query<Params>,
) -> Result<Response> {
    page(auth, headers, params, true).await.map_err(|e| {
        if e.0 == StatusCode::BAD_REQUEST {
            Failure(e.0, "Invalid pagination")
        } else {
            e
        }
    })
}

#[derive(Deserialize)]
pub(super) struct Change {
    role_id: Uuid,
}

async fn target(tx: &mut Tx, claims: &Claims, id: Uuid, message: &'static str) -> Result<Uuid> {
    let row=sqlx::query("SELECT user_id,role_id FROM tenant_members WHERE tenant_id=$1 AND id=$2 AND deleted_at IS NULL FOR UPDATE")
        .bind(claims.tenant_id).bind(id).fetch_optional(&mut **tx).await?.ok_or(MISSING)?;
    if row.get::<Uuid, _>("user_id") == claims.user_id {
        return Err(Failure(StatusCode::CONFLICT, message));
    }
    Ok(row.get("role_id"))
}
pub(super) async fn change(
    State(auth): State<Auth>,
    headers: HeaderMap,
    Path(id): Path<String>,
    payload: Payload<Change>,
) -> Result<Response> {
    let id = parse_id(&id, "Invalid member ID")?;
    let Json(data) = payload.map_err(|_| INVALID)?;
    let (mut tx, claims) = authorize(&auth, &headers, "member:update").await?;
    let old = target(
        &mut tx,
        &claims,
        id,
        "You cannot change your own member role",
    )
    .await?;
    let role = sqlx::query("SELECT tenant_id,name FROM roles WHERE id=$1 FOR SHARE")
        .bind(data.role_id)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or(Failure(
            StatusCode::CONFLICT,
            "Role does not belong to tenant",
        ))?;
    match role.get::<Option<Uuid>, _>("tenant_id") {
        Some(tenant) if tenant != claims.tenant_id => {
            return Err(Failure(
                StatusCode::CONFLICT,
                "Role does not belong to tenant",
            ));
        }
        None if role.get::<String, _>("name") == "Creator" => return Err(CREATOR),
        _ => (),
    }
    let creator: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM roles WHERE id=$1 AND tenant_id IS NULL AND name='Creator')",
    )
    .bind(old)
    .fetch_one(&mut *tx)
    .await?;
    if creator {
        return Err(Failure(
            StatusCode::FORBIDDEN,
            "Creator role cannot be changed",
        ));
    }
    sqlx::query("UPDATE tenant_members SET role_id=$2,updated_at=now() WHERE id=$1")
        .bind(id)
        .bind(data.role_id)
        .execute(&mut *tx)
        .await?;
    let mut data = member(&mut tx, claims.tenant_id, id).await?;
    data["role"]["permissions"] = Value::Null;
    tx.commit().await?;
    invalidate(&auth, claims.tenant_id, old).await;
    Ok(response("Member role updated successfully", data))
}
pub(super) async fn remove(
    State(auth): State<Auth>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Response> {
    let id = parse_id(&id, "Invalid member ID")?;
    let (mut tx, claims) = authorize(&auth, &headers, "member:delete").await?;
    let old = target(
        &mut tx,
        &claims,
        id,
        "You cannot remove your own membership",
    )
    .await?;
    sqlx::query("UPDATE tenant_members SET deleted_at=now() WHERE id=$1")
        .bind(id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    invalidate(&auth, claims.tenant_id, old).await;
    Ok(response("Member removed successfully", Value::Null))
}
