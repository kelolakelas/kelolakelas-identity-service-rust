use super::*;

const FORBIDDEN: Failure = Failure(StatusCode::FORBIDDEN, "Active Creator membership required");
const BAD: Failure = Failure(StatusCode::BAD_REQUEST, "Invalid target or reason");
const FAILED: Failure = Failure(
    StatusCode::INTERNAL_SERVER_ERROR,
    "Failed to process Creator request",
);

async fn creator(auth: &Auth, headers: &HeaderMap) -> Result<(Tx, Claims)> {
    let (mut tx, claims) = authorize(auth, headers, "").await.map_err(|err| {
        if err.0 == StatusCode::FORBIDDEN {
            FORBIDDEN
        } else {
            err
        }
    })?;
    let allowed: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM roles
        WHERE id=$1 AND tenant_id IS NULL AND name='Creator')",
    )
    .bind(claims.role_id)
    .fetch_one(&mut *tx)
    .await
    .map_err(|_| FAILED)?;
    if !allowed {
        return Err(FORBIDDEN);
    }
    Ok((tx, claims))
}

pub(super) async fn list(State(auth): State<Auth>, headers: HeaderMap) -> Result<Response> {
    let (mut tx, claims) = creator(&auth, &headers).await?;
    let rows = sqlx::query(
        "SELECT jsonb_strip_nulls(to_jsonb(c))::text AS data
        FROM creator_requests c WHERE tenant_id=$1 ORDER BY created_at DESC,id DESC",
    )
    .bind(claims.tenant_id)
    .fetch_all(&mut *tx)
    .await
    .map_err(|_| FAILED)?;
    let data = rows.into_iter().map(json_row).collect::<Result<Vec<_>>>()?;
    Ok(response("Creator requests fetched", json!(data)))
}

#[derive(Deserialize)]
pub(super) struct Request {
    #[serde(default)]
    target_email: String,
    target_user_id: Option<Uuid>,
    reason: String,
}

pub(super) async fn create(
    State(auth): State<Auth>,
    headers: HeaderMap,
    payload: Payload<Request>,
) -> Result<Response> {
    let Json(input) = payload.map_err(|_| INVALID)?;
    if input.reason.is_empty() {
        return Err(INVALID);
    }
    let reason = input.reason.trim();
    let address = input.target_email.trim().to_lowercase();
    if reason.is_empty()
        || reason.len() > 2000
        || address.len() > 255
        || input.target_user_id.is_some_and(|id| id.is_nil())
        || (address.is_empty() && input.target_user_id.is_none())
        || (!address.is_empty()
            && (email(&address).is_none() || address.contains(['<', '>', ',', ';'])))
    {
        return Err(BAD);
    }
    let (mut tx, claims) = creator(&auth, &headers).await?;
    let target = sqlx::query(
        "SELECT id,lower(trim(email)) AS email FROM users
        WHERE deleted_at IS NULL AND (($1::uuid IS NOT NULL AND id=$1)
        OR ($1 IS NULL AND lower(email)=$2)) ORDER BY id LIMIT 1",
    )
    .bind(input.target_user_id)
    .bind(&address)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|_| FAILED)?;
    let (id, address) = match target {
        Some(row) => {
            let stored: String = row.get("email");
            if !address.is_empty() && address != stored {
                return Err(BAD);
            }
            (Some(row.get::<Uuid, _>("id")), stored)
        }
        None if input.target_user_id.is_some() => return Err(BAD),
        None => (None, address),
    };
    if let Some(id) = id {
        let active: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM tenant_members m
            JOIN roles r ON r.id=m.role_id WHERE m.tenant_id=$1 AND m.user_id=$2 AND m.is_active
            AND m.deleted_at IS NULL AND r.name='Creator' AND r.tenant_id IS NULL)",
        )
        .bind(claims.tenant_id)
        .bind(id)
        .fetch_one(&mut *tx)
        .await
        .map_err(|_| FAILED)?;
        if active {
            return Err(Failure(StatusCode::CONFLICT, "Target is already a Creator"));
        }
    }
    let row = sqlx::query("INSERT INTO creator_requests(tenant_id,requester_user_id,target_email,target_user_id,reason)
        VALUES($1,$2,$3,$4,$5) ON CONFLICT (tenant_id,target_email) WHERE status='pending' DO NOTHING
        RETURNING jsonb_strip_nulls(to_jsonb(creator_requests))::text AS data")
        .bind(claims.tenant_id).bind(claims.user_id).bind(address).bind(id).bind(reason)
        .fetch_optional(&mut *tx).await.map_err(|_| FAILED)?
        .ok_or(Failure(StatusCode::CONFLICT, "Pending Creator request already exists"))?;
    let data = json_row(row)?;
    tx.commit().await.map_err(|_| FAILED)?;
    Ok(created("Creator request created", data))
}
