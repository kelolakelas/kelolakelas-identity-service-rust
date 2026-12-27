use super::*;
const FAILED: Failure = Failure(StatusCode::INTERNAL_SERVER_ERROR, "Internal Server Error");
const CONFLICT: Failure = Failure(StatusCode::CONFLICT, "Conflict");
const MISSING: Failure = Failure(StatusCode::NOT_FOUND, "Not Found");
const BAD: Failure = Failure(StatusCode::BAD_REQUEST, "Bad Request");

pub(super) async fn list(State(auth): State<Auth>) -> Result<Response> {
    let data:String=sqlx::query_scalar("SELECT COALESCE(jsonb_agg(jsonb_strip_nulls(to_jsonb(c)-'invitation_id'||jsonb_build_object('created_at',c.created_at AT TIME ZONE 'UTC','updated_at',c.updated_at AT TIME ZONE 'UTC','decided_at',c.decided_at AT TIME ZONE 'UTC'))||jsonb_build_object('tenant_name',t.name) ORDER BY c.created_at,c.id),'[]')::text FROM creator_requests c JOIN tenants t ON t.id=c.tenant_id WHERE c.status='pending'")
 .fetch_one(&auth.db).await.map_err(|_|Failure(StatusCode::INTERNAL_SERVER_ERROR,"Failed to fetch Creator requests"))?;
    Ok(reply(
        StatusCode::OK,
        json!({"status":"success","message":"Creator requests fetched","data":serde_json::from_str::<Value>(&data).map_err(|_|FAILED)?}),
    ))
}
#[derive(Deserialize)]
struct Rejection {
    reason: String,
}
pub(super) async fn approve(
    State(auth): State<Auth>,
    Extension(actor): Extension<Uuid>,
    Path(id): Path<String>,
) -> Result<Response> {
    decide(auth, actor, id, None).await
}
pub(super) async fn reject(
    State(auth): State<Auth>,
    Extension(actor): Extension<Uuid>,
    Path(id): Path<String>,
    body: Bytes,
) -> Result<Response> {
    let reason = serde_json::from_slice::<Rejection>(&body)
        .ok()
        .map(|r| r.reason)
        .filter(|r| !r.is_empty());
    if reason.is_none() {
        return Ok(reply(
            StatusCode::BAD_REQUEST,
            json!({"status":"error","message":"Rejection reason required"}),
        ));
    }
    decide(auth, actor, id, reason).await
}
async fn decide(auth: Auth, actor: Uuid, raw: String, reason: Option<String>) -> Result<Response> {
    let Ok(id) = Uuid::parse_str(&raw) else {
        return Ok(reply(
            StatusCode::BAD_REQUEST,
            json!({"status":"error","message":"Invalid request ID"}),
        ));
    };
    if id.is_nil() {
        return Err(BAD);
    }
    let mut tx = auth.db.begin().await.map_err(|_| FAILED)?;
    sqlx::query(
        "SELECT user_id FROM platform_admin_assignments WHERE user_id=$1 AND is_active FOR SHARE",
    )
    .bind(actor)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|_| FAILED)?
    .ok_or(Failure(StatusCode::FORBIDDEN, "Forbidden"))?;
    let req=sqlx::query("SELECT tenant_id,target_email,target_user_id,status FROM creator_requests WHERE id=$1 FOR UPDATE").bind(id).fetch_optional(&mut *tx).await.map_err(|_|FAILED)?.ok_or(MISSING)?;
    if req.get::<String, _>("status") != "pending" {
        return Err(CONFLICT);
    }
    let tenant: Uuid = req.get("tenant_id");
    let name: String = sqlx::query_scalar(
        "SELECT name FROM tenants WHERE id=$1 AND status='active' AND deleted_at IS NULL FOR SHARE",
    )
    .bind(tenant)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|_| FAILED)?
    .ok_or(CONFLICT)?;
    let address: String = req.get("target_email");
    let mut invitation = None;
    let status = if let Some(reason) = &reason {
        if reason.trim().is_empty() || reason.len() > 2000 {
            return Err(BAD);
        }
        "rejected"
    } else {
        let user=sqlx::query("SELECT id,is_parent FROM users WHERE lower(email)=$1 AND deleted_at IS NULL ORDER BY id LIMIT 1 FOR UPDATE").bind(&address).fetch_optional(&mut *tx).await.map_err(|_|FAILED)?;
        if user.as_ref().map(|r| r.get::<Uuid, _>("id"))
            != req.get::<Option<Uuid>, _>("target_user_id")
        {
            return Err(CONFLICT);
        }
        let role: Uuid = sqlx::query_scalar(
            "SELECT id FROM roles WHERE name='Creator' AND tenant_id IS NULL ORDER BY id LIMIT 1",
        )
        .fetch_one(&mut *tx)
        .await
        .map_err(|_| FAILED)?;
        if let Some(user) = user {
            if user.get::<bool, _>("is_parent") {
                return Err(CONFLICT);
            }
            let user: Uuid = user.get("id");
            let member=sqlx::query("SELECT id,role_id,is_active,deleted_at IS NULL AS live FROM tenant_members WHERE tenant_id=$1 AND user_id=$2 ORDER BY id LIMIT 1 FOR UPDATE").bind(tenant).bind(user).fetch_optional(&mut *tx).await.map_err(|_|FAILED)?;
            if let Some(member) = member {
                if !member.get::<bool, _>("live")
                    || !member.get::<bool, _>("is_active")
                    || member.get::<Uuid, _>("role_id") == role
                {
                    return Err(CONFLICT);
                }
                sqlx::query("UPDATE tenant_members SET role_id=$1,updated_at=now() WHERE id=$2")
                    .bind(role)
                    .bind(member.get::<Uuid, _>("id"))
                    .execute(&mut *tx)
                    .await
                    .map_err(|_| FAILED)?;
            } else {
                sqlx::query("INSERT INTO tenant_members(id,tenant_id,user_id,role_id,is_active) VALUES($1,$2,$3,$4,true)").bind(Uuid::new_v4()).bind(tenant).bind(user).bind(role).execute(&mut *tx).await.map_err(|_|FAILED)?;
            }
        } else {
            let token = Uuid::new_v4().to_string();
            let inv:Uuid=sqlx::query_scalar("INSERT INTO tenant_invitations(tenant_id,role_id,email,token,expires_at) VALUES($1,$2,$3,$4,now()+interval '48 hours') RETURNING id").bind(tenant).bind(role).bind(&address).bind(&token).fetch_one(&mut *tx).await.map_err(|_|FAILED)?;
            invitation = Some((inv, token))
        }
        "approved"
    };
    let reason = reason.as_deref().map(str::trim);
    let data:String=sqlx::query_scalar("UPDATE creator_requests SET status=$1,decided_by=$2,decided_at=now(),updated_at=now(),rejection_reason=$3,invitation_id=$4 WHERE id=$5 RETURNING jsonb_strip_nulls(to_jsonb(creator_requests)||jsonb_build_object('created_at',created_at AT TIME ZONE 'UTC','updated_at',updated_at AT TIME ZONE 'UTC','decided_at',decided_at AT TIME ZONE 'UTC'))::text")
 .bind(status).bind(actor).bind(reason).bind(invitation.as_ref().map(|i|i.0)).bind(id).fetch_one(&mut *tx).await.map_err(|_|FAILED)?;
    sqlx::query("INSERT INTO creator_request_audit(id,request_id,tenant_id,actor_user_id,decision,rejection_reason,created_at) VALUES($1,$2,$3,$4,$5,$6,now())").bind(Uuid::new_v4()).bind(id).bind(tenant).bind(actor).bind(status).bind(reason).execute(&mut *tx).await.map_err(|_|FAILED)?;
    tx.commit().await.map_err(|_| FAILED)?;
    if let Some((inv, token)) = invitation
        && !tenant::invitations::send(&auth, &address, &name, &token).await
    {
        eprintln!("creator invitation delivery failed: request_id={id} invitation_id={inv}");
    }
    Ok(reply(
        StatusCode::OK,
        json!({"status":"success","message":"Creator request decided","data":serde_json::from_str::<Value>(&data).map_err(|_|FAILED)?}),
    ))
}
