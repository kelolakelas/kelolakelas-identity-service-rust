use super::*;
const MISSING: Failure = Failure(StatusCode::NOT_FOUND, "Invitation not found");
const USED: Failure = Failure(
    StatusCode::BAD_REQUEST,
    "Invitation token has already been used",
);
const EXPIRED: Failure = Failure(StatusCode::BAD_REQUEST, "Invitation token has expired");
const ROLE: Failure = Failure(
    StatusCode::BAD_REQUEST,
    "Role does not belong to this tenant or is not a system role",
);
const INACTIVE: Failure = Failure(
    StatusCode::CONFLICT,
    "Existing membership is inactive or deleted. Contact the tenant administrator.",
);
const TEACHER: Failure = Failure(
    StatusCode::FORBIDDEN,
    "An active Teacher account and Teacher invitation are required",
);

#[derive(Deserialize)]
pub(super) struct Invite {
    role_id: Uuid,
    email: String,
}

async fn teacher(
    tx: &mut Tx,
    user: Uuid,
    role: Uuid,
    tenant: Uuid,
) -> Result<Option<(Uuid, Uuid)>> {
    let active:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM tenant_members m
        JOIN tenants t ON t.id=m.tenant_id JOIN roles r ON r.id=m.role_id JOIN users u ON u.id=m.user_id
        WHERE m.user_id=$1 AND m.role_id=$2 AND m.deleted_at IS NULL AND m.is_active
        AND t.status='active' AND t.deleted_at IS NULL AND NOT u.is_parent AND u.deleted_at IS NULL
        AND r.tenant_id IS NULL AND r.name='Teacher' FOR SHARE OF m,r,t)")
        .bind(user).bind(role).fetch_one(&mut **tx).await?;
    if !active {
        return Err(TEACHER);
    }
    let member = sqlx::query(
        "SELECT id,role_id,is_active AND deleted_at IS NULL AS active FROM tenant_members
        WHERE tenant_id=$1 AND user_id=$2 FOR UPDATE",
    )
    .bind(tenant)
    .bind(user)
    .fetch_optional(&mut **tx)
    .await?;
    match member {
        Some(row) if !row.get::<bool, _>("active") => Err(INACTIVE),
        Some(row) => Ok(Some((row.get("id"), row.get("role_id")))),
        None => Ok(None),
    }
}
const SUMMARY:&str="SELECT jsonb_build_object('id',id,'email',email,'role_id',role_id,'expires_at',expires_at,
    'status',CASE WHEN expires_at>now() THEN 'active' ELSE 'expired' END,'email_sent',false)::text AS data
    FROM tenant_invitations WHERE tenant_id=$1 AND NOT is_used AND ($2::uuid IS NULL OR id=$2)
    ORDER BY created_at DESC,id";

pub(super) async fn list(State(auth): State<Auth>, headers: HeaderMap) -> Result<Response> {
    let (mut tx, claims) = authorize(&auth, &headers, "member:invite").await?;
    let rows = sqlx::query(SUMMARY)
        .bind(claims.tenant_id)
        .bind(None::<Uuid>)
        .fetch_all(&mut *tx)
        .await?;
    Ok(success(json!(
        rows.into_iter().map(json_row).collect::<Result<Vec<_>>>()?
    )))
}
pub(super) async fn create(
    State(auth): State<Auth>,
    headers: HeaderMap,
    payload: Payload<Invite>,
) -> Result<Response> {
    let Json(data) = payload.map_err(|_| INVALID)?;
    let address = email(&data.email).ok_or(INVALID)?;
    let (mut tx, claims) = authorize(&auth, &headers, "member:invite").await?;
    let tenant = claims.tenant_id;
    let name: String = sqlx::query_scalar("SELECT name FROM tenants WHERE id=$1")
        .bind(tenant)
        .fetch_one(&mut *tx)
        .await?;
    let role=sqlx::query("SELECT tenant_id,name FROM roles WHERE id=$1 AND (tenant_id=$2 OR tenant_id IS NULL) FOR SHARE")
        .bind(data.role_id).bind(tenant).fetch_optional(&mut *tx).await?.ok_or(ROLE)?;
    if role.get::<Option<Uuid>, _>("tenant_id").is_none()
        && role.get::<String, _>("name") == "Creator"
    {
        return Err(CREATOR);
    }
    let existing: Option<Uuid> = sqlx::query_scalar(
        "SELECT id FROM users WHERE lower(email)=$1 AND deleted_at IS NULL FOR SHARE",
    )
    .bind(&address)
    .fetch_optional(&mut *tx)
    .await?;
    if let Some(user) = existing {
        let member = teacher(&mut tx, user, data.role_id, tenant)
            .await
            .map_err(|e| {
                if e.0 == StatusCode::FORBIDDEN {
                    Failure(
                        StatusCode::CONFLICT,
                        "existing invitations require an active Teacher account and Teacher role",
                    )
                } else if e.0 == StatusCode::CONFLICT {
                    Failure(e.0, "existing tenant membership is inactive or deleted")
                } else {
                    e
                }
            })?;
        if member.is_some() {
            return Err(Failure(
                StatusCode::CONFLICT,
                "User is already a member of this tenant",
            ));
        }
    }
    sqlx::query("UPDATE tenant_invitations SET is_used=true,updated_at=now() WHERE tenant_id=$1 AND lower(email)=$2 AND NOT is_used")
        .bind(tenant).bind(&address).execute(&mut *tx).await?;
    let token = Uuid::new_v4().to_string();
    let id: Uuid = sqlx::query_scalar(
        "INSERT INTO tenant_invitations(tenant_id,role_id,email,token,expires_at)
        VALUES($1,$2,$3,$4,now()+interval '48 hours') RETURNING id",
    )
    .bind(tenant)
    .bind(data.role_id)
    .bind(&address)
    .bind(&token)
    .fetch_one(&mut *tx)
    .await?;
    let mut info = json_row(
        sqlx::query(SUMMARY)
            .bind(tenant)
            .bind(id)
            .fetch_one(&mut *tx)
            .await?,
    )?;
    tx.commit().await?;
    let sent = send(&auth, &address, &name, &token).await;
    info["email_sent"] = json!(sent);
    let message = if sent {
        "Invitation created and email sent successfully"
    } else {
        "Invitation created but the email could not be sent. Please ask the member to contact support or resend the invitation later."
    };
    Ok(created(message, info))
}

pub(super) async fn revoke(
    State(auth): State<Auth>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Response> {
    let id = parse_id(&id, "Invalid invitation ID")?;
    let (mut tx, claims) = authorize(&auth, &headers, "member:invite").await?;
    let result=sqlx::query("UPDATE tenant_invitations SET is_used=true,updated_at=now() WHERE tenant_id=$1 AND id=$2 AND NOT is_used")
        .bind(claims.tenant_id).bind(id).execute(&mut *tx).await?;
    if result.rows_affected() == 0 {
        return Err(MISSING);
    }
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT.into_response())
}
async fn invitation(tx: &mut Tx, token: &str) -> Result<PgRow> {
    let tenant: Uuid =
        sqlx::query_scalar("SELECT tenant_id FROM tenant_invitations WHERE token=$1")
            .bind(token)
            .fetch_optional(&mut **tx)
            .await?
            .ok_or(MISSING)?;
    sqlx::query(
        "SELECT id FROM tenants WHERE id=$1 AND status='active' AND deleted_at IS NULL FOR SHARE",
    )
    .bind(tenant)
    .fetch_optional(&mut **tx)
    .await?
    .ok_or(DENIED)?;
    sqlx::query("SELECT i.id,i.tenant_id,i.role_id,i.email,i.is_used,i.accepted_member_id,i.expires_at<=clock_timestamp() AS expired,
        r.name AS role_name,r.tenant_id IS NULL AS system_role
        FROM tenant_invitations i JOIN roles r ON i.role_id=r.id WHERE i.token=$1
        AND (r.tenant_id IS NULL OR r.tenant_id=i.tenant_id) FOR UPDATE OF i FOR SHARE OF r")
        .bind(token).fetch_optional(&mut **tx).await?.ok_or(MISSING)
}
fn unused(row: &PgRow) -> Result<()> {
    if row.get::<bool, _>("is_used") {
        return Err(USED);
    }
    if row.get::<bool, _>("expired") {
        return Err(EXPIRED);
    }
    Ok(())
}
pub(super) async fn verify(
    State(auth): State<Auth>,
    Query(params): Query<Params>,
) -> Result<Response> {
    let token = params
        .get("token")
        .filter(|v| !v.is_empty())
        .ok_or(Failure(
            StatusCode::BAD_REQUEST,
            "Token parameter is required",
        ))?;
    let row=sqlx::query("SELECT i.is_used,i.expires_at<=now() AS expired,(to_jsonb(i)-'accepted_member_id' ||
        jsonb_build_object('tenant_name',t.name,'role_name',r.name,'email_sent',false,
        'existing_account',EXISTS(SELECT 1 FROM users u WHERE lower(u.email)=lower(i.email) AND u.deleted_at IS NULL)))::text AS data
        FROM tenant_invitations i JOIN tenants t ON i.tenant_id=t.id JOIN roles r ON i.role_id=r.id
        WHERE i.token=$1 AND t.deleted_at IS NULL").bind(token).fetch_optional(&auth.db).await?.ok_or(MISSING)?;
    unused(&row)?;
    Ok(response("Invitation is valid", json_row(row)?))
}

#[derive(Default, Deserialize)]
#[serde(default)]
pub(super) struct Registration {
    token: String,
    first_name: String,
    last_name: String,
    password: String,
}
pub(super) async fn register(
    State(auth): State<Auth>,
    payload: Payload<Registration>,
) -> Result<Response> {
    let Json(data) = payload.map_err(|_| INVALID)?;
    if let Some(response) = validation_error(
        "RegisterInvitedUserPayload",
        &[
            ("Token", &data.token, name_limit(&data.token)),
            ("FirstName", &data.first_name, name_limit(&data.first_name)),
            ("LastName", &data.last_name, name_limit(&data.last_name)),
            (
                "Password",
                &data.password,
                (data.password.chars().count() < 6).then_some("min"),
            ),
        ],
    ) {
        return Ok(response);
    }
    if data.password.len() > 72 {
        return Err(Failure(
            StatusCode::BAD_REQUEST,
            "Password exceeds 72 bytes",
        ));
    }
    let password = hash(data.password).await.map_err(|_| INVALID)?;
    let mut tx = auth.db.begin().await?;
    let row = invitation(&mut tx, &data.token).await?;
    unused(&row)?;
    let address = email(row.get("email")).ok_or(INVALID)?;
    let tenant: Uuid = row.get("tenant_id");
    let id: Uuid = row.get("id");
    if row.get::<bool, _>("system_role") && row.get::<String, _>("role_name") == "Creator" {
        let approved: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM creator_requests WHERE invitation_id=$1 AND tenant_id=$2
            AND lower(target_email)=$3 AND status='approved' AND target_user_id IS NULL FOR SHARE)",
        )
        .bind(id)
        .bind(tenant)
        .bind(&address)
        .fetch_one(&mut *tx)
        .await?;
        if !approved {
            return Err(CREATOR);
        }
    }
    let (user, info) = create_user(
        &mut tx,
        &address,
        &data.first_name,
        &data.last_name,
        None,
        &password,
    )
    .await?;
    grant(&mut tx, tenant, user, row.get("role_id")).await?;
    sqlx::query("UPDATE tenant_invitations SET is_used=true,updated_at=now() WHERE id=$1")
        .bind(id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(created("Invited user registered successfully", info))
}

#[derive(Deserialize)]
pub(super) struct Acceptance {
    token: String,
}
pub(super) async fn accept(
    State(auth): State<Auth>,
    headers: HeaderMap,
    payload: Payload<Acceptance>,
) -> Response {
    let response = match accept_existing(auth, headers, payload).await {
        Ok(response) => response,
        Err(Failure(status, message)) => {
            let message = if status == StatusCode::INTERNAL_SERVER_ERROR {
                "Unable to accept invitation"
            } else {
                message
            };
            reply(status, json!({"status":"error","message":message}))
        }
    };
    ([("cache-control", "no-store")], response).into_response()
}

async fn accept_existing(
    auth: Auth,
    headers: HeaderMap,
    payload: Payload<Acceptance>,
) -> Result<Response> {
    let Json(data) =
        payload.map_err(|_| Failure(StatusCode::BAD_REQUEST, "Invitation token required"))?;
    if !text(&data.token, 255) {
        return Err(Failure(
            StatusCode::BAD_REQUEST,
            "Invitation token required",
        ));
    }
    let claims = principal(&auth, &headers)?;
    let mut tx = auth.db.begin().await?;
    let row = invitation(&mut tx, &data.token).await?;
    let user=sqlx::query("SELECT email,session_valid_after,is_parent FROM users WHERE id=$1 AND deleted_at IS NULL FOR UPDATE")
        .bind(claims.user_id).fetch_optional(&mut *tx).await?.ok_or(SESSION)?;
    if user.get::<bool, _>("is_parent") || !claims.valid_after(user.get("session_valid_after")) {
        return Err(SESSION);
    }
    if email(user.get("email")).is_none_or(|address| Some(address) != email(row.get("email"))) {
        return Err(Failure(
            StatusCode::FORBIDDEN,
            "Invitation belongs to another account. Sign in with the invited email.",
        ));
    }
    let tenant: Uuid = row.get("tenant_id");
    let role: Uuid = row.get("role_id");
    let existing = teacher(&mut tx, claims.user_id, role, tenant).await?;
    let (member, role) = if row.get::<bool, _>("is_used") {
        existing
            .filter(|(id, _)| row.get::<Option<Uuid>, _>("accepted_member_id") == Some(*id))
            .ok_or(Failure(
                StatusCode::CONFLICT,
                "Invitation has already been used or revoked",
            ))?
    } else {
        if row.get::<bool, _>("expired") {
            return Err(Failure(StatusCode::BAD_REQUEST, "Invitation has expired"));
        }
        let target = match existing {
            Some(member) => member,
            None => (grant(&mut tx, tenant, claims.user_id, role).await?, role),
        };
        sqlx::query("UPDATE tenant_invitations SET is_used=true,accepted_member_id=$2,updated_at=now() WHERE id=$1")
            .bind(row.get::<Uuid,_>("id")).bind(target.0).execute(&mut *tx).await?;
        target
    };
    tx.commit().await?;
    Ok(response(
        "Invitation accepted. Select the tenant from your dashboard.",
        json!({"tenant_id":tenant,"member_id":member,"role_id":role}),
    ))
}

pub(in crate::auth) async fn send(auth: &Auth, address: &str, name: &str, token: &str) -> bool {
    let link = format!("{}/invitations/verify?token={token}", auth.app_url);
    let escaped = name
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;");
    !auth.api_key.is_empty() && !auth.from.is_empty() && auth.http.post(format!("{}/emails",auth.resend))
        .bearer_auth(&auth.api_key).json(&json!({"from":auth.from,"to":[address],
        "subject":format!("Undangan Bergabung dengan {name} - KelolaKelas"),
        "html":format!("<p>Anda telah diundang untuk bergabung dengan bimbel <strong>{escaped}</strong> di platform KelolaKelas.</p><a href=\"{link}\">Terima Undangan</a><p>Tautan undangan ini berlaku selama 48 jam.</p>")}))
        .send().await.is_ok_and(|reply|reply.status().is_success())
}
