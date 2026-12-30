use super::*;
use data_encoding::HEXLOWER;
use ring::digest::{SHA256, digest};

#[derive(Deserialize)]
pub(super) struct Request {
    email: String,
}
#[derive(Deserialize)]
pub(super) struct Confirm {
    token: String,
    password: String,
}

fn token_hash(token: &str) -> String {
    HEXLOWER.encode(digest(&SHA256, token.as_bytes()).as_ref())
}

pub(super) async fn request(
    State(auth): State<Auth>,
    payload: Result<Json<Request>, JsonRejection>,
) -> Response {
    let Some(email) = payload.ok().and_then(|p| email(&p.email)) else {
        return error(StatusCode::BAD_REQUEST, "Invalid email");
    };
    if let Ok(Some((recipient, token))) = issue(&auth, &email).await {
        let link = format!("{}/reset-password?token={token}", auth.app_url);
        let body = json!({"from":auth.from,"to":[recipient],"subject":"Atur ulang password KelolaKelas",
            "html":format!(r#"<p>Jika Anda meminta reset password, gunakan tautan berikut:</p><p><a href="{link}">Atur ulang password</a></p><p>Jika bukan Anda, abaikan email ini.</p>"#)});
        let _ = auth
            .http
            .post(format!("{}/emails", auth.resend))
            .bearer_auth(&auth.api_key)
            .json(&body)
            .send()
            .await;
    }
    reply(
        StatusCode::OK,
        json!({"status":"success","message":"If the email is registered, a reset link will be sent","data":null}),
    )
}

async fn issue(auth: &Auth, email: &str) -> Result<Option<(String, String)>, sqlx::Error> {
    let mut tx = auth.db.begin().await?;
    let row = sqlx::query(
        "SELECT id,email FROM users WHERE lower(email)=$1 AND deleted_at IS NULL FOR UPDATE",
    )
    .bind(email)
    .fetch_optional(&mut *tx)
    .await?;
    let Some(row) = row else { return Ok(None) };
    let id = row.get::<Uuid, _>("id");
    let token = HEXLOWER.encode(
        &random::<32>().map_err(|_| sqlx::Error::Protocol("randomness unavailable".into()))?,
    );
    sqlx::query("DELETE FROM password_reset_tokens WHERE user_id=$1")
        .bind(id)
        .execute(&mut *tx)
        .await?;
    sqlx::query(
        "INSERT INTO password_reset_tokens(token_hash,user_id,expires_at) VALUES($1,$2,$3)",
    )
    .bind(token_hash(&token))
    .bind(id)
    .bind(OffsetDateTime::now_utc() + time::Duration::minutes(auth.reset_ttl))
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(Some((row.get("email"), token)))
}

pub(super) async fn confirm(
    State(auth): State<Auth>,
    payload: Result<Json<Confirm>, JsonRejection>,
) -> Response {
    let invalid = || error(StatusCode::BAD_REQUEST, "Invalid reset request");
    let Ok(Json(input)) = payload else {
        return invalid();
    };
    if input.password.chars().count() < 6 || input.token.is_empty() {
        return invalid();
    }
    let expired = || error(StatusCode::BAD_REQUEST, "Invalid or expired reset token");
    if input.token.len() != 64 || !input.token.bytes().all(|b| b.is_ascii_hexdigit()) {
        return expired();
    }
    let unavailable = || error(StatusCode::INTERNAL_SERVER_ERROR, "Reset unavailable");
    let Ok(password) = hash(input.password).await else {
        return unavailable();
    };
    match consume(&auth, &token_hash(&input.token), &password).await {
        Ok(true) => reply(
            StatusCode::OK,
            json!({"status":"success","message":"Password updated","data":null}),
        ),
        Ok(false) => expired(),
        Err(_) => unavailable(),
    }
}

async fn consume(auth: &Auth, token: &str, password: &str) -> Result<bool, sqlx::Error> {
    let mut tx = auth.db.begin().await?;
    let id = sqlx::query_scalar::<_, Uuid>(
        "SELECT u.id FROM users u JOIN password_reset_tokens t ON t.user_id=u.id
        WHERE t.token_hash=$1 AND u.deleted_at IS NULL FOR UPDATE OF u",
    )
    .bind(token)
    .fetch_optional(&mut *tx)
    .await?;
    let Some(id) = id else { return Ok(false) };
    let updated = sqlx::query(
        "UPDATE password_reset_tokens SET used_at=clock_timestamp()
        WHERE token_hash=$1 AND user_id=$2 AND used_at IS NULL AND expires_at>clock_timestamp()",
    )
    .bind(token)
    .bind(id)
    .execute(&mut *tx)
    .await?;
    if updated.rows_affected() != 1 {
        return Ok(false);
    }
    sqlx::query("UPDATE users SET password_hash=$1,updated_at=now(),session_valid_after=GREATEST(
        date_trunc('second',clock_timestamp())+interval '1 second',session_valid_after+interval '1 second') WHERE id=$2")
        .bind(password).bind(id).execute(&mut *tx).await?;
    sqlx::query("DELETE FROM password_reset_tokens WHERE user_id=$1 AND token_hash<>$2")
        .bind(id)
        .bind(token)
        .execute(&mut *tx)
        .await?;
    refresh::revoke_all_for_user(&mut tx, id).await?;
    tx.commit().await?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_hash_is_deterministic_sha256_hex() {
        let h1 = token_hash("abc");
        let h2 = token_hash("abc");
        let h3 = token_hash("abd");
        assert_eq!(h1.len(), 64);
        assert_eq!(h1, h2);
        assert_ne!(h1, h3);
        assert_eq!(
            h1,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }
}
