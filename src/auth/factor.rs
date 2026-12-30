use super::*;
use data_encoding::{BASE32_NOPAD, HEXLOWER, HEXLOWER_PERMISSIVE};
use ring::{
    aead::{self, Aad, LessSafeKey, Nonce, UnboundKey},
    digest::{SHA256, digest},
    hmac,
};

const DENIED: &str = "Invalid or expired challenge";
const UNAVAILABLE: &str = "Authorization service unavailable";

async fn assignment(auth: &Auth, id: Uuid) -> Result<Option<PgRow>, ()> {
    sqlx::query(
        "SELECT a.factor_version,a.factor_secret,u.email FROM platform_admin_assignments a
        JOIN users u ON u.id=a.user_id WHERE a.user_id=$1 AND a.is_active AND u.deleted_at IS NULL",
    )
    .bind(id)
    .fetch_optional(&auth.db)
    .await
    .map_err(|_| ())
}
pub(super) async fn active(auth: &Auth, id: Uuid, version: i64) -> Result<bool, ()> {
    if version <= 0 || id.is_nil() {
        return Ok(false);
    }
    let Some(row) = assignment(auth, id).await? else {
        return Ok(false);
    };
    if row
        .get::<Option<Vec<u8>>, _>("factor_secret")
        .is_none_or(|bytes| bytes.is_empty())
    {
        return Err(());
    }
    Ok(row.get::<i64, _>("factor_version") == version)
}

pub(super) async fn login(
    State(auth): State<Auth>,
    payload: Result<Json<Login>, JsonRejection>,
) -> Response {
    let denied = || error(StatusCode::UNAUTHORIZED, "Invalid credentials");
    let unavailable = || error(StatusCode::SERVICE_UNAVAILABLE, UNAVAILABLE);
    let Some((email, password)) = credentials(payload) else {
        return error(StatusCode::BAD_REQUEST, "Invalid login payload");
    };
    let user = sqlx::query(
        "SELECT id,password_hash FROM users WHERE lower(email)=$1 AND deleted_at IS NULL",
    )
    .bind(&email)
    .fetch_optional(&auth.db)
    .await;
    let row = match user {
        Ok(Some(row)) => row,
        Ok(None) => return denied(),
        Err(_) => return unavailable(),
    };
    if !matches(password, row.get("password_hash")).await {
        return denied();
    }
    let id = row.get::<Uuid, _>("id");
    let assignment = match assignment(&auth, id).await {
        Ok(Some(row)) => row,
        Ok(None) => return denied(),
        Err(_) => return unavailable(),
    };
    let mut claims = Claims::new(id, &email);
    claims.platform_pending = true;
    claims.platform_pending_version = assignment.get("factor_version");
    success(json!({"token":claims.sign(&auth.secret,None)}))
}

pub(super) async fn me(State(auth): State<Auth>, headers: HeaderMap) -> Response {
    match operator(&auth, &headers).await {
        Ok(c) => success(json!({"user_id":c.user_id})),
        Err(response) => response,
    }
}
pub(super) async fn operator(auth: &Auth, headers: &HeaderMap) -> Result<Claims, Response> {
    let Some(raw) = headers
        .get("authorization")
        .and_then(|h| h.to_str().ok())
        .filter(|s| !s.is_empty())
    else {
        return Err(error(
            StatusCode::UNAUTHORIZED,
            "Authorization header required",
        ));
    };
    let Some((_, token)) = raw
        .split_once(' ')
        .filter(|(s, _)| s.eq_ignore_ascii_case("bearer"))
    else {
        return Err(error(
            StatusCode::UNAUTHORIZED,
            "Invalid Authorization header format",
        ));
    };
    let Some(c) = Claims::verify_any(token, &auth.secret, auth.previous_secret.as_deref())
        .filter(|c| !c.platform_pending && (!c.is_platform_admin || c.platform_factor_version > 0))
    else {
        return Err(error(StatusCode::UNAUTHORIZED, "Invalid or expired token"));
    };
    let denied = || error(StatusCode::FORBIDDEN, "Platform access required");
    if !c.is_platform_admin {
        return Err(denied());
    }
    match active(auth, c.user_id, c.platform_factor_version).await {
        Ok(true) => Ok(c),
        Ok(false) => Err(denied()),
        Err(()) => Err(error(StatusCode::SERVICE_UNAVAILABLE, UNAVAILABLE)),
    }
}

#[derive(Deserialize)]
pub(super) struct Challenge {
    purpose: String,
    #[serde(default)]
    challenge: String,
    #[serde(default)]
    code: String,
}

fn failure(status: StatusCode, message: &str) -> Response {
    reply(status, json!({"status":"error","message":message}))
}
fn denied() -> Response {
    failure(StatusCode::UNAUTHORIZED, DENIED)
}
fn unavailable() -> Response {
    failure(StatusCode::SERVICE_UNAVAILABLE, UNAVAILABLE)
}
fn input(payload: Result<Json<Challenge>, JsonRejection>) -> Option<Challenge> {
    payload
        .ok()
        .map(|p| p.0)
        .filter(|p| matches!(p.purpose.as_str(), "enroll" | "verify"))
}

fn cipher(key: &[u8]) -> Result<LessSafeKey, ()> {
    UnboundKey::new(&aead::AES_256_GCM, key)
        .map(LessSafeKey::new)
        .map_err(|_| ())
}
fn seal(key: &[u8], plain: &[u8]) -> Result<Vec<u8>, ()> {
    let nonce = random::<12>()?;
    let mut value = plain.to_vec();
    cipher(key)?
        .seal_in_place_append_tag(
            Nonce::assume_unique_for_key(nonce),
            Aad::empty(),
            &mut value,
        )
        .map_err(|_| ())?;
    Ok([nonce.as_slice(), &value].concat())
}
fn open(key: &[u8], bytes: &[u8]) -> Result<Vec<u8>, ()> {
    let (nonce, body) = bytes.split_at_checked(12).ok_or(())?;
    let mut data = body.to_vec();
    let plain = cipher(key)?
        .open_in_place(
            Nonce::try_assume_unique_for_key(nonce).map_err(|_| ())?,
            Aad::empty(),
            &mut data,
        )
        .map_err(|_| ())?;
    Ok(plain.to_vec())
}
fn valid_code(secret: &[u8], code: &str) -> bool {
    if code.len() != 6 || !code.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    let key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, secret);
    let now = OffsetDateTime::now_utc().unix_timestamp() / 30;
    (-1..=1).any(|delta| {
        let tag = hmac::sign(&key, &(now + delta).to_be_bytes());
        let bytes = tag.as_ref();
        let offset = usize::from(bytes[19] & 15);
        let value = u32::from_be_bytes(bytes[offset..offset + 4].try_into().unwrap()) & 0x7fff_ffff;
        let expected = format!("{:06}", value % 1_000_000);
        let tag = hmac::sign(&key, expected.as_bytes());
        hmac::verify(&key, code.as_bytes(), tag.as_ref()).is_ok()
    })
}

fn pending(auth: &Auth, headers: &HeaderMap) -> Option<Claims> {
    Claims::verify_any(
        bearer(headers),
        &auth.secret,
        auth.previous_secret.as_deref(),
    )
    .filter(|c| c.platform_pending && !c.is_platform_admin && !c.user_id.is_nil())
}
async fn locked(
    auth: &Auth,
    claims: &Claims,
) -> Result<(sqlx::Transaction<'static, sqlx::Postgres>, PgRow), Response> {
    let mut tx = auth.db.begin().await.map_err(|_| unavailable())?;
    let row = sqlx::query(
        "SELECT a.factor_version,a.factor_secret,a.enrollment_allowed,u.email
       FROM platform_admin_assignments a JOIN users u ON u.id=a.user_id
       WHERE a.user_id=$1 AND a.is_active AND u.deleted_at IS NULL FOR UPDATE OF a",
    )
    .bind(claims.user_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|_| unavailable())?
    .ok_or_else(denied)?;
    if row.get::<i64, _>("factor_version") != claims.platform_pending_version {
        return Err(denied());
    }
    Ok((tx, row))
}

pub(super) async fn challenge(
    State(auth): State<Auth>,
    headers: HeaderMap,
    payload: Result<Json<Challenge>, JsonRejection>,
) -> Response {
    let Some(input) = input(payload) else {
        return failure(StatusCode::BAD_REQUEST, "Invalid request");
    };
    let Some(claims) = pending(&auth, &headers) else {
        return denied();
    };
    let (mut tx, row) = match locked(&auth, &claims).await {
        Ok(result) => result,
        Err(response) => return response,
    };
    let enrolled = row
        .get::<Option<Vec<u8>>, _>("factor_secret")
        .is_some_and(|s| !s.is_empty());
    let enroll = input.purpose == "enroll";
    if enroll == enrolled || (enroll && !row.get::<bool, _>("enrollment_allowed")) {
        return unavailable();
    }
    let Ok(token) = random::<32>() else {
        return unavailable();
    };
    let (secret, encrypted) = if enroll {
        let Ok(secret) = random::<20>() else {
            return unavailable();
        };
        let Ok(encrypted) = seal(&auth.factor_key, &secret) else {
            return unavailable();
        };
        (BASE32_NOPAD.encode(&secret), Some(encrypted))
    } else {
        (String::new(), None)
    };
    let saved=sqlx::query("INSERT INTO platform_factor_challenges(token_hash,user_id,purpose,pending_secret,factor_version,expires_at)
        VALUES($1,$2,$3,$4,$5,clock_timestamp()+interval '5 minutes')")
        .bind(digest(&SHA256,&token).as_ref()).bind(claims.user_id).bind(input.purpose).bind(encrypted).bind(claims.platform_pending_version)
        .execute(&mut *tx).await;
    if saved.is_err() || tx.commit().await.is_err() {
        return unavailable();
    }
    success(json!({"challenge":HEXLOWER.encode(&token),"secret":secret}))
}

pub(super) async fn verify(
    State(auth): State<Auth>,
    headers: HeaderMap,
    payload: Result<Json<Challenge>, JsonRejection>,
) -> Response {
    let Some(input) = input(payload) else {
        return failure(StatusCode::BAD_REQUEST, "Invalid request");
    };
    let Some(claims) = pending(&auth, &headers) else {
        return denied();
    };
    let Ok(token) = HEXLOWER_PERMISSIVE.decode(input.challenge.as_bytes()) else {
        return denied();
    };
    if token.len() != 32 {
        return denied();
    }
    let (mut tx, row) = match locked(&auth, &claims).await {
        Ok(result) => result,
        Err(response) => return response,
    };
    let hash = digest(&SHA256, &token);
    let challenge = sqlx::query(
        "SELECT pending_secret FROM platform_factor_challenges
        WHERE token_hash=$1 AND user_id=$2 AND purpose=$3 AND factor_version=$4
        AND consumed_at IS NULL AND expires_at>clock_timestamp() AND attempts<5 FOR UPDATE",
    )
    .bind(hash.as_ref())
    .bind(claims.user_id)
    .bind(&input.purpose)
    .bind(claims.platform_pending_version)
    .fetch_optional(&mut *tx)
    .await;
    let challenge = match challenge {
        Ok(Some(row)) => row,
        Ok(None) => return denied(),
        Err(_) => return unavailable(),
    };
    let stored = row
        .get::<Option<Vec<u8>>, _>("factor_secret")
        .filter(|s| !s.is_empty());
    let enroll = input.purpose == "enroll";
    let encrypted = if enroll {
        if stored.is_some() || !row.get::<bool, _>("enrollment_allowed") {
            return denied();
        }
        challenge.get::<Option<Vec<u8>>, _>("pending_secret")
    } else {
        stored
    };
    let Some(encrypted) = encrypted else {
        return denied();
    };
    let Ok(secret) = open(&auth.factor_key, &encrypted) else {
        return unavailable();
    };
    if !valid_code(&secret, &input.code) {
        if sqlx::query(
            "UPDATE platform_factor_challenges SET attempts=attempts+1 WHERE token_hash=$1",
        )
        .bind(hash.as_ref())
        .execute(&mut *tx)
        .await
        .is_err()
            || tx.commit().await.is_err()
        {
            return unavailable();
        }
        return denied();
    }
    let mut version = claims.platform_pending_version;
    if enroll {
        let Ok(next)=sqlx::query_scalar::<_,i64>("UPDATE platform_admin_assignments SET factor_secret=$1,enrollment_allowed=false,
            factor_version=factor_version+1,updated_at=now() WHERE user_id=$2 RETURNING factor_version")
            .bind(encrypted).bind(claims.user_id).fetch_one(&mut *tx).await else{return unavailable()};
        version = next;
    }
    if sqlx::query("UPDATE platform_factor_challenges SET consumed_at=clock_timestamp(),pending_secret=NULL WHERE token_hash=$1")
        .bind(hash.as_ref()).execute(&mut *tx).await.is_err()||tx.commit().await.is_err(){return unavailable()}
    match active(&auth, claims.user_id, version).await {
        Ok(true) => (),
        Ok(false) => return denied(),
        Err(()) => return unavailable(),
    }
    let mut verified = Claims::new(claims.user_id, row.get("email"));
    verified.is_platform_admin = true;
    verified.platform_factor_version = version;
    success(json!({"token":verified.sign(&auth.secret,None)}))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn totp_now(secret: &[u8]) -> String {
        let key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, secret);
        let step = OffsetDateTime::now_utc().unix_timestamp() / 30;
        let tag = hmac::sign(&key, &step.to_be_bytes());
        let bytes = tag.as_ref();
        let offset = usize::from(bytes[19] & 15);
        let value = u32::from_be_bytes(bytes[offset..offset + 4].try_into().unwrap()) & 0x7fff_ffff;
        format!("{:06}", value % 1_000_000)
    }

    #[test]
    fn seal_and_open_round_trip_and_reject_tampering() {
        let key = [0x42_u8; 32];
        let secret = b"platform-totp-secret";
        let sealed = seal(&key, secret).unwrap();
        assert_eq!(open(&key, &sealed).unwrap(), secret);

        let mut tampered = sealed.clone();
        *tampered.last_mut().unwrap() ^= 0xff;
        assert!(open(&key, &tampered).is_err());
        assert!(open(&[0x99_u8; 32], &sealed).is_err());
        assert!(open(&key, &[1, 2, 3]).is_err());
    }

    #[test]
    fn valid_code_accepts_current_totp_and_rejects_malformed() {
        let secret = b"12345678901234567890";
        let code = totp_now(secret);
        assert!(valid_code(secret, &code));
        assert!(!valid_code(secret, "12345"));
        assert!(!valid_code(secret, "abcdef"));
        assert!(!valid_code(secret, ""));
    }
}
