use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as BASE64};
use ring::hmac;
use serde::{Deserialize, Deserializer, Serialize};
use time::OffsetDateTime;
use uuid::Uuid;

#[derive(Default, Serialize, Deserialize)]
#[serde(default)]
pub(super) struct Claims {
    pub user_id: Uuid,
    pub email: String,
    pub tenant_id: Uuid,
    pub role_id: Uuid,
    pub member_id: Uuid,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub is_parent: bool,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub is_platform_admin: bool,
    #[serde(skip_serializing_if = "is_zero")]
    pub platform_factor_version: i64,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub platform_pending: bool,
    #[serde(skip_serializing_if = "is_zero")]
    pub platform_pending_version: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sid: Option<Uuid>,
    #[serde(deserialize_with = "numeric_date")]
    pub iat: Option<i64>,
    #[serde(deserialize_with = "numeric_date")]
    pub exp: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "numeric_date")]
    nbf: Option<i64>,
}
fn numeric_date<'de, D: Deserializer<'de>>(d: D) -> Result<Option<i64>, D::Error> {
    let date = Option::<f64>::deserialize(d)?;
    Ok(date.map(|number| number.trunc() as i64))
}
fn is_zero(value: &i64) -> bool {
    *value == 0
}

#[derive(Deserialize)]
struct Header {
    alg: String,
}

impl Claims {
    pub fn new(user_id: Uuid, email: &str) -> Self {
        Self {
            user_id,
            email: email.trim().to_lowercase(),
            ..Self::default()
        }
    }
    pub fn sign(self, key: &[u8], boundary: Option<OffsetDateTime>) -> String {
        self.sign_with_ttl(key, boundary, 86400).0
    }
    pub fn sign_with_ttl(
        mut self,
        key: &[u8],
        boundary: Option<OffsetDateTime>,
        ttl_secs: i64,
    ) -> (String, i64) {
        let now = OffsetDateTime::now_utc().unix_timestamp();
        let issued = boundary.map_or(now, |t| t.unix_timestamp().max(now));
        let exp = issued + if self.platform_pending { 300 } else { ttl_secs };
        self.iat = Some(issued);
        self.exp = Some(exp);
        let value = format!(
            "{}.{}",
            BASE64.encode(br#"{"alg":"HS256","typ":"JWT"}"#),
            BASE64.encode(serde_json::to_vec(&self).expect("JWT claims serialize"))
        );
        let tag = hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, key), value.as_bytes());
        (format!("{value}.{}", BASE64.encode(tag.as_ref())), exp)
    }
    pub fn verify_any(raw: &str, key: &[u8], previous: Option<&[u8]>) -> Option<Self> {
        Self::verify(raw, key).or_else(|| {
            previous
                .filter(|prev| !prev.is_empty() && *prev != key)
                .and_then(|prev| Self::verify(raw, prev))
        })
    }
    pub fn verify(raw: &str, key: &[u8]) -> Option<Self> {
        let (value, signature) = raw.rsplit_once('.')?;
        let (header, body) = value.split_once('.')?;
        let header: Header = serde_json::from_slice(&BASE64.decode(header).ok()?).ok()?;
        let alg = match header.alg.as_str() {
            "HS256" => hmac::HMAC_SHA256,
            "HS384" => hmac::HMAC_SHA384,
            "HS512" => hmac::HMAC_SHA512,
            _ => return None,
        };
        hmac::verify(
            &hmac::Key::new(alg, key),
            value.as_bytes(),
            &BASE64.decode(signature).ok()?,
        )
        .ok()?;
        let bytes = BASE64.decode(body).ok()?;
        let claims: Self = serde_json::from_slice(&bytes).ok()?;
        let now = OffsetDateTime::now_utc().unix_timestamp();
        if claims.exp.is_some_and(|exp| exp <= now) || claims.nbf.is_some_and(|nbf| nbf > now) {
            return None;
        }
        Some(claims)
    }
    pub fn valid_after(&self, boundary: Option<OffsetDateTime>) -> bool {
        self.iat
            .and_then(|iat| OffsetDateTime::from_unix_timestamp(iat).ok())
            .is_some_and(|issued| boundary.is_none_or(|after| issued >= after))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn session_boundary_and_signature() {
        let key = b"test-fixture";
        let boundary =
            OffsetDateTime::now_utc().replace_nanosecond(0).unwrap() + time::Duration::seconds(2);
        let token = Claims::new(Uuid::new_v4(), " User@Example.Test ").sign(key, Some(boundary));
        let claims = Claims::verify(&token, key).unwrap();
        assert_eq!(claims.email, "user@example.test");
        assert!(claims.valid_after(Some(boundary)));
        assert!(!claims.valid_after(Some(boundary + time::Duration::seconds(1))));
        assert!(Claims::verify(&token, b"other").is_none());
    }

    #[test]
    fn verify_any_accepts_primary_or_previous_only() {
        let primary = b"new-jwt-secret";
        let previous = b"old-jwt-secret";
        let token_new = Claims::new(Uuid::new_v4(), "new@example.test").sign(primary, None);
        let token_old = Claims::new(Uuid::new_v4(), "old@example.test").sign(previous, None);
        let token_bad = Claims::new(Uuid::new_v4(), "bad@example.test").sign(b"other", None);

        assert!(Claims::verify_any(&token_new, primary, Some(previous)).is_some());
        assert!(Claims::verify_any(&token_old, primary, Some(previous)).is_some());
        assert!(Claims::verify_any(&token_old, primary, None).is_none());
        assert!(Claims::verify_any(&token_bad, primary, Some(previous)).is_none());
    }

    #[test]
    fn sid_claim_and_custom_ttl_round_trip() {
        let key = b"test-fixture";
        let sid = Uuid::new_v4();
        let mut claims = Claims::new(Uuid::new_v4(), "parent@example.test");
        claims.is_parent = true;
        claims.sid = Some(sid);
        let (token, exp) = claims.sign_with_ttl(key, None, 900);
        let parsed = Claims::verify(&token, key).unwrap();
        assert_eq!(parsed.sid, Some(sid));
        assert_eq!(parsed.exp, Some(exp));
        assert_eq!(exp - parsed.iat.unwrap(), 900);

        // Legacy tokens without sid remain valid.
        let legacy = Claims::new(Uuid::new_v4(), "legacy@example.test").sign(key, None);
        let parsed_legacy = Claims::verify(&legacy, key).unwrap();
        assert_eq!(parsed_legacy.sid, None);
    }
}
