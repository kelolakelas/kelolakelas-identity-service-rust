use crate::limits::Limits;
use sqlx::postgres::{PgConnectOptions, PgSslMode};
use std::{env, net::IpAddr, time::Duration};
use url::Url;

pub(super) struct Config {
    pub port: u16,
    pub require_tenant: bool,
    pub limits: Limits,
    pub drain: Duration,
    pub database: PgConnectOptions,
    pub cache: Option<redis::Client>,
}

fn value(key: &str, default: &str) -> String {
    env::var(key)
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| default.into())
}

fn seconds(key: &str, default: u64) -> Duration {
    Duration::from_secs(
        value(key, "")
            .parse::<u64>()
            .ok()
            .filter(|n| (1..=9_223_372_036).contains(n))
            .unwrap_or(default),
    )
}

fn validate_email(raw: &str) -> Result<(), &'static str> {
    if raw.is_empty() {
        return Ok(());
    }
    let error = "invalid RESEND_BASE_URL";
    let url = Url::parse(raw).map_err(|_| error)?;
    let authority = raw.split_once("://").ok_or(error)?.1;
    let authority = authority.strip_suffix('/').unwrap_or(authority);
    if raw.trim() != raw
        || authority.is_empty()
        || authority.ends_with(':')
        || authority.contains(['@', '/', '\\', '?', '#'])
        || url.port() == Some(0)
        || url.host().is_none()
    {
        return Err(error);
    }
    match url.scheme() {
        "https" => Ok(()),
        "http"
            if authority
                .split(':')
                .next()
                .and_then(|s| s.parse::<IpAddr>().ok())
                .is_some_and(|ip| ip.is_loopback())
                || authority
                    .strip_prefix('[')
                    .and_then(|s| s.split_once(']'))
                    .and_then(|(ip, _)| ip.parse::<IpAddr>().ok())
                    .is_some_and(|ip| ip.is_loopback()) =>
        {
            Ok(())
        }
        _ => Err(error),
    }
}

pub(super) fn database() -> Result<PgConnectOptions, &'static str> {
    let raw = value("DATABASE_URL", "");
    if !matches!(
        value("DB_CHANNEL_BINDING", "disable").as_str(),
        "disable" | "prefer" | "require"
    ) {
        return Err("invalid DB_CHANNEL_BINDING");
    }
    let options = if raw.is_empty() {
        PgConnectOptions::new()
            .host(&value("DB_HOST", "localhost"))
            .port(
                value("DB_PORT", "5432")
                    .parse()
                    .map_err(|_| "invalid DB_PORT")?,
            )
            .username(&value("DB_USER", "postgres"))
            .password(&value("DB_PASSWORD", "postgres"))
            .database(&value("DB_NAME", "kelolakelas_identity"))
            .ssl_mode(
                value("DB_SSLMODE", "disable")
                    .parse()
                    .map_err(|_| "invalid DB_SSLMODE")?,
            )
    } else {
        let url = Url::parse(&raw).map_err(|_| "invalid DATABASE_URL")?;
        if !matches!(url.scheme(), "postgres" | "postgresql")
            || url.host().is_none()
            || url.path().is_empty()
        {
            return Err("invalid DATABASE_URL");
        }
        raw.parse::<PgConnectOptions>()
            .map_err(|_| "invalid DATABASE_URL")?
    };
    if !matches!(
        options.get_ssl_mode(),
        PgSslMode::Disable | PgSslMode::Prefer
    ) {
        return Err("PostgreSQL TLS is unavailable in the local runtime");
    }
    Ok(options.options([("timezone", "UTC")]))
}

fn cache() -> Result<Option<redis::Client>, &'static str> {
    let tls = match value("REDIS_TLS", "false").as_str() {
        "true" | "True" | "TRUE" | "1" | "t" | "T" => true,
        "false" | "False" | "FALSE" | "0" | "f" | "F" => false,
        _ => return Err("invalid REDIS_TLS"),
    };
    let db = value("REDIS_DB", "0")
        .parse::<u32>()
        .map_err(|_| "invalid REDIS_DB")?;
    let host = value("REDIS_HOST", "");
    let port = value("REDIS_PORT", "");
    if host.is_empty() || port.is_empty() {
        return Ok(None);
    }
    let scheme = if tls { "rediss" } else { "redis" };
    let Ok(mut url) = Url::parse(&format!("{scheme}://{host}:{port}/{db}")) else {
        return Ok(None);
    };
    let password = value("REDIS_PASSWORD", "");
    if !password.is_empty() {
        url.set_username(&value("REDIS_USERNAME", "default"))
            .map_err(|_| "invalid Redis username")?;
        url.set_password(Some(&password))
            .map_err(|_| "invalid Redis password")?;
    }
    Ok(redis::Client::open(url.as_str()).ok())
}

impl Config {
    pub fn load() -> Result<Self, &'static str> {
        if value("JWT_SECRET", "").trim().is_empty() {
            return Err("JWT_SECRET is required");
        }
        let key = value("PLATFORM_FACTOR_KEY", "");
        if key.len() != 64 || !key.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("PLATFORM_FACTOR_KEY must be 32 bytes hex");
        }
        for key in [
            "LOGIN_FAILURE_THRESHOLD",
            "LOGIN_LOCKOUT_MINUTES",
            "PASSWORD_RESET_TTL_MINUTES",
        ] {
            let raw = value(key, "1");
            let max = if key == "LOGIN_FAILURE_THRESHOLD" {
                i64::MAX
            } else {
                153_722_867
            };
            if !raw.parse::<i64>().is_ok_and(|n| (1..=max).contains(&n)) {
                return Err("invalid login or reset duration");
            }
        }
        validate_email(&value("RESEND_BASE_URL", ""))?;
        Ok(Self {
            require_tenant: matches!(
                value("PERMISSION_REQUIRE_TENANT_ID", "false").as_str(),
                "1" | "t" | "T" | "true" | "True" | "TRUE"
            ),
            port: value("PORT", "8080").parse().map_err(|_| "invalid PORT")?,
            limits: Limits {
                read_header: seconds("SERVER_READ_HEADER_TIMEOUT_SECONDS", 5),
                read: seconds("SERVER_READ_TIMEOUT_SECONDS", 30),
                write: seconds("SERVER_WRITE_TIMEOUT_SECONDS", 60),
                idle: seconds("SERVER_IDLE_TIMEOUT_SECONDS", 120),
            },
            drain: seconds("SERVER_SHUTDOWN_TIMEOUT_SECONDS", 15),
            database: database()?,
            cache: cache()?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn email_origin_only() {
        for raw in [
            "",
            "https://example.test/",
            "http://127.0.0.1:8765",
            "http://[::1]",
        ] {
            assert!(validate_email(raw).is_ok(), "{raw}")
        }
        for raw in [
            "http://localhost",
            "http://127.1",
            "https://x/../",
            "https://user@x",
            "https://x?",
            "https://x#",
            "https://x:0",
            "http://example.test",
        ] {
            assert!(validate_email(raw).is_err(), "{raw}")
        }
    }
}
