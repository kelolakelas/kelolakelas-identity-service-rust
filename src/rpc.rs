//! The runtime's unary services. The KEL-249 fixture keeps its original surface.
use crate::{
    contract::tenant::{
        TenantPublicInfo, TenantPublicInfoRequest, TenantPublicInfoResponse, TenantRpc,
    },
    server::{self, struct_string},
    store::PgTenantStore,
};
use axum::{Router, extract::Request, routing::any};
use prost_types::{Struct, Value, value::Kind};
use sqlx::{PgPool, Row};
use std::future::Future;
use tonic::{
    Response, Status,
    body::Body,
    codegen::BoxFuture,
    server::{Grpc, UnaryService},
};
use uuid::Uuid;

#[derive(Clone)]
struct Identity {
    db: PgPool,
    require_tenant: bool,
}

struct Call<F>(Option<F>);
impl<I, O, F, Fut> UnaryService<I> for Call<F>
where
    F: FnOnce(I) -> Fut,
    Fut: Future<Output = Result<O, Status>> + Send + 'static,
    O: Send + 'static,
{
    type Response = O;
    type Future = BoxFuture<Response<O>, Status>;
    fn call(&mut self, request: tonic::Request<I>) -> Self::Future {
        let future = self.0.take().expect("one call per unary request")(request.into_inner());
        Box::pin(async move { future.await.map(Response::new) })
    }
}

fn unary<I, O, F, Fut>(handler: F) -> axum::routing::MethodRouter
where
    I: prost::Message + Default + Send + 'static,
    O: prost::Message + Send + 'static,
    F: FnOnce(I) -> Fut + Clone + Send + Sync + 'static,
    Fut: Future<Output = Result<O, Status>> + Send + 'static,
{
    any(move |request: Request| async move {
        let request = request.map(Body::new);
        Grpc::new(tonic_prost::ProstCodec::default())
            .unary(Call(Some(handler)), request)
            .await
    })
}

pub fn routes(db: PgPool, require_tenant: bool) -> tonic::service::Routes {
    let store = PgTenantStore::new(db.clone());
    let membership = store.clone();
    let identity = Identity { db, require_tenant };
    let public = identity.clone();
    let permission = identity.clone();
    let catalog = identity.clone();
    let fee = identity.clone();
    Router::new()
        .route(TenantRpc::ValidateTenantStatus.full_method(),unary(move |input|async move{Ok(server::validate_tenant(&store,input).await)}))
        .route(TenantRpc::GetTenantPublicInfo.full_method(),unary(move |input|async move{public.public_info(input).await}))
        .route(server::CHECK_ACTIVE_MEMBERSHIP_PATH,unary(move |input|async move{server::check_active_membership(&membership,input).await}))
        .route("/tenant.PermissionService/CheckPermission",unary(move |input|async move{permission.permission(input).await}))
        .route("/tenant.CatalogPolicyService/GetPublicCatalogPolicy",unary(move |_:Struct|async move{catalog.catalog().await}))
        .route("/tenant.FeePolicyService/GetPlatformFeePolicy",unary(move |_:Struct|async move{fee.fee().await}))
        .route("/tenant.PlatformAdminService/CheckActive",unary(move |input|async move{identity.admin(input).await}))
        .fallback(||async{Status::unimplemented("unknown method").into_http::<Body>()})
        .into()
}

fn fields<const N: usize>(values: [(&str, Kind); N]) -> Struct {
    Struct {
        fields: values
            .into_iter()
            .map(|(key, kind)| (key.into(), Value { kind: Some(kind) }))
            .collect(),
    }
}
fn allowed(value: bool) -> Struct {
    fields([("allowed", Kind::BoolValue(value))])
}

fn member_id(input: &Struct) -> Result<Option<Uuid>, Status> {
    let invalid = || Status::invalid_argument("member_id must be a UUID");
    match input.fields.get("member_id").and_then(|v| v.kind.as_ref()) {
        None | Some(Kind::NullValue(_)) => Ok(None),
        Some(Kind::StringValue(s)) if s.is_empty() => Ok(None),
        Some(Kind::StringValue(s)) => Uuid::parse_str(s)
            .ok()
            .filter(|id| !id.is_nil())
            .map(Some)
            .ok_or_else(invalid),
        _ => Err(invalid()),
    }
}

impl Identity {
    async fn public_info(
        &self,
        input: TenantPublicInfoRequest,
    ) -> Result<TenantPublicInfoResponse, Status> {
        let ids: Vec<_> = input
            .tenant_ids
            .iter()
            .filter_map(|id| Uuid::parse_str(id).ok())
            .collect();
        let mut tenants = Vec::new();
        if ids.is_empty() {
            return Ok(TenantPublicInfoResponse { tenants });
        }
        let rows = sqlx::query(
            "SELECT id,name,status,address_formatted,latitude::float8,longitude::float8
            FROM tenants WHERE deleted_at IS NULL AND id=ANY($1)",
        )
        .bind(ids)
        .fetch_all(&self.db)
        .await
        .map_err(|_| Status::unknown("tenant lookup failed"))?;
        for row in rows {
            let location = row
                .get::<Option<f64>, _>("latitude")
                .zip(row.get::<Option<f64>, _>("longitude"));
            let (latitude, longitude) = location.unwrap_or_default();
            tenants.push(TenantPublicInfo {
                tenant_id: row.get::<Uuid, _>("id").to_string(),
                name: row.get("name"),
                address_formatted: row
                    .get::<Option<String>, _>("address_formatted")
                    .unwrap_or_default(),
                latitude,
                longitude,
                has_location: location.is_some(),
                is_active: row.get::<String, _>("status") == "active",
            });
        }
        Ok(TenantPublicInfoResponse { tenants })
    }

    async fn permission(&self, input: Struct) -> Result<Struct, Status> {
        let role = struct_string(&input, "role_id")?;
        let permission = struct_string(&input, "permission")?;
        let role = Uuid::parse_str(role)
            .map_err(|_| Status::invalid_argument("role_id must be a UUID"))?;
        let member = member_id(&input)?;
        let tenant = match struct_string(&input, "tenant_id") {
            Ok(raw) => Some(
                Uuid::parse_str(raw)
                    .map_err(|_| Status::invalid_argument("tenant_id must be a UUID"))?,
            ),
            Err(_) if member.is_some() => {
                return Err(Status::invalid_argument(
                    "tenant_id is required when member_id is set",
                ));
            }
            Err(error) if self.require_tenant => return Err(error),
            Err(_) => None,
        };
        if member.is_some() && (role.is_nil() || tenant == Some(Uuid::nil())) {
            return Ok(allowed(false));
        }
        let result=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM roles r
            JOIN role_permissions rp ON rp.role_id=r.id JOIN permissions p ON p.id=rp.permission_id
            WHERE r.id=$1 AND p.name=$2 AND ($3::uuid IS NULL OR r.tenant_id=$3 OR r.tenant_id IS NULL)
            AND ($4::uuid IS NULL OR EXISTS(SELECT 1 FROM tenant_members m WHERE m.id=$4
                AND m.role_id=r.id AND m.tenant_id=$3 AND m.is_active AND m.deleted_at IS NULL)))")
            .bind(role).bind(permission).bind(tenant).bind(member).fetch_one(&self.db).await
            .map_err(|_|Status::internal("check permission: database error"))?;
        Ok(allowed(result))
    }

    async fn admin(&self, input: Struct) -> Result<Struct, Status> {
        let Some(id) = struct_string(&input, "user_id")
            .ok()
            .and_then(|s| Uuid::parse_str(s).ok())
            .filter(|id| !id.is_nil())
        else {
            return Ok(allowed(false));
        };
        let Some(Kind::NumberValue(version)) = input
            .fields
            .get("platform_factor_version")
            .and_then(|v| v.kind.as_ref())
        else {
            return Ok(allowed(false));
        };
        if *version < 1.0 || *version >= i64::MAX as f64 || version.fract() != 0.0 {
            return Ok(allowed(false));
        }
        let unavailable = || Status::unavailable("platform authorization unavailable");
        let row = sqlx::query(
            "SELECT a.factor_version,coalesce(octet_length(a.factor_secret)>0,false) AS enrolled
            FROM platform_admin_assignments a JOIN users u ON u.id=a.user_id
            WHERE a.user_id=$1 AND a.is_active AND u.deleted_at IS NULL",
        )
        .bind(id)
        .fetch_optional(&self.db)
        .await
        .map_err(|_| unavailable())?;
        let Some(row) = row else {
            return Ok(allowed(false));
        };
        if !row.get::<bool, _>("enrolled") {
            return Err(unavailable());
        }
        Ok(allowed(
            row.get::<i64, _>("factor_version") == *version as i64,
        ))
    }

    async fn policy(
        &self,
        application: &str,
        key: &str,
    ) -> Result<(i64, Option<(i64, String)>), sqlx::Error> {
        let mut conn = self.db.acquire().await?;
        applied_policy(&mut conn, application, key).await
    }

    async fn catalog(&self) -> Result<Struct, Status> {
        let unavailable = || Status::unavailable("public catalog policy unavailable");
        let (desired, applied) = self
            .policy("academic", "PUBLIC_CATALOG_OPEN")
            .await
            .map_err(|_| unavailable())?;
        let (version, open) = match applied {
            None => (0, desired == 0),
            Some((version, value)) => (
                version,
                serde_json::from_str::<bool>(&value).map_err(|_| unavailable())?,
            ),
        };
        Ok(fields([
            ("open", Kind::BoolValue(open)),
            ("applied_version", Kind::NumberValue(version as f64)),
            ("desired_version", Kind::NumberValue(desired as f64)),
        ]))
    }

    async fn fee(&self) -> Result<Struct, Status> {
        let unavailable = || Status::unavailable("platform fee policy unavailable");
        let (desired, applied) = self
            .policy("billing", "PLATFORM_FEE_POLICY")
            .await
            .map_err(|_| unavailable())?;
        let (version, bps, fixed) = match applied {
            None if desired == 0 => (0, 0, 0),
            None => {
                return Err(Status::failed_precondition(
                    "platform fee policy has no applied version",
                ));
            }
            Some((version, value)) => {
                let text = serde_json::from_str::<String>(&value).map_err(|_| unavailable())?;
                let (bps, fixed) = parse_fee(&text).ok_or_else(unavailable)?;
                (version, bps, fixed)
            }
        };
        Ok(fields([
            ("percent_bps", Kind::NumberValue(bps as f64)),
            ("fixed_fee", Kind::NumberValue(fixed as f64)),
            ("applied_version", Kind::NumberValue(version as f64)),
            ("desired_version", Kind::NumberValue(desired as f64)),
        ]))
    }
}

pub(crate) fn parse_fee(text: &str) -> Option<(u32, u32)> {
    let (bps, fixed) = text
        .strip_prefix("percent_bps=")?
        .split_once(",fixed_fee=")?;
    let values = (bps.parse::<u32>().ok()?, fixed.parse::<u32>().ok()?);
    (values.0 <= 2000
        && values.1 <= 50000
        && format!("percent_bps={},fixed_fee={}", values.0, values.1) == text)
        .then_some(values)
}

// The head and last applied report must come from the same snapshot.
pub(crate) async fn applied_policy(
    conn: &mut sqlx::PgConnection,
    application: &str,
    key: &str,
) -> Result<(i64, Option<(i64, String)>), sqlx::Error> {
    let row = sqlx::query(
        "SELECT h.latest_version,applied.version,applied.value::text AS value
            FROM configuration_heads h LEFT JOIN LATERAL (
                SELECT v.version,v.value FROM configuration_versions v
                JOIN configuration_reports r ON r.version_id=v.id
                WHERE v.application=h.application AND v.environment=h.environment
                AND v.config_key=h.config_key AND r.status='applied' ORDER BY r.id DESC LIMIT 1
            ) applied ON h.latest_version>0
            WHERE h.application=$1 AND h.environment='platform' AND h.config_key=$2",
    )
    .bind(application)
    .bind(key)
    .fetch_one(conn)
    .await?;
    Ok((
        row.get("latest_version"),
        row.get::<Option<i64>, _>("version").zip(row.get("value")),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn descriptor_matches_runtime_paths() {
        let descriptor: serde_json::Value =
            serde_json::from_str(include_str!("../proto/identity.rpc.json")).unwrap();
        let methods = descriptor["methods"].as_array().unwrap();
        assert_eq!(methods.len(), 7);
        let db = sqlx::postgres::PgPoolOptions::new()
            .connect_lazy("postgres://localhost/identity")
            .unwrap();
        let router = routes(db, false).into_axum_router();
        for method in methods {
            let request = axum::http::Request::post(method["path"].as_str().unwrap())
                .header("content-type", "application/grpc")
                .body(axum::body::Body::empty())
                .unwrap();
            let response = tower::ServiceExt::oneshot(router.clone(), request)
                .await
                .unwrap();
            assert_ne!(
                response
                    .headers()
                    .get("grpc-status")
                    .and_then(|s| s.to_str().ok()),
                Some("12")
            );
        }
    }
    #[test]
    fn strict_fee_policy() {
        assert_eq!(
            parse_fee("percent_bps=2000,fixed_fee=50000"),
            Some((2000, 50000))
        );
        for invalid in [
            "percent_bps=01,fixed_fee=0",
            "percent_bps=2001,fixed_fee=0",
            "percent_bps=0,fixed_fee=50001",
            "percent_bps=+1,fixed_fee=0",
        ] {
            assert_eq!(parse_fee(invalid), None)
        }
    }
}
