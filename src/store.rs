//! Tenant persistence boundary for the spike.
//!
//! The gRPC and HTTP handlers depend only on [`TenantStore`], so their
//! behaviour is unit-tested with [`MemoryTenantStore`] while the binary runs
//! against PostgreSQL through [`PgTenantStore`]. Queries mirror the Go
//! repository semantics, including the soft-delete filter GORM adds.

use std::{collections::HashMap, fmt, future::Future, sync::Arc};

use sqlx::PgPool;
use uuid::Uuid;

/// Opaque persistence failure. Callers map it to a fail-closed response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoreError(pub String);

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for StoreError {}

impl From<sqlx::Error> for StoreError {
    fn from(error: sqlx::Error) -> Self {
        StoreError(error.to_string())
    }
}

pub trait TenantStore: Clone + Send + Sync + 'static {
    /// Status of a non-deleted tenant, or `None` when it does not exist.
    fn tenant_status(
        &self,
        tenant_id: Uuid,
    ) -> impl Future<Output = Result<Option<String>, StoreError>> + Send;

    /// Whether `member_id` is an active, non-deleted member of `tenant_id`.
    /// A member of another tenant answers `false`, never an error.
    fn is_active_member(
        &self,
        tenant_id: Uuid,
        member_id: Uuid,
    ) -> impl Future<Output = Result<bool, StoreError>> + Send;
}

#[derive(Clone)]
pub struct PgTenantStore {
    pool: PgPool,
}

impl PgTenantStore {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

impl TenantStore for PgTenantStore {
    async fn tenant_status(&self, tenant_id: Uuid) -> Result<Option<String>, StoreError> {
        // Go: db.First(&tenant, "id = ?", id) on a soft-deletable model.
        let status = sqlx::query_scalar::<_, String>(
            "SELECT status FROM tenants WHERE id = $1::uuid AND deleted_at IS NULL \
             ORDER BY id LIMIT 1",
        )
        .bind(tenant_id.to_string())
        .fetch_optional(&self.pool)
        .await?;
        Ok(status)
    }

    async fn is_active_member(&self, tenant_id: Uuid, member_id: Uuid) -> Result<bool, StoreError> {
        // Go: repository.IsActiveTenantMember.
        let active = sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS (SELECT 1 FROM tenant_members WHERE id = $1::uuid \
             AND tenant_id = $2::uuid AND is_active = true AND deleted_at IS NULL)",
        )
        .bind(member_id.to_string())
        .bind(tenant_id.to_string())
        .fetch_one(&self.pool)
        .await?;
        Ok(active)
    }
}

/// In-memory store for tests. `fail` makes every call return a store error.
#[derive(Clone, Default)]
pub struct MemoryTenantStore {
    tenants: Arc<HashMap<Uuid, String>>,
    members: Arc<HashMap<(Uuid, Uuid), bool>>,
    fail: bool,
}

impl MemoryTenantStore {
    pub fn new(
        tenants: impl IntoIterator<Item = (Uuid, &'static str)>,
        members: impl IntoIterator<Item = ((Uuid, Uuid), bool)>,
    ) -> Self {
        Self {
            tenants: Arc::new(
                tenants
                    .into_iter()
                    .map(|(id, status)| (id, status.to_string()))
                    .collect(),
            ),
            members: Arc::new(members.into_iter().collect()),
            fail: false,
        }
    }

    pub fn failing() -> Self {
        Self {
            fail: true,
            ..Self::default()
        }
    }

    fn check(&self) -> Result<(), StoreError> {
        if self.fail {
            Err(StoreError("fixture store unavailable".into()))
        } else {
            Ok(())
        }
    }
}

impl TenantStore for MemoryTenantStore {
    async fn tenant_status(&self, tenant_id: Uuid) -> Result<Option<String>, StoreError> {
        self.check()?;
        Ok(self.tenants.get(&tenant_id).cloned())
    }

    async fn is_active_member(&self, tenant_id: Uuid, member_id: Uuid) -> Result<bool, StoreError> {
        self.check()?;
        Ok(self
            .members
            .get(&(tenant_id, member_id))
            .copied()
            .unwrap_or(false))
    }
}
