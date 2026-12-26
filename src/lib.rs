//! KelolaKelas Identity Rust. The runtime core and KEL-249 fixture are separate.
//!
//! Typed tenant contract reconstructed from the pinned Go descriptor projection
//! (`proto/tenant.descriptor.json`, digest 801ea85a…c830). The Identity service
//! owns the canonical descriptor; the gateway consumes the same contract and
//! never reads across checkouts at build time.
//!
//! The spike includes typed `ValidateTenantStatus`, the bare-Struct
//! `CheckActiveMembership`, gRPC health and a fixture Axum listener served by
//! the `kel-proto-server` bin, plus the `kel-proto-sql` SQLx transaction. It is
//! not a production service and must not claim AC or platform proof by itself;
//! the isolated collector measures the bins against the pinned Go peer.

mod auth;
pub mod contract;
pub mod fixture_sql;
mod limits;
mod rpc;
pub mod runtime;
mod serve;
pub mod server;
pub mod store;

pub use contract::tenant;

/// Pinned descriptor digest this crate was reconstructed from.
pub const PINNED_DESCRIPTOR_DIGEST: &str =
    "801ea85a74e01c1e1de6481e493e5324e6af7337bf82d360395a39c50c08c830";

/// Spike version marker; the collector reads this to confirm the crate family.
pub const SPIKE_VERSION: &str = env!("CARGO_PKG_VERSION");

#[cfg(test)]
mod tests {
    use super::PINNED_DESCRIPTOR_DIGEST;

    #[test]
    fn descriptor_pin_matches_reviewed_go_snapshot() {
        assert_eq!(PINNED_DESCRIPTOR_DIGEST.len(), 64);
        assert!(
            PINNED_DESCRIPTOR_DIGEST
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        );
        assert_eq!(
            PINNED_DESCRIPTOR_DIGEST,
            "801ea85a74e01c1e1de6481e493e5324e6af7337bf82d360395a39c50c08c830"
        );
        let projection: serde_json::Value =
            serde_json::from_str(include_str!("../proto/tenant.descriptor.json")).unwrap();
        assert_eq!(
            projection["pinnedDigest"].as_str(),
            Some(PINNED_DESCRIPTOR_DIGEST)
        );
    }
}
