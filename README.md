## Identity runtime and RPCs (KEL-243 and KEL-278)

Run `cargo run --locked --bin identity-server` with the environment from
`.env.example` and a local PostgreSQL database. HTTP serves GET /health and
/ready on PORT, gRPC serves health and the seven unary methods in `proto/identity.rpc.json` on 50051.
`PERMISSION_REQUIRE_TENANT_ID` requires a tenant on every permission check. A membership always requires a tenant.
Both listeners bind before serving.
Redis is optional. PostgreSQL TLS remains outside local parity. The fixture
binary below retains the spike RPCs for KEL-249.

# KelolaKelas Identity in Rust

Rust workspace for the local Identity rewrite. The Go service defines the existing behavior and persisted contracts.

- [Go baseline](https://github.com/kelolakelas/kelolakelas-identity-service)
- [System documentation](https://github.com/kelolakelas/kelolakelas-docs)

The initial crate establishes the toolchain and required CI gate. The migration project tracks implementation and local parity.

Run the repository checks with the pinned toolchain:

```sh
cargo fmt --all -- --check
cargo clippy --locked --all-targets --all-features -- -D warnings
cargo test --locked --all-features
cargo build --locked --all-features
```

## Authentication (KEL-252)

The local runtime serves registration, password login and reset, tenant
choices and switching, session checks, and platform TOTP login. It uses the
existing PostgreSQL tables, optional Redis permission cache and configured
Resend endpoint. The existing platform factor key is required for decrypting
previously enrolled factors. The Gateway checkout fixture exercises Go/Rust
session and storage compatibility with disposable accounts.

## Platform operations (KEL-257)

The platform routes check the current assignment and factor version on every
request. Configuration metadata comes from the Go catalog at
`b38991a1c95295262061973f97867901958c135c`. The operator writes requested
versions and reports. Only applied reports affect the existing policy readers.
Use the Go migration and seed commands before starting the local service.

Run `cargo run --locked --bin platform-admin -- --user-id UUID` to grant or
recover access for an existing user. Each grant invalidates previous factors,
challenges and platform sessions and requires fresh enrollment.
