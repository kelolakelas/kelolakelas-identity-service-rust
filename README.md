## Identity runtime core (KEL-243)

Run `cargo run --locked --bin identity-server` with the environment from
`.env.example` and a local PostgreSQL database. HTTP serves GET /health and
/ready on PORT, gRPC serves health on 50051. Both listeners bind before serving.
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
