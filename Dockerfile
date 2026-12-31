# syntax=docker/dockerfile:1
FROM rust:1.100.1-slim AS build
WORKDIR /build
COPY Cargo.toml Cargo.lock ./
COPY src/ src/
RUN --mount=type=cache,id=kel284-identity,target=/usr/local/cargo/registry \
    --mount=type=cache,id=kel284-identity-git,target=/usr/local/cargo/git \
    --mount=type=cache,id=kel284-identity-target,target=/build/target,sharing=locked \
    cargo build --locked --release --bin identity-server \
    && install -D target/release/identity-server /out/identity-server

FROM gcr.io/distroless/cc-debian13:nonroot AS runtime
USER 65532:65532

# Only CI builds this target. Exercise the runtime CA store with the locked HTTP client.
FROM build AS check-build
COPY examples/https_check.rs examples/
RUN --mount=type=cache,id=kel284-identity,target=/usr/local/cargo/registry \
    --mount=type=cache,id=kel284-identity-git,target=/usr/local/cargo/git \
    --mount=type=cache,id=kel284-identity-target,target=/build/target,sharing=locked \
    cargo build --locked --release --example https_check \
    && install -D target/release/examples/https_check /out/https_check

FROM runtime AS https-check
COPY --from=check-build /out/https_check /https_check
ENTRYPOINT ["/https_check"]

FROM runtime AS server
COPY --from=build /out/identity-server /usr/local/bin/identity-server
EXPOSE 8080 50051
ENTRYPOINT ["/usr/local/bin/identity-server"]
