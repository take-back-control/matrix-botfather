# syntax=docker/dockerfile:1.7

# Multi-stage build → distroless runtime. linux/amd64. Non-root (distroless
# nonroot).

# Must match `rust-version` in Cargo.toml and the CI toolchain: matrix-sdk 0.20
# needs rustc 1.96 or newer. Trixie builder, so the binary links against the
# same glibc generation as the Debian 13 runtime.
ARG RUST_VERSION=1.98.0
FROM rust:${RUST_VERSION}-trixie@sha256:620dbcd124499c59e2406d3741574b5c5838cf9eb9656f0c3a03948f79b02959 AS builder

# Empty directory copied into the runtime image as the data directory.
RUN mkdir /empty

WORKDIR /build

# Cache dependencies separately from source: build a stub against the manifests
# first so `cargo build` only recompiles deps when Cargo.toml/lock change.
COPY Cargo.toml Cargo.lock ./
RUN mkdir src && \
    echo 'fn main() { println!("dep stub"); }' > src/main.rs && \
    cargo build --release --locked && \
    rm -rf src target/release/deps/matrix_botfather* target/release/matrix-botfather*

# Real source. Refuse a stale dependency-cache stub before scanning or
# publishing it.
COPY src ./src
RUN cargo build --release --locked \
    && test -s target/release/matrix-botfather \
    && if grep -aFq 'dep stub' target/release/matrix-botfather; then \
         echo 'dependency stub survived the real build' >&2; exit 1; \
       else test "$?" -eq 1; fi

# Distroless runtime: no shell, no package manager. `cc` variant carries glibc +
# ca-certs for HTTPS to MAS / Synapse. sqlite is bundled into the binary
# (bundled-sqlite feature), so no system libsqlite3 is needed.
# Debian 13 distroless, pinned to the digest the sibling Take Back Control
# images ship; every release image is still scanned with Trivy in CI.
FROM gcr.io/distroless/cc-debian13:nonroot@sha256:147226966a55b5d45e282d5c504872f2b0abcc2ef2a3a7eba44f8e175f872bdd

ARG APP_VERSION=0.0.0-dev
ARG VCS_REF=unknown
LABEL org.opencontainers.image.title="matrix-botfather" \
      org.opencontainers.image.description="A BotFather for self-hosted Matrix (Synapse + MAS): chat with it to create and manage bot accounts" \
      org.opencontainers.image.source="https://github.com/take-back-control/matrix-botfather" \
      org.opencontainers.image.url="https://github.com/take-back-control/matrix-botfather" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.version="${APP_VERSION}" \
      org.opencontainers.image.revision="${VCS_REF}"

WORKDIR /app
COPY --from=builder /build/target/release/matrix-botfather /app/matrix-botfather

# A new named volume takes over this ownership, so the non-root user can write to it.
COPY --from=builder --chown=65532:65532 /empty /data

USER nonroot:nonroot

# Health listener. Metrics listen separately (BOTFATHER_METRICS_BIND_ADDR,
# default 127.0.0.1:9090, or POD_IP:9090 when POD_IP is set).
EXPOSE 8080
ENTRYPOINT ["/app/matrix-botfather"]
