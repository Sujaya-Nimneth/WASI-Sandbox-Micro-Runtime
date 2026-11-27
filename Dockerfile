# syntax=docker/dockerfile:1

# ==============================================================================
# Stage 1: Rust Builder (Builds WASI 0.2/0.3 guests + sandbox-server binary)
# ==============================================================================
FROM rust:1.100-bookworm AS rust-builder

WORKDIR /src

RUN rustup target add wasm32-wasip2 wasm32-wasip3 \
    && cargo install --locked wasm-tools

# Copy workspace manifests & lockfiles first for layer caching
COPY Cargo.toml Cargo.lock rust-toolchain.toml ./
COPY crates ./crates
COPY guests ./guests

# Compile and validate all 7 WASI 0.2/0.3 preset & red-team components
RUN ./guests/build.sh

# Build hardened release binary for sandbox-server
RUN cargo build --release --locked -p sandbox-server \
    && strip /src/target/release/sandbox-server

# ==============================================================================
# Stage 2: Frontend Builder (Builds static Vite/React bundle)
# ==============================================================================
FROM node:24-alpine AS web-builder

WORKDIR /src/web

COPY web/package.json web/package-lock.json ./
RUN npm ci

COPY web ./
RUN npm run typecheck && npm run build

# ==============================================================================
# Stage 3: Distroless Non-Root Runtime (Zero compilers, toolchains, or shells)
# ==============================================================================
FROM gcr.io/distroless/cc-debian12:nonroot

WORKDIR /app

COPY --from=rust-builder /src/target/release/sandbox-server /usr/local/bin/sandbox-server
COPY --from=rust-builder /src/guests/manifest.json /app/guests/manifest.json
COPY --from=rust-builder /src/guests/dist /app/guests/dist
COPY --from=web-builder /src/web/dist /app/web/dist

USER 65532:65532

EXPOSE 8080

ENV SANDBOX_BIND=0.0.0.0:8080 \
    SANDBOX_GUESTS_DIR=/app/guests \
    SANDBOX_STATIC_DIR=/app/web/dist

ENTRYPOINT ["/usr/local/bin/sandbox-server"]
