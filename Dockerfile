# syntax=docker/dockerfile:1

# ---- Stage 1: build ----
# Même base Debian (bookworm) que l'image finale, pour éviter les soucis de glibc.
FROM rust:1-bookworm AS builder
WORKDIR /app

# Dépendances de build de YARA-X (cf. README)
RUN apt-get update \
    && apt-get install -y --no-install-recommends cmake clang pkg-config protobuf-compiler \
    && rm -rf /var/lib/apt/lists/*

COPY . .

# Pas de base de données pendant le build (utile si tu utilises sqlx::query!)
ENV SQLX_OFFLINE=true

# Uniquement vt-api : on ne compile ni la CLI ni Tauri (qui exige GTK/WebKit).
# Le cache BuildKit évite de recompiler toutes les dépendances à chaque build.
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/app/target \
    cargo build --release --locked -p vt-api \
    && cp target/release/vt-api /usr/local/bin/vt-api

# ---- Stage 2: runtime ----
FROM debian:bookworm-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates libssl3 \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --create-home --uid 10001 vt

WORKDIR /app
COPY --from=builder /usr/local/bin/vt-api /usr/local/bin/vt-api
COPY yara-rules ./yara-rules

USER vt
EXPOSE 9001
CMD ["vt-api"]
