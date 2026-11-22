# syntax=docker/dockerfile:1

# Image de l'API (vt-api). Construite par compose.yml : `docker compose up --build`.

# ---- Stage 1: build ----
# Même base Debian (trixie, stable actuelle) que l'image finale, pour éviter les soucis de glibc.
FROM rust:1.100.0-trixie AS builder
WORKDIR /app

# Dépendances de build de YARA-X
RUN apt-get update \
    && apt-get install -y --no-install-recommends cmake clang pkg-config protobuf-compiler \
    && rm -rf /var/lib/apt/lists/*

COPY . .

# Pas de base de données pendant le build (utile si on utilise sqlx::query!)
ENV SQLX_OFFLINE=true

# Uniquement vt-api : on ne compile pas Tauri (qui exige GTK/WebKit).
# Le cache BuildKit évite de recompiler toutes les dépendances à chaque build.
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/usr/local/cargo/git \
    --mount=type=cache,target=/app/target \
    cargo build --release --locked -p vt-api \
    && cp target/release/vt-api /usr/local/bin/vt-api

# ---- Stage 2: runtime ----
# Postgres est joint sans TLS sur le réseau interne de compose, mais la vérification d'URL
# (POST /urls/check) fait du HTTPS : rustls lit les certificats racine du système.
# Sans ca-certificates, le client HTTP ne se construit pas et chaque vérification renvoie 500.
FROM debian:trixie-slim

LABEL org.opencontainers.image.title="vt-api" \
      org.opencontainers.image.description="virus-rustotal REST API (Axum + yara-x)" \
      org.opencontainers.image.version="4.0.0" \
      org.opencontainers.image.source="https://bitbucket.org/ramzi2641-pa/virus-rustotal/" \
      org.opencontainers.image.licenses="MIT"

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/*

RUN useradd --system --create-home --uid 10001 vt

WORKDIR /app
COPY --from=builder /usr/local/bin/vt-api /usr/local/bin/vt-api
COPY yara-rules ./yara-rules

USER vt
EXPOSE 9001

# Pas de curl dans l'image : requête HTTP minimale via /dev/tcp de bash.
HEALTHCHECK --interval=10s --timeout=3s --start-period=15s --retries=3 \
    CMD bash -c 'exec 3<>/dev/tcp/127.0.0.1/${RUST_APP_PORT:-9001} && printf "GET /health HTTP/1.0\r\n\r\n" >&3 && head -n1 <&3 | grep -q " 200 "'

CMD ["vt-api"]
