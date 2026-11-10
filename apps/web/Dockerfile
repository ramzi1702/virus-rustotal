# syntax=docker/dockerfile:1

# ---- Stage 1: build ----
FROM oven/bun:1 AS build
WORKDIR /app

COPY package.json bun.lock* bun.lockb* ./
RUN bun install --frozen-lockfile

COPY . .

# L'URL de l'API est figée dans le JS au moment du build (Vite)
ARG VITE_API_URL=http://localhost:9001
ENV VITE_API_URL=$VITE_API_URL
RUN bun run build

# ---- Stage 2: serve ----
# Variante nginx qui tourne sans root et écoute sur 8080
FROM nginxinc/nginx-unprivileged:alpine
LABEL org.opencontainers.image.title="vt-web" \
      org.opencontainers.image.description="virus-rustotal web interface (React)" \
      org.opencontainers.image.version="4.0.0" \
      org.opencontainers.image.licenses="MIT"
COPY nginx.conf /etc/nginx/conf.d/default.conf
COPY --from=build /app/dist /usr/share/nginx/html
EXPOSE 8080
HEALTHCHECK --interval=10s --timeout=3s --start-period=5s --retries=3 \
    CMD wget -q --spider http://127.0.0.1:8080/ || exit 1
