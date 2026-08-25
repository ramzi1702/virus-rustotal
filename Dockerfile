#stage 1
FROM rust:latest AS builder
WORKDIR /app
COPY . .
RUN cargo build --release
#stage 2
FROM debian:bookworm-slim
WORKDIR /app
COPY --from=builder /app/target/release/forum .
EXPOSE 9001
CMD ["./forum"]
