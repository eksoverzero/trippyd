# Stage 1: Build the Rust application
FROM rust:latest AS builder
WORKDIR /app
COPY . .
RUN cargo build --release

# Stage 2: Create the final, smaller image
FROM debian:bookworm-slim
WORKDIR /app
COPY --from=builder /app/target/release/trippyd .

ENTRYPOINT ["./trippyd"]
