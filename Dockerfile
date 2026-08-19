# Stage 1: build the release binary.
FROM rust:1-slim-bookworm AS build
WORKDIR /build
COPY Cargo.toml Cargo.lock ./
COPY mcpaudit-core ./mcpaudit-core
COPY mcpaudit-rules ./mcpaudit-rules
COPY mcpaudit-proxy ./mcpaudit-proxy
COPY mcpaudit-cli ./mcpaudit-cli
RUN cargo build --release -p mcpaudit-cli

# Stage 2: minimal runtime — copy only the compiled binary.
FROM debian:bookworm-slim
COPY --from=build /build/target/release/mcpaudit /usr/local/bin/mcpaudit
ENTRYPOINT ["mcpaudit"]
