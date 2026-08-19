# Stage 1: build the release binary.
FROM rust:1-slim-bookworm AS build
WORKDIR /build
COPY Cargo.toml Cargo.lock ./
COPY sentrymcp-core ./sentrymcp-core
COPY sentrymcp-rules ./sentrymcp-rules
COPY sentrymcp-proxy ./sentrymcp-proxy
COPY sentrymcp-cli ./sentrymcp-cli
RUN cargo build --release -p sentrymcp-cli

# Stage 2: minimal runtime — copy only the compiled binary.
FROM debian:bookworm-slim
COPY --from=build /build/target/release/sentrymcp /usr/local/bin/sentrymcp
ENTRYPOINT ["sentrymcp"]
