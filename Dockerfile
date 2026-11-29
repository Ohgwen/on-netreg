FROM rust:1-bookworm AS build
WORKDIR /src
RUN apt-get update && apt-get install -y --no-install-recommends pkg-config libssl-dev \
    && rm -rf /var/lib/apt/lists/*

# Cache dependency builds separately from source changes.
COPY rust/netreg/Cargo.toml rust/netreg/Cargo.lock ./
RUN mkdir src && echo "fn main() {}" > src/main.rs \
    && cargo build --release \
    && rm -rf src

COPY rust/netreg/src ./src
# COPY can preserve older mtimes from the build context, which would make
# cargo think the real source is already covered by the dummy-main build
# above and skip recompiling it. Force fresh mtimes so it doesn't.
RUN find src -exec touch {} + && cargo build --release

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates libssl3 tzdata \
    && rm -rf /var/lib/apt/lists/*
COPY --from=build /src/target/release/netreg /usr/local/bin/netreg

VOLUME ["/data"]
EXPOSE 8080

ENTRYPOINT ["netreg"]
