FROM rust:1.100.0-alpine AS builder

RUN apk add --no-cache musl-dev

WORKDIR /src

COPY Cargo.toml Cargo.lock ./
COPY crates ./crates

ARG GIT_COMMIT=none
ARG SOURCE_DATE_EPOCH=
ENV GIT_COMMIT=${GIT_COMMIT} \
    SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH}

RUN cargo build --release --locked -p escape-cli

FROM cgr.dev/chainguard/static:latest

COPY --from=builder /src/target/release/escd /src/target/release/escc /usr/local/bin/

ENTRYPOINT ["/usr/local/bin/escd"]
