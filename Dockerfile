# syntax=docker/dockerfile:1
FROM rust:1.100.0-slim-bookworm@sha256:bb875b0f8ce726053e259034848c471840e96bfe591fd52556178ae9a05e6126 AS build
WORKDIR /app
COPY Cargo.toml Cargo.lock ./
COPY src src
# Persist downloads and compiled dependencies even when application sources change.
# Copy the binary outside the cache mount so the runtime stage can access it.
RUN --mount=type=cache,id={{project-name}}-cargo-registry,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,id={{project-name}}-cargo-target,target=/app/target,sharing=locked \
    cargo build --release --locked \
    && cp target/release/{{project-name}} /app/app

FROM cgr.dev/chainguard/glibc-dynamic:latest@sha256:eaa0c377a38e4c67f4192fd5fe9d24d39d51c4531613d97731537f9d33460ae4
COPY --from=build --chmod=0555 /app/app /usr/local/bin/app
USER 65532:65532
ENV HTTP_HOST=0.0.0.0
EXPOSE 3001
ENTRYPOINT ["/usr/local/bin/app"]
CMD ["serve-production"]
