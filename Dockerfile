# syntax=docker/dockerfile:1
FROM scratch AS crates-cache

FROM rust:1.94.0-slim-bookworm@sha256:a86cada82e36ebd7a9bffed7548792c55a952fdb20718eea9278a936bcb76e62 AS build
WORKDIR /app
COPY Cargo.toml Cargo.lock ./
COPY crates crates
COPY src src
COPY scripts/reuse-crates.sh scripts/pack-crates.sh scripts/
COPY --from=crates-cache / /crates-cache
COPY resources resources
# Persist downloads and compiled dependencies even when application sources change.
# Copy the binary outside the cache mount so the runtime stage can access it.
RUN --mount=type=cache,id={{project-name}}-cargo-registry,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,id={{project-name}}-cargo-git,target=/usr/local/cargo/git,sharing=locked \
    --mount=type=cache,id={{project-name}}-cargo-target,target=/app/target,sharing=locked \
    if [ -f /crates-cache/crates.tar ]; then tar -xf /crates-cache/crates.tar -C target; fi \
    && sh scripts/reuse-crates.sh \
    && cp target/release/{{project-name}} /app/app

FROM build AS crates-pack
RUN --mount=type=cache,id={{project-name}}-cargo-target,target=/app/target,sharing=locked \
    sh scripts/pack-crates.sh /crates-cache/crates.tar /crates.tar

FROM scratch AS crates
COPY --from=crates-pack /crates.tar /crates.tar

FROM cgr.dev/chainguard/glibc-dynamic:latest@sha256:b5a44dcc898ff8303843118ace1c0ff7be53b260915e3fae8a38112528de4c22
COPY --from=build --chmod=0555 /app/app /usr/local/bin/app
COPY --from=build /app/resources/views /usr/local/share/app/views
USER 65532:65532
ENV HTTP_HOST=0.0.0.0
ENV MAIL_VIEWS_PATH=/usr/local/share/app/views
EXPOSE 3001
ENTRYPOINT ["/usr/local/bin/app"]
CMD ["serve-production"]
