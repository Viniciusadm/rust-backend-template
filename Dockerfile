# syntax=docker/dockerfile:1
FROM rust:1.100.1-slim-bookworm@sha256:e7e97f5b70b6b2ddad4aa07a235d2cf56863618ea254483aebf9e93fbac6f3bc AS build
WORKDIR /app
COPY Cargo.toml Cargo.lock ./
COPY src src
COPY resources resources
# Persist downloads and compiled dependencies even when application sources change.
# Copy the binary outside the cache mount so the runtime stage can access it.
RUN --mount=type=cache,id={{project-name}}-cargo-registry,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,id={{project-name}}-cargo-target,target=/app/target,sharing=locked \
    cargo build --release --locked \
    && cp target/release/{{project-name}} /app/app

FROM cgr.dev/chainguard/glibc-dynamic:latest@sha256:eaa0c377a38e4c67f4192fd5fe9d24d39d51c4531613d97731537f9d33460ae4
COPY --from=build --chmod=0555 /app/app /usr/local/bin/app
COPY --from=build /app/resources/views /usr/local/share/app/views
USER 65532:65532
ENV HTTP_HOST=0.0.0.0
ENV MAIL_VIEWS_PATH=/usr/local/share/app/views
EXPOSE 3001
ENTRYPOINT ["/usr/local/bin/app"]
CMD ["serve-production"]
