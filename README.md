<!-- {% comment %} -->
# rust-backend-template

A [cargo-generate](https://github.com/cargo-generate/cargo-generate) template for Rust HTTP backends with a hexagonal (ports and adapters) layout: a pure domain, use cases that reach I/O only through traits, and concrete adapters (axum, sqlx with MySQL, JWT, Argon2) wired at the edges. It ships with one working slice, user registration and login.

## Generate a project

Install cargo-generate once, then generate from this repository:

```bash
cargo install cargo-generate
cargo generate --git https://github.com/Viniciusadm/rust-backend-template.git --name my-service
```

`--name my-service` sets `project-name` (`my-service`) and `crate_name` (`my_service`), which fill `Cargo.toml`, `.env.example`, `src/main.rs` and the tests. This README is also a template: in the generated project its title becomes the project name and this section is removed.
<!-- {% endcomment %} -->
<!-- {{ "--" }}>
# {{project-name}}

Rust HTTP backend generated from [rust-backend-template](https://github.com/Viniciusadm/rust-backend-template), with a hexagonal (ports and adapters) layout: a pure domain, use cases that reach I/O only through traits, and concrete adapters (axum, sqlx with MySQL, JWT, Argon2) wired at the edges.
<!-- -->

## Requirements

- Rust **1.94+** (edition 2024)
- MySQL 8.4
- SMTP relay for verification/recovery; Mailpit is included for local development

## First run

After generating a project, create and commit its dependency lockfile:

```bash
cargo generate-lockfile
cp .env.example .env
cargo run --locked -- generate-secrets
```

Paste the generated `JWT_SECRET` and `DATA_ENCRYPTION_KEY` into `.env`. Never commit
these values. The generated file intentionally has no default keys. Then start the
local stack:

```bash
docker compose up --build
```

The API listens on `http://127.0.0.1:3001`; Mailpit is at
`http://127.0.0.1:8025`. Register, open the verification email, and POST its token
to `/api/v1/auth/verification/confirm` before login. The frontend account pages in
mail links are integration points, not pages implemented by this API. For local
API-only testing, copy the token from the link fragment into the confirmation JSON.

To run the API and worker outside Docker (with MySQL and Mailpit already running):

```bash
cargo run --locked -- serve
# In another terminal:
cargo run --locked -- worker
```

Read [.env.example](.env.example) for configuration and
[the security guide](docs/security.md) for all endpoint contracts, deployment
requirements, limitations and operational procedures. Registration is now a
generic 202 response; login returns access and refresh tokens only after email
verification. Old access tokens are incompatible with the new session contract.

## Security baseline

The template includes persisted revocable sessions, rotating refresh tokens,
strict JWT validation, email verification/recovery, TOTP MFA and recovery codes,
policy helpers, bounded hashing, shared database rate limits, trusted proxy
handling, strict DTOs, parameterized SQL, encrypted mail intents and production
configuration validation. Security changes notify the account owner.

The API accepts Bearer credentials and does not implement browser cookies. Browser
applications should use a BFF with HttpOnly/Secure cookies and CSRF protection.
Business authorization, tenant policies, HTTPS ingress and operational monitoring
must be supplied by each application. See [SECURITY.md](SECURITY.md).

## Docker and production

BuildKit cache mounts reuse crate downloads and compiled dependencies after source
changes. Release builds use the committed Cargo.lock and strip binary symbols.
Development/test builds keep backtrace line information instead of full debug
symbols; use `CARGO_PROFILE_DEV_DEBUG=2 cargo build` for variable inspection.

The runtime uses a pinned non-root distroless image without a shell or package
manager, and defaults to `app serve-production`, which requires
`APP_ENV=production`, strong secrets, a password blocklist, verified MySQL TLS,
SMTP TLS and separate migrations. Use [the production Compose example](deploy/compose.production.yml)
with an immutable image, a protected production environment and your HTTPS ingress.
Run `app migrate` separately with migration credentials; runtime accounts should
have only data-access privileges. The local Compose explicitly runs `app serve`
and is not a production deployment.

Use `docker system df` to inspect Docker usage and `docker builder prune` to remove
unused build cache across projects. `cargo clean` removes only local build
artifacts. Cache pruning makes the next build slower.

## Architecture

Dependencies point inward: `api` depends on `application`, which depends on `domain`. `infrastructure` implements the traits (ports) declared in `application`, and handlers build their use case per request.

| Path | What it is |
| --- | --- |
| [`src/domain`](src/domain) | Pure types and rules, with no axum, sqlx or serde: value objects (`DomainId`, `Email`, `NonEmptyString`, `UtcDateTime`) and the `User` entity. |
| [`src/application`](src/application) | Use cases and ports. `auth` declares `UserRepository`, `PasswordHasher`, `TokenIssuer` and `TokenVerifier`, and `AuthUseCases` is generic over them. |
| [`src/infrastructure`](src/infrastructure) | Adapters that implement the ports: `Argon2PasswordHasher`, `JwtTokenService` and `MySqlUserRepository` with its row mapper. |
| [`src/database`](src/database) | Connection pool and transactions. |
| [`src/config`](src/config) | `AppConfig::from_env()`. |
| [`src/errors`](src/errors) | `AppError`, the single error type, with stable codes. |
| [`src/api`](src/api) | HTTP layer: `AppState` (only the pool and the JWT secret), DTOs, the `AuthenticatedUser` extractor and the routes. |

Rules the layout follows:

- No global state or service locator. `AppState` holds only infrastructure; each handler builds its use case.
- The domain does not know the framework.
- Every error goes through `AppError` and is mapped to HTTP in `app_error()`.
- Use cases are generic over their ports, so they are tested with fakes and no database.

## Adding a feature

A new feature (for example `products`) repeats the same layers:

1. Application: `src/application/products/` with `ports.rs` (the `ProductRepository` trait), `commands.rs` (input and output DTOs), `use_cases.rs` (`ProductUseCases<R>`) and `mod.rs`; register it in `src/application/mod.rs`.
2. Domain: `src/domain/products/` with its entities; new value objects go in `src/domain/value_objects.rs`.
3. Infrastructure: `src/infrastructure/repositories/mysql_products.rs` implements the trait, with row conversion in `mapper.rs`.
4. API: `src/api/routes/v1/products.rs` with `router()` and the handlers, merged in `src/api/routes/v1/mod.rs`; request DTOs in `src/api/dto/products.rs` with `From<Request> for Command`.
5. Tests: `tests/products_use_cases.rs` with fakes of the ports, following `tests/auth_use_cases.rs`.

## Tests and security checks

```bash
cargo fmt --all --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
```

Database contracts run only against an explicitly supplied **disposable** MySQL 8
schema and local Mailpit. The test account must be allowed to create/drop isolated
test schemas for mail and key-rotation tests. Never use production credentials:

```bash
TEST_DATABASE_URL=mysql://test:test@127.0.0.1:3306/disposable TEST_SMTP_PORT=1025 TEST_MAILPIT_PORT=8025 cargo test --locked --test security_mysql -- --ignored
```

CI runs both suites, dependency policy checks, secret/container scans and SBOM
creation. The scheduled fuzzing workflow exercises hostile inputs. Locally:

```bash
cargo install cargo-deny --version 0.22.1 --locked
cargo deny check
cargo install cargo-fuzz --locked
cargo +nightly fuzz run untrusted_inputs -- -max_total_time=120 -rss_limit_mb=1024
```

Tests cover session revocation, refresh concurrency/reuse, inactive and unverified
accounts, MFA replay/recovery codes, single-use actions, shared rate limits, SQL
input binding and HTTP boundaries. They do not replace staging load/ingress tests,
real SMTP delivery validation or independent security review.
