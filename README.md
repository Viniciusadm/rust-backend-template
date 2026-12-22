<!-- {% comment %} -->
# rust-backend-template

A [cargo-generate](https://github.com/cargo-generate/cargo-generate) template for Rust HTTP backends with a hexagonal (ports and adapters) layout: a pure domain, use cases that reach I/O only through traits, and concrete adapters (axum, SeaORM over sqlx with MySQL or PostgreSQL, JWT, Argon2) wired at the edges. It ships with one working slice, user registration and login.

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

Rust HTTP backend generated from [rust-backend-template](https://github.com/Viniciusadm/rust-backend-template), with a hexagonal (ports and adapters) layout: a pure domain, use cases that reach I/O only through traits, and concrete adapters (axum, SeaORM over sqlx with MySQL or PostgreSQL, JWT, Argon2) wired at the edges.
<!-- -->

## Requirements

- Rust **1.94+** (edition 2024)
- MySQL 8.4 or PostgreSQL 16+ (chosen at runtime with `DB_CONNECTION`)
- Nothing extra for mail locally (`MAIL_MAILER=log` writes messages to the log); an SMTP relay in production. Mailpit is included in the local Compose stack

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

To use PostgreSQL in the local stack instead of MySQL:

```bash
COMPOSE_DB_CONNECTION=pgsql COMPOSE_DB_HOST=postgres COMPOSE_DB_PORT=5432 docker compose --profile postgres up --build
```

To run the API and worker outside Docker (with the database already running; with the
default `MAIL_MAILER=log` the worker prints verification links in its log):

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
changes. `scripts/reuse-crates.sh` recompiles only the crates whose content changed,
plus the ones that depend on them. The project's own crates build at `opt-level = 1`,
which compiles faster; dependencies stay at 3. Release builds use the committed Cargo.lock and strip binary symbols.
Development/test builds keep backtrace line information instead of full debug
symbols; use `CARGO_PROFILE_DEV_DEBUG=2 cargo build` for variable inspection.

The runtime uses a pinned non-root distroless image without a shell or package
manager, and defaults to `app serve-production`, which requires
`APP_ENV=production`, strong secrets, a password blocklist, verified database TLS,
SMTP TLS and separate migrations. Use [the production Compose example](deploy/compose.production.yml)
with an immutable image, a protected production environment and your HTTPS ingress.
Run `app migrate` separately with migration credentials; runtime accounts should
have only data-access privileges. The local Compose explicitly runs `app serve`
and is not a production deployment.

A CI runner starts without the cache mounts. To reuse unchanged crates there, restore a
`crates-cache` directory, pass it to the build, and export it again for the next run:

```bash
mkdir -p crates-cache
docker buildx build --build-context crates-cache=./crates-cache --load -t {{project-name}}:current .
docker buildx build --build-context crates-cache=./crates-cache --target crates --output crates-cache .
```

Cache the compiled dependencies too (the `{{project-name}}-cargo-target` mount), under a
key that includes `Cargo.lock` and `Dockerfile`. Without them every crate is recompiled.

Use `docker system df` to inspect Docker usage and `docker builder prune` to remove
unused build cache across projects. `cargo clean` removes only local build
artifacts. Cache pruning makes the next build slower.

## Database

Persistence goes through [SeaORM](https://www.sea-ql.org/SeaORM/), so the same
binary runs on MySQL or PostgreSQL. `DB_CONNECTION` picks the driver at startup,
like Laravel's `DB_CONNECTION`:

| `DB_CONNECTION` | Driver | Default `DB_PORT` | Production rules |
| --- | --- | --- | --- |
| `mysql` (default) | MySQL 8 | 3306 | Non-`root` user, password, `DB_TLS=true` (`VerifyIdentity`). |
| `pgsql` | PostgreSQL | 5432 | Non-`postgres` user, password, `DB_TLS=true` (`verify-full`). |

- Entities live in [`crates/infrastructure/src/entities`](crates/infrastructure/src/entities), one
  file per table. Repositories use the query builder, never raw SQL, so no query is
  tied to a dialect.
- Timestamps are computed in Rust (`database::now()`, UTC, microsecond precision)
  and bound as parameters; the code never calls database clock functions.
- Migrations are Rust code in [`crates/migrations/src`](crates/migrations/src),
  applied by `app migrate` (or `RUN_MIGRATIONS=true` locally) and tracked in the
  `seaql_migrations` table. To add one, create `mNNNN_description.rs` there and
  append it to `Migrator::migrations()`.
- Projects generated before this change tracked plain SQL migrations in
  `_sqlx_migrations`; this version starts from an empty database.

## Cache

`state.cache` is a Laravel-style cache facade. Handlers never know which backend is
behind it; `CACHE_STORE` in the environment picks it:

| `CACHE_STORE` | Backend | Notes |
| --- | --- | --- |
| `file` (local default) | One file per key under `CACHE_PATH` | Atomic writes; `increment` is atomic only within one process. Needs a writable volume in containers. |
| `database` | Table `cache_entries` in the configured database (migration `m0003_cache`) | Expired rows are purged by the worker maintenance loop. |
| `redis` | `REDIS_*` settings | Production requires `REDIS_PASSWORD` and `REDIS_TLS=true`. `flush` deletes only keys under `CACHE_PREFIX`. |
| `array` | In-process memory | Tests only; rejected in production. |

```rust
use std::time::Duration;

let profile = state
    .cache
    .remember("users:42:profile", Duration::from_secs(300), || async {
        load_profile(42).await
    })
    .await?;

state.cache.put("feature:beta", &true, Duration::from_secs(60)).await?;
let beta: Option<bool> = state.cache.get("feature:beta").await?;
state.cache.increment("stats:logins", 1).await?;
state.cache.forget("users:42:profile").await?;
```

Also available: `get_or`, `has`, `forever`, `add`, `pull`, `decrement`,
`remember_forever` and `flush`. Values are any `Serialize`/`DeserializeOwned` type,
stored as JSON. Backend failures surface as `AppError::Unavailable` without leaking
details. Driver contract tests: `TEST_DATABASE_URL=... TEST_REDIS_PORT=6379 cargo test --test cache_backends -- --ignored`.

## Mail

`state.mail` is a Laravel-style mailer. `MAIL_MAILER` picks the transport and the
code that sends mail never changes:

| `MAIL_MAILER` | Transport | Notes |
| --- | --- | --- |
| `log` (local default) | Writes each message (headers, text and HTML) to the app log | No service needed. Rejected in production. |
| `smtp` | `MAIL_HOST`, `MAIL_PORT`, `MAIL_USERNAME`, `MAIL_PASSWORD`, `MAIL_ENCRYPTION` | `MAIL_ENCRYPTION` is `tls` (STARTTLS, port 587), `ssl` (implicit TLS, port 465) or `none` (local Mailpit). Production requires `tls`/`ssl` and credentials. |
| `array` | In-process memory | Tests; rejected in production. |

`MAIL_FROM_ADDRESS` and `MAIL_FROM_NAME` set the default sender. Templates are
[minijinja](https://docs.rs/minijinja) (Jinja syntax) files under
`MAIL_VIEWS_PATH/mail` (default [`resources/views/mail`](resources/views/mail)); the
Docker image copies them to `/usr/local/share/app/views`. A mailable is a
`Serialize` struct whose fields are the template variables:

```rust
use crate::mail::{Attachment, Mailable};

#[derive(serde::Serialize)]
struct WelcomeMail {
    name: String,
}

impl Mailable for WelcomeMail {
    fn subject(&self) -> String {
        format!("Welcome, {}", self.name)
    }

    fn view(&self) -> &str {
        "welcome"
    }
}

state.mail.to(&email).send(&WelcomeMail { name }).await?;
state
    .mail
    .to(&email)
    .cc("team@example.com")
    .bcc("audit@example.com")
    .reply_to("support@example.com")
    .queue(&WelcomeMail { name })
    .await?;
```

`view` `"welcome"` renders `mail/welcome.html` and `mail/welcome.txt`; either one may
be omitted. HTML templates are auto-escaped and can extend `mail/layout.html`.
Optional `attachments()` and `from()` methods add files and override the sender.
`send` delivers now; `queue` renders now and stores the message encrypted in
`mail_outbox`, and the `worker` command delivers it with retries and backoff
(maximum 10 MiB per queued message). The account security emails use the same
engine with the templates in `resources/views/mail/auth`.

In tests, `Mailer::fake()` records instead of sending:

```rust
let mail = Mailer::fake();
let state = state.with_mail(mail.clone());
// ...exercise the handler...
assert_eq!(mail.sent_to("ada@example.com")[0].subject, "Welcome, Ada");
```

Tests: `cargo test --test mail`, plus the Mailpit round trip in
`cargo test --test security_db -- --ignored`.

## Realtime (WebSocket)

Authenticated clients can keep a WebSocket open to receive server-pushed messages:

```text
POST /api/v1/ws/ticket            Authorization: Bearer <access_token>
  -> {"ticket": "...", "expires_in": 30}
GET  /api/v1/ws?ticket=<ticket>   (WebSocket upgrade, single use)
```

Messages are JSON objects `{"type": "...", "payload": ...}`. The example protocol
answers `{"type":"ping"}` with `pong` and `{"type":"echo","payload":...}` with the
same payload. Use cases push to every open socket of a user through the
`RealtimePublisher` port in `state.publisher`:

```rust
use crate::application::realtime::RealtimeMessage;

state
    .publisher
    .publish(&user_id, RealtimeMessage::new("order.updated", serde_json::json!({"id": id})))
    .await?;
```

| Variable | Default | Meaning |
| --- | --- | --- |
| `REALTIME_DRIVER` | `memory` | `memory` delivers within one process; `redis` fans out through Redis pub/sub across replicas and requires `CACHE_STORE=redis`. |
| `WS_MAX_CONNECTIONS` | `1000` | Open sockets per process. |
| `WS_MAX_CONNECTIONS_PER_USER` | `5` | Open sockets per user and process. |
| `WS_MAX_MESSAGE_BYTES` | `16384` | Largest accepted frame or message. |
| `WS_SESSION_RECHECK_SECONDS` | `60` | How often a socket revalidates its session. |
| `WS_IDLE_TIMEOUT_SECONDS` | `120` | Close after this long without client traffic; the server pings every third of it. |

Security details are in [docs/security.md](docs/security.md#websocket). Tests:
`cargo test --test realtime`, plus `TEST_DATABASE_URL=... TEST_REDIS_PORT=6379 cargo test --test realtime -- --ignored`.

## Architecture

Dependencies point inward: `api` depends on `application`, which depends on `domain`. `infrastructure` implements the traits (ports) declared in `application`, and handlers build their use case per request.

| Path | What it is |
| --- | --- |
| [`crates/domain/src`](crates/domain/src) | Pure types and rules, with no axum or sqlx: value objects (`DomainId`, `Email`, `NonEmptyString`, `UtcDateTime`) and the `User` entity. |
| [`crates/application/src`](crates/application/src) | Use cases and ports. `auth` declares `UserRepository`, `PasswordHasher`, `TokenIssuer` and `TokenVerifier`, and `AuthUseCases` is generic over them. `realtime` declares `RealtimePublisher`. |
| [`crates/infrastructure/src`](crates/infrastructure/src) | Adapters that implement the ports: `Argon2PasswordHasher`, `JwtTokenService` and `SqlUserRepository` with its row mapper, plus the SeaORM entities, and `realtime` (connection hub, WebSocket tickets, in-memory and Redis publishers). |
| [`crates/database/src`](crates/database/src) | Connection (MySQL or PostgreSQL), migrations and the UTC clock. |
| [`crates/infrastructure/src/cache`](crates/infrastructure/src/cache) | `Cache` facade and the `array`, `file`, `database` and `redis` stores, selected by `cache::connect` from `CACHE_STORE`. |
| [`crates/infrastructure/src/mail`](crates/infrastructure/src/mail) | `Mailer` facade, `Mailable` trait, minijinja views and the `smtp`, `log` and `array` transports, selected by `mail::connect` from `MAIL_MAILER`. |
| [`resources/views`](resources/views) | Mail templates. |
| [`crates/config/src`](crates/config/src) | `AppConfig::from_env()`. |
| [`crates/api/src`](crates/api/src) | HTTP layer: `AppState` (database pool, config, limiters, token and crypto services, cache, mailer and realtime hub), DTOs, the `AuthenticatedUser` extractor and the routes. |

The project is a Cargo workspace: each layer is a crate in `crates/`, and the root package in `src/` re-exports them (`{{crate_name}}::domain`, `{{crate_name}}::api`…) and has the binary. Inside a crate the other layers keep their names (`crate::domain::…`), declared in its `lib.rs`, and it sees only the crates in its `Cargo.toml`.

Rules the layout follows:

- No global state or service locator. `AppState` holds only infrastructure; each handler builds its use case.
- The domain does not know the framework.
- Every error goes through `AppError`, from `alicerce`, which maps it to HTTP. `DomainValidationError` converts to it with `?` and names the invalid field.
- No layer depends on `migrations`, so a new migration recompiles only its crate and the binary. A constant that a migration also uses is declared in both places.
- Use cases are generic over their ports, so they are tested with fakes and no database.

## Shared code

`AppError`, the JSON and query extractors, field validation and pagination come from [alicerce](https://github.com/Viniciusadm/alicerce), a library shared by every project made from this template. Its README documents them. Fix or extend them there, not here, so all projects can get the change.

Each crate enables only what it needs: `domain` and `application` use the errors alone, `api` adds `http` and `infrastructure` adds `sea-orm`. In every crate `crate::errors` is `alicerce::errors`.

The version is the `tag` in the root `Cargo.toml`. To upgrade, change it and run `cargo update -p alicerce`.

Validation errors list every invalid field:

```json
{
  "code": "validation_error",
  "message": "email must be a valid email address (and 1 more error)",
  "errors": {
    "email": [{ "code": "email", "message": "email must be a valid email address" }],
    "password": [{ "code": "length", "message": "password must have a length between 15 and 128" }]
  }
}
```

## Adding a feature

A new feature (for example `products`) repeats the same layers:

1. Application: `crates/application/src/products/` with `ports.rs` (the `ProductRepository` trait), `commands.rs` (input and output DTOs), `use_cases.rs` (`ProductUseCases<R>`) and `mod.rs`; register it in `crates/application/src/lib.rs`.
2. Domain: `crates/domain/src/products/` with its entities; new value objects go in `crates/domain/src/value_objects.rs`.
3. Infrastructure: a migration `crates/migrations/src/mNNNN_create_products.rs` registered in `Migrator`, an entity `crates/infrastructure/src/entities/products.rs`, and `crates/infrastructure/src/repositories/products.rs` implementing the trait with the query builder, with conversion to the domain in `mapper.rs`.
4. API: `crates/api/src/routes/v1/products.rs` with `router()` and the handlers, merged in `crates/api/src/routes/v1/mod.rs`; request DTOs in `crates/api/src/dto/products.rs` with `#[derive(Validate)]` and `From<Request> for Command`. Receive them with `ValidJson<T>` and paginate lists with `alicerce::http::Pagination`.
5. Tests: `tests/products_use_cases.rs` with fakes of the ports, following `tests/auth_use_cases.rs`.

## Tests and security checks

```bash
cargo fmt --all --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
```

Database contracts run only against an explicitly supplied **disposable** MySQL 8 or
PostgreSQL database and local Mailpit; CI runs them against both. The test account must be allowed to create/drop isolated
test schemas for mail and key-rotation tests. Never use production credentials:

```bash
TEST_DATABASE_URL=mysql://test:test@127.0.0.1:3306/disposable TEST_SMTP_PORT=1025 TEST_MAILPIT_PORT=8025 cargo test --locked --test security_db -- --ignored
TEST_DATABASE_URL=postgres://test:test@127.0.0.1:5432/disposable TEST_SMTP_PORT=1025 TEST_MAILPIT_PORT=8025 cargo test --locked --test security_db -- --ignored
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
