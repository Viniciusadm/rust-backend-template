# Security architecture and operations

## Scope and threat model

The baseline protects account credentials, sessions, personal data, encryption
keys and availability against anonymous abuse, stolen tokens, malformed input,
cross-user access, proxy spoofing and common deployment mistakes. It targets the
applicable OWASP ASVS 5.0 level 2 requirements as a verification reference, without
claiming certification. The repository tests are evidence for specific controls;
an independent review and deployment verification are still required.

The template owns credential/session handling, DTOs, SQL binding, policy helpers,
limits, errors, CI and examples. Generated applications own their resource policies,
tenant boundaries, sensitive business transactions and data retention. Operators
own ingress/TLS, network isolation, SMTP, key custody, alerting, backup/restore and
volumetric denial-of-service protection.

## Account and session contracts

- Registration is `202` for both new and existing valid emails. It returns no
  session. A verification link must be consumed before login. Existing accounts
  from migration 0001 also require verification; do not mark them verified in bulk
  unless ownership has been independently established.
- Email addresses are ASCII, normalized to lowercase as an explicit product
  convention, limited to 254 bytes, with a 64-byte local part. Internationalized
  addresses need a separately designed policy. Verification proves possession;
  syntax validation does not. Database uniqueness relies on this lowercase normalization,
  so it behaves the same on MySQL (case-insensitive collation) and PostgreSQL.
- Passwords are unmodified Unicode strings of 15–128 characters, at most 512 bytes.
  A curated offline SHA-256 password blocklist is mandatory in production; keep
  it current. The small built-in list is only a development floor. Obtain the
  corpus from a trusted source and do not send plaintext passwords to third parties.
- Argon2id uses m=19456 KiB, t=2, p=1 and independent salts. Benchmark before changing
  parameters; match concurrency/CPU/memory budgets. Compatible old hashes are
  upgraded on successful login. Hash work is bounded with fail-fast admission;
  permits remain held if the caller times out while the blocking work finishes.
- Access tokens are HS256, expire after 600 seconds, and require issuer, audience,
  subject, session, activation time and token purpose. Clock tolerance is 5 seconds.
  A previous signing key supports planned rotation. Do not keep it after compromise.
- Every protected request checks the session, user status, email verification and
  security version in the database. New requests fail after a committed revocation.
  Already admitted/in-flight work is not automatically rolled back.
- Sessions expire after 30 days or 7 days of inactivity. Access/refresh update activity.
  Refresh tokens are random 256-bit secrets; only SHA-256 digests are stored.
  Refresh rotation locks the user/session in a transaction. Reusing any consumed
  refresh token revokes that session, including its newly rotated token.
- Clients MUST serialize refresh requests. There is deliberately no replay grace
  window. If a refresh response is lost, log in again; retrying the old refresh
  token revokes the session. Do not retry these POSTs automatically at the ingress.
- Logout revokes one session; logout-all and password/email/MFA changes invalidate
  all sessions. The sessions endpoint lists at most 100 recent unrevoked records;
  revoking a session always scopes the update to the authenticated owner.
- Recovery/verification/change-email tokens are purpose-bound, 256-bit, hashed,
  single-use, version-bound, and expire after 15 minutes. A new delivery supersedes
  previous links for that purpose. Recovery of an MFA account also requires an
  enrolled factor or unused recovery code; email possession does not bypass MFA.
- MFA uses TOTP through totp-rs with 6 digits, 30-second steps and ±1 step tolerance.
  Confirmation is required before enrollment, pending enrollment expires in 10
  minutes, and the last accepted step prevents replay. Ten high-entropy recovery
  codes are shown once and stored as hashes. Do not disable MFA through an email
  reset flow. Store recovery codes offline.
- Administrators must have MFA and cannot disable it. There is no public admin
  promotion or bootstrap endpoint. Enroll MFA as a regular user, then an authorized
  operator may promote the account using a controlled, audited DB procedure that
  increments security_version and revokes existing sessions. Add a product-specific
  approval workflow before exposing administrative account management.
- Change password/email and enroll/disable MFA require the current password and
  an existing factor when applicable. Email changes notify the original address
  and require verification at the new address; credentials are never mailed.

## Routes

All `/api/v1/auth/*` mutations use POST and JSON. The API accepts credentials only
through the Authorization Bearer header or the explicit POST refresh/action fields;
cookies and query parameters are never treated as credentials. The only exception
is the single-use WebSocket ticket described below.

- `/auth/register`: display_name, email, password → 202.
- `/auth/login`: email, password, optional mfa_code → access_token, refresh_token,
  expires_in, token_type, user_id, display_name.
- `/auth/refresh`: refresh_token → rotated token pair.
- `/auth/verification/request`, `/auth/password/request`: email → generic 202.
- `/auth/verification/confirm`: token → 204.
- `/auth/password/reset`: token, password, optional mfa_code → 204.
- `/auth/password/change`: current_password, new_password, optional mfa_code → 204.
- `/auth/email/change`: password, email, optional mfa_code → 202.
- `/auth/email/confirm`: token, optional mfa_code → 204.
- `/auth/mfa/setup`: password → otpauth_url, sensitive and shown only to the owner.
- `/auth/mfa/confirm`: password, code → recovery_codes; all sessions revoked.
- `/auth/mfa/disable`: password, code → 204; all sessions revoked.
- `/auth/logout`, `/auth/logout-all`: no body → 204.
- `GET /auth/me`: current user's safe profile.
- `GET /auth/sessions`: current user's session metadata, never token hashes.
- `/auth/sessions/{session_id}/revoke`: no body → 204, including unknown/foreign IDs.

Paths above are prefixed with `/api/v1`. MFA codes cannot be reused for two
operations in the same step. Use the next step or a fresh recovery code.

## WebSocket

Browsers cannot send an Authorization header during a WebSocket handshake, so the
socket uses a short-lived ticket instead of the access token:

1. `POST /api/v1/ws/ticket` with the Bearer access token returns `ticket` and
   `expires_in` (30 seconds).
2. The client opens `GET /api/v1/ws?ticket=...`. The ticket is stored only as a
   SHA-256 digest in the cache, is bound to the user and session, and is consumed
   on first use, so a leaked or logged URL cannot be replayed. Use `wss://` in
   production. With several replicas, `CACHE_STORE` must be shared (database or
   redis) for a ticket issued by one replica to be redeemed on another.

The handshake goes through the same Origin allowlist as every other route, which
blocks cross-site WebSocket hijacking; browser frontends must be listed in
`CORS_ORIGINS`. Each socket rechecks its session every `WS_SESSION_RECHECK_SECONDS`
and closes with 1008 after logout, revocation, a password change or deactivation.
Frames and messages above `WS_MAX_MESSAGE_BYTES`, binary frames and unknown message
types close the socket. Each socket accepts at most 50 messages per 10 seconds.
Open sockets are capped per process (`WS_MAX_CONNECTIONS`) and per user
(`WS_MAX_CONNECTIONS_PER_USER`), are closed after `WS_IDLE_TIMEOUT_SECONDS`
without client traffic, and receive a 1001 close frame on graceful shutdown.
Ingress idle timeouts must be longer than a third of `WS_IDLE_TIMEOUT_SECONDS`,
which is the server ping interval.

Messages published through `RealtimePublisher` go only to sockets of the target
user. Never put data in a message that the recipient could not read through the
HTTP API, and authorize the target user in the use case before publishing.

## Browser, mobile and integration clients

The provided server is a Bearer API. For browsers, use a same-origin BFF which
keeps backend tokens server-side. The BFF must set HttpOnly, Secure cookies with an
appropriate SameSite policy, rotate browser sessions, validate Origin and implement
CSRF tokens on state-changing operations including authentication flows. This
repository does NOT implement a frontend/BFF or claim cookie/CSRF protections for
one. Do not expose refresh tokens to localStorage. Mobile clients use OS secure
storage. Server integrations use a secrets manager; user refresh tokens are not a
replacement for a separately designed machine-identity scheme.

An empty CORS allowlist means no browser origins are allowed. Explicit Origin
headers from other origins are rejected. Allowed browser callers still need
credentials and authorization. The API uses no-store, nosniff, no-referrer, DENY
framing and a deny-all CSP; the frontend needs its own content-appropriate CSP and
safe rendering. Never indiscriminately strip HTML from stored text as an XSS fix.

## Authorization and future features

`AuthenticatedUser` supplies a server-derived Principal. Use `require_owner` or
explicit application policies before accessing a resource. Admin operations must
call `require_admin`, which also requires MFA. The example `/me` is self-scoped;
there is no tenant model. Every future resource needs tests for users A/B and, if
applicable, tenants A/B. Derive tenant context from verified membership, scope SQL
queries to it, and propagate it into workers. Do not trust a tenant header or ID
supplied by a client. Recheck sensitive authorization at the transactional write
boundary if concurrent permission changes must cancel work already admitted.

Uploads, URL fetches, webhooks, payments and new authentication mechanisms are not
present. Before adding them, cover file quarantine/type/size/storage isolation,
SSRF/egress restrictions, signature/replay validation, idempotency and appropriate
business controls. UUIDs are identifiers, not permissions.

## Limits, proxy and network assumptions

- JSON bodies: 16 KiB, including chunked bodies; unknown DTO fields are rejected.
- HTTP processing: 10 seconds, with 128 in-flight requests per process. Upgraded
  WebSocket connections leave that budget after the handshake and are bounded by
  the separate `WS_MAX_CONNECTIONS` limit. Configure
  ingress header/body/read/idle deadlines and connection limits too; a handler
  timeout cannot limit slow clients which never finish sending headers.
- Password hashing: default 2 concurrent tasks, no unbounded hash queue.
- Auth mutations: default 10 requests/IP/60s and 10/account/60s where an account,
  action token or principal is available. Read endpoints use 120/IP/60s. Fixed
  windows may permit bursts around boundaries; use an ingress/WAF for coarse global
  limits, bot controls and volumetric attacks. Avoid permanent account lockouts.
- A shared global API limit (GLOBAL_RATE_LIMIT_MAX, default 600/minute) runs before
  creating per-client buckets, bounding new bucket growth. Tune it for expected
  traffic. The ingress still needs limits before requests reach the database.
- Database-backed limits share state across replicas; unavailable storage fails closed.
  Keys are secret-prefixed digests; changing the signing secret resets the buckets.
  Development without a database has a bounded 10,000-entry in-memory limiter.
- A 429 includes Retry-After: 60 as conservative client guidance, not exact reset
  timing. Use jitter. Account-level limits can cause temporary lockout under abuse;
  monitor and tune against actual traffic.
- Only peers inside TRUSTED_PROXIES may supply X-Forwarded-For. The chain is walked
  from the nearest trusted hop toward the first untrusted address. Limit it to
  actual ingress CIDRs, never all addresses. The ingress must overwrite/sanitize
  forwarded headers and direct access to the backend must be blocked by networking.
- Requests to protected/auth routes without peer identity fail closed. When
  embedding the router, install ConnectInfo as the supplied executable does.
- Database connection acquisition is 3s. MySQL sessions use a 5s SELECT execution
  limit and 5s InnoDB lock wait; PostgreSQL sessions use a 5s statement_timeout and
  5s lock_timeout. Configure server/network timeouts too. Writes remain transactional but are
  not automatically undone by an HTTP timeout after commit.

## Database, migrations and containers

`DB_CONNECTION` selects MySQL (`mysql`) or PostgreSQL (`pgsql`). Production config
enforces verified TLS identity (MySQL `VerifyIdentity`, PostgreSQL `verify-full`),
a password and a user other than `root`/`postgres`. Set DB_TLS_CA when using a private CA and ensure DB_HOST matches its certificate.
Create a migration account with schema permissions and a runtime account with only
SELECT/INSERT/UPDATE/DELETE on the application tables. Do not grant FILE, PROCESS,
GRANT OPTION, global privileges, CREATE or ALTER to runtime. Execute `app migrate`
as a one-off deployment job with migration credentials before starting replicas.
The runtime defaults to `serve-production`; production startup never loads .env.

The runtime uses a digest-pinned Chainguard glibc-dynamic image with CA certificates
and runtime libraries, without a shell/package manager. Build tools stay in the
Rust builder stage.

The production Compose example binds HTTP to loopback, drops capabilities, runs as
65532, disables privilege escalation, uses a read-only filesystem, and bounds
CPU/memory/PIDs. Supply a digest-pinned APP_IMAGE and protect the env file (0600).
The app does not validate the APP_IMAGE format; enforce image policy at deployment.
Mount `/run/security` with read-only CA/blocklist files accessible to UID 65532.
Use a trusted HTTPS ingress; HSTS is emitted only in production and must not be
used to justify accepting cleartext credentials at a public listener.

The local Compose is explicitly not production: it contains public development
passwords, permits plaintext database/SMTP connections locally and exposes Mailpit on loopback.

## Mail delivery and cleanup

Run `app worker` as a separate process with runtime database credentials and SMTP.
Production requires `MAIL_MAILER=smtp` with `MAIL_ENCRYPTION=ssl` (implicit TLS,
normally 465) or `tls` (mandatory STARTTLS, normally 587; the session fails instead
of downgrading), certificate validation and an authenticated relay configured by the
operator. The `log` driver writes full messages, including single-use action links,
to the application log; it exists for local development only and is rejected in
production. Mail intents and queued application mail are AEAD encrypted
with AES-256-GCM using random nonces and authenticated context. TOTP secrets are
bound to the user's ID through AEAD associated data. Token plaintext is never
persisted. The worker performs account lookup off the HTTP path to avoid exposing
account existence through SMTP latency. Action URLs use URL fragments so tokens
are not sent to access logs or Referer headers. PUBLIC_URL is trusted config,
never taken from Host or forwarded request headers.

The example worker holds a DB row/user lock during delivery, with a 5-second SMTP
timeout. Run few workers and monitor contention. Delivery is at-least-once; an SMTP
success followed by a DB failure may produce an unusable link and a later retry.
There are 8 attempts with backoff; alert on exhausted intents and oldest pending
age. All mail intents are deleted after 7 days by maintenance; define a shorter
operational response SLA than this retention. The worker also removes expired
account tokens, old revoked/expired sessions and rate buckets in bounded batches.
It does not promise complete cleanup under sustained overload: monitor table size
and schedule additional batches if necessary. Do not log message bodies or URLs.

## Key rotation and incident response

Generate secrets with `cargo run -- generate-secrets`; store them directly in a
secrets manager, never commit them. Redact environment dumps, Authorization,
Cookie, request/response bodies, SMTP content and DB parameters from all telemetry.
Application tracing records method/route templates without raw paths or query strings; event IDs and
user/session IDs are still personal/security metadata and need access controls.

Planned JWT rotation: deploy a new JWT_SECRET and retain the old value in
JWT_PREVIOUS_SECRET across all instances, wait at least 605 seconds after all old
writers stop, then remove the previous key. On compromise, remove it immediately
and revoke all sessions (increment users.security_version and set session revoked_at
in a controlled transaction). Refresh tokens do not depend on the signing key.

Data-key rotation: deploy new DATA_ENCRYPTION_KEY plus old
DATA_PREVIOUS_ENCRYPTION_KEY to ALL writers first. Run `app rotate-data-key` to
rewrap MFA/outbox rows in locked batches. It is restartable. Verify restored/test
records and that old writers are stopped, then remove the previous key. Do not
rotate again before finishing. Keep old keys available in protected archival
storage for encrypted backup recovery; loss of the data key makes MFA secrets and
pending messages unrecoverable. Rotation after key compromise does not undo data
already disclosed; force re-enrollment and invalidate affected credentials.

Centralize structured security events, protect against modification and alert on
login/refresh abuse, authorization failures, worker backlog, exhausted mail,
resource saturation and anomalous admin operations. Configure retention, access
and deletion based on the application's legal/privacy requirements. This template
cannot provision a log collector or guarantee immutable audit retention.

Backups must be encrypted, access restricted and tested by restoration into an
isolated environment. Establish application-specific RPO/RTO and a response owner.
Exercise loss of DB, SMTP and rate storage; rotate secrets, revoke sessions,
restore data, and verify the service before reopening traffic. Security telemetry
must not become a second source of credential or personal-data leakage.

## Verification and release gates

CI tests the generated application against disposable MySQL and PostgreSQL (a job
matrix), Redis and Mailpit services, including
concurrency/security contracts. The test-only database account needs permission to
create/drop isolated schemas for SMTP and key-rotation tests; runtime credentials
must never have those permissions. cargo-deny checks advisories, licenses and sources;
Trivy scans secrets/dependencies/runtime and generates a CycloneDX dependency SBOM.
Actions and base images are pinned; Dependabot and weekly scans maintain visibility.
The application lockfile must be committed; the template itself cannot have a
normal Cargo.lock because its package name is a placeholder. Generate it before
building an application and use --locked afterward.

Fuzz targets cover hostile IDs, emails, strings, JWTs and proxy chains. The scheduled
workflow uses nightly and cargo-fuzz; fuzzing is probabilistic and not a proof.
Run targeted load tests in staging to tune limits, test ingress and SMTP delivery,
exercise BFF browser protections, and perform independent security review before
handling sensitive data. None of these external operational checks is implied by
passing local unit tests. Keep explicit evidence for each applicable ASVS control.
