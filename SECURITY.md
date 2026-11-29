# Security policy

This template is a starting point, not an ASVS certification or a penetration test.
Generated applications must keep their own dependency lockfile, security updates,
policies and deployment evidence. See [the security guide](docs/security.md).

## Reporting vulnerabilities

Use the repository's private vulnerability reporting channel when enabled, or
agree on a private channel with its maintainer. Never publish credentials, live
exploit data or personal data in an issue. Include the affected revision, a minimal
reproducer, impact and a suggested mitigation. No response SLA is promised by this
template; an application operator must publish their own contact and response SLA.

## Release policy

Critical/high applicable findings block production release. Treat lower severity
findings according to exposure and impact, not score alone. Exceptions require an
owner, reason, compensating control and expiry, reviewed in version control.
There are no blanket or permanent vulnerability suppressions in the baseline.

Run scheduled dependency/container scans even without code changes. Update pinned
GitHub Actions, container digests, the Rust toolchain and dependencies together,
validate the generated project and test migration/backup recovery before rollout.

## Unsupported assumptions

- Memory safety does not enforce authorization or business rules.
- An authenticated user does not automatically own a resource.
- CORS is not authentication and does not restrict non-browser clients.
- Request timeouts do not undo committed database writes or stop already running hashes.
- TLS must be terminated and enforced by a trusted ingress; the Rust server is HTTP.
- Stateless JWT validation alone does not revoke sessions; use the supplied extractor.
