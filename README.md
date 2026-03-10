# OAuth 2.1 / OpenID Connect Authorization Server

An authorization server implemented from scratch (without `spring-authorization-server`) —
Authorization Code Flow + PKCE (mandatory for all clients), Client Credentials, Refresh Token
Rotation with theft detection (reuse detection), JWKS with zero-downtime key rotation, OIDC Core
(ID Token, `/userinfo`, discovery), and an admin panel with a live security-event stream (SSE).

Built as a portfolio project for a senior full-stack role. Architectural decisions with rationale
live in [`docs/adr/`](./docs/adr/), the threat model in [`docs/threat-model.md`](./docs/threat-model.md).

## Stack

| Layer | Technology |
|---|---|
| Backend | Java 21, Spring Boot 4.1 (Spring Security used only for password hashing/CSRF), Maven multi-module |
| JWT | Nimbus JOSE+JWT (RS256/ES256) |
| Database | PostgreSQL 17 (Flyway) |
| Cache/sessions | Valkey 8 (Redis-compatible, BSD license — see [ADR-0003](./docs/adr/0003-valkey-over-redis.md)) |
| Frontend | React 19 + TypeScript 6 + Vite + Tailwind CSS |
| Tests | JUnit 5, Mockito, AssertJ, Testcontainers (live Postgres + Valkey) |

## Module architecture

```
backend/
├── auth-core          # domain models + repository ports — ZERO framework dependencies
├── auth-jwt            # JWT signing/verification, JWKS, key rotation (Nimbus)
├── auth-pipeline        # Chain of Responsibility — /authorize validation
├── auth-flows           # Strategy + Template Method — 3 grant types + the /authorize layer
├── auth-oidc             # ID Token, /userinfo, discovery document
├── auth-persistence       # the only module that knows about Postgres/Valkey (adapters for auth-core ports)
├── auth-web                # REST controllers, Spring Security (CSRF/CORS), rate limiting
├── auth-admin-api           # REST + SSE for the admin panel (Observer -> live events)
└── auth-app                  # wires everything together: main class, application.yml, wiring, demo seed data

frontend/apps/
├── console             # admin panel (dashboard + live SSE events) + JWT Inspector
└── demo-client          # "Acme Notes" — a fictional public client (SPA + PKCE), an integration example
```

`auth-core`, `auth-jwt`, `auth-pipeline`, `auth-flows`, `auth-oidc` have no dependency on Spring
(with one documented exception — `@Transactional` in `auth-flows`, needed for refresh-token
rotation atomicity) — testable with plain JUnit, with no need to bootstrap an application context.

## Design patterns

| Pattern | Where |
|---|---|
| Strategy | `TokenGrantStrategy` — one implementation each for `authorization_code`/`client_credentials`/`refresh_token` |
| Template Method | `AbstractTokenFlow`: `validate → authenticate → authorize → buildTokens` |
| Chain of Responsibility | `AuthorizeRequestHandler` — `/authorize` validation (Client → RedirectUri → ResponseType → Scope → PKCE) |
| Factory | `TokenGrantStrategyFactory` — selects a strategy from `grant_type` |
| Builder | `JwtBuilder` — fluent API for constructing a JWT |
| Observer | `AuthEvent` — audit (Postgres), the live dashboard (SSE), the security log, and metrics are four independent listeners on the same event |

## Security — key decisions

Full rationale in this README and in the ADRs. Summary:

- **PKCE (S256) is mandatory for every client**, not just public ones — [ADR-0004](./docs/adr/0004-pkce-required-for-all-clients.md).
- **Redirect URI**: exact string-to-string match, zero normalization/wildcards — defense against open redirect.
- **Authorization code**: hashed in the database (SHA-256), single-use via an atomic `UPDATE ... WHERE used = false RETURNING *`, 60s TTL.
- **Refresh token rotation + reuse detection**: every use rotates the token; using an already-rotated token revokes the ENTIRE family (`family_id`) and emits `ReuseDetected`. Family revocation runs in an independent transaction (`REQUIRES_NEW`) — otherwise the rollback triggered by rejecting the request would also undo the revocation itself (a bug found and fixed during manual end-to-end testing).
- **Access token (JWT) revocation**: `jti` blacklisted in Valkey with a TTL equal to the token's remaining lifetime.
- **Zero-downtime key rotation**: a new ACTIVE key signs; the old key goes RETIRING (still in JWKS, verification-only) for an overlap window, then RETIRED.
- **CORS scoped per client's registered redirect_uri** (not `*`) for `/token`/`/userinfo`; the admin console origin (`/admin/**`) is configured separately, since it isn't an OAuth client.
- **Argon2id** for password/client_secret hashing (Spring Security, the only place the framework does more than CSRF/session handling). The hash is ALWAYS computed — even for a nonexistent user/client — because otherwise the response-time difference alone becomes an enumeration oracle.
- **DPoP (RFC 9449)** — a client may bind its tokens to a key it holds; the access token records
  the key's thumbprint in `cnf.jkt` and resource endpoints refuse it from anyone who cannot prove
  possession. Refresh tokens are bound too, or the whole scheme would be escapable in one
  exchange. Bearer tokens still work: DPoP is opt-in per request.
- **`/admin/**` requires an access token with the `admin` scope AND a user holding the ADMIN
  role.** Two independent checks, because scope is delegation ("this client may act for me") and
  role is authority ("I am an administrator") — either alone is escalation. Roles are read from
  the database per request, so revoking admin rights takes effect immediately rather than when the
  last token expires.
- **`typ: at+jwt`** (RFC 9068) on access tokens, verified at resource endpoints: without it, an ID token and an access token are indistinguishable (same `iss`, `aud`, signing key).
- **Revocation and introspection only for a client's own tokens** (RFC 7009 §2.1, RFC 7662 §4) — otherwise any registered client could destroy another client's token family or learn another user's `sub`.
- **Transaction boundaries are written down, not defaulted** — [ADR-0005](./docs/adr/0005-transaction-boundaries.md). A write that is a side effect of REJECTING a request (reuse-detection audit, authorization-code consumption, family revocation) runs in an independent transaction, otherwise the rollback undoes it at the exact moment it was supposed to take effect.

## Specification compliance

| RFC / spec | Status |
|---|---|
| RFC 6749 (OAuth 2.0 Core) | ✅ no implicit/ROPC (removed in the spirit of OAuth 2.1) |
| RFC 7636 (PKCE) | ✅ S256 mandatory |
| RFC 7009 (Token Revocation) | ✅ with token-ownership verification (§2.1) |
| RFC 7662 (Token Introspection) | ✅ caller may only probe its own tokens (§4) |
| RFC 8414 (Authorization Server Metadata) | ✅ served at both `/.well-known/oauth-authorization-server` and `/.well-known/openid-configuration` |
| OIDC Core 1.0 | ✅ ID Token, `/userinfo`, discovery |
| RFC 9700 (BCP 240, OAuth Security) | ✅ refresh token rotation, exact redirect match, short code TTLs |
| RFC 9068 (JWT Profile for Access Tokens) | ✅ `typ: at+jwt`, type pinned at resource endpoints |
| RFC 9207 (Authorization Server Issuer Identification) | ✅ `iss` on every authorization response, success and error alike |
| RFC 9126 (Pushed Authorization Requests) | ✅ `POST /par`, single-use `request_uri`, validated by the same chain as `/authorize` |
| RFC 9449 (DPoP) | ✅ sender-constrained access AND refresh tokens, `cnf.jkt`, proof replay protection |
| RFC 8628 (Device Authorization Grant) | ✅ `POST /device_authorization`, user-code verification page, §3.5 polling errors |
| OpenID Foundation Conformance Suite | ⏳ configuration ready in [`docs/conformance/`](./docs/conformance/), run not yet documented |

## Running locally

Requirements: Docker. (To build without Docker: Java 21+, Node 20.19+/22+ — Maven via `./mvnw`.)

### Everything in one command

```bash
cd infra && docker compose up -d
```

Brings up Postgres, Valkey, and the server itself (`demo` profile), with healthchecks and correct
startup ordering. Server on `:8080`, migrates the database, generates the first signing key,
and seeds demo data: users `demo`/`demo1234` and `admin`/`admin1234` (ADMIN role),
clients `demo-client` (public + PKCE), `console-client` (the admin console itself),
`service-client` (client_credentials).

> **Upgrading from an earlier checkout?** The Flyway migration comments were rewritten (Polish →
> English), which changes the checksum Flyway validates over each migration file. If you already
> have a Postgres volume from a previous run, `docker compose down -v` once to drop the
> `oauth-postgres-data` volume, then bring the stack back up — otherwise Flyway will refuse to
> start with a checksum mismatch.

### Frontend

```bash
cd frontend && npm install
npm run dev:console                                           # :5173 — admin panel
npm run dev:demo                                              # :5174 — "Acme Notes"
```

The console has no configured secret: it signs in through the authorization server it
administers, as `console-client`, and sends the resulting access token. Log in as
`admin`/`admin1234`.

### Backend without Docker

```bash
./mvnw -DskipTests install
SPRING_PROFILES_ACTIVE=demo java -jar backend/auth-app/target/auth-server.jar
```

Outside the `demo` profile, the server **refuses to start** if the secrets still have their
default repository values — see `SecretsGuard`.

Then: open `http://localhost:5174`, log in as `demo`/`demo1234`, approve consent.
The admin panel at `http://localhost:5173` asks you to sign in (`admin`/`admin1234`) and then
shows live events (try the
"Simulate token theft" button in Acme Notes), and `/keys` shows the key-rotation timeline.

### Worth a look

- `http://localhost:8080/swagger-ui.html` — interactive API docs
- `http://localhost:8080/actuator/prometheus` — metrics (dashboard in `infra/grafana/`)
- `http://localhost:8080/.well-known/openid-configuration` — discovery document

### Tests

```bash
./mvnw verify                    # unit (Surefire) + integration against a live Postgres/Valkey (Failsafe)
cd frontend && npm run test      # vitest: decodeJwt, PKCE
k6 run perf/token-throughput.js  # load test (see perf/README.md)
```

234 tests (181 unit + 53 integration against a live Postgres/Valkey). The integration tests cover,
among other things: an authorization-code race condition (20 concurrent threads, exactly one
success), proof that the `SELECT ... FOR UPDATE` lock is actually held for the duration of the
caller's transaction, that writes marked as durable survive the rollback that triggered them
(ADR-0005), and — one of them driving the application over real HTTP through the actual Spring
Security filter chain rather than calling a controller method directly — that percent-encoded
paths can't slip past the admin API key filter or rate limiting, and that CSRF doesn't block the
`POST /userinfo` endpoint required by OIDC Core §5.3.1.

## What's intentionally missing (portfolio scope, not an oversight)

- **OpenID Foundation Conformance Suite** — configuration and known deviations are described
  in [`docs/conformance/`](./docs/conformance/), but the run itself hasn't been documented yet.
  Requires a publicly reachable issuer.
- **Live deployment** — the project is containerized and starts with one command, so deploying
  to Fly.io/Railway is unblocked, but hasn't been done in this iteration.
- **The sequence diagram** from the original plan was replaced by a live event timeline in the
  dashboard — same architecture (Observer → SSE), a simpler visualization.

## What I'd do differently in production

- HSM/KMS instead of an ENV-var encryption key to protect the private signing keys stored in the database.
- A formal pentest before any production deployment.
