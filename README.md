# OAuth 2.1 / OpenID Connect Authorization Server

![Java 21](https://img.shields.io/badge/Java-21-red)
![Spring Boot 4.1](https://img.shields.io/badge/Spring%20Boot-4.1-brightgreen)
![React 19](https://img.shields.io/badge/React-19-61dafb)
![License: MIT](https://img.shields.io/badge/License-MIT-blue)
![Tests](https://img.shields.io/badge/tests-245%20passing-success)

An authorization server built from scratch, without `spring-authorization-server`.

## Features

- **Authorization Code Flow + PKCE** — mandatory for every client, confidential or public (RFC 7636)
- **Client Credentials** grant for service-to-service auth
- **Refresh Token Rotation** with reuse detection — replaying a rotated token revokes its whole family
- **Sender-constrained tokens (DPoP)** — tokens bound to a client-held key (RFC 9449)
- **Pushed Authorization Requests (PAR)** — request parameters never touch the browser (RFC 9126)
- **Device Authorization Grant** — for browserless clients like TVs and CLIs (RFC 8628)
- **JWKS with zero-downtime key rotation** — ACTIVE → RETIRING → RETIRED
- **OIDC Core** — ID Token, `/userinfo`, discovery document
- **Role-gated admin panel** with a live security-event stream over SSE — signs in through the very server it administers, no shared admin secret

## Why built this way

Built as a portfolio project for a senior full-stack role: `spring-authorization-server` gets the
same protocol running in a few dozen lines of configuration, but configuring someone else's
implementation doesn't demonstrate why an authorization server works the way it does — see
[ADR-0001](./docs/adr/0001-no-spring-authorization-server.md). This README tries to be self-contained:
what a reviewer needs should be below, not three clicks away. The rationale behind specific
decisions lives in [`docs/adr/`](./docs/adr/), the full STRIDE analysis in
[`docs/threat-model.md`](./docs/threat-model.md). The per-app READMEs under `frontend/apps/*` add
only operational detail (env vars, port numbers) that doesn't belong here.

## Contents

- [Features](#features)
- [Why built this way](#why-built-this-way)
- [Stack](#stack)
- [Architecture](#architecture)
- [Design patterns](#design-patterns)
- [How the protocol flows work](#how-the-protocol-flows-work)
- [Security decisions](#security-decisions)
- [Threat model summary](#threat-model-summary)
- [Specification compliance](#specification-compliance)
- [The frontend apps](#the-frontend-apps)
- [Observability](#observability)
- [Running locally](#running-locally)
- [Tests](#tests)
- [Performance testing](#performance-testing)
- [What's intentionally missing](#whats-intentionally-missing-portfolio-scope-not-an-oversight)
- [What I'd do differently in production](#what-id-do-differently-in-production)

## Stack

| Layer | Technology |
|---|---|
| Backend | Java 21, Spring Boot 4.1 (Spring Security used only for password hashing/CSRF), Maven multi-module |
| JWT | Nimbus JOSE+JWT (RS256/ES256) |
| Database | PostgreSQL 17 (Flyway) |
| Cache/sessions | Valkey 8 (Redis-compatible, BSD license — see [ADR-0003](./docs/adr/0003-valkey-over-redis.md)) |
| Frontend | React 19 + TypeScript 6 + Vite + Tailwind CSS |
| Tests | JUnit 5, Mockito, AssertJ, Testcontainers (live Postgres + Valkey) |

## Architecture

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/diagrams/architecture-dark.svg">
  <img src="docs/diagrams/architecture-light.svg" alt="System architecture: the demo-client and console SPAs both speak Authorization Code + PKCE to the authorization server, which is backed by Postgres and Valkey and exposes metrics to Prometheus/Grafana">
</picture>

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
├── console             # admin panel (dashboard + live SSE events) + JWT Inspector — itself an OAuth client
└── demo-client          # "Acme Notes" — a fictional public client (SPA + PKCE), an integration example
```

`auth-core`, `auth-jwt`, `auth-pipeline`, `auth-flows`, `auth-oidc` don't depend on Spring at all
(one documented exception: `@Transactional` in `auth-flows`, needed for refresh-token rotation
atomicity), so they're testable with plain JUnit and no application context to bootstrap. The
graph below comes straight from the nine `pom.xml` files rather than being hand-drawn, and it's
what "hexagonal architecture" actually resolves to here: `auth-core` depends on nothing of ours,
every domain/application module depends only on `auth-core` (plus `auth-jwt` for crypto), and only
`auth-web`, `auth-persistence`, and `auth-admin-api` know that HTTP or a database exist.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/diagrams/module-graph-dark.svg">
  <img src="docs/diagrams/module-graph-light.svg" alt="Maven module dependency graph: auth-app wires auth-web, auth-admin-api and auth-persistence, which in turn depend on the framework-free auth-flows, auth-pipeline, auth-oidc and auth-jwt, all resting on auth-core">
</picture>

## Design patterns

| Pattern | Where |
|---|---|
| Strategy | `TokenGrantStrategy` — one implementation each for `authorization_code`/`client_credentials`/`refresh_token` |
| Template Method | `AbstractTokenFlow`: `validate → authenticate → authorize → buildTokens` |
| Chain of Responsibility | `AuthorizeRequestHandler` — `/authorize` validation (Client → RedirectUri → ResponseType → Scope → PKCE) |
| Factory | `TokenGrantStrategyFactory` — selects a strategy from `grant_type` |
| Builder | `JwtBuilder` — fluent API for constructing a JWT |
| Observer | `AuthEvent` — audit (Postgres), the live dashboard (SSE), the security log, and metrics are four independent listeners on the same event |

`/authorize` and `/token` end up symmetric on purpose: `AuthorizationRequestService` mirrors
`TokenGrantStrategy` (session lifecycle, login, consent, code issuance instead of grant validation
and token issuance). [ADR-0006](./docs/adr/0006-symmetric-authorize-and-token-layering.md) has the
full story, but the short version is that four of the nine blocking bugs found in the security
audit were domain logic that had leaked into `LoginController`/`ConsentController` before this
layer existed.

## How the protocol flows work

### Authorization Code + PKCE

The core flow. Every browser-based client goes through exactly this, including the admin console
signing into itself; only the `client_id` and `scope` differ.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/diagrams/authorization-code-pkce-dark.svg">
  <img src="docs/diagrams/authorization-code-pkce-light.svg" alt="Sequence diagram of the Authorization Code + PKCE flow: authorize, login, consent, redirect back with a code, token exchange, then /userinfo">
</picture>

PKCE (S256) is mandatory for every client, confidential or not (see
[ADR-0004](./docs/adr/0004-pkce-required-for-all-clients.md)). A client can also skip putting its
request parameters in the browser at all via `POST /par` (RFC 9126): push them over an
authenticated back channel first and hand the browser only an opaque, single-use `request_uri`.

### Refresh token rotation & reuse detection

Every use of a refresh token issues a new one in the same rotation family and invalidates the old
one. Presenting an already-rotated token means two parties now hold the same token, and the server
responds by revoking the entire family, not just the token that was presented.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/diagrams/refresh-token-rotation-dark.svg">
  <img src="docs/diagrams/refresh-token-rotation-light.svg" alt="Sequence diagram: a legitimate client rotates a refresh token; an attacker replays the old one; the server revokes the whole token family, logging out the legitimate client too">
</picture>

Family revocation runs in an independent transaction (`REQUIRES_NEW`), because otherwise the
rollback triggered by rejecting the attacker's request would also undo the revocation. That bug
was found and fixed during manual end-to-end testing. Details in
[ADR-0005](./docs/adr/0005-transaction-boundaries.md).

### Sender-constrained tokens (DPoP, RFC 9449)

Every other defense here shrinks the window in which a stolen access token is useful. None of them
make it useless, because a bearer token is exactly what its name says. DPoP is different: the
client proves per-request possession of a private key, and the token records that key's
thumbprint.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/diagrams/dpop-dark.svg">
  <img src="docs/diagrams/dpop-light.svg" alt="Sequence diagram: a client proves possession of a private key when requesting a token and again on every resource request; the server checks the proof signature, the key thumbprint, and replay via a jti cache">
</picture>

Enforcement follows the token, not the scheme the caller happens to choose. A DPoP-bound token
presented under a plain `Bearer` header gets refused, otherwise the binding would be opt-out at
the attacker's discretion. Refresh tokens are bound too (RFC 9449 §5), since without that the
scheme is escapable in one step: steal the refresh token, exchange it with no proof, get back an
unbound access token.

### Device Authorization Grant (RFC 8628)

For inputs a browser can't reach: a TV, a CLI, a device with no keyboard.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/diagrams/device-authorization-grant-dark.svg">
  <img src="docs/diagrams/device-authorization-grant-light.svg" alt="Sequence diagram: a device requests a code, shows a short user code, a separate browser completes login and consent, and the device polls the token endpoint until it succeeds">
</picture>

The user code leaves out characters people confuse when copying off a screen (`0`/`O`, `1`/`I`/`L`,
`5`/`S`, `2`/`Z`) and is accepted case-insensitively. `/device_authorization` carries the tightest
rate limit of any endpoint here, since unlike everything else in this server, it's a guessable
secret a human types into a form.

## Security decisions

- **PKCE (S256) is mandatory for every client**, not just public ones (see [ADR-0004](./docs/adr/0004-pkce-required-for-all-clients.md)).
- **Redirect URI**: exact string-to-string match, no normalization or wildcards. Defense against open redirect.
- **Authorization code**: hashed in the database (SHA-256), single-use via an atomic `UPDATE ... WHERE used = false RETURNING *`, 60s TTL.
- **Refresh tokens are opaque random strings, not JWTs** — a 256-bit token hashed (HMAC-SHA256) in Postgres, deliberately not self-verifying, since reuse detection needs the rotation chain in the database anyway (see [ADR-0002](./docs/adr/0002-opaque-refresh-tokens-vs-jwt.md)). Every use rotates the token; using an already-rotated one revokes the entire family (`family_id`) and emits `ReuseDetected`.
- **Access tokens are JWTs, and live 10 minutes.** Revocation before that is a `jti` blacklist in Valkey with a TTL equal to the token's remaining lifetime.
- **Zero-downtime key rotation**: a new ACTIVE key signs; the old key goes RETIRING (still in JWKS, verification-only) for an overlap window, then RETIRED.
- **CORS scoped per client's registered redirect_uri**, not `*`, for `/token`/`/userinfo`. The admin console origin (`/admin/**`) is configured separately, since it isn't a client of anyone else's; it's a client of this server.
- **Argon2id** for password/client_secret hashing (the one place Spring Security does more than CSRF/session handling). The hash is always computed, even for a nonexistent user or client, since otherwise the response-time difference alone becomes an enumeration oracle.
- **DPoP (RFC 9449)**: a client can bind its tokens to a key it holds, and resource endpoints refuse a bound token from anyone who can't prove possession. Bearer tokens still work; DPoP is opt-in per request. See the [diagram above](#sender-constrained-tokens-dpop-rfc-9449).
- **Pushed Authorization Requests (RFC 9126)**: a client can push its `/authorize` parameters over an authenticated back channel and hand the browser only an opaque `request_uri`, validated by the same chain `/authorize` uses.
- **`/admin/**` requires an access token with the `admin` scope and a user holding the ADMIN
  role.** Two independent checks, because scope is delegation (this client may act for me) and
  role is authority (I am an administrator); either one alone is an escalation path. There's no
  shared admin secret, since the admin console signs in through `/authorize` like any other
  client, and roles are read from the database per request, so revoking admin rights takes effect
  immediately instead of when the last token happens to expire.
- **`typ: at+jwt`** (RFC 9068) on access tokens, verified at resource endpoints. Without it, an ID token and an access token are indistinguishable: same `iss`, `aud`, signing key.
- **Revocation and introspection only for a client's own tokens** (RFC 7009 §2.1, RFC 7662 §4), otherwise any registered client could destroy another client's token family or learn another user's `sub`.
- **Transaction boundaries are written down, not defaulted** — [ADR-0005](./docs/adr/0005-transaction-boundaries.md). A write that's a side effect of rejecting a request (reuse-detection audit, authorization-code consumption, family revocation) runs in an independent transaction, or the rollback undoes it at the exact moment it was supposed to take effect.

## Threat model summary

Full STRIDE analysis (assets, every threat/control pair, accepted risks) is in
[`docs/threat-model.md`](./docs/threat-model.md). The headline control per category:

| STRIDE category | Headline control |
|---|---|
| Spoofing | PKCE mandatory for all clients; a password/secret hash is computed even for a nonexistent user/client, so response time can't be used to enumerate accounts |
| Tampering | Redirect URI is an exact string match (no open redirect); every consent-screen value goes through HTML-escaping under a `default-src 'none'` CSP |
| Repudiation | Every security event has three independent consumers — the audit table, a dedicated logger, and metrics — plus an `X-Correlation-Id` tying one flow together across requests |
| Information disclosure | Nothing is stored in directly usable form: SHA-256 codes, HMAC-with-pepper refresh tokens, Argon2id passwords, AES-256-GCM private keys |
| Denial of service | Distributed rate limiting (Valkey/bucket4j) survives multiple replicas; lockout counters are incremented and expired atomically so a crash can't leave a permanent lock |
| Elevation of privilege | Refresh rotation + reuse detection revokes a whole token family on replay; scope can only narrow on refresh, never widen |

Accepted risks, documented in full in the threat model: a public client's identity (`client_id`)
isn't a secret by definition, so PKCE is the actual defense; the audit log isn't tamper-resistant
against someone who already has database access, which is why it should ship to an external SIEM
in production; and the key-encrypting key sits in an environment variable rather than an HSM/KMS.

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

## The frontend apps

Both are OAuth clients of this server, and neither has any privileged access of its own. The only
difference between them is `client_id` and requested `scope`.

| | [`console`](./frontend/apps/console) | [`demo-client`](./frontend/apps/demo-client) |
|---|---|---|
| What it is | Admin panel | "Acme Notes" — a fictional third-party app |
| Port | `:5173` | `:5174` |
| `client_id` | `console-client` | `demo-client` |
| Scope requested | `openid profile admin` | `openid profile email` |
| Sign-in | `admin` / `admin1234` | `demo` / `demo1234` |
| What it shows | Dashboard (clients, audit log, live SSE events), JWT Inspector, signing-key rotation timeline | The full flow end-to-end, plus a "simulate token theft" button that replays an already-rotated refresh token |

The console is the more interesting one precisely because it has no special access path: it
completes the same `/authorize → /login → /consent → /token` handshake as Acme Notes, and
`/admin/**` then checks that the resulting token carries the `admin` scope and that its subject
holds the ADMIN role in the database (see [Security decisions](#security-decisions)). Nothing in
the console's bundle can leak an admin secret, because there isn't one.

Both apps pull PKCE/token-handling code from `frontend/packages/shared` instead of each keeping
its own copy of the security-relevant half of the flow. Neither verifies the ID token's signature
client-side — consistent with OIDC Core §3.1.3.7, since it arrives directly from the token
endpoint over TLS and the channel is already trusted — but both check its claims (`iss`, `aud`,
`exp`, `nonce`). Access tokens live in `sessionStorage`, tab-scoped and cleared on tab close, still
readable via XSS. The production answer is a BFF with an `httpOnly` cookie. That's a documented
trade-off for a demo, not an oversight.

## Observability

`/actuator/prometheus` exposes metrics; a ready-made dashboard is in
[`infra/grafana/oauth-server-dashboard.json`](./infra/grafana/oauth-server-dashboard.json). Two
panels worth watching:

- **`oauth_reuse_detected_total`** fires only when a rotated refresh token gets used again, i.e.
  when two parties are holding the same token. Any non-zero reading is worth looking into.
- **`oauth_keys_rotated_total`** is the opposite case: the alarming signal is the absence of
  growth. A flat line for over a month means key rotation quietly stopped working, and that's a
  failure that otherwise only surfaces once every key has expired.

## Running locally

Requirements: Docker. (To build without Docker: Java 21+, Node 20.19+/22+, Maven via `./mvnw`.)

### Everything in one command

```bash
cd infra && docker compose up -d
```

Brings up Postgres, Valkey, and the server itself (`demo` profile), with healthchecks and correct
startup ordering. Server on `:8080`, migrates the database, generates the first signing key, and
seeds demo data: users `demo`/`demo1234` and `admin`/`admin1234` (ADMIN role), clients
`demo-client` (public + PKCE), `console-client` (the admin console itself), `service-client`
(client_credentials).

> **Upgrading from an earlier checkout?** If you already have a Postgres volume from before a
> migration file's comments changed, Flyway will refuse to start with a checksum mismatch.
> `docker compose down -v` once to drop the `oauth-postgres-data` volume, then bring the stack
> back up.

### Frontend

```bash
cd frontend && npm install
npm run dev:console                                           # :5173 — admin panel
npm run dev:demo                                              # :5174 — "Acme Notes"
```

The console has no configured secret. It signs in through the authorization server it
administers, as `console-client`, and sends the resulting access token. Log in as
`admin`/`admin1234`.

### Backend without Docker

```bash
./mvnw -DskipTests install
SPRING_PROFILES_ACTIVE=demo java -jar backend/auth-app/target/auth-server.jar
```

Outside the `demo` profile, the server refuses to start if the secrets still have their default
repository values — see `SecretsGuard`.

Then open `http://localhost:5174`, log in as `demo`/`demo1234`, approve consent. The admin panel
at `http://localhost:5173` asks you to sign in (`admin`/`admin1234`) and then shows live events
(try the "Simulate token theft" button in Acme Notes), and `/keys` shows the key-rotation
timeline.

### Worth a look

- `http://localhost:8080/swagger-ui.html` — interactive API docs
- `http://localhost:8080/actuator/prometheus` — metrics (dashboard in `infra/grafana/`)
- `http://localhost:8080/.well-known/openid-configuration` — discovery document

## Tests

```bash
./mvnw verify                    # unit (Surefire) + integration against a live Postgres/Valkey (Failsafe)
cd frontend && npm run test      # vitest: decodeJwt, PKCE
k6 run perf/token-throughput.js  # load test — see Performance testing below
```

245 tests: 192 unit, 53 integration against a live Postgres/Valkey. Among other things, the
integration tests cover an authorization-code race condition (20 concurrent threads, exactly one
success), proof that the `SELECT ... FOR UPDATE` lock actually holds for the duration of the
caller's transaction, that writes marked as durable survive the rollback that triggered them
(ADR-0005), that an ordinary user with an admin-scoped token gets refused `/admin/**` just as an
administrator with a token that lacks the scope does (`AdminAccessIT`), and that CSRF doesn't
block the `POST /userinfo` endpoint required by OIDC Core §5.3.1. One of them drives the whole
application over real HTTP through the actual Spring Security filter chain rather than calling a
controller method directly, which is what caught percent-encoded paths slipping past the admin
access filter and rate limiting.

CI (`.github/workflows/ci.yml`) runs the same backend suite plus a Docker build (catches a broken
`Dockerfile` before it ships), and lints, typechecks, builds, and tests each frontend app in its
own matrix job.

## Performance testing

```bash
cd infra && docker compose up -d && cd ..
k6 run perf/token-throughput.js
```

`client_credentials` isolates the hot cryptographic path (client authentication, signing-key
resolution, JWT signing) without the noise of a browser session. Argon2id (m=16 MiB, t=2)
dominates the time budget on purpose, so these numbers mostly reflect the cost of client
authentication rather than the signature itself. Full methodology note in
[`perf/README.md`](./perf/README.md): this runs on a developer laptop against a containerized
database on the same host, which measures the laptop, not a server. The value here is relative,
before and after a change, not a number to publish as throughput.

## What's intentionally missing (portfolio scope, not an oversight)

- **OpenID Foundation Conformance Suite** — configuration and known deviations are described
  in [`docs/conformance/`](./docs/conformance/), but the run itself hasn't happened yet. Needs a
  publicly reachable issuer.
- **Live deployment** — the project is containerized and starts with one command, so deploying to
  Fly.io/Railway is unblocked, just not done in this iteration.

## What I'd do differently in production

- HSM/KMS instead of an env-var encryption key to protect the private signing keys stored in the database.
- A formal pentest before any production deployment.
