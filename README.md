# OAuth 2.0 / OpenID Connect Authorization Server

A portfolio authorization server built from scratch in Java, with an admin console and an example public OAuth client. It implements the flows listed below; it does not claim OpenID certification. See the [review and fixes](docs/review/README.md) for verified changes and the remaining product boundaries.

## Features

- **Authorization Code Flow + PKCE**
- **Client Credentials** grant for service-to-service auth
- **Refresh Token Rotation** with reuse detection — replaying a rotated token revokes its whole family
- **Device Authorization Grant** — for browserless clients like TVs and CLIs (RFC 8628)
- **JWKS with overlapping key rotation** — ACTIVE → RETIRING → RETIRED
- **OIDC** — ID Token, `/userinfo`, discovery document, GET/POST authorization requests and explicit prompt handling
- **Role-gated admin panel** with a live security-event stream over SSE

## Stack

| Layer | Technology |
|---|---|
| Backend | Java 21, Spring Boot 4.1 (Spring Security used only for password hashing/CSRF), Maven multi-module |
| JWT | Nimbus JOSE+JWT (RS256) |
| Database | PostgreSQL 17 (Flyway) |
| Cache/sessions | Valkey 8 (Redis-compatible, BSD license) |
| Frontend | React 19 + TypeScript 6 + Vite + Tailwind CSS |
| Tests | JUnit Jupiter, Mockito, AssertJ, Testcontainers (live Postgres + Valkey) |

## Architecture

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/diagrams/architecture-dark.svg">
  <img src="docs/diagrams/architecture-light.svg" alt="System architecture: the demo-client and console SPAs both speak Authorization Code + PKCE to the authorization server, which is backed by Postgres and Valkey and exposes metrics to Prometheus/Grafana">
</picture>

```
backend/
├── auth-core          # domain models + repository ports — ZERO framework dependencies
├── auth-jwt            # JWT signing/verification, JWKS, key rotation (Nimbus)
├── auth-flows           # grant types, the /authorize pipeline, OIDC — domain services with Spring transaction annotations
├── auth-persistence       # the only module that knows about Postgres/Valkey (adapters for auth-core ports)
├── auth-web                # REST controllers (protocol + admin API), Spring Security (CSRF/CORS), rate limiting, SSE
└── auth-app                 # wires everything together: main class, application.yml, wiring, demo seed data

frontend/apps/
├── console             # admin panel (dashboard + live SSE events) + JWT Inspector — itself an OAuth client
└── demo-client          # "Acme Notes" — a fictional public client (SPA + PKCE), an integration example
```

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/diagrams/module-graph-dark.svg">
  <img src="docs/diagrams/module-graph-light.svg" alt="Maven module dependency graph: auth-app wires auth-web and auth-persistence, which in turn depend on auth-flows and auth-jwt, all resting on auth-core">
</picture>

## How the protocol flows work

### Authorization Code + PKCE

The core flow. Every browser-based client goes through exactly this, including the admin console
signing into itself; only the `client_id` and `scope` differ.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/diagrams/authorization-code-pkce-dark.svg">
  <img src="docs/diagrams/authorization-code-pkce-light.svg" alt="Sequence diagram of the Authorization Code + PKCE flow: authorize, login, consent, redirect back with a code, token exchange, then /userinfo">
</picture>

PKCE (S256) is mandatory for every client, confidential or not.

### Refresh token rotation & reuse detection

Every use of a refresh token issues a new one in the same rotation family and invalidates the old
one. Presenting an already-rotated token means two parties now hold the same token, and the server
responds by revoking the entire family, not just the token that was presented.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/diagrams/refresh-token-rotation-dark.svg">
  <img src="docs/diagrams/refresh-token-rotation-light.svg" alt="Sequence diagram: a legitimate client rotates a refresh token; an attacker replays the old one; the server revokes the whole token family, logging out the legitimate client too">
</picture>

### Device Authorization Grant (RFC 8628)

For inputs a browser can't reach: a TV, a CLI, a device with no keyboard.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/diagrams/device-authorization-grant-dark.svg">
  <img src="docs/diagrams/device-authorization-grant-light.svg" alt="Sequence diagram: a device requests a code, shows a short user code, a separate browser completes login and consent, and the device polls the token endpoint until it succeeds">
</picture>

The user code leaves out characters people confuse when copying off a screen (`0`/`O`, `1`/`I`/`L`,
`5`/`S`, `2`/`Z`) and is accepted case-insensitively. Human verification and device-code creation are rate limited separately from polling. Polling follows the published interval; each `slow_down` increases the required interval by five seconds. Verification decisions and consumption are atomic in Valkey.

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

## Observability

The loopback management listener on `http://localhost:8081/actuator/prometheus` exposes metrics; a ready-made dashboard is in
[`infra/grafana/oauth-server-dashboard.json`](./infra/grafana/oauth-server-dashboard.json). Two
panels worth watching:

- **`oauth_reuse_detected_total`** fires only when a rotated refresh token gets used again, i.e.
  when two parties are holding the same token. Any non-zero reading is worth looking into.
- **`oauth_keys_rotated_total`** is the opposite case: the alarming signal is the absence of
  growth. Check the expected monthly schedule before investigating a flat line. Retiring keys stop being accepted at their configured deadline even if scheduled status cleanup is delayed.

## Running locally

Requirements: Docker for PostgreSQL/Valkey and integration tests. Build tools: **JDK 21** and **Node 22.12+** (CI uses Node 22); Maven is supplied by `./mvnw`. Newer JDK releases are not the supported formatter toolchain.

### Backend stack in one command

```bash
cd infra && docker compose up -d
```

Brings up Postgres, Valkey, and the server itself (`demo` profile), with healthchecks and correct
startup ordering. Published ports bind to `127.0.0.1`: application `:8080`, management `:8081`, PostgreSQL `:55432` and Valkey `:56379`. Valkey uses a named volume with AOF persistence for session and revocation state. `docker compose down -v` deliberately removes both databases and their security state. The server migrates the database, generates the first signing key, and
seeds demo data: users `demo`/`demo1234` and `admin`/`admin1234` (ADMIN role), clients
`demo-client` (public + PKCE), `console-client` (the admin console itself), `service-client`
(client_credentials).

### Frontend

```bash
cd frontend && npm ci
npm run dev:console                                           # :5173 — admin panel
npm run dev:demo                                              # :5174 — "Acme Notes"
```

The console has no configured secret. It signs in through the authorization server it
administers, as `console-client`, and sends the resulting access token. Log in as
`admin`/`admin1234`.

### Backend without Docker

```bash
docker compose -f infra/docker-compose.yml up -d postgres valkey
./mvnw -DskipTests package
SPRING_PROFILES_ACTIVE=demo DEMO_DATA_ENABLED=true java -jar backend/auth-app/target/auth-server.jar
```

Outside the `demo` profile, the server refuses to start if the secrets still have their default
repository values — see `SecretsGuard`. Generate two separate 32-byte Base64 secrets for `REFRESH_TOKEN_PEPPER` and `SIGNING_KEY_ENCRYPTION_SECRET`. HTTPS is required for non-loopback issuer and browser callback URLs. The included Compose file is a local demo configuration, not a public deployment manifest.

Then open `http://localhost:5174`, log in as `demo`/`demo1234`, approve consent. The admin panel
at `http://localhost:5173` asks you to sign in (`admin`/`admin1234`) and then shows live events
(try the "Simulate token theft" button in Acme Notes), and `/keys` shows the key-rotation
timeline.

### Worth a look

- `http://localhost:8080/swagger-ui.html` — interactive API docs
- `http://localhost:8081/actuator/prometheus` — loopback-only metrics (dashboard in `infra/grafana/`)
- `http://localhost:8080/.well-known/openid-configuration` — discovery document

## Tests

```bash
./mvnw fmt:check verify          # JDK 21; unit + live PostgreSQL/Valkey integration tests
cd frontend
npm ci
npm run lint
npm run build
npm test                        # all apps and shared OAuth/session/SSE regression tests
npm audit --audit-level=moderate
# With the demo backend running on localhost:8080:
npx playwright install chromium
npm run test:e2e
```

The suite covers protocol validation, key rotation, browser binding, transaction rollback, family-wide revocation, Redis state transitions, frontend session races and runtime response validation. Current verification results are recorded in [docs/review/README.md](docs/review/README.md). CI runs the root frontend commands so the shared workspace is checked as well, then exercises real consent, remembered consent, authenticated admin streaming and public-client logout with Chromium.

## Performance testing

```bash
OAUTH_RATE_LIMIT_CAPACITY_MULTIPLIER=1000 docker compose -f infra/docker-compose.yml up -d
k6 run perf/token-throughput.js
# Restore normal limits after the isolated local benchmark:
docker compose -f infra/docker-compose.yml up -d
```


## Session and deployment boundaries

Authorization sessions are bound to a separate HttpOnly browser cookie, rotate after login and are consumed once when consent is decided. Public clients can revoke their own tokens. Logout clears local state immediately; token revocation is confirmed separately. The server currently prompts for authentication on every authorization request and returns login_required for prompt=none; provider-wide logout is not implemented.

The admin stream uses fetch streaming with an Authorization header. Each connection has a bounded lifetime, and its token and current ADMIN role are checked again before events and heartbeats. Live delivery is best effort; PostgreSQL is the audit history.

Access tokens currently use the client ID as their audience. Adding independent resource servers requires a resource-audience model and audience checks at those APIs. MFA, account recovery, RP-initiated logout, dynamic registration, DPoP and key-encryption-key versioning are outside the implemented portfolio scope. Signing keys remain encrypted with AES-256-GCM; replacing the encryption key requires a planned re-encryption procedure.

For a public deployment, supply distinct secrets, terminate HTTPS at a trusted proxy, restrict the management listener and database/cache network access, provide backups and verify recovery. The in-memory HTTP limiter is per instance; shared gateway limits are needed when running several replicas.

## Current interface

Screenshots and capture details are maintained in [docs/screenshots/README.md](docs/screenshots/README.md). Architecture and protocol diagrams above are generated from the current Mermaid sources.

![Current admin dashboard](docs/screenshots/console-dashboard.png)

![Current demo client](docs/screenshots/demo-client.png)

Authorization codes are consumed on an exchange attempt even if a later validation or signing step fails. Start a new authorization after such a failure; retrying a consumed code is rejected. Refresh rotation and complete OIDC response preparation share a transaction, so an internal signing failure preserves the previous refresh token.
