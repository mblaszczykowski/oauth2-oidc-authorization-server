# OAuth 2.1 / OpenID Connect Authorization Server

An authorization server built from scratch.

## Features

- **Authorization Code Flow + PKCE**
- **Client Credentials** grant for service-to-service auth
- **Refresh Token Rotation** with reuse detection — replaying a rotated token revokes its whole family
- **Device Authorization Grant** — for browserless clients like TVs and CLIs (RFC 8628)
- **JWKS with zero-downtime key rotation** — ACTIVE → RETIRING → RETIRED
- **OIDC Core** — ID Token, `/userinfo`, discovery document
- **Role-gated admin panel** with a live security-event stream over SSE

## Stack

| Layer | Technology |
|---|---|
| Backend | Java 21, Spring Boot 4.1 (Spring Security used only for password hashing/CSRF), Maven multi-module |
| JWT | Nimbus JOSE+JWT (RS256) |
| Database | PostgreSQL 17 (Flyway) |
| Cache/sessions | Valkey 8 (Redis-compatible, BSD license) |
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
├── auth-flows           # grant types, the /authorize pipeline, and OIDC Core — all framework-free
├── auth-persistence       # the only module that knows about Postgres/Valkey (adapters for auth-core ports)
├── auth-web                # REST controllers (protocol + admin API), Spring Security (CSRF/CORS), rate limiting, SSE
└── auth-app                 # wires everything together: main class, application.yml, wiring, demo seed data

frontend/apps/
├── console             # admin panel (dashboard + live SSE events) + JWT Inspector — itself an OAuth client
└── demo-client          # "Acme Notes" — a fictional public client (SPA + PKCE), an integration example
```

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/diagrams/module-graph-dark.svg">
  <img src="docs/diagrams/module-graph-light.svg" alt="Maven module dependency graph: auth-app wires auth-web and auth-persistence, which in turn depend on the framework-free auth-flows and auth-jwt, all resting on auth-core">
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
`5`/`S`, `2`/`Z`) and is accepted case-insensitively. `/device_authorization` carries the tightest
rate limit of any endpoint here, since unlike everything else in this server, it's a guessable
secret a human types into a form.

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

213 tests: 169 unit, 44 integration against a live Postgres/Valkey.

## Performance testing

```bash
cd infra && docker compose up -d && cd ..
k6 run perf/token-throughput.js
```
