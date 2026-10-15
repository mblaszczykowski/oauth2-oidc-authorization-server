# Performance tests

## Running

```bash
OAUTH_RATE_LIMIT_CAPACITY_MULTIPLIER=1000 docker compose -f infra/docker-compose.yml up -d
k6 run perf/token-throughput.js
```

Needs the `demo` profile on the server side (it seeds `service-client`/`service-secret`).

## What's measured, and why this specifically

`client_credentials` isolates the hot cryptographic path — client authentication, signing-key
resolution, JWT signing — without the noise of a browser session or refresh token rotation.

Argon2id dominates the time budget here, and that's not something to fix: the parameters (m=16
MiB, t=2) are chosen on purpose. It does mean the numbers from this test mostly reflect the cost of
client authentication rather than the JWT signature itself, so read them with that in mind.

Before the signing-key-material cache existed, the second-biggest cost was
`resolveActiveSigningKey()`: a database read, an AES-GCM decryption, and a
`KeyFactory.generatePrivate()` call on every single token issuance. Running this test before and
after that change is the simplest way to see the difference it made.

## An honest methodological note

This runs on a developer laptop, with the database in a container on the same host. That measures
the laptop, not a server. Publishing these numbers as "system performance" would be misleading.
What matters here is the relative comparison — the same scenario, before and after a change — not
an absolute number.


The multiplier is for an isolated local benchmark only. Default endpoint limits intentionally make the original unlimited-loop test receive 429 responses. Restore normal limits when finished:

```bash
docker compose -f infra/docker-compose.yml up -d
```

The script uses `client_secret_basic`, matching the seeded service client's registration. Thresholds cover both HTTP failures and semantic checks, so an invalid token response cannot produce a passing run. Configure `BASE_URL`, `CLIENT_ID` and `CLIENT_SECRET` through k6 environment variables when using a separate test instance.

This scenario does not measure authorization-code, refresh-rotation, device or multi-instance throughput. No benchmark results are claimed until a run is recorded with hardware, version, duration and load parameters. Metrics for the bundled environment are at `http://localhost:8081/actuator/prometheus`; management is separate from the application port.
