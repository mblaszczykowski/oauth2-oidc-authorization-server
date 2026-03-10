# Performance tests

## Running

```bash
cd infra && docker compose up -d && cd ..
k6 run perf/token-throughput.js
```

Requires the `demo` profile on the server side (seeds `service-client`/`service-secret`).

## What's measured, and why this specifically

`client_credentials` isolates the hot cryptographic path — client authentication, signing-key
resolution, and JWT signing — without the noise of a browser session or refresh token rotation.

**Argon2id dominates the time budget.** This isn't a problem to fix: the parameters
(m=16 MiB, t=2) are deliberate. It does mean, though, that the numbers from this test mostly
speak to the cost of client authentication, not the cost of the JWT signature itself — read
them with that in mind.

The second-biggest cost, before the signing-key-material cache was introduced, was
`resolveActiveSigningKey()`: a database read + AES-GCM decryption + `KeyFactory.generatePrivate()`
on **every single** token issuance. Running this same test before and after that change is the
simplest way to show it.

## An honest methodological note

Running this on a developer laptop, with the database in a container on the same host,
measures that laptop's capabilities — not a server's. Publishing numbers like this as "system
performance" would be misleading. The value here is **relative**: the same scenario, before
and after a change.
