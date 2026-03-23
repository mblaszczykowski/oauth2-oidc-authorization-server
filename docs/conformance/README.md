# OpenID Foundation Conformance Suite

Configuration for running the official conformance test suite against this instance.

## Which profile

`oidcc-basic-certification-test-plan`, the Basic OP profile: Authorization Code Flow,
`response_type=code`, `client_secret_basic`. That's exactly what this server implements.

Not run, because the server doesn't support these and doesn't pretend to: `implicit`, `hybrid`,
`form_post`, Dynamic Registration, `request_uri`.

## Prerequisite: a public issuer

The suite is a hosted service, so it needs to reach the server from outside. Locally:

```bash
ngrok http 8080
# set OAUTH_ISSUER to the public URL, otherwise discovery returns localhost addresses
OAUTH_ISSUER=https://<id>.ngrok.app docker compose -f infra/docker-compose.yml up -d
```

`OAUTH_ISSUER` has to be correct before startup — the discovery document builds every endpoint URL
from it, and the suite checks that `issuer` matches exactly what it asked for.

## Registering test clients

The suite needs two clients. Register them via the Admin API (needs `ADMIN_API_KEY`):

```bash
curl -X POST "$ISSUER/admin/clients" \
  -H "X-Admin-Api-Key: $ADMIN_API_KEY" \
  -H 'Content-Type: application/json' \
  -d @client-1.json
```

The returned `clientSecret` only appears once, and it goes into the test plan configuration.

## Known deviations (read before running)

1. PKCE is required for all clients (ADR-0004), including confidential ones. Basic OP doesn't
   assume this, so a test case that skips `code_challenge` will get `invalid_request` back. That's
   a deliberate tightening beyond the profile, not a compliance gap, but it'll show up as a
   failure in the report and needs to be called out as one.
2. `scope` is required. RFC 6749 §3.3 lets a server apply a default scope; this one rejects an
   empty request instead of silently granting one.
3. No Dynamic Client Registration. Clients go through the Admin API.

## Recording results

Save a run's results under `results/`, along with the suite's version and the date. A report that
shows passing tests and explains the deviations is worth more than a page of green checkmarks —
it shows you understand where and why the implementation departs from the profile.
