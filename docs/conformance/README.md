# OpenID Foundation Conformance Suite

Configuration for running the official conformance test suite against this instance.

## Which profile

`oidcc-basic-certification-test-plan` — the **Basic OP** profile: Authorization Code Flow,
`response_type=code`, `client_secret_basic`. This is exactly what this server implements.

Profiles deliberately NOT run, because the server doesn't support them and doesn't pretend to:
`implicit`, `hybrid`, `form_post`, Dynamic Registration, `request_uri`.

## Prerequisite: a public issuer

The conformance suite is a hosted service — it needs to reach the server. Locally:

```bash
ngrok http 8080
# set OAUTH_ISSUER to the public URL, otherwise discovery returns localhost addresses
OAUTH_ISSUER=https://<id>.ngrok.app docker compose -f infra/docker-compose.yml up -d
```

`OAUTH_ISSUER` must be correct **before** startup: the discovery document builds every
endpoint URL from it, and the suite checks that `issuer` exactly matches what it asked for.

## Registering test clients

The suite requires two clients. Register them via the Admin API (needs `ADMIN_API_KEY`):

```bash
curl -X POST "$ISSUER/admin/clients" \
  -H "X-Admin-Api-Key: $ADMIN_API_KEY" \
  -H 'Content-Type: application/json' \
  -d @client-1.json
```

The returned `clientSecret` appears **only once** — it goes into the test plan configuration.

## Known deviations (read before running)

For the sake of interpreting the results honestly:

1. **PKCE is required for ALL clients** (ADR-0004), including confidential ones. Basic OP
   doesn't assume this, so test cases that send a request without `code_challenge` will get
   `invalid_request`. This is a deliberate tightening beyond the profile's requirements, not a
   compliance gap — but it will show up as a failure in the report and needs to be called out.
2. **`scope` is required.** RFC 6749 §3.3 lets a server apply a default scope; we reject an
   empty request instead of silently granting an empty scope.
3. **No Dynamic Client Registration** — clients are registered via the Admin API.

## Recording results

A run's results should be saved under `results/` along with the suite's version and the date.
A report that shows passing tests **and explained deviations** is worth more than green
checkmarks alone — it shows the author understands where and why the implementation departs
from the profile.
