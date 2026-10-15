# OpenID Foundation Conformance Suite

Configuration for running the official conformance test suite against this instance.

## Which profile

`oidcc-basic-certification-test-plan`, the Basic OP profile: Authorization Code Flow,
`response_type=code`, `client_secret_basic`. This exercises the implemented code flow; the repository does not contain a completed certification result.

Not run, because the server doesn't support these and doesn't pretend to: `implicit`, `hybrid`,
`form_post`, Dynamic Registration, `request_uri`.

## Prerequisite: a public issuer

A hosted suite needs a dedicated, reachable HTTPS test issuer. Configure separate secrets and test accounts before making an instance reachable; the bundled Compose configuration contains known local demo credentials. A tunnel provides reachability, not production configuration:

```bash
ngrok http 8080
# set OAUTH_ISSUER to the public URL, otherwise discovery returns localhost addresses
OAUTH_ISSUER=https://<id>.ngrok.app docker compose -f infra/docker-compose.yml up -d
```

`OAUTH_ISSUER` has to be correct before startup — the discovery document builds every endpoint URL
from it, and the suite checks that `issuer` matches exactly what it asked for.

## Registering test clients

The suite needs two confidential clients. Sign in through the admin console as an ADMIN user and obtain an access token with the `admin` scope using that authorized client. Set it as `ADMIN_ACCESS_TOKEN` in the shell used for registration. There is no admin API key. Run these commands from `docs/conformance`:

```bash
curl -X POST "$ISSUER/admin/clients" \
  -H "Authorization: Bearer $ADMIN_ACCESS_TOKEN" \
  -H 'Content-Type: application/json' \
  -d @client-1.json
```

Register `client-2.json` in the same way. Keep the returned `clientId` and one-time `clientSecret` for each registration in the test plan configuration. Replace the example callback URLs with those assigned by your actual suite run. Do not commit credentials or unredacted token responses.

## Known deviations (read before running)

1. PKCE is required for all clients, including confidential ones. Basic OP doesn't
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
