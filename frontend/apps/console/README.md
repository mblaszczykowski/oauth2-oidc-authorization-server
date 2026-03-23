# MyAuth Console — admin panel

An operator tool for the authorization server, and an OAuth client of it. It logs in through the
same `/authorize` endpoint it administers (Authorization Code Flow + PKCE, public client, no
`client_secret`), then calls `/admin/**` with `Authorization: Bearer <access_token>`.

There's no shared admin API key: the server checks the `admin` scope on the token and the ADMIN
role on its subject, so access ties back to a person who can be revoked, not to a string compiled
into the bundle.

## Views

- **Dashboard** (`/dashboard`) — registered clients, the persistent audit log, and a live security
  event stream over SSE. Click "Simulate token theft" in Acme Notes (`:5174`) and watch for
  `REUSE_DETECTED`.
- **JWT Inspector** (`/inspector`) — decodes any JWT and describes its claims. It decodes; it does
  not verify the signature, and says so on screen.
- **Signing Keys** (`/keys`) — visualizes zero-downtime key rotation: which key is `ACTIVE` (signs
  new tokens), which is `RETIRING` (still verifies, no longer signs), and which is `RETIRED`
  (removed from the JWKS).

## Running it

```bash
cd frontend && npm install
npm run dev:console       # http://localhost:5173
```

Sign in with the seeded admin account (`admin` / `admin1234`). The port has to be `5173` — that's
the exact `redirect_uri` registered for `console-client`, and the server does a string-to-string
match with no normalization.

## Configuration

| Variable | Default |
|---|---|
| `VITE_AUTH_SERVER` | `http://localhost:8080` |
| `VITE_CONSOLE_CLIENT_ID` | `console-client` |
| `VITE_CONSOLE_REDIRECT_URI` | `http://localhost:5173/callback` |

## Endpoints called

`GET /authorize` · `POST /token` (authorization_code and refresh_token) · `POST /token/revoke` ·
`GET /admin/clients` · `GET /admin/audit` · `GET /admin/events` (SSE) · `GET /admin/signing-keys`

## Session handling

The access token lives 10 minutes and sits in `sessionStorage` (tab-scoped, cleared on close,
the same trade-off documented in the demo client's README). It's renewed a minute before expiry
and again on any `401`, using the refresh token with rotation. If the refresh gets refused, the
console drops the session and goes back to the sign-in screen instead of leaving panels failing
silently.

`GET /admin/events` is the one exception to using an `Authorization` header: `EventSource` can't
set headers, so the token travels as `?access_token=`. The stream gets rebuilt with the new token
whenever a refresh happens, otherwise the browser's native retry would keep reconnecting with a
token the server has already stopped accepting.
