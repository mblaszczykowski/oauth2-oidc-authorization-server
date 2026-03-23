# Acme Notes — demo client

A fictitious third-party app integrating with the authorization server as a public client: no
`client_secret` in the code, PKCE (S256) as the only defense against authorization code
interception.

Demonstrates the full flow: `/authorize` → login → consent → code exchange → `/userinfo` →
refresh token rotation → simulated token theft (reusing an already-rotated refresh token to watch
server-side reuse detection kick in).

## Running it

```bash
cd frontend && npm install
npm run dev:demo          # http://localhost:5174
```

The port has to be `5174` — that's the exact `redirect_uri` registered for `demo-client`, and the
server does a string-to-string match with no normalization.

## Configuration

| Variable | Default |
|---|---|
| `VITE_AUTH_SERVER` | `http://localhost:8080` |
| `VITE_CLIENT_ID` | `demo-client` |
| `VITE_REDIRECT_URI` | `http://localhost:5174/callback` |

## Endpoints called

`GET /authorize` · `POST /token` (authorization_code and refresh_token) · `GET /userinfo` ·
`POST /token/revoke`

## What this client deliberately doesn't do

It doesn't verify the ID Token's signature. That's consistent with OIDC Core §3.1.3.7: the token
arrives directly from the token endpoint over TLS, so the channel is already trusted. The claims
(`iss`, `aud`, `exp`, `nonce`) are still checked — see `validateIdToken` in
`packages/shared/src/oauth.ts`, shared between this app and the admin console.

Tokens live in `sessionStorage`: tab-scoped, cleared on close, no persistence across tabs. Still
readable via XSS. The real answer in production is a BFF with an `httpOnly` cookie, or in-memory
tokens with silent refresh — out of scope for this demo.
