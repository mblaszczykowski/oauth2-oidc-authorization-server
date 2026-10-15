# Acme Notes — educational OAuth client

A fictitious public client demonstrating `/authorize` → login → consent → PKCE code exchange → `/userinfo` → refresh token rotation. Its explicit security demonstration controls exercise the server's reuse detection; this is not a production notes application.

```sh
cd frontend
npm ci
npm run dev:demo
```

Open http://localhost:5174. Vite uses a strict port because the registered redirect URI is exactly `http://localhost:5174/callback`.

Copy `frontend/.env.example` to `frontend/.env` to configure both apps. Vite loads that shared file; restart dev/rebuild after changing values. Never place secrets in `VITE_*` variables, which are public build-time settings.

| Variable | Default |
|---|---|
| `VITE_AUTH_SERVER` | `http://localhost:8080` |
| `VITE_CLIENT_ID` | `demo-client` |
| `VITE_REDIRECT_URI` | `http://localhost:5174/callback` |

HTTPS is required outside loopback. Redirect URIs must match server registration exactly.

## Authentication boundaries

The shared client validates token response fields, ID Token issuer/audience/subject/issued-at/expiration/nonce, refresh identity continuity and the UserInfo subject. Authorization handshakes are atomic, expire after ten minutes and are consumed once. Login errors and logout outcomes remain visible on the signed-out screen.

ID Tokens arrive directly from the trusted HTTPS token endpoint. Following [OIDC Core §3.1.3.7](https://openid.net/specs/openid-connect-core-1_0.html#IDTokenValidation), this demo uses TLS server validation in place of independently verifying their signature. Local HTTP is a development-only loopback exception. The JWT inspector is a decoder and does not establish token validity.

Tokens live in `sessionStorage`: tab-scoped and JavaScript-readable. Production clients should choose an appropriate BFF/HttpOnly-cookie or memory-based architecture and frontend hosting security headers. No client secret is embedded in the app.

Refresh is manual to make the lifecycle observable. A rejected session can be signed into again. Logout immediately removes local credentials, ignores any older pending refresh response, then attempts token revocation with a timeout and reports failures honestly. The server prompts for authentication on every authorization request; token revocation is separate from a provider-wide logout feature.

## Checks

From `frontend`: `npm run lint`, `npm run build`, `npm test`, `npm audit`. These include the shared workspace and auth/storage/SSE regression tests. Node ^20.19.0 or >=22.12.0 is supported; CI uses Node 22.

Before sending a refresh request, its old refresh token is removed from sessionStorage, so a reload during the request cannot replay it. Successful rotation stores the new token. When the result is uncertain, the old refresh token is also discarded from memory. Reloading cannot replay it; only the existing access token and identity metadata remain until expiry or a new sign-in.
