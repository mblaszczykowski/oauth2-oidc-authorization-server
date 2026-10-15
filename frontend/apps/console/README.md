# MyAuth Console — admin panel

An operator tool and public OAuth client of this server. It signs in through Authorization Code Flow with PKCE (S256), state and nonce; no client secret is compiled into the browser. The API checks both the `admin` scope and the subject's current ADMIN role.

## Run and configure

```sh
cd frontend
npm ci
npm run dev:console
```

Open http://localhost:5173. The server refuses to start on a different port when 5173 is occupied, because the registered callback is exactly `http://localhost:5173/callback`.

Copy `frontend/.env.example` to `frontend/.env` for custom settings. Both Vite apps load that shared directory; changes require restarting dev or rebuilding production assets. `VITE_*` settings are public build-time configuration.

| Variable | Default |
|---|---|
| `VITE_AUTH_SERVER` | `http://localhost:8080` |
| `VITE_CONSOLE_CLIENT_ID` | `console-client` |
| `VITE_CONSOLE_REDIRECT_URI` | `http://localhost:5173/callback` |

HTTPS is required outside localhost/loopback. Register every exact redirect URI on the server. Use the seeded development administrator only with the development profile described in the main README.

## Views and session handling

- Dashboard shows clients, durable audit entries and a bounded live feed. Audit refresh follows the newest event even after the feed reaches 30 entries. Panel failures and retries remain independent.
- JWT Inspector decodes tokens locally. It does **not** verify their signatures, issuer or audience; its clock reports expiration only.
- Signing Keys refreshes every 15 seconds and when the window receives focus, so its lifecycle reflects server rotation.

All API calls, including the SSE stream, use the `Authorization: Bearer` header. The live feed uses fetch streaming with cancellation and reconnect; bearer tokens never enter the event URL. Backend policy closes streams when authorization expires or is revoked.

Tokens are validated at runtime and kept in tab-scoped `sessionStorage`. They remain readable by JavaScript; a production admin deployment should consider a BFF with secure HttpOnly cookies and apply CSP/other host security headers to the frontend origin. No production hosting policy is supplied by Vite preview.

Access tokens refresh on API demand within 30 seconds of expiry. Concurrent refreshes share a request. Logout immediately clears local state and invalidates results from pending requests, then attempts bounded server-side token revocation. This server prompts for authentication on every authorization request; token revocation does not implement a provider-wide logout feature. Definitively rejected refresh credentials end the local session; uncertain network/server refresh results preserve the existing access token until expiry and require a fresh sign-in rather than replaying a possibly rotated refresh token.

The callback checks state, a ten-minute one-use handshake, required ID Token claims and nonce. ID Tokens received directly from the HTTPS token endpoint use TLS issuer authentication, as permitted by OIDC Core §3.1.3.7; this educational client does not independently verify their signature. Newly returned refresh ID Tokens must keep the same identity, and omitted optional tokens retain prior identity metadata.

## Checks

From `frontend`, `npm run lint`, `npm run build`, `npm test` and `npm audit` cover all three workspaces, including shared protocol code. Use Node ^20.19.0 or >=22.12.0; CI uses Node 22. Regression tests cover callback contracts, storage failures, identity continuity, refresh/logout races, revocation status and stream framing.

Before sending a refresh request, its old refresh token is removed from sessionStorage, so a reload during the request cannot replay it. Successful rotation stores the new token. When the result is uncertain, the old refresh token is also discarded from memory. Reloading cannot replay it; only the existing access token and identity metadata remain until expiry or a new sign-in.
