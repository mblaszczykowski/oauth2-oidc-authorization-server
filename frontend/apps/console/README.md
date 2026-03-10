# MyAuth Console — admin panel

An operator tool for the authorization server. It **is not** an OAuth client — it never goes
through `/authorize`; it authenticates to `/admin/**` with an API key.

## Views

- **Dashboard** (`/dashboard`) — registered clients, the persistent audit log, and a live
  security event stream (SSE). Click "Simulate token theft" in Acme Notes (`:5174`) and watch
  for `REUSE_DETECTED`.
- **JWT Inspector** (`/inspector`) — decodes any JWT and describes its claims. It decodes,
  it does **not** verify the signature, and says so directly on screen.
- **Signing Keys** (`/keys`) — visualizes zero-downtime key rotation: which key is `ACTIVE`
  (signs new tokens), which is `RETIRING` (still verifies, no longer signs), and which is
  `RETIRED` (removed from the JWKS).

## Running it

```bash
cd frontend && npm install
VITE_ADMIN_API_KEY=<key> npm run dev:console    # http://localhost:5173
```

The key must match `ADMIN_API_KEY` on the server side. Without it, `/admin/**` responds with
401 — no key on the server side means "locked", not "open".

## Configuration

| Variable | Default |
|---|---|
| `VITE_AUTH_SERVER` | `http://localhost:8080` |
| `VITE_ADMIN_API_KEY` | *(empty)* |

## Endpoints called

`GET /admin/clients` · `GET /admin/audit` · `GET /admin/events` (SSE) · `GET /admin/signing-keys`
