# Browser authentication smoke tests

These tests use the real browser, two Vite clients and an independently running local authorization server. They exercise ordinary consent and remembered consent, admin API/SSE transport, UserInfo, token rotation and public-client logout. Explicit `prompt=consent` makes the first login deterministic on an existing demo database.

Start the backend on `http://localhost:8080` with the **demo profile**, Postgres/Valkey and demo seeding enabled, following the repository README. Only the seeded test accounts `admin` and `demo` are used. Global setup checks public OIDC discovery and reports a clear error if the backend is unavailable or its issuer differs.

From `frontend`:

```sh
npm ci
npx playwright install chromium
npm run test:e2e
```

Playwright starts the console on port5173 and demo on port5174; locally it can reuse existing Vite servers. CI starts clean servers, so keep those ports free. An optional `PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH` can point to an existing compatible Chromium executable; otherwise Playwright uses its managed browser.

Failure screenshots are written only to ignored `frontend/test-results/`. Traces/videos and saved token/session state are disabled. Do not commit browser artifacts or run this fixture against production. Unit tests remain available separately as `npm test`; root lint/build also validate the E2E source/configuration.
