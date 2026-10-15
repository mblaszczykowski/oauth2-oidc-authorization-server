# Current application screenshots

Captured on 15 October 2026 from the running application after the review fixes, using Chromium and the explicitly seeded local demo accounts. Desktop captures use a 1440 × 1050 viewport; the mobile capture uses 390 × 844. Full-page images may be taller. The light theme is shown.

The captures show actual UI, not mockups. Raw token panels remain collapsed and password fields are empty in the login capture. Identifiers and timestamps in the audit table are disposable demo data. A snapshot records one moment; token lifetimes, event counts and dates naturally change between runs.

## Admin dashboard

Authenticated administration with registered clients, live events and durable audit entries.

![Admin dashboard with connected event stream](console-dashboard.png)

## Demo client

Acme Notes after a successful profile lookup and refresh-token rotation. The raw token panel remains closed.

![Demo client profile and token lifecycle](demo-client.png)

## Login and consent

The console sign-in page starts the same browser authorization flow as the demo client. The server's forms display the registered client and requested permissions.

![Console sign-in](console-sign-in.png)

![Authorization server login form](server-login.png)

![Authorization server consent form](server-consent.png)

## Signing keys and JWT inspector

The keys view reports lifecycle and verification deadlines. The inspector explicitly decodes tokens without claiming to verify their signatures.

![Signing keys](console-signing-keys.png)

![JWT inspector](console-jwt-inspector.png)

## Mobile console

The navigation wraps, panels stack and the audit table scrolls inside its own container.

![Console at a 390 pixel viewport](console-mobile.png)

## API documentation

Swagger UI loads its JavaScript, styles and API specification under the documentation-specific CSP.

![Swagger UI](swagger-ui.png)

## Updating captures

Start the demo backend and both frontends using the repository README. Sign in as the seeded admin in the console and as the seeded demo user in Acme Notes. Capture the named views after their data and connection state load; leave token panels closed. Replace the corresponding PNG files and visually check the result. `frontend/e2e` contains repeatable browser flow checks; its failure artifacts are separate from these curated documentation images.
