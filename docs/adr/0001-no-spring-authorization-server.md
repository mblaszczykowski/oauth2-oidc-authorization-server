# ADR-0001: Implemented from scratch, without spring-authorization-server

## Status
Accepted

## Context
`spring-authorization-server` provides a ready-made, production-grade OAuth2/OIDC server in a few
dozen lines of configuration. That's a reasonable choice in production. This project, however, has
a different goal: a portfolio for a senior full-stack role, where what matters is demonstrating
*understanding* of why an authorization server works the way it does — not just the ability to
configure an existing solution.

## Decision
We implement the entire protocol ourselves (`/authorize` validation, grant types, token issuance
and rotation, JWKS, OIDC). Spring Security is used only for: password/secret hashing (Argon2id)
and CSRF on the `/login`/`/consent` forms. Low-level cryptography (JWT signing) is handled by
Nimbus JOSE+JWT — we judged writing our own RS256 on top of `java.security` too risky (subtle
cryptographic bugs are easy to introduce and hard to detect) relative to the value of the
"I built this myself" signal.

## Consequences
- More code to write and test than with `spring-authorization-server` — a deliberate cost.
- Full control over and understanding of every protocol step, making it easy to justify any
  decision (e.g. why PKCE is mandatory even for confidential clients — see ADR-0004).
- Risk of subtle spec-compliance bugs — mitigated by tests (including integration tests against
  a live Postgres) and a planned run through the OpenID Foundation Conformance Suite.
- In a real production project under time pressure, we would recommend
  `spring-authorization-server` instead of this approach — this is explicitly called out in the
  README as a deliberate portfolio trade-off, not a recommendation to "always build it yourself."
