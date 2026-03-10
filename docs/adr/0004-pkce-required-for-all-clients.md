# ADR-0004: PKCE mandatory for all clients, S256 only

## Status
Accepted

## Context
RFC 7636 (PKCE) was designed for public clients (SPA, mobile) that cannot safely store a
`client_secret`. Confidential clients traditionally rely solely on the `client_secret` when
exchanging a code for a token.

## Decision
PKCE is required for **every** client, whether confidential or public, and only
`code_challenge_method=S256` is accepted — `plain` is explicitly rejected in
`PkceValidationHandler`.

Rationale:
1. **Defense in depth.** A `client_secret` can leak (misconfiguration, log injection, compromise
   of the client application's server) regardless of whether a client is formally "confidential."
   PKCE binds a specific code exchange to a specific browser/session independent of whether the
   secret has leaked.
2. **Alignment with the direction of OAuth 2.1**, which makes PKCE mandatory for the authorization
   code flow without distinguishing client type.
3. `plain` only protects against an attacker who did NOT see the original request to
   `/authorize` — in practice it blocks few real attacks, while every client today can compute
   SHA-256 (even the simplest mobile SDK), so the cost of requiring S256 is close to zero.

## Consequences
- Every client (even backend-to-backend confidential ones) must generate a `code_verifier`/
  `code_challenge` on every `/authorize` call. That's an extra line of integration code, not an
  architectural problem.
- `client_credentials` (no user, no `/authorize`) is unaffected by this — PKCE applies only to
  the authorization code flow.
