# ADR-0004: PKCE mandatory for all clients, S256 only

## Status
Accepted

## Context
RFC 7636 (PKCE) was designed for public clients (SPA, mobile) that can't safely hold a
`client_secret`. Confidential clients have traditionally relied on the secret alone when
exchanging a code for a token.

## Decision
PKCE is required for every client, confidential or public, and only `code_challenge_method=S256`
is accepted. `plain` is rejected outright in `PkceValidationHandler`.

1. **Defense in depth.** A `client_secret` can leak — misconfiguration, log injection, a
   compromised backend — regardless of whether the client counts as "confidential" on paper. PKCE
   ties a specific code exchange to a specific browser session independent of whether the secret
   ever leaked.
2. It's also just where OAuth 2.1 is heading: PKCE mandatory for the authorization code flow, full
   stop, no client-type distinction.
3. `plain` only protects against an attacker who never saw the original `/authorize` request,
   which blocks few real attacks in practice. Every client today, even a bare-bones mobile SDK, can
   compute SHA-256, so requiring S256 costs close to nothing.

## Consequences
- Every client, including backend-to-backend confidential ones, has to generate a
  `code_verifier`/`code_challenge` on each `/authorize` call. One extra line of integration code,
  not an architectural problem.
- `client_credentials` has no user and no `/authorize` step, so PKCE doesn't apply there at all.
