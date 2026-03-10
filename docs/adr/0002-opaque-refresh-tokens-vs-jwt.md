# ADR-0002: Refresh token as an opaque random token, not a JWT

## Status
Accepted

## Context
Access tokens are JWTs (self-signed, the resource server verifies them without a round trip to
the database). Refresh tokens could be built the same way — but they have entirely different
requirements.

## Decision
A refresh token is a random, 256-bit opaque string (`Hashes.randomToken()`), stored in Postgres
as a hash (HMAC-SHA256) — never as a JWT.

Reasons:
1. **Reuse detection requires state.** To detect that a rotated token was used again, the server
   has to keep the entire rotation chain in the database anyway (`family_id`, `parent_token_id`,
   `revoked`). A self-signed JWT buys nothing in exchange for this complexity — the database would
   still have to be checked on every use.
2. **Refresh tokens live a long time** (days/weeks) — too long to rely on cryptography alone
   without the ability to revoke immediately. Opaque token + database = revocation is instant and
   cheap (a single UPDATE), with no need to wait for expiry like a JWT blacklist.
3. A refresh token is never read outside the server (unlike an access token, which a resource
   server must verify independently) — so there's no benefit to it carrying readable claims.

## Consequences
- Every use of a refresh token means a query to Postgres (`SELECT ... FOR UPDATE`) — an
  unavoidable cost in exchange for reuse detection. Acceptable: refreshing happens rarely (about
  once per ~10-minute access-token TTL), not on every request.
- No self-verifiability — but that's not needed, since the only consumer of a refresh token is
  the same server that issued it.
