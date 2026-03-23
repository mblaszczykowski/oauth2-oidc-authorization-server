# ADR-0002: Refresh token as an opaque random token, not a JWT

## Status
Accepted

## Context
Access tokens are JWTs: self-signed, so a resource server can verify them without a round trip to
the database. Refresh tokens could be built the same way, but the requirements are different.

## Decision
A refresh token is a random 256-bit opaque string (`Hashes.randomToken()`), stored in Postgres as
a hash (HMAC-SHA256). Never a JWT.

1. **Reuse detection needs state anyway.** Detecting that a rotated token got used again means
   keeping the whole rotation chain in the database (`family_id`, `parent_token_id`, `revoked`). A
   self-signed JWT doesn't save us from that lookup, so it buys nothing for the extra complexity.
2. **Refresh tokens live a long time** — days or weeks, long enough that relying on cryptography
   alone without instant revocation is a bad trade. Opaque token plus database means revocation is
   one `UPDATE`, not waiting for a JWT to expire or maintaining a blacklist.
3. A refresh token is never read outside this server (unlike an access token, which a resource
   server has to verify on its own), so there's no upside to it carrying readable claims.

## Consequences
- Every use of a refresh token costs a query to Postgres (`SELECT ... FOR UPDATE`). Acceptable,
  since refreshing happens roughly once per ~10-minute access-token TTL, not on every request.
- No self-verifiability, but nothing needs it: the only consumer of a refresh token is the server
  that issued it.
