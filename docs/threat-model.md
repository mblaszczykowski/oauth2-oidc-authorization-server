# Threat model — token lifecycle

A STRIDE analysis over the credential lifecycle: from the authorization request to revocation.
Scope: the authorization server and its data stores. Out of scope: host security, the network
layer, dependency supply chain (that's covered by Dependabot).

## Assets

| Asset | Where it lives | Impact of compromise |
|---|---|---|
| Private signing key | `signing_keys.private_key_enc`, AES-256-GCM | **Catastrophic.** Forging any token for any user. |
| KEK (key-encrypting key) | environment variable | Catastrophic in combination with a database dump. |
| Refresh token pepper | environment variable | Lets a raw token be turned into its hash; combined with a database dump, lets a token be recognized. |
| Authorization code | `authorization_codes.code_hash` (SHA-256), 60s TTL | Session hijack — provided the attacker also has the `code_verifier`. |
| Refresh token | `refresh_tokens.token_hash` (HMAC-SHA256 with pepper) | Persistent access to the user's account. |
| Access token (JWT) | client-side only | Access to resources until expiry (10 min) or revocation. |
| User passwords | `users.password_hash`, Argon2id | Account takeover; credential-stuffing risk elsewhere. |
| Admin API key | environment variable | Client registration, client deletion, reading the audit log. |

---

## S — Spoofing

| Threat | Control | Verification |
|---|---|---|
| Attacker impersonates a client at `/token` | Argon2id for confidential clients; PKCE mandatory for all (ADR-0004) | `ClientCredentialsFlowTest`, `AuthorizationCodeFlowTest` |
| Client enumeration via error content | One message for both "unknown client" and "wrong secret" | `ClientAuthenticator.GENERIC_AUTH_FAILURE` |
| Client/user enumeration via response TIMING | A hash is always computed — even for a non-existent subject (dummy hash) | `AuthorizationRequestService.dummyPasswordHash` |
| Impersonating a user at `/consent` without logging in | `isAuthenticated()` checked on both GET **and** POST | fixed, see ADR-0006 |
| Forged token (`alg: none`, algorithm confusion) | The verifier is selected by the key from the database, never by the header; `alg` is pinned | `JwtSignAndVerifyTest.algNoneIsRejected` |
| ID token used as an access token | `typ: at+jwt` (RFC 9068), type pinned on resource endpoints | `idTokenIsNotAcceptedWhereAnAccessTokenIsRequired` |

**Accepted risk:** a public client authenticates with only its `client_id`, which by definition
isn't a secret. This follows from RFC 6749; the defense is PKCE, not client identity.

---

## T — Tampering

| Threat | Control |
|---|---|
| Modifying token claims | RS256/ES256 signature; verification rejects an altered payload |
| Modifying `redirect_uri` (open redirect) | String-to-string matching, zero normalization or wildcards; a mismatch error **never** comes back as a redirect |
| SQL injection | Parameterized queries only; the only hand-written SQL is `consumeByCodeHash` |
| HTML injection on the consent screen | `SimplePage.esc()` on every interpolated value + `default-src 'none'` CSP |
| Swapping the encrypted key in the database between rows | **Not covered** — AES-GCM with no AAD. Requires a database write, i.e. an attacker who has already won. Natural extension: `updateAAD(kid)`. |

---

## R — Repudiation

| Threat | Control |
|---|---|
| No trace of a security event | `audit_events` + a dedicated `security.audit` logger + Micrometer counters — three independent consumers of the same event |
| Audit entry rolled back by the transaction it's observing | `REQUIRES_NEW` on the audit write (ADR-0005), with a test reproducing the production transaction shape |
| No correlation across requests in one flow | `X-Correlation-Id` in MDC and in the response |

**Known limitation:** the audit log is neither signed nor append-only. An attacker with
database access can modify it. In production: ship it to an external SIEM.

---

## I — Information disclosure

| Threat | Control |
|---|---|
| A database leak exposes usable credentials | Nothing is stored in a directly usable form: SHA-256 codes, HMAC-with-pepper refresh tokens, Argon2id passwords, AES-256-GCM private keys |
| A client probes someone else's tokens via `/token/introspect` | The caller must be confidential **and** own the token (RFC 7662 §4) |
| The audit log exposed publicly | `/admin/**` sits behind an API key |
| Private key in the JWKS | `toPublicJWK()` before storage + `JWKSet.toJSONObject()` returns only the public part |
| Private key on the heap | The cache holds one instance per `kid` instead of one per request; the decrypted PKCS#8 is zeroized |
| CORS origin as a client-existence oracle | Client origins are scoped to only the endpoints a public client actually calls |
| Demo credentials in logs | DEBUG level only, and only in the `demo` profile |

---

## D — Denial of service

| Threat | Control |
|---|---|
| Password brute-forcing | Lockout after 5 attempts / 15 min, atomic (INCR+PEXPIRE in Lua) |
| Password spraying (one password × many logins) | Per-IP rate limit on `/login` |
| Bypassing the rate limit via a randomized `client_id` | The per-IP bucket is always consulted; the per-client bucket only narrows it further |
| Unbounded bucket memory growth | Caffeine with `expireAfterAccess` and `maximumSize` |
| Unbounded number of SSE connections | An emitter limit + a heartbeat that reaps dead connections |
| A slow SSE consumer blocking token issuance | Broadcast is asynchronous, after commit, with `DiscardOldestPolicy` |
| A thread hanging on a row lock | `lock_timeout = 3s` (the default of 0 means wait forever) |
| Cross-client DoS via `/token/revoke` | Revocation is limited to the client's own tokens (RFC 7009 §2.1) |
| Permanent account lockout from a lost TTL | INCR and PEXPIRE are atomic — without this, the key could end up with no TTL, forever |

**Accepted risk:** the lockout is keyed by username, so anyone who knows someone's login can
deliberately lock that account out for 15 minutes. A deliberate trade-off; in production,
username+IP combined, or a CAPTCHA, instead of a hard lockout.

**Not covered:** rate limiting is distributed by default (`RateLimitConfig`, buckets shared via
Valkey/bucket4j-lettuce), so the limit no longer multiplies across replicas in normal operation.
The remaining gap is the fallback path: if Valkey is unreachable, `ValkeyBucketStore` degrades to
an in-memory bucket for that instance rather than rejecting traffic, so during a Valkey outage the
effective limit again multiplies by the number of replicas until it recovers — a deliberate
trade-off, since a temporarily looser limiter is safer than an authorization server that goes down
with its rate-limit backend. Key rotation and seeding are already single-writer (advisory lock).

---

## E — Elevation of privilege

| Threat | Control |
|---|---|
| Widening scope on refresh | `stored.scope().containsAll(requested)` |
| Permanently narrowing a grant via a single request | Rotation uses the stored scope, not the narrowed one |
| Using a code issued to a different client | `code.clientId()` compared against the authenticated client |
| Reusing an authorization code | Atomic `UPDATE ... WHERE used = false RETURNING`, in an INDEPENDENT transaction, so rejecting the request doesn't "un-consume" the code |
| Stealing and replaying a refresh token | Rotation + reuse detection: using a rotated token revokes the entire family |
| A client whose permissions were revoked after a code was issued | Scope is re-validated at code exchange |
| Overwriting an existing client via an id collision | Full identifier entropy is preserved |

---

## Deliberately left unaddressed

1. **XSS in the client application** can exfiltrate tokens from `sessionStorage`. The proper
   answer is a BFF with an `httpOnly` cookie. Out of scope for this demo, documented in the
   demo client's README.
2. **The KEK lives in an environment variable**, not an HSM/KMS. A database dump **combined
   with** access to the process environment yields the signing keys.
3. **No sender-constrained tokens** (DPoP, RFC 9449). A stolen access token is usable until it
   expires or is revoked.
4. **The audit log isn't tamper-resistant** — see the Repudiation section.
5. **A shared API key instead of roles** on `/admin/**`. Proportionate for a demo instance,
   disproportionate for production.

## Maintenance

This document should be updated when: a new grant type is added, the credential store changes,
or a new endpoint starts accepting untrusted input.
