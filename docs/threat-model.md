# Threat model — token lifecycle

A STRIDE pass over the credential lifecycle, from the authorization request through revocation.
In scope: the authorization server and its data stores. Out of scope: host security, the network
layer, and dependency supply chain (Dependabot already covers that).

## Assets

| Asset | Where it lives | Impact of compromise |
|---|---|---|
| Private signing key | `signing_keys.private_key_enc`, AES-256-GCM | Catastrophic. Forges any token for any user. |
| KEK (key-encrypting key) | environment variable | Catastrophic combined with a database dump. |
| Refresh token pepper | environment variable | Turns a raw token into its hash; combined with a database dump, lets a token be recognized. |
| Authorization code | `authorization_codes.code_hash` (SHA-256), 60s TTL | Session hijack, provided the attacker also has the `code_verifier`. |
| Refresh token | `refresh_tokens.token_hash` (HMAC-SHA256 with pepper) | Persistent access to the account. |
| Access token (JWT) | client-side only | Access to resources until it expires (10 min) or gets revoked. |
| User passwords | `users.password_hash`, Argon2id | Account takeover; credential-stuffing risk elsewhere. |
| Admin access token | client-side only, `admin` scope + ADMIN role on the subject | Client registration, client deletion, reading the audit log. |

---

## S — Spoofing

| Threat | Control | Verification |
|---|---|---|
| Attacker impersonates a client at `/token` | Argon2id for confidential clients; PKCE mandatory for all (ADR-0004) | `ClientCredentialsFlowTest`, `AuthorizationCodeFlowTest` |
| Client enumeration via error content | One message for both "unknown client" and "wrong secret" | `ClientAuthenticator.GENERIC_AUTH_FAILURE` |
| Client/user enumeration via response timing | A hash is computed even for a nonexistent subject (dummy hash) | `AuthorizationRequestService.dummyPasswordHash` |
| Impersonating a user at `/consent` without logging in | `isAuthenticated()` checked on both GET and POST | fixed, see ADR-0006 |
| Forged token (`alg: none`, algorithm confusion) | The verifier is picked by the key from the database, never by the header; `alg` is pinned | `JwtSignAndVerifyTest.algNoneIsRejected` |
| ID token used as an access token | `typ: at+jwt` (RFC 9068), type pinned on resource endpoints | `idTokenIsNotAcceptedWhereAnAccessTokenIsRequired` |

Accepted risk: a public client authenticates with only its `client_id`, which by definition isn't
a secret. That follows straight from RFC 6749 — PKCE is the actual defense here, not client
identity.

---

## T — Tampering

| Threat | Control |
|---|---|
| Modifying token claims | RS256/ES256 signature; verification rejects an altered payload |
| Modifying `redirect_uri` (open redirect) | Exact string match, no normalization or wildcards; a mismatch error never comes back as a redirect |
| SQL injection | Parameterized queries throughout; the only hand-written SQL is `consumeByCodeHash` |
| HTML injection on the consent screen | `SimplePage.esc()` on every interpolated value, plus a `default-src 'none'` CSP |
| Swapping the encrypted key in the database between rows | Not covered — AES-GCM has no AAD here. Needs a database write already, i.e. an attacker who has already won. Natural next step: `updateAAD(kid)`. |

---

## R — Repudiation

| Threat | Control |
|---|---|
| No trace of a security event | `audit_events`, a dedicated `security.audit` logger, and Micrometer counters — three independent consumers of the same event |
| Audit entry rolled back by the transaction it's observing | `REQUIRES_NEW` on the audit write (ADR-0005), with a test reproducing the actual production transaction shape |
| No correlation across requests in one flow | `X-Correlation-Id` in MDC and in the response |

Known limitation: the audit log is neither signed nor append-only. Someone with database access
can edit it. In production this would ship to an external SIEM instead.

---

## I — Information disclosure

| Threat | Control |
|---|---|
| A database leak exposes usable credentials | Nothing is stored in a directly usable form: SHA-256 codes, HMAC-with-pepper refresh tokens, Argon2id passwords, AES-256-GCM private keys |
| A client probes someone else's tokens via `/token/introspect` | Caller has to be confidential and own the token (RFC 7662 §4) |
| The audit log exposed publicly | `/admin/**` requires an access token with the `admin` scope, from a subject holding the ADMIN role |
| Private key in the JWKS | `toPublicJWK()` before storage, plus `JWKSet.toJSONObject()` returns only the public part |
| Private key on the heap | The cache holds one instance per `kid` rather than one per request, and the decrypted PKCS#8 gets zeroized |
| CORS origin as a client-existence oracle | Client origins are scoped to only the endpoints a public client actually calls |
| Demo credentials in logs | DEBUG level only, and only under the `demo` profile |

---

## D — Denial of service

| Threat | Control |
|---|---|
| Password brute-forcing | Lockout after 5 attempts / 15 min, atomic (INCR+PEXPIRE in Lua) |
| Password spraying (one password across many logins) | Per-IP rate limit on `/login` |
| Bypassing the rate limit via a randomized `client_id` | The per-IP bucket is always consulted; the per-client bucket only narrows it further |
| Unbounded bucket memory growth | Caffeine with `expireAfterAccess` and `maximumSize` |
| Unbounded number of SSE connections | An emitter limit plus a heartbeat that reaps dead connections |
| A slow SSE consumer blocking token issuance | Broadcast is asynchronous, after commit, with `DiscardOldestPolicy` |
| A thread hanging on a row lock | `lock_timeout = 3s` (Postgres's default of 0 means wait forever) |
| Cross-client DoS via `/token/revoke` | Revocation limited to the client's own tokens (RFC 7009 §2.1) |
| Permanent account lockout from a lost TTL | INCR and PEXPIRE are atomic, so the key can't end up with no TTL |

Accepted risk: the lockout is keyed by username, so anyone who knows a login can lock that account
out on purpose for 15 minutes. That's a conscious trade-off; in production this would be
username+IP combined, or a CAPTCHA, instead of a hard lockout.

Not covered: rate limiting is distributed by default (`RateLimitConfig`, buckets shared via
Valkey/bucket4j-lettuce), so under normal operation the limit doesn't multiply across replicas.
The gap is the fallback path — if Valkey is unreachable, `ValkeyBucketStore` degrades to an
in-memory bucket for that instance instead of rejecting traffic, so during a Valkey outage the
effective limit multiplies again by the number of replicas until it recovers. That's on purpose: a
temporarily looser limiter beats an authorization server that goes down with its rate-limit
backend. Key rotation and seeding are already single-writer (advisory lock).

---

## E — Elevation of privilege

| Threat | Control |
|---|---|
| Widening scope on refresh | `stored.scope().containsAll(requested)` |
| Permanently narrowing a grant via a single request | Rotation uses the stored scope, not the narrowed one |
| Using a code issued to a different client | `code.clientId()` compared against the authenticated client |
| Reusing an authorization code | Atomic `UPDATE ... WHERE used = false RETURNING`, in an independent transaction so rejecting the request doesn't un-consume the code |
| Stealing and replaying a refresh token | Rotation plus reuse detection: using a rotated token revokes the whole family |
| A client whose permissions were revoked after a code was issued | Scope is re-validated at code exchange |
| Overwriting an existing client via an id collision | Full identifier entropy is preserved |

---

## Left unaddressed

1. XSS in the client application can exfiltrate tokens from `sessionStorage`. The real answer is a
   BFF with an `httpOnly` cookie. Out of scope for this demo — documented in the demo client's
   README.
2. The KEK lives in an environment variable, not an HSM/KMS. A database dump combined with access
   to the process environment yields the signing keys.
3. The audit log isn't tamper-resistant. See Repudiation above.

DPoP (sender-constrained tokens, RFC 9449) and role-based `/admin/**` access used to be on this
list. Both have since shipped — see the main [README](../README.md#security-decisions).

## Maintenance

Update this document when a new grant type is added, the credential store changes, or a new
endpoint starts accepting untrusted input.
