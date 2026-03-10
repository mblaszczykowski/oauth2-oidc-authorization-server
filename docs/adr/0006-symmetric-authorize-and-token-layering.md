# ADR-0006: Symmetric layering of /authorize and /token

## Status
Accepted

## Context

The `/token` side was properly layered from the start:

```
TokenController  →  TokenGrantStrategyFactory  →  TokenGrantStrategy
                                                    ├─ AccessTokenIssuer
                                                    └─ RefreshTokenIssuer
```

The controller parses the request, picks a strategy, and serializes the result. All the domain
logic — grant validation, rotation, token issuance — lives in `auth-flows` and is testable with
plain JUnit, without a Spring context.

The `/authorize` side **wasn't**. `auth-pipeline` did nothing but parameter validation, and
everything that happened afterward — the authorization session lifecycle, user authentication,
remembering consent, issuing the authorization code, TTL policy — lived directly in
`LoginController` and `ConsentController`.

This wasn't a matter of aesthetics. Of the nine blocking bugs found in the audit, **four** were
in these two files:

- `POST /consent` didn't check whether the session was authenticated (the GET did) — the only
  defense against issuing a code without login was a `NOT NULL` constraint in the database;
- re-consenting failed on `UNIQUE (user_id, client_id)`, because the controller generated a new
  UUID instead of hitting the existing row;
- the success redirect didn't encode its parameters, even though the denial redirect 20 lines
  above did;
- the session, code, and consent lifetimes were constants in the controllers, invisible to the operator.

Every one of these is a bug whose **shape** couldn't have happened on the `/token` side — because
domain decisions don't live in the HTTP layer there.

## Decision

We introduce an `authorize` package in `auth-flows`, mirroring the existing `/token` machinery:

| /token | /authorize |
|---|---|
| `TokenGrantStrategy` | `AuthorizationRequestService` |
| `AccessTokenIssuer`, `RefreshTokenIssuer` | `AuthorizationCodeIssuer` |
| `TokenResponse` | `AuthorizationDecision`, `LoginOutcome` |

`AuthorizationRequestService` owns the entire authorization-request lifecycle:
`startSession` → `authenticate` → `hasRememberedConsent` / `rememberConsent` → `approve`.

The controllers are reduced to parsing, delegating, and rendering. `ConsentController` no longer
knows about `AuthorizationCodeRepository`, `ConsentRepository`, or `Clock`; `LoginController` no
longer knows about `UserRepository`, `SecretVerifier`, or `LoginAttemptStore`.

`LoginOutcome` is sealed, so the controller **must** handle every case — previously the "locked
out / wrong password / ok" distinction was a chain of ifs, where it was easy to miss a branch
(and that missing branch is exactly the missing `isAuthenticated()` in `POST /consent`).

## Consequences

**Good.**
- The `/authorize` domain logic is testable without a Spring context, the way `/authorize` had
  long claimed to be and `/token` actually was.
- Policy lives in one place: dummy-hash on an unknown user (response-time equalization),
  publishing `LoginSucceeded`/`LoginFailed`/`ConsentGranted` events, TTLs from configuration.
- Four `AuthEvent` variants that previously had no producer now have one naturally — because
  there's now a layer where it makes sense to emit them.
- The new rule is simple: **a controller in `auth-web` does not inject a port from
  `auth-core`.** If it does, domain logic has leaked into the HTTP layer.

**Costly.**
- `auth-flows` stops being purely "grant types" and becomes the application layer for both
  endpoints. The module's name is now a bit narrower than its contents; the alternative was a
  separate `auth-authorize` module, but that's three files and an extra node in the dependency
  graph — disproportionate.
- One extra layer of indirection for screens that are deliberately provisional (`SimplePage`).
  We accept this, because the bugs lived exactly in that "provisional" code.

## Alternatives rejected

- **Leave the logic in the controllers and just add the missing checks.** Would have fixed the
  four specific bugs and left in place the structure that produced them.
- **Push the logic into `auth-pipeline`.** That module is a Chain of Responsibility for
  validating a single request; adding session state and consent decisions to it would break the pattern.
- **A separate `auth-authorize` module.** Cleaner on a diagram, but three classes don't justify
  another Maven module.
