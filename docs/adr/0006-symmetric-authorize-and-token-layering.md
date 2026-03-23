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
logic (grant validation, rotation, token issuance) lives in `auth-flows` and is testable with
plain JUnit, no Spring context needed.

`/authorize` wasn't like this. `auth-pipeline` did nothing but parameter validation, and
everything after that — session lifecycle, user authentication, remembering consent, issuing the
code, TTL policy — lived directly inside `LoginController` and `ConsentController`.

That turned out to matter more than it sounds. Of the nine blocking bugs found in the audit, four
were in these two files:

- `POST /consent` never checked whether the session was authenticated, even though the GET did.
  The only thing stopping a code from being issued without login was a `NOT NULL` constraint in
  the database.
- Re-consenting failed on `UNIQUE (user_id, client_id)`, because the controller generated a new
  UUID instead of updating the existing row.
- The success redirect didn't encode its parameters, even though the denial redirect twenty lines
  above did.
- Session, code, and consent lifetimes were constants buried in the controllers, invisible to
  whoever was operating the server.

None of these bugs could have happened on the `/token` side, because domain decisions don't live
in the HTTP layer there.

## Decision

We add an `authorize` package to `auth-flows` that mirrors the existing `/token` machinery:

| /token | /authorize |
|---|---|
| `TokenGrantStrategy` | `AuthorizationRequestService` |
| `AccessTokenIssuer`, `RefreshTokenIssuer` | `AuthorizationCodeIssuer` |
| `TokenResponse` | `AuthorizationDecision`, `LoginOutcome` |

`AuthorizationRequestService` owns the whole authorization-request lifecycle: `startSession` →
`authenticate` → `hasRememberedConsent` / `rememberConsent` → `approve`.

The controllers are back to parsing, delegating, and rendering. `ConsentController` no longer
knows about `AuthorizationCodeRepository`, `ConsentRepository`, or `Clock`. `LoginController` no
longer knows about `UserRepository`, `SecretVerifier`, or `LoginAttemptStore`.

`LoginOutcome` is a sealed type, so the controller has to handle every case. Before this the
locked-out/wrong-password/ok distinction was a chain of ifs, and it was easy to miss a branch,
which is exactly what happened with the missing `isAuthenticated()` check in `POST /consent`.

## Consequences

The good part: `/authorize` domain logic is now testable without a Spring context, the way it had
long claimed to be and `/token` actually was. Policy lives in one place — dummy-hash on an unknown
user for response-time equalization, publishing `LoginSucceeded`/`LoginFailed`/`ConsentGranted`
events, TTLs coming from configuration instead of hardcoded. Four `AuthEvent` variants that
previously had no producer now have a natural home. And there's a simple rule to enforce going
forward: a controller in `auth-web` doesn't inject a port from `auth-core`. If it does, domain
logic has leaked back into the HTTP layer.

The cost: `auth-flows` stops being just "grant types" and becomes the application layer for both
endpoints, so the module's name is a bit narrower than what it actually contains now. The
alternative was a separate `auth-authorize` module, but that's three files for one extra node in
the dependency graph, which felt disproportionate. There's also one more layer of indirection
around screens that are deliberately still provisional (`SimplePage`) — worth it, since the bugs
lived in exactly that "provisional" code.

## Alternatives rejected

- Leave the logic in the controllers and just patch the four bugs. Would have fixed the symptoms
  and left the structure that produced them.
- Push the logic into `auth-pipeline` instead. That module is a Chain of Responsibility for
  validating a single request; adding session state and consent decisions to it breaks the
  pattern.
- A separate `auth-authorize` module. Cleaner on a diagram, but three classes don't justify another
  Maven module.
