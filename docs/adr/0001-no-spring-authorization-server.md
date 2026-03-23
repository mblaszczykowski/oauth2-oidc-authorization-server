# ADR-0001: Implemented from scratch, without spring-authorization-server

## Status
Accepted

## Context
`spring-authorization-server` gets you a production-grade OAuth2/OIDC server in a few dozen lines
of configuration, and for most projects that's the right call. This one has a different goal: it's
a portfolio piece for a senior full-stack role, and configuring someone else's implementation
doesn't demonstrate whether you understand why an authorization server works the way it does.

## Decision
Implement the protocol ourselves: `/authorize` validation, grant types, token issuance and
rotation, JWKS, OIDC. Spring Security is used for exactly two things, Argon2id password/secret
hashing and CSRF on the `/login`/`/consent` forms. JWT signing goes through Nimbus JOSE+JWT rather
than hand-rolled `java.security` calls. Rolling our own RS256 is exactly the kind of thing that
introduces a subtle crypto bug nobody notices until it matters, and that risk isn't worth the
"I built this myself" points.

## Consequences
- More code to write and test than `spring-authorization-server` would need. That's the cost of
  the exercise.
- Understanding every step end to end means every decision has an actual reason behind it, instead
  of "that's what the library does" — see ADR-0004 for an example.
- Higher risk of subtle spec-compliance bugs. Tests (including integration tests against a real
  Postgres) catch a lot of it; a run through the OpenID Foundation Conformance Suite would catch
  more and is planned but not done yet.
- On a real production project with a deadline, `spring-authorization-server` is what I'd actually
  recommend. This is a portfolio trade-off, not a claim that hand-rolling this is generally a good idea.
