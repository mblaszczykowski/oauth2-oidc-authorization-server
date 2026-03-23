# ADR-0005: Transaction boundaries — which writes survive a rejected request

## Status
Accepted

## Context

`AbstractTokenFlow.issueTokens()` is `@Transactional`, and the OAuth protocol regularly needs to
write something and then reject the request. Those two requirements fight each other: a rejection
is a `RuntimeException`, and a `RuntimeException` rolls back the entire transaction by default,
including the write that was supposed to be the side effect of that rejection.

We hit the same bug in five separate places, each found independently:

| Location | What was lost on rollback |
|---|---|
| `RefreshTokenFlow.handleReuse()` | the `ReuseDetected` audit event, the only durable trace of a detected token theft |
| `RefreshTokenFlow` (family absolute TTL) | `markRevoked(EXPIRED)` never actually took effect |
| `AuthorizationCodeFlow` | authorization-code consumption — the code became valid again after a failed exchange |
| `revokeFamily()` | family revocation (fixed earlier with `REQUIRES_NEW`) |
| `ClientJpaRepository.deleteByClientId` | no transaction at all; the endpoint didn't work |

Four of those five are the same mistake showing up in one place after another. That's not five
unrelated bugs, it's a missing convention.

## Decision

Every write in the system falls into one of two categories, and which one is recorded in the
port's javadoc rather than left to whatever the adapter happens to do.

### 1. Transactional writes (default, `REQUIRED`)

Part of the caller's unit of work, and should roll back with it.

- `RefreshTokenRepository.markRevoked` on the old token during rotation. A failed rotation must
  not revoke the still-valid old token.
- `RefreshTokenRepository.save`, entity `save` — ordinary domain writes.

### 2. Durable writes (`REQUIRES_NEW`)

A side effect of rejecting the request, so it has to survive the rejection. The caller throws
right after the write; without its own transaction the write vanishes at the exact moment it was
supposed to matter.

- `AuditEventRepository.save` — an audit entry should never get rolled back by the transaction
  it's observing.
- `AuthorizationCodeRepository.consumeByCodeHash` — consumption is durable no matter how the
  exchange turns out (RFC 6749 §4.1.2: a code is single-use, even on a failed attempt).
- `RefreshTokenRepository.revokeFamily` — reuse detection.
- `RefreshTokenRepository.revokeIndependently` — a single token on the rejection path.

### 3. Domain events

`AuthEvent` has two listeners with different requirements:

- Audit (needs durability): `REQUIRES_NEW` on the repository adapter.
- SSE broadcast (external effect): `@TransactionalEventListener(AFTER_COMMIT)`, so the dashboard
  never shows an event from a transaction that didn't commit, and a slow or disconnected SSE
  client can't hold up token issuance.

### 4. Pessimistic locks

- `findByTokenHashForUpdate` is `MANDATORY`. Under `REQUIRED`, calling it with no active
  transaction would silently open one and commit it immediately, releasing the lock before the
  method even returns — the contract stops holding without any error. `MANDATORY` turns that into
  a loud failure instead.
- A caller already holding a `FOR UPDATE` lock can't call a `REQUIRES_NEW` method that touches the
  same row. The inner transaction waits on a lock held by its own outer transaction, and Postgres
  doesn't see this as a deadlock because the lock graph only shows one waiter. The request just
  hangs until `lock_timeout`.
- Which is why `lock_timeout = 3s` is set at the connection level in `application.yml`. Postgres
  defaults to `0`, meaning wait forever, and under load that turns one stuck query into a cascading
  failure since every blocked request parks both a Tomcat thread and a pool connection.

## Consequences

The rule is simple enough to check by hand: does this write still make sense if the request gets
rejected? If yes, it's `REQUIRES_NEW`, and that's recorded in the port's javadoc. Every one of
these cases has a test in `TransactionalDurabilityIT` that reproduces the actual production
transaction shape — work inside a transaction that later rolls back — rather than the more
convenient autocommit shape that would hide the bug.

The cost: `REQUIRES_NEW` suspends the outer transaction and grabs a second connection from the
pool. Safe with the default HikariCP settings (10 connections), but the pool needs headroom above
the number of concurrent requests or it risks starvation. That's why it's used sparingly — four
methods, all listed above.

One thing worth flagging for future maintainers: the `and t.revoked = false` predicate in
`revokeFamily` is load-bearing for lock safety, not an optimization someone could drop. Reuse
detection holds `FOR UPDATE` on a row that may already have `revoked = true`, so the predicate has
to exclude it before Postgres tries to lock it. Remove the predicate — say, while "cleaning up" the
query to also overwrite `revoked_reason` — and the deadlock above comes back. There's a comment
next to the query itself saying so.

## Alternatives rejected

- `@Transactional(noRollbackFor = OAuthException.class)` — flips the default for the whole flow,
  so writes that genuinely should roll back (like `markRevoked` on a failed rotation) would stop
  rolling back too. Too blunt an instrument.
- An event queue / outbox — the textbook answer in distributed systems, but it needs an outbox
  table, a relayer, and at-least-once handling on the consumer side. More infrastructure than this
  project's scale justifies; `REQUIRES_NEW` gets the same guarantee here for free.
- Manual `TransactionTemplate` at each call site — works, but scatters the durability decision
  across domain code instead of keeping it next to the port contract where it's easy to find.
