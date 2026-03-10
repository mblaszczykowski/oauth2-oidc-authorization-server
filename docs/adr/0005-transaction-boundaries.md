# ADR-0005: Transaction boundaries — which writes survive a rejected request

## Status
Accepted

## Context

`AbstractTokenFlow.issueTokens()` is `@Transactional`, and the OAuth protocol often requires
**writing something and then rejecting the request**. These are two conflicting requirements: a
rejection is a `RuntimeException`, and a `RuntimeException` by default rolls back the entire
transaction — including the write that was supposed to be a side effect of that rejection.

We found the same bug in **five** places, each discovered independently:

| Location | What was lost on rollback |
|---|---|
| `RefreshTokenFlow.handleReuse()` | the `ReuseDetected` audit event — the only durable trace of a detected token theft |
| `RefreshTokenFlow` (family absolute TTL) | `markRevoked(EXPIRED)` — the token was never actually marked |
| `AuthorizationCodeFlow` | authorization-code consumption — the code became valid again after a failed exchange |
| `revokeFamily()` | family revocation (fixed earlier, `REQUIRES_NEW`) |
| `ClientJpaRepository.deleteByClientId` | no transaction at all — the endpoint was 100% non-functional |

Four of the five are the same idea applied in one place and missed in the others. This isn't a
set of independent bugs — it's the absence of a **convention**.

## Decision

Every write in the system belongs to one of two categories, and the category is **recorded in
the port's javadoc**, not left to default from the adapter's code.

### 1. Transactional writes (default, `REQUIRED`)

The write is part of the caller's unit of work and **should** be rolled back along with it.

- `RefreshTokenRepository.markRevoked` — the old token during rotation. A failed rotation must
  not revoke the old, still-valid token.
- `RefreshTokenRepository.save`, entity `save` — ordinary domain writes.

### 2. Durable writes (`REQUIRES_NEW`)

The write is a **side effect of rejecting the request** and must survive it. The caller throws an
exception right afterward; without its own transaction, the write disappears at the exact moment
it was supposed to take effect.

- `AuditEventRepository.save` — an audit entry is never rolled back by the transaction it's
  observing.
- `AuthorizationCodeRepository.consumeByCodeHash` — code consumption is durable regardless of the
  exchange's outcome (RFC 6749 §4.1.2: a code is single-use, even on a failed attempt).
- `RefreshTokenRepository.revokeFamily` — reuse detection.
- `RefreshTokenRepository.revokeIndependently` — a single token on the rejection path.

### 3. Domain events

`AuthEvent` has two listeners with different requirements:

- **audit** (durability) — `REQUIRES_NEW` on the repository adapter.
- **SSE broadcast** (external effect) — `@TransactionalEventListener(AFTER_COMMIT)`, so the
  dashboard never shows an event from a transaction that didn't commit, and a slow/disconnected
  SSE client can never break token issuance.

### 4. Pessimistic locks

- `findByTokenHashForUpdate` is `MANDATORY`. Under `REQUIRED`, calling it without an active
  transaction would open its own and immediately commit it, **releasing the lock before the
  method returned** — the contract silently stopped holding. `MANDATORY` turns that into a loud
  failure instead.
- A caller holding a `FOR UPDATE` lock **cannot** call a `REQUIRES_NEW` method that touches the
  same row: the inner transaction would wait on a lock held by its own outer transaction, and
  Postgres won't recognize this as a deadlock (the lock graph only shows one waiter). The request
  hangs until `lock_timeout`.
- That's why `lock_timeout = 3s` is set at the connection level (`application.yml`). Postgres's
  default of `0` means waiting forever — under load that's a cascading failure, since every
  blocked request parks a Tomcat thread **and** a pool connection forever.

## Consequences

**Good.** There's a single, checkable rule: *"does this write still make sense if the request
gets rejected?"* If yes — `REQUIRES_NEW`, recorded in the port's javadoc. Every one of these seams
has a test in `TransactionalDurabilityIT` that reproduces the **production transaction shape**
(work inside a transaction that later rolls back), not the convenient autocommit shape.

**Costly.** `REQUIRES_NEW` suspends the outer transaction and acquires a **second** connection
from the pool. With the default HikariCP settings (10 connections) this is safe, but the pool
needs headroom above the number of concurrent requests, or it risks starvation. That's why
`REQUIRES_NEW` is deliberately rare — four methods, all listed above.

**Worth remembering.** The `and t.revoked = false` predicate in `revokeFamily` is **load-bearing
for lock safety**, not an optimization. Reuse detection holds `FOR UPDATE` on a row that already
has `revoked = true`, so the predicate excludes it before Postgres tries to lock it. Removing the
predicate (e.g. while "improving" it to overwrite `revoked_reason`) reactivates the deadlock
described above. This is recorded in a comment right next to the query itself.

## Alternatives rejected

- **`@Transactional(noRollbackFor = OAuthException.class)`** — inverts the default behavior for
  the entire flow, so writes that *should* be rolled back (e.g. `markRevoked` on a failed
  rotation) would stop being rolled back. Too coarse-grained.
- **Event queue / outbox** — correct and standard in distributed systems, but requires an outbox
  table, a relayer, and at-least-once handling in consumers. Disproportionate to this project's
  scale; `REQUIRES_NEW` gives the same guarantee here with zero extra infrastructure.
- **Manual `TransactionTemplate` at call sites** — works, but scatters the durability decision
  across domain code instead of keeping it at the port contract.
