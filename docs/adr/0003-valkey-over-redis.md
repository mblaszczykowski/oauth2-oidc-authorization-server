# ADR-0003: Valkey instead of Redis

## Status
Accepted

## Context
We need a store for short-lived data: `/authorize`→`/login`→`/consent` state, a `jti` blacklist
for early JWT revocation, a failed-login counter. The classic choice is Redis.

Since 2024, Redis has changed its license from permissive BSD to RSALv2/SSPL (Redis 8 added
AGPLv3 as a third option) — for a project shown to prospective employers, where "can I legally
use this in a company project" can be a real question, this isn't an already-settled matter.

## Decision
Valkey — a Redis fork under the Linux Foundation (BSD-3-Clause), fully protocol-compatible with
Redis (same commands, the same Lettuce client works unchanged). Per independent 2026 benchmarks:
~8% higher throughput, ~22% lower P99 latency, ~20% less memory than Redis OSS — so this isn't a
"worse but license-free" alternative, but a strictly better choice for our use case (cache,
short-lived state, rate limiting — we don't need modules like RedisSearch/RedisJSON, where Redis
still has a functional edge).

## Consequences
- Zero changes to Java code — `spring-boot-starter-data-redis` + Lettuce connects to Valkey
  identically to Redis (it's the same RESP protocol).
- `docker-compose.yml` uses the `valkey/valkey:8-alpine` image instead of `redis:8-alpine`.
- If the project ever needed RedisJSON/RedisSearch, we'd have to go back to Redis (or an
  equivalent in another engine) — a consciously acceptable limitation at the current scope.
