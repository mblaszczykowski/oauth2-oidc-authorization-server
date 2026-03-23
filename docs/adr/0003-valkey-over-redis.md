# ADR-0003: Valkey instead of Redis

## Status
Accepted

## Context
We need a store for short-lived data: `/authorize`→`/login`→`/consent` state, a `jti` blacklist for
early JWT revocation, a failed-login counter. The obvious choice is Redis.

Since 2024 Redis has moved off its permissive BSD license to RSALv2/SSPL (Redis 8 added AGPLv3 as
a third option). For a project shown to prospective employers, "can my company actually use this"
isn't a hypothetical question, so the license change matters here in a way it might not elsewhere.

## Decision
Valkey: a Redis fork under the Linux Foundation, BSD-3-Clause, fully protocol-compatible (same
commands, the same Lettuce client works unchanged). Independent 2026 benchmarks put it at roughly
8% higher throughput, 22% lower P99 latency, and 20% less memory than Redis OSS for this kind of
workload. So it's not a "worse but license-free" swap, it's just a better fit for what we're using
it for — cache, short-lived state, rate limiting. If we needed RedisSearch or RedisJSON, Redis
would still have the edge, but we don't.

## Consequences
- Zero changes to Java code. `spring-boot-starter-data-redis` + Lettuce talks to Valkey exactly
  like Redis, since it's the same RESP protocol underneath.
- `docker-compose.yml` uses `valkey/valkey:8-alpine` instead of `redis:8-alpine`.
- If a future feature ever needed RedisJSON/RedisSearch, we'd have to go back to Redis or an
  equivalent. An acceptable limitation at the current scope.
