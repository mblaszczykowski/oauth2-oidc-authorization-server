# ADR-0003: Valkey zamiast Redis

## Status
Zaakceptowane

## Kontekst
Potrzebujemy magazynu danych krótkożyciowych: stan `/authorize`→`/login`→`/consent`, blacklista
`jti` do wczesnej rewokacji JWT, licznik nieudanych logowań. Klasyczny wybór to Redis.

Od 2024 Redis zmienił licencję z permisywnego BSD na RSALv2/SSPL (od Redis 8 dodano też AGPLv3
jako trzecią opcję) — dla projektu pokazywanego potencjalnym pracodawcom, gdzie "czy mogę tego
legalnie użyć w firmowym projekcie" bywa realnym pytaniem, to nie jest already-decided sprawa.

## Decyzja
Valkey — fork Redis pod Linux Foundation (BSD-3-Clause), protokołowo w pełni kompatybilny z
Redis (te same komendy, ten sam klient Lettuce działa bez zmian). Według niezależnych benchmarków
z 2026: ~8% wyższy throughput, ~22% niższe P99 latency, ~20% mniej pamięci niż Redis OSS — więc to
nie jest wybór "gorszej, ale wolnej od licencji" alternatywy, tylko strictly lepszej dla naszego
przypadku użycia (cache, krótkożyciowy stan, rate limiting — nie potrzebujemy modułów typu
RedisSearch/RedisJSON, gdzie Redis nadal ma przewagę funkcjonalną).

## Konsekwencje
- Zero zmian w kodzie Javy — `spring-boot-starter-data-redis` + Lettuce łączy się z Valkey
  identycznie jak z Redis (to ten sam protokół RESP).
- `docker-compose.yml` używa obrazu `valkey/valkey:8-alpine` zamiast `redis:8-alpine`.
- Gdyby projekt kiedyś potrzebował RedisJSON/RedisSearch, trzeba by wrócić do Redis (lub
  odpowiednika w innym silniku) — świadomie akceptowalne ograniczenie przy obecnym zakresie.
