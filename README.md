# OAuth 2.1 / OpenID Connect Authorization Server

Serwer autoryzacji zaimplementowany od zera (bez `spring-authorization-server`) — Authorization
Code Flow + PKCE (obowiązkowe dla wszystkich klientów), Client Credentials, Refresh Token Rotation
z detekcją kradzieży tokenów (reuse detection), JWKS z bezprzestojową rotacją kluczy, OIDC Core
(ID Token, `/userinfo`, discovery), oraz panel administracyjny z live streamem zdarzeń
bezpieczeństwa (SSE).

Zbudowany jako portfolio na stanowisko senior full-stack — pełny plan i uzasadnienia decyzji w
[`README`](./README), decyzje architektoniczne w [`docs/adr/`](./docs/adr/).

## Stack

| Warstwa | Technologia |
|---|---|
| Backend | Java 21, Spring Boot 4.1 (Spring Security wyłącznie do hashowania haseł/CSRF), Maven multi-moduł |
| JWT | Nimbus JOSE+JWT (RS256/ES256) |
| Baza danych | PostgreSQL 17 (Flyway) |
| Cache/sesje | Valkey 8 (Redis-compatible, BSD-licencja — patrz [ADR-0003](./docs/adr/0003-valkey-over-redis.md)) |
| Frontend | React 19 + TypeScript 6 + Vite + Tailwind CSS |
| Testy | JUnit 5, Mockito, AssertJ, Testcontainers (Postgres + Valkey na żywo) |

## Architektura modułów

```
backend/
├── auth-core          # modele domenowe + porty repozytoriów — ZERO zależności od frameworków
├── auth-jwt            # podpisywanie/weryfikacja JWT, JWKS, rotacja kluczy (Nimbus)
├── auth-pipeline        # Chain of Responsibility — walidacja /authorize
├── auth-flows           # Strategy + Template Method — 3 grant types
├── auth-oidc             # ID Token, /userinfo, discovery document
├── auth-persistence       # jedyny moduł, który zna Postgres/Valkey (adaptery portów z auth-core)
├── auth-web                # kontrolery REST, Spring Security (CSRF/CORS), rate limiting
├── auth-admin-api           # REST + SSE dla panelu admina (Observer -> live events)
└── auth-app                  # spina wszystko: main class, application.yml, wiring, seed danych

frontend/apps/
├── console             # panel admina (dashboard + live SSE events) + JWT Inspector
└── demo-client          # "Acme Notes" — fikcyjny public client (SPA + PKCE), przykład integracji
```

`auth-core`, `auth-jwt`, `auth-pipeline`, `auth-flows`, `auth-oidc` nie mają (poza jednym,
udokumentowanym wyjątkiem — `@Transactional` w `auth-flows`, potrzebnym do atomowości rotacji
refresh tokenów) żadnej zależności od Springa — testowalne czystym JUnit-em, bez podnoszenia
kontekstu aplikacji.

## Wzorce projektowe

| Wzorzec | Gdzie |
|---|---|
| Strategy | `TokenGrantStrategy` — po jednej implementacji na `authorization_code`/`client_credentials`/`refresh_token` |
| Template Method | `AbstractTokenFlow`: `validate → authenticate → authorize → buildTokens` |
| Chain of Responsibility | `AuthorizeRequestHandler` — walidacja `/authorize` (Client → RedirectUri → ResponseType → Scope → PKCE) |
| Factory | `TokenGrantStrategyFactory` — wybór strategii z `grant_type` |
| Builder | `JwtBuilder` — fluent API do konstrukcji JWT |
| Observer | `AuthEvent` — audyt (Postgres) i live dashboard (SSE) to dwaj niezależni słuchacze tego samego zdarzenia |

## Bezpieczeństwo — kluczowe decyzje

Pełne uzasadnienia w `README` §6 i w ADR-ach. Skrót:

- **PKCE (S256) obowiązkowe dla wszystkich klientów**, nie tylko public — [ADR-0004](./docs/adr/0004-pkce-required-for-all-clients.md).
- **Redirect URI**: dokładne dopasowanie string-to-string, zero normalizacji/wildcardów — obrona przed open redirect.
- **Authorization code**: hashowany w bazie (SHA-256), jednorazowy przez atomowy `UPDATE ... WHERE used = false RETURNING *`, TTL 60s.
- **Refresh token rotation + reuse detection**: każde użycie rotuje token; użycie już-zrotowanego tokena unieważnia CAŁĄ rodzinę (`family_id`) i emituje `ReuseDetected`. Unieważnienie rodziny działa w niezależnej transakcji (`REQUIRES_NEW`) — inaczej rollback wywołany przez odrzucenie żądania cofnąłby też samo unieważnienie (błąd znaleziony i naprawiony podczas ręcznego testowania end-to-end).
- **Access token (JWT) revocation**: `jti` na blackliście w Valkey z TTL = pozostały czas życia tokena.
- **Key rotation bez przestoju**: nowy klucz ACTIVE (podpisuje), stary RETIRING (nadal w JWKS, tylko do weryfikacji) przez okno overlapu, potem RETIRED.
- **CORS per zarejestrowany redirect_uri klienta** (nie `*`) dla `/token`/`/userinfo`; osobno skonfigurowany origin konsoli admina (`/admin/**`), bo to nie jest klient OAuth.
- **Argon2id** do hashowania haseł/client_secret (Spring Security, jedyne miejsce gdzie framework robi coś więcej niż CSRF/sesję).

## Zgodność ze specyfikacją

| RFC / spec | Status |
|---|---|
| RFC 6749 (OAuth 2.0 Core) | ✅ bez implicit/ROPC (usunięte zgodnie z duchem OAuth 2.1) |
| RFC 7636 (PKCE) | ✅ S256 obowiązkowe |
| RFC 7009 (Token Revocation) | ✅ |
| RFC 7662 (Token Introspection) | ✅ |
| RFC 8414 (Authorization Server Metadata) | ✅ |
| OIDC Core 1.0 | ✅ ID Token, `/userinfo`, discovery |
| RFC 9700 (BCP 240, OAuth Security) | ✅ rotacja refresh tokenów, exact redirect match, krótkie TTL kodów |
| OpenID Foundation Conformance Suite | ⏳ nieuruchomione w tej iteracji — patrz "Czego świadomie brakuje" |

## Uruchomienie lokalnie

Wymagania: Java 21+, Maven, Docker, Node 20.19+/22+.

```bash
# 1. Infrastruktura (Postgres na porcie 55432, Valkey na 56379 — patrz infra/docker-compose.yml
#    dlaczego nietypowe porty)
cd infra && docker compose up -d && cd ..

# 2. Backend
mvn -DskipTests install
java -jar backend/auth-app/target/auth-server.jar
# startuje na :8080, migruje bazę, generuje pierwszy klucz podpisujący,
# zasiewa dane demo: user demo/demo1234, klient demo-client (public+PKCE), service-client (client_credentials)

# 3. Frontend (w dwóch osobnych terminalach)
cd frontend/apps/console && npm install && npm run dev      # :5173 — panel admina
cd frontend/apps/demo-client && npm install && npm run dev  # :5174 — "Acme Notes"
```

Potem: otwórz `http://localhost:5174`, kliknij "Zaloguj się przez MyAuth", zaloguj się jako
`demo`/`demo1234`, zatwierdź zgodę. Panel admina na `http://localhost:5173/dashboard` pokazuje
zdarzenia na żywo (spróbuj przycisku "Symuluj kradzież tokena" w Acme Notes i patrz na dashboard).

### Testy

```bash
mvn verify   # unit (Surefire) + integracyjne na realnym Postgresie/Valkey przez Testcontainers (Failsafe)
```

43 testy, w tym: race condition na authorization code (20 równoległych wątków, dokładnie jeden
sukces), pełny cykl rotacji + reuse detection na prawdziwej bazie, wszystkie edge case'y z sekcji
bezpieczeństwa.

## Czego świadomie brakuje (zakres portfolio, nie przeoczenie)

- **Sequence diagram** z pierwotnego planu (animowane strzałki między lifelines) został zastąpiony
  live event timeline w dashboardzie — ta sama architektura (Observer → SSE), prostsza
  wizualizacja. Pełna animowana wersja to naturalne rozszerzenie.
- **Key Rotation Visualizer** (oś czasu ACTIVE/RETIRING/RETIRED) — backend w pełni to wspiera
  (`GET /.well-known/jwks.json` + dane w tabeli `signing_keys`), brak jeszcze dedykowanego widoku.
- **OpenID Foundation Conformance Suite** nie został jeszcze uruchomiony przeciwko tej instancji.
- **Live deployment** — projekt uruchomiony i przetestowany lokalnie (Docker + curl + ręczne testy
  całego flow), nie wdrożony na Fly.io/Railway w tej iteracji.
- **Rate limiting** jest in-memory (pojedyncza instancja), nie Redis-backed — świadomy, opisany
  trade-off (ochrona przed brute-force).
- Panel admina (`/admin/**`) nie ma jeszcze uwierzytelnienia — akceptowalne dla instancji demo z
  danymi testowymi, nie do produkcji bez roli admina.

## Co zrobiłbym inaczej w produkcji

- HSM/KMS zamiast klucza szyfrującego z ENV var do ochrony prywatnych kluczy podpisujących w bazie.
- DPoP (RFC 9449) zamiast blacklisty `jti` w Valkey do rewokacji access tokenów — mniej round-tripów.
- Distributed rate limiting (Bucket4j + Valkey) zamiast in-memory, na wypadek wielu instancji.
- Rola admina (nie brak uwierzytelnienia) na `/admin/**`.
- PAR (RFC 9126) i Device Authorization Grant (RFC 8628) jako rozszerzenia protokołu.
- Formalny pentest przed jakimkolwiek produkcyjnym wdrożeniem.
