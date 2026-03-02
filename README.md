# OAuth 2.1 / OpenID Connect Authorization Server

Serwer autoryzacji zaimplementowany od zera (bez `spring-authorization-server`) — Authorization
Code Flow + PKCE (obowiązkowe dla wszystkich klientów), Client Credentials, Refresh Token Rotation
z detekcją kradzieży tokenów (reuse detection), JWKS z bezprzestojową rotacją kluczy, OIDC Core
(ID Token, `/userinfo`, discovery), oraz panel administracyjny z live streamem zdarzeń
bezpieczeństwa (SSE).

Zbudowany jako portfolio na stanowisko senior full-stack. Decyzje architektoniczne wraz
z uzasadnieniami w [`docs/adr/`](./docs/adr/), model zagrożeń w
[`docs/threat-model.md`](./docs/threat-model.md).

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
├── auth-flows           # Strategy + Template Method — 3 grant types + warstwa /authorize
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
| Observer | `AuthEvent` — audyt (Postgres), live dashboard (SSE), log bezpieczeństwa i metryki to czterej niezależni słuchacze tego samego zdarzenia |

## Bezpieczeństwo — kluczowe decyzje

Pełne uzasadnienia w `README` §6 i w ADR-ach. Skrót:

- **PKCE (S256) obowiązkowe dla wszystkich klientów**, nie tylko public — [ADR-0004](./docs/adr/0004-pkce-required-for-all-clients.md).
- **Redirect URI**: dokładne dopasowanie string-to-string, zero normalizacji/wildcardów — obrona przed open redirect.
- **Authorization code**: hashowany w bazie (SHA-256), jednorazowy przez atomowy `UPDATE ... WHERE used = false RETURNING *`, TTL 60s.
- **Refresh token rotation + reuse detection**: każde użycie rotuje token; użycie już-zrotowanego tokena unieważnia CAŁĄ rodzinę (`family_id`) i emituje `ReuseDetected`. Unieważnienie rodziny działa w niezależnej transakcji (`REQUIRES_NEW`) — inaczej rollback wywołany przez odrzucenie żądania cofnąłby też samo unieważnienie (błąd znaleziony i naprawiony podczas ręcznego testowania end-to-end).
- **Access token (JWT) revocation**: `jti` na blackliście w Valkey z TTL = pozostały czas życia tokena.
- **Key rotation bez przestoju**: nowy klucz ACTIVE (podpisuje), stary RETIRING (nadal w JWKS, tylko do weryfikacji) przez okno overlapu, potem RETIRED.
- **CORS per zarejestrowany redirect_uri klienta** (nie `*`) dla `/token`/`/userinfo`; osobno skonfigurowany origin konsoli admina (`/admin/**`), bo to nie jest klient OAuth.
- **Argon2id** do hashowania haseł/client_secret (Spring Security, jedyne miejsce gdzie framework robi coś więcej niż CSRF/sesję). Hash liczony jest ZAWSZE — także dla nieistniejącego użytkownika/klienta — bo inaczej różnica czasu odpowiedzi sama w sobie jest oracle'em enumeracji.
- **`typ: at+jwt`** (RFC 9068) na access tokenach, weryfikowany na endpointach zasobowych: bez tego ID token i access token są nieodróżnialne (ten sam `iss`, `aud`, klucz podpisujący).
- **Rewokacja i introspekcja tylko własnych tokenów** klienta (RFC 7009 §2.1, RFC 7662 §4) — inaczej dowolny zarejestrowany klient mógł zniszczyć cudzą rodzinę tokenów albo poznać `sub` cudzego użytkownika.
- **Granice transakcji są zapisane, nie domyślane** — [ADR-0005](./docs/adr/0005-transaction-boundaries.md). Zapis, który jest skutkiem ubocznym ODRZUCENIA żądania (audyt reuse detection, zużycie authorization code, unieważnienie rodziny) działa w niezależnej transakcji, inaczej rollback cofa go w tym samym momencie, w którym miał zadziałać.

## Zgodność ze specyfikacją

| RFC / spec | Status |
|---|---|
| RFC 6749 (OAuth 2.0 Core) | ✅ bez implicit/ROPC (usunięte zgodnie z duchem OAuth 2.1) |
| RFC 7636 (PKCE) | ✅ S256 obowiązkowe |
| RFC 7009 (Token Revocation) | ✅ z weryfikacją właściciela tokena (§2.1) |
| RFC 7662 (Token Introspection) | ✅ wołający może sondować wyłącznie własne tokeny (§4) |
| RFC 8414 (Authorization Server Metadata) | ✅ serwowane pod `/.well-known/oauth-authorization-server` i `/.well-known/openid-configuration` |
| OIDC Core 1.0 | ✅ ID Token, `/userinfo`, discovery |
| RFC 9700 (BCP 240, OAuth Security) | ✅ rotacja refresh tokenów, exact redirect match, krótkie TTL kodów |
| RFC 9068 (JWT Profile for Access Tokens) | ✅ `typ: at+jwt`, typ przypięty na endpointach zasobowych |
| OpenID Foundation Conformance Suite | ⏳ konfiguracja gotowa w [`docs/conformance/`](./docs/conformance/), przebieg nieudokumentowany |

## Uruchomienie lokalnie

Wymagania: Docker. (Do budowania bez Dockera: Java 21+, Node 20.19+/22+ — Maven przez `./mvnw`.)

### Wszystko jedną komendą

```bash
cd infra && docker compose up -d
```

Podnosi Postgresa, Valkey i sam serwer (profil `demo`), z healthcheckami i właściwą
kolejnością startu. Serwer na `:8080`, migruje bazę, generuje pierwszy klucz podpisujący
i zasiewa dane demo: user `demo`/`demo1234`, klient `demo-client` (public + PKCE),
`service-client` (client_credentials).

### Frontend

```bash
cd frontend && npm install
VITE_ADMIN_API_KEY=local-demo-admin-key npm run dev:console   # :5173 — panel admina
npm run dev:demo                                              # :5174 — "Acme Notes"
```

Klucz musi zgadzać się z `ADMIN_API_KEY` serwera (compose ustawia `local-demo-admin-key`).

### Backend bez Dockera

```bash
./mvnw -DskipTests install
SPRING_PROFILES_ACTIVE=demo ADMIN_API_KEY=local-demo-admin-key \
  java -jar backend/auth-app/target/auth-server.jar
```

Poza profilem `demo` serwer **odmówi startu**, jeśli sekrety mają nadal wartości domyślne
z repozytorium — patrz `SecretsGuard`.

Potem: otwórz `http://localhost:5174`, zaloguj się jako `demo`/`demo1234`, zatwierdź zgodę.
Panel admina na `http://localhost:5173/dashboard` pokazuje zdarzenia na żywo (spróbuj
przycisku "Symuluj kradzież tokena" w Acme Notes), a `/keys` — oś czasu rotacji kluczy.

### Warto zajrzeć

- `http://localhost:8080/swagger-ui.html` — interaktywna dokumentacja API
- `http://localhost:8080/actuator/prometheus` — metryki (dashboard w `infra/grafana/`)
- `http://localhost:8080/.well-known/openid-configuration` — discovery document

### Testy

```bash
./mvnw verify                    # unit (Surefire) + integracyjne na realnym Postgresie/Valkey (Failsafe)
cd frontend && npm run test      # vitest: decodeJwt, PKCE
k6 run perf/token-throughput.js  # test wydajnościowy (patrz perf/README.md)
```

Testy integracyjne obejmują m.in.: race condition na authorization code (20 równoległych
wątków, dokładnie jeden sukces), dowód, że blokada `SELECT ... FOR UPDATE` faktycznie jest
trzymana przez transakcję wołającego, oraz że zapisy oznaczone jako trwałe przeżywają
rollback, który je wyzwolił (ADR-0005).

## Czego świadomie brakuje (zakres portfolio, nie przeoczenie)

- **OpenID Foundation Conformance Suite** — konfiguracja i znane odchylenia opisane
  w [`docs/conformance/`](./docs/conformance/), ale przebieg nie został jeszcze udokumentowany.
  Wymaga publicznie osiągalnego issuera.
- **Live deployment** — projekt jest skonteneryzowany i startuje jedną komendą, więc wdrożenie
  na Fly.io/Railway jest odblokowane, ale nie zrobione w tej iteracji.
- **Rate limiting jest in-memory** (Caffeine + bucket4j), nie Redis-backed — przy wielu
  instancjach limit mnoży się przez liczbę replik. Rotacja kluczy i sprzątanie danych są już
  single-writer (advisory lock Postgresa), więc to ostatni element bez ochrony przed replikacją.
- **`/admin/**` używa współdzielonego klucza API**, nie modelu ról. Proporcjonalne do instancji
  demonstracyjnej; produkcyjnie potrzebna rola admina z prawdziwymi uprawnieniami.
- **Sequence diagram** z pierwotnego planu zastąpiony live event timeline w dashboardzie —
  ta sama architektura (Observer → SSE), prostsza wizualizacja.

## Co zrobiłbym inaczej w produkcji

- HSM/KMS zamiast klucza szyfrującego z ENV var do ochrony prywatnych kluczy podpisujących w bazie.
- DPoP (RFC 9449) zamiast blacklisty `jti` w Valkey do rewokacji access tokenów — mniej round-tripów.
- Distributed rate limiting (Bucket4j + Valkey) zamiast in-memory, na wypadek wielu instancji.
- Rola admina (nie brak uwierzytelnienia) na `/admin/**`.
- PAR (RFC 9126) i Device Authorization Grant (RFC 8628) jako rozszerzenia protokołu.
- Formalny pentest przed jakimkolwiek produkcyjnym wdrożeniem.
