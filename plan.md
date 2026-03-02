# OAuth2/OIDC Authorization Server — plan implementacji (v2, konkretny)

> Dokument zastępuje wcześniejszą wersję koncepcyjną. Cel: portfolio na stanowisko **senior full-stack** — kod ma pokazywać nie tylko "działa", ale świadome decyzje architektoniczne, znajomość RFC-ów, production-readiness i umiejętność uzasadnienia trade-offów w rozmowie technicznej.
> Wersje bibliotek i stan specyfikacji zweryfikowane na sierpień 2026.

---

## 0. Kryteria sukcesu (co ma być widoczne na koniec)

Zanim rozpiszę fazy — to jest lista, względem której oceniam "gotowe":

- [ ] Wszystkie 3 grant types + PKCE działają end-to-end, weryfikowalne realnym klientem demo (nie tylko Postmanem)
- [ ] **Live, klikalny demo link** (nie tylko GIF w README) — recruiter klika i loguje się w 30 sekund
- [ ] Refresh token reuse detection pokazany na żywo (przycisk "symuluj kradzież tokena")
- [ ] Key rotation z overlap window — zaimplementowana i przetestowana, nie tylko opisana
- [ ] Przejście przez [OpenID Foundation Conformance Suite](https://openid.net/certification/about-conformance-suite/) (profil Basic OP) — zrzut z wynikami w README
- [ ] Tabela zgodności z RFC (6749, 7636, 7009, 7662, 8414, 9700, OIDC Core) w README
- [ ] CI zielony: testy jednostkowe + integracyjne (Testcontainers) + e2e (Playwright)
- [ ] Sekcja "Security considerations" i "What I'd do differently in production" w README
- [ ] 4-6 ADR-ów w `docs/adr/` dokumentujących kluczowe decyzje
- [ ] Coverage >80% w modułach `auth-flows`, `auth-jwt`, `auth-pipeline` (to jest logika, która ma być bezbłędna)

---

## 1. Stack technologiczny (z uzasadnieniem)

### Backend

| Warstwa | Wybór | Wersja | Uzasadnienie |
|---|---|---|---|
| Język | Java | **21 LTS** | Baseline wymagany przez Spring Boot 4 (Jakarta EE 11); szerokie wsparcie IDE/narzędzi. Java 25 LTS istnieje, ale ekosystem (Testcontainers, pluginy) dojrzalszy na 21 — można wspomnieć w README jako świadomy wybór, nie zaległość. |
| Framework | Spring Boot | **4.1.x** (Spring Framework 7, Jakarta EE 11, Hibernate 7.1, Spring Security 7) | Aktualny major. Uwaga: Spring Security 7 zmienia domyślne CSRF — trzeba to jawnie skonfigurować (patrz §7.7), to dobry temat na rozmowę o tym, że śledzisz breaking changes. |
| Build | **Gradle (Kotlin DSL) + version catalog** (`libs.versions.toml`) | Gradle 8.x | Multi-moduł z jednym miejscem na wersje. Maven jest równie poprawnym wyborem — jeśli wolisz Mavena, struktura modułów 1:1 się przenosi (reactor POM zamiast `settings.gradle.kts`). |
| Bezpieczeństwo (nie OAuth) | Spring Security **wyłącznie** do: hashowania haseł, sesji HTTP na `/login`+`/consent`, CSRF na formularzach | 7.x | Cały protokół OAuth/OIDC — ręcznie, bez `spring-authorization-server`. |
| Hashowanie haseł/sekretów | **Argon2id** (`Argon2PasswordEncoder` / Password4j) | — | Zwycięzca Password Hashing Competition, odporny na ataki GPU/ASIC lepiej niż BCrypt. BCrypt (strength ≥12) jako fallback jeśli chcesz uprościć. |
| JWT / JOSE | **Nimbus JOSE+JWT** | **10.9.x** | De facto standard w Javie do RSA/EC signing, JWK/JWKS. Nie pisz własnego RS256 nad `java.security` — ryzyko subtelnych błędów kryptograficznych przewyższa wartość sygnału "zrobiłem to sam". |
| Baza relacyjna | PostgreSQL | **17.x** | Klienci, kody, refresh tokeny, klucze podpisujące, audyt. |
| Cache / dane krótkożyciowe | **Valkey** (nie Redis) | **8.1.x** | Redis od 2024 ma licencję RSALv2/SSPL (od Redis 8 też AGPLv3) — niejednoznaczna dla portfolio pokazywanego pracodawcom. Valkey to fork BSD-3 wspierany przez Linux Foundation/AWS/Google, protokołowo zgodny z Redis, ~8% szybszy. Świadomy wybór wart jednego zdania w README. |
| Migracje DB | **Flyway** | najnowszy | SQL-first, konwencja > konfiguracja. Liquibase tylko jeśli zależy ci na rollbackach — tu niepotrzebne (forward-only wystarcza). |
| Rate limiting | **Bucket4j** + Valkey jako distributed backend | — | Token-bucket per `client_id`/IP na `/token`, `/authorize`, `/login`. |
| Observability | Micrometer + OpenTelemetry (OTLP) → Grafana/Tempo/Prometheus | — | Faza polish — patrz §11. |
| Testy | JUnit 5, AssertJ, Mockito, **Testcontainers** (Postgres + Valkey), RestAssured/MockMvc | — | `@ServiceConnection` (Spring Boot 3.1+) zamiast ręcznego `@DynamicPropertySource`. |
| API docs | springdoc-openapi | — | Generuje OpenAPI 3 spec z kontrolerów → frontend generuje typy TS z tego samego źródła (`openapi-typescript`). Jedno źródło prawdy dla kontraktu. |

### Frontend

| Warstwa | Wybór | Wersja | Uzasadnienie |
|---|---|---|---|
| Framework | React + TypeScript | React **19.2**, TS **6.0** | |
| Build | Vite | najnowszy | |
| Routing | React Router | v7 | |
| Server state | **TanStack Query** | — | Cache’owanie wywołań do admin API, auto-refetch dla dashboardu. |
| Lokalny state | Zustand | — | Lekki, wystarczający do stanu UI (np. stan live sequence diagram). |
| Animacje | **Motion** (dawniej Framer Motion, rebrand połowa 2025) | — | Do animowania strzałek na sequence diagramie. |
| Diagram sekwencji | **Własny SVG + Motion** (nie mermaid.js) | — | Mermaid nie daje kontroli klatka-po-klatce nad pojedynczą strzałką ani hover-payloadów — potrzebne do wymogu z §7 oryginalnego planu. Model diagramu to zwykły JSON opisujący aktorów i kroki (patrz §9). |
| Styling | Tailwind CSS + shadcn/ui | — | Szybkie, spójne, dobry dark mode "za darmo". |
| Wykresy (dashboard) | Recharts | — | Prostsze niż D3 do standardowych wykresów liczby tokenów w czasie. |
| Testy | Vitest + React Testing Library, **Playwright** (e2e) | — | Playwright do pełnego scenariusza: demo-client → login → consent → token → userinfo. |
| Typy API | `openapi-typescript` generowane z backendowego OpenAPI | — | |

### Dlaczego SSE, nie WebSocket (do live diagramu)

Event stream `TokenIssued`/`TokenRevoked`/`ReuseDetected` z backendu do dashboardu jest **jednokierunkowy** (serwer → przeglądarka). Server-Sent Events (`SseEmitter` w Spring MVC, natywny `EventSource` w przeglądarce) to mniej infrastruktury niż WebSocket (brak potrzeby osobnego protokołu/handshake do zarządzania, auto-reconnect wbudowany w przeglądarkę), i można to wdrożyć bez przechodzenia na WebFlux. WebSocket byłby uzasadniony dopiero gdyby dashboard miał też wysyłać dane do serwera w tym samym kanale — tu nie ma takiej potrzeby.

---

## 2. Struktura repozytorium

```
oauth-server/
├── settings.gradle.kts
├── gradle/libs.versions.toml
├── build.gradle.kts
├── backend/
│   ├── auth-core/            # modele domenowe (Client, User, ...), porty repozytoriów (interfejsy)
│   ├── auth-flows/           # TokenGrantStrategy + implementacje (Strategy)
│   ├── auth-jwt/             # JwtBuilder, JwtVerifier, JwkSetProvider, key rotation
│   ├── auth-pipeline/        # Chain of Responsibility — walidacja /authorize i /token
│   ├── auth-oidc/            # IdTokenBuilder, UserInfoService, DiscoveryDocument
│   ├── auth-persistence/     # adaptery repozytoriów: JPA (Postgres) + Valkey (Lettuce/Redisson)
│   ├── auth-web/             # kontrolery REST /authorize /login /consent /token /userinfo, konfiguracja Spring Security
│   ├── auth-admin-api/       # REST + SSE dla panelu admina i wizualizacji
│   └── auth-app/             # moduł uruchomieniowy (main class, application.yml, złożenie wszystkiego)
├── frontend/
│   ├── apps/
│   │   ├── console/          # login, consent, admin dashboard, JWT inspector, sequence diagram, key rotation viz
│   │   └── demo-client/      # przykładowy RP (public client + PKCE) — osobny origin/port
│   └── packages/
│       └── ui/               # współdzielone komponenty (Button, Card, Badge...)
├── infra/
│   ├── docker-compose.yml               # postgres, valkey
│   └── docker-compose.observability.yml # otel-collector, tempo, prometheus, grafana
├── docs/
│   ├── adr/
│   └── architecture.excalidraw
└── README.md
```

**Zależności między modułami backendu** (ważne — to jest to, co pokazuje zrozumienie granic):

```
auth-app
 ├─→ auth-web ─────┬─→ auth-pipeline ─→ auth-core
 │                 ├─→ auth-flows ────→ auth-core, auth-jwt
 │                 └─→ auth-oidc ─────→ auth-core, auth-jwt
 ├─→ auth-admin-api ─→ auth-core
 └─→ auth-persistence → auth-core   (jedyny moduł, który zna Postgres/Valkey)
```

`auth-core` nie zależy od niczego — to czyste interfejsy i modele domenowe (porty w sensie architektury heksagonalnej). `auth-persistence` jest jedynym miejscem z adnotacjami JPA/Spring Data. Dzięki temu testy jednostkowe `auth-flows`/`auth-pipeline` mockują repozytoria bez podnoszenia kontekstu Springa.

---

## 3. Model danych — pełny DDL (Flyway `V1__init_schema.sql`)

```sql
CREATE EXTENSION IF NOT EXISTS pgcrypto; -- gen_random_uuid()

CREATE TABLE clients (
    id                          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    client_id                   VARCHAR(255) NOT NULL UNIQUE,
    client_secret_hash          VARCHAR(255),              -- NULL dla public clients
    name                        VARCHAR(255) NOT NULL,
    is_confidential             BOOLEAN NOT NULL DEFAULT true,
    redirect_uris               TEXT[] NOT NULL,
    allowed_grant_types         TEXT[] NOT NULL,
    allowed_scopes              TEXT[] NOT NULL,
    token_endpoint_auth_method  VARCHAR(50) NOT NULL DEFAULT 'client_secret_basic',
    created_at                  TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at                  TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE users (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    username        VARCHAR(255) NOT NULL UNIQUE,
    email           VARCHAR(255) NOT NULL UNIQUE,
    password_hash   VARCHAR(255) NOT NULL,
    email_verified  BOOLEAN NOT NULL DEFAULT false,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Authorization code: przechowywany WYŁĄCZNIE jako hash (SHA-256 hex),
-- analogicznie do haseł — wyciek bazy nie ujawnia użytecznych kodów.
CREATE TABLE authorization_codes (
    id                      UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    code_hash               VARCHAR(64) NOT NULL UNIQUE,
    client_id               VARCHAR(255) NOT NULL REFERENCES clients(client_id),
    user_id                 UUID NOT NULL REFERENCES users(id),
    redirect_uri            TEXT NOT NULL,
    scope                   TEXT NOT NULL,
    code_challenge          VARCHAR(128) NOT NULL,
    code_challenge_method   VARCHAR(10) NOT NULL DEFAULT 'S256',
    nonce                   VARCHAR(255),
    used                    BOOLEAN NOT NULL DEFAULT false,
    expires_at              TIMESTAMPTZ NOT NULL,          -- issued_at + 60s
    created_at              TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX idx_auth_codes_lookup ON authorization_codes(code_hash) WHERE used = false;

-- Refresh token: family_id spina cały łańcuch rotacji -> klucz do reuse detection.
CREATE TABLE refresh_tokens (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    token_hash      VARCHAR(64) NOT NULL UNIQUE,   -- HMAC-SHA256(secret, token) hex
    family_id       UUID NOT NULL,
    parent_token_id UUID REFERENCES refresh_tokens(id),
    client_id       VARCHAR(255) NOT NULL REFERENCES clients(client_id),
    user_id         UUID NOT NULL REFERENCES users(id),
    scope           TEXT NOT NULL,
    issued_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at      TIMESTAMPTZ NOT NULL,
    revoked         BOOLEAN NOT NULL DEFAULT false,
    revoked_reason  VARCHAR(30)                    -- ROTATED | REUSE_DETECTED | LOGOUT | ADMIN
);
CREATE INDEX idx_refresh_family ON refresh_tokens(family_id);
CREATE INDEX idx_refresh_lookup ON refresh_tokens(token_hash) WHERE revoked = false;

-- Klucze podpisujące JWT. Prywatny klucz szyfrowany AES-GCM kluczem z env/KMS
-- (w produkcji: HSM/Vault — patrz §16 "co inaczej w produkcji").
CREATE TABLE signing_keys (
    kid             VARCHAR(64) PRIMARY KEY,
    algorithm       VARCHAR(10) NOT NULL,           -- RS256 | ES256
    public_key_jwk  JSONB NOT NULL,
    private_key_enc BYTEA NOT NULL,
    status          VARCHAR(20) NOT NULL,           -- ACTIVE | RETIRING | RETIRED
    active_from     TIMESTAMPTZ NOT NULL,
    active_until    TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Zapamiętana zgoda użytkownika na scope'y dla danego klienta (pomija ekran consent przy powrocie).
CREATE TABLE consents (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id     UUID NOT NULL REFERENCES users(id),
    client_id   VARCHAR(255) NOT NULL REFERENCES clients(client_id),
    scope       TEXT NOT NULL,
    granted_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at  TIMESTAMPTZ NOT NULL,               -- granted_at + 90 dni
    UNIQUE (user_id, client_id)
);

-- Audyt zdarzeń bezpieczeństwa -> zasila admin dashboard.
CREATE TABLE audit_events (
    id          BIGSERIAL PRIMARY KEY,
    event_type  VARCHAR(50) NOT NULL,   -- TOKEN_ISSUED | TOKEN_REVOKED | REUSE_DETECTED | LOGIN_FAILED | KEY_ROTATED
    client_id   VARCHAR(255),
    user_id     UUID,
    metadata    JSONB,
    occurred_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX idx_audit_occurred ON audit_events(occurred_at DESC);
```

**Uwaga — nie ma tabeli `access_tokens`.** Access tokeny to samopodpisujące się JWT (nie referencyjne), więc nie ma potrzeby trzymać ich w Postgresie. Do RFC 7009 (revocation) i wczesnego unieważnienia mimo statelessności JWT służy blacklist w Valkey (patrz §7.5) — to świadomy trade-off, warty jednego zdania w README.

### Klucze w Valkey (dane krótkożyciowe, nie SQL)

| Klucz | Wartość | TTL | Cel |
|---|---|---|---|
| `authz_session:{sessionId}` | JSON: `client_id, redirect_uri, response_type, scope, state, code_challenge, code_challenge_method, nonce, user_id?` | 600s | Stan pomiędzy `/authorize` → `/login` → `/consent`, żeby nie przepychać surowych parametrów OAuth przez ukryte pola formularza. |
| `revoked_jti:{jti}` | `"1"` | = pozostały czas życia access tokena | Blacklist do wczesnej rewokacji JWT. |
| `login_attempts:{username}` | licznik | 900s | Podstawowa ochrona przed brute-force (5 prób → lockout 15 min). |
| `ratelimit:{bucket-key}` | Bucket4j state | wg konfiguracji bucketu | Distributed rate limiting między instancjami. |

---

## 4. Wzorce projektowe — konkretne interfejsy

### Strategy + Factory (grant types)

```java
public interface TokenGrantStrategy {
    String grantType(); // "authorization_code" | "client_credentials" | "refresh_token"
    TokenResponse issueTokens(TokenRequest request);
}

public interface TokenGrantStrategyFactory {
    TokenGrantStrategy resolve(String grantType); // throws UnsupportedGrantTypeException -> unsupported_grant_type
}
```

### Template Method (szkielet wspólny dla flow)

```java
public abstract class AbstractTokenFlow implements TokenGrantStrategy {

    public final TokenResponse issueTokens(TokenRequest request) {
        FlowContext ctx = validate(request);        // np. sprawdzenie code_verifier vs code_challenge
        Principal principal = authenticate(ctx);     // client credentials / user z auth code / refresh token
        authorize(principal, ctx);                   // scope <= allowed_scopes klienta
        return buildTokens(principal, ctx);           // JwtBuilder + ewentualny refresh token
    }

    protected abstract FlowContext validate(TokenRequest request);
    protected abstract Principal authenticate(FlowContext ctx);
    protected abstract void authorize(Principal principal, FlowContext ctx);
    protected abstract TokenResponse buildTokens(Principal principal, FlowContext ctx);
}
```

### Chain of Responsibility (walidacja `/authorize`)

```java
public interface AuthorizeRequestHandler {
    void handle(AuthorizeRequestContext ctx); // rzuca AuthorizeValidationException albo woła next()
}
```

Kolejność w łańcuchu (kolejność ma znaczenie — patrz §7.2 dlaczego redirect URI musi być zwalidowany **przed** czymkolwiek, co mogłoby przekierować z błędem):

1. `ClientValidationHandler` — czy `client_id` istnieje
2. `RedirectUriValidationHandler` — exact match przeciw zarejestrowanej liście (jedyny handler, po którym błąd **nie** może zrobić redirectu — patrz §7.2)
3. `ResponseTypeValidationHandler` — tylko `code` (OAuth 2.1 nie zna `token`/implicit)
4. `ScopeValidationHandler` — żądany scope ⊆ `allowed_scopes` klienta
5. `PkceValidationHandler` — `code_challenge` obecny, `code_challenge_method=S256` (odrzucamy `plain` — patrz §7.1)

### Builder (JWT)

```java
Jwt accessToken = JwtBuilder.create()
    .issuer("https://auth.example.com")
    .subject(user.id().toString())
    .audience(client.clientId())
    .claim("scope", scope)
    .claim("client_id", client.clientId())
    .jwtId(UUID.randomUUID().toString())
    .expiresIn(Duration.ofMinutes(10))
    .signWith(keyProvider.activeSigningKey())   // wybiera ACTIVE kid
    .build();
```

### Observer (eventy bezpieczeństwa → audyt + live wizualizacja)

```java
public sealed interface AuthEvent permits TokenIssued, TokenRevoked, ReuseDetected, LoginFailed, KeyRotated {}

public record TokenIssued(String clientId, String userId, String jti, String grantType, Instant at) implements AuthEvent {}
public record ReuseDetected(String clientId, String userId, UUID familyId, Instant at) implements AuthEvent {}
// ...

// Dwaj niezależni słuchacze tego samego eventu:
class AuditPersistenceListener  { @EventListener void on(AuthEvent e) { /* zapis do audit_events */ } }
class SseBroadcastListener      { @EventListener void on(AuthEvent e) { /* push do /admin/events */ } }
```

---

## 5. Endpointy — pełne kontrakty

Format błędów zgodny z RFC 6749 §5.2 wszędzie, gdzie dotyczy:
```json
{ "error": "invalid_grant", "error_description": "authorization code expired or already used" }
```

### `GET /authorize`

Query: `response_type=code&client_id=...&redirect_uri=...&scope=openid+profile&state=...&code_challenge=...&code_challenge_method=S256&nonce=...`

- Sukces walidacji → `302` do `/login?session=<authz_session_id>` (sesja w Valkey, patrz §3)
- Błąd **przed** potwierdzeniem `redirect_uri` (nieznany `client_id`, `redirect_uri` niedopasowany) → `400` z HTML/JSON błędu, **bez redirectu** (open redirect prevention, patrz §7.2)
- Błąd **po** potwierdzeniu `redirect_uri` (np. zły `response_type`, brak PKCE) → `302` do `redirect_uri?error=invalid_request&error_description=...&state=...`

### `POST /login`

Body: `{ session, username, password }` → po sukcesie: aktualizacja `authz_session` o `user_id`, `302` do `/consent?session=...`. Po 5 błędnych próbach dla danego `username` w 15 min → `429`.

### `POST /consent`

Body: `{ session, approved: boolean, scopes: string[] }` → generuje `authorization_code`, zapisuje w Postgresie (hash), `302` do `{redirect_uri}?code=...&state=...`. Jeśli `approved=false` → `302` do `{redirect_uri}?error=access_denied&state=...`.

### `POST /token`

Content-Type: `application/x-www-form-urlencoded`. Autentykacja klienta: `Authorization: Basic` (client_secret_basic) lub pola `client_id`/`client_secret` w body (client_secret_post) — dla public clients brak sekretu, PKCE jest substytutem.

**grant_type=authorization_code**
```
grant_type=authorization_code&code=...&redirect_uri=...&client_id=...&code_verifier=...
```
**grant_type=client_credentials**
```
grant_type=client_credentials&scope=...
```
(wymaga confidential client — brak `code_verifier`/user, tylko autentykacja klienta)

**grant_type=refresh_token**
```
grant_type=refresh_token&refresh_token=...&scope=...   (scope opcjonalny podzbiór oryginalnego)
```

Sukces (`200`):
```json
{
  "access_token": "eyJ...",
  "token_type": "Bearer",
  "expires_in": 600,
  "refresh_token": "opaque-base64url...",
  "scope": "openid profile email",
  "id_token": "eyJ..."   // tylko gdy scope zawierał "openid"
}
```

Błędy: `400 invalid_request|invalid_grant|invalid_scope|unsupported_grant_type`, `401 invalid_client`.

### `POST /token/introspect` (RFC 7662)

Body: `token=...`. Autoryzacja: resource server autentykuje się jak klient. Odpowiedź:
```json
{ "active": true, "scope": "openid profile", "client_id": "...", "sub": "...", "exp": 1737654321 }
```
lub `{ "active": false }` gdy token wygasł, jest na blackliście (`revoked_jti`) albo ma zły podpis.

### `POST /token/revoke` (RFC 7009)

Body: `token=...&token_type_hint=refresh_token|access_token`. Zawsze `200` (nawet dla nieistniejącego tokena — nie ujawniamy istnienia tokenów). Dla refresh tokena: unieważnia cały `family_id`. Dla access tokena: dopisuje `jti` do `revoked_jti` w Valkey z TTL = pozostały czas życia.

### `GET /userinfo`

Header: `Authorization: Bearer <access_token>`. Zwraca claimy zależne od przyznanego scope (`profile` → `name`, `email` → `email`+`email_verified`), zawsze `sub`.

### `GET /.well-known/openid-configuration`

```json
{
  "issuer": "https://auth.example.com",
  "authorization_endpoint": "https://auth.example.com/authorize",
  "token_endpoint": "https://auth.example.com/token",
  "userinfo_endpoint": "https://auth.example.com/userinfo",
  "jwks_uri": "https://auth.example.com/.well-known/jwks.json",
  "revocation_endpoint": "https://auth.example.com/token/revoke",
  "introspection_endpoint": "https://auth.example.com/token/introspect",
  "response_types_supported": ["code"],
  "grant_types_supported": ["authorization_code", "client_credentials", "refresh_token"],
  "subject_types_supported": ["public"],
  "id_token_signing_alg_values_supported": ["RS256", "ES256"],
  "code_challenge_methods_supported": ["S256"],
  "token_endpoint_auth_methods_supported": ["client_secret_basic", "client_secret_post", "none"],
  "scopes_supported": ["openid", "profile", "email"],
  "claims_supported": ["sub", "iss", "aud", "exp", "iat", "name", "email", "email_verified"]
}
```

### `GET /.well-known/jwks.json`

```json
{ "keys": [
  { "kty": "RSA", "kid": "2026-08-a1b2", "use": "sig", "alg": "RS256", "n": "...", "e": "AQAB" },
  { "kty": "RSA", "kid": "2026-07-c3d4", "use": "sig", "alg": "RS256", "n": "...", "e": "AQAB" }
]}
```
(dwa klucze widoczne podczas okna overlap — patrz §7.6)

### Admin API (`auth-admin-api`, wymaga roli admina)

| Endpoint | Opis |
|---|---|
| `GET /admin/clients`, `POST /admin/clients` | CRUD klientów |
| `GET /admin/sessions` | aktywne refresh token families |
| `POST /admin/sessions/{familyId}/revoke` | ręczna rewokacja (do demo "symuluj kradzież") |
| `GET /admin/events` | **SSE** — strumień `AuthEvent` do live sequence diagram / dashboardu |
| `GET /admin/stats/tokens-issued?window=24h` | dane do wykresu Recharts |

---

## 6. Bezpieczeństwo — mechanizmy dokładnie

### 6.1 PKCE — S256 wyłącznie

`code_challenge_method=plain` jest **odrzucany** (`invalid_request`), mimo że RFC 7636 dopuszcza `plain` jako opcję. Uzasadnienie do README: `plain` chroni tylko przed atakującym, który nie widział oryginalnego requestu do `/authorize` — w praktyce prawie żaden realny atak nie jest tym blokowany, a projekt buduje się od zera pod OAuth 2.1, które i tak zmierza do wymagania S256. PKCE jest **obowiązkowe dla wszystkich klientów**, także confidential — nie tylko SPA/mobile, zgodnie z aktualnym duchem OAuth 2.1 draft i RFC 9700 (BCP 240): obrona w głębi, bo confidential client też może mieć wyciekły `client_secret`.

### 6.2 Redirect URI — dokładne string matching

Porównanie **bajt-po-bajcie** zarejestrowanego URI z żądanym, bez normalizacji ścieżki, bez dopasowania prefiksu/wildcard. `https://app.com/callback` ≠ `https://app.com/callback/` ≠ `https://app.com/callback?x=1`. Handler `RedirectUriValidationHandler` musi wykonać się **przed** jakąkolwiek logiką, która mogłaby zwrócić błąd przez redirect — jeśli `redirect_uri` jest niezaufany, błąd renderuje się jako strona HTML/JSON na `/authorize`, nigdy jako redirect (klasyczny wektor open redirect).

### 6.3 Authorization code — jednorazowość i race condition

Kod przechowywany jako `SHA-256(code)` (jak hasło). Wymiana kodu na token to **atomowy UPDATE**:

```sql
UPDATE authorization_codes
SET used = true
WHERE code_hash = $1 AND used = false AND expires_at > now()
RETURNING client_id, user_id, redirect_uri, scope, code_challenge, code_challenge_method;
```

Dzięki `WHERE used = false` + `RETURNING` w jednej instrukcji, Postgres gwarantuje, że przy dwóch równoległych requestach tylko jeden dostanie wiersz zwrotny (optimistic locking na poziomie silnika bazy, bez jawnego `SELECT ... FOR UPDATE`). Drugi request dostaje pusty wynik → `invalid_grant`. TTL kodu: **60 sekund** (rekomendacja OAuth 2.1: jak najkrótszy, maks. kilka minut).

### 6.4 Refresh Token Rotation + Reuse Detection — algorytm krok po kroku

1. Klient wysyła `refresh_token=T`.
2. `SELECT * FROM refresh_tokens WHERE token_hash = HMAC(T) FOR UPDATE` (blokada wiersza na czas transakcji).
3. Jeśli `revoked = true` → **to jest reuse** (token już był użyty i zrotowany albo jawnie unieważniony):
   - `UPDATE refresh_tokens SET revoked = true, revoked_reason = 'REUSE_DETECTED' WHERE family_id = $1 AND revoked = false` — unieważnij **cały** łańcuch, nie tylko ten token.
   - Emituj `ReuseDetected` (Observer) → audyt + SSE do dashboardu.
   - Zwróć `invalid_grant` (nie zdradzaj że to konkretnie reuse — ta sama odpowiedź co "token nieznany").
4. Jeśli `expires_at < now()` → `invalid_grant` (zwykłe wygaśnięcie).
5. W przeciwnym razie: `UPDATE ... SET revoked = true, revoked_reason = 'ROTATED' WHERE id = $current`, `INSERT` nowego wiersza z tym samym `family_id`, `parent_token_id = current.id`, nowym `expires_at`.
6. Zwróć nowy access token + nowy refresh token.

**Parametry TTL:** absolutny limit rodziny — 30 dni od pierwszego wydania w rodzinie; dodatkowo token wygasa, jeśli nieużyty 14 dni (idle timeout) — każda rotacja odświeża idle timeout, ale nie absolutny limit.

### 6.5 Rewokacja access tokenów mimo że to JWT (statelessność vs RFC 7009)

Czysty JWT nie da się "usunąć" przed `exp`. Rozwiązanie: `jti` unieważnionego tokena trafia do Valkey (`revoked_jti:{jti}`) z TTL równym pozostałemu czasowi życia tokena (żeby klucz sam zniknął po naturalnym wygaśnięciu — brak wiecznie rosnącej blacklisty). Introspection (`/token/introspect`) i middleware resource serverów **muszą** sprawdzać tę blacklistę oprócz weryfikacji podpisu — to jest świadomy kompromis między wydajnością czystego JWT a możliwością natychmiastowej rewokacji, warty jednego akapitu w README ("What I'd do differently": przy dużej skali — krótsze TTL access tokenów zamiast blacklisty, albo DPoP).

### 6.6 Key rotation bez przestoju

- Harmonogram: nowy klucz generowany co **30 dni** (scheduled job), status `ACTIVE`.
- Poprzedni klucz przechodzi w `RETIRING`: nadal w JWKS (do weryfikacji), ale nieużywany do podpisywania nowych tokenów.
- `RETIRING → RETIRED` (znika z JWKS) dopiero po czasie = **max TTL access tokena wydanego tym kluczem + margines** (np. 10 min + 1h bufora = wystarczy 2h po rotacji, ale zostawiamy 24h dla bezpieczeństwa zegara/opóźnień).
- `kid` = `{data-rotacji}-{losowe 4 znaki hex}`, generowany deterministycznie, żeby był czytelny w JWKS demo.
- Prywatny klucz w bazie: `AES-256-GCM` z kluczem szyfrującym (KEK) z ENV var (`SIGNING_KEY_ENCRYPTION_SECRET`) — w README jasno napisane, że w produkcji to powinien być KMS/Vault/HSM, tu jest to symulowane celowo prostym rozwiązaniem.

### 6.7 CSRF — dwa różne mechanizmy, nie mylić

- **OAuth `state`** — generowany i weryfikowany przez **klienta** (demo-client-app), nie przez authorization server. Rola serwera: tylko wiernie odbić `state` z powrotem w redirect. To chroni klienta przed CSRF na jego callbacku, nie chroni serwera.
- **CSRF na `/login` i `/consent`** (własne formularze HTML/SPA serwera autoryzacji) — osobny mechanizm: `CookieCsrfTokenRepository` ze Spring Security (double-submit cookie), bo Spring Security 7 zmienia domyślą konfigurację CSRF i trzeba to jawnie zadeklarować dla ścieżek `/login`, `/consent` (a wyłączyć dla czysto JSON-owych `/token`, `/introspect`, `/revoke`, gdzie CSRF nie ma zastosowania — to autentykacja klienta, nie sesja przeglądarki).

### 6.8 Rate limiting (Bucket4j + Valkey)

| Endpoint | Limit | Klucz bucketu |
|---|---|---|
| `POST /token` | 30 req/min | `client_id` (fallback: IP dla nieznanego klienta) |
| `GET /authorize` | 60 req/min | IP |
| `POST /login` | 5 nieudanych prób / 15 min | `username` (lockout, nie tylko throttle) |
| `POST /token/introspect` | 60 req/min | `client_id` |

Przekroczenie → `429` + `Retry-After`.

### 6.9 CORS

`/token` i `/userinfo` muszą być dostępne z przeglądarki dla **public clients** (SPA robi wymianę code→token bezpośrednio z JS, bez backendu pośredniczącego). CORS skonfigurowany per zarejestrowany `redirect_uri` origin klienta (nie `*`), tylko dla metod i nagłówków faktycznie używanych (`Content-Type`, `Authorization`).

### 6.10 Zgodność z RFC — tabela do README

| RFC / spec | Zakres | Status |
|---|---|---|
| RFC 6749 | OAuth 2.0 Core | ✅ (bez implicit, bez ROPC — usunięte zgodnie z OAuth 2.1) |
| RFC 7636 | PKCE | ✅ S256 obowiązkowe dla wszystkich klientów |
| RFC 7009 | Token Revocation | ✅ |
| RFC 7662 | Token Introspection | ✅ |
| RFC 8414 | Authorization Server Metadata | ✅ (`/.well-known/openid-configuration` pełni obie role) |
| RFC 9700 (BCP 240) | OAuth 2.0 Security BCP | ✅ rotacja refresh tokenów, exact redirect match, krótkie TTL kodów |
| OIDC Core 1.0 | ID Token, UserInfo, Discovery | ✅ |
| RFC 9126 (PAR) | Pushed Authorization Requests | ⏳ stretch goal, §14 Faza 6 |
| RFC 9449 (DPoP) | Sender-constrained tokens | ⏳ stretch goal, §14 Faza 6 |

---

## 7. Architektura eventów real-time (do wizualizacji)

```
Flow (np. RefreshTokenFlow) --domain event--> ApplicationEventPublisher
        │
        ├──> AuditPersistenceListener --> INSERT audit_events
        └──> SseBroadcastListener ------> emitter.send(event) do wszystkich
                                            połączonych klientów /admin/events
```

Format eventu wysyłanego przez SSE (JSON, jedna linia `data:` na event):
```json
{ "type": "REUSE_DETECTED", "clientId": "demo-client", "familyId": "...", "at": "2026-08-23T20:11:04Z" }
```

Frontend (`console`) trzyma `EventSource` otwarty na `/admin/events`, mapuje eventy na kroki animacji sequence diagramu i wpisy w Token Lifecycle Timeline. Model diagramu sekwencji to zwykła struktura danych (nie framework diagramowy):

```ts
type SequenceStep = {
  from: 'browser' | 'demo-client' | 'auth-server';
  to: 'browser' | 'demo-client' | 'auth-server';
  label: string;
  payload?: Record<string, unknown>; // pokazywane w tooltipie po najechaniu
  timestamp: string;
};
```

---

## 8. Frontend — architektura komponentów

### `apps/console`

- `SequenceDiagramView` — renderuje `SequenceStep[]` jako SVG (3 lifelines: Browser, Demo Client, Auth Server), strzałki animowane `Motion`, hover → tooltip z payloadem.
- `JwtInspector` — pole tekstowe (auto-fill z ostatnio wydanego tokena przez SSE) → dekoduje na 3 kolorowe sekcje (header/payload/signature), tooltips per claim.
- `TokenLifecycleTimeline` — oś czasu per `family_id`: issue → refresh → rotate, przycisk "Symuluj kradzież tokena" (wywołuje ponownie stary, już zrotowany refresh token) → czerwony marker `REUSE DETECTED`.
- `KeyRotationVisualizer` — timeline kluczy z `signing_keys`, pasy `ACTIVE`/`RETIRING`/`RETIRED` z adnotacją overlapu.
- `AdminDashboard` — lista klientów, aktywne sesje, wykres (Recharts) liczby wydanych tokenów, tabela ostatnich `audit_events`.
- Routing: `/login`, `/consent`, `/dashboard`, `/inspector`, `/demo` (widok z sequence diagramem na żywo).

### `apps/demo-client`

Osobna aplikacja (inny port/origin — celowo, żeby uczciwie pokazać granicę cross-origin) — **public client z PKCE**, bez własnego backendu: generuje `code_verifier`/`code_challenge` w przeglądarce, przekierowuje do `/authorize`, po powrocie wymienia `code` na token bezpośrednio z JS (`fetch('/token', ...)`), pokazuje token i wywołuje `/userinfo`.

---

## 9. Testy — strategia i konkretne przypadki

### Backend — jednostkowe
Każda `TokenGrantStrategy`, każdy `AuthorizeRequestHandler`, `JwtBuilder`/`JwtVerifier`, logika rotacji kluczy — z mockowanymi repozytoriami (moduły `auth-core`/`auth-flows`/`auth-pipeline`/`auth-jwt` nie potrzebują Springa do testów).

### Backend — integracyjne (Testcontainers: Postgres + Valkey, `@ServiceConnection`)
Konkretna lista przypadków, które **muszą** być testami, nie tylko "happy path":

- [ ] Wymiana authorization code → token, poprawny `code_verifier`
- [ ] Wymiana z **błędnym** `code_verifier` → `invalid_grant`
- [ ] **Race condition**: dwa równoległe wątki wymieniają ten sam kod → dokładnie jeden sukces, drugi `invalid_grant`
- [ ] `redirect_uri` niedokładnie dopasowany (trailing slash, dodatkowy segment) → błąd bez redirectu
- [ ] Refresh token rotation: użycie starego (już zrotowanego) tokena → `invalid_grant` + cała rodzina unieważniona (sprawdzić w DB, że wszystkie tokeny rodziny mają `revoked=true`)
- [ ] `client_credentials` bez poprawnego sekretu → `401 invalid_client`
- [ ] Token podpisany kluczem `RETIRING` nadal weryfikuje się poprawnie po rotacji
- [ ] `/token/introspect` zwraca `active:false` dla tokena na blackliście mimo niewygasłego `exp`
- [ ] `/token/revoke` na refresh tokenie unieważnia całą rodzinę
- [ ] Scope żądany szerszy niż `allowed_scopes` klienta → `invalid_scope`
- [ ] PKCE z `code_challenge_method=plain` → odrzucone
- [ ] Rate limit: 31. request do `/token` w minutę → `429`
- [ ] Discovery document i JWKS są syntaktycznie poprawne i zgodne z realną konfiguracją serwera (test kontraktowy, nie hardcodowany JSON)

### Zewnętrzna walidacja (mocny punkt do CV)
Uruchomienie [OpenID Foundation Conformance Suite](https://gitlab.com/openid/conformance-suite) lokalnie przez Docker Compose przeciwko własnej instancji, profil **Basic OP** — zrzut wyniku (nawet częściowy) do README z komentarzem które testy przechodzą / które świadomie pominięte i dlaczego.

### Frontend
- Vitest + RTL: `JwtInspector` (dekodowanie różnych tokenów), `SequenceDiagramView` (renderuje poprawną liczbę kroków dla danego inputu).
- Playwright e2e: pełny scenariusz `demo-client` → login → consent → redirect z code → token → `/userinfo`, oraz osobny scenariusz "symuluj kradzież tokena" kończący się widocznym markerem reuse.

---

## 10. Observability i operacje

- Micrometer Observation API + OpenTelemetry (OTLP) → `docker-compose.observability.yml`: OTel Collector, Grafana Tempo (traces), Prometheus (metrics), Grafana (dashboards). To osobny compose plik, uruchamiany opcjonalnie — nie obciąża podstawowego dev loop.
- Structured logging (Logback JSON encoder) z correlation id (trace id z Micrometer Tracing) w każdym logu — istotne przy debugowaniu race condition z §6.3.
- Spring Actuator: `/actuator/health`, `/actuator/health/readiness` (do liveness/readiness probe, gdyby wrzucić na k8s).
- Custom span na każdą fazę flow (`validate`, `authenticate`, `authorize`, `issueTokens`) — pokazuje gdzie realnie schodzi czas przy wymianie tokena.

---

## 11. CI/CD i deployment

### GitHub Actions
1. **backend**: `./gradlew check` (unit + integration z Testcontainers — GH Actions ma Docker natywnie, nie trzeba DinD), build obrazu Docker, push do GHCR.
2. **frontend**: lint + `vitest run` + `playwright test` (przeciw backendowi odpalonemu w kontenerze w tym samym jobie) + build.
3. Oba joby równolegle, tag release → publikacja obrazów.

### Deployment (żeby recruiter miał **klikalny link**, nie tylko GIF)
Rekomendacja: **Fly.io** (natywny Docker, tani/darmowy tier, szybki deploy) lub Railway — obie umożliwiają Postgres + Redis-compatible (Valkey obraz Docker) jako dodane serwisy. Przy starcie aplikacji: `CommandLineRunner`/Flyway seed danych demo (1 demo user, `demo-client` public + PKCE, `service-client` confidential dla client_credentials) — recruiter loguje się od razu bez rejestracji.

---

## 12. Dokumentacja

### README — struktura
1. Elevator pitch (1 akapit) + **link do live demo** + GIF/wideo (30-60s) sequence diagramu w akcji
2. Diagram architektury (moduły + przepływ danych) — `docs/architecture.excalidraw` wyeksportowany jako PNG
3. Tabela zgodności z RFC (§6.10)
4. Sekcja "Security considerations" — edge case'y z §6, z uzasadnieniem "dlaczego tak"
5. Jak uruchomić lokalnie (`docker compose up`, seed danych)
6. Wyniki OpenID Conformance Suite
7. "What I'd do differently in production" (§16)

### ADR (`docs/adr/`) — proponowane tytuły
- `0001-no-spring-authorization-server.md` — dlaczego implementacja od zera, a nie konfiguracja gotowego serwera
- `0002-opaque-refresh-tokens-vs-jwt.md` — dlaczego refresh token jest losowym opaque tokenem, a nie JWT
- `0003-valkey-over-redis.md` — licencja + wydajność
- `0004-pkce-required-for-all-clients.md`
- `0005-sse-over-websocket-for-live-events.md`
- `0006-jwt-blacklist-for-early-revocation.md` — trade-off statelessności

---

## 13. Harmonogram — fazy z konkretnymi zadaniami

### Faza 0 — Setup (2-3 dni, wcześniej pomijana, ale krytyczna)
- [ ] Szkielet repo (Gradle multi-moduł, `libs.versions.toml`)
- [ ] `docker-compose.yml` (Postgres + Valkey) + Flyway `V1__init_schema.sql`
- [ ] Szkielet frontend (`pnpm` workspace, oba `apps/*` z pustym `App.tsx`)
- [ ] CI: pipeline uruchamiający `./gradlew check` na pustym projekcie (żeby nie trzeba było tego dogadywać później)
- **DoD:** `docker compose up` + `./gradlew bootRun` daje działający pusty Spring Boot na Postgresie; CI zielony na pustym repo.

### Faza 1 — Fundament (tydz. 1-2)
- [ ] Encje domenowe w `auth-core` (Client, User, ...) — czyste rekordy/klasy, zero adnotacji frameworkowych
- [ ] Porty repozytoriów (interfejsy) w `auth-core`, implementacje JPA w `auth-persistence`
- [ ] Rejestracja klientów — na start statyczny seed (Flyway `V2__seed_demo_clients.sql`), CRUD w admin API później
- [ ] `AuthorizeRequestHandler` chain (bez PKCE jeszcze) + `GET /authorize` zwracający 302 do `/login`
- [ ] `/login` z sesją Spring Security (tylko do uwierzytelnienia usera, nie do OAuth)
- **DoD:** request do `/authorize` z poprawnymi parametrami kończy się stroną logowania; złe `redirect_uri` nie robi redirectu.

### Faza 2 — Core flows (tydz. 2-3)
- [ ] `PkceValidationHandler` (S256 only)
- [ ] `AuthorizationCodeFlow`, `ClientCredentialsFlow` (Strategy + Template Method)
- [ ] Atomowy UPDATE...RETURNING dla wymiany kodu (§6.3) + test race condition
- [ ] `/consent` (ekran zgody, zapis do `consents`)
- [ ] `POST /token` spinający wszystko przez `TokenGrantStrategyFactory`
- **DoD:** pełny authorization code + PKCE flow działa end-to-end z Postmana; client_credentials zwraca token bez usera.

### Faza 3 — Tokeny i bezpieczeństwo (tydz. 3-4)
- [ ] `auth-jwt`: `JwtBuilder`, generacja pary kluczy RS256, `JwkSetProvider`
- [ ] `RefreshTokenFlow` + rotacja + reuse detection (§6.4) — **z testem integracyjnym na to konkretnie**
- [ ] `/.well-known/jwks.json`, key rotation job + `KeyRotationVisualizer`-ready dane
- [ ] `/token/introspect`, `/token/revoke` + blacklist w Valkey (§6.5)
- [ ] Bucket4j rate limiting na `/token`, `/login`
- **DoD:** przycisk "symuluj kradzież" w konsoli faktycznie unieważnia całą rodzinę tokenów, widoczne w DB i w audycie.

### Faza 4 — OIDC layer (tydz. 4-5)
- [ ] `IdTokenBuilder` (claimy: sub, aud, exp, iat, nonce, auth_time)
- [ ] `/userinfo`
- [ ] `/.well-known/openid-configuration`
- [ ] Standard scopes: openid/profile/email + mapowanie na claimy usera
- **DoD:** przejście podstawowego profilu OpenID Conformance Suite (Basic OP) bez krytycznych failów.

### Faza 5 — Wizualizacja i frontend (tydz. 5-6)
- [ ] `apps/demo-client` (public client + PKCE, bez backendu)
- [ ] SSE `/admin/events` + `SequenceDiagramView` konsumujący na żywo
- [ ] `JwtInspector`, `TokenLifecycleTimeline`, `KeyRotationVisualizer`, `AdminDashboard`
- [ ] Nagranie demo (30-60s), README z linkiem do live deploy
- **DoD:** kryteria z §0 spełnione.

### Faza 6 — Stretch goals (opcjonalna, jeśli zostaje czas — mocno podnosi "senior" sygnał)
- [ ] **PAR** (RFC 9126) — `pushed_authorization_requests`
- [ ] **DPoP** (RFC 9449) — sender-constrained access tokens
- [ ] Device Authorization Grant (RFC 8628)
- [ ] `private_key_jwt` jako alternatywna metoda autentykacji klienta (asymetryczna, bez współdzielonego sekretu)
- [ ] Passkeys/WebAuthn zamiast hasła na `/login`

---

## 14. Ryzyka i mitigacje

| Ryzyko | Mitigacja |
|---|---|
| Kryptografia "działa, ale źle" (subtelny błąd w weryfikacji podpisu/PKCE) | Nimbus JOSE+JWT zamiast własnej implementacji; testy z wektorami z RFC gdzie dostępne |
| Race condition trudny do odtworzenia w teście | Testcontainers + jawne uruchomienie N równoległych wątków przeciw tej samej instancji, asercja na liczbę sukcesów |
| Scope creep (Faza 6 zjada czas Fazy 1-5) | Fazy 0-5 to zakres obowiązkowy do "gotowe"; Faza 6 wyraźnie oznaczona jako opcjonalna |
| Frontend animacje zajmują nieproporcjonalnie dużo czasu | Zbudować `SequenceDiagramView` na sztywnych danych testowych **zanim** podłączy się SSE — łatwiej debugować animację i backend osobno |

## 15. "What I'd do differently in production"

Sekcja do README, pokazuje dojrzałość:
- HSM/KMS zamiast plaintext-in-DB (nawet szyfrowanego) private keys
- DPoP zamiast blacklisty JTI dla natychmiastowej rewokacji (§6.5) — mniej round-tripów do Valkey
- Multi-region: Postgres z read replicas, Valkey Cluster
- Centralne logowanie/SIEM zamiast tabeli `audit_events`
- Formalne pentesty + bug bounty przed produkcyjnym udostępnieniem
- Web Application Firewall przed `/token`, `/authorize`

---

**Realistyczny czas:** 6-7 tygodni przy 10-15h/tydzień dla Faz 0-5 (dodano Fazę 0 względem poprzedniej wersji planu — bez niej zwykle ginie pierwszy tydzień na ustawianie repo). Faza 6 — dodatkowy tydzień, tylko jeśli zostaje zapał.
