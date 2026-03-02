# Model zagrożeń — cykl życia tokena

Analiza STRIDE nad cyklem życia poświadczeń: od żądania autoryzacji do rewokacji.
Zakres: serwer autoryzacji i jego magazyny danych. Poza zakresem: bezpieczeństwo hosta,
warstwa sieciowa, łańcuch dostaw zależności (to obsługuje Dependabot).

## Aktywa

| Aktywo | Gdzie żyje | Skutek kompromitacji |
|---|---|---|
| Klucz prywatny podpisujący | `signing_keys.private_key_enc`, AES-256-GCM | **Katastrofa.** Fałszowanie dowolnego tokena dla dowolnego użytkownika. |
| KEK (klucz szyfrujący klucze) | zmienna środowiskowa | Katastrofa w połączeniu z dumpem bazy. |
| Pepper refresh tokenów | zmienna środowiskowa | Wyliczenie hasha z surowego tokena; dopiero z dumpem bazy pozwala rozpoznać token. |
| Authorization code | `authorization_codes.code_hash` (SHA-256), TTL 60 s | Przejęcie sesji — o ile atakujący ma też `code_verifier`. |
| Refresh token | `refresh_tokens.token_hash` (HMAC-SHA256 z pepperem) | Trwały dostęp do konta użytkownika. |
| Access token (JWT) | tylko u klienta | Dostęp do zasobów do wygaśnięcia (10 min) albo rewokacji. |
| Hasła użytkowników | `users.password_hash`, Argon2id | Przejęcie konta; ryzyko credential stuffing gdzie indziej. |
| Klucz API administratora | zmienna środowiskowa | Rejestracja klientów, kasowanie klientów, odczyt logu audytu. |

---

## S — Spoofing (podszywanie się)

| Zagrożenie | Kontrola | Weryfikacja |
|---|---|---|
| Atakujący podszywa się pod klienta na `/token` | Argon2id dla confidential; PKCE obowiązkowe dla wszystkich (ADR-0004) | `ClientCredentialsFlowTest`, `AuthorizationCodeFlowTest` |
| Enumeracja klientów po treści błędu | Jeden komunikat dla „nieznany klient" i „zły sekret" | `ClientAuthenticator.GENERIC_AUTH_FAILURE` |
| Enumeracja klientów/użytkowników po CZASIE odpowiedzi | Hash liczony zawsze — także dla nieistniejącego podmiotu (dummy hash) | `AuthorizationRequestService.dummyPasswordHash` |
| Podszycie się pod użytkownika na `/consent` bez logowania | `isAuthenticated()` sprawdzane w GET **oraz** POST | naprawione, patrz ADR-0006 |
| Fałszywy token (`alg: none`, alg confusion) | Weryfikator wybierany po kluczu z bazy, nigdy po nagłówku; `alg` przypięty | `JwtSignAndVerifyTest.algNoneIsRejected` |
| ID token użyty jako access token | `typ: at+jwt` (RFC 9068), typ przypięty na endpointach zasobowych | `idTokenIsNotAcceptedWhereAnAccessTokenIsRequired` |

**Zaakceptowane ryzyko:** public client uwierzytelnia się samym `client_id`, który z definicji
nie jest sekretem. To wynika z RFC 6749; obroną jest PKCE, nie tożsamość klienta.

---

## T — Tampering (manipulacja)

| Zagrożenie | Kontrola |
|---|---|
| Modyfikacja claimów tokena | Podpis RS256/ES256; weryfikacja odrzuca zmieniony payload |
| Modyfikacja `redirect_uri` (open redirect) | Dopasowanie string-to-string, zero normalizacji i wildcardów; błąd niedopasowania **nigdy** nie wraca redirectem |
| Wstrzyknięcie SQL | Wyłącznie zapytania parametryzowane; jedyny ręczny SQL to `consumeByCodeHash` |
| Wstrzyknięcie HTML na ekranie zgody | `SimplePage.esc()` na każdej interpolowanej wartości + CSP `default-src 'none'` |
| Podmiana zaszyfrowanego klucza w bazie między wierszami | **Nie pokryte** — AES-GCM bez AAD. Wymaga zapisu do bazy, czyli atakującego, który i tak wygrał. Naturalne rozszerzenie: `updateAAD(kid)`. |

---

## R — Repudiation (wyparcie się)

| Zagrożenie | Kontrola |
|---|---|
| Brak śladu po zdarzeniu bezpieczeństwa | `audit_events` + osobny logger `security.audit` + liczniki Micrometer — trzej niezależni konsumenci tego samego zdarzenia |
| Audyt cofnięty przez transakcję, którą obserwuje | `REQUIRES_NEW` na zapisie audytu (ADR-0005), z testem odtwarzającym produkcyjny kształt transakcji |
| Brak korelacji między żądaniami jednego flow | `X-Correlation-Id` w MDC i w odpowiedzi |

**Znane ograniczenie:** log audytu nie jest podpisany ani append-only. Atakujący z dostępem
do bazy może go zmodyfikować. Produkcyjnie: wysyłka do zewnętrznego SIEM-u.

---

## I — Information disclosure (ujawnienie informacji)

| Zagrożenie | Kontrola |
|---|---|
| Wyciek bazy ujawnia użyteczne poświadczenia | Nic nie jest przechowywane w postaci użytecznej: kody SHA-256, refresh tokeny HMAC z pepperem, hasła Argon2id, klucze prywatne AES-256-GCM |
| Klient sonduje cudze tokeny przez `/token/introspect` | Wołający musi być confidential **i** być właścicielem tokena (RFC 7662 §4) |
| Log audytu wystawiony publicznie | `/admin/**` za kluczem API |
| Klucz prywatny w JWKS | `toPublicJWK()` przed zapisem + `JWKSet.toJSONObject()` zwraca wyłącznie część publiczną |
| Klucz prywatny na stercie | Cache trzyma jedną instancję na `kid` zamiast jednej na żądanie; odszyfrowany PKCS#8 zerowany |
| Origin CORS jako oracle istnienia klienta | Originy klientów zawężone do endpointów, które public client faktycznie woła |
| Poświadczenia demo w logach | Tylko na DEBUG, i tylko w profilu `demo` |

---

## D — Denial of service

| Zagrożenie | Kontrola |
|---|---|
| Brute-force hasła | Lockout 5 prób / 15 min, atomowy (INCR+PEXPIRE w Lua) |
| Password spraying (jedno hasło × wiele loginów) | Rate limit per IP na `/login` |
| Obejście rate limitu przez losowy `client_id` | Kubełek per IP pobierany ZAWSZE, kubełek per client tylko zawęża |
| Nieograniczony wzrost pamięci kubełków | Caffeine z `expireAfterAccess` i `maximumSize` |
| Nieograniczona liczba połączeń SSE | Limit emitterów + heartbeat usuwający martwe |
| Wolny konsument SSE blokuje wydawanie tokenów | Broadcast asynchroniczny, po commicie, z `DiscardOldestPolicy` |
| Zawieszenie wątku na blokadzie wiersza | `lock_timeout = 3s` (domyślne 0 = czekaj w nieskończoność) |
| Cross-client DoS przez `/token/revoke` | Rewokacja tylko własnych tokenów klienta (RFC 7009 §2.1) |
| Trwałe zablokowanie konta przez utratę TTL | INCR i PEXPIRE atomowe — bez tego klucz mógł zostać bez TTL na zawsze |

**Zaakceptowane ryzyko:** lockout jest kluczowany nazwą użytkownika, więc znający czyjś login
może celowo zablokować to konto na 15 minut. Trade-off świadomy; produkcyjnie kombinacja
username+IP albo CAPTCHA zamiast twardego lockoutu.

**Nie pokryte:** rate limiting jest in-memory, więc przy wielu instancjach limit mnoży się
przez liczbę replik. Rotacja kluczy i seeding są już single-writer (advisory lock).

---

## E — Elevation of privilege (podniesienie uprawnień)

| Zagrożenie | Kontrola |
|---|---|
| Rozszerzenie scope przy odświeżaniu | `stored.scope().containsAll(requested)` |
| Trwałe zawężenie grantu przez jedno żądanie | Rotacja na zapisanym zakresie, nie na zawężonym |
| Użycie kodu wydanego innemu klientowi | `code.clientId()` porównywane z uwierzytelnionym klientem |
| Wielokrotne użycie authorization code | Atomowy `UPDATE ... WHERE used = false RETURNING`, w NIEZALEŻNEJ transakcji, więc odrzucenie żądania nie „odzużywa" kodu |
| Kradzież i replay refresh tokena | Rotacja + reuse detection: użycie zrotowanego tokena unieważnia całą rodzinę |
| Klient z uprawnieniami odebranymi po wydaniu kodu | Ponowna walidacja scope przy wymianie kodu |
| Nadpisanie istniejącego klienta przez kolizję id | Zachowana pełna entropia identyfikatora |

---

## Co świadomie pozostaje nieobsłużone

1. **XSS w aplikacji klienckiej** wyciąga tokeny z `sessionStorage`. Właściwa odpowiedź to
   BFF z ciasteczkiem `httpOnly`. Poza zakresem demo, opisane w README demo-clienta.
2. **KEK w zmiennej środowiskowej**, nie w HSM/KMS. Dump bazy **razem z** dostępem do środowiska
   procesu daje klucze podpisujące.
3. **Brak sender-constrained tokenów** (DPoP, RFC 9449). Skradziony access token jest użyteczny
   do wygaśnięcia albo rewokacji.
4. **Log audytu nie jest odporny na manipulację** — patrz sekcja Repudiation.
5. **Współdzielony klucz API zamiast ról** na `/admin/**`. Proporcjonalne do instancji
   demonstracyjnej, nieproporcjonalne do produkcji.

## Utrzymanie

Ten dokument należy zaktualizować, gdy: dochodzi nowy grant type, zmienia się magazyn
poświadczeń, albo pojawia się nowy endpoint przyjmujący dane niezaufane.
