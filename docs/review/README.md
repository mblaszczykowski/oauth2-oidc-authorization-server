# Przegląd i naprawy aplikacji

Przegląd kodu rozpoczęty 15 października 2026 od wersji `3560e73`. Poprawiono potwierdzone błędy backendu, obu frontendów, konfiguracji i dokumentacji. Poniższa lista opisuje naprawy i ich znaczenie; nie zawiera instrukcji wykorzystywania usterek.

## Wynik weryfikacji

Weryfikacja zakończona 15 października 2026 na JDK 21 oraz Node 22.14.0 / npm 10.9.2:

- **263 testy backendu**: 212 jednostkowych i 51 integracyjnych z PostgreSQL 17 oraz Valkey 8. Bez błędów i pominięć; `fmt:check verify` przechodzi.
- **65 testów jednostkowych frontendu** oraz **2 testy Chromium E2E** przechodzą. E2E powtórzono także z nowym stosem uruchomionym przez Compose.
- Świeże `npm ci`, root lint, build obu SPA i typecheck shared/E2E przechodzą.
- Pełny `npm audit` i audit produkcyjny: **0 znanych podatności**.
- Końcowy obraz Docker zbudowany; aplikacja, PostgreSQL i Valkey osiągają `healthy` po `docker compose up --wait`.
- Sprawdzono rzeczywiste logowanie, zgodę i zapamiętaną zgodę, admin API/SSE, UserInfo, refresh, revocation, Swagger CSP i rozdzielenie metryk. Brak nieobsłużonych błędów przeglądarki; układ mobilny 390 px nie poszerza strony.
- Zapisano i obejrzano 9 zrzutów ekranów, odtworzono 10 SVG z Mermaid i sprawdzono lokalne odsyłacze dokumentacji.

Wyniki maszynowe: [verification.json](verification.json). Nie deklarujemy wykonania pełnej certyfikacji OIDC, pomiaru wydajności k6 ani pełnego audytu WCAG.

## Sesje i protokół

| ID | Naprawiony problem | Zastosowana zmiana |
|---|---|---|
| R01 | Kontynuowanie sesji autoryzacji bez powiązania z przeglądarką | Osobny losowy sekret w cookie HttpOnly/Secure/SameSite, hash w sesji i kontrola przy logowaniu oraz zgodzie. Osobne cookies pozwalają na równoległe autoryzacje. |
| R02 | Ponowne użycie identyfikatora sesji i wielokrotne zatwierdzenie | Rotacja identyfikatora po logowaniu i atomowe zużycie sesji w Redis przy decyzji. |
| R03 | Niepełne odwołanie rodziny podczas równoległej rotacji refresh tokenu | Blokada transakcyjna całej rodziny przed blokadą pojedynczego tokenu. Rotacja i unieważnienie są serializowane. |
| R04 | Bezterminowo nieaktualny cache aktywnego klucza | Ograniczenie cache do pięciu sekund i synchronizacja odczytu z unieważnianiem; test dwóch resolverów i test współbieżności. |
| R05 | Akceptacja klucza po zakończeniu overlap | Weryfikacja activeFrom/activeUntil przy użyciu klucza, niezależna od powodzenia schedulera. Bootstrap czeka na inicjalizację klucza przez lidera. |
| R06 | Nieaktualny JWKS na drugiej instancji | Świeży publiczny zestaw z bazy przy żądaniu i HTTP revalidation zamiast lokalnego cache blokującego publikację nowego klucza. |
| R07 | Brak możliwości odwołania tokenów publicznego klienta | Revocation obsługuje publiczne SPA i wymaga zgodności tokenu z klientem; klient poufny nadal musi się uwierzytelnić. |
| R08 | Krótsza trwałość odwołania niż okres akceptacji JWT | TTL wpisu odwołania obejmuje również wspólną tolerancję zegara. |
| R09 | Przekroczenie bezwzględnego czasu życia refresh tokenów | Limit obowiązuje od pierwszego tokenu i jest sprawdzany przed wystawieniem kolejnych tokenów. |
| R10 | Refresh token wydawany bez uprawnienia do tego grantu | Authorization Code Flow wydaje refresh token tylko klientom z odpowiednim grantem. |
| R11 | Niejednoznaczne poświadczenia i ignorowana metoda klienta | Odrzucanie sprzecznych metod, niepoprawnego Basic i powtórzonych parametrów; egzekwowanie zarejestrowanej metody. |
| R12 | Nieobsługiwany POST na endpoint autoryzacji | Wspólna walidacja GET i POST; zachowana ochrona formularzy logowania oraz zgody. |
| R13 | Ignorowane prompt i response_mode | Jawna obsługa braku interakcji, wymuszonej zgody i niepoprawnych kombinacji; nieobsługiwany tryb jest odrzucany. |
| R14 | Zbyt słaba walidacja PKCE | Kontrola alfabetu i długości verifiera oraz formatu S256 challenge przed dalszą obsługą. |
| R15 | Refresh zachowywał odebrany klientowi zakres | Kontrola aktualnych allowedScopes przy odświeżaniu. |
| R16 | Rotacja zatwierdzana przed utworzeniem kompletnej odpowiedzi OIDC | Cała odpowiedź, w tym ID Token, jest przygotowywana w jednej transakcji. Szczególny typ odrzucenia reuse zachowuje odwołanie rodziny i audyt. |
| R17 | Niespójne warunki walidacji i mutowalne dane kryptograficzne | Wymagane claims i typy tokenów, kontrola iat, blokada nadpisywania zarezerwowanych claims oraz defensywne kopie kluczy i publicznego JWKS. |

Główne miejsca zmian: [auth-core](../../backend/auth-core/src/main/java/com/oauthserver/core), [auth-flows](../../backend/auth-flows/src/main/java/com/oauthserver), [auth-jwt](../../backend/auth-jwt/src/main/java/com/oauthserver/jwt), [adaptery persistence](../../backend/auth-persistence/src/main/java/com/oauthserver/persistence).

## Warstwa HTTP i dane

| ID | Naprawiony problem | Zastosowana zmiana |
|---|---|---|
| R18 | Spóźniona decyzja urządzenia mogła odtworzyć zużyty stan | Atomowe porównanie poprzedniego stanu i zapis decyzji przez Lua; brak tworzenia brakującego grantu i brak nadpisywania pól pollingu. |
| R19 | slow_down nie przedłużał skutecznie wymaganego odstępu | Atomowy zapis kolejnego dozwolonego czasu; każde zbyt wczesne żądanie zwiększa interwał o pięć sekund. Spóźniony poll nie odtwarza usuniętego hasha. |
| R20 | Wspólny budżet niezaufanego client_id i kolizja z pollingiem | Odrębny budżet device flow, limity klienta związane ze źródłem żądania i pomijanie preflight. Mnożnik pojemności służy jawnym lokalnym benchmarkom. |
| R21 | Publiczne metryki operacyjne | Osobny management listener, domyślnie na loopback:8081. Port 8080 nie obsługuje metryk. Histogramy wymagane przez Grafanę są włączone. |
| R22 | Walidacja i brak zasobu kończyły się 500 | Zachowanie statusów walidacji, 404 i 415; testy rzeczywistego MVC advice. |
| R23 | Inna wartość issuer podczas podpisywania i weryfikacji | Jedna kanoniczna wartość konfiguracji dla discovery, tokenów i odpowiedzi autoryzacji. |
| R24 | CSP uniemożliwiała działanie Swagger UI | Odrębna wąska polityka dokumentacji, zezwalająca na jej własne zasoby i odczyt specyfikacji. |
| R25 | CSP blokowała prawidłowy powrót z formularza do klienta | form-action zawiera tylko origin callbacku zapisanej sesji po sprawdzeniu jej związania z przeglądarką. Obcy parametr żądania nie rozszerza polityki. Błąd wykrył test Chromium. |
| R26 | Token SSE w URL i nieograniczony czas uprawnienia | Fetch streaming z Authorization, ograniczony czas połączenia i ponowna weryfikacja tokenu oraz bieżącej roli przed zdarzeniami i heartbeat. Atomowy limit liczby połączeń. |
| R27 | Znaki kontrolne w tekstowym audycie | Bezpieczne formatowanie niezaufanych pól, bez dodatkowych linii logu. |
| R28 | Niewłaściwa walidacja rejestracji klientów | Walidacja redirect URI i elementów kolekcji; brak obowiązkowego callbacku dla grantów, które go nie używają; sprawdzanie kombinacji metadanych i składni scope. |
| R29 | Brak dostępu przeglądarkowego do publicznych metadanych | Polityki CORS dla discovery/JWKS oraz kontrolowanej obsługi device authorization. |
| R30 | Audyt mógł raportować operację wycofaną, a zagnieżdżona transakcja zajmowała drugie połączenie | Zapis audytu współdzieli transakcję operacji. Nieudany zapis przerywa emisję; poprawne odrzucenie reuse zatwierdza wymagany zapis. |

Główne miejsca zmian: [auth-web](../../backend/auth-web/src/main/java/com/oauthserver), [konfiguracja uruchomieniowa](../../backend/auth-app/src/main/java/com/oauthserver/app), [testy integracyjne](../../backend/auth-app/src/test/java/com/oauthserver/app).

## Frontend

| ID | Naprawiony problem | Zastosowana zmiana |
|---|---|---|
| R31 | Spóźniony refresh przywracał sesję po logout | Generacja sesji i odrzucanie wyników operacji rozpoczętych w poprzedniej sesji. |
| R32 | HTTP błędu revocation uznawany za sukces | Kontrola statusu, ograniczony czas żądania i zgodny z wynikiem komunikat. |
| R33 | Audyt przestawał aktualizować się po 30 zdarzeniach | Aktualizacja według najnowszego zdarzenia; throttle nie jest zagładzany stałym ruchem. |
| R34 | Brak walidacji odpowiedzi runtime i porównania UserInfo z ID Token | Wspólna walidacja TokenSet, storage i claims, kontrola podmiotu UserInfo oraz ciągłości tożsamości podczas refresh. |
| R35 | Nieczytany wspólny .env i automatyczna zmiana portów psująca callback | Właściwy envDir obu aplikacji i strictPort dla dev oraz preview. |
| R36 | Sukces jednego panelu ukrywał błąd drugiego | Niezależne loading/error/data/retry i anulowanie zbędnych zapytań. |
| R37 | Niepewny wynik refresh prowadził do ponowienia starego sekretu | Refresh token znika ze storage przed żądaniem i z pamięci po niepotwierdzonym wyniku. Ważny access token może pozostać do wygaśnięcia; reload nie odzyskuje starego refresh tokenu. |
| R38 | Logout czekał na sieć, a część błędów była niewidoczna | Natychmiastowe czyszczenie lokalne, widoczne wyniki login/logout i ochrona przed równoległymi akcjami. |
| R39 | Inspektor deklarował mocniejszą weryfikację, niż wykonywał | Jednoznaczny opis dekodowania i samego czasu exp, bez deklaracji poprawności podpisu. |
| R40 | Widok kluczy przestawał odpowiadać rotacji | Odświeżanie okresowe, po focus i na żądanie; właściwy opis klucza wycofanego. |
| R41 | Niedostępny storage mógł zatrzymać uruchomienie | Bezpieczny odczyt, walidacja i czyszczenie uszkodzonych danych oraz atomowy jednorazowy handshake z TTL. |
| R42 | Niedziałające polecenia zbiorcze i lint w demo | Shared workspace ma własne kontrole; root lint/build/test obejmują wszystkie trzy workspace. |
| R43 | Znane podatności zależności developerskich | Aktualizacja Vitest i zależności pośrednich, odświeżony lockfile i audyt pełny oraz produkcyjny. |
| R44 | Braki podstawowej dostępności i informacji o stanie | Nawigacja mobilna, main/skip link, status/alert, właściwości rozwijanych sekcji, ograniczenie animacji i informacja o błędzie schowka. |

Kod i regresje: [console](../../frontend/apps/console), [demo-client](../../frontend/apps/demo-client), [shared](../../frontend/packages/shared).

## Uruchamianie i dokumentacja

| ID | Naprawiony problem | Zastosowana zmiana |
|---|---|---|
| R45 | Porty lokalnego Compose otwarte na wszystkich interfejsach i ignorowane OAUTH_ISSUER | Jawny loopback bind i przekazywanie konfiguracji środowiskowej. |
| R46 | Utrata stanu odwołań po odtworzeniu cache | Named volume Valkey i AOF z synchronizacją zapisu; usuwanie wolumenu jest jawnym resetem danych. |
| R47 | Nieprawidłowe parametry czasowe i słabe sekrety spoza demo | Walidacja relacji TTL/overlap/cache, jednostek interwału, URL i dwóch różnych 32-bajtowych kluczy Base64. |
| R48 | CI nie kontrolowało shared i błędów przeglądarkowego flow | Root lint/build/test/audit, kontrola formatu backendu i E2E uruchamiane z prawdziwym stosem demo. |
| R49 | Nieaktualne instrukcje, diagramy i materiały UI | Uaktualnione porty, komendy, bearer admin API, test obciążenia, źródła Mermaid, SVG oraz rzeczywiste zrzuty ekranu po naprawach. |

## Granice projektu i dalszy rozwój

Poniższe elementy są odrębnymi rozszerzeniami produktu, a nie pozostawionymi błędami w opisanych funkcjach:

- Niezależne resource audiences i integracja z wieloma zewnętrznymi API; obecny access-token audience jest identyfikatorem klienta.
- MFA, odzyskiwanie kont, panel zarządzania zgodami i globalne wylogowanie SSO.
- Dynamiczna rejestracja, DPoP i pełna certyfikacja OpenID Foundation. Nie opublikowano wyniku conformance ani benchmarku, którego nie wykonano.
- Wersjonowanie klucza szyfrującego KEK oraz specjalna procedura awaryjnego wycofania kluczy. Zmianę KEK należy połączyć z re-encryption danych.
- Rozproszony limiter/gateway dla wielu replik i współdzielony transport live events. Obecny HTTP limiter i broadcast są lokalne dla instancji; trwała historia znajduje się w PostgreSQL.
- BFF i pełny audyt dostępności czytnikiem ekranu. Tokeny edukacyjnych SPA są w sessionStorage; zastosowany model i jego granice opisują README frontendów.

Kod autoryzacyjny jest celowo zużywany przy próbie wymiany. Błąd dalszej walidacji lub podpisywania wymaga rozpoczęcia nowej autoryzacji. Refresh token, audyt i kompletna odpowiedź OIDC mają inną semantykę: wewnętrzna awaria podpisu wycofuje rotację.

Zrzuty i szczegóły ich wykonania: [galeria aplikacji](../screenshots/README.md). Instrukcje uruchomienia: [README projektu](../../README.md).

Rozszerzona lista propozycji bez blokowania obecnych funkcji: [kierunki dalszego rozwoju](development-backlog.md).
