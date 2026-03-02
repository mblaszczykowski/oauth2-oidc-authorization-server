# ADR-0005: Granice transakcji — które zapisy przeżywają odrzucenie żądania

## Status
Zaakceptowane

## Kontekst

`AbstractTokenFlow.issueTokens()` jest `@Transactional`, a protokół OAuth często wymaga
**zapisania czegoś, a następnie odrzucenia żądania**. To dwa sprzeczne wymagania: odrzucenie
to `RuntimeException`, a `RuntimeException` domyślnie robi rollback całej transakcji — razem
z zapisem, który miał być skutkiem ubocznym tego odrzucenia.

Znaleźliśmy ten sam błąd w **pięciu** miejscach, każde odkryte osobno:

| Miejsce | Co ginęło przy rollbacku |
|---|---|
| `RefreshTokenFlow.handleReuse()` | zdarzenie audytu `ReuseDetected` — jedyny trwały ślad wykrytej kradzieży tokena |
| `RefreshTokenFlow` (absolutny TTL rodziny) | `markRevoked(EXPIRED)` — token nigdy nie był faktycznie oznaczany |
| `AuthorizationCodeFlow` | zużycie authorization code — kod stawał się z powrotem ważny po nieudanej wymianie |
| `revokeFamily()` | unieważnienie rodziny (naprawione wcześniej, `REQUIRES_NEW`) |
| `ClientJpaRepository.deleteByClientId` | brak transakcji w ogóle — endpoint był w 100% niedziałający |

Cztery z pięciu to ta sama myśl zastosowana w jednym miejscu i pominięta w pozostałych. To nie
jest zbiór niezależnych błędów, tylko brak **konwencji**.

## Decyzja

Każdy zapis w systemie należy do jednej z dwóch kategorii, a kategoria jest **zapisana w
javadocu portu**, nie domyślana z kodu adaptera.

### 1. Zapisy transakcyjne (domyślne, `REQUIRED`)

Zapis jest częścią jednostki pracy wołającego i **ma** zostać cofnięty razem z nią.

- `RefreshTokenRepository.markRevoked` — stary token przy rotacji. Nieudana rotacja nie może
  unieważnić starego, wciąż ważnego tokena.
- `RefreshTokenRepository.save`, `save` encji — zwykłe zapisy dziedzinowe.

### 2. Zapisy trwałe (`REQUIRES_NEW`)

Zapis jest **skutkiem ubocznym odrzucenia** i musi je przeżyć. Wołający zaraz potem rzuca
wyjątkiem; bez własnej transakcji zapis znika w tym samym momencie, w którym miał zadziałać.

- `AuditEventRepository.save` — audyt nigdy nie jest cofany przez transakcję, którą obserwuje.
- `AuthorizationCodeRepository.consumeByCodeHash` — zużycie kodu jest trwałe niezależnie od
  wyniku wymiany (RFC 6749 §4.1.2: kod jest jednorazowy, także przy nieudanej próbie).
- `RefreshTokenRepository.revokeFamily` — reuse detection.
- `RefreshTokenRepository.revokeIndependently` — pojedynczy token na ścieżce odrzucenia.

### 3. Zdarzenia domenowe

`AuthEvent` ma dwóch słuchaczy o różnych wymaganiach:

- **audyt** (trwałość) — `REQUIRES_NEW` na adapterze repozytorium.
- **broadcast SSE** (efekt zewnętrzny) — `@TransactionalEventListener(AFTER_COMMIT)`, żeby
  dashboard nigdy nie pokazał zdarzenia z transakcji, która się nie zacommitowała, i żeby
  wolny/rozłączony klient SSE nie mógł wywrócić wydawania tokena.

### 4. Blokady pesymistyczne

- `findByTokenHashForUpdate` jest `MANDATORY`. Przy `REQUIRED` wywołanie bez aktywnej transakcji
  otwierało własną i natychmiast ją commitowało, **zwalniając blokadę przed powrotem z metody** —
  kontrakt przestawał obowiązywać po cichu. `MANDATORY` zamienia to w głośny błąd.
- Wołający trzymający `FOR UPDATE` **nie może** wywołać metody `REQUIRES_NEW`, która dotknęłaby
  tego samego wiersza: transakcja wewnętrzna czekałaby na blokadę trzymaną przez własną
  transakcję zewnętrzną, a Postgres nie rozpozna tego jako deadlocku (w grafie blokad jest tylko
  jeden oczekujący). Żądanie wisi do `lock_timeout`.
- Dlatego `lock_timeout = 3s` jest ustawiony na poziomie połączenia (`application.yml`).
  Domyślne `0` Postgresa oznacza czekanie w nieskończoność — pod obciążeniem to kaskadowa awaria,
  bo każde zablokowane żądanie parkuje wątek Tomcata **i** połączenie z puli na zawsze.

## Konsekwencje

**Dobre.** Reguła jest jedna i sprawdzalna: *„czy ten zapis ma sens, jeśli żądanie zostanie
odrzucone?”*. Jeśli tak — `REQUIRES_NEW` i zapis w javadocu portu. Każdy z tych seamów ma test
w `TransactionalDurabilityIT`, który odtwarza **produkcyjny kształt transakcji** (praca wewnątrz
transakcji, która potem robi rollback), a nie wygodny kształt autocommit.

**Kosztowne.** `REQUIRES_NEW` zawiesza transakcję zewnętrzną i pobiera **drugie** połączenie
z puli. Przy domyślnym HikariCP (10 połączeń) to bezpieczne, ale pula musi mieć zapas ponad
liczbę równoległych żądań, inaczej grozi zagłodzenie. Dlatego `REQUIRES_NEW` jest świadomie
rzadki — cztery metody, wszystkie wymienione wyżej.

**Do zapamiętania.** Predykat `and t.revoked = false` w `revokeFamily` jest **nośny dla
bezpieczeństwa blokad**, nie jest optymalizacją. Reuse detection trzyma `FOR UPDATE` na wierszu,
który ma już `revoked = true`, więc predykat wyklucza go, zanim Postgres spróbuje go zablokować.
Usunięcie predykatu (np. przy „ulepszaniu”, żeby nadpisać `revoked_reason`) reaktywuje
zakleszczenie opisane wyżej. Jest to zapisane w komentarzu przy samym zapytaniu.

## Alternatywy odrzucone

- **`@Transactional(noRollbackFor = OAuthException.class)`** — odwraca domyślne zachowanie dla
  całego flow, więc zapisy, które *powinny* być cofnięte (np. `markRevoked` przy nieudanej
  rotacji), przestałyby być. Zbyt gruboziarniste.
- **Kolejka zdarzeń / outbox** — poprawne i standardowe w systemach rozproszonych, ale wymaga
  tabeli outbox, relayera i obsługi at-least-once w konsumentach. Nieproporcjonalne do skali
  tego projektu; `REQUIRES_NEW` daje tu tę samą gwarancję przy zerowej infrastrukturze.
- **Ręczne `TransactionTemplate` w miejscach wywołania** — działa, ale rozprasza decyzję o
  trwałości po kodzie dziedzinowym zamiast trzymać ją przy kontrakcie portu.
