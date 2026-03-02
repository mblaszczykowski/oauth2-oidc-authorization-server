# ADR-0006: Symetryczne warstwowanie /authorize i /token

## Status
Zaakceptowane

## Kontekst

Strona `/token` była od początku porządnie warstwowa:

```
TokenController  →  TokenGrantStrategyFactory  →  TokenGrantStrategy
                                                    ├─ AccessTokenIssuer
                                                    └─ RefreshTokenIssuer
```

Kontroler parsuje request, wybiera strategię i serializuje wynik. Cała logika dziedzinowa —
walidacja grantu, rotacja, wydawanie tokenów — żyje w `auth-flows` i jest testowalna czystym
JUnitem, bez kontekstu Springa.

Strona `/authorize` **nie** była. `auth-pipeline` robił wyłącznie walidację parametrów, a
wszystko, co dzieje się potem — cykl życia sesji autoryzacji, uwierzytelnienie użytkownika,
zapamiętywanie zgody, wydanie authorization code, polityka TTL — siedziało wprost w
`LoginController` i `ConsentController`.

To nie była kwestia estetyki. Z dziewięciu błędów blokujących znalezionych w audycie
**cztery** były w tych dwóch plikach:

- `POST /consent` nie sprawdzał, czy sesja jest uwierzytelniona (GET sprawdzał) — jedyną
  obroną przed wydaniem kodu bez logowania był constraint `NOT NULL` w bazie;
- ponowna zgoda wywalała się na `UNIQUE (user_id, client_id)`, bo kontroler generował nowy
  UUID zamiast trafić w istniejący wiersz;
- redirect sukcesu nie enkodował parametrów, choć redirect odmowy 20 linii wyżej enkodował;
- czasy życia sesji, kodu i zgody były stałymi w kontrolerach, niewidocznymi dla operatora.

Każdy z nich to błąd, którego **kształt** nie mógł się wydarzyć po stronie `/token` —
bo tam decyzje dziedzinowe nie mieszkają w warstwie HTTP.

## Decyzja

Wprowadzamy w `auth-flows` pakiet `authorize`, będący odpowiednikiem istniejącej maszynerii
`/token`:

| /token | /authorize |
|---|---|
| `TokenGrantStrategy` | `AuthorizationRequestService` |
| `AccessTokenIssuer`, `RefreshTokenIssuer` | `AuthorizationCodeIssuer` |
| `TokenResponse` | `AuthorizationDecision`, `LoginOutcome` |

`AuthorizationRequestService` posiada cały cykl życia żądania autoryzacji:
`startSession` → `authenticate` → `hasRememberedConsent` / `rememberConsent` → `approve`.

Kontrolery redukują się do parsowania, delegacji i renderowania. `ConsentController` nie zna
już `AuthorizationCodeRepository`, `ConsentRepository` ani `Clock`; `LoginController` nie zna
`UserRepository`, `SecretVerifier` ani `LoginAttemptStore`.

`LoginOutcome` jest sealed, więc kontroler **musi** obsłużyć każdy przypadek — wcześniej
rozróżnienie „zablokowany / złe hasło / ok” było ciągiem ifów, w którym łatwo było o pominiętą
gałąź (i taka pominięta gałąź to dokładnie brakujący `isAuthenticated()` w POST /consent).

## Konsekwencje

**Dobre.**
- Logika dziedzinowa `/authorize` jest testowalna bez kontekstu Springa, tak jak `/authorize`
  od dawna deklarował, a `/token` faktycznie robił.
- Polityka jest w jednym miejscu: dummy-hash przy nieznanym użytkowniku (wyrównanie czasu
  odpowiedzi), publikacja zdarzeń `LoginSucceeded`/`LoginFailed`/`ConsentGranted`, TTL-e
  z konfiguracji.
- Cztery zdarzenia z `AuthEvent`, które wcześniej nie miały żadnego producenta, mają go teraz
  naturalnie — bo istnieje warstwa, w której jest sens je emitować.
- Nowa reguła jest prosta: **kontroler w `auth-web` nie wstrzykuje portu z `auth-core`.**
  Jeśli wstrzykuje, logika dziedzinowa wyciekła do warstwy HTTP.

**Kosztowne.**
- `auth-flows` przestaje być wyłącznie „grant types” i staje się warstwą aplikacyjną dla obu
  endpointów. Nazwa modułu jest teraz odrobinę węższa niż jego zawartość; alternatywą był
  osobny moduł `auth-authorize`, ale to trzy pliki i dodatkowy węzeł w grafie zależności —
  nieproporcjonalne.
- Jeden dodatkowy poziom pośredni dla ekranów, które są celowo prowizoryczne (`SimplePage`).
  Akceptujemy to, bo błędy siedziały właśnie w tej „prowizorce”.

## Alternatywy odrzucone

- **Zostawić logikę w kontrolerach i tylko dołożyć brakujące sprawdzenia.** Naprawiłoby cztery
  konkretne błędy i zostawiło strukturę, która je wyprodukowała.
- **Wepchnąć logikę do `auth-pipeline`.** Ten moduł jest Chain of Responsibility do walidacji
  jednego requestu; dokładanie do niego stanu sesji i decyzji o zgodzie zaburzyłoby wzorzec.
- **Osobny moduł `auth-authorize`.** Czystsze na diagramie, ale trzy klasy nie uzasadniają
  kolejnego modułu Mavena.
